//! Per-origin HTTP/2 connection pool, connection driver, and `s2-h2` TCP/TLS dialer bridge.

use std::{
    collections::HashMap,
    future::Future,
    io,
    pin::{Pin, pin},
    sync::{
        Arc, Mutex, RwLock as StdRwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::Uri;
use s2_h2::{
    conn::{
        Connection as H2Connection, ConnectionConfig, H2Error, KeepAlive,
        ResponseFuture as H2ResponseFuture, Sender as H2SendRequest,
    },
    dial::{DialConfig, DialError, TlsConnector, TlsStream},
    format_error_chain,
    stream::{ResetOnDrop, UploadBody},
    tls::{RootCerts as H2RootCerts, TlsConfig as H2TlsConfig, TlsError},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    sync::watch,
    time::{Instant, timeout},
};

use super::{
    CollectBodyError, HttpError, MAX_RESPONSE_BYTES, Request, StreamingResponse, UnaryResponse,
    build_http_request, collect_and_decompress_error_body, collect_h2_recv_body, decompress_body,
    validate_content_encoding, with_deadline, with_origin_key,
};
use crate::{
    cancel::CancellationToken,
    error::ValidationError,
    types::{AppendTimer, Compression, Http2Config, RootCerts, S2Config, TlsConfig},
};

pub(crate) const DEFAULT_MAX_CONCURRENT_REQUESTS_PER_CONNECTION: usize = 50;
// 50 concurrent streams × 4 MiB = 200 MiB < 256 MiB, so paused read sessions on a shared
// connection cannot exhaust the connection-level flow-control window and stall sibling appends
// or unary calls.
pub(crate) const DEFAULT_STREAM_RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;
const DEFAULT_CONNECTION_RECEIVE_WINDOW: u32 = 256 * 1024 * 1024;
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
pub(super) const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
pub(super) const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Identifies a pooled HTTP/2 connection within its origin pool, so retiring or
/// evicting it drops only that TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ConnectionId(u64);

impl ConnectionId {
    pub(super) fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// Grants its holder the ability to retire the pooled HTTP/2 connection a response
/// arrived on so no new request reuses it while in-flight requests finish (`T6`, `C13`).
///
/// Retirement is idempotent and allocates nothing per request.
#[derive(Clone)]
pub(crate) struct RetireHandle {
    pool: Weak<PoolInner>,
    origin: Arc<str>,
    id: ConnectionId,
}

impl RetireHandle {
    fn new(pool: Weak<PoolInner>, origin: Arc<str>, id: ConnectionId) -> Self {
        Self { pool, origin, id }
    }

    #[cfg(test)]
    pub(crate) fn noop() -> Self {
        Self {
            pool: Weak::new(),
            origin: Arc::from(""),
            id: ConnectionId(0),
        }
    }

    pub(crate) fn retire(&self) {
        if let Some(pool) = self.pool.upgrade() {
            pool.retire(&self.origin, self.id);
        }
    }
}

pub(super) struct PermitState {
    pub(super) active_requests: usize,
    idle_since: Option<Instant>,
    pub(super) retired: bool,
}

pub(super) struct ConnShared {
    max_concurrent_requests: usize,
    pub(super) permits: Mutex<PermitState>,
    pub(super) peer_max_streams: AtomicUsize,
    closed: AtomicBool,
}

impl ConnShared {
    fn effective_limit(&self) -> usize {
        self.max_concurrent_requests
            .min(self.peer_max_streams.load(Ordering::Acquire))
            .max(1)
    }

    fn update_peer_max_streams(&self, new_max: usize) {
        if self.peer_max_streams.load(Ordering::Acquire) != new_max {
            self.peer_max_streams.store(new_max, Ordering::Release);
        }
    }

    fn mark_retired(&self) {
        self.permits.lock().unwrap().retired = true;
    }

    /// Compute the next idle-expiry (`C13c`) wakeup deadline, returning `None` if the connection
    /// has reached `IDLE_TIMEOUT`.
    ///
    /// Atomically marks the connection `retired` under `permits` on expiry so no concurrent
    /// checkout can acquire a permit on an expiring connection.
    fn next_idle_deadline(&self, now: Instant) -> Option<Instant> {
        let mut state = self.permits.lock().unwrap();
        if state.active_requests == 0
            && let Some(since) = state.idle_since
        {
            let deadline = since + IDLE_TIMEOUT;
            if deadline <= now {
                state.retired = true;
                return None;
            }
            return Some(deadline);
        }
        Some(now + IDLE_TIMEOUT)
    }
}

pub(super) struct RequestPermit(pub(super) Arc<ConnShared>);

impl Drop for RequestPermit {
    fn drop(&mut self) {
        let mut state = self.0.permits.lock().unwrap();
        state.active_requests = state.active_requests.saturating_sub(1);
        if state.active_requests == 0 {
            state.idle_since = Some(Instant::now());
        }
    }
}

#[derive(Clone)]
pub(super) enum DialOutcome {
    Pending,
    Ready(H2SendRequest),
    Failed(Arc<String>),
    Aborted,
}

enum H2DialError {
    Connect(String),
    Aborted,
}

pub(super) struct PooledConnection {
    id: ConnectionId,
    pub(super) shared: Arc<ConnShared>,
    dial: watch::Receiver<DialOutcome>,
}

impl PooledConnection {
    pub(super) fn new_connecting(
        id: ConnectionId,
        max_concurrent_requests: usize,
        dial: watch::Receiver<DialOutcome>,
    ) -> (Self, RequestPermit) {
        let shared = Arc::new(ConnShared {
            max_concurrent_requests,
            permits: Mutex::new(PermitState {
                active_requests: 1,
                idle_since: None,
                retired: false,
            }),
            peer_max_streams: AtomicUsize::new(usize::MAX),
            closed: AtomicBool::new(false),
        });
        let permit = RequestPermit(shared.clone());
        (Self { id, shared, dial }, permit)
    }

    pub(super) fn is_live(&self) -> bool {
        if self.shared.closed.load(Ordering::Acquire) {
            return false;
        }
        match &*self.dial.borrow() {
            DialOutcome::Pending => self.dial.has_changed().is_ok(),
            DialOutcome::Ready(_) => true,
            DialOutcome::Failed(_) | DialOutcome::Aborted => false,
        }
    }

    pub(super) fn try_acquire_permit(&self) -> Option<RequestPermit> {
        if matches!(&*self.dial.borrow(), DialOutcome::Ready(sender) if sender.is_awaiting_pong()) {
            // Skip connections whose keep-alive PING is awaiting PONG so new requests (including
            // non-idempotent appends) are not routed onto a connection whose probe deadline is
            // already counting down. Healthy connections clear the flag once PONG arrives.
            return None;
        }
        let mut state = self.shared.permits.lock().unwrap();
        if state.retired || state.active_requests >= self.shared.effective_limit() {
            return None;
        }
        if state.active_requests == 0
            && state
                .idle_since
                .is_some_and(|since| since + IDLE_TIMEOUT <= Instant::now())
        {
            // C13c: enforce the 90 s idle deadline even if checkout races ahead of
            // `drive_connection`'s timer task.
            state.retired = true;
            return None;
        }
        state.active_requests += 1;
        state.idle_since = None;
        drop(state);
        Some(RequestPermit(self.shared.clone()))
    }
}

pub(super) struct Checkout {
    pub(super) id: ConnectionId,
    pub(super) rx: watch::Receiver<DialOutcome>,
    pub(super) permit: RequestPermit,
    reused: bool,
}

struct SentStream {
    resp_fut: H2ResponseFuture,
    /// Present only when the request has an open send half (`!end_of_stream`); requests whose
    /// `HEADERS` already set `END_STREAM` drop the plain `h2::SendStream` immediately so
    /// `ResetOnDrop` cannot send a premature `RST_STREAM(CANCEL)` while `recv` is still open.
    send_stream: Option<ResetOnDrop>,
    permit: RequestPermit,
    retire_handle: RetireHandle,
    deadline: Option<Instant>,
}

trait AsyncIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncIo for T {}

type DynIo = Box<dyn AsyncIo>;
type BoxConnectFut = Pin<Box<dyn Future<Output = Result<DynIo, BoxError>> + Send>>;
type BoxConnect = Arc<dyn Fn(Uri) -> BoxConnectFut + Send + Sync>;

fn box_connector<F, Fut, Io, E>(connector: F) -> BoxConnect
where
    F: Fn(Uri) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Io, E>> + Send + 'static,
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    E: Into<BoxError>,
{
    Arc::new(move |uri: Uri| {
        let fut = connector(uri);
        Box::pin(async move {
            let io = fut.await.map_err(Into::into)?;
            Ok(Box::new(io) as DynIo)
        })
    })
}

fn try_checkout_existing(connections: &[PooledConnection]) -> Option<Checkout> {
    for pooled in connections {
        if !pooled.is_live() {
            continue;
        }
        if let Some(permit) = pooled.try_acquire_permit() {
            let reused = matches!(&*pooled.dial.borrow(), DialOutcome::Ready(_));
            return Some(Checkout {
                id: pooled.id,
                rx: pooled.dial.clone(),
                permit,
                reused,
            });
        }
    }
    None
}

pub(super) struct PoolInner {
    connection_timeout: Duration,
    http2: Http2Config,
    compression: Compression,
    pub(super) hosts: StdRwLock<HashMap<Arc<str>, Vec<PooledConnection>>>,
    connector: BoxConnect,
    pub(super) shutdown: CancellationToken,
}

impl PoolInner {
    pub(super) fn retire(&self, origin: &str, id: ConnectionId) {
        if self.remove(origin, id) {
            tracing::debug!(
                origin = %origin,
                connection = id.0,
                "retired pooled connection"
            );
        }
    }

    fn remove(&self, origin: &str, id: ConnectionId) -> bool {
        let removed = {
            let mut hosts = self.hosts.write().unwrap();
            let mut removed = None;
            let mut should_remove_origin = false;
            if let Some(conns) = hosts.get_mut(origin) {
                if let Some(pos) = conns.iter().position(|conn| conn.id == id) {
                    let conn = conns.remove(pos);
                    // Mark retired before releasing `hosts` (`PoolInner.hosts ->
                    // ConnShared.permits`) so a concurrent `retire()` cannot observe `id`
                    // already gone while `retired` is still false (`T6`).
                    conn.shared.mark_retired();
                    removed = Some(conn);
                }
                should_remove_origin = conns.is_empty();
            }
            if should_remove_origin {
                hosts.remove(origin);
            }
            removed
        };
        let did_remove = removed.is_some();
        drop(removed);
        did_remove
    }

    pub(super) fn checkout(self: &Arc<Self>, uri: &Uri) -> Result<(Arc<str>, Checkout), HttpError> {
        with_origin_key(uri, |origin| {
            {
                let hosts = self.hosts.read().unwrap();
                if self.shutdown.is_cancelled() {
                    return Err(HttpError::Closed);
                }
                if let Some((origin_key, conns)) = hosts.get_key_value(origin)
                    && let Some(checkout) = try_checkout_existing(conns)
                {
                    return Ok((Arc::clone(origin_key), checkout));
                }
            }

            let (origin_key, evicted, id, tx, rx, shared, permit) = {
                let mut hosts = self.hosts.write().unwrap();
                if self.shutdown.is_cancelled() {
                    return Err(HttpError::Closed);
                }
                // Evict closed/failed connections before checking capacity or dialing, dropping
                // them strictly outside `hosts` so `H2SendRequest::drop` never runs under the lock.
                let mut evicted = Vec::new();
                if let Some(conns) = hosts.get_mut(origin) {
                    evicted.extend(conns.extract_if(.., |conn| !conn.is_live()));
                    if let Some(checkout) = try_checkout_existing(conns) {
                        let origin_key = Arc::clone(hosts.get_key_value(origin).unwrap().0);
                        drop(hosts);
                        drop(evicted);
                        return Ok((origin_key, checkout));
                    }
                }

                let origin_key: Arc<str> = match hosts.get_key_value(origin) {
                    Some((k, _)) => Arc::clone(k),
                    None => Arc::from(origin),
                };
                let id = ConnectionId::next();
                let (tx, rx) = watch::channel(DialOutcome::Pending);
                let (pooled, permit) = PooledConnection::new_connecting(
                    id,
                    effective_max_concurrent_requests(self.http2),
                    rx.clone(),
                );
                let shared = pooled.shared.clone();
                hosts
                    .entry(Arc::clone(&origin_key))
                    .or_default()
                    .push(pooled);
                (origin_key, evicted, id, tx, rx, shared, permit)
            };
            drop(evicted);

            let origin_uri = origin_key.parse::<Uri>().unwrap_or_else(|_| uri.clone());
            self.spawn_connection(Arc::clone(&origin_key), origin_uri, id, tx, shared);

            Ok((
                origin_key,
                Checkout {
                    id,
                    rx,
                    permit,
                    reused: false,
                },
            ))
        })
    }

    fn spawn_connection(
        self: &Arc<Self>,
        origin: Arc<str>,
        origin_uri: Uri,
        id: ConnectionId,
        tx: watch::Sender<DialOutcome>,
        shared: Arc<ConnShared>,
    ) {
        let weak_pool = Arc::downgrade(self);
        let connector = Arc::clone(&self.connector);
        let connection_timeout = self.connection_timeout;
        let http2 = self.http2;
        let shutdown = self.shutdown.clone();

        tokio::spawn(async move {
            struct RemoveOnDrop {
                pool: Weak<PoolInner>,
                origin: Arc<str>,
                id: ConnectionId,
                shared: Arc<ConnShared>,
            }
            impl Drop for RemoveOnDrop {
                fn drop(&mut self) {
                    self.shared.closed.store(true, Ordering::Release);
                    if let Some(pool) = self.pool.upgrade() {
                        pool.remove(&self.origin, self.id);
                    }
                }
            }
            let _remove_guard = RemoveOnDrop {
                pool: weak_pool,
                origin: Arc::clone(&origin),
                id,
                shared: shared.clone(),
            };

            let (sender, conn) = match dial_http2(
                connector,
                origin_uri,
                connection_timeout,
                http2,
                shutdown.clone(),
            )
            .await
            {
                Ok(pair) => pair,
                Err(H2DialError::Aborted) => {
                    let _ = tx.send(DialOutcome::Aborted);
                    return;
                }
                Err(H2DialError::Connect(msg)) => {
                    tracing::debug!(
                        origin = %origin,
                        connection = id.0,
                        err = %msg,
                        "HTTP/2 dial failed"
                    );
                    let _ = tx.send(DialOutcome::Failed(Arc::new(msg)));
                    return;
                }
            };

            if shutdown.is_cancelled() {
                let _ = tx.send(DialOutcome::Aborted);
                return;
            }
            shared.update_peer_max_streams(conn.max_concurrent_send_streams());
            let _ = tx.send(DialOutcome::Ready(sender));
            // Drop the watch sender immediately so the pooled `watch::Receiver` owns the stored
            // `SendRequest` and releases it once evicted or reaped.
            drop(tx);

            drive_connection(conn, &origin, id, &shared, &shutdown).await;
        });
    }
}

/// Drive an established HTTP/2 connection (including `C13b` keep-alive probing inside
/// `s2_h2::conn::Connection`) and its `C13c` per-connection 90 s idle timeout until all handles
/// close, idle/PING expiry fires, a transport error occurs, or client shutdown fires (`C12`).
async fn drive_connection<T>(
    mut conn: H2Connection<T>,
    origin: &str,
    id: ConnectionId,
    shared: &ConnShared,
    shutdown: &CancellationToken,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let Some(deadline) = shared.next_idle_deadline(Instant::now()) else {
        return;
    };
    let mut idle_sleep = pin!(tokio::time::sleep_until(deadline));

    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            res = std::future::poll_fn(|cx| {
                let poll = Pin::new(&mut conn).poll(cx);
                shared.update_peer_max_streams(conn.max_concurrent_send_streams());
                poll
            }) => {
                if let Err(err) = res {
                    tracing::debug!(
                        origin = %origin,
                        connection = id.0,
                        %err,
                        "HTTP/2 connection closed"
                    );
                }
                break;
            }
            // C13c: wake at the next idle check deadline without per-request wakeup overhead.
            _ = &mut idle_sleep => {
                match shared.next_idle_deadline(Instant::now()) {
                    Some(next) => idle_sleep.as_mut().reset(next),
                    None => {
                        tracing::debug!(
                            origin = %origin,
                            connection = id.0,
                            "reaped idle HTTP/2 connection"
                        );
                        break;
                    }
                }
            }
        }
    }
}

pub(super) fn effective_receive_windows(http2_config: Http2Config) -> (u32, u32) {
    let stream_window = http2_config
        .stream_receive_window
        .unwrap_or(DEFAULT_STREAM_RECEIVE_WINDOW);
    let max_concurrent = http2_config
        .max_concurrent_requests
        .unwrap_or(DEFAULT_MAX_CONCURRENT_REQUESTS_PER_CONNECTION);
    let conn_window = http2_config.connection_receive_window.unwrap_or_else(|| {
        let min_for_streams = (max_concurrent as u64)
            .saturating_mul(u64::from(stream_window))
            .min(u64::from(Http2Config::MAX_RECEIVE_WINDOW)) as u32;
        DEFAULT_CONNECTION_RECEIVE_WINDOW.max(min_for_streams)
    });
    (stream_window, conn_window)
}

pub(super) fn effective_max_concurrent_requests(http2_config: Http2Config) -> usize {
    let configured = http2_config
        .max_concurrent_requests
        .unwrap_or(DEFAULT_MAX_CONCURRENT_REQUESTS_PER_CONNECTION);
    if http2_config.max_concurrent_requests.is_none()
        && http2_config.connection_receive_window.is_none()
    {
        let (stream_window, conn_window) = effective_receive_windows(http2_config);
        let window_fit = (conn_window / stream_window).max(1) as usize;
        configured.min(window_fit)
    } else {
        configured
    }
}

async fn dial_http2(
    connector: BoxConnect,
    origin_uri: Uri,
    connection_timeout: Duration,
    http2_config: Http2Config,
    shutdown: CancellationToken,
) -> Result<(H2SendRequest, H2Connection<DynIo>), H2DialError> {
    let dial = async {
        let io = connector(origin_uri)
            .await
            .map_err(|e| H2DialError::Connect(format_error_chain(e.as_ref())))?;
        let (stream_window, conn_window) = effective_receive_windows(http2_config);
        let conn_config = ConnectionConfig::new()
            .with_initial_window_size(stream_window)
            .with_initial_connection_window_size(conn_window)
            .with_keep_alive(KeepAlive::new(KEEP_ALIVE_INTERVAL, KEEP_ALIVE_TIMEOUT));
        s2_h2::conn::handshake(io, &conn_config)
            .await
            .map_err(|e| H2DialError::Connect(e.to_string()))
    };

    tokio::select! {
        biased;
        _ = shutdown.cancelled() => Err(H2DialError::Aborted),
        res = timeout(connection_timeout, dial) => match res {
            Ok(res) => res,
            Err(_) => Err(H2DialError::Connect("connection timed out".to_owned())),
        },
    }
}

pub(super) async fn wait_for_dial(
    rx: &mut watch::Receiver<DialOutcome>,
    shutdown: &CancellationToken,
) -> Result<H2SendRequest, HttpError> {
    loop {
        match &*rx.borrow_and_update() {
            DialOutcome::Pending => {}
            DialOutcome::Ready(sender) => return Ok(sender.clone()),
            DialOutcome::Failed(msg) => return Err(HttpError::Connect((**msg).clone())),
            DialOutcome::Aborted => return Err(HttpError::Closed),
        }
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Err(HttpError::Closed),
            changed = rx.changed() => {
                if changed.is_err() {
                    return match &*rx.borrow_and_update() {
                        DialOutcome::Ready(sender) => Ok(sender.clone()),
                        DialOutcome::Failed(msg) => Err(HttpError::Connect((**msg).clone())),
                        DialOutcome::Aborted => Err(HttpError::Closed),
                        DialOutcome::Pending => Err(HttpError::Connect("dial task ended".to_owned())),
                    };
                }
            }
        }
    }
}

pub(crate) struct Pool {
    pub(super) inner: Arc<PoolInner>,
}

impl Drop for Pool {
    fn drop(&mut self) {
        // Cancel any in-flight dials or live connection tasks if the last client/handle is
        // dropped without calling `S2::close()`.
        self.inner.shutdown.cancel();
    }
}

impl Pool {
    pub(crate) fn from_config(
        config: &S2Config,
        shutdown: CancellationToken,
    ) -> Result<Self, ValidationError> {
        let connection_timeout = config.connection_timeout;
        // `Pool` bounds the full DNS + TCP + TLS + HTTP/2 handshake with
        // `config.connection_timeout`; `dial_config` only uses `connection_timeout` to pace Happy
        // Eyeballs stagger delays so secondary addresses are still tried under short timeouts.
        if config.endpoints.scheme == http::uri::Scheme::HTTP {
            Ok(Self::new(
                move |uri| dial_http(uri, connection_timeout),
                connection_timeout,
                config.http2,
                config.compression,
                shutdown,
            ))
        } else {
            let tls = tls_connector(&config.tls).map_err(|e| {
                ValidationError::new(format!("failed to initialize TLS connector: {e}"))
            })?;
            Ok(Self::new(
                move |uri| dial_https(tls.clone(), uri, connection_timeout),
                connection_timeout,
                config.http2,
                config.compression,
                shutdown,
            ))
        }
    }

    pub(crate) fn new<F, Fut, Io, E>(
        connector: F,
        connection_timeout: Duration,
        http2: Http2Config,
        compression: Compression,
        shutdown: CancellationToken,
    ) -> Self
    where
        F: Fn(Uri) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Io, E>> + Send + 'static,
        Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        E: Into<BoxError>,
    {
        Self {
            inner: Arc::new(PoolInner {
                connection_timeout,
                http2,
                compression,
                hosts: StdRwLock::new(HashMap::new()),
                connector: box_connector(connector),
                shutdown,
            }),
        }
    }

    /// Acquire a ready HTTP/2 connection for `http_request`'s origin and send the initial request
    /// `HEADERS`.
    ///
    /// Phase 1 (`T7a`): connection establishment (DNS/TCP/TLS/H2 handshake) is bounded by
    /// `connection_timeout`, completely independent of `request_timeout`.
    /// Phase 2 (`T7b`): once the connection is dialed, a single `deadline` bounds sending request
    /// headers, receiving response headers, and unary body collection.
    /// Once the peer's `SETTINGS_MAX_CONCURRENT_STREAMS` is observed to be lower than our local
    /// cap (`C13a`, assuming at least 1 stream), excess callers spill over to a new connection,
    /// and stale or retired connections are transparently skipped and redialed.
    async fn checkout_and_send(
        &self,
        http_request: http::Request<()>,
        end_of_stream: bool,
        request_timeout: Option<Duration>,
    ) -> Result<SentStream, HttpError> {
        let uri = http_request.uri().clone();
        'checkout: loop {
            if self.inner.shutdown.is_cancelled() {
                return Err(HttpError::Closed);
            }
            let (
                origin,
                Checkout {
                    id,
                    mut rx,
                    permit,
                    reused,
                },
            ) = self.inner.checkout(&uri)?;
            let mut sender = match wait_for_dial(&mut rx, &self.inner.shutdown).await {
                Ok(sender) => sender,
                Err(err) => {
                    self.inner.remove(&origin, id);
                    return Err(err);
                }
            };
            drop(rx);

            let deadline = request_timeout.and_then(|d| Instant::now().checked_add(d));

            // Probe the fresh `SendRequest` clone before consuming `http_request` so stale pooled
            // connections are evicted and redialed transparently (`C13`). A freshly cloned
            // `h2::client::SendRequest` has no pending stream slot, so `poll_ready` completes
            // immediately without waiting on peer stream limits; any pending-open stall is bounded
            // by `deadline` when awaiting the response (`T7b`).
            if let Err(err) = sender.ready().await {
                self.inner.remove(&origin, id);
                drop(permit);
                if reused {
                    tracing::debug!(
                        origin = %origin,
                        connection = id.0,
                        %err,
                        "evicted stale pooled HTTP/2 connection; redialing"
                    );
                    continue 'checkout;
                }
                return Err(HttpError::Unsent(err));
            }

            // Refresh peer stream cap directly from `sender` (outside `hosts` and `permits`)
            // before checking `effective_limit()` so a lowered `SETTINGS_MAX_CONCURRENT_STREAMS`
            // processed in the same driver poll as a `PONG` cannot race past checkout; release
            // `permits` before `send_request` so we never hold `ConnShared.permits` across h2's
            // lock.
            permit
                .0
                .update_peer_max_streams(sender.max_concurrent_send_streams());
            let should_retry_checkout = (reused && sender.is_awaiting_pong()) || {
                let state = permit.0.permits.lock().unwrap();
                state.retired || state.active_requests > permit.0.effective_limit()
            };
            if should_retry_checkout {
                drop(permit);
                continue 'checkout;
            }
            let (resp_fut, send_stream) = match sender.send_request(http_request, end_of_stream) {
                Ok(pair) => pair,
                Err(err) => {
                    if err.is_dead_connection() {
                        self.inner.remove(&origin, id);
                    }
                    return Err(HttpError::Unsent(err));
                }
            };
            let retire_handle = RetireHandle::new(Arc::downgrade(&self.inner), origin, id);
            return Ok(SentStream {
                resp_fut,
                send_stream: (!end_of_stream).then(|| ResetOnDrop::new(send_stream)),
                permit,
                retire_handle,
                deadline,
            });
        }
    }

    async fn run_guarded<T, Fut>(&self, fut: Fut) -> Result<T, HttpError>
    where
        Fut: Future<Output = Result<T, HttpError>>,
    {
        if self.inner.shutdown.is_cancelled() {
            return Err(HttpError::Closed);
        }
        let shutdown = self.inner.shutdown.clone();
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => Err(HttpError::Closed),
            res = fut => {
                if self.inner.shutdown.is_cancelled() {
                    Err(HttpError::Closed)
                } else {
                    res
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn execute_unary(&self, request: Request) -> Result<UnaryResponse, HttpError> {
        self.execute_unary_with_timer(request, false, None).await
    }

    pub(crate) async fn execute_unary_with_timer(
        &self,
        request: Request,
        require_body_before_response: bool,
        on_send: Option<&mut AppendTimer>,
    ) -> Result<UnaryResponse, HttpError> {
        let remaining = request.body;
        let end_of_stream = remaining.is_empty();
        debug_assert!(
            !end_of_stream || (!require_body_before_response && on_send.is_none()),
            "unary append always carries a non-empty request body"
        );
        let content_length = (!end_of_stream).then_some(remaining.len());
        let http_request = build_http_request(
            request.method,
            &request.uri,
            request.headers,
            content_length,
        )?;
        let compression = self.inner.compression;
        self.run_guarded(async {
            let sent_stream = self
                .checkout_and_send(http_request, end_of_stream, request.timeout)
                .await?;
            execute_unary_on_stream(
                sent_stream,
                remaining,
                compression,
                require_body_before_response,
                on_send,
            )
            .await
        })
        .await
    }

    pub(crate) async fn init_streaming(
        &self,
        request: Request,
        bidi: bool,
    ) -> Result<StreamingResponse, HttpError> {
        debug_assert!(
            request.body.is_empty(),
            "streaming requests do not carry a unary body"
        );
        let http_request = build_http_request(request.method, &request.uri, request.headers, None)?;
        let compression = self.inner.compression;
        self.run_guarded(async {
            let sent_stream = self
                .checkout_and_send(http_request, !bidi, request.timeout)
                .await?;
            init_streaming_on_stream(sent_stream, compression).await
        })
        .await
    }

    pub(crate) fn close(&self) {
        // C12: publish shutdown before evicting pooled handles so any concurrent in-flight
        // request classifies teardown as `HttpError::Closed` (`AbortedError`), never a retryable
        // `ConnectionLostError`.
        self.inner.shutdown.cancel();
        let removed = {
            let mut hosts = self.inner.hosts.write().unwrap();
            let removed = std::mem::take(&mut *hosts);
            for conns in removed.values() {
                for conn in conns {
                    conn.shared.mark_retired();
                }
            }
            removed
        };
        drop(removed);
    }
}

async fn await_h2_response<F, T>(
    deadline: Option<Instant>,
    retire_handle: &RetireHandle,
    fut: F,
) -> Result<T, HttpError>
where
    F: Future<Output = Result<T, H2Error>>,
{
    with_deadline(deadline, fut)
        .await
        .map_err(|_| {
            retire_handle.retire();
            HttpError::Timeout
        })?
        .map_err(|err| {
            if err.is_dead_connection() {
                retire_handle.retire();
            }
            HttpError::Transport(err)
        })
}

async fn execute_unary_on_stream(
    sent_stream: SentStream,
    remaining: Bytes,
    compression: Compression,
    require_body_before_response: bool,
    mut on_send: Option<&mut AppendTimer>,
) -> Result<UnaryResponse, HttpError> {
    // Declare `_permit` before `resp_fut` and `send_stream` so stream teardown/reset finishes
    // before the pool slot is released on early return or cancellation (`T10`, `C13a`).
    let SentStream {
        permit: _permit,
        resp_fut,
        mut send_stream,
        retire_handle,
        deadline,
    } = sent_stream;

    let mut upload = UploadBody::new(remaining).with_timing(on_send.is_some());
    let response_res = match send_stream.as_mut() {
        Some(send) => {
            await_h2_response(
                deadline,
                &retire_handle,
                upload.drive_concurrently(send.stream_mut(), resp_fut),
            )
            .await
        }
        None => await_h2_response(deadline, &retire_handle, resp_fut).await,
    };
    if let Some(at) = upload.first_sent_at()
        && let Some(timer) = on_send.take()
    {
        timer.record_send_at(at);
    }
    let response = response_res?;

    let body_sent_before_response = upload.body_sent();
    let (parts, recv) = response.into_parts();
    let bytes = if parts.status.is_success() {
        if require_body_before_response && !body_sent_before_response {
            // A1 / T10: unary append received 2xx headers before any request body `DATA` was
            // handed to h2. Stop uploading immediately and reset the unfinished request stream so
            // collecting the response body cannot retroactively upload `DATA` or validate the ack.
            drop(send_stream);
            Bytes::new()
        } else {
            validate_content_encoding(&parts.headers, compression)?;
            let collect_res = match send_stream.as_mut() {
                Some(send) => with_deadline(
                    deadline,
                    upload.drive_concurrently(
                        send.stream_mut(),
                        collect_h2_recv_body(recv, MAX_RESPONSE_BYTES, None),
                    ),
                )
                .await
                .unwrap_or(Err(CollectBodyError::Timeout)),
                None => collect_h2_recv_body(recv, MAX_RESPONSE_BYTES, deadline).await,
            };
            if let Some(at) = upload.first_sent_at()
                && let Some(timer) = on_send.take()
            {
                timer.record_send_at(at);
            }
            let bytes = collect_res.map_err(|err| match err {
                CollectBodyError::Timeout => {
                    retire_handle.retire();
                    HttpError::Timeout
                }
                CollectBodyError::TooLarge => HttpError::ResponseTooLarge(MAX_RESPONSE_BYTES),
                CollectBodyError::Transport(h2_err) => {
                    if h2_err.is_dead_connection() {
                        retire_handle.retire();
                    }
                    HttpError::Transport(h2_err)
                }
                CollectBodyError::Protocol(msg) => HttpError::Protocol(msg),
            })?;
            if upload.is_complete()
                && let Some(send) = send_stream.as_mut()
            {
                // Both request upload (`END_STREAM`) and response body completed cleanly; disarm
                // `ResetOnDrop` so drop does not record a spurious reset stream in `h2`. If the
                // peer sent an early 2xx response while request bytes remain unsent, keep
                // `ResetOnDrop` armed so drop sends `RST_STREAM(CANCEL)` and clears queued `DATA`
                // (`T10`).
                send.disarm();
            }
            drop(send_stream);
            decompress_body(&parts.headers, bytes, MAX_RESPONSE_BYTES, compression)?
        }
    } else {
        // Non-2xx headers already received (`E2`): stop uploading without sending a short
        // `END_STREAM` (which would violate `Content-Length` under RFC 9113 §8.1.1 and cause the
        // peer to `RST_STREAM(PROTOCOL_ERROR)` before we finish reading the error body). Dropping
        // `ResetOnDrop` after collection sends `RST_STREAM(CANCEL)` to both tear down any
        // unfinished send half and clear any buffered outbound `DATA` (`T10`).
        let bytes = collect_and_decompress_error_body(
            parts.status,
            &parts.headers,
            recv,
            deadline,
            &retire_handle,
            compression,
        )
        .await;
        drop(send_stream);
        bytes
    };

    Ok(UnaryResponse {
        status: parts.status,
        headers: parts.headers,
        bytes,
        retire_handle: Some(retire_handle),
        body_sent: body_sent_before_response,
    })
}

async fn init_streaming_on_stream(
    sent_stream: SentStream,
    compression: Compression,
) -> Result<StreamingResponse, HttpError> {
    // Declare `permit` before `resp_fut` and `send_stream` so stream teardown/reset finishes
    // before the pool slot is released on early return or cancellation (`T10`, `C13a`).
    let SentStream {
        permit,
        resp_fut,
        send_stream,
        retire_handle,
        deadline,
    } = sent_stream;

    let response = await_h2_response(deadline, &retire_handle, resp_fut).await?;

    let (parts, recv) = response.into_parts();
    Ok(StreamingResponse::new(
        parts,
        recv,
        send_stream,
        permit,
        retire_handle,
        deadline,
        compression,
    ))
}

pub(super) fn dial_config(connection_timeout: Duration) -> DialConfig {
    DialConfig::new().with_pacing_budget(connection_timeout)
}

pub(super) async fn dial_http(
    uri: Uri,
    connection_timeout: Duration,
) -> Result<TcpStream, DialError> {
    s2_h2::dial::http_uri(&uri, &dial_config(connection_timeout)).await
}

pub(super) fn tls_connector(tls: &TlsConfig) -> io::Result<TlsConnector> {
    let config = to_h2_tls_config(tls)?;
    config.build_connector().map_err(|err| match err {
        TlsError::NativeRootCerts(io_err) => io_err,
        other => io::Error::other(format_error_chain(&other)),
    })
}

async fn dial_https(
    tls: TlsConnector,
    uri: Uri,
    connection_timeout: Duration,
) -> Result<TlsStream<TcpStream>, DialError> {
    s2_h2::dial::https_uri(&uri, &tls, &dial_config(connection_timeout)).await
}

#[cfg(feature = "rustls-aws-lc-rs")]
fn sdk_feature_default_crypto_provider() -> Option<Arc<rustls::crypto::CryptoProvider>> {
    Some(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

#[cfg(not(feature = "rustls-aws-lc-rs"))]
fn sdk_feature_default_crypto_provider() -> Option<Arc<rustls::crypto::CryptoProvider>> {
    None
}

pub(super) fn resolve_sdk_crypto_provider_with(
    explicit: Option<Arc<rustls::crypto::CryptoProvider>>,
    process_default: Option<Arc<rustls::crypto::CryptoProvider>>,
    feature_default: Option<Arc<rustls::crypto::CryptoProvider>>,
) -> io::Result<Arc<rustls::crypto::CryptoProvider>> {
    explicit
        .or(process_default)
        .or(feature_default)
        .ok_or_else(|| {
            io::Error::other(
                "no rustls crypto provider configured; configure \
                 TlsConfig::with_crypto_provider(...) or install a process-global provider with \
                 s2_sdk::types::CryptoProvider::install_default",
            )
        })
}

/// Translate `s2-sdk`'s `TlsConfig` into `s2_h2::tls::TlsConfig`, resolving both the default
/// `CryptoProvider` and `RootCerts::Default` strictly against `s2-sdk`'s own enabled Cargo
/// features so workspace feature unification on `s2-h2` cannot silently bypass `s2-sdk` feature
/// selection.
fn to_h2_tls_config(tls: &TlsConfig) -> io::Result<H2TlsConfig> {
    let provider = resolve_sdk_crypto_provider_with(
        tls.crypto_provider.clone(),
        rustls::crypto::CryptoProvider::get_default().cloned(),
        sdk_feature_default_crypto_provider(),
    )?;

    let mut config = H2TlsConfig::new()
        .with_crypto_provider(provider)
        .with_insecure_skip_cert_verification(tls.insecure_skip_cert_verification);

    if !tls.insecure_skip_cert_verification {
        let root_certs = match &tls.root_certs {
            RootCerts::Default => {
                #[cfg(all(feature = "rustls-native-roots", feature = "rustls-webpki-roots"))]
                {
                    H2RootCerts::Default
                }
                #[cfg(all(feature = "rustls-native-roots", not(feature = "rustls-webpki-roots")))]
                {
                    H2RootCerts::Native
                }
                #[cfg(all(not(feature = "rustls-native-roots"), feature = "rustls-webpki-roots"))]
                {
                    H2RootCerts::Webpki
                }
                #[cfg(all(
                    not(feature = "rustls-native-roots"),
                    not(feature = "rustls-webpki-roots")
                ))]
                {
                    return Err(io::Error::other(TlsError::NoRootCerts));
                }
            }
            #[cfg(feature = "rustls-native-roots")]
            RootCerts::Native => H2RootCerts::Native,
            #[cfg(feature = "rustls-webpki-roots")]
            RootCerts::Webpki => H2RootCerts::Webpki,
            RootCerts::Custom(store) => H2RootCerts::Custom(Arc::clone(store)),
        };
        config = config.with_root_certs(root_certs);
    }

    Ok(config)
}
