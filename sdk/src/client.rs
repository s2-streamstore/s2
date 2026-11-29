use std::{
    collections::HashMap,
    future::Future,
    io::{Read as _, Write as _},
    pin::{Pin, pin},
    sync::{
        Arc, Mutex, OnceLock, RwLock as StdRwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use flate2::{Compression as FlateCompression, bufread::MultiGzDecoder, write::GzEncoder};
use futures_core::Stream;
use futures_util::StreamExt;
use http::{
    HeaderMap, Method, StatusCode, Uri, Version,
    header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue},
};
use hyper::rt::{Read as HyperRead, Write as HyperWrite};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{client::legacy::connect::HttpConnector, rt::TokioIo};
use serde::{Serialize, de::DeserializeOwned};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Notify, watch},
    time::{Instant, timeout, timeout_at},
};
use tokio_util::task::AbortOnDropHandle;
use tower_service::Service;

use crate::{
    cancel::CancellationToken,
    types::{Compression, Http2Config},
};

const APPLICATION_JSON: HeaderValue = HeaderValue::from_static("application/json");
pub(crate) const DEFAULT_MAX_CONCURRENT_REQUESTS_PER_CONNECTION: usize = 50;
// 50 concurrent streams × 4 MiB = 200 MiB < 256 MiB, so paused read sessions on a shared
// connection cannot exhaust the connection-level flow-control window and stall sibling appends
// or unary calls.
pub(crate) const DEFAULT_STREAM_RECEIVE_WINDOW: u32 = 4 * 1024 * 1024;
const DEFAULT_CONNECTION_RECEIVE_WINDOW: u32 = 256 * 1024 * 1024;
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const H2_SEND_CHUNK_BYTES: usize = 16 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_ERROR_RESPONSE_BYTES: usize = 1024 * 1024;

pub(crate) type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub(crate) fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut out = err.to_string();
    let mut source = err.source();
    while let Some(cur) = source {
        let part = cur.to_string();
        if !part.is_empty() && !out.contains(&part) {
            out.push_str(": ");
            out.push_str(&part);
        }
        source = cur.source();
    }
    out
}

/// Connector bound for establishing raw HTTP/2 transports (TCP, TLS, or simulated streams).
pub(crate) trait Connect:
    Service<Uri, Response = Self::Io, Error = Self::Err, Future = Self::Fut>
    + Clone
    + Send
    + Sync
    + 'static
{
    type Io: HyperRead + HyperWrite + Unpin + Send + 'static;
    type Err: Into<BoxError>;
    type Fut: Future<Output = Result<Self::Io, Self::Err>> + Send + 'static;
}

impl<C> Connect for C
where
    C: Service<Uri> + Clone + Send + Sync + 'static,
    C::Response: HyperRead + HyperWrite + Unpin + Send + 'static,
    C::Error: Into<BoxError>,
    C::Future: Send + 'static,
{
    type Io = C::Response;
    type Err = C::Error;
    type Fut = C::Future;
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum HttpError {
    #[error("connect error: {0}")]
    Connect(String),
    #[error("transport error: {0}")]
    Transport(#[from] h2::Error),
    #[error("request build error: {0}")]
    RequestBuild(String),
    #[error("response decode error: {0}")]
    ResponseDecode(#[source] serde_json::Error),
    #[error("timeout")]
    Timeout,
    #[error("client closed")]
    Closed,
    #[error("request compression error: {0}")]
    RequestCompression(String),
    #[error("response compression error: {0}")]
    ResponseCompression(String),
    #[error("response exceeded {0} byte limit")]
    ResponseTooLarge(usize),
}

enum BodyInner {
    Empty,
    Full {
        bytes: Bytes,
        sent: Option<Arc<AtomicBool>>,
    },
    Bidi,
}

pub(crate) struct Body(BodyInner);

impl Body {
    fn empty() -> Self {
        Self(BodyInner::Empty)
    }

    pub(crate) fn bidi() -> Self {
        Self(BodyInner::Bidi)
    }

    fn with_sent_flag(self, sent: Arc<AtomicBool>) -> Self {
        match self.0 {
            BodyInner::Full { bytes, .. } => {
                debug_assert!(
                    !bytes.is_empty(),
                    "sent flag should only be attached to non-empty unary bodies"
                );
                Self(BodyInner::Full {
                    bytes,
                    sent: Some(sent),
                })
            }
            other => {
                debug_assert!(
                    false,
                    "sent flag is only used for non-empty unary full bodies"
                );
                Self(other)
            }
        }
    }

    fn as_bytes(&self) -> Option<&[u8]> {
        match &self.0 {
            BodyInner::Empty => Some(&[]),
            BodyInner::Full { bytes, .. } => Some(bytes),
            BodyInner::Bidi => None,
        }
    }
}

impl Default for Body {
    fn default() -> Self {
        Self::empty()
    }
}

impl From<Vec<u8>> for Body {
    fn from(data: Vec<u8>) -> Self {
        Self(BodyInner::Full {
            bytes: Bytes::from(data),
            sent: None,
        })
    }
}

pub(crate) struct Request {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
    timeout: Option<Duration>,
}

impl Request {
    pub(crate) fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    pub(crate) fn has_non_empty_body(&self) -> bool {
        matches!(&self.body.0, BodyInner::Full { bytes, .. } if !bytes.is_empty())
    }

    pub(crate) fn with_sent_flag(self, sent: Arc<AtomicBool>) -> Self {
        Self {
            body: self.body.with_sent_flag(sent),
            ..self
        }
    }

    pub(crate) fn compress(self, compression: Compression) -> Result<Self, HttpError> {
        let (body, content_encoding) = compress_body(self.body, compression)?;
        let mut headers = self.headers;
        if let Some(encoding) = content_encoding {
            headers.insert(CONTENT_ENCODING, encoding);
        }
        Ok(Self {
            body,
            headers,
            ..self
        })
    }

    pub(crate) fn try_clone(&self) -> Option<Self> {
        let body = match &self.body.0 {
            BodyInner::Empty => Body::empty(),
            BodyInner::Full { bytes, .. } => Body(BodyInner::Full {
                bytes: bytes.clone(),
                sent: None,
            }),
            BodyInner::Bidi => return None,
        };

        Some(Self {
            method: self.method.clone(),
            uri: self.uri.clone(),
            headers: self.headers.clone(),
            body,
            timeout: self.timeout,
        })
    }
}

pub(crate) struct RequestBuilder {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Option<Body>,
    timeout: Option<Duration>,
    error: Option<HttpError>,
}

impl RequestBuilder {
    fn new(method: Method, uri: Uri) -> Self {
        Self {
            method,
            uri,
            headers: HeaderMap::new(),
            body: None,
            timeout: None,
            error: None,
        }
    }

    pub(crate) fn get(uri: Uri) -> Self {
        Self::new(Method::GET, uri)
    }

    pub(crate) fn post(uri: Uri) -> Self {
        Self::new(Method::POST, uri)
    }

    pub(crate) fn patch(uri: Uri) -> Self {
        Self::new(Method::PATCH, uri)
    }

    pub(crate) fn put(uri: Uri) -> Self {
        Self::new(Method::PUT, uri)
    }

    pub(crate) fn delete(uri: Uri) -> Self {
        Self::new(Method::DELETE, uri)
    }

    pub(crate) fn query<T: Serialize + ?Sized>(mut self, query: &T) -> Self {
        if self.error.is_some() {
            return self;
        }

        match serde_urlencoded::to_string(query) {
            Ok(query_string) => {
                if !query_string.is_empty() {
                    self.uri = match uri_with_query(&self.uri, &query_string) {
                        Ok(uri) => uri,
                        Err(e) => {
                            self.error = Some(HttpError::RequestBuild(e.to_string()));
                            return self;
                        }
                    };
                }
            }
            Err(e) => self.error = Some(HttpError::RequestBuild(e.to_string())),
        }
        self
    }

    pub(crate) fn json<T: Serialize + ?Sized>(mut self, json: &T) -> Self {
        if self.error.is_some() {
            return self;
        }

        match serde_json::to_vec(json) {
            Ok(data) => {
                self.headers.insert(CONTENT_TYPE, APPLICATION_JSON);
                self.body = Some(Body::from(data));
            }
            Err(e) => self.error = Some(HttpError::RequestBuild(e.to_string())),
        }
        self
    }

    pub(crate) fn body<B: Into<Body>>(mut self, body: B) -> Self {
        self.body = Some(body.into());
        self
    }

    pub(crate) fn header<K, V>(mut self, key: K, value: V) -> Self
    where
        K: TryInto<HeaderName>,
        K::Error: Into<http::Error>,
        V: TryInto<HeaderValue>,
        V::Error: Into<http::Error>,
    {
        if self.error.is_some() {
            return self;
        }
        match (key.try_into(), value.try_into()) {
            (Ok(name), Ok(value)) => {
                self.headers.insert(name, value);
            }
            (Err(e), _) => self.error = Some(HttpError::RequestBuild(e.into().to_string())),
            (_, Err(e)) => self.error = Some(HttpError::RequestBuild(e.into().to_string())),
        }
        self
    }

    pub(crate) fn headers(mut self, headers: &HeaderMap) -> Self {
        if self.headers.is_empty() {
            self.headers = headers.clone();
        } else {
            // An owned HeaderMap replaces each key's existing values while preserving duplicates.
            self.headers.extend(headers.clone());
        }
        self
    }

    pub(crate) fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    pub(crate) fn build(self) -> Result<Request, HttpError> {
        if let Some(e) = self.error {
            return Err(e);
        }

        Ok(Request {
            method: self.method,
            uri: self.uri,
            headers: self.headers,
            body: self.body.unwrap_or_default(),
            timeout: self.timeout,
        })
    }
}

pub(crate) struct UnaryResponse {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Bytes,
    retire_handle: Option<RetireHandle>,
}

impl UnaryResponse {
    #[cfg(all(test, feature = "_hidden"))]
    pub(crate) fn new_for_test(status: StatusCode, bytes: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            bytes: bytes.into(),
            retire_handle: None,
        }
    }

    pub(crate) fn status(&self) -> StatusCode {
        self.status
    }

    pub(crate) fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    pub(crate) fn take_retire_handle(&mut self) -> Option<RetireHandle> {
        self.retire_handle.take()
    }

    pub(crate) fn into_bytes(self) -> Bytes {
        self.bytes
    }

    pub(crate) fn json<T: DeserializeOwned>(self) -> Result<T, HttpError> {
        serde_json::from_slice(&self.bytes).map_err(HttpError::ResponseDecode)
    }
}

/// Identifies a pooled HTTP/2 connection within its origin pool, so retiring or
/// evicting it drops only that TCP connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConnectionId(u64);

impl ConnectionId {
    fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

trait RetireTarget: Send + Sync {
    fn retire(&self, id: ConnectionId);
}

/// Grants its holder the ability to retire the pooled HTTP/2 connection a response
/// arrived on so no new request reuses it while in-flight requests finish (`T6`, `C13`).
///
/// Retirement is idempotent and allocates nothing per request.
#[derive(Clone)]
pub(crate) struct RetireHandle {
    target: Weak<dyn RetireTarget>,
    id: ConnectionId,
}

impl RetireHandle {
    fn new(target: Weak<dyn RetireTarget>, id: ConnectionId) -> Self {
        Self { target, id }
    }

    #[cfg(test)]
    pub(crate) fn noop() -> Self {
        struct NoopTarget;
        impl RetireTarget for NoopTarget {
            fn retire(&self, _id: ConnectionId) {}
        }
        Self {
            target: Weak::<NoopTarget>::new(),
            id: ConnectionId(0),
        }
    }

    pub(crate) fn retire(&self) {
        if let Some(target) = self.target.upgrade() {
            target.retire(self.id);
        }
    }
}

fn is_dead_connection_h2_error(err: &h2::Error) -> bool {
    !err.is_reset()
}

/// Sentinel passed as `h2::client::Builder::initial_max_send_streams` so `drive_connection`
/// detects the exact instant the peer's initial `SETTINGS` frame has been applied (`h2 0.4.21`
/// overwrites `max_send_streams` with either `Some(u32)` or `usize::MAX` on empty initial
/// `SETTINGS`).
const UNSET_PEER_MAX_STREAMS: usize = usize::MAX - 1;

async fn with_deadline<T>(
    deadline: Option<Instant>,
    fut: impl Future<Output = T>,
) -> Result<T, tokio::time::error::Elapsed> {
    match deadline {
        Some(dl) => timeout_at(dl, fut).await,
        None => Ok(fut.await),
    }
}

/// Wait for at least 1 byte of HTTP/2 stream+connection send capacity, reserving up to `want`
/// bytes. Cancel-safe across `tokio::select!`.
async fn h2_next_capacity(
    send: &mut h2::SendStream<Bytes>,
    want: usize,
) -> Result<Option<usize>, h2::Error> {
    loop {
        let cap = send.capacity();
        if cap > 0 {
            return Ok(Some(cap));
        }
        send.reserve_capacity(want);
        let cap = send.capacity();
        if cap > 0 {
            return Ok(Some(cap));
        }
        match std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .transpose()?
        {
            Some(cap) => {
                let avail = cap.min(send.capacity());
                if avail > 0 {
                    return Ok(Some(avail));
                }
            }
            None => return Ok(None),
        }
    }
}

/// Explicitly sends `RST_STREAM(CANCEL)` on drop.
///
/// In `h2 0.4.21`, dropping `SendStream` skips implicit reset once `state.is_closed()`, even if
/// outbound `DATA` frames are still buffered in `Prioritize`; explicit `send_reset(CANCEL)`
/// clears queued frames whenever the send queue is non-empty and is a no-op once both directions
/// are closed and the send queue is flushed (`send.rs:245`, `T10`).
struct ResetOnDrop(h2::SendStream<Bytes>);

impl ResetOnDrop {
    fn stream_mut(&mut self) -> &mut h2::SendStream<Bytes> {
        &mut self.0
    }
}

impl Drop for ResetOnDrop {
    fn drop(&mut self) {
        self.0.send_reset(h2::Reason::CANCEL);
    }
}

/// Flow-controlled HTTP/2 request send stream owned directly by a bidirectional streaming attempt.
///
/// Tracks capacity at the actual HTTP/2 send window boundary (`T7c`, `Terms: Sent`). Holds a
/// [`ResetOnDrop`] through half-close (`T6a`) and drop so any unsent `DATA` still queued in `h2`
/// is cleared when the attempt ends (`T10`, `C13a`).
pub(crate) struct H2SendStream {
    inner: ResetOnDrop,
    half_closed: bool,
    _permit: Arc<RequestPermit>,
}

impl H2SendStream {
    fn new(inner: ResetOnDrop, permit: Arc<RequestPermit>) -> Self {
        Self {
            inner,
            half_closed: false,
            _permit: permit,
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        !self.half_closed
    }

    /// Wait for at least 1 byte of HTTP/2 stream+connection send capacity, reserving up to `want`
    /// bytes. Cancel-safe across `tokio::select!`.
    pub(crate) async fn next_capacity(&mut self, want: usize) -> Result<Option<usize>, h2::Error> {
        h2_next_capacity(self.inner.stream_mut(), want).await
    }

    /// Send a DATA frame whose length fits within the capacity returned by [`next_capacity`].
    pub(crate) fn send_data(&mut self, data: Bytes) -> Result<(), h2::Error> {
        self.inner.stream_mut().send_data(data, false)
    }

    /// Stop writing after a peer reset/close while keeping `ResetOnDrop` alive until the attempt
    /// finishes draining any buffered inbound acks (`T10`).
    pub(crate) fn stop_writing(&mut self) {
        self.half_closed = true;
    }

    /// Half-close the request stream with an empty `END_STREAM` frame (`T6a`), releasing unused
    /// reserved capacity while retaining [`ResetOnDrop`] until the attempt ends so any still-queued
    /// outbound `DATA` is cleared if the response terminates early (`T10`).
    pub(crate) fn close_gracefully(&mut self) {
        if !self.half_closed {
            self.half_closed = true;
            let stream = self.inner.stream_mut();
            stream.reserve_capacity(0);
            let _ = stream.send_data(Bytes::new(), true);
        }
    }
}

fn h2_data_stream(mut recv: h2::RecvStream) -> impl Stream<Item = Result<Bytes, h2::Error>> {
    futures_util::stream::poll_fn(move |cx| match recv.poll_data(cx) {
        Poll::Pending => Poll::Pending,
        Poll::Ready(None) => Poll::Ready(None),
        Poll::Ready(Some(Ok(chunk))) => {
            if !chunk.is_empty() {
                let _ = recv.flow_control().release_capacity(chunk.len());
            }
            Poll::Ready(Some(Ok(chunk)))
        }
        Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
    })
}

fn h2_recv_into_stream(
    recv: h2::RecvStream,
    permit: Arc<RequestPermit>,
    retire_handle: RetireHandle,
) -> impl Stream<Item = Result<Bytes, HttpError>> {
    h2_data_stream(recv).map(move |item| {
        let _ = &permit;
        item.map_err(|err| {
            if is_dead_connection_h2_error(&err) {
                retire_handle.retire();
            }
            HttpError::Transport(err)
        })
    })
}

pub(crate) struct StreamingResponse {
    status: StatusCode,
    headers: HeaderMap,
    recv: h2::RecvStream,
    send: Option<H2SendStream>,
    permit: Arc<RequestPermit>,
    retire_handle: RetireHandle,
    deadline: Option<Instant>,
}

impl StreamingResponse {
    fn new(
        status: StatusCode,
        headers: HeaderMap,
        recv: h2::RecvStream,
        send: Option<ResetOnDrop>,
        permit: RequestPermit,
        retire_handle: RetireHandle,
        deadline: Option<Instant>,
    ) -> Self {
        let permit = Arc::new(permit);
        let send = send.map(|s| H2SendStream::new(s, permit.clone()));
        Self {
            status,
            headers,
            recv,
            send,
            permit,
            retire_handle,
            deadline,
        }
    }

    pub(crate) fn status(&self) -> StatusCode {
        self.status
    }

    /// Collect the body of a non-2xx streaming response (`E2`).
    ///
    /// Once non-2xx headers have arrived, a timeout or body read/decompression failure retires
    /// the connection and falls back to empty bytes so
    /// [`ServerError`](crate::error::ServerError) preserves the HTTP status instead of turning e.g.
    /// `404` or `412` into a retryable timeout.
    pub(crate) async fn into_bytes_with_retire_handle(self) -> (Bytes, RetireHandle) {
        let Self {
            status,
            headers,
            recv,
            mut send,
            permit: _permit,
            retire_handle,
            deadline,
        } = self;
        if let Some(ref mut send_stream) = send {
            // Bidi requests carry no `Content-Length` and send no bytes before 200; half-close
            // cleanly while retaining `ResetOnDrop` until after the error body is collected.
            send_stream.close_gracefully();
        }
        let bytes =
            collect_and_decompress_error_body(status, &headers, recv, deadline, &retire_handle)
                .await;
        drop(send);
        (bytes, retire_handle)
    }

    pub(crate) fn into_stream(
        self,
    ) -> (impl Stream<Item = Result<Bytes, HttpError>>, RetireHandle) {
        let Self {
            recv,
            send,
            permit,
            retire_handle,
            ..
        } = self;
        drop(send);
        let stream = h2_recv_into_stream(recv, permit, retire_handle.clone());
        (stream, retire_handle)
    }

    pub(crate) fn into_bidi_stream(
        self,
    ) -> (
        impl Stream<Item = Result<Bytes, HttpError>>,
        H2SendStream,
        RetireHandle,
    ) {
        let Self {
            recv,
            send,
            permit,
            retire_handle,
            ..
        } = self;
        let send_stream = send.expect("bidi streaming response must carry an H2SendStream");
        let recv_stream = h2_recv_into_stream(recv, permit, retire_handle.clone());
        (recv_stream, send_stream, retire_handle)
    }
}

enum CollectBodyError<E> {
    Timeout,
    TooLarge,
    Transport(E),
}

async fn collect_bounded_stream<S, E>(
    mut stream: S,
    limit: usize,
    deadline: Option<Instant>,
) -> Result<Bytes, CollectBodyError<E>>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
{
    let collect = async {
        let mut first: Option<Bytes> = None;
        let mut buf: Option<Vec<u8>> = None;
        let mut total: usize = 0;

        while let Some(chunk) = stream.next().await {
            let data = chunk.map_err(CollectBodyError::Transport)?;
            if data.is_empty() {
                continue;
            }
            if data.len() > limit - total {
                return Err(CollectBodyError::TooLarge);
            }
            total += data.len();
            if let Some(buf) = buf.as_mut() {
                buf.extend_from_slice(&data);
            } else if let Some(prev) = first.take() {
                let mut combined = Vec::with_capacity(total.saturating_mul(2).min(limit));
                combined.extend_from_slice(&prev);
                combined.extend_from_slice(&data);
                buf = Some(combined);
            } else {
                first = Some(data);
            }
        }

        Ok(match buf {
            Some(mut buf) => {
                let max_slack = (buf.len() / 8).max(4096);
                shrink_if_excess_slack(&mut buf, max_slack);
                Bytes::from(buf)
            }
            None => first.unwrap_or_default(),
        })
    };

    with_deadline(deadline, collect)
        .await
        .unwrap_or(Err(CollectBodyError::Timeout))
}

async fn collect_h2_recv_body(
    recv: h2::RecvStream,
    limit: usize,
    deadline: Option<Instant>,
) -> Result<Bytes, CollectBodyError<h2::Error>> {
    collect_bounded_stream(h2_data_stream(recv), limit, deadline).await
}

async fn collect_and_decompress_error_body(
    status: StatusCode,
    headers: &HeaderMap,
    recv: h2::RecvStream,
    deadline: Option<Instant>,
    retire_handle: &RetireHandle,
) -> Bytes {
    let bytes = match collect_h2_recv_body(recv, MAX_ERROR_RESPONSE_BYTES, deadline).await {
        Ok(bytes) => bytes,
        Err(CollectBodyError::Timeout) => {
            // Dropping `recv` resets the HTTP/2 stream; retiring the connection prevents
            // reusing a stalled peer while preserving the already-received HTTP status.
            tracing::debug!(
                status = status.as_u16(),
                "timed out reading non-2xx error body; preserving HTTP status"
            );
            retire_handle.retire();
            return Bytes::new();
        }
        Err(CollectBodyError::TooLarge) => {
            tracing::debug!(
                status = status.as_u16(),
                limit = MAX_ERROR_RESPONSE_BYTES,
                "non-2xx error body exceeded size limit; preserving HTTP status"
            );
            return Bytes::new();
        }
        Err(CollectBodyError::Transport(err)) => {
            tracing::debug!(
                status = status.as_u16(),
                err = %format_error_chain(&err),
                "failed reading non-2xx error body; preserving HTTP status"
            );
            if is_dead_connection_h2_error(&err) {
                retire_handle.retire();
            }
            return Bytes::new();
        }
    };
    match decompress_body(headers, bytes, MAX_ERROR_RESPONSE_BYTES) {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::debug!(
                status = status.as_u16(),
                %err,
                "failed decompressing non-2xx error body; preserving HTTP status"
            );
            Bytes::new()
        }
    }
}

#[async_trait]
pub(crate) trait RequestExecutor: Send + Sync {
    async fn execute_unary(&self, request: Request) -> Result<UnaryResponse, HttpError>;
    async fn init_streaming(&self, request: Request) -> Result<StreamingResponse, HttpError>;
    fn close(&self) {}
}

trait ForceClose: Send + Sync {
    fn force_close(&self);
}

struct IoSlot<T> {
    io: Mutex<Option<T>>,
}

impl<T> IoSlot<T> {
    fn new(io: T) -> Self {
        Self {
            io: Mutex::new(Some(io)),
        }
    }

    fn poll_with<R>(
        &self,
        f: impl FnOnce(&mut T) -> Poll<std::io::Result<R>>,
    ) -> Poll<std::io::Result<R>> {
        let mut guard = self.io.lock().unwrap();
        match guard.as_mut() {
            Some(io) => f(io),
            None => Poll::Ready(Err(client_closed_io_err())),
        }
    }
}

impl<T: Send> ForceClose for IoSlot<T> {
    fn force_close(&self) {
        // Take under lock and drop outside lock so socket teardown never blocks the registry.
        let io = self.io.lock().unwrap().take();
        drop(io);
    }
}

#[derive(Default)]
struct CloseRegistryState {
    closed: bool,
    next_id: u64,
    handles: HashMap<u64, Arc<dyn ForceClose>>,
}

/// Drop guard that removes a tracked handle from [`CloseRegistry`] when the owning future or I/O
/// stream finishes normally.
struct Registration {
    registry: CloseRegistry,
    id: Option<u64>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.registry.unregister(id);
        }
    }
}

/// Tracks active HTTP/2 transport streams and in-progress dial futures (DNS/TCP/TLS) so
/// synchronous `S2::close()` (`C12`) tears down every live and handshaking socket before
/// returning—even on a current-thread runtime and across concurrent `close()` callers.
#[derive(Clone, Default)]
struct CloseRegistry {
    inner: Arc<Mutex<CloseRegistryState>>,
    teardown_lock: Arc<Mutex<()>>,
}

impl CloseRegistry {
    fn track<T: Send + 'static>(&self, value: T) -> (Arc<IoSlot<T>>, Registration) {
        let slot = Arc::new(IoSlot::new(value));
        let id = self.register(slot.clone());
        (
            slot,
            Registration {
                registry: self.clone(),
                id,
            },
        )
    }

    fn register(&self, handle: Arc<dyn ForceClose>) -> Option<u64> {
        let mut state = self.inner.lock().unwrap();
        if state.closed {
            drop(state);
            handle.force_close();
            return None;
        }
        let id = state.next_id;
        state.next_id += 1;
        state.handles.insert(id, handle);
        Some(id)
    }

    fn unregister(&self, id: u64) {
        self.inner.lock().unwrap().handles.remove(&id);
    }

    fn close_all(&self) {
        // Serialize teardown so a concurrent second `S2::close()` does not return while the first
        // is still dropping sockets (`C12`).
        let _teardown = self.teardown_lock.lock().unwrap();
        let handles: Vec<Arc<dyn ForceClose>> = {
            let mut state = self.inner.lock().unwrap();
            state.closed = true;
            state.handles.drain().map(|(_, h)| h).collect()
        };
        for handle in handles {
            handle.force_close();
        }
    }
}

fn client_closed_io_err() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "client closed")
}

/// Wraps an in-progress connector future (TCP connect + TLS handshake) in [`CloseRegistry`] so
/// synchronous `S2::close()` drops the future—and its underlying socket descriptor—immediately
/// before returning (`C12`).
struct CloseableFuture<F> {
    slot: Arc<IoSlot<F>>,
    _reg: Registration,
}

impl<F: Future + Unpin> Future for CloseableFuture<F> {
    type Output = Option<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self.slot.io.lock().unwrap();
        match guard.as_mut() {
            Some(fut) => Pin::new(fut).poll(cx).map(Some),
            None => Poll::Ready(None),
        }
    }
}

/// Minimal RFC 9113 §4.1 HTTP/2 frame-boundary tracker (9-byte header + 24-bit payload length).
///
/// Server-to-client HTTP/2 traffic starts immediately with frame headers (no 24-byte preface), so
/// advancing over decrypted inbound bytes lets [`ManagedIo`] touch [`ReadActivity`] only when a
/// complete HTTP/2 frame finishes—preventing both buffered-`DATA` dequeues and trickled partial
/// frames from postponing `C13b` keep-alive `PING`s.
#[derive(Default)]
struct H2FrameBoundaryTracker {
    hdr: [u8; 9],
    hdr_len: usize,
    payload_rem: usize,
}

impl H2FrameBoundaryTracker {
    fn advance(&mut self, mut bytes: &[u8]) -> bool {
        let mut completed_frame = false;
        while !bytes.is_empty() {
            if self.payload_rem > 0 {
                let take = bytes.len().min(self.payload_rem);
                self.payload_rem -= take;
                bytes = &bytes[take..];
                if self.payload_rem == 0 {
                    completed_frame = true;
                }
            } else {
                let need = 9 - self.hdr_len;
                let take = bytes.len().min(need);
                self.hdr[self.hdr_len..self.hdr_len + take].copy_from_slice(&bytes[..take]);
                self.hdr_len += take;
                bytes = &bytes[take..];
                if self.hdr_len == 9 {
                    self.hdr_len = 0;
                    let len = ((self.hdr[0] as usize) << 16)
                        | ((self.hdr[1] as usize) << 8)
                        | (self.hdr[2] as usize);
                    if len == 0 {
                        completed_frame = true;
                    } else {
                        self.payload_rem = len;
                    }
                }
            }
        }
        completed_frame
    }
}

/// `tokio::io` wrapper placed directly beneath `h2::client::Connection` to:
/// 1. Synchronously drop live transport streams on `S2::close()` (`C12`), and
/// 2. Record [`ReadActivity`] only when complete inbound HTTP/2 frames arrive (`C13b`).
struct ManagedIo<T> {
    slot: Arc<IoSlot<T>>,
    shared: Arc<ConnShared>,
    frame_tracker: H2FrameBoundaryTracker,
    _reg: Registration,
}

impl<T: Send + 'static> ManagedIo<T> {
    fn new(io: T, shared: Arc<ConnShared>, registry: &CloseRegistry) -> Self {
        let (slot, _reg) = registry.track(io);
        Self {
            slot,
            shared,
            frame_tracker: H2FrameBoundaryTracker::default(),
            _reg,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for ManagedIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let res = this.slot.poll_with(|io| Pin::new(io).poll_read(cx, buf));
        if matches!(res, Poll::Ready(Ok(())))
            && buf.filled().len() > before
            && this.frame_tracker.advance(&buf.filled()[before..])
        {
            this.shared.activity.touch();
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ManagedIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.slot.poll_with(|io| Pin::new(io).poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.slot.poll_with(|io| Pin::new(io).poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.slot.poll_with(|io| Pin::new(io).poll_shutdown(cx))
    }

    fn is_write_vectored(&self) -> bool {
        self.slot
            .io
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(AsyncWrite::is_write_vectored)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        self.slot
            .poll_with(|io| Pin::new(io).poll_write_vectored(cx, bufs))
    }
}

pub(crate) fn default_http_connector(connect_timeout: Option<Duration>) -> HttpConnector {
    let mut connector = HttpConnector::new();
    connector.enforce_http(true);
    connector.set_nodelay(true);
    if let Some(timeout) = connect_timeout {
        connector.set_connect_timeout(Some(timeout));
    }
    connector
}

pub(crate) fn default_connector(
    connect_timeout: Option<Duration>,
    insecure_skip_cert_verification: bool,
    rustls_crypto_provider: Option<Arc<rustls::crypto::CryptoProvider>>,
) -> Result<HttpsConnector<HttpConnector>, std::io::Error> {
    let mut connector = HttpConnector::new();
    connector.enforce_http(false);
    connector.set_nodelay(true);
    if let Some(timeout) = connect_timeout {
        connector.set_connect_timeout(Some(timeout));
    }
    let rustls_crypto_provider = resolve_rustls_crypto_provider(rustls_crypto_provider)?;

    if insecure_skip_cert_verification {
        let builder = HttpsConnectorBuilder::new().with_tls_config(
            rustls::ClientConfig::builder_with_provider(rustls_crypto_provider.clone())
                .with_safe_default_protocol_versions()
                .map_err(std::io::Error::other)?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifier {
                    rustls_crypto_provider,
                }))
                .with_no_client_auth(),
        );
        return Ok(builder
            .https_only()
            .enable_http2()
            .wrap_connector(connector));
    }

    build_https_connector_with_roots(rustls_crypto_provider, connector)
}

fn build_https_connector_with_roots(
    rustls_crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    connector: HttpConnector,
) -> Result<HttpsConnector<HttpConnector>, std::io::Error> {
    #[cfg(all(feature = "rustls-native-roots", feature = "rustls-webpki-roots"))]
    let builder = match HttpsConnectorBuilder::new()
        .with_provider_and_native_roots(rustls_crypto_provider.clone())
    {
        Ok(builder) => builder,
        Err(native_err) => {
            tracing::debug!(
                err = %native_err,
                "native root certificates unavailable; falling back to webpki-roots"
            );
            HttpsConnectorBuilder::new()
                .with_provider_and_webpki_roots(rustls_crypto_provider)
                .map_err(std::io::Error::other)?
        }
    };

    #[cfg(all(feature = "rustls-native-roots", not(feature = "rustls-webpki-roots")))]
    let builder =
        HttpsConnectorBuilder::new().with_provider_and_native_roots(rustls_crypto_provider)?;

    #[cfg(all(not(feature = "rustls-native-roots"), feature = "rustls-webpki-roots"))]
    let builder = HttpsConnectorBuilder::new()
        .with_provider_and_webpki_roots(rustls_crypto_provider)
        .map_err(std::io::Error::other)?;

    #[cfg(all(
        not(feature = "rustls-native-roots"),
        not(feature = "rustls-webpki-roots")
    ))]
    {
        let _ = (rustls_crypto_provider, connector);
        Err(std::io::Error::other(
            "no TLS root certificates configured; enable the `rustls-native-roots` or \
             `rustls-webpki-roots` feature on `s2-sdk`",
        ))
    }

    #[cfg(any(feature = "rustls-native-roots", feature = "rustls-webpki-roots"))]
    Ok(builder
        .https_only()
        .enable_http2()
        .wrap_connector(connector))
}

#[cfg(feature = "rustls-aws-lc-rs")]
fn feature_default_rustls_crypto_provider() -> Option<Arc<rustls::crypto::CryptoProvider>> {
    Some(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

#[cfg(all(not(feature = "rustls-aws-lc-rs"), feature = "rustls-ring"))]
fn feature_default_rustls_crypto_provider() -> Option<Arc<rustls::crypto::CryptoProvider>> {
    Some(Arc::new(rustls::crypto::ring::default_provider()))
}

#[cfg(all(not(feature = "rustls-aws-lc-rs"), not(feature = "rustls-ring")))]
fn feature_default_rustls_crypto_provider() -> Option<Arc<rustls::crypto::CryptoProvider>> {
    None
}

fn resolve_rustls_crypto_provider_with(
    explicit: Option<Arc<rustls::crypto::CryptoProvider>>,
    process_default: Option<Arc<rustls::crypto::CryptoProvider>>,
    feature_default: Option<Arc<rustls::crypto::CryptoProvider>>,
) -> Result<Arc<rustls::crypto::CryptoProvider>, std::io::Error> {
    explicit
        .or(process_default)
        .or(feature_default)
        .ok_or_else(|| {
            std::io::Error::other(
                "no rustls crypto provider configured; configure \
                 S2Config::with_rustls_crypto_provider(...) or install a \
                 process-global provider with \
                 rustls::crypto::CryptoProvider::install_default()",
            )
        })
}

fn resolve_rustls_crypto_provider(
    provider: Option<Arc<rustls::crypto::CryptoProvider>>,
) -> Result<Arc<rustls::crypto::CryptoProvider>, std::io::Error> {
    resolve_rustls_crypto_provider_with(
        provider,
        rustls::crypto::CryptoProvider::get_default().cloned(),
        feature_default_rustls_crypto_provider(),
    )
}

#[derive(Debug)]
struct NoVerifier {
    rustls_crypto_provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.rustls_crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_http_request(
    method: Method,
    uri: &Uri,
    mut headers: HeaderMap,
    content_length: Option<usize>,
) -> Result<http::Request<()>, HttpError> {
    if let Some(len) = content_length
        && !headers.contains_key(CONTENT_LENGTH)
    {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
    }

    let mut builder = http::Request::builder()
        .method(method)
        .uri(uri.clone())
        .version(Version::HTTP_2);

    if let Some(req_headers) = builder.headers_mut() {
        *req_headers = headers;
    }

    builder
        .body(())
        .map_err(|error| HttpError::RequestBuild(error.to_string()))
}

/// Builds a URI from `base`'s scheme and authority, replacing any path/query.
pub(crate) fn uri_with_path(base: &Uri, path: impl AsRef<str>) -> Uri {
    let path = path.as_ref();
    let pq: http::uri::PathAndQuery = if path.starts_with('/') && !path.starts_with("//") {
        path.parse().expect("SDK-generated path is a valid URI")
    } else {
        let trimmed = path.trim_start_matches('/');
        let mut buf = String::with_capacity(1 + trimmed.len());
        buf.push('/');
        buf.push_str(trimmed);
        buf.try_into().expect("SDK-generated path is a valid URI")
    };
    uri_with_path_and_query(base, pq).expect("SDK-generated path is a valid URI")
}

fn uri_with_query(uri: &Uri, query: &str) -> Result<Uri, http::Error> {
    let pq = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let (path, existing_query) = pq.split_once('?').unwrap_or((pq, ""));
    let mut combined = String::with_capacity(
        path.len()
            + 1
            + existing_query.len()
            + usize::from(!existing_query.is_empty())
            + query.len(),
    );
    combined.push_str(path);
    combined.push('?');
    if !existing_query.is_empty() {
        combined.push_str(existing_query);
        combined.push('&');
    }
    combined.push_str(query);
    let pq: http::uri::PathAndQuery = combined.try_into()?;
    uri_with_path_and_query(uri, pq)
}

fn uri_with_path_and_query(
    uri: &Uri,
    path_and_query: http::uri::PathAndQuery,
) -> Result<Uri, http::Error> {
    let mut parts = http::uri::Parts::default();
    parts.scheme = uri.scheme().cloned().or(Some(http::uri::Scheme::HTTPS));
    parts.authority = uri.authority().cloned();
    parts.path_and_query = Some(path_and_query);
    Uri::from_parts(parts).map_err(http::Error::from)
}

/// Format the normalized `scheme://host[:port]` origin key into a stack buffer for typical hosts,
/// falling back to a heap `String` only for unusually long authorities.
fn with_origin_key<R>(uri: &Uri, f: impl FnOnce(&str) -> R) -> R {
    let scheme = uri.scheme_str().unwrap_or("https");
    let host = uri.host().unwrap_or("");
    let is_http = scheme.eq_ignore_ascii_case("http");
    let is_https = scheme.eq_ignore_ascii_case("https");
    let port = uri
        .port_u16()
        .filter(|&p| !((is_http && p == 80) || (is_https && p == 443)));

    // Maximum decimal length of a u16 port with leading ':' is 6 bytes (":65535").
    let max_len = scheme.len() + 3 + host.len() + usize::from(port.is_some()) * 6;
    if max_len <= 256 {
        let mut buf = [0u8; 256];
        let mut pos = 0;
        for &b in scheme.as_bytes() {
            buf[pos] = b.to_ascii_lowercase();
            pos += 1;
        }
        buf[pos..pos + 3].copy_from_slice(b"://");
        pos += 3;
        for &b in host.as_bytes() {
            buf[pos] = b.to_ascii_lowercase();
            pos += 1;
        }
        if let Some(p) = port {
            buf[pos] = b':';
            pos += 1;
            let mut digits = [0u8; 5];
            let mut n = p;
            let mut dlen = 0;
            loop {
                digits[dlen] = b'0' + (n % 10) as u8;
                dlen += 1;
                n /= 10;
                if n == 0 {
                    break;
                }
            }
            for i in (0..dlen).rev() {
                buf[pos] = digits[i];
                pos += 1;
            }
        }
        let s = std::str::from_utf8(&buf[..pos])
            .expect("ASCII-lowercased scheme, host, and port are valid UTF-8");
        return f(s);
    }

    let scheme = scheme.to_ascii_lowercase();
    let host = host.to_ascii_lowercase();
    let owned = match port {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    };
    f(&owned)
}

fn shrink_if_excess_slack(buf: &mut Vec<u8>, max_slack: usize) {
    if buf.capacity().saturating_sub(buf.len()) > max_slack {
        buf.shrink_to_fit();
    }
}

fn compress_body(
    body: Body,
    compression: Compression,
) -> Result<(Body, Option<HeaderValue>), HttpError> {
    if matches!(body.0, BodyInner::Empty) || matches!(compression, Compression::None) {
        return Ok((body, None));
    }
    let Some(data) = body.as_bytes() else {
        return Err(HttpError::RequestCompression(
            "streaming request bodies cannot be compressed".into(),
        ));
    };
    let initial_capacity = data.len() + (data.len() >> 8) + 64;
    match compression {
        Compression::None => unreachable!(),
        Compression::Gzip => {
            let mut encoder = GzEncoder::new(
                Vec::with_capacity(initial_capacity),
                FlateCompression::fast(),
            );
            encoder
                .write_all(data)
                .map_err(|e| HttpError::RequestCompression(e.to_string()))?;
            let mut compressed = encoder
                .finish()
                .map_err(|e| HttpError::RequestCompression(e.to_string()))?;
            let max_slack = (compressed.len() / 8).max(4096);
            shrink_if_excess_slack(&mut compressed, max_slack);
            Ok((
                Body::from(compressed),
                Some(HeaderValue::from_static("gzip")),
            ))
        }
        Compression::Zstd => {
            let mut compressed = Vec::with_capacity(initial_capacity);
            zstd::stream::copy_encode(data, &mut compressed, 1)
                .map_err(|e| HttpError::RequestCompression(e.to_string()))?;
            let max_slack = (compressed.len() / 8).max(4096);
            shrink_if_excess_slack(&mut compressed, max_slack);
            Ok((
                Body::from(compressed),
                Some(HeaderValue::from_static("zstd")),
            ))
        }
    }
}

fn read_bounded(
    reader: impl std::io::Read,
    initial_capacity: usize,
    max_bytes: usize,
) -> Result<Bytes, HttpError> {
    let limit = (max_bytes as u64) + 1;
    let mut decompressed = Vec::with_capacity(initial_capacity.min(max_bytes));
    reader
        .take(limit)
        .read_to_end(&mut decompressed)
        .map_err(|e| HttpError::ResponseCompression(e.to_string()))?;
    if decompressed.len() > max_bytes {
        return Err(HttpError::ResponseTooLarge(max_bytes));
    }
    let max_slack = (decompressed.len() / 8).max(4096);
    shrink_if_excess_slack(&mut decompressed, max_slack);
    Ok(Bytes::from(decompressed))
}

fn decompress_single(encoding: &str, bytes: Bytes, max_bytes: usize) -> Result<Bytes, HttpError> {
    let initial_capacity = bytes.len().saturating_mul(2).min(max_bytes);
    match encoding {
        "" | "identity" => Ok(bytes),
        "gzip" => read_bounded(
            MultiGzDecoder::new(bytes.as_ref()),
            initial_capacity,
            max_bytes,
        ),
        "zstd" => {
            let mut decoder = zstd::stream::Decoder::with_buffer(bytes.as_ref())
                .map_err(|e| HttpError::ResponseCompression(e.to_string()))?;
            // 16 MiB max window covers standard streaming zstd encoders (e.g. 8 MiB default
            // windowLog=23) while bounding decoder memory well below libzstd's 128 MiB default.
            decoder
                .window_log_max(24)
                .map_err(|e| HttpError::ResponseCompression(e.to_string()))?;
            read_bounded(decoder, initial_capacity, max_bytes)
        }
        other => Err(HttpError::ResponseCompression(format!(
            "unsupported content-encoding: {other}"
        ))),
    }
}

fn decompress_body(
    headers: &HeaderMap,
    mut bytes: Bytes,
    max_bytes: usize,
) -> Result<Bytes, HttpError> {
    let mut encodings = Vec::new();
    for raw in headers.get_all(CONTENT_ENCODING) {
        let s = raw.to_str().map_err(|e| {
            HttpError::ResponseCompression(format!("invalid content-encoding: {e}"))
        })?;
        for part in s.split(',') {
            let token = part.trim().to_ascii_lowercase();
            if !token.is_empty() && token != "identity" {
                encodings.push(token);
            }
        }
    }
    for encoding in encodings.into_iter().rev() {
        bytes = decompress_single(&encoding, bytes, max_bytes)?;
    }
    Ok(bytes)
}

/// Lock-free tracker of the most recent completed inbound HTTP/2 frame or idle-to-active
/// transition on a pooled connection for `C13b` keep-alive PING scheduling.
struct ReadActivity {
    base: Instant,
    last_read_ms: AtomicU64,
}

impl ReadActivity {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            last_read_ms: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed_ms = Instant::now()
            .saturating_duration_since(self.base)
            .as_millis()
            .min(u64::MAX as u128) as u64;
        self.last_read_ms.store(elapsed_ms, Ordering::Relaxed);
    }

    fn last_read_at(&self) -> Instant {
        self.base + Duration::from_millis(self.last_read_ms.load(Ordering::Relaxed))
    }
}

struct PermitState {
    active_requests: usize,
    idle_since: Option<Instant>,
}

struct ConnShared {
    max_concurrent_requests: usize,
    permits: Mutex<PermitState>,
    activity: ReadActivity,
    active_notify: Notify,
    peer_max_streams: AtomicUsize,
    peer_settings_seen: AtomicBool,
    initial_stream_claimed: AtomicBool,
    limit_notify: Notify,
    /// Serializes the final non-blocking `poll_ready` + `send_request` pair so two concurrent
    /// callers cannot both observe the last peer stream slot and queue a second stream inside `h2`
    /// (`C13a`).
    send_gate: Mutex<()>,
    closed: AtomicBool,
    reaper_notify: Arc<Notify>,
}

impl ConnShared {
    fn has_active_requests(&self) -> bool {
        self.permits.lock().unwrap().active_requests > 0
    }

    fn effective_limit(&self) -> usize {
        self.max_concurrent_requests
            .min(self.peer_max_streams.load(Ordering::Acquire))
    }

    fn update_peer_max_streams(&self, new_max: usize) {
        if new_max == UNSET_PEER_MAX_STREAMS {
            return;
        }
        let was_seen = self.peer_settings_seen.swap(true, Ordering::AcqRel);
        let prev = self.peer_max_streams.load(Ordering::Acquire);
        if new_max != prev {
            self.peer_max_streams.store(new_max, Ordering::Release);
        }
        if !was_seen || new_max < prev {
            self.limit_notify.notify_waiters();
        }
    }

    fn try_claim_initial_stream(&self) -> bool {
        !self.initial_stream_claimed.swap(true, Ordering::AcqRel)
    }

    fn release_one_locked(&self, state: &mut PermitState) -> bool {
        state.active_requests = state.active_requests.saturating_sub(1);
        if state.active_requests == 0 {
            state.idle_since = Some(Instant::now());
            true
        } else {
            false
        }
    }
}

struct RequestPermit {
    shared: Arc<ConnShared>,
    released: bool,
}

impl RequestPermit {
    fn new(shared: Arc<ConnShared>) -> Self {
        Self {
            shared,
            released: false,
        }
    }

    /// Atomically release this permit if the connection's active count now exceeds its
    /// peer-clamped concurrent stream limit (`C13a`), returning `true` so only excess callers
    /// spill over to another connection.
    fn try_release_if_over_limit(&mut self) -> bool {
        let limit = self.shared.effective_limit();
        let became_idle = {
            let mut state = self.shared.permits.lock().unwrap();
            if state.active_requests <= limit {
                return false;
            }
            self.released = true;
            self.shared.release_one_locked(&mut state)
        };
        if became_idle {
            self.shared.reaper_notify.notify_one();
        }
        true
    }
}

impl Drop for RequestPermit {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let became_idle = {
            let mut state = self.shared.permits.lock().unwrap();
            self.shared.release_one_locked(&mut state)
        };
        if became_idle {
            self.shared.reaper_notify.notify_one();
        }
    }
}

type H2SendRequest = h2::client::SendRequest<Bytes>;

#[derive(Clone)]
enum DialOutcome {
    Pending,
    Ready(H2SendRequest),
    Failed(Arc<String>),
    Aborted,
}

enum DialError {
    Connect(String),
    Aborted,
}

enum ConnectionState {
    Connecting(watch::Receiver<DialOutcome>),
    Ready(H2SendRequest),
}

struct PooledConnection {
    id: ConnectionId,
    shared: Arc<ConnShared>,
    conn: ConnectionState,
}

impl PooledConnection {
    fn new_connecting(
        id: ConnectionId,
        max_concurrent_requests: usize,
        rx: watch::Receiver<DialOutcome>,
        reaper_notify: Arc<Notify>,
    ) -> (Self, RequestPermit) {
        let shared = Arc::new(ConnShared {
            max_concurrent_requests,
            permits: Mutex::new(PermitState {
                active_requests: 1,
                idle_since: None,
            }),
            activity: ReadActivity::new(),
            active_notify: Notify::new(),
            peer_max_streams: AtomicUsize::new(UNSET_PEER_MAX_STREAMS),
            peer_settings_seen: AtomicBool::new(false),
            initial_stream_claimed: AtomicBool::new(false),
            limit_notify: Notify::new(),
            send_gate: Mutex::new(()),
            closed: AtomicBool::new(false),
            reaper_notify,
        });
        let permit = RequestPermit::new(shared.clone());
        (
            Self {
                id,
                shared,
                conn: ConnectionState::Connecting(rx),
            },
            permit,
        )
    }

    fn is_live(&self) -> bool {
        if self.shared.closed.load(Ordering::Acquire) {
            return false;
        }
        match &self.conn {
            ConnectionState::Ready(_) => true,
            ConnectionState::Connecting(rx) => match &*rx.borrow() {
                DialOutcome::Pending => rx.has_changed().is_ok(),
                DialOutcome::Ready(_) => true,
                DialOutcome::Failed(_) | DialOutcome::Aborted => false,
            },
        }
    }

    fn try_acquire_permit(&self) -> Option<RequestPermit> {
        let became_active = {
            let mut state = self.shared.permits.lock().unwrap();
            let effective_limit = self.shared.effective_limit();
            if state.active_requests >= effective_limit {
                return None;
            }
            let was_idle = state.active_requests == 0;
            state.active_requests += 1;
            state.idle_since = None;
            was_idle
        };
        if became_active {
            self.shared.activity.touch();
            self.shared.active_notify.notify_one();
        }
        Some(RequestPermit::new(self.shared.clone()))
    }

    fn idle_deadline(&self, idle_timeout: Duration) -> Option<Instant> {
        let state = self.shared.permits.lock().unwrap();
        if state.active_requests == 0 {
            state.idle_since.map(|since| since + idle_timeout)
        } else {
            None
        }
    }
}

enum Checkout {
    Ready {
        id: ConnectionId,
        sender: H2SendRequest,
        permit: RequestPermit,
    },
    Connecting {
        id: ConnectionId,
        rx: watch::Receiver<DialOutcome>,
        permit: RequestPermit,
    },
}

struct SentStream {
    resp_fut: h2::client::ResponseFuture,
    /// Present only when the request has an open send half (`!end_of_stream`); requests whose
    /// `HEADERS` already set `END_STREAM` drop the plain `h2::SendStream` immediately so
    /// `ResetOnDrop` cannot send a premature `RST_STREAM(CANCEL)` while `recv` is still open.
    send_stream: Option<ResetOnDrop>,
    permit: RequestPermit,
    retire_handle: RetireHandle,
    deadline: Option<Instant>,
}

struct HostPoolState {
    connections: Vec<PooledConnection>,
    detached: bool,
}

struct HostPool<C> {
    origin: String,
    origin_uri: Uri,
    connection_timeout: Duration,
    http2: Http2Config,
    state: StdRwLock<HostPoolState>,
    connector: C,
    shutdown: CancellationToken,
    close_registry: CloseRegistry,
    reaper_notify: Arc<Notify>,
}

impl<C> RetireTarget for HostPool<C>
where
    C: Send + Sync,
{
    fn retire(&self, id: ConnectionId) {
        if self.remove(id) {
            tracing::debug!(
                origin = %self.origin,
                connection = id.0,
                "retired pooled connection"
            );
        }
    }
}

impl<C> HostPool<C> {
    fn remove(&self, id: ConnectionId) -> bool {
        let mut state = self.state.write().unwrap();
        let before = state.connections.len();
        state.connections.retain(|conn| conn.id != id);
        state.connections.len() < before
    }
}

impl<C> HostPool<C>
where
    C: Connect,
{
    fn new(origin: String, origin_uri: Uri, pool: &Pool<C>) -> Self {
        Self {
            origin,
            origin_uri,
            connection_timeout: pool.connection_timeout,
            http2: pool.http2,
            state: StdRwLock::new(HostPoolState {
                connections: Vec::new(),
                detached: false,
            }),
            connector: pool.connector.clone(),
            shutdown: pool.shutdown.clone(),
            close_registry: pool.close_registry.clone(),
            reaper_notify: pool.reaper_notify.clone(),
        }
    }

    fn max_concurrent_requests(&self) -> usize {
        effective_max_concurrent_requests(self.http2)
    }

    fn try_checkout_existing(connections: &[PooledConnection]) -> Option<Checkout> {
        for pooled in connections {
            if !pooled.is_live() {
                continue;
            }
            if let Some(permit) = pooled.try_acquire_permit() {
                return Some(match &pooled.conn {
                    ConnectionState::Ready(sender) => Checkout::Ready {
                        id: pooled.id,
                        sender: sender.clone(),
                        permit,
                    },
                    ConnectionState::Connecting(rx) => match &*rx.borrow() {
                        DialOutcome::Ready(sender) => Checkout::Ready {
                            id: pooled.id,
                            sender: sender.clone(),
                            permit,
                        },
                        _ => Checkout::Connecting {
                            id: pooled.id,
                            rx: rx.clone(),
                            permit,
                        },
                    },
                });
            }
        }
        None
    }

    fn checkout(self: &Arc<Self>) -> Option<Checkout> {
        {
            let state = self.state.read().unwrap();
            if state.detached {
                return None;
            }
            if let Some(checkout) = Self::try_checkout_existing(&state.connections) {
                return Some(checkout);
            }
        }

        let mut state = self.state.write().unwrap();
        if state.detached {
            return None;
        }
        // Evict closed/failed connections before checking capacity or dialing.
        state.connections.retain(PooledConnection::is_live);
        if let Some(checkout) = Self::try_checkout_existing(&state.connections) {
            return Some(checkout);
        }

        let id = ConnectionId::next();
        let (tx, rx) = watch::channel(DialOutcome::Pending);
        let (pooled, permit) = PooledConnection::new_connecting(
            id,
            self.max_concurrent_requests(),
            rx.clone(),
            self.reaper_notify.clone(),
        );
        let shared = pooled.shared.clone();
        state.connections.push(pooled);
        drop(state);

        self.spawn_connection(id, tx, shared);

        Some(Checkout::Connecting { id, rx, permit })
    }

    fn spawn_connection(
        self: &Arc<Self>,
        id: ConnectionId,
        tx: watch::Sender<DialOutcome>,
        shared: Arc<ConnShared>,
    ) {
        let weak_pool = Arc::downgrade(self);
        let connector = self.connector.clone();
        let origin = self.origin.clone();
        let origin_uri = self.origin_uri.clone();
        let connection_timeout = self.connection_timeout;
        let http2 = self.http2;
        let shutdown = self.shutdown.clone();
        let close_registry = self.close_registry.clone();

        tokio::spawn(async move {
            struct RemoveOnDrop<C: Connect> {
                pool: Weak<HostPool<C>>,
                id: ConnectionId,
                shared: Arc<ConnShared>,
            }
            impl<C: Connect> Drop for RemoveOnDrop<C> {
                fn drop(&mut self) {
                    self.shared.closed.store(true, Ordering::Release);
                    self.shared.limit_notify.notify_waiters();
                    if let Some(pool) = self.pool.upgrade() {
                        pool.remove(self.id);
                    }
                }
            }
            let _remove_guard = RemoveOnDrop {
                pool: weak_pool.clone(),
                id,
                shared: shared.clone(),
            };

            let (sender, conn) = match dial_http2(
                connector,
                origin_uri,
                connection_timeout,
                http2,
                shutdown.clone(),
                shared.clone(),
                close_registry,
            )
            .await
            {
                Ok(pair) => pair,
                Err(DialError::Aborted) => {
                    let _ = tx.send(DialOutcome::Aborted);
                    return;
                }
                Err(DialError::Connect(msg)) => {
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

            shared.update_peer_max_streams(conn.max_concurrent_send_streams());
            if let Some(pool) = weak_pool.upgrade() {
                pool.promote_ready(id, sender.clone());
            }
            let _ = tx.send(DialOutcome::Ready(sender));
            // Drop the watch sender immediately so its stored `SendRequest` is released once
            // waiting callers finish dialing; otherwise `conn` stays open after idle reaping
            // or connection retirement.
            drop(tx);

            drive_connection(conn, &origin, id, &shared, &shutdown).await;
        });
    }

    fn promote_ready(&self, id: ConnectionId, sender: H2SendRequest) {
        let mut state = self.state.write().unwrap();
        if let Some(entry) = state.connections.iter_mut().find(|c| c.id == id) {
            entry.conn = ConnectionState::Ready(sender);
        }
    }

    fn clear_and_detach(&self) {
        let mut state = self.state.write().unwrap();
        state.connections.clear();
        state.detached = true;
    }

    /// Reap connections idle for at least `idle_timeout` and return the earliest
    /// future deadline among remaining idle connections (`C13c`).
    fn reap_idle(&self, now: Instant, idle_timeout: Duration) -> Option<Instant> {
        let mut state = self.state.write().unwrap();
        let before = state.connections.len();
        let mut next_deadline: Option<Instant> = None;
        state.connections.retain(|conn| {
            if !conn.is_live() {
                return false;
            }
            if let Some(deadline) = conn.idle_deadline(idle_timeout) {
                if deadline <= now {
                    return false;
                }
                next_deadline = Some(match next_deadline {
                    Some(earliest) => earliest.min(deadline),
                    None => deadline,
                });
            }
            true
        });
        let reaped = before - state.connections.len();
        if reaped > 0 {
            tracing::debug!(
                origin = %self.origin,
                reaped,
                remaining = state.connections.len(),
                "reaped idle HTTP/2 connections"
            );
        }
        next_deadline
    }

    /// Atomically detach this host pool if it currently has no pooled connections.
    fn detach_if_empty(&self) -> bool {
        let Ok(mut state) = self.state.try_write() else {
            return false;
        };
        if state.connections.is_empty() {
            state.detached = true;
            true
        } else {
            false
        }
    }
}

/// Drive an established HTTP/2 connection and its `C13b` keep-alive PING loop until all handles
/// close, a PING times out, a transport error occurs, or client shutdown fires (`C12`).
async fn drive_connection<T>(
    mut conn: h2::client::Connection<T, Bytes>,
    origin: &str,
    id: ConnectionId,
    shared: &ConnShared,
    shutdown: &CancellationToken,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut ping_pong = conn.ping_pong().expect("h2 connection provides ping_pong");

    enum KeepAliveState {
        Idle,
        WaitingForInterval,
        WaitingForPong,
    }

    let mut ka_sleep = pin!(tokio::time::sleep(Duration::ZERO));
    let mut ka_state = if shared.has_active_requests() {
        ka_sleep
            .as_mut()
            .reset(Instant::now() + KEEP_ALIVE_INTERVAL);
        KeepAliveState::WaitingForInterval
    } else {
        KeepAliveState::Idle
    };

    let mut conn = pin!(conn);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            res = std::future::poll_fn(|cx| {
                let poll = conn.as_mut().poll(cx);
                shared.update_peer_max_streams(conn.max_concurrent_send_streams());
                poll
            }) => {
                if let Err(err) = res {
                    tracing::debug!(
                        origin = %origin,
                        connection = id.0,
                        err = %format_error_chain(&err),
                        "HTTP/2 connection closed"
                    );
                }
                break;
            }
            res = std::future::poll_fn(|cx| ping_pong.poll_pong(cx)),
                if matches!(ka_state, KeepAliveState::WaitingForPong) =>
            {
                match res {
                    Ok(_) => {
                        if shared.has_active_requests() {
                            ka_sleep
                                .as_mut()
                                .reset(Instant::now() + KEEP_ALIVE_INTERVAL);
                            ka_state = KeepAliveState::WaitingForInterval;
                        } else {
                            ka_state = KeepAliveState::Idle;
                        }
                    }
                    Err(err) => {
                        tracing::debug!(
                            origin = %origin,
                            connection = id.0,
                            err = %format_error_chain(&err),
                            "HTTP/2 keep-alive PING failed"
                        );
                        break;
                    }
                }
            }
            // C13b: placed after `conn` and `poll_pong` so an already-arrived PONG always wins
            // over the 10 s timeout.
            _ = &mut ka_sleep, if !matches!(ka_state, KeepAliveState::Idle) => {
                match ka_state {
                    KeepAliveState::Idle => {}
                    KeepAliveState::WaitingForInterval => {
                        if !shared.has_active_requests() {
                            ka_state = KeepAliveState::Idle;
                            continue;
                        }
                        let now = Instant::now();
                        let next_ping_at = shared.activity.last_read_at() + KEEP_ALIVE_INTERVAL;
                        if next_ping_at > now {
                            ka_sleep.as_mut().reset(next_ping_at);
                            continue;
                        }
                        if let Err(err) = ping_pong.send_ping(h2::Ping::opaque()) {
                            tracing::debug!(
                                origin = %origin,
                                connection = id.0,
                                err = %format_error_chain(&err),
                                "failed to send HTTP/2 keep-alive PING"
                            );
                            break;
                        }
                        ka_sleep.as_mut().reset(now + KEEP_ALIVE_TIMEOUT);
                        ka_state = KeepAliveState::WaitingForPong;
                    }
                    KeepAliveState::WaitingForPong => {
                        tracing::debug!(
                            origin = %origin,
                            connection = id.0,
                            "HTTP/2 keep-alive PING timed out; closing connection"
                        );
                        break;
                    }
                }
            }
            _ = shared.active_notify.notified(), if matches!(ka_state, KeepAliveState::Idle) => {
                if shared.has_active_requests() {
                    ka_sleep
                        .as_mut()
                        .reset(Instant::now() + KEEP_ALIVE_INTERVAL);
                    ka_state = KeepAliveState::WaitingForInterval;
                }
            }
        }
    }
}

fn effective_receive_windows(http2_config: Http2Config) -> (u32, u32) {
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

fn effective_max_concurrent_requests(http2_config: Http2Config) -> usize {
    let configured = http2_config
        .max_concurrent_requests
        .unwrap_or(DEFAULT_MAX_CONCURRENT_REQUESTS_PER_CONNECTION);
    if http2_config.connection_receive_window.is_none() {
        let (stream_window, conn_window) = effective_receive_windows(http2_config);
        let window_fit = (conn_window / stream_window).max(1) as usize;
        configured.min(window_fit)
    } else {
        configured
    }
}

async fn dial_http2<C: Connect>(
    mut connector: C,
    origin_uri: Uri,
    connection_timeout: Duration,
    http2_config: Http2Config,
    shutdown: CancellationToken,
    shared: Arc<ConnShared>,
    close_registry: CloseRegistry,
) -> Result<
    (
        H2SendRequest,
        h2::client::Connection<ManagedIo<TokioIo<C::Io>>, Bytes>,
    ),
    DialError,
> {
    let dial = async {
        futures_util::future::poll_fn(|cx| connector.poll_ready(cx))
            .await
            .map_err(|e| DialError::Connect(format_error_chain(e.into().as_ref())))?;
        let (slot, _reg) = close_registry.track(Box::pin(connector.call(origin_uri)));
        let io = CloseableFuture { slot, _reg }
            .await
            .ok_or(DialError::Aborted)?
            .map_err(|e| DialError::Connect(format_error_chain(e.into().as_ref())))?;
        let managed = ManagedIo::new(TokioIo::new(io), shared, &close_registry);
        let (stream_window, conn_window) = effective_receive_windows(http2_config);
        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(stream_window)
            .initial_connection_window_size(conn_window)
            .initial_max_send_streams(UNSET_PEER_MAX_STREAMS)
            .enable_push(false);
        builder
            .handshake::<_, Bytes>(managed)
            .await
            .map_err(|e| DialError::Connect(format_error_chain(&e)))
    };

    tokio::select! {
        biased;
        _ = shutdown.cancelled() => Err(DialError::Aborted),
        res = timeout(connection_timeout, dial) => match res {
            Ok(res) => res,
            Err(_) => Err(DialError::Connect("connection timed out".to_owned())),
        },
    }
}

async fn wait_for_dial(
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

struct PoolHosts<C> {
    closed: bool,
    map: HashMap<String, Arc<HostPool<C>>>,
}

pub(crate) struct Pool<C> {
    connection_timeout: Duration,
    http2: Http2Config,
    hosts: Arc<StdRwLock<PoolHosts<C>>>,
    connector: C,
    shutdown: CancellationToken,
    close_registry: CloseRegistry,
    reaper_notify: Arc<Notify>,
    reaper: OnceLock<AbortOnDropHandle<()>>,
}

impl<C> Drop for Pool<C> {
    fn drop(&mut self) {
        // Cancel any in-flight dials or live connection tasks if the last client/handle is
        // dropped without calling `S2::close()`.
        self.shutdown.cancel();
        self.close_registry.close_all();
    }
}

impl<C> Pool<C>
where
    C: Connect,
{
    pub(crate) fn new(
        connector: C,
        connection_timeout: Duration,
        http2: Http2Config,
        shutdown: CancellationToken,
    ) -> Self {
        let hosts = Arc::new(StdRwLock::new(PoolHosts {
            closed: false,
            map: HashMap::new(),
        }));

        Self {
            connection_timeout,
            http2,
            hosts,
            connector,
            shutdown,
            close_registry: CloseRegistry::default(),
            reaper_notify: Arc::new(Notify::new()),
            reaper: OnceLock::new(),
        }
    }

    fn ensure_reaper_started(&self) {
        self.reaper.get_or_init(|| {
            let hosts = self.hosts.clone();
            let shutdown = self.shutdown.clone();
            let notify = self.reaper_notify.clone();
            AbortOnDropHandle::new(tokio::spawn(async move {
                let mut shutdown_fut = pin!(shutdown.cancelled());
                loop {
                    let next_deadline = reap_idle_connections(&hosts, Instant::now(), IDLE_TIMEOUT);
                    match next_deadline {
                        Some(deadline) => {
                            // `IDLE_TIMEOUT` is uniform across all connections, so no newly-idle
                            // connection can expire earlier than `deadline`; sleep until then
                            // rather than waking on every request completion.
                            tokio::select! {
                                biased;
                                _ = &mut shutdown_fut => break,
                                _ = tokio::time::sleep_until(deadline) => {}
                            }
                        }
                        None => {
                            tokio::select! {
                                biased;
                                _ = &mut shutdown_fut => break,
                                _ = notify.notified() => {}
                            }
                        }
                    }
                }
            }))
        });
    }

    fn get_or_create_host_pool(
        &self,
        origin: &str,
        fallback_uri: &Uri,
    ) -> Result<Arc<HostPool<C>>, HttpError> {
        {
            let hosts = self.hosts.read().unwrap();
            if hosts.closed {
                return Err(HttpError::Closed);
            }
            if let Some(pool) = hosts.map.get(origin) {
                return Ok(pool.clone());
            }
        }
        let mut hosts = self.hosts.write().unwrap();
        if hosts.closed {
            return Err(HttpError::Closed);
        }
        Ok(hosts
            .map
            .entry(origin.to_owned())
            .or_insert_with(|| {
                let origin_uri = origin
                    .parse::<Uri>()
                    .unwrap_or_else(|_| fallback_uri.clone());
                Arc::new(HostPool::new(origin.to_owned(), origin_uri, self))
            })
            .clone())
    }

    fn checkout_for_origin(&self, uri: &Uri) -> Result<(Arc<HostPool<C>>, Checkout), HttpError> {
        with_origin_key(uri, |origin| {
            loop {
                let pool = self.get_or_create_host_pool(origin, uri)?;
                if let Some(checkout) = pool.checkout() {
                    return Ok((pool, checkout));
                }
                // The host pool was detached concurrently by the idle reaper or close(); loop to
                // re-check closed state or allocate a fresh host pool.
            }
        })
    }

    /// Acquire a ready HTTP/2 connection for `http_request`'s origin and send the initial request
    /// `HEADERS` atomically under `ConnShared::send_gate`.
    ///
    /// Phase 1 (`T7a`): connection establishment (DNS/TCP/TLS/H2 handshake) is bounded by
    /// `connection_timeout`, completely independent of `request_timeout`.
    /// Phase 2 (`T7b`): once the connection is dialed, a single `deadline` bounds waiting for
    /// initial peer `SETTINGS` (on concurrent cold callers #2+), `sender.poll_ready()`, sending
    /// request headers, receiving response headers, and unary body collection.
    /// Excess callers spill over cleanly to a new connection whenever peer
    /// `SETTINGS_MAX_CONCURRENT_STREAMS` is lower than our local cap (`C13a`), and stale idle
    /// connections are transparently evicted and redialed.
    async fn checkout_and_send(
        &self,
        http_request: http::Request<()>,
        end_of_stream: bool,
        request_timeout: Option<Duration>,
    ) -> Result<SentStream, HttpError> {
        let uri = http_request.uri().clone();
        'checkout: loop {
            if self.shutdown.is_cancelled() {
                return Err(HttpError::Closed);
            }
            let (pool, checkout) = self.checkout_for_origin(&uri)?;
            let (id, mut sender, mut permit, reused) = match checkout {
                Checkout::Ready { id, sender, permit } => (id, sender, permit, true),
                Checkout::Connecting { id, mut rx, permit } => {
                    let sender = match wait_for_dial(&mut rx, &self.shutdown).await {
                        Ok(sender) => sender,
                        Err(err) => {
                            pool.remove(id);
                            return Err(err);
                        }
                    };
                    (id, sender, permit, false)
                }
            };

            let shared = permit.shared.clone();
            let deadline = request_timeout.and_then(|d| Instant::now().checked_add(d));
            // Allow the first stream on a freshly dialed connection to send without waiting for
            // peer `SETTINGS` (0 extra RTT); concurrent cold callers wait for peer `SETTINGS` so
            // they spill over cleanly if `SETTINGS_MAX_CONCURRENT_STREAMS` is lower (`C13a`).
            let may_send_before_settings = shared.peer_settings_seen.load(Ordering::Acquire)
                || shared.try_claim_initial_stream();

            let err = loop {
                let mut limit_notified = pin!(shared.limit_notify.notified());
                limit_notified.as_mut().enable();
                if permit.try_release_if_over_limit() {
                    continue 'checkout;
                }

                if !may_send_before_settings
                    && !shared.peer_settings_seen.load(Ordering::Acquire)
                    && !shared.closed.load(Ordering::Acquire)
                {
                    if with_deadline(deadline, limit_notified.as_mut())
                        .await
                        .is_err()
                    {
                        pool.retire(id);
                        return Err(HttpError::Timeout);
                    }
                    continue;
                }

                let ready_fut = std::future::poll_fn(|cx| sender.poll_ready(cx));
                let step = async {
                    tokio::select! {
                        biased;
                        res = ready_fut => Some(res),
                        () = limit_notified.as_mut() => None,
                    }
                };
                match with_deadline(deadline, step).await {
                    Ok(Some(Ok(()))) => {
                        let _send_guard = shared.send_gate.lock().unwrap();
                        if permit.try_release_if_over_limit() {
                            continue 'checkout;
                        }
                        let mut noop_cx = Context::from_waker(Waker::noop());
                        match sender.poll_ready(&mut noop_cx) {
                            Poll::Ready(Ok(())) => {
                                let weak: Weak<dyn RetireTarget> =
                                    Arc::downgrade(&(pool as Arc<dyn RetireTarget>));
                                let retire_handle = RetireHandle::new(weak, id);
                                let (resp_fut, send_stream) = sender
                                    .send_request(http_request, end_of_stream)
                                    .map_err(|err| {
                                        if is_dead_connection_h2_error(&err) {
                                            retire_handle.retire();
                                        }
                                        HttpError::Transport(err)
                                    })?;
                                return Ok(SentStream {
                                    resp_fut,
                                    send_stream: (!end_of_stream).then(|| ResetOnDrop(send_stream)),
                                    permit,
                                    retire_handle,
                                    deadline,
                                });
                            }
                            Poll::Pending => continue,
                            Poll::Ready(Err(err)) => break err,
                        }
                    }
                    Ok(Some(Err(err))) => break err,
                    Ok(None) => continue,
                    Err(_) => {
                        pool.retire(id);
                        return Err(HttpError::Timeout);
                    }
                }
            };

            pool.remove(id);
            drop(permit);
            if reused {
                tracing::debug!(
                    origin = %pool.origin,
                    connection = id.0,
                    err = %format_error_chain(&err),
                    "evicted stale pooled HTTP/2 connection; redialing"
                );
                continue 'checkout;
            }
            return Err(HttpError::Transport(err));
        }
    }

    async fn run_guarded<T, Fut>(&self, fut: Fut) -> Result<T, HttpError>
    where
        Fut: Future<Output = Result<T, HttpError>>,
    {
        if self.shutdown.is_cancelled() {
            return Err(HttpError::Closed);
        }
        self.ensure_reaper_started();
        let shutdown = self.shutdown.clone();
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => Err(HttpError::Closed),
            res = fut => res,
        }
    }
}

fn reap_idle_connections<C: Connect>(
    hosts: &StdRwLock<PoolHosts<C>>,
    now: Instant,
    idle_timeout: Duration,
) -> Option<Instant> {
    let pools: Vec<Arc<HostPool<C>>> = {
        let hosts = hosts.read().unwrap();
        hosts.map.values().cloned().collect()
    };

    let mut next_deadline: Option<Instant> = None;
    for pool in &pools {
        if let Some(deadline) = pool.reap_idle(now, idle_timeout) {
            next_deadline = Some(match next_deadline {
                Some(earliest) => earliest.min(deadline),
                None => deadline,
            });
        }
    }

    hosts
        .write()
        .unwrap()
        .map
        .retain(|_, pool| !pool.detach_if_empty());

    next_deadline
}

async fn drive_full_body(
    send_stream: &mut h2::SendStream<Bytes>,
    remaining: &mut Bytes,
    sent: Option<&AtomicBool>,
) {
    while !remaining.is_empty() {
        let want = remaining.len().min(H2_SEND_CHUNK_BYTES);
        let Ok(Some(cap)) = h2_next_capacity(send_stream, want).await else {
            return;
        };
        let take = remaining.len().min(cap);
        let chunk = remaining.split_to(take);
        let eos = remaining.is_empty();
        if send_stream.send_data(chunk, eos).is_err() {
            return;
        }
        if let Some(flag) = sent {
            flag.store(true, Ordering::Release);
        }
    }
}

async fn execute_unary_on_stream(
    sent_stream: SentStream,
    mut remaining: Bytes,
    sent: Option<Arc<AtomicBool>>,
) -> Result<UnaryResponse, HttpError> {
    let SentStream {
        mut resp_fut,
        mut send_stream,
        permit: _permit,
        retire_handle,
        deadline,
    } = sent_stream;

    let mut body_done = remaining.is_empty();
    let send_phase = async {
        loop {
            tokio::select! {
                biased;
                res = &mut resp_fut => return res,
                () = async {
                    drive_full_body(
                        send_stream
                            .as_mut()
                            .expect("non-empty unary body has open send_stream")
                            .stream_mut(),
                        &mut remaining,
                        sent.as_deref(),
                    )
                    .await
                }, if !body_done => {
                    body_done = true;
                }
            }
        }
    };

    let response = with_deadline(deadline, send_phase)
        .await
        .map_err(|_| {
            retire_handle.retire();
            HttpError::Timeout
        })?
        .map_err(|err| {
            if is_dead_connection_h2_error(&err) {
                retire_handle.retire();
            }
            HttpError::Transport(err)
        })?;

    let (parts, recv) = response.into_parts();
    let bytes = if parts.status.is_success() {
        let collect = async {
            let mut collect_fut = pin!(collect_h2_recv_body(recv, MAX_RESPONSE_BYTES, None));
            loop {
                tokio::select! {
                    biased;
                    res = &mut collect_fut => return res,
                    () = async {
                        drive_full_body(
                            send_stream
                                .as_mut()
                                .expect("non-empty unary body has open send_stream")
                                .stream_mut(),
                            &mut remaining,
                            sent.as_deref(),
                        )
                        .await
                    }, if !body_done => {
                        body_done = true;
                    }
                }
            }
        };
        let collect_res = with_deadline(deadline, collect)
            .await
            .unwrap_or(Err(CollectBodyError::Timeout));
        let bytes = collect_res.map_err(|err| match err {
            CollectBodyError::Timeout => {
                retire_handle.retire();
                HttpError::Timeout
            }
            CollectBodyError::TooLarge => HttpError::ResponseTooLarge(MAX_RESPONSE_BYTES),
            CollectBodyError::Transport(h2_err) => {
                if is_dead_connection_h2_error(&h2_err) {
                    retire_handle.retire();
                }
                HttpError::Transport(h2_err)
            }
        })?;
        // Dropping `send_stream` (`ResetOnDrop`) is a no-op once both directions are closed and
        // flushed (`h2 0.4.21` `send.rs:245`), and clears any still-queued outbound `DATA` if the
        // peer completed an early 2xx response (`T10`).
        drop(send_stream);
        decompress_body(&parts.headers, bytes, MAX_RESPONSE_BYTES)?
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
    })
}

async fn init_streaming_on_stream(sent_stream: SentStream) -> Result<StreamingResponse, HttpError> {
    let SentStream {
        resp_fut,
        send_stream,
        permit,
        retire_handle,
        deadline,
    } = sent_stream;

    let response = with_deadline(deadline, resp_fut)
        .await
        .map_err(|_| {
            retire_handle.retire();
            HttpError::Timeout
        })?
        .map_err(|err| {
            if is_dead_connection_h2_error(&err) {
                retire_handle.retire();
            }
            HttpError::Transport(err)
        })?;

    let (parts, recv) = response.into_parts();
    Ok(StreamingResponse::new(
        parts.status,
        parts.headers,
        recv,
        send_stream,
        permit,
        retire_handle,
        deadline,
    ))
}

#[async_trait]
impl<C> RequestExecutor for Pool<C>
where
    C: Connect,
{
    async fn execute_unary(&self, request: Request) -> Result<UnaryResponse, HttpError> {
        let (remaining, sent) = match request.body.0 {
            BodyInner::Empty => (Bytes::new(), None),
            BodyInner::Full { bytes, sent } => (bytes, sent),
            BodyInner::Bidi => {
                return Err(HttpError::RequestBuild(
                    "bidirectional body cannot be used for unary requests".into(),
                ));
            }
        };
        let end_of_stream = remaining.is_empty();
        let content_length = (!end_of_stream).then_some(remaining.len());
        let http_request = build_http_request(
            request.method,
            &request.uri,
            request.headers,
            content_length,
        )?;
        self.run_guarded(async {
            let sent_stream = self
                .checkout_and_send(http_request, end_of_stream, request.timeout)
                .await?;
            execute_unary_on_stream(sent_stream, remaining, sent).await
        })
        .await
    }

    async fn init_streaming(&self, request: Request) -> Result<StreamingResponse, HttpError> {
        let is_bidi = match request.body.0 {
            BodyInner::Empty => false,
            BodyInner::Bidi => true,
            BodyInner::Full { .. } => {
                return Err(HttpError::RequestBuild(
                    "full body cannot be used for streaming requests".into(),
                ));
            }
        };
        let http_request = build_http_request(request.method, &request.uri, request.headers, None)?;
        self.run_guarded(async {
            let sent_stream = self
                .checkout_and_send(http_request, !is_bidi, request.timeout)
                .await?;
            init_streaming_on_stream(sent_stream).await
        })
        .await
    }

    fn close(&self) {
        self.shutdown.cancel();
        let pools: Vec<_> = {
            let mut hosts = self.hosts.write().unwrap();
            hosts.closed = true;
            hosts.map.drain().map(|(_, pool)| pool).collect()
        };
        for pool in pools {
            pool.clear_and_detach();
        }
        // C12: synchronously tear down all live/handshaking sockets and abort dial tasks before
        // `S2::close()` returns.
        self.close_registry.close_all();
    }
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll},
    };

    use hyper_util::rt::TokioIo;
    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    use rustls::client::danger::ServerCertVerifier;
    use tokio::io::DuplexStream;

    use super::*;

    const TEST_ORIGIN: &str = "http://localhost:8080";

    #[derive(Clone)]
    struct DuplexH2Connector {
        dials: Arc<AtomicUsize>,
        active_connections: Arc<AtomicUsize>,
        conn_closed: Arc<Notify>,
        server_handles: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
        dial_delay: Duration,
        stall_error_body: bool,
        max_concurrent_streams: Option<u32>,
    }

    impl DuplexH2Connector {
        fn new() -> Self {
            Self {
                dials: Arc::new(AtomicUsize::new(0)),
                active_connections: Arc::new(AtomicUsize::new(0)),
                conn_closed: Arc::new(Notify::new()),
                server_handles: Arc::new(Mutex::new(Vec::new())),
                dial_delay: Duration::ZERO,
                stall_error_body: false,
                max_concurrent_streams: None,
            }
        }

        fn abort_servers(&self) {
            for handle in self.server_handles.lock().unwrap().drain(..) {
                handle.abort();
            }
        }

        async fn wait_active_connections(&self, expected: usize) {
            while self.active_connections.load(Ordering::SeqCst) != expected {
                let notified = self.conn_closed.notified();
                if self.active_connections.load(Ordering::SeqCst) == expected {
                    break;
                }
                notified.await;
            }
        }
    }

    struct ActiveConnGuard {
        active: Arc<AtomicUsize>,
        closed: Arc<Notify>,
    }

    impl Drop for ActiveConnGuard {
        fn drop(&mut self) {
            self.active.fetch_sub(1, Ordering::SeqCst);
            self.closed.notify_waiters();
        }
    }

    impl Service<Uri> for DuplexH2Connector {
        type Response = TokioIo<DuplexStream>;
        type Error = std::io::Error;
        type Future =
            Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _dst: Uri) -> Self::Future {
            let dials = self.dials.clone();
            let active_connections = self.active_connections.clone();
            let conn_closed = self.conn_closed.clone();
            let server_handles = self.server_handles.clone();
            let dial_delay = self.dial_delay;
            let stall_error_body = self.stall_error_body;
            let max_concurrent_streams = self.max_concurrent_streams;
            Box::pin(async move {
                dials.fetch_add(1, Ordering::SeqCst);
                if !dial_delay.is_zero() {
                    tokio::time::sleep(dial_delay).await;
                }
                let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                let task = tokio::spawn(async move {
                    let mut builder = h2::server::Builder::new();
                    if let Some(limit) = max_concurrent_streams {
                        builder.max_concurrent_streams(limit);
                    }
                    let Ok(mut conn) = builder.handshake(server_io).await else {
                        return;
                    };
                    active_connections.fetch_add(1, Ordering::SeqCst);
                    conn_closed.notify_waiters();
                    let _guard = ActiveConnGuard {
                        active: active_connections,
                        closed: conn_closed,
                    };
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let path = req.uri().path();
                        if stall_error_body {
                            let resp = http::Response::builder()
                                .status(StatusCode::PRECONDITION_FAILED)
                                .body(())
                                .unwrap();
                            if let Ok(mut send) = respond.send_response(resp, false) {
                                tokio::spawn(async move {
                                    let _ = std::future::poll_fn(|cx| send.poll_reset(cx)).await;
                                });
                            }
                        } else if path == "/stall-headers" {
                            // Never send response headers (simulates silent blackhole).
                            tokio::spawn(async move {
                                let _keep_open = respond;
                                std::future::pending::<()>().await;
                            });
                        } else if path == "/stall-ok-body" {
                            let resp = http::Response::builder()
                                .status(StatusCode::OK)
                                .body(())
                                .unwrap();
                            if let Ok(mut send) = respond.send_response(resp, false) {
                                tokio::spawn(async move {
                                    let _ = std::future::poll_fn(|cx| send.poll_reset(cx)).await;
                                });
                            }
                        } else {
                            let resp = http::Response::builder()
                                .status(StatusCode::OK)
                                .body(())
                                .unwrap();
                            if let Ok(mut send) = respond.send_response(resp, false) {
                                let _ = send.send_data(Bytes::from_static(b"ok"), true);
                            }
                        }
                    }
                });
                server_handles.lock().unwrap().push(task.abort_handle());
                Ok(TokioIo::new(client_io))
            })
        }
    }

    fn test_pool_with(connector: DuplexH2Connector, http2: Http2Config) -> Pool<DuplexH2Connector> {
        Pool::new(
            connector,
            Duration::from_secs(3),
            http2,
            CancellationToken::new(),
        )
    }

    fn test_pool() -> Pool<DuplexH2Connector> {
        test_pool_with(DuplexH2Connector::new(), Http2Config::new())
    }

    fn host_connection_count<C: Connect>(pool: &Pool<C>, origin: &str) -> usize {
        let hosts = pool.hosts.read().unwrap();
        match hosts.map.get(origin) {
            Some(pool) => pool.state.read().unwrap().connections.len(),
            None => 0,
        }
    }

    async fn checkout_permit(
        pool: &Pool<DuplexH2Connector>,
        origin: &str,
    ) -> (ConnectionId, RequestPermit) {
        let uri: Uri = origin.parse().unwrap();
        let (_host_pool, checkout) = pool.checkout_for_origin(&uri).unwrap();
        match checkout {
            Checkout::Ready { id, permit, .. } => (id, permit),
            Checkout::Connecting { id, mut rx, permit } => {
                wait_for_dial(&mut rx, &pool.shutdown).await.unwrap();
                (id, permit)
            }
        }
    }

    #[test]
    fn default_headers_preserve_multiple_values_and_sensitive_flags_on_wire_request() {
        let mut headers = HeaderMap::new();
        headers.append("x-tag", HeaderValue::from_static("first"));
        let mut second = HeaderValue::from_static("second");
        second.set_sensitive(true);
        headers.append("x-tag", second);
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));

        let request = RequestBuilder::get("http://example.test".parse().unwrap())
            .header("x-tag", "replaced")
            .headers(&headers)
            .build()
            .unwrap();
        let cloned = request.try_clone().unwrap();
        let http = build_http_request(cloned.method, &cloned.uri, cloned.headers, None).unwrap();
        let values = http.headers().get_all("x-tag").iter().collect::<Vec<_>>();
        assert_eq!(values.len(), 2);
        assert_eq!(values[0], "first");
        assert_eq!(values[1], "second");
        assert!(values[1].is_sensitive());
        assert_eq!(http.headers()[CONTENT_ENCODING], "gzip");
    }

    #[test]
    fn uri_query_and_origin_normalization() {
        let base: Uri = "https://example.com".parse().unwrap();
        assert_eq!(
            uri_with_path(
                &base,
                format!("v1/access-tokens/{}", urlencoding::encode("a/b?c d")),
            ),
            "https://example.com/v1/access-tokens/a%2Fb%3Fc%20d"
        );

        #[derive(serde::Serialize)]
        struct Params<'a> {
            prefix: &'a str,
        }
        let req = RequestBuilder::get("https://example.com/v1/streams?limit=1".parse().unwrap())
            .query(&Params { prefix: "a/b c" })
            .build()
            .unwrap();
        assert_eq!(
            req.uri,
            "https://example.com/v1/streams?limit=1&prefix=a%2Fb+c"
        );

        for (raw, expected) in [
            ("HTTP://Example.COM:80/v1", "http://example.com"),
            ("http://example.com/v1", "http://example.com"),
            ("HTTPS://A.S2.DEV:443/v1", "https://a.s2.dev"),
            ("https://a.s2.dev:8443/v1", "https://a.s2.dev:8443"),
        ] {
            let r = RequestBuilder::get(raw.parse().unwrap()).build().unwrap();
            assert_eq!(with_origin_key(&r.uri, str::to_owned), expected);
        }
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    fn test_rustls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    #[cfg(all(not(feature = "rustls-aws-lc-rs"), feature = "rustls-ring"))]
    fn test_rustls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[test]
    fn default_connector_accepts_explicit_crypto_provider_for_insecure_tls() {
        let connector = default_connector(None, true, Some(test_rustls_crypto_provider()));
        assert!(connector.is_ok());
    }

    #[cfg(all(
        any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"),
        any(feature = "rustls-native-roots", feature = "rustls-webpki-roots"),
    ))]
    #[test]
    fn default_connector_builds_verified_tls_connector() {
        let connector = default_connector(None, false, Some(test_rustls_crypto_provider()));
        assert!(connector.is_ok());
    }

    #[cfg(all(
        any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"),
        not(feature = "rustls-native-roots"),
        not(feature = "rustls-webpki-roots"),
    ))]
    #[test]
    fn default_connector_errors_without_any_root_store_feature() {
        let err = default_connector(None, false, Some(test_rustls_crypto_provider()))
            .err()
            .unwrap();
        assert!(
            err.to_string()
                .contains("no TLS root certificates configured"),
            "unexpected error: {err}"
        );
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[test]
    fn no_verifier_uses_configured_provider_signature_schemes() {
        let provider = test_rustls_crypto_provider();
        let verifier = NoVerifier {
            rustls_crypto_provider: provider.clone(),
        };

        assert_eq!(
            verifier.supported_verify_schemes(),
            provider
                .signature_verification_algorithms
                .supported_schemes()
        );
    }

    // spec: r1 C13, C13a
    #[tokio::test]
    async fn pool_capacity_spillover_release_and_host_isolation() {
        assert_eq!(DEFAULT_MAX_CONCURRENT_REQUESTS_PER_CONNECTION, 50);
        let pool = test_pool();
        let mut permits = Vec::new();
        for _ in 0..DEFAULT_MAX_CONCURRENT_REQUESTS_PER_CONNECTION {
            permits.push(checkout_permit(&pool, TEST_ORIGIN).await.1);
        }
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);

        // Releasing one permit frees capacity on the existing connection without dialing.
        permits.pop();
        permits.push(checkout_permit(&pool, TEST_ORIGIN).await.1);
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);

        // Exceeding capacity spills over onto a second connection.
        permits.push(checkout_permit(&pool, TEST_ORIGIN).await.1);
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 2);

        // Separate origins maintain independent pools.
        let other_origin = "https://other-host";
        let _other = checkout_permit(&pool, other_origin).await.1;
        assert_eq!(host_connection_count(&pool, other_origin), 1);
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 2);
    }

    // spec: r1 C13
    #[tokio::test]
    async fn retire_evicts_only_targeted_connection_preserving_siblings() {
        let http2 = Http2Config::new().with_max_concurrent_requests(1);
        let connector = DuplexH2Connector::new();
        let pool = test_pool_with(connector.clone(), http2);
        let (id1, p1) = checkout_permit(&pool, TEST_ORIGIN).await;
        let (id2, p2) = checkout_permit(&pool, TEST_ORIGIN).await;
        assert_ne!(id1, id2);
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 2);
        assert_eq!(connector.active_connections.load(Ordering::SeqCst), 2);

        let uri: Uri = TEST_ORIGIN.parse().unwrap();
        let host_pool = pool.get_or_create_host_pool(TEST_ORIGIN, &uri).unwrap();
        host_pool.retire(id1);
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);

        // Dropping the retired connection's last permit/sender closes its underlying socket.
        drop(p1);
        connector.wait_active_connections(1).await;

        // Freeing the healthy sibling's permit allows reusing it rather than dialing a new one.
        drop(p2);
        let (id3, p3) = checkout_permit(&pool, TEST_ORIGIN).await;
        assert_eq!(id3, id2);
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);
        drop(p3);
    }

    // spec: r1 C13c
    #[tokio::test(start_paused = true)]
    async fn reaper_removes_idle_connections_at_90s() {
        let connector = DuplexH2Connector::new();
        let pool = test_pool_with(connector.clone(), Http2Config::new());
        let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
            .build()
            .unwrap();
        let resp = pool.execute_unary(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);
        assert_eq!(connector.active_connections.load(Ordering::SeqCst), 1);

        // Just before 90s: still pooled and open.
        tokio::time::advance(IDLE_TIMEOUT - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);
        assert_eq!(connector.active_connections.load(Ordering::SeqCst), 1);

        // At 90s: reaped promptly and the underlying connection closes.
        tokio::time::advance(Duration::from_secs(2)).await;
        connector.wait_active_connections(0).await;
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 0);
        assert!(!pool.hosts.read().unwrap().map.contains_key(TEST_ORIGIN));
    }

    // spec: r1 T7a, T7b
    #[tokio::test(start_paused = true)]
    async fn connection_timeout_is_separate_from_request_timeout() {
        let mut connector = DuplexH2Connector::new();
        connector.dial_delay = Duration::from_millis(300);
        // connection_timeout (1s) > dial_delay (300ms) > request_timeout (100ms):
        // Phase 1 dial must NOT trigger request_timeout.
        let pool = Pool::new(
            connector,
            Duration::from_secs(1),
            Http2Config::new(),
            CancellationToken::new(),
        );
        let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
            .timeout(Duration::from_millis(100))
            .build()
            .unwrap();
        let resp = pool.execute_unary(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Now dial_delay (500ms) > connection_timeout (100ms) with huge request_timeout (10s):
        // must fail with HttpError::Connect (not HttpError::Timeout).
        let mut slow_connector = DuplexH2Connector::new();
        slow_connector.dial_delay = Duration::from_millis(500);
        let pool = Pool::new(
            slow_connector,
            Duration::from_millis(100),
            Http2Config::new(),
            CancellationToken::new(),
        );
        let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let err = pool.execute_unary(req).await.err().unwrap();
        assert!(
            matches!(err, HttpError::Connect(ref m) if m.contains("timed out")),
            "expected Connect timeout, got {err:?}"
        );
    }

    // spec: r1 E2
    #[tokio::test(start_paused = true)]
    async fn stalled_non_2xx_error_body_preserves_status_for_unary_and_streaming() {
        let mut connector = DuplexH2Connector::new();
        connector.stall_error_body = true;
        let pool = test_pool_with(connector, Http2Config::new());

        // Unary: 412 headers arrive, body stalls past request_timeout -> preserves 412 with empty
        // body.
        let unary_req = RequestBuilder::post("http://localhost:8080/append".parse().unwrap())
            .timeout(Duration::from_millis(50))
            .build()
            .unwrap();
        let unary_resp = pool.execute_unary(unary_req).await.unwrap();
        assert_eq!(unary_resp.status(), StatusCode::PRECONDITION_FAILED);
        assert!(unary_resp.into_bytes().is_empty());

        // Streaming: 412 headers arrive, error-body collection stalls -> preserves 412 with empty
        // body.
        let stream_req = RequestBuilder::post("http://localhost:8080/append".parse().unwrap())
            .timeout(Duration::from_millis(50))
            .build()
            .unwrap();
        let stream_resp = pool.init_streaming(stream_req).await.unwrap();
        assert_eq!(stream_resp.status(), StatusCode::PRECONDITION_FAILED);
        let (bytes, _retire) = stream_resp.into_bytes_with_retire_handle().await;
        assert!(bytes.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn request_timeout_retires_stalled_connection_so_next_request_redials() {
        for stall_path in ["/stall-headers", "/stall-ok-body"] {
            let connector = DuplexH2Connector::new();
            let pool = test_pool_with(connector.clone(), Http2Config::new());

            // Warm connection #1.
            let ok_req = RequestBuilder::get("http://localhost:8080/ok".parse().unwrap())
                .timeout(Duration::from_millis(50))
                .build()
                .unwrap();
            assert_eq!(
                pool.execute_unary(ok_req).await.unwrap().status(),
                StatusCode::OK
            );
            assert_eq!(connector.dials.load(Ordering::SeqCst), 1);
            assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);

            // Timed-out request on connection #1 must retire it from the pool.
            let stalled_req = RequestBuilder::get(
                format!("http://localhost:8080{stall_path}")
                    .parse()
                    .unwrap(),
            )
            .timeout(Duration::from_millis(50))
            .build()
            .unwrap();
            let err = pool.execute_unary(stalled_req).await.err().unwrap();
            assert!(matches!(err, HttpError::Timeout), "{stall_path}: {err:?}");
            assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 0);

            // Subsequent request must dial a fresh connection (#2) instead of reusing #1.
            let retry_req = RequestBuilder::get("http://localhost:8080/ok".parse().unwrap())
                .timeout(Duration::from_millis(50))
                .build()
                .unwrap();
            assert_eq!(
                pool.execute_unary(retry_req).await.unwrap().status(),
                StatusCode::OK
            );
            assert_eq!(connector.dials.load(Ordering::SeqCst), 2);
            pool.close();
        }
    }

    #[tokio::test]
    async fn dropping_pool_cancels_in_flight_dial() {
        #[derive(Clone)]
        struct HangingDialConnector {
            started: Arc<Notify>,
            dropped: Arc<Notify>,
        }

        struct DropSignal(Arc<Notify>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }

        impl tower_service::Service<Uri> for HangingDialConnector {
            type Response = TokioIo<DuplexStream>;
            type Error = std::io::Error;
            type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

            fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, _uri: Uri) -> Self::Future {
                let started = self.started.clone();
                let dropped = self.dropped.clone();
                Box::pin(async move {
                    let _guard = DropSignal(dropped);
                    started.notify_one();
                    std::future::pending().await
                })
            }
        }

        let started = Arc::new(Notify::new());
        let dropped = Arc::new(Notify::new());
        let connector = HangingDialConnector {
            started: started.clone(),
            dropped: dropped.clone(),
        };
        let pool = Pool::new(
            connector,
            Duration::from_secs(30),
            Http2Config::new(),
            CancellationToken::new(),
        );
        let req = RequestBuilder::get("http://localhost:8080/ok".parse().unwrap())
            .build()
            .unwrap();
        {
            let req_fut = pool.execute_unary(req);
            tokio::pin!(req_fut);

            tokio::select! {
                _ = &mut req_fut => unreachable!("hanging dial should not finish"),
                _ = started.notified() => {}
            }
        }

        // Drop the pool without calling `close()`.
        let dropped_fut = dropped.notified();
        tokio::pin!(dropped_fut);
        dropped_fut.as_mut().enable();
        drop(pool);

        timeout(Duration::from_secs(1), dropped_fut)
            .await
            .expect("in-flight dial should be cancelled immediately when Pool drops");
    }

    #[test]
    fn compress_body_skips_empty_body_and_roundtrips() {
        for compression in [Compression::Gzip, Compression::Zstd] {
            let (body, enc) = compress_body(Body::empty(), compression).unwrap();
            assert!(enc.is_none());
            assert!(matches!(body.0, BodyInner::Empty));

            let payload = b"hello world hello world hello world".to_vec();
            let (compressed, enc) =
                compress_body(Body::from(payload.clone()), compression).unwrap();
            let enc = enc.expect("encoding header");
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_ENCODING, enc);
            let raw = Bytes::copy_from_slice(compressed.as_bytes().unwrap());
            let decoded = decompress_body(&headers, raw.clone(), MAX_RESPONSE_BYTES).unwrap();
            assert_eq!(decoded.as_ref(), payload.as_slice());

            let err = decompress_body(&headers, raw, payload.len() - 1).unwrap_err();
            assert!(matches!(err, HttpError::ResponseTooLarge(n) if n == payload.len() - 1));
        }
    }

    #[test]
    fn decompress_zstd_enforces_window_log_max() {
        let encode_with_window_log = |window_log: u32, payload: &[u8]| -> Bytes {
            let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
            encoder.window_log(window_log).unwrap();
            encoder.write_all(payload).unwrap();
            Bytes::from(encoder.finish().unwrap())
        };

        let payload = b"bounded zstd window test payload";
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static("zstd"));

        let within_limit = encode_with_window_log(24, payload);
        let decoded = decompress_body(&headers, within_limit, MAX_RESPONSE_BYTES).unwrap();
        assert_eq!(decoded.as_ref(), payload);

        let exceeds_limit = encode_with_window_log(25, payload);
        let err = decompress_body(&headers, exceeds_limit, MAX_RESPONSE_BYTES).unwrap_err();
        assert!(
            matches!(err, HttpError::ResponseCompression(_)),
            "expected ResponseCompression error for window_log=25, got {err:?}"
        );
    }

    #[tokio::test]
    async fn collect_bounded_body_enforces_limit_across_single_and_multiple_frames() {
        // Empty stream.
        let empty = collect_bounded_stream(
            futures_util::stream::empty::<Result<Bytes, std::convert::Infallible>>(),
            8,
            None,
        )
        .await
        .ok()
        .unwrap();
        assert!(empty.is_empty());

        // Single-frame exact boundary succeeds; one byte over fails.
        let exact = collect_bounded_stream(
            futures_util::stream::iter([Ok::<_, std::convert::Infallible>(Bytes::from_static(
                b"12345678",
            ))]),
            8,
            None,
        )
        .await
        .ok()
        .unwrap();
        assert_eq!(exact.as_ref(), b"12345678");
        assert!(matches!(
            collect_bounded_stream(
                futures_util::stream::iter([Ok::<_, std::convert::Infallible>(
                    Bytes::from_static(b"123456789",)
                )]),
                8,
                None,
            )
            .await,
            Err(CollectBodyError::TooLarge)
        ));

        // Multi-frame stream: exact limit succeeds, +1 byte fails.
        let ok_stream = futures_util::stream::iter([
            Ok::<_, std::convert::Infallible>(Bytes::from_static(b"abcd")),
            Ok(Bytes::new()),
            Ok(Bytes::from_static(b"efgh")),
        ]);
        let combined = collect_bounded_stream(ok_stream, 8, None)
            .await
            .ok()
            .unwrap();
        assert_eq!(combined.as_ref(), b"abcdefgh");

        let over_stream = futures_util::stream::iter([
            Ok::<_, std::convert::Infallible>(Bytes::from_static(b"abcd")),
            Ok(Bytes::from_static(b"efghi")),
        ]);
        assert!(matches!(
            collect_bounded_stream(over_stream, 8, None).await,
            Err(CollectBodyError::TooLarge)
        ));
    }

    #[test]
    fn resolve_rustls_crypto_provider_errors_when_all_sources_missing() {
        let err = resolve_rustls_crypto_provider_with(None, None, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("no rustls crypto provider configured"),
            "unexpected error: {err}"
        );
        assert!(
            crate::types::S2Config::new("test-token")
                .rustls_crypto_provider
                .is_none()
        );
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[test]
    fn resolve_rustls_crypto_provider_precedence_order() {
        let explicit = test_rustls_crypto_provider();
        let process = test_rustls_crypto_provider();
        let feature = test_rustls_crypto_provider();

        // 1. Explicit S2Config provider wins over process default and feature fallback.
        let chosen = resolve_rustls_crypto_provider_with(
            Some(explicit.clone()),
            Some(process.clone()),
            Some(feature.clone()),
        )
        .unwrap();
        assert!(Arc::ptr_eq(&chosen, &explicit));

        // 2. Process-global default wins over compile-time feature fallback.
        let chosen =
            resolve_rustls_crypto_provider_with(None, Some(process.clone()), Some(feature.clone()))
                .unwrap();
        assert!(Arc::ptr_eq(&chosen, &process));

        // 3. Compile-time feature fallback is used when neither explicit nor process default is
        //    set.
        let chosen =
            resolve_rustls_crypto_provider_with(None, None, Some(feature.clone())).unwrap();
        assert!(Arc::ptr_eq(&chosen, &feature));

        // S2Config::new leaves the explicit provider unset so process defaults are honored, while
        // still resolving cleanly via the compile-time feature fallback.
        let config = crate::types::S2Config::new("test-token");
        assert!(config.rustls_crypto_provider.is_none());
        assert!(resolve_rustls_crypto_provider(config.rustls_crypto_provider).is_ok());
    }

    // spec: r1 C13d
    #[test]
    fn effective_receive_windows_auto_scale_unset_connection_window() {
        const MIB: u32 = 1024 * 1024;

        // Defaults stay 4 MiB stream / 256 MiB connection.
        assert_eq!(
            effective_receive_windows(Http2Config::new()),
            (4 * MIB, 256 * MIB)
        );

        // Raising max_concurrent_requests without setting connection_receive_window scales up.
        let cfg = Http2Config::new().with_max_concurrent_requests(100);
        assert_eq!(effective_receive_windows(cfg), (4 * MIB, 400 * MIB));

        // Raising stream_receive_window without setting connection_receive_window scales up.
        let cfg = Http2Config::new().with_stream_receive_window(16 * MIB);
        assert_eq!(effective_receive_windows(cfg), (16 * MIB, 800 * MIB));

        // Scaling clamps to HTTP/2's 2^31 - 1 ceiling without overflowing, and effective
        // per-connection concurrency clamps to keep auto-sized windows isolated (`C13d`).
        let cfg = Http2Config::new()
            .with_max_concurrent_requests(100)
            .with_stream_receive_window(64 * MIB);
        assert_eq!(
            effective_receive_windows(cfg),
            (64 * MIB, Http2Config::MAX_RECEIVE_WINDOW)
        );
        assert_eq!(effective_max_concurrent_requests(cfg), 31);

        // Explicit connection_receive_window validated per C13d is honored verbatim.
        let cfg = Http2Config::new()
            .with_max_concurrent_requests(16)
            .with_connection_receive_window(64 * MIB);
        assert_eq!(effective_receive_windows(cfg), (4 * MIB, 64 * MIB));
        assert_eq!(effective_max_concurrent_requests(cfg), 16);
    }

    // spec: r1 C13a
    #[tokio::test]
    async fn pool_spills_over_when_peer_advertises_lower_max_concurrent_streams() {
        let mut connector = DuplexH2Connector::new();
        connector.max_concurrent_streams = Some(1);
        let pool = Arc::new(test_pool_with(
            connector.clone(),
            Http2Config::new().with_max_concurrent_requests(50),
        ));

        // Complete one fast request so the first connection processes the server's initial
        // SETTINGS(MAX_CONCURRENT_STREAMS = 1) frame.
        let warmup = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
            .build()
            .unwrap();
        assert_eq!(
            pool.execute_unary(warmup).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(connector.dials.load(Ordering::SeqCst), 1);

        // Wait until the connection driver publishes peer_max_streams == 1.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let observed = {
                    let hosts = pool.hosts.read().unwrap();
                    hosts.map.get(TEST_ORIGIN).and_then(|host| {
                        host.state
                            .read()
                            .unwrap()
                            .connections
                            .first()
                            .map(|c| c.shared.peer_max_streams.load(Ordering::Relaxed))
                    })
                };
                if observed == Some(1) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("connection driver should observe peer SETTINGS_MAX_CONCURRENT_STREAMS=1");

        // Occupy the single stream on connection 1 with a stalled request.
        let stalled_pool = pool.clone();
        let stalled_task = tokio::spawn(async move {
            let req = RequestBuilder::get("http://localhost:8080/stall-headers".parse().unwrap())
                .build()
                .unwrap();
            let _ = stalled_pool.execute_unary(req).await;
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let active = {
                    let hosts = pool.hosts.read().unwrap();
                    hosts.map.get(TEST_ORIGIN).and_then(|host| {
                        host.state
                            .read()
                            .unwrap()
                            .connections
                            .first()
                            .map(|c| c.shared.permits.lock().unwrap().active_requests)
                    })
                };
                if active == Some(1) {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("stalled request should occupy connection 1");

        // A second concurrent request must spill over to a 2nd connection and succeed immediately.
        let req2 = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let resp2 = pool.execute_unary(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        assert_eq!(connector.dials.load(Ordering::SeqCst), 2);

        stalled_task.abort();
        pool.close();
    }

    // spec: r1 C13a
    #[tokio::test]
    async fn cold_pool_spills_over_when_peer_advertises_lower_max_concurrent_streams() {
        let mut connector = DuplexH2Connector::new();
        connector.max_concurrent_streams = Some(1);
        connector.dial_delay = Duration::from_millis(20);
        let pool = Arc::new(test_pool_with(
            connector.clone(),
            Http2Config::new().with_max_concurrent_requests(50),
        ));

        // Start three concurrent requests (two long-lived stalled streams + one fast request) on a
        // COLD pool without any barrier. All three share conn 1 while dialing; once peer
        // `SETTINGS_MAX_CONCURRENT_STREAMS = 1` arrives, excess callers must spill over to new
        // connections rather than stranding behind a stalled stream inside h2.
        let p1 = pool.clone();
        let req1 = tokio::spawn(async move {
            let req = RequestBuilder::get("http://localhost:8080/stall-headers".parse().unwrap())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let _ = p1.execute_unary(req).await;
        });
        let p2 = pool.clone();
        let req2 = tokio::spawn(async move {
            let req = RequestBuilder::get("http://localhost:8080/stall-headers".parse().unwrap())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let _ = p2.execute_unary(req).await;
        });
        let p3 = pool.clone();
        let req3 = tokio::spawn(async move {
            let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap();
            p3.execute_unary(req).await
        });

        let resp3 = tokio::time::timeout(Duration::from_secs(2), req3)
            .await
            .expect("fast cold-pool request must spill over instead of stranding behind stalled streams")
            .unwrap()
            .expect("fast cold-pool request must succeed");
        assert_eq!(resp3.status(), StatusCode::OK);
        assert!(
            connector.dials.load(Ordering::SeqCst) >= 2,
            "excess cold-pool callers must spill over to additional connections"
        );

        req1.abort();
        req2.abort();
        pool.close();
    }

    #[test]
    fn connecting_entry_is_not_live_after_dial_sender_dropped() {
        let (tx, rx) = watch::channel(DialOutcome::Pending);
        let (pooled, _permit) =
            PooledConnection::new_connecting(ConnectionId::next(), 10, rx, Arc::new(Notify::new()));
        assert!(pooled.is_live());
        drop(tx);
        assert!(!pooled.is_live());
    }

    #[tokio::test]
    async fn large_request_timeout_does_not_panic_and_evicts_multiple_stale_connections() {
        // 1. `Duration::MAX` request_timeout must not panic on `Instant::now() + d`.
        let connector = DuplexH2Connector::new();
        let pool = test_pool_with(connector.clone(), Http2Config::new());
        let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
            .timeout(Duration::MAX)
            .build()
            .unwrap();
        let resp = pool.execute_unary(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        pool.close();

        // 2. When multiple idle pooled connections die on the server side, the pool evicts all of
        //    them and dials a fresh healthy connection for the next request.
        let connector = DuplexH2Connector::new();
        let pool = test_pool_with(
            connector.clone(),
            Http2Config::new().with_max_concurrent_requests(1),
        );

        let (id1, p1) = checkout_permit(&pool, TEST_ORIGIN).await;
        let (id2, p2) = checkout_permit(&pool, TEST_ORIGIN).await;
        assert_ne!(id1, id2);
        drop(p1);
        drop(p2);
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 2);
        connector.wait_active_connections(2).await;

        connector.abort_servers();
        connector.wait_active_connections(0).await;
        while host_connection_count(&pool, TEST_ORIGIN) > 0 {
            tokio::task::yield_now().await;
        }

        let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
            .build()
            .unwrap();
        let resp = pool.execute_unary(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(connector.dials.load(Ordering::SeqCst), 3);
        pool.close();
    }

    #[test]
    fn with_origin_key_and_uri_helpers_preserve_normalization() {
        let cases = [
            ("https://Example.COM:443/v1/x", "https://example.com"),
            ("HTTP://Example.COM:80/v1/x", "http://example.com"),
            ("https://Example.COM:8443/v1/x", "https://example.com:8443"),
            ("http://[::1]:8080/v1/x", "http://[::1]:8080"),
            ("https://[::1]:443/v1/x", "https://[::1]"),
        ];
        for (raw, expected) in cases {
            let uri: Uri = raw.parse().unwrap();
            let got = with_origin_key(&uri, str::to_owned);
            assert_eq!(got, expected);
        }

        // Long hostnames exceeding the 256-byte stack fast path fall back cleanly to String.
        let long_host = "a".repeat(260);
        let long_uri: Uri = format!("https://{long_host}:9000/v1/x").parse().unwrap();
        assert_eq!(
            with_origin_key(&long_uri, str::to_owned),
            format!("https://{long_host}:9000")
        );

        let base: Uri = "https://example.com:8443".parse().unwrap();
        assert_eq!(
            uri_with_path(&base, "/v1/streams"),
            "https://example.com:8443/v1/streams"
        );
        assert_eq!(
            uri_with_path(&base, "v1/streams"),
            "https://example.com:8443/v1/streams"
        );
        assert_eq!(
            uri_with_path(&base, "//v1/streams"),
            "https://example.com:8443/v1/streams"
        );
        let with_q1 = uri_with_query(&uri_with_path(&base, "/v1/streams"), "a=1").unwrap();
        assert_eq!(with_q1, "https://example.com:8443/v1/streams?a=1");
        let with_q2 = uri_with_query(&with_q1, "b=2").unwrap();
        assert_eq!(with_q2, "https://example.com:8443/v1/streams?a=1&b=2");
    }

    #[test]
    fn shrink_if_excess_slack_reduces_only_when_above_threshold() {
        let mut oversized = Vec::with_capacity(64 * 1024);
        oversized.extend_from_slice(&[0xAB; 512]);
        assert!(oversized.capacity() >= 64 * 1024);
        shrink_if_excess_slack(&mut oversized, 4096);
        assert!(
            oversized.capacity() < 4096,
            "expected capacity to shrink, got {}",
            oversized.capacity()
        );

        let mut within_budget = Vec::with_capacity(4096);
        within_budget.extend_from_slice(&[0xCD; 2048]);
        let before = within_budget.capacity();
        shrink_if_excess_slack(&mut within_budget, 4096);
        assert_eq!(within_budget.capacity(), before);
    }

    // spec: r1 C12
    #[test]
    fn close_registry_serializes_concurrent_close_all() {
        use std::sync::{Barrier, Condvar, Mutex};

        struct SlowClose {
            entered: Arc<Barrier>,
            release: Arc<(Mutex<bool>, Condvar)>,
            finished: Arc<AtomicBool>,
        }

        impl ForceClose for SlowClose {
            fn force_close(&self) {
                self.entered.wait();
                let (lock, cvar) = &*self.release;
                let mut done = lock.lock().unwrap();
                while !*done {
                    done = cvar.wait(done).unwrap();
                }
                self.finished.store(true, Ordering::SeqCst);
            }
        }

        let registry = CloseRegistry::default();
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let finished = Arc::new(AtomicBool::new(false));
        let _id = registry.register(Arc::new(SlowClose {
            entered: entered.clone(),
            release: release.clone(),
            finished: finished.clone(),
        }));

        let first = std::thread::spawn({
            let registry = registry.clone();
            move || registry.close_all()
        });
        entered.wait();

        // A second concurrent close_all() must block until the first finishes tearing down the
        // registered resource.
        let second = std::thread::spawn({
            let registry = registry.clone();
            let finished = finished.clone();
            move || {
                registry.close_all();
                assert!(
                    finished.load(Ordering::SeqCst),
                    "concurrent close_all() returned before teardown finished"
                );
            }
        });

        // Give `second` a brief moment to contend on `teardown_lock`, then release `first`.
        std::thread::sleep(Duration::from_millis(15));
        assert!(!finished.load(Ordering::SeqCst));
        {
            let (lock, cvar) = &*release;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }
        first.join().unwrap();
        second.join().unwrap();
    }

    // spec: r1 C13b
    #[test]
    fn h2_frame_boundary_tracker_marks_only_complete_frames() {
        let mut tracker = H2FrameBoundaryTracker::default();

        // 0-length frame (e.g. SETTINGS ACK): incomplete until byte 9 arrives.
        let empty_frame = [0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00];
        for b in &empty_frame[..8] {
            assert!(!tracker.advance(&[*b]));
        }
        assert!(tracker.advance(&empty_frame[8..9]));

        // Frame with 5-byte payload dribbled 1 byte at a time: only the final payload byte counts.
        let mut frame = [0u8; 14];
        frame[2] = 5; // length = 5
        for b in &frame[..13] {
            assert!(!tracker.advance(&[*b]));
        }
        assert!(tracker.advance(&frame[13..14]));

        // Two frames coalesced + 4 bytes of a third incomplete frame: returns true once, leaves
        // the third frame's partial header buffered accurately.
        let mut burst = Vec::new();
        burst.extend_from_slice(&empty_frame);
        burst.extend_from_slice(&frame);
        burst.extend_from_slice(&empty_frame[..4]);
        assert!(tracker.advance(&burst));
        // Finishing the remaining 5 bytes of the third frame completes it.
        assert!(!tracker.advance(&empty_frame[4..8]));
        assert!(tracker.advance(&empty_frame[8..9]));
    }
}
