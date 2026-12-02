use std::{
    collections::HashMap,
    future::Future,
    io::{Read as _, Write as _},
    pin::{Pin, pin},
    sync::{
        Arc, Mutex, RwLock as StdRwLock, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use flate2::{Compression as FlateCompression, bufread::MultiGzDecoder, write::GzEncoder};
use futures_core::Stream;
use futures_util::StreamExt;
use http::{
    HeaderMap, Method, StatusCode, Uri, Version,
    header::{
        CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue, TE,
        TRANSFER_ENCODING, UPGRADE,
    },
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
use tower_service::Service;

use crate::{
    cancel::CancellationToken,
    types::{Compression, Http2Config, RootCerts, TlsConfig},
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
pub(crate) const H2_SEND_CHUNK_BYTES: usize = 16 * 1024;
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

/// Format an `h2::Error` without exposing peer-supplied `GOAWAY` debug data (`L3`).
pub(crate) fn format_h2_error(err: &h2::Error) -> String {
    if err.is_go_away() {
        let dir = if err.is_remote() {
            "received"
        } else if err.is_library() {
            "detected"
        } else {
            "sent"
        };
        return match err.reason() {
            Some(reason) => format!("HTTP/2 connection error {dir}: {reason}"),
            None => format!("HTTP/2 connection error {dir}"),
        };
    }
    format_error_chain(err)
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
    #[error("transport error before sending request: {0}")]
    Unsent(h2::Error),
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
    Full(Bytes),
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

    fn as_bytes(&self) -> Option<&[u8]> {
        match &self.0 {
            BodyInner::Empty => Some(&[]),
            BodyInner::Full(bytes) => Some(bytes),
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
        Self(BodyInner::Full(Bytes::from(data)))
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
            BodyInner::Full(bytes) => Body(BodyInner::Full(bytes.clone())),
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

    #[cfg(all(test, feature = "_hidden"))]
    pub(crate) fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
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
    err.is_io()
        || err.is_go_away()
        || (!err.is_reset() && err.reason().is_some())
        // `h2 0.4.21` does not expose a dedicated predicate for `UserError::OverflowedStreamId`.
        || err.to_string().contains("stream ID overflowed")
}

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
/// Tracks capacity at the actual HTTP/2 send window boundary (`Terms: Sent`, `A1`). Holds a
/// [`ResetOnDrop`] through half-close (`T6a`) and drop so any unsent `DATA` still queued in `h2`
/// is cleared when the attempt ends (`T10`, `C13a`).
pub(crate) struct H2SendStream {
    inner: ResetOnDrop,
    writable: bool,
    _permit: Arc<RequestPermit>,
}

impl H2SendStream {
    fn new(inner: ResetOnDrop, permit: Arc<RequestPermit>) -> Self {
        Self {
            inner,
            writable: true,
            _permit: permit,
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        self.writable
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
        self.writable = false;
    }

    /// Half-close the request stream with an empty `END_STREAM` frame (`T6a`), releasing unused
    /// reserved capacity while retaining [`ResetOnDrop`] until the attempt ends so any still-queued
    /// outbound `DATA` is cleared if the response terminates early (`T10`).
    pub(crate) fn close_gracefully(&mut self) {
        if self.writable {
            self.writable = false;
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

    pub(crate) fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Collect the body of a non-2xx streaming response (`E2`).
    ///
    /// Once non-2xx headers have arrived, a timeout or dead-connection read failure retires the
    /// connection, and any read, size-limit, or decompression failure falls back to empty bytes
    /// so [`ServerError`](crate::error::ServerError) preserves the HTTP status instead of turning
    /// e.g. `404` or `412` into a retryable timeout.
    pub(crate) async fn into_bytes_with_retire_handle(self) -> (Bytes, RetireHandle) {
        // Declare `_permit` before `recv` and `send` so both HTTP/2 stream directions drop and
        // reset before the pool slot is released on early exit or cancellation (`T10`, `C13a`).
        let Self {
            permit: _permit,
            status,
            headers,
            recv,
            mut send,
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
                err = %format_h2_error(&err),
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

/// `tokio::io` wrapper placed directly beneath `h2::client::Connection` to record
/// [`ReadActivity`] on real inbound connection reads (`C13b`), never on locally buffered
/// `RecvStream` dequeues.
struct ActivityIo<T> {
    io: T,
    shared: Arc<ConnShared>,
}

impl<T: AsyncRead + Unpin> AsyncRead for ActivityIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let res = Pin::new(&mut this.io).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.shared.activity.touch();
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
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
    tls: &TlsConfig,
) -> Result<HttpsConnector<HttpConnector>, std::io::Error> {
    let mut connector = HttpConnector::new();
    connector.enforce_http(false);
    connector.set_nodelay(true);
    if let Some(timeout) = connect_timeout {
        connector.set_connect_timeout(Some(timeout));
    }
    let rustls_crypto_provider = resolve_rustls_crypto_provider(tls.crypto_provider.clone())?;

    if tls.insecure_skip_cert_verification {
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

    build_https_connector_with_roots(rustls_crypto_provider, &tls.root_certs, connector)
}

fn build_https_connector_with_roots(
    rustls_crypto_provider: Arc<rustls::crypto::CryptoProvider>,
    root_certs: &RootCerts,
    connector: HttpConnector,
) -> Result<HttpsConnector<HttpConnector>, std::io::Error> {
    let builder = match root_certs {
        RootCerts::Custom(store) => {
            if store.is_empty() {
                return Err(std::io::Error::other(
                    "TLS root certificate store must not be empty",
                ));
            }
            let tls_config = rustls::ClientConfig::builder_with_provider(rustls_crypto_provider)
                .with_safe_default_protocol_versions()
                .map_err(std::io::Error::other)?
                .with_root_certificates(Arc::clone(store))
                .with_no_client_auth();
            HttpsConnectorBuilder::new().with_tls_config(tls_config)
        }
        #[cfg(feature = "rustls-native-roots")]
        RootCerts::Native => {
            HttpsConnectorBuilder::new().with_provider_and_native_roots(rustls_crypto_provider)?
        }
        #[cfg(feature = "rustls-webpki-roots")]
        RootCerts::Webpki => HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(rustls_crypto_provider)
            .map_err(std::io::Error::other)?,
        RootCerts::Default => {
            #[cfg(all(feature = "rustls-native-roots", feature = "rustls-webpki-roots"))]
            {
                match HttpsConnectorBuilder::new()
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
                }
            }
            #[cfg(all(feature = "rustls-native-roots", not(feature = "rustls-webpki-roots")))]
            {
                HttpsConnectorBuilder::new()
                    .with_provider_and_native_roots(rustls_crypto_provider)?
            }
            #[cfg(all(not(feature = "rustls-native-roots"), feature = "rustls-webpki-roots"))]
            {
                HttpsConnectorBuilder::new()
                    .with_provider_and_webpki_roots(rustls_crypto_provider)
                    .map_err(std::io::Error::other)?
            }
            #[cfg(all(
                not(feature = "rustls-native-roots"),
                not(feature = "rustls-webpki-roots")
            ))]
            {
                let _ = (rustls_crypto_provider, connector);
                return Err(std::io::Error::other(
                    "no TLS root certificates configured; enable the `rustls-native-roots` or \
                     `rustls-webpki-roots` feature on `s2-sdk`, or configure \
                     `TlsConfig::with_root_cert_store(...)`",
                ));
            }
        }
    };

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
                 TlsConfig::with_crypto_provider(...) or install a \
                 process-global provider with \
                 s2_sdk::types::CryptoProvider::install_default",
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

/// Strip RFC 9113 §8.2.2 connection-specific headers that `h2` rejects with `MalformedHeaders`.
pub(crate) fn strip_connection_headers(headers: &mut HeaderMap) {
    const CONNECTION_HEADERS: [HeaderName; 4] = [
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-connection"),
        TRANSFER_ENCODING,
        UPGRADE,
    ];
    for header in &CONNECTION_HEADERS {
        headers.remove(header);
    }
    if headers.contains_key(TE) {
        let all_trailers = headers
            .get_all(TE)
            .iter()
            .all(|v| v.to_str().is_ok_and(|s| s.eq_ignore_ascii_case("trailers")));
        if all_trailers {
            // `h2` checks `te == "trailers"` case-sensitively; normalize valid case variants.
            if headers.get_all(TE).iter().any(|v| v != "trailers") {
                headers.insert(TE, HeaderValue::from_static("trailers"));
            }
        } else {
            headers.remove(TE);
        }
    }
    if let http::header::Entry::Occupied(entry) = headers.entry(CONNECTION) {
        let (_, values) = entry.remove_entry_mult();
        let values: Vec<_> = values.collect();
        for value in values {
            if let Ok(contents) = value.to_str() {
                for name in contents.split(',') {
                    let name = name.trim();
                    if !name.is_empty() {
                        headers.remove(name);
                    }
                }
            }
        }
    }
}

fn build_http_request(
    method: Method,
    uri: &Uri,
    mut headers: HeaderMap,
    content_length: Option<usize>,
) -> Result<http::Request<()>, HttpError> {
    strip_connection_headers(&mut headers);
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

    let mut buf = [0u8; 256];
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    let written = match port {
        Some(p) => write!(cursor, "{scheme}://{host}:{p}"),
        None => write!(cursor, "{scheme}://{host}"),
    };
    if written.is_ok() {
        let len = cursor.position() as usize;
        buf[..len].make_ascii_lowercase();
        let s = std::str::from_utf8(&buf[..len])
            .expect("ASCII-lowercased scheme, host, and port are valid UTF-8");
        return f(s);
    }

    let mut owned = match port {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    };
    owned.make_ascii_lowercase();
    f(&owned)
}

fn shrink_if_excess_slack(buf: &mut Vec<u8>, max_slack: usize) {
    if buf.capacity().saturating_sub(buf.len()) > max_slack {
        buf.shrink_to_fit();
    }
}

const UNARY_COMPRESSION_THRESHOLD_BYTES: usize = 1024;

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
    if data.len() < UNARY_COMPRESSION_THRESHOLD_BYTES {
        return Ok((body, None));
    }
    let (mut compressed, encoding) = match compression {
        Compression::None => unreachable!(),
        Compression::Gzip => {
            let initial_capacity = data.len() + (data.len() >> 8) + 64;
            let mut encoder = GzEncoder::new(
                Vec::with_capacity(initial_capacity),
                FlateCompression::fast(),
            );
            encoder
                .write_all(data)
                .map_err(|e| HttpError::RequestCompression(e.to_string()))?;
            let compressed = encoder
                .finish()
                .map_err(|e| HttpError::RequestCompression(e.to_string()))?;
            (compressed, HeaderValue::from_static("gzip"))
        }
        Compression::Zstd => {
            let compressed = zstd::bulk::compress(data, 1)
                .map_err(|e| HttpError::RequestCompression(e.to_string()))?;
            (compressed, HeaderValue::from_static("zstd"))
        }
    };
    if compressed.len() >= data.len() {
        return Ok((body, None));
    }
    let max_slack = (compressed.len() / 8).max(4096);
    shrink_if_excess_slack(&mut compressed, max_slack);
    Ok((Body::from(compressed), Some(encoding)))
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
        other => {
            let _ = other;
            Err(HttpError::ResponseCompression(
                "unsupported content-encoding".to_owned(),
            ))
        }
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

/// Lock-free tracker of the most recent inbound connection read or idle-to-active transition on a
/// pooled connection for `C13b` keep-alive PING scheduling.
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
    retired: bool,
}

enum ConnTimer {
    Idle,
    WaitingForPing,
    WaitingForPong,
}

struct ConnShared {
    max_concurrent_requests: usize,
    permits: Mutex<PermitState>,
    activity: ReadActivity,
    active_notify: Notify,
    peer_max_streams: AtomicUsize,
    closed: AtomicBool,
}

impl ConnShared {
    fn has_active_requests(&self) -> bool {
        self.permits.lock().unwrap().active_requests > 0
    }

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

    /// Compute the next keep-alive (`C13b`) or idle-expiry (`C13c`) timer state and deadline,
    /// returning `None` if the connection has reached `IDLE_TIMEOUT`.
    ///
    /// Atomically marks the connection `retired` under `permits` on expiry so no concurrent
    /// checkout can acquire a permit on an expiring connection.
    fn next_timer(&self, now: Instant) -> Option<(ConnTimer, Instant)> {
        let mut state = self.permits.lock().unwrap();
        if state.active_requests == 0
            && let Some(since) = state.idle_since
        {
            let deadline = since + IDLE_TIMEOUT;
            if deadline <= now {
                state.retired = true;
                return None;
            }
            return Some((ConnTimer::Idle, deadline));
        }
        drop(state);
        Some((
            ConnTimer::WaitingForPing,
            self.activity.last_read_at() + KEEP_ALIVE_INTERVAL,
        ))
    }
}

struct RequestPermit(Arc<ConnShared>);

impl Drop for RequestPermit {
    fn drop(&mut self) {
        let mut state = self.0.permits.lock().unwrap();
        state.active_requests = state.active_requests.saturating_sub(1);
        if state.active_requests == 0 {
            state.idle_since = Some(Instant::now());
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

struct PooledConnection {
    id: ConnectionId,
    shared: Arc<ConnShared>,
    dial: watch::Receiver<DialOutcome>,
}

impl PooledConnection {
    fn new_connecting(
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
            activity: ReadActivity::new(),
            active_notify: Notify::new(),
            peer_max_streams: AtomicUsize::new(usize::MAX),
            closed: AtomicBool::new(false),
        });
        let permit = RequestPermit(shared.clone());
        (Self { id, shared, dial }, permit)
    }

    fn is_live(&self) -> bool {
        if self.shared.closed.load(Ordering::Acquire) {
            return false;
        }
        match &*self.dial.borrow() {
            DialOutcome::Pending => self.dial.has_changed().is_ok(),
            DialOutcome::Ready(_) => true,
            DialOutcome::Failed(_) | DialOutcome::Aborted => false,
        }
    }

    fn try_acquire_permit(&self) -> Option<RequestPermit> {
        let became_active = {
            let mut state = self.shared.permits.lock().unwrap();
            if state.retired || state.active_requests >= self.shared.effective_limit() {
                return None;
            }
            let was_idle = state.active_requests == 0;
            if was_idle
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
            was_idle
        };
        if became_active {
            self.shared.activity.touch();
            self.shared.active_notify.notify_one();
        }
        Some(RequestPermit(self.shared.clone()))
    }
}

struct Checkout {
    id: ConnectionId,
    rx: watch::Receiver<DialOutcome>,
    permit: RequestPermit,
    reused: bool,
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
    hosts: Weak<StdRwLock<PoolHosts<C>>>,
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
        let (removed, empty) = {
            let mut state = self.state.write().unwrap();
            let removed = state
                .connections
                .iter()
                .position(|conn| conn.id == id)
                .map(|pos| {
                    let removed = state.connections.remove(pos);
                    // Mark retired before releasing `state` (`HostPool.state ->
                    // ConnShared.permits`) so a concurrent `retire()` cannot observe `id` already
                    // gone while `retired` is still false (`T6`).
                    removed.shared.mark_retired();
                    removed
                });
            // Check emptiness even when `id` was already removed so a second concurrent remover
            // retries detachment if the first remover's `try_write()` bounced off this lock.
            (removed, !state.detached && state.connections.is_empty())
        };
        let did_remove = removed.is_some();
        drop(removed);
        if empty {
            detach_host_pool_if_empty(&self.hosts, &self.origin);
        }
        did_remove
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

impl<C> HostPool<C>
where
    C: Connect,
{
    fn new(origin: String, origin_uri: Uri, connector: C, pool: &Pool<C>) -> Self {
        Self {
            origin,
            origin_uri,
            connection_timeout: pool.connection_timeout,
            http2: pool.http2,
            state: StdRwLock::new(HostPoolState {
                connections: Vec::new(),
                detached: false,
            }),
            connector,
            shutdown: pool.shutdown.clone(),
            hosts: Arc::downgrade(&pool.hosts),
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
                // Only clone the `watch::Receiver` under `HostPool.state` — never clone
                // `H2SendRequest` here, because cloning `h2::client::SendRequest` acquires h2's
                // streams mutex and would invert locks with `S2::close()` called from an h2 waker
                // (`C11`, `C12`).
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
        // Evict closed/failed connections before checking capacity or dialing, dropping them
        // strictly outside `self.state` so `H2SendRequest::drop` never runs under the pool lock.
        let evicted: Vec<_> = state
            .connections
            .extract_if(.., |conn| !conn.is_live())
            .collect();
        if let Some(checkout) = Self::try_checkout_existing(&state.connections) {
            drop(state);
            drop(evicted);
            return Some(checkout);
        }

        let id = ConnectionId::next();
        let (tx, rx) = watch::channel(DialOutcome::Pending);
        let (pooled, permit) =
            PooledConnection::new_connecting(id, self.max_concurrent_requests(), rx.clone());
        let shared = pooled.shared.clone();
        state.connections.push(pooled);
        drop(state);
        drop(evicted);

        self.spawn_connection(id, tx, shared);

        Some(Checkout {
            id,
            rx,
            permit,
            reused: false,
        })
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

        tokio::spawn(async move {
            struct RemoveOnDrop<C: Connect> {
                pool: Weak<HostPool<C>>,
                id: ConnectionId,
                shared: Arc<ConnShared>,
            }
            impl<C: Connect> Drop for RemoveOnDrop<C> {
                fn drop(&mut self) {
                    self.shared.closed.store(true, Ordering::Release);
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

            if shutdown.is_cancelled() {
                let _ = tx.send(DialOutcome::Aborted);
                return;
            }
            shared.update_peer_max_streams(conn.max_concurrent_send_streams());
            let _ = tx.send(DialOutcome::Ready(sender));
            // Drop the watch sender immediately so the pooled `watch::Receiver` owns the stored
            // `SendRequest` and releases it once evicted or reaped.
            drop(tx);
            // Anchor the `C13b` keep-alive idle window at handshake completion, not dial start.
            shared.activity.touch();

            drive_connection(conn, &origin, id, &shared, &shutdown).await;
        });
    }

    fn clear_and_detach(&self) -> Vec<PooledConnection> {
        let mut state = self.state.write().unwrap();
        state.detached = true;
        let removed = std::mem::take(&mut state.connections);
        for conn in &removed {
            conn.shared.mark_retired();
        }
        removed
    }
}

fn detach_host_pool_if_empty<C>(hosts: &Weak<StdRwLock<PoolHosts<C>>>, origin: &str) {
    let Some(hosts) = hosts.upgrade() else {
        return;
    };
    let removed = {
        let mut hosts = hosts.write().unwrap();
        match hosts.map.get(origin) {
            Some(pool) if pool.detach_if_empty() => hosts.map.remove(origin),
            _ => None,
        }
    };
    // Drop outside `hosts.write()` so a re-entrant custom connector's `Drop` calling
    // `Pool::close()` cannot deadlock (`C12`).
    drop(removed);
}

/// Drive an established HTTP/2 connection, its `C13b` keep-alive PING loop, and its `C13c`
/// per-connection 90 s idle timeout until all handles close, idle/PING expiry fires, a transport
/// error occurs, or client shutdown fires (`C12`).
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
    let Some((mut timer_state, deadline)) = shared.next_timer(Instant::now()) else {
        return;
    };
    let mut timer_sleep = pin!(tokio::time::sleep_until(deadline));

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
                        err = %format_h2_error(&err),
                        "HTTP/2 connection closed"
                    );
                }
                break;
            }
            res = std::future::poll_fn(|cx| ping_pong.poll_pong(cx)),
                if matches!(timer_state, ConnTimer::WaitingForPong) =>
            {
                match res {
                    Ok(_) => match shared.next_timer(Instant::now()) {
                        Some((next_state, deadline)) => {
                            timer_state = next_state;
                            timer_sleep.as_mut().reset(deadline);
                        }
                        None => break,
                    },
                    Err(err) => {
                        tracing::debug!(
                            origin = %origin,
                            connection = id.0,
                            err = %format_h2_error(&err),
                            "HTTP/2 keep-alive PING failed"
                        );
                        break;
                    }
                }
            }
            // C13b / C13c: placed after `conn` and `poll_pong` so an already-arrived PONG always
            // wins over the 10 s timeout. Because `KEEP_ALIVE_INTERVAL` (20 s) < `IDLE_TIMEOUT`
            // (90 s), a connection going idle while waiting for a PING transitions to `Idle` on the
            // next tick and closes at the exact `idle_since + 90 s` deadline without per-request
            // wakeup overhead.
            _ = &mut timer_sleep => {
                let now = Instant::now();
                if matches!(timer_state, ConnTimer::WaitingForPong) {
                    tracing::debug!(
                        origin = %origin,
                        connection = id.0,
                        "HTTP/2 keep-alive PING timed out; closing connection"
                    );
                    break;
                }
                let Some((next_state, deadline)) = shared.next_timer(now) else {
                    tracing::debug!(
                        origin = %origin,
                        connection = id.0,
                        "reaped idle HTTP/2 connection"
                    );
                    break;
                };
                if matches!(
                    (&timer_state, &next_state),
                    (ConnTimer::WaitingForPing, ConnTimer::WaitingForPing)
                ) && deadline <= now
                {
                    if let Err(err) = ping_pong.send_ping(h2::Ping::opaque()) {
                        tracing::debug!(
                            origin = %origin,
                            connection = id.0,
                            err = %format_h2_error(&err),
                            "failed to send HTTP/2 keep-alive PING"
                        );
                        break;
                    }
                    timer_state = ConnTimer::WaitingForPong;
                    timer_sleep.as_mut().reset(now + KEEP_ALIVE_TIMEOUT);
                } else {
                    timer_state = next_state;
                    timer_sleep.as_mut().reset(deadline);
                }
            }
            _ = shared.active_notify.notified(), if matches!(timer_state, ConnTimer::Idle) => {
                if shared.has_active_requests() {
                    timer_state = ConnTimer::WaitingForPing;
                    timer_sleep
                        .as_mut()
                        .reset(shared.activity.last_read_at() + KEEP_ALIVE_INTERVAL);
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

async fn dial_http2<C: Connect>(
    mut connector: C,
    origin_uri: Uri,
    connection_timeout: Duration,
    http2_config: Http2Config,
    shutdown: CancellationToken,
    shared: Arc<ConnShared>,
) -> Result<
    (
        H2SendRequest,
        h2::client::Connection<ActivityIo<TokioIo<C::Io>>, Bytes>,
    ),
    DialError,
> {
    let dial = async {
        futures_util::future::poll_fn(|cx| connector.poll_ready(cx))
            .await
            .map_err(|e| DialError::Connect(format_error_chain(e.into().as_ref())))?;
        let io = connector
            .call(origin_uri)
            .await
            .map_err(|e| DialError::Connect(format_error_chain(e.into().as_ref())))?;
        let (stream_window, conn_window) = effective_receive_windows(http2_config);
        let mut builder = h2::client::Builder::new();
        builder
            .initial_window_size(stream_window)
            .initial_connection_window_size(conn_window)
            .enable_push(false);
        builder
            .handshake::<_, Bytes>(ActivityIo {
                io: TokioIo::new(io),
                shared,
            })
            .await
            .map_err(|e| DialError::Connect(format_h2_error(&e)))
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
    #[cfg(test)]
    inject_reused_send_error: Mutex<Option<h2::Error>>,
}

impl<C> Drop for Pool<C> {
    fn drop(&mut self) {
        // Cancel any in-flight dials or live connection tasks if the last client/handle is
        // dropped without calling `S2::close()`.
        self.shutdown.cancel();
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
            #[cfg(test)]
            inject_reused_send_error: Mutex::new(None),
        }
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
        // Clone outside the `hosts` write lock so a re-entrant custom connector's `Clone` or
        // `Drop` calling `S2::close()` cannot deadlock (`C12`).
        let connector = self.connector.clone();
        let mut hosts = self.hosts.write().unwrap();
        if hosts.closed {
            drop(hosts);
            drop(connector);
            return Err(HttpError::Closed);
        }
        if let Some(pool) = hosts.map.get(origin).cloned() {
            drop(hosts);
            drop(connector);
            return Ok(pool);
        }
        let origin_uri = origin
            .parse::<Uri>()
            .unwrap_or_else(|_| fallback_uri.clone());
        let pool = Arc::new(HostPool::new(
            origin.to_owned(),
            origin_uri,
            connector,
            self,
        ));
        hosts.map.insert(origin.to_owned(), pool.clone());
        Ok(pool)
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
        let mut http_request = Some(http_request);
        'checkout: loop {
            if self.shutdown.is_cancelled() {
                return Err(HttpError::Closed);
            }
            let (
                pool,
                Checkout {
                    id,
                    mut rx,
                    permit,
                    reused,
                },
            ) = self.checkout_for_origin(&uri)?;
            let mut sender = match wait_for_dial(&mut rx, &self.shutdown).await {
                Ok(sender) => sender,
                Err(err) => {
                    pool.remove(id);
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
            if let Err(err) = std::future::poll_fn(|cx| sender.poll_ready(cx)).await {
                pool.remove(id);
                drop(permit);
                if reused {
                    tracing::debug!(
                        origin = %pool.origin,
                        connection = id.0,
                        err = %format_h2_error(&err),
                        "evicted stale pooled HTTP/2 connection; redialing"
                    );
                    continue 'checkout;
                }
                return Err(HttpError::Unsent(err));
            }

            // Check retirement / peer stream cap and release `permits` BEFORE calling
            // `sender.send_request` so we never hold `ConnShared.permits` across h2's streams
            // mutex (`C11`, `C12`).
            let should_retry_checkout = {
                let state = permit.0.permits.lock().unwrap();
                state.retired || state.active_requests > permit.0.effective_limit()
            };
            if should_retry_checkout {
                drop(permit);
                continue 'checkout;
            }
            let req = if reused {
                clone_request_head(http_request.as_ref().expect("request head still available"))
            } else {
                http_request.take().expect("request head still available")
            };
            let send_res = {
                #[cfg(test)]
                let injected = if reused {
                    self.inject_reused_send_error.lock().unwrap().take()
                } else {
                    None
                };
                #[cfg(not(test))]
                let injected: Option<h2::Error> = None;
                match injected {
                    Some(err) => Err(err),
                    None => sender.send_request(req, end_of_stream),
                }
            };
            let (resp_fut, send_stream) = match send_res {
                Ok(pair) => pair,
                Err(err) => {
                    let dead = is_dead_connection_h2_error(&err);
                    if dead {
                        pool.remove(id);
                    }
                    if reused && dead {
                        drop(permit);
                        tracing::debug!(
                            origin = %pool.origin,
                            connection = id.0,
                            err = %format_h2_error(&err),
                            "evicted stale pooled HTTP/2 connection on send_request; redialing"
                        );
                        continue 'checkout;
                    }
                    return Err(HttpError::Unsent(err));
                }
            };
            let weak: Weak<dyn RetireTarget> = Arc::downgrade(&(pool as Arc<dyn RetireTarget>));
            let retire_handle = RetireHandle::new(weak, id);
            return Ok(SentStream {
                resp_fut,
                send_stream: (!end_of_stream).then(|| ResetOnDrop(send_stream)),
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
        if self.shutdown.is_cancelled() {
            return Err(HttpError::Closed);
        }
        let shutdown = self.shutdown.clone();
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => Err(HttpError::Closed),
            res = fut => {
                if self.shutdown.is_cancelled() {
                    Err(HttpError::Closed)
                } else {
                    res
                }
            }
        }
    }
}

fn clone_request_head(req: &http::Request<()>) -> http::Request<()> {
    debug_assert!(
        req.extensions().is_empty(),
        "SDK requests do not use http::Extensions"
    );
    let mut cloned = http::Request::new(());
    *cloned.method_mut() = req.method().clone();
    *cloned.uri_mut() = req.uri().clone();
    *cloned.version_mut() = req.version();
    *cloned.headers_mut() = req.headers().clone();
    cloned
}

async fn drive_full_body(send_stream: &mut h2::SendStream<Bytes>, remaining: &mut Bytes) {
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
    }
}

async fn drive_with_upload<F: Future>(
    fut: F,
    send_stream: &mut Option<ResetOnDrop>,
    remaining: &mut Bytes,
    body_done: &mut bool,
) -> F::Output {
    let mut fut = pin!(fut);
    loop {
        tokio::select! {
            biased;
            res = fut.as_mut() => return res,
            () = async {
                drive_full_body(
                    send_stream
                        .as_mut()
                        .expect("non-empty unary body has open send_stream")
                        .stream_mut(),
                    remaining,
                )
                .await
            }, if !*body_done => {
                *body_done = true;
            }
        }
    }
}

async fn await_h2_response<F, T>(
    deadline: Option<Instant>,
    retire_handle: &RetireHandle,
    fut: F,
) -> Result<T, HttpError>
where
    F: Future<Output = Result<T, h2::Error>>,
{
    with_deadline(deadline, fut)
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
        })
}

async fn execute_unary_on_stream(
    sent_stream: SentStream,
    mut remaining: Bytes,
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

    let mut body_done = remaining.is_empty();
    let response = await_h2_response(
        deadline,
        &retire_handle,
        drive_with_upload(resp_fut, &mut send_stream, &mut remaining, &mut body_done),
    )
    .await?;

    let (parts, recv) = response.into_parts();
    let bytes = if parts.status.is_success() {
        let collect_res = with_deadline(
            deadline,
            drive_with_upload(
                collect_h2_recv_body(recv, MAX_RESPONSE_BYTES, None),
                &mut send_stream,
                &mut remaining,
                &mut body_done,
            ),
        )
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
        let remaining = match request.body.0 {
            BodyInner::Empty => Bytes::new(),
            BodyInner::Full(bytes) => bytes,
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
            execute_unary_on_stream(sent_stream, remaining).await
        })
        .await
    }

    async fn init_streaming(&self, request: Request) -> Result<StreamingResponse, HttpError> {
        let is_bidi = match request.body.0 {
            BodyInner::Empty => false,
            BodyInner::Bidi => true,
            BodyInner::Full(_) => {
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
        let pools: Vec<_> = {
            let mut hosts = self.hosts.write().unwrap();
            hosts.closed = true;
            hosts.map.drain().map(|(_, pool)| pool).collect()
        };
        // C12: publish shutdown before detaching pooled handles so any concurrent in-flight
        // request classifies teardown as `HttpError::Closed` (`AbortedError`), never a retryable
        // `ConnectionLostError`.
        self.shutdown.cancel();
        let mut removed = Vec::new();
        for pool in &pools {
            removed.extend(pool.clear_and_detach());
        }
        // Drop `H2SendRequest`s and `HostPool`s off the caller's stack when running inside Tokio
        // so calling `S2::close()` from an `h2`-invoked custom waker cannot re-enter `h2`'s
        // streams mutex (`C12`).
        if (!removed.is_empty() || !pools.is_empty())
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                drop(removed);
                drop(pools);
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        sync::{
            OnceLock,
            atomic::{AtomicUsize, Ordering},
        },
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
        let (_host_pool, mut checkout) = pool.checkout_for_origin(&uri).unwrap();
        wait_for_dial(&mut checkout.rx, &pool.shutdown)
            .await
            .unwrap();
        (checkout.id, checkout.permit)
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
        let tls = TlsConfig::new()
            .with_insecure_skip_cert_verification(true)
            .with_crypto_provider(test_rustls_crypto_provider());
        let connector = default_connector(None, &tls);
        assert!(connector.is_ok());
    }

    // Self-signed test root CAs (valid 2020-01-01..2099-01-01) and a server leaf certificate
    // (SAN: IP:127.0.0.1, EKU: serverAuth) signed by TEST_CA_A_CERT_DER.
    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    const TEST_CA_A_CERT_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x3c, 0x30, 0x81, 0xe3, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x10,
        0x00, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x14,
        0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x74, 0x65, 0x73, 0x74,
        0x2d, 0x63, 0x61, 0x5f, 0x61, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31,
        0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30, 0x31,
        0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10,
        0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61, 0x5f,
        0x61, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x5e, 0xf8,
        0x85, 0x30, 0xca, 0xf4, 0x10, 0x9b, 0x0e, 0xb7, 0xd5, 0xf1, 0x44, 0x58, 0x0a, 0xbc, 0xa5,
        0x6b, 0x37, 0xd9, 0x83, 0xed, 0xb0, 0xae, 0xdf, 0xc5, 0xee, 0xcd, 0x29, 0x7c, 0x9b, 0x20,
        0x0c, 0x0d, 0xb3, 0x2a, 0x97, 0x7a, 0xe4, 0x86, 0xb6, 0x37, 0x8b, 0xaf, 0x95, 0xff, 0x7a,
        0xae, 0x6e, 0x1e, 0x02, 0x6a, 0x92, 0x00, 0xd5, 0xf6, 0x33, 0x9e, 0xcf, 0xff, 0xc1, 0xf0,
        0xb9, 0x8d, 0xa3, 0x23, 0x30, 0x21, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01,
        0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f,
        0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x58, 0x4a,
        0x11, 0x6e, 0xf2, 0x6e, 0x92, 0xd8, 0xf7, 0x7c, 0x45, 0x75, 0xcd, 0x2f, 0xde, 0xad, 0x6a,
        0x7f, 0x4b, 0x33, 0xaf, 0x63, 0x02, 0x68, 0x3d, 0x24, 0x41, 0xab, 0xf8, 0x43, 0xe3, 0x84,
        0x02, 0x21, 0x00, 0xe7, 0xf0, 0x02, 0x6e, 0x53, 0x73, 0x42, 0xbd, 0x20, 0x48, 0xf5, 0xb0,
        0x75, 0x12, 0x68, 0xcc, 0x61, 0x07, 0x4c, 0x74, 0x71, 0x33, 0x1e, 0xf4, 0xe8, 0x34, 0x5e,
        0xab, 0x4b, 0x42, 0xff, 0xc1,
    ];

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    const TEST_CA_B_CERT_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x3c, 0x30, 0x81, 0xe3, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x10,
        0x00, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x14,
        0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x74, 0x65, 0x73, 0x74,
        0x2d, 0x63, 0x61, 0x5f, 0x62, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31,
        0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30, 0x31,
        0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10,
        0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61, 0x5f,
        0x62, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xce, 0x14,
        0x22, 0xd3, 0xc7, 0xc8, 0x91, 0x32, 0xde, 0x8c, 0x8a, 0xfb, 0xa3, 0xce, 0x2a, 0x3e, 0x56,
        0x51, 0xf6, 0x8d, 0x5d, 0x86, 0xd8, 0x79, 0x78, 0x9d, 0x71, 0xd9, 0x7c, 0x8c, 0x3a, 0x6a,
        0x76, 0x6a, 0xe5, 0xd6, 0x0f, 0x7c, 0x1e, 0x16, 0xff, 0x06, 0x95, 0x8f, 0xf0, 0x03, 0xb5,
        0xbd, 0xd3, 0x19, 0xbb, 0xa4, 0x7a, 0xa4, 0xcb, 0x71, 0xe8, 0xa0, 0x2a, 0x94, 0x43, 0x2a,
        0xb2, 0xc6, 0xa3, 0x23, 0x30, 0x21, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01,
        0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f,
        0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x1d, 0xdc,
        0x9d, 0x82, 0xf0, 0x64, 0xd3, 0xa3, 0x27, 0x5a, 0x17, 0x75, 0x46, 0xa6, 0x35, 0xdc, 0xbb,
        0x2b, 0x40, 0xdd, 0x95, 0x95, 0x1d, 0x66, 0xb2, 0xa1, 0x61, 0xaf, 0x86, 0x95, 0x63, 0xf3,
        0x02, 0x21, 0x00, 0xfd, 0xbe, 0xcd, 0xe9, 0x55, 0xe2, 0x94, 0xbd, 0x57, 0x8f, 0x8e, 0x82,
        0x3b, 0xcd, 0x38, 0x2b, 0x29, 0xe8, 0x74, 0x1d, 0x92, 0x6f, 0x7b, 0x36, 0x62, 0x14, 0xbd,
        0x35, 0x84, 0x62, 0xe7, 0x96,
    ];

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    const TEST_SERVER_CERT_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x5f, 0x30, 0x82, 0x01, 0x06, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02,
        0x10, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
        0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x74, 0x65, 0x73,
        0x74, 0x2d, 0x63, 0x61, 0x5f, 0x61, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30,
        0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30,
        0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30,
        0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x31, 0x32, 0x37, 0x2e, 0x30, 0x2e, 0x30,
        0x2e, 0x31, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xb5,
        0x0b, 0x31, 0xcf, 0xe6, 0x0c, 0x38, 0xf5, 0x88, 0xcd, 0x37, 0x2b, 0xf2, 0x80, 0x6b, 0x4a,
        0xa1, 0x36, 0xe1, 0x58, 0x59, 0x9b, 0xc3, 0xd7, 0xcf, 0x03, 0x24, 0xe7, 0x3b, 0x3e, 0xe8,
        0x15, 0x4f, 0xf6, 0xe1, 0xa9, 0x6a, 0x4d, 0x6a, 0x48, 0xe2, 0xc9, 0x66, 0x75, 0x71, 0xa9,
        0x79, 0x43, 0xc8, 0x06, 0x7d, 0x6c, 0xbe, 0xfe, 0x18, 0xb8, 0x19, 0x6c, 0x8e, 0x65, 0xd3,
        0xa2, 0xd7, 0x27, 0xa3, 0x46, 0x30, 0x44, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01,
        0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01,
        0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04,
        0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x30, 0x0f,
        0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x08, 0x30, 0x06, 0x87, 0x04, 0x7f, 0x00, 0x00, 0x01,
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00,
        0x30, 0x44, 0x02, 0x20, 0x60, 0x48, 0x2d, 0x77, 0x9f, 0x3a, 0xf2, 0x32, 0xe9, 0x28, 0xcf,
        0x31, 0xc8, 0x0e, 0x68, 0x13, 0x08, 0xe6, 0xae, 0xf4, 0x46, 0x81, 0x55, 0xa3, 0x32, 0xa3,
        0x1b, 0x8c, 0x6b, 0xde, 0x4d, 0x8a, 0x02, 0x20, 0x3b, 0x8e, 0x57, 0xc8, 0xc9, 0x7e, 0x42,
        0x2d, 0xeb, 0x16, 0x05, 0x2f, 0xcd, 0x74, 0x95, 0x71, 0x2f, 0xff, 0x49, 0x36, 0xb9, 0xd0,
        0x67, 0xb2, 0xf5, 0x7d, 0x39, 0x86, 0x6f, 0x24, 0xfc, 0x49,
    ];

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    const TEST_SERVER_KEY_PKCS8_DER: &[u8] = &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20, 0xe7, 0x42, 0xd1, 0x46, 0x2e, 0x6c, 0xea, 0x80, 0xe1,
        0x04, 0x3e, 0x66, 0xf0, 0xd0, 0xea, 0x23, 0x4d, 0x20, 0x0a, 0x38, 0x25, 0x15, 0x4a, 0x46,
        0xba, 0x73, 0x66, 0x6b, 0x8c, 0x7e, 0xc8, 0x89, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0xb5,
        0x0b, 0x31, 0xcf, 0xe6, 0x0c, 0x38, 0xf5, 0x88, 0xcd, 0x37, 0x2b, 0xf2, 0x80, 0x6b, 0x4a,
        0xa1, 0x36, 0xe1, 0x58, 0x59, 0x9b, 0xc3, 0xd7, 0xcf, 0x03, 0x24, 0xe7, 0x3b, 0x3e, 0xe8,
        0x15, 0x4f, 0xf6, 0xe1, 0xa9, 0x6a, 0x4d, 0x6a, 0x48, 0xe2, 0xc9, 0x66, 0x75, 0x71, 0xa9,
        0x79, 0x43, 0xc8, 0x06, 0x7d, 0x6c, 0xbe, 0xfe, 0x18, 0xb8, 0x19, 0x6c, 0x8e, 0x65, 0xd3,
        0xa2, 0xd7, 0x27,
    ];

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    fn spawn_test_tls_server(
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let cert = rustls::pki_types::CertificateDer::from(TEST_SERVER_CERT_DER.to_vec());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(TEST_SERVER_KEY_PKCS8_DER.to_vec()),
        );
        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        server_config.alpn_protocols = vec![b"h2".to_vec()];
        let server_config = Arc::new(server_config);

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let Ok((mut tcp, _)) = listener.accept() else {
                return;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let mut conn = rustls::ServerConnection::new(server_config).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut tcp).is_err() {
                    break;
                }
            }
        });
        (addr, handle)
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[tokio::test]
    async fn default_connector_verifies_custom_root_cert_store_and_rejects_empty() {
        let provider = test_rustls_crypto_provider();

        let empty_tls = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_cert_store(rustls::RootCertStore::empty());
        assert!(empty_tls.validate().is_err());
        let err = default_connector(None, &empty_tls).err().unwrap();
        assert!(
            err.to_string().contains("must not be empty"),
            "unexpected error: {err}"
        );

        let mut matching_store = rustls::RootCertStore::empty();
        matching_store
            .add(rustls::pki_types::CertificateDer::from(
                TEST_CA_A_CERT_DER.to_vec(),
            ))
            .unwrap();
        let matching_tls = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_cert_store(matching_store);
        assert!(matching_tls.validate().is_ok());
        assert_eq!(matching_tls.root_cert_store().unwrap().len(), 1);

        let (addr, server) = spawn_test_tls_server(provider.clone());
        let uri: Uri = format!("https://{addr}").parse().unwrap();
        let mut connector = default_connector(Some(Duration::from_secs(5)), &matching_tls).unwrap();
        std::future::poll_fn(|cx| connector.poll_ready(cx))
            .await
            .unwrap();
        let io = connector
            .call(uri)
            .await
            .expect("matching custom root CA should verify server certificate");
        drop(io);
        server.join().unwrap();

        let mut wrong_store = rustls::RootCertStore::empty();
        wrong_store
            .add(rustls::pki_types::CertificateDer::from(
                TEST_CA_B_CERT_DER.to_vec(),
            ))
            .unwrap();
        let wrong_tls = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_cert_store(wrong_store);
        assert!(wrong_tls.validate().is_ok());

        let (addr, server) = spawn_test_tls_server(provider);
        let uri: Uri = format!("https://{addr}").parse().unwrap();
        let mut connector = default_connector(Some(Duration::from_secs(5)), &wrong_tls).unwrap();
        std::future::poll_fn(|cx| connector.poll_ready(cx))
            .await
            .unwrap();
        let Err(err) = connector.call(uri).await else {
            panic!("unrelated custom root CA must reject server certificate");
        };
        let chain = format_error_chain(err.as_ref());
        assert!(
            chain.contains("UnknownIssuer") || chain.contains("certificate"),
            "expected certificate verification failure, got: {chain}"
        );
        server.join().unwrap();
    }

    #[cfg(all(
        any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"),
        feature = "rustls-webpki-roots",
    ))]
    #[test]
    fn default_connector_builds_verified_tls_connector_with_webpki_roots() {
        let tls = TlsConfig::new().with_crypto_provider(test_rustls_crypto_provider());
        assert!(default_connector(None, &tls).is_ok());
        assert!(default_connector(None, &tls.with_webpki_roots()).is_ok());
    }

    #[cfg(all(
        any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"),
        feature = "rustls-native-roots",
    ))]
    #[test]
    fn default_connector_builds_verified_tls_connector_with_native_roots() {
        let tls = TlsConfig::new().with_crypto_provider(test_rustls_crypto_provider());
        match default_connector(None, &tls.clone().with_native_roots()) {
            Ok(_) => {
                assert!(default_connector(None, &tls).is_ok());
            }
            Err(err) => {
                assert_eq!(
                    err.kind(),
                    std::io::ErrorKind::NotFound,
                    "unexpected native-roots error: {err}"
                );
                #[cfg(not(feature = "rustls-webpki-roots"))]
                {
                    let default_err = default_connector(None, &tls).err().unwrap();
                    assert_eq!(
                        default_err.kind(),
                        std::io::ErrorKind::NotFound,
                        "unexpected default native-roots error: {default_err}"
                    );
                }
            }
        }
    }

    #[cfg(all(
        any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"),
        not(feature = "rustls-native-roots"),
        not(feature = "rustls-webpki-roots"),
    ))]
    #[test]
    fn default_connector_errors_without_any_root_store_feature() {
        let tls = TlsConfig::new().with_crypto_provider(test_rustls_crypto_provider());
        let err = default_connector(None, &tls).err().unwrap();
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

    // spec: r1 C13c
    #[test]
    fn idle_expiry_works_across_overlapping_and_sequential_runtimes() {
        let connector = DuplexH2Connector::new();
        let pool = test_pool_with(connector.clone(), Http2Config::new());

        let rt_a = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let rt_b = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .unwrap();

        // Open origin A on runtime A, then origin B on runtime B while A is still alive, then
        // drop runtime A. Origin B's connection must still expire at 90s on runtime B's driver.
        rt_a.block_on(async {
            let req = RequestBuilder::get("http://localhost:8080/a".parse().unwrap())
                .build()
                .unwrap();
            assert_eq!(
                pool.execute_unary(req).await.unwrap().status(),
                StatusCode::OK
            );
        });
        rt_b.block_on(async {
            let req = RequestBuilder::get("http://localhost:8081/b".parse().unwrap())
                .build()
                .unwrap();
            assert_eq!(
                pool.execute_unary(req).await.unwrap().status(),
                StatusCode::OK
            );
            assert_eq!(host_connection_count(&pool, "http://localhost:8081"), 1);
        });
        drop(rt_a);

        rt_b.block_on(async {
            tokio::time::advance(IDLE_TIMEOUT + Duration::from_secs(1)).await;
            connector.wait_active_connections(0).await;
            assert_eq!(host_connection_count(&pool, "http://localhost:8081"), 0);
            assert!(
                !pool
                    .hosts
                    .read()
                    .unwrap()
                    .map
                    .contains_key("http://localhost:8081")
            );
        });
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

    // spec: r1 C6
    #[test]
    fn compress_body_skips_empty_small_and_incompressible_and_roundtrips_large() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let incompressible: Vec<u8> = (0..UNARY_COMPRESSION_THRESHOLD_BYTES * 2)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 56) as u8
            })
            .collect();
        let compressible = b"hello world ".repeat(128);
        assert!(compressible.len() >= UNARY_COMPRESSION_THRESHOLD_BYTES);

        for compression in [Compression::Gzip, Compression::Zstd] {
            let (body, enc) = compress_body(Body::empty(), compression).unwrap();
            assert!(enc.is_none());
            assert!(matches!(body.0, BodyInner::Empty));

            // Below 1 KiB threshold stays uncompressed.
            let small = b"hello world hello world hello world".to_vec();
            let (body, enc) = compress_body(Body::from(small.clone()), compression).unwrap();
            assert!(
                enc.is_none(),
                "C6: small unary body should stay uncompressed"
            );
            assert_eq!(body.as_bytes(), Some(small.as_slice()));

            // >= 1 KiB but incompressible falls back to uncompressed.
            let (body, enc) =
                compress_body(Body::from(incompressible.clone()), compression).unwrap();
            assert!(
                enc.is_none(),
                "C6: incompressible unary body should fall back to uncompressed"
            );
            assert_eq!(body.as_bytes(), Some(incompressible.as_slice()));

            // >= 1 KiB compressible body compresses and round-trips.
            let (compressed, enc) =
                compress_body(Body::from(compressible.clone()), compression).unwrap();
            let enc = enc.expect("encoding header");
            assert!(compressed.as_bytes().unwrap().len() < compressible.len());
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_ENCODING, enc);
            let raw = Bytes::copy_from_slice(compressed.as_bytes().unwrap());
            let decoded = decompress_body(&headers, raw.clone(), MAX_RESPONSE_BYTES).unwrap();
            assert_eq!(decoded.as_ref(), compressible.as_slice());

            let err = decompress_body(&headers, raw, compressible.len() - 1).unwrap_err();
            assert!(matches!(err, HttpError::ResponseTooLarge(n) if n == compressible.len() - 1));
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
                .tls()
                .crypto_provider()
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
        assert!(config.tls().crypto_provider().is_none());
        assert!(resolve_rustls_crypto_provider(config.tls().crypto_provider().cloned()).is_ok());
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

        // Scaling clamps to HTTP/2's 2^31 - 1 ceiling without overflowing; when
        // max_concurrent_requests is unset, default per-connection concurrency auto-fits to keep
        // windows isolated (`C13d`).
        let cfg = Http2Config::new().with_stream_receive_window(64 * MIB);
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

    #[tokio::test]
    async fn connection_specific_headers_are_stripped_and_do_not_retire_pool() {
        let mut raw_headers = HeaderMap::new();
        raw_headers.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, x-hop-only"),
        );
        raw_headers.insert("x-hop-only", HeaderValue::from_static("drop-me"));
        raw_headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        raw_headers.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
        raw_headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        raw_headers.insert(UPGRADE, HeaderValue::from_static("h2c"));
        raw_headers.insert(TE, HeaderValue::from_static("gzip"));
        raw_headers.insert("x-keep", HeaderValue::from_static("yes"));

        let built = build_http_request(
            Method::GET,
            &"http://localhost:8080/test".parse().unwrap(),
            raw_headers,
            None,
        )
        .unwrap();
        assert!(!built.headers().contains_key(CONNECTION));
        assert!(!built.headers().contains_key("x-hop-only"));
        assert!(!built.headers().contains_key("keep-alive"));
        assert!(!built.headers().contains_key("proxy-connection"));
        assert!(!built.headers().contains_key(TRANSFER_ENCODING));
        assert!(!built.headers().contains_key(UPGRADE));
        assert!(!built.headers().contains_key(TE));
        assert_eq!(built.headers()["x-keep"], "yes");

        // `TE: trailers` is permitted by RFC 9113 §8.2.2 and preserved.
        let mut te_trailers = HeaderMap::new();
        te_trailers.insert(TE, HeaderValue::from_static("trailers"));
        let built_te = build_http_request(
            Method::GET,
            &"http://localhost:8080/test".parse().unwrap(),
            te_trailers,
            None,
        )
        .unwrap();
        assert_eq!(built_te.headers()[TE], "trailers");

        // Executing a request carrying `Connection: keep-alive` succeeds over HTTP/2 and reuses
        // the pooled connection on subsequent requests.
        let connector = DuplexH2Connector::new();
        let pool = test_pool_with(connector.clone(), Http2Config::new());
        for _ in 0..2 {
            let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
                .header(CONNECTION, "keep-alive")
                .build()
                .unwrap();
            assert_eq!(
                pool.execute_unary(req).await.unwrap().status(),
                StatusCode::OK
            );
        }
        assert_eq!(connector.dials.load(Ordering::SeqCst), 1);
        pool.close();
    }

    #[test]
    fn connecting_entry_is_not_live_after_dial_sender_dropped() {
        let (tx, rx) = watch::channel(DialOutcome::Pending);
        let (pooled, _permit) = PooledConnection::new_connecting(ConnectionId::next(), 10, rx);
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
        assert_eq!(
            uri_with_path(
                &"https://example.com".parse().unwrap(),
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
    #[tokio::test]
    async fn reentrant_pool_close_from_custom_connector_never_deadlocks() {
        struct ReentrantConnector {
            pool: Arc<OnceLock<Arc<Pool<ReentrantConnector>>>>,
            dropped: Arc<AtomicBool>,
            close_on_clone: bool,
        }

        impl Clone for ReentrantConnector {
            fn clone(&self) -> Self {
                if self.close_on_clone
                    && let Some(pool) = self.pool.get()
                {
                    pool.close();
                }
                Self {
                    pool: self.pool.clone(),
                    dropped: self.dropped.clone(),
                    close_on_clone: self.close_on_clone,
                }
            }
        }

        struct ReentrantDialFut {
            pool: Arc<OnceLock<Arc<Pool<ReentrantConnector>>>>,
            dropped: Arc<AtomicBool>,
        }

        impl Drop for ReentrantDialFut {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
                if let Some(pool) = self.pool.get() {
                    pool.close();
                }
            }
        }

        impl Future for ReentrantDialFut {
            type Output = Result<TokioIo<DuplexStream>, std::io::Error>;
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                if let Some(pool) = self.pool.get() {
                    pool.close();
                }
                Poll::Pending
            }
        }

        impl Service<Uri> for ReentrantConnector {
            type Response = TokioIo<DuplexStream>;
            type Error = std::io::Error;
            type Future = ReentrantDialFut;

            fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, _dst: Uri) -> Self::Future {
                ReentrantDialFut {
                    pool: self.pool.clone(),
                    dropped: self.dropped.clone(),
                }
            }
        }

        for close_on_clone in [false, true] {
            let slot = Arc::new(OnceLock::new());
            let dropped = Arc::new(AtomicBool::new(false));
            let pool = Arc::new(Pool::new(
                ReentrantConnector {
                    pool: slot.clone(),
                    dropped: dropped.clone(),
                    close_on_clone,
                },
                Duration::from_secs(5),
                Http2Config::new(),
                CancellationToken::new(),
            ));
            let _ = slot.set(pool.clone());

            let req = RequestBuilder::get("http://localhost:8080/tail".parse().unwrap())
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let res = tokio::time::timeout(Duration::from_secs(2), pool.execute_unary(req))
                .await
                .expect("re-entrant close inside connector Clone/poll/Drop must not deadlock");
            assert!(matches!(res, Err(HttpError::Closed)));
            if !close_on_clone {
                assert!(dropped.load(Ordering::SeqCst));
            }
        }
    }

    // spec: r1 C12
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pool_close_fails_inflight_unary_with_closed_and_tears_down_connection() {
        let connector = DuplexH2Connector::new();
        let pool = Arc::new(test_pool_with(connector.clone(), Http2Config::new()));

        let req = RequestBuilder::post("http://localhost:8080/stall-headers".parse().unwrap())
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();
        let call = tokio::spawn({
            let pool = pool.clone();
            async move { pool.execute_unary(req).await }
        });
        connector.wait_active_connections(1).await;

        pool.close();

        let res = tokio::time::timeout(Duration::from_secs(2), call)
            .await
            .expect("in-flight unary call must settle on Pool::close")
            .unwrap();
        assert!(
            matches!(res, Err(HttpError::Closed)),
            "expected HttpError::Closed, got {:?}",
            res.err()
        );
        tokio::time::timeout(Duration::from_secs(2), connector.wait_active_connections(0))
            .await
            .expect("Pool::close must tear down pooled connection");
    }

    // spec: r1 C12
    #[tokio::test]
    async fn idle_reaper_drops_reentrant_connector_outside_hosts_lock() {
        use std::sync::OnceLock;

        struct DropCloseConnector {
            pool: Arc<OnceLock<Arc<Pool<DropCloseConnector>>>>,
            host_connector_dropped: Arc<AtomicBool>,
            is_host_clone: bool,
        }

        impl Clone for DropCloseConnector {
            fn clone(&self) -> Self {
                Self {
                    pool: self.pool.clone(),
                    host_connector_dropped: self.host_connector_dropped.clone(),
                    is_host_clone: true,
                }
            }
        }

        impl Drop for DropCloseConnector {
            fn drop(&mut self) {
                if self.is_host_clone {
                    self.host_connector_dropped.store(true, Ordering::SeqCst);
                    if let Some(pool) = self.pool.get() {
                        pool.close();
                    }
                }
            }
        }

        impl Service<Uri> for DropCloseConnector {
            type Response = TokioIo<DuplexStream>;
            type Error = std::io::Error;
            type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

            fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, _dst: Uri) -> Self::Future {
                Box::pin(async { Err(std::io::Error::other("unused")) })
            }
        }

        let slot = Arc::new(OnceLock::new());
        let dropped = Arc::new(AtomicBool::new(false));
        let pool = Arc::new(Pool::new(
            DropCloseConnector {
                pool: slot.clone(),
                host_connector_dropped: dropped.clone(),
                is_host_clone: false,
            },
            Duration::from_secs(5),
            Http2Config::new(),
            CancellationToken::new(),
        ));
        let _ = slot.set(pool.clone());

        let uri: Uri = TEST_ORIGIN.parse().unwrap();
        let host_pool = pool.get_or_create_host_pool(TEST_ORIGIN, &uri).unwrap();
        drop(host_pool);

        // `detach_host_pool_if_empty` removes the empty `HostPool`, whose connector `Drop`
        // re-enters `pool.close()` (acquiring `hosts.write()`). Must not deadlock.
        detach_host_pool_if_empty(&Arc::downgrade(&pool.hosts), TEST_ORIGIN);
        assert!(dropped.load(Ordering::SeqCst));
    }

    // spec: r1 C13c
    #[tokio::test(start_paused = true)]
    async fn checkout_does_not_revive_connection_past_idle_timeout() {
        let (_tx, rx) = watch::channel(DialOutcome::Pending);
        let (pooled, permit) = PooledConnection::new_connecting(ConnectionId::next(), 10, rx);
        drop(permit); // becomes idle at t = 0

        tokio::time::advance(IDLE_TIMEOUT + Duration::from_secs(1)).await;

        assert!(
            pooled.try_acquire_permit().is_none(),
            "expired idle connection must not be revived before drive_connection ticks"
        );
        assert!(pooled.shared.permits.lock().unwrap().retired);
    }

    // spec: r1 C13c
    #[tokio::test]
    async fn concurrent_remove_detaches_empty_host_pool_after_contended_detach() {
        let pool = test_pool();
        let uri: Uri = TEST_ORIGIN.parse().unwrap();
        let host_pool = pool.get_or_create_host_pool(TEST_ORIGIN, &uri).unwrap();

        let id = ConnectionId::next();
        let (_tx, rx) = watch::channel(DialOutcome::Pending);
        let (pooled, _permit) = PooledConnection::new_connecting(id, 10, rx);
        host_pool.state.write().unwrap().connections.push(pooled);

        // Simulate remover 1 removing `id` and attempting `detach_host_pool_if_empty` while
        // remover 2 holds `host_pool.state.write()` (so remover 1's `try_write()` bounces).
        {
            let mut state = host_pool.state.write().unwrap();
            state.connections.clear();
            detach_host_pool_if_empty(&Arc::downgrade(&pool.hosts), TEST_ORIGIN);
            assert!(
                pool.hosts.read().unwrap().map.contains_key(TEST_ORIGIN),
                "contended detach_if_empty must skip while state lock is held"
            );
        }

        // Remover 2 now finishes `remove(id)` for the already-removed id and must detach the
        // empty host pool so no empty origin entry leaks.
        assert!(!host_pool.remove(id));
        assert!(pool.hosts.read().unwrap().map.is_empty());
    }

    // spec: r1 C6
    #[test]
    fn compress_body_skips_empty_full_body() {
        for algo in [Compression::Gzip, Compression::Zstd] {
            let (body, encoding) = compress_body(Body::from(Vec::new()), algo).unwrap();
            assert!(encoding.is_none(), "C6: empty body must not be compressed");
            assert_eq!(body.as_bytes(), Some(&[][..]));
        }
    }

    // spec: r1 T7b
    #[tokio::test]
    async fn zero_peer_stream_cap_times_out_within_request_timeout() {
        let mut connector = DuplexH2Connector::new();
        connector.max_concurrent_streams = Some(0);
        let pool = test_pool_with(
            connector,
            Http2Config::new().with_max_concurrent_requests(1),
        );
        // Dial the connection and wait until `drive_connection` observes the peer's
        // `SETTINGS_MAX_CONCURRENT_STREAMS = 0` frame before issuing the request.
        let (_id, permit) = checkout_permit(&pool, TEST_ORIGIN).await;
        tokio::time::timeout(Duration::from_secs(2), async {
            while permit.0.peer_max_streams.load(Ordering::Acquire) != 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("peer SETTINGS_MAX_CONCURRENT_STREAMS = 0 must propagate");
        drop(permit);

        let req = RequestBuilder::get(
            format!("{TEST_ORIGIN}/v1/streams/s/records/tail")
                .parse()
                .unwrap(),
        )
        .timeout(Duration::from_millis(80))
        .build()
        .unwrap();

        let err = tokio::time::timeout(Duration::from_secs(2), pool.execute_unary(req))
            .await
            .expect("T7b: stalled zero-stream-cap send must be bounded by request_timeout")
            .err()
            .expect("T7b: expected timeout error");
        assert!(
            matches!(err, HttpError::Timeout),
            "T7b: expected HttpError::Timeout when peer advertises 0 streams, got {err:?}"
        );
        assert_eq!(
            host_connection_count(&pool, TEST_ORIGIN),
            0,
            "T7b: timed-out connection must be retired from the pool"
        );
    }

    // spec: r1 C13b
    #[tokio::test(start_paused = true)]
    async fn keep_alive_window_starts_after_slow_dial() {
        #[derive(Clone)]
        struct SlowSilentConnector {
            dial_delay: Duration,
            dial_started: Arc<Notify>,
            dial_finished: Arc<Notify>,
            _held_server_ios: Arc<Mutex<Vec<DuplexStream>>>,
        }

        impl Service<Uri> for SlowSilentConnector {
            type Response = TokioIo<DuplexStream>;
            type Error = std::io::Error;
            type Future =
                Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>>;

            fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, _dst: Uri) -> Self::Future {
                let dial_delay = self.dial_delay;
                let dial_started = self.dial_started.clone();
                let dial_finished = self.dial_finished.clone();
                let held = self._held_server_ios.clone();
                Box::pin(async move {
                    dial_started.notify_one();
                    tokio::time::sleep(dial_delay).await;
                    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                    // Hold `server_io` open without sending any bytes (silent blackhole peer).
                    held.lock().unwrap().push(server_io);
                    dial_finished.notify_one();
                    Ok(TokioIo::new(client_io))
                })
            }
        }

        let dial_delay = KEEP_ALIVE_INTERVAL + Duration::from_secs(5);
        let dial_started = Arc::new(Notify::new());
        let dial_finished = Arc::new(Notify::new());
        let connector = SlowSilentConnector {
            dial_delay,
            dial_started: dial_started.clone(),
            dial_finished: dial_finished.clone(),
            _held_server_ios: Arc::new(Mutex::new(Vec::new())),
        };
        let pool = Pool::new(
            connector,
            dial_delay + Duration::from_secs(5),
            Http2Config::new(),
            CancellationToken::new(),
        );
        let req = RequestBuilder::get(format!("{TEST_ORIGIN}/stall").parse().unwrap())
            .build()
            .unwrap();
        let req_task = tokio::spawn(async move { pool.execute_unary(req).await });

        // Synchronize on dial start BEFORE advancing paused time so the 25 s sleep starts at t=0.
        dial_started.notified().await;
        tokio::time::advance(dial_delay).await;
        dial_finished.notified().await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        // 15 s after handshake (40 s after dial start), the connection must still be alive.
        // Without anchoring keep-alive at handshake completion, the 25 s dial already exhausted the
        // 20 s interval so PING fires at t=25 s and PONG times out at t=35 s.
        tokio::time::advance(Duration::from_secs(15)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !req_task.is_finished(),
            "C13b: dial time must not be charged against the first keep-alive PING window"
        );

        // At 20 s after handshake, the PING fires and arms the 10 s PONG timeout; at 29 s it must
        // still be waiting for PONG.
        tokio::time::advance(Duration::from_secs(5)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        tokio::time::advance(Duration::from_secs(9)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !req_task.is_finished(),
            "C13b: keep-alive PONG timeout must not fire before 10 s after PING"
        );

        // Advancing 2 s more crosses the 10 s PONG deadline -> silent peer times out immediately
        // without requiring any further virtual-time auto-advance.
        tokio::time::advance(Duration::from_secs(2)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            req_task.is_finished(),
            "C13b: silent peer must time out within 30 s after handshake completion"
        );
        let err = req_task
            .await
            .unwrap()
            .err()
            .expect("C13b: silent peer must fail after post-handshake keep-alive timeout");
        assert!(
            matches!(err, HttpError::Transport(_)),
            "expected Transport error after keep-alive timeout, got {err:?}"
        );
    }

    // spec: r1 C13
    #[tokio::test]
    async fn clone_request_head_and_reused_send_request_redials_without_unsent() {
        let mut original = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://example.s2.dev/v1/streams/foo/records")
            .version(http::Version::HTTP_2)
            .header("x-test", "value")
            .body(())
            .unwrap();
        original
            .headers_mut()
            .append("x-multi", HeaderValue::from_static("a"));
        original
            .headers_mut()
            .append("x-multi", HeaderValue::from_static("b"));
        let cloned = clone_request_head(&original);
        assert_eq!(cloned.method(), original.method());
        assert_eq!(cloned.uri(), original.uri());
        assert_eq!(cloned.version(), original.version());
        assert_eq!(cloned.headers(), original.headers());

        // Construct a real `h2` BrokenPipe error matching a connection dying between `poll_ready`
        // and `send_request`.
        let (dead_client_io, _dead_server_io) = tokio::io::duplex(64);
        let (mut dead_sender, dead_conn) = h2::client::handshake(dead_client_io).await.unwrap();
        drop(dead_conn);
        let dead_err = dead_sender
            .send_request(http::Request::new(()), true)
            .unwrap_err();
        assert!(is_dead_connection_h2_error(&dead_err));

        // Warm a pooled connection, then inject the dead-connection error on the reused
        // `send_request` (after `poll_ready` succeeds on the live warm connection). The pool must
        // evict the failed connection, redial a replacement, and return `200 OK`.
        let connector = DuplexH2Connector::new();
        let pool = test_pool_with(
            connector.clone(),
            Http2Config::new().with_max_concurrent_requests(8),
        );
        let warm = RequestBuilder::get(format!("{TEST_ORIGIN}/ok").parse().unwrap())
            .build()
            .unwrap();
        assert_eq!(
            pool.execute_unary(warm).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(connector.dials.load(Ordering::SeqCst), 1);

        *pool.inject_reused_send_error.lock().unwrap() = Some(dead_err);
        let req = RequestBuilder::get(format!("{TEST_ORIGIN}/ok").parse().unwrap())
            .header("x-retry-check", HeaderValue::from_static("1"))
            .build()
            .unwrap();
        let resp = pool
            .execute_unary(req)
            .await
            .expect("C13: dead reused connection on send_request must transparently redial");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            connector.dials.load(Ordering::SeqCst),
            2,
            "C13: must redial a fresh connection after send_request failure on reused conn"
        );
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);
    }
}
