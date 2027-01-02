//! Internal HTTP/2 request/response types, body compression, and connection pool.

mod pool;
#[cfg(test)]
mod tests;

#[cfg(any(feature = "gzip", feature = "zstd"))]
use std::io::Read as _;
use std::{
    future::Future,
    io::Write as _,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::Duration,
};

use bytes::Bytes;
use futures_core::Stream;
use http::{
    HeaderMap, Method, StatusCode, Uri, Version,
    header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue},
};
use s2_api::compression;
use s2_h2::{
    conn::H2Error,
    h2,
    stream::{
        CollectError, RecvDataStream, ResetOnDrop, collect_bounded,
        next_capacity as h2_next_capacity, strip_connection_headers,
    },
};
use serde::{Serialize, de::DeserializeOwned};
use tokio::time::{Instant, timeout_at};

#[cfg(feature = "_hidden")]
pub(crate) use self::pool::BoxError;
use self::pool::RequestPermit;
pub(crate) use self::pool::{
    DEFAULT_MAX_CONCURRENT_REQUESTS_PER_CONNECTION, DEFAULT_STREAM_RECEIVE_WINDOW, IDLE_TIMEOUT,
    Pool, RetireHandle,
};
use crate::types::Compression;

const APPLICATION_JSON: HeaderValue = HeaderValue::from_static("application/json");
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_ERROR_RESPONSE_BYTES: usize = 1024 * 1024;
const HTTP_BODY_MIN_SLACK_BYTES: usize = 4096;

#[derive(Debug, thiserror::Error)]
pub(crate) enum HttpError {
    #[error("connect error: {0}")]
    Connect(String),
    #[error("transport error: {0}")]
    Transport(#[from] H2Error),
    #[error("transport error before sending request: {0}")]
    Unsent(H2Error),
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
    #[error("protocol error: {0}")]
    Protocol(String),
}

#[derive(Clone)]
pub(crate) struct Request {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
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
}

pub(crate) struct RequestBuilder {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    timeout: Option<Duration>,
    error: Option<HttpError>,
}

impl RequestBuilder {
    fn new(method: Method, uri: Uri) -> Self {
        Self {
            method,
            uri,
            headers: HeaderMap::new(),
            body: Bytes::new(),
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
                self.body = Bytes::from(data);
            }
            Err(e) => self.error = Some(HttpError::RequestBuild(e.to_string())),
        }
        self
    }

    pub(crate) fn body(mut self, body: impl Into<Bytes>) -> Self {
        self.body = body.into();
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
            body: self.body,
            timeout: self.timeout,
        })
    }
}

pub(crate) struct UnaryResponse {
    status: StatusCode,
    headers: HeaderMap,
    bytes: Bytes,
    retire_handle: Option<RetireHandle>,
    /// Whether at least one request body `DATA` chunk was handed to HTTP/2 (always `true` when
    /// the request had no body or went through a mock transport).
    body_sent: bool,
}

impl UnaryResponse {
    #[cfg(all(test, feature = "_hidden"))]
    pub(crate) fn new_for_test(status: StatusCode, bytes: impl Into<Bytes>) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            bytes: bytes.into(),
            retire_handle: None,
            body_sent: true,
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

    pub(crate) fn body_sent(&self) -> bool {
        self.body_sent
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

async fn with_deadline<T>(
    deadline: Option<Instant>,
    fut: impl Future<Output = T>,
) -> Result<T, tokio::time::error::Elapsed> {
    match deadline {
        Some(dl) => timeout_at(dl, fut).await,
        None => Ok(fut.await),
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
    pub(crate) async fn next_capacity(&mut self, want: usize) -> Result<Option<usize>, H2Error> {
        h2_next_capacity(self.inner.stream_mut(), want).await
    }

    /// Send a DATA frame whose length fits within the capacity returned by [`next_capacity`].
    pub(crate) fn send_data(&mut self, data: Bytes) -> Result<(), H2Error> {
        self.inner
            .stream_mut()
            .send_data(data, false)
            .map_err(H2Error::from)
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
            self.inner.close_gracefully();
        }
    }
}

struct H2RecvStream {
    // Declare `recv` before `_permit` so `h2::RecvStream` drops and resets the HTTP/2 stream
    // before the pool slot is released (`T10`, `C13a`).
    recv: RecvDataStream,
    retire_handle: RetireHandle,
    _permit: Arc<RequestPermit>,
}

impl Stream for H2RecvStream {
    type Item = Result<Bytes, HttpError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let item = ready!(Pin::new(&mut this.recv).poll_next(cx));
        if let Some(Err(err)) = &item
            && err.is_dead_connection()
        {
            this.retire_handle.retire();
        }
        Poll::Ready(item.map(|res| res.map_err(HttpError::Transport)))
    }
}

impl H2RecvStream {
    fn new(recv: h2::RecvStream, permit: Arc<RequestPermit>, retire_handle: RetireHandle) -> Self {
        Self {
            recv: RecvDataStream::new(recv),
            retire_handle,
            _permit: permit,
        }
    }
}

pub(crate) struct StreamingResponse {
    status: StatusCode,
    headers: HeaderMap,
    recv: h2::RecvStream,
    send: Option<H2SendStream>,
    permit: Arc<RequestPermit>,
    retire_handle: RetireHandle,
    deadline: Option<Instant>,
    compression: Compression,
}

impl StreamingResponse {
    fn new(
        parts: http::response::Parts,
        recv: h2::RecvStream,
        send: Option<ResetOnDrop>,
        permit: RequestPermit,
        retire_handle: RetireHandle,
        deadline: Option<Instant>,
        compression: Compression,
    ) -> Self {
        let permit = Arc::new(permit);
        let send = send.map(|s| H2SendStream::new(s, permit.clone()));
        Self {
            status: parts.status,
            headers: parts.headers,
            recv,
            send,
            permit,
            retire_handle,
            deadline,
            compression,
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
            compression,
        } = self;
        if let Some(ref mut send_stream) = send {
            // Bidi requests carry no `Content-Length` and send no bytes before 200; half-close
            // cleanly while retaining `ResetOnDrop` until after the error body is collected.
            send_stream.close_gracefully();
        }
        let bytes = collect_and_decompress_error_body(
            status,
            &headers,
            recv,
            deadline,
            &retire_handle,
            compression,
        )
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
        let stream = H2RecvStream::new(recv, permit, retire_handle.clone());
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
        let recv_stream = H2RecvStream::new(recv, permit, retire_handle.clone());
        (recv_stream, send_stream, retire_handle)
    }
}

enum CollectBodyError {
    Timeout,
    TooLarge,
    Transport(H2Error),
    Protocol(String),
}

async fn collect_h2_recv_body(
    recv: h2::RecvStream,
    limit: usize,
    deadline: Option<Instant>,
) -> Result<Bytes, CollectBodyError> {
    match with_deadline(deadline, collect_bounded(recv, limit)).await {
        Ok(Ok(bytes)) => Ok(bytes),
        Ok(Err(CollectError::TooLarge(_))) => Err(CollectBodyError::TooLarge),
        Ok(Err(CollectError::H2(err))) => Err(CollectBodyError::Transport(err)),
        Ok(Err(other)) => Err(CollectBodyError::Protocol(other.to_string())),
        Err(_) => Err(CollectBodyError::Timeout),
    }
}

async fn collect_and_decompress_error_body(
    status: StatusCode,
    headers: &HeaderMap,
    recv: h2::RecvStream,
    deadline: Option<Instant>,
    retire_handle: &RetireHandle,
    compression: Compression,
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
                %err,
                "failed reading non-2xx error body; preserving HTTP status"
            );
            if err.is_dead_connection() {
                retire_handle.retire();
            }
            return Bytes::new();
        }
        Err(CollectBodyError::Protocol(err)) => {
            tracing::debug!(
                status = status.as_u16(),
                %err,
                "unexpected error reading non-2xx error body; preserving HTTP status"
            );
            return Bytes::new();
        }
    };
    match decompress_body(headers, bytes, MAX_ERROR_RESPONSE_BYTES, compression) {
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

fn compress_body(
    body: Bytes,
    algorithm: Compression,
) -> Result<(Bytes, Option<HeaderValue>), HttpError> {
    if body.len() < compression::THRESHOLD_BYTES {
        return Ok((body, None));
    }
    let compressed: std::io::Result<Option<Vec<u8>>> = match algorithm {
        Compression::None => Ok(None),
        #[cfg(feature = "gzip")]
        Compression::Gzip => compression::gzip_if_smaller(&body, &[]),
        #[cfg(feature = "zstd")]
        Compression::Zstd => compression::zstd_if_smaller(&body, &[]),
    };
    let Some(mut compressed) =
        compressed.map_err(|e| HttpError::RequestCompression(e.to_string()))?
    else {
        return Ok((body, None));
    };
    compression::trim_excess_capacity(&mut compressed, HTTP_BODY_MIN_SLACK_BYTES);
    Ok((
        Bytes::from(compressed),
        Some(HeaderValue::from_static(algorithm.as_str())),
    ))
}

#[cfg(any(feature = "gzip", feature = "zstd"))]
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
    compression::trim_excess_capacity(&mut decompressed, HTTP_BODY_MIN_SLACK_BYTES);
    Ok(Bytes::from(decompressed))
}

fn parse_content_encoding_token(
    encoding: &str,
    allowed: Compression,
) -> Result<Compression, HttpError> {
    if encoding.is_empty() || encoding.eq_ignore_ascii_case("identity") {
        return Ok(Compression::None);
    }
    match allowed {
        #[cfg(feature = "gzip")]
        Compression::Gzip if encoding.eq_ignore_ascii_case("gzip") => Ok(Compression::Gzip),
        #[cfg(feature = "zstd")]
        Compression::Zstd if encoding.eq_ignore_ascii_case("zstd") => Ok(Compression::Zstd),
        _ => Err(HttpError::ResponseCompression(
            "unsupported content-encoding".to_owned(),
        )),
    }
}

fn for_each_content_encoding(
    headers: &HeaderMap,
    allowed: Compression,
    mut f: impl FnMut(Compression) -> Result<(), HttpError>,
) -> Result<(), HttpError> {
    for raw in headers.get_all(CONTENT_ENCODING).iter().rev() {
        let s = raw.to_str().map_err(|e| {
            HttpError::ResponseCompression(format!("invalid content-encoding: {e}"))
        })?;
        for part in s.rsplit(',') {
            let encoding = parse_content_encoding_token(part.trim(), allowed)?;
            f(encoding)?;
        }
    }
    Ok(())
}

fn validate_content_encoding(headers: &HeaderMap, allowed: Compression) -> Result<(), HttpError> {
    for_each_content_encoding(headers, allowed, |_| Ok(()))
}

fn decompress_single(
    encoding: Compression,
    bytes: Bytes,
    max_bytes: usize,
) -> Result<Bytes, HttpError> {
    match encoding {
        Compression::None => {
            let _ = max_bytes;
            Ok(bytes)
        }
        #[cfg(feature = "gzip")]
        Compression::Gzip => read_bounded(
            compression::GzipDecoder::new(bytes.as_ref()),
            bytes.len().saturating_mul(2),
            max_bytes,
        ),
        #[cfg(feature = "zstd")]
        Compression::Zstd => {
            let decoder = compression::ZstdDecoder::new(bytes.as_ref())
                .map_err(|e| HttpError::ResponseCompression(e.to_string()))?;
            read_bounded(decoder, bytes.len().saturating_mul(2), max_bytes)
        }
    }
}

fn decompress_body(
    headers: &HeaderMap,
    mut bytes: Bytes,
    max_bytes: usize,
    allowed: Compression,
) -> Result<Bytes, HttpError> {
    for_each_content_encoding(headers, allowed, |encoding| {
        bytes = decompress_single(encoding, std::mem::take(&mut bytes), max_bytes)?;
        Ok(())
    })?;
    Ok(bytes)
}
