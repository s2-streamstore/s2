//! HTTP/2 stream send/receive helpers and RFC 9113 header sanitization.

use std::{
    fmt,
    future::Future,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use futures_core::Stream;
use http::{
    HeaderMap,
    header::{CONNECTION, HeaderName, HeaderValue, TE, TRANSFER_ENCODING, UPGRADE},
};
use tokio::time::Instant;

use crate::conn::H2Error;

/// Default maximum `DATA` chunk size handed to [`h2::SendStream`] per flow-control reservation.
pub const DEFAULT_SEND_CHUNK_BYTES: usize = 16 * 1024;

const COLLECT_MIN_SLACK_BYTES: usize = 4096;

/// Strip RFC 9113 §8.2.2 connection-specific headers that `h2` rejects with `MalformedHeaders`.
pub fn strip_connection_headers(headers: &mut HeaderMap) {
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

/// Wait for at least 1 byte of HTTP/2 stream+connection send capacity, reserving up to `want`
/// bytes (clamped to `u32::MAX`). Cancel-safe across `tokio::select!`.
///
/// # Panics
///
/// Panics if `want` is `0`.
pub async fn next_capacity(
    send: &mut h2::SendStream<Bytes>,
    want: usize,
) -> Result<Option<usize>, H2Error> {
    assert!(want > 0, "next_capacity requires want > 0");
    // `h2` truncates `reserve_capacity(usize)` to `u32`; clamp so values >= 2^32 never become 0.
    let want = want.min(u32::MAX as usize);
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
            .transpose()
            .map_err(H2Error::from)?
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

/// Wrapper around [`h2::SendStream<Bytes>`] that explicitly sends `RST_STREAM(CANCEL)` on drop
/// while armed, clearing outbound `DATA` frames still buffered in `h2` once the stream has opened.
///
/// # Lifecycle
///
/// - Only wrap a [`h2::SendStream`] opened with `end_of_stream = false`.
/// - Hold `ResetOnDrop` until the response body ([`RecvDataStream`]) has been completely read (or
///   until you intentionally want to abort the stream). Dropping an armed `ResetOnDrop` while the
///   receive half is still open sends `RST_STREAM(CANCEL)` and aborts unread response data.
/// - Once both upload and response have completed cleanly (i.e. `END_STREAM` sent and response body
///   fully consumed), callers that know the peer has already processed the complete request can
///   call [`disarm`](Self::disarm) before dropping so `h2` does not retain a reset-stream tracking
///   entry for `reset_stream_duration`.
/// - Caveat for `pending_open` streams: if a stream has not yet opened on the wire (for example
///   when the peer's `SETTINGS_MAX_CONCURRENT_STREAMS` is `0`) and bytes were queued directly onto
///   the raw `h2::SendStream` bypassing flow-control capacity, `h2` cannot clear the queue until
///   the stream opens and may transmit queued frames before `RST_STREAM(CANCEL)`. Using
///   [`UploadBody`] avoids queuing non-empty `DATA` before capacity is granted.
#[derive(Debug)]
pub struct ResetOnDrop {
    inner: h2::SendStream<Bytes>,
    armed: bool,
}

impl ResetOnDrop {
    /// Wrap an open [`h2::SendStream<Bytes>`] (`end_of_stream = false`).
    pub fn new(stream: h2::SendStream<Bytes>) -> Self {
        Self {
            inner: stream,
            armed: true,
        }
    }

    /// Mutably borrow the underlying [`h2::SendStream<Bytes>`].
    pub fn stream_mut(&mut self) -> &mut h2::SendStream<Bytes> {
        &mut self.inner
    }

    /// Disarm the drop reset after both request upload and response consumption have finished
    /// cleanly so dropping `self` does not record a spurious reset stream in `h2`.
    pub fn disarm(&mut self) {
        self.armed = false;
    }

    /// Half-close the request stream with an empty `END_STREAM` frame, releasing unused reserved
    /// capacity while keeping `ResetOnDrop` armed until drop (or [`disarm`](Self::disarm)) so any
    /// still-queued outbound `DATA` is cleared if the stream is abandoned early.
    pub fn close_gracefully(&mut self) {
        self.inner.reserve_capacity(0);
        let _ = self.inner.send_data(Bytes::new(), true);
    }
}

impl Drop for ResetOnDrop {
    fn drop(&mut self) {
        if self.armed {
            // In `h2 0.4.21`, dropping `SendStream` skips implicit reset once `state.is_closed()`,
            // even if outbound `DATA` frames are still buffered in `Prioritize`; explicit
            // `send_reset(CANCEL)` clears queued frames when the stream is abandoned early.
            self.inner.send_reset(h2::Reason::CANCEL);
        }
    }
}

/// State for uploading a fixed [`Bytes`] request body over an [`h2::SendStream<Bytes>`] with
/// flow control, typically raced concurrently against awaiting the response.
///
/// An empty body is already complete on construction and never writes `DATA` or `END_STREAM`; pass
/// `end_of_stream = true` to [`Sender::send_request`](crate::conn::Sender::send_request) for
/// bodyless requests.
pub struct UploadBody {
    remaining: Bytes,
    chunk_size: usize,
    stopped: bool,
    body_sent: bool,
    record_timing: bool,
    first_sent_at: Option<Instant>,
}

impl fmt::Debug for UploadBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadBody")
            .field("remaining_len", &self.remaining.len())
            .field("chunk_size", &self.chunk_size)
            .field("stopped", &self.stopped)
            .field("body_sent", &self.body_sent)
            .field("record_timing", &self.record_timing)
            .field("first_sent_at", &self.first_sent_at)
            .finish()
    }
}

impl UploadBody {
    /// Create a new upload state for `body` using [`DEFAULT_SEND_CHUNK_BYTES`] chunks and
    /// send-timestamp recording disabled by default.
    pub fn new(body: Bytes) -> Self {
        let empty = body.is_empty();
        Self {
            remaining: body,
            chunk_size: DEFAULT_SEND_CHUNK_BYTES,
            stopped: empty,
            body_sent: empty,
            record_timing: false,
            first_sent_at: None,
        }
    }

    /// Set the maximum `DATA` chunk size handed to `h2` per flow-control reservation (default:
    /// [`DEFAULT_SEND_CHUNK_BYTES`]).
    ///
    /// # Panics
    ///
    /// Panics if `bytes` is `0`.
    #[must_use]
    pub fn with_chunk_size(mut self, bytes: usize) -> Self {
        assert!(bytes > 0, "upload chunk size must be positive");
        self.chunk_size = bytes;
        self
    }

    /// Enable or disable capturing [`first_sent_at`](Self::first_sent_at) immediately before
    /// handing the first `DATA` chunk to `h2` (default: `false`, avoiding clock reads when timing
    /// is not needed).
    #[must_use]
    pub fn with_timing(mut self, enabled: bool) -> Self {
        self.record_timing = enabled;
        self
    }

    /// Return `true` if every byte of the body has been handed to `h2`.
    pub fn is_complete(&self) -> bool {
        self.remaining.is_empty()
    }

    /// Return whether at least one request body `DATA` chunk was handed to `h2` (always `true` for
    /// empty bodies).
    pub fn body_sent(&self) -> bool {
        self.body_sent
    }

    /// Timestamp when the first `DATA` chunk of a non-empty body was handed to `h2`, if
    /// [`with_timing(true)`](Self::with_timing) was enabled and at least one chunk was sent.
    pub fn first_sent_at(&self) -> Option<Instant> {
        self.first_sent_at
    }

    /// Pump remaining bytes into `send` until complete or the stream closes/errors.
    ///
    /// Returns `true` if every byte was handed to `h2`, or `false` if `send` closed or returned
    /// an error before completion (the corresponding [`ResponseFuture`](crate::conn::ResponseFuture)
    /// or `RecvStream` carries the authoritative HTTP/2 error). Once an upload fails, subsequent
    /// calls continue returning `false` and [`is_complete`](Self::is_complete) remains `false`.
    pub async fn drive(&mut self, send: &mut h2::SendStream<Bytes>) -> bool {
        if self.stopped {
            return self.is_complete();
        }
        while !self.remaining.is_empty() {
            let want = self.remaining.len().min(self.chunk_size);
            let Ok(Some(cap)) = next_capacity(send, want).await else {
                self.stopped = true;
                return false;
            };
            let take = want.min(cap);
            let eos = take == self.remaining.len();
            let chunk = self.remaining.slice(..take);
            let sent_at = (self.record_timing && !self.body_sent).then(Instant::now);
            if send.send_data(chunk, eos).is_err() {
                self.stopped = true;
                return false;
            }
            let _ = self.remaining.split_to(take);
            self.body_sent = true;
            if self.first_sent_at.is_none() {
                self.first_sent_at = sent_at;
            }
        }
        self.stopped = true;
        true
    }

    /// Drive `fut` concurrently with uploading any remaining request bytes into `send`.
    ///
    /// Racing the upload against awaiting response headers or reading the response body ensures
    /// that an early server rejection (such as `409`, `413`, or `503`) is observed immediately
    /// even when the peer stops opening HTTP/2 send windows. Upload errors stop further upload
    /// attempts and let `fut` surface the response or stream error.
    pub async fn drive_concurrently<Fut>(
        &mut self,
        send: &mut h2::SendStream<Bytes>,
        fut: Fut,
    ) -> Fut::Output
    where
        Fut: Future,
    {
        if self.stopped {
            return fut.await;
        }
        let mut fut = pin!(fut);
        tokio::select! {
            biased;
            res = fut.as_mut() => return res,
            _ = self.drive(send) => {}
        }
        fut.await
    }
}

/// [`Stream`] wrapper over [`h2::RecvStream`] that automatically releases HTTP/2 flow-control
/// capacity as each non-empty `DATA` chunk is yielded.
#[derive(Debug)]
pub struct RecvDataStream(h2::RecvStream);

impl RecvDataStream {
    /// Wrap an [`h2::RecvStream`].
    pub fn new(recv: h2::RecvStream) -> Self {
        Self(recv)
    }

    /// Unwrap the underlying [`h2::RecvStream`].
    ///
    /// Note that reading directly from the unwrapped [`h2::RecvStream`] bypasses automatic
    /// flow-control capacity release and [`H2Error`] `GOAWAY` redaction.
    pub fn into_inner(self) -> h2::RecvStream {
        self.0
    }

    /// Return `true` if no further data frames can arrive on this stream.
    pub fn is_end_stream(&self) -> bool {
        self.0.is_end_stream()
    }

    /// Receive the next non-empty `DATA` chunk, releasing its length back to HTTP/2 flow control.
    pub async fn next_data(&mut self) -> Option<Result<Bytes, H2Error>> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }

    /// Collect the remaining response body up to `limit` bytes, returning single-frame bodies
    /// zero-copy and trimming excess buffer capacity on multi-frame bodies.
    pub async fn collect_bounded(&mut self, limit: usize) -> Result<Bytes, CollectError> {
        let mut first: Option<Bytes> = None;
        let mut buf: Option<Vec<u8>> = None;
        let mut total: usize = 0;

        while let Some(chunk) = self.next_data().await {
            let data = chunk?;
            if data.len() > limit.saturating_sub(total) {
                return Err(CollectError::TooLarge(limit));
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
                if buf.capacity().saturating_sub(buf.len()) >= COLLECT_MIN_SLACK_BYTES {
                    buf.shrink_to_fit();
                }
                Bytes::from(buf)
            }
            None => first.unwrap_or_default(),
        })
    }
}

impl From<h2::RecvStream> for RecvDataStream {
    fn from(recv: h2::RecvStream) -> Self {
        Self(recv)
    }
}

impl Stream for RecvDataStream {
    type Item = Result<Bytes, H2Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            match ready!(self.0.poll_data(cx)) {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    let _ = self.0.flow_control().release_capacity(chunk.len());
                    return Poll::Ready(Some(Ok(chunk)));
                }
                Some(Err(err)) => return Poll::Ready(Some(Err(H2Error::from(err)))),
                None => return Poll::Ready(None),
            }
        }
    }
}

/// Error returned by [`collect_bounded`] and [`RecvDataStream::collect_bounded`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CollectError {
    /// Response body exceeded the configured byte limit.
    #[error("response body exceeded {0} byte limit")]
    TooLarge(usize),
    /// Underlying HTTP/2 stream error while reading the body (with `GOAWAY` debug data redacted).
    #[error("{0}")]
    H2(H2Error),
}

impl From<H2Error> for CollectError {
    fn from(err: H2Error) -> Self {
        Self::H2(err)
    }
}

/// Collect an HTTP/2 response stream up to `limit` bytes, returning single-frame bodies zero-copy
/// and trimming excess buffer capacity on multi-frame bodies.
pub async fn collect_bounded(
    recv: impl Into<RecvDataStream>,
    limit: usize,
) -> Result<Bytes, CollectError> {
    recv.into().collect_bounded(limit).await
}

#[cfg(test)]
mod tests {
    use http::{Method, Request, Response, StatusCode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::{
        conn::{ConnectionConfig, handshake},
        format_error_chain,
    };

    #[test]
    fn strip_connection_headers_removes_hop_by_hop_and_normalizes_te() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, x-hop-only"),
        );
        headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        headers.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
        headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
        headers.insert(UPGRADE, HeaderValue::from_static("h2c"));
        headers.insert("x-hop-only", HeaderValue::from_static("drop-me"));
        headers.insert("x-end-to-end", HeaderValue::from_static("keep-me"));
        headers.insert(TE, HeaderValue::from_static("Trailers"));

        strip_connection_headers(&mut headers);

        assert!(!headers.contains_key(CONNECTION));
        assert!(!headers.contains_key("keep-alive"));
        assert!(!headers.contains_key("proxy-connection"));
        assert!(!headers.contains_key(TRANSFER_ENCODING));
        assert!(!headers.contains_key(UPGRADE));
        assert!(!headers.contains_key("x-hop-only"));
        assert_eq!(headers.get("x-end-to-end").unwrap(), "keep-me");
        assert_eq!(headers.get(TE).unwrap(), "trailers");

        headers.insert(TE, HeaderValue::from_static("gzip"));
        strip_connection_headers(&mut headers);
        assert!(!headers.contains_key(TE));
    }

    #[tokio::test]
    #[should_panic(expected = "next_capacity requires want > 0")]
    async fn next_capacity_rejects_zero_want() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let _h2 = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await;
            std::future::pending::<()>().await;
        });
        let (mut sender, conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);
        sender.ready().await.unwrap();
        let (_resp_fut, mut send) = sender
            .send_request(
                Request::post("http://localhost/zero").body(()).unwrap(),
                false,
            )
            .unwrap();
        let _ = next_capacity(&mut send, 0).await;
        conn_task.abort();
        server.abort();
    }

    #[cfg(target_pointer_width = "64")]
    #[tokio::test]
    async fn next_capacity_clamps_want_above_u32_max() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (exhausted_tx, exhausted_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut h2 = h2::server::Builder::new()
                .initial_window_size(16)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let mut exhausted_rx = Some(exhausted_rx);
            let mut tasks = Vec::new();
            while let Some(Ok((req, mut respond))) = h2.accept().await {
                let rx = exhausted_rx.take().unwrap();
                tasks.push(tokio::spawn(async move {
                    let mut recv = req.into_body();
                    let first = recv.data().await.unwrap().unwrap();
                    assert_eq!(first.len(), 16);
                    // Wait until client is parked inside `next_capacity(..., 1 << 32)`, then
                    // release the 16-byte window.
                    rx.await.unwrap();
                    recv.flow_control().release_capacity(16).unwrap();
                    let second = recv.data().await.unwrap().unwrap();
                    assert_eq!(second.as_ref(), b"ok");
                    assert!(recv.data().await.is_none());
                    respond
                        .send_response(
                            Response::builder().status(StatusCode::OK).body(()).unwrap(),
                            true,
                        )
                        .unwrap();
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });

        let (mut sender, conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);
        // Wait for the server's initial SETTINGS (`initial_window_size = 16`) before opening the
        // stream so flow control starts at 16 bytes rather than the 65_535-byte default.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !sender.peer_ready() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        sender.ready().await.unwrap();
        let (resp_fut, mut send) = sender
            .send_request(
                Request::post("http://localhost/clamp").body(()).unwrap(),
                false,
            )
            .unwrap();
        // Exhaust the 16-byte initial stream window so `next_capacity` must actually reserve and
        // wait via `poll_capacity`.
        assert_eq!(next_capacity(&mut send, 16).await.unwrap(), Some(16));
        send.send_data(Bytes::from_static(&[b'a'; 16]), false)
            .unwrap();
        assert_eq!(send.capacity(), 0);
        let _ = exhausted_tx.send(());

        // `1usize << 32` would truncate to 0 if cast directly to `u32`, hanging forever.
        let cap = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            next_capacity(&mut send, 1usize << 32),
        )
        .await
        .expect("next_capacity must clamp want > u32::MAX instead of hanging")
        .unwrap()
        .unwrap();
        assert_eq!(cap, 16);
        send.send_data(Bytes::from_static(b"ok"), true).unwrap();
        drop(send);
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            collect_bounded(resp.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );
        drop(sender);
        let _ = conn_task.await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn reset_on_drop_clears_queued_data_after_end_stream_and_disarm_preserves_delivery() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (armed_tx, armed_rx) = tokio::sync::oneshot::channel();
        let (disarmed_tx, disarmed_rx) = tokio::sync::oneshot::channel();
        let (armed_dropped_tx, armed_dropped_rx) = tokio::sync::oneshot::channel();
        let (disarmed_dropped_tx, disarmed_dropped_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let mut h2 = h2::server::Builder::new()
                .initial_window_size(16_384)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let mut armed_tx = Some(armed_tx);
            let mut disarmed_tx = Some(disarmed_tx);
            let mut armed_dropped_rx = Some(armed_dropped_rx);
            let mut disarmed_dropped_rx = Some(disarmed_dropped_rx);
            let mut tasks = Vec::new();
            while let Some(Ok((req, mut respond))) = h2.accept().await {
                let is_armed = req.uri().path() == "/armed";
                let tx = if is_armed {
                    armed_tx.take().unwrap()
                } else {
                    disarmed_tx.take().unwrap()
                };
                let dropped_rx = if is_armed {
                    armed_dropped_rx.take().unwrap()
                } else {
                    disarmed_dropped_rx.take().unwrap()
                };
                tasks.push(tokio::spawn(async move {
                    let mut recv = req.into_body();
                    // Read the first window's worth without releasing flow control so the rest of
                    // the 60 KiB upload stays queued in the client's `h2` send buffer after
                    // `send_data(..., true)`.
                    let mut total = 0usize;
                    while total < 16_384 {
                        match recv.data().await {
                            Some(Ok(chunk)) => total += chunk.len(),
                            other => panic!("unexpected initial read: {other:?}"),
                        }
                    }
                    respond
                        .send_response(
                            Response::builder().status(StatusCode::OK).body(()).unwrap(),
                            true,
                        )
                        .unwrap();
                    // Wait until client has dropped `ResetOnDrop`, then release window capacity.
                    dropped_rx.await.unwrap();
                    let _ = recv.flow_control().release_capacity(16_384);
                    let mut reset_reason = None;
                    while let Some(res) = recv.data().await {
                        match res {
                            Ok(chunk) => {
                                total += chunk.len();
                                let _ = recv.flow_control().release_capacity(chunk.len());
                            }
                            Err(err) => {
                                reset_reason = err.reason();
                                break;
                            }
                        }
                    }
                    let _ = tx.send((total, reset_reason));
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });

        let (mut sender, conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);

        let payload = Bytes::from(vec![b'q'; 60_000]);

        // 1. Armed `ResetOnDrop`: after `send_data(..., true)` buffers all 60 KiB (with only 16 KiB
        //    sent on the wire), dropping the armed guard sends `RST_STREAM(CANCEL)` and clears the
        //    remaining buffered `DATA` frames instead of draining all 60 KiB.
        sender.ready().await.unwrap();
        let (resp_fut, mut raw_send) = sender
            .send_request(
                Request::post("http://localhost/armed").body(()).unwrap(),
                false,
            )
            .unwrap();
        raw_send.reserve_capacity(payload.len());
        raw_send.send_data(payload.clone(), true).unwrap();
        let guard = ResetOnDrop::new(raw_send);
        let resp = resp_fut.await.unwrap();
        assert!(
            collect_bounded(resp.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );
        drop(guard);
        let _ = armed_dropped_tx.send(());
        let (armed_bytes, armed_reset) = armed_rx.await.unwrap();
        assert_eq!(armed_bytes, 16_384);
        assert_eq!(
            armed_reset,
            Some(h2::Reason::CANCEL),
            "armed ResetOnDrop must cancel queued DATA frames after END_STREAM"
        );

        // 2. Disarmed `ResetOnDrop`: calling `disarm()` skips the drop reset so all 60 KiB deliver
        //    cleanly to EOF.
        sender.ready().await.unwrap();
        let (resp_fut, mut raw_send) = sender
            .send_request(
                Request::post("http://localhost/disarmed").body(()).unwrap(),
                false,
            )
            .unwrap();
        raw_send.reserve_capacity(payload.len());
        raw_send.send_data(payload, true).unwrap();
        let mut guard = ResetOnDrop::new(raw_send);
        let resp = resp_fut.await.unwrap();
        assert!(
            collect_bounded(resp.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );
        guard.disarm();
        drop(guard);
        let _ = disarmed_dropped_tx.send(());
        let (disarmed_bytes, disarmed_reset) = disarmed_rx.await.unwrap();
        assert_eq!(disarmed_bytes, 60_000);
        assert_eq!(
            disarmed_reset, None,
            "disarmed ResetOnDrop must not reset cleanly finished streams"
        );

        drop(sender);
        let _ = conn_task.await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn close_gracefully_delivers_clean_end_stream() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (graceful_tx, graceful_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let mut h2 = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let mut graceful_tx = Some(graceful_tx);
            let mut tasks = Vec::new();
            while let Some(Ok((req, mut respond))) = h2.accept().await {
                let tx = graceful_tx.take().unwrap();
                tasks.push(tokio::spawn(async move {
                    let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                    let _send = respond.send_response(resp, true).unwrap();
                    let outcome = collect_bounded(req.into_body(), 1024)
                        .await
                        .map(|body| body.is_empty());
                    let _ = tx.send(outcome);
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });

        let (mut sender, conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);

        sender.ready().await.unwrap();
        let (resp_fut, send_stream) = sender
            .send_request(
                Request::post("http://localhost/graceful").body(()).unwrap(),
                false,
            )
            .unwrap();
        let mut send_stream = ResetOnDrop::new(send_stream);
        let resp = resp_fut.await.unwrap();
        send_stream.close_gracefully();
        assert!(
            graceful_rx.await.unwrap().unwrap(),
            "close_gracefully must deliver clean END_STREAM to peer"
        );
        assert!(
            collect_bounded(resp.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );
        send_stream.disarm();
        drop(send_stream);

        drop(sender);
        let _ = conn_task.await;
        server.await.unwrap();
    }

    #[test]
    #[should_panic(expected = "upload chunk size must be positive")]
    fn upload_body_rejects_zero_chunk_size() {
        let _ = UploadBody::new(Bytes::from_static(b"abc")).with_chunk_size(0);
    }

    #[test]
    fn upload_body_debug_omits_payload_bytes() {
        let upload = UploadBody::new(Bytes::from_static(b"top-secret-body-bytes"));
        let dbg = format!("{upload:?}");
        assert!(!dbg.contains("top-secret-body-bytes"), "got: {dbg}");
        assert!(dbg.contains("remaining_len: 21"), "got: {dbg}");
    }

    #[tokio::test]
    async fn upload_body_respects_chunk_size_with_pre_reserved_capacity() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (max_chunk_tx, max_chunk_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let mut h2 = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let mut max_chunk_tx = Some(max_chunk_tx);
            let mut tasks = Vec::new();
            while let Some(Ok((req, mut respond))) = h2.accept().await {
                let tx = max_chunk_tx.take().unwrap();
                tasks.push(tokio::spawn(async move {
                    let mut recv = req.into_body();
                    let mut total = 0usize;
                    let mut max_chunk = 0usize;
                    while let Some(chunk) = recv.data().await {
                        let chunk = chunk.unwrap();
                        max_chunk = max_chunk.max(chunk.len());
                        total += chunk.len();
                        let _ = recv.flow_control().release_capacity(chunk.len());
                    }
                    assert_eq!(total, 4096);
                    let _ = tx.send(max_chunk);
                    respond
                        .send_response(
                            Response::builder().status(StatusCode::OK).body(()).unwrap(),
                            true,
                        )
                        .unwrap();
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });

        let (mut sender, conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);
        sender.ready().await.unwrap();
        let (resp_fut, mut send) = sender
            .send_request(
                Request::put("http://localhost/chunk-cap").body(()).unwrap(),
                false,
            )
            .unwrap();
        // Pre-reserve 4,096 bytes before invoking `UploadBody` with a 256-byte chunk limit.
        assert_eq!(next_capacity(&mut send, 4096).await.unwrap(), Some(4096));
        let mut upload = UploadBody::new(Bytes::from(vec![b'c'; 4096])).with_chunk_size(256);
        assert!(upload.drive(&mut send).await);
        assert!(upload.is_complete());
        drop(send);
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            collect_bounded(resp.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            max_chunk_rx.await.unwrap() <= 256,
            "UploadBody must not exceed configured chunk_size even with larger reserved capacity"
        );

        drop(sender);
        let _ = conn_task.await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn upload_body_early_rejection_unblocks_stalled_upload() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);

        let server = tokio::spawn(async move {
            // Tiny initial stream window so a 256 KiB upload blocks on send capacity unless the
            // client races the upload against reading the response.
            let mut h2 = h2::server::Builder::new()
                .initial_window_size(1024)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let mut tasks = Vec::new();
            while let Some(Ok((req, mut respond))) = h2.accept().await {
                tasks.push(tokio::spawn(async move {
                    let resp = Response::builder()
                        .status(StatusCode::CONFLICT)
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    send.send_data(Bytes::from_static(b"already-exists"), true)
                        .unwrap();
                    let mut recv = req.into_body();
                    while let Some(res) = recv.data().await {
                        if res.is_err() {
                            break;
                        }
                    }
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });

        let (mut sender, conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);

        sender.ready().await.unwrap();
        let payload = Bytes::from(vec![b'x'; 256 * 1024]);
        let req = Request::builder()
            .method(Method::PUT)
            .uri("http://localhost/reject")
            .header(http::header::CONTENT_LENGTH, payload.len())
            .body(())
            .unwrap();
        let (resp_fut, send_stream) = sender.send_request(req, false).unwrap();
        let mut send_stream = ResetOnDrop::new(send_stream);
        let mut upload = UploadBody::new(payload);

        let resp = upload
            .drive_concurrently(send_stream.stream_mut(), resp_fut)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        assert!(!upload.is_complete());
        assert!(upload.first_sent_at().is_none());
        let body = collect_bounded(resp.into_body(), 1024).await.unwrap();
        assert_eq!(body.as_ref(), b"already-exists");
        drop(send_stream);

        drop(sender);
        let _ = conn_task.await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn upload_body_supports_timing_opt_in_and_custom_chunk_size() {
        let (client_io, server_io) = tokio::io::duplex(256 * 1024);
        let (max_chunk_tx, max_chunk_rx) = tokio::sync::oneshot::channel();

        let server = tokio::spawn(async move {
            let mut h2 = h2::server::Builder::new()
                .max_frame_size(64 * 1024)
                .initial_window_size(256 * 1024)
                .initial_connection_window_size(256 * 1024)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let mut max_chunk_tx = Some(max_chunk_tx);
            let mut tasks = Vec::new();
            while let Some(Ok((req, mut respond))) = h2.accept().await {
                let is_large = req.uri().path() == "/large-chunk";
                let tx = is_large.then(|| max_chunk_tx.take().unwrap());
                tasks.push(tokio::spawn(async move {
                    let mut recv = req.into_body();
                    let mut total = 0usize;
                    let mut max_chunk = 0usize;
                    while let Some(chunk) = recv.data().await {
                        let chunk = chunk.unwrap();
                        max_chunk = max_chunk.max(chunk.len());
                        total += chunk.len();
                        let _ = recv.flow_control().release_capacity(chunk.len());
                    }
                    assert_eq!(total, 64 * 1024);
                    if let Some(tx) = tx {
                        let _ = tx.send(max_chunk);
                    }
                    respond
                        .send_response(
                            Response::builder()
                                .status(StatusCode::CREATED)
                                .body(())
                                .unwrap(),
                            true,
                        )
                        .unwrap();
                }));
            }
            for task in tasks {
                task.await.unwrap();
            }
        });

        let cfg = ConnectionConfig::new().with_max_frame_size(64 * 1024);
        let (mut sender, conn) = handshake(client_io, &cfg).await.unwrap();
        let conn_task = tokio::spawn(conn);

        // 1. Default timing leaves `first_sent_at` as `None`.
        sender.ready().await.unwrap();
        let payload = Bytes::from(vec![b'y'; 64 * 1024]);
        let (resp_fut, send_stream) = sender
            .send_request(
                Request::put("http://localhost/default").body(()).unwrap(),
                false,
            )
            .unwrap();
        let mut send_stream = ResetOnDrop::new(send_stream);
        let mut upload = UploadBody::new(payload);
        let resp = upload
            .drive_concurrently(send_stream.stream_mut(), resp_fut)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert!(upload.is_complete());
        assert!(upload.body_sent());
        assert!(upload.first_sent_at().is_none());
        assert!(
            collect_bounded(resp.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );
        send_stream.disarm();
        drop(send_stream);

        // 2. `.with_timing(true)` records `first_sent_at`, and `.with_chunk_size(64 KiB)` sends
        //    chunks larger than `DEFAULT_SEND_CHUNK_BYTES` once peer settings raise frame size.
        sender.ready().await.unwrap();
        let payload = Bytes::from(vec![b'z'; 64 * 1024]);
        let (resp_fut, send_stream) = sender
            .send_request(
                Request::put("http://localhost/large-chunk")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let mut send_stream = ResetOnDrop::new(send_stream);
        let mut upload = UploadBody::new(payload)
            .with_timing(true)
            .with_chunk_size(64 * 1024);
        let resp = upload
            .drive_concurrently(send_stream.stream_mut(), resp_fut)
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert!(upload.is_complete());
        assert!(upload.first_sent_at().is_some());
        assert!(
            collect_bounded(resp.into_body(), 0)
                .await
                .unwrap()
                .is_empty()
        );
        send_stream.disarm();
        drop(send_stream);

        assert!(
            max_chunk_rx.await.unwrap() > DEFAULT_SEND_CHUNK_BYTES,
            "with_chunk_size(64 KiB) must send frames larger than DEFAULT_SEND_CHUNK_BYTES"
        );

        drop(sender);
        let _ = conn_task.await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn upload_body_failure_stays_incomplete_across_redrives() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut h2 = h2::server::Builder::new()
                .initial_window_size(1024)
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            while let Some(Ok((req, mut respond))) = h2.accept().await {
                if req.uri().path() == "/reset" {
                    respond.send_reset(h2::Reason::CANCEL);
                } else {
                    respond
                        .send_response(
                            Response::builder().status(StatusCode::OK).body(()).unwrap(),
                            true,
                        )
                        .unwrap();
                }
            }
        });

        let (mut sender, conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);

        // Peer reset stops upload and keeps `is_complete() == false` across repeated drives.
        sender.ready().await.unwrap();
        let (resp_fut, mut send_stream) = sender
            .send_request(
                Request::put("http://localhost/reset").body(()).unwrap(),
                false,
            )
            .unwrap();
        let mut upload = UploadBody::new(Bytes::from(vec![b'w'; 64 * 1024]));
        assert!(!upload.drive(&mut send_stream).await);
        assert!(!upload.is_complete());
        assert!(!upload.drive(&mut send_stream).await);
        assert!(resp_fut.await.is_err());
        drop(send_stream);

        // Single-chunk failure on an already-closed send half keeps `body_sent()` false too.
        sender.ready().await.unwrap();
        let (resp_fut, mut send_stream) = sender
            .send_request(
                Request::put("http://localhost/closed").body(()).unwrap(),
                false,
            )
            .unwrap();
        send_stream.send_data(Bytes::new(), true).unwrap();
        let mut upload = UploadBody::new(Bytes::from_static(b"0123456789abcdef"));
        assert!(!upload.drive(&mut send_stream).await);
        assert!(!upload.is_complete());
        assert!(!upload.body_sent());
        assert!(!upload.drive(&mut send_stream).await);
        drop(send_stream);
        let _ = resp_fut.await;

        drop(sender);
        let _ = conn_task.await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn collect_bounded_releases_flow_control_and_enforces_limits() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let payload_len = 256 * 1024;
        let expected = Bytes::from(vec![0xAB; payload_len]);

        let server = tokio::spawn({
            let expected = expected.clone();
            async move {
                let mut h2 = h2::server::Builder::new()
                    .handshake(server_io)
                    .await
                    .unwrap();
                while let Some(Ok((req, mut respond))) = h2.accept().await {
                    let expected = expected.clone();
                    tokio::spawn(async move {
                        let resp = Response::builder().status(StatusCode::OK).body(()).unwrap();
                        match req.uri().path() {
                            "/empty" => {
                                respond.send_response(resp, true).unwrap();
                            }
                            "/single" => {
                                let mut send = respond.send_response(resp, false).unwrap();
                                send.send_data(Bytes::from_static(b"12345678"), true)
                                    .unwrap();
                            }
                            "/multi" => {
                                let mut send = respond.send_response(resp, false).unwrap();
                                send.send_data(Bytes::from_static(b"abcd"), false).unwrap();
                                send.send_data(Bytes::new(), false).unwrap();
                                send.send_data(Bytes::from_static(b"efgh"), false).unwrap();
                                send.send_data(Bytes::new(), true).unwrap();
                            }
                            _ => {
                                let mut send = respond.send_response(resp, false).unwrap();
                                let mut upload = UploadBody::new(expected);
                                let _ = upload.drive(&mut send).await;
                            }
                        }
                    });
                }
            }
        });

        // Stream window smaller than payload: without capacity release, the transfer would stall.
        let cfg = ConnectionConfig::new()
            .with_initial_window_size(16 * 1024)
            .with_initial_connection_window_size(65_535);
        let (mut sender, conn) = handshake(client_io, &cfg).await.unwrap();
        let conn_task = tokio::spawn(conn);

        // Large multi-chunk transfer exceeding stream & connection windows.
        sender.ready().await.unwrap();
        let (resp_fut, _) = sender
            .send_request(
                Request::get("http://localhost/blob").body(()).unwrap(),
                true,
            )
            .unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(
            collect_bounded(resp.into_body(), payload_len)
                .await
                .unwrap(),
            expected
        );

        // Empty body.
        sender.ready().await.unwrap();
        let (resp_fut, _) = sender
            .send_request(
                Request::get("http://localhost/empty").body(()).unwrap(),
                true,
            )
            .unwrap();
        assert!(
            collect_bounded(resp_fut.await.unwrap().into_body(), 8)
                .await
                .unwrap()
                .is_empty()
        );

        // Single-frame exact limit succeeds; 1 byte under fails.
        for (limit, should_succeed) in [(8, true), (7, false)] {
            sender.ready().await.unwrap();
            let (resp_fut, _) = sender
                .send_request(
                    Request::get("http://localhost/single").body(()).unwrap(),
                    true,
                )
                .unwrap();
            let res = collect_bounded(resp_fut.await.unwrap().into_body(), limit).await;
            if should_succeed {
                assert_eq!(res.unwrap().as_ref(), b"12345678");
            } else {
                assert!(matches!(res, Err(CollectError::TooLarge(7))));
            }
        }

        // RecvDataStream skips both intermediate and terminal empty DATA frames.
        sender.ready().await.unwrap();
        let (resp_fut, _) = sender
            .send_request(
                Request::get("http://localhost/multi").body(()).unwrap(),
                true,
            )
            .unwrap();
        let mut recv_stream = resp_fut.await.unwrap().into_body();
        assert_eq!(
            recv_stream.next_data().await.unwrap().unwrap().as_ref(),
            b"abcd"
        );
        assert_eq!(
            recv_stream.next_data().await.unwrap().unwrap().as_ref(),
            b"efgh"
        );
        assert!(recv_stream.next_data().await.is_none());
        assert!(recv_stream.is_end_stream());
        drop(recv_stream);

        // Multi-frame with empty intermediate/terminal frames: exact limit succeeds; 1 byte under
        // fails.
        for (limit, should_succeed) in [(8, true), (7, false)] {
            sender.ready().await.unwrap();
            let (resp_fut, _) = sender
                .send_request(
                    Request::get("http://localhost/multi").body(()).unwrap(),
                    true,
                )
                .unwrap();
            let res = collect_bounded(resp_fut.await.unwrap().into_body(), limit).await;
            if should_succeed {
                assert_eq!(res.unwrap().as_ref(), b"abcdefgh");
            } else {
                assert!(matches!(res, Err(CollectError::TooLarge(7))));
            }
        }

        drop(sender);
        let _ = conn_task.await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn collect_error_redacts_goaway_and_does_not_duplicate_chain() {
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let secret = b"secret-collect-goaway-data";
        let goaway_server = tokio::spawn(async move {
            server_io
                .write_all(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut preface = [0u8; 24];
            server_io.read_exact(&mut preface).await.unwrap();
            let mut payload = Vec::with_capacity(8 + secret.len());
            payload.extend_from_slice(&0u32.to_be_bytes());
            payload.extend_from_slice(&1u32.to_be_bytes()); // PROTOCOL_ERROR
            payload.extend_from_slice(secret);
            let len = payload.len() as u32;
            let header = [
                ((len >> 16) & 0xff) as u8,
                ((len >> 8) & 0xff) as u8,
                (len & 0xff) as u8,
                0x07,
                0x00,
                0,
                0,
                0,
                0,
            ];
            server_io.write_all(&header).await.unwrap();
            server_io.write_all(&payload).await.unwrap();
            server_io.flush().await.unwrap();
            let _ = server_io.shutdown().await;
        });
        let (mut sender, conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);
        let h2_err = loop {
            match sender.ready().await {
                Ok(()) => tokio::task::yield_now().await,
                Err(err) => break err,
            }
        };
        let expected_msg = h2_err.to_string();
        let collect_err = CollectError::from(h2_err);
        assert!(
            !collect_err
                .to_string()
                .contains("secret-collect-goaway-data")
        );
        assert!(!format!("{collect_err:?}").contains("secret-collect-goaway-data"));
        assert_eq!(format_error_chain(&collect_err), expected_msg);
        let _ = conn_task.await;
        goaway_server.await.unwrap();
    }
}
