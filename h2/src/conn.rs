//! Single HTTP/2 client connection handshake, sender handle, keep-alive driver, and `h2::Error`
//! helpers.

use std::{
    fmt,
    future::Future,
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};

use bytes::Bytes;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

use crate::{deadline_after, format_error_chain, stream::RecvDataStream};

/// Configuration for HTTP/2 `PING` keep-alive probing driven by [`Connection`].
///
/// Probing runs continuously for the lifetime of the [`Connection`] — covering both active and
/// idle connections — until the connection closes or is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct KeepAlive {
    interval: Duration,
    timeout: Duration,
}

impl KeepAlive {
    /// Send a keep-alive `PING` after `interval` of inbound wire silence, failing [`Connection`]
    /// with [`ConnectionError::KeepAliveTimeout`] if no `PING` ACK arrives within `timeout`.
    ///
    /// # Panics
    ///
    /// Panics if `interval` or `timeout` is zero.
    pub fn new(interval: Duration, timeout: Duration) -> Self {
        assert!(!interval.is_zero(), "keep-alive interval must be non-zero");
        assert!(!timeout.is_zero(), "keep-alive timeout must be non-zero");
        Self { interval, timeout }
    }
}

/// HTTP/2 client connection settings passed to [`handshake`].
///
/// Server push is always disabled (`enable_push(false)`). Out-of-range settings are rejected by
/// [`handshake`] with [`ConnectionError::InvalidConfig`] rather than panicking inside `h2`.
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct ConnectionConfig {
    initial_window_size: Option<u32>,
    initial_connection_window_size: Option<u32>,
    max_frame_size: Option<u32>,
    max_header_list_size: Option<u32>,
    max_send_buffer_size: Option<usize>,
    initial_max_send_streams: Option<usize>,
    max_concurrent_reset_streams: Option<usize>,
    reset_stream_duration: Option<Duration>,
    max_local_error_reset_streams: Option<Option<usize>>,
    keep_alive: Option<KeepAlive>,
}

impl ConnectionConfig {
    /// Start from `h2` defaults with server push disabled and keep-alive disabled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the initial per-stream receive window size in bytes (`<= 2^31 - 1`).
    pub fn with_initial_window_size(mut self, size: u32) -> Self {
        self.initial_window_size = Some(size);
        self
    }

    /// Set the initial connection-level receive window size in bytes (`<= 2^31 - 1`).
    pub fn with_initial_connection_window_size(mut self, size: u32) -> Self {
        self.initial_connection_window_size = Some(size);
        self
    }

    /// Set the maximum HTTP/2 frame payload size in bytes (`16_384..=16_777_215`).
    pub fn with_max_frame_size(mut self, size: u32) -> Self {
        self.max_frame_size = Some(size);
        self
    }

    /// Set the maximum uncompressed header list size in bytes.
    pub fn with_max_header_list_size(mut self, size: u32) -> Self {
        self.max_header_list_size = Some(size);
        self
    }

    /// Set the maximum outbound send buffer size per stream in bytes (`1..=u32::MAX`).
    pub fn with_max_send_buffer_size(mut self, size: usize) -> Self {
        self.max_send_buffer_size = Some(size);
        self
    }

    /// Set the initial outbound concurrent stream cap before the peer's `SETTINGS` arrives.
    pub fn with_initial_max_send_streams(mut self, max: usize) -> Self {
        self.initial_max_send_streams = Some(max);
        self
    }

    /// Set the maximum number of locally reset streams remembered.
    pub fn with_max_concurrent_reset_streams(mut self, max: usize) -> Self {
        self.max_concurrent_reset_streams = Some(max);
        self
    }

    /// Set how long locally reset streams are retained in `h2`'s reset-stream tracking queue.
    pub fn with_reset_stream_duration(mut self, duration: Duration) -> Self {
        self.reset_stream_duration = Some(duration);
        self
    }

    /// Override `h2`'s lifetime local-error-reset stream limit (`None` disables the limit).
    pub fn with_max_local_error_reset_streams(mut self, max: Option<usize>) -> Self {
        self.max_local_error_reset_streams = Some(max);
        self
    }

    /// Enable HTTP/2 `PING` keep-alive probing on the returned [`Connection`].
    pub fn with_keep_alive(mut self, keep_alive: KeepAlive) -> Self {
        self.keep_alive = Some(keep_alive);
        self
    }

    fn validate(&self) -> Result<(), &'static str> {
        if let Some(size) = self.initial_window_size
            && size > i32::MAX as u32
        {
            return Err("initial_window_size must be <= 2^31 - 1");
        }
        if let Some(size) = self.initial_connection_window_size
            && size > i32::MAX as u32
        {
            return Err("initial_connection_window_size must be <= 2^31 - 1");
        }
        if let Some(size) = self.max_frame_size
            && !(16_384..=16_777_215).contains(&size)
        {
            return Err("max_frame_size must be in 16384..=16777215");
        }
        if let Some(size) = self.max_send_buffer_size
            && (size == 0 || size > u32::MAX as usize)
        {
            return Err("max_send_buffer_size must be in 1..=u32::MAX");
        }
        Ok(())
    }

    fn apply(&self, builder: &mut h2::client::Builder) {
        builder.enable_push(false);
        if let Some(size) = self.initial_window_size {
            builder.initial_window_size(size);
        }
        if let Some(size) = self.initial_connection_window_size {
            builder.initial_connection_window_size(size);
        }
        if let Some(size) = self.max_frame_size {
            builder.max_frame_size(size);
        }
        if let Some(size) = self.max_header_list_size {
            builder.max_header_list_size(size);
        }
        if let Some(size) = self.max_send_buffer_size {
            builder.max_send_buffer_size(size);
        }
        if let Some(max) = self.initial_max_send_streams {
            builder.initial_max_send_streams(max);
        }
        if let Some(max) = self.max_concurrent_reset_streams {
            builder.max_concurrent_reset_streams(max);
        }
        if let Some(duration) = self.reset_stream_duration {
            builder.reset_stream_duration(duration);
        }
        if let Some(max) = self.max_local_error_reset_streams {
            builder.max_local_error_reset_streams(max);
        }
    }
}

/// Wrapper around [`h2::Error`] that redacts peer-supplied `GOAWAY` debug data in both
/// [`Display`](fmt::Display) and [`Debug`](fmt::Debug).
///
/// [`Error::source`](std::error::Error::source) intentionally returns `None` so error-chain
/// formatters cannot bypass `GOAWAY` redaction.
pub struct H2Error(h2::Error);

impl H2Error {
    /// Borrow the underlying [`h2::Error`].
    pub fn as_inner(&self) -> &h2::Error {
        &self.0
    }

    /// Unwrap the underlying [`h2::Error`].
    pub fn into_inner(self) -> h2::Error {
        self.0
    }

    /// Return `true` when this error indicates that the underlying HTTP/2 connection is unusable
    /// and should be evicted from a pool.
    ///
    /// Stream-level resets (including `REFUSED_STREAM`) return `false`; callers that also want to
    /// evict connections on `REFUSED_STREAM` can combine with
    /// [`is_per_stream_reset`](Self::is_per_stream_reset).
    pub fn is_dead_connection(&self) -> bool {
        is_dead_connection(&self.0)
    }

    /// Return `true` for per-stream resets that leave the underlying connection healthy.
    ///
    /// Excludes `REFUSED_STREAM`, which signals a draining or saturated peer rather than a
    /// localized per-stream error.
    pub fn is_per_stream_reset(&self) -> bool {
        is_per_stream_reset(&self.0)
    }

    /// Return `true` when the peer explicitly reported that a **request** was not processed
    /// (`RST_STREAM(REFUSED_STREAM)` or a remote `GOAWAY`).
    ///
    /// Under RFC 9113 §6.8 / §8.7 and `h2`, when returned by a request's own error path
    /// ([`Sender::ready`], [`Sender::send_request`], [`ResponseFuture`], `SendStream`, or
    /// [`RecvDataStream`]), `h2` delivers remote `GOAWAY` only to streams with `stream_id >
    /// last_stream_id` (streams at or below `last_stream_id` keep draining or fail with `Io` on
    /// EOF), guaranteeing the server did not process that stream so a retry on another connection
    /// is safe even for non-idempotent requests. Do **not** apply this predicate to a
    /// connection-level error (such as [`Sender::close_error`] or [`Connection`] termination) to
    /// classify an already-sent request. For idempotent requests that also retry stale
    /// reused-socket I/O errors, combine with [`is_stale_reused_io`](Self::is_stale_reused_io).
    pub fn is_unprocessed(&self) -> bool {
        is_unprocessed(&self.0)
    }

    /// Return `true` for transport I/O errors (`BrokenPipe`, `ConnectionReset`,
    /// `ConnectionAborted`, `UnexpectedEof`) typical of a stale reused pooled socket closing
    /// mid-flight.
    ///
    /// Unlike [`is_unprocessed`](Self::is_unprocessed), these errors do **not** prove the peer
    /// never processed the request and should only trigger automatic retries for idempotent
    /// operations (or when no request bytes were sent).
    pub fn is_stale_reused_io(&self) -> bool {
        is_stale_reused_io(&self.0)
    }
}

impl From<h2::Error> for H2Error {
    fn from(err: h2::Error) -> Self {
        Self(err)
    }
}

impl fmt::Display for H2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&format_h2_error(&self.0))
    }
}

impl fmt::Debug for H2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("H2Error")
            .field(&format_h2_error(&self.0))
            .finish()
    }
}

impl std::error::Error for H2Error {}

/// Error returned when [`handshake`] rejects invalid settings or a [`Connection`] terminates
/// abnormally.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConnectionError {
    /// Invalid [`ConnectionConfig`] parameter.
    #[error("invalid HTTP/2 connection configuration: {0}")]
    InvalidConfig(&'static str),
    /// Underlying HTTP/2 protocol or transport error (with `GOAWAY` debug data redacted).
    #[error("{0}")]
    H2(H2Error),
    /// Peer did not acknowledge a keep-alive `PING` within the configured timeout.
    #[error("HTTP/2 keep-alive PING timed out")]
    KeepAliveTimeout,
}

impl From<H2Error> for ConnectionError {
    fn from(err: H2Error) -> Self {
        Self::H2(err)
    }
}

impl From<h2::Error> for ConnectionError {
    fn from(err: h2::Error) -> Self {
        Self::H2(H2Error(err))
    }
}

/// Future resolving to an HTTP/2 response head and [`RecvDataStream`] body, with HTTP/2 errors
/// wrapped in [`H2Error`] so `GOAWAY` debug data is redacted end-to-end.
#[derive(Debug)]
pub struct ResponseFuture(h2::client::ResponseFuture);

impl ResponseFuture {
    /// Return the HTTP/2 stream ID assigned to this request.
    pub fn stream_id(&self) -> h2::StreamId {
        self.0.stream_id()
    }
}

impl Future for ResponseFuture {
    type Output = Result<http::Response<RecvDataStream>, H2Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0)
            .poll(cx)
            .map_ok(|resp| resp.map(RecvDataStream::new))
            .map_err(H2Error)
    }
}

/// Cloneable HTTP/2 request sender handle returned by [`handshake`].
///
/// Wraps [`h2::client::SendRequest<Bytes>`] with lock-free liveness checking
/// ([`is_closed`](Self::is_closed)) that observes driver termination, remote `GOAWAY` drains, and
/// stream-ID exhaustion without acquiring `h2`'s internal mutex.
///
/// # Concurrency and `h2` pending-stream caveats
///
/// - Cloning a `Sender` (like [`h2::client::SendRequest::clone`]) resets any pending stream-open
///   reservation on the clone. Pools that enforce per-connection concurrency caps above `Sender`
///   should dispatch each request on a short-lived clone dropped immediately after
///   [`send_request`](Self::send_request); retaining a long-lived `Sender` after calling
///   `send_request` at peer stream capacity keeps `h2`'s internal `pending` stream reference alive
///   and can delay `RST_STREAM(CANCEL)` delivery when a stream is cancelled.
/// - Calling `send_request` while the peer's concurrent stream limit is `0` or saturated queues the
///   request in `h2`'s `pending_open` list; if the caller later cancels that stream before the peer
///   raises the limit, `h2` can still transmit the queued `HEADERS` once capacity opens before
///   sending `RST_STREAM(CANCEL)`. Callers requiring strict cancellation guarantees when
///   `max_concurrent_send_streams() == 0` should gate stream dispatch outside `h2`.
#[derive(Clone, Debug)]
pub struct Sender {
    inner: h2::client::SendRequest<Bytes>,
    state: Arc<ConnState>,
}

impl Sender {
    /// Return the underlying [`H2Error`] if the connection can no longer open **new** streams
    /// (because it has failed, received a remote `GOAWAY`, or exhausted its HTTP/2 stream ID
    /// space).
    ///
    /// Returns `None` while the connection is still accepting streams (including when it is
    /// merely at peer concurrency capacity). Internally clones the underlying `h2` handle so it
    /// does not disturb any in-progress `poll_ready` waker on `self` (acquiring `h2`'s internal
    /// mutex).
    ///
    /// Because this reports a connection-level drain/close error rather than a stream-specific
    /// outcome, do not pass it to [`H2Error::is_unprocessed`] to decide whether an
    /// **already-sent** request was unprocessed — inspect that request's own [`ResponseFuture`] or
    /// stream error instead.
    pub fn close_error(&self) -> Option<H2Error> {
        // `SendRequest::clone` clears `pending`, so `poll_ready` on the clone checks only
        // `conn_error` (including remote `GOAWAY` while streams drain) and stream-ID availability
        // without touching the waker or registering in `pending_open`.
        let mut probe = self.inner.clone();
        match probe.poll_ready(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(Err(err)) => {
                if is_dead_connection(&err) {
                    self.state.mark_draining();
                }
                Some(H2Error(err))
            }
            _ => None,
        }
    }

    /// Lock-free check returning `true` once the [`Connection`] driver has closed, processed a
    /// remote `GOAWAY` frame, or exhausted its HTTP/2 stream ID space (or after a sender operation
    /// observes a dead-connection error).
    pub fn is_closed(&self) -> bool {
        self.state.is_closed()
    }

    /// Return `true` once the peer's initial `SETTINGS` ACK frame has been read from the wire,
    /// proving the peer processed the client HTTP/2 connection preface.
    pub fn peer_ready(&self) -> bool {
        self.state.peer_ready()
    }

    /// Return `true` while a keep-alive `PING` probe is in flight awaiting the peer's `PONG`.
    ///
    /// Pools can check this directly on a pooled `Sender` to avoid routing new requests onto a
    /// connection whose keep-alive timeout is already counting down, without wrapping
    /// [`Connection`] in a custom poll loop or evicting a healthy connection mid-probe.
    pub fn is_awaiting_pong(&self) -> bool {
        self.state.is_awaiting_pong()
    }

    /// Poll for readiness to open a new HTTP/2 stream.
    ///
    /// Checks connection health and stream-ID availability, and waits only for a prior
    /// `pending_open` stream sent on **this same `Sender` instance**. Because cloning a `Sender`
    /// clears `pending`, `poll_ready` on a fresh clone returns `Ready(Ok(()))` even when the peer
    /// is at `SETTINGS_MAX_CONCURRENT_STREAMS`; callers enforcing peer stream limits should gate
    /// concurrency using [`max_concurrent_send_streams`](Self::max_concurrent_send_streams) above
    /// `Sender`.
    pub fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), H2Error>> {
        self.inner.poll_ready(cx).map_err(|err| {
            if is_dead_connection(&err) {
                self.state.mark_draining();
            }
            H2Error(err)
        })
    }

    /// Wait until [`poll_ready`](Self::poll_ready) completes (connection open, stream IDs
    /// available, and no prior `pending_open` stream on this `Sender` instance).
    pub async fn ready(&mut self) -> Result<(), H2Error> {
        std::future::poll_fn(|cx| self.poll_ready(cx)).await
    }

    /// Open a new HTTP/2 stream and send the request headers.
    ///
    /// Call [`ready`](Self::ready) (or [`poll_ready`](Self::poll_ready)) beforehand to verify the
    /// connection is open and has available stream IDs. Note that calling `ready()` on a fresh
    /// clone does not wait for peer `SETTINGS_MAX_CONCURRENT_STREAMS` headroom.
    pub fn send_request(
        &mut self,
        request: http::Request<()>,
        end_of_stream: bool,
    ) -> Result<(ResponseFuture, h2::SendStream<Bytes>), H2Error> {
        let (resp_fut, send_stream) =
            self.inner
                .send_request(request, end_of_stream)
                .map_err(|err| {
                    if is_dead_connection(&err) {
                        self.state.mark_draining();
                    }
                    H2Error(err)
                })?;
        // Client stream IDs are odd up to 2^31 - 1; once the final ID is issued, no new stream can
        // open on this connection.
        if u32::from(resp_fut.stream_id()) == 0x7fff_ffff {
            self.state.mark_draining();
        }
        Ok((ResponseFuture(resp_fut), send_stream))
    }

    /// Current peer-advertised `SETTINGS_MAX_CONCURRENT_STREAMS` (or the configured initial cap
    /// until the peer's `SETTINGS` frame is processed, or `0` after the connection has closed).
    ///
    /// Lock-free atomic read updated by [`Connection`] before clearing
    /// [`is_awaiting_pong`](Self::is_awaiting_pong) on each poll.
    pub fn max_concurrent_send_streams(&self) -> usize {
        self.state.max_send_streams()
    }
}

/// Nanosecond-resolution monotonic read clock used when keep-alive is enabled.
#[derive(Debug)]
struct ReadClock {
    base: Instant,
    last_read_ns: AtomicU64,
}

impl ReadClock {
    fn new() -> Self {
        Self {
            base: Instant::now(),
            last_read_ns: AtomicU64::new(0),
        }
    }

    fn touch(&self) {
        let elapsed_ns = Instant::now()
            .saturating_duration_since(self.base)
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        self.last_read_ns.store(elapsed_ns, Ordering::Relaxed);
    }

    fn last_read_at(&self) -> Instant {
        self.base + Duration::from_nanos(self.last_read_ns.load(Ordering::Relaxed))
    }
}

const FLAG_PEER_READY: u8 = 1 << 0;
const FLAG_AWAITING_PONG: u8 = 1 << 1;
const FLAG_CLOSED: u8 = 1 << 2;
const FLAG_DRAINING: u8 = 1 << 3;
const FLAG_WIRE_GOAWAY: u8 = 1 << 4;

/// Lock-free state shared between [`Sender`], [`Connection`], and [`ActivityIo`]: optional
/// inbound wire-read clock, peer concurrent-stream limit, and peer-ready/probing/closed flags.
#[derive(Debug)]
struct ConnState {
    clock: Option<ReadClock>,
    max_send_streams: AtomicUsize,
    flags: AtomicU8,
}

impl ConnState {
    fn new(track_reads: bool) -> Self {
        Self {
            clock: track_reads.then(ReadClock::new),
            max_send_streams: AtomicUsize::new(usize::MAX),
            flags: AtomicU8::new(0),
        }
    }

    fn update_max_send_streams(&self, max: usize) {
        if self.max_send_streams.load(Ordering::Relaxed) != max {
            self.max_send_streams.store(max, Ordering::Release);
        }
    }

    fn max_send_streams(&self) -> usize {
        self.max_send_streams.load(Ordering::Acquire)
    }

    fn touch(&self) {
        if let Some(clock) = &self.clock {
            clock.touch();
        }
    }

    fn last_read_at(&self) -> Option<Instant> {
        self.clock.as_ref().map(ReadClock::last_read_at)
    }

    fn mark_peer_ready(&self) {
        self.flags.fetch_or(FLAG_PEER_READY, Ordering::Release);
    }

    fn peer_ready(&self) -> bool {
        self.flags.load(Ordering::Acquire) & FLAG_PEER_READY != 0
    }

    fn set_awaiting_pong(&self, awaiting: bool) {
        if awaiting {
            self.flags.fetch_or(FLAG_AWAITING_PONG, Ordering::Release);
        } else {
            self.flags.fetch_and(!FLAG_AWAITING_PONG, Ordering::Release);
        }
    }

    fn is_awaiting_pong(&self) -> bool {
        self.flags.load(Ordering::Acquire) & FLAG_AWAITING_PONG != 0
    }

    fn mark_wire_goaway(&self) {
        self.flags.fetch_or(FLAG_WIRE_GOAWAY, Ordering::Relaxed);
    }

    fn promote_wire_goaway(&self) {
        let flags = self.flags.load(Ordering::Relaxed);
        if flags & FLAG_WIRE_GOAWAY != 0 && flags & FLAG_DRAINING == 0 {
            self.flags.fetch_or(FLAG_DRAINING, Ordering::Release);
        }
    }

    fn mark_draining(&self) {
        if self.flags.load(Ordering::Relaxed) & FLAG_DRAINING == 0 {
            self.flags.fetch_or(FLAG_DRAINING, Ordering::Release);
        }
    }

    fn mark_closed(&self) {
        self.max_send_streams.store(0, Ordering::Release);
        self.flags.fetch_or(FLAG_CLOSED, Ordering::Release);
        self.flags.fetch_and(!FLAG_AWAITING_PONG, Ordering::Release);
    }

    fn is_closed(&self) -> bool {
        self.flags.load(Ordering::Acquire) & (FLAG_CLOSED | FLAG_DRAINING) != 0
    }
}

/// Minimal 9-byte HTTP/2 frame-header observer that watches inbound wire bytes for the peer's
/// initial `SETTINGS` ACK (proving the peer processed the client preface) and any inbound `GOAWAY`
/// frame (allowing lock-free [`Sender::is_closed`] and [`Connection::is_closed`] during graceful
/// drains). Deactivates once both events have been observed.
struct FrameObserver {
    header: [u8; 9],
    header_len: usize,
    payload_remaining: usize,
    peer_ready: bool,
    in_goaway: bool,
    saw_goaway: bool,
}

impl FrameObserver {
    fn new() -> Self {
        Self {
            header: [0; 9],
            header_len: 0,
            payload_remaining: 0,
            peer_ready: false,
            in_goaway: false,
            saw_goaway: false,
        }
    }

    /// Observe `bytes` read from the wire, returning `(newly_peer_ready, newly_saw_goaway, done)`.
    fn observe(&mut self, mut bytes: &[u8]) -> (bool, bool, bool) {
        const FRAME_SETTINGS: u8 = 0x04;
        const FRAME_GOAWAY: u8 = 0x07;
        const FLAG_ACK: u8 = 0x01;

        let mut newly_peer_ready = false;
        let mut newly_saw_goaway = false;

        // Fast path: skipping inside a multi-read frame payload (e.g. large DATA frames).
        if self.payload_remaining >= bytes.len() {
            self.payload_remaining -= bytes.len();
            if self.in_goaway && self.payload_remaining == 0 {
                self.in_goaway = false;
                self.saw_goaway = true;
                newly_saw_goaway = true;
            }
            return (false, newly_saw_goaway, self.peer_ready && self.saw_goaway);
        }

        while !bytes.is_empty() {
            if self.payload_remaining > 0 {
                let skip = self.payload_remaining.min(bytes.len());
                self.payload_remaining -= skip;
                bytes = &bytes[skip..];
                if self.in_goaway && self.payload_remaining == 0 {
                    self.in_goaway = false;
                    self.saw_goaway = true;
                    newly_saw_goaway = true;
                }
                if bytes.is_empty() {
                    break;
                }
            }

            let take = (self.header.len() - self.header_len).min(bytes.len());
            self.header[self.header_len..][..take].copy_from_slice(&bytes[..take]);
            self.header_len += take;
            bytes = &bytes[take..];

            if self.header_len == self.header.len() {
                let [l0, l1, l2, frame_type, flags, s0, s1, s2, s3] = self.header;
                let length = u32::from_be_bytes([0, l0, l1, l2]) as usize;
                let stream_id = u32::from_be_bytes([s0, s1, s2, s3]) & 0x7fff_ffff;
                if !self.peer_ready
                    && frame_type == FRAME_SETTINGS
                    && flags & FLAG_ACK != 0
                    && length == 0
                    && stream_id == 0
                {
                    self.peer_ready = true;
                    newly_peer_ready = true;
                }
                self.header_len = 0;
                self.payload_remaining = length;
                if frame_type == FRAME_GOAWAY && !self.saw_goaway {
                    if length == 0 {
                        self.saw_goaway = true;
                        newly_saw_goaway = true;
                    } else {
                        self.in_goaway = true;
                    }
                }
            }
        }
        (
            newly_peer_ready,
            newly_saw_goaway,
            self.peer_ready && self.saw_goaway,
        )
    }
}

/// `tokio::io` wrapper placed directly beneath `h2::client::Connection` so keep-alive timers
/// measure real inbound wire reads (not buffered `RecvStream` dequeues) and [`FrameObserver`]
/// detects the peer's initial `SETTINGS` ACK and inbound `GOAWAY` frames lock-free.
struct ActivityIo<T> {
    io: T,
    state: Arc<ConnState>,
    observer: Option<FrameObserver>,
}

impl<T: AsyncRead + Unpin> AsyncRead for ActivityIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let res = Pin::new(&mut this.io).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.state.touch();
            if let Some(observer) = &mut this.observer {
                let (peer_ready, saw_goaway, done) = observer.observe(&buf.filled()[before..]);
                if peer_ready {
                    this.state.mark_peer_ready();
                }
                if saw_goaway {
                    this.state.mark_wire_goaway();
                }
                if done {
                    this.observer = None;
                }
            }
        }
        res
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for ActivityIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().io).poll_write_vectored(cx, bufs)
    }
}

enum KeepAliveState {
    WaitingForPing,
    WaitingForPong,
}

struct KeepAliveDriver {
    ping_pong: h2::PingPong,
    interval: Duration,
    timeout: Duration,
    state: KeepAliveState,
    sleep: Pin<Box<Sleep>>,
}

impl KeepAliveDriver {
    fn new(ping_pong: h2::PingPong, config: KeepAlive, now: Instant) -> Self {
        Self {
            ping_pong,
            interval: config.interval,
            timeout: config.timeout,
            state: KeepAliveState::WaitingForPing,
            sleep: Box::pin(tokio::time::sleep_until(deadline_after(
                now,
                config.interval,
            ))),
        }
    }
}

/// HTTP/2 client connection driver returned by [`handshake`].
///
/// Poll this [`Future`] (in a spawned task or `tokio::select!`) to drive HTTP/2 I/O and optional
/// keep-alive `PING` probes. Completing or dropping `Connection` marks paired [`Sender`] handles
/// closed and tears down the underlying transport.
///
/// # Completion semantics
///
/// - Resolves to `Ok(())` on graceful close or clean peer EOF (including if the peer closes the
///   transport cleanly mid-request without a transport-layer error, and if polled again after
///   completion).
/// - On [`ConnectionError::KeepAliveTimeout`], the underlying transport is dropped immediately so
///   in-flight request futures fail promptly with a broken-pipe [`H2Error`] rather than observing
///   `KeepAliveTimeout` directly.
pub struct Connection<T> {
    inner: Option<h2::client::Connection<ActivityIo<T>, Bytes>>,
    state: Arc<ConnState>,
    keep_alive: Option<KeepAliveDriver>,
}

impl<T> Connection<T> {
    fn close(&mut self) {
        self.state.mark_closed();
        self.keep_alive = None;
        self.inner = None;
    }
}

impl<T> Drop for Connection<T> {
    fn drop(&mut self) {
        self.close();
    }
}

impl<T> fmt::Debug for Connection<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("peer_ready", &self.state.peer_ready())
            .field("last_read_at", &self.state.last_read_at())
            .field("keep_alive", &self.keep_alive.is_some())
            .field("awaiting_pong", &self.state.is_awaiting_pong())
            .finish_non_exhaustive()
    }
}

impl<T> Connection<T> {
    /// Return `true` once the peer's initial `SETTINGS` ACK frame has been read from the wire,
    /// proving the peer processed the client HTTP/2 connection preface.
    pub fn peer_ready(&self) -> bool {
        self.state.peer_ready()
    }

    /// Lock-free check returning `true` once this connection has closed, processed a remote
    /// `GOAWAY` frame, or exhausted its HTTP/2 stream ID space.
    pub fn is_closed(&self) -> bool {
        self.state.is_closed()
    }

    /// Return `true` while a keep-alive `PING` probe is in flight awaiting the peer's `PONG`.
    ///
    /// Also readable lock-free on any cloned [`Sender::is_awaiting_pong`].
    pub fn is_awaiting_pong(&self) -> bool {
        self.state.is_awaiting_pong()
    }

    /// Current peer-advertised `SETTINGS_MAX_CONCURRENT_STREAMS` (or the configured initial cap
    /// until the peer's `SETTINGS` frame is processed, or `0` after the connection has closed).
    pub fn max_concurrent_send_streams(&self) -> usize {
        self.state.max_send_streams()
    }
}

impl<T> Future for Connection<T>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    type Output = Result<(), ConnectionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(Ok(()));
        };

        let inner_poll = Pin::new(&mut *inner).poll(cx);
        // Publish any peer `SETTINGS_MAX_CONCURRENT_STREAMS` update before `poll_pong` can clear
        // `FLAG_AWAITING_PONG`, so concurrent checkouts never observe a cleared probe flag with a
        // stale stream cap. Also promote any inbound wire `GOAWAY` after `inner.poll` processes it.
        this.state
            .update_max_send_streams(inner.max_concurrent_send_streams());
        this.state.promote_wire_goaway();
        if let Poll::Ready(res) = inner_poll {
            this.close();
            return Poll::Ready(res.map_err(ConnectionError::from));
        }

        let terminal_err = 'ka: {
            let Some(ka) = this.keep_alive.as_mut() else {
                return Poll::Pending;
            };

            loop {
                match ka.state {
                    KeepAliveState::WaitingForPong => {
                        // Always poll PONG before timeout sleep so an already-arrived PONG wins.
                        match ka.ping_pong.poll_pong(cx) {
                            Poll::Ready(Ok(_)) => {
                                let last_read = this
                                    .state
                                    .last_read_at()
                                    .expect("keep-alive enables read tracking");
                                ka.sleep
                                    .as_mut()
                                    .reset(deadline_after(last_read, ka.interval));
                                ka.state = KeepAliveState::WaitingForPing;
                                this.state.set_awaiting_pong(false);
                            }
                            Poll::Ready(Err(err)) => {
                                break 'ka ConnectionError::from(err);
                            }
                            Poll::Pending => {
                                if ka.sleep.as_mut().poll(cx).is_ready() {
                                    break 'ka ConnectionError::KeepAliveTimeout;
                                }
                                return Poll::Pending;
                            }
                        }
                    }
                    KeepAliveState::WaitingForPing => {
                        if ka.sleep.as_mut().poll(cx).is_pending() {
                            return Poll::Pending;
                        }
                        let now = Instant::now();
                        let last_read = this
                            .state
                            .last_read_at()
                            .expect("keep-alive enables read tracking");
                        let next_ping_at = deadline_after(last_read, ka.interval);
                        if next_ping_at > now {
                            ka.sleep.as_mut().reset(next_ping_at);
                            continue;
                        }
                        if let Err(err) = ka.ping_pong.send_ping(h2::Ping::opaque()) {
                            break 'ka ConnectionError::from(err);
                        }
                        ka.sleep.as_mut().reset(deadline_after(now, ka.timeout));
                        ka.state = KeepAliveState::WaitingForPong;
                        this.state.set_awaiting_pong(true);
                    }
                }
            }
        };

        // Tear down the inner `h2` connection and socket immediately on terminal completion so
        // callers driving `&mut Connection` in `select!` do not leave in-flight futures hanging or
        // `Sender::ready()` succeeding if `Connection` is retained briefly after `Poll::Ready`.
        this.close();
        Poll::Ready(Err(terminal_err))
    }
}

/// Initiate an HTTP/2 client handshake over `io`, writing only the 24-byte client connection
/// preface without waiting for the peer's response; initial `SETTINGS` and subsequent frames are
/// exchanged once the returned [`Connection`] future is polled.
///
/// Validates `config` before writing to `io` and returns [`ConnectionError::InvalidConfig`] if any
/// setting is outside `h2`'s supported bounds.
pub async fn handshake<T>(
    io: T,
    config: &ConnectionConfig,
) -> Result<(Sender, Connection<T>), ConnectionError>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    config.validate().map_err(ConnectionError::InvalidConfig)?;

    let state = Arc::new(ConnState::new(config.keep_alive.is_some()));
    let mut builder = h2::client::Builder::new();
    config.apply(&mut builder);

    let (inner_sender, mut inner) = builder
        .handshake::<_, Bytes>(ActivityIo {
            io,
            state: Arc::clone(&state),
            observer: Some(FrameObserver::new()),
        })
        .await
        .map_err(ConnectionError::from)?;
    state.update_max_send_streams(inner.max_concurrent_send_streams());

    // Anchor keep-alive timing at handshake completion, not dial start.
    let keep_alive = config.keep_alive.map(|ka_cfg| {
        state.touch();
        let ping_pong = inner.ping_pong().expect("h2 connection provides ping_pong");
        KeepAliveDriver::new(
            ping_pong,
            ka_cfg,
            state
                .last_read_at()
                .expect("keep-alive enables read tracking"),
        )
    });

    Ok((
        Sender {
            inner: inner_sender,
            state: Arc::clone(&state),
        },
        Connection {
            inner: Some(inner),
            state,
            keep_alive,
        },
    ))
}

fn format_h2_error(err: &h2::Error) -> String {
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

fn is_dead_connection(err: &h2::Error) -> bool {
    err.is_io()
        || err.is_go_away()
        || (!err.is_reset() && err.reason().is_some())
        // `h2 0.4.21` does not expose a dedicated predicate for `UserError::OverflowedStreamId`.
        || err.to_string().contains("stream ID overflowed")
}

fn is_per_stream_reset(err: &h2::Error) -> bool {
    err.is_reset() && err.reason() != Some(h2::Reason::REFUSED_STREAM)
}

fn is_unprocessed(err: &h2::Error) -> bool {
    (err.is_go_away() && err.is_remote())
        || (err.is_reset() && err.is_remote() && err.reason() == Some(h2::Reason::REFUSED_STREAM))
}

fn is_stale_reused_io(err: &h2::Error) -> bool {
    err.get_io().is_some_and(|io_err| {
        matches!(
            io_err.kind(),
            io::ErrorKind::BrokenPipe
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::UnexpectedEof
        )
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::{Notify, mpsc, oneshot},
    };

    use super::*;
    use crate::stream::ResetOnDrop;

    const CLIENT_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    #[test]
    fn frame_observer_handles_byte_splits_settings_ack_goaway_and_malformed_frames() {
        // Non-empty SETTINGS (6 bytes), SETTINGS ACK, non-empty DATA (5 bytes), then GOAWAY
        // (8-byte payload), fed 1 byte at a time.
        let mut wire = Vec::new();
        wire.extend_from_slice(&[0, 0, 6, 0x04, 0x00, 0, 0, 0, 0, 0, 3, 0, 0, 0, 128]);
        let ack_end = wire.len() + 9;
        wire.extend_from_slice(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0]);
        wire.extend_from_slice(&[
            0, 0, 5, 0x00, 0x00, 0, 0, 0, 1, b'h', b'e', b'l', b'l', b'o',
        ]);
        wire.extend_from_slice(&[0, 0, 8, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0]);

        let mut observer = FrameObserver::new();
        for (i, byte) in wire.iter().enumerate() {
            let (peer_ready, saw_goaway, done) = observer.observe(std::slice::from_ref(byte));
            assert_eq!(peer_ready, i + 1 == ack_end, "peer_ready mismatch at {i}");
            assert_eq!(saw_goaway, i + 1 == wire.len(), "goaway mismatch at {i}");
            assert_eq!(done, i + 1 == wire.len(), "done mismatch at {i}");
        }

        // Malformed SETTINGS ACK (non-zero length or non-zero stream ID) must not trigger ready.
        let mut bad = FrameObserver::new();
        assert_eq!(
            bad.observe(&[0, 0, 1, 0x04, 0x01, 0, 0, 0, 0, 0xff]),
            (false, false, false)
        );
        assert_eq!(
            bad.observe(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 1]),
            (false, false, false)
        );

        // Plaintext HTTP/1.1 response must not trigger ready or goaway.
        let mut http1 = FrameObserver::new();
        assert_eq!(
            http1.observe(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
            (false, false, false)
        );
    }

    #[test]
    fn public_types_are_send_sync_and_unpin() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        fn assert_unpin<T: Unpin>() {}

        assert_send::<Connection<tokio::net::TcpStream>>();
        assert_unpin::<Connection<tokio::net::TcpStream>>();
        assert_send::<Sender>();
        assert_sync::<Sender>();
        assert_send::<KeepAlive>();
        assert_sync::<KeepAlive>();
        assert_send::<ConnectionConfig>();
        assert_sync::<ConnectionConfig>();
        assert_send::<ResponseFuture>();
        assert_unpin::<ResponseFuture>();
        assert_send::<H2Error>();
        assert_sync::<H2Error>();
        assert_send::<ConnectionError>();
        assert_sync::<ConnectionError>();
    }

    struct RawPeerHandle {
        pings: Arc<AtomicUsize>,
        ping_seen: Arc<Notify>,
        pongs: Arc<AtomicUsize>,
        pong_seen: Arc<Notify>,
        conn_window_updates: Arc<AtomicUsize>,
        send_frame: mpsc::UnboundedSender<Vec<u8>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl RawPeerHandle {
        async fn wait_pings(&self, target: usize) {
            loop {
                let notified = self.ping_seen.notified();
                if self.pings.load(Ordering::SeqCst) >= target {
                    return;
                }
                notified.await;
            }
        }

        async fn wait_pongs(&self, target: usize) {
            loop {
                let notified = self.pong_seen.notified();
                if self.pongs.load(Ordering::SeqCst) >= target {
                    return;
                }
                notified.await;
            }
        }

        fn send_server_ping(&self) {
            let mut frame = vec![0u8; 17];
            frame[2] = 8;
            frame[3] = 0x06; // PING (non-ACK)
            let _ = self.send_frame.send(frame);
        }

        fn abort(self) {
            self.task.abort();
        }
    }

    /// Raw HTTP/2 peer that completes the initial SETTINGS exchange, sends back the client's
    /// parsed `(setting_id, value)` pairs on `handshake_done`, counts client PINGs (optionally
    /// ACKing them) and client PING ACKs, and can inject arbitrary outbound frames.
    async fn spawn_raw_h2_peer(
        mut io: tokio::io::DuplexStream,
        ack_pings: bool,
    ) -> (RawPeerHandle, oneshot::Receiver<Vec<(u16, u32)>>) {
        let pings = Arc::new(AtomicUsize::new(0));
        let ping_seen = Arc::new(Notify::new());
        let pongs = Arc::new(AtomicUsize::new(0));
        let pong_seen = Arc::new(Notify::new());
        let conn_window_updates = Arc::new(AtomicUsize::new(0));
        let (handshake_tx, handshake_rx) = oneshot::channel();
        let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<Vec<u8>>();

        let task = tokio::spawn({
            let pings = Arc::clone(&pings);
            let ping_seen = Arc::clone(&ping_seen);
            let pongs = Arc::clone(&pongs);
            let pong_seen = Arc::clone(&pong_seen);
            let conn_window_updates = Arc::clone(&conn_window_updates);
            async move {
                let mut handshake_tx = Some(handshake_tx);
                // Non-empty server SETTINGS frame (MAX_CONCURRENT_STREAMS = 128) to exercise
                // skipping frame payload before observing the subsequent SETTINGS ACK.
                let server_settings = [
                    0, 0, 6, // length = 6
                    0x04, 0x00, // SETTINGS (non-ACK)
                    0, 0, 0, 0, // stream 0
                    0x00, 0x03, // SETTINGS_MAX_CONCURRENT_STREAMS
                    0, 0, 0, 128,
                ];
                if io.write_all(&server_settings).await.is_err() {
                    return;
                }
                let _ = io.flush().await;

                let mut preface = [0u8; 24];
                if io.read_exact(&mut preface).await.is_err() || preface != CLIENT_PREFACE {
                    return;
                }

                let mut header = [0u8; 9];
                loop {
                    tokio::select! {
                        biased;
                        Some(frame) = frame_rx.recv() => {
                            if io.write_all(&frame).await.is_err() {
                                return;
                            }
                            let _ = io.flush().await;
                        }
                        res = io.read_exact(&mut header) => {
                            if res.is_err() {
                                return;
                            }
                            let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
                            let frame_type = header[3];
                            let flags = header[4];
                            let mut payload = vec![0u8; len];
                            if len > 0 && io.read_exact(&mut payload).await.is_err() {
                                return;
                            }
                            match frame_type {
                                // Client SETTINGS (non-ACK) -> reply with SETTINGS ACK.
                                0x04 if flags & 0x01 == 0 => {
                                    let settings: Vec<(u16, u32)> = payload
                                        .as_chunks::<6>()
                                        .0
                                        .iter()
                                        .map(|c| {
                                            (
                                                u16::from_be_bytes([c[0], c[1]]),
                                                u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                                            )
                                        })
                                        .collect();
                                    if io.write_all(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0]).await.is_err() {
                                        return;
                                    }
                                    let _ = io.flush().await;
                                    if let Some(tx) = handshake_tx.take() {
                                        let _ = tx.send(settings);
                                    }
                                }
                                // Client PING (non-ACK).
                                0x06 if flags & 0x01 == 0 => {
                                    if ack_pings && payload.len() == 8 {
                                        let mut ack = [0u8; 17];
                                        ack[2] = 8;
                                        ack[3] = 0x06;
                                        ack[4] = 0x01;
                                        ack[9..17].copy_from_slice(&payload);
                                        if io.write_all(&ack).await.is_err() {
                                            return;
                                        }
                                        let _ = io.flush().await;
                                    }
                                    pings.fetch_add(1, Ordering::SeqCst);
                                    ping_seen.notify_waiters();
                                }
                                // Client PING ACK (in response to a server PING).
                                0x06 if flags & 0x01 != 0 => {
                                    pongs.fetch_add(1, Ordering::SeqCst);
                                    pong_seen.notify_waiters();
                                }
                                // Client connection-level WINDOW_UPDATE (stream 0).
                                0x08 if payload.len() == 4
                                    && (u32::from_be_bytes([header[5], header[6], header[7], header[8]])
                                        & 0x7fff_ffff)
                                        == 0 =>
                                {
                                    let inc = u32::from_be_bytes([
                                        payload[0], payload[1], payload[2], payload[3],
                                    ]) & 0x7fff_ffff;
                                    conn_window_updates.fetch_add(inc as usize, Ordering::SeqCst);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        });

        (
            RawPeerHandle {
                pings,
                ping_seen,
                pongs,
                pong_seen,
                conn_window_updates,
                send_frame: frame_tx,
                task,
            },
            handshake_rx,
        )
    }

    #[tokio::test]
    async fn handshake_validates_connection_config_bounds() {
        let mut invalid_configs = vec![
            ConnectionConfig::new().with_initial_window_size(i32::MAX as u32 + 1),
            ConnectionConfig::new().with_initial_connection_window_size(i32::MAX as u32 + 1),
            ConnectionConfig::new().with_max_frame_size(16_383),
            ConnectionConfig::new().with_max_frame_size(16_777_216),
            ConnectionConfig::new().with_max_send_buffer_size(0),
        ];
        #[cfg(target_pointer_width = "64")]
        invalid_configs
            .push(ConnectionConfig::new().with_max_send_buffer_size(u32::MAX as usize + 1));

        for cfg in invalid_configs {
            let (client_io, _server_io) = tokio::io::duplex(1024);
            let err = handshake(client_io, &cfg)
                .await
                .expect_err("out-of-range ConnectionConfig must return InvalidConfig");
            assert!(
                matches!(err, ConnectionError::InvalidConfig(_)),
                "expected InvalidConfig, got: {err:?}"
            );
        }

        // Verify `with_max_send_buffer_size` actually reaches `h2` by bounding per-stream
        // send capacity below the peer's 65_535-byte default window.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut h2 = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let mut _held = Vec::new();
            while let Some(Ok(pair)) = h2.accept().await {
                _held.push(pair);
            }
        });
        let cfg = ConnectionConfig::new().with_max_send_buffer_size(1024);
        let (mut sender, conn) = handshake(client_io, &cfg).await.unwrap();
        let conn_task = tokio::spawn(conn);
        sender.ready().await.unwrap();
        let (_resp_fut, mut send) = sender
            .send_request(
                http::Request::post("http://localhost/buf")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let cap = crate::stream::next_capacity(&mut send, 16 * 1024)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            cap, 1024,
            "with_max_send_buffer_size(1024) must cap stream send capacity"
        );
        conn_task.abort();
        server.abort();
    }

    #[tokio::test]
    async fn handshake_applies_settings_tracks_peer_ready_and_sender_liveness() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (peer, handshake_done) = spawn_raw_h2_peer(server_io, false).await;

        let cfg = ConnectionConfig::new()
            .with_initial_window_size(128 * 1024)
            .with_initial_connection_window_size(256 * 1024)
            .with_max_frame_size(32 * 1024)
            .with_max_header_list_size(64 * 1024)
            .with_max_send_buffer_size(8 * 1024)
            .with_reset_stream_duration(Duration::from_secs(1))
            .with_initial_max_send_streams(42);
        let (sender, mut conn) = handshake(client_io, &cfg).await.unwrap();
        assert_eq!(conn.max_concurrent_send_streams(), 42);
        assert_eq!(sender.max_concurrent_send_streams(), 42);
        assert!(!conn.peer_ready());
        assert!(!conn.is_closed());
        assert!(!sender.is_closed());

        let (ready_tx, ready_rx) = oneshot::channel();
        let conn_task = tokio::spawn(async move {
            let mut ready_tx = Some(ready_tx);
            std::future::poll_fn(|cx| {
                let poll = Pin::new(&mut conn).poll(cx);
                if conn.peer_ready()
                    && let Some(tx) = ready_tx.take()
                {
                    let _ = tx.send(conn.max_concurrent_send_streams());
                }
                poll
            })
            .await
        });

        let settings = handshake_done.await.unwrap();
        // RFC 9113 §6.5.2: 0x02 ENABLE_PUSH, 0x04 INITIAL_WINDOW_SIZE, 0x05 MAX_FRAME_SIZE,
        // 0x06 MAX_HEADER_LIST_SIZE.
        assert!(settings.contains(&(0x02, 0)), "settings: {settings:?}");
        assert!(
            settings.contains(&(0x04, 128 * 1024)),
            "settings: {settings:?}"
        );
        assert!(
            settings.contains(&(0x05, 32 * 1024)),
            "settings: {settings:?}"
        );
        assert!(
            settings.contains(&(0x06, 64 * 1024)),
            "settings: {settings:?}"
        );

        let observed_max = ready_rx.await.unwrap();
        assert_eq!(observed_max, 128);
        assert_eq!(sender.max_concurrent_send_streams(), 128);
        assert!(!sender.is_closed());
        tokio::time::timeout(Duration::from_secs(2), async {
            while peer.conn_window_updates.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("with_initial_connection_window_size must emit a connection WINDOW_UPDATE");
        assert_eq!(
            peer.conn_window_updates.load(Ordering::SeqCst),
            256 * 1024 - 65_535
        );

        // Aborting/dropping the connection marks `sender.is_closed()` immediately.
        conn_task.abort();
        let _ = conn_task.await;
        assert!(sender.is_closed());
        peer.abort();
    }

    #[tokio::test]
    async fn sender_is_closed_detects_graceful_goaway_while_inflight_stream_drains() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (goaway_sent_tx, goaway_sent_rx) = oneshot::channel();
        let (release_stream_tx, release_stream_rx) = oneshot::channel();

        let server = tokio::spawn(async move {
            let mut h2 = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let (req, mut respond) = h2.accept().await.unwrap().unwrap();
            assert_eq!(req.uri().path(), "/inflight");
            // Initiate graceful GOAWAY while stream 1 is still open and awaiting response.
            h2.graceful_shutdown();
            let _ = goaway_sent_tx.send(());

            let server_task = tokio::spawn(async move {
                release_stream_rx.await.unwrap();
                respond
                    .send_response(
                        http::Response::builder().status(200).body(()).unwrap(),
                        true,
                    )
                    .unwrap();
            });
            while let Some(Ok(_)) = h2.accept().await {}
            server_task.await.unwrap();
        });

        let (mut sender, mut conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let (conn_closed_tx, conn_closed_rx) = oneshot::channel();
        let conn_task = tokio::spawn(async move {
            let mut conn_closed_tx = Some(conn_closed_tx);
            std::future::poll_fn(|cx| {
                let poll = Pin::new(&mut conn).poll(cx);
                if conn.is_closed()
                    && poll.is_pending()
                    && let Some(tx) = conn_closed_tx.take()
                {
                    let _ = tx.send(());
                }
                poll
            })
            .await
        });

        sender.ready().await.unwrap();
        assert!(sender.close_error().is_none());
        let (resp_fut, _) = sender
            .send_request(
                http::Request::get("http://localhost/inflight")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();

        goaway_sent_rx.await.unwrap();
        // Wait until client reads the GOAWAY frame while stream 1 is still open. Both
        // `Connection::is_closed()` and `Sender::is_closed()` must flip true lock-free.
        tokio::time::timeout(Duration::from_secs(2), conn_closed_rx)
            .await
            .expect("Connection::is_closed() must report true during graceful GOAWAY drain")
            .unwrap();
        assert!(sender.is_closed());
        let close_err = sender
            .close_error()
            .expect("sender.close_error() must surface the remote GOAWAY during drain");
        assert!(close_err.is_unprocessed());
        assert!(
            !conn_task.is_finished(),
            "connection must stay alive while in-flight stream finishes"
        );

        // Complete the in-flight stream cleanly.
        let _ = release_stream_tx.send(());
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), 200);
        drop(resp);
        drop(sender);
        conn_task.await.unwrap().unwrap();
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn keep_alive_pings_resets_on_wire_read_and_times_out() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (peer, handshake_done) = spawn_raw_h2_peer(server_io, false).await;

        let cfg = ConnectionConfig::new().with_keep_alive(KeepAlive::new(
            Duration::from_secs(10),
            Duration::from_secs(5),
        ));
        let (mut sender, mut conn) = handshake(client_io, &cfg).await.unwrap();
        // Drive `&mut conn` inside a task that retains `conn` after completion so we also verify
        // that `KeepAliveTimeout` tears down the inner `h2` connection immediately on `Poll::Ready`
        // rather than waiting for `Connection::drop`.
        let (done_tx, done_rx) = oneshot::channel();
        let (release_conn_tx, release_conn_rx) = oneshot::channel::<()>();
        let conn_task = tokio::spawn(async move {
            let res = (&mut conn).await;
            let _ = done_tx.send(res);
            let _ = release_conn_rx.await;
            drop(conn);
        });
        handshake_done.await.unwrap();
        tokio::task::yield_now().await;
        assert!(sender.peer_ready());
        assert!(!sender.is_awaiting_pong());

        sender.ready().await.unwrap();
        let (inflight_resp, _) = sender
            .send_request(
                http::Request::get("http://localhost/hang")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();

        // At t = 7s, an inbound frame from the peer resets the 10s keep-alive window to t = 17s.
        // Waiting for the client's PING ACK guarantees `ActivityIo::poll_read` recorded t = 7s.
        tokio::time::advance(Duration::from_secs(7)).await;
        peer.send_server_ping();
        peer.wait_pongs(1).await;
        assert_eq!(peer.pings.load(Ordering::SeqCst), 0);
        assert!(!sender.is_awaiting_pong());

        // At t = 16s (9s since the inbound frame, 16s since handshake), no PING yet.
        tokio::time::advance(Duration::from_secs(9)).await;
        tokio::task::yield_now().await;
        assert_eq!(peer.pings.load(Ordering::SeqCst), 0);
        assert!(!sender.is_awaiting_pong());

        // Crossing t = 17s fires the client PING; silent peer then times out after 5s.
        tokio::time::advance(Duration::from_secs(2)).await;
        peer.wait_pings(1).await;
        assert!(sender.is_awaiting_pong());
        assert!(!conn_task.is_finished());

        tokio::time::advance(Duration::from_secs(5)).await;
        let err = done_rx.await.unwrap().unwrap_err();
        assert!(
            matches!(err, ConnectionError::KeepAliveTimeout),
            "got: {err:?}"
        );
        assert!(!sender.is_awaiting_pong());
        // Even while `conn` is still retained alive, inner `h2` teardown must already have run.
        assert!(sender.is_closed());
        assert!(sender.close_error().is_some());
        assert!(sender.ready().await.is_err());
        assert!(inflight_resp.await.is_err());
        let _ = release_conn_tx.send(());
        conn_task.await.unwrap();
        peer.abort();

        // `Duration::MAX` keep-alive durations must clamp without panicking.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (peer, handshake_done) = spawn_raw_h2_peer(server_io, false).await;
        let max_cfg =
            ConnectionConfig::new().with_keep_alive(KeepAlive::new(Duration::MAX, Duration::MAX));
        let (_sender, conn) = handshake(client_io, &max_cfg).await.unwrap();
        let conn_task = tokio::spawn(conn);
        handshake_done.await.unwrap();
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(peer.pings.load(Ordering::SeqCst), 0);
        assert!(!conn_task.is_finished());
        conn_task.abort();
        peer.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn keep_alive_survives_when_peer_acks_pings() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (peer, handshake_done) = spawn_raw_h2_peer(server_io, true).await;

        let cfg = ConnectionConfig::new().with_keep_alive(KeepAlive::new(
            Duration::from_secs(10),
            Duration::from_secs(5),
        ));
        let (sender, conn) = handshake(client_io, &cfg).await.unwrap();
        let conn_task = tokio::spawn(conn);
        handshake_done.await.unwrap();
        tokio::task::yield_now().await;

        for expected in 1..=3 {
            tokio::time::advance(Duration::from_secs(10)).await;
            peer.wait_pings(expected).await;
            for _ in 0..8 {
                if !sender.is_awaiting_pong() {
                    break;
                }
                tokio::task::yield_now().await;
            }
            assert!(
                !sender.is_awaiting_pong(),
                "PONG must clear is_awaiting_pong on probe {expected}"
            );
            assert!(!conn_task.is_finished());
        }

        // Advance right up to the timeout window boundary with a silent peer to verify the PONG
        // timeout fires at `timeout`, not before.
        conn_task.abort();
        peer.abort();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (peer, handshake_done) = spawn_raw_h2_peer(server_io, false).await;
        let (sender, conn) = handshake(client_io, &cfg).await.unwrap();
        let conn_task = tokio::spawn(conn);
        handshake_done.await.unwrap();
        tokio::task::yield_now().await;

        tokio::time::advance(Duration::from_secs(10)).await;
        peer.wait_pings(1).await;
        assert!(sender.is_awaiting_pong());
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;
        assert!(
            !conn_task.is_finished(),
            "keep-alive must not time out before the 5 s PONG deadline"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        let err = conn_task.await.unwrap().unwrap_err();
        assert!(matches!(err, ConnectionError::KeepAliveTimeout));
        assert!(!sender.is_awaiting_pong());
        assert_eq!(sender.max_concurrent_send_streams(), 0);
        peer.abort();
    }

    #[tokio::test]
    async fn library_detected_goaway_is_not_classified_as_unprocessed() {
        // Peer sends a malformed SETTINGS ACK frame (non-zero payload length = 1), causing `h2` to
        // emit a locally detected `GOAWAY(FRAME_SIZE_ERROR)` (`is_library() == true`,
        // `is_remote() == false`). That must NEVER be classified as `is_unprocessed()`.
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            server_io
                .write_all(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut preface = [0u8; 24];
            server_io.read_exact(&mut preface).await.unwrap();

            // Wait for client's stream 1 HEADERS so stream 1 is already in flight.
            let mut hdr = [0u8; 9];
            loop {
                server_io.read_exact(&mut hdr).await.unwrap();
                let len = u32::from_be_bytes([0, hdr[0], hdr[1], hdr[2]]) as usize;
                let frame_type = hdr[3];
                let mut payload = vec![0u8; len];
                if len > 0 {
                    server_io.read_exact(&mut payload).await.unwrap();
                }
                if frame_type == 0x01 {
                    break;
                }
            }

            // Malformed SETTINGS ACK (flags = ACK, length = 1) -> client library GOAWAY.
            server_io
                .write_all(&[0, 0, 1, 0x04, 0x01, 0, 0, 0, 0, 0x00])
                .await
                .unwrap();
            server_io.flush().await.unwrap();
            let mut sink = [0u8; 64];
            let _ = server_io.read(&mut sink).await;
        });

        let (mut sender, conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);

        sender.ready().await.unwrap();
        let (resp_fut, _) = sender
            .send_request(
                http::Request::post("http://localhost/put")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        let err = resp_fut.await.unwrap_err();
        assert!(err.as_inner().is_go_away(), "got: {err:?}");
        assert!(!err.as_inner().is_remote(), "got: {err:?}");
        assert!(err.is_dead_connection());
        assert!(
            !err.is_unprocessed(),
            "library-detected GOAWAY must never be classified as unprocessed: {err:?}"
        );
        drop(sender);
        let _ = conn_task.await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn goaway_redacts_debug_data_and_separates_processed_vs_unprocessed_streams() {
        // Send stream 1 and stream 3 concurrently; peer sends GOAWAY(last_stream_id = 1,
        // INTERNAL_ERROR) with secret debug data, then closes the transport without replying to
        // stream 1.
        // - Stream 3 (> last_stream_id) receives remote GOAWAY -> `is_unprocessed() == true` and
        //   debug data is redacted across Display, Debug, ConnectionError, and format_error_chain.
        // - Stream 1 (<= last_stream_id) receives BrokenPipe on EOF -> `is_unprocessed() == false`
        //   and `is_stale_reused_io() == true`.
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let secret = b"top-secret-peer-debug-token";
        let server = tokio::spawn(async move {
            server_io
                .write_all(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut preface = [0u8; 24];
            server_io.read_exact(&mut preface).await.unwrap();

            // Read client frames until both stream 1 and stream 3 HEADERS arrive.
            let mut headers_seen = 0usize;
            let mut hdr = [0u8; 9];
            while headers_seen < 2 {
                server_io.read_exact(&mut hdr).await.unwrap();
                let len = u32::from_be_bytes([0, hdr[0], hdr[1], hdr[2]]) as usize;
                let frame_type = hdr[3];
                let flags = hdr[4];
                let mut payload = vec![0u8; len];
                if len > 0 {
                    server_io.read_exact(&mut payload).await.unwrap();
                }
                if frame_type == 0x04 && flags & 0x01 == 0 {
                    server_io
                        .write_all(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0])
                        .await
                        .unwrap();
                    server_io.flush().await.unwrap();
                } else if frame_type == 0x01 {
                    headers_seen += 1;
                }
            }

            let mut payload = Vec::with_capacity(8 + secret.len());
            payload.extend_from_slice(&1u32.to_be_bytes()); // last_stream_id = 1
            payload.extend_from_slice(&2u32.to_be_bytes()); // INTERNAL_ERROR
            payload.extend_from_slice(secret);
            let len = payload.len() as u32;
            let header = [
                ((len >> 16) & 0xff) as u8,
                ((len >> 8) & 0xff) as u8,
                (len & 0xff) as u8,
                0x07, // GOAWAY
                0x00,
                0,
                0,
                0,
                0,
            ];
            server_io.write_all(&header).await.unwrap();
            server_io.write_all(&payload).await.unwrap();
            server_io.flush().await.unwrap();
            drop(server_io);
        });

        let (mut sender, conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);

        sender.ready().await.unwrap();
        let (stream1_fut, _) = sender
            .send_request(
                http::Request::post("http://localhost/s1").body(()).unwrap(),
                true,
            )
            .unwrap();
        sender.ready().await.unwrap();
        let (stream3_fut, _) = sender
            .send_request(
                http::Request::post("http://localhost/s3").body(()).unwrap(),
                true,
            )
            .unwrap();
        assert_eq!(u32::from(stream1_fut.stream_id()), 1);
        assert_eq!(u32::from(stream3_fut.stream_id()), 3);

        let err3 = stream3_fut.await.unwrap_err();
        assert!(err3.is_dead_connection());
        assert!(!err3.is_per_stream_reset());
        assert!(
            err3.is_unprocessed(),
            "stream > last_stream_id must be classified as unprocessed even for non-NO_ERROR GOAWAY"
        );
        assert!(!err3.is_stale_reused_io());
        assert!(!err3.to_string().contains("top-secret-peer-debug-token"));
        assert!(!format!("{err3:?}").contains("top-secret-peer-debug-token"));
        assert!(!format_error_chain(&err3).contains("top-secret-peer-debug-token"));

        let expected_msg = err3.to_string();
        let conn_err = ConnectionError::from(err3);
        assert!(!conn_err.to_string().contains("top-secret-peer-debug-token"));
        assert!(!format!("{conn_err:?}").contains("top-secret-peer-debug-token"));
        assert_eq!(format_error_chain(&conn_err), expected_msg);

        let err1 = stream1_fut.await.unwrap_err();
        assert!(err1.is_dead_connection());
        assert!(
            !err1.is_unprocessed(),
            "stream <= last_stream_id must NOT be classified as unprocessed on peer EOF: {err1:?}"
        );
        assert!(err1.is_stale_reused_io(), "got: {err1:?}");

        drop(sender);
        let _ = conn_task.await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn stream_resets_and_real_peer_disconnect_classification() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (drop_peer_tx, drop_peer_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut h2 = h2::server::Builder::new()
                .handshake::<_, Bytes>(server_io)
                .await
                .unwrap();
            let mut drop_peer_rx = Some(drop_peer_rx);
            while let Some(Ok((req, mut respond))) = h2.accept().await {
                match req.uri().path() {
                    "/refused" => respond.send_reset(h2::Reason::REFUSED_STREAM),
                    "/cancel" => respond.send_reset(h2::Reason::CANCEL),
                    "/drop-peer" => {
                        let _ = drop_peer_rx.take().unwrap().await;
                        // Drop `h2` + underlying `server_io` directly without GOAWAY to test a
                        // genuine peer disconnect rather than aborting the local client driver.
                        drop(respond);
                        drop(req);
                        drop(h2);
                        return;
                    }
                    _ => {
                        tokio::spawn(async move {
                            let mut recv = req.into_body();
                            while let Some(Ok(_)) = recv.data().await {}
                            drop(respond);
                        });
                    }
                }
            }
        });

        let (mut sender, conn) = handshake(client_io, &ConnectionConfig::new())
            .await
            .unwrap();
        let conn_task = tokio::spawn(conn);

        sender.ready().await.unwrap();
        let (refused_fut, _) = sender
            .send_request(
                http::Request::get("http://localhost/refused")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        let refused_err = refused_fut.await.unwrap_err();
        assert!(!refused_err.is_dead_connection());
        assert!(!refused_err.is_per_stream_reset());
        assert!(refused_err.is_unprocessed());
        assert!(!refused_err.is_stale_reused_io());

        sender.ready().await.unwrap();
        let (cancel_fut, _) = sender
            .send_request(
                http::Request::get("http://localhost/cancel")
                    .body(())
                    .unwrap(),
                true,
            )
            .unwrap();
        let cancel_err = cancel_fut.await.unwrap_err();
        assert!(!cancel_err.is_dead_connection());
        assert!(cancel_err.is_per_stream_reset());
        assert!(!cancel_err.is_unprocessed());

        // Local reset with REFUSED_STREAM is NOT a remote server refusal.
        sender.ready().await.unwrap();
        let (local_fut, mut local_send) = sender
            .send_request(
                http::Request::post("http://localhost/local-reset")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        local_send.send_reset(h2::Reason::REFUSED_STREAM);
        let local_err = local_fut.await.unwrap_err();
        assert!(!local_err.is_unprocessed());
        drop(ResetOnDrop::new(local_send));

        // Real peer disconnect without GOAWAY surfaces as stale reused I/O (not unprocessed), and
        // `Connection` completes cleanly on peer EOF.
        sender.ready().await.unwrap();
        let (eof_fut, _eof_send) = sender
            .send_request(
                http::Request::post("http://localhost/drop-peer")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        let _ = drop_peer_tx.send(());
        let eof_err = eof_fut.await.unwrap_err();
        assert!(eof_err.is_dead_connection());
        assert!(!eof_err.is_unprocessed());
        assert!(eof_err.is_stale_reused_io(), "got: {eof_err:?}");

        drop(sender);
        assert!(conn_task.await.unwrap().is_ok());
        server.await.unwrap();
    }
}
