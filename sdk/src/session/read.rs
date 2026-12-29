use std::{
    fmt,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use futures_core::{FusedStream, Stream};
use s2_api::v1::stream::{self as api_stream, proto};
use tokio::{
    task::{JoinError, JoinHandle},
    time::Instant,
};
use tracing::{Instrument, Span, debug, debug_span};

use crate::{
    SyncCell,
    api::{BasinClient, SessionOpenError, Streaming},
    cancel::{CancellationToken, ShutdownWait},
    error::{
        AbortedError, ClientClosedError, ConnectionLostError, ErrorContext, ProtocolError,
        ReadError, TimeoutError, TransportError,
    },
    reconnect::AdvisedReconnects,
    retry::{RetryBackoff, RetrySleep, apply_retry_after},
    session::StreamHeaders,
    timer::ReusableSleep,
    types::{
        BasinName, OnReadCallback, ReadBatch, ReadInput, ReadTimingEvent, RetryEvent,
        SequencedRecord, StreamName, StreamPosition, invoke_on_read,
    },
};

/// The server heartbeats a tailing read session at a randomized gap of at most
/// 15 seconds (<https://s2.dev/docs/api/protocol#data-flow>), plus some buffer (`T7d`).
const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug)]
enum TerminalClose {
    Clean,
    Error(ReadError),
}

impl TerminalClose {
    /// Convert a finalized session close into the next `Stream::poll_next` item (`None` for a
    /// clean end, `Some(Err(err))` for a terminal error).
    fn into_stream_item<T>(self) -> Option<Result<T, ReadError>> {
        match self {
            Self::Clean => None,
            Self::Error(err) => Some(Err(err)),
        }
    }
}

#[derive(Debug)]
struct ReadState {
    next_seq_num: Option<u64>,
    last_observed_tail: Option<StreamPosition>,
    /// Whether the latest valid received batch or heartbeat carried a `tail` (in which case
    /// `last_observed_tail` holds that exact tail per `R6`/`R7b`).
    latest_message_had_tail: bool,
}

impl ReadState {
    fn new(initial_next_seq_num: Option<u64>) -> Self {
        Self {
            next_seq_num: initial_next_seq_num,
            last_observed_tail: None,
            latest_message_had_tail: false,
        }
    }

    fn is_caught_up(&self) -> bool {
        self.latest_message_had_tail
            && self
                .last_observed_tail
                .is_some_and(|tail| self.next_seq_num == Some(tail.seq_num))
    }

    /// Record a freshly decoded valid server message (heartbeat or batch together with delivery of
    /// its first record / whole batch).
    fn on_message(&mut self, tail: Option<StreamPosition>, next_seq_num: u64) {
        if let Some(tail) = tail {
            self.last_observed_tail = Some(tail);
        }
        self.latest_message_had_tail = tail.is_some();
        self.next_seq_num = Some(next_seq_num);
    }

    /// Record delivery of a subsequent record from the current batch.
    fn on_record_delivered(&mut self, seq_num: u64) {
        self.next_seq_num = Some(seq_num + 1);
    }
}

struct ActiveAttempt {
    stream: Streaming<proto::ReadBatch, ReadError>,
    made_progress: bool,
    fetched_record: bool,
    last_chunks_received: u64,
    heartbeat_deadline: Option<Instant>,
    heartbeat_sleep: ReusableSleep,
}

impl ActiveAttempt {
    fn new(stream: Streaming<proto::ReadBatch, ReadError>) -> Self {
        let last_chunks_received = stream.chunks_received();
        Self {
            stream,
            made_progress: false,
            fetched_record: false,
            last_chunks_received,
            heartbeat_deadline: None,
            heartbeat_sleep: ReusableSleep::default(),
        }
    }

    fn record_chunk_progress(&mut self) {
        let chunks_now = self.stream.chunks_received();
        if chunks_now != self.last_chunks_received {
            self.last_chunks_received = chunks_now;
            self.heartbeat_deadline = None;
        }
    }
}

struct AbortOnDropHandle<T>(JoinHandle<T>);

impl<T> Drop for AbortOnDropHandle<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl<T> Future for AbortOnDropHandle<T> {
    type Output = Result<T, JoinError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

type OpenAttemptHandle =
    AbortOnDropHandle<Result<Streaming<proto::ReadBatch, ReadError>, SessionOpenError<ReadError>>>;

enum DriverPhase {
    Idle,
    Opening(OpenAttemptHandle),
    Active(ActiveAttempt),
    Backoff(RetrySleep),
}

#[derive(Clone, Copy)]
enum HeartbeatMode {
    /// Normal iteration (`next` / `Stream`): skip heartbeats and keep pulling (`R6a`).
    Skip,
    /// Catch-up view (`until_caught_up`): end cleanly when a heartbeat catches up (`R8`).
    StopOnCaughtUp,
    /// Event iteration (`next_event`): yield each valid heartbeat (`R6d`).
    Yield,
}

struct DecodedBatch {
    batch: ReadBatch,
    last_seq_num: u64,
    /// Whether remaining `count` or `bytes` reached `0` (`R10c`), locking in clean close (`R9a`)
    /// once the batch's final record is delivered.
    close_clean: bool,
    /// Present only when `on_read` timing is enabled on the session (`R11`). Boxed to keep
    /// `DecodedMessage` / `BatchPoll` compact on the disabled path.
    timing: Option<Box<(OnReadCallback, ReadTimingEvent)>>,
}

enum DecodedMessage {
    Batch(DecodedBatch),
    Heartbeat(StreamPosition),
}

enum BatchPoll {
    Batch(DecodedBatch),
    Heartbeat(StreamPosition),
    CaughtUp,
    Closed(TerminalClose),
}

/// Live client and transport resources owned while a read session is open. Dropped atomically when
/// [`StreamLifecycle`] leaves [`StreamLifecycle::Active`] so retained finished sessions never pin
/// the HTTP/2 pool, timer wheel, or shutdown waiter list (`C12`).
struct ActiveTransport {
    client: BasinClient,
    phase: DriverPhase,
    shutdown_wait: ShutdownWait,
}

/// Active lifecycle state separating lock-free atomic `shutdown` inspection (`R7d` `is_open`) from
/// `&mut self`-only transport state (`SyncCell`).
struct ActiveLifecycle {
    shutdown: CancellationToken,
    transport: SyncCell<ActiveTransport>,
}

enum StreamLifecycle {
    Active(Box<ActiveLifecycle>),
    /// Terminal item already returned (error or limit-exhausting final record/batch); next poll
    /// emits `None` and transitions to `Terminated`.
    PendingEof,
    /// `None` has been returned (`FusedStream::is_terminated() == true`).
    Terminated,
}

struct ReadSessionCore {
    basin: BasinName,
    stream: StreamName,
    headers: StreamHeaders,
    start: api_stream::ReadStart,
    end: api_stream::ReadEnd,
    baseline_wait: Option<u32>,
    refreshes_tokens: bool,
    op_name: &'static str,
    span: Span,
    state: ReadState,
    context: ErrorContext,
    retry_backoff: RetryBackoff,
    /// Attempt number of the currently started (or most recently started without progress)
    /// attempt, reset to `1` on `T5a` progress so aborts during backoff or after progress never
    /// overcount (`E7`).
    current_attempt: u32,
    advised_reconnects: AdvisedReconnects,
    idle_since: Option<Instant>,
    /// Timestamp of the latest valid received record or heartbeat `tail`, used for `R6`
    /// non-decreasing timestamp validation across messages (distinct from
    /// `last_observed_tail.timestamp`, since behind-tail reads validly deliver earlier records).
    cursor_timestamp: Option<u64>,
    lifecycle: StreamLifecycle,
}

impl ReadSessionCore {
    fn open(
        client: BasinClient,
        name: StreamName,
        headers: StreamHeaders,
        input: ReadInput,
        op_name: &'static str,
    ) -> Result<Self, ReadError> {
        let basin = client.name.clone();
        let context = ErrorContext::for_stream(op_name, &basin, &name);
        input.validate().map_err(|e| context.format_validation(e))?;
        if client.is_closed() {
            return Err(ClientClosedError::new_with_context(context).into());
        }
        let shutdown = client.shutdown_token();
        let retry_backoff =
            RetryBackoff::for_read(client.base().retry_config(), input.retry_policy());
        let refreshes_tokens = client.base().refreshes_tokens();
        let (start, end) = input.into_api_parts();
        debug_assert!(!read_limits_exhausted(&end));
        let baseline_wait = end.wait;
        let initial_next_seq_num = if start.clamp == Some(true) {
            None
        } else {
            start.seq_num
        };
        let state = ReadState::new(initial_next_seq_num);
        let span = debug_span!("read_session", op = op_name, basin = %basin, stream = %name);

        Ok(Self {
            basin,
            stream: name,
            headers,
            start,
            end,
            baseline_wait,
            refreshes_tokens,
            op_name,
            span,
            state,
            context,
            retry_backoff,
            current_attempt: 1,
            advised_reconnects: AdvisedReconnects::default(),
            idle_since: None,
            cursor_timestamp: None,
            lifecycle: StreamLifecycle::Active(Box::new(ActiveLifecycle {
                shutdown,
                transport: SyncCell::new(ActiveTransport {
                    client,
                    phase: DriverPhase::Idle,
                    shutdown_wait: ShutdownWait::default(),
                }),
            })),
        })
    }

    fn attempt_context(&self) -> ErrorContext {
        self.context
            .clone()
            .with_attempts(self.retry_backoff.attempt_number())
    }

    fn has_stop_option(&self) -> bool {
        self.end.count.is_some()
            || self.end.bytes.is_some()
            || self.end.until.is_some()
            || self.baseline_wait.is_some()
    }

    fn active_lifecycle(&self) -> &ActiveLifecycle {
        match &self.lifecycle {
            StreamLifecycle::Active(active) => active,
            StreamLifecycle::PendingEof | StreamLifecycle::Terminated => {
                unreachable!("active read session transport accessed after end")
            }
        }
    }

    fn active_parts_mut(&mut self) -> (&CancellationToken, &mut ActiveTransport) {
        match &mut self.lifecycle {
            StreamLifecycle::Active(active) => (&active.shutdown, active.transport.get_mut()),
            StreamLifecycle::PendingEof | StreamLifecycle::Terminated => {
                unreachable!("active read session transport accessed after end")
            }
        }
    }

    fn active_mut(&mut self) -> &mut ActiveTransport {
        self.active_parts_mut().1
    }

    fn is_open(&self) -> bool {
        match &self.lifecycle {
            StreamLifecycle::Active(active) => !active.shutdown.is_cancelled(),
            StreamLifecycle::PendingEof | StreamLifecycle::Terminated => false,
        }
    }

    #[cfg(test)]
    fn is_active(&self) -> bool {
        matches!(self.lifecycle, StreamLifecycle::Active(_))
    }

    fn poll_if_ended(&mut self) -> bool {
        match self.lifecycle {
            StreamLifecycle::Active(_) => false,
            StreamLifecycle::PendingEof => {
                self.lifecycle = StreamLifecycle::Terminated;
                true
            }
            StreamLifecycle::Terminated => true,
        }
    }

    fn is_terminated(&self) -> bool {
        matches!(self.lifecycle, StreamLifecycle::Terminated)
    }

    /// Drop live client/transport resources and transition lifecycle according to `closed` (`C12`).
    fn release_with(&mut self, closed: TerminalClose) -> TerminalClose {
        self.lifecycle = match &closed {
            TerminalClose::Clean => StreamLifecycle::Terminated,
            TerminalClose::Error(_) => StreamLifecycle::PendingEof,
        };
        closed
    }

    /// Commit a terminal close, honoring any concurrent client shutdown (`R9d`), and release live
    /// client/transport resources (`C12`).
    fn finish_session(&mut self, close: TerminalClose) -> TerminalClose {
        if self.active_lifecycle().shutdown.is_cancelled() {
            return self.abort_now();
        }
        self.release_with(close)
    }

    /// Apply `f` (and optionally lock in clean close) if the session has not been aborted;
    /// otherwise finalize and return `AbortedError`.
    fn commit_delivered(
        &mut self,
        close_clean: bool,
        f: impl FnOnce(&mut ReadState),
    ) -> Result<(), TerminalClose> {
        self.abort_if_shutdown()?;
        f(&mut self.state);
        if close_clean {
            // Close reason is now locked in (`R9`), so drop live transport/client immediately;
            // the next pull returns `None` directly while preserving `FusedStream::is_terminated`.
            self.lifecycle = StreamLifecycle::PendingEof;
        }
        Ok(())
    }

    /// Finalize after observing client shutdown (`C12`/`R9d`).
    fn abort_now(&mut self) -> TerminalClose {
        let err = ReadError::from(AbortedError::new_with_context(
            "client closed",
            self.context.clone().with_attempts(self.current_attempt),
        ));
        self.release_with(TerminalClose::Error(err))
    }

    fn abort_if_shutdown(&mut self) -> Result<(), TerminalClose> {
        if self.active_lifecycle().shutdown.is_cancelled() {
            return Err(self.abort_now());
        }
        Ok(())
    }

    /// End the current attempt (`T10`) and enforce any concurrent client shutdown (`R9d`) before
    /// classifying the ending or scheduling a retry.
    fn end_attempt(&mut self) -> Result<(), TerminalClose> {
        self.active_mut().phase = DriverPhase::Idle;
        self.abort_if_shutdown()
    }

    /// Register `cx` with the client shutdown token before returning `Poll::Pending`, or abort
    /// immediately if `S2::close()` already fired.
    fn pending_or_abort(&mut self, cx: &mut Context<'_>) -> Poll<BatchPoll> {
        let (shutdown, transport) = self.active_parts_mut();
        if transport.shutdown_wait.poll(shutdown, cx) {
            return Poll::Ready(BatchPoll::Closed(self.abort_now()));
        }
        Poll::Pending
    }

    fn start_open_attempt(&mut self) {
        self.end.wait = remaining_wait(self.baseline_wait, self.idle_since);
        let attempt_num = self.retry_backoff.attempt_number();
        self.current_attempt = attempt_num;
        debug!(
            attempt = attempt_num,
            next_seq_num = ?self.start.seq_num,
            "opening read session request"
        );
        let name = self.stream.clone();
        let headers = self.headers.clone();
        let start = self.start.clone();
        let end = self.end.clone();
        let op_name = self.op_name;
        let span = self.span.clone();
        let active = self.active_mut();
        let client = active.client.clone();
        let fut = async move {
            client
                .read_session(op_name, &name, start, end, &headers, attempt_num)
                .await
        }
        .instrument(span);
        // Spawn the opening request behind `AbortOnDropHandle` so `T7a`/`T7b` (`connection_timeout`
        // and `request_timeout` until `200` headers or full non-2xx error body) settle in real time
        // even if the caller parks while `Opening`, while keeping body decoding, heartbeats, and
        // retries on-demand (`R6b`) and aborting immediately if the session drops.
        active.phase = DriverPhase::Opening(AbortOnDropHandle(tokio::spawn(fut)));
    }

    /// Schedule retry backoff on `err`, or lock in and return the terminal close reason.
    fn schedule_retry_or_fail(
        &mut self,
        err: ReadError,
        retry_after: Option<Duration>,
    ) -> Result<(), TerminalClose> {
        let attempts = self.retry_backoff.attempt_number();
        let err = err.with_context(&self.attempt_context());
        if let Some(delay) = retry_delay(
            &err,
            attempts,
            &mut self.retry_backoff,
            self.refreshes_tokens,
            retry_after,
        ) {
            self.abort_if_shutdown()?;
            let max_attempts = self.retry_backoff.max_attempts();
            let StreamLifecycle::Active(active) = &mut self.lifecycle else {
                unreachable!("active read session transport accessed after end");
            };
            active
                .transport
                .get_mut()
                .client
                .base()
                .retry_config()
                .notify_retry(|| {
                    RetryEvent::from_context(
                        self.context.clone(),
                        attempts,
                        max_attempts,
                        delay,
                        err.into(),
                    )
                });
            self.abort_if_shutdown()?;
            self.active_mut().phase = DriverPhase::Backoff(RetrySleep::new(delay));
            Ok(())
        } else {
            Err(self.finish_session(TerminalClose::Error(err)))
        }
    }

    fn maybe_handover(&mut self, reconnect_advised: bool) {
        if reconnect_advised && self.advised_reconnects.should_reconnect() {
            // T6a / T10: end the advised attempt immediately (dropping `ActiveAttempt` and its
            // heartbeat timer) and open the replacement request on the next transport pull
            // (immediately for a heartbeat during normal iteration, or lazily on the next pull
            // when `until_caught_up()` stops or after `next_event()` yields the heartbeat).
            self.active_mut().phase = DriverPhase::Idle;
            self.advised_reconnects.record();
            debug!(
                next_seq_num = ?self.start.seq_num,
                advised_reconnects = self.advised_reconnects.total(),
                "reconnecting read session on server advice"
            );
        }
    }

    fn handle_decoded_batch(
        &mut self,
        batch: ReadBatch,
        reconnect_advised: bool,
    ) -> Result<DecodedMessage, TerminalClose> {
        self.abort_if_shutdown()?;

        // R6 / R7a / R7b / E7: reject invalid batches atomically without delivering records or
        // updating session state.
        let validated = match validate_read_batch(
            batch,
            self.state.next_seq_num,
            self.cursor_timestamp,
            self.state.last_observed_tail,
        ) {
            Ok(msg) => msg,
            Err(msg) => {
                let err =
                    ReadError::from(ProtocolError::new_with_context(msg, self.attempt_context()));
                return Err(self.finish_session(TerminalClose::Error(err)));
            }
        };

        // Capture attempt number BEFORE `T5a` resets the retry budget (`R11`).
        let delivery_attempt = self.retry_backoff.attempt_number();
        let has_records = matches!(validated, ValidatedMessage::Records { .. });
        let on_read = if has_records {
            self.active_mut()
                .client
                .base()
                .timing_config()
                .on_read_callback()
        } else {
            None
        };
        let received_at = on_read.as_ref().map(|_| Instant::now());

        // T5a: every valid message is a non-empty batch or a heartbeat carrying a tail, so it
        // counts as progress and resets the retry budget.
        if let DriverPhase::Active(attempt) = &mut self.active_mut().phase {
            attempt.heartbeat_deadline = None;
            attempt.made_progress = true;
            attempt.fetched_record |= has_records;
        }
        self.retry_backoff.reset();
        self.current_attempt = 1;

        match validated {
            ValidatedMessage::Heartbeat(tail) => {
                // R10d: start idle clock on the first heartbeat if unset, but never restart it.
                self.idle_since.get_or_insert_with(Instant::now);
                self.cursor_timestamp = Some(tail.timestamp);
                set_resume_seq_num(&mut self.start, tail.seq_num);
                self.maybe_handover(reconnect_advised);
                self.state.on_message(Some(tail), tail.seq_num);
                Ok(DecodedMessage::Heartbeat(tail))
            }
            ValidatedMessage::Records {
                batch,
                last_seq_num,
                last_timestamp,
            } => {
                // R10d: fetching records restarts the idle clock.
                self.idle_since = Some(Instant::now());
                self.cursor_timestamp = Some(last_timestamp);
                set_resume_seq_num(&mut self.start, last_seq_num + 1);
                if let Some(count) = self.end.count.as_mut() {
                    *count = count.saturating_sub(batch.records.len() as u64);
                }
                let metered_bytes = (self.end.bytes.is_some() || received_at.is_some())
                    .then(|| batch.metered_bytes());
                if let Some(bytes) = self.end.bytes.as_mut() {
                    *bytes = bytes.saturating_sub(metered_bytes.expect("computed above") as u64);
                }
                let timing = on_read.zip(received_at).map(|(callback, received_at)| {
                    Box::new((
                        callback,
                        ReadTimingEvent::from_batch(
                            self.op_name,
                            self.basin.clone(),
                            self.stream.clone(),
                            &batch,
                            metered_bytes.expect("computed above"),
                            delivery_attempt,
                            received_at,
                        ),
                    ))
                });
                let close_clean = read_limits_exhausted(&self.end);
                if close_clean {
                    // R10c / T10: stop condition met; end the underlying request (dropping
                    // `ActiveAttempt` and its heartbeat timer) without waiting for trailing EOF or
                    // opening another request.
                    debug!("read session count/bytes limit exhausted");
                    self.active_mut().phase = DriverPhase::Idle;
                } else {
                    self.maybe_handover(reconnect_advised);
                }
                Ok(DecodedMessage::Batch(DecodedBatch {
                    batch,
                    last_seq_num,
                    close_clean,
                    timing,
                }))
            }
        }
    }

    fn handle_eof(&mut self, fetched_record: bool) -> Result<(), TerminalClose> {
        // T9 / R9a: clean EOF ends iteration cleanly ONLY when a stop option was set; otherwise it
        // is a ConnectionLostError and retried per retry_policy.
        if self.has_stop_option() {
            debug_assert!(!read_limits_exhausted(&self.end));
            // R10d: if this attempt ran with a reduced `wait` budget, fetched new records
            // (restarting the idle clock), and ended cleanly while caught up (`is_caught_up`) with
            // remaining wait > 0, restart the idle clock and continue with the full configured
            // `wait` so subsequent idle windows do not split across reduced-`wait` continuations.
            // Requiring `is_caught_up` avoids an unnecessary follow-up request on pre-tail `until`
            // or partial-`bytes` cutoffs.
            if fetched_record
                && self.state.is_caught_up()
                && let (Some(base_w), Some(sent_w)) = (self.baseline_wait, self.end.wait)
                && sent_w < base_w
                && remaining_wait(self.baseline_wait, self.idle_since).is_some_and(|w| w > 0)
            {
                self.idle_since = Some(Instant::now());
                return Ok(());
            }
            debug!("read session ended cleanly on stop condition");
            return Err(self.finish_session(TerminalClose::Clean));
        }
        let err = ReadError::from(ConnectionLostError::new_with_context(
            "read stream ended cleanly without a stop condition",
            self.context.clone(),
        ));
        self.schedule_retry_or_fail(err, None)
    }

    fn handle_stream_error(
        &mut self,
        err: ReadError,
        made_progress: bool,
    ) -> Result<(), TerminalClose> {
        if err.is_server_draining() && made_progress {
            debug!(
                next_seq_num = ?self.start.seq_num,
                "reconnecting read session while server drains"
            );
            return Ok(());
        }

        self.schedule_retry_or_fail(err, None)
    }

    fn poll_next_batch(
        &mut self,
        cx: &mut Context<'_>,
        heartbeats: HeartbeatMode,
    ) -> Poll<BatchPoll> {
        let _entered = self.span.clone().entered();
        loop {
            match self.step_next_batch(cx, heartbeats) {
                Ok(Some(poll)) => return poll,
                Ok(None) => {}
                Err(closed) => return Poll::Ready(BatchPoll::Closed(closed)),
            }
        }
    }

    fn step_next_batch(
        &mut self,
        cx: &mut Context<'_>,
        heartbeats: HeartbeatMode,
    ) -> Result<Option<Poll<BatchPoll>>, TerminalClose> {
        self.abort_if_shutdown()?;

        match &mut self.active_mut().phase {
            DriverPhase::Idle => {
                self.start_open_attempt();
            }
            DriverPhase::Opening(handle) => match Pin::new(handle).poll(cx) {
                Poll::Pending => return Ok(Some(self.pending_or_abort(cx))),
                Poll::Ready(join_res) => {
                    self.end_attempt()?;
                    let res = match join_res {
                        Ok(res) => res,
                        Err(err) if err.is_panic() => std::panic::resume_unwind(err.into_panic()),
                        // A non-panic `JoinError` means the spawning Tokio runtime shut down
                        // while opening; surface a non-retryable abort rather than retrying.
                        Err(_) => Err(SessionOpenError {
                            error: ReadError::from(AbortedError::new_with_context(
                                "read session open task cancelled",
                                self.attempt_context(),
                            )),
                            retry_after: None,
                        }),
                    };
                    match res {
                        Ok(stream) => {
                            self.active_mut().phase =
                                DriverPhase::Active(ActiveAttempt::new(stream));
                        }
                        Err(SessionOpenError { error, retry_after }) => {
                            self.schedule_retry_or_fail(error, retry_after)?;
                        }
                    }
                }
            },
            DriverPhase::Backoff(sleep) => match sleep.poll(cx) {
                Poll::Pending => return Ok(Some(self.pending_or_abort(cx))),
                Poll::Ready(()) => self.active_mut().phase = DriverPhase::Idle,
            },
            DriverPhase::Active(attempt) => {
                // T7d: always poll the transport BEFORE checking the heartbeat timer so any
                // messages already buffered by HTTP/2 are read before timing out.
                match Pin::new(&mut attempt.stream).poll_next(cx) {
                    Poll::Ready(Some(Ok(frame))) => {
                        attempt.record_chunk_progress();
                        let batch = ReadBatch::from_proto(frame.msg);
                        let reconnect_advised = frame.reconnect_advised;
                        match self.handle_decoded_batch(batch, reconnect_advised)? {
                            DecodedMessage::Batch(decoded) => {
                                return Ok(Some(Poll::Ready(BatchPoll::Batch(decoded))));
                            }
                            DecodedMessage::Heartbeat(tail) => match heartbeats {
                                HeartbeatMode::Skip => {}
                                HeartbeatMode::StopOnCaughtUp => {
                                    debug_assert!(self.state.is_caught_up());
                                    return Ok(Some(Poll::Ready(BatchPoll::CaughtUp)));
                                }
                                HeartbeatMode::Yield => {
                                    return Ok(Some(Poll::Ready(BatchPoll::Heartbeat(tail))));
                                }
                            },
                        }
                    }
                    Poll::Ready(Some(Err(err))) => {
                        let made_progress = attempt.made_progress;
                        self.end_attempt()?;
                        self.handle_stream_error(err, made_progress)?;
                    }
                    Poll::Ready(None) => {
                        let fetched_record = attempt.fetched_record;
                        self.end_attempt()?;
                        self.handle_eof(fetched_record)?;
                    }
                    Poll::Pending => {
                        // Forward transport byte progress on an incomplete (e.g.
                        // flow-controlled) frame counts as liveness so resuming a parked
                        // session mid-frame does not falsely time out (`T7d`).
                        attempt.record_chunk_progress();
                        let deadline = *attempt
                            .heartbeat_deadline
                            .get_or_insert_with(|| Instant::now() + HEARTBEAT_TIMEOUT);
                        match attempt.heartbeat_sleep.poll_until(deadline, cx) {
                            Poll::Pending => return Ok(Some(self.pending_or_abort(cx))),
                            Poll::Ready(()) => {
                                attempt.stream.retire_connection();
                                self.end_attempt()?;
                                let err = ReadError::from(TimeoutError::new_with_context(
                                    "heartbeat timeout",
                                    self.context.clone(),
                                ));
                                self.schedule_retry_or_fail(err, None)?;
                            }
                        }
                    }
                }
            }
        }
        Ok(None)
    }
}

struct BufferedBatch {
    records: std::vec::IntoIter<SequencedRecord>,
    /// Whether delivering the final buffered record locks in clean close (`R9a`/`R10c`).
    close_clean: bool,
}

impl BufferedBatch {
    fn pop(&mut self) -> Option<(SequencedRecord, bool)> {
        let record = self.records.next()?;
        Some((record, self.records.len() == 0 && self.close_clean))
    }

    fn is_empty(&self) -> bool {
        self.records.len() == 0
    }
}

/// Pull-driven stream view returned by [`ReadSession::until_caught_up`] and
/// [`ReadBatchSession::until_caught_up`].
///
/// Pulls records (or batches) from the borrowed session identically to normal iteration, and ends
/// cleanly once [`is_caught_up`](ReadSession::is_caught_up) is `true` while preserving the
/// session's open/closed state (leaving an open session open for subsequent live tailing, or
/// keeping it closed if a stop condition was exhausted or the session was already closed).
/// Checking `is_caught_up` takes precedence over pulling: if the session is already caught up,
/// this stream ends cleanly immediately with zero items and no network I/O (even if an unobserved
/// close, abort, or error is pending for the next normal pull).
///
/// Dropping `UntilCaughtUp` early never closes or cancels the underlying session; subsequent
/// normal iteration continues from [`next_seq_num`](ReadSession::next_seq_num) without losing
/// buffered records.
///
/// Both [`next`](Self::next) and [`Stream::poll_next`](futures_core::Stream::poll_next) are
/// cancel safe and have identical behavior.
#[derive(Debug)]
#[must_use = "streams do nothing unless polled"]
pub struct UntilCaughtUp<'a, S> {
    session: &'a mut S,
    done: bool,
}

impl<S> UntilCaughtUp<'_, S> {
    /// Return a shared reference to the underlying session for inspecting progress
    /// (`next_seq_num`, `last_observed_tail`, `is_caught_up`, `is_open`) while catching up.
    #[must_use]
    pub fn session(&self) -> &S {
        self.session
    }

    fn poll_catch_up<T>(
        &mut self,
        cx: &mut Context<'_>,
        is_caught_up: impl FnOnce(&S) -> bool,
        poll_next: impl FnOnce(&mut S, &mut Context<'_>) -> Poll<Option<T>>,
    ) -> Poll<Option<T>> {
        if self.done || is_caught_up(self.session) {
            self.done = true;
            return Poll::Ready(None);
        }
        let poll = poll_next(self.session, cx);
        if matches!(poll, Poll::Ready(None)) {
            self.done = true;
        }
        poll
    }
}

impl<S> FusedStream for UntilCaughtUp<'_, S>
where
    Self: Stream,
{
    fn is_terminated(&self) -> bool {
        self.done
    }
}

impl UntilCaughtUp<'_, ReadSession> {
    /// Return the next sequenced record until the session is caught up, or `None` once caught up
    /// or when the session ends cleanly.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe and can be used inside [`tokio::select!`]. Dropping the
    /// returned future does not lose buffered records or close the session.
    ///
    /// # Panics
    ///
    /// Panics if polled outside the context of a Tokio runtime.
    pub async fn next(&mut self) -> Option<Result<SequencedRecord, ReadError>> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }
}

/// Polling [`Stream`] directly requires an active Tokio runtime and behaves identically to
/// [`UntilCaughtUp::next`].
impl Stream for UntilCaughtUp<'_, ReadSession> {
    type Item = Result<SequencedRecord, ReadError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut()
            .poll_catch_up(cx, ReadSession::is_caught_up, |s, cx| {
                s.poll_next_inner(cx, HeartbeatMode::StopOnCaughtUp)
            })
    }
}

impl UntilCaughtUp<'_, ReadBatchSession> {
    /// Return the next non-empty batch until the session is caught up, or `None` once caught up
    /// or when the session ends cleanly.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe and can be used inside [`tokio::select!`]. Dropping the
    /// returned future does not lose buffered records or close the session.
    ///
    /// # Panics
    ///
    /// Panics if polled outside the context of a Tokio runtime.
    pub async fn next(&mut self) -> Option<Result<ReadBatch, ReadError>> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }
}

/// Polling [`Stream`] directly requires an active Tokio runtime and behaves identically to
/// [`UntilCaughtUp::next`].
impl Stream for UntilCaughtUp<'_, ReadBatchSession> {
    type Item = Result<ReadBatch, ReadError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut()
            .poll_catch_up(cx, ReadBatchSession::is_caught_up, |s, cx| {
                s.poll_next_inner(cx, HeartbeatMode::StopOnCaughtUp)
            })
    }
}

/// An event yielded by [`ReadSession::next_event`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReadEvent {
    /// A sequenced record delivered in sequence-number order.
    Record(SequencedRecord),
    /// An empty heartbeat frame reporting the stream's current tail position.
    Heartbeat(StreamPosition),
}

/// An event yielded by [`ReadBatchSession::next_event`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ReadBatchEvent {
    /// A non-empty batch of sequenced records delivered whole.
    Batch(ReadBatch),
    /// An empty heartbeat frame reporting the stream's current tail position.
    Heartbeat(StreamPosition),
}

/// A continuous stream of sequenced records.
///
/// Reads on demand with no session-level read-ahead: opening sends no request, and the session
/// decodes zero batches ahead of the batch currently being delivered, relying on transport flow
/// control for byte-level network read-ahead. Yields individual [`SequencedRecord`]s in
/// sequence-number order. Dropping the session closes it immediately.
///
/// Use [`until_caught_up`](Self::until_caught_up) to pull records until the session reaches the
/// stream tail so you can continue live tailing if the session is still open, or
/// [`next_event`](Self::next_event) to also observe empty heartbeat frames alongside records.
///
/// While a pull is actively waiting on the transport for the next server message, the session
/// enforces a 20 s heartbeat timeout (retrying according to
/// [`ReadRetryPolicy`](crate::types::ReadRetryPolicy)). The timer stays unarmed while delivering
/// buffered records or parked between completed pulls; once armed during a transport wait,
/// canceling that wait leaves the timer armed, and the next pull drains already-buffered bytes
/// and messages (resetting the timer on any forward progress) before checking whether the
/// deadline elapsed.
///
/// [`next`](Self::next), [`next_event`](Self::next_event), and
/// [`Stream::poll_next`](futures_core::Stream::poll_next) are all cancel safe (`next` and `Stream`
/// skip heartbeats and have identical behavior).
#[must_use = "read sessions close immediately when dropped"]
pub struct ReadSession {
    core: ReadSessionCore,
    buffered: Option<BufferedBatch>,
}

impl fmt::Debug for ReadSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadSession")
            .field("basin", &self.core.basin)
            .field("stream", &self.core.stream)
            .field("is_open", &self.is_open())
            .field("next_seq_num", &self.core.state.next_seq_num)
            .field("last_observed_tail", &self.core.state.last_observed_tail)
            .field("is_caught_up", &self.core.state.is_caught_up())
            .finish_non_exhaustive()
    }
}

impl ReadSession {
    pub(crate) fn open(
        client: BasinClient,
        name: StreamName,
        headers: StreamHeaders,
        input: ReadInput,
    ) -> Result<Self, ReadError> {
        Ok(Self {
            core: ReadSessionCore::open(client, name, headers, input, "read_session")?,
            buffered: None,
        })
    }

    /// Return the next sequenced record from the session, or `None` when the session ends cleanly.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe and can be used inside [`tokio::select!`]. Dropping the
    /// returned future does not lose buffered records or close the session.
    ///
    /// # Panics
    ///
    /// Panics if polled outside the context of a Tokio runtime.
    pub async fn next(&mut self) -> Option<Result<SequencedRecord, ReadError>> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }

    /// Return the next sequenced record or empty heartbeat event from the session, or `None` when
    /// the session ends cleanly.
    ///
    /// Follows all read-session rules (validation, on-demand reading, retries, handovers, and stop
    /// conditions) and may be interleaved with [`next`](Self::next) and
    /// [`until_caught_up`](Self::until_caught_up) without discarding buffered records. When
    /// [`ReadEvent::Heartbeat`] is returned, session state (`next_seq_num`, `last_observed_tail`,
    /// and `is_caught_up`) is already updated. A non-empty batch carrying a `tail` yields only its
    /// records (never a synthetic extra `Heartbeat`) and can catch the session up without any
    /// heartbeat event, so check [`is_caught_up`](Self::is_caught_up) (or use
    /// [`until_caught_up`](Self::until_caught_up)) to detect catch-up. Heartbeats do not consume
    /// `count` or `bytes` stop budgets.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe and can be used inside [`tokio::select!`]. Dropping the
    /// returned future does not lose buffered records, heartbeats, or close the session.
    ///
    /// # Panics
    ///
    /// Panics if polled outside the context of a Tokio runtime.
    pub async fn next_event(&mut self) -> Option<Result<ReadEvent, ReadError>> {
        std::future::poll_fn(|cx| self.poll_next_with(cx, HeartbeatMode::Yield)).await
    }

    /// Return a pull-driven stream view that yields records until [`is_caught_up`](Self::is_caught_up)
    /// becomes `true`, then ends cleanly while preserving the session's open/closed state.
    ///
    /// If [`is_caught_up`](Self::is_caught_up) is already `true`, the returned stream ends cleanly
    /// immediately with zero items and no network I/O (not a live tail probe; use
    /// [`S2Stream::check_tail`](crate::S2Stream::check_tail) for a fresh tail).
    pub fn until_caught_up(&mut self) -> UntilCaughtUp<'_, Self> {
        UntilCaughtUp {
            session: self,
            done: false,
        }
    }

    /// Return the sequence number of the next record this session will deliver.
    ///
    /// An unclamped `ReadStart::SeqNum` start is known immediately; any other start returns `None`
    /// until resolved by the first valid received server message. Updated before each record is
    /// handed to the caller, and advances on heartbeats. Retained after the session closes.
    #[must_use]
    pub fn next_seq_num(&self) -> Option<u64> {
        self.core.state.next_seq_num
    }

    /// Return the tail reported by the latest valid received server message that carried one (as
    /// of the last pull).
    ///
    /// Because reading is on-demand, this does not reflect newer appends while the session is
    /// parked; use [`S2Stream::check_tail`](crate::S2Stream::check_tail) for a fresh stream tail.
    /// Monotonically non-decreasing in both `seq_num` and `timestamp`, persists across attempts,
    /// and is retained after the session closes.
    #[must_use]
    pub fn last_observed_tail(&self) -> Option<StreamPosition> {
        self.core.state.last_observed_tail
    }

    /// Return whether the latest valid received message (as of the last pull) reported a tail
    /// equal to [`next_seq_num`](Self::next_seq_num).
    ///
    /// Because reading is on-demand, this is not a live lag or liveness check while the session is
    /// parked; use [`S2Stream::check_tail`](crate::S2Stream::check_tail) for a fresh stream tail.
    /// Preserved across disconnects, retries, handovers, and session close (including after a
    /// terminal error or abort).
    #[must_use]
    pub fn is_caught_up(&self) -> bool {
        self.core.state.is_caught_up()
    }

    /// Return whether this read session is still open.
    ///
    /// Returns `false` once the session closes for any reason—a stop condition (including on
    /// delivery of the final record of a `count`- or `bytes`-exhausting batch), a terminal error,
    /// or [`S2::close`](crate::S2::close) aborting the session even while parked.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.core.is_open()
    }

    fn poll_next_inner(
        &mut self,
        cx: &mut Context<'_>,
        heartbeats: HeartbeatMode,
    ) -> Poll<Option<Result<SequencedRecord, ReadError>>> {
        debug_assert!(!matches!(heartbeats, HeartbeatMode::Yield));
        self.poll_next_with(cx, heartbeats).map(|opt| {
            opt.map(|res| {
                res.map(|event| match event {
                    ReadEvent::Record(record) => record,
                    ReadEvent::Heartbeat(_) => {
                        unreachable!("heartbeats are only yielded in HeartbeatMode::Yield")
                    }
                })
            })
        })
    }

    fn poll_next_with(
        &mut self,
        cx: &mut Context<'_>,
        heartbeats: HeartbeatMode,
    ) -> Poll<Option<Result<ReadEvent, ReadError>>> {
        if self.core.poll_if_ended() {
            return Poll::Ready(None);
        }

        let (mut buffered, fresh_tail, timing) = match self.buffered.take() {
            Some(buffered) => (buffered, None, None),
            None => match self.core.poll_next_batch(cx, heartbeats) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(BatchPoll::CaughtUp) => return Poll::Ready(None),
                Poll::Ready(BatchPoll::Heartbeat(tail)) => {
                    return Poll::Ready(Some(Ok(ReadEvent::Heartbeat(tail))));
                }
                Poll::Ready(BatchPoll::Closed(closed)) => {
                    return Poll::Ready(closed.into_stream_item());
                }
                Poll::Ready(BatchPoll::Batch(decoded)) => (
                    BufferedBatch {
                        records: decoded.batch.records.into_iter(),
                        close_clean: decoded.close_clean,
                    },
                    Some(decoded.batch.tail),
                    decoded.timing,
                ),
            },
        };

        let (record, close_clean) = buffered.pop().expect("buffered batch is always non-empty");
        if let Err(closed) = self
            .core
            .commit_delivered(close_clean, |state| match fresh_tail {
                Some(tail) => state.on_message(tail, record.seq_num + 1),
                None => state.on_record_delivered(record.seq_num),
            })
        {
            return Poll::Ready(closed.into_stream_item());
        }
        if !buffered.is_empty() {
            self.buffered = Some(buffered);
        }
        if let Some(timing) = timing {
            let (callback, event) = *timing;
            invoke_on_read(&callback, &event);
        }
        Poll::Ready(Some(Ok(ReadEvent::Record(record))))
    }
}

/// Polling [`Stream`] directly requires an active Tokio runtime and behaves identically to
/// [`ReadSession::next`].
impl Stream for ReadSession {
    type Item = Result<SequencedRecord, ReadError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut().poll_next_inner(cx, HeartbeatMode::Skip)
    }
}

impl FusedStream for ReadSession {
    fn is_terminated(&self) -> bool {
        self.core.is_terminated()
    }
}

/// A continuous stream of non-empty read batches.
///
/// Reads on demand with no session-level read-ahead: opening sends no request, and the session
/// decodes zero batches ahead, relying on transport flow control for byte-level network
/// read-ahead. Delivers each server batch whole, skips empty heartbeat frames while updating
/// session state (use [`next_event`](Self::next_event) to observe heartbeats), and follows all
/// read-session rules per batch. Dropping the session closes it immediately.
///
/// Use [`until_caught_up`](Self::until_caught_up) to pull batches until the session reaches the
/// stream tail so you can continue live tailing if the session is still open.
///
/// While a pull is actively waiting on the transport for the next server message, the session
/// enforces a 20 s heartbeat timeout (retrying according to
/// [`ReadRetryPolicy`](crate::types::ReadRetryPolicy)). The timer stays unarmed while parked
/// between completed pulls; once armed during a transport wait, canceling that wait leaves the
/// timer armed, and the next pull drains already-buffered bytes and messages (resetting the timer
/// on any forward progress) before checking whether the deadline elapsed.
///
/// [`next`](Self::next), [`next_event`](Self::next_event), and
/// [`Stream::poll_next`](futures_core::Stream::poll_next) are all cancel safe (`next` and `Stream`
/// skip heartbeats and have identical behavior).
#[must_use = "read sessions close immediately when dropped"]
pub struct ReadBatchSession {
    core: ReadSessionCore,
}

impl fmt::Debug for ReadBatchSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadBatchSession")
            .field("basin", &self.core.basin)
            .field("stream", &self.core.stream)
            .field("is_open", &self.is_open())
            .field("next_seq_num", &self.core.state.next_seq_num)
            .field("last_observed_tail", &self.core.state.last_observed_tail)
            .field("is_caught_up", &self.core.state.is_caught_up())
            .finish_non_exhaustive()
    }
}

impl ReadBatchSession {
    pub(crate) fn open(
        client: BasinClient,
        name: StreamName,
        headers: StreamHeaders,
        input: ReadInput,
    ) -> Result<Self, ReadError> {
        Ok(Self {
            core: ReadSessionCore::open(client, name, headers, input, "read_batch_session")?,
        })
    }

    /// Return the next non-empty batch from the session, or `None` when the session ends cleanly.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe and can be used inside [`tokio::select!`]. Dropping the
    /// returned future does not lose buffered records or close the session.
    ///
    /// # Panics
    ///
    /// Panics if polled outside the context of a Tokio runtime.
    pub async fn next(&mut self) -> Option<Result<ReadBatch, ReadError>> {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }

    /// Return the next non-empty batch or empty heartbeat event from the session, or `None` when
    /// the session ends cleanly.
    ///
    /// Follows all read-session rules (validation, on-demand reading, retries, handovers, and stop
    /// conditions) and may be interleaved with [`next`](Self::next) and
    /// [`until_caught_up`](Self::until_caught_up). When [`ReadBatchEvent::Heartbeat`] is returned,
    /// session state (`next_seq_num`, `last_observed_tail`, and `is_caught_up`) is already updated.
    /// A non-empty batch carrying a `tail` yields only [`ReadBatchEvent::Batch`] (never a synthetic
    /// extra `Heartbeat`) and can catch the session up without any heartbeat event, so check
    /// [`is_caught_up`](Self::is_caught_up) (or use [`until_caught_up`](Self::until_caught_up)) to
    /// detect catch-up. Heartbeats do not consume `count` or `bytes` stop budgets.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe and can be used inside [`tokio::select!`]. Dropping the
    /// returned future does not lose buffered records, heartbeats, or close the session.
    ///
    /// # Panics
    ///
    /// Panics if polled outside the context of a Tokio runtime.
    pub async fn next_event(&mut self) -> Option<Result<ReadBatchEvent, ReadError>> {
        std::future::poll_fn(|cx| self.poll_next_with(cx, HeartbeatMode::Yield)).await
    }

    /// Return a pull-driven stream view that yields batches until [`is_caught_up`](Self::is_caught_up)
    /// becomes `true`, then ends cleanly while preserving the session's open/closed state.
    ///
    /// If [`is_caught_up`](Self::is_caught_up) is already `true`, the returned stream ends cleanly
    /// immediately with zero items and no network I/O (not a live tail probe; use
    /// [`S2Stream::check_tail`](crate::S2Stream::check_tail) for a fresh tail).
    pub fn until_caught_up(&mut self) -> UntilCaughtUp<'_, Self> {
        UntilCaughtUp {
            session: self,
            done: false,
        }
    }

    /// Return the sequence number of the next record this session will deliver.
    ///
    /// An unclamped `ReadStart::SeqNum` start is known immediately; any other start returns `None`
    /// until resolved by the first valid received server message. Updated before each batch is
    /// handed to the caller, and advances on heartbeats. Retained after the session closes.
    #[must_use]
    pub fn next_seq_num(&self) -> Option<u64> {
        self.core.state.next_seq_num
    }

    /// Return the tail reported by the latest valid received server message that carried one (as
    /// of the last pull).
    ///
    /// Because reading is on-demand, this does not reflect newer appends while the session is
    /// parked; use [`S2Stream::check_tail`](crate::S2Stream::check_tail) for a fresh stream tail.
    /// Monotonically non-decreasing in both `seq_num` and `timestamp`, persists across attempts,
    /// and is retained after the session closes.
    #[must_use]
    pub fn last_observed_tail(&self) -> Option<StreamPosition> {
        self.core.state.last_observed_tail
    }

    /// Return whether the latest valid received message (as of the last pull) reported a tail
    /// equal to [`next_seq_num`](Self::next_seq_num).
    ///
    /// Because reading is on-demand, this is not a live lag or liveness check while the session is
    /// parked; use [`S2Stream::check_tail`](crate::S2Stream::check_tail) for a fresh stream tail.
    /// Preserved across disconnects, retries, handovers, and session close (including after a
    /// terminal error or abort).
    #[must_use]
    pub fn is_caught_up(&self) -> bool {
        self.core.state.is_caught_up()
    }

    /// Return whether this read session is still open.
    ///
    /// Returns `false` once the session closes for any reason—a stop condition (including on
    /// delivery of the final record of a `count`- or `bytes`-exhausting batch), a terminal error,
    /// or [`S2::close`](crate::S2::close) aborting the session even while parked.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.core.is_open()
    }

    fn poll_next_inner(
        &mut self,
        cx: &mut Context<'_>,
        heartbeats: HeartbeatMode,
    ) -> Poll<Option<Result<ReadBatch, ReadError>>> {
        debug_assert!(!matches!(heartbeats, HeartbeatMode::Yield));
        self.poll_next_with(cx, heartbeats).map(|opt| {
            opt.map(|res| {
                res.map(|event| match event {
                    ReadBatchEvent::Batch(batch) => batch,
                    ReadBatchEvent::Heartbeat(_) => {
                        unreachable!("heartbeats are only yielded in HeartbeatMode::Yield")
                    }
                })
            })
        })
    }

    fn poll_next_with(
        &mut self,
        cx: &mut Context<'_>,
        heartbeats: HeartbeatMode,
    ) -> Poll<Option<Result<ReadBatchEvent, ReadError>>> {
        if self.core.poll_if_ended() {
            return Poll::Ready(None);
        }
        match self.core.poll_next_batch(cx, heartbeats) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(BatchPoll::CaughtUp) => Poll::Ready(None),
            Poll::Ready(BatchPoll::Heartbeat(tail)) => {
                Poll::Ready(Some(Ok(ReadBatchEvent::Heartbeat(tail))))
            }
            Poll::Ready(BatchPoll::Closed(closed)) => Poll::Ready(closed.into_stream_item()),
            Poll::Ready(BatchPoll::Batch(decoded)) => {
                if let Err(closed) = self.core.commit_delivered(decoded.close_clean, |state| {
                    state.on_message(decoded.batch.tail, decoded.last_seq_num + 1);
                }) {
                    return Poll::Ready(closed.into_stream_item());
                }
                if let Some(timing) = decoded.timing {
                    let (callback, event) = *timing;
                    invoke_on_read(&callback, &event);
                }
                Poll::Ready(Some(Ok(ReadBatchEvent::Batch(decoded.batch))))
            }
        }
    }
}

/// Polling [`Stream`] directly requires an active Tokio runtime and behaves identically to
/// [`ReadBatchSession::next`].
impl Stream for ReadBatchSession {
    type Item = Result<ReadBatch, ReadError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut().poll_next_inner(cx, HeartbeatMode::Skip)
    }
}

impl FusedStream for ReadBatchSession {
    fn is_terminated(&self) -> bool {
        self.core.is_terminated()
    }
}

enum ValidatedMessage {
    Heartbeat(StreamPosition),
    Records {
        batch: ReadBatch,
        last_seq_num: u64,
        last_timestamp: u64,
    },
}

fn validate_read_batch(
    batch: ReadBatch,
    known_next_seq_num: Option<u64>,
    cursor_timestamp: Option<u64>,
    last_observed_tail: Option<StreamPosition>,
) -> Result<ValidatedMessage, String> {
    if batch.records.is_empty() && batch.tail.is_none() {
        return Err("read batch was empty with no tail".to_owned());
    }

    if let (Some(tail), Some(prev_tail)) = (batch.tail, last_observed_tail)
        && (tail.seq_num < prev_tail.seq_num || tail.timestamp < prev_tail.timestamp)
    {
        return Err(format!(
            "read batch tail ({}, {}) regressed below last observed tail ({}, {})",
            tail.seq_num, tail.timestamp, prev_tail.seq_num, prev_tail.timestamp
        ));
    }

    let Some(first) = batch.records.first() else {
        let tail = batch.tail.expect("empty batch without tail rejected above");
        if let Some(next_seq) = known_next_seq_num
            && tail.seq_num < next_seq
        {
            return Err(format!(
                "read heartbeat tail seq_num {} is below next_seq_num {}",
                tail.seq_num, next_seq
            ));
        }
        if let Some(prev_ts) = cursor_timestamp
            && tail.timestamp < prev_ts
        {
            return Err(format!(
                "read heartbeat tail timestamp {} is below cursor timestamp {}",
                tail.timestamp, prev_ts
            ));
        }
        return Ok(ValidatedMessage::Heartbeat(tail));
    };

    if let Some(next_seq) = known_next_seq_num
        && first.seq_num < next_seq
    {
        return Err(format!(
            "read batch contained seq_num {} below resolved cursor {}",
            first.seq_num, next_seq
        ));
    }
    if let Some(prev_ts) = cursor_timestamp
        && first.timestamp < prev_ts
    {
        return Err(format!(
            "read batch contained timestamp {} below cursor timestamp {}",
            first.timestamp, prev_ts
        ));
    }

    for pair in batch.records.windows(2) {
        if pair[1].seq_num <= pair[0].seq_num {
            return Err(format!(
                "read batch contained out-of-order or duplicate seq_num {} after {}",
                pair[1].seq_num, pair[0].seq_num
            ));
        }
        if pair[1].timestamp < pair[0].timestamp {
            return Err(format!(
                "read batch contained decreasing timestamp {} after {}",
                pair[1].timestamp, pair[0].timestamp
            ));
        }
    }

    let last = batch.records.last().expect("non-empty batch");
    let last_seq_num = last.seq_num;
    let last_timestamp = last.timestamp;
    if last_seq_num == u64::MAX {
        return Err("read batch record seq_num u64::MAX has no representable successor".to_owned());
    }
    if let Some(tail) = batch.tail
        && (tail.seq_num <= last_seq_num || tail.timestamp < last_timestamp)
    {
        return Err(format!(
            "read batch tail ({}, {}) is not at or past last record ({}, {})",
            tail.seq_num, tail.timestamp, last_seq_num, last_timestamp
        ));
    }
    Ok(ValidatedMessage::Records {
        batch,
        last_seq_num,
        last_timestamp,
    })
}

/// Advance the absolute start used when reconnecting the read session (`R10b`).
///
/// Once the first valid record batch or heartbeat resolves the start, subsequent attempts resume
/// strictly by monotonic `seq_num` without re-evaluating `timestamp`, `tail_offset`, or `clamp`.
fn set_resume_seq_num(start: &mut api_stream::ReadStart, seq_num: u64) {
    *start = api_stream::ReadStart {
        seq_num: Some(seq_num),
        timestamp: None,
        tail_offset: None,
        clamp: None,
    };
}

/// Whether the read's `count` or `bytes` limit has been used up (`R10c`).
fn read_limits_exhausted(end: &api_stream::ReadEnd) -> bool {
    end.count == Some(0) || end.bytes == Some(0)
}

/// Compute the remaining wait budget for a resumed request (`R10d`), rounding up to whole seconds.
fn remaining_wait(baseline_wait: Option<u32>, idle_since: Option<Instant>) -> Option<u32> {
    baseline_wait.map(|w| match idle_since {
        Some(since) => {
            let baseline = Duration::from_secs(u64::from(w));
            let rem = baseline.saturating_sub(since.elapsed());
            let secs = rem.as_secs() + u64::from(rem.subsec_nanos() > 0);
            secs.min(u64::from(u32::MAX)) as u32
        }
        None => w,
    })
}

fn retry_delay(
    err: &ReadError,
    attempt: u32,
    backoffs: &mut RetryBackoff,
    refreshes_tokens: bool,
    retry_after: Option<Duration>,
) -> Option<Duration> {
    let is_retryable = err.is_retryable_or_auth_refresh(refreshes_tokens);
    if !is_retryable {
        debug!(
            err = %err.log_redacted(),
            attempt,
            is_retryable = false,
            retries_exhausted = backoffs.is_exhausted(),
            "not retrying read session"
        );
        return None;
    }

    if let Some(backoff) = backoffs.next() {
        let delay = apply_retry_after(backoff, retry_after);
        let retries_remaining = backoffs.remaining();
        debug!(
            err = %err.log_redacted(),
            attempt,
            ?delay,
            ?retry_after,
            ?retries_remaining,
            "retrying read session"
        );
        Some(delay)
    } else {
        debug!(
            err = %err.log_redacted(),
            attempt,
            is_retryable,
            retries_exhausted = backoffs.is_exhausted(),
            "not retrying read session"
        );
        None
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bytes::Bytes;
    use futures_util::poll;
    use tokio::sync::mpsc;

    use super::*;
    use crate::{
        api::{BaseClient, S2sFrame},
        types::{ReadStart, RetryConfig, S2Config, S2Endpoints},
    };

    fn position(seq_num: u64) -> StreamPosition {
        StreamPosition {
            seq_num,
            timestamp: seq_num,
        }
    }

    fn record_at(seq_num: u64, timestamp: u64) -> SequencedRecord {
        SequencedRecord {
            seq_num,
            timestamp,
            body: Bytes::new(),
            headers: Vec::new(),
        }
    }

    fn record(seq_num: u64) -> SequencedRecord {
        record_at(seq_num, seq_num)
    }

    fn proto_batch(seq_nums: &[u64], tail: Option<u64>) -> proto::ReadBatch {
        proto::ReadBatch {
            records: seq_nums
                .iter()
                .map(|&seq_num| proto::SequencedRecord {
                    seq_num,
                    timestamp: seq_num,
                    headers: Vec::new(),
                    body: Bytes::new(),
                })
                .collect(),
            tail: tail.map(|seq_num| proto::StreamPosition {
                seq_num,
                timestamp: seq_num,
            }),
        }
    }

    fn batch(records: Vec<SequencedRecord>, tail: Option<StreamPosition>) -> ReadBatch {
        ReadBatch { records, tail }
    }

    type FrameTx = mpsc::UnboundedSender<Result<S2sFrame<proto::ReadBatch>, ReadError>>;

    fn send(tx: &FrameTx, seq_nums: &[u64], tail: Option<u64>, reconnect_advised: bool) {
        tx.send(Ok(S2sFrame {
            msg: proto_batch(seq_nums, tail),
            reconnect_advised,
        }))
        .unwrap();
    }

    fn test_basin_client(retry: RetryConfig) -> BasinClient {
        let config = S2Config::new("test-token")
            .with_endpoints(S2Endpoints::single("http://127.0.0.1:1").unwrap())
            .with_retry(retry);
        let base = BaseClient::init(&config).unwrap();
        let account_base_url = config.endpoints.account_endpoint().parse().unwrap();
        BasinClient::init(
            "test-basin".parse().unwrap(),
            &config.endpoints,
            account_base_url,
            base,
        )
    }

    fn attach_test_stream(
        core: &mut ReadSessionCore,
    ) -> (FrameTx, Arc<std::sync::atomic::AtomicU64>) {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let chunks = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let stream = Streaming::from_stream_with_chunks_for_test(
            futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)),
            chunks.clone(),
        );
        core.active_mut().phase = DriverPhase::Active(ActiveAttempt::new(stream));
        (tx, chunks)
    }

    fn test_session_with_retry(
        input: ReadInput,
        retry: RetryConfig,
    ) -> (ReadSession, FrameTx, Arc<std::sync::atomic::AtomicU64>) {
        let mut session = ReadSession::open(
            test_basin_client(retry),
            "test-stream".parse().unwrap(),
            StreamHeaders::default(),
            input,
        )
        .unwrap();
        let (tx, chunks) = attach_test_stream(&mut session.core);
        (session, tx, chunks)
    }

    fn test_session_with_active_stream(input: ReadInput) -> (ReadSession, FrameTx) {
        let (session, tx, _chunks) =
            test_session_with_retry(input, RetryConfig::new().with_max_attempts(1));
        (session, tx)
    }

    fn test_batch_session_with_active_stream(input: ReadInput) -> (ReadBatchSession, FrameTx) {
        let mut session = ReadBatchSession::open(
            test_basin_client(RetryConfig::new().with_max_attempts(1)),
            "test-stream".parse().unwrap(),
            StreamHeaders::default(),
            input,
        )
        .unwrap();
        let (tx, _chunks) = attach_test_stream(&mut session.core);
        (session, tx)
    }

    // spec: r1 R10d
    #[tokio::test(start_paused = true)]
    async fn remaining_wait_rounds_up_to_whole_seconds() {
        let start = Instant::now();
        assert_eq!(remaining_wait(Some(10), None), Some(10));
        assert_eq!(remaining_wait(Some(10), Some(start)), Some(10));

        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(remaining_wait(Some(10), Some(start)), Some(10));

        tokio::time::advance(Duration::from_millis(999)).await;
        assert_eq!(remaining_wait(Some(10), Some(start)), Some(9));

        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(remaining_wait(Some(10), Some(start)), Some(9));

        tokio::time::advance(Duration::from_millis(8_998)).await;
        assert_eq!(remaining_wait(Some(10), Some(start)), Some(1));

        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(remaining_wait(Some(10), Some(start)), Some(0));

        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(remaining_wait(Some(10), Some(start)), Some(0));
    }

    // spec: r1 E7, R9d, C12
    #[tokio::test]
    async fn shutdown_wins_over_buffered_delivery_and_active_stream_err_or_eof_without_retry() {
        // 1. Clean end cannot mask an Aborted close when client shutdown is already cancelled.
        let (mut session, tx) =
            test_session_with_active_stream(ReadInput::new(ReadStart::SeqNum(0)).with_count(2));
        session.core.active_lifecycle().shutdown.cancel();
        drop(tx);
        assert!(matches!(
            session.next().await,
            Some(Err(ReadError::Aborted(_)))
        ));
        assert!(session.next().await.is_none());

        // 2. Active stream error racing with client shutdown (shutdown fires during `poll_next`,
        //    bypassing the loop-entry guard) aborts immediately without scheduling a retry.
        let mut session = ReadSession::open(
            test_basin_client(RetryConfig::new().with_max_attempts(3)),
            "test-stream".parse().unwrap(),
            StreamHeaders::default(),
            ReadInput::new(crate::types::ReadStart::SeqNum(0)),
        )
        .unwrap();
        let shutdown = session.core.active_lifecycle().shutdown.clone();
        let mut item = Some(Err(ReadError::from(ConnectionLostError::new(
            "conn reset during close",
        ))));
        session.core.active_mut().phase = DriverPhase::Active(ActiveAttempt::new(
            Streaming::from_stream_with_chunks_for_test(
                futures_util::stream::poll_fn(move |_cx| {
                    shutdown.cancel();
                    Poll::Ready(item.take())
                }),
                Arc::new(std::sync::atomic::AtomicU64::new(0)),
            ),
        ));
        assert!(matches!(
            session.next().await,
            Some(Err(ReadError::Aborted(_)))
        ));
        assert!(!session.core.is_active());
        assert!(session.next().await.is_none());

        // 3. Active stream EOF racing with client shutdown (shutdown fires during `poll_next`)
        //    aborts immediately without scheduling a retry.
        let mut session = ReadSession::open(
            test_basin_client(RetryConfig::new().with_max_attempts(3)),
            "test-stream".parse().unwrap(),
            StreamHeaders::default(),
            ReadInput::new(crate::types::ReadStart::SeqNum(0)),
        )
        .unwrap();
        let shutdown = session.core.active_lifecycle().shutdown.clone();
        session.core.active_mut().phase = DriverPhase::Active(ActiveAttempt::new(
            Streaming::from_stream_with_chunks_for_test(
                futures_util::stream::poll_fn(move |_cx| {
                    shutdown.cancel();
                    Poll::Ready(None)
                }),
                Arc::new(std::sync::atomic::AtomicU64::new(0)),
            ),
        ));
        assert!(matches!(
            session.next().await,
            Some(Err(ReadError::Aborted(_)))
        ));
        assert!(!session.core.is_active());

        // 4. Buffered undelivered record is discarded and next_seq_num is untouched once aborted.
        let (mut session, tx) =
            test_session_with_active_stream(ReadInput::new(ReadStart::SeqNum(0)));
        send(&tx, &[0, 1], Some(2), false);
        assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);
        assert_eq!(session.next_seq_num(), Some(1));
        session.core.active_lifecycle().shutdown.cancel();
        assert!(matches!(
            session.next().await,
            Some(Err(ReadError::Aborted(_)))
        ));
        assert_eq!(session.next_seq_num(), Some(1));
        assert!(session.next().await.is_none());

        // 5. E7: aborting during Backoff after attempt 1 failed does not falsely claim "after 2
        //    attempts".
        let (mut session, tx, _chunks) = test_session_with_retry(
            ReadInput::new(ReadStart::SeqNum(0)),
            RetryConfig::new()
                .with_max_attempts(3)
                .with_min_base_delay(Duration::from_secs(60))
                .with_max_base_delay(Duration::from_secs(60)),
        );
        tx.send(Err(ReadError::from(ConnectionLostError::new("transient"))))
            .unwrap();
        assert!(poll!(std::pin::pin!(session.next())).is_pending());
        assert!(matches!(
            session.core.active_mut().phase,
            DriverPhase::Backoff(_)
        ));
        session.core.active_lifecycle().shutdown.cancel();
        let err = session.next().await.unwrap().unwrap_err();
        assert!(matches!(err, ReadError::Aborted(_)), "{err:?}");
        assert!(
            !err.to_string().contains("attempts"),
            "E7: abort during backoff after 1 attempt must not overcount: {err}"
        );
    }

    // spec: r1 C12, R6b, R8, R8a, R8b, R9a, R9c, R10b
    #[tokio::test]
    async fn whitebox_release_no_readahead_and_cursor_preservation() {
        // 1. Count-exhausted ReadSession (caught up and uncaught up) drops transport/client
        //    immediately upon final record delivery while keeping `is_terminated()` false until
        //    trailing `None`.
        for (tail, expect_caught_up) in [(1, true), (5, false)] {
            let (mut session, tx) =
                test_session_with_active_stream(ReadInput::new(ReadStart::SeqNum(0)).with_count(1));
            assert!(poll!(std::pin::pin!(session.next())).is_pending());
            {
                let active = session.core.active_mut();
                assert!(matches!(
                    &active.phase,
                    DriverPhase::Active(attempt) if attempt.heartbeat_sleep.is_armed()
                ));
                assert!(active.shutdown_wait.is_armed());
            }

            send(&tx, &[0], Some(tail), false);
            assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);
            assert!(!session.core.is_active());
            assert!(!session.is_terminated());
            assert_eq!(session.is_caught_up(), expect_caught_up);

            if expect_caught_up {
                // R8a: until_caught_up() ends immediately without consuming the underlying
                // session's PendingEof -> Terminated transition.
                assert!(session.until_caught_up().next().await.is_none());
                assert!(!session.is_terminated());
            }

            assert!(session.next().await.is_none());
            assert!(session.is_terminated());
            assert_eq!(session.is_caught_up(), expect_caught_up);
            assert!(session.until_caught_up().next().await.is_none());
        }

        // 2. ReadBatchSession releases transport/client immediately on final count-exhausting
        //    batch.
        let (mut batch_sess, batch_tx) = test_batch_session_with_active_stream(
            ReadInput::new(ReadStart::SeqNum(0)).with_count(1),
        );
        send(&batch_tx, &[0], Some(5), false);
        assert_eq!(batch_sess.next().await.unwrap().unwrap().records.len(), 1);
        assert!(!batch_sess.core.is_active());
        assert!(batch_sess.next().await.is_none());

        // 3. R6b: a queued heartbeat is never decoded ahead before the next pull.
        let (mut session, tx) =
            test_session_with_active_stream(ReadInput::new(ReadStart::SeqNum(0)));
        send(&tx, &[0], None, false);
        send(&tx, &[], Some(5), false);
        assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);
        assert_eq!(session.last_observed_tail(), None);
        assert!(poll!(std::pin::pin!(session.next())).is_pending());
        assert_eq!(session.next_seq_num(), Some(5));
        assert!(session.is_caught_up());

        // 4. R6 / R10b: a regressing heartbeat does not rewind `core.start.seq_num` and releases
        //    transport/client immediately.
        let (mut session, tx) =
            test_session_with_active_stream(ReadInput::new(ReadStart::TailOffset(0)));
        send(&tx, &[], Some(12), false);
        send(&tx, &[], Some(8), false);
        assert!(matches!(
            session.next().await,
            Some(Err(ReadError::Protocol(_)))
        ));
        assert!(!session.core.is_active());
        assert_eq!(session.core.start.seq_num, Some(12));
    }

    // spec: r1 R8, R8a, R8b, R8c, R6a
    #[tokio::test]
    async fn until_caught_up_fused_precedence_and_early_drop_for_record_and_batch_views() {
        // 1. ReadSession: catches up on heartbeat, stays open, R8a takes precedence over pending
        //    shutdown, early drop preserves buffered records.
        let (mut session, tx) =
            test_session_with_active_stream(ReadInput::new(ReadStart::SeqNum(0)));
        send(&tx, &[0, 1], Some(2), false);
        {
            let mut cu = session.until_caught_up();
            assert!(!cu.is_terminated());
            assert_eq!(cu.next().await.unwrap().unwrap().seq_num, 0);
            assert!(!cu.session().is_caught_up());
            assert_eq!(cu.session().next_seq_num(), Some(1));
            // Drop early mid-batch: session stays open and retains buffered record 1.
        }
        assert!(session.core.is_active());
        assert_eq!(session.next_seq_num(), Some(1));
        {
            let mut cu = session.until_caught_up();
            assert_eq!(cu.next().await.unwrap().unwrap().seq_num, 1);
            assert!(cu.session().is_caught_up());
            assert!(cu.next().await.is_none());
            assert!(cu.is_terminated());
            // Re-polling fused stream keeps returning None.
            assert!(cu.next().await.is_none());
        }
        // R8a: pending client shutdown does not fire during until_caught_up() while already caught
        // up, but DOES fire on the next normal pull!
        session.core.active_lifecycle().shutdown.cancel();
        assert!(session.until_caught_up().next().await.is_none());
        assert!(session.core.is_active());
        assert!(matches!(
            session.next().await,
            Some(Err(ReadError::Aborted(_)))
        ));
        assert!(session.is_caught_up());

        // 2. ReadBatchSession: catches up via heartbeat without leaving session closed, then
        //    continues with live batch delivery.
        let (mut batch_sess, batch_tx) =
            test_batch_session_with_active_stream(ReadInput::new(ReadStart::SeqNum(0)));
        send(&batch_tx, &[0, 1], None, false);
        send(&batch_tx, &[], Some(2), false);
        {
            let mut cu = batch_sess.until_caught_up();
            let b = cu.next().await.unwrap().unwrap();
            assert_eq!(b.records.len(), 2);
            assert!(!cu.session().is_caught_up());
            assert!(cu.next().await.is_none());
            assert!(cu.is_terminated());
            assert!(cu.session().is_caught_up());
        }
        assert!(batch_sess.core.is_active());
        send(&batch_tx, &[2], Some(3), false);
        let live = batch_sess.next().await.unwrap().unwrap();
        assert_eq!(live.records[0].seq_num, 2);
        assert!(batch_sess.is_caught_up());
    }

    #[test]
    fn validate_read_batch_rejects_invalid_batches_and_heartbeats() {
        assert!(matches!(
            validate_read_batch(batch(vec![record(0), record(2)], None), None, None, None),
            Ok(ValidatedMessage::Records {
                last_seq_num: 2,
                last_timestamp: 2,
                ..
            })
        ));
        assert!(matches!(
            validate_read_batch(
                batch(vec![], Some(position(5))),
                Some(5),
                Some(5),
                Some(position(5))
            ),
            Ok(ValidatedMessage::Heartbeat(pos)) if pos == position(5)
        ));
        // Higher seq_num with equal timestamp advances componentwise (`R6`/`R7b`).
        let higher_seq_equal_ts = StreamPosition {
            seq_num: 6,
            timestamp: 500,
        };
        assert!(matches!(
            validate_read_batch(
                batch(vec![record_at(5, 500)], Some(higher_seq_equal_ts)),
                Some(5),
                Some(500),
                Some(StreamPosition {
                    seq_num: 5,
                    timestamp: 500
                }),
            ),
            Ok(ValidatedMessage::Records {
                last_seq_num: 5,
                last_timestamp: 500,
                ..
            })
        ));
        // Behind-tail record below last_observed_tail.timestamp succeeds when >= cursor_timestamp.
        assert!(matches!(
            validate_read_batch(
                batch(
                    vec![record_at(1, 200)],
                    Some(StreamPosition {
                        seq_num: 5,
                        timestamp: 500
                    })
                ),
                Some(1),
                Some(100),
                Some(StreamPosition {
                    seq_num: 5,
                    timestamp: 500
                }),
            ),
            Ok(ValidatedMessage::Records {
                last_seq_num: 1,
                last_timestamp: 200,
                ..
            })
        ));

        assert!(validate_read_batch(batch(vec![record(2)], None), Some(3), None, None).is_err());
        assert!(
            validate_read_batch(batch(vec![record(5), record(4)], None), Some(3), None, None)
                .is_err()
        );
        assert!(validate_read_batch(batch(vec![], None), Some(0), None, None).is_err());
        assert!(
            validate_read_batch(
                batch(vec![record(3)], Some(position(4))),
                Some(3),
                None,
                Some(position(5))
            )
            .is_err()
        );
        assert!(
            validate_read_batch(batch(vec![], Some(position(2))), Some(3), None, None).is_err()
        );
        assert!(
            validate_read_batch(
                batch(vec![], Some(position(4))),
                Some(3),
                None,
                Some(position(5))
            )
            .is_err()
        );
        assert!(
            validate_read_batch(
                batch(vec![], Some(position(6))),
                Some(7),
                None,
                Some(position(5))
            )
            .is_err()
        );
        // Timestamp regression fails componentwise at both equal and higher seq_num (`R6`).
        for bad_tail in [
            StreamPosition {
                seq_num: 5,
                timestamp: 400,
            },
            StreamPosition {
                seq_num: 6,
                timestamp: 400,
            },
        ] {
            assert!(
                validate_read_batch(
                    batch(vec![], Some(bad_tail)),
                    Some(5),
                    Some(500),
                    Some(StreamPosition {
                        seq_num: 5,
                        timestamp: 500
                    }),
                )
                .is_err()
            );
        }
        // Record/cursor timestamp regressions (`R6`): intra-batch, cross-batch, tail < last
        // record, and heartbeat < cursor_timestamp.
        assert!(
            validate_read_batch(
                batch(vec![record_at(0, 200), record_at(1, 199)], None),
                Some(0),
                None,
                None
            )
            .is_err()
        );
        assert!(
            validate_read_batch(
                batch(vec![record_at(1, 199)], None),
                Some(1),
                Some(200),
                None
            )
            .is_err()
        );
        assert!(
            validate_read_batch(
                batch(
                    vec![record_at(0, 200)],
                    Some(StreamPosition {
                        seq_num: 1,
                        timestamp: 199
                    })
                ),
                Some(0),
                None,
                None
            )
            .is_err()
        );
        assert!(
            validate_read_batch(
                batch(
                    vec![],
                    Some(StreamPosition {
                        seq_num: 5,
                        timestamp: 199
                    })
                ),
                Some(1),
                Some(200),
                None
            )
            .is_err()
        );
    }

    // spec: r1 T7d, T5a
    #[tokio::test(start_paused = true)]
    async fn partial_chunk_progress_resets_heartbeat_timer_without_resetting_retry_budget() {
        use std::sync::atomic::Ordering;

        let (mut session, _tx, chunks) = test_session_with_retry(
            ReadInput::new(ReadStart::SeqNum(0)),
            RetryConfig::new().with_max_attempts(2),
        );
        // Simulate one failed attempt already consumed so retry budget is on attempt 2.
        assert!(session.core.retry_backoff.next().is_some());
        assert_eq!(session.core.retry_backoff.attempt_number(), 2);

        let mut next = Box::pin(session.next());
        assert!(poll!(next.as_mut()).is_pending());

        // Advance 15s, then record partial transport chunk progress without completing a frame.
        tokio::time::advance(Duration::from_secs(15)).await;
        assert!(poll!(next.as_mut()).is_pending());
        chunks.fetch_add(1, Ordering::Relaxed);
        assert!(poll!(next.as_mut()).is_pending());

        // Advance another 15s (30s total, but only 15s since bytes arrived) -> must NOT time out!
        tokio::time::advance(Duration::from_secs(15)).await;
        assert!(poll!(next.as_mut()).is_pending());
        drop(next);

        // Retry budget was NOT reset by partial-frame bytes (`T5a`).
        assert_eq!(session.core.retry_backoff.attempt_number(), 2);
    }

    // spec: r1 T9
    #[tokio::test]
    async fn initial_request_terminal_416_after_record_surfaces_read_unwritten_error() {
        let (mut session, tx) =
            test_session_with_active_stream(ReadInput::new(ReadStart::SeqNum(0)).with_count(10));

        // Initial request delivers record 0, then emits terminal 416 -> surfaces ReadUnwrittenError
        // while preserving prior caught-up state (`T9`/`R7`/`R9c`).
        send(&tx, &[0], Some(1), false);
        tx.send(Err(ReadError::ReadUnwritten(
            crate::error::ReadUnwrittenError::new(position(1)),
        )))
        .unwrap();

        assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);
        assert!(matches!(
            session.next().await,
            Some(Err(ReadError::ReadUnwritten(ref e))) if e.tail == position(1)
        ));
        assert_eq!(session.next_seq_num(), Some(1));
        assert!(session.is_caught_up());
        assert!(session.until_caught_up().next().await.is_none());
        assert!(session.next().await.is_none());
    }

    // spec: r1 T7d
    #[tokio::test(start_paused = true)]
    async fn t7d_deterministic_buffered_frame_partial_chunk_and_fragmented_wait() {
        use std::sync::atomic::Ordering;

        let make_session = || {
            test_session_with_retry(
                ReadInput::new(ReadStart::SeqNum(0)),
                RetryConfig::new().with_max_attempts(1),
            )
        };

        // 1. Raw StreamExt::next arms deadline, then a buffered frame arrives before resume past
        //    20s -> resuming delivers the buffered frame before timing out.
        {
            use futures_util::StreamExt;
            let (mut session, tx, chunks) = make_session();
            let mut pending = Box::pin(StreamExt::next(&mut session));
            assert!(poll!(pending.as_mut()).is_pending());
            drop(pending);

            chunks.fetch_add(1, Ordering::Relaxed);
            send(&tx, &[0], Some(1), false);
            tokio::time::advance(Duration::from_secs(30)).await;
            assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);
        }

        // 2. Raw StreamExt::next arms deadline, then partial-frame bytes arrive (chunks_received
        //    increments without completing a frame) before resume past 20s -> resets timer instead
        //    of timing out, then completes the frame.
        {
            use futures_util::StreamExt;
            let (mut session, tx, chunks) = make_session();
            let mut pending = Box::pin(StreamExt::next(&mut session));
            assert!(poll!(pending.as_mut()).is_pending());
            drop(pending);

            chunks.fetch_add(1, Ordering::Relaxed);
            tokio::time::advance(Duration::from_secs(30)).await;
            {
                let mut resumed = Box::pin(StreamExt::next(&mut session));
                assert!(poll!(resumed.as_mut()).is_pending());
                drop(resumed);
            }
            chunks.fetch_add(1, Ordering::Relaxed);
            send(&tx, &[0], Some(1), false);
            assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);
        }

        // 3. Continuously pending fragmented frame: chunk progress every 12s stays alive past 20s,
        //    then 21s of silence mid-frame fails with TimeoutError.
        {
            let (mut session, tx, chunks) = make_session();
            let mut next = Box::pin(session.next());
            assert!(poll!(next.as_mut()).is_pending());
            tokio::time::advance(Duration::from_secs(12)).await;
            assert!(poll!(next.as_mut()).is_pending());
            chunks.fetch_add(1, Ordering::Relaxed);
            assert!(poll!(next.as_mut()).is_pending());
            tokio::time::advance(Duration::from_secs(12)).await;
            assert!(poll!(next.as_mut()).is_pending());
            chunks.fetch_add(1, Ordering::Relaxed);
            send(&tx, &[0], Some(1), false);
            assert_eq!(next.await.unwrap().unwrap().seq_num, 0);

            let mut stalled = Box::pin(session.next());
            assert!(poll!(stalled.as_mut()).is_pending());
            tokio::time::advance(Duration::from_secs(21)).await;
            assert!(matches!(stalled.await, Some(Err(ReadError::Timeout(_)))));
        }

        // 4. Parked between deliveries without waiting on the transport never arms the timer.
        {
            let (mut session, tx, chunks) = make_session();
            chunks.fetch_add(1, Ordering::Relaxed);
            send(&tx, &[0], Some(1), false);
            assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);
            tokio::time::advance(Duration::from_secs(60)).await;
            let mut next = Box::pin(session.next());
            assert!(
                poll!(next.as_mut()).is_pending(),
                "T7d: timer must not be armed before waiting on the transport"
            );
            drop(next);
            // Once armed by a pending wait, >20s of true silence times out immediately on resume.
            tokio::time::advance(Duration::from_secs(21)).await;
            assert!(matches!(
                session.next().await,
                Some(Err(ReadError::Timeout(_)))
            ));
        }

        // 5. Buffered clean response ending arriving before resume past 20s is consumed before
        //    checking deadline expiry (`T7d`).
        {
            let (mut session, tx) = test_session_with_active_stream(
                ReadInput::new(ReadStart::SeqNum(0)).with_wait_secs(5),
            );
            let mut pending = Box::pin(session.next());
            assert!(poll!(pending.as_mut()).is_pending());
            drop(pending);

            drop(tx);
            tokio::time::advance(Duration::from_secs(30)).await;
            assert!(
                session.next().await.is_none(),
                "T7d: buffered response ending must be consumed before heartbeat timeout"
            );
        }
    }

    // spec: r1 T7d, T10
    #[tokio::test(start_paused = true)]
    async fn reusable_sleep_reuses_within_attempt_and_drops_structurally_on_phase_exit() {
        let heartbeat_sleep_addr = |session: &mut ReadSession| -> Option<usize> {
            let DriverPhase::Active(attempt) = &session.core.active_mut().phase else {
                return None;
            };
            attempt.heartbeat_sleep.sleep_addr()
        };

        let (mut session, tx, _chunks) = test_session_with_retry(
            ReadInput::new(ReadStart::SeqNum(0)),
            RetryConfig::new()
                .with_max_attempts(2)
                .with_min_base_delay(Duration::from_millis(200))
                .with_max_base_delay(Duration::from_millis(200)),
        );

        // No Sleep is allocated until the session actually blocks.
        assert!(heartbeat_sleep_addr(&mut session).is_none());
        send(&tx, &[0], Some(1), false);
        assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);
        assert!(heartbeat_sleep_addr(&mut session).is_none());

        // First Pending poll allocates a single Box<Sleep> inside ActiveAttempt.
        assert!(poll!(std::pin::pin!(session.next())).is_pending());
        let sleep_addr =
            heartbeat_sleep_addr(&mut session).expect("sleep allocated on first pending heartbeat");

        // Progress clears the deadline without freeing the Sleep box; the next Pending poll reuses
        // the exact same allocation with an extended deadline.
        tokio::time::advance(Duration::from_secs(10)).await;
        send(&tx, &[1], Some(2), false);
        assert_eq!(session.next().await.unwrap().unwrap().seq_num, 1);
        assert!(matches!(
            &session.core.active_mut().phase,
            DriverPhase::Active(attempt) if attempt.heartbeat_deadline.is_none()
        ));
        assert!(poll!(std::pin::pin!(session.next())).is_pending());
        assert_eq!(heartbeat_sleep_addr(&mut session), Some(sleep_addr));

        // Extended deadline does not fire at 15s (25s since start), then fires past 20s and
        // transitions into `DriverPhase::Backoff` (dropping `ActiveAttempt` and its timer).
        tokio::time::advance(Duration::from_secs(15)).await;
        assert!(poll!(std::pin::pin!(session.next())).is_pending());
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(poll!(std::pin::pin!(session.next())).is_pending());
        assert!(matches!(
            &session.core.active_mut().phase,
            DriverPhase::Backoff(sleep) if sleep.is_timer_armed()
        ));

        // Closing the session drops the active transport (including backoff Sleep) immediately.
        session.core.active_lifecycle().shutdown.cancel();
        assert!(matches!(
            session.next().await,
            Some(Err(ReadError::Aborted(_)))
        ));
        assert!(!session.core.is_active());

        // Extreme retry backoff (`Duration::MAX`) must not panic when computing the deadline,
        // and still aborts cleanly on client close.
        let (mut max_session, max_tx, _chunks) = test_session_with_retry(
            ReadInput::new(ReadStart::SeqNum(0)),
            RetryConfig::new()
                .with_max_attempts(2)
                .with_min_base_delay(Duration::MAX)
                .with_max_base_delay(Duration::MAX),
        );
        max_tx
            .send(Err(ReadError::from(ConnectionLostError::new("transient"))))
            .unwrap();
        assert!(poll!(std::pin::pin!(max_session.next())).is_pending());
        assert!(matches!(
            max_session.core.active_mut().phase,
            DriverPhase::Backoff(_)
        ));
        max_session.core.active_lifecycle().shutdown.cancel();
        assert!(matches!(
            max_session.next().await,
            Some(Err(ReadError::Aborted(_)))
        ));
    }

    #[test]
    fn reusable_sleep_rebinds_when_moved_to_another_tokio_runtime() {
        let mut timer = ReusableSleep::default();

        let rt1 = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt1.block_on(async {
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut wait = std::future::poll_fn(|cx| timer.poll_until(deadline, cx));
            assert!(poll!(Pin::new(&mut wait)).is_pending());
        });
        drop(rt1);

        let rt2 = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        rt2.block_on(async {
            let deadline = Instant::now() + Duration::from_millis(25);
            tokio::time::timeout(
                Duration::from_secs(1),
                std::future::poll_fn(|cx| timer.poll_until(deadline, cx)),
            )
            .await
            .expect("timer must rebind to the new Tokio runtime and wake cleanly");
        });
    }

    // spec: r1 R5
    #[test]
    fn opening_read_session_outside_tokio_runtime_does_not_panic() {
        let config = S2Config::new("test-token")
            .with_endpoints(S2Endpoints::single("http://127.0.0.1:1").unwrap());
        let s2 = crate::S2::new(config).unwrap();
        let stream = s2
            .basin("test-basin".parse().unwrap())
            .stream("test-stream".parse().unwrap());
        let _rs = stream.read_session(ReadStart::TAIL).unwrap();
        let _rbs = stream.read_batch_session(ReadStart::TAIL).unwrap();
    }

    // spec: r1 T10
    #[tokio::test(start_paused = true)]
    async fn direct_reconnects_leave_active_attempt_and_drop_timer() {
        // T10: leaving `ActiveAttempt` via handover, count exhaustion, `server_draining`, or
        // `R10d` continuation structurally drops `ActiveAttempt` (and its armed timer).
        for (input, advised) in [
            (ReadInput::new(ReadStart::SeqNum(0)).with_count(2), false),
            (ReadInput::new(ReadStart::SeqNum(0)), true),
        ] {
            let (mut session, tx) = test_session_with_active_stream(input);
            assert!(poll!(std::pin::pin!(session.next())).is_pending());
            send(&tx, &[0, 1], Some(2), advised);
            assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);
            assert!(matches!(session.core.active_mut().phase, DriverPhase::Idle));
        }

        let (mut session, tx) =
            test_session_with_active_stream(ReadInput::new(ReadStart::SeqNum(0)));
        send(&tx, &[0], Some(1), false);
        assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);
        assert!(poll!(std::pin::pin!(session.next())).is_pending());
        let draining = ReadError::Server(
            crate::error::ServerError::new(http::StatusCode::SERVICE_UNAVAILABLE, "draining")
                .with_code("server_draining"),
        );
        tx.send(Err(draining)).unwrap();
        assert!(poll!(std::pin::pin!(session.next())).is_pending());
        assert!(matches!(
            session.core.active_mut().phase,
            DriverPhase::Opening(_)
        ));

        let (mut session, tx) = test_session_with_active_stream(
            ReadInput::new(ReadStart::SeqNum(0)).with_wait_secs(10),
        );
        session.core.end.wait = Some(5);
        send(&tx, &[0], Some(1), false);
        assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);
        assert!(poll!(std::pin::pin!(session.next())).is_pending());
        drop(tx);
        assert!(poll!(std::pin::pin!(session.next())).is_pending());
        assert!(matches!(
            session.core.active_mut().phase,
            DriverPhase::Opening(_)
        ));
    }
}
