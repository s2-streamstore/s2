use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::{Pin, pin},
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_core::{FusedFuture, Stream};
use futures_util::{FutureExt, StreamExt};
use s2_api::v1::stream::{proto, s2s};
use tokio::{
    sync::{Notify, mpsc, oneshot, watch},
    time::{Instant, Sleep},
};
use tracing::{Instrument, debug, debug_span};

use crate::{
    api::{BasinClient, Streaming},
    batching::RECORD_BATCH_MIN,
    cancel::CancellationToken,
    client::IDLE_TIMEOUT,
    error::{
        AbortedError, AppendSessionError, ConnectionLostError, ErrorContext, IndefiniteAppendError,
        ProtocolError, SessionClosedError, TimeoutError, TransportError, ValidationError,
    },
    reconnect::AdvisedReconnects,
    retry::RetryBackoff,
    send_gate::attempt_ended_io_error,
    session::StreamHeaders,
    types::{
        AppendAck, AppendInput, AppendRetryPolicy, BasinName, ONE_MIB, StreamConfig, StreamName,
    },
};

/// Chunk size used when streaming encoded S2S frames into HTTP/2 DATA frames so wire-send
/// progress tracks HTTP/2 flow control (`T7c`, `T10`).
const FRAME_CHUNK_BYTES: usize = 16 * 1024;

/// Ensures a session's [`SessionLifecycle`] reaches `Closed` with an [`AbortedError`] if its
/// background task panics or is externally cancelled before finishing normally.
pub(crate) struct FinishOnDrop {
    lifecycle: Arc<SessionLifecycle>,
    permits: Option<AppendPermits>,
    context: ErrorContext,
    msg: &'static str,
}

impl FinishOnDrop {
    pub(crate) fn new(
        lifecycle: Arc<SessionLifecycle>,
        permits: Option<AppendPermits>,
        context: ErrorContext,
        msg: &'static str,
    ) -> Self {
        Self {
            lifecycle,
            permits,
            context,
            msg,
        }
    }
}

impl Drop for FinishOnDrop {
    fn drop(&mut self) {
        if !self.lifecycle.is_closed() {
            if let Some(ref permits) = self.permits {
                permits.close();
            }
            self.lifecycle.finish(Err(AppendSessionError::Aborted(
                AbortedError::new_with_context(self.msg, self.context.clone()),
            )));
        }
    }
}

pub(crate) fn validate_max_unacked_bytes(max_unacked_bytes: usize) -> Result<(), ValidationError> {
    if max_unacked_bytes < ONE_MIB {
        return Err(format!("max_unacked_bytes must be at least {ONE_MIB}").into());
    }
    Ok(())
}

pub(crate) struct SubmitTicket<T> {
    rx: oneshot::Receiver<Result<T, AppendSessionError>>,
    lifecycle: Arc<SessionLifecycle>,
    context: ErrorContext,
    dropped_msg: &'static str,
    outcome: Option<Result<T, AppendSessionError>>,
    done: bool,
}

impl<T: Clone> SubmitTicket<T> {
    pub(crate) fn new(
        rx: oneshot::Receiver<Result<T, AppendSessionError>>,
        lifecycle: Arc<SessionLifecycle>,
        context: ErrorContext,
        dropped_msg: &'static str,
    ) -> Self {
        Self {
            rx,
            lifecycle,
            context,
            dropped_msg,
            outcome: None,
            done: false,
        }
    }

    fn closed_err(&self) -> AppendSessionError {
        self.lifecycle.terminal_err().unwrap_or_else(|| {
            AppendSessionError::Aborted(AbortedError::new_with_context(
                self.dropped_msg,
                self.context.clone(),
            ))
        })
    }

    pub(crate) fn try_ack(&mut self) -> Option<Result<T, AppendSessionError>> {
        if self.done {
            return None;
        }
        match self.rx.try_recv() {
            Ok(res) => {
                self.done = true;
                self.outcome = Some(res.clone());
                Some(res)
            }
            Err(oneshot::error::TryRecvError::Closed) => {
                let res = Err(self.closed_err());
                self.done = true;
                self.outcome = Some(res.clone());
                Some(res)
            }
            Err(oneshot::error::TryRecvError::Empty) => None,
        }
    }
}

impl<T: Clone + Unpin> Future for SubmitTicket<T> {
    type Output = Result<T, AppendSessionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Some(res) = self.outcome.clone() {
            self.done = true;
            return Poll::Ready(res);
        }
        match Pin::new(&mut self.rx).poll(cx) {
            Poll::Ready(Ok(res)) => {
                self.done = true;
                self.outcome = Some(res.clone());
                Poll::Ready(res)
            }
            Poll::Ready(Err(_)) => {
                let res = Err(self.closed_err());
                self.done = true;
                self.outcome = Some(res.clone());
                Poll::Ready(res)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: Clone + Unpin> FusedFuture for SubmitTicket<T> {
    fn is_terminated(&self) -> bool {
        self.done
    }
}

/// A [`Future`] that resolves to an acknowledgement once the batch of records is appended.
///
/// Once resolved, re-polling returns the same outcome without panicking, and
/// [`try_ack`](Self::try_ack) returns `None`.
pub struct BatchSubmitTicket(SubmitTicket<AppendAck>);

impl BatchSubmitTicket {
    /// Poll the ticket without blocking, returning `Some` once the batch outcome is ready.
    ///
    /// Returns `None` if the batch is still in flight or if the outcome was already consumed.
    #[must_use]
    pub fn try_ack(&mut self) -> Option<Result<AppendAck, AppendSessionError>> {
        self.0.try_ack()
    }
}

impl fmt::Debug for BatchSubmitTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchSubmitTicket").finish_non_exhaustive()
    }
}

impl Future for BatchSubmitTicket {
    type Output = Result<AppendAck, AppendSessionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

impl FusedFuture for BatchSubmitTicket {
    fn is_terminated(&self) -> bool {
        self.0.is_terminated()
    }
}

/// Configuration for an [`AppendSession`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub struct AppendSessionConfig {
    max_unacked_bytes: usize,
    max_unacked_batches: Option<usize>,
    stream_config: Option<StreamConfig>,
}

impl Default for AppendSessionConfig {
    fn default() -> Self {
        Self {
            max_unacked_bytes: 5 * ONE_MIB,
            max_unacked_batches: None,
            stream_config: None,
        }
    }
}

impl AppendSessionConfig {
    /// Create a new [`AppendSessionConfig`] with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the limit on total metered bytes of unacknowledged [`AppendInput`]s held in memory.
    #[must_use]
    pub fn max_unacked_bytes(&self) -> usize {
        self.max_unacked_bytes
    }

    /// Return the limit on number of unacknowledged [`AppendInput`]s held in memory, if set.
    #[must_use]
    pub fn max_unacked_batches(&self) -> Option<usize> {
        self.max_unacked_batches
    }

    /// Return the stream configuration to apply if the stream is created on append, if set.
    #[must_use]
    pub fn stream_config(&self) -> Option<&StreamConfig> {
        self.stream_config.as_ref()
    }

    /// Set the limit on total metered bytes of unacknowledged [`AppendInput`]s held in memory.
    ///
    /// Must be at least `1 MiB`; smaller values fail with [`ValidationError`] in
    /// [`S2Stream::append_session`](crate::S2Stream::append_session).
    ///
    /// Defaults to `5 MiB`.
    pub fn with_max_unacked_bytes(self, max_unacked_bytes: usize) -> Self {
        Self {
            max_unacked_bytes,
            ..self
        }
    }

    /// Set the limit on number of unacknowledged [`AppendInput`]s held in memory.
    ///
    /// Must be at least `1`; passing `0` fails with [`ValidationError`] in
    /// [`S2Stream::append_session`](crate::S2Stream::append_session).
    ///
    /// Defaults to no limit.
    pub fn with_max_unacked_batches(self, max_unacked_batches: usize) -> Self {
        Self {
            max_unacked_batches: Some(max_unacked_batches),
            ..self
        }
    }

    /// Set the stream configuration to apply if the stream is created on append.
    ///
    /// Unset fields inherit the basin's default stream configuration. Ignored if the stream
    /// already exists.
    ///
    /// Defaults to `None`.
    pub fn with_stream_config(self, stream_config: StreamConfig) -> Self {
        Self {
            stream_config: Some(stream_config),
            ..self
        }
    }

    /// Validate this append session configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `max_unacked_bytes < 1 MiB` or
    /// `max_unacked_batches == Some(0)`.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_max_unacked_bytes(self.max_unacked_bytes)?;
        if let Some(max_unacked_batches) = self.max_unacked_batches
            && max_unacked_batches == 0
        {
            return Err("max_unacked_batches must be at least 1".into());
        }
        Ok(())
    }
}

#[derive(Clone)]
enum LifecycleState {
    Open,
    Closing { failure: Option<AppendSessionError> },
    Closed(Result<(), AppendSessionError>),
}

/// Shared lifecycle coordination for [`AppendSession`] and [`Producer`](crate::producer::Producer).
///
/// Guarantees:
/// - Transitions out of `Open` immediately when `close()` starts or when the session terminates,
///   waking any `reserve()`/`submit()` waiting on capacity (`A4c`).
/// - Repeated or concurrent `close(&self)` calls return the exact same `Result` (`A8a`).
/// - Dropping a `close(&self)` future cancels only that wait (`T8`).
pub(crate) struct SessionLifecycle {
    state: watch::Sender<LifecycleState>,
}

impl SessionLifecycle {
    pub(crate) fn new() -> Self {
        let (state, _) = watch::channel(LifecycleState::Open);
        Self { state }
    }

    pub(crate) fn is_closing_or_closed(&self) -> bool {
        !matches!(*self.state.borrow(), LifecycleState::Open)
    }

    pub(crate) fn is_closed(&self) -> bool {
        matches!(*self.state.borrow(), LifecycleState::Closed(_))
    }

    /// Transition `Open -> Closing { failure: None }`. Returns `true` if this call performed the
    /// transition.
    pub(crate) fn mark_closing(&self) -> bool {
        self.state.send_if_modified(|s| {
            if matches!(s, LifecycleState::Open) {
                *s = LifecycleState::Closing { failure: None };
                true
            } else {
                false
            }
        })
    }

    pub(crate) fn set_terminal_err(&self, err: AppendSessionError) {
        self.state.send_if_modified(|s| match s {
            LifecycleState::Open | LifecycleState::Closing { .. } => {
                *s = LifecycleState::Closing { failure: Some(err) };
                true
            }
            LifecycleState::Closed(_) => false,
        });
    }

    pub(crate) fn terminal_err(&self) -> Option<AppendSessionError> {
        match &*self.state.borrow() {
            LifecycleState::Open => None,
            LifecycleState::Closing { failure } => failure.clone(),
            LifecycleState::Closed(res) => res.as_ref().err().cloned(),
        }
    }

    pub(crate) fn session_closed_err(&self, context: &ErrorContext) -> AppendSessionError {
        AppendSessionError::SessionClosed(SessionClosedError::new_with_context(
            self.terminal_err(),
            context.clone(),
        ))
    }

    pub(crate) fn finish(&self, result: Result<(), AppendSessionError>) {
        self.state.send_if_modified(|s| {
            if matches!(s, LifecycleState::Closed(_)) {
                false
            } else {
                *s = LifecycleState::Closed(result);
                true
            }
        });
    }

    pub(crate) async fn wait_closing_or_closed(&self) {
        let mut rx = self.state.subscribe();
        let _ = rx.wait_for(|s| !matches!(s, LifecycleState::Open)).await;
    }

    pub(crate) async fn wait_closed(&self) -> Result<(), AppendSessionError> {
        let mut rx = self.state.subscribe();
        let guard = rx
            .wait_for(|s| matches!(s, LifecycleState::Closed(_)))
            .await
            .expect("watch sender owned by self");
        match &*guard {
            LifecycleState::Closed(res) => res.clone(),
            _ => unreachable!("wait_for guarantees Closed"),
        }
    }
}

/// Shared abort signal pairing a [`CancellationToken`] with an explicit-abort flag and its
/// diagnostic messages.
///
/// Supports parent/child cancellation between [`Producer`](crate::producer::Producer) and its
/// owned [`AppendSessionCore`].
#[derive(Clone)]
pub(crate) struct SessionAbort {
    client_shutdown: CancellationToken,
    token: CancellationToken,
    explicit: Arc<AtomicBool>,
    explicit_msg: &'static str,
    dropped_msg: &'static str,
}

impl SessionAbort {
    pub(crate) fn new(
        client_shutdown: CancellationToken,
        explicit_msg: &'static str,
        dropped_msg: &'static str,
    ) -> Self {
        let token = client_shutdown.child_token();
        Self {
            client_shutdown,
            token,
            explicit: Arc::new(AtomicBool::new(false)),
            explicit_msg,
            dropped_msg,
        }
    }

    pub(crate) fn child(&self) -> Self {
        Self {
            client_shutdown: self.client_shutdown.clone(),
            token: self.token.child_token(),
            explicit: self.explicit.clone(),
            explicit_msg: self.explicit_msg,
            dropped_msg: self.dropped_msg,
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    pub(crate) async fn cancelled(&self) {
        self.token.cancelled().await;
    }

    pub(crate) fn cancel_explicit(&self) {
        self.explicit.store(true, Ordering::Release);
        self.token.cancel();
    }

    pub(crate) fn cancel_dropped(&self) {
        self.token.cancel();
    }

    pub(crate) fn reason(&self) -> &'static str {
        if self.client_shutdown.is_cancelled() {
            "client closed"
        } else if self.explicit.load(Ordering::Acquire) {
            self.explicit_msg
        } else {
            self.dropped_msg
        }
    }

    pub(crate) fn dropped_msg(&self) -> &'static str {
        self.dropped_msg
    }
}

struct CoreGate {
    last_accepted_id: u64,
}

/// Shared append-session core used by both [`AppendSession`] and
/// [`Producer`](crate::producer::Producer).
pub(crate) struct AppendSessionCore {
    basin: BasinName,
    stream: StreamName,
    compression: s2s::CompressionAlgorithm,
    /// Serializes command acceptance, `flush()` cut points, and `close()` initiation so every
    /// `submit()` returning `Ok` is ordered strictly with `Command::Flush` and `Command::Close`
    /// in the unbounded channel (`A4b`, `A4c`, `A7`, `A8a`).
    gate: Arc<StdMutex<CoreGate>>,
    cmd_tx: mpsc::UnboundedSender<Command>,
    lifecycle: Arc<SessionLifecycle>,
    /// Cancelled on client close, parent abort, or session drop/abort.
    abort: SessionAbort,
    unacked_batches: Arc<AtomicUsize>,
    acked_batches: Arc<AtomicU64>,
    last_ack: Arc<StdMutex<Option<AppendAck>>>,
    context: ErrorContext,
}

impl AppendSessionCore {
    pub(crate) fn new(
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        permits: Option<AppendPermits>,
        op: &'static str,
        explicit_abort_msg: &'static str,
        dropped_abort_msg: &'static str,
    ) -> Self {
        let abort = SessionAbort::new(
            client.shutdown_token(),
            explicit_abort_msg,
            dropped_abort_msg,
        );
        Self::new_with_abort(client, stream, headers, permits, op, abort)
    }

    pub(crate) fn new_with_abort(
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        permits: Option<AppendPermits>,
        op: &'static str,
        abort: SessionAbort,
    ) -> Self {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let gate = Arc::new(StdMutex::new(CoreGate {
            last_accepted_id: 0,
        }));
        let lifecycle = Arc::new(SessionLifecycle::new());
        let unacked_batches = Arc::new(AtomicUsize::new(0));
        let acked_batches = Arc::new(AtomicU64::new(0));
        let last_ack = Arc::new(StdMutex::new(None));
        let basin = client.name.clone();
        let compression = client.base().compression().into_api();
        let context = ErrorContext::stream(op, basin.as_ref(), stream.as_ref(), false);

        let span = debug_span!("append_session", op, basin = %basin, stream = %stream);
        let task = AppendSessionTask {
            client,
            stream: stream.clone(),
            headers,
            op,
            gate: gate.clone(),
            lifecycle: lifecycle.clone(),
            permits,
            abort: abort.clone(),
            context: context.clone(),
            state: SessionState {
                cmd_rx,
                inflight_appends: VecDeque::new(),
                pending_flushes: VecDeque::new(),
                closing: false,
                prev_ack: None,
                unacked_batches: unacked_batches.clone(),
                acked_batches: acked_batches.clone(),
                last_ack: last_ack.clone(),
            },
        };
        tokio::spawn(task.run().instrument(span));

        Self {
            basin,
            stream,
            compression,
            gate,
            cmd_tx,
            lifecycle,
            abort,
            unacked_batches,
            acked_batches,
            last_ack,
            context,
        }
    }

    pub(crate) fn lifecycle(&self) -> &Arc<SessionLifecycle> {
        &self.lifecycle
    }

    pub(crate) fn terminal_err(&self) -> Option<AppendSessionError> {
        self.lifecycle.terminal_err()
    }

    fn is_open(&self) -> bool {
        !self.lifecycle.is_closing_or_closed() && !self.abort.is_cancelled()
    }

    fn session_closed_err_on_submit(&self) -> AppendSessionError {
        let failure = self.lifecycle.terminal_err().or_else(|| {
            if self.unacked_batches.load(Ordering::Acquire) > 0 && self.abort.is_cancelled() {
                Some(AppendSessionError::Aborted(AbortedError::new_with_context(
                    self.abort.reason(),
                    self.context.clone(),
                )))
            } else {
                None
            }
        });
        AppendSessionError::SessionClosed(SessionClosedError::new_with_context(
            failure,
            self.context.clone(),
        ))
    }

    pub(crate) fn submit(
        &self,
        input: AppendInput,
        permit: Option<AppendPermit>,
    ) -> Result<BatchSubmitTicket, AppendSessionError> {
        if self.lifecycle.is_closing_or_closed() || self.abort.is_cancelled() {
            return Err(self.session_closed_err_on_submit());
        }

        // Encode and compress on the caller task before taking the gate so the session task stays
        // focused on network I/O and state transitions.
        let record_count = input.records().len() as u64;
        let match_seq_num = input.match_seq_num();
        let api_input = input.into_proto();
        let frame = s2s::SessionMessage::regular(self.compression, &api_input)
            .map_err(|err| {
                AppendSessionError::Protocol(ProtocolError::new_definite(
                    format!("failed to encode append frame: {err}"),
                    self.context.clone(),
                ))
            })?
            .encode();

        let (ack_tx, ack_rx) = oneshot::channel();
        {
            let mut gate = self.gate.lock().unwrap();
            if self.lifecycle.is_closing_or_closed() || self.abort.is_cancelled() {
                return Err(self.session_closed_err_on_submit());
            }
            let acceptance_id = gate.last_accepted_id + 1;
            self.unacked_batches.fetch_add(1, Ordering::Release);
            if self
                .cmd_tx
                .send(Command::Submit {
                    frame,
                    record_count,
                    match_seq_num,
                    ack_tx,
                    permit,
                })
                .is_err()
            {
                self.unacked_batches.fetch_sub(1, Ordering::Release);
                return Err(self.session_closed_err_on_submit());
            }
            gate.last_accepted_id = acceptance_id;
        }
        Ok(BatchSubmitTicket(SubmitTicket::new(
            ack_rx,
            self.lifecycle.clone(),
            self.context.clone(),
            self.abort.dropped_msg(),
        )))
    }

    pub(crate) async fn flush(&self) -> Result<(), AppendSessionError> {
        let flush_state = {
            let gate = self.gate.lock().unwrap();
            let target_id = gate.last_accepted_id;

            if self.acked_batches.load(Ordering::Acquire) >= target_id {
                return Ok(());
            }

            if self.lifecycle.is_closed() {
                Err(target_id)
            } else {
                let (done_tx, done_rx) = oneshot::channel();
                if self
                    .cmd_tx
                    .send(Command::Flush { target_id, done_tx })
                    .is_err()
                {
                    Err(target_id)
                } else {
                    Ok((target_id, done_rx))
                }
            }
        };

        let (target_id, done_rx) = match flush_state {
            Ok(pair) => pair,
            Err(target_id) => return self.flush_result_after_close(target_id).await,
        };

        match done_rx.await {
            Ok(res) => res,
            Err(_) => self.flush_result_after_close(target_id).await,
        }
    }

    async fn flush_result_after_close(&self, target_id: u64) -> Result<(), AppendSessionError> {
        if self.acked_batches.load(Ordering::Acquire) >= target_id {
            return Ok(());
        }
        let close_res = self.lifecycle.wait_closed().await;
        if self.acked_batches.load(Ordering::Acquire) >= target_id {
            return Ok(());
        }
        match close_res {
            Err(err) => Err(err),
            Ok(()) => {
                debug_assert!(
                    false,
                    "append session closed cleanly before accepted flush target was acked"
                );
                Err(AppendSessionError::Aborted(AbortedError::new_with_context(
                    "append session closed before flush completed",
                    self.context.clone(),
                )))
            }
        }
    }

    pub(crate) fn start_close(&self) {
        let _gate = self.gate.lock().unwrap();
        if !self.abort.is_cancelled() && self.lifecycle.mark_closing() {
            let _ = self.cmd_tx.send(Command::Close);
        }
    }

    pub(crate) async fn close(&self) -> Result<(), AppendSessionError> {
        self.start_close();
        self.lifecycle.wait_closed().await
    }

    pub(crate) fn abort_explicit(&self) {
        if !self.lifecycle.is_closed() {
            self.abort.cancel_explicit();
        }
    }

    pub(crate) fn abort_dropped(&self) {
        if !self.lifecycle.is_closed() {
            self.abort.cancel_dropped();
        }
    }
}

impl Drop for AppendSessionCore {
    fn drop(&mut self) {
        self.abort_dropped();
    }
}

/// A session for high-throughput appending with backpressure control. It can be created from
/// [`append_session`](crate::S2Stream::append_session).
///
/// Supports pipelining multiple [`AppendInput`]s while preserving submission order. Opening a
/// session sends no request until the first batch is submitted.
#[must_use = "append sessions do nothing unless batches are submitted"]
pub struct AppendSession {
    core: Arc<AppendSessionCore>,
    permits: AppendPermits,
}

impl fmt::Debug for AppendSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let last_ack = self.core.last_ack.lock().unwrap().clone();
        f.debug_struct("AppendSession")
            .field("basin", &self.core.basin)
            .field("stream", &self.core.stream)
            .field("is_open", &self.is_open())
            .field("unacked_bytes", &self.permits.in_flight_bytes())
            .field(
                "unacked_batches",
                &self.core.unacked_batches.load(Ordering::Relaxed),
            )
            .field(
                "acked_batches",
                &self.core.acked_batches.load(Ordering::Relaxed),
            )
            .field("last_ack", &last_ack)
            .finish_non_exhaustive()
    }
}

impl AppendSession {
    pub(crate) fn new(
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        config: AppendSessionConfig,
    ) -> Self {
        debug_assert!(config.validate().is_ok());
        let permits = AppendPermits::new(config.max_unacked_batches, config.max_unacked_bytes);
        let core = Arc::new(AppendSessionCore::new(
            client,
            stream,
            headers,
            Some(permits.clone()),
            "append_session",
            "append session aborted",
            "append session dropped without calling close",
        ));
        Self { core, permits }
    }

    /// Submit a batch of records for appending.
    ///
    /// Accepts an [`AppendInput`], [`AppendRecordBatch`](crate::types::AppendRecordBatch),
    /// [`AppendRecord`](crate::types::AppendRecord), or
    /// [`CommandRecord`](crate::types::CommandRecord).
    ///
    /// Internally, it waits on [`reserve`](Self::reserve), then submits using the permit.
    /// This provides backpressure when unacknowledged limits are reached.
    /// For explicit control, use [`reserve`](Self::reserve) followed by
    /// [`BatchSubmitPermit::submit`].
    ///
    /// **Note**: After all submits, call [`close`](Self::close) to ensure all batches are
    /// appended. Dropping the session without closing aborts it.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe while waiting for capacity. Dropping the future before it
    /// resolves accepts nothing and releases any partially acquired reservation.
    pub async fn submit(
        &self,
        input: impl Into<AppendInput>,
    ) -> Result<BatchSubmitTicket, AppendSessionError> {
        let input = input.into();
        input
            .validate_for_write()
            .map_err(|e| self.core.context.format_validation(e))?;
        let bytes = input.metered_bytes();
        let permit = self.reserve(bytes).await?;
        permit.submit_validated(input, bytes)
    }

    /// Reserve capacity for a batch of up to `bytes` metered bytes to be submitted.
    ///
    /// Useful in [`select!`](tokio::select) loops where you want to interleave submission with
    /// other async work. See [`submit`](Self::submit) for a simpler API.
    ///
    /// Capacity is granted FIFO. Validated before waiting; `bytes` must be between `8` and `1 MiB`.
    /// If the session closes or begins closing while waiting, returns [`SessionClosedError`].
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe. Dropping the future before completion accepts nothing and
    /// releases any partially acquired reservation.
    pub async fn reserve(&self, bytes: usize) -> Result<BatchSubmitPermit, AppendSessionError> {
        validate_reserve_bytes(bytes, ONE_MIB, &self.core.context)?;

        self.check_open_for_reserve().await?;

        let append_permit = tokio::select! {
            biased;
            _ = self.core.lifecycle.wait_closing_or_closed() => {
                return Err(self.core.lifecycle.session_closed_err(&self.core.context));
            }
            permit = self.permits.acquire(bytes) => match permit {
                Some(permit) => permit,
                None => {
                    self.core.lifecycle.wait_closing_or_closed().await;
                    return Err(self.core.lifecycle.session_closed_err(&self.core.context));
                }
            },
        };

        self.check_open_for_reserve().await?;

        Ok(BatchSubmitPermit {
            append_permit,
            reserved_bytes: bytes,
            core: self.core.clone(),
        })
    }

    async fn check_open_for_reserve(&self) -> Result<(), AppendSessionError> {
        if self.core.lifecycle.is_closing_or_closed() {
            return Err(self.core.lifecycle.session_closed_err(&self.core.context));
        }
        if self.core.abort.is_cancelled() {
            self.core.lifecycle.wait_closing_or_closed().await;
            return Err(self.core.lifecycle.session_closed_err(&self.core.context));
        }
        Ok(())
    }

    /// Return whether the session is open and accepting new batches.
    ///
    /// Returns `false` once [`close`](Self::close) has been called or the session has closed,
    /// failed, or been aborted.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.core.is_open()
    }

    /// Return the number of metered bytes currently reserved or awaiting acknowledgement.
    ///
    /// Includes bytes held by outstanding [`BatchSubmitPermit`]s while the session is unclosed as
    /// well as submitted batches that have not yet settled. Immediately drops to `0` when the
    /// session closes.
    #[must_use]
    pub fn unacked_bytes(&self) -> usize {
        self.permits.in_flight_bytes()
    }

    /// Return the number of submitted batches currently awaiting an outcome.
    ///
    /// Incremented when a batch is accepted and decremented whenever it settles (acknowledged,
    /// failed, or aborted), returning to `0` once all submitted batches have settled.
    #[must_use]
    pub fn unacked_batches(&self) -> usize {
        self.core.unacked_batches.load(Ordering::Acquire)
    }

    /// Return the cumulative number of batches durably acknowledged by this session.
    ///
    /// Retained after the session closes.
    #[must_use]
    pub fn acked_batches(&self) -> u64 {
        self.core.acked_batches.load(Ordering::Acquire)
    }

    /// Return the most recent durably acknowledged [`AppendAck`], if any.
    ///
    /// Retained after the session closes.
    #[must_use]
    pub fn last_ack(&self) -> Option<AppendAck> {
        self.core.last_ack.lock().unwrap().clone()
    }

    /// Wait for all batches accepted before this call to become durable.
    ///
    /// Returns `Ok(())` once every batch accepted before `flush()` began has been acknowledged, or
    /// fails with the session's failure if any covered batch fails. A failure affecting only later
    /// batches, or closing the session, does not fail `flush()` once covered batches succeed.
    ///
    /// Calling `flush()` after the session has closed succeeds if all accepted batches were
    /// acknowledged, and otherwise fails with the session's failure (never [`SessionClosedError`]).
    ///
    /// # Cancel safety
    ///
    /// Dropping a `flush()` future cancels only the wait; accepted batches continue draining in
    /// the background.
    pub async fn flush(&self) -> Result<(), AppendSessionError> {
        self.core.flush().await
    }

    /// Close the session and wait for all accepted batches to reach an outcome.
    ///
    /// Calling `close()` stops accepting new submissions immediately and waits until all
    /// already-accepted batches settle. Repeated or concurrent calls to `close()` return the same
    /// result.
    ///
    /// # Cancel safety
    ///
    /// Dropping a `close()` future cancels only the wait; the session continues closing in the
    /// background. Dropping the [`AppendSession`] itself aborts it.
    pub async fn close(&self) -> Result<(), AppendSessionError> {
        self.core.close().await
    }

    /// Immediately abort the session without waiting for unacknowledged batches.
    ///
    /// Equivalent to dropping the session early while keeping the handle alive (for example, when
    /// the handle is shared behind an `Arc`). Already-sent unacknowledged batches fail with
    /// [`AbortedError`], and unsent batches fail with [`SessionClosedError`]. Calling `abort()`
    /// after the session has already closed is a no-op.
    pub fn abort(&self) {
        self.core.abort_explicit();
    }
}

impl Drop for AppendSession {
    fn drop(&mut self) {
        self.core.abort_dropped();
    }
}

/// A permit to submit a batch after reserving capacity.
#[must_use = "a permit reserves session capacity; call `.submit(...)` to send the batch"]
pub struct BatchSubmitPermit {
    append_permit: AppendPermit,
    reserved_bytes: usize,
    core: Arc<AppendSessionCore>,
}

impl fmt::Debug for BatchSubmitPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchSubmitPermit")
            .field("reserved_bytes", &self.reserved_bytes)
            .finish_non_exhaustive()
    }
}

impl BatchSubmitPermit {
    /// Return the number of metered bytes reserved by this permit.
    #[must_use]
    pub fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }

    /// Submit the batch using this permit.
    ///
    /// Any excess reserved capacity above the batch's actual metered byte size is released
    /// immediately so waiting callers can proceed.
    ///
    /// Fails with [`ValidationError`] (releasing the reservation and leaving the session open) if
    /// the batch's metered size exceeds the reserved bytes. Fails with [`SessionClosedError`] if
    /// the session closed or began closing after the permit was reserved.
    pub fn submit(
        self,
        input: impl Into<AppendInput>,
    ) -> Result<BatchSubmitTicket, AppendSessionError> {
        let input = input.into();
        input
            .validate_for_write()
            .map_err(|e| self.core.context.format_validation(e))?;
        let metered = input.metered_bytes();
        self.submit_validated(input, metered)
    }

    fn submit_validated(
        mut self,
        input: AppendInput,
        metered: usize,
    ) -> Result<BatchSubmitTicket, AppendSessionError> {
        if metered > self.reserved_bytes {
            return Err(AppendSessionError::Validation(
                self.core.context.format_validation(format!(
                    "batch size in metered bytes ({metered}) exceeds reserved capacity ({})",
                    self.reserved_bytes
                )),
            ));
        }

        // Release any unused over-reserved capacity immediately (`A4a`).
        self.append_permit.shrink(metered);
        self.core.submit(input, Some(self.append_permit))
    }
}

pub(crate) fn validate_reserve_bytes(
    bytes: usize,
    max_bytes: usize,
    context: &ErrorContext,
) -> Result<(), AppendSessionError> {
    if bytes < RECORD_BATCH_MIN.bytes {
        return Err(AppendSessionError::Validation(context.format_validation(
            format!(
                "reserved bytes ({bytes}) must be at least {}",
                RECORD_BATCH_MIN.bytes
            ),
        )));
    }
    if bytes > max_bytes {
        return Err(AppendSessionError::Validation(context.format_validation(
            format!("reserved bytes ({bytes}) exceeds maximum ({max_bytes})"),
        )));
    }
    Ok(())
}

struct PermitWaiter {
    id: u64,
    bytes: usize,
    granted: oneshot::Sender<()>,
}

struct PermitsState {
    available_batches: Option<usize>,
    total_bytes: usize,
    available_bytes: usize,
    closed: bool,
    next_waiter_id: u64,
    waiters: VecDeque<PermitWaiter>,
    waiter_notify: Option<Arc<Notify>>,
}

impl PermitsState {
    fn can_satisfy(&self, bytes: usize) -> bool {
        !self.closed
            && self.available_batches.is_none_or(|c| c >= 1)
            && self.available_bytes >= bytes
    }

    fn take(&mut self, bytes: usize) {
        if let Some(c) = self.available_batches.as_mut() {
            *c -= 1;
        }
        self.available_bytes -= bytes;
    }

    fn notify_waiter_change(&self) {
        if let Some(ref notify) = self.waiter_notify {
            notify.notify_one();
        }
    }

    fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.available_bytes = self.total_bytes;
        self.waiters.clear();
    }

    fn release(&mut self, bytes: usize) {
        if self.closed {
            return;
        }
        if let Some(c) = self.available_batches.as_mut() {
            *c += 1;
        }
        self.available_bytes += bytes;
        self.grant_next();
    }

    fn grant_next(&mut self) {
        let head_before = self.waiters.front().map(|w| w.id);
        while let Some(front) = self.waiters.front() {
            if !self.can_satisfy(front.bytes) {
                break;
            }
            let waiter = self.waiters.pop_front().expect("checked front");
            self.take(waiter.bytes);
            if waiter.granted.send(()).is_err() {
                // Waiter was dropped concurrently; immediately refund and continue FIFO granting.
                if let Some(c) = self.available_batches.as_mut() {
                    *c += 1;
                }
                self.available_bytes += waiter.bytes;
            }
        }
        let head_after = self.waiters.front().map(|w| w.id);
        if head_after != head_before && head_after.is_some() {
            self.notify_waiter_change();
        }
    }
}

pub(crate) struct AppendPermit {
    inner: Arc<StdMutex<PermitsState>>,
    bytes: usize,
    has_batch_slot: bool,
}

impl fmt::Debug for AppendPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppendPermit")
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl AppendPermit {
    /// Release excess over-reserved byte capacity immediately once exact size is known.
    pub(crate) fn shrink(&mut self, new_bytes: usize) {
        if new_bytes < self.bytes {
            let excess = self.bytes - new_bytes;
            self.bytes = new_bytes;
            let mut state = self.inner.lock().unwrap();
            if state.closed {
                self.bytes = 0;
                return;
            }
            state.available_bytes += excess;
            state.grant_next();
        }
    }

    /// Merge another byte-only permit from the same pool into `self` without acquiring the mutex.
    pub(crate) fn merge(&mut self, mut other: AppendPermit) {
        debug_assert!(Arc::ptr_eq(&self.inner, &other.inner));
        debug_assert!(!self.has_batch_slot && !other.has_batch_slot);
        self.bytes = self
            .bytes
            .checked_add(other.bytes)
            .expect("merged permit bytes cannot exceed pool capacity");
        other.bytes = 0;
    }
}

impl Drop for AppendPermit {
    fn drop(&mut self) {
        if self.bytes == 0 && !self.has_batch_slot {
            return;
        }
        let mut state = self.inner.lock().unwrap();
        state.release(self.bytes);
    }
}

#[derive(Clone)]
pub(crate) struct AppendPermits {
    inner: Arc<StdMutex<PermitsState>>,
}

impl AppendPermits {
    pub(crate) fn new(count_permits: Option<usize>, bytes_permits: usize) -> Self {
        Self::new_with_notify(count_permits, bytes_permits, None)
    }

    pub(crate) fn new_with_notify(
        count_permits: Option<usize>,
        bytes_permits: usize,
        waiter_notify: Option<Arc<Notify>>,
    ) -> Self {
        Self {
            inner: Arc::new(StdMutex::new(PermitsState {
                available_batches: count_permits,
                total_bytes: bytes_permits,
                available_bytes: bytes_permits,
                closed: false,
                next_waiter_id: 0,
                waiters: VecDeque::new(),
                waiter_notify,
            })),
        }
    }

    /// Close this permit pool, immediately zeroing `in_flight_bytes()` and turning drops of any
    /// still-held [`AppendPermit`]s into no-ops (`A8`, `A9`).
    pub(crate) fn close(&self) {
        self.inner.lock().unwrap().close();
    }

    pub(crate) fn in_flight_bytes(&self) -> usize {
        let state = self.inner.lock().unwrap();
        if state.closed {
            0
        } else {
            state.total_bytes - state.available_bytes
        }
    }

    /// Metered byte size of the FIFO head capacity waiter, if any (`A5`).
    pub(crate) fn head_waiter_bytes(&self) -> Option<usize> {
        let state = self.inner.lock().unwrap();
        if state.closed {
            None
        } else {
            state.waiters.front().map(|w| w.bytes)
        }
    }

    #[cfg(test)]
    fn try_acquire(&self, bytes: usize) -> Option<AppendPermit> {
        let mut state = self.inner.lock().unwrap();
        if !state.closed && state.waiters.is_empty() && state.can_satisfy(bytes) {
            let has_batch_slot = state.available_batches.is_some();
            state.take(bytes);
            Some(AppendPermit {
                inner: self.inner.clone(),
                bytes,
                has_batch_slot,
            })
        } else {
            None
        }
    }

    /// Acquire capacity FIFO. Returns `None` if the permit pool closed while waiting.
    pub(crate) async fn acquire(&self, bytes: usize) -> Option<AppendPermit> {
        struct AcquireGuard<'a> {
            inner: &'a StdMutex<PermitsState>,
            id: u64,
            bytes: usize,
            rx: oneshot::Receiver<()>,
            acquired: bool,
        }

        impl Drop for AcquireGuard<'_> {
            fn drop(&mut self) {
                if self.acquired {
                    return;
                }
                let mut state = self.inner.lock().unwrap();
                if state.closed {
                    return;
                }
                if let Some(pos) = state.waiters.iter().position(|w| w.id == self.id) {
                    let old_head = state.waiters.front().map(|w| w.id);
                    state.waiters.remove(pos);
                    state.grant_next();
                    let new_head = state.waiters.front().map(|w| w.id);
                    if new_head != old_head && new_head.is_some() {
                        state.notify_waiter_change();
                    }
                } else if self.rx.try_recv().is_ok() {
                    // Grant raced with cancellation; refund immediately.
                    state.release(self.bytes);
                }
            }
        }

        let (has_batch_slot, mut guard) = {
            let mut state = self.inner.lock().unwrap();
            if state.closed {
                return None;
            }
            let has_batch_slot = state.available_batches.is_some();
            if state.waiters.is_empty() && state.can_satisfy(bytes) {
                state.take(bytes);
                return Some(AppendPermit {
                    inner: self.inner.clone(),
                    bytes,
                    has_batch_slot,
                });
            }
            let was_empty = state.waiters.is_empty();
            let id = state.next_waiter_id;
            state.next_waiter_id = state.next_waiter_id.wrapping_add(1);
            let (tx, rx) = oneshot::channel();
            state.waiters.push_back(PermitWaiter {
                id,
                bytes,
                granted: tx,
            });
            if was_empty {
                state.notify_waiter_change();
            }
            (
                has_batch_slot,
                AcquireGuard {
                    inner: &self.inner,
                    id,
                    bytes,
                    rx,
                    acquired: false,
                },
            )
        };

        (&mut guard.rx).await.ok()?;
        guard.acquired = true;
        Some(AppendPermit {
            inner: self.inner.clone(),
            bytes,
            has_batch_slot,
        })
    }
}

struct PendingFlush {
    target_id: u64,
    done_tx: oneshot::Sender<Result<(), AppendSessionError>>,
}

fn resolve_satisfied_flushes(pending_flushes: &mut VecDeque<PendingFlush>, acked_through_id: u64) {
    while let Some(front) = pending_flushes.front() {
        if front.target_id <= acked_through_id {
            let flush = pending_flushes.pop_front().expect("checked front");
            let _ = flush.done_tx.send(Ok(()));
        } else {
            break;
        }
    }
}

struct SessionState {
    cmd_rx: mpsc::UnboundedReceiver<Command>,
    inflight_appends: VecDeque<InflightAppend>,
    pending_flushes: VecDeque<PendingFlush>,
    closing: bool,
    prev_ack: Option<AppendAck>,
    unacked_batches: Arc<AtomicUsize>,
    acked_batches: Arc<AtomicU64>,
    last_ack: Arc<StdMutex<Option<AppendAck>>>,
}

impl SessionState {
    fn is_close_complete(&self) -> bool {
        self.closing && self.inflight_appends.is_empty()
    }

    fn push_submit(
        &mut self,
        frame: Bytes,
        record_count: u64,
        match_seq_num: Option<u64>,
        ack_tx: oneshot::Sender<Result<AppendAck, AppendSessionError>>,
        permit: Option<AppendPermit>,
    ) {
        debug_assert!(!self.closing, "gate orders all Submits before Close");
        self.inflight_appends.push_back(InflightAppend {
            frame,
            record_count,
            match_seq_num,
            ack_tx,
            _permit: permit,
            may_have_been_appended: false,
            attempt_last_byte_rx: None,
        });
    }

    fn push_flush(
        &mut self,
        target_id: u64,
        done_tx: oneshot::Sender<Result<(), AppendSessionError>>,
    ) {
        if self.acked_batches.load(Ordering::Acquire) >= target_id {
            let _ = done_tx.send(Ok(()));
        } else {
            self.pending_flushes
                .push_back(PendingFlush { target_id, done_tx });
        }
    }

    fn mark_sent_may_have_been_appended(&mut self, unacked_sent: usize) {
        for append in self.inflight_appends.iter_mut().take(unacked_sent) {
            append.may_have_been_appended = true;
        }
    }

    /// Process any already-queued commands when `inflight_appends` just became empty so a pending
    /// `Command::Close` is observed atomically with the final clean ack (`A8a`).
    fn drain_ready_commands_when_empty(&mut self) {
        while self.inflight_appends.is_empty() && !self.closing {
            match self.cmd_rx.try_recv() {
                Ok(Command::Submit {
                    frame,
                    record_count,
                    match_seq_num,
                    ack_tx,
                    permit,
                }) => {
                    self.push_submit(frame, record_count, match_seq_num, ack_tx, permit);
                }
                Ok(Command::Flush { target_id, done_tx }) => {
                    self.push_flush(target_id, done_tx);
                }
                Ok(Command::Close) => {
                    self.closing = true;
                }
                Err(_) => break,
            }
        }
    }

    fn drain_queued_commands(&mut self) -> Vec<Command> {
        self.cmd_rx.close();
        let mut queued = Vec::new();
        while let Ok(cmd) = self.cmd_rx.try_recv() {
            queued.push(cmd);
        }
        queued
    }
}

struct InflightAppend {
    /// Pre-encoded and compressed S2S frame; cloning on resend is O(1).
    frame: Bytes,
    record_count: u64,
    match_seq_num: Option<u64>,
    ack_tx: oneshot::Sender<Result<AppendAck, AppendSessionError>>,
    _permit: Option<AppendPermit>,
    /// Whether this batch was `Sent` during an attempt that ended with an indefinite error
    /// (including an active attempt ended by an abort) (`Terms`, `A6a`, `E5`).
    may_have_been_appended: bool,
    attempt_last_byte_rx: Option<oneshot::Receiver<Instant>>,
}

struct FinalAckClose {
    ack_tx: oneshot::Sender<Result<AppendAck, AppendSessionError>>,
    ack: AppendAck,
}

enum Command {
    Submit {
        frame: Bytes,
        record_count: u64,
        match_seq_num: Option<u64>,
        ack_tx: oneshot::Sender<Result<AppendAck, AppendSessionError>>,
        permit: Option<AppendPermit>,
    },
    Flush {
        target_id: u64,
        done_tx: oneshot::Sender<Result<(), AppendSessionError>>,
    },
    Close,
}

/// Race-free gate between the session task and `AttemptBodyStream` (`Terms: Sent`, `T6a`, `T10`).
struct AttemptSendGate {
    stopped: bool,
    draining: bool,
    batches_started: usize,
}

impl AttemptSendGate {
    fn new() -> Arc<StdMutex<Self>> {
        Arc::new(StdMutex::new(Self {
            stopped: false,
            draining: false,
            batches_started: 0,
        }))
    }

    fn stop(gate: &StdMutex<Self>) -> usize {
        let mut g = gate.lock().unwrap();
        g.stopped = true;
        g.batches_started
    }

    fn start_draining(gate: &StdMutex<Self>) -> usize {
        let mut g = gate.lock().unwrap();
        g.draining = true;
        g.batches_started
    }

    fn batches_started(gate: &StdMutex<Self>) -> usize {
        gate.lock().unwrap().batches_started
    }
}

struct OutboundBatch {
    remaining: Bytes,
    last_byte_tx: Option<oneshot::Sender<Instant>>,
}

impl OutboundBatch {
    fn next_chunk(&mut self) -> Bytes {
        let take_len = self.remaining.len().min(FRAME_CHUNK_BYTES);
        let chunk = self.remaining.split_to(take_len);
        if self.remaining.is_empty()
            && let Some(tx) = self.last_byte_tx.take()
        {
            let _ = tx.send(Instant::now());
        }
        chunk
    }
}

struct AttemptBodyStream {
    rx: mpsc::Receiver<OutboundBatch>,
    current: Option<OutboundBatch>,
    gate: Arc<StdMutex<AttemptSendGate>>,
    write_progress_tx: watch::Sender<Instant>,
    aborted: bool,
}

impl AttemptBodyStream {
    fn new(
        rx: mpsc::Receiver<OutboundBatch>,
        gate: Arc<StdMutex<AttemptSendGate>>,
        write_progress_tx: watch::Sender<Instant>,
    ) -> Self {
        Self {
            rx,
            current: None,
            gate,
            write_progress_tx,
            aborted: false,
        }
    }
}

impl Stream for AttemptBodyStream {
    type Item = Result<Bytes, std::io::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.as_mut().get_mut();
        if this.aborted {
            return Poll::Ready(None);
        }

        if let Some(active) = this.current.as_mut() {
            if this.gate.lock().unwrap().stopped {
                this.current = None;
                this.aborted = true;
                return Poll::Ready(Some(Err(attempt_ended_io_error())));
            }
            let chunk = active.next_chunk();
            if active.remaining.is_empty() {
                this.current = None;
            } else {
                this.write_progress_tx.send_replace(Instant::now());
            }
            return Poll::Ready(Some(Ok(chunk)));
        }

        {
            let gate = this.gate.lock().unwrap();
            if gate.stopped {
                this.aborted = true;
                return Poll::Ready(Some(Err(attempt_ended_io_error())));
            }
            if gate.draining {
                return Poll::Ready(None);
            }
        }

        match this.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                if this.gate.lock().unwrap().stopped {
                    this.aborted = true;
                    Poll::Ready(Some(Err(attempt_ended_io_error())))
                } else {
                    Poll::Ready(None)
                }
            }
            Poll::Ready(Some(mut batch)) => {
                {
                    let mut gate = this.gate.lock().unwrap();
                    if gate.stopped {
                        this.aborted = true;
                        return Poll::Ready(Some(Err(attempt_ended_io_error())));
                    }
                    if gate.draining {
                        return Poll::Ready(None);
                    }
                    gate.batches_started += 1;
                }
                let chunk = batch.next_chunk();
                if !batch.remaining.is_empty() {
                    this.write_progress_tx.send_replace(Instant::now());
                    this.current = Some(batch);
                }
                Poll::Ready(Some(Ok(chunk)))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimerKind {
    /// Waiting for forward HTTP/2 write progress while uploading the oldest pending batch (`T7c`).
    WriteStall,
    /// Waiting for the oldest pending batch to be acknowledged (`T7c`).
    Ack,
    /// Closing an idle active append request after 90 s (`A3`, `C13c`, `T10`).
    Idle,
}

enum AttemptResult {
    /// Everything accepted was acknowledged and the caller closed the session.
    Closed,
    /// Attempt ended while idle or established without any batch in flight (`A3`, `T9`).
    IdleEnded,
    /// Server advised reconnecting and all sent batches drained cleanly (`T6a`).
    ReconnectAdvised,
    /// Session was aborted (`C12`, `A8c`).
    Aborted {
        reason: &'static str,
        unacked_sent_in_attempt: usize,
    },
    /// Attempt failed with an error.
    Error {
        err: AppendSessionError,
        made_progress: bool,
        unacked_sent_in_attempt: usize,
    },
}

enum IdleWait {
    WorkReady,
    Closed,
    Aborted(&'static str),
}

struct AppendSessionTask {
    client: BasinClient,
    stream: StreamName,
    headers: StreamHeaders,
    op: &'static str,
    gate: Arc<StdMutex<CoreGate>>,
    lifecycle: Arc<SessionLifecycle>,
    permits: Option<AppendPermits>,
    abort: SessionAbort,
    context: ErrorContext,
    state: SessionState,
}

impl AppendSessionTask {
    fn check_abort(&self) -> Option<&'static str> {
        self.abort.is_cancelled().then(|| self.abort.reason())
    }

    async fn run(mut self) {
        let _finish_guard = FinishOnDrop::new(
            self.lifecycle.clone(),
            self.permits.clone(),
            self.context.clone(),
            self.abort.dropped_msg(),
        );
        let refreshes_tokens = self.client.base().refreshes_tokens();
        let retry_config = self.client.base().retry_config();
        let mut retry_backoff = RetryBackoff::from_config(&retry_config);
        let mut advised_reconnects = AdvisedReconnects::default();

        loop {
            if let Some(reason) = self.check_abort() {
                self.abort_session(reason);
                return;
            }

            // Lazy open (A3, T6): do not open a request until we have a batch to send.
            if self.state.inflight_appends.is_empty() {
                if self.state.is_close_complete() {
                    self.finish_clean();
                    return;
                }
                match self.wait_for_work().await {
                    IdleWait::WorkReady => {}
                    IdleWait::Closed => {
                        self.finish_clean();
                        return;
                    }
                    IdleWait::Aborted(reason) => {
                        self.abort_session(reason);
                        return;
                    }
                }
            }

            let attempt_num = retry_backoff.attempt_number();
            debug!(
                attempt = attempt_num,
                inflight = self.state.inflight_appends.len(),
                "opening append session request"
            );
            let result = self.run_attempt(&mut advised_reconnects, attempt_num).await;

            match result {
                AttemptResult::Closed => {
                    self.finish_clean();
                    return;
                }
                AttemptResult::IdleEnded => {
                    // T9 / A3: non-decode ending while idle or established without any batch in
                    // flight is not an error and uses no budget. Reset retry state so earlier
                    // transient failures do not leak across an idle gap.
                    retry_backoff.reset();
                }
                AttemptResult::ReconnectAdvised => {
                    retry_backoff.reset();
                    debug!(
                        inflight = self.state.inflight_appends.len(),
                        advised_reconnects = advised_reconnects.total(),
                        "reconnecting append session on server advice"
                    );
                }
                AttemptResult::Aborted {
                    reason,
                    unacked_sent_in_attempt,
                } => {
                    // Terms: a pending batch sent during an active attempt ended by an abort may
                    // have been appended.
                    self.state
                        .mark_sent_may_have_been_appended(unacked_sent_in_attempt);
                    self.abort_session(reason);
                    return;
                }
                AttemptResult::Error {
                    mut err,
                    made_progress,
                    unacked_sent_in_attempt,
                } => {
                    if made_progress {
                        retry_backoff.reset();
                    }

                    if err.is_server_draining() && self.state.is_close_complete() {
                        self.finish_clean();
                        return;
                    }
                    if err.is_server_draining() && made_progress {
                        debug!(
                            inflight = self.state.inflight_appends.len(),
                            "reconnecting append session while server drains"
                        );
                        continue;
                    }

                    // E3 / Terms: ConnectionLostError is definite if nothing pending was sent in
                    // this attempt.
                    err = err.mark_unsent_connection_lost(unacked_sent_in_attempt == 0);

                    let attempts = retry_backoff.attempt_number();
                    let err = err.with_context(&self.context.clone().with_attempts(attempts));
                    let attempt_may_have_side_effects =
                        unacked_sent_in_attempt > 0 && !err.has_no_side_effects();

                    // Terms: mark every batch Sent in an attempt ending with an indefinite error.
                    if attempt_may_have_side_effects {
                        self.state
                            .mark_sent_may_have_been_appended(unacked_sent_in_attempt);
                    }

                    if should_retry_append_session(
                        &err,
                        retry_config.append_retry_policy,
                        attempt_may_have_side_effects,
                        refreshes_tokens,
                    ) && let Some(backoff) = retry_backoff.next()
                    {
                        debug!(
                            err = %err,
                            attempt = attempts,
                            delay = ?backoff,
                            retries_remaining = retry_backoff.remaining(),
                            "retrying append session"
                        );
                        if let Some(reason) = self.sleep_or_abort(backoff).await {
                            self.abort_session(reason);
                            return;
                        }
                    } else {
                        debug!(
                            err = %err,
                            attempt = attempts,
                            is_retryable = err.is_retryable(),
                            retries_exhausted = retry_backoff.is_exhausted(),
                            "not retrying append session"
                        );
                        self.settle_terminal_error(err);
                        return;
                    }
                }
            }
        }
    }

    async fn wait_for_work(&mut self) -> IdleWait {
        loop {
            tokio::select! {
                biased;
                _ = self.abort.cancelled() => return IdleWait::Aborted(self.abort.reason()),
                cmd = self.state.cmd_rx.recv() => match cmd {
                    Some(Command::Submit {
                        frame,
                        record_count,
                        match_seq_num,
                        ack_tx,
                        permit,
                    }) => {
                        self.state.push_submit(frame, record_count, match_seq_num, ack_tx, permit);
                        return IdleWait::WorkReady;
                    }
                    Some(Command::Flush { target_id, done_tx }) => {
                        self.state.push_flush(target_id, done_tx);
                    }
                    Some(Command::Close) => {
                        self.state.closing = true;
                        return IdleWait::Closed;
                    }
                    None => return IdleWait::Aborted(self.abort.dropped_msg()),
                },
            }
        }
    }

    async fn sleep_or_abort(&self, duration: Duration) -> Option<&'static str> {
        tokio::select! {
            biased;
            _ = self.abort.cancelled() => Some(self.abort.reason()),
            _ = tokio::time::sleep(duration) => None,
        }
    }

    fn finish_clean(&mut self) {
        debug!("append session closed cleanly");
        let queued = {
            let _gate = self.gate.lock().unwrap();
            self.lifecycle.mark_closing();
            self.state.drain_queued_commands()
        };
        if let Some(ref permits) = self.permits {
            permits.close();
        }
        let closed_err = AppendSessionError::SessionClosed(SessionClosedError::new_with_context(
            None,
            self.context.clone(),
        ));
        let mut queued_submits = Vec::new();
        for cmd in queued {
            match cmd {
                Command::Submit { ack_tx, permit, .. } => {
                    drop(permit);
                    self.state.unacked_batches.fetch_sub(1, Ordering::Release);
                    queued_submits.push(ack_tx);
                }
                Command::Flush { target_id, done_tx } => {
                    self.state
                        .pending_flushes
                        .push_back(PendingFlush { target_id, done_tx });
                }
                Command::Close => {}
            }
        }
        debug_assert_eq!(self.state.unacked_batches.load(Ordering::Acquire), 0);
        self.lifecycle.finish(Ok(()));
        for ack_tx in queued_submits {
            let _ = ack_tx.send(Err(closed_err.clone()));
        }
        for flush in self.state.pending_flushes.drain(..) {
            let _ = flush.done_tx.send(Ok(()));
        }
    }

    fn abort_session(&mut self, reason: &'static str) {
        let aborted = AppendSessionError::Aborted(AbortedError::new_with_context(
            reason,
            self.context.clone(),
        ));
        let (queued, has_pending_work) = {
            // Hold gate across checking pending work AND publishing terminal_err / closing so
            // concurrent reserve()/submit() callers never observe
            // `SessionClosedError { failure: None }` on an aborted session with pending work.
            let _gate = self.gate.lock().unwrap();
            let queued = self.state.drain_queued_commands();
            let has_pending_work = !self.state.inflight_appends.is_empty()
                || queued
                    .iter()
                    .any(|cmd| matches!(cmd, Command::Submit { .. }));
            if has_pending_work {
                self.lifecycle.set_terminal_err(aborted.clone());
            } else {
                self.lifecycle.mark_closing();
            }
            (queued, has_pending_work)
        };

        debug!(
            reason,
            has_pending_work,
            inflight = self.state.inflight_appends.len(),
            "aborting append session"
        );

        if let Some(ref permits) = self.permits {
            permits.close();
        }

        if !has_pending_work {
            // A8c: aborting an idle append session loses nothing, so the close is clean.
            debug_assert_eq!(self.state.unacked_batches.load(Ordering::Acquire), 0);
            self.lifecycle.finish(Ok(()));
            for cmd in queued {
                if let Command::Flush { done_tx, .. } = cmd {
                    let _ = done_tx.send(Ok(()));
                }
            }
            for flush in self.state.pending_flushes.drain(..) {
                let _ = flush.done_tx.send(Ok(()));
            }
            return;
        }

        let unsent = AppendSessionError::SessionClosed(SessionClosedError::new_with_context(
            Some(aborted.clone()),
            self.context.clone(),
        ));

        let mut outcomes = Vec::with_capacity(self.state.inflight_appends.len());
        for append in self.state.inflight_appends.drain(..) {
            let InflightAppend {
                ack_tx,
                _permit,
                may_have_been_appended,
                ..
            } = append;
            // A6a with E = AbortedError (indefinite): Row 2 -> AbortedError, Row 4 ->
            // SessionClosed.
            let outcome = if may_have_been_appended {
                aborted.clone()
            } else {
                unsent.clone()
            };
            drop(_permit);
            self.state.unacked_batches.fetch_sub(1, Ordering::Release);
            outcomes.push((ack_tx, outcome));
        }

        let mut queued_submits = Vec::new();
        for cmd in queued {
            match cmd {
                Command::Submit { ack_tx, permit, .. } => {
                    drop(permit);
                    self.state.unacked_batches.fetch_sub(1, Ordering::Release);
                    queued_submits.push(ack_tx);
                }
                Command::Flush { target_id, done_tx } => {
                    self.state
                        .pending_flushes
                        .push_back(PendingFlush { target_id, done_tx });
                }
                Command::Close => {}
            }
        }

        debug_assert_eq!(self.state.unacked_batches.load(Ordering::Acquire), 0);
        self.lifecycle.finish(Err(aborted.clone()));

        for (ack_tx, outcome) in outcomes {
            let _ = ack_tx.send(Err(outcome));
        }
        for ack_tx in queued_submits {
            let _ = ack_tx.send(Err(unsent.clone()));
        }
        let acked = self.state.acked_batches.load(Ordering::Acquire);
        for flush in self.state.pending_flushes.drain(..) {
            let res = if acked >= flush.target_id {
                Ok(())
            } else {
                Err(aborted.clone())
            };
            let _ = flush.done_tx.send(res);
        }
    }

    /// Settle all pending and queued batches according to `A6a`, `A8`, `A9`, and `E5`.
    fn settle_terminal_error(&mut self, final_err: AppendSessionError) {
        let is_definite = final_err.has_no_side_effects();
        let any_may_have_been_appended = self
            .state
            .inflight_appends
            .iter()
            .any(|append| append.may_have_been_appended);

        // A8: session failure is final_err, wrapped in IndefiniteAppendError if definite and any
        // pending batch may have been appended (`A6a`, `E5`).
        let session_failure = if is_definite && any_may_have_been_appended {
            AppendSessionError::IndefiniteAppend(IndefiniteAppendError::new(final_err.clone()))
        } else {
            final_err.clone()
        };

        let queued = {
            let _gate = self.gate.lock().unwrap();
            self.lifecycle.set_terminal_err(session_failure.clone());
            self.state.drain_queued_commands()
        };
        let closed_err = AppendSessionError::SessionClosed(SessionClosedError::new_with_context(
            Some(session_failure.clone()),
            self.context.clone(),
        ));

        // A9: zero unacked_bytes (releasing all held permits) and unacked_batches atomically
        // BEFORE settling tickets, flushes, or close().
        if let Some(ref permits) = self.permits {
            permits.close();
        }

        let mut outcomes = Vec::with_capacity(self.state.inflight_appends.len());
        for (i, append) in self.state.inflight_appends.drain(..).enumerate() {
            let InflightAppend {
                ack_tx,
                _permit,
                may_have_been_appended,
                ..
            } = append;
            // A6a 4-row table (Acked already settled earlier):
            // - May have been appended -> Indefinite(E) if E is definite; else E
            // - Oldest pending batch in AppendSession, when E is definite (not Aborted) -> E
            // - Any other -> SessionClosedError (never wrapped in IndefiniteAppendError, E5)
            let outcome = if may_have_been_appended {
                if is_definite {
                    AppendSessionError::IndefiniteAppend(IndefiniteAppendError::new(
                        final_err.clone(),
                    ))
                } else {
                    final_err.clone()
                }
            } else if i == 0 && is_definite {
                final_err.clone()
            } else {
                closed_err.clone()
            };
            drop(_permit);
            self.state.unacked_batches.fetch_sub(1, Ordering::Release);
            outcomes.push((ack_tx, outcome));
        }

        let mut queued_submits = Vec::new();
        for cmd in queued {
            match cmd {
                Command::Submit { ack_tx, permit, .. } => {
                    drop(permit);
                    self.state.unacked_batches.fetch_sub(1, Ordering::Release);
                    queued_submits.push(ack_tx);
                }
                Command::Flush { target_id, done_tx } => {
                    self.state
                        .pending_flushes
                        .push_back(PendingFlush { target_id, done_tx });
                }
                Command::Close => {}
            }
        }

        debug_assert_eq!(self.state.unacked_batches.load(Ordering::Acquire), 0);
        self.lifecycle.finish(Err(session_failure.clone()));

        for (ack_tx, outcome) in outcomes {
            let _ = ack_tx.send(Err(outcome));
        }
        for ack_tx in queued_submits {
            let _ = ack_tx.send(Err(closed_err.clone()));
        }
        let acked = self.state.acked_batches.load(Ordering::Acquire);
        for flush in self.state.pending_flushes.drain(..) {
            let res = if acked >= flush.target_id {
                Ok(())
            } else {
                Err(session_failure.clone())
            };
            let _ = flush.done_tx.send(res);
        }
    }

    /// Apply an already-validated ack, updating all A9 state before settling flushes/tickets.
    ///
    /// When this ack completes a caller-initiated `close()` (`A8a`), returns `Some(FinalAckClose)`
    /// so the caller ends the active HTTP/2 request (`T10`) before finishing `lifecycle` and
    /// waking `close()`, `flush()`, and the final ticket.
    fn apply_validated_ack(&mut self, ack: AppendAck) -> Option<FinalAckClose> {
        let InflightAppend {
            ack_tx, _permit, ..
        } = self
            .state
            .inflight_appends
            .pop_front()
            .expect("inflight front was checked during validation");

        if self.state.inflight_appends.is_empty() && !self.state.closing {
            self.state.drain_ready_commands_when_empty();
        }
        let close_completed = self.state.is_close_complete();

        // Release capacity and update A9 counters/last_ack BEFORE waking tickets or flushes.
        drop(_permit);
        self.state.unacked_batches.fetch_sub(1, Ordering::Release);
        let new_acked = self.state.acked_batches.fetch_add(1, Ordering::AcqRel) + 1;
        *self.state.last_ack.lock().unwrap() = Some(ack.clone());
        self.state.prev_ack = Some(ack.clone());

        if close_completed {
            return Some(FinalAckClose { ack_tx, ack });
        }

        resolve_satisfied_flushes(&mut self.state.pending_flushes, new_acked);
        let _ = ack_tx.send(Ok(ack));
        None
    }

    fn complete_final_ack_close(&mut self, final_close: FinalAckClose) {
        let queued = {
            let _gate = self.gate.lock().unwrap();
            self.lifecycle.mark_closing();
            self.state.drain_queued_commands()
        };
        if let Some(ref permits) = self.permits {
            permits.close();
        }
        for cmd in queued {
            if let Command::Flush { target_id, done_tx } = cmd {
                self.state
                    .pending_flushes
                    .push_back(PendingFlush { target_id, done_tx });
            }
        }
        debug_assert_eq!(self.state.unacked_batches.load(Ordering::Acquire), 0);
        self.lifecycle.finish(Ok(()));
        for flush in self.state.pending_flushes.drain(..) {
            let _ = flush.done_tx.send(Ok(()));
        }
        let _ = final_close.ack_tx.send(Ok(final_close.ack));
    }

    /// Drain any acks already buffered in `acks` before an abort ends the attempt (`T10`, `A8a`).
    /// Returns `Some(FinalAckClose)` if a buffered final ack completed a clean `close()`.
    fn drain_ready_acks(
        &mut self,
        acks: &mut Streaming<proto::AppendAck, AppendSessionError>,
        send_gate: &StdMutex<AttemptSendGate>,
        acked_in_attempt: &mut usize,
        send_cursor: &mut usize,
    ) -> Option<FinalAckClose> {
        // Use `coop::unconstrained` so Tokio cooperative preemption cannot spuriously return
        // `Pending` and drop an already-buffered ack during abort (`T10`).
        while let Some(Some(Ok(frame))) =
            tokio::task::coop::unconstrained(acks.next()).now_or_never()
        {
            let sent_unacked =
                AttemptSendGate::batches_started(send_gate).saturating_sub(*acked_in_attempt);
            let Ok(ack) = validate_proto_ack(frame.msg, &self.state, sent_unacked, &self.context)
            else {
                break;
            };
            let final_close = self.apply_validated_ack(ack);
            *acked_in_attempt += 1;
            *send_cursor = send_cursor.saturating_sub(1);
            if final_close.is_some() {
                return final_close;
            }
        }
        None
    }

    async fn run_attempt(
        &mut self,
        advised_reconnects: &mut AdvisedReconnects,
        attempt: u32,
    ) -> AttemptResult {
        for append in &mut self.state.inflight_appends {
            append.attempt_last_byte_rx = None;
        }
        let send_gate = AttemptSendGate::new();
        let (input_tx, input_rx) = mpsc::channel::<OutboundBatch>(1);
        let (write_progress_tx, mut write_progress_rx) = watch::channel(Instant::now());
        let body_stream = AttemptBodyStream::new(input_rx, send_gate.clone(), write_progress_tx);

        let connect_fut =
            self.client
                .append_session(self.op, &self.stream, body_stream, &self.headers, attempt);

        let mut acks = tokio::select! {
            biased;
            _ = self.abort.cancelled() => {
                AttemptSendGate::stop(&send_gate);
                return AttemptResult::Aborted {
                    reason: self.abort.reason(),
                    unacked_sent_in_attempt: 0,
                };
            }
            res = connect_fut => match res {
                Ok(s) => s,
                Err(err) => {
                    AttemptSendGate::stop(&send_gate);
                    if let Some(reason) = self.check_abort() {
                        return AttemptResult::Aborted {
                            reason,
                            unacked_sent_in_attempt: 0,
                        };
                    }
                    return AttemptResult::Error {
                        err,
                        made_progress: false,
                        unacked_sent_in_attempt: 0,
                    };
                }
            }
        };

        let ack_timeout = self.client.base().request_timeout();
        let mut input_tx = Some(input_tx);
        let mut send_cursor: usize = 0;
        let mut acked_in_attempt: usize = 0;
        let mut draining_for_reconnect = false;

        let mut became_oldest_at: Option<Instant> =
            (!self.state.inflight_appends.is_empty()).then(Instant::now);
        let mut ack_timer = pin!(tokio::time::sleep(Duration::ZERO));
        let mut timer_kind: Option<TimerKind> = None;
        let mut write_progress_open = true;

        loop {
            if self.state.is_close_complete() {
                AttemptSendGate::stop(&send_gate);
                drop(input_tx);
                drop(acks);
                return AttemptResult::Closed;
            }

            if input_tx.is_none()
                && !draining_for_reconnect
                && self.state.inflight_appends.is_empty()
            {
                AttemptSendGate::stop(&send_gate);
                drop(acks);
                return AttemptResult::IdleEnded;
            }

            if self.state.inflight_appends.is_empty() {
                if !draining_for_reconnect && timer_kind != Some(TimerKind::Idle) {
                    // A3 / C13c: close idle active append request after 90 s so its pooled
                    // connection can become idle and be reaped.
                    arm_timer(
                        ack_timer.as_mut(),
                        &mut timer_kind,
                        TimerKind::Idle,
                        Instant::now(),
                        IDLE_TIMEOUT,
                    );
                }
            } else {
                if timer_kind == Some(TimerKind::Idle) {
                    timer_kind = None;
                }
                // T7c: single `request_timeout` watchdog for the oldest pending batch, starting
                // when established or when a batch becomes oldest (including waiting for initial
                // HTTP/2 send flow-control credit) and resetting on any forward upload progress.
                refresh_oldest_timer(
                    &mut self.state,
                    became_oldest_at,
                    ack_timeout,
                    ack_timer.as_mut(),
                    &mut timer_kind,
                    input_tx.is_some(),
                    &mut write_progress_rx,
                );
            }

            let can_send_more = input_tx.is_some()
                && !draining_for_reconnect
                && send_cursor < self.state.inflight_appends.len();
            let wait_oldest_last_byte = timer_kind == Some(TimerKind::WriteStall)
                && self
                    .state
                    .inflight_appends
                    .front()
                    .is_some_and(|f| f.attempt_last_byte_rx.is_some());

            tokio::select! {
                biased;

                // T10: process already-received acks first, in order.
                ack = acks.next() => {
                    match ack {
                        Some(Ok(frame)) => {
                            let sent_unacked = AttemptSendGate::batches_started(&send_gate)
                                .saturating_sub(acked_in_attempt);
                            match validate_proto_ack(
                                frame.msg,
                                &self.state,
                                sent_unacked,
                                &self.context,
                            ) {
                                Ok(ack) => {
                                    // T6a: Act on reconnect advice at most once per cooldown window
                                    // BEFORE settling the carrying ack's tickets so new batches
                                    // submitted after awaiting the ticket never start on the
                                    // advised request.
                                    if frame.reconnect_advised
                                        && !draining_for_reconnect
                                        && advised_reconnects.should_reconnect()
                                    {
                                        draining_for_reconnect = true;
                                        advised_reconnects.record();
                                        AttemptSendGate::start_draining(&send_gate);
                                        input_tx = None;
                                    }

                                    let final_close = self.apply_validated_ack(ack);
                                    acked_in_attempt += 1;
                                    send_cursor = send_cursor.saturating_sub(1);
                                    timer_kind = None;
                                    became_oldest_at =
                                        (!self.state.inflight_appends.is_empty()).then(Instant::now);

                                    if let Some(final_close) = final_close {
                                        AttemptSendGate::stop(&send_gate);
                                        drop(input_tx);
                                        drop(acks);
                                        self.complete_final_ack_close(final_close);
                                        return AttemptResult::Closed;
                                    }
                                    if draining_for_reconnect
                                        && AttemptSendGate::batches_started(&send_gate)
                                            <= acked_in_attempt
                                    {
                                        AttemptSendGate::stop(&send_gate);
                                        drop(input_tx);
                                        drop(acks);
                                        return AttemptResult::ReconnectAdvised;
                                    }
                                }
                                Err(err) => {
                                    let unacked_sent = finish_attempt_gate(
                                        &send_gate,
                                        acked_in_attempt,
                                        &self.state,
                                    );
                                    drop(input_tx);
                                    drop(acks);
                                    return AttemptResult::Error {
                                        err,
                                        made_progress: acked_in_attempt > 0,
                                        unacked_sent_in_attempt: unacked_sent,
                                    };
                                }
                            }
                        }
                        Some(Err(err)) => {
                            let unacked_sent =
                                finish_attempt_gate(&send_gate, acked_in_attempt, &self.state);
                            drop(input_tx);
                            drop(acks);

                            if let Some(reason) = self.check_abort() {
                                return AttemptResult::Aborted {
                                    reason,
                                    unacked_sent_in_attempt: unacked_sent,
                                };
                            }

                            // T9 Row 1 / A3: any non-decode ending on an idle append session or an
                            // established attempt with no batch in flight (after prior progress)
                            // ends the attempt without error or retry budget. Connection
                            // retirement for `server_draining` / `hot_server` already occurred on
                            // terminal-frame decode (`open_s2s`).
                            let is_idle_or_no_inflight = self.state.inflight_appends.is_empty()
                                || (unacked_sent == 0 && acked_in_attempt > 0);
                            if is_idle_or_no_inflight
                                && !matches!(err, AppendSessionError::Protocol(_))
                            {
                                return if self.state.is_close_complete() {
                                    AttemptResult::Closed
                                } else {
                                    AttemptResult::IdleEnded
                                };
                            }

                            return AttemptResult::Error {
                                err,
                                made_progress: acked_in_attempt > 0,
                                unacked_sent_in_attempt: unacked_sent,
                            };
                        }
                        None => {
                            let unacked_sent =
                                finish_attempt_gate(&send_gate, acked_in_attempt, &self.state);
                            drop(input_tx);
                            drop(acks);

                            if let Some(reason) = self.check_abort() {
                                return AttemptResult::Aborted {
                                    reason,
                                    unacked_sent_in_attempt: unacked_sent,
                                };
                            }

                            if draining_for_reconnect {
                                if unacked_sent == 0 {
                                    return AttemptResult::ReconnectAdvised;
                                }
                                return AttemptResult::Error {
                                    err: AppendSessionError::ConnectionLost(ConnectionLostError::new_with_context(
                                        "response stream closed early during reconnect drain",
                                        false,
                                        self.context.clone(),
                                    )),
                                    made_progress: acked_in_attempt > 0,
                                    unacked_sent_in_attempt: unacked_sent,
                                };
                            }

                            // T9 Row 1 / A3: clean end while idle or established with no batch in
                            // flight (after prior progress) -> no error, no budget used.
                            if self.state.inflight_appends.is_empty()
                                || (unacked_sent == 0 && acked_in_attempt > 0)
                            {
                                return if self.state.is_close_complete() {
                                    AttemptResult::Closed
                                } else {
                                    AttemptResult::IdleEnded
                                };
                            }

                            // T9 Row 4: unexpected clean end with pending batches ->
                            // ConnectionLostError (indefinite when batches were in flight).
                            return AttemptResult::Error {
                                err: AppendSessionError::ConnectionLost(ConnectionLostError::new_with_context(
                                    "response stream closed early while appends in flight",
                                    unacked_sent == 0,
                                    self.context.clone(),
                                )),
                                made_progress: acked_in_attempt > 0,
                                unacked_sent_in_attempt: unacked_sent,
                            };
                        }
                    }
                }

                _ = self.abort.cancelled() => {
                    if let Some(final_close) = self.drain_ready_acks(
                        &mut acks,
                        &send_gate,
                        &mut acked_in_attempt,
                        &mut send_cursor,
                    ) {
                        AttemptSendGate::stop(&send_gate);
                        drop(input_tx);
                        drop(acks);
                        self.complete_final_ack_close(final_close);
                        return AttemptResult::Closed;
                    }
                    let unacked_sent =
                        finish_attempt_gate(&send_gate, acked_in_attempt, &self.state);
                    drop(input_tx);
                    drop(acks);
                    return AttemptResult::Aborted {
                        reason: self.abort.reason(),
                        unacked_sent_in_attempt: unacked_sent,
                    };
                }

                _ = &mut ack_timer, if timer_kind.is_some() => {
                    if timer_kind == Some(TimerKind::Idle) {
                        if self.state.inflight_appends.is_empty() {
                            AttemptSendGate::stop(&send_gate);
                            drop(input_tx);
                            drop(acks);
                            return AttemptResult::IdleEnded;
                        }
                        timer_kind = None;
                        continue;
                    }
                    // T7c: reconcile any already-ready last-byte or upload-progress update that
                    // raced with the old deadline in this biased select before committing timeout.
                    if timer_kind == Some(TimerKind::WriteStall) {
                        let now = Instant::now();
                        if let Some(front) = self.state.inflight_appends.front_mut()
                            && let Some(rx) = front.attempt_last_byte_rx.as_mut()
                        {
                            match rx.try_recv() {
                                Ok(sent_at) => {
                                    front.attempt_last_byte_rx = None;
                                    let start = became_oldest_at.map_or(sent_at, |b| b.max(sent_at));
                                    arm_timer(
                                        ack_timer.as_mut(),
                                        &mut timer_kind,
                                        TimerKind::Ack,
                                        start,
                                        ack_timeout,
                                    );
                                    if start.checked_add(ack_timeout).is_none_or(|dl| dl > now) {
                                        continue;
                                    }
                                }
                                Err(oneshot::error::TryRecvError::Closed) => {
                                    front.attempt_last_byte_rx = None;
                                    timer_kind = Some(TimerKind::Ack);
                                }
                                Err(oneshot::error::TryRecvError::Empty) => {}
                            }
                        }
                        if timer_kind == Some(TimerKind::WriteStall)
                            && write_progress_open
                            && write_progress_rx.has_changed().unwrap_or(false)
                        {
                            let progress_at = *write_progress_rx.borrow_and_update();
                            if progress_at.checked_add(ack_timeout).is_none_or(|dl| dl > now) {
                                arm_timer(
                                    ack_timer.as_mut(),
                                    &mut timer_kind,
                                    TimerKind::WriteStall,
                                    progress_at,
                                    ack_timeout,
                                );
                                continue;
                            }
                        }
                    }
                    acks.retire_connection();
                    let unacked_sent =
                        finish_attempt_gate(&send_gate, acked_in_attempt, &self.state);
                    drop(input_tx);
                    drop(acks);
                    if self.state.inflight_appends.is_empty() {
                        return AttemptResult::IdleEnded;
                    }
                    let detail = match timer_kind.expect("timer_kind is Some") {
                        TimerKind::WriteStall => "append write timed out",
                        TimerKind::Ack | TimerKind::Idle => "append acknowledgement timed out",
                    };
                    return AttemptResult::Error {
                        err: AppendSessionError::Timeout(TimeoutError::new_with_context(
                            detail,
                            self.context.clone(),
                        )),
                        made_progress: acked_in_attempt > 0,
                        unacked_sent_in_attempt: unacked_sent,
                    };
                }

                sent_at = async {
                    self.state
                        .inflight_appends
                        .front_mut()
                        .expect("front exists")
                        .attempt_last_byte_rx
                        .as_mut()
                        .expect("rx exists")
                        .await
                }, if wait_oldest_last_byte => {
                    if let Some(front) = self.state.inflight_appends.front_mut() {
                        front.attempt_last_byte_rx = None;
                        match sent_at {
                            Ok(sent_at) => {
                                let start = became_oldest_at.map_or(sent_at, |b| b.max(sent_at));
                                arm_timer(
                                    ack_timer.as_mut(),
                                    &mut timer_kind,
                                    TimerKind::Ack,
                                    start,
                                    ack_timeout,
                                );
                            }
                            Err(_) => {
                                // Body dropped while waiting for response error/EOF; keep the
                                // single T7c watchdog running as Ack without extending past
                                // request_timeout.
                                timer_kind = Some(TimerKind::Ack);
                            }
                        }
                    }
                }

                changed = write_progress_rx.changed(), if write_progress_open && timer_kind == Some(TimerKind::WriteStall) => {
                    match changed {
                        Ok(()) => {
                            let progress_at = *write_progress_rx.borrow_and_update();
                            arm_timer(
                                ack_timer.as_mut(),
                                &mut timer_kind,
                                TimerKind::WriteStall,
                                progress_at,
                                ack_timeout,
                            );
                        }
                        Err(_) => {
                            write_progress_open = false;
                        }
                    }
                }

                permit = async {
                    input_tx
                        .as_ref()
                        .expect("input_tx exists")
                        .clone()
                        .reserve_owned()
                        .await
                }, if can_send_more => {
                    match permit {
                        Ok(permit) => {
                            let append = &mut self.state.inflight_appends[send_cursor];
                            let (last_byte_tx, last_byte_rx) = oneshot::channel();
                            append.attempt_last_byte_rx = Some(last_byte_rx);
                            permit.send(OutboundBatch {
                                remaining: append.frame.clone(),
                                last_byte_tx: Some(last_byte_tx),
                            });
                            send_cursor += 1;
                        }
                        Err(_) => {
                            // Hyper dropped the request body stream (e.g. server replied with a
                            // terminal error or reset the stream). Stop sending and stay in the
                            // loop so `acks.next()` drains all buffered acks and surfaces the real
                            // terminal server error or EOF (`T10`, `A6a`), bounded by the T7c
                            // watchdog.
                            input_tx = None;
                            if timer_kind == Some(TimerKind::WriteStall) {
                                timer_kind = Some(TimerKind::Ack);
                            }
                        }
                    }
                }

                cmd = self.state.cmd_rx.recv() => {
                    match cmd {
                        Some(Command::Submit {
                            frame,
                            record_count,
                            match_seq_num,
                            ack_tx,
                            permit,
                        }) => {
                            let was_empty = self.state.inflight_appends.is_empty();
                            self.state.push_submit(frame, record_count, match_seq_num, ack_tx, permit);
                            if was_empty {
                                became_oldest_at = Some(Instant::now());
                            }
                        }
                        Some(Command::Flush { target_id, done_tx }) => {
                            self.state.push_flush(target_id, done_tx);
                        }
                        Some(Command::Close) => {
                            self.state.closing = true;
                        }
                        None => {
                            if let Some(final_close) = self.drain_ready_acks(
                                &mut acks,
                                &send_gate,
                                &mut acked_in_attempt,
                                &mut send_cursor,
                            ) {
                                AttemptSendGate::stop(&send_gate);
                                drop(input_tx);
                                drop(acks);
                                self.complete_final_ack_close(final_close);
                                return AttemptResult::Closed;
                            }
                            let unacked_sent =
                                finish_attempt_gate(&send_gate, acked_in_attempt, &self.state);
                            drop(input_tx);
                            drop(acks);
                            return AttemptResult::Aborted {
                                reason: self.abort.dropped_msg(),
                                unacked_sent_in_attempt: unacked_sent,
                            };
                        }
                    }
                }
            }
        }
    }
}

fn arm_timer(
    ack_timer: Pin<&mut Sleep>,
    timer_kind: &mut Option<TimerKind>,
    kind: TimerKind,
    start: Instant,
    ack_timeout: Duration,
) {
    if let Some(deadline) = start.checked_add(ack_timeout) {
        ack_timer.reset(deadline);
        *timer_kind = Some(kind);
    } else {
        *timer_kind = None;
    }
}

fn refresh_oldest_timer(
    state: &mut SessionState,
    became_oldest_at: Option<Instant>,
    ack_timeout: Duration,
    ack_timer: Pin<&mut Sleep>,
    timer_kind: &mut Option<TimerKind>,
    input_tx_open: bool,
    write_progress_rx: &mut watch::Receiver<Instant>,
) {
    if matches!(timer_kind, Some(TimerKind::Ack)) {
        return;
    }
    let Some(front) = state.inflight_appends.front_mut() else {
        return;
    };
    let has_last_byte_rx = front.attempt_last_byte_rx.is_some();
    if let Some(rx) = front.attempt_last_byte_rx.as_mut() {
        match rx.try_recv() {
            Ok(sent_at) => {
                front.attempt_last_byte_rx = None;
                let start = became_oldest_at.map_or(sent_at, |b| b.max(sent_at));
                arm_timer(ack_timer, timer_kind, TimerKind::Ack, start, ack_timeout);
                return;
            }
            Err(oneshot::error::TryRecvError::Empty) => {}
            Err(oneshot::error::TryRecvError::Closed) => {
                front.attempt_last_byte_rx = None;
                if timer_kind.is_none() {
                    let start = became_oldest_at.unwrap_or_else(Instant::now);
                    arm_timer(ack_timer, timer_kind, TimerKind::Ack, start, ack_timeout);
                } else {
                    *timer_kind = Some(TimerKind::Ack);
                }
                return;
            }
        }
    }
    if timer_kind.is_none() {
        let start = became_oldest_at.unwrap_or_else(Instant::now);
        if input_tx_open || has_last_byte_rx {
            let _ = write_progress_rx.borrow_and_update();
            arm_timer(
                ack_timer,
                timer_kind,
                TimerKind::WriteStall,
                start,
                ack_timeout,
            );
        } else {
            arm_timer(ack_timer, timer_kind, TimerKind::Ack, start, ack_timeout);
        }
    }
}

fn finish_attempt_gate(
    send_gate: &StdMutex<AttemptSendGate>,
    acked_in_attempt: usize,
    state: &SessionState,
) -> usize {
    let batches_started = AttemptSendGate::stop(send_gate);
    batches_started
        .saturating_sub(acked_in_attempt)
        .min(state.inflight_appends.len())
}

fn validate_proto_ack(
    proto_ack: proto::AppendAck,
    state: &SessionState,
    sent_unacked: usize,
    context: &ErrorContext,
) -> Result<AppendAck, AppendSessionError> {
    if sent_unacked == 0 {
        return Err(AppendSessionError::Protocol(
            ProtocolError::new_with_context(
                "received ack for a batch that was not sent on this attempt",
                context.clone(),
            ),
        ));
    }

    let Some(corresponding_append) = state.inflight_appends.front() else {
        return Err(AppendSessionError::Protocol(
            ProtocolError::new_with_context(
                "received ack without a corresponding append in flight",
                context.clone(),
            ),
        ));
    };

    let ack = AppendAck::try_from_proto(
        proto_ack,
        corresponding_append.record_count,
        corresponding_append.match_seq_num,
    )
    .map_err(|e| e.with_context(context))?;

    if let Some(ref prev) = state.prev_ack {
        ack.validate_monotonic(prev)
            .map_err(|e| e.with_context(context))?;
    }

    Ok(ack)
}

fn should_retry_append_session(
    err: &AppendSessionError,
    policy: AppendRetryPolicy,
    attempt_may_have_side_effects: bool,
    refreshes_tokens: bool,
) -> bool {
    let policy_compliant = match policy {
        AppendRetryPolicy::All => true,
        AppendRetryPolicy::NoSideEffects => !attempt_may_have_side_effects,
    };
    policy_compliant && err.is_retryable_or_auth_refresh(refreshes_tokens)
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use bytes::Bytes;
    use futures_util::poll;
    use http::StatusCode;
    use s2_api::v1::stream::proto;

    use super::{AppendSessionError, should_retry_append_session};
    use crate::{
        error::{ErrorContext, ServerError},
        types::{AppendRetryPolicy, StreamPosition},
    };

    fn server_error(status: StatusCode, code: &str) -> AppendSessionError {
        AppendSessionError::Server(ServerError::new(status, "test").with_code(code))
    }

    #[test]
    fn safe_to_retry_session_policies() {
        let retryable = server_error(StatusCode::INTERNAL_SERVER_ERROR, "internal");
        let non_retryable = server_error(StatusCode::BAD_REQUEST, "bad_request");
        let authn = server_error(StatusCode::UNAUTHORIZED, "authn");
        let other_401 = server_error(StatusCode::UNAUTHORIZED, "other");

        assert!(should_retry_append_session(
            &retryable,
            AppendRetryPolicy::All,
            true,
            false
        ));
        assert!(!should_retry_append_session(
            &non_retryable,
            AppendRetryPolicy::All,
            true,
            false
        ));
        assert!(should_retry_append_session(
            &authn,
            AppendRetryPolicy::All,
            true,
            true
        ));
        assert!(!should_retry_append_session(
            &authn,
            AppendRetryPolicy::All,
            true,
            false
        ));
        assert!(!should_retry_append_session(
            &other_401,
            AppendRetryPolicy::All,
            true,
            true
        ));

        assert!(should_retry_append_session(
            &retryable,
            AppendRetryPolicy::NoSideEffects,
            false,
            false
        ));
        assert!(!should_retry_append_session(
            &retryable,
            AppendRetryPolicy::NoSideEffects,
            true,
            false
        ));
    }

    #[tokio::test]
    async fn append_permits_strict_joint_fifo_and_shrink_and_cancel() {
        use super::AppendPermits;

        let permits = AppendPermits::new(Some(2), 100);

        // Acquire 80 bytes (1 batch left, 20 bytes left).
        let mut p1 = permits.acquire(80).await.unwrap();
        // A waiter needing 60 bytes blocks at the head of the FIFO queue.
        let mut large_fut = Box::pin(permits.acquire(60));
        assert!(poll!(large_fut.as_mut()).is_pending());

        // A small waiter needing 10 bytes MUST NOT jump ahead of the queued 60-byte waiter!
        assert_eq!(permits.head_waiter_bytes(), Some(60));
        assert!(permits.try_acquire(10).is_none());

        // Shrinking p1 from 80 -> 20 releases 60 bytes (80 available) and immediately wakes
        // large_fut.
        p1.shrink(20);
        let p_large = large_fut.await.unwrap();
        assert_eq!(permits.head_waiter_bytes(), None);

        // Now 2 batches held (0 batch slots left) and 20 bytes left.
        // Queue a third waiter, cancel it, then drop p1 & p_large and ensure no leak.
        let mut cancel_fut = Box::pin(permits.acquire(10));
        assert!(poll!(cancel_fut.as_mut()).is_pending());
        assert_eq!(permits.head_waiter_bytes(), Some(10));
        drop(cancel_fut);
        assert_eq!(permits.head_waiter_bytes(), None);

        drop(p1);
        drop(p_large);
        let full = permits
            .try_acquire(100)
            .expect("all 100 bytes and batch slots should be restored");
        drop(full);
    }

    // spec: r1 A8, A9
    #[tokio::test]
    async fn append_permits_close_zeroes_bytes_wakes_waiters_and_makes_drops_noops() {
        use super::AppendPermits;

        let permits = AppendPermits::new(None, 100);
        let mut held = permits.acquire(80).await.unwrap();
        assert_eq!(permits.in_flight_bytes(), 80);

        let mut waiter = Box::pin(permits.acquire(50));
        assert!(poll!(waiter.as_mut()).is_pending());
        assert_eq!(permits.head_waiter_bytes(), Some(50));

        permits.close();
        assert_eq!(permits.in_flight_bytes(), 0);
        assert_eq!(permits.head_waiter_bytes(), None);
        assert!(waiter.await.is_none());
        assert!(permits.acquire(10).await.is_none());

        // Shrinking or dropping a held permit after close must remain a no-op (`A9`).
        held.shrink(20);
        assert_eq!(permits.in_flight_bytes(), 0);
        drop(held);
        assert_eq!(permits.in_flight_bytes(), 0);
    }

    // spec: r1 A5
    #[tokio::test]
    async fn append_permits_notifies_when_head_waiter_changes_on_cancel_or_grant() {
        use tokio::sync::Notify;

        use super::AppendPermits;

        let notify = Arc::new(Notify::new());
        let permits = AppendPermits::new_with_notify(None, 100, Some(notify.clone()));
        let p1 = permits.acquire(80).await.unwrap();

        let mut n = Box::pin(notify.notified());
        assert!(poll!(n.as_mut()).is_pending());

        let mut w1 = Box::pin(permits.acquire(40));
        assert!(poll!(w1.as_mut()).is_pending());
        assert_eq!(permits.head_waiter_bytes(), Some(40));
        // Enqueueing the first waiter notified.
        assert!(poll!(n.as_mut()).is_ready());

        let mut n2 = Box::pin(notify.notified());
        assert!(poll!(n2.as_mut()).is_pending());
        let mut w2 = Box::pin(permits.acquire(60));
        assert!(poll!(w2.as_mut()).is_pending());
        // Adding a non-head waiter does not change the head.
        assert!(poll!(n2.as_mut()).is_pending());

        // Canceling w1 promotes w2 to head and notifies.
        drop(w1);
        assert_eq!(permits.head_waiter_bytes(), Some(60));
        assert!(poll!(n2.as_mut()).is_ready());

        drop(p1);
        let p2 = w2.await.unwrap();
        assert_eq!(permits.head_waiter_bytes(), None);
        drop(p2);
    }

    #[test]
    fn append_permit_merge_combines_bytes_without_leaking() {
        use super::AppendPermits;

        let permits = AppendPermits::new(None, 100);
        let mut p1 = permits.try_acquire(30).unwrap();
        let p2 = permits.try_acquire(40).unwrap();
        assert_eq!(permits.in_flight_bytes(), 70);

        p1.merge(p2);
        assert_eq!(permits.in_flight_bytes(), 70);

        drop(p1);
        assert_eq!(permits.in_flight_bytes(), 0);
        assert!(permits.try_acquire(100).is_some());
    }

    // spec: r1 A1
    #[test]
    fn validate_proto_ack_rejects_unsolicited_overlapping_and_mismatched_acks() {
        use std::{
            collections::VecDeque,
            sync::{Mutex as StdMutex, atomic::AtomicU64},
        };

        use super::{InflightAppend, SessionState, validate_proto_ack};
        use crate::types::AppendAck;

        let (_cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let (ack_tx, mut ack_rx) = tokio::sync::oneshot::channel();
        let unacked_batches = Arc::new(AtomicUsize::new(1));
        let prev_ack = AppendAck {
            start: StreamPosition {
                seq_num: 4,
                timestamp: 10,
            },
            end: StreamPosition {
                seq_num: 5,
                timestamp: 10,
            },
            tail: StreamPosition {
                seq_num: 6,
                timestamp: 12,
            },
        };
        let state = SessionState {
            cmd_rx,
            inflight_appends: VecDeque::from([InflightAppend {
                frame: Bytes::new(),
                record_count: 1,
                match_seq_num: Some(5),
                ack_tx,
                _permit: None,
                may_have_been_appended: false,
                attempt_last_byte_rx: None,
            }]),
            pending_flushes: VecDeque::new(),
            closing: false,
            prev_ack: Some(prev_ack),
            unacked_batches: unacked_batches.clone(),
            acked_batches: Arc::new(AtomicU64::new(1)),
            last_ack: Arc::new(StdMutex::new(None)),
        };
        let ctx = ErrorContext::default();
        let pos = |seq_num, timestamp| Some(proto::StreamPosition { seq_num, timestamp });

        // Unsent (sent_unacked == 0) rejects unsolicited ack without mutating state.
        let valid_ack = proto::AppendAck {
            start: pos(5, 10),
            end: pos(6, 10),
            tail: pos(6, 12),
        };
        assert!(matches!(
            validate_proto_ack(valid_ack, &state, 0, &ctx),
            Err(AppendSessionError::Protocol(_))
        ));
        assert_eq!(state.inflight_appends.len(), 1);
        assert_eq!(unacked_batches.load(Ordering::Relaxed), 1);

        // Overlapping ack (`start.seq_num < prev_ack.end.seq_num`) rejects without mutating.
        let overlapping = proto::AppendAck {
            start: pos(4, 10),
            end: pos(5, 10),
            tail: pos(6, 12),
        };
        assert!(matches!(
            validate_proto_ack(overlapping, &state, 1, &ctx),
            Err(AppendSessionError::Protocol(_))
        ));

        // Regressing tail timestamp rejects without mutating.
        let regressing_tail_ts = proto::AppendAck {
            start: pos(5, 10),
            end: pos(6, 10),
            tail: pos(6, 11),
        };
        assert!(matches!(
            validate_proto_ack(regressing_tail_ts, &state, 1, &ctx),
            Err(AppendSessionError::Protocol(_))
        ));

        // Wrong start vs match_seq_num rejects without mutating.
        let wrong_match = proto::AppendAck {
            start: pos(6, 10),
            end: pos(7, 10),
            tail: pos(7, 12),
        };
        assert!(matches!(
            validate_proto_ack(wrong_match, &state, 1, &ctx),
            Err(AppendSessionError::Protocol(_))
        ));

        assert_eq!(state.inflight_appends.len(), 1);
        assert!(ack_rx.try_recv().is_err());
    }

    // spec: r1 T6a
    #[tokio::test]
    async fn attempt_body_stream_draining_finishes_active_batch_and_skips_queued_batch() {
        use futures_util::StreamExt;

        use super::{AttemptBodyStream, AttemptSendGate, FRAME_CHUNK_BYTES, OutboundBatch};

        let gate = AttemptSendGate::new();
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        let (progress_tx, _progress_rx) = tokio::sync::watch::channel(tokio::time::Instant::now());
        let mut stream = AttemptBodyStream::new(rx, gate.clone(), progress_tx);

        // Enqueue a 2-chunk batch and a 2nd queued batch.
        let (last1_tx, mut last1_rx) = tokio::sync::oneshot::channel();
        let (last2_tx, mut last2_rx) = tokio::sync::oneshot::channel();
        tx.send(OutboundBatch {
            remaining: Bytes::from(vec![0xAA; FRAME_CHUNK_BYTES + 16]),
            last_byte_tx: Some(last1_tx),
        })
        .await
        .unwrap();
        tx.send(OutboundBatch {
            remaining: Bytes::from_static(b"queued-second-batch"),
            last_byte_tx: Some(last2_tx),
        })
        .await
        .unwrap();

        // First chunk starts batch 1.
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.len(), FRAME_CHUNK_BYTES);
        assert_eq!(AttemptSendGate::batches_started(&gate), 1);

        // Reconnect advice begins draining before batch 1 finishes and while batch 2 sits queued.
        assert_eq!(AttemptSendGate::start_draining(&gate), 1);
        drop(tx);

        // Batch 1 finishes cleanly...
        let rest = stream.next().await.unwrap().unwrap();
        assert_eq!(rest.len(), 16);
        assert!(last1_rx.try_recv().is_ok());

        // ...then the stream half-closes cleanly WITHOUT pulling batch 2!
        assert!(stream.next().await.is_none());
        assert_eq!(AttemptSendGate::batches_started(&gate), 1);
        assert!(last2_rx.try_recv().is_err());
    }
}
