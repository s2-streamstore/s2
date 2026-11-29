use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::{Pin, pin},
    sync::{
        Arc, Mutex as StdMutex, OnceLock, Weak,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use futures_core::FusedFuture;
use futures_util::StreamExt;
use s2_api::v1::stream::{proto, s2s};
use tokio::{
    sync::{Notify, mpsc, oneshot, watch},
    time::Instant,
};
use tracing::{Instrument, debug, debug_span};

use crate::{
    api::{BasinClient, ClientCloseHook, ClientCloseRegistration, Streaming},
    batching::{MatchSeqState, RECORD_BATCH_MIN},
    cancel::CancellationToken,
    client::{H2_SEND_CHUNK_BYTES, H2SendStream, IDLE_TIMEOUT},
    error::{
        AbortedError, AppendSessionError, ConnectionLostError, ErrorContext, ProtocolError,
        SessionClosedError, TimeoutError, TransportError, ValidationError,
    },
    reconnect::AdvisedReconnects,
    retry::RetryBackoff,
    session::StreamHeaders,
    types::{
        AppendAck, AppendInput, AppendRetryPolicy, BasinName, ONE_MIB, StreamConfig, StreamName,
    },
};

/// Ensures a session's [`SessionLifecycle`] reaches `Closed` with an [`AbortedError`] if its
/// background task panics or is externally cancelled before finishing normally.
pub(crate) struct FinishOnDrop {
    lifecycle: Arc<SessionLifecycle>,
    permits: Option<AppendPermits>,
    context: ErrorContext,
    msg: &'static str,
}

impl FinishOnDrop {
    pub(crate) fn from_frontend<S>(frontend: &SessionFrontend<S>) -> Self {
        Self {
            lifecycle: frontend.lifecycle.clone(),
            permits: frontend.permits.clone(),
            context: frontend.context.clone(),
            msg: frontend.abort.dropped_msg(),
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

struct TicketSlot<T> {
    outcome: OnceLock<Result<T, AppendSessionError>>,
}

/// Two-phase ticket sender separating lock-free outcome publication from `oneshot` wakeup so
/// caller `Waker`s never execute while [`FrontendAccounting`] is locked.
pub(crate) struct TicketSender<T> {
    slot: Arc<TicketSlot<T>>,
    wake: oneshot::Sender<()>,
}

impl<T> TicketSender<T> {
    /// Publish the outcome into the lock-free slot without invoking any caller wakers.
    /// Returns the wake handle to fire after releasing any mutex.
    pub(crate) fn publish(self, res: Result<T, AppendSessionError>) -> oneshot::Sender<()> {
        let _ = self.slot.outcome.set(res);
        self.wake
    }

    /// Publish and immediately wake waiters (when no mutex is held).
    pub(crate) fn send(self, res: Result<T, AppendSessionError>) {
        let _ = self.publish(res).send(());
    }
}

pub(crate) struct TicketReceiver<T> {
    slot: Arc<TicketSlot<T>>,
    wake_rx: oneshot::Receiver<()>,
}

pub(crate) fn ticket_channel<T>() -> (TicketSender<T>, TicketReceiver<T>) {
    let slot = Arc::new(TicketSlot {
        outcome: OnceLock::new(),
    });
    let (wake, wake_rx) = oneshot::channel();
    (
        TicketSender {
            slot: slot.clone(),
            wake,
        },
        TicketReceiver { slot, wake_rx },
    )
}

enum TicketState<T> {
    Pending(TicketReceiver<T>),
    Done(Result<T, AppendSessionError>),
}

pub(crate) struct SubmitTicket<T> {
    state: TicketState<T>,
    lifecycle: Arc<SessionLifecycle>,
    context: ErrorContext,
    dropped_msg: &'static str,
}

impl<T: Clone> SubmitTicket<T> {
    pub(crate) fn from_frontend<S>(rx: TicketReceiver<T>, frontend: &SessionFrontend<S>) -> Self {
        Self {
            state: TicketState::Pending(rx),
            lifecycle: frontend.lifecycle.clone(),
            context: frontend.context.clone(),
            dropped_msg: frontend.abort.dropped_msg(),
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
        let res = match &mut self.state {
            TicketState::Pending(rx) => {
                if let Some(res) = rx.slot.outcome.get() {
                    res.clone()
                } else {
                    match rx.wake_rx.try_recv() {
                        Ok(()) => rx
                            .slot
                            .outcome
                            .get()
                            .expect("outcome published before wake")
                            .clone(),
                        Err(oneshot::error::TryRecvError::Closed) => rx
                            .slot
                            .outcome
                            .get()
                            .cloned()
                            .unwrap_or_else(|| Err(self.closed_err())),
                        Err(oneshot::error::TryRecvError::Empty) => return None,
                    }
                }
            }
            TicketState::Done(_) => return None,
        };
        self.state = TicketState::Done(res.clone());
        Some(res)
    }
}

impl<T: Clone + Unpin> Future for SubmitTicket<T> {
    type Output = Result<T, AppendSessionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match &mut this.state {
            TicketState::Done(outcome) => Poll::Ready(outcome.clone()),
            TicketState::Pending(rx) => {
                if let Some(res) = rx.slot.outcome.get() {
                    let res = res.clone();
                    this.state = TicketState::Done(res.clone());
                    return Poll::Ready(res);
                }
                match Pin::new(&mut rx.wake_rx).poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(recv) => {
                        let res = match recv {
                            Ok(()) => rx
                                .slot
                                .outcome
                                .get()
                                .expect("outcome published before wake")
                                .clone(),
                            Err(_) => rx
                                .slot
                                .outcome
                                .get()
                                .cloned()
                                .unwrap_or_else(|| Err(this.closed_err())),
                        };
                        this.state = TicketState::Done(res.clone());
                        Poll::Ready(res)
                    }
                }
            }
        }
    }
}

impl<T: Clone + Unpin> FusedFuture for SubmitTicket<T> {
    fn is_terminated(&self) -> bool {
        matches!(self.state, TicketState::Done(_))
    }
}

macro_rules! define_submit_ticket {
    (
        $(#[$meta:meta])*
        pub struct $name:ident($ack:ty, $try_ack_doc:literal);
    ) => {
        $(#[$meta])*
        pub struct $name(pub(crate) $crate::session::SubmitTicket<$ack>);

        impl $name {
            #[doc = $try_ack_doc]
            ///
            /// Returns `None` if the outcome is still pending or was already consumed.
            #[must_use]
            pub fn try_ack(&mut self) -> Option<Result<$ack, $crate::error::AppendSessionError>> {
                self.0.try_ack()
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl std::future::Future for $name {
            type Output = Result<$ack, $crate::error::AppendSessionError>;

            fn poll(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Self::Output> {
                std::pin::Pin::new(&mut self.0).poll(cx)
            }
        }

        impl futures_core::FusedFuture for $name {
            fn is_terminated(&self) -> bool {
                self.0.is_terminated()
            }
        }
    };
}
pub(crate) use define_submit_ticket;

define_submit_ticket! {
    /// A [`Future`] that resolves to an acknowledgement once the batch of records is appended.
    ///
    /// Once resolved, re-polling returns the same outcome without panicking, and
    /// [`try_ack`](Self::try_ack) returns `None`.
    pub struct BatchSubmitTicket(
        AppendAck,
        "Poll the ticket without blocking, returning `Some` once the batch outcome is ready."
    );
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
    attempts_made: AtomicU32,
}

impl SessionLifecycle {
    pub(crate) fn new() -> Self {
        let (state, _) = watch::channel(LifecycleState::Open);
        Self {
            state,
            attempts_made: AtomicU32::new(1),
        }
    }

    pub(crate) fn is_closing_or_closed(&self) -> bool {
        !matches!(*self.state.borrow(), LifecycleState::Open)
    }

    pub(crate) fn is_closed(&self) -> bool {
        matches!(*self.state.borrow(), LifecycleState::Closed(_))
    }

    pub(crate) fn has_terminal_err(&self) -> bool {
        match &*self.state.borrow() {
            LifecycleState::Open => false,
            LifecycleState::Closing { failure } => failure.is_some(),
            LifecycleState::Closed(res) => res.is_err(),
        }
    }

    pub(crate) fn attempts_made(&self) -> u32 {
        self.attempts_made.load(Ordering::Acquire)
    }

    pub(crate) fn set_attempts_made(&self, attempts: u32) {
        debug_assert!(attempts >= 1);
        self.attempts_made.store(attempts, Ordering::Release);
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

/// Shared abort signal recording the first abort reason (`explicit`, `dropped`, or
/// `"client closed"` from parent client shutdown) (`C12`, `A8c`).
#[derive(Clone)]
pub(crate) struct SessionAbort {
    client_shutdown: CancellationToken,
    token: CancellationToken,
    reason: Arc<OnceLock<&'static str>>,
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
            reason: Arc::new(OnceLock::new()),
            explicit_msg,
            dropped_msg,
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.token.is_cancelled()
    }

    pub(crate) async fn cancelled(&self) {
        self.token.cancelled().await;
    }

    pub(crate) fn cancel_explicit(&self) {
        if !self.client_shutdown.is_cancelled() {
            let _ = self.reason.set(self.explicit_msg);
        }
        self.token.cancel();
    }

    pub(crate) fn cancel_dropped(&self) {
        if !self.client_shutdown.is_cancelled() {
            let _ = self.reason.set(self.dropped_msg);
        }
        self.token.cancel();
    }

    pub(crate) fn reason(&self) -> &'static str {
        if let Some(&reason) = self.reason.get() {
            reason
        } else if self.client_shutdown.is_cancelled() {
            "client closed"
        } else {
            self.dropped_msg
        }
    }

    pub(crate) fn dropped_msg(&self) -> &'static str {
        self.dropped_msg
    }
}

pub(crate) struct PendingFlush {
    pub(crate) target_id: u64,
    pub(crate) done_tx: oneshot::Sender<Result<(), AppendSessionError>>,
}

#[derive(Default)]
pub(crate) struct FlushQueue(VecDeque<PendingFlush>);

impl FlushQueue {
    pub(crate) fn push(&mut self, flush: PendingFlush, settled_through: u64) {
        if settled_through >= flush.target_id {
            let _ = flush.done_tx.send(Ok(()));
        } else {
            self.0.push_back(flush);
        }
    }

    pub(crate) fn resolve_through(&mut self, settled_through: u64) {
        while let Some(front) = self.0.front() {
            if front.target_id <= settled_through {
                let flush = self.0.pop_front().expect("checked front");
                let _ = flush.done_tx.send(Ok(()));
            } else {
                break;
            }
        }
    }

    pub(crate) fn settle_all(
        &mut self,
        settled_through: u64,
        failure: Option<&AppendSessionError>,
    ) {
        for flush in self.0.drain(..) {
            let res = match failure {
                Some(err) if settled_through < flush.target_id => Err(err.clone()),
                _ => Ok(()),
            };
            let _ = flush.done_tx.send(res);
        }
    }
}

pub(crate) enum Command<S> {
    Submit(S),
    Flush(PendingFlush),
    Close,
}

/// Shared accounting and abort-serialization state for [`SessionFrontend`].
///
/// [`Producer`](crate::producer::Producer) and its owned [`AppendSessionCore`] share a single
/// `Arc<StdMutex<FrontendAccounting>>` and [`SessionAbort`] so ack commits, permit releases,
/// outgoing HTTP/2 writes, `close()` cut points, and synchronous `abort()` / `S2::close()`
/// linearize atomically (`A8`, `A9`, `T10`, `C12`).
pub(crate) struct FrontendAccounting {
    last_accepted_id: u64,
    acked_count: u64,
    last_ack: Option<AppendAck>,
    /// Set to `Some(last_accepted_id)` on `start_close()` so an owned append session ends
    /// immediately upon acknowledging the final accepted record without waiting for
    /// `ProducerTask` to forward `Command::Close` (`A8a`).
    close_at_id: Option<u64>,
    match_seq: MatchSeqState,
}

impl FrontendAccounting {
    pub(crate) fn new(match_seq: MatchSeqState) -> Arc<StdMutex<Self>> {
        Arc::new(StdMutex::new(Self {
            last_accepted_id: 0,
            acked_count: 0,
            last_ack: None,
            close_at_id: None,
            match_seq,
        }))
    }
}

/// Shared concurrent front end for [`AppendSessionCore`] and [`Producer`](crate::producer::Producer).
///
/// Centralizes A4b/A7/A8a gate linearization, atomic A9 state transitions (`accounting ->
/// permits`), FIFO permit reservation, `flush()`, `close()`, synchronous `abort()` boundary
/// enforcement (`A8c`), optional owned-session failure propagation (`A3b`/`A8b`), and the two-phase
/// [`seal`](Self::seal)/[`finish`](Self::finish) close protocol (`A8`, `A9`).
pub(crate) struct SessionFrontend<S> {
    accounting: Arc<StdMutex<FrontendAccounting>>,
    cmd_tx: mpsc::UnboundedSender<Command<S>>,
    lifecycle: Arc<SessionLifecycle>,
    owned_lifecycle: Option<Arc<SessionLifecycle>>,
    abort: SessionAbort,
    permits: Option<AppendPermits>,
    context: ErrorContext,
}

impl<S: Send + 'static> ClientCloseHook for SessionFrontend<S> {
    fn on_client_close(&self) {
        let wakes = {
            // Acquire `accounting` after `shutdown.cancel()` so any in-progress `try_settle_ack`
            // or `run_if_not_aborted` finishes before `S2::close()` returns (`C12`, `A8c`), and
            // close `permits` immediately so `unacked_bytes()` drops to 0 and waiters wake.
            let _accounting = self.accounting.lock().unwrap();
            self.permits
                .as_ref()
                .map(AppendPermits::close_deferred)
                .unwrap_or_else(PermitWakes::empty)
        };
        wakes.wake();
    }
}

impl<S> SessionFrontend<S> {
    pub(crate) fn new(
        accounting: Arc<StdMutex<FrontendAccounting>>,
        abort: SessionAbort,
        permits: Option<AppendPermits>,
        owned_lifecycle: Option<Arc<SessionLifecycle>>,
        context: ErrorContext,
    ) -> (Arc<Self>, mpsc::UnboundedReceiver<Command<S>>) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let frontend = Arc::new(Self {
            accounting,
            cmd_tx,
            lifecycle: Arc::new(SessionLifecycle::new()),
            owned_lifecycle,
            abort,
            permits,
            context,
        });
        (frontend, cmd_rx)
    }

    pub(crate) fn context(&self) -> &ErrorContext {
        &self.context
    }

    pub(crate) fn abort_handle(&self) -> &SessionAbort {
        &self.abort
    }

    pub(crate) fn lifecycle(&self) -> &Arc<SessionLifecycle> {
        &self.lifecycle
    }

    pub(crate) fn attempts_made(&self) -> u32 {
        self.owned_lifecycle
            .as_deref()
            .unwrap_or(&self.lifecycle)
            .attempts_made()
    }

    pub(crate) fn set_attempts_made(&self, attempts: u32) {
        self.lifecycle.set_attempts_made(attempts);
    }

    fn owned_has_terminal_err(&self) -> bool {
        self.owned_lifecycle
            .as_deref()
            .is_some_and(SessionLifecycle::has_terminal_err)
    }

    fn owned_terminal_err(&self) -> Option<AppendSessionError> {
        self.owned_lifecycle
            .as_deref()
            .and_then(SessionLifecycle::terminal_err)
    }

    fn is_closed_or_failed(&self) -> bool {
        self.lifecycle.is_closed()
            || self.lifecycle.has_terminal_err()
            || self.owned_has_terminal_err()
    }

    fn is_terminated(&self) -> bool {
        self.is_closed_or_failed() || self.abort.is_cancelled()
    }

    pub(crate) fn head_waiter_bytes(&self) -> Option<usize> {
        self.permits
            .as_ref()
            .and_then(AppendPermits::head_waiter_bytes)
    }

    pub(crate) fn is_open(&self) -> bool {
        !self.lifecycle.is_closing_or_closed()
            && !self.abort.is_cancelled()
            && !self.owned_has_terminal_err()
    }

    pub(crate) fn unacked_bytes(&self) -> usize {
        // Read under `accounting` so `unacked_bytes`, `unacked_count`, `acked_count`, and
        // `last_ack` observe one atomic transition across acks, abort, and close (`A9`, `C12`).
        let _accounting = self.accounting.lock().unwrap();
        if self.is_terminated() {
            return 0;
        }
        self.permits
            .as_ref()
            .map_or(0, AppendPermits::in_flight_bytes)
    }

    pub(crate) fn unacked_count(&self) -> usize {
        let accounting = self.accounting.lock().unwrap();
        if self.is_terminated() {
            0
        } else {
            accounting
                .last_accepted_id
                .saturating_sub(accounting.acked_count) as usize
        }
    }

    pub(crate) fn acked_count(&self) -> u64 {
        self.accounting.lock().unwrap().acked_count
    }

    pub(crate) fn last_ack(&self) -> Option<AppendAck> {
        self.accounting.lock().unwrap().last_ack.clone()
    }

    /// Run `f` under `accounting` if the session has not been aborted, returning `None` if already
    /// aborted. Linearizes outgoing HTTP/2 writes with synchronous `abort()` and `S2::close()`
    /// (`A8c`, `T10`, `C12`).
    pub(crate) fn run_if_not_aborted<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        let _accounting = self.accounting.lock().unwrap();
        if self.abort.is_cancelled() {
            return None;
        }
        Some(f())
    }

    /// Atomically commit an ack under `accounting -> permits` (`A8a`, `A8c`, `A9`), returning
    /// `(new_acked, close_complete, on_commit_output)`.
    ///
    /// Returns `None` if `abort()` or `S2::close()` already cancelled the session, preventing any
    /// late ack arriving after the abort boundary from turning an aborted session into success
    /// (`T10`). `on_commit` publishes ticket outcomes and releases permit capacity while
    /// `accounting` is held, returning deferred wake handles to fire outside the lock so caller
    /// `Waker`s never re-enter `accounting`.
    pub(crate) fn try_settle_ack<R>(
        &self,
        count: usize,
        ack: AppendAck,
        on_commit: impl FnOnce() -> R,
    ) -> Option<(u64, bool, R)> {
        let mut accounting = self.accounting.lock().unwrap();
        if self.abort.is_cancelled() {
            return None;
        }
        accounting.acked_count += count as u64;
        accounting.last_ack = Some(ack);
        let new_acked = accounting.acked_count;
        let close_complete = accounting.close_at_id == Some(new_acked);
        let out = on_commit();
        Some((new_acked, close_complete, out))
    }

    pub(crate) fn validate_monotonic(&self, ack: &AppendAck) -> Result<(), AppendSessionError> {
        let accounting = self.accounting.lock().unwrap();
        if let Some(ref prev) = accounting.last_ack {
            ack.validate_monotonic(prev)
                .map_err(|e| AppendSessionError::Protocol(e.with_context(&self.context)))?;
        }
        Ok(())
    }

    pub(crate) fn session_closed_err(
        &self,
        failure: Option<AppendSessionError>,
    ) -> AppendSessionError {
        AppendSessionError::SessionClosed(SessionClosedError::new_with_context(
            failure,
            self.context.clone(),
        ))
    }

    /// Snapshot the `SessionClosedError` for a rejected `reserve()`/`submit()` call under
    /// `accounting` (`E6`, `A8`).
    fn closed_err_locked(&self, accounting: &FrontendAccounting) -> AppendSessionError {
        let has_unacked = accounting.last_accepted_id > accounting.acked_count;
        let failure = self
            .lifecycle
            .terminal_err()
            .or_else(|| self.owned_terminal_err())
            .or_else(|| {
                if has_unacked && self.abort.is_cancelled() {
                    Some(AppendSessionError::Aborted(AbortedError::new_with_context(
                        self.abort.reason(),
                        self.context.clone().with_attempts(self.attempts_made()),
                    )))
                } else {
                    None
                }
            });
        self.session_closed_err(failure)
    }

    fn closed_err(&self) -> AppendSessionError {
        let accounting = self.accounting.lock().unwrap();
        self.closed_err_locked(&accounting)
    }

    fn check_open_for_reserve(&self) -> Result<(), AppendSessionError> {
        let accounting = self.accounting.lock().unwrap();
        if self.is_open() {
            Ok(())
        } else {
            Err(self.closed_err_locked(&accounting))
        }
    }

    /// Atomically check open state, construct the submit payload under `accounting`, enqueue
    /// `Command::Submit`, and advance `last_accepted_id` (`A4b`, `A4c`).
    pub(crate) fn accept<F>(&self, build: F) -> Result<(), AppendSessionError>
    where
        F: FnOnce(&mut MatchSeqState) -> Result<S, AppendSessionError>,
    {
        let mut accounting = self.accounting.lock().unwrap();
        if !self.is_open() {
            return Err(self.closed_err_locked(&accounting));
        }
        let item = build(&mut accounting.match_seq)?;
        if self.cmd_tx.send(Command::Submit(item)).is_err() {
            return Err(self.closed_err_locked(&accounting));
        }
        accounting.last_accepted_id += 1;
        Ok(())
    }

    /// Enqueue an already-accounted batch from an owning [`Producer`](crate::producer::Producer)
    /// into its owned append session without modifying `last_accepted_id`.
    fn accept_owned(&self, item: S) -> Result<(), S> {
        let _accounting = self.accounting.lock().unwrap();
        if !self.is_open() {
            return Err(item);
        }
        match self.cmd_tx.send(Command::Submit(item)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::SendError(Command::Submit(item))) => Err(item),
            Err(_) => unreachable!("sent Command::Submit"),
        }
    }

    pub(crate) async fn reserve(&self, bytes: usize) -> Result<AppendPermit, AppendSessionError> {
        let permits = self
            .permits
            .as_ref()
            .expect("reserve requires a permit pool");

        self.check_open_for_reserve()?;

        let permit = tokio::select! {
            biased;
            _ = self.abort.cancelled() => return Err(self.closed_err()),
            _ = self.lifecycle.wait_closing_or_closed() => return Err(self.closed_err()),
            _ = async {
                match self.owned_lifecycle.as_ref() {
                    Some(owned) => owned.wait_closing_or_closed().await,
                    None => std::future::pending().await,
                }
            } => return Err(self.closed_err()),
            permit = permits.acquire(bytes) => match permit {
                Some(permit) => permit,
                None => return Err(self.closed_err()),
            },
        };

        self.check_open_for_reserve()?;
        Ok(permit)
    }

    pub(crate) async fn flush(&self) -> Result<(), AppendSessionError> {
        let flush_state = {
            let accounting = self.accounting.lock().unwrap();
            let target_id = accounting.last_accepted_id;

            // Every ack publishes its ticket outcome while holding `accounting`, so
            // `acked_count >= target_id` guarantees every covered ticket is already ready (`A7`,
            // `A9`). Still skip the fast path while an abort has not yet committed closed state
            // (`A8c`).
            if (!self.abort.is_cancelled() || self.lifecycle.is_closed())
                && accounting.acked_count >= target_id
            {
                return Ok(());
            }

            if self.lifecycle.is_closed() {
                Err(target_id)
            } else {
                let (done_tx, done_rx) = oneshot::channel();
                if self
                    .cmd_tx
                    .send(Command::Flush(PendingFlush { target_id, done_tx }))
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
        let close_res = self.lifecycle.wait_closed().await;
        if self.acked_count() >= target_id {
            return Ok(());
        }
        match close_res {
            Err(err) => Err(err),
            Ok(()) => {
                debug_assert!(
                    false,
                    "session closed cleanly before accepted flush target was acked"
                );
                Err(AppendSessionError::Aborted(AbortedError::new_with_context(
                    "session closed before flush completed",
                    self.context.clone(),
                )))
            }
        }
    }

    pub(crate) fn start_close(&self) {
        let mut accounting = self.accounting.lock().unwrap();
        if !self.abort.is_cancelled() && self.lifecycle.mark_closing() {
            let last_id = accounting.last_accepted_id;
            accounting.close_at_id.get_or_insert(last_id);
            let _ = self.cmd_tx.send(Command::Close);
        }
    }

    pub(crate) async fn close(&self) -> Result<(), AppendSessionError> {
        self.start_close();
        self.lifecycle.wait_closed().await
    }

    /// Abort the session (`A8c`). Synchronously linearizes with `try_settle_ack`, outgoing writes,
    /// and `seal()` under `accounting`, cancels the abort token, and closes the permit pool so A9
    /// counters drop to `0` immediately and no late ack or unsent write can cross the abort
    /// boundary (`T10`).
    pub(crate) fn abort(&self, explicit: bool) {
        let wakes = {
            let _accounting = self.accounting.lock().unwrap();
            if self.is_closed_or_failed() {
                return;
            }
            if explicit {
                self.abort.cancel_explicit();
            } else {
                self.abort.cancel_dropped();
            }
            self.permits
                .as_ref()
                .map(AppendPermits::close_deferred)
                .unwrap_or_else(PermitWakes::empty)
        };
        wakes.wake();
    }

    /// Phase 1 of session settlement (`A8`, `A9`): under `accounting`, drain queued commands,
    /// compute the session failure via `compute_failure`, close permits, and publish closing or
    /// terminal failure so waking `submit()`/`reserve()` callers never observe stale unacked
    /// counters.
    pub(crate) fn seal<R>(
        &self,
        cmd_rx: &mut mpsc::UnboundedReceiver<Command<S>>,
        compute_failure: impl FnOnce(&[Command<S>]) -> (Option<AppendSessionError>, R),
    ) -> (Vec<Command<S>>, Option<AppendSessionError>, R) {
        let (res, wakes) = {
            let _accounting = self.accounting.lock().unwrap();
            cmd_rx.close();
            let mut queued = Vec::new();
            while let Ok(cmd) = cmd_rx.try_recv() {
                queued.push(cmd);
            }
            let (session_failure, extra) = compute_failure(&queued);
            let wakes = self
                .permits
                .as_ref()
                .map(AppendPermits::close_deferred)
                .unwrap_or_else(PermitWakes::empty);
            match &session_failure {
                Some(err) => self.lifecycle.set_terminal_err(err.clone()),
                None => {
                    self.lifecycle.mark_closing();
                }
            }
            ((queued, session_failure, extra), wakes)
        };
        wakes.wake();
        res
    }

    /// Phase 2 of session settlement (`A7`, `A8a`): settle all pending flushes and publish the
    /// final `Closed` result AFTER every covered ticket is ready.
    pub(crate) fn finish(
        &self,
        pending_flushes: &mut FlushQueue,
        session_failure: Option<AppendSessionError>,
    ) {
        let acked = self.acked_count();
        pending_flushes.settle_all(acked, session_failure.as_ref());
        let close_result = match session_failure {
            Some(err) => Err(err),
            None => Ok(()),
        };
        self.lifecycle.finish(close_result);
    }
}

/// Shared append-session core used by both [`AppendSession`] and
/// [`Producer`](crate::producer::Producer).
pub(crate) struct AppendSessionCore {
    basin: BasinName,
    stream: StreamName,
    compression: s2s::CompressionAlgorithm,
    frontend: Arc<SessionFrontend<InflightAppend>>,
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
        let accounting = FrontendAccounting::new(MatchSeqState::from_option(None));
        Self::new_inner(
            client, stream, headers, permits, op, abort, accounting, true,
        )
    }

    pub(crate) fn new_owned(
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        op: &'static str,
        abort: SessionAbort,
        accounting: Arc<StdMutex<FrontendAccounting>>,
    ) -> Self {
        Self::new_inner(client, stream, headers, None, op, abort, accounting, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn new_inner(
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        permits: Option<AppendPermits>,
        op: &'static str,
        abort: SessionAbort,
        accounting: Arc<StdMutex<FrontendAccounting>>,
        register_client_close: bool,
    ) -> Self {
        let basin = client.name.clone();
        let compression = client.base().compression().into_api();
        let context = ErrorContext::stream(op, basin.as_ref(), stream.as_ref(), false);
        let (frontend, cmd_rx) = SessionFrontend::new(accounting, abort, permits, None, context);

        let span = debug_span!("append_session", op, basin = %basin, stream = %stream);
        let finish_guard = FinishOnDrop::from_frontend(&frontend);
        let client_close_reg = register_client_close.then(|| {
            client.register_client_close(Arc::downgrade(&frontend) as Weak<dyn ClientCloseHook>)
        });
        let task = AppendSessionTask {
            client,
            stream: stream.clone(),
            headers,
            op,
            frontend: frontend.clone(),
            state: SessionState {
                cmd_rx,
                inflight_appends: VecDeque::new(),
                pending_flushes: FlushQueue::default(),
                closing: false,
            },
            _finish_guard: finish_guard,
            _client_close_reg: client_close_reg,
        };
        tokio::spawn(task.run().instrument(span));

        Self {
            basin,
            stream,
            compression,
            frontend,
        }
    }

    pub(crate) fn lifecycle(&self) -> &Arc<SessionLifecycle> {
        self.frontend.lifecycle()
    }

    fn encode_batch(&self, input: AppendInput) -> (Bytes, BatchMeta) {
        // Encode and compress on the caller task before taking the gate so the session task stays
        // focused on network I/O and state transitions. Every A2-validated batch (<= 1 MiB) fits
        // well within the 16 MiB S2S frame ceiling, and compressing into a Vec is infallible.
        let meta = BatchMeta {
            record_count: input.records().len() as u64,
            match_seq_num: input.match_seq_num(),
        };
        let api_input = input.into_proto();
        let frame = s2s::SessionMessage::regular(self.compression, &api_input)
            .expect("validated append batch fits within s2s frame limits")
            .encode();
        (frame, meta)
    }

    pub(crate) fn submit(
        &self,
        input: AppendInput,
        permit: Option<AppendPermit>,
    ) -> Result<BatchSubmitTicket, AppendSessionError> {
        let (frame, meta) = self.encode_batch(input);
        let (ack_tx, ack_rx) = ticket_channel();
        self.frontend.accept(|_| {
            Ok(InflightAppend {
                frame,
                meta,
                settlement: BatchSettlement::Session { ack_tx, permit },
                may_have_been_appended: false,
            })
        })?;
        Ok(BatchSubmitTicket(SubmitTicket::from_frontend(
            ack_rx,
            &self.frontend,
        )))
    }

    pub(crate) fn submit_producer_batch(
        &self,
        input: AppendInput,
        ack_txs: Vec<RecordAckTx>,
        permit: AppendPermit,
    ) -> Result<(), (Vec<RecordAckTx>, AppendPermit)> {
        let (frame, meta) = self.encode_batch(input);
        let append = InflightAppend {
            frame,
            meta,
            settlement: BatchSettlement::Producer { ack_txs, permit },
            may_have_been_appended: false,
        };
        match self.frontend.accept_owned(append) {
            Ok(()) => Ok(()),
            Err(InflightAppend {
                settlement: BatchSettlement::Producer { ack_txs, permit },
                ..
            }) => Err((ack_txs, permit)),
            Err(_) => unreachable!("accept_owned returns the submitted Producer batch"),
        }
    }

    pub(crate) fn forward_flush(&self, flush: PendingFlush) -> Result<(), PendingFlush> {
        let _accounting = self.frontend.accounting.lock().unwrap();
        if !self.frontend.is_open() {
            return Err(flush);
        }
        match self.frontend.cmd_tx.send(Command::Flush(flush)) {
            Ok(()) => Ok(()),
            Err(mpsc::error::SendError(Command::Flush(flush))) => Err(flush),
            Err(_) => unreachable!("sent Command::Flush"),
        }
    }

    pub(crate) fn start_close(&self) {
        self.frontend.start_close();
    }

    pub(crate) async fn close(&self) -> Result<(), AppendSessionError> {
        self.frontend.close().await
    }

    pub(crate) fn abort_explicit(&self) {
        self.frontend.abort(true);
    }

    pub(crate) fn abort_dropped(&self) {
        self.frontend.abort(false);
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
}

impl fmt::Debug for AppendSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppendSession")
            .field("basin", &self.core.basin)
            .field("stream", &self.core.stream)
            .field("is_open", &self.is_open())
            .field("unacked_bytes", &self.unacked_bytes())
            .field("unacked_batches", &self.unacked_batches())
            .field("acked_batches", &self.acked_batches())
            .field("last_ack", &self.last_ack())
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
            Some(permits),
            "append_session",
            "append session aborted",
            "append session dropped without calling close",
        ));
        Self { core }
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
            .map_err(|e| self.core.frontend.context.format_validation(e))?;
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
        validate_reserve_bytes(bytes, ONE_MIB, self.core.frontend.context())?;
        let append_permit = self.core.frontend.reserve(bytes).await?;
        Ok(BatchSubmitPermit {
            append_permit,
            core: self.core.clone(),
        })
    }

    /// Return whether the session is open and accepting new batches.
    ///
    /// Returns `false` once [`close`](Self::close) has been called or the session has closed,
    /// failed, or been aborted.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.core.frontend.is_open()
    }

    /// Return the number of metered bytes currently reserved or awaiting acknowledgement.
    ///
    /// Includes bytes held by outstanding [`BatchSubmitPermit`]s while the session is unclosed as
    /// well as submitted batches that have not yet settled. Immediately drops to `0` when the
    /// session closes.
    #[must_use]
    pub fn unacked_bytes(&self) -> usize {
        self.core.frontend.unacked_bytes()
    }

    /// Return the number of submitted batches currently awaiting an outcome.
    ///
    /// Incremented when a batch is accepted and decremented whenever it settles (acknowledged,
    /// failed, or aborted), returning to `0` once all submitted batches have settled.
    #[must_use]
    pub fn unacked_batches(&self) -> usize {
        self.core.frontend.unacked_count()
    }

    /// Return the cumulative number of batches durably acknowledged by this session.
    ///
    /// Retained after the session closes.
    #[must_use]
    pub fn acked_batches(&self) -> u64 {
        self.core.frontend.acked_count()
    }

    /// Return the most recent durably acknowledged [`AppendAck`], if any.
    ///
    /// Retained after the session closes.
    #[must_use]
    pub fn last_ack(&self) -> Option<AppendAck> {
        self.core.frontend.last_ack()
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
        self.core.frontend.flush().await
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
    /// the handle is shared behind an `Arc`). Batches that may have been appended fail with
    /// [`AbortedError`], and other pending batches fail with [`SessionClosedError`]. Calling
    /// `abort()` after the session has already closed is a no-op.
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
    core: Arc<AppendSessionCore>,
}

impl fmt::Debug for BatchSubmitPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchSubmitPermit")
            .field("reserved_bytes", &self.reserved_bytes())
            .finish_non_exhaustive()
    }
}

impl BatchSubmitPermit {
    /// Return the number of metered bytes reserved by this permit.
    #[must_use]
    pub fn reserved_bytes(&self) -> usize {
        self.append_permit.reserved_bytes()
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
            .map_err(|e| self.core.frontend.context().format_validation(e))?;
        let metered = input.metered_bytes();
        self.submit_validated(input, metered)
    }

    fn submit_validated(
        mut self,
        input: AppendInput,
        metered: usize,
    ) -> Result<BatchSubmitTicket, AppendSessionError> {
        self.append_permit
            .fit_and_shrink(metered, "batch", self.core.frontend.context())?;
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

/// Deferred wakeups produced while mutating [`PermitsState`] under an outer lock, so caller
/// `Waker`s run strictly after both `accounting` and `permits` locks are released.
#[must_use]
struct PermitWakes {
    inner: Option<Arc<StdMutex<PermitsState>>>,
    granted: Vec<(usize, oneshot::Sender<()>)>,
    dropped_waiters: Vec<PermitWaiter>,
    head_notify: Option<Arc<Notify>>,
}

impl PermitWakes {
    fn empty() -> Self {
        Self {
            inner: None,
            granted: Vec::new(),
            dropped_waiters: Vec::new(),
            head_notify: None,
        }
    }

    fn wake(mut self) {
        drop(std::mem::take(&mut self.dropped_waiters));
        let mut refunds = Vec::new();
        for (bytes, tx) in self.granted.drain(..) {
            if tx.send(()).is_err() {
                refunds.push(bytes);
            }
        }
        if let Some(notify) = self.head_notify.take() {
            notify.notify_one();
        }
        if !refunds.is_empty()
            && let Some(inner) = self.inner.take()
        {
            for bytes in refunds {
                let wakes = { inner.lock().unwrap().release_deferred(bytes, &inner) };
                wakes.wake();
            }
        }
    }
}

struct PermitsState {
    available_batches: Option<usize>,
    total_bytes: usize,
    available_bytes: usize,
    closed: bool,
    next_waiter_id: u64,
    waiters: VecDeque<PermitWaiter>,
    head_waiter_notify: Option<Arc<Notify>>,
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

    fn close_deferred(&mut self) -> PermitWakes {
        if self.closed {
            return PermitWakes::empty();
        }
        self.closed = true;
        self.available_bytes = self.total_bytes;
        let dropped_waiters = self.waiters.drain(..).collect();
        PermitWakes {
            inner: None,
            granted: Vec::new(),
            dropped_waiters,
            head_notify: None,
        }
    }

    fn release_deferred(
        &mut self,
        bytes: usize,
        inner: &Arc<StdMutex<PermitsState>>,
    ) -> PermitWakes {
        if self.closed {
            return PermitWakes::empty();
        }
        if let Some(c) = self.available_batches.as_mut() {
            *c += 1;
        }
        self.available_bytes += bytes;
        let head_before = self.waiters.front().map(|w| w.id);
        self.grant_next_from(head_before, inner)
    }

    fn grant_next_from(
        &mut self,
        head_before: Option<u64>,
        inner: &Arc<StdMutex<PermitsState>>,
    ) -> PermitWakes {
        let mut granted = Vec::new();
        while let Some(front) = self.waiters.front() {
            if !self.can_satisfy(front.bytes) {
                break;
            }
            let waiter = self.waiters.pop_front().expect("checked front");
            self.take(waiter.bytes);
            granted.push((waiter.bytes, waiter.granted));
        }
        let head_after = self.waiters.front().map(|w| w.id);
        let head_notify = if head_after != head_before && head_after.is_some() {
            self.head_waiter_notify.clone()
        } else {
            None
        };
        PermitWakes {
            inner: (!granted.is_empty()).then(|| inner.clone()),
            granted,
            dropped_waiters: Vec::new(),
            head_notify,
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
    pub(crate) fn reserved_bytes(&self) -> usize {
        self.bytes
    }

    /// Validate that `metered` fits within this reservation and release any unused excess (`A4a`).
    pub(crate) fn fit_and_shrink(
        &mut self,
        metered: usize,
        kind: &str,
        context: &ErrorContext,
    ) -> Result<(), AppendSessionError> {
        if metered > self.bytes {
            return Err(AppendSessionError::Validation(context.format_validation(
                format!(
                    "{kind} size in metered bytes ({metered}) exceeds reserved capacity ({})",
                    self.bytes
                ),
            )));
        }
        self.shrink(metered);
        Ok(())
    }

    /// Release excess over-reserved byte capacity immediately once exact size is known.
    pub(crate) fn shrink(&mut self, new_bytes: usize) {
        if new_bytes < self.bytes {
            let excess = self.bytes - new_bytes;
            self.bytes = new_bytes;
            let wakes = {
                let mut state = self.inner.lock().unwrap();
                if state.closed {
                    self.bytes = 0;
                    return;
                }
                state.available_bytes += excess;
                let head_before = state.waiters.front().map(|w| w.id);
                state.grant_next_from(head_before, &self.inner)
            };
            wakes.wake();
        }
    }

    /// Release this permit under an outer lock (`accounting`), returning deferred wakeups to fire
    /// after all locks are dropped.
    fn release_deferred(mut self) -> PermitWakes {
        let bytes = std::mem::take(&mut self.bytes);
        let has_batch_slot = std::mem::take(&mut self.has_batch_slot);
        if bytes == 0 && !has_batch_slot {
            return PermitWakes::empty();
        }
        self.inner
            .lock()
            .unwrap()
            .release_deferred(bytes, &self.inner)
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
        let wakes = {
            let mut state = self.inner.lock().unwrap();
            state.release_deferred(self.bytes, &self.inner)
        };
        wakes.wake();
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
        head_waiter_notify: Option<Arc<Notify>>,
    ) -> Self {
        Self {
            inner: Arc::new(StdMutex::new(PermitsState {
                available_batches: count_permits,
                total_bytes: bytes_permits,
                available_bytes: bytes_permits,
                closed: false,
                next_waiter_id: 0,
                waiters: VecDeque::new(),
                head_waiter_notify,
            })),
        }
    }

    /// Close this permit pool, immediately zeroing `in_flight_bytes()` and turning drops of any
    /// still-held [`AppendPermit`]s into no-ops (`A8`, `A9`).
    pub(crate) fn close(&self) {
        let wakes = self.close_deferred();
        wakes.wake();
    }

    fn close_deferred(&self) -> PermitWakes {
        self.inner.lock().unwrap().close_deferred()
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

    /// Acquire capacity FIFO. Returns `None` if the permit pool closed while waiting.
    pub(crate) async fn acquire(&self, bytes: usize) -> Option<AppendPermit> {
        struct AcquireGuard<'a> {
            inner: &'a Arc<StdMutex<PermitsState>>,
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
                let wakes = {
                    let mut state = self.inner.lock().unwrap();
                    if state.closed {
                        return;
                    }
                    if let Some(pos) = state.waiters.iter().position(|w| w.id == self.id) {
                        let old_head = state.waiters.front().map(|w| w.id);
                        state.waiters.remove(pos);
                        state.grant_next_from(old_head, self.inner)
                    } else if self.rx.try_recv().is_ok() {
                        // Grant raced with cancellation; refund immediately.
                        state.release_deferred(self.bytes, self.inner)
                    } else {
                        PermitWakes::empty()
                    }
                };
                wakes.wake();
            }
        }

        let (has_batch_slot, mut guard, head_notify) = {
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
            let head_notify = was_empty
                .then(|| state.head_waiter_notify.clone())
                .flatten();
            (
                has_batch_slot,
                AcquireGuard {
                    inner: &self.inner,
                    id,
                    bytes,
                    rx,
                    acquired: false,
                },
                head_notify,
            )
        };
        if let Some(notify) = head_notify {
            notify.notify_one();
        }

        (&mut guard.rx).await.ok()?;
        guard.acquired = true;
        Some(AppendPermit {
            inner: self.inner.clone(),
            bytes,
            has_batch_slot,
        })
    }
}

#[derive(Clone, Copy)]
struct BatchMeta {
    record_count: u64,
    match_seq_num: Option<u64>,
}

pub(crate) type RecordAckTx = TicketSender<crate::producer::RecordAck>;

enum TicketWakes {
    One(oneshot::Sender<()>),
    Many(Vec<oneshot::Sender<()>>),
}

impl TicketWakes {
    fn wake_all(self) {
        match self {
            Self::One(tx) => {
                let _ = tx.send(());
            }
            Self::Many(txs) => {
                for tx in txs {
                    let _ = tx.send(());
                }
            }
        }
    }
}

enum BatchSettlement {
    Session {
        ack_tx: TicketSender<AppendAck>,
        permit: Option<AppendPermit>,
    },
    Producer {
        ack_txs: Vec<RecordAckTx>,
        permit: AppendPermit,
    },
}

impl BatchSettlement {
    fn ack_count(&self) -> usize {
        match self {
            Self::Session { .. } => 1,
            Self::Producer { ack_txs, .. } => ack_txs.len(),
        }
    }

    /// Release permit capacity and publish ack outcomes atomically under `accounting` without
    /// invoking caller wakers; caller fires the returned wakes after releasing `accounting`.
    fn publish_ok(self, ack: AppendAck) -> (TicketWakes, PermitWakes) {
        match self {
            Self::Session { ack_tx, permit } => {
                let permit_wakes = permit
                    .map(AppendPermit::release_deferred)
                    .unwrap_or_else(PermitWakes::empty);
                (TicketWakes::One(ack_tx.publish(Ok(ack))), permit_wakes)
            }
            Self::Producer { ack_txs, permit } => {
                let permit_wakes = permit.release_deferred();
                let wakes = ack_txs
                    .into_iter()
                    .enumerate()
                    .map(|(offset, ack_tx)| {
                        let seq_num = ack.start.seq_num + offset as u64;
                        ack_tx.publish(Ok(crate::producer::RecordAck::new(seq_num, ack.clone())))
                    })
                    .collect();
                (TicketWakes::Many(wakes), permit_wakes)
            }
        }
    }

    fn settle_err(self, err: AppendSessionError) {
        match self {
            Self::Session { ack_tx, permit } => {
                drop(permit);
                ack_tx.send(Err(err));
            }
            Self::Producer { ack_txs, permit } => {
                drop(permit);
                for ack_tx in ack_txs {
                    ack_tx.send(Err(err.clone()));
                }
            }
        }
    }
}

struct InflightAppend {
    /// Pre-encoded and compressed S2S frame; cloning on resend is O(1).
    frame: Bytes,
    meta: BatchMeta,
    settlement: BatchSettlement,
    /// Whether this batch was `Sent` during an attempt that ended with an indefinite error
    /// (including an active attempt ended by an abort) (`Terms`, `A6a`, `E5`).
    may_have_been_appended: bool,
}

struct SessionState {
    cmd_rx: mpsc::UnboundedReceiver<Command<InflightAppend>>,
    inflight_appends: VecDeque<InflightAppend>,
    pending_flushes: FlushQueue,
    closing: bool,
}

impl SessionState {
    fn is_close_complete(&self) -> bool {
        self.closing && self.inflight_appends.is_empty()
    }

    fn push_submit(&mut self, append: InflightAppend) {
        debug_assert!(!self.closing, "gate orders all Submits before Close");
        self.inflight_appends.push_back(append);
    }

    fn mark_sent_may_have_been_appended(&mut self, unacked_sent: usize) {
        for append in self.inflight_appends.iter_mut().take(unacked_sent) {
            append.may_have_been_appended = true;
        }
    }

    /// Drain any already-queued commands once `inflight_appends` becomes empty so a pending
    /// `Command::Close` is observed immediately before the next poll of `attempt.acks` (`A8a`).
    fn drain_ready_commands_when_empty(&mut self, settled_through: u64) {
        while self.inflight_appends.is_empty() && !self.closing {
            match self.cmd_rx.try_recv() {
                Ok(Command::Submit(append)) => self.push_submit(append),
                Ok(Command::Flush(flush)) => self.pending_flushes.push(flush, settled_through),
                Ok(Command::Close) => self.closing = true,
                Err(_) => break,
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArmedTimer {
    None,
    Idle,
    Watchdog,
}

/// Active established HTTP/2 append attempt (`200 OK` received).
///
/// Owns both the flow-controlled `H2SendStream` and the response `Streaming` directly so `Sent`
/// tracking, `T7c` upload progress, `T6a` half-close, and `T10` stream reset happen strictly at
/// the HTTP/2 flow-control boundary without a separate body-pumping task.
struct Attempt {
    /// Declared before `acks` so `ResetOnDrop` runs first even on implicit drop (`T10`).
    send_stream: H2SendStream,
    acks: Streaming<proto::AppendAck, AppendSessionError>,
    /// Remaining bytes of the batch currently being written to `send_stream`.
    writing: Option<Bytes>,
    /// Cumulative batches whose first byte passed `H2SendStream::next_capacity` and succeeded in
    /// `send_data` in this attempt (`Terms: Sent`, `A1`, `T7c`).
    batches_started: usize,
    /// Cumulative batches whose final byte succeeded in `send_data` in this attempt (`T7c`).
    batches_completed: usize,
    /// Cumulative valid acks received in this attempt (`T5a`).
    acked: usize,
    /// Whether `T6a` reconnect advice was acted on for this attempt.
    draining_for_reconnect: bool,
    /// Start timestamp of the current watchdog or idle phase: while non-idle, the latest of when
    /// the oldest pending batch became oldest or made forward upload progress (`T7c`); while
    /// idle, when the attempt became idle (`A3`, `C13c`).
    phase_since: Instant,
    ack_timeout: Duration,
}

impl Attempt {
    fn new(
        acks: Streaming<proto::AppendAck, AppendSessionError>,
        send_stream: H2SendStream,
        ack_timeout: Duration,
    ) -> Self {
        Self {
            send_stream,
            acks,
            writing: None,
            batches_started: 0,
            batches_completed: 0,
            acked: 0,
            draining_for_reconnect: false,
            phase_since: Instant::now(),
            ack_timeout,
        }
    }

    fn sent_unacked(&self) -> usize {
        self.batches_started - self.acked
    }

    fn next_write_want(&self, inflight: &VecDeque<InflightAppend>) -> Option<usize> {
        if !self.send_stream.is_open() {
            return None;
        }
        if let Some(ref rem) = self.writing {
            return Some(rem.len().min(H2_SEND_CHUNK_BYTES));
        }
        if self.draining_for_reconnect {
            return None;
        }
        inflight
            .get(self.sent_unacked())
            .map(|a| a.frame.len().min(H2_SEND_CHUNK_BYTES))
    }

    fn half_close_send(&mut self) {
        self.send_stream.close_gracefully();
    }

    fn stop_sending(&mut self) {
        self.send_stream.stop_writing();
        self.writing = None;
    }

    fn start_draining_for_reconnect(&mut self) {
        self.draining_for_reconnect = true;
        if self.writing.is_none() {
            // T6a: no partial frame in progress — half-close immediately before settling the ack.
            self.half_close_send();
        }
    }

    /// Write the next flow-controlled chunk (`Terms: Sent`, `T7c`, `T10`).
    ///
    /// Returns `false` if the session was already aborted before the chunk could enter HTTP/2
    /// (`A8c`), leaving `batches_started` unchanged so an unsent batch cannot start sending after
    /// synchronous `abort()` returns.
    fn write_chunk(
        &mut self,
        cap: usize,
        inflight: &VecDeque<InflightAppend>,
        frontend: &SessionFrontend<InflightAppend>,
    ) -> bool {
        let is_new_batch = self.writing.is_none();
        let mut rem = match self.writing.take() {
            Some(rem) => rem,
            None => inflight[self.sent_unacked()].frame.clone(),
        };
        let take = rem.len().min(cap).min(H2_SEND_CHUNK_BYTES);
        let chunk = rem.split_to(take);
        let should_half_close = rem.is_empty() && self.draining_for_reconnect;
        let now = Instant::now();
        let Some(send_res) = frontend.run_if_not_aborted(|| {
            let res = self.send_stream.send_data(chunk);
            if res.is_ok() && should_half_close {
                // T6a: finished partially written frame; half-close request stream immediately.
                self.send_stream.close_gracefully();
            }
            res
        }) else {
            return false;
        };
        if send_res.is_err() {
            // Peer reset or closed stream; keep polling `acks` so buffered acks and the
            // authoritative terminal / stream error surface (`T10`, `A6a`).
            self.stop_sending();
            return true;
        }
        if is_new_batch {
            self.batches_started += 1;
        }
        // T7c: only forward upload progress of the currently-oldest pending batch advances its
        // watchdog deadline (including its final byte).
        if self.batches_started == self.acked + 1 {
            self.phase_since = now;
        }
        if rem.is_empty() {
            self.batches_completed += 1;
        } else {
            self.writing = Some(rem);
        }
        true
    }

    fn on_valid_ack(&mut self) {
        self.acked += 1;
        self.phase_since = Instant::now();
    }

    /// Compute the current `T7c` watchdog deadline for the oldest pending batch (index 0).
    fn oldest_deadline(&self) -> Option<Instant> {
        self.phase_since.checked_add(self.ack_timeout)
    }

    fn timeout_detail(&self) -> &'static str {
        if self.batches_completed > self.acked {
            "append acknowledgement timed out"
        } else {
            "append write timed out"
        }
    }

    /// End the attempt (`T10`), dropping `send_stream` first so `ResetOnDrop` clears any buffered
    /// outbound `DATA` frames before the attempt finishes, then returning `(acked, sent_unacked)`.
    fn end(self) -> (usize, usize) {
        let result = (self.acked, self.sent_unacked());
        drop(self.send_stream);
        drop(self.acks);
        result
    }
}

enum AttemptExit {
    CloseComplete,
    Ended(&'static str),
    Aborted(&'static str),
    /// Unconditional attempt failure (T7c watchdog timeout or A1 ack-validation ProtocolError),
    /// never dropped under T9.
    Failed(AppendSessionError),
    ResponseError(AppendSessionError),
    CleanEnd,
}

enum AttemptResult {
    /// Everything accepted was acknowledged and the caller closed the session.
    Closed,
    /// Attempt ended cleanly without error or budget consumption (`A3`, `T6a`, `T9`).
    Ended(&'static str),
    /// Session was aborted (`C12`, `A8c`).
    Aborted {
        reason: &'static str,
        unacked_sent: usize,
    },
    /// Attempt failed with an error.
    Error {
        err: AppendSessionError,
        made_progress: bool,
        unacked_sent: usize,
    },
}

enum CloseCause {
    Clean,
    Failed {
        err: AppendSessionError,
        sent_unacked: usize,
    },
    Aborted(&'static str),
}

struct AppendSessionTask {
    client: BasinClient,
    stream: StreamName,
    headers: StreamHeaders,
    op: &'static str,
    frontend: Arc<SessionFrontend<InflightAppend>>,
    state: SessionState,
    _finish_guard: FinishOnDrop,
    _client_close_reg: Option<ClientCloseRegistration>,
}

impl AppendSessionTask {
    fn check_abort(&self) -> Option<&'static str> {
        self.frontend
            .abort_handle()
            .is_cancelled()
            .then(|| self.frontend.abort_handle().reason())
    }

    async fn run(mut self) {
        let cause = self.run_until_close().await;
        self.close_session(cause);
    }

    async fn run_until_close(&mut self) -> CloseCause {
        let refreshes_tokens = self.client.base().refreshes_tokens();
        let retry_config = self.client.base().retry_config();
        let mut retry_backoff = RetryBackoff::from_config(&retry_config);
        let mut advised_reconnects = AdvisedReconnects::default();

        loop {
            if let Some(reason) = self.check_abort() {
                return CloseCause::Aborted(reason);
            }

            // Lazy open (A3, T6): do not open a request until we have a batch to send.
            if self.state.inflight_appends.is_empty() {
                if self.state.is_close_complete() {
                    return CloseCause::Clean;
                }
                if let Some(cause) = self.wait_for_work().await {
                    return cause;
                }
            }

            let attempt_num = retry_backoff.attempt_number();
            self.frontend.set_attempts_made(attempt_num);
            debug!(
                attempt = attempt_num,
                inflight = self.state.inflight_appends.len(),
                "opening append session request"
            );
            let result = self.run_attempt(&mut advised_reconnects, attempt_num).await;

            match result {
                AttemptResult::Closed => {
                    return CloseCause::Clean;
                }
                AttemptResult::Ended(reason) => {
                    retry_backoff.reset();
                    self.frontend.set_attempts_made(1);
                    debug!(
                        reason,
                        inflight = self.state.inflight_appends.len(),
                        advised_reconnects = advised_reconnects.total(),
                        "append session attempt ended without error"
                    );
                }
                AttemptResult::Aborted {
                    reason,
                    unacked_sent,
                } => {
                    // Terms: a pending batch sent during an attempt ended by an abort may have
                    // been appended.
                    self.state.mark_sent_may_have_been_appended(unacked_sent);
                    return CloseCause::Aborted(reason);
                }
                AttemptResult::Error {
                    mut err,
                    made_progress,
                    unacked_sent,
                } => {
                    if let Some(reason) = self.check_abort() {
                        self.state.mark_sent_may_have_been_appended(unacked_sent);
                        return CloseCause::Aborted(reason);
                    }
                    if made_progress {
                        retry_backoff.reset();
                    }

                    if err.is_server_draining() && made_progress {
                        self.frontend.set_attempts_made(1);
                        debug!(
                            inflight = self.state.inflight_appends.len(),
                            "reconnecting append session while server drains"
                        );
                        continue;
                    }

                    // E3 / Terms: ConnectionLostError is definite if no batch was in flight.
                    err = err.mark_unsent_connection_lost(unacked_sent == 0);

                    let attempts = retry_backoff.attempt_number();
                    self.frontend.set_attempts_made(attempts);
                    let err =
                        err.with_context(&self.frontend.context().clone().with_attempts(attempts));
                    let attempt_may_have_side_effects =
                        unacked_sent > 0 && !err.has_no_side_effects();

                    // Terms: mark every batch Sent in an attempt ending with an indefinite error.
                    if attempt_may_have_side_effects {
                        self.state.mark_sent_may_have_been_appended(unacked_sent);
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
                            return CloseCause::Aborted(reason);
                        }
                    } else {
                        debug!(
                            err = %err,
                            attempt = attempts,
                            is_retryable = err.is_retryable(),
                            retries_exhausted = retry_backoff.is_exhausted(),
                            "not retrying append session"
                        );
                        return CloseCause::Failed {
                            err,
                            sent_unacked: unacked_sent,
                        };
                    }
                }
            }
        }
    }

    async fn wait_for_work(&mut self) -> Option<CloseCause> {
        loop {
            tokio::select! {
                biased;
                _ = self.frontend.abort_handle().cancelled() => {
                    return Some(CloseCause::Aborted(self.frontend.abort_handle().reason()));
                }
                Some(cmd) = self.state.cmd_rx.recv() => match cmd {
                    Command::Submit(append) => {
                        self.state.push_submit(append);
                        return None;
                    }
                    Command::Flush(flush) => {
                        self.state
                            .pending_flushes
                            .push(flush, self.frontend.acked_count());
                    }
                    Command::Close => {
                        self.state.closing = true;
                        return Some(CloseCause::Clean);
                    }
                },
            }
        }
    }

    async fn sleep_or_abort(&self, duration: Duration) -> Option<&'static str> {
        tokio::select! {
            biased;
            _ = self.frontend.abort_handle().cancelled() => Some(self.frontend.abort_handle().reason()),
            _ = tokio::time::sleep(duration) => None,
        }
    }

    /// Unified session settlement (`A6a`, `A7`, `A8`, `A9`, `E5`).
    fn close_session(&mut self, cause: CloseCause) {
        let (queued, session_failure, final_err) =
            self.frontend.seal(&mut self.state.cmd_rx, |queued| {
                let has_pending = !self.state.inflight_appends.is_empty()
                    || queued.iter().any(|c| matches!(c, Command::Submit(_)));
                // Linearize terminal failure vs concurrent `abort()` atomically under `accounting`:
                // if `abort()` already cancelled the token before `seal()` acquired the lock,
                // abort wins (`A8c`).
                let effective_cause = match cause {
                    CloseCause::Failed { sent_unacked, .. }
                        if self.frontend.abort_handle().is_cancelled() =>
                    {
                        for append in self.state.inflight_appends.iter_mut().take(sent_unacked) {
                            append.may_have_been_appended = true;
                        }
                        CloseCause::Aborted(self.frontend.abort_handle().reason())
                    }
                    other => other,
                };
                match effective_cause {
                    CloseCause::Clean => (None, None),
                    CloseCause::Failed { err, .. } => {
                        let any_mhba = self
                            .state
                            .inflight_appends
                            .iter()
                            .any(|a| a.may_have_been_appended);
                        let failure = err.clone().wrap_if_may_have_been_appended(any_mhba);
                        (Some(failure), Some(err))
                    }
                    CloseCause::Aborted(reason) => {
                        if has_pending {
                            let ctx = self
                                .frontend
                                .context()
                                .clone()
                                .with_attempts(self.frontend.attempts_made());
                            let aborted = AppendSessionError::Aborted(
                                AbortedError::new_with_context(reason, ctx),
                            );
                            (Some(aborted.clone()), Some(aborted))
                        } else {
                            (None, None)
                        }
                    }
                }
            });

        debug!(
            failed = session_failure.is_some(),
            inflight = self.state.inflight_appends.len(),
            "closing append session"
        );

        let closed_err = self.frontend.session_closed_err(session_failure.clone());

        if let Some(final_err) = final_err {
            let is_definite = final_err.has_no_side_effects();
            // A6a 4-row table (Acked already settled earlier):
            // - May have been appended -> Indefinite(E) if E is definite; else E
            // - Oldest pending batch in AppendSession, when E is definite -> E
            // - Any other -> SessionClosedError (never wrapped in IndefiniteAppendError, E5)
            for (i, append) in self.state.inflight_appends.drain(..).enumerate() {
                let outcome = if append.may_have_been_appended {
                    final_err.clone().wrap_if_may_have_been_appended(true)
                } else if i == 0 && is_definite {
                    final_err.clone()
                } else {
                    closed_err.clone()
                };
                append.settlement.settle_err(outcome);
            }
        } else {
            debug_assert!(self.state.inflight_appends.is_empty());
        }

        let settled = self.frontend.acked_count();
        for cmd in queued {
            match cmd {
                Command::Submit(append) => append.settlement.settle_err(closed_err.clone()),
                Command::Flush(flush) => self.state.pending_flushes.push(flush, settled),
                Command::Close => {}
            }
        }

        self.frontend
            .finish(&mut self.state.pending_flushes, session_failure);
    }

    /// Apply an already-validated ack atomically under `accounting -> permits` (`A8a`, `A8c`,
    /// `A9`), rejecting any ack after `abort()` / `S2::close()`, recording `T6a` reconnect advice
    /// before ticket settlement, publishing ticket outcomes before releasing `accounting`, and
    /// waking callers strictly outside locks (`A7`).
    fn apply_validated_ack(
        &mut self,
        ack: AppendAck,
        reconnect_advised: bool,
        attempt: &mut Attempt,
        advised_reconnects: &mut AdvisedReconnects,
    ) -> Result<(), &'static str> {
        let ack_count = self
            .state
            .inflight_appends
            .front()
            .expect("inflight front checked during validation")
            .settlement
            .ack_count();
        let Some((new_acked, close_complete, (ticket_wakes, permit_wakes))) =
            self.frontend.try_settle_ack(ack_count, ack.clone(), || {
                let InflightAppend { settlement, .. } = self
                    .state
                    .inflight_appends
                    .pop_front()
                    .expect("inflight front checked during validation");
                attempt.on_valid_ack();
                self.frontend.set_attempts_made(1);

                // T6a: stop starting new batches (and half-close if no partial frame is in
                // progress) BEFORE settling the advice-carrying ack's ticket.
                if reconnect_advised
                    && !attempt.draining_for_reconnect
                    && advised_reconnects.should_reconnect()
                {
                    advised_reconnects.record();
                    attempt.start_draining_for_reconnect();
                }

                // Publish ticket outcomes and release permit capacity BEFORE releasing `accounting`
                // so `ticket.try_ack()` and A9 counters flip atomically (`A7`, `A8c`, `A9`), while
                // deferring caller wakers until after the lock is dropped.
                settlement.publish_ok(ack)
            })
        else {
            return Err(self.frontend.abort_handle().reason());
        };

        ticket_wakes.wake_all();
        permit_wakes.wake();
        if close_complete {
            debug_assert!(self.state.inflight_appends.is_empty());
            self.state.closing = true;
        }
        self.state.pending_flushes.resolve_through(new_acked);
        if self.state.inflight_appends.is_empty() && !self.state.closing {
            self.state.drain_ready_commands_when_empty(new_acked);
        }
        Ok(())
    }

    async fn run_attempt(
        &mut self,
        advised_reconnects: &mut AdvisedReconnects,
        attempt_num: u32,
    ) -> AttemptResult {
        let connect_fut =
            self.client
                .append_session(self.op, &self.stream, &self.headers, attempt_num);

        let (acks, send_stream) = tokio::select! {
            biased;
            _ = self.frontend.abort_handle().cancelled() => {
                return AttemptResult::Aborted {
                    reason: self.frontend.abort_handle().reason(),
                    unacked_sent: 0,
                };
            }
            res = connect_fut => match res {
                Ok(pair) => pair,
                Err(err) => {
                    if let Some(reason) = self.check_abort() {
                        return AttemptResult::Aborted {
                            reason,
                            unacked_sent: 0,
                        };
                    }
                    return AttemptResult::Error {
                        err,
                        made_progress: false,
                        unacked_sent: 0,
                    };
                }
            }
        };

        let mut attempt = Attempt::new(acks, send_stream, self.client.base().request_timeout());
        let exit = self.drive_attempt(&mut attempt, advised_reconnects).await;
        let (acked, sent_unacked) = attempt.end();
        self.classify_exit(exit, acked, sent_unacked)
    }

    async fn drive_attempt(
        &mut self,
        attempt: &mut Attempt,
        advised_reconnects: &mut AdvisedReconnects,
    ) -> AttemptExit {
        let mut timer = pin!(tokio::time::sleep(Duration::ZERO));
        let mut armed = ArmedTimer::None;

        loop {
            if self.state.is_close_complete() {
                return AttemptExit::CloseComplete;
            }
            if attempt.draining_for_reconnect && attempt.sent_unacked() == 0 {
                // T6a: every batch in flight on the advised request is acknowledged — hand over
                // immediately without waiting for trailing EOF.
                return AttemptExit::Ended("reconnect advised");
            }
            if !attempt.send_stream.is_open()
                && !attempt.draining_for_reconnect
                && self.state.inflight_appends.is_empty()
            {
                return AttemptExit::Ended("idle send stream closed");
            }

            // Lazily arm either the 90 s idle timer (A3/C13c) or the T7c watchdog for the oldest
            // pending batch. Upload progress is reconciled when the watchdog fires rather than
            // resetting `Sleep` on every chunk.
            let (kind, deadline) = if self.state.inflight_appends.is_empty() {
                (
                    ArmedTimer::Idle,
                    attempt.phase_since.checked_add(IDLE_TIMEOUT),
                )
            } else {
                (ArmedTimer::Watchdog, attempt.oldest_deadline())
            };
            if armed != kind {
                if let Some(dl) = deadline {
                    timer.as_mut().reset(dl);
                    armed = kind;
                } else {
                    armed = ArmedTimer::None;
                }
            }

            let write_want = attempt.next_write_want(&self.state.inflight_appends);

            tokio::select! {
                biased;

                // Poll cancellation first so an already-aborted session exits without processing
                // further frames or writes; `state` linearization in `try_settle_ack` and
                // `write_chunk` enforces the synchronous `abort()` boundary (`A8c`, `T10`).
                _ = self.frontend.abort_handle().cancelled() => {
                    return AttemptExit::Aborted(self.frontend.abort_handle().reason());
                }

                // Process incoming acks / terminal errors / EOF ahead of timers and writes (`T10`).
                frame = attempt.acks.next() => {
                    match frame {
                        Some(Ok(frame)) => {
                            let ack = match validate_proto_ack(
                                frame.msg,
                                &self.state.inflight_appends,
                                &self.frontend,
                                attempt.sent_unacked(),
                            ) {
                                Ok(ack) => ack,
                                Err(err) => {
                                    if let Some(reason) = self.check_abort() {
                                        return AttemptExit::Aborted(reason);
                                    }
                                    return AttemptExit::Failed(err);
                                }
                            };

                            match self.apply_validated_ack(
                                ack,
                                frame.reconnect_advised,
                                attempt,
                                advised_reconnects,
                            ) {
                                Ok(()) => armed = ArmedTimer::None,
                                Err(reason) => return AttemptExit::Aborted(reason),
                            }
                        }
                        Some(Err(err)) => {
                            if let Some(reason) = self.check_abort() {
                                return AttemptExit::Aborted(reason);
                            }
                            return AttemptExit::ResponseError(err);
                        }
                        None => {
                            if let Some(reason) = self.check_abort() {
                                return AttemptExit::Aborted(reason);
                            }
                            return AttemptExit::CleanEnd;
                        }
                    }
                }

                _ = &mut timer, if armed != ArmedTimer::None => {
                    match armed {
                        ArmedTimer::Idle => {
                            if self.state.inflight_appends.is_empty() {
                                return AttemptExit::Ended("idle timeout");
                            }
                            armed = ArmedTimer::None;
                        }
                        ArmedTimer::Watchdog => {
                            if let Some(reason) = self.check_abort() {
                                return AttemptExit::Aborted(reason);
                            }
                            let now = Instant::now();
                            if let Some(dl) = attempt.oldest_deadline()
                                && dl > now
                            {
                                // T7c: forward upload progress moved the deadline into the future.
                                timer.as_mut().reset(dl);
                                continue;
                            }
                            attempt.acks.retire_connection();
                            return AttemptExit::Failed(AppendSessionError::Timeout(
                                TimeoutError::new_with_context(
                                    attempt.timeout_detail(),
                                    self.frontend.context().clone(),
                                ),
                            ));
                        }
                        ArmedTimer::None => {}
                    }
                }

                cap = async {
                    attempt
                        .send_stream
                        .next_capacity(write_want.expect("write_want is Some"))
                        .await
                }, if write_want.is_some() => {
                    match cap {
                        Ok(Some(cap)) => {
                            if !attempt.write_chunk(cap, &self.state.inflight_appends, &self.frontend) {
                                return AttemptExit::Aborted(self.frontend.abort_handle().reason());
                            }
                        }
                        Ok(None) | Err(_) => {
                            // Peer reset or closed stream; keep polling `acks` so buffered acks
                            // and the authoritative terminal / stream error surface (`T10`).
                            attempt.stop_sending();
                        }
                    }
                }

                Some(cmd) = self.state.cmd_rx.recv() => {
                    match cmd {
                        Command::Submit(append) => {
                            let was_empty = self.state.inflight_appends.is_empty();
                            self.state.push_submit(append);
                            if was_empty {
                                attempt.phase_since = Instant::now();
                                armed = ArmedTimer::None;
                            }
                        }
                        Command::Flush(flush) => {
                            self.state
                                .pending_flushes
                                .push(flush, self.frontend.acked_count());
                        }
                        Command::Close => {
                            self.state.closing = true;
                        }
                    }
                }
            }
        }
    }

    /// Single `T9` decision table for established attempt exits, using the exact `(acked,
    /// sent_unacked)` fixed atomically by [`Attempt::end`] (`T10`).
    fn classify_exit(&self, exit: AttemptExit, acked: usize, sent_unacked: usize) -> AttemptResult {
        let made_progress = acked > 0;
        debug_assert!(
            !self.state.inflight_appends.is_empty() || (made_progress && sent_unacked == 0),
            "idle established attempt must have made progress with no batches in flight"
        );
        let drop_under_t9 = made_progress && sent_unacked == 0;
        let make_err = |err| AttemptResult::Error {
            err,
            made_progress,
            unacked_sent: sent_unacked,
        };

        match exit {
            AttemptExit::CloseComplete => AttemptResult::Closed,
            AttemptExit::Ended(reason) => AttemptResult::Ended(reason),
            AttemptExit::Aborted(reason) => AttemptResult::Aborted {
                reason,
                unacked_sent: sent_unacked,
            },
            AttemptExit::Failed(err) => make_err(err),
            AttemptExit::ResponseError(err) => {
                if matches!(err, AppendSessionError::Protocol(_)) {
                    make_err(err)
                } else if drop_under_t9 {
                    // T9: connection retirement for server_draining/hot_server already ran in
                    // decode_s2s_stream.
                    AttemptResult::Ended("response error dropped under T9")
                } else {
                    make_err(err)
                }
            }
            AttemptExit::CleanEnd => {
                if drop_under_t9 {
                    AttemptResult::Ended("clean end without in-flight batches")
                } else {
                    make_err(AppendSessionError::ConnectionLost(
                        ConnectionLostError::new_with_context(
                            "response stream closed early while appends in flight",
                            false,
                            self.frontend.context().clone(),
                        ),
                    ))
                }
            }
        }
    }
}

fn validate_proto_ack(
    proto_ack: proto::AppendAck,
    inflight: &VecDeque<InflightAppend>,
    frontend: &SessionFrontend<InflightAppend>,
    sent_unacked: usize,
) -> Result<AppendAck, AppendSessionError> {
    if sent_unacked == 0 {
        return Err(AppendSessionError::Protocol(
            ProtocolError::new_with_context(
                "received ack for a batch that was not sent on this attempt",
                frontend.context.clone(),
            ),
        ));
    }

    let front = inflight
        .front()
        .expect("sent_unacked > 0 implies inflight_appends is non-empty");

    let ack =
        AppendAck::try_from_proto(proto_ack, front.meta.record_count, front.meta.match_seq_num)
            .map_err(|e| e.with_context(&frontend.context))?;

    frontend.validate_monotonic(&ack)?;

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
    use std::sync::Arc;

    use bytes::Bytes;
    use futures_util::{FutureExt, poll};
    use http::StatusCode;
    use s2_api::v1::stream::proto;

    use super::{AppendSessionError, should_retry_append_session};
    use crate::{
        cancel::CancellationToken,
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
        assert!(permits.acquire(10).now_or_never().is_none());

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
            .acquire(100)
            .now_or_never()
            .flatten()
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
        let mut p1 = permits.acquire(30).now_or_never().flatten().unwrap();
        let p2 = permits.acquire(40).now_or_never().flatten().unwrap();
        assert_eq!(permits.in_flight_bytes(), 70);

        p1.merge(p2);
        assert_eq!(permits.in_flight_bytes(), 70);

        drop(p1);
        assert_eq!(permits.in_flight_bytes(), 0);
        assert!(permits.acquire(100).now_or_never().flatten().is_some());
    }

    // spec: r1 A1
    #[test]
    fn validate_proto_ack_rejects_unsolicited_overlapping_and_mismatched_acks() {
        use std::collections::VecDeque;

        use super::{
            BatchMeta, BatchSettlement, FrontendAccounting, InflightAppend, SessionAbort,
            SessionFrontend, SubmitTicket, ticket_channel, validate_proto_ack,
        };
        use crate::{batching::MatchSeqState, types::AppendAck};

        let accounting = FrontendAccounting::new(MatchSeqState::from_option(None));
        let (frontend, _cmd_rx) = SessionFrontend::new(
            accounting,
            SessionAbort::new(CancellationToken::new(), "aborted", "dropped"),
            None,
            None,
            ErrorContext::default(),
        );
        frontend.accounting.lock().unwrap().last_accepted_id = 2;
        frontend
            .try_settle_ack(
                1,
                AppendAck {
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
                },
                || {},
            )
            .expect("not aborted");
        let (ack_tx, ack_rx) = ticket_channel();
        let mut ticket = SubmitTicket::from_frontend(ack_rx, &frontend);
        let inflight = VecDeque::from([InflightAppend {
            frame: Bytes::new(),
            meta: BatchMeta {
                record_count: 1,
                match_seq_num: Some(5),
            },
            settlement: BatchSettlement::Session {
                ack_tx,
                permit: None,
            },
            may_have_been_appended: false,
        }]);
        let pos = |seq_num, timestamp| Some(proto::StreamPosition { seq_num, timestamp });

        // Unsent (sent_unacked == 0) rejects unsolicited ack without mutating state.
        let valid_ack = proto::AppendAck {
            start: pos(5, 10),
            end: pos(6, 10),
            tail: pos(7, 12),
        };
        assert!(matches!(
            validate_proto_ack(valid_ack, &inflight, &frontend, 0),
            Err(AppendSessionError::Protocol(_))
        ));
        assert_eq!(inflight.len(), 1);
        assert_eq!(frontend.unacked_count(), 1);

        // Overlapping ack (`start.seq_num < prev_ack.end.seq_num`) rejects without mutating.
        let overlapping = proto::AppendAck {
            start: pos(4, 10),
            end: pos(5, 10),
            tail: pos(6, 12),
        };
        assert!(matches!(
            validate_proto_ack(overlapping, &inflight, &frontend, 1),
            Err(AppendSessionError::Protocol(_))
        ));

        // Regressing tail timestamp rejects without mutating.
        let regressing_tail_ts = proto::AppendAck {
            start: pos(5, 10),
            end: pos(6, 10),
            tail: pos(7, 11),
        };
        assert!(matches!(
            validate_proto_ack(regressing_tail_ts, &inflight, &frontend, 1),
            Err(AppendSessionError::Protocol(_))
        ));

        // Wrong start vs match_seq_num rejects without mutating.
        let wrong_match = proto::AppendAck {
            start: pos(6, 10),
            end: pos(7, 10),
            tail: pos(8, 12),
        };
        assert!(matches!(
            validate_proto_ack(wrong_match, &inflight, &frontend, 1),
            Err(AppendSessionError::Protocol(_))
        ));

        assert_eq!(inflight.len(), 1);
        assert!(ticket.try_ack().is_none());
    }
}
