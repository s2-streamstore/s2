use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::{Pin, pin},
    sync::{Arc, Mutex as StdMutex, OnceLock, Weak},
    task::{Context, Poll, Waker},
    time::Duration,
};

use bytes::Bytes;
use futures_core::FusedFuture;
use futures_util::{StreamExt, task::AtomicWaker};
use s2_api::v1::stream::{proto, s2s};
use tokio::{
    sync::{Notify, oneshot, watch},
    time::Instant,
};
use tracing::{Instrument, debug, debug_span};

use crate::{
    api::{BasinClient, ClientCloseHook, ClientCloseRegistration, Streaming},
    batching::{BatchAccumulator, Linger, MatchSeqState, RECORD_BATCH_MIN},
    cancel::CancellationToken,
    client::{H2_SEND_CHUNK_BYTES, H2SendStream, IDLE_TIMEOUT},
    error::{
        AbortedError, AppendSessionError, ConnectionLostError, ErrorContext, ProtocolError,
        SessionClosedError, TimeoutError, TransportError, ValidationError,
    },
    producer::{ProducerConfig, RecordAck},
    reconnect::AdvisedReconnects,
    retry::RetryBackoff,
    session::StreamHeaders,
    types::{
        AppendAck, AppendInput, AppendRecord, AppendRetryPolicy, BasinName, FencingToken, ONE_MIB,
        StreamConfig, StreamName,
    },
};

pub(crate) fn validate_max_unacked_bytes(max_unacked_bytes: usize) -> Result<(), ValidationError> {
    if max_unacked_bytes < ONE_MIB {
        return Err(format!("max_unacked_bytes must be at least {ONE_MIB}").into());
    }
    Ok(())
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

// ---------------------------------------------------------------------------
// Single-allocation lock-free ticket (`A6`, `A7`, `A9`)
// ---------------------------------------------------------------------------

struct TicketSlot<T> {
    outcome: OnceLock<Result<T, AppendSessionError>>,
    waker: AtomicWaker,
}

/// Two-phase ticket sender separating lock-free outcome publication from `Waker::wake` so caller
/// wakers never execute while [`SessionShared`]'s state mutex is held.
struct TicketSender<T> {
    slot: Option<Arc<TicketSlot<T>>>,
}

impl<T> TicketSender<T> {
    /// Publish the outcome into the lock-free slot and return any registered waiter's [`Waker`].
    fn publish(mut self, res: Result<T, AppendSessionError>) -> Option<Waker> {
        let slot = self.slot.take().expect("TicketSender published once");
        let _ = slot.outcome.set(res);
        slot.waker.take()
    }

    /// Publish and immediately wake waiters (must only be called outside mutexes).
    fn send(self, res: Result<T, AppendSessionError>) {
        if let Some(waker) = self.publish(res) {
            waker.wake();
        }
    }
}

impl<T> Drop for TicketSender<T> {
    fn drop(&mut self) {
        debug_assert!(
            self.slot.is_none() || std::thread::panicking(),
            "TicketSender dropped without publishing outcome"
        );
        if let Some(slot) = self.slot.take() {
            // Only reachable during a panic unwind; publish a fallback error so awaiting tickets
            // never hang indefinitely.
            let _ = slot
                .outcome
                .set(Err(AppendSessionError::Aborted(AbortedError::new(
                    "session task terminated",
                ))));
            slot.waker.wake();
        }
    }
}

fn ticket_channel<T>() -> (TicketSender<T>, Arc<TicketSlot<T>>) {
    let slot = Arc::new(TicketSlot {
        outcome: OnceLock::new(),
        waker: AtomicWaker::new(),
    });
    (
        TicketSender {
            slot: Some(slot.clone()),
        },
        slot,
    )
}

enum TicketState<T> {
    Pending(Arc<TicketSlot<T>>),
    Done(Result<T, AppendSessionError>),
}

pub(crate) struct SubmitTicket<T> {
    state: TicketState<T>,
}

impl<T: Clone> SubmitTicket<T> {
    fn new(slot: Arc<TicketSlot<T>>) -> Self {
        Self {
            state: TicketState::Pending(slot),
        }
    }

    fn resolve(&mut self) -> Option<Result<T, AppendSessionError>> {
        let TicketState::Pending(slot) = &self.state else {
            return None;
        };
        let res = slot.outcome.get()?.clone();
        self.state = TicketState::Done(res.clone());
        Some(res)
    }

    pub(crate) fn try_ack(&mut self) -> Option<Result<T, AppendSessionError>> {
        self.resolve()
    }
}

impl<T: Clone + Unpin> Future for SubmitTicket<T> {
    type Output = Result<T, AppendSessionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let TicketState::Done(outcome) = &this.state {
            return Poll::Ready(outcome.clone());
        }
        if let Some(res) = this.resolve() {
            return Poll::Ready(res);
        }
        if let TicketState::Pending(slot) = &this.state {
            slot.waker.register(cx.waker());
        }
        match this.resolve() {
            Some(res) => Poll::Ready(res),
            None => Poll::Pending,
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

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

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

// ---------------------------------------------------------------------------
// Single-mutex session state, RAII permits, and PostLock wake discipline
// ---------------------------------------------------------------------------

type WaiterTx = oneshot::Sender<Result<AppendPermit, AppendSessionError>>;

/// Deferred wakeups and handle drops collected while mutating [`SessionShared::state`].
///
/// Enforces one uniform lock discipline across the entire session layer: caller wakers and RAII
/// drops NEVER execute while any SDK mutex is held.
#[must_use]
#[derive(Default)]
struct PostLock {
    waiter_results: Vec<(WaiterTx, Result<AppendPermit, AppendSessionError>)>,
    ticket_wakes: Vec<Waker>,
    publish_acked: Option<u64>,
    notify_task: bool,
    cancel_abort: bool,
}

impl PostLock {
    fn finish(self, shared: &SessionShared) {
        for (tx, res) in self.waiter_results {
            // If `res` is `Ok(permit)` and the receiver was already dropped/closed,
            // `Err(Ok(permit))` drops `permit` here outside all locks, refunding capacity
            // automatically via `AppendPermit::drop`. If `res` is `Err(err)`, the caller receives
            // the exact `E6` failure snapshot from when the call was rejected.
            let _ = tx.send(res);
        }
        for waker in self.ticket_wakes {
            waker.wake();
        }
        if let Some(acked) = self.publish_acked {
            shared.progress.send_modify(|p| p.acked_count = acked);
        }
        if self.cancel_abort {
            shared.abort_token.cancel();
        }
        if self.notify_task {
            shared.task_notify.notify_one();
        }
    }
}

/// Deferred wakeups returned from [`ClientCloseHook::on_client_close`] so `S2::close()` finishes
/// waking session waiters strictly after releasing all client locks.
#[must_use]
pub(crate) struct ClientCloseWake {
    waiter_results: Vec<(WaiterTx, Result<AppendPermit, AppendSessionError>)>,
    abort_token: Option<CancellationToken>,
}

impl ClientCloseWake {
    pub(crate) fn finish(self) {
        for (tx, res) in self.waiter_results {
            let _ = tx.send(res);
        }
        if let Some(token) = self.abort_token {
            token.cancel();
        }
    }
}

struct PermitWaiter {
    id: u64,
    bytes: usize,
    granted: WaiterTx,
}

struct PermitsState {
    available_batches: Option<usize>,
    total_bytes: usize,
    available_bytes: usize,
    notify_on_waiter: bool,
    next_waiter_id: u64,
    waiters: VecDeque<PermitWaiter>,
}

impl PermitsState {
    fn new(count_permits: Option<usize>, bytes_permits: usize, notify_on_waiter: bool) -> Self {
        Self {
            available_batches: count_permits,
            total_bytes: bytes_permits,
            available_bytes: bytes_permits,
            notify_on_waiter,
            next_waiter_id: 0,
            waiters: VecDeque::new(),
        }
    }

    fn in_flight_bytes(&self, phase: Phase) -> usize {
        if phase.is_sealed() {
            0
        } else {
            self.total_bytes - self.available_bytes
        }
    }

    fn has_waiters(&self, phase: Phase) -> bool {
        !phase.is_sealed() && !self.waiters.is_empty()
    }

    fn can_satisfy(&self, phase: Phase, bytes: usize) -> bool {
        phase.is_open()
            && self.available_batches.is_none_or(|c| c >= 1)
            && self.available_bytes >= bytes
    }

    fn take_permit(&mut self, bytes: usize, shared: &Arc<SessionShared>) -> AppendPermit {
        let has_batch_slot = if let Some(c) = self.available_batches.as_mut() {
            *c -= 1;
            true
        } else {
            false
        };
        self.available_bytes -= bytes;
        AppendPermit {
            shared: shared.clone(),
            bytes,
            has_batch_slot,
        }
    }

    fn enqueue_waiter(&mut self, bytes: usize, granted: WaiterTx) -> (u64, bool) {
        let was_empty = self.waiters.is_empty();
        let id = self.next_waiter_id;
        self.next_waiter_id = self.next_waiter_id.wrapping_add(1);
        self.waiters.push_back(PermitWaiter { id, bytes, granted });
        (id, self.notify_on_waiter && was_empty)
    }

    fn grant_next(&mut self, phase: Phase, shared: &Arc<SessionShared>, post: &mut PostLock) {
        while let Some(front) = self.waiters.front() {
            if !self.can_satisfy(phase, front.bytes) {
                break;
            }
            let waiter = self.waiters.pop_front().expect("checked front");
            let permit = self.take_permit(waiter.bytes, shared);
            post.waiter_results.push((waiter.granted, Ok(permit)));
        }
    }

    fn release(
        &mut self,
        phase: Phase,
        bytes: usize,
        has_batch_slot: bool,
        shared: &Arc<SessionShared>,
        post: &mut PostLock,
    ) {
        if phase.is_sealed() {
            return;
        }
        if has_batch_slot && let Some(c) = self.available_batches.as_mut() {
            *c += 1;
        }
        self.available_bytes += bytes;
        self.grant_next(phase, shared, post);
    }

    fn remove_waiter(
        &mut self,
        phase: Phase,
        id: u64,
        shared: &Arc<SessionShared>,
        post: &mut PostLock,
    ) -> Option<WaiterTx> {
        if phase.is_sealed() {
            return None;
        }
        let pos = self.waiters.iter().position(|w| w.id == id)?;
        let waiter = self.waiters.remove(pos).expect("checked pos");
        self.grant_next(phase, shared, post);
        Some(waiter.granted)
    }

    fn reject_waiters(
        &mut self,
        err: AppendSessionError,
        out: &mut Vec<(WaiterTx, Result<AppendPermit, AppendSessionError>)>,
    ) {
        out.extend(
            self.waiters
                .drain(..)
                .map(|w| (w.granted, Err(err.clone()))),
        );
    }

    fn close(
        &mut self,
        err: AppendSessionError,
        out: &mut Vec<(WaiterTx, Result<AppendPermit, AppendSessionError>)>,
    ) {
        self.available_bytes = self.total_bytes;
        self.reject_waiters(err, out);
    }
}

/// Owning RAII capacity permit backed by [`SessionShared`].
///
/// Because every debited byte and batch slot lives inside an `AppendPermit`, dropping an unused,
/// rejected, or unread granted permit always refunds capacity automatically outside locks.
pub(crate) struct AppendPermit {
    shared: Arc<SessionShared>,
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
    pub(crate) fn shared(&self) -> &Arc<SessionShared> {
        &self.shared
    }

    pub(crate) fn reserved_bytes(&self) -> usize {
        self.bytes
    }

    /// Validate that `metered` fits within this reservation without mutating pool state (`A4a`).
    pub(crate) fn check_fits(
        &self,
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
        Ok(())
    }

    /// Shrink this permit to `new_bytes` while `SessionShared::state` is already locked.
    fn shrink_locked(
        &mut self,
        phase: Phase,
        new_bytes: usize,
        permits: &mut PermitsState,
        shared: &Arc<SessionShared>,
        post: &mut PostLock,
    ) {
        if new_bytes < self.bytes {
            let excess = self.bytes - new_bytes;
            self.bytes = new_bytes;
            if phase.is_sealed() {
                self.bytes = 0;
                return;
            }
            permits.available_bytes += excess;
            permits.grant_next(phase, shared, post);
        }
    }

    /// Release this permit while `SessionShared::state` is already locked.
    fn release_locked(
        mut self,
        phase: Phase,
        permits: &mut PermitsState,
        shared: &Arc<SessionShared>,
        post: &mut PostLock,
    ) {
        let bytes = std::mem::take(&mut self.bytes);
        let has_batch_slot = std::mem::take(&mut self.has_batch_slot);
        if bytes == 0 && !has_batch_slot {
            return;
        }
        permits.release(phase, bytes, has_batch_slot, shared, post);
    }

    /// Merge another byte-only permit from the same session into `self` without locking.
    fn merge(&mut self, mut other: AppendPermit) {
        debug_assert!(Arc::ptr_eq(&self.shared, &other.shared));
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
        let post = {
            let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
            let phase = state.phase;
            let mut post = PostLock::default();
            state.permits.release(
                phase,
                self.bytes,
                self.has_batch_slot,
                &self.shared,
                &mut post,
            );
            post
        };
        post.finish(&self.shared);
    }
}

struct ProducerSubmit {
    record: AppendRecord,
    record_bytes: usize,
    accepted_at: Instant,
    match_seq_num: Option<u64>,
    ack_tx: TicketSender<RecordAck>,
    permit: AppendPermit,
}

enum SessionCommand {
    Batch(InflightAppend),
    Record(ProducerSubmit),
    /// Cut marker pushed by `Producer::flush()` (`A7`, `T8`).
    FlushCut,
}

enum SessionKind {
    Append(AppendSessionConfig),
    Producer(ProducerConfig),
}

struct SessionLabels {
    op: &'static str,
    explicit_abort_msg: &'static str,
    dropped_abort_msg: &'static str,
    is_producer: bool,
}

const APPEND_LABELS: SessionLabels = SessionLabels {
    op: "append_session",
    explicit_abort_msg: "append session aborted",
    dropped_abort_msg: "append session dropped without calling close",
    is_producer: false,
};

const PRODUCER_LABELS: SessionLabels = SessionLabels {
    op: "producer",
    explicit_abort_msg: "producer aborted",
    dropped_abort_msg: "producer dropped without calling close",
    is_producer: true,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Open,
    Closing,
    /// Terminal phase; carries the abort reason when sealed by abort (`A8c`, `C12`).
    Sealed(Option<&'static str>),
}

impl Phase {
    fn is_open(self) -> bool {
        matches!(self, Self::Open)
    }

    fn is_sealed(self) -> bool {
        matches!(self, Self::Sealed(_))
    }

    fn abort_reason(self) -> Option<&'static str> {
        match self {
            Self::Sealed(reason) => reason,
            _ => None,
        }
    }
}

#[derive(Clone, Default)]
struct SessionProgress {
    acked_count: u64,
    closed: Option<Result<(), AppendSessionError>>,
}

pub(crate) struct DebugSnapshot {
    pub(crate) is_open: bool,
    pub(crate) unacked_bytes: usize,
    pub(crate) unacked_count: usize,
    pub(crate) acked_count: u64,
    pub(crate) last_ack: Option<AppendAck>,
}

struct SessionMutexState {
    phase: Phase,
    terminal_err: Option<AppendSessionError>,
    attempts_made: u32,
    last_accepted_id: u64,
    acked_count: u64,
    last_ack: Option<AppendAck>,
    match_seq: MatchSeqState,
    permits: PermitsState,
    commands: VecDeque<SessionCommand>,
}

/// Single shared state authority for both [`AppendSession`] and
/// [`Producer`](crate::producer::Producer).
///
/// Consolidates A9 accounting, FIFO capacity permits, lifecycle/abort state, and pending commands
/// behind one leaf [`StdMutex`], enforcing a strict post-lock wake/drop discipline (`PostLock`).
pub(crate) struct SessionShared {
    basin: BasinName,
    stream: StreamName,
    compression: s2s::CompressionAlgorithm,
    context: ErrorContext,
    labels: &'static SessionLabels,
    state: StdMutex<SessionMutexState>,
    task_notify: Notify,
    abort_token: CancellationToken,
    progress: watch::Sender<SessionProgress>,
}

impl ClientCloseHook for SessionShared {
    fn on_client_close(&self) -> ClientCloseWake {
        let mut post = PostLock::default();
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.abort_locked(&mut state, "client closed", &mut post);
        }
        ClientCloseWake {
            waiter_results: post.waiter_results,
            abort_token: post.cancel_abort.then(|| self.abort_token.clone()),
        }
    }
}

enum AckCommitError {
    Aborted(&'static str),
    Protocol(AppendSessionError),
}

impl SessionShared {
    fn spawn(
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        kind: SessionKind,
    ) -> Arc<Self> {
        let basin = client.name.clone();
        let compression = client.base().compression().into_api();
        let (labels, count_permits, bytes_permits, match_seq_num, batcher) = match kind {
            SessionKind::Append(cfg) => (
                &APPEND_LABELS,
                cfg.max_unacked_batches,
                cfg.max_unacked_bytes,
                None,
                None,
            ),
            SessionKind::Producer(cfg) => (
                &PRODUCER_LABELS,
                None,
                cfg.max_unacked_bytes(),
                cfg.match_seq_num(),
                Some(ProducerBatcher {
                    partial: PartialBatch::new(
                        cfg.max_batch_records(),
                        cfg.max_batch_bytes(),
                        cfg.fencing_token().cloned(),
                    ),
                    linger: Linger::new(cfg.linger()),
                }),
            ),
        };
        let context = ErrorContext::stream(labels.op, basin.as_ref(), stream.as_ref(), false);
        let (progress, _) = watch::channel(SessionProgress::default());
        let shared = Arc::new(Self {
            basin,
            stream: stream.clone(),
            compression,
            context,
            labels,
            state: StdMutex::new(SessionMutexState {
                phase: Phase::Open,
                terminal_err: None,
                attempts_made: 1,
                last_accepted_id: 0,
                acked_count: 0,
                last_ack: None,
                match_seq: MatchSeqState::from_option(match_seq_num),
                permits: PermitsState::new(count_permits, bytes_permits, labels.is_producer),
                commands: VecDeque::new(),
            }),
            task_notify: Notify::new(),
            abort_token: client.shutdown_token().child_token(),
            progress,
        });
        let span = debug_span!(
            "append_session",
            op = labels.op,
            basin = %shared.basin,
            stream = %stream,
        );
        let client_close_reg =
            client.register_client_close(Arc::downgrade(&shared) as Weak<dyn ClientCloseHook>);
        let task = AppendSessionTask {
            _client_close_reg: client_close_reg,
            client,
            stream,
            headers,
            shared: shared.clone(),
            inflight_appends: VecDeque::new(),
            batcher,
            attempt: None,
        };
        tokio::spawn(task.run().instrument(span));
        shared
    }

    pub(crate) fn spawn_producer(
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        config: ProducerConfig,
    ) -> Arc<Self> {
        Self::spawn(client, stream, headers, SessionKind::Producer(config))
    }

    pub(crate) fn basin(&self) -> &BasinName {
        &self.basin
    }

    pub(crate) fn stream(&self) -> &StreamName {
        &self.stream
    }

    pub(crate) fn context(&self) -> &ErrorContext {
        &self.context
    }

    pub(crate) fn debug_snapshot(&self) -> DebugSnapshot {
        let state = self.state.lock().unwrap();
        let unacked_count = if state.phase.is_sealed() {
            0
        } else {
            state.last_accepted_id.saturating_sub(state.acked_count) as usize
        };
        DebugSnapshot {
            is_open: state.phase.is_open(),
            unacked_bytes: state.permits.in_flight_bytes(state.phase),
            unacked_count,
            acked_count: state.acked_count,
            last_ack: state.last_ack.clone(),
        }
    }

    fn is_finished(&self) -> bool {
        self.progress.borrow().closed.is_some()
    }

    fn aborted_err(&self, reason: &'static str, attempts_made: u32) -> AppendSessionError {
        AppendSessionError::Aborted(AbortedError::new_with_context(
            reason,
            self.context.clone().with_attempts(attempts_made),
        ))
    }

    fn session_closed_err(&self, failure: Option<AppendSessionError>) -> AppendSessionError {
        AppendSessionError::SessionClosed(SessionClosedError::new_with_context(
            failure,
            self.context.clone(),
        ))
    }

    fn closed_err_locked(&self, state: &SessionMutexState) -> AppendSessionError {
        self.session_closed_err(state.terminal_err.clone())
    }

    fn closed_err_if_not_open(&self) -> Option<AppendSessionError> {
        let state = self.state.lock().unwrap();
        (!state.phase.is_open()).then(|| self.closed_err_locked(&state))
    }

    pub(crate) fn is_open(&self) -> bool {
        self.state.lock().unwrap().phase.is_open()
    }

    pub(crate) fn unacked_bytes(&self) -> usize {
        let state = self.state.lock().unwrap();
        state.permits.in_flight_bytes(state.phase)
    }

    pub(crate) fn unacked_count(&self) -> usize {
        let state = self.state.lock().unwrap();
        if state.phase.is_sealed() {
            0
        } else {
            state.last_accepted_id.saturating_sub(state.acked_count) as usize
        }
    }

    pub(crate) fn acked_count(&self) -> u64 {
        self.state.lock().unwrap().acked_count
    }

    pub(crate) fn last_ack(&self) -> Option<AppendAck> {
        self.state.lock().unwrap().last_ack.clone()
    }

    fn phase(&self) -> Phase {
        self.state.lock().unwrap().phase
    }

    fn abort_reason_or_dropped(&self) -> &'static str {
        self.phase()
            .abort_reason()
            .unwrap_or(self.labels.dropped_abort_msg)
    }

    async fn sleep_or_abort(&self, duration: Duration) -> Option<&'static str> {
        tokio::select! {
            biased;
            _ = self.abort_token.cancelled() => Some(self.abort_reason_or_dropped()),
            _ = tokio::time::sleep(duration) => None,
        }
    }

    fn set_attempts_made(&self, attempts: u32) {
        debug_assert!(attempts >= 1);
        self.state.lock().unwrap().attempts_made = attempts;
    }

    /// Run `f` under `state` if the session has not been sealed, linearizing outgoing HTTP/2
    /// writes with synchronous `abort()` and `S2::close()` (`A8c`, `T10`, `C12`).
    fn run_if_unsealed<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        let state = self.state.lock().unwrap();
        if state.phase.is_sealed() {
            return None;
        }
        Some(f())
    }

    /// Reserve capacity FIFO (`A4a`, `A4c`, `E6`).
    pub(crate) async fn reserve(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<AppendPermit, AppendSessionError> {
        struct AcquireGuard<'a> {
            shared: &'a Arc<SessionShared>,
            id: u64,
            active: bool,
        }

        impl Drop for AcquireGuard<'_> {
            fn drop(&mut self) {
                if !self.active {
                    return;
                }
                let (removed, post) = {
                    let mut state = self.shared.state.lock().unwrap();
                    let phase = state.phase;
                    let mut post = PostLock::default();
                    let removed =
                        state
                            .permits
                            .remove_waiter(phase, self.id, self.shared, &mut post);
                    (removed, post)
                };
                drop(removed);
                post.finish(self.shared);
            }
        }

        let (rx, id, notify_task) = {
            let mut state = self.state.lock().unwrap();
            if !state.phase.is_open() {
                return Err(self.closed_err_locked(&state));
            }
            if state.permits.waiters.is_empty() && state.permits.can_satisfy(state.phase, bytes) {
                return Ok(state.permits.take_permit(bytes, self));
            }
            let (tx, rx) = oneshot::channel();
            let (id, notify_task) = state.permits.enqueue_waiter(bytes, tx);
            (rx, id, notify_task)
        };
        if notify_task {
            self.task_notify.notify_one();
        }

        // Declared after `rx` so on drop/cancellation `guard` removes a still-queued waiter first,
        // then `rx` drops outside all locks and refunds any concurrently granted `AppendPermit`.
        let mut guard = AcquireGuard {
            shared: self,
            id,
            active: true,
        };

        match rx.await {
            Ok(Ok(permit)) => {
                guard.active = false;
                if let Some(err) = self.closed_err_if_not_open() {
                    drop(permit);
                    return Err(err);
                }
                Ok(permit)
            }
            Ok(Err(err)) => {
                guard.active = false;
                Err(err)
            }
            Err(_) => {
                guard.active = false;
                let state = self.state.lock().unwrap();
                Err(self.closed_err_locked(&state))
            }
        }
    }

    fn enqueue<T: Clone, S>(
        self: &Arc<Self>,
        mut permit: AppendPermit,
        metered: usize,
        claim: impl FnOnce(&mut SessionMutexState) -> Result<S, AppendSessionError>,
        build_cmd: impl FnOnce(S, AppendPermit, TicketSender<T>) -> SessionCommand,
    ) -> Result<SubmitTicket<T>, AppendSessionError> {
        let res = {
            let mut state = self.state.lock().unwrap();
            if !state.phase.is_open() {
                Err((self.closed_err_locked(&state), permit))
            } else {
                match claim(&mut state) {
                    Err(err) => Err((err, permit)),
                    Ok(claimed) => {
                        let (ack_tx, slot) = ticket_channel();
                        let phase = state.phase;
                        let mut post = PostLock::default();
                        permit.shrink_locked(phase, metered, &mut state.permits, self, &mut post);
                        state.commands.push_back(build_cmd(claimed, permit, ack_tx));
                        state.last_accepted_id += 1;
                        post.notify_task = true;
                        Ok((slot, post))
                    }
                }
            }
        };
        match res {
            Ok((slot, post)) => {
                post.finish(self);
                Ok(SubmitTicket::new(slot))
            }
            Err((err, permit)) => {
                drop(permit);
                Err(err)
            }
        }
    }

    fn accept_batch(
        self: &Arc<Self>,
        permit: AppendPermit,
        metered: usize,
        input: AppendInput,
    ) -> Result<BatchSubmitTicket, AppendSessionError> {
        permit.check_fits(metered, "batch", &self.context)?;
        if let Some(err) = self.closed_err_if_not_open() {
            return Err(err);
        }
        let (frame, meta) = encode_batch(self.compression, input);
        let ticket = self.enqueue(
            permit,
            metered,
            |_| Ok(()),
            |(), permit, ack_tx| {
                SessionCommand::Batch(InflightAppend {
                    frame,
                    meta,
                    settlement: BatchSettlement::Session { ack_tx, permit },
                    pending_since: Instant::now(),
                    may_have_been_appended: false,
                })
            },
        )?;
        Ok(BatchSubmitTicket(ticket))
    }

    pub(crate) fn accept_record(
        self: &Arc<Self>,
        permit: AppendPermit,
        record: AppendRecord,
        metered: usize,
    ) -> Result<SubmitTicket<RecordAck>, AppendSessionError> {
        permit.check_fits(metered, "record", &self.context)?;
        self.enqueue(
            permit,
            metered,
            |state| {
                // A5: check sequence-number overflow at acceptance AFTER the closed check.
                state
                    .match_seq
                    .claim_next()
                    .map_err(|e| self.context.format_validation(e).into())
            },
            |match_seq_num, permit, ack_tx| {
                SessionCommand::Record(ProducerSubmit {
                    record,
                    record_bytes: metered,
                    accepted_at: Instant::now(),
                    match_seq_num,
                    ack_tx,
                    permit,
                })
            },
        )
    }

    pub(crate) async fn flush(&self) -> Result<(), AppendSessionError> {
        let (target_id, notify_task) = {
            let mut state = self.state.lock().unwrap();
            let target_id = state.last_accepted_id;
            // Ack publication happens under `state` before `acked_count` advances, so
            // `acked_count >= target_id` guarantees every covered ticket is already settled
            // (`A7`, `A9`).
            if state.acked_count >= target_id {
                return Ok(());
            }
            let notify = if self.labels.is_producer
                && !state.phase.is_sealed()
                && !matches!(state.commands.back(), Some(SessionCommand::FlushCut))
            {
                state.commands.push_back(SessionCommand::FlushCut);
                true
            } else {
                false
            };
            (target_id, notify)
        };
        if notify_task {
            self.task_notify.notify_one();
        }

        let mut rx = self.progress.subscribe();
        let guard = rx
            .wait_for(|p| p.acked_count >= target_id || p.closed.is_some())
            .await
            .expect("progress watch owned by SessionShared");
        if guard.acked_count >= target_id {
            return Ok(());
        }
        match guard.closed.as_ref().expect("wait_for guarantees closed") {
            Err(err) => Err(err.clone()),
            Ok(()) => {
                debug_assert!(
                    false,
                    "session closed cleanly before accepted flush target was acked"
                );
                let state = self.state.lock().unwrap();
                Err(self.closed_err_locked(&state))
            }
        }
    }

    async fn wait_closed(&self) -> Result<(), AppendSessionError> {
        let mut rx = self.progress.subscribe();
        let guard = rx
            .wait_for(|p| p.closed.is_some())
            .await
            .expect("progress watch owned by SessionShared");
        guard
            .closed
            .as_ref()
            .expect("wait_for guarantees Some")
            .clone()
    }

    fn start_close(&self) {
        let post = {
            let mut state = self.state.lock().unwrap();
            if state.phase.is_open() {
                let mut post = PostLock::default();
                let closed_err = self.closed_err_locked(&state);
                if state.last_accepted_id == state.acked_count {
                    // A8a: nothing pending -> seal cleanly immediately and zero held permits.
                    state.phase = Phase::Sealed(None);
                    state.permits.close(closed_err, &mut post.waiter_results);
                } else {
                    state.phase = Phase::Closing;
                    state
                        .permits
                        .reject_waiters(closed_err, &mut post.waiter_results);
                }
                post.notify_task = true;
                Some(post)
            } else {
                None
            }
        };
        if let Some(post) = post {
            post.finish(self);
        }
    }

    pub(crate) async fn close(&self) -> Result<(), AppendSessionError> {
        self.start_close();
        self.wait_closed().await
    }

    /// Synchronously seal the session on abort (`A8c`, `C12`).
    fn abort_locked(
        &self,
        state: &mut SessionMutexState,
        reason: &'static str,
        post: &mut PostLock,
    ) -> bool {
        if state.phase.is_sealed() {
            return false;
        }
        state.phase = Phase::Sealed(Some(reason));
        if state.last_accepted_id > state.acked_count {
            state.terminal_err = Some(self.aborted_err(reason, state.attempts_made));
        }
        let closed_err = self.closed_err_locked(state);
        state.permits.close(closed_err, &mut post.waiter_results);
        post.cancel_abort = true;
        post.notify_task = true;
        true
    }

    /// Abort the session (`A8c`). Synchronously linearizes with `try_settle_ack`, outgoing writes,
    /// and `seal()` under `state`, closes permits so A9 counters drop to `0` immediately, and
    /// dispatches all caller/worker notifications strictly outside the lock (`T10`).
    pub(crate) fn abort(&self, explicit: bool) {
        let post = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let msg = if explicit {
                self.labels.explicit_abort_msg
            } else {
                self.labels.dropped_abort_msg
            };
            let mut post = PostLock::default();
            if !self.abort_locked(&mut state, msg, &mut post) {
                return;
            }
            post
        };
        post.finish(self);
    }

    /// Atomically validate monotonicity and commit a validated ack (`A1`, `A8a`, `A8c`, `A9`),
    /// rejecting any ack after sealing and firing all ticket/permit/flush wakes strictly after
    /// unlocking.
    fn try_settle_ack(
        self: &Arc<Self>,
        count: usize,
        ack: AppendAck,
        on_commit: impl FnOnce(&mut SessionMutexState, &mut PostLock),
    ) -> Result<(), AckCommitError> {
        let post = {
            let mut state = self.state.lock().unwrap();
            if state.phase.is_sealed() {
                return Err(AckCommitError::Aborted(
                    state
                        .phase
                        .abort_reason()
                        .unwrap_or(self.labels.dropped_abort_msg),
                ));
            }
            if let Some(ref prev) = state.last_ack {
                ack.validate_monotonic(prev).map_err(|e| {
                    AckCommitError::Protocol(AppendSessionError::Protocol(
                        e.with_context(&self.context),
                    ))
                })?;
            }
            state.acked_count += count as u64;
            state.last_ack = Some(ack);
            state.attempts_made = 1;
            let mut post = PostLock::default();
            on_commit(&mut state, &mut post);
            post.publish_acked = Some(state.acked_count);
            if state.phase == Phase::Closing && state.acked_count == state.last_accepted_id {
                // A8a: final ack completes clean close atomically and zeroes held permits.
                state.phase = Phase::Sealed(None);
                let closed_err = self.closed_err_locked(&state);
                state.permits.close(closed_err, &mut post.waiter_results);
            }
            post
        };
        post.finish(self);
        Ok(())
    }

    /// Phase 1 of session settlement (`A8`, `A9`): atomically drain commands and seal if not
    /// already sealed by synchronous `abort()`, idle `close()`, or final-ack close, dispatching
    /// wakes outside the lock. Poison-safe for `Drop for AppendSessionTask`.
    fn seal(
        &self,
        sealed_phase: Phase,
        compute_unsealed: impl FnOnce(
            &SessionMutexState,
        )
            -> (Option<AppendSessionError>, Option<AppendSessionError>),
    ) -> (
        VecDeque<SessionCommand>,
        u64,
        Option<AppendSessionError>,
        Option<AppendSessionError>,
    ) {
        let (res, post) = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let queued = std::mem::take(&mut state.commands);
            let acked = state.acked_count;
            let mut post = PostLock::default();
            let (session_failure, final_err) = if state.phase.is_sealed() {
                let failure = state.terminal_err.clone();
                (failure.clone(), failure)
            } else {
                let (session_failure, final_err) = compute_unsealed(&state);
                state.phase = sealed_phase;
                state.terminal_err = session_failure.clone();
                let closed_err = self.closed_err_locked(&state);
                state.permits.close(closed_err, &mut post.waiter_results);
                (session_failure, final_err)
            };
            ((queued, acked, session_failure, final_err), post)
        };
        post.finish(self);
        res
    }

    /// Phase 2 of session settlement (`A7`, `A8a`): publish final acked count and `close()` result
    /// AFTER every covered ticket has settled.
    fn finish(&self, acked: u64, session_failure: Option<AppendSessionError>) {
        let close_result = match session_failure {
            Some(err) => Err(err),
            None => Ok(()),
        };
        self.progress.send_modify(|p| {
            p.acked_count = acked;
            p.closed = Some(close_result);
        });
    }
}

// ---------------------------------------------------------------------------
// Public `AppendSession` & `BatchSubmitPermit`
// ---------------------------------------------------------------------------

/// A session for high-throughput appending with backpressure control. It can be created from
/// [`append_session`](crate::S2Stream::append_session).
///
/// Supports pipelining multiple [`AppendInput`]s while preserving submission order. Opening a
/// session sends no request until the first batch is submitted.
#[must_use = "append sessions do nothing unless batches are submitted"]
pub struct AppendSession {
    shared: Arc<SessionShared>,
}

impl fmt::Debug for AppendSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snap = self.shared.debug_snapshot();
        f.debug_struct("AppendSession")
            .field("basin", &self.shared.basin)
            .field("stream", &self.shared.stream)
            .field("is_open", &snap.is_open)
            .field("unacked_bytes", &snap.unacked_bytes)
            .field("unacked_batches", &snap.unacked_count)
            .field("acked_batches", &snap.acked_count)
            .field("last_ack", &snap.last_ack)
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
        Self {
            shared: SessionShared::spawn(client, stream, headers, SessionKind::Append(config)),
        }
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
            .map_err(|e| self.shared.context.format_validation(e))?;
        let bytes = input.metered_bytes();
        let append_permit = self.shared.reserve(bytes).await?;
        BatchSubmitPermit { append_permit }.submit_validated(input, bytes)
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
        validate_reserve_bytes(bytes, ONE_MIB, &self.shared.context)?;
        let append_permit = self.shared.reserve(bytes).await?;
        Ok(BatchSubmitPermit { append_permit })
    }

    /// Return whether the session is open and accepting new batches.
    ///
    /// Returns `false` once [`close`](Self::close) has been called or the session has closed,
    /// failed, or been aborted.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.shared.is_open()
    }

    /// Return the number of metered bytes currently reserved or awaiting acknowledgement.
    ///
    /// Includes bytes held by outstanding [`BatchSubmitPermit`]s while the session is unclosed as
    /// well as submitted batches that have not yet settled. Immediately drops to `0` when the
    /// session closes.
    #[must_use]
    pub fn unacked_bytes(&self) -> usize {
        self.shared.unacked_bytes()
    }

    /// Return the number of submitted batches currently awaiting an outcome.
    ///
    /// Incremented when a batch is accepted and decremented whenever it settles (acknowledged,
    /// failed, or aborted), returning to `0` once all submitted batches have settled.
    #[must_use]
    pub fn unacked_batches(&self) -> usize {
        self.shared.unacked_count()
    }

    /// Return the cumulative number of batches durably acknowledged by this session.
    ///
    /// Retained after the session closes.
    #[must_use]
    pub fn acked_batches(&self) -> u64 {
        self.shared.acked_count()
    }

    /// Return the most recent durably acknowledged [`AppendAck`], if any.
    ///
    /// Retained after the session closes.
    #[must_use]
    pub fn last_ack(&self) -> Option<AppendAck> {
        self.shared.last_ack()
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
        self.shared.flush().await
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
        self.shared.close().await
    }

    /// Immediately abort the session without waiting for unacknowledged batches.
    ///
    /// Equivalent to dropping the session early while keeping the handle alive (for example, when
    /// the handle is shared behind an `Arc`). Batches that may have been appended fail with
    /// [`AbortedError`], and other pending batches fail with [`SessionClosedError`]. Calling
    /// `abort()` after the session has already closed is a no-op.
    pub fn abort(&self) {
        self.shared.abort(true);
    }
}

impl Drop for AppendSession {
    fn drop(&mut self) {
        self.shared.abort(false);
    }
}

/// A permit to submit a batch after reserving capacity.
#[must_use = "a permit reserves session capacity; call `.submit(...)` to send the batch"]
pub struct BatchSubmitPermit {
    append_permit: AppendPermit,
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
            .map_err(|e| self.append_permit.shared().context.format_validation(e))?;
        let metered = input.metered_bytes();
        self.submit_validated(input, metered)
    }

    fn submit_validated(
        self,
        input: AppendInput,
        metered: usize,
    ) -> Result<BatchSubmitTicket, AppendSessionError> {
        self.append_permit
            .shared()
            .clone()
            .accept_batch(self.append_permit, metered, input)
    }
}

// ---------------------------------------------------------------------------
// Batching & single-task worker (`AppendSession` + `Producer`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct BatchMeta {
    record_count: u64,
    match_seq_num: Option<u64>,
}

fn encode_batch(compression: s2s::CompressionAlgorithm, input: AppendInput) -> (Bytes, BatchMeta) {
    // Every A2-validated batch (<= 1 MiB) fits well within the 16 MiB S2S frame ceiling, and
    // compressing into a Vec is infallible.
    let meta = BatchMeta {
        record_count: input.records().len() as u64,
        match_seq_num: input.match_seq_num(),
    };
    let api_input = input.into_proto();
    let frame = s2s::SessionMessage::regular(compression, &api_input)
        .expect("validated append batch fits within s2s frame limits")
        .encode();
    (frame, meta)
}

enum BatchSettlement {
    Session {
        ack_tx: TicketSender<AppendAck>,
        permit: AppendPermit,
    },
    Producer {
        ack_txs: Vec<TicketSender<RecordAck>>,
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

    fn publish_ok_locked(
        self,
        phase: Phase,
        ack: AppendAck,
        permits: &mut PermitsState,
        shared: &Arc<SessionShared>,
        post: &mut PostLock,
    ) {
        match self {
            Self::Session { ack_tx, permit } => {
                permit.release_locked(phase, permits, shared, post);
                post.ticket_wakes.extend(ack_tx.publish(Ok(ack)));
            }
            Self::Producer { ack_txs, permit } => {
                permit.release_locked(phase, permits, shared, post);
                post.ticket_wakes
                    .extend(
                        ack_txs
                            .into_iter()
                            .enumerate()
                            .filter_map(|(offset, ack_tx)| {
                                let seq_num = ack.start.seq_num + offset as u64;
                                ack_tx.publish(Ok(RecordAck::new(seq_num, ack.clone())))
                            }),
                    );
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
    /// Instant when this batch became pending in the append session (`T7c`).
    pending_since: Instant,
    /// Whether this batch was `Sent` during an attempt that ended with an indefinite error
    /// (including an active attempt ended by an abort) (`Terms`, `A6a`, `E5`).
    may_have_been_appended: bool,
}

struct PartialBatch {
    acc: BatchAccumulator,
    permit: Option<AppendPermit>,
    ack_txs: Vec<TicketSender<RecordAck>>,
}

impl PartialBatch {
    fn new(
        max_batch_records: usize,
        max_batch_bytes: usize,
        fencing_token: Option<FencingToken>,
    ) -> Self {
        Self {
            acc: BatchAccumulator::with_capacity(
                max_batch_records,
                max_batch_bytes,
                fencing_token,
                0,
            ),
            permit: None,
            ack_txs: Vec::new(),
        }
    }

    fn push(&mut self, sub: ProducerSubmit) {
        self.acc
            .push(sub.record, sub.record_bytes, sub.match_seq_num);
        match &mut self.permit {
            Some(existing) => existing.merge(sub.permit),
            None => self.permit = Some(sub.permit),
        }
        self.ack_txs.push(sub.ack_tx);
    }

    fn take(&mut self) -> Option<(AppendInput, Vec<TicketSender<RecordAck>>, AppendPermit)> {
        if self.acc.is_empty() {
            return None;
        }
        let input = self.acc.take();
        let ack_txs = std::mem::take(&mut self.ack_txs);
        let permit = self
            .permit
            .take()
            .expect("non-empty PartialBatch must hold a permit");
        Some((input, ack_txs, permit))
    }

    fn drain_acks(&mut self) -> Vec<TicketSender<RecordAck>> {
        self.acc.clear();
        self.permit = None;
        std::mem::take(&mut self.ack_txs)
    }
}

struct ProducerBatcher {
    partial: PartialBatch,
    linger: Linger,
}

fn cut_partial_batch(
    batcher: &mut ProducerBatcher,
    inflight: &mut VecDeque<InflightAppend>,
    compression: s2s::CompressionAlgorithm,
) {
    batcher.linger.disarm();
    let Some((input, ack_txs, permit)) = batcher.partial.take() else {
        return;
    };
    let (frame, meta) = encode_batch(compression, input);
    inflight.push_back(InflightAppend {
        frame,
        meta,
        settlement: BatchSettlement::Producer { ack_txs, permit },
        pending_since: Instant::now(),
        may_have_been_appended: false,
    });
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
        shared: &SessionShared,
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
        let Some(send_res) = shared.run_if_unsealed(|| {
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
    Error {
        err: AppendSessionError,
        /// `false` for unconditional failures (`T7c` watchdog timeout, `A1` ack-validation
        /// `ProtocolError`) that are never dropped under `T9`.
        t9_droppable: bool,
    },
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
    Failed(AppendSessionError),
    Aborted(&'static str),
}

enum DrainStatus {
    Continue { grew_inflight: bool },
    Aborted(&'static str),
    CleanClose,
}

struct AppendSessionTask {
    _client_close_reg: ClientCloseRegistration,
    client: BasinClient,
    stream: StreamName,
    headers: StreamHeaders,
    shared: Arc<SessionShared>,
    inflight_appends: VecDeque<InflightAppend>,
    batcher: Option<ProducerBatcher>,
    attempt: Option<Attempt>,
}

impl Drop for AppendSessionTask {
    fn drop(&mut self) {
        if self.shared.is_finished() {
            return;
        }
        if let Some(attempt) = self.attempt.take() {
            let (_, unacked_sent) = attempt.end();
            self.mark_sent_may_have_been_appended(unacked_sent);
        }
        let reason = self
            .shared
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .phase
            .abort_reason()
            .unwrap_or(self.shared.labels.explicit_abort_msg);
        self.close_session(CloseCause::Aborted(reason));
    }
}

impl AppendSessionTask {
    fn mark_sent_may_have_been_appended(&mut self, unacked_sent: usize) {
        for append in self.inflight_appends.iter_mut().take(unacked_sent) {
            append.may_have_been_appended = true;
        }
    }

    fn cut_partial_batch(&mut self) {
        if let Some(ref mut batcher) = self.batcher {
            cut_partial_batch(batcher, &mut self.inflight_appends, self.shared.compression);
        }
    }

    fn push_producer_record(&mut self, sub: ProducerSubmit) {
        let b = self
            .batcher
            .as_mut()
            .expect("Record command requires ProducerBatcher");
        let compression = self.shared.compression;
        if !b.partial.acc.is_empty()
            && ((!b.linger.is_zero() && b.linger.elapsed_at(sub.accepted_at))
                || b.partial.acc.would_overflow(sub.record_bytes))
        {
            cut_partial_batch(b, &mut self.inflight_appends, compression);
        }
        let accepted_at = sub.accepted_at;
        let was_empty = b.partial.acc.is_empty();
        b.partial.push(sub);
        if b.partial.acc.is_full() {
            cut_partial_batch(b, &mut self.inflight_appends, compression);
        } else if was_empty {
            b.linger.arm_at(accepted_at);
        }
    }

    /// Drain all queued commands in FIFO order (`A4b`, `A5`, `A5a`, `A7`, `A8a`) in a single
    /// mutex acquisition.
    fn drain_commands(&mut self) -> DrainStatus {
        let was_empty = self.inflight_appends.is_empty();
        let (cmds, closing, has_waiters) = {
            let mut state = self.shared.state.lock().unwrap();
            match state.phase {
                Phase::Sealed(Some(reason)) => return DrainStatus::Aborted(reason),
                Phase::Sealed(None) => {
                    debug_assert!(
                        self.inflight_appends.is_empty()
                            && self
                                .batcher
                                .as_ref()
                                .is_none_or(|b| b.partial.acc.is_empty())
                    );
                    return DrainStatus::CleanClose;
                }
                phase => (
                    std::mem::take(&mut state.commands),
                    !phase.is_open(),
                    state.permits.has_waiters(phase),
                ),
            }
        };

        for cmd in cmds {
            match cmd {
                SessionCommand::Batch(append) => self.inflight_appends.push_back(append),
                SessionCommand::Record(sub) => self.push_producer_record(sub),
                SessionCommand::FlushCut => self.cut_partial_batch(),
            }
        }

        // After draining all accepted commands:
        // - If closing or `linger == 0`, cut any lingering partial batch immediately.
        // - `A5a`: if a caller is waiting for capacity and no batch is currently in flight, flush
        //   the lingering partial batch immediately to prevent a linger deadlock.
        if let Some(ref mut b) = self.batcher
            && !b.partial.acc.is_empty()
            && (closing || b.linger.is_zero() || (self.inflight_appends.is_empty() && has_waiters))
        {
            cut_partial_batch(b, &mut self.inflight_appends, self.shared.compression);
        }

        DrainStatus::Continue {
            grew_inflight: was_empty && !self.inflight_appends.is_empty(),
        }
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
            if let Some(reason) = self.shared.phase().abort_reason() {
                return CloseCause::Aborted(reason);
            }

            // Lazy open (`A3`, `T6`): do not open a request until a batch is ready to send.
            if self.inflight_appends.is_empty()
                && let Some(cause) = self.wait_for_work().await
            {
                return cause;
            }

            let attempt_num = retry_backoff.attempt_number();
            self.shared.set_attempts_made(attempt_num);
            debug!(
                attempt = attempt_num,
                inflight = self.inflight_appends.len(),
                "opening append session request"
            );
            let result = self.run_attempt(&mut advised_reconnects, attempt_num).await;

            match result {
                AttemptResult::Closed => {
                    return CloseCause::Clean;
                }
                AttemptResult::Ended(reason) => {
                    retry_backoff.reset();
                    self.shared.set_attempts_made(1);
                    debug!(
                        reason,
                        inflight = self.inflight_appends.len(),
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
                    self.mark_sent_may_have_been_appended(unacked_sent);
                    return CloseCause::Aborted(reason);
                }
                AttemptResult::Error {
                    mut err,
                    made_progress,
                    unacked_sent,
                } => {
                    if made_progress {
                        retry_backoff.reset();
                    }

                    if err.is_server_draining() && made_progress {
                        self.shared.set_attempts_made(1);
                        debug!(
                            inflight = self.inflight_appends.len(),
                            "reconnecting append session while server drains"
                        );
                        continue;
                    }

                    // E3 / Terms: ConnectionLostError is definite if no batch was in flight.
                    err = err.mark_unsent_connection_lost(unacked_sent == 0);

                    let attempts = retry_backoff.attempt_number();
                    self.shared.set_attempts_made(attempts);
                    let err =
                        err.with_context(&self.shared.context.clone().with_attempts(attempts));
                    let attempt_may_have_side_effects =
                        unacked_sent > 0 && !err.has_no_side_effects();

                    // Terms: mark every batch Sent in an attempt ending with an indefinite error.
                    if attempt_may_have_side_effects {
                        self.mark_sent_may_have_been_appended(unacked_sent);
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
                        if let Some(reason) = self.shared.sleep_or_abort(backoff).await {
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
                        return CloseCause::Failed(err);
                    }
                }
            }
        }
    }

    async fn wait_for_work(&mut self) -> Option<CloseCause> {
        let shared = self.shared.clone();
        loop {
            let notified = shared.task_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            match self.drain_commands() {
                DrainStatus::Aborted(reason) => return Some(CloseCause::Aborted(reason)),
                DrainStatus::CleanClose => return Some(CloseCause::Clean),
                DrainStatus::Continue { .. } => {}
            }
            if !self.inflight_appends.is_empty() {
                return None;
            }

            let linger_active = self.batcher.as_ref().is_some_and(|b| b.linger.is_armed());
            let wait_linger = async {
                if let Some(ref mut batcher) = self.batcher {
                    batcher.linger.wait().await;
                }
            };
            tokio::select! {
                biased;
                _ = shared.abort_token.cancelled() => {
                    return Some(CloseCause::Aborted(shared.abort_reason_or_dropped()));
                }
                _ = notified => {}
                _ = wait_linger, if linger_active => {
                    self.cut_partial_batch();
                    if !self.inflight_appends.is_empty() {
                        return None;
                    }
                }
            }
        }
    }

    /// Unified session settlement (`A6a`, `A7`, `A8`, `A9`, `E5`).
    fn close_session(&mut self, cause: CloseCause) {
        let sealed_phase = match &cause {
            CloseCause::Aborted(reason) => Phase::Sealed(Some(reason)),
            CloseCause::Clean | CloseCause::Failed(_) => Phase::Sealed(None),
        };
        let (queued, settled, session_failure, final_err) =
            self.shared.seal(sealed_phase, |state| match cause {
                CloseCause::Clean => (None, None),
                CloseCause::Failed(err) => {
                    let any_mhba = self
                        .inflight_appends
                        .iter()
                        .any(|a| a.may_have_been_appended);
                    let failure = err.clone().wrap_if_may_have_been_appended(any_mhba);
                    (Some(failure), Some(err))
                }
                CloseCause::Aborted(reason) => {
                    if state.last_accepted_id > state.acked_count {
                        let aborted = self.shared.aborted_err(reason, state.attempts_made);
                        (Some(aborted.clone()), Some(aborted))
                    } else {
                        (None, None)
                    }
                }
            });

        debug!(
            failed = session_failure.is_some(),
            inflight = self.inflight_appends.len(),
            "closing append session"
        );

        let closed_err = self.shared.session_closed_err(session_failure.clone());

        if let Some(final_err) = final_err {
            let is_definite = final_err.has_no_side_effects();
            // A6a 4-row table (Acked already settled earlier):
            // - May have been appended -> Indefinite(E) if E is definite; else E
            // - Oldest pending batch in AppendSession, when E is definite -> E
            // - Any other -> SessionClosedError (never wrapped in IndefiniteAppendError, E5)
            for (i, append) in self.inflight_appends.drain(..).enumerate() {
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
            debug_assert!(self.inflight_appends.is_empty());
        }

        if let Some(ref mut batcher) = self.batcher {
            for ack_tx in batcher.partial.drain_acks() {
                ack_tx.send(Err(closed_err.clone()));
            }
        }

        for cmd in queued {
            match cmd {
                SessionCommand::Batch(append) => append.settlement.settle_err(closed_err.clone()),
                SessionCommand::Record(sub) => {
                    drop(sub.permit);
                    sub.ack_tx.send(Err(closed_err.clone()));
                }
                SessionCommand::FlushCut => {}
            }
        }

        self.shared.finish(settled, session_failure);
    }

    async fn run_attempt(
        &mut self,
        advised_reconnects: &mut AdvisedReconnects,
        attempt_num: u32,
    ) -> AttemptResult {
        let connect_fut = self.client.append_session(
            self.shared.labels.op,
            &self.stream,
            &self.headers,
            attempt_num,
        );

        let (acks, send_stream) = tokio::select! {
            biased;
            _ = self.shared.abort_token.cancelled() => {
                return AttemptResult::Aborted {
                    reason: self.shared.abort_reason_or_dropped(),
                    unacked_sent: 0,
                };
            }
            res = connect_fut => match res {
                Ok(pair) => pair,
                Err(err) => {
                    if let Some(reason) = self.shared.phase().abort_reason() {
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

        self.attempt = Some(Attempt::new(
            acks,
            send_stream,
            self.client.base().request_timeout(),
        ));
        let exit = self.drive_attempt(advised_reconnects).await;
        let (acked, sent_unacked) = self.attempt.take().expect("attempt active").end();
        self.classify_exit(exit, acked, sent_unacked)
    }

    async fn drive_attempt(&mut self, advised_reconnects: &mut AdvisedReconnects) -> AttemptExit {
        let notify_shared = self.shared.clone();
        let mut timer = pin!(tokio::time::sleep(Duration::ZERO));
        let mut armed_deadline: Option<Instant> = None;

        loop {
            let notified = notify_shared.task_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            match self.drain_commands() {
                DrainStatus::Aborted(reason) => return AttemptExit::Aborted(reason),
                DrainStatus::CleanClose => return AttemptExit::CloseComplete,
                DrainStatus::Continue { grew_inflight } => {
                    if grew_inflight {
                        // T7c: start the watchdog at the later of when the attempt became idle
                        // (last ack) and when the new oldest batch became pending, so delayed
                        // worker polling never grants an extra full timeout interval.
                        let oldest_since = self
                            .inflight_appends
                            .front()
                            .expect("grew_inflight implies non-empty")
                            .pending_since;
                        let attempt = self.attempt.as_mut().expect("attempt active");
                        attempt.phase_since = attempt.phase_since.max(oldest_since);
                    }
                }
            }

            let Self {
                shared,
                inflight_appends,
                batcher,
                attempt,
                ..
            } = self;
            let linger_active = batcher.as_ref().is_some_and(|b| b.linger.is_armed());
            let attempt = attempt.as_mut().expect("attempt active");

            if attempt.draining_for_reconnect && attempt.sent_unacked() == 0 {
                // T6a: every batch in flight on the advised request is acknowledged — hand over
                // immediately without waiting for trailing EOF.
                return AttemptExit::Ended("reconnect advised");
            }
            if !attempt.send_stream.is_open()
                && !attempt.draining_for_reconnect
                && inflight_appends.is_empty()
            {
                return AttemptExit::Ended("idle send stream closed");
            }

            let desired_deadline = if inflight_appends.is_empty() {
                attempt.phase_since.checked_add(IDLE_TIMEOUT)
            } else {
                attempt.oldest_deadline()
            };
            if armed_deadline != desired_deadline {
                if let Some(dl) = desired_deadline {
                    timer.as_mut().reset(dl);
                }
                armed_deadline = desired_deadline;
            }

            let write_want = attempt.next_write_want(inflight_appends);
            let wait_linger = async {
                if let Some(batcher) = batcher.as_mut() {
                    batcher.linger.wait().await;
                }
            };

            tokio::select! {
                biased;

                _ = shared.abort_token.cancelled() => {
                    return AttemptExit::Aborted(shared.abort_reason_or_dropped());
                }

                // Process incoming acks / terminal errors / EOF ahead of timers and writes (`T10`).
                frame = attempt.acks.next() => {
                    // A8a / A8c / T10: if already sealed cleanly or by abort, end immediately and
                    // ignore any trailing frame rather than failing with ProtocolError.
                    match shared.phase() {
                        Phase::Sealed(None) => return AttemptExit::CloseComplete,
                        Phase::Sealed(Some(reason)) => return AttemptExit::Aborted(reason),
                        Phase::Open | Phase::Closing => {}
                    }
                    match frame {
                        Some(Ok(frame)) => {
                            let ack = match validate_proto_ack(
                                frame.msg,
                                inflight_appends,
                                shared,
                                attempt.sent_unacked(),
                            ) {
                                Ok(ack) => ack,
                                Err(err) => {
                                    if let Some(reason) = shared.phase().abort_reason() {
                                        return AttemptExit::Aborted(reason);
                                    }
                                    return AttemptExit::Error {
                                        err,
                                        t9_droppable: false,
                                    };
                                }
                            };

                            match apply_validated_ack(
                                shared,
                                inflight_appends,
                                ack,
                                frame.reconnect_advised,
                                attempt,
                                advised_reconnects,
                            ) {
                                Ok(()) => {}
                                Err(AckCommitError::Aborted(reason)) => {
                                    return AttemptExit::Aborted(reason);
                                }
                                Err(AckCommitError::Protocol(err)) => {
                                    return AttemptExit::Error {
                                        err,
                                        t9_droppable: false,
                                    };
                                }
                            }
                        }
                        Some(Err(err)) => {
                            if let Some(reason) = shared.phase().abort_reason() {
                                return AttemptExit::Aborted(reason);
                            }
                            return AttemptExit::Error {
                                err,
                                t9_droppable: true,
                            };
                        }
                        None => {
                            if let Some(reason) = shared.phase().abort_reason() {
                                return AttemptExit::Aborted(reason);
                            }
                            return AttemptExit::CleanEnd;
                        }
                    }
                }

                _ = &mut timer, if armed_deadline.is_some() => {
                    if inflight_appends.is_empty() {
                        return AttemptExit::Ended("idle timeout");
                    }
                    if let Some(reason) = shared.phase().abort_reason() {
                        return AttemptExit::Aborted(reason);
                    }
                    if let Some(dl) = attempt.oldest_deadline()
                        && dl > Instant::now()
                    {
                        timer.as_mut().reset(dl);
                        armed_deadline = Some(dl);
                        continue;
                    }
                    attempt.acks.retire_connection();
                    return AttemptExit::Error {
                        err: AppendSessionError::Timeout(TimeoutError::new_with_context(
                            attempt.timeout_detail(),
                            shared.context.clone(),
                        )),
                        t9_droppable: false,
                    };
                }

                _ = wait_linger, if linger_active => {
                    let was_empty = inflight_appends.is_empty();
                    if let Some(batcher) = batcher.as_mut() {
                        cut_partial_batch(batcher, inflight_appends, shared.compression);
                    }
                    if was_empty && !inflight_appends.is_empty() {
                        attempt.phase_since = Instant::now();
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
                            if !attempt.write_chunk(cap, inflight_appends, shared) {
                                return AttemptExit::Aborted(shared.abort_reason_or_dropped());
                            }
                        }
                        Ok(None) | Err(_) => {
                            attempt.stop_sending();
                        }
                    }
                }

                _ = notified => {}
            }
        }
    }

    /// Single `T9` decision table for established attempt exits, using the exact `(acked,
    /// sent_unacked)` fixed atomically by [`Attempt::end`] (`T10`).
    fn classify_exit(&self, exit: AttemptExit, acked: usize, sent_unacked: usize) -> AttemptResult {
        let made_progress = acked > 0;
        debug_assert!(
            !self.inflight_appends.is_empty() || (made_progress && sent_unacked == 0),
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
            AttemptExit::Error { err, t9_droppable } => {
                if t9_droppable && drop_under_t9 && !matches!(err, AppendSessionError::Protocol(_))
                {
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
                            self.shared.context.clone(),
                        ),
                    ))
                }
            }
        }
    }
}

fn apply_validated_ack(
    shared: &Arc<SessionShared>,
    inflight_appends: &mut VecDeque<InflightAppend>,
    ack: AppendAck,
    reconnect_advised: bool,
    attempt: &mut Attempt,
    advised_reconnects: &mut AdvisedReconnects,
) -> Result<(), AckCommitError> {
    let ack_count = inflight_appends
        .front()
        .expect("inflight front checked during validation")
        .settlement
        .ack_count();
    shared.try_settle_ack(ack_count, ack.clone(), |state, post| {
        let InflightAppend { settlement, .. } = inflight_appends
            .pop_front()
            .expect("inflight front checked during validation");
        attempt.on_valid_ack();

        // T6a: stop starting new batches (and half-close if no partial frame is in progress)
        // BEFORE settling the advice-carrying ack's tickets.
        if reconnect_advised
            && !attempt.draining_for_reconnect
            && advised_reconnects.should_reconnect()
        {
            advised_reconnects.record();
            attempt.start_draining_for_reconnect();
        }

        // Release permit capacity and publish ticket outcomes under `state`, deferring caller
        // wakers into `post` until after unlocking (`A7`, `A8c`, `A9`).
        settlement.publish_ok_locked(state.phase, ack, &mut state.permits, shared, post);
    })
}

fn validate_proto_ack(
    proto_ack: proto::AppendAck,
    inflight: &VecDeque<InflightAppend>,
    shared: &SessionShared,
    sent_unacked: usize,
) -> Result<AppendAck, AppendSessionError> {
    if sent_unacked == 0 {
        return Err(AppendSessionError::Protocol(
            ProtocolError::new_with_context(
                "received ack for a batch that was not sent on this attempt",
                shared.context.clone(),
            ),
        ));
    }

    let front = inflight
        .front()
        .expect("sent_unacked > 0 implies inflight_appends is non-empty");

    AppendAck::try_from_proto(proto_ack, front.meta.record_count, front.meta.match_seq_num)
        .map_err(|e| e.with_context(&shared.context).into())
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
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex as StdMutex},
    };

    use futures_util::{FutureExt, poll};
    use http::StatusCode;
    use s2_api::v1::stream::s2s;
    use tokio::sync::{Notify, watch};

    use super::{
        APPEND_LABELS, AppendSessionError, MatchSeqState, PermitsState, Phase, PostLock,
        SessionMutexState, SessionProgress, SessionShared, should_retry_append_session,
    };
    use crate::{
        cancel::CancellationToken,
        error::{ErrorContext, ServerError},
        types::{AppendRetryPolicy, BasinName, StreamName},
    };

    fn test_shared(count_permits: Option<usize>, bytes_permits: usize) -> Arc<SessionShared> {
        let basin: BasinName = "test-basin".parse().unwrap();
        let stream: StreamName = "test-stream".parse().unwrap();
        let (progress, _) = watch::channel(SessionProgress::default());
        Arc::new(SessionShared {
            basin,
            stream,
            compression: s2s::CompressionAlgorithm::None,
            context: ErrorContext::default(),
            labels: &APPEND_LABELS,
            state: StdMutex::new(SessionMutexState {
                phase: Phase::Open,
                terminal_err: None,
                attempts_made: 1,
                last_accepted_id: 0,
                acked_count: 0,
                last_ack: None,
                match_seq: MatchSeqState::from_option(None),
                permits: PermitsState::new(count_permits, bytes_permits, false),
                commands: VecDeque::new(),
            }),
            task_notify: Notify::new(),
            abort_token: CancellationToken::new(),
            progress,
        })
    }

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
    async fn append_permits_strict_joint_fifo_and_cancel() {
        let shared = test_shared(Some(2), 100);

        let p1 = shared.reserve(80).await.unwrap();
        // A waiter needing 60 bytes blocks at the head of the FIFO queue.
        let mut large_fut = Box::pin(shared.reserve(60));
        assert!(poll!(large_fut.as_mut()).is_pending());

        // A small waiter needing 10 bytes MUST NOT jump ahead of the queued 60-byte waiter!
        assert!(shared.reserve(10).now_or_never().is_none());

        // Dropping p1 wakes large_fut; queuing and canceling a third waiter leaks nothing.
        drop(p1);
        let p_large = large_fut.await.unwrap();
        let p_extra = shared.reserve(20).await.unwrap();
        let mut cancel_fut = Box::pin(shared.reserve(10));
        assert!(poll!(cancel_fut.as_mut()).is_pending());
        drop(cancel_fut);

        drop(p_large);
        drop(p_extra);
        let full = shared
            .reserve(100)
            .now_or_never()
            .expect("all 100 bytes and batch slots should be restored")
            .unwrap();
        drop(full);
    }

    // spec: r1 A4a, A4c, T8
    #[tokio::test]
    async fn append_permits_canceled_grant_mid_handoff_never_leaks_capacity() {
        let shared = test_shared(Some(1), 100);
        let p1 = shared.reserve(100).await.unwrap();

        // Park waiter W1 for the sole batch slot.
        let mut w1 = Box::pin(shared.reserve(100));
        assert!(poll!(w1.as_mut()).is_pending());

        // Pop W1 under the lock into `PostLock` (debiting capacity), then drop W1 BEFORE
        // `post.finish()` delivers the owning `AppendPermit` through the channel!
        let post = {
            let mut state = shared.state.lock().unwrap();
            let phase = state.phase;
            let mut post = PostLock::default();
            p1.release_locked(phase, &mut state.permits, &shared, &mut post);
            post
        };
        assert_eq!(shared.unacked_bytes(), 100);
        drop(w1);
        post.finish(&shared);

        // The undelivered `AppendPermit` must have dropped and refunded both bytes and batch slot.
        assert_eq!(shared.unacked_bytes(), 0);
        let p2 = shared
            .reserve(100)
            .now_or_never()
            .expect("capacity and batch slot must be immediately available")
            .unwrap();
        drop(p2);

        // Reverse ordering: `post.finish()` delivers the owning `AppendPermit` into `rx`, then W2
        // is dropped without ever polling `rx` again — dropping `rx` must refund both bytes + slot.
        let p3 = shared.reserve(100).await.unwrap();
        let mut w2 = Box::pin(shared.reserve(100));
        assert!(poll!(w2.as_mut()).is_pending());
        drop(p3);
        drop(w2);
        assert_eq!(shared.unacked_bytes(), 0);
        let p4 = shared
            .reserve(100)
            .now_or_never()
            .expect("unread granted permit must refund on drop")
            .unwrap();
        drop(p4);
    }

    #[test]
    fn append_permit_merge_combines_bytes_without_leaking() {
        let shared = test_shared(None, 100);
        let mut p1 = shared.reserve(30).now_or_never().unwrap().unwrap();
        let p2 = shared.reserve(40).now_or_never().unwrap().unwrap();
        assert_eq!(shared.unacked_bytes(), 70);

        p1.merge(p2);
        assert_eq!(shared.unacked_bytes(), 70);

        drop(p1);
        assert_eq!(shared.unacked_bytes(), 0);
        assert!(shared.reserve(100).now_or_never().unwrap().is_ok());
    }
}
