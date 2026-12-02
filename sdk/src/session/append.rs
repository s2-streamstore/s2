use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::{Pin, pin},
    sync::{Arc, Mutex as StdMutex, MutexGuard, OnceLock, PoisonError, Weak},
    task::{Context, Poll, Waker},
    time::Duration,
};

use bytes::Bytes;
use futures_core::FusedFuture;
use futures_util::{StreamExt, task::AtomicWaker};
use s2_api::v1::stream::{proto, s2s};
use tokio::{
    sync::{Notify, watch},
    time::Instant,
};
use tracing::{Instrument, debug, debug_span};

use crate::{
    api::{BasinClient, SessionOpenError, Streaming},
    batching::{BatchAccumulator, MatchSeqState},
    cancel::CancellationToken,
    client::{H2_SEND_CHUNK_BYTES, H2SendStream, IDLE_TIMEOUT},
    error::{
        AbortedError, AppendError, ConnectionLostError, ErrorContext, ProtocolError,
        SessionClosedError, TimeoutError, TransportError, ValidationError,
    },
    limits::{ONE_MIB, validate_max_unacked_bytes, validate_reserve_bytes},
    producer::{ProducerConfig, RecordAck},
    reconnect::AdvisedReconnects,
    retry::{RetryBackoff, RetrySleep, apply_retry_after},
    session::StreamHeaders,
    timer::Linger,
    types::{
        AppendAck, AppendInput, AppendRecord, AppendRetryPolicy, BasinName, BatchLimits,
        FencingToken, StreamName,
    },
};

// ---------------------------------------------------------------------------
// Single-allocation lock-free tickets (`A6`, `A7`, `A9`)
// ---------------------------------------------------------------------------

type SharedBatchOutcome = Arc<OnceLock<Result<AppendAck, Arc<AppendError>>>>;

pub(crate) trait TicketSlotState {
    type Ack;

    fn read_outcome(&self) -> Option<Result<Self::Ack, AppendError>>;
    fn waker(&self) -> &AtomicWaker;
}

pub(crate) struct BatchTicketSlot {
    outcome: OnceLock<Result<AppendAck, Arc<AppendError>>>,
    waker: AtomicWaker,
}

impl TicketSlotState for BatchTicketSlot {
    type Ack = AppendAck;

    fn read_outcome(&self) -> Option<Result<AppendAck, AppendError>> {
        self.outcome.get().map(|res| match res {
            Ok(ack) => Ok(ack.clone()),
            Err(err) => Err((**err).clone()),
        })
    }

    fn waker(&self) -> &AtomicWaker {
        &self.waker
    }
}

/// Wake every waker in `iter`, continuing through remaining wakers on panic unwind so one
/// panicking custom waker cannot strand sibling tickets (`A6`).
fn wake_all<I: IntoIterator<Item = Waker>>(iter: I) {
    struct WakeRemaining<I: Iterator<Item = Waker>>(I);

    impl<I: Iterator<Item = Waker>> Drop for WakeRemaining<I> {
        fn drop(&mut self) {
            for waker in self.0.by_ref() {
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| waker.wake()));
            }
        }
    }

    let mut guard = WakeRemaining(iter.into_iter());
    for waker in guard.0.by_ref() {
        waker.wake();
    }
}

/// Two-phase ticket sender separating lock-free outcome publication from `Waker::wake` so caller
/// wakers never execute or drop while [`SessionShared`]'s state mutex is held.
struct BatchTicketSender {
    slot: Arc<BatchTicketSlot>,
}

impl BatchTicketSender {
    /// Publish the outcome into the lock-free slot and return any registered waiter's [`Waker`].
    ///
    /// Takes `&self` so callers holding [`SessionShared::state`] can keep `BatchTicketSender`
    /// alive until after unlocking, ensuring `Arc<BatchTicketSlot>` (and any concurrently
    /// registered `AtomicWaker`) never drops inside the mutex.
    fn publish(&self, res: Result<AppendAck, Arc<AppendError>>) -> Option<Waker> {
        let set = self.slot.outcome.set(res);
        debug_assert!(set.is_ok(), "BatchTicketSender published once");
        self.slot.waker.take()
    }

    /// Publish and immediately wake waiters (must only be called outside mutexes).
    fn send(self, res: Result<AppendAck, Arc<AppendError>>) {
        if let Some(waker) = self.publish(res) {
            waker.wake();
        }
    }
}

impl Drop for BatchTicketSender {
    fn drop(&mut self) {
        if self.slot.outcome.get().is_some() {
            return;
        }
        debug_assert!(
            std::thread::panicking(),
            "BatchTicketSender dropped without publishing outcome"
        );
        // Only reachable during a panic unwind; publish a fallback error so awaiting tickets
        // never hang indefinitely.
        let _ = self
            .slot
            .outcome
            .set(Err(Arc::new(AppendError::Aborted(AbortedError::new(
                "session task terminated",
            )))));
        self.slot.waker.wake();
    }
}

fn batch_ticket_channel() -> (BatchTicketSender, Arc<BatchTicketSlot>) {
    let slot = Arc::new(BatchTicketSlot {
        outcome: OnceLock::new(),
        waker: AtomicWaker::new(),
    });
    (BatchTicketSender { slot: slot.clone() }, slot)
}

enum RecordOutcomeTarget {
    /// Record joined a `Producer` batch at `offset`; all sibling records read from the same
    /// `SharedBatchOutcome` so a single atomic store settles every sibling simultaneously (`A6`).
    Batched {
        offset: u64,
        batch: SharedBatchOutcome,
    },
    /// Record failed before joining a batch (session closed while queued, or worker panic).
    Direct(Arc<AppendError>),
}

pub(crate) struct RecordTicketSlot {
    target: OnceLock<RecordOutcomeTarget>,
    waker: AtomicWaker,
}

impl TicketSlotState for RecordTicketSlot {
    type Ack = RecordAck;

    fn read_outcome(&self) -> Option<Result<RecordAck, AppendError>> {
        match self.target.get()? {
            RecordOutcomeTarget::Batched { offset, batch } => match batch.get()? {
                Ok(ack) => Some(Ok(RecordAck::new(ack.start.seq_num + *offset, ack.clone()))),
                Err(err) => Some(Err((**err).clone())),
            },
            RecordOutcomeTarget::Direct(err) => Some(Err((**err).clone())),
        }
    }

    fn waker(&self) -> &AtomicWaker {
        &self.waker
    }
}

struct RecordTicketSender {
    slot: Arc<RecordTicketSlot>,
}

impl RecordTicketSender {
    /// Bind this record ticket to a shared batch outcome before the batch settles (`A6`).
    fn bind_batch(self, offset: u64, batch: SharedBatchOutcome) -> Arc<RecordTicketSlot> {
        let set = self
            .slot
            .target
            .set(RecordOutcomeTarget::Batched { offset, batch });
        debug_assert!(set.is_ok(), "RecordTicketSender bound once");
        self.slot.clone()
    }

    /// Settle a record that never joined a batch with a shared terminal error.
    fn send_err(self, err: Arc<AppendError>) {
        let set = self.slot.target.set(RecordOutcomeTarget::Direct(err));
        debug_assert!(set.is_ok(), "RecordTicketSender settled once");
        if let Some(waker) = self.slot.waker.take() {
            waker.wake();
        }
    }
}

impl Drop for RecordTicketSender {
    fn drop(&mut self) {
        if self.slot.target.get().is_some() {
            return;
        }
        debug_assert!(
            std::thread::panicking(),
            "RecordTicketSender dropped without settling"
        );
        let _ = self
            .slot
            .target
            .set(RecordOutcomeTarget::Direct(Arc::new(AppendError::Aborted(
                AbortedError::new("session task terminated"),
            ))));
        self.slot.waker.wake();
    }
}

fn record_ticket_channel() -> (RecordTicketSender, Arc<RecordTicketSlot>) {
    let slot = Arc::new(RecordTicketSlot {
        target: OnceLock::new(),
        waker: AtomicWaker::new(),
    });
    (RecordTicketSender { slot: slot.clone() }, slot)
}

/// A [`Future`] that resolves to an acknowledgement once a submitted batch or record is appended.
///
/// Once resolved, re-polling returns the same outcome without panicking. For non-blocking
/// readiness checks, use `futures::FutureExt::now_or_never` on `&mut ticket`.
///
/// See [`BatchTicket`] (returned by [`AppendSession::submit`]) and
/// [`RecordTicket`](crate::producer::RecordTicket) (returned by
/// [`Producer::submit`](crate::producer::Producer::submit)).
pub struct SubmitTicket<T> {
    slot: Arc<dyn TicketSlotState<Ack = T> + Send + Sync>,
    done: bool,
}

impl<T> fmt::Debug for SubmitTicket<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmitTicket")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<T> SubmitTicket<T> {
    pub(crate) fn new<S>(slot: Arc<S>) -> Self
    where
        S: TicketSlotState<Ack = T> + Send + Sync + 'static,
    {
        Self { slot, done: false }
    }
}

impl<T> Future for SubmitTicket<T> {
    type Output = Result<T, AppendError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(res) = this.slot.read_outcome() {
            this.done = true;
            return Poll::Ready(res);
        }
        this.slot.waker().register(cx.waker());
        match this.slot.read_outcome() {
            Some(res) => {
                this.done = true;
                Poll::Ready(res)
            }
            None => Poll::Pending,
        }
    }
}

impl<T> FusedFuture for SubmitTicket<T> {
    fn is_terminated(&self) -> bool {
        self.done
    }
}

/// A [`Future`] that resolves to an [`AppendAck`] once the submitted batch is appended.
///
/// Alias for [`SubmitTicket<AppendAck>`].
pub type BatchTicket = SubmitTicket<AppendAck>;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Configuration for an [`AppendSession`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub struct AppendSessionConfig {
    max_unacked_bytes: usize,
}

impl Default for AppendSessionConfig {
    fn default() -> Self {
        Self {
            max_unacked_bytes: 5 * ONE_MIB,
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

    /// Set the limit on total metered bytes of unacknowledged [`AppendInput`]s held in memory.
    ///
    /// Must be at least `1 MiB`; smaller values fail with [`ValidationError`] in
    /// [`S2Stream::append_session`](crate::S2Stream::append_session).
    ///
    /// Defaults to `5 MiB`.
    pub fn with_max_unacked_bytes(self, max_unacked_bytes: usize) -> Self {
        Self { max_unacked_bytes }
    }

    /// Validate this append session configuration.
    ///
    /// [`S2Stream::append_session`](crate::S2Stream::append_session) calls this automatically.
    /// Calling `validate()` directly lets callers storing an [`AppendSessionConfig`] for lazy
    /// per-stream opening fail fast at startup.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `max_unacked_bytes` is below `1 MiB`.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_max_unacked_bytes(self.max_unacked_bytes)
    }
}

// ---------------------------------------------------------------------------
// Single-mutex session state, RAII permits, and PostLock wake discipline
// ---------------------------------------------------------------------------

/// Deferred notifications and worker lifecycle transitions collected while mutating
/// [`SessionShared::state`].
///
/// Enforces one uniform lock discipline across the entire session layer: caller wakers,
/// `tokio::spawn`, and dropped client handles NEVER execute while any SDK mutex is held.
#[must_use]
#[derive(Default)]
struct PostLock {
    wakers: Vec<Waker>,
    permit_waiters: Vec<Arc<Notify>>,
    publish_acked: Option<u64>,
    notify_task: bool,
    cancel_abort: bool,
    spawn_worker: Option<PendingWorker>,
    drop_worker: Option<PendingWorker>,
}

impl PostLock {
    fn finish(self, shared: &SessionShared) {
        // Guard against a panicking custom `Waker` (in `permit_waiters`, `abort_token`,
        // `progress`, or `wakers`) stranding subsequent notifications or ticket wakes (`A6`).
        struct FinishGuard<'a> {
            shared: &'a SessionShared,
            spawn_worker: Option<PendingWorker>,
            drop_worker: Option<PendingWorker>,
            cancel_abort: bool,
            publish_acked: Option<u64>,
            notify_task: bool,
            permit_waiters: std::vec::IntoIter<Arc<Notify>>,
            wakers: std::vec::IntoIter<Waker>,
        }

        impl Drop for FinishGuard<'_> {
            fn drop(&mut self) {
                if let Some(worker) = self.spawn_worker.take() {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        worker.spawn();
                    }));
                }
                if self.cancel_abort {
                    self.cancel_abort = false;
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        self.shared.worker_abort.cancel();
                    }));
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        self.shared.abort_token.cancel();
                    }));
                }
                for notify in self.permit_waiters.by_ref() {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        notify.notify_one();
                    }));
                }
                if let Some(acked) = self.publish_acked.take() {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        self.shared.progress.send_modify(|p| p.acked_count = acked);
                    }));
                }
                if self.notify_task {
                    self.notify_task = false;
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        self.shared.task_notify.notify_one();
                    }));
                }
                for waker in self.wakers.by_ref() {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        waker.wake();
                    }));
                }
                if let Some(worker) = self.drop_worker.take() {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        drop(worker);
                    }));
                }
            }
        }

        let mut guard = FinishGuard {
            shared,
            spawn_worker: self.spawn_worker,
            drop_worker: self.drop_worker,
            cancel_abort: self.cancel_abort,
            publish_acked: self.publish_acked,
            notify_task: self.notify_task,
            permit_waiters: self.permit_waiters.into_iter(),
            wakers: self.wakers.into_iter(),
        };

        if let Some(worker) = guard.spawn_worker.take() {
            worker.spawn();
        }
        if guard.cancel_abort {
            guard.cancel_abort = false;
            // Cancel the worker-only token first so a panicking caller custom `Waker` registered
            // on `abort_token` cannot block the worker task from observing abort (`A8c`).
            guard.shared.worker_abort.cancel();
            guard.shared.abort_token.cancel();
        }
        for notify in guard.permit_waiters.by_ref() {
            notify.notify_one();
        }
        if let Some(acked) = guard.publish_acked.take() {
            guard.shared.progress.send_modify(|p| p.acked_count = acked);
        }
        if guard.notify_task {
            guard.notify_task = false;
            guard.shared.task_notify.notify_one();
        }
        for waker in guard.wakers.by_ref() {
            waker.wake();
        }
        drop(guard.drop_worker.take());
    }
}

struct PermitWaiter {
    id: u64,
    bytes: usize,
    notify: Arc<Notify>,
}

struct PermitsState {
    total_bytes: usize,
    available_bytes: usize,
    next_waiter_id: u64,
    waiters: VecDeque<PermitWaiter>,
}

impl PermitsState {
    fn new(bytes_permits: usize) -> Self {
        Self {
            total_bytes: bytes_permits,
            available_bytes: bytes_permits,
            next_waiter_id: 0,
            waiters: VecDeque::new(),
        }
    }

    fn in_flight_bytes(&self) -> usize {
        self.total_bytes - self.available_bytes
    }

    /// True iff no waiters are queued ahead and `bytes` fits in `available_bytes` (strict FIFO,
    /// `A4a`).
    fn can_satisfy_new(&self, bytes: usize) -> bool {
        self.waiters.is_empty() && bytes <= self.available_bytes
    }

    fn take_permit(&mut self, bytes: usize, shared: &Arc<SessionShared>) -> AppendPermit {
        self.available_bytes -= bytes;
        AppendPermit {
            shared: shared.clone(),
            bytes,
        }
    }

    fn enqueue_waiter(&mut self, bytes: usize, notify: Arc<Notify>) -> u64 {
        let id = self.next_waiter_id;
        self.next_waiter_id = self.next_waiter_id.wrapping_add(1);
        self.waiters.push_back(PermitWaiter { id, bytes, notify });
        id
    }

    /// Pop the head FIFO waiter iff it matches `id` and its requested capacity is currently
    /// available (`A4a`). The caller is responsible for debiting capacity (if accepted) and calling
    /// [`notify_head_if_eligible`](Self::notify_head_if_eligible) before unlocking.
    fn pop_eligible_waiter(&mut self, id: u64) -> bool {
        self.waiters
            .pop_front_if(|head| head.id == id && head.bytes <= self.available_bytes)
            .is_some()
    }

    fn notify_head_if_eligible(&self, post: &mut PostLock) {
        if let Some(head) = self.waiters.front()
            && head.bytes <= self.available_bytes
        {
            post.permit_waiters.push(head.notify.clone());
        }
    }

    fn release(&mut self, bytes: usize, post: &mut PostLock) {
        self.available_bytes += bytes;
        self.notify_head_if_eligible(post);
    }

    fn remove_waiter(&mut self, id: u64, post: &mut PostLock) {
        if let Some(pos) = self.waiters.iter().position(|w| w.id == id) {
            self.waiters.remove(pos);
            if pos == 0 {
                self.notify_head_if_eligible(post);
            }
        }
    }

    fn reject_waiters(&mut self, post: &mut PostLock) {
        for waiter in self.waiters.drain(..) {
            post.permit_waiters.push(waiter.notify);
        }
    }
}

/// Owning RAII capacity permit backed by [`SessionShared`].
///
/// Because every debited byte lives inside an `AppendPermit`, dropping an unused, rejected, or
/// unread granted permit always refunds capacity automatically outside locks.
pub(crate) struct AppendPermit {
    shared: Arc<SessionShared>,
    bytes: usize,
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
    fn check_fits(&self, metered: usize, kind: &str) -> Result<(), AppendError> {
        if metered > self.bytes {
            return Err(AppendError::Validation(
                self.shared.context.format_validation(format!(
                    "{kind} size in metered bytes ({metered}) exceeds reserved capacity ({})",
                    self.bytes
                )),
            ));
        }
        Ok(())
    }

    /// Shrink this permit to `new_bytes` while `SessionShared::state` is already locked.
    fn shrink_locked(&mut self, new_bytes: usize, permits: &mut PermitsState, post: &mut PostLock) {
        if new_bytes < self.bytes {
            let excess = self.bytes - new_bytes;
            self.bytes = new_bytes;
            permits.release(excess, post);
        }
    }

    /// Release this permit while `SessionShared::state` is already locked.
    fn release_locked(&mut self, permits: &mut PermitsState, post: &mut PostLock) {
        let bytes = std::mem::take(&mut self.bytes);
        if bytes > 0 {
            permits.release(bytes, post);
        }
    }

    /// Merge another permit from the same session into `self` without locking.
    fn merge(&mut self, mut other: AppendPermit) {
        debug_assert!(Arc::ptr_eq(&self.shared, &other.shared));
        self.bytes = self
            .bytes
            .checked_add(other.bytes)
            .expect("merged permit bytes cannot exceed pool capacity");
        other.bytes = 0;
    }

    fn accept_batch(
        mut self,
        metered: usize,
        input: AppendInput,
    ) -> Result<BatchTicket, AppendError> {
        self.check_fits(metered, "batch")?;
        // Keep `input` outside the lock closure so error-path drops (including caller-owned
        // `Bytes::from_owner` buffers) run strictly outside `SessionShared::state` (`C11`, `A9`).
        // Wire encoding and compression run on the worker task outside the mutex once drained.
        let mut input = Some(input);
        let shared = self.shared.clone();
        let res = shared.with_state(|state, post| {
            if !state.phase.is_open() {
                self.release_locked(&mut state.permits, post);
                return Err(shared.closed_err_locked(state));
            }
            self.shrink_locked(metered, &mut state.permits, post);
            debug_assert_eq!(self.bytes, metered);
            Ok(shared.push_batch_locked(state, post, &mut input, self))
        });
        Ok(SubmitTicket::new(res?))
    }

    pub(crate) fn accept_record(
        mut self,
        record: AppendRecord,
        metered: usize,
    ) -> Result<SubmitTicket<RecordAck>, AppendError> {
        self.check_fits(metered, "record")?;
        // Keep `record` outside the lock closure so error-path drops (including caller-owned
        // `Bytes::from_owner` buffers) run strictly outside `SessionShared::state` (`C11`, `A9`).
        let mut record = Some(record);
        let shared = self.shared.clone();
        let res = shared.with_state(|state, post| {
            if !state.phase.is_open() {
                self.release_locked(&mut state.permits, post);
                return Err(shared.closed_err_locked(state));
            }
            let match_seq_num = match shared.claim_match_seq_locked(state) {
                Ok(seq) => seq,
                Err(err) => {
                    self.release_locked(&mut state.permits, post);
                    return Err(err);
                }
            };
            self.shrink_locked(metered, &mut state.permits, post);
            debug_assert_eq!(self.bytes, metered);
            Ok(shared.push_record_locked(state, post, &mut record, match_seq_num, self))
        });
        Ok(SubmitTicket::new(res?))
    }
}

impl Drop for AppendPermit {
    fn drop(&mut self) {
        if self.bytes == 0 {
            return;
        }
        self.shared.with_state(|state, post| {
            state.permits.release(self.bytes, post);
        });
    }
}

struct BatchSubmit {
    input: AppendInput,
    ack_tx: BatchTicketSender,
    permit: AppendPermit,
}

struct ProducerSubmit {
    record: AppendRecord,
    match_seq_num: Option<u64>,
    ack_tx: RecordTicketSender,
    permit: AppendPermit,
}

enum SessionCommand {
    Batch(BatchSubmit),
    Record(ProducerSubmit),
    /// Cut marker pushed by `Producer::flush()` (`A7`, `T8`).
    FlushCut,
}

pub(crate) enum SessionKind {
    Append(AppendSessionConfig),
    Producer(ProducerConfig),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Open,
    Closing,
    Sealed,
}

impl Phase {
    fn is_open(self) -> bool {
        matches!(self, Self::Open)
    }

    fn is_sealed(self) -> bool {
        matches!(self, Self::Sealed)
    }
}

#[derive(Clone, Default)]
struct SessionProgress {
    acked_count: u64,
    closed: Option<Result<(), AppendError>>,
}

/// State needed to lazily spawn the background [`AppendSessionTask`] on first `reserve()` or
/// `submit()` so constructing an [`AppendSession`] or [`Producer`](crate::producer::Producer) does
/// not require a Tokio runtime (`A3`) and unused sessions never allocate a task.
///
/// Holds a [`Weak`] reference to [`SessionShared`] so there is no reference cycle while stored
/// inside [`SessionMutexState`], while keeping [`BasinClient`] alive so dropping the client handle
/// keeps an unused open session alive (`C12`).
struct PendingWorker {
    client: BasinClient,
    headers: StreamHeaders,
    batcher: Option<ProducerBatcher>,
    shared: Weak<SessionShared>,
    /// Runtime captured at session construction when opened inside Tokio, so a session built
    /// on a live runtime keeps spawning onto that runtime even if the first `reserve()`/`submit()`
    /// comes from a plain thread or short-lived runtime (`A3`).
    runtime: Option<tokio::runtime::Handle>,
}

impl PendingWorker {
    fn spawn(self) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let handle = self
            .runtime
            .expect("PendingWorker::runtime resolved before spawning");
        let op = shared.op();
        // Construct `AppendSessionTask` before `debug_span!` so its `Drop` still settles the
        // session if a tracing subscriber panics while entering/creating the span.
        let task = AppendSessionTask {
            client: self.client,
            headers: self.headers,
            shared,
            inflight_appends: VecDeque::new(),
            unsettled_commands: VecDeque::new(),
            batcher: self.batcher,
            attempt: None,
        };
        let span = debug_span!(
            "append_session",
            op,
            basin = %task.shared.basin,
            stream = %task.shared.stream,
        );
        handle.spawn(task.run().instrument(span));
    }
}

struct SessionMutexState {
    phase: Phase,
    terminal_err: Option<AppendError>,
    accepted_count: u64,
    acked_count: u64,
    last_ack: Option<AppendAck>,
    match_seq: MatchSeqState,
    permits: PermitsState,
    commands: VecDeque<SessionCommand>,
    pending_worker: Option<PendingWorker>,
}

impl SessionMutexState {
    fn ensure_worker_spawned(
        &mut self,
        fallback_runtime: Option<tokio::runtime::Handle>,
        post: &mut PostLock,
    ) {
        if let Some(mut worker) = self.pending_worker.take() {
            if worker.runtime.is_none() {
                worker.runtime = fallback_runtime;
            }
            debug_assert!(worker.runtime.is_some());
            debug_assert!(post.spawn_worker.is_none());
            post.spawn_worker = Some(worker);
        }
    }

    fn discard_pending_worker(&mut self, post: &mut PostLock) {
        if let Some(worker) = self.pending_worker.take() {
            post.drop_worker = Some(worker);
        }
    }

    fn seal(&mut self, failure: Option<AppendError>, post: &mut PostLock) {
        self.phase = Phase::Sealed;
        self.terminal_err = failure;
        self.permits.reject_waiters(post);
        self.discard_pending_worker(post);
    }

    /// Seal on abort or client close (`A8c`, `C12`). When `post` is provided (explicit `abort()`),
    /// blocked permit waiters are also queued onto `post.permit_waiters` so `FinishGuard` still
    /// wakes every independent waiter even if an earlier waiter's custom `Waker` panics inside
    /// `abort_token.cancel()`. When called from `lock()` folding a parent `S2::close()`, every
    /// live waiter holds its own `Arc<Notify>` clone (dropped strictly after its `Notified`), so
    /// clearing `waiters` never drops a registered `Waker` under the mutex.
    fn seal_aborted(&mut self, err: impl FnOnce() -> AppendError, post: Option<&mut PostLock>) {
        self.phase = Phase::Sealed;
        self.terminal_err = (self.accepted_count > self.acked_count).then(err);
        if let Some(post) = post {
            self.permits.reject_waiters(post);
        } else {
            self.permits.waiters.clear();
        }
    }
}

/// Single shared state authority for both [`AppendSession`] and
/// [`Producer`](crate::producer::Producer).
///
/// Consolidates A9 accounting, FIFO capacity permits, lifecycle/abort state, and pending commands
/// behind one leaf [`StdMutex`], enforcing a strict post-lock wake discipline (`PostLock`).
pub(crate) struct SessionShared {
    basin: BasinName,
    stream: StreamName,
    compression: s2s::CompressionAlgorithm,
    context: ErrorContext,
    is_producer: bool,
    state: StdMutex<SessionMutexState>,
    task_notify: Notify,
    /// Worker-only cancellation token (never polled by caller futures) so a panicking caller
    /// custom `Waker` on `abort_token` cannot strand the worker task (`A8c`).
    worker_abort: CancellationToken,
    abort_token: CancellationToken,
    progress: watch::Sender<SessionProgress>,
}

fn session_op_name(is_producer: bool) -> &'static str {
    if is_producer {
        "producer"
    } else {
        "append_session"
    }
}

impl SessionShared {
    pub(crate) fn new(
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        kind: SessionKind,
    ) -> Arc<Self> {
        let basin = client.name.clone();
        let compression = client.base().compression().into_api();
        let (is_producer, bytes_permits, match_seq_num, batcher) = match kind {
            SessionKind::Append(cfg) => (false, cfg.max_unacked_bytes, None, None),
            SessionKind::Producer(cfg) => (
                true,
                cfg.max_unacked_bytes(),
                cfg.match_seq_num(),
                Some(ProducerBatcher::new(
                    cfg.max_batch_records(),
                    cfg.max_batch_bytes(),
                    cfg.fencing_token().cloned(),
                    cfg.linger(),
                )),
            ),
        };
        let op = session_op_name(is_producer);
        let context = ErrorContext::stream(op, basin.as_ref(), stream.as_ref());
        let (progress, _) = watch::channel(SessionProgress::default());
        let worker_abort = client.shutdown_token().child_token();
        let abort_token = client.shutdown_token().child_token();
        let runtime = tokio::runtime::Handle::try_current().ok();
        Arc::new_cyclic(|weak| Self {
            basin,
            stream,
            compression,
            context,
            is_producer,
            state: StdMutex::new(SessionMutexState {
                phase: Phase::Open,
                terminal_err: None,
                accepted_count: 0,
                acked_count: 0,
                last_ack: None,
                match_seq: MatchSeqState(match_seq_num),
                permits: PermitsState::new(bytes_permits),
                commands: VecDeque::new(),
                pending_worker: Some(PendingWorker {
                    client,
                    headers,
                    batcher,
                    shared: weak.clone(),
                    runtime,
                }),
            }),
            task_notify: Notify::new(),
            worker_abort,
            abort_token,
            progress,
        })
    }

    fn op(&self) -> &'static str {
        session_op_name(self.is_producer)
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

    /// Acquire `state`, lazily folding a parent `S2::close()` (`C12`) into `Phase::Sealed` so
    /// every reader and mutator observes one authoritative `state.phase` (every waiter already
    /// listens on `abort_token.cancelled()`, and `PermitWaiter` holds no `Waker`s).
    fn lock(&self) -> MutexGuard<'_, SessionMutexState> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.phase.is_sealed()
            && (self.worker_abort.is_cancelled() || self.abort_token.is_cancelled())
        {
            state.seal_aborted(|| self.aborted_err("client closed"), None);
        }
        state
    }

    /// Read `state` under the mutex, releasing any unspawned `PendingWorker` strictly outside the
    /// lock if a parent `S2::close()` folded into `Phase::Sealed` (`C12`).
    fn with_state_read<R>(&self, f: impl FnOnce(&SessionMutexState) -> R) -> R {
        let (res, dropped_worker) = {
            let mut state = self.lock();
            let dropped = state
                .phase
                .is_sealed()
                .then(|| state.pending_worker.take())
                .flatten();
            (f(&state), dropped)
        };
        drop(dropped_worker);
        res
    }

    /// Execute `f` under the state mutex and dispatch all deferred notifications strictly outside.
    fn with_state<R>(&self, f: impl FnOnce(&mut SessionMutexState, &mut PostLock) -> R) -> R {
        let mut post = PostLock::default();
        let res = {
            let mut state = self.lock();
            if state.phase.is_sealed() {
                state.discard_pending_worker(&mut post);
            }
            f(&mut state, &mut post)
        };
        post.finish(self);
        res
    }

    fn is_finished(&self) -> bool {
        self.progress.borrow().closed.is_some()
    }

    fn aborted_err(&self, reason: &'static str) -> AppendError {
        AppendError::Aborted(AbortedError::new_with_context(reason, self.context.clone()))
    }

    fn session_closed_err(&self, failure: Option<AppendError>) -> AppendError {
        AppendError::SessionClosed(SessionClosedError::new_with_context(
            failure,
            self.context.clone(),
        ))
    }

    fn closed_err_locked(&self, state: &SessionMutexState) -> AppendError {
        self.session_closed_err(state.terminal_err.clone())
    }

    pub(crate) fn is_open(&self) -> bool {
        self.with_state_read(|state| state.phase.is_open())
    }

    pub(crate) fn unacked_bytes(&self) -> usize {
        self.with_state_read(|state| {
            if state.phase.is_sealed() {
                0
            } else {
                state.permits.in_flight_bytes()
            }
        })
    }

    pub(crate) fn unacked_count(&self) -> usize {
        self.with_state_read(|state| {
            if state.phase.is_sealed() {
                0
            } else {
                (state.accepted_count - state.acked_count) as usize
            }
        })
    }

    pub(crate) fn acked_count(&self) -> u64 {
        self.with_state_read(|state| state.acked_count)
    }

    pub(crate) fn last_ack(&self) -> Option<AppendAck> {
        self.with_state_read(|state| state.last_ack.clone())
    }

    fn phase(&self) -> Phase {
        self.with_state_read(|state| state.phase)
    }

    /// Enqueue a validated batch while `SessionShared::state` is already locked.
    ///
    /// Takes `input: &mut Option<AppendInput>` so error-path drops (including caller-owned
    /// `Bytes::from_owner` buffers) run strictly outside the mutex (`C11`, `A9`). Wire encoding
    /// is deferred until the worker task drains the command outside the lock, avoiding per-waiter
    /// frame allocation while queued or wasted encoding on closed sessions.
    fn push_batch_locked(
        &self,
        state: &mut SessionMutexState,
        post: &mut PostLock,
        input: &mut Option<AppendInput>,
        permit: AppendPermit,
    ) -> Arc<BatchTicketSlot> {
        let (ack_tx, slot) = batch_ticket_channel();
        let input = input.take().expect("batch input moved once");
        state.commands.push_back(SessionCommand::Batch(BatchSubmit {
            input,
            ack_tx,
            permit,
        }));
        state.accepted_count += 1;
        post.notify_task = true;
        slot
    }

    /// Claim the next producer `match_seq_num`, failing on `u64::MAX` overflow (`A5`).
    fn claim_match_seq_locked(
        &self,
        state: &mut SessionMutexState,
    ) -> Result<Option<u64>, AppendError> {
        state
            .match_seq
            .claim_next()
            .map_err(|e| AppendError::from(self.context.format_validation(e)))
    }

    /// Enqueue a producer record while `SessionShared::state` is already locked.
    ///
    /// Takes `record: &mut Option<AppendRecord>` so error-path drops (including caller-owned
    /// `Bytes::from_owner` buffers) run strictly outside the mutex (`C11`, `A9`).
    fn push_record_locked(
        &self,
        state: &mut SessionMutexState,
        post: &mut PostLock,
        record: &mut Option<AppendRecord>,
        match_seq_num: Option<u64>,
        permit: AppendPermit,
    ) -> Arc<RecordTicketSlot> {
        let (ack_tx, slot) = record_ticket_channel();
        let record = record.take().expect("record moved once");
        state
            .commands
            .push_back(SessionCommand::Record(ProducerSubmit {
                record,
                match_seq_num,
                ack_tx,
                permit,
            }));
        state.accepted_count += 1;
        post.notify_task = true;
        slot
    }

    /// Acquire `bytes` of FIFO capacity (`A4a`, `A4c`, `E6`) and run `on_grant` atomically under
    /// the same `SessionShared::state` lock once capacity is available — both on the uncontested
    /// fast path and when woken at the head of the waiter queue.
    ///
    /// `on_grant` must only debit `bytes` via `state.permits.take_permit` when it succeeds; on
    /// error (e.g. `match_seq` overflow), capacity stays untouched and the next eligible head
    /// waiter is woken immediately.
    async fn acquire_capacity<T>(
        self: &Arc<Self>,
        bytes: usize,
        mut on_grant: impl FnMut(&mut SessionMutexState, &mut PostLock) -> Result<T, AppendError>,
    ) -> Result<T, AppendError> {
        enum FastOutcome<T> {
            Granted(T),
            Contended(u64, Arc<Notify>),
            NoRuntime,
        }

        enum GrantOutcome<T> {
            Done(Result<T, AppendError>),
            NoRuntime,
        }

        fn grant_locked<T>(
            state: &mut SessionMutexState,
            post: &mut PostLock,
            bytes: usize,
            caller_runtime: &mut Option<tokio::runtime::Handle>,
            on_grant: &mut impl FnMut(&mut SessionMutexState, &mut PostLock) -> Result<T, AppendError>,
        ) -> GrantOutcome<T> {
            // Resolve a Tokio runtime BEFORE committing capacity or accepting the command so a
            // session constructed outside Tokio and first driven off-runtime panics cleanly
            // outside `SessionShared::state` without mutating or aborting the session (`A3`).
            let fallback_runtime = match state.pending_worker.as_ref() {
                Some(worker) if worker.runtime.is_none() => match caller_runtime.take() {
                    Some(handle) => Some(handle),
                    None => return GrantOutcome::NoRuntime,
                },
                _ => None,
            };
            let avail_before = state.permits.available_bytes;
            let res = on_grant(state, post);
            debug_assert_eq!(
                state.permits.available_bytes,
                if res.is_ok() {
                    avail_before - bytes
                } else {
                    avail_before
                },
                "acquire_capacity on_grant must debit exactly `bytes` on Ok and 0 on Err"
            );
            if res.is_ok() {
                state.ensure_worker_spawned(fallback_runtime, post);
            } else if let Some(handle) = fallback_runtime {
                *caller_runtime = Some(handle);
            }
            GrantOutcome::Done(res)
        }

        let mut caller_runtime = tokio::runtime::Handle::try_current().ok();

        // Fast path: 1 mutex acquisition, zero `Notify` allocation; if contended, enqueue under
        // the same lock to establish FIFO position immediately.
        let fast = self.with_state(|state, post| {
            if !state.phase.is_open() {
                return Err(self.closed_err_locked(state));
            }
            if state.permits.can_satisfy_new(bytes) {
                return match grant_locked(state, post, bytes, &mut caller_runtime, &mut on_grant) {
                    GrantOutcome::Done(res) => res.map(FastOutcome::Granted),
                    GrantOutcome::NoRuntime => Ok(FastOutcome::NoRuntime),
                };
            }
            let notify = Arc::new(Notify::new());
            let id = state.permits.enqueue_waiter(bytes, notify.clone());
            Ok(FastOutcome::Contended(id, notify))
        })?;

        let (waiter_id, notify) = match fast {
            FastOutcome::Granted(val) => return Ok(val),
            FastOutcome::Contended(id, notify) => (id, notify),
            FastOutcome::NoRuntime => {
                panic!(
                    "append session requires a Tokio runtime when neither constructed nor submitted inside one"
                );
            }
        };

        struct ReserveGuard<'a> {
            shared: &'a Arc<SessionShared>,
            waiter_id: Option<u64>,
        }

        impl Drop for ReserveGuard<'_> {
            fn drop(&mut self) {
                let Some(id) = self.waiter_id.take() else {
                    return;
                };
                self.shared.with_state(|state, post| {
                    state.permits.remove_waiter(id, post);
                });
            }
        }

        let mut guard = ReserveGuard {
            shared: self,
            waiter_id: Some(waiter_id),
        };
        loop {
            tokio::select! {
                biased;
                _ = self.abort_token.cancelled() => {}
                _ = notify.notified() => {}
            }

            if caller_runtime.is_none() {
                caller_runtime = tokio::runtime::Handle::try_current().ok();
            }

            let outcome = self.with_state(|state, post| {
                if !state.phase.is_open() {
                    guard.waiter_id = None;
                    return Some(GrantOutcome::Done(Err(self.closed_err_locked(state))));
                }
                if state.permits.pop_eligible_waiter(waiter_id) {
                    guard.waiter_id = None;
                    let res = grant_locked(state, post, bytes, &mut caller_runtime, &mut on_grant);
                    state.permits.notify_head_if_eligible(post);
                    return Some(res);
                }
                None
            });
            match outcome {
                Some(GrantOutcome::Done(res)) => return res,
                Some(GrantOutcome::NoRuntime) => {
                    panic!(
                        "append session requires a Tokio runtime when neither constructed nor submitted inside one"
                    );
                }
                None => {}
            }
        }
    }

    /// Submit a validated batch, fusing FIFO capacity grant + permit debit + command push under a
    /// single mutex acquisition on both uncontested and contended paths (`A4a`, `C11`, `A9`).
    ///
    /// Wire encoding is deferred until the worker task drains the command outside the lock, so
    /// queued waiters do not allocate encoded frame copies and closed sessions skip encoding.
    async fn submit_batch(
        self: &Arc<Self>,
        input: AppendInput,
        bytes: usize,
    ) -> Result<BatchTicket, AppendError> {
        // Keep `input` outside lock closures so error/cancel drops (including caller-owned
        // `Bytes::from_owner` buffers) run strictly outside `SessionShared::state` (`C11`, `A9`).
        let mut input = Some(input);
        let slot = self
            .acquire_capacity(bytes, |state, post| {
                let permit = state.permits.take_permit(bytes, self);
                Ok(self.push_batch_locked(state, post, &mut input, permit))
            })
            .await?;
        Ok(SubmitTicket::new(slot))
    }

    /// Submit a validated producer record, fusing FIFO capacity grant + `match_seq` claim +
    /// permit debit + command push under a single mutex acquisition on both uncontested and
    /// contended paths (`A4a`, `C11`, `A9`).
    pub(crate) async fn submit_record(
        self: &Arc<Self>,
        record: AppendRecord,
        bytes: usize,
    ) -> Result<SubmitTicket<RecordAck>, AppendError> {
        // Keep `record` outside lock closures so error/cancel drops (including caller-owned
        // `Bytes::from_owner` buffers) run strictly outside `SessionShared::state` (`C11`, `A9`).
        let mut record = Some(record);
        let slot = self
            .acquire_capacity(bytes, |state, post| {
                let match_seq_num = self.claim_match_seq_locked(state)?;
                let permit = state.permits.take_permit(bytes, self);
                Ok(self.push_record_locked(state, post, &mut record, match_seq_num, permit))
            })
            .await?;
        Ok(SubmitTicket::new(slot))
    }

    /// Reserve capacity FIFO (`A4a`, `A4c`, `E6`).
    pub(crate) async fn reserve(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<AppendPermit, AppendError> {
        self.acquire_capacity(bytes, |state, _| Ok(state.permits.take_permit(bytes, self)))
            .await
    }

    pub(crate) async fn flush(&self) -> Result<(), AppendError> {
        let target_id = self.with_state(|state, post| {
            let target_id = state.accepted_count;
            // Ticket publication and `acked_count` advancement happen atomically under `state`,
            // so `acked_count >= target_id` guarantees every covered ticket is already settled
            // (`A7`, `A9`).
            if state.acked_count >= target_id {
                return None;
            }
            if self.is_producer
                && !state.phase.is_sealed()
                && !matches!(state.commands.back(), Some(SessionCommand::FlushCut))
            {
                state.commands.push_back(SessionCommand::FlushCut);
                post.notify_task = true;
            }
            Some(target_id)
        });
        let Some(target_id) = target_id else {
            return Ok(());
        };

        let mut rx = self.progress.subscribe();
        let guard = rx
            .wait_for(|p| p.acked_count >= target_id || p.closed.is_some())
            .await
            .expect("progress watch owned by SessionShared");
        if guard.acked_count >= target_id {
            Ok(())
        } else {
            match guard.closed.as_ref() {
                Some(Err(err)) => Err(err.clone()),
                _ => {
                    debug_assert!(
                        false,
                        "clean close cannot finish before accepted flush target is acked"
                    );
                    Err(self.session_closed_err(None))
                }
            }
        }
    }

    async fn wait_closed(&self) -> Result<(), AppendError> {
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
        let finish_unused = self.with_state(|state, post| {
            if state.phase.is_open() {
                if state.accepted_count == state.acked_count {
                    // A8a: nothing pending -> seal cleanly immediately and zero held permits.
                    state.seal(None, post);
                } else {
                    state.phase = Phase::Closing;
                    state.permits.reject_waiters(post);
                }
                post.notify_task = true;
            }
            if state.phase.is_sealed() {
                state.discard_pending_worker(post);
            }
            // A3 / A8a / A8c: a never-used session has no attempt to tear down, no tickets to
            // settle, and no pending work (so even abort closes cleanly per A8).
            let unused = state.phase.is_sealed() && state.accepted_count == 0;
            debug_assert!(!unused || state.terminal_err.is_none());
            unused
        });
        if finish_unused {
            self.finish(0, None);
        }
    }

    pub(crate) async fn close(&self) -> Result<(), AppendError> {
        self.start_close();
        self.wait_closed().await
    }

    /// Abort the session (`A8c`). Linearizes with `try_settle_ack` and `close_session` under
    /// `state`, sealing immediately so A9 counters drop to `0` and cancelling `abort_token`
    /// strictly outside the lock (`T10`).
    pub(crate) fn abort(&self, reason: &'static str) {
        let finish_unused = self.with_state(|state, post| {
            if !state.phase.is_sealed() {
                state.seal_aborted(|| self.aborted_err(reason), Some(post));
                post.cancel_abort = true;
            }
            state.discard_pending_worker(post);
            state.phase.is_sealed() && state.accepted_count == 0
        });
        if finish_unused {
            self.finish(0, None);
        }
    }

    /// Atomically validate monotonicity and commit a validated ack (`A1`, `A8a`, `A8c`, `A9`).
    ///
    /// Returns `Ok(true)` if committed and the session remains open/closing, `Ok(false)` if the
    /// session is sealed (either already sealed before this ack—dropping post-abort acks per `A8`
    /// atomic abort precedence and leaving `on_commit` uncalled—or just sealed cleanly by this
    /// final ack), or `Err(ProtocolError)` on monotonicity violation.
    fn try_settle_ack(
        &self,
        count: usize,
        ack: AppendAck,
        on_commit: impl FnOnce(&mut SessionMutexState, &mut PostLock),
    ) -> Result<bool, AppendError> {
        self.with_state(|state, post| {
            if state.phase.is_sealed() {
                return Ok(false);
            }
            if let Some(ref prev) = state.last_ack
                && let Err(e) = ack.validate_monotonic(prev)
            {
                return Err(AppendError::Protocol(e.with_context(&self.context)));
            }
            state.acked_count += count as u64;
            state.last_ack = Some(ack);
            on_commit(state, post);
            post.publish_acked = Some(state.acked_count);
            if state.phase == Phase::Closing && state.acked_count == state.accepted_count {
                // A8a: final ack completes clean close atomically and zeroes held permits.
                state.seal(None, post);
                Ok(false)
            } else {
                Ok(true)
            }
        })
    }

    /// Publish final acked count and `close()` result AFTER every covered ticket has settled
    /// (`A7`, `A8a`).
    fn finish(&self, acked: u64, session_failure: Option<AppendError>) {
        let close_result = match session_failure {
            Some(err) => Err(err),
            None => Ok(()),
        };
        self.progress.send_if_modified(|p| {
            if p.closed.is_some() {
                return false;
            }
            p.acked_count = acked;
            p.closed = Some(close_result);
            true
        });
    }
}

// ---------------------------------------------------------------------------
// Public `AppendSession` & `BatchPermit`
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
        f.debug_struct("AppendSession")
            .field("basin", &self.shared.basin)
            .field("stream", &self.shared.stream)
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
        Self {
            shared: SessionShared::new(client, stream, headers, SessionKind::Append(config)),
        }
    }

    /// Submit a batch of records for appending.
    ///
    /// Accepts an [`AppendInput`], [`AppendRecord`](crate::types::AppendRecord),
    /// [`CommandRecord`](crate::types::CommandRecord), array, or [`Vec`] of records.
    ///
    /// Waits for capacity when unacknowledged limits are reached (backpressure), then enqueues
    /// the batch for sending. For explicit reservation control (for example inside
    /// [`tokio::select!`]), use [`reserve`](Self::reserve) followed by
    /// [`BatchPermit::submit`].
    ///
    /// **Note**: After all submits, call [`close`](Self::close) to ensure all batches are
    /// appended. Dropping the session without closing aborts it.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe while waiting for capacity. Dropping the future before it
    /// resolves accepts nothing and releases any partially acquired reservation.
    ///
    /// # Panics
    ///
    /// Panics if the session was neither constructed nor first used within a Tokio runtime.
    pub async fn submit(&self, input: impl Into<AppendInput>) -> Result<BatchTicket, AppendError> {
        let input = input.into();
        input
            .validate()
            .map_err(|e| self.shared.context.format_validation(e))?;
        let bytes = input.metered_bytes();
        self.shared.submit_batch(input, bytes).await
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
    ///
    /// # Panics
    ///
    /// Panics if the session was neither constructed nor first used within a Tokio runtime.
    pub async fn reserve(&self, bytes: usize) -> Result<BatchPermit, AppendError> {
        validate_reserve_bytes(bytes, BatchLimits::MAX.bytes, &self.shared.context)?;
        let append_permit = self.shared.reserve(bytes).await?;
        Ok(BatchPermit { append_permit })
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
    /// Includes bytes held by outstanding [`BatchPermit`]s while the session is unclosed as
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
    pub async fn flush(&self) -> Result<(), AppendError> {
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
    pub async fn close(&self) -> Result<(), AppendError> {
        self.shared.close().await
    }

    /// Immediately abort the session without waiting for unacknowledged batches.
    ///
    /// Equivalent to dropping the session early while keeping the handle alive (for example, when
    /// the handle is shared behind an `Arc`). Batches that may have been appended fail with
    /// [`AbortedError`], and other pending batches fail with [`SessionClosedError`]. Calling
    /// `abort()` after the session has already closed is a no-op.
    pub fn abort(&self) {
        self.shared.abort("aborted");
    }
}

impl Drop for AppendSession {
    fn drop(&mut self) {
        self.shared.abort("dropped without calling close");
    }
}

/// A permit to submit a batch after reserving capacity.
#[must_use = "a permit reserves session capacity; call `.submit(...)` to send the batch"]
pub struct BatchPermit {
    append_permit: AppendPermit,
}

impl fmt::Debug for BatchPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchPermit")
            .field("reserved_bytes", &self.reserved_bytes())
            .finish_non_exhaustive()
    }
}

impl BatchPermit {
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
    /// the batch violates `A2` limits (empty, `> 1000` records, `> 1 MiB` metered bytes,
    /// `match_seq_num` overflow, or invalid fencing token / fence command) or if its metered size
    /// exceeds the reserved bytes. Fails with [`SessionClosedError`] if the session closed or
    /// began closing after the permit was reserved.
    pub fn submit(self, input: impl Into<AppendInput>) -> Result<BatchTicket, AppendError> {
        let input = input.into();
        input
            .validate()
            .map_err(|e| self.append_permit.shared().context.format_validation(e))?;
        let metered = input.metered_bytes();
        self.append_permit.accept_batch(metered, input)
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

fn encode_append_batch(
    compression: s2s::CompressionAlgorithm,
    input: AppendInput,
) -> (Bytes, BatchMeta) {
    // Every A2-validated batch (<= 1 MiB) fits well within the 2.5 MiB - 1 S2S frame ceiling, and
    // compressing into a Vec (with C6 uncompressed fallback) is infallible.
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

/// Shared batch-level settlement for a `Producer` batch (`A6`).
///
/// Every sibling record in the batch reads its outcome from `outcome`, so one `OnceLock::set`
/// transitions all sibling tickets from `Pending` to `Ready` atomically across threads without
/// duplicating the error payload.
struct ProducerBatchSettlement {
    outcome: SharedBatchOutcome,
    slots: Vec<Arc<RecordTicketSlot>>,
}

impl ProducerBatchSettlement {
    fn new() -> Self {
        Self {
            outcome: Arc::new(OnceLock::new()),
            slots: Vec::new(),
        }
    }

    fn len(&self) -> usize {
        self.slots.len()
    }

    fn push(&mut self, ack_tx: RecordTicketSender) {
        let offset = self.slots.len() as u64;
        let slot = ack_tx.bind_batch(offset, self.outcome.clone());
        self.slots.push(slot);
    }

    fn publish_ok_locked(&self, ack: AppendAck, post: &mut PostLock) {
        let set = self.outcome.set(Ok(ack));
        debug_assert!(set.is_ok(), "ProducerBatchSettlement published once");
        post.wakers
            .extend(self.slots.iter().filter_map(|slot| slot.waker.take()));
    }

    fn publish_err_and_wake(&self, err: Arc<AppendError>) {
        let _ = self.outcome.set(Err(err));
        wake_all(self.slots.iter().filter_map(|slot| slot.waker.take()));
    }

    fn settle_err(self, err: Arc<AppendError>) {
        debug_assert!(
            self.outcome.get().is_none(),
            "ProducerBatchSettlement published once"
        );
        self.publish_err_and_wake(err);
    }
}

impl Drop for ProducerBatchSettlement {
    fn drop(&mut self) {
        if self.outcome.get().is_some() {
            return;
        }
        debug_assert!(
            std::thread::panicking(),
            "ProducerBatchSettlement dropped without publishing outcome"
        );
        self.publish_err_and_wake(Arc::new(AppendError::Aborted(AbortedError::new(
            "session task terminated",
        ))));
    }
}

enum BatchSettlement {
    Session(BatchTicketSender),
    Producer(ProducerBatchSettlement),
}

impl BatchSettlement {
    fn ack_count(&self) -> usize {
        match self {
            Self::Session(_) => 1,
            Self::Producer(settlement) => settlement.len(),
        }
    }

    fn publish_ok_locked(&self, ack: AppendAck, post: &mut PostLock) {
        match self {
            Self::Session(ack_tx) => post.wakers.extend(ack_tx.publish(Ok(ack))),
            Self::Producer(settlement) => settlement.publish_ok_locked(ack, post),
        }
    }

    fn settle_err(self, err: Arc<AppendError>) {
        match self {
            Self::Session(ack_tx) => ack_tx.send(Err(err)),
            Self::Producer(settlement) => settlement.settle_err(err),
        }
    }
}

struct InflightAppend {
    /// Pre-encoded and compressed S2S frame; cloning on resend is O(1).
    frame: Bytes,
    meta: BatchMeta,
    permit: AppendPermit,
    settlement: BatchSettlement,
    /// Whether this batch was `Sent` during an attempt that ended with an indefinite error
    /// (including an active attempt ended by an abort) (`Terms`, `A6a`, `E5`).
    may_have_been_appended: bool,
}

impl InflightAppend {
    fn from_encoded(
        frame: Bytes,
        meta: BatchMeta,
        permit: AppendPermit,
        settlement: BatchSettlement,
    ) -> Self {
        Self {
            frame,
            meta,
            permit,
            settlement,
            may_have_been_appended: false,
        }
    }
}

struct ProducerBatcher {
    acc: BatchAccumulator,
    permit: Option<AppendPermit>,
    settlement: Option<ProducerBatchSettlement>,
    linger: Linger,
}

impl ProducerBatcher {
    fn new(
        max_batch_records: usize,
        max_batch_bytes: usize,
        fencing_token: Option<FencingToken>,
        linger: Duration,
    ) -> Self {
        Self {
            acc: BatchAccumulator::from_parts(
                BatchLimits {
                    records: max_batch_records,
                    bytes: max_batch_bytes,
                },
                fencing_token,
                None,
            ),
            permit: None,
            settlement: None,
            linger: Linger::new(linger),
        }
    }

    fn is_empty(&self) -> bool {
        self.acc.is_empty()
    }

    fn push(
        &mut self,
        sub: ProducerSubmit,
        inflight: &mut VecDeque<InflightAppend>,
        compression: s2s::CompressionAlgorithm,
    ) {
        let record_bytes = sub.permit.reserved_bytes();
        if !self.acc.is_empty() && !self.acc.can_fit_bytes(record_bytes) {
            self.cut(inflight, compression);
        }
        let was_empty = self.acc.is_empty();
        self.acc
            .push_validated(sub.record, record_bytes, sub.match_seq_num);
        match &mut self.permit {
            Some(existing) => existing.merge(sub.permit),
            None => self.permit = Some(sub.permit),
        }
        self.settlement
            .get_or_insert_with(ProducerBatchSettlement::new)
            .push(sub.ack_tx);
        if self.acc.is_full() {
            self.cut(inflight, compression);
        } else if was_empty {
            self.linger.arm_now();
        }
    }

    fn cut(
        &mut self,
        inflight: &mut VecDeque<InflightAppend>,
        compression: s2s::CompressionAlgorithm,
    ) {
        self.linger.disarm();
        let Some(input) = self.acc.take() else {
            return;
        };
        let settlement = self
            .settlement
            .take()
            .expect("non-empty ProducerBatcher must hold settlement");
        let permit = self
            .permit
            .take()
            .expect("non-empty ProducerBatcher must hold a permit");
        let (frame, meta) = encode_append_batch(compression, input);
        inflight.push_back(InflightAppend::from_encoded(
            frame,
            meta,
            permit,
            BatchSettlement::Producer(settlement),
        ));
    }

    fn settle_err(&mut self, err: Arc<AppendError>) {
        self.acc.clear();
        self.permit = None;
        if let Some(settlement) = self.settlement.take() {
            settlement.settle_err(err);
        }
    }
}

/// Active established HTTP/2 append attempt (`200 OK` received).
///
/// Owns both the flow-controlled `H2SendStream` and the response `Streaming` directly so `Sent`
/// tracking, `T6a` half-close, and `T10` stream reset happen strictly at the HTTP/2 flow-control
/// boundary without a separate body-pumping task.
struct Attempt {
    /// Declared before `acks` so `ResetOnDrop` runs first even on implicit drop (`T10`).
    send_stream: H2SendStream,
    acks: Streaming<proto::AppendAck, AppendError>,
    /// Remaining bytes of the batch currently being written to `send_stream`.
    writing: Option<Bytes>,
    /// Cumulative batches whose first byte passed `H2SendStream::next_capacity` and succeeded in
    /// `send_data` in this attempt (`Terms: Sent`, `A6a`).
    batches_started: usize,
    /// Cumulative batches whose final frame byte succeeded in `send_data` in this attempt (`A1`).
    batches_finished: usize,
    /// Cumulative valid acks received in this attempt (`T5a`).
    acked: usize,
    /// Whether `T6a` reconnect advice was acted on for this attempt.
    draining_for_reconnect: bool,
    /// Start timestamp of the current watchdog or idle phase: while non-idle, when the attempt was
    /// established or the oldest pending batch became oldest (`T7c`); while idle, when the attempt
    /// became idle (`A3`, `C13c`).
    phase_since: Instant,
}

impl Attempt {
    fn new(acks: Streaming<proto::AppendAck, AppendError>, send_stream: H2SendStream) -> Self {
        Self {
            send_stream,
            acks,
            writing: None,
            batches_started: 0,
            batches_finished: 0,
            acked: 0,
            draining_for_reconnect: false,
            phase_since: Instant::now(),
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

    fn stop_sending(&mut self) {
        self.send_stream.stop_writing();
        self.writing = None;
    }

    fn start_draining_for_reconnect(&mut self) {
        self.draining_for_reconnect = true;
        if self.writing.is_none() {
            // T6a: no partial frame in progress — half-close immediately.
            self.send_stream.close_gracefully();
        }
    }

    /// Write the next flow-controlled chunk (`Terms: Sent`, `T10`).
    ///
    /// Returns `false` if the session was already aborted before the chunk entered HTTP/2 (`A8c`).
    fn write_chunk(
        &mut self,
        cap: usize,
        inflight: &VecDeque<InflightAppend>,
        shared: &SessionShared,
    ) -> bool {
        if shared.worker_abort.is_cancelled() {
            return false;
        }
        let is_new_batch = self.writing.is_none();
        let mut rem = match self.writing.take() {
            Some(rem) => rem,
            None => inflight[self.sent_unacked()].frame.clone(),
        };
        let take = rem.len().min(cap).min(H2_SEND_CHUNK_BYTES);
        if self.send_stream.send_data(rem.split_to(take)).is_err() {
            // Peer reset or closed stream; keep polling `acks` so buffered acks and the
            // authoritative terminal / stream error surface (`T10`, `A6a`).
            self.stop_sending();
            return true;
        }
        if is_new_batch {
            self.batches_started += 1;
        }
        if !rem.is_empty() {
            self.writing = Some(rem);
        } else {
            self.batches_finished += 1;
            if self.draining_for_reconnect {
                // T6a: finished partially written frame; half-close request stream immediately.
                self.send_stream.close_gracefully();
            }
        }
        true
    }

    /// End the attempt (`T10`), dropping `send_stream` first (by field order) so `ResetOnDrop`
    /// clears any buffered outbound `DATA` frames before returning `(acked, sent_unacked)`.
    fn end(self) -> (usize, usize) {
        (self.acked, self.sent_unacked())
    }
}

enum AttemptExit {
    /// Session closed cleanly or was aborted (`A8a`, `A8c`, `C12`).
    Sealed,
    /// Attempt ended cleanly without error or budget consumption (`A3`, `T6a`, `T9`).
    Ended(&'static str),
    /// Attempt failed with an error (and optional `retry-after-ms` floor from a non-2xx HTTP
    /// handshake response, `T3`).
    Error {
        err: AppendError,
        retry_after: Option<Duration>,
    },
}

impl AttemptExit {
    fn error(err: AppendError) -> Self {
        Self::Error {
            err,
            retry_after: None,
        }
    }
}

struct AppendSessionTask {
    client: BasinClient,
    headers: StreamHeaders,
    shared: Arc<SessionShared>,
    inflight_appends: VecDeque<InflightAppend>,
    /// Commands drained from `SessionShared::state` but left unencoded after a mid-drain abort.
    unsettled_commands: VecDeque<SessionCommand>,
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
        self.shared.abort("session task terminated");
        self.close_session(None);
    }
}

impl AppendSessionTask {
    fn mark_sent_may_have_been_appended(&mut self, unacked_sent: usize) {
        for append in self.inflight_appends.iter_mut().take(unacked_sent) {
            append.may_have_been_appended = true;
        }
    }

    /// Drain all queued commands in FIFO order (`A4b`, `A5`, `A5a`, `A7`, `A8a`) in a single
    /// mutex acquisition, returning `Some(grew_inflight)` or `None` if the session sealed.
    fn drain_commands(&mut self) -> Option<bool> {
        let was_empty = self.inflight_appends.is_empty();
        let (mut cmds, closing) = {
            let mut state = self.shared.lock();
            match state.phase {
                Phase::Sealed => return None,
                Phase::Open => (std::mem::take(&mut state.commands), false),
                Phase::Closing => (std::mem::take(&mut state.commands), true),
            }
        };

        let compression = self.shared.compression;
        if let Some(b) = self.batcher.as_mut()
            && !b.is_empty()
            && b.linger.elapsed()
        {
            if self.shared.worker_abort.is_cancelled() {
                self.unsettled_commands.extend(cmds);
                return None;
            }
            b.cut(&mut self.inflight_appends, compression);
        }

        while let Some(cmd) = cmds.pop_front() {
            if self.shared.worker_abort.is_cancelled() {
                self.unsettled_commands.push_back(cmd);
                self.unsettled_commands.extend(cmds);
                return None;
            }
            match cmd {
                SessionCommand::Batch(sub) => {
                    let (frame, meta) = encode_append_batch(compression, sub.input);
                    self.inflight_appends
                        .push_back(InflightAppend::from_encoded(
                            frame,
                            meta,
                            sub.permit,
                            BatchSettlement::Session(sub.ack_tx),
                        ));
                }
                SessionCommand::Record(sub) => {
                    self.batcher
                        .as_mut()
                        .expect("Record command requires ProducerBatcher")
                        .push(sub, &mut self.inflight_appends, compression);
                }
                SessionCommand::FlushCut => {
                    if let Some(b) = self.batcher.as_mut() {
                        b.cut(&mut self.inflight_appends, compression);
                    }
                }
            }
        }

        if let Some(b) = self.batcher.as_mut()
            && !b.is_empty()
            && (b.linger.is_zero() || closing)
        {
            if self.shared.worker_abort.is_cancelled() {
                return None;
            }
            b.cut(&mut self.inflight_appends, compression);
        }

        Some(was_empty && !self.inflight_appends.is_empty())
    }

    async fn run(mut self) {
        let failure = self.run_until_close().await;
        self.close_session(failure);
    }

    async fn run_until_close(&mut self) -> Option<AppendError> {
        let refreshes_tokens = self.client.base().refreshes_tokens();
        let retry_config = self.client.base().retry_config();
        let mut retry_backoff = RetryBackoff::from_config(&retry_config);
        let mut advised_reconnects = AdvisedReconnects::default();

        loop {
            if self.shared.phase().is_sealed() {
                return None;
            }

            // Lazy open (`A3`, `T6`): do not open a request until a batch is ready to send.
            if self.inflight_appends.is_empty() && !self.wait_for_work().await {
                return None;
            }

            let attempt_num = retry_backoff.attempt_number();
            debug!(
                attempt = attempt_num,
                inflight = self.inflight_appends.len(),
                "opening append session request"
            );
            let (exit, made_progress, unacked_sent) =
                self.run_attempt(&mut advised_reconnects, attempt_num).await;

            match exit {
                AttemptExit::Sealed => return None,
                AttemptExit::Ended(reason) => {
                    retry_backoff.reset();
                    debug!(
                        reason,
                        inflight = self.inflight_appends.len(),
                        advised_reconnects = advised_reconnects.total(),
                        "append session attempt ended without error"
                    );
                }
                AttemptExit::Error {
                    mut err,
                    retry_after,
                } => {
                    if made_progress {
                        retry_backoff.reset();
                    }

                    if err.is_server_draining() && made_progress {
                        debug!(
                            inflight = self.inflight_appends.len(),
                            "reconnecting append session while server drains"
                        );
                        continue;
                    }

                    // E3 / Terms: ConnectionLostError is definite if no batch was in flight.
                    err = err.mark_unsent_connection_lost(unacked_sent == 0);

                    let attempts = retry_backoff.attempt_number();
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
                        let delay = apply_retry_after(backoff, retry_after);
                        debug!(
                            err = %err.log_redacted(),
                            attempt = attempts,
                            ?delay,
                            ?retry_after,
                            retries_remaining = ?retry_backoff.remaining(),
                            "retrying append session"
                        );
                        tokio::select! {
                            biased;
                            _ = self.shared.worker_abort.cancelled() => return None,
                            _ = RetrySleep::new(delay) => {}
                        }
                    } else {
                        debug!(
                            err = %err.log_redacted(),
                            attempt = attempts,
                            is_retryable = err.is_retryable(),
                            retries_exhausted = retry_backoff.is_exhausted(),
                            "not retrying append session"
                        );
                        return Some(err);
                    }
                }
            }
        }
    }

    async fn wait_for_work(&mut self) -> bool {
        let shared = self.shared.clone();
        loop {
            let notified = shared.task_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if self.drain_commands().is_none() {
                return false;
            }
            if !self.inflight_appends.is_empty() {
                return true;
            }

            let linger_active = self.batcher.as_ref().is_some_and(|b| b.linger.is_armed());
            let wait_linger = async {
                if let Some(ref mut batcher) = self.batcher {
                    batcher.linger.wait().await;
                }
            };
            tokio::select! {
                biased;
                _ = shared.worker_abort.cancelled() => return false,
                _ = notified => {}
                _ = wait_linger, if linger_active => {}
            }
        }
    }

    /// Unified session settlement (`A6a`, `A7`, `A8`, `A9`, `E5`).
    fn close_session(&mut self, failure: Option<AppendError>) {
        let any_mhba = self
            .inflight_appends
            .iter()
            .any(|a| a.may_have_been_appended);
        let (queued, acked, session_failure, final_err) = self.shared.with_state(|state, post| {
            let queued = std::mem::take(&mut state.commands);
            let acked = state.acked_count;
            let (session_failure, final_err) = if state.phase.is_sealed() {
                (state.terminal_err.clone(), state.terminal_err.clone())
            } else if let Some(err) = failure {
                let wrapped = err.clone().wrap_if_may_have_been_appended(any_mhba);
                state.seal(Some(wrapped.clone()), post);
                (Some(wrapped), Some(err))
            } else {
                state.seal(None, post);
                (None, None)
            };
            (queued, acked, session_failure, final_err)
        });

        debug!(
            failed = session_failure.is_some(),
            inflight = self.inflight_appends.len(),
            "closing append session"
        );

        let closed_err = Arc::new(self.shared.session_closed_err(session_failure.clone()));

        if let Some(final_err) = final_err {
            let is_definite = final_err.has_no_side_effects();
            let mhba_err = Arc::new(final_err.clone().wrap_if_may_have_been_appended(true));
            let final_err = Arc::new(final_err);
            // A6a 4-row table (Acked already settled earlier):
            // - May have been appended -> Indefinite(E) if E is definite; else E
            // - Oldest pending batch in AppendSession, when E is definite -> E
            // - Any other -> SessionClosedError (never wrapped in IndefiniteAppendError, E5)
            for (i, append) in self.inflight_appends.drain(..).enumerate() {
                let outcome = if append.may_have_been_appended {
                    mhba_err.clone()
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
            batcher.settle_err(closed_err.clone());
        }

        for cmd in self.unsettled_commands.drain(..).chain(queued) {
            match cmd {
                SessionCommand::Batch(sub) => sub.ack_tx.send(Err(closed_err.clone())),
                SessionCommand::Record(sub) => sub.ack_tx.send_err(closed_err.clone()),
                SessionCommand::FlushCut => {}
            }
        }

        self.shared.finish(acked, session_failure);
    }

    async fn run_attempt(
        &mut self,
        advised_reconnects: &mut AdvisedReconnects,
        attempt_num: u32,
    ) -> (AttemptExit, bool, usize) {
        if self.shared.worker_abort.is_cancelled() {
            return (AttemptExit::Sealed, false, 0);
        }
        let connect_fut = self.client.append_session(
            self.shared.op(),
            self.shared.stream(),
            &self.headers,
            attempt_num,
        );

        let (acks, send_stream) = tokio::select! {
            biased;
            _ = self.shared.worker_abort.cancelled() => return (AttemptExit::Sealed, false, 0),
            res = connect_fut => match res {
                Ok(pair) => pair,
                Err(SessionOpenError { error, retry_after }) => {
                    return (AttemptExit::Error { err: error, retry_after }, false, 0);
                }
            }
        };

        self.attempt = Some(Attempt::new(acks, send_stream));
        let exit = self.drive_attempt(advised_reconnects).await;
        let (acked, sent_unacked) = self.attempt.take().expect("attempt active").end();
        let made_progress = acked > 0;
        debug_assert!(
            !self.inflight_appends.is_empty() || (made_progress && sent_unacked == 0),
            "idle established attempt must have made progress with no batches in flight"
        );

        // Single `T9` / `T10` decision table using the exact `(acked, sent_unacked)` fixed
        // atomically by `Attempt::end()`.
        let exit = match exit {
            AttemptExit::Sealed => {
                // Clean close always has `sent_unacked == 0`, so marking unconditionally handles
                // aborts (`Terms: May have been appended`) without a separate phase variant.
                self.mark_sent_may_have_been_appended(sent_unacked);
                AttemptExit::Sealed
            }
            AttemptExit::Ended(reason) => AttemptExit::Ended(reason),
            AttemptExit::Error { err, .. } if self.shared.phase().is_sealed() => {
                // T10 first-error-wins when an attempt error races an abort: only mark sent
                // batches indefinite if this error itself was indefinite.
                if !err.has_no_side_effects() {
                    self.mark_sent_may_have_been_appended(sent_unacked);
                }
                AttemptExit::Sealed
            }
            AttemptExit::Error { err, .. }
                if made_progress
                    && sent_unacked == 0
                    && !matches!(err, AppendError::Protocol(_) | AppendError::Timeout(_)) =>
            {
                AttemptExit::Ended("response error dropped under T9")
            }
            exit => exit,
        };
        (exit, made_progress, sent_unacked)
    }

    async fn drive_attempt(&mut self, advised_reconnects: &mut AdvisedReconnects) -> AttemptExit {
        let notify_shared = self.shared.clone();
        let ack_timeout = self.client.base().request_timeout();
        let mut timer = pin!(tokio::time::sleep(Duration::ZERO));
        let mut armed_deadline: Option<Instant> = None;

        loop {
            let notified = notify_shared.task_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            match self.drain_commands() {
                None => return AttemptExit::Sealed,
                Some(true) => {
                    // T7c / A3: start a fresh watchdog when the idle attempt receives work.
                    self.attempt.as_mut().expect("attempt active").phase_since = Instant::now();
                }
                Some(false) => {}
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

            let desired_deadline =
                attempt
                    .phase_since
                    .checked_add(if inflight_appends.is_empty() {
                        IDLE_TIMEOUT
                    } else {
                        ack_timeout
                    });
            if armed_deadline != desired_deadline {
                if let Some(dl) = desired_deadline {
                    timer.as_mut().reset(dl);
                }
                armed_deadline = desired_deadline;
            }

            let write_want = attempt.next_write_want(inflight_appends);
            let timer_due = armed_deadline.is_some_and(|dl| Instant::now() >= dl);
            let wait_linger = async {
                if let Some(batcher) = batcher.as_mut() {
                    batcher.linger.wait().await;
                }
            };

            tokio::select! {
                biased;

                // Abort seals atomically (`A8`): once observed, end the attempt immediately rather
                // than processing acks buffered in HTTP/2 after the abort (`Terms`).
                _ = shared.worker_abort.cancelled() => return AttemptExit::Sealed,

                // Process incoming acks / terminal errors / EOF ahead of timers and writes (`T10`).
                frame = attempt.acks.next() => match frame {
                    Some(Ok(frame)) => {
                        if let Err(exit) = on_ack(
                            shared,
                            inflight_appends,
                            attempt,
                            advised_reconnects,
                            frame.msg,
                            frame.reconnect_advised,
                        ) {
                            return exit;
                        }
                    }
                    Some(Err(err)) => return AttemptExit::error(err),
                    None => {
                        return AttemptExit::error(AppendError::ConnectionLost(
                            ConnectionLostError::new_with_context(
                                "response stream closed early while appends in flight",
                                false,
                                shared.context.clone(),
                            ),
                        ));
                    }
                },

                _ = async {
                    if !timer_due {
                        timer.as_mut().await;
                    }
                }, if armed_deadline.is_some() => {
                    if inflight_appends.is_empty() {
                        return AttemptExit::Ended("idle timeout");
                    }
                    attempt.acks.retire_connection();
                    return AttemptExit::error(AppendError::Timeout(
                        TimeoutError::new_with_context(
                            "append acknowledgement timed out",
                            shared.context.clone(),
                        ),
                    ));
                }

                _ = wait_linger, if linger_active => {}

                cap = async {
                    attempt
                        .send_stream
                        .next_capacity(write_want.expect("write_want is Some"))
                        .await
                }, if write_want.is_some() => {
                    match cap {
                        Ok(Some(cap)) => {
                            if !attempt.write_chunk(cap, inflight_appends, shared) {
                                return AttemptExit::Sealed;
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
}

fn on_ack(
    shared: &SessionShared,
    inflight_appends: &mut VecDeque<InflightAppend>,
    attempt: &mut Attempt,
    advised_reconnects: &mut AdvisedReconnects,
    proto_ack: proto::AppendAck,
    reconnect_advised: bool,
) -> Result<(), AttemptExit> {
    if attempt.acked >= attempt.batches_finished {
        return Err(AttemptExit::error(AppendError::Protocol(
            ProtocolError::new_with_context(
                "received ack for a batch that was not completely sent on this attempt",
                shared.context.clone(),
            ),
        )));
    }
    let front = inflight_appends
        .front()
        .expect("sent_unacked > 0 implies inflight_appends is non-empty");
    let ack =
        AppendAck::try_from_proto(proto_ack, front.meta.record_count, front.meta.match_seq_num)
            .map_err(|e| AttemptExit::error(e.with_context(&shared.context).into()))?;

    let ack_count = front.settlement.ack_count();
    let mut settled = None;
    let keep_going = shared
        .try_settle_ack(ack_count, ack.clone(), |state, post| {
            let mut append = inflight_appends
                .pop_front()
                .expect("inflight front checked during validation");
            // Release permit capacity and publish ticket outcomes under `state`, deferring caller
            // wakers into `post` and slot/frame drops until after unlocking (`A7`, `A8c`, `A9`).
            append.permit.release_locked(&mut state.permits, post);
            append.settlement.publish_ok_locked(ack, post);
            settled = Some(append);
            attempt.acked += 1;
            attempt.phase_since = Instant::now();
        })
        .map_err(AttemptExit::error)?;
    drop(settled);
    if !keep_going {
        return Err(AttemptExit::Sealed);
    }

    // T6a: stop starting new batches (and half-close if no partial frame is in progress).
    // `AppendSessionTask` is the sole writer on `attempt`, so no queued or post-ack batch can
    // start before this runs strictly outside `SessionShared::state`.
    if reconnect_advised && !attempt.draining_for_reconnect && advised_reconnects.should_reconnect()
    {
        advised_reconnects.record();
        attempt.start_draining_for_reconnect();
    }
    Ok(())
}

fn should_retry_append_session(
    err: &AppendError,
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
        future::Future,
        sync::{
            Arc, Mutex as StdMutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::{Context, Poll, Wake, Waker},
        time::Duration,
    };

    use futures_util::{FutureExt, poll};
    use http::StatusCode;
    use s2_api::v1::stream::s2s;
    use tokio::sync::{Notify, watch};

    use super::{
        AppendError, MatchSeqState, PermitsState, Phase, PostLock, SessionMutexState,
        SessionProgress, SessionShared, should_retry_append_session,
    };
    use crate::{
        cancel::CancellationToken,
        error::{ErrorContext, ServerError},
        types::{AppendRetryPolicy, BasinName, StreamName},
    };

    fn test_shared(bytes_permits: usize) -> Arc<SessionShared> {
        let basin: BasinName = "test-basin".parse().unwrap();
        let stream: StreamName = "test-stream".parse().unwrap();
        let (progress, _) = watch::channel(SessionProgress::default());
        Arc::new(SessionShared {
            basin,
            stream,
            compression: s2s::CompressionAlgorithm::None,
            context: ErrorContext::default(),
            is_producer: false,
            state: StdMutex::new(SessionMutexState {
                phase: Phase::Open,
                terminal_err: None,
                accepted_count: 0,
                acked_count: 0,
                last_ack: None,
                match_seq: MatchSeqState(None),
                permits: PermitsState::new(bytes_permits),
                commands: VecDeque::new(),
                pending_worker: None,
            }),
            task_notify: Notify::new(),
            worker_abort: CancellationToken::new(),
            abort_token: CancellationToken::new(),
            progress,
        })
    }

    fn server_error(status: StatusCode, code: &str) -> AppendError {
        AppendError::Server(ServerError::new(status, "test").with_code(code))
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
        let shared = test_shared(100);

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
        let mut cancel_fut = Box::pin(shared.reserve(30));
        assert!(poll!(cancel_fut.as_mut()).is_pending());
        drop(cancel_fut);

        drop(p_large);
        drop(p_extra);
        let full = shared
            .reserve(100)
            .now_or_never()
            .expect("all 100 bytes should be restored")
            .unwrap();
        drop(full);
    }

    // spec: r1 A4a, A4c, A9a, C12, T8
    #[tokio::test]
    async fn append_permits_woken_waiter_never_inflates_unacked_bytes_or_leaks_on_cancel_or_close()
    {
        // 1. Releasing capacity wakes W1 without prematurely debiting capacity; dropping W1 before
        //    or after `post.finish()` leaves `unacked_bytes() == 0` and unblocks subsequent
        //    callers.
        let shared = test_shared(100);
        let mut p1 = shared.reserve(100).await.unwrap();
        let mut w1 = Box::pin(shared.reserve(100));
        assert!(poll!(w1.as_mut()).is_pending());

        let post = {
            let mut state = shared.lock();
            let mut post = PostLock::default();
            p1.release_locked(&mut state.permits, &mut post);
            post
        };
        drop(p1);
        assert_eq!(shared.unacked_bytes(), 0);
        drop(w1);
        post.finish(&shared);

        assert_eq!(shared.unacked_bytes(), 0);
        let p2 = shared
            .reserve(100)
            .now_or_never()
            .expect("capacity must be immediately available")
            .unwrap();
        drop(p2);

        // 2. Woken-but-unpolled waiter across `Open -> Closing` never inflates `unacked_bytes()`
        //    during `Closing` (`A9a`) and fails with clean `SessionClosed(None)` on poll (`A4c`).
        let shared = test_shared(100);
        let p1 = shared.reserve(50).await.unwrap();
        let p2 = shared.reserve(50).await.unwrap();
        {
            // Simulate one accepted pending batch so `start_close()` enters `Phase::Closing`.
            shared.lock().accepted_count = 1;
        }
        let mut w3 = Box::pin(shared.reserve(50));
        assert!(poll!(w3.as_mut()).is_pending());
        drop(p1); // wakes `w3`, but do NOT poll `w3` yet!
        assert_eq!(shared.unacked_bytes(), 50);
        shared.start_close();
        assert_eq!(
            shared.unacked_bytes(),
            50,
            "unpolled woken waiter must not inflate unacked_bytes during Closing"
        );
        let err = w3
            .now_or_never()
            .expect("must fail immediately")
            .unwrap_err();
        assert!(matches!(
            err,
            AppendError::SessionClosed(ref c) if c.failure().is_none()
        ));
        drop(p2);

        // 3. Cancelling the client shutdown token synchronously wakes a parked waiter even with no
        //    background session task running (`C12`, `A4c`).
        struct FlagWake(AtomicBool);
        impl Wake for FlagWake {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
            fn wake_by_ref(self: &Arc<Self>) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let shared = test_shared(100);
        let _p1 = shared.reserve(100).await.unwrap();
        let mut parked = Box::pin(shared.reserve(100));
        let flag = Arc::new(FlagWake(AtomicBool::new(false)));
        let waker = Waker::from(flag.clone());
        assert!(
            parked
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        shared.abort_token.cancel();
        assert!(
            flag.0.load(Ordering::SeqCst),
            "abort_token.cancel() must wake parked reserve() synchronously without a worker task"
        );
        assert!(!shared.is_open());
        assert_eq!(shared.unacked_bytes(), 0);
        let err = parked
            .now_or_never()
            .expect("parked waiter must reject immediately once client shutdown cancels token")
            .unwrap_err();
        assert!(matches!(err, AppendError::SessionClosed(_)));
    }

    #[tokio::test]
    async fn append_permits_displaced_waker_drop_reentrancy_does_not_deadlock() {
        struct DropInspectWake {
            shared: Arc<SessionShared>,
            drops: Arc<AtomicUsize>,
        }
        impl Wake for DropInspectWake {
            fn wake(self: Arc<Self>) {
                let _ = self.shared.is_open();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                let _ = self.shared.is_open();
            }
        }
        impl Drop for DropInspectWake {
            fn drop(&mut self) {
                let _ = (self.shared.is_open(), self.shared.unacked_bytes());
                self.drops.fetch_add(1, Ordering::SeqCst);
            }
        }

        let shared = test_shared(100);
        let drops = Arc::new(AtomicUsize::new(0));
        let make_waker = || {
            Waker::from(Arc::new(DropInspectWake {
                shared: shared.clone(),
                drops: drops.clone(),
            }))
        };

        // 1. Canceling a parked reserve() drops its last Waker outside the mutex.
        let p1 = shared.reserve(100).await.unwrap();
        {
            let mut parked = Box::pin(shared.reserve(100));
            let waker = make_waker();
            assert!(
                parked
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(waker); // Only Notify + CancellationToken hold the Arc now.
            drop(parked);
        }
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // 2. Replacing a parked waiter's Waker drops the old Waker outside the mutex.
        let mut parked = Box::pin(shared.reserve(100));
        {
            let w1 = make_waker();
            assert!(
                parked
                    .as_mut()
                    .poll(&mut Context::from_waker(&w1))
                    .is_pending()
            );
        }
        {
            let w2 = make_waker();
            assert!(
                parked
                    .as_mut()
                    .poll(&mut Context::from_waker(&w2))
                    .is_pending()
            );
        }
        assert_eq!(drops.load(Ordering::SeqCst), 2);

        // 3. Granting capacity wakes and drops the stored Waker outside the mutex.
        drop(p1);
        let p2 = parked.await.unwrap();
        drop(p2);
        assert_eq!(drops.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn append_permits_prefix_checks_are_overflow_safe() {
        let mut permits = PermitsState::new(100);
        let _ = permits.enqueue_waiter(usize::MAX, Arc::new(Notify::new()));
        let _ = permits.enqueue_waiter(usize::MAX, Arc::new(Notify::new()));

        assert!(!permits.can_satisfy_new(1));
        let mut post = PostLock::default();
        permits.notify_head_if_eligible(&mut post);
        assert!(post.permit_waiters.is_empty());
    }

    // spec: r1 A4a, A4b
    #[tokio::test]
    async fn strict_fifo_permit_waiters_cannot_overtake_and_wake_targeted() {
        let shared = test_shared(100);
        let held = shared.reserve(100).await.unwrap();

        let mut w1 = Box::pin(shared.reserve(50));
        let mut w2 = Box::pin(shared.reserve(50));
        assert!(poll!(w1.as_mut()).is_pending());
        assert!(poll!(w2.as_mut()).is_pending());

        // Free all 100 bytes: both w1 and w2 fit, yet polling w2 first MUST NOT let w2 jump ahead
        // of w1, nor may a fresh caller jump ahead while waiters are queued (`A4a`).
        drop(held);
        assert!(
            poll!(w2.as_mut()).is_pending(),
            "A4a: second waiter must not overtake head waiter"
        );
        let mut w3 = Box::pin(shared.reserve(10));
        assert!(
            poll!(w3.as_mut()).is_pending(),
            "A4a: newly arriving caller must not bypass queued waiters"
        );

        // Once w1 polls and takes its permit, w2 becomes head and immediately fits.
        let p1 = poll!(w1.as_mut());
        let Poll::Ready(Ok(p1)) = p1 else {
            panic!("head waiter w1 must resolve immediately");
        };
        let p2 = poll!(w2.as_mut());
        let Poll::Ready(Ok(p2)) = p2 else {
            panic!("w2 must resolve once w1 completes and leaves 50 bytes");
        };
        // w3 still waits until capacity frees.
        assert!(poll!(w3.as_mut()).is_pending());
        drop(p1);
        let p3 = w3.await.unwrap();
        drop((p2, p3));

        // Dropping the head waiter wakes the next eligible waiter immediately (`A4a`).
        let held = shared.reserve(70).await.unwrap();
        let mut head = Box::pin(shared.reserve(50));
        let mut second = Box::pin(shared.reserve(30));
        assert!(poll!(head.as_mut()).is_pending());
        assert!(poll!(second.as_mut()).is_pending());
        drop(head);
        let p_second = tokio::time::timeout(Duration::from_secs(1), second)
            .await
            .expect("canceling head waiter must wake next eligible waiter immediately")
            .unwrap();
        drop((held, p_second));
    }

    #[test]
    fn client_close_folds_into_sealed_on_lock() {
        let shared = test_shared(100);
        shared.lock().accepted_count = 1;
        shared.abort_token.cancel();

        let state = shared.lock();
        assert!(state.phase.is_sealed());
        assert!(matches!(state.terminal_err, Some(AppendError::Aborted(_))));
        drop(state);
        assert!(!shared.is_open());
        assert_eq!(shared.unacked_bytes(), 0);
    }

    #[test]
    fn producer_batch_error_settlement_publishes_all_siblings_before_waking() {
        use std::sync::Mutex;

        use super::{
            BatchSettlement, ProducerBatchSettlement, SubmitTicket, record_ticket_channel,
        };
        use crate::producer::RecordTicket;

        let (tx0, slot0) = record_ticket_channel();
        let (tx1, slot1) = record_ticket_channel();
        let mut settlement = ProducerBatchSettlement::new();
        settlement.push(tx0);
        settlement.push(tx1);
        let mut t0 = SubmitTicket::new(slot0);
        let t1 = Arc::new(Mutex::new(SubmitTicket::new(slot1)));
        let sibling_ready = Arc::new(AtomicBool::new(false));

        struct CheckSiblingWake {
            sibling: Arc<Mutex<RecordTicket>>,
            sibling_ready: Arc<AtomicBool>,
        }
        impl Wake for CheckSiblingWake {
            fn wake(self: Arc<Self>) {
                if (&mut *self.sibling.lock().unwrap())
                    .now_or_never()
                    .is_some()
                {
                    self.sibling_ready.store(true, Ordering::SeqCst);
                }
            }
            fn wake_by_ref(self: &Arc<Self>) {
                if (&mut *self.sibling.lock().unwrap())
                    .now_or_never()
                    .is_some()
                {
                    self.sibling_ready.store(true, Ordering::SeqCst);
                }
            }
        }

        let waker = Waker::from(Arc::new(CheckSiblingWake {
            sibling: t1.clone(),
            sibling_ready: sibling_ready.clone(),
        }));
        assert!(
            std::pin::Pin::new(&mut t0)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );

        let err = Arc::new(server_error(
            StatusCode::PRECONDITION_FAILED,
            "seq_num_mismatch",
        ));
        BatchSettlement::Producer(settlement).settle_err(err);

        assert!(
            sibling_ready.load(Ordering::SeqCst),
            "A6: sibling ticket must already be published before first ticket's waker fires"
        );
        assert!((&mut t0).now_or_never().is_some());
    }

    #[test]
    fn append_permit_merge_combines_bytes_without_leaking() {
        let shared = test_shared(100);
        let mut p1 = shared.reserve(30).now_or_never().unwrap().unwrap();
        let p2 = shared.reserve(40).now_or_never().unwrap().unwrap();
        assert_eq!(shared.unacked_bytes(), 70);

        p1.merge(p2);
        assert_eq!(shared.unacked_bytes(), 70);

        drop(p1);
        assert_eq!(shared.unacked_bytes(), 0);
        assert!(shared.reserve(100).now_or_never().unwrap().is_ok());
    }

    // spec: r1 A3, A8, A8a, A8c, C12
    #[test]
    fn closing_unused_session_completes_without_worker_task() {
        // Clean close on an unused session publishes `progress.closed` immediately without
        // waiting on a parked worker task.
        let shared = test_shared(1024);
        assert!(matches!(shared.close().now_or_never(), Some(Ok(()))));
        assert!(!shared.is_open());
        assert_eq!(shared.unacked_bytes(), 0);

        // Client-closed (`C12`) unused session also completes `close()` cleanly and immediately
        // because nothing was pending (`A8`, `A8c`).
        let shared = test_shared(1024);
        shared.abort_token.cancel();
        assert!(matches!(shared.close().now_or_never(), Some(Ok(()))));
        assert!(!shared.is_open());
        assert_eq!(shared.unacked_bytes(), 0);
    }

    struct LockProbeBuf {
        data: Vec<u8>,
        shared: Arc<SessionShared>,
        dropped_unlocked: Arc<AtomicBool>,
    }

    impl AsRef<[u8]> for LockProbeBuf {
        fn as_ref(&self) -> &[u8] {
            &self.data
        }
    }

    impl Drop for LockProbeBuf {
        fn drop(&mut self) {
            // `try_lock()` succeeds iff `SessionShared::state` is NOT held on this thread.
            let unlocked = self.shared.state.try_lock().is_ok();
            self.dropped_unlocked.store(unlocked, Ordering::SeqCst);
        }
    }

    fn probe_record(
        shared: &Arc<SessionShared>,
        data: &[u8],
    ) -> (crate::types::AppendRecord, usize, Arc<AtomicBool>) {
        let dropped_unlocked = Arc::new(AtomicBool::new(false));
        let rec = crate::types::AppendRecord::new(bytes::Bytes::from_owner(LockProbeBuf {
            data: data.to_vec(),
            shared: shared.clone(),
            dropped_unlocked: dropped_unlocked.clone(),
        }));
        let bytes = rec.metered_bytes();
        (rec, bytes, dropped_unlocked)
    }

    fn drain_commands_unlocked(shared: &Arc<SessionShared>) -> Vec<super::SessionCommand> {
        let mut state = shared.lock();
        state.commands.drain(..).collect()
    }

    fn settle_drained(drained: Vec<super::SessionCommand>) {
        use super::SessionCommand;
        use crate::error::AbortedError;
        let err = Arc::new(AppendError::Aborted(AbortedError::new("test drain")));
        for cmd in drained {
            match cmd {
                SessionCommand::Record(r) => {
                    r.ack_tx.send_err(err.clone());
                }
                SessionCommand::Batch(b) => {
                    b.ack_tx.send(Err(err.clone()));
                }
                SessionCommand::FlushCut => {}
            }
        }
    }

    /// Waker that inspects `SessionShared::state` at the exact moment a preceding waiter wakes
    /// this waiter via `PostLock::finish`, proving single-lock grant+enqueue atomicity.
    struct CommandCountWaker {
        shared: Arc<SessionShared>,
        woken_unlocked: AtomicBool,
        commands_seen_on_wake: std::sync::atomic::AtomicUsize,
        wakes: std::sync::atomic::AtomicUsize,
    }

    impl std::task::Wake for CommandCountWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.wakes.fetch_add(1, Ordering::SeqCst);
            if let Ok(state) = self.shared.state.try_lock() {
                self.woken_unlocked.store(true, Ordering::SeqCst);
                self.commands_seen_on_wake
                    .store(state.commands.len(), Ordering::SeqCst);
            }
        }
    }

    // spec: r1 A4a, A4c, A5, A9, C11
    #[test]
    fn fused_submit_record_fast_path_overflow_and_closed() {
        // Uncontested fast path accepts in a single poll, debits capacity, claims `match_seq`,
        // and enqueues the record command.
        let shared = test_shared(100);
        shared.lock().match_seq = MatchSeqState(Some(u64::MAX - 1));
        let (rec0, bytes0, dropped0) = probe_record(&shared, b"hello");
        let _ticket0 = shared
            .submit_record(rec0, bytes0)
            .now_or_never()
            .expect("uncontested submit_record resolves synchronously")
            .expect("first record at u64::MAX - 1 succeeds");
        assert_eq!(shared.unacked_bytes(), bytes0);
        assert_eq!(shared.unacked_count(), 1);
        assert_eq!(shared.lock().commands.len(), 1);

        // Fast-path `match_seq` overflow fails with Validation before debiting permits and drops
        // caller-owned buffer strictly outside the mutex.
        let (overflow_rec, overflow_bytes, dropped_overflow) = probe_record(&shared, b"overflow");
        let err = shared
            .submit_record(overflow_rec, overflow_bytes)
            .now_or_never()
            .expect("overflow resolves immediately")
            .expect_err("match_seq overflow must fail");
        assert!(matches!(err, AppendError::Validation(_)));
        assert!(
            dropped_overflow.load(Ordering::SeqCst),
            "C11/A9: record buffer must drop outside SessionShared::state mutex on overflow"
        );
        assert_eq!(
            shared.unacked_bytes(),
            bytes0,
            "failed fast-path submit must not debit permits"
        );
        assert_eq!(shared.unacked_count(), 1);

        // Draining and settling outside the lock drops the accepted caller-owned buffer unlocked
        // and refunds capacity cleanly (with no Arc<SessionShared> cycle left behind).
        let drained = drain_commands_unlocked(&shared);
        assert_eq!(drained.len(), 1);
        settle_drained(drained);
        assert!(
            dropped0.load(Ordering::SeqCst),
            "accepted caller-owned buffer must drop outside SessionShared::state mutex"
        );
        assert_eq!(shared.unacked_bytes(), 0);

        // Closed session rejects immediately and drops caller-owned buffer outside the mutex.
        shared.abort("test");
        let (closed_rec, closed_bytes, dropped_closed) = probe_record(&shared, b"closed");
        let err = shared
            .submit_record(closed_rec, closed_bytes)
            .now_or_never()
            .expect("closed submit resolves immediately")
            .expect_err("closed submit must fail");
        assert!(matches!(err, AppendError::SessionClosed(_)));
        assert!(
            dropped_closed.load(Ordering::SeqCst),
            "C11/A9: record buffer must drop outside SessionShared::state mutex on closed session"
        );
    }

    // spec: r1 A4a, A5, A9, C11
    #[tokio::test]
    async fn fused_submit_record_contended_fifo_atomicity_and_overflow() {
        use super::SessionCommand;

        // 1. Contended FIFO grant + enqueue atomicity: register an inspecting waker on waiter B.
        //    When A wakes B during `PostLock::finish`, A's command must ALREADY be in `commands` (a
        //    two-lock grant-then-accept implementation would wake B with `commands.len() == 0`).
        let shared = test_shared(50);
        shared.lock().match_seq = MatchSeqState(Some(10));
        let blocker = shared
            .reserve(40)
            .now_or_never()
            .expect("initial blocker resolves")
            .expect("blocker ok");
        let (rec_a, bytes_a, dropped_a) = probe_record(&shared, b"first-waiter");
        let (rec_b, bytes_b, dropped_b) = probe_record(&shared, b"second-waiter");
        assert!(bytes_a > 10 && bytes_a + bytes_b <= 50);

        let mut fut_a = Box::pin(shared.submit_record(rec_a, bytes_a));
        assert!(fut_a.as_mut().now_or_never().is_none(), "A must queue");

        // Free capacity before A resumes; newcomer B must still queue behind A and register its
        // inspecting waker on B's Notify.
        drop(blocker);
        let probe_waker = Arc::new(CommandCountWaker {
            shared: shared.clone(),
            woken_unlocked: AtomicBool::new(false),
            commands_seen_on_wake: std::sync::atomic::AtomicUsize::new(0),
            wakes: std::sync::atomic::AtomicUsize::new(0),
        });
        let waker_b = std::task::Waker::from(probe_waker.clone());
        let mut cx_b = std::task::Context::from_waker(&waker_b);
        let mut fut_b = Box::pin(shared.submit_record(rec_b, bytes_b));
        assert!(
            fut_b.as_mut().poll(&mut cx_b).is_pending(),
            "newcomer B must not overtake queued head waiter A"
        );

        let _ticket_a = fut_a
            .as_mut()
            .now_or_never()
            .expect("A resolves on wakeup")
            .expect("A granted and accepted");
        assert_eq!(
            probe_waker.wakes.load(Ordering::SeqCst),
            1,
            "A must wake queued waiter B once remaining capacity satisfies B"
        );
        assert!(
            probe_waker.woken_unlocked.load(Ordering::SeqCst),
            "B's waker must run strictly outside SessionShared::state mutex"
        );
        assert_eq!(
            probe_waker.commands_seen_on_wake.load(Ordering::SeqCst),
            1,
            "A's command must already be enqueued at the instant A wakes B (fused single-lock grant+accept)"
        );

        let _ticket_b = fut_b
            .as_mut()
            .now_or_never()
            .expect("B resolves after A wakes head")
            .expect("B granted and accepted");
        assert_eq!(shared.unacked_bytes(), bytes_a + bytes_b);
        let drained = drain_commands_unlocked(&shared);
        let seqs: Vec<Option<u64>> = drained
            .iter()
            .map(|cmd| match cmd {
                SessionCommand::Record(r) => r.match_seq_num,
                SessionCommand::Batch(_) | SessionCommand::FlushCut => {
                    panic!("expected record command")
                }
            })
            .collect();
        assert_eq!(seqs, vec![Some(10), Some(11)]);
        settle_drained(drained);
        assert!(dropped_a.load(Ordering::SeqCst));
        assert!(dropped_b.load(Ordering::SeqCst));
        assert_eq!(shared.unacked_bytes(), 0);

        // 2. Contended `match_seq` overflow on grant fails with Validation without debiting
        //    permits, drops the caller buffer outside the lock, and immediately wakes the next FIFO
        //    waiter.
        let shared = test_shared(50);
        shared.lock().match_seq = MatchSeqState(Some(u64::MAX));
        let blocker = shared.reserve(40).await.unwrap();
        let (rec_ov, bytes_ov, dropped_ov) = probe_record(&shared, b"contended-ov");
        let mut fut_ov = Box::pin(shared.submit_record(rec_ov, bytes_ov));
        let mut fut_next = Box::pin(shared.reserve(30));
        assert!(fut_ov.as_mut().now_or_never().is_none());
        assert!(fut_next.as_mut().now_or_never().is_none());

        drop(blocker);
        let err = fut_ov.await.expect_err("contended overflow must fail");
        assert!(matches!(err, AppendError::Validation(_)));
        assert!(
            dropped_ov.load(Ordering::SeqCst),
            "C11/A9: contended overflow buffer must drop outside mutex"
        );
        let next_permit = fut_next
            .await
            .expect("next waiter must wake immediately after head waiter overflow");
        assert_eq!(shared.unacked_bytes(), 30);
        drop(next_permit);
        assert_eq!(shared.unacked_bytes(), 0);
    }

    // spec: r1 A4a, A4c, A8a, A8c, A9, C11
    #[tokio::test]
    async fn fused_submit_record_contended_cancel_close_and_abort() {
        // 1. Cancelling a queued `submit_record` removes the waiter, drops the caller buffer
        //    strictly outside the mutex, and immediately wakes the next eligible waiter.
        let shared = test_shared(50);
        let blocker = shared.reserve(30).await.unwrap();
        let (rec_cancel, bytes_cancel, dropped_cancel) = probe_record(&shared, b"0123456789012345");
        assert!(bytes_cancel > 20, "must block behind 30-byte blocker");
        let mut fut_cancel = Box::pin(shared.submit_record(rec_cancel, bytes_cancel));
        let mut fut_behind = Box::pin(shared.reserve(20));
        assert!(fut_cancel.as_mut().now_or_never().is_none());
        assert!(fut_behind.as_mut().now_or_never().is_none());

        drop(fut_cancel);
        assert!(
            dropped_cancel.load(Ordering::SeqCst),
            "C11/A9: cancelled queued record must drop outside mutex"
        );
        let behind_permit = fut_behind
            .await
            .expect("waiter behind cancelled head must wake immediately");
        assert_eq!(shared.unacked_bytes(), 50);
        drop(behind_permit);
        drop(blocker);
        assert_eq!(shared.unacked_bytes(), 0);

        // 2. Both `abort()` and real `start_close()` (transitioning into `Phase::Closing` with
        //    outstanding work) reject queued submits with `SessionClosed` and drop caller-owned
        //    buffers outside the mutex.
        for graceful in [false, true] {
            let shared = test_shared(50);
            let (rec_pending, bytes_pending, dropped_pending) = probe_record(&shared, b"p");
            let _pending_ticket = shared
                .submit_record(rec_pending, bytes_pending)
                .now_or_never()
                .expect("pending record resolves")
                .expect("pending record accepted");
            let blocker = shared.reserve(50 - bytes_pending).await.unwrap();
            let (rec_q, bytes_q, dropped_q) = probe_record(&shared, b"queued-close");
            let mut fut_q = Box::pin(shared.submit_record(rec_q, bytes_q));
            assert!(fut_q.as_mut().now_or_never().is_none());
            if graceful {
                shared.start_close();
                assert!(matches!(shared.phase(), Phase::Closing));
            } else {
                shared.abort("test");
                assert!(matches!(shared.phase(), Phase::Sealed));
            }
            let err = fut_q
                .await
                .expect_err("queued submit must fail on close/abort");
            assert!(matches!(err, AppendError::SessionClosed(_)));
            assert!(
                dropped_q.load(Ordering::SeqCst),
                "C11/A9: queued record must drop outside mutex on close/abort (graceful={graceful})"
            );
            drop(blocker);
            let drained = drain_commands_unlocked(&shared);
            assert_eq!(drained.len(), 1);
            settle_drained(drained);
            assert!(dropped_pending.load(Ordering::SeqCst));
            assert_eq!(shared.unacked_bytes(), 0);
        }
    }

    // spec: r1 A4a, A4c, A9, C11
    #[tokio::test]
    async fn fused_submit_batch_defers_encoding_and_preserves_fifo() {
        use crate::types::AppendInput;

        // 1. Contended `submit_batch` preserves caller-owned buffers while queued (no upfront wire
        //    encoding), wakes the next waiter only after pushing A's command atomically, and
        //    refunds capacity cleanly when drained.
        let shared = test_shared(64);
        let blocker = shared.reserve(50).await.unwrap();
        let (rec_a, _, dropped_a) = probe_record(&shared, b"batch-a");
        let (rec_b, _, dropped_b) = probe_record(&shared, b"batch-b");
        let batch_a = AppendInput::new([rec_a]);
        let batch_b = AppendInput::new([rec_b]);
        let bytes_ba = batch_a.metered_bytes();
        let bytes_bb = batch_b.metered_bytes();

        let mut fut_ba = Box::pin(shared.submit_batch(batch_a, bytes_ba));
        assert!(fut_ba.as_mut().now_or_never().is_none());
        // Caller-owned buffer is still live while queued — proving encoding was deferred.
        assert!(!dropped_a.load(Ordering::SeqCst));

        drop(blocker);
        let probe_waker = Arc::new(CommandCountWaker {
            shared: shared.clone(),
            woken_unlocked: AtomicBool::new(false),
            commands_seen_on_wake: std::sync::atomic::AtomicUsize::new(0),
            wakes: std::sync::atomic::AtomicUsize::new(0),
        });
        let waker_b = std::task::Waker::from(probe_waker.clone());
        let mut cx_b = std::task::Context::from_waker(&waker_b);
        let mut fut_bb = Box::pin(shared.submit_batch(batch_b, bytes_bb));
        assert!(fut_bb.as_mut().poll(&mut cx_b).is_pending());
        assert!(!dropped_b.load(Ordering::SeqCst));

        let _t_ba = fut_ba
            .as_mut()
            .now_or_never()
            .expect("batch A resolves on wakeup")
            .expect("batch A accepted");
        assert_eq!(probe_waker.wakes.load(Ordering::SeqCst), 1);
        assert!(probe_waker.woken_unlocked.load(Ordering::SeqCst));
        assert_eq!(probe_waker.commands_seen_on_wake.load(Ordering::SeqCst), 1);

        let _t_bb = fut_bb
            .as_mut()
            .now_or_never()
            .expect("batch B resolves after A wakes head")
            .expect("batch B accepted");
        assert_eq!(shared.unacked_bytes(), bytes_ba + bytes_bb);
        let drained = drain_commands_unlocked(&shared);
        assert_eq!(drained.len(), 2);
        settle_drained(drained);
        assert!(dropped_a.load(Ordering::SeqCst));
        assert!(dropped_b.load(Ordering::SeqCst));
        assert_eq!(shared.unacked_bytes(), 0);

        // 2. Already-closed session skips encoding and drops caller-owned batch outside mutex.
        shared.abort("test");
        let (rec_closed, _, dropped_closed) = probe_record(&shared, b"batch-closed");
        let batch_closed = AppendInput::new([rec_closed]);
        let bytes_closed = batch_closed.metered_bytes();
        let err = shared
            .submit_batch(batch_closed, bytes_closed)
            .now_or_never()
            .expect("closed batch submit resolves immediately")
            .expect_err("closed batch submit must fail");
        assert!(matches!(err, AppendError::SessionClosed(_)));
        assert!(
            dropped_closed.load(Ordering::SeqCst),
            "C11/A9: closed batch submit must drop caller buffer outside mutex"
        );
    }

    // spec: r1 A8c, A9, C11
    #[tokio::test]
    async fn drain_commands_aborts_backlog_without_encoding_remaining_batches() {
        use crate::{
            api::{BaseClient, BasinClient},
            types::{AppendInput, S2Config, S2Endpoints},
        };

        struct AbortOnDrop {
            data: Vec<u8>,
            shared: Arc<SessionShared>,
        }
        impl AsRef<[u8]> for AbortOnDrop {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.shared.abort("mid-drain abort");
            }
        }

        let shared = test_shared(256);
        // Batch 1 triggers abort when `encode_append_batch` consumes its input during drain.
        let rec1 = crate::types::AppendRecord::new(bytes::Bytes::from_owner(AbortOnDrop {
            data: b"batch-1".to_vec(),
            shared: shared.clone(),
        }));
        let batch1 = AppendInput::new([rec1]);
        let bytes1 = batch1.metered_bytes();
        let ticket1 = shared
            .submit_batch(batch1, bytes1)
            .now_or_never()
            .expect("batch 1 resolves")
            .expect("batch 1 accepted");

        // Batch 2 sits behind batch 1 in the same drained queue.
        let (rec2, _, dropped2) = probe_record(&shared, b"batch-2");
        let batch2 = AppendInput::new([rec2]);
        let bytes2 = batch2.metered_bytes();
        let ticket2 = shared
            .submit_batch(batch2, bytes2)
            .now_or_never()
            .expect("batch 2 resolves")
            .expect("batch 2 accepted");

        let config = S2Config::new("token").with_endpoints(
            S2Endpoints::new("http://127.0.0.1:80", "http://127.0.0.1:80").unwrap(),
        );
        let base = BaseClient::init(&config).unwrap();
        let account_base_url = config.endpoints.account_endpoint().parse().unwrap();
        let client = BasinClient::init(
            "test-basin".parse().unwrap(),
            &config.endpoints,
            account_base_url,
            base,
        );
        let mut task = super::AppendSessionTask {
            client,
            headers: super::StreamHeaders {
                encryption: None,
                stream_config: None,
            },
            shared: shared.clone(),
            inflight_appends: VecDeque::new(),
            unsettled_commands: VecDeque::new(),
            batcher: None,
            attempt: None,
        };

        assert!(
            task.drain_commands().is_none(),
            "mid-drain abort must short-circuit before encoding remaining backlog"
        );
        assert_eq!(task.inflight_appends.len(), 1);
        assert_eq!(
            task.unsettled_commands.len(),
            1,
            "batch 2 must remain unencoded in unsettled_commands"
        );
        assert!(
            !dropped2.load(Ordering::SeqCst),
            "batch 2's buffer was never consumed by encode_append_batch"
        );

        task.close_session(None);
        assert!(
            dropped2.load(Ordering::SeqCst),
            "batch 2's buffer must drop strictly outside mutex during settlement"
        );
        assert!(matches!(
            ticket1.now_or_never(),
            Some(Err(AppendError::SessionClosed(_)))
        ));
        assert!(matches!(
            ticket2.now_or_never(),
            Some(Err(AppendError::SessionClosed(_)))
        ));
        assert_eq!(shared.unacked_bytes(), 0);
    }

    // spec: r1 A6
    #[test]
    fn producer_sibling_tickets_share_outcome_and_terminal_error_without_duplication() {
        use super::{
            BatchSettlement, ProducerBatchSettlement, RecordOutcomeTarget, SubmitTicket,
            record_ticket_channel,
        };

        // 1. Batched siblings share one `SharedBatchOutcome` allocation so `settle_err` and
        //    `publish_ok_locked` transition all siblings atomically with O(1) error storage.
        let mut settlement = ProducerBatchSettlement::new();
        let mut slots = Vec::with_capacity(1000);
        for _ in 0..1000 {
            let (tx, slot) = record_ticket_channel();
            settlement.push(tx);
            slots.push(slot);
        }

        let big_err = Arc::new(AppendError::Server(crate::error::ServerError::new(
            StatusCode::BAD_GATEWAY,
            "x".repeat(32 * 1024),
        )));
        BatchSettlement::Producer(settlement).settle_err(big_err.clone());

        // Only `big_err` + the ONE shared `ProducerBatchSettlement::outcome` hold the error Arc
        // (not 1,000 copies).
        assert_eq!(Arc::strong_count(&big_err), 2);
        let first_batch_ptr = match slots[0].target.get().unwrap() {
            RecordOutcomeTarget::Batched { batch, .. } => Arc::as_ptr(batch),
            RecordOutcomeTarget::Direct(_) => panic!("expected Batched target"),
        };
        for slot in &slots {
            match slot.target.get().unwrap() {
                RecordOutcomeTarget::Batched { batch, .. } => {
                    assert_eq!(Arc::as_ptr(batch), first_batch_ptr);
                }
                RecordOutcomeTarget::Direct(_) => panic!("expected Batched target"),
            }
            let ticket = SubmitTicket::new(slot.clone());
            assert!(matches!(
                ticket.now_or_never(),
                Some(Err(AppendError::Server(e))) if e.message.len() == 32 * 1024
            ));
        }

        // 2. Direct queued tickets also share one `Arc<AppendError>` without cloning the message.
        let queued_err = Arc::new(AppendError::SessionClosed(
            crate::error::SessionClosedError::new(Some((*big_err).clone())),
        ));
        let mut queued_slots = Vec::with_capacity(4096);
        for _ in 0..4096 {
            let (tx, slot) = record_ticket_channel();
            tx.send_err(queued_err.clone());
            queued_slots.push(slot);
        }
        assert_eq!(Arc::strong_count(&queued_err), 4097);
        drop(queued_slots);
        assert_eq!(Arc::strong_count(&queued_err), 1);

        // 3. Cross-thread sibling polling never observes one sibling Ready while another is Pending
        //    for the same batch (`A6`).
        for round in 0..200 {
            let (tx0, slot0) = record_ticket_channel();
            let (tx1, slot1) = record_ticket_channel();
            let mut settlement = ProducerBatchSettlement::new();
            settlement.push(tx0);
            settlement.push(tx1);
            let mut t0 = SubmitTicket::new(slot0);
            let mut t1 = SubmitTicket::new(slot1);
            let err = big_err.clone();
            let setter = std::thread::spawn(move || {
                BatchSettlement::Producer(settlement).settle_err(err);
            });
            loop {
                let r0 = (&mut t0).now_or_never();
                let r1 = (&mut t1).now_or_never();
                if r0.is_some() {
                    assert!(
                        r1.is_some(),
                        "A6 violation in round {round}: sibling 0 Ready while sibling 1 Pending"
                    );
                    break;
                }
                if r1.is_some() {
                    assert!(
                        (&mut t0).now_or_never().is_some(),
                        "A6 violation in round {round}: sibling 1 Ready while sibling 0 Pending"
                    );
                    break;
                }
                std::hint::spin_loop();
            }
            setter.join().unwrap();
        }
    }

    // spec: r1 A6
    #[test]
    fn panicking_waker_does_not_strand_sibling_tickets() {
        use super::{
            BatchSettlement, ProducerBatchSettlement, SubmitTicket, record_ticket_channel,
        };

        struct PanicWake;
        impl Wake for PanicWake {
            fn wake(self: Arc<Self>) {
                panic!("custom waker panic");
            }
        }

        struct CountWake(AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        // 1. ProducerBatchSettlement::settle_err still wakes remaining siblings after a panic.
        let mut settlement = ProducerBatchSettlement::new();
        let (tx0, slot0) = record_ticket_channel();
        let (tx1, slot1) = record_ticket_channel();
        let (tx2, slot2) = record_ticket_channel();
        settlement.push(tx0);
        settlement.push(tx1);
        settlement.push(tx2);

        let mut t0 = SubmitTicket::new(slot0);
        let mut t1 = SubmitTicket::new(slot1);
        let mut t2 = SubmitTicket::new(slot2);

        let panic_waker = Waker::from(Arc::new(PanicWake));
        let count1 = Arc::new(CountWake(AtomicUsize::new(0)));
        let count2 = Arc::new(CountWake(AtomicUsize::new(0)));
        assert!(
            std::pin::Pin::new(&mut t0)
                .poll(&mut Context::from_waker(&panic_waker))
                .is_pending()
        );
        assert!(
            std::pin::Pin::new(&mut t1)
                .poll(&mut Context::from_waker(&Waker::from(count1.clone())))
                .is_pending()
        );
        assert!(
            std::pin::Pin::new(&mut t2)
                .poll(&mut Context::from_waker(&Waker::from(count2.clone())))
                .is_pending()
        );

        let err = Arc::new(AppendError::Server(ServerError::new(
            StatusCode::BAD_GATEWAY,
            "boom",
        )));
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            BatchSettlement::Producer(settlement).settle_err(err);
        }));
        assert!(res.is_err(), "first waker panic should propagate");
        assert_eq!(count1.0.load(Ordering::SeqCst), 1);
        assert_eq!(count2.0.load(Ordering::SeqCst), 1);
        assert!(t1.now_or_never().is_some());
        assert!(t2.now_or_never().is_some());

        // 2. PostLock::finish publishes progress, notifies task, and wakes remaining wakers even
        //    when the first waker panics.
        let shared = test_shared(1024);
        let count_after = Arc::new(CountWake(AtomicUsize::new(0)));
        let post = PostLock {
            publish_acked: Some(7),
            notify_task: true,
            wakers: vec![
                Waker::from(Arc::new(PanicWake)),
                Waker::from(count_after.clone()),
            ],
            ..Default::default()
        };
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            post.finish(&shared);
        }));
        assert!(res.is_err());
        assert_eq!(shared.progress.borrow().acked_count, 7);
        assert_eq!(count_after.0.load(Ordering::SeqCst), 1);

        // 3. PostLock::finish still notifies remaining permit waiters, publishes progress, notifies
        //    the worker task, and wakes ticket wakers even when an earlier permit waiter's custom
        //    waker panics inside `notify.notify_one()`.
        let shared = test_shared(1024);
        let permit_panic = Arc::new(Notify::new());
        let permit_ok = Arc::new(Notify::new());
        let mut fut_panic = Box::pin(permit_panic.notified());
        let mut fut_ok = Box::pin(permit_ok.notified());
        let mut task_fut = Box::pin(shared.task_notify.notified());

        let count_permit = Arc::new(CountWake(AtomicUsize::new(0)));
        let count_task = Arc::new(CountWake(AtomicUsize::new(0)));
        let count_ticket = Arc::new(CountWake(AtomicUsize::new(0)));
        assert!(
            fut_panic
                .as_mut()
                .poll(&mut Context::from_waker(&panic_waker))
                .is_pending()
        );
        assert!(
            fut_ok
                .as_mut()
                .poll(&mut Context::from_waker(&Waker::from(count_permit.clone())))
                .is_pending()
        );
        assert!(
            task_fut
                .as_mut()
                .poll(&mut Context::from_waker(&Waker::from(count_task.clone())))
                .is_pending()
        );

        let post = PostLock {
            permit_waiters: vec![permit_panic.clone(), permit_ok.clone()],
            publish_acked: Some(11),
            notify_task: true,
            wakers: vec![Waker::from(count_ticket.clone())],
            ..Default::default()
        };
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            post.finish(&shared);
        }));
        assert!(res.is_err(), "panicking permit waiter must propagate");
        assert_eq!(count_permit.0.load(Ordering::SeqCst), 1);
        assert_eq!(shared.progress.borrow().acked_count, 11);
        assert_eq!(count_task.0.load(Ordering::SeqCst), 1);
        assert_eq!(count_ticket.0.load(Ordering::SeqCst), 1);

        // 4. `abort()` wakes both the worker-only abort token and a second blocked reservation even
        //    when the first waiter's custom waker panics inside `abort_token.cancel()`.
        let shared = test_shared(100);
        let held = shared.reserve(100).now_or_never().unwrap().unwrap();
        let mut r1 = Box::pin(shared.reserve(50));
        let mut r2 = Box::pin(shared.reserve(50));
        let mut worker_wait = Box::pin(shared.worker_abort.cancelled());
        let count_r2 = Arc::new(CountWake(AtomicUsize::new(0)));
        let count_worker = Arc::new(CountWake(AtomicUsize::new(0)));
        assert!(
            r1.as_mut()
                .poll(&mut Context::from_waker(&panic_waker))
                .is_pending()
        );
        assert!(
            r2.as_mut()
                .poll(&mut Context::from_waker(&Waker::from(count_r2.clone())))
                .is_pending()
        );
        assert!(
            worker_wait
                .as_mut()
                .poll(&mut Context::from_waker(&Waker::from(count_worker.clone())))
                .is_pending()
        );
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            shared.abort("aborted");
        }));
        assert!(res.is_err(), "panicking reservation waker must propagate");
        assert_eq!(
            count_worker.0.load(Ordering::SeqCst),
            1,
            "worker_abort must wake even if a caller reservation waker panics"
        );
        assert!(
            count_r2.0.load(Ordering::SeqCst) >= 1,
            "second blocked reservation must still be woken on abort"
        );
        let err = r2.now_or_never().expect("r2 ready").unwrap_err();
        assert!(matches!(err, AppendError::SessionClosed(e) if e.failure().is_none()));
        drop(held);
    }

    // spec: r1 A3, A8, C12
    #[test]
    fn opening_append_session_and_producer_outside_tokio_runtime_does_not_panic() {
        use crate::{
            S2,
            producer::ProducerConfig,
            session::AppendSessionConfig,
            types::{AppendRecord, S2Config, S2Endpoints},
        };

        let config = S2Config::new("test-token")
            .with_endpoints(S2Endpoints::single("http://127.0.0.1:1").unwrap());
        let s2 = S2::new(config).unwrap();
        let stream = s2
            .basin("test-basin".parse().unwrap())
            .stream("test-stream".parse().unwrap());

        // Construct, inspect A9 counters, flush, and close unused sessions without a Tokio runtime.
        let session = stream.append_session(AppendSessionConfig::new()).unwrap();
        assert!(session.is_open());
        assert_eq!(session.unacked_bytes(), 0);
        assert_eq!(session.unacked_batches(), 0);
        assert_eq!(session.acked_batches(), 0);
        assert!(session.last_ack().is_none());
        assert!(session.flush().now_or_never().unwrap().is_ok());
        assert!(session.close().now_or_never().unwrap().is_ok());
        assert!(!session.is_open());

        let producer = stream.producer(ProducerConfig::new()).unwrap();
        assert!(producer.is_open());
        assert_eq!(producer.unacked_bytes(), 0);
        assert_eq!(producer.unacked_records(), 0);
        assert_eq!(producer.acked_records(), 0);
        assert!(producer.last_ack().is_none());
        assert!(producer.flush().now_or_never().unwrap().is_ok());
        assert!(producer.close().now_or_never().unwrap().is_ok());
        assert!(!producer.is_open());

        // Dropping or aborting unused sessions outside a Tokio runtime does not panic.
        let dropped = stream.append_session(AppendSessionConfig::new()).unwrap();
        drop(dropped);
        let aborted = stream.producer(ProducerConfig::new()).unwrap();
        aborted.abort();
        assert!(!aborted.is_open());
        assert!(aborted.close().now_or_never().unwrap().is_ok());

        // First submit/reserve outside Tokio on a session constructed outside Tokio panics cleanly
        // BEFORE mutating capacity or aborting the session.
        let no_rt_session = stream.append_session(AppendSessionConfig::new()).unwrap();
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = no_rt_session
                .submit(AppendRecord::new("hello"))
                .now_or_never();
        }));
        assert!(panic_res.is_err());
        assert!(no_rt_session.is_open());
        assert_eq!(no_rt_session.unacked_bytes(), 0);
        assert_eq!(no_rt_session.unacked_batches(), 0);
        assert!(no_rt_session.close().now_or_never().unwrap().is_ok());

        // A session constructed INSIDE a Tokio runtime captures its Handle so the first
        // `reserve()`/`submit()` can run from a plain non-Tokio thread without panicking.
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let rt_session =
            rt.block_on(async { stream.append_session(AppendSessionConfig::new()).unwrap() });
        let permit = rt_session
            .reserve(64)
            .now_or_never()
            .expect("uncontested reserve ready")
            .expect("captured runtime spawns worker off-runtime");
        drop(permit);
        rt.block_on(async { rt_session.close().await.unwrap() });
        drop(rt);

        // Parent `S2::close()` seals an unused session cleanly and releases `pending_worker` as
        // soon as `is_open()` observes cancellation.
        let unused_after_client_close = stream.append_session(AppendSessionConfig::new()).unwrap();
        s2.close();
        assert!(!unused_after_client_close.is_open());
        assert!(
            unused_after_client_close
                .shared
                .state
                .lock()
                .unwrap()
                .pending_worker
                .is_none(),
            "C12: observing parent S2::close() via is_open() must detach pending_worker"
        );
        let err = unused_after_client_close
            .submit(AppendRecord::new("hello"))
            .now_or_never()
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, AppendError::SessionClosed(e) if e.failure().is_none()));
        assert!(
            unused_after_client_close
                .close()
                .now_or_never()
                .unwrap()
                .is_ok()
        );
    }
}
