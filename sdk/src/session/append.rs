use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::{Pin, pin},
    sync::{Arc, Mutex as StdMutex, MutexGuard, OnceLock, PoisonError},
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
    api::{BasinClient, Streaming},
    batching::{BatchAccumulator, Linger, MatchSeqState, RECORD_BATCH_MIN},
    cancel::{CancellationToken, ShutdownWait},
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
/// wakers never execute or drop while [`SessionShared`]'s state mutex is held.
struct TicketSender<T> {
    slot: Arc<TicketSlot<T>>,
}

impl<T> TicketSender<T> {
    /// Publish the outcome into the lock-free slot and return any registered waiter's [`Waker`].
    ///
    /// Takes `&self` so callers holding [`SessionShared::state`] can keep `TicketSender` alive
    /// until after unlocking, ensuring `Arc<TicketSlot<T>>` (and any concurrently registered
    /// `AtomicWaker`) never drops inside the mutex.
    fn publish(&self, res: Result<T, AppendSessionError>) -> Option<Waker> {
        let set = self.slot.outcome.set(res);
        debug_assert!(set.is_ok(), "TicketSender published once");
        self.slot.waker.take()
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
        if self.slot.outcome.get().is_some() {
            return;
        }
        debug_assert!(
            std::thread::panicking(),
            "TicketSender dropped without publishing outcome"
        );
        // Only reachable during a panic unwind; publish a fallback error so awaiting tickets
        // never hang indefinitely.
        let _ = self
            .slot
            .outcome
            .set(Err(AppendSessionError::Aborted(AbortedError::new(
                "session task terminated",
            ))));
        self.slot.waker.wake();
    }
}

fn ticket_channel<T>() -> (TicketSender<T>, Arc<TicketSlot<T>>) {
    let slot = Arc::new(TicketSlot {
        outcome: OnceLock::new(),
        waker: AtomicWaker::new(),
    });
    (TicketSender { slot: slot.clone() }, slot)
}

pub(crate) struct SubmitTicket<T> {
    slot: Arc<TicketSlot<T>>,
    done: bool,
}

impl<T: Clone> SubmitTicket<T> {
    fn new(slot: Arc<TicketSlot<T>>) -> Self {
        Self { slot, done: false }
    }

    pub(crate) fn try_ack(&mut self) -> Option<Result<T, AppendSessionError>> {
        if self.done {
            return None;
        }
        let res = self.slot.outcome.get()?.clone();
        self.done = true;
        Some(res)
    }
}

impl<T: Clone + Unpin> Future for SubmitTicket<T> {
    type Output = Result<T, AppendSessionError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(res) = this.slot.outcome.get() {
            this.done = true;
            return Poll::Ready(res.clone());
        }
        this.slot.waker.register(cx.waker());
        match this.slot.outcome.get() {
            Some(res) => {
                this.done = true;
                Poll::Ready(res.clone())
            }
            None => Poll::Pending,
        }
    }
}

impl<T: Clone + Unpin> FusedFuture for SubmitTicket<T> {
    fn is_terminated(&self) -> bool {
        self.done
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
            /// Returns `None` if the outcome is still pending or was already retrieved via
            /// `try_ack` or polling (awaiting the ticket again still returns the cached outcome).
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

/// Deferred wakeups and waker drops collected while mutating [`SessionShared::state`].
///
/// Enforces one uniform lock discipline across the entire session layer: caller wakers NEVER
/// execute or drop while any SDK mutex is held.
#[must_use]
#[derive(Default)]
struct PostLock {
    wakers: Vec<Waker>,
    drop_waker: Option<Waker>,
    publish_acked: Option<u64>,
    notify_task: bool,
    cancel_abort: bool,
}

impl PostLock {
    fn finish(self, shared: &SessionShared) {
        if self.cancel_abort {
            shared.abort_token.cancel();
        }
        for waker in self.wakers {
            waker.wake();
        }
        drop(self.drop_waker);
        if let Some(acked) = self.publish_acked {
            shared.progress.send_modify(|p| p.acked_count = acked);
        }
        if self.notify_task {
            shared.task_notify.notify_one();
        }
    }
}

struct PermitWaiter {
    id: u64,
    bytes: usize,
    enqueued_at: Instant,
    waker: Option<Waker>,
}

struct PermitsState {
    closed: bool,
    available_batches: Option<usize>,
    total_bytes: usize,
    available_bytes: usize,
    next_waiter_id: u64,
    waiters: VecDeque<PermitWaiter>,
}

impl PermitsState {
    fn new(count_permits: Option<usize>, bytes_permits: usize) -> Self {
        Self {
            closed: false,
            available_batches: count_permits,
            total_bytes: bytes_permits,
            available_bytes: bytes_permits,
            next_waiter_id: 0,
            waiters: VecDeque::new(),
        }
    }

    fn in_flight_bytes(&self) -> usize {
        self.total_bytes - self.available_bytes
    }

    /// Earliest enqueue timestamp among waiters that cannot currently fit in available capacity
    /// (`A5a`).
    fn first_blocked_waiter_at(&self) -> Option<Instant> {
        let mut remaining = self.available_bytes;
        for (idx, waiter) in self.waiters.iter().enumerate() {
            if self.available_batches.is_some_and(|c| c <= idx) {
                return Some(waiter.enqueued_at);
            }
            let Some(next) = remaining.checked_sub(waiter.bytes) else {
                return Some(waiter.enqueued_at);
            };
            remaining = next;
        }
        None
    }

    /// True iff every waiter ahead of `idx` plus `bytes` (and 1 batch slot) fits simultaneously,
    /// preserving strict joint FIFO fairness without debiting permits before a waiter polls
    /// (`A4a`).
    fn can_satisfy_at(&self, idx: usize, bytes: usize) -> bool {
        if self.available_batches.is_some_and(|c| c <= idx) {
            return false;
        }
        let Some(mut remaining) = self.available_bytes.checked_sub(bytes) else {
            return false;
        };
        for waiter in self.waiters.iter().take(idx) {
            let Some(next) = remaining.checked_sub(waiter.bytes) else {
                return false;
            };
            remaining = next;
        }
        true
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

    fn enqueue_waiter(&mut self, bytes: usize, waker: Waker) -> u64 {
        let id = self.next_waiter_id;
        self.next_waiter_id = self.next_waiter_id.wrapping_add(1);
        self.waiters.push_back(PermitWaiter {
            id,
            bytes,
            enqueued_at: Instant::now(),
            waker: Some(waker),
        });
        id
    }

    fn try_take_waiter(
        &mut self,
        id: u64,
        shared: &Arc<SessionShared>,
        post: &mut PostLock,
    ) -> Option<AppendPermit> {
        let pos = self.waiters.iter().position(|w| w.id == id)?;
        let bytes = self.waiters[pos].bytes;
        if !self.can_satisfy_at(pos, bytes) {
            return None;
        }
        if let Some(removed) = self.waiters.remove(pos) {
            debug_assert!(post.drop_waker.is_none());
            post.drop_waker = removed.waker;
        }
        Some(self.take_permit(bytes, shared))
    }

    fn update_waker(&mut self, id: u64, waker: &Waker, post: &mut PostLock) {
        if let Some(waiter) = self.waiters.iter_mut().find(|w| w.id == id) {
            match &mut waiter.waker {
                Some(existing) if existing.will_wake(waker) => {}
                slot => {
                    debug_assert!(post.drop_waker.is_none());
                    post.drop_waker = slot.replace(waker.clone());
                }
            }
        }
    }

    fn wake_eligible(&mut self, post: &mut PostLock) {
        let mut remaining = self.available_bytes;
        for (idx, waiter) in self.waiters.iter_mut().enumerate() {
            if self.available_batches.is_some_and(|c| c <= idx) {
                break;
            }
            let Some(next) = remaining.checked_sub(waiter.bytes) else {
                break;
            };
            remaining = next;
            if let Some(waker) = waiter.waker.take() {
                post.wakers.push(waker);
            }
        }
    }

    fn release(&mut self, bytes: usize, has_batch_slot: bool, post: &mut PostLock) {
        if self.closed {
            return;
        }
        if has_batch_slot && let Some(c) = self.available_batches.as_mut() {
            *c += 1;
        }
        self.available_bytes += bytes;
        self.wake_eligible(post);
    }

    fn remove_waiter(&mut self, id: u64, post: &mut PostLock) {
        if let Some(pos) = self.waiters.iter().position(|w| w.id == id) {
            if let Some(removed) = self.waiters.remove(pos) {
                debug_assert!(post.drop_waker.is_none());
                post.drop_waker = removed.waker;
            }
            self.wake_eligible(post);
        }
    }

    fn reject_waiters(&mut self, wakers: &mut Vec<Waker>) {
        wakers.extend(self.waiters.drain(..).filter_map(|w| w.waker));
    }

    fn close(&mut self, wakers: &mut Vec<Waker>) {
        self.closed = true;
        self.available_bytes = self.total_bytes;
        self.reject_waiters(wakers);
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
    fn shrink_locked(&mut self, new_bytes: usize, permits: &mut PermitsState, post: &mut PostLock) {
        if new_bytes < self.bytes {
            let excess = self.bytes - new_bytes;
            self.bytes = new_bytes;
            permits.available_bytes += excess;
            permits.wake_eligible(post);
        }
    }

    /// Release this permit while `SessionShared::state` is already locked.
    fn release_locked(&mut self, permits: &mut PermitsState, post: &mut PostLock) {
        let bytes = std::mem::take(&mut self.bytes);
        let has_batch_slot = std::mem::take(&mut self.has_batch_slot);
        if bytes == 0 && !has_batch_slot {
            return;
        }
        permits.release(bytes, has_batch_slot, post);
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
            let mut state = self.shared.lock();
            let mut post = PostLock::default();
            self.shared.sync_client_abort_locked(&mut state, &mut post);
            state
                .permits
                .release(self.bytes, self.has_batch_slot, &mut post);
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
    /// Cut marker pushed by `Producer::flush()` carrying the flush timestamp (`A7`, `T7c`, `T8`).
    FlushCut(Instant),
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
    Closing(Instant),
    Closed,
    Aborted,
}

impl Phase {
    fn is_open(self) -> bool {
        matches!(self, Self::Open)
    }

    fn is_sealed(self) -> bool {
        matches!(self, Self::Closed | Self::Aborted)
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

impl SessionMutexState {
    fn seal(&mut self, phase: Phase, failure: Option<AppendSessionError>, post: &mut PostLock) {
        debug_assert!(phase.is_sealed());
        self.phase = phase;
        self.terminal_err = failure;
        self.permits.close(&mut post.wakers);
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
    labels: &'static SessionLabels,
    state: StdMutex<SessionMutexState>,
    task_notify: Notify,
    abort_token: CancellationToken,
    progress: watch::Sender<SessionProgress>,
}

enum AckCommit {
    Settled,
    CleanClose,
    Aborted,
    Protocol(AppendSessionError),
}

struct SealedSession {
    queued: VecDeque<SessionCommand>,
    acked: u64,
    session_failure: Option<AppendSessionError>,
    final_err: Option<AppendSessionError>,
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
                permits: PermitsState::new(count_permits, bytes_permits),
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
        let task = AppendSessionTask {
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

    fn lock(&self) -> MutexGuard<'_, SessionMutexState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn effective_phase_locked(&self, state: &SessionMutexState) -> Phase {
        if !state.phase.is_sealed() && self.abort_token.is_cancelled() {
            Phase::Aborted
        } else {
            state.phase
        }
    }

    pub(crate) fn debug_snapshot(&self) -> DebugSnapshot {
        let state = self.lock();
        let phase = self.effective_phase_locked(&state);
        let sealed = phase.is_sealed();
        DebugSnapshot {
            is_open: phase.is_open(),
            unacked_bytes: if sealed {
                0
            } else {
                state.permits.in_flight_bytes()
            },
            unacked_count: if sealed {
                0
            } else {
                state.last_accepted_id.saturating_sub(state.acked_count) as usize
            },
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

    /// Lazily seal a client-close abort into `state` when `S2::close()` has cancelled the parent
    /// shutdown token (`C12`, `A8c`), avoiding any mutex or session registry in `S2::close()`.
    fn sync_client_abort_locked(&self, state: &mut SessionMutexState, post: &mut PostLock) {
        if !state.phase.is_sealed() && self.abort_token.is_cancelled() {
            self.abort_locked(state, "client closed", post);
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        self.effective_phase_locked(&self.lock()).is_open()
    }

    pub(crate) fn unacked_bytes(&self) -> usize {
        let state = self.lock();
        if self.effective_phase_locked(&state).is_sealed() {
            0
        } else {
            state.permits.in_flight_bytes()
        }
    }

    pub(crate) fn unacked_count(&self) -> usize {
        let state = self.lock();
        if self.effective_phase_locked(&state).is_sealed() {
            0
        } else {
            state.last_accepted_id.saturating_sub(state.acked_count) as usize
        }
    }

    pub(crate) fn acked_count(&self) -> u64 {
        self.lock().acked_count
    }

    pub(crate) fn last_ack(&self) -> Option<AppendAck> {
        self.lock().last_ack.clone()
    }

    fn phase(&self) -> Phase {
        self.effective_phase_locked(&self.lock())
    }

    async fn sleep_or_abort(&self, duration: Duration) -> bool {
        tokio::select! {
            biased;
            _ = self.abort_token.cancelled() => true,
            _ = tokio::time::sleep(duration) => false,
        }
    }

    fn set_attempts_made(&self, attempts: u32) {
        debug_assert!(attempts >= 1);
        self.lock().attempts_made = attempts;
    }

    /// Reserve capacity FIFO (`A4a`, `A4c`, `E6`).
    pub(crate) async fn reserve(
        self: &Arc<Self>,
        bytes: usize,
    ) -> Result<AppendPermit, AppendSessionError> {
        struct ReserveGuard<'a> {
            shared: &'a Arc<SessionShared>,
            waiter_id: Option<u64>,
        }

        impl Drop for ReserveGuard<'_> {
            fn drop(&mut self) {
                let Some(id) = self.waiter_id.take() else {
                    return;
                };
                let post = {
                    let mut state = self.shared.lock();
                    let mut post = PostLock::default();
                    state.permits.remove_waiter(id, &mut post);
                    post
                };
                post.finish(self.shared);
            }
        }

        let mut guard = ReserveGuard {
            shared: self,
            waiter_id: None,
        };
        let mut shutdown_wait = ShutdownWait::default();
        std::future::poll_fn(|cx| {
            let (outcome, post) = {
                let mut state = self.lock();
                let mut post = PostLock::default();
                self.sync_client_abort_locked(&mut state, &mut post);
                let outcome = if !state.phase.is_open() {
                    guard.waiter_id = None;
                    Poll::Ready(Err(self.closed_err_locked(&state)))
                } else if let Some(id) = guard.waiter_id {
                    if let Some(permit) = state.permits.try_take_waiter(id, self, &mut post) {
                        guard.waiter_id = None;
                        Poll::Ready(Ok(permit))
                    } else {
                        state.permits.update_waker(id, cx.waker(), &mut post);
                        Poll::Pending
                    }
                } else if state
                    .permits
                    .can_satisfy_at(state.permits.waiters.len(), bytes)
                {
                    Poll::Ready(Ok(state.permits.take_permit(bytes, self)))
                } else {
                    let id = state.permits.enqueue_waiter(bytes, cx.waker().clone());
                    guard.waiter_id = Some(id);
                    post.notify_task = self.labels.is_producer;
                    Poll::Pending
                };
                (outcome, post)
            };
            post.finish(self);
            // Register with `abort_token` lazily when parked so `S2::close()` wakes this waiter
            // immediately even if the session worker is not currently being polled (`C12`, `A4c`).
            if outcome.is_pending() && shutdown_wait.poll(&self.abort_token, cx) {
                let (err, post) = {
                    let mut state = self.lock();
                    let mut post = PostLock::default();
                    self.sync_client_abort_locked(&mut state, &mut post);
                    guard.waiter_id = None;
                    (self.closed_err_locked(&state), post)
                };
                post.finish(self);
                return Poll::Ready(Err(err));
            }
            outcome
        })
        .await
    }

    fn enqueue<T: Clone, S>(
        self: &Arc<Self>,
        mut permit: AppendPermit,
        metered: usize,
        claim: impl FnOnce(&mut SessionMutexState) -> Result<S, AppendSessionError>,
        build_cmd: impl FnOnce(S, AppendPermit, TicketSender<T>) -> SessionCommand,
    ) -> Result<SubmitTicket<T>, AppendSessionError> {
        let (res, post) = {
            let mut state = self.lock();
            let mut post = PostLock::default();
            self.sync_client_abort_locked(&mut state, &mut post);
            let res = if !state.phase.is_open() {
                Err((self.closed_err_locked(&state), permit))
            } else {
                match claim(&mut state) {
                    Err(err) => Err((err, permit)),
                    Ok(claimed) => {
                        let (ack_tx, slot) = ticket_channel();
                        permit.shrink_locked(metered, &mut state.permits, &mut post);
                        state.commands.push_back(build_cmd(claimed, permit, ack_tx));
                        state.last_accepted_id += 1;
                        post.notify_task = true;
                        Ok(slot)
                    }
                }
            };
            (res, post)
        };
        post.finish(self);
        match res {
            Ok(slot) => Ok(SubmitTicket::new(slot)),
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
                // A5: claim the next sequence number, failing on u64::MAX overflow.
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
            let mut state = self.lock();
            let target_id = state.last_accepted_id;
            // Ticket publication and `acked_count` advancement happen atomically under `state`,
            // so `acked_count >= target_id` guarantees every covered ticket is already settled
            // (`A7`, `A9`).
            if state.acked_count >= target_id {
                return Ok(());
            }
            let notify = if self.labels.is_producer
                && !self.effective_phase_locked(&state).is_sealed()
                && !matches!(state.commands.back(), Some(SessionCommand::FlushCut(_)))
            {
                state
                    .commands
                    .push_back(SessionCommand::FlushCut(Instant::now()));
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
            Ok(())
        } else {
            match guard.closed.as_ref() {
                Some(Err(err)) => Err(err.clone()),
                _ => {
                    unreachable!("clean close cannot finish before accepted flush target is acked")
                }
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
            let mut state = self.lock();
            let mut post = PostLock::default();
            self.sync_client_abort_locked(&mut state, &mut post);
            if state.phase.is_open() {
                if state.last_accepted_id == state.acked_count {
                    // A8a: nothing pending -> seal cleanly immediately and zero held permits.
                    state.seal(Phase::Closed, None, &mut post);
                } else {
                    state.phase = Phase::Closing(Instant::now());
                    state.permits.reject_waiters(&mut post.wakers);
                }
                post.notify_task = true;
            }
            post
        };
        post.finish(self);
    }

    pub(crate) async fn close(&self) -> Result<(), AppendSessionError> {
        self.start_close();
        self.wait_closed().await
    }

    /// Seal the session on abort (`A8c`, `C12`).
    fn abort_locked(
        &self,
        state: &mut SessionMutexState,
        reason: &'static str,
        post: &mut PostLock,
    ) -> bool {
        if state.phase.is_sealed() {
            return false;
        }
        let failure = (state.last_accepted_id > state.acked_count)
            .then(|| self.aborted_err(reason, state.attempts_made));
        state.seal(Phase::Aborted, failure, post);
        // Publish lock-free cancellation before unlocking `state` so `write_chunk` / `run_attempt`
        // observe `abort_token.is_cancelled() == true` before any caller sees `is_open() == false`.
        self.abort_token.mark_cancelled();
        post.cancel_abort = true;
        post.notify_task = true;
        true
    }

    /// Abort the session (`A8c`). Linearizes with `try_settle_ack` and `seal()` under `state`,
    /// closes permits so A9 counters drop to `0` immediately, and dispatches all caller/worker
    /// notifications strictly outside the lock (`T10`).
    pub(crate) fn abort(&self, explicit: bool) {
        let post = {
            let mut state = self.lock();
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
    /// rejecting any ack after sealing or client close and firing all ticket/permit/flush wakes
    /// strictly after unlocking.
    fn try_settle_ack(
        &self,
        count: usize,
        ack: AppendAck,
        on_commit: impl FnOnce(&mut SessionMutexState, &mut PostLock),
    ) -> AckCommit {
        let (outcome, post) = {
            let mut state = self.lock();
            match self.effective_phase_locked(&state) {
                Phase::Closed => return AckCommit::CleanClose,
                Phase::Aborted => return AckCommit::Aborted,
                Phase::Open | Phase::Closing(_) => {}
            }
            if let Some(ref prev) = state.last_ack
                && let Err(e) = ack.validate_monotonic(prev)
            {
                return AckCommit::Protocol(AppendSessionError::Protocol(
                    e.with_context(&self.context),
                ));
            }
            state.acked_count += count as u64;
            state.last_ack = Some(ack);
            state.attempts_made = 1;
            let mut post = PostLock::default();
            on_commit(&mut state, &mut post);
            post.publish_acked = Some(state.acked_count);
            let outcome = if matches!(state.phase, Phase::Closing(_))
                && state.acked_count == state.last_accepted_id
            {
                // A8a: final ack completes clean close atomically and zeroes held permits.
                state.seal(Phase::Closed, None, &mut post);
                AckCommit::CleanClose
            } else {
                AckCommit::Settled
            };
            (outcome, post)
        };
        post.finish(self);
        outcome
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
    ) -> SealedSession {
        let (res, post) = {
            let mut state = self.lock();
            let queued = std::mem::take(&mut state.commands);
            let acked = state.acked_count;
            let mut post = PostLock::default();
            let (session_failure, final_err) = if state.phase.is_sealed() {
                let failure = state.terminal_err.clone();
                (failure.clone(), failure)
            } else {
                let (session_failure, final_err) = compute_unsealed(&state);
                state.seal(sealed_phase, session_failure.clone(), &mut post);
                (session_failure, final_err)
            };
            (
                SealedSession {
                    queued,
                    acked,
                    session_failure,
                    final_err,
                },
                post,
            )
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
        &mut self,
        ack: AppendAck,
        permits: &mut PermitsState,
        post: &mut PostLock,
    ) {
        match self {
            Self::Session { ack_tx, permit } => {
                permit.release_locked(permits, post);
                post.wakers.extend(ack_tx.publish(Ok(ack)));
            }
            Self::Producer { ack_txs, permit } => {
                permit.release_locked(permits, post);
                post.wakers
                    .extend(ack_txs.iter().enumerate().filter_map(|(offset, ack_tx)| {
                        let seq_num = ack.start.seq_num + offset as u64;
                        ack_tx.publish(Ok(RecordAck::new(seq_num, ack.clone())))
                    }));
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
    last_accepted_at: Option<Instant>,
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
            last_accepted_at: None,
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
        self.last_accepted_at = Some(sub.accepted_at);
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
        self.last_accepted_at = None;
        Some((input, ack_txs, permit))
    }

    fn drain_acks(&mut self) -> Vec<TicketSender<RecordAck>> {
        self.acc.clear();
        self.permit = None;
        self.last_accepted_at = None;
        std::mem::take(&mut self.ack_txs)
    }
}

struct ProducerBatcher {
    partial: PartialBatch,
    linger: Linger,
}

fn cut_partial_batch_at(
    batcher: &mut ProducerBatcher,
    inflight: &mut VecDeque<InflightAppend>,
    compression: s2s::CompressionAlgorithm,
    pending_since: Instant,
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
        pending_since,
        may_have_been_appended: false,
    });
}

/// Active established HTTP/2 append attempt (`200 OK` received).
///
/// Owns both the flow-controlled `H2SendStream` and the response `Streaming` directly so `Sent`
/// tracking, `T6a` half-close, and `T10` stream reset happen strictly at the HTTP/2 flow-control
/// boundary without a separate body-pumping task.
struct Attempt {
    /// Declared before `acks` so `ResetOnDrop` runs first even on implicit drop (`T10`).
    send_stream: H2SendStream,
    acks: Streaming<proto::AppendAck, AppendSessionError>,
    /// Remaining bytes of the batch currently being written to `send_stream`.
    writing: Option<Bytes>,
    /// Cumulative batches whose first byte passed `H2SendStream::next_capacity` and succeeded in
    /// `send_data` in this attempt (`Terms: Sent`, `A1`).
    batches_started: usize,
    /// Cumulative valid acks received in this attempt (`T5a`).
    acked: usize,
    /// Whether `T6a` reconnect advice was acted on for this attempt.
    draining_for_reconnect: bool,
    /// Start timestamp of the current watchdog or idle phase: while non-idle, when the attempt was
    /// established or the oldest pending batch became oldest (`T7c`); while idle, when the attempt
    /// became idle (`A3`, `C13c`).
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
        if shared.abort_token.is_cancelled() {
            return false;
        }
        let is_new_batch = self.writing.is_none();
        let mut rem = match self.writing.take() {
            Some(rem) => rem,
            None => inflight[self.sent_unacked()].frame.clone(),
        };
        let take = rem.len().min(cap).min(H2_SEND_CHUNK_BYTES);
        let chunk = rem.split_to(take);
        let should_half_close = rem.is_empty() && self.draining_for_reconnect;
        let send_res = self.send_stream.send_data(chunk);
        if send_res.is_ok() && should_half_close {
            // T6a: finished partially written frame; half-close request stream immediately.
            self.send_stream.close_gracefully();
        }
        if send_res.is_err() {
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
    Aborted,
    Error {
        err: AppendSessionError,
        /// `false` for unconditional failures (`T7c` watchdog timeout, `A1` ack-validation
        /// `ProtocolError`) that are never dropped under `T9`.
        t9_droppable: bool,
    },
}

enum AttemptResult {
    /// Everything accepted was acknowledged and the caller closed the session.
    Closed,
    /// Attempt ended cleanly without error or budget consumption (`A3`, `T6a`, `T9`).
    Ended(&'static str),
    /// Session was aborted (`C12`, `A8c`).
    Aborted { unacked_sent: usize },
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
    Aborted,
}

enum DrainStatus {
    Continue { grew_inflight: bool },
    Aborted,
    CleanClose,
}

fn exit_if_sealed_or(shared: &SessionShared, fallback: AttemptExit) -> AttemptExit {
    match shared.phase() {
        Phase::Closed => AttemptExit::CloseComplete,
        Phase::Aborted => AttemptExit::Aborted,
        Phase::Open | Phase::Closing(_) => fallback,
    }
}

fn push_producer_record(
    batcher: &mut ProducerBatcher,
    inflight: &mut VecDeque<InflightAppend>,
    compression: s2s::CompressionAlgorithm,
    sub: ProducerSubmit,
) {
    if !batcher.partial.acc.is_empty() {
        if !batcher.linger.is_zero() && batcher.linger.elapsed_at(sub.accepted_at) {
            let cut_at = batcher.linger.deadline().unwrap_or(sub.accepted_at);
            cut_partial_batch_at(batcher, inflight, compression, cut_at);
        } else if batcher.partial.acc.would_overflow(sub.record_bytes) {
            cut_partial_batch_at(batcher, inflight, compression, sub.accepted_at);
        }
    }
    let accepted_at = sub.accepted_at;
    let was_empty = batcher.partial.acc.is_empty();
    batcher.partial.push(sub);
    if batcher.partial.acc.is_full() {
        cut_partial_batch_at(batcher, inflight, compression, accepted_at);
    } else if was_empty {
        batcher.linger.arm_at(accepted_at);
    }
}

/// Drain all queued commands in FIFO order (`A4b`, `A5`, `A5a`, `A7`, `A8a`) in a single
/// mutex acquisition, coalescing pre-deadline timestamped records before cutting any elapsed
/// linger, close, zero-linger, or capacity-blocked partial batch.
fn drain_session_commands(
    shared: &SessionShared,
    inflight_appends: &mut VecDeque<InflightAppend>,
    batcher: &mut Option<ProducerBatcher>,
) -> DrainStatus {
    let was_empty = inflight_appends.is_empty();
    let (cmds, closing_at, blocked_waiter_at, drained_at) = {
        let mut state = shared.lock();
        match shared.effective_phase_locked(&state) {
            Phase::Aborted => return DrainStatus::Aborted,
            Phase::Closed => {
                debug_assert!(
                    inflight_appends.is_empty()
                        && batcher.as_ref().is_none_or(|b| b.partial.acc.is_empty())
                );
                return DrainStatus::CleanClose;
            }
            Phase::Open => (
                std::mem::take(&mut state.commands),
                None,
                state.permits.first_blocked_waiter_at(),
                Instant::now(),
            ),
            Phase::Closing(at) => (
                std::mem::take(&mut state.commands),
                Some(at),
                None,
                Instant::now(),
            ),
        }
    };

    for cmd in cmds {
        match cmd {
            SessionCommand::Batch(append) => inflight_appends.push_back(append),
            SessionCommand::Record(sub) => {
                let b = batcher
                    .as_mut()
                    .expect("Record command requires ProducerBatcher");
                push_producer_record(b, inflight_appends, shared.compression, sub);
            }
            SessionCommand::FlushCut(flush_at) => {
                if let Some(b) = batcher.as_mut() {
                    let cut_at = b.linger.deadline().map_or(flush_at, |d| d.min(flush_at));
                    cut_partial_batch_at(b, inflight_appends, shared.compression, cut_at);
                }
            }
        }
    }

    // After draining all accepted commands:
    // - If `linger == 0`, cut with the last coalesced record's acceptance timestamp.
    // - Otherwise, pick the earliest logical cut timestamp among closing, linger elapsed before
    //   `drained_at` (snapshotted under lock so concurrent pre-deadline records are never cut ahead
    //   of), or `A5a` capacity backpressure with no batch in flight.
    if let Some(b) = batcher.as_mut()
        && !b.partial.acc.is_empty()
    {
        let last_accepted = b.partial.last_accepted_at.unwrap_or(drained_at);
        let cut_at = if b.linger.is_zero() {
            Some(last_accepted)
        } else {
            let mut earliest: Option<Instant> = None;
            let mut consider = |t: Instant| {
                earliest = Some(earliest.map_or(t, |cur| cur.min(t)));
            };
            if let Some(close_at) = closing_at {
                consider(close_at.max(last_accepted));
            }
            if b.linger.elapsed_at(drained_at)
                && let Some(dl) = b.linger.deadline()
            {
                consider(dl);
            }
            if inflight_appends.is_empty()
                && let Some(blocked_at) = blocked_waiter_at
            {
                consider(blocked_at.max(last_accepted));
            }
            earliest
        };
        if let Some(pending_since) = cut_at {
            cut_partial_batch_at(b, inflight_appends, shared.compression, pending_since);
        }
    }

    DrainStatus::Continue {
        grew_inflight: was_empty && !inflight_appends.is_empty(),
    }
}

struct AppendSessionTask {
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
        self.close_session(CloseCause::Aborted);
    }
}

impl AppendSessionTask {
    fn mark_sent_may_have_been_appended(&mut self, unacked_sent: usize) {
        for append in self.inflight_appends.iter_mut().take(unacked_sent) {
            append.may_have_been_appended = true;
        }
    }

    fn drain_commands(&mut self) -> DrainStatus {
        drain_session_commands(&self.shared, &mut self.inflight_appends, &mut self.batcher)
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
            match self.shared.phase() {
                Phase::Aborted => return CloseCause::Aborted,
                Phase::Closed => return CloseCause::Clean,
                Phase::Open | Phase::Closing(_) => {}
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
                AttemptResult::Aborted { unacked_sent } => {
                    // Terms: a pending batch sent during an attempt ended by an abort may have
                    // been appended.
                    self.mark_sent_may_have_been_appended(unacked_sent);
                    return CloseCause::Aborted;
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
                        if self.shared.sleep_or_abort(backoff).await {
                            return CloseCause::Aborted;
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
                DrainStatus::Aborted => return Some(CloseCause::Aborted),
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
                _ = shared.abort_token.cancelled() => return Some(CloseCause::Aborted),
                _ = notified => {}
                // Loop back to `drain_commands()` so pre-deadline arrivals coalesce and the
                // elapsed linger batch is cut with its logical deadline timestamp (`A5a`, `T7c`).
                _ = wait_linger, if linger_active => {}
            }
        }
    }

    /// Unified session settlement (`A6a`, `A7`, `A8`, `A9`, `E5`).
    fn close_session(&mut self, cause: CloseCause) {
        let sealed_phase = match &cause {
            CloseCause::Aborted => Phase::Aborted,
            CloseCause::Clean | CloseCause::Failed(_) => Phase::Closed,
        };
        let SealedSession {
            queued,
            acked,
            session_failure,
            final_err,
        } = self.shared.seal(sealed_phase, |state| match cause {
            CloseCause::Clean => (None, None),
            CloseCause::Failed(err) => {
                let any_mhba = self
                    .inflight_appends
                    .iter()
                    .any(|a| a.may_have_been_appended);
                let failure = err.clone().wrap_if_may_have_been_appended(any_mhba);
                (Some(failure), Some(err))
            }
            CloseCause::Aborted => {
                // Explicit/drop aborts already sealed `terminal_err` in `abort_locked`.
                // Unsealed aborts come from `S2::close()` (`abort_token` cancelled) or runtime
                // shutdown (`Drop for AppendSessionTask`).
                if state.last_accepted_id > state.acked_count {
                    let reason = if self.shared.abort_token.is_cancelled() {
                        "client closed"
                    } else {
                        "session task terminated"
                    };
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
                SessionCommand::FlushCut(_) => {}
            }
        }

        self.shared.finish(acked, session_failure);
    }

    async fn run_attempt(
        &mut self,
        advised_reconnects: &mut AdvisedReconnects,
        attempt_num: u32,
    ) -> AttemptResult {
        if self.shared.abort_token.is_cancelled() {
            return AttemptResult::Aborted { unacked_sent: 0 };
        }
        let connect_fut = self.client.append_session(
            self.shared.labels.op,
            &self.stream,
            &self.headers,
            attempt_num,
        );

        let (acks, send_stream) = tokio::select! {
            biased;
            _ = self.shared.abort_token.cancelled() => {
                return AttemptResult::Aborted { unacked_sent: 0 };
            }
            res = connect_fut => match res {
                Ok(pair) => pair,
                Err(err) => {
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
                DrainStatus::Aborted => return AttemptExit::Aborted,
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
            let timer_due = armed_deadline.is_some_and(|dl| Instant::now() >= dl);
            let wait_linger = async {
                if let Some(batcher) = batcher.as_mut() {
                    batcher.linger.wait().await;
                }
            };

            tokio::select! {
                biased;

                _ = shared.abort_token.cancelled() => return AttemptExit::Aborted,

                // Process incoming acks / terminal errors / EOF ahead of timers and writes (`T10`).
                frame = attempt.acks.next() => {
                    match frame {
                        Some(Ok(frame)) => {
                            match validate_proto_ack(
                                frame.msg,
                                inflight_appends,
                                shared,
                                attempt.sent_unacked(),
                            ) {
                                Ok(ack) => match apply_validated_ack(
                                    shared,
                                    inflight_appends,
                                    ack,
                                    frame.reconnect_advised,
                                    attempt,
                                    advised_reconnects,
                                ) {
                                    AckCommit::Settled => {}
                                    AckCommit::CleanClose => return AttemptExit::CloseComplete,
                                    AckCommit::Aborted => return AttemptExit::Aborted,
                                    AckCommit::Protocol(err) => {
                                        return AttemptExit::Error {
                                            err,
                                            t9_droppable: false,
                                        };
                                    }
                                },
                                Err(err) => {
                                    return exit_if_sealed_or(
                                        shared,
                                        AttemptExit::Error {
                                            err,
                                            t9_droppable: false,
                                        },
                                    );
                                }
                            }
                        }
                        Some(Err(err)) => {
                            return exit_if_sealed_or(
                                shared,
                                AttemptExit::Error {
                                    err,
                                    t9_droppable: true,
                                },
                            );
                        }
                        None => {
                            return exit_if_sealed_or(
                                shared,
                                AttemptExit::Error {
                                    err: AppendSessionError::ConnectionLost(
                                        ConnectionLostError::new_with_context(
                                            "response stream closed early while appends in flight",
                                            false,
                                            shared.context.clone(),
                                        ),
                                    ),
                                    t9_droppable: true,
                                },
                            );
                        }
                    }
                }

                _ = async {
                    if !timer_due {
                        timer.as_mut().await;
                    }
                }, if armed_deadline.is_some() => {
                    if inflight_appends.is_empty() {
                        // Reconcile any batches/records accepted before the idle deadline so a
                        // delayed worker cannot bypass `T7c` or the retry budget (`A3`, `T7c`).
                        match drain_session_commands(shared, inflight_appends, batcher) {
                            DrainStatus::Aborted => return AttemptExit::Aborted,
                            DrainStatus::CleanClose => return AttemptExit::CloseComplete,
                            DrainStatus::Continue { .. } => {}
                        }
                        let idle_deadline = armed_deadline.expect("idle timer armed");
                        match inflight_appends.front() {
                            None => return AttemptExit::Ended("idle timeout"),
                            Some(oldest) if oldest.pending_since >= idle_deadline => {
                                return AttemptExit::Ended("idle timeout");
                            }
                            Some(oldest) => {
                                attempt.phase_since = attempt.phase_since.max(oldest.pending_since);
                            }
                        }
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
                            "append acknowledgement timed out",
                            shared.context.clone(),
                        )),
                        t9_droppable: false,
                    };
                }

                // Loop back to `drain_commands()` so pre-deadline timestamped records coalesce
                // before the elapsed linger batch is cut (`A5a`, `T7c`).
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
                                return AttemptExit::Aborted;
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
            AttemptExit::Aborted => AttemptResult::Aborted {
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
        }
    }
}

fn apply_validated_ack(
    shared: &SessionShared,
    inflight_appends: &mut VecDeque<InflightAppend>,
    ack: AppendAck,
    reconnect_advised: bool,
    attempt: &mut Attempt,
    advised_reconnects: &mut AdvisedReconnects,
) -> AckCommit {
    let ack_count = inflight_appends
        .front()
        .expect("inflight front checked during validation")
        .settlement
        .ack_count();
    let mut settled = None;
    let commit = shared.try_settle_ack(ack_count, ack.clone(), |state, post| {
        let mut append = inflight_appends
            .pop_front()
            .expect("inflight front checked during validation");
        // Release permit capacity and publish ticket outcomes under `state`, deferring caller
        // wakers into `post` and slot drops until after unlocking (`A7`, `A8c`, `A9`).
        append
            .settlement
            .publish_ok_locked(ack, &mut state.permits, post);
        settled = Some(append.settlement);
    });
    drop(settled);
    if matches!(commit, AckCommit::Settled | AckCommit::CleanClose) {
        attempt.on_valid_ack();
        // T6a: stop starting new batches (and half-close if no partial frame is in progress).
        // `AppendSessionTask` is the sole writer on `attempt`, so no subsequent batch can start
        // before this runs strictly outside `SessionShared::state`.
        if matches!(commit, AckCommit::Settled)
            && !shared.abort_token.is_cancelled()
            && reconnect_advised
            && !attempt.draining_for_reconnect
            && advised_reconnects.should_reconnect()
        {
            advised_reconnects.record();
            attempt.start_draining_for_reconnect();
        }
    }
    commit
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
        future::Future,
        sync::{
            Arc, Mutex as StdMutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        task::{Context, Wake, Waker},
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
                permits: PermitsState::new(count_permits, bytes_permits),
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

    // spec: r1 A4a, A4c, A9a, C12, T8
    #[tokio::test]
    async fn append_permits_woken_waiter_never_inflates_unacked_bytes_or_leaks_on_cancel_or_close()
    {
        // 1. Releasing capacity wakes W1 without prematurely debiting capacity; dropping W1 before
        //    or after `post.finish()` leaves `unacked_bytes() == 0` and unblocks subsequent
        //    callers.
        let shared = test_shared(Some(1), 100);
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
            .expect("capacity and batch slot must be immediately available")
            .unwrap();
        drop(p2);

        // 2. Woken-but-unpolled waiter across `Open -> Closing` never inflates `unacked_bytes()`
        //    during `Closing` (`A9a`) and fails with clean `SessionClosed(None)` on poll (`A4c`).
        let shared = test_shared(Some(2), 100);
        let p1 = shared.reserve(10).await.unwrap();
        let p2 = shared.reserve(10).await.unwrap();
        {
            // Simulate one accepted pending batch so `start_close()` enters `Phase::Closing`.
            shared.lock().last_accepted_id = 1;
        }
        let mut w3 = Box::pin(shared.reserve(10));
        assert!(poll!(w3.as_mut()).is_pending());
        drop(p1); // wakes `w3`, but do NOT poll `w3` yet!
        assert_eq!(shared.unacked_bytes(), 10);
        shared.start_close();
        assert_eq!(
            shared.unacked_bytes(),
            10,
            "unpolled woken waiter must not inflate unacked_bytes during Closing"
        );
        let err = w3
            .now_or_never()
            .expect("must fail immediately")
            .unwrap_err();
        assert!(matches!(
            err,
            AppendSessionError::SessionClosed(ref c) if c.failure().is_none()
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
        let shared = test_shared(Some(1), 100);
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
        assert!(matches!(err, AppendSessionError::SessionClosed(_)));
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

        let shared = test_shared(Some(1), 100);
        let drops = Arc::new(AtomicUsize::new(0));
        let make_waker = || {
            Waker::from(Arc::new(DropInspectWake {
                shared: shared.clone(),
                drops: drops.clone(),
            }))
        };

        // 1. Canceling a parked reserve() drops its last Waker outside the mutex
        //    (`ReserveGuard::drop`).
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
            drop(waker); // Only the waiter queue + ShutdownWait hold the Arc now.
            drop(parked);
        }
        assert_eq!(drops.load(Ordering::SeqCst), 1);

        // 2. Replacing a parked waiter's Waker (`update_waker`) drops the old Waker outside the
        //    mutex.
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

        // 3. Granting capacity (`try_take_waiter`) drops any stored Waker outside the mutex.
        drop(p1);
        let p2 = parked.await.unwrap();
        drop(p2);
        assert_eq!(drops.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn append_permits_prefix_checks_are_overflow_safe() {
        let mut permits = PermitsState::new(None, 100);
        let waker = Waker::noop().clone();
        let _ = permits.enqueue_waiter(usize::MAX, waker.clone());
        let _ = permits.enqueue_waiter(usize::MAX, waker);

        assert!(!permits.can_satisfy_at(2, 1));
        assert!(permits.first_blocked_waiter_at().is_some());
        let mut post = PostLock::default();
        permits.wake_eligible(&mut post);
        assert!(post.wakers.is_empty());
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
