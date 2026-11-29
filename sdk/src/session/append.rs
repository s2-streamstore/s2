use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::{Pin, pin},
    sync::{
        Arc, Mutex as StdMutex, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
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
    producer::RecordAck,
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
    closed: AtomicBool,
    waker: AtomicWaker,
}

/// Two-phase ticket sender separating lock-free outcome publication from `AtomicWaker` wakeup so
/// caller `Waker`s never execute while [`SessionShared`]'s state mutex is held.
struct TicketSender<T> {
    slot: Option<Arc<TicketSlot<T>>>,
}

impl<T> TicketSender<T> {
    /// Publish the outcome into the lock-free slot without invoking caller wakers.
    fn publish(mut self, res: Result<T, AppendSessionError>) -> TicketWake<T> {
        let slot = self.slot.take().expect("TicketSender published once");
        let _ = slot.outcome.set(res);
        TicketWake(slot)
    }

    /// Publish and immediately wake waiters (must only be called outside mutexes).
    fn send(self, res: Result<T, AppendSessionError>) {
        self.publish(res).wake();
    }
}

impl<T> Drop for TicketSender<T> {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            slot.closed.store(true, Ordering::Release);
            slot.waker.wake();
        }
    }
}

struct TicketWake<T>(Arc<TicketSlot<T>>);

impl<T> TicketWake<T> {
    fn wake(self) {
        self.0.waker.wake();
    }
}

fn ticket_channel<T>() -> (TicketSender<T>, Arc<TicketSlot<T>>) {
    let slot = Arc::new(TicketSlot {
        outcome: OnceLock::new(),
        closed: AtomicBool::new(false),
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
    shared: Arc<SessionShared>,
}

impl<T: Clone> SubmitTicket<T> {
    fn new(slot: Arc<TicketSlot<T>>, shared: &Arc<SessionShared>) -> Self {
        Self {
            state: TicketState::Pending(slot),
            shared: shared.clone(),
        }
    }

    fn resolve(&mut self) -> Option<Result<T, AppendSessionError>> {
        let TicketState::Pending(slot) = &self.state else {
            return None;
        };
        let res = if let Some(res) = slot.outcome.get() {
            res.clone()
        } else if slot.closed.load(Ordering::Acquire) {
            slot.outcome
                .get()
                .cloned()
                .unwrap_or_else(|| Err(self.shared.fallback_closed_err()))
        } else {
            return None;
        };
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

/// Internal options passed by [`Producer`](crate::producer::Producer) to spawn a unified
/// single-task session with record batching.
pub(crate) struct ProducerSessionOptions {
    pub(crate) max_unacked_bytes: usize,
    pub(crate) max_batch_records: usize,
    pub(crate) max_batch_bytes: usize,
    pub(crate) linger: Duration,
    pub(crate) fencing_token: Option<FencingToken>,
    pub(crate) match_seq_num: Option<u64>,
    pub(crate) explicit_abort_msg: &'static str,
    pub(crate) dropped_abort_msg: &'static str,
}

// ---------------------------------------------------------------------------
// Single-mutex session state, RAII permits, and PostLock wake discipline
// ---------------------------------------------------------------------------

#[derive(Default)]
enum TicketWakes {
    #[default]
    None,
    One(TicketWake<AppendAck>),
    Many(Vec<TicketWake<RecordAck>>),
}

impl TicketWakes {
    fn wake_all(self) {
        match self {
            Self::None => {}
            Self::One(wake) => wake.wake(),
            Self::Many(wakes) => {
                for wake in wakes {
                    wake.wake();
                }
            }
        }
    }
}

/// Deferred wakeups and handle drops collected while mutating [`SessionShared::state`].
///
/// Enforces one uniform lock discipline across the entire session layer: caller wakers and RAII
/// drops NEVER execute while any SDK mutex is held.
#[must_use]
#[derive(Default)]
struct PostLock {
    dropped_waiters: Vec<oneshot::Sender<AppendPermit>>,
    granted_permits: Vec<(oneshot::Sender<AppendPermit>, AppendPermit)>,
    ticket_wakes: TicketWakes,
    notify_task: bool,
    cancel_abort: bool,
}

impl PostLock {
    fn finish(self, shared: &SessionShared) {
        drop(self.dropped_waiters);
        for (tx, permit) in self.granted_permits {
            // If the receiver was already dropped/closed, `Err(permit)` drops `permit` here
            // outside all locks, refunding capacity automatically via `AppendPermit::drop`.
            let _ = tx.send(permit);
        }
        self.ticket_wakes.wake_all();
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
    dropped_waiters: Vec<oneshot::Sender<AppendPermit>>,
    abort_token: Option<CancellationToken>,
}

impl ClientCloseWake {
    pub(crate) fn finish(self) {
        drop(self.dropped_waiters);
        if let Some(token) = self.abort_token {
            token.cancel();
        }
    }
}

struct PermitWaiter {
    id: u64,
    bytes: usize,
    granted: oneshot::Sender<AppendPermit>,
}

struct PermitsState {
    available_batches: Option<usize>,
    total_bytes: usize,
    available_bytes: usize,
    accepting: bool,
    closed: bool,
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
            accepting: true,
            closed: false,
            notify_on_waiter,
            next_waiter_id: 0,
            waiters: VecDeque::new(),
        }
    }

    fn in_flight_bytes(&self) -> usize {
        if self.closed {
            0
        } else {
            self.total_bytes - self.available_bytes
        }
    }

    fn has_waiters(&self) -> bool {
        !self.closed && !self.waiters.is_empty()
    }

    fn can_satisfy(&self, bytes: usize) -> bool {
        self.accepting
            && !self.closed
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

    fn enqueue_waiter(
        &mut self,
        bytes: usize,
        granted: oneshot::Sender<AppendPermit>,
    ) -> (u64, bool) {
        let was_empty = self.waiters.is_empty();
        let id = self.next_waiter_id;
        self.next_waiter_id = self.next_waiter_id.wrapping_add(1);
        self.waiters.push_back(PermitWaiter { id, bytes, granted });
        (id, self.notify_on_waiter && was_empty)
    }

    fn grant_next(&mut self, shared: &Arc<SessionShared>, post: &mut PostLock) {
        while let Some(front) = self.waiters.front() {
            if !self.can_satisfy(front.bytes) {
                break;
            }
            let waiter = self.waiters.pop_front().expect("checked front");
            let permit = self.take_permit(waiter.bytes, shared);
            post.granted_permits.push((waiter.granted, permit));
        }
    }

    fn release(
        &mut self,
        bytes: usize,
        has_batch_slot: bool,
        shared: &Arc<SessionShared>,
        post: &mut PostLock,
    ) {
        if self.closed {
            return;
        }
        if has_batch_slot && let Some(c) = self.available_batches.as_mut() {
            *c += 1;
        }
        self.available_bytes += bytes;
        self.grant_next(shared, post);
    }

    fn remove_waiter(&mut self, id: u64, shared: &Arc<SessionShared>, post: &mut PostLock) {
        if self.closed {
            return;
        }
        if let Some(pos) = self.waiters.iter().position(|w| w.id == id) {
            let waiter = self.waiters.remove(pos).expect("checked pos");
            post.dropped_waiters.push(waiter.granted);
            self.grant_next(shared, post);
        }
    }

    fn stop_accepting(&mut self, post: &mut PostLock) {
        self.accepting = false;
        post.dropped_waiters
            .extend(self.waiters.drain(..).map(|w| w.granted));
    }

    fn close(&mut self, dropped_waiters: &mut Vec<oneshot::Sender<AppendPermit>>) {
        if self.closed {
            return;
        }
        self.accepting = false;
        self.closed = true;
        self.available_bytes = self.total_bytes;
        dropped_waiters.extend(self.waiters.drain(..).map(|w| w.granted));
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
        new_bytes: usize,
        permits: &mut PermitsState,
        shared: &Arc<SessionShared>,
        post: &mut PostLock,
    ) {
        if new_bytes < self.bytes {
            let excess = self.bytes - new_bytes;
            self.bytes = new_bytes;
            if permits.closed {
                self.bytes = 0;
                return;
            }
            permits.available_bytes += excess;
            permits.grant_next(shared, post);
        }
    }

    /// Release this permit while `SessionShared::state` is already locked.
    fn release_locked(
        mut self,
        permits: &mut PermitsState,
        shared: &Arc<SessionShared>,
        post: &mut PostLock,
    ) {
        let bytes = std::mem::take(&mut self.bytes);
        let has_batch_slot = std::mem::take(&mut self.has_batch_slot);
        if bytes == 0 && !has_batch_slot {
            return;
        }
        permits.release(bytes, has_batch_slot, shared, post);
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
            let mut state = self.shared.state.lock().unwrap();
            let mut post = PostLock::default();
            state
                .permits
                .release(self.bytes, self.has_batch_slot, &self.shared, &mut post);
            post
        };
        post.finish(&self.shared);
    }
}

struct PendingFlush {
    target_id: u64,
    done_tx: oneshot::Sender<Result<(), AppendSessionError>>,
}

#[derive(Default)]
struct FlushQueue(VecDeque<PendingFlush>);

impl FlushQueue {
    fn push(&mut self, flush: PendingFlush, settled_through: u64) {
        if settled_through >= flush.target_id {
            let _ = flush.done_tx.send(Ok(()));
        } else {
            self.0.push_back(flush);
        }
    }

    fn resolve_through(&mut self, settled_through: u64) {
        while let Some(front) = self.0.front() {
            if front.target_id <= settled_through {
                let flush = self.0.pop_front().expect("checked front");
                let _ = flush.done_tx.send(Ok(()));
            } else {
                break;
            }
        }
    }

    fn settle_all(&mut self, settled_through: u64, failure: Option<&AppendSessionError>) {
        for flush in self.0.drain(..) {
            let res = match failure {
                Some(err) if settled_through < flush.target_id => Err(err.clone()),
                _ => Ok(()),
            };
            let _ = flush.done_tx.send(res);
        }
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
    Flush(PendingFlush),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Open,
    Closing,
    Sealed,
}

struct SessionMutexState {
    phase: Phase,
    abort_reason: Option<&'static str>,
    terminal_err: Option<AppendSessionError>,
    closed_result: Option<Result<(), AppendSessionError>>,
    attempts_made: u32,
    last_accepted_id: u64,
    acked_count: u64,
    last_ack: Option<AppendAck>,
    match_seq: MatchSeqState,
    permits: PermitsState,
    commands: VecDeque<SessionCommand>,
    commands_closed: bool,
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
    explicit_abort_msg: &'static str,
    dropped_abort_msg: &'static str,
    state: StdMutex<SessionMutexState>,
    task_notify: Notify,
    abort_token: CancellationToken,
    client_shutdown: CancellationToken,
    close_watch: watch::Sender<Option<Result<(), AppendSessionError>>>,
}

impl ClientCloseHook for SessionShared {
    fn on_client_close(&self) -> ClientCloseWake {
        let mut dropped_waiters = Vec::new();
        let cancel_abort = {
            let mut state = self.state.lock().unwrap();
            if self.is_closed_or_failed_locked(&state) {
                false
            } else {
                state.abort_reason.get_or_insert("client closed");
                state.permits.close(&mut dropped_waiters);
                true
            }
        };
        ClientCloseWake {
            dropped_waiters,
            abort_token: cancel_abort.then(|| self.abort_token.clone()),
        }
    }
}

impl SessionShared {
    #[allow(clippy::too_many_arguments)]
    fn new_inner(
        basin: BasinName,
        stream: StreamName,
        compression: s2s::CompressionAlgorithm,
        client_shutdown: CancellationToken,
        context: ErrorContext,
        explicit_abort_msg: &'static str,
        dropped_abort_msg: &'static str,
        count_permits: Option<usize>,
        bytes_permits: usize,
        match_seq_num: Option<u64>,
        notify_on_waiter: bool,
    ) -> Arc<Self> {
        let (close_watch, _) = watch::channel(None);
        let abort_token = client_shutdown.child_token();
        Arc::new(Self {
            basin,
            stream,
            compression,
            context,
            explicit_abort_msg,
            dropped_abort_msg,
            state: StdMutex::new(SessionMutexState {
                phase: Phase::Open,
                abort_reason: None,
                terminal_err: None,
                closed_result: None,
                attempts_made: 1,
                last_accepted_id: 0,
                acked_count: 0,
                last_ack: None,
                match_seq: MatchSeqState::from_option(match_seq_num),
                permits: PermitsState::new(count_permits, bytes_permits, notify_on_waiter),
                commands: VecDeque::new(),
                commands_closed: false,
            }),
            task_notify: Notify::new(),
            abort_token,
            client_shutdown,
            close_watch,
        })
    }

    fn spawn_append(
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        config: AppendSessionConfig,
    ) -> Arc<Self> {
        let basin = client.name.clone();
        let compression = client.base().compression().into_api();
        let context =
            ErrorContext::stream("append_session", basin.as_ref(), stream.as_ref(), false);
        let shared = Self::new_inner(
            basin.clone(),
            stream.clone(),
            compression,
            client.shutdown_token(),
            context,
            "append session aborted",
            "append session dropped without calling close",
            config.max_unacked_batches,
            config.max_unacked_bytes,
            None,
            false,
        );
        Self::spawn_task(
            shared.clone(),
            client,
            stream,
            headers,
            "append_session",
            None,
        );
        shared
    }

    pub(crate) fn spawn_producer(
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        options: ProducerSessionOptions,
    ) -> Arc<Self> {
        let basin = client.name.clone();
        let compression = client.base().compression().into_api();
        let context = ErrorContext::stream("producer", basin.as_ref(), stream.as_ref(), false);
        let shared = Self::new_inner(
            basin.clone(),
            stream.clone(),
            compression,
            client.shutdown_token(),
            context,
            options.explicit_abort_msg,
            options.dropped_abort_msg,
            None,
            options.max_unacked_bytes,
            options.match_seq_num,
            true,
        );
        let batcher = ProducerBatcher {
            partial: PartialBatch::new(
                options.max_batch_records,
                options.max_batch_bytes,
                options.fencing_token,
            ),
            linger: Linger::new(options.linger),
        };
        Self::spawn_task(
            shared.clone(),
            client,
            stream,
            headers,
            "producer",
            Some(batcher),
        );
        shared
    }

    fn spawn_task(
        shared: Arc<Self>,
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        op: &'static str,
        batcher: Option<ProducerBatcher>,
    ) {
        let span = debug_span!("append_session", op, basin = %shared.basin, stream = %stream);
        let client_close_reg =
            client.register_client_close(Arc::downgrade(&shared) as Weak<dyn ClientCloseHook>);
        let task = AppendSessionTask {
            _finish_guard: FinishOnDrop {
                shared: shared.clone(),
            },
            _client_close_reg: client_close_reg,
            client,
            stream,
            headers,
            op,
            shared,
            inflight_appends: VecDeque::new(),
            pending_flushes: FlushQueue::default(),
            batcher,
        };
        tokio::spawn(task.run().instrument(span));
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

    fn is_aborted_locked(&self, state: &SessionMutexState) -> bool {
        state.abort_reason.is_some() || self.client_shutdown.is_cancelled()
    }

    fn abort_reason_locked(&self, state: &SessionMutexState) -> &'static str {
        if let Some(reason) = state.abort_reason {
            reason
        } else if self.client_shutdown.is_cancelled() {
            "client closed"
        } else {
            self.dropped_abort_msg
        }
    }

    fn is_closed_or_failed_locked(&self, state: &SessionMutexState) -> bool {
        state.phase == Phase::Sealed || state.terminal_err.is_some()
    }

    fn is_terminated_locked(&self, state: &SessionMutexState) -> bool {
        self.is_closed_or_failed_locked(state) || self.is_aborted_locked(state)
    }

    fn is_open_locked(&self, state: &SessionMutexState) -> bool {
        state.phase == Phase::Open && !self.is_aborted_locked(state)
    }

    fn session_closed_err(&self, failure: Option<AppendSessionError>) -> AppendSessionError {
        AppendSessionError::SessionClosed(SessionClosedError::new_with_context(
            failure,
            self.context.clone(),
        ))
    }

    fn closed_err_locked(&self, state: &SessionMutexState) -> AppendSessionError {
        let has_unacked = state.last_accepted_id > state.acked_count;
        let failure = state.terminal_err.clone().or_else(|| {
            if has_unacked && self.is_aborted_locked(state) {
                Some(AppendSessionError::Aborted(AbortedError::new_with_context(
                    self.abort_reason_locked(state),
                    self.context.clone().with_attempts(state.attempts_made),
                )))
            } else {
                None
            }
        });
        self.session_closed_err(failure)
    }

    fn closed_err(&self) -> AppendSessionError {
        let state = self.state.lock().unwrap();
        self.closed_err_locked(&state)
    }

    fn closed_err_if_not_open(&self) -> Option<AppendSessionError> {
        let state = self.state.lock().unwrap();
        (!self.is_open_locked(&state)).then(|| self.closed_err_locked(&state))
    }

    fn fallback_closed_err(&self) -> AppendSessionError {
        let state = self.state.lock().unwrap();
        state.terminal_err.clone().unwrap_or_else(|| {
            AppendSessionError::Aborted(AbortedError::new_with_context(
                self.abort_reason_locked(&state),
                self.context.clone().with_attempts(state.attempts_made),
            ))
        })
    }

    pub(crate) fn is_open(&self) -> bool {
        let state = self.state.lock().unwrap();
        self.is_open_locked(&state)
    }

    pub(crate) fn unacked_bytes(&self) -> usize {
        let state = self.state.lock().unwrap();
        if self.is_terminated_locked(&state) {
            0
        } else {
            state.permits.in_flight_bytes()
        }
    }

    pub(crate) fn unacked_count(&self) -> usize {
        let state = self.state.lock().unwrap();
        if self.is_terminated_locked(&state) {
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

    fn check_abort(&self) -> Option<&'static str> {
        let state = self.state.lock().unwrap();
        self.is_aborted_locked(&state)
            .then(|| self.abort_reason_locked(&state))
    }

    fn set_attempts_made(&self, attempts: u32) {
        debug_assert!(attempts >= 1);
        self.state.lock().unwrap().attempts_made = attempts;
    }

    fn validate_monotonic(&self, ack: &AppendAck) -> Result<(), AppendSessionError> {
        let state = self.state.lock().unwrap();
        if let Some(ref prev) = state.last_ack {
            ack.validate_monotonic(prev)
                .map_err(|e| AppendSessionError::Protocol(e.with_context(&self.context)))?;
        }
        Ok(())
    }

    /// Run `f` under `state` if the session has not been aborted, linearizing outgoing HTTP/2
    /// writes with synchronous `abort()` and `S2::close()` (`A8c`, `T10`, `C12`).
    fn run_if_not_aborted<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        let state = self.state.lock().unwrap();
        if self.is_aborted_locked(&state) {
            return None;
        }
        Some(f())
    }

    /// Reserve capacity FIFO (`A4a`, `A4c`).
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
                let post = {
                    let mut state = self.shared.state.lock().unwrap();
                    let mut post = PostLock::default();
                    state.permits.remove_waiter(self.id, self.shared, &mut post);
                    post
                };
                post.finish(self.shared);
            }
        }

        let (rx, id, notify_task) = {
            let mut state = self.state.lock().unwrap();
            if !self.is_open_locked(&state) {
                return Err(self.closed_err_locked(&state));
            }
            if state.permits.waiters.is_empty() && state.permits.can_satisfy(bytes) {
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
            Ok(permit) => {
                guard.active = false;
                if let Some(err) = self.closed_err_if_not_open() {
                    drop(permit);
                    return Err(err);
                }
                Ok(permit)
            }
            Err(_) => {
                guard.active = false;
                Err(self.closed_err())
            }
        }
    }

    fn accept_batch(
        self: &Arc<Self>,
        mut permit: AppendPermit,
        metered: usize,
        input: AppendInput,
    ) -> Result<BatchSubmitTicket, AppendSessionError> {
        permit.check_fits(metered, "batch", &self.context)?;
        if let Some(err) = self.closed_err_if_not_open() {
            drop(permit);
            return Err(err);
        }
        let (frame, meta) = encode_batch(self.compression, input);
        let (ack_tx, slot) = ticket_channel();
        let res = {
            let mut state = self.state.lock().unwrap();
            if !self.is_open_locked(&state) || state.commands_closed {
                Err((self.closed_err_locked(&state), permit))
            } else {
                let mut post = PostLock::default();
                permit.shrink_locked(metered, &mut state.permits, self, &mut post);
                state
                    .commands
                    .push_back(SessionCommand::Batch(InflightAppend {
                        frame,
                        meta,
                        settlement: BatchSettlement::Session { ack_tx, permit },
                        may_have_been_appended: false,
                    }));
                state.last_accepted_id += 1;
                post.notify_task = true;
                Ok(post)
            }
        };
        match res {
            Ok(post) => {
                post.finish(self);
                Ok(BatchSubmitTicket(SubmitTicket::new(slot, self)))
            }
            Err((err, permit)) => {
                drop(permit);
                Err(err)
            }
        }
    }

    pub(crate) fn accept_record(
        self: &Arc<Self>,
        mut permit: AppendPermit,
        record: AppendRecord,
        metered: usize,
    ) -> Result<SubmitTicket<RecordAck>, AppendSessionError> {
        permit.check_fits(metered, "record", &self.context)?;
        let (ack_tx, slot) = ticket_channel();
        let res = {
            let mut state = self.state.lock().unwrap();
            if !self.is_open_locked(&state) || state.commands_closed {
                Err((self.closed_err_locked(&state), permit))
            } else {
                // A5: check sequence-number overflow at acceptance AFTER the closed check.
                match state.match_seq.claim_next() {
                    Err(e) => Err((self.context.format_validation(e).into(), permit)),
                    Ok(match_seq_num) => {
                        let mut post = PostLock::default();
                        permit.shrink_locked(metered, &mut state.permits, self, &mut post);
                        state
                            .commands
                            .push_back(SessionCommand::Record(ProducerSubmit {
                                record,
                                record_bytes: metered,
                                accepted_at: Instant::now(),
                                match_seq_num,
                                ack_tx,
                                permit,
                            }));
                        state.last_accepted_id += 1;
                        post.notify_task = true;
                        Ok(post)
                    }
                }
            }
        };
        match res {
            Ok(post) => {
                post.finish(self);
                Ok(SubmitTicket::new(slot, self))
            }
            Err((err, permit)) => {
                drop(permit);
                Err(err)
            }
        }
    }

    pub(crate) async fn flush(&self) -> Result<(), AppendSessionError> {
        let flush_state = {
            let mut state = self.state.lock().unwrap();
            let target_id = state.last_accepted_id;
            // Ack publication happens under `state` before `acked_count` advances, and `abort()`
            // synchronously flips `is_open()` and zeroes `unacked_*`, so `acked_count >= target_id`
            // guarantees every covered ticket is already settled (`A7`, `A9`).
            if state.acked_count >= target_id {
                return Ok(());
            }
            if state.commands_closed {
                Err(target_id)
            } else {
                let (done_tx, done_rx) = oneshot::channel();
                state
                    .commands
                    .push_back(SessionCommand::Flush(PendingFlush { target_id, done_tx }));
                Ok((target_id, done_rx))
            }
        };

        let (target_id, done_rx) = match flush_state {
            Ok((target_id, done_rx)) => {
                self.task_notify.notify_one();
                (target_id, done_rx)
            }
            Err(target_id) => return self.flush_result_after_close(target_id).await,
        };

        match done_rx.await {
            Ok(res) => res,
            Err(_) => self.flush_result_after_close(target_id).await,
        }
    }

    async fn wait_closed(&self) -> Result<(), AppendSessionError> {
        let mut rx = self.close_watch.subscribe();
        let guard = rx
            .wait_for(Option::is_some)
            .await
            .expect("close_watch sender owned by SessionShared");
        guard.as_ref().expect("wait_for guarantees Some").clone()
    }

    async fn flush_result_after_close(&self, target_id: u64) -> Result<(), AppendSessionError> {
        let close_res = self.wait_closed().await;
        if self.acked_count() >= target_id {
            return Ok(());
        }
        match close_res {
            Err(err) => Err(err),
            Ok(()) => unreachable!("session closed cleanly before accepted flush target was acked"),
        }
    }

    fn start_close(&self) {
        let post = {
            let mut state = self.state.lock().unwrap();
            if state.phase == Phase::Open && !self.is_aborted_locked(&state) {
                let mut post = PostLock::default();
                state.phase = Phase::Closing;
                state.permits.stop_accepting(&mut post);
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

    /// Abort the session (`A8c`). Synchronously linearizes with `try_settle_ack`, outgoing writes,
    /// and `seal()` under `state`, closes permits so A9 counters drop to `0` immediately, and
    /// dispatches all caller/worker notifications strictly outside the lock (`T10`).
    pub(crate) fn abort(&self, explicit: bool) {
        let post = {
            let mut state = self.state.lock().unwrap();
            if self.is_closed_or_failed_locked(&state) {
                return;
            }
            let msg = if explicit {
                self.explicit_abort_msg
            } else {
                self.dropped_abort_msg
            };
            if !self.client_shutdown.is_cancelled() {
                state.abort_reason.get_or_insert(msg);
            } else {
                state.abort_reason.get_or_insert("client closed");
            }
            let mut post = PostLock::default();
            state.permits.close(&mut post.dropped_waiters);
            post.cancel_abort = true;
            post.notify_task = true;
            post
        };
        post.finish(self);
    }

    /// Atomically commit a validated ack (`A8a`, `A8c`, `A9`), rejecting any ack after `abort()` /
    /// `S2::close()` and firing all ticket/permit wakes strictly after unlocking.
    fn try_settle_ack(
        self: &Arc<Self>,
        count: usize,
        ack: AppendAck,
        on_commit: impl FnOnce(&mut SessionMutexState, &mut PostLock),
    ) -> Result<u64, &'static str> {
        let res = {
            let mut state = self.state.lock().unwrap();
            if self.is_aborted_locked(&state) {
                Err(self.abort_reason_locked(&state))
            } else {
                state.acked_count += count as u64;
                state.last_ack = Some(ack);
                state.attempts_made = 1;
                let mut post = PostLock::default();
                on_commit(&mut state, &mut post);
                Ok((state.acked_count, post))
            }
        };
        match res {
            Ok((new_acked, post)) => {
                post.finish(self);
                Ok(new_acked)
            }
            Err(reason) => Err(reason),
        }
    }

    /// Phase 1 of session settlement (`A8`, `A9`): atomically seal commands, resolve terminal
    /// failure (linearizing abort vs failure), and close permits under `state`, dispatching wakes
    /// outside the lock.
    fn seal<R>(
        &self,
        compute_failure: impl FnOnce(
            &[SessionCommand],
            &SessionMutexState,
        ) -> (Option<AppendSessionError>, R),
    ) -> (Vec<SessionCommand>, Option<AppendSessionError>, R) {
        let (res, post) = {
            let mut state = self.state.lock().unwrap();
            state.phase = Phase::Sealed;
            state.commands_closed = true;
            let queued: Vec<SessionCommand> = state.commands.drain(..).collect();
            let (session_failure, extra) = compute_failure(&queued, &state);
            state.terminal_err = session_failure.clone();
            let mut post = PostLock::default();
            state.permits.close(&mut post.dropped_waiters);
            ((queued, session_failure, extra), post)
        };
        post.finish(self);
        res
    }

    /// Phase 2 of session settlement (`A7`, `A8a`): settle pending flushes and publish the final
    /// `close()` result AFTER every covered ticket has settled.
    fn finish(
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
        self.state.lock().unwrap().closed_result = Some(close_result.clone());
        self.close_watch.send_replace(Some(close_result));
    }
}

/// Ensures [`SessionShared`] settles with an [`AbortedError`] if its background task panics or its
/// runtime is dropped before finishing normally.
///
/// Declared as the **first** field of [`AppendSessionTask`] so permits close and lifecycle settles
/// before queued permits and ticket senders drop.
struct FinishOnDrop {
    shared: Arc<SessionShared>,
}

impl Drop for FinishOnDrop {
    fn drop(&mut self) {
        let (post, dropped_cmds, close_res) = {
            let mut state = self.shared.state.lock().unwrap();
            if state.closed_result.is_some() {
                return;
            }
            let reason = if self.shared.client_shutdown.is_cancelled() {
                *state.abort_reason.get_or_insert("client closed")
            } else {
                *state
                    .abort_reason
                    .get_or_insert(self.shared.dropped_abort_msg)
            };
            let err = AppendSessionError::Aborted(AbortedError::new_with_context(
                reason,
                self.shared
                    .context
                    .clone()
                    .with_attempts(state.attempts_made),
            ));
            state.phase = Phase::Sealed;
            state.commands_closed = true;
            let dropped_cmds: Vec<SessionCommand> = state.commands.drain(..).collect();
            state.terminal_err.get_or_insert_with(|| err.clone());
            state.closed_result = Some(Err(err.clone()));
            let mut post = PostLock::default();
            state.permits.close(&mut post.dropped_waiters);
            post.cancel_abort = true;
            (post, dropped_cmds, Err(err))
        };
        post.finish(&self.shared);
        self.shared.close_watch.send_replace(Some(close_res));
        drop(dropped_cmds);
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
            shared: SessionShared::spawn_append(client, stream, headers, config),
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
        validate_reserve_bytes(bytes, ONE_MIB, &self.shared.context)?;
        let append_permit = self.shared.reserve(bytes).await?;
        Ok(BatchSubmitPermit {
            append_permit,
            shared: self.shared.clone(),
        })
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
    shared: Arc<SessionShared>,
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
            .map_err(|e| self.shared.context.format_validation(e))?;
        let metered = input.metered_bytes();
        self.submit_validated(input, metered)
    }

    fn submit_validated(
        self,
        input: AppendInput,
        metered: usize,
    ) -> Result<BatchSubmitTicket, AppendSessionError> {
        self.shared.accept_batch(self.append_permit, metered, input)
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
        ack: AppendAck,
        permits: &mut PermitsState,
        shared: &Arc<SessionShared>,
        post: &mut PostLock,
    ) {
        match self {
            Self::Session { ack_tx, permit } => {
                permit.release_locked(permits, shared, post);
                post.ticket_wakes = TicketWakes::One(ack_tx.publish(Ok(ack)));
            }
            Self::Producer { ack_txs, permit } => {
                permit.release_locked(permits, shared, post);
                let wakes = ack_txs
                    .into_iter()
                    .enumerate()
                    .map(|(offset, ack_tx)| {
                        let seq_num = ack.start.seq_num + offset as u64;
                        ack_tx.publish(Ok(RecordAck::new(seq_num, ack.clone())))
                    })
                    .collect();
                post.ticket_wakes = TicketWakes::Many(wakes);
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

    fn is_empty(&self) -> bool {
        self.acc.is_empty()
    }

    fn is_full(&self) -> bool {
        self.acc.is_full()
    }

    fn would_overflow(&self, record_bytes: usize) -> bool {
        self.acc.would_overflow(record_bytes)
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
        let Some(send_res) = shared.run_if_not_aborted(|| {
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
    Failed(AppendSessionError),
    Aborted(&'static str),
}

struct AppendSessionTask {
    /// Declared FIRST so runtime drop/unwind seals permits and lifecycle before queued permits and
    /// ticket senders drop.
    _finish_guard: FinishOnDrop,
    _client_close_reg: ClientCloseRegistration,
    client: BasinClient,
    stream: StreamName,
    headers: StreamHeaders,
    op: &'static str,
    shared: Arc<SessionShared>,
    inflight_appends: VecDeque<InflightAppend>,
    pending_flushes: FlushQueue,
    batcher: Option<ProducerBatcher>,
}

impl AppendSessionTask {
    fn partial_is_empty(&self) -> bool {
        self.batcher.as_ref().is_none_or(|b| b.partial.is_empty())
    }

    fn linger_active(&self) -> bool {
        self.batcher
            .as_ref()
            .is_some_and(|b| !b.partial.is_empty() && b.linger.is_armed())
    }

    fn is_close_complete(&self) -> bool {
        if !self.inflight_appends.is_empty() || !self.partial_is_empty() {
            return false;
        }
        let state = self.shared.state.lock().unwrap();
        state.phase != Phase::Open && state.commands.is_empty()
    }

    fn mark_sent_may_have_been_appended(&mut self, unacked_sent: usize) {
        for append in self.inflight_appends.iter_mut().take(unacked_sent) {
            append.may_have_been_appended = true;
        }
    }

    fn cut_partial_batch(&mut self) {
        let Some(ref mut batcher) = self.batcher else {
            return;
        };
        batcher.linger.disarm();
        let Some((input, ack_txs, permit)) = batcher.partial.take() else {
            return;
        };
        let (frame, meta) = encode_batch(self.shared.compression, input);
        self.inflight_appends.push_back(InflightAppend {
            frame,
            meta,
            settlement: BatchSettlement::Producer { ack_txs, permit },
            may_have_been_appended: false,
        });
    }

    fn push_producer_record(&mut self, sub: ProducerSubmit) {
        let (linger_expired, overflows) = {
            let b = self
                .batcher
                .as_ref()
                .expect("Record command requires ProducerBatcher");
            let linger_expired = !b.partial.is_empty()
                && !b.linger.is_zero()
                && b.linger.elapsed_at(sub.accepted_at);
            let overflows = !b.partial.is_empty() && b.partial.would_overflow(sub.record_bytes);
            (linger_expired, overflows)
        };
        if linger_expired || overflows {
            self.cut_partial_batch();
        }
        let accepted_at = sub.accepted_at;
        let is_full = {
            let b = self
                .batcher
                .as_mut()
                .expect("Record command requires ProducerBatcher");
            let was_empty = b.partial.is_empty();
            b.partial.push(sub);
            if b.partial.is_full() {
                true
            } else {
                if was_empty {
                    b.linger.arm_at(accepted_at);
                }
                false
            }
        };
        if is_full {
            self.cut_partial_batch();
        }
    }

    /// Drain all queued commands in FIFO order (`A4b`, `A5`, `A5a`, `A7`, `A8a`).
    ///
    /// Returns `true` if `inflight_appends` transitioned from empty to non-empty.
    fn drain_commands(&mut self) -> bool {
        let was_empty = self.inflight_appends.is_empty();
        let (cmds, closing, has_waiters, acked) = {
            let mut state = self.shared.state.lock().unwrap();
            let cmds: Vec<SessionCommand> = state.commands.drain(..).collect();
            (
                cmds,
                state.phase != Phase::Open,
                state.permits.has_waiters(),
                state.acked_count,
            )
        };

        for cmd in cmds {
            match cmd {
                SessionCommand::Batch(append) => self.inflight_appends.push_back(append),
                SessionCommand::Record(sub) => self.push_producer_record(sub),
                SessionCommand::Flush(flush) => {
                    self.cut_partial_batch();
                    self.pending_flushes.push(flush, acked);
                }
            }
        }

        // After draining all accepted commands:
        // - If closing or `linger == 0`, cut any lingering partial batch immediately.
        // - `A5a`: if a caller is waiting for capacity and no batch is currently in flight, flush
        //   the lingering partial batch immediately to prevent a linger deadlock.
        if let Some(ref b) = self.batcher
            && !b.partial.is_empty()
            && (closing || b.linger.is_zero() || (self.inflight_appends.is_empty() && has_waiters))
        {
            self.cut_partial_batch();
        }

        was_empty && !self.inflight_appends.is_empty()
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
            if let Some(reason) = self.shared.check_abort() {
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

            if let Some(reason) = shared.check_abort() {
                return Some(CloseCause::Aborted(reason));
            }
            self.drain_commands();
            if !self.inflight_appends.is_empty() {
                return None;
            }
            if self.is_close_complete() {
                return Some(CloseCause::Clean);
            }

            let linger_active = self.linger_active();
            let wait_linger = async {
                if let Some(ref mut batcher) = self.batcher {
                    batcher.linger.wait().await;
                }
            };
            tokio::select! {
                biased;
                _ = shared.abort_token.cancelled() => {
                    return Some(CloseCause::Aborted(
                        shared.check_abort().unwrap_or(shared.dropped_abort_msg),
                    ));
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

    async fn sleep_or_abort(&self, duration: Duration) -> Option<&'static str> {
        tokio::select! {
            biased;
            _ = self.shared.abort_token.cancelled() => {
                Some(self.shared.check_abort().unwrap_or(self.shared.dropped_abort_msg))
            }
            _ = tokio::time::sleep(duration) => None,
        }
    }

    /// Unified session settlement (`A6a`, `A7`, `A8`, `A9`, `E5`).
    fn close_session(&mut self, cause: CloseCause) {
        let partial_non_empty = !self.partial_is_empty();
        let (queued, session_failure, final_err) = self.shared.seal(|queued, state| {
            let has_pending = !self.inflight_appends.is_empty()
                || partial_non_empty
                || queued
                    .iter()
                    .any(|c| matches!(c, SessionCommand::Batch(_) | SessionCommand::Record(_)));
            // Linearize terminal failure vs concurrent `abort()` atomically under `state`: if
            // `abort()` already cancelled before `seal()` took the lock, abort wins (`A8c`).
            // Note: do NOT retroactively mark `may_have_been_appended` on batches from an attempt
            // that already ended with a definite error (`Terms`, `A6a`).
            let effective_cause = match cause {
                CloseCause::Failed(_) if self.shared.is_aborted_locked(state) => {
                    CloseCause::Aborted(self.shared.abort_reason_locked(state))
                }
                other => other,
            };
            match effective_cause {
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
                    if has_pending {
                        let ctx = self
                            .shared
                            .context
                            .clone()
                            .with_attempts(state.attempts_made);
                        let aborted = AppendSessionError::Aborted(AbortedError::new_with_context(
                            reason, ctx,
                        ));
                        (Some(aborted.clone()), Some(aborted))
                    } else {
                        (None, None)
                    }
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

        let settled = self.shared.acked_count();
        for cmd in queued {
            match cmd {
                SessionCommand::Batch(append) => append.settlement.settle_err(closed_err.clone()),
                SessionCommand::Record(sub) => {
                    drop(sub.permit);
                    sub.ack_tx.send(Err(closed_err.clone()));
                }
                SessionCommand::Flush(flush) => self.pending_flushes.push(flush, settled),
            }
        }

        self.shared
            .finish(&mut self.pending_flushes, session_failure);
    }

    fn apply_validated_ack(
        &mut self,
        ack: AppendAck,
        reconnect_advised: bool,
        attempt: &mut Attempt,
        advised_reconnects: &mut AdvisedReconnects,
    ) -> Result<(), &'static str> {
        let ack_count = self
            .inflight_appends
            .front()
            .expect("inflight front checked during validation")
            .settlement
            .ack_count();
        let shared = self.shared.clone();
        let new_acked = shared.try_settle_ack(ack_count, ack.clone(), |state, post| {
            let InflightAppend { settlement, .. } = self
                .inflight_appends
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
            settlement.publish_ok_locked(ack, &mut state.permits, &shared, post);
        })?;

        self.pending_flushes.resolve_through(new_acked);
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
            _ = self.shared.abort_token.cancelled() => {
                return AttemptResult::Aborted {
                    reason: self.shared.check_abort().unwrap_or(self.shared.dropped_abort_msg),
                    unacked_sent: 0,
                };
            }
            res = connect_fut => match res {
                Ok(pair) => pair,
                Err(err) => {
                    if let Some(reason) = self.shared.check_abort() {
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
        let shared = self.shared.clone();
        let mut timer = pin!(tokio::time::sleep(Duration::ZERO));
        let mut armed = ArmedTimer::None;

        loop {
            let notified = shared.task_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            if let Some(reason) = shared.check_abort() {
                return AttemptExit::Aborted(reason);
            }
            if self.drain_commands() {
                attempt.phase_since = Instant::now();
                armed = ArmedTimer::None;
            }
            if self.is_close_complete() {
                return AttemptExit::CloseComplete;
            }
            if attempt.draining_for_reconnect && attempt.sent_unacked() == 0 {
                // T6a: every batch in flight on the advised request is acknowledged — hand over
                // immediately without waiting for trailing EOF.
                return AttemptExit::Ended("reconnect advised");
            }
            if !attempt.send_stream.is_open()
                && !attempt.draining_for_reconnect
                && self.inflight_appends.is_empty()
            {
                return AttemptExit::Ended("idle send stream closed");
            }

            let (kind, deadline) = if self.inflight_appends.is_empty() {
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

            let write_want = attempt.next_write_want(&self.inflight_appends);
            let linger_active = self.linger_active();
            let wait_linger = async {
                if let Some(ref mut batcher) = self.batcher {
                    batcher.linger.wait().await;
                }
            };

            tokio::select! {
                biased;

                _ = self.shared.abort_token.cancelled() => {
                    return AttemptExit::Aborted(
                        self.shared.check_abort().unwrap_or(self.shared.dropped_abort_msg),
                    );
                }

                // Process incoming acks / terminal errors / EOF ahead of timers and writes (`T10`).
                frame = attempt.acks.next() => {
                    // A8a / T10: if the caller closed with nothing pending before this poll, end
                    // cleanly and ignore any trailing frame rather than failing with ProtocolError.
                    if self.is_close_complete() {
                        return AttemptExit::CloseComplete;
                    }
                    match frame {
                        Some(Ok(frame)) => {
                            let ack = match validate_proto_ack(
                                frame.msg,
                                &self.inflight_appends,
                                &self.shared,
                                attempt.sent_unacked(),
                            ) {
                                Ok(ack) => ack,
                                Err(err) => {
                                    if let Some(reason) = self.shared.check_abort() {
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
                            if let Some(reason) = self.shared.check_abort() {
                                return AttemptExit::Aborted(reason);
                            }
                            return AttemptExit::ResponseError(err);
                        }
                        None => {
                            if let Some(reason) = self.shared.check_abort() {
                                return AttemptExit::Aborted(reason);
                            }
                            return AttemptExit::CleanEnd;
                        }
                    }
                }

                _ = &mut timer, if armed != ArmedTimer::None => {
                    match armed {
                        ArmedTimer::Idle => {
                            if self.inflight_appends.is_empty() {
                                return AttemptExit::Ended("idle timeout");
                            }
                            armed = ArmedTimer::None;
                        }
                        ArmedTimer::Watchdog => {
                            if let Some(reason) = self.shared.check_abort() {
                                return AttemptExit::Aborted(reason);
                            }
                            let now = Instant::now();
                            if let Some(dl) = attempt.oldest_deadline()
                                && dl > now
                            {
                                timer.as_mut().reset(dl);
                                continue;
                            }
                            attempt.acks.retire_connection();
                            return AttemptExit::Failed(AppendSessionError::Timeout(
                                TimeoutError::new_with_context(
                                    attempt.timeout_detail(),
                                    self.shared.context.clone(),
                                ),
                            ));
                        }
                        ArmedTimer::None => {}
                    }
                }

                _ = wait_linger, if linger_active => {
                    let was_empty = self.inflight_appends.is_empty();
                    self.cut_partial_batch();
                    if was_empty && !self.inflight_appends.is_empty() {
                        attempt.phase_since = Instant::now();
                        armed = ArmedTimer::None;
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
                            if !attempt.write_chunk(cap, &self.inflight_appends, &self.shared) {
                                return AttemptExit::Aborted(
                                    self.shared
                                        .check_abort()
                                        .unwrap_or(self.shared.dropped_abort_msg),
                                );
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
            AttemptExit::Failed(err) => make_err(err),
            AttemptExit::ResponseError(err) => {
                if matches!(err, AppendSessionError::Protocol(_)) {
                    make_err(err)
                } else if drop_under_t9 {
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

    let ack =
        AppendAck::try_from_proto(proto_ack, front.meta.record_count, front.meta.match_seq_num)
            .map_err(|e| e.with_context(&shared.context))?;

    shared.validate_monotonic(&ack)?;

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
    use s2_api::v1::stream::{proto, s2s};

    use super::{
        AppendSessionError, BatchMeta, BatchSettlement, InflightAppend, PostLock, SessionShared,
        SubmitTicket, should_retry_append_session, ticket_channel, validate_proto_ack,
    };
    use crate::{
        cancel::CancellationToken,
        error::{ErrorContext, ServerError},
        types::{AppendAck, AppendRetryPolicy, BasinName, StreamName, StreamPosition},
    };

    fn test_shared(
        count_permits: Option<usize>,
        bytes_permits: usize,
        notify_on_waiter: bool,
    ) -> Arc<SessionShared> {
        let basin: BasinName = "test-basin".parse().unwrap();
        let stream: StreamName = "test-stream".parse().unwrap();
        SessionShared::new_inner(
            basin,
            stream,
            s2s::CompressionAlgorithm::None,
            CancellationToken::new(),
            ErrorContext::default(),
            "aborted",
            "dropped",
            count_permits,
            bytes_permits,
            None,
            notify_on_waiter,
        )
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
    async fn append_permits_strict_joint_fifo_and_shrink_and_cancel() {
        let shared = test_shared(Some(2), 100, false);

        // Acquire 80 bytes (1 batch left, 20 bytes left).
        let mut p1 = shared.reserve(80).await.unwrap();
        // A waiter needing 60 bytes blocks at the head of the FIFO queue.
        let mut large_fut = Box::pin(shared.reserve(60));
        assert!(poll!(large_fut.as_mut()).is_pending());

        // A small waiter needing 10 bytes MUST NOT jump ahead of the queued 60-byte waiter!
        assert!(shared.reserve(10).now_or_never().is_none());

        // Shrinking p1 from 80 -> 20 releases 60 bytes (80 available) and immediately wakes
        // large_fut.
        let post = {
            let mut state = shared.state.lock().unwrap();
            let mut post = PostLock::default();
            p1.shrink_locked(20, &mut state.permits, &shared, &mut post);
            post
        };
        post.finish(&shared);
        let p_large = large_fut.await.unwrap();

        // Now 2 batches held (0 batch slots left) and 20 bytes left.
        // Queue a third waiter, cancel it, then drop p1 & p_large and ensure no leak.
        let mut cancel_fut = Box::pin(shared.reserve(10));
        assert!(poll!(cancel_fut.as_mut()).is_pending());
        drop(cancel_fut);

        drop(p1);
        drop(p_large);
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
        let shared = test_shared(Some(1), 100, false);
        let p1 = shared.reserve(100).await.unwrap();

        // Park waiter W1 for the sole batch slot.
        let mut w1 = Box::pin(shared.reserve(100));
        assert!(poll!(w1.as_mut()).is_pending());

        // Pop W1 under the lock into `PostLock` (debiting capacity), then drop W1 BEFORE
        // `post.finish()` delivers the owning `AppendPermit` through the channel!
        let post = {
            let mut state = shared.state.lock().unwrap();
            let mut post = PostLock::default();
            p1.release_locked(&mut state.permits, &shared, &mut post);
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

    // spec: r1 A8, A9
    #[tokio::test]
    async fn append_permits_abort_and_close_zero_bytes_and_wake_waiters() {
        let shared = test_shared(None, 100, false);
        let held = shared.reserve(80).await.unwrap();
        assert_eq!(shared.unacked_bytes(), 80);

        let mut waiter = Box::pin(shared.reserve(50));
        assert!(poll!(waiter.as_mut()).is_pending());

        shared.abort(true);
        assert_eq!(shared.unacked_bytes(), 0);
        assert!(matches!(
            waiter.await,
            Err(AppendSessionError::SessionClosed(_))
        ));
        assert!(matches!(
            shared.reserve(10).await,
            Err(AppendSessionError::SessionClosed(_))
        ));

        drop(held);
        assert_eq!(shared.unacked_bytes(), 0);
    }

    // spec: r1 A5a
    #[tokio::test]
    async fn append_permits_notifies_task_when_first_waiter_blocks() {
        let shared = test_shared(None, 100, true);
        let p1 = shared.reserve(80).await.unwrap();

        let mut n = Box::pin(shared.task_notify.notified());
        assert!(poll!(n.as_mut()).is_pending());

        let mut w1 = Box::pin(shared.reserve(40));
        assert!(poll!(w1.as_mut()).is_pending());
        assert!(poll!(n.as_mut()).is_ready());

        drop(p1);
        let p2 = w1.await.unwrap();
        drop(p2);
    }

    #[test]
    fn append_permit_merge_combines_bytes_without_leaking() {
        let shared = test_shared(None, 100, false);
        let mut p1 = shared.reserve(30).now_or_never().unwrap().unwrap();
        let p2 = shared.reserve(40).now_or_never().unwrap().unwrap();
        assert_eq!(shared.unacked_bytes(), 70);

        p1.merge(p2);
        assert_eq!(shared.unacked_bytes(), 70);

        drop(p1);
        assert_eq!(shared.unacked_bytes(), 0);
        assert!(shared.reserve(100).now_or_never().unwrap().is_ok());
    }

    // spec: r1 A1
    #[test]
    fn validate_proto_ack_rejects_unsolicited_overlapping_and_mismatched_acks() {
        use std::collections::VecDeque;

        let shared = test_shared(None, 1024, false);
        shared.state.lock().unwrap().last_accepted_id = 2;
        shared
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
                |_, _| {},
            )
            .expect("not aborted");
        let permit = shared.reserve(16).now_or_never().unwrap().unwrap();
        let (ack_tx, slot) = ticket_channel();
        let mut ticket = SubmitTicket::new(slot, &shared);
        let inflight = VecDeque::from([InflightAppend {
            frame: Bytes::new(),
            meta: BatchMeta {
                record_count: 1,
                match_seq_num: Some(5),
            },
            settlement: BatchSettlement::Session { ack_tx, permit },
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
            validate_proto_ack(valid_ack, &inflight, &shared, 0),
            Err(AppendSessionError::Protocol(_))
        ));
        assert_eq!(inflight.len(), 1);
        assert_eq!(shared.unacked_count(), 1);

        // Overlapping ack (`start.seq_num < prev_ack.end.seq_num`) rejects without mutating.
        let overlapping = proto::AppendAck {
            start: pos(4, 10),
            end: pos(5, 10),
            tail: pos(6, 12),
        };
        assert!(matches!(
            validate_proto_ack(overlapping, &inflight, &shared, 1),
            Err(AppendSessionError::Protocol(_))
        ));

        // Regressing tail timestamp rejects without mutating.
        let regressing_tail_ts = proto::AppendAck {
            start: pos(5, 10),
            end: pos(6, 10),
            tail: pos(7, 11),
        };
        assert!(matches!(
            validate_proto_ack(regressing_tail_ts, &inflight, &shared, 1),
            Err(AppendSessionError::Protocol(_))
        ));

        // Wrong start vs match_seq_num rejects without mutating.
        let wrong_match = proto::AppendAck {
            start: pos(6, 10),
            end: pos(7, 10),
            tail: pos(8, 12),
        };
        assert!(matches!(
            validate_proto_ack(wrong_match, &inflight, &shared, 1),
            Err(AppendSessionError::Protocol(_))
        ));

        assert_eq!(inflight.len(), 1);
        assert!(ticket.try_ack().is_none());
    }
}
