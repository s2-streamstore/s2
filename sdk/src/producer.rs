//! High-level producer for appending individual records to streams.
//!
//! See [`Producer`].

use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    pin::{Pin, pin},
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::Duration,
};

use futures_core::FusedFuture;
use tokio::{
    sync::{Notify, mpsc, oneshot},
    time::Instant,
};
use tracing::{Instrument, debug, debug_span};

use crate::{
    api::BasinClient,
    batching::{
        BatchAccumulator, Linger, MatchSeqState, validate_max_batch_bytes,
        validate_max_batch_records, validate_record_size,
    },
    error::{AbortedError, AppendSessionError, ErrorContext, SessionClosedError, ValidationError},
    session::{
        AppendPermit, AppendPermits, AppendSessionCore, BatchSubmitTicket, Command, FinishOnDrop,
        FlushQueue, SessionAbort, SessionFrontend, StreamHeaders, SubmitTicket,
        drain_queued_commands, validate_max_unacked_bytes, validate_reserve_bytes,
    },
    types::{
        AppendAck, AppendInput, AppendRecord, BasinName, FencingToken, ONE_MIB, RECORD_BATCH_MAX,
        StreamConfig, StreamName,
    },
};

const EXPLICIT_ABORT_MSG: &str = "producer aborted";
const DROPPED_ABORT_MSG: &str = "producer dropped without calling close";

type RecordAckTx = oneshot::Sender<Result<RecordAck, AppendSessionError>>;

/// A [`Future`] that resolves to a [`RecordAck`] once the record is appended.
///
/// Once resolved, re-polling returns the same outcome without panicking, and
/// [`try_ack`](Self::try_ack) returns `None`.
pub struct RecordSubmitTicket(SubmitTicket<RecordAck>);

impl RecordSubmitTicket {
    /// Poll the ticket without blocking, returning `Some` once the record outcome is ready.
    ///
    /// Returns `None` if the record is still in flight or if the outcome was already consumed.
    #[must_use]
    pub fn try_ack(&mut self) -> Option<Result<RecordAck, AppendSessionError>> {
        self.0.try_ack()
    }
}

impl fmt::Debug for RecordSubmitTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordSubmitTicket").finish_non_exhaustive()
    }
}

impl Future for RecordSubmitTicket {
    type Output = Result<RecordAck, AppendSessionError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0).poll(cx)
    }
}

impl FusedFuture for RecordSubmitTicket {
    fn is_terminated(&self) -> bool {
        self.0.is_terminated()
    }
}

/// Acknowledgement for an appended record.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RecordAck {
    /// Sequence number assigned to the record.
    pub seq_num: u64,
    /// Acknowledgement for the containing batch.
    pub batch: AppendAck,
}

impl RecordAck {
    /// Construct an acknowledgement for an appended record.
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(seq_num: u64, batch: AppendAck) -> Self {
        Self { seq_num, batch }
    }
}

/// Configuration for a [`Producer`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub struct ProducerConfig {
    max_unacked_bytes: usize,
    linger: Duration,
    max_batch_records: usize,
    max_batch_bytes: usize,
    fencing_token: Option<FencingToken>,
    match_seq_num: Option<u64>,
    stream_config: Option<StreamConfig>,
}

impl Default for ProducerConfig {
    fn default() -> Self {
        Self {
            max_unacked_bytes: 5 * ONE_MIB,
            linger: Duration::from_millis(5),
            max_batch_records: RECORD_BATCH_MAX.count,
            max_batch_bytes: RECORD_BATCH_MAX.bytes,
            fencing_token: None,
            match_seq_num: None,
            stream_config: None,
        }
    }
}

impl ProducerConfig {
    /// Create a new [`ProducerConfig`] with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the limit on total metered bytes of unacknowledged [`AppendRecord`]s held in memory.
    #[must_use]
    pub fn max_unacked_bytes(&self) -> usize {
        self.max_unacked_bytes
    }

    /// Return the configured linger duration.
    #[must_use]
    pub fn linger(&self) -> Duration {
        self.linger
    }

    /// Return the configured maximum records per batch.
    #[must_use]
    pub fn max_batch_records(&self) -> usize {
        self.max_batch_records
    }

    /// Return the configured maximum metered bytes per batch.
    #[must_use]
    pub fn max_batch_bytes(&self) -> usize {
        self.max_batch_bytes
    }

    /// Return the configured fencing token, if any.
    #[must_use]
    pub fn fencing_token(&self) -> Option<&FencingToken> {
        self.fencing_token.as_ref()
    }

    /// Return the configured starting `match_seq_num`, if any.
    #[must_use]
    pub fn match_seq_num(&self) -> Option<u64> {
        self.match_seq_num
    }

    /// Return the stream configuration to apply if the stream is created on append, if set.
    #[must_use]
    pub fn stream_config(&self) -> Option<&StreamConfig> {
        self.stream_config.as_ref()
    }

    /// Set the limit on total metered bytes of unacknowledged [`AppendRecord`]s held in memory.
    ///
    /// Must be at least `1 MiB`; smaller values fail with [`ValidationError`] in
    /// [`S2Stream::producer`](crate::S2Stream::producer).
    ///
    /// Defaults to `5 MiB`.
    pub fn with_max_unacked_bytes(self, max_unacked_bytes: usize) -> Self {
        Self {
            max_unacked_bytes,
            ..self
        }
    }

    /// Set how long to wait after the first record in a batch arrives before flushing it.
    ///
    /// Defaults to `5ms`.
    pub fn with_linger(self, linger: Duration) -> Self {
        Self { linger, ..self }
    }

    /// Set the maximum number of records per batch.
    ///
    /// Must be within `1..=1000`; out-of-range values fail with [`ValidationError`] in
    /// [`S2Stream::producer`](crate::S2Stream::producer).
    ///
    /// Defaults to `1000`.
    pub fn with_max_batch_records(self, max_batch_records: usize) -> Self {
        Self {
            max_batch_records,
            ..self
        }
    }

    /// Set the maximum metered bytes per batch.
    ///
    /// Must be within `8..=1_048_576`; out-of-range values fail with [`ValidationError`] in
    /// [`S2Stream::producer`](crate::S2Stream::producer).
    ///
    /// Defaults to `1 MiB`.
    pub fn with_max_batch_bytes(self, max_batch_bytes: usize) -> Self {
        Self {
            max_batch_bytes,
            ..self
        }
    }

    /// Set the fencing token for all [`AppendInput`]s.
    ///
    /// Defaults to `None`.
    pub fn with_fencing_token(self, fencing_token: FencingToken) -> Self {
        Self {
            fencing_token: Some(fencing_token),
            ..self
        }
    }

    /// Set the match sequence number for the initial [`AppendInput`]. It
    /// will be auto-incremented for subsequent ones.
    ///
    /// Defaults to `None`.
    pub fn with_match_seq_num(self, match_seq_num: u64) -> Self {
        Self {
            match_seq_num: Some(match_seq_num),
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

    /// Validate this configuration eagerly.
    ///
    /// [`S2Stream::producer`](crate::S2Stream::producer) validates the configuration automatically;
    /// this method lets callers check settings up front.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_max_unacked_bytes(self.max_unacked_bytes)?;
        validate_max_batch_records(self.max_batch_records)?;
        validate_max_batch_bytes(self.max_batch_bytes)?;
        if let Some(ref token) = self.fencing_token {
            token.validate()?;
        }
        Ok(())
    }
}

struct ProducerSubmit {
    record: AppendRecord,
    record_bytes: usize,
    accepted_at: Instant,
    match_seq_num: Option<u64>,
    ack_tx: RecordAckTx,
    permit: AppendPermit,
}

struct ProducerShared {
    basin: BasinName,
    stream: StreamName,
    max_batch_bytes: usize,
    frontend: Arc<SessionFrontend<ProducerSubmit, MatchSeqState>>,
    head_waiter_notify: Arc<Notify>,
}

/// High-level interface for submitting individual [`AppendRecord`]s.
///
/// Handles batching of records into [`AppendInput`]s automatically based on [`ProducerConfig`],
/// and owns an internal append session. Opening a producer sends no request until the first batch
/// is ready.
#[must_use = "producers do nothing unless records are submitted"]
pub struct Producer {
    shared: Arc<ProducerShared>,
}

impl fmt::Debug for Producer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Producer")
            .field("basin", &self.shared.basin)
            .field("stream", &self.shared.stream)
            .field("max_batch_bytes", &self.shared.max_batch_bytes)
            .field("is_open", &self.is_open())
            .field("unacked_bytes", &self.unacked_bytes())
            .field("unacked_records", &self.unacked_records())
            .field("acked_records", &self.acked_records())
            .field("last_ack", &self.last_ack())
            .finish_non_exhaustive()
    }
}

impl Producer {
    pub(crate) fn new(
        client: BasinClient,
        stream: StreamName,
        headers: StreamHeaders,
        config: ProducerConfig,
    ) -> Self {
        debug_assert!(config.validate().is_ok());
        let basin = client.name.clone();
        let context = ErrorContext::stream("producer", basin.as_ref(), stream.as_ref(), false);
        let abort = SessionAbort::new(
            client.shutdown_token(),
            EXPLICIT_ABORT_MSG,
            DROPPED_ABORT_MSG,
        );
        let head_waiter_notify = Arc::new(Notify::new());
        let permits = AppendPermits::new_with_notify(
            None,
            config.max_unacked_bytes,
            Some(head_waiter_notify.clone()),
        );
        let session = AppendSessionCore::new_with_abort(
            client,
            stream.clone(),
            headers,
            None,
            "producer",
            abort.child(),
        );
        let (frontend, cmd_rx) = SessionFrontend::new(
            MatchSeqState::from_option(config.match_seq_num),
            abort,
            Some(permits),
            context,
        );
        let shared = Arc::new(ProducerShared {
            basin: basin.clone(),
            stream: stream.clone(),
            max_batch_bytes: config.max_batch_bytes,
            frontend,
            head_waiter_notify,
        });

        let span = debug_span!("producer", op = "producer", basin = %basin, stream = %stream);
        let task = ProducerTask::new(shared.clone(), session, config, cmd_rx);
        tokio::spawn(task.run().instrument(span));
        Self { shared }
    }

    /// Submit a record for appending.
    ///
    /// Accepts an [`AppendRecord`] or [`CommandRecord`](crate::types::CommandRecord).
    ///
    /// Validates the record and its size against `max_batch_bytes` before waiting for capacity;
    /// `match_seq_num` bounds are checked at acceptance after verifying the producer is still open.
    /// Waits when the unacknowledged bytes limit is reached, providing backpressure. For explicit
    /// control, use [`reserve`](Self::reserve) followed by [`RecordSubmitPermit::submit`].
    ///
    /// Use [`flush`](Self::flush) to establish a non-terminal durability boundary, and call
    /// [`close`](Self::close) when finished to flush remaining records and release resources.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe while waiting for capacity. Dropping the future before it
    /// resolves accepts nothing and releases any partially acquired reservation.
    pub async fn submit(
        &self,
        record: impl Into<AppendRecord>,
    ) -> Result<RecordSubmitTicket, AppendSessionError> {
        let record = record.into();
        record
            .validate_for_write()
            .map_err(|e| self.shared.frontend.context.format_validation(e))?;
        let bytes = record.metered_bytes();
        validate_record_size(bytes, self.shared.max_batch_bytes)
            .map_err(|e| self.shared.frontend.context.format_validation(e))?;
        let permit = self.reserve(bytes).await?;
        permit.submit_validated(record, bytes)
    }

    /// Reserve capacity for a record of up to `bytes` metered bytes to be submitted.
    ///
    /// Useful in [`select!`](tokio::select) loops where you want to interleave submission with
    /// other async work. See [`submit`](Self::submit) for a simpler API.
    ///
    /// Capacity is granted FIFO. Validated before waiting; `bytes` must be between `8` and
    /// `max_batch_bytes`. If the producer closes or begins closing while waiting, returns
    /// [`SessionClosedError`].
    ///
    /// Reserving capacity does not order a record relative to [`flush`](Self::flush); the record
    /// is ordered when [`RecordSubmitPermit::submit`] is called.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe. Dropping the future before completion accepts nothing.
    pub async fn reserve(&self, bytes: usize) -> Result<RecordSubmitPermit, AppendSessionError> {
        validate_reserve_bytes(
            bytes,
            self.shared.max_batch_bytes,
            &self.shared.frontend.context,
        )?;
        let append_permit = self.shared.frontend.reserve(bytes).await?;
        Ok(RecordSubmitPermit {
            append_permit,
            reserved_bytes: bytes,
            shared: self.shared.clone(),
        })
    }

    /// Return whether the producer is open and accepting new records.
    ///
    /// Returns `false` once [`close`](Self::close) has been called or the producer has closed,
    /// failed, or been aborted.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.shared.frontend.is_open()
    }

    /// Return the number of metered bytes currently reserved or awaiting acknowledgement.
    ///
    /// Includes bytes held by outstanding [`RecordSubmitPermit`]s while the producer is unclosed
    /// as well as accepted records buffered in the current partial batch or in flight on the
    /// underlying session. Immediately drops to `0` when the producer closes.
    #[must_use]
    pub fn unacked_bytes(&self) -> usize {
        self.shared.frontend.unacked_bytes()
    }

    /// Return the number of accepted records currently awaiting an outcome.
    ///
    /// Incremented when a record is accepted and decremented whenever its batch settles
    /// (acknowledged, failed, or aborted), returning to `0` once all accepted records have settled.
    #[must_use]
    pub fn unacked_records(&self) -> usize {
        self.shared.frontend.unacked_count()
    }

    /// Return the cumulative number of records durably acknowledged by this producer.
    ///
    /// Retained after the producer closes.
    #[must_use]
    pub fn acked_records(&self) -> u64 {
        self.shared.frontend.acked_count()
    }

    /// Return the most recent durably acknowledged [`AppendAck`], if any.
    ///
    /// Retained after the producer closes.
    #[must_use]
    pub fn last_ack(&self) -> Option<AppendAck> {
        self.shared.frontend.last_ack()
    }

    /// Flush all records accepted before this call and wait for them to become durable.
    ///
    /// Immediately submits any partial batch without waiting for `linger`. Returns `Ok(())` once
    /// every record accepted before `flush()` began has been acknowledged, or fails with the
    /// session's failure if any covered record fails. A failure affecting only later records, or
    /// closing the producer, does not fail `flush()` once covered records succeed.
    ///
    /// Calling `flush()` after the producer has closed succeeds if all accepted records were
    /// acknowledged, and otherwise fails with the session's failure (never [`SessionClosedError`]).
    ///
    /// # Cancel safety
    ///
    /// Dropping a `flush()` future cancels only the wait; the flush request remains submitted and
    /// accepted records continue draining in the background.
    pub async fn flush(&self) -> Result<(), AppendSessionError> {
        self.shared.frontend.flush().await
    }

    /// Close the producer, immediately submitting any partial batch and waiting for all accepted
    /// records to reach an outcome.
    ///
    /// Repeated or concurrent calls to `close()` return the same result.
    ///
    /// # Cancel safety
    ///
    /// Dropping a `close()` future cancels only the wait; the producer continues closing in the
    /// background. Dropping the [`Producer`] itself aborts it and its owned append session.
    pub async fn close(&self) -> Result<(), AppendSessionError> {
        self.shared.frontend.close().await
    }

    /// Immediately abort the producer and its owned append session without waiting for buffered
    /// or in-flight records.
    ///
    /// Equivalent to dropping the producer early while keeping the handle alive (for example, when
    /// the handle is shared behind an `Arc`). Calling `abort()` after the producer has already
    /// closed is a no-op.
    pub fn abort(&self) {
        self.shared.frontend.abort(true);
    }
}

impl Drop for Producer {
    fn drop(&mut self) {
        self.shared.frontend.abort(false);
    }
}

/// A permit to submit a record after reserving capacity.
#[must_use = "a permit reserves producer capacity; call `.submit(...)` to enqueue the record"]
pub struct RecordSubmitPermit {
    append_permit: AppendPermit,
    reserved_bytes: usize,
    shared: Arc<ProducerShared>,
}

impl fmt::Debug for RecordSubmitPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordSubmitPermit")
            .field("reserved_bytes", &self.reserved_bytes)
            .finish_non_exhaustive()
    }
}

impl RecordSubmitPermit {
    /// Return the number of metered bytes reserved by this permit.
    #[must_use]
    pub fn reserved_bytes(&self) -> usize {
        self.reserved_bytes
    }

    /// Submit the record using this permit.
    ///
    /// Accepts an [`AppendRecord`] or [`CommandRecord`](crate::types::CommandRecord). Any excess
    /// reserved capacity above the record's actual metered byte size is released immediately so
    /// waiting callers can proceed.
    ///
    /// Fails with [`ValidationError`] (releasing the reservation and leaving the producer open) if
    /// the record's metered size exceeds the reserved bytes or if advancing `match_seq_num` would
    /// overflow `u64`. Fails with [`SessionClosedError`] if the producer closed or began closing
    /// after the permit was reserved.
    pub fn submit(
        self,
        record: impl Into<AppendRecord>,
    ) -> Result<RecordSubmitTicket, AppendSessionError> {
        let record = record.into();
        record
            .validate_for_write()
            .map_err(|e| self.shared.frontend.context.format_validation(e))?;
        let metered = record.metered_bytes();
        self.submit_validated(record, metered)
    }

    fn submit_validated(
        mut self,
        record: AppendRecord,
        metered: usize,
    ) -> Result<RecordSubmitTicket, AppendSessionError> {
        if metered > self.reserved_bytes {
            return Err(AppendSessionError::Validation(
                self.shared.frontend.context.format_validation(format!(
                    "record size in metered bytes ({metered}) exceeds reserved capacity ({})",
                    self.reserved_bytes
                )),
            ));
        }

        // Release any unused over-reserved capacity immediately (`A4a`).
        self.append_permit.shrink(metered);

        let (ack_tx, ack_rx) = oneshot::channel();
        let frontend = &self.shared.frontend;
        let ctx = &frontend.context;
        let permit = self.append_permit;
        frontend.accept(|_, match_seq| {
            // A5: check sequence-number overflow at acceptance AFTER the closed check.
            let match_seq_num = match_seq
                .claim_next()
                .map_err(|e| ctx.format_validation(e))?;
            Ok(ProducerSubmit {
                record,
                record_bytes: metered,
                accepted_at: Instant::now(),
                match_seq_num,
                ack_tx,
                permit,
            })
        })?;

        Ok(RecordSubmitTicket(SubmitTicket::new(
            ack_rx,
            frontend.lifecycle.clone(),
            frontend.context.clone(),
            DROPPED_ABORT_MSG,
        )))
    }
}

enum RunExit {
    Clean(Option<(AppendAck, PendingBatchAck)>),
    Terminate(Option<(Result<AppendAck, AppendSessionError>, PendingBatchAck)>),
    Aborted(&'static str),
}

struct ProducerTask {
    shared: Arc<ProducerShared>,
    session: AppendSessionCore,
    linger: Linger,
    cmd_rx: mpsc::UnboundedReceiver<Command<ProducerSubmit>>,
    partial_batch: PartialBatch,
    pending_batch_acks: VecDeque<PendingBatchAck>,
    pending_flushes: FlushQueue,
    orphaned_acks: Vec<RecordAckTx>,
}

impl ProducerTask {
    fn new(
        shared: Arc<ProducerShared>,
        session: AppendSessionCore,
        config: ProducerConfig,
        cmd_rx: mpsc::UnboundedReceiver<Command<ProducerSubmit>>,
    ) -> Self {
        let partial_batch = PartialBatch::new(
            config.max_batch_records,
            config.max_batch_bytes,
            config.fencing_token,
        );
        Self {
            shared,
            session,
            linger: Linger::new(config.linger),
            cmd_rx,
            partial_batch,
            pending_batch_acks: VecDeque::new(),
            pending_flushes: FlushQueue::default(),
            orphaned_acks: Vec::new(),
        }
    }

    /// Take the current partial batch and submit it to the owned session.
    /// Returns `false` if the owned session has already closed/failed (stashing the batch's
    /// tickets in `orphaned_acks` so `terminate` settles them in order).
    fn try_cut_and_submit(&mut self) -> bool {
        self.linger.disarm();
        let Some((input, ack_txs, permit)) = self.partial_batch.take() else {
            return true;
        };
        match self.session.submit(input, None) {
            Ok(ticket) => {
                self.pending_batch_acks.push_back(PendingBatchAck {
                    ticket,
                    ack_txs,
                    permit,
                });
                true
            }
            Err(_) => {
                drop(permit);
                self.orphaned_acks.extend(ack_txs);
                false
            }
        }
    }

    /// Check all `A5` batch-full conditions: local capacity/record/`match_seq` limits, or
    /// lookahead overflow against the FIFO head capacity waiter.
    fn is_partial_batch_full(&self) -> bool {
        !self.partial_batch.is_empty()
            && (self.partial_batch.is_full()
                || self
                    .shared
                    .frontend
                    .permits
                    .as_ref()
                    .and_then(AppendPermits::head_waiter_bytes)
                    .is_some_and(|w| self.partial_batch.would_overflow(w)))
    }

    fn settle_successful_batch_ack(
        &mut self,
        ack: AppendAck,
        ack_txs: Vec<RecordAckTx>,
        batch_permit: AppendPermit,
    ) {
        let count = ack_txs.len();
        // Release permit and commit `(acked_count, last_ack)` atomically BEFORE waking tickets or
        // flushes (`A9`).
        drop(batch_permit);
        self.shared
            .frontend
            .unacked_count
            .fetch_sub(count, Ordering::Release);
        let new_acked = self.shared.frontend.record_ack(count as u64, ack.clone());
        dispatch_acks(Ok(ack), ack_txs);
        self.pending_flushes.resolve_through(new_acked);
    }

    /// Drain remaining batches already submitted to the owned session without waking their
    /// tickets yet so all `A9` state settles atomically before any caller wakes.
    async fn collect_pending_batch_outcomes(
        &mut self,
        first_outcome: Option<(Result<AppendAck, AppendSessionError>, PendingBatchAck)>,
    ) -> Vec<(Result<AppendAck, AppendSessionError>, Vec<RecordAckTx>)> {
        let mut outcomes = Vec::with_capacity(
            self.pending_batch_acks.len() + usize::from(first_outcome.is_some()),
        );

        let mut record_one = |batch_ack: Result<AppendAck, AppendSessionError>,
                              ack_txs: Vec<RecordAckTx>,
                              permit: AppendPermit| {
            let count = ack_txs.len();
            drop(permit);
            if let Ok(ref ack) = batch_ack {
                self.shared.frontend.record_ack(count as u64, ack.clone());
            }
            outcomes.push((batch_ack, ack_txs));
        };

        if let Some((batch_ack, pending)) = first_outcome {
            record_one(batch_ack, pending.ack_txs, pending.permit);
        }

        while let Some(PendingBatchAck {
            ticket,
            ack_txs,
            permit,
            ..
        }) = self.pending_batch_acks.pop_front()
        {
            let batch_ack = ticket.await;
            record_one(batch_ack, ack_txs, permit);
        }

        outcomes
    }

    /// Final unified settlement (`A6a`, `A6c`, `A7`, `A8`, `A9`):
    /// 1. Under `gate`, drain any late commands, close permits, zero `unacked_records`, and publish
    ///    lifecycle closing/failure so waking `submit()`/`reserve()` never sees positive unacked
    ///    counters.
    /// 2. Dispatch all record tickets and flush outcomes.
    /// 3. Call `lifecycle.finish(...)` LAST so `close().await` never returns while a ticket is
    ///    still pending (`A8a`).
    fn settle_remaining(
        &mut self,
        settled_batches: Vec<(Result<AppendAck, AppendSessionError>, Vec<RecordAckTx>)>,
        queued_cmds: Vec<Command<ProducerSubmit>>,
        final_result: Result<(), AppendSessionError>,
    ) {
        let late_cmds = {
            let _gate = self.shared.frontend.gate.lock().unwrap();
            let late = drain_queued_commands(&mut self.cmd_rx);
            if let Some(ref permits) = self.shared.frontend.permits {
                permits.close();
            }
            self.shared
                .frontend
                .unacked_count
                .store(0, Ordering::Release);
            match &final_result {
                Err(err) => self.shared.frontend.lifecycle.set_terminal_err(err.clone()),
                Ok(()) => {
                    self.shared.frontend.lifecycle.mark_closing();
                }
            }
            late
        };

        let unsent_err = AppendSessionError::SessionClosed(SessionClosedError::new_with_context(
            final_result.as_ref().err().cloned(),
            self.shared.frontend.context.clone(),
        ));

        let orphaned_acks = std::mem::take(&mut self.orphaned_acks);
        let partial_acks = self.partial_batch.drain_acks();

        let mut queued_submit_acks = Vec::new();
        for cmd in queued_cmds.into_iter().chain(late_cmds) {
            match cmd {
                Command::Submit(sub) => {
                    drop(sub.permit);
                    queued_submit_acks.push(sub.ack_tx);
                }
                Command::Flush(flush) => self.pending_flushes.push_raw(flush),
                Command::Close => {}
            }
        }

        for (batch_ack, ack_txs) in settled_batches {
            dispatch_acks(batch_ack, ack_txs);
        }
        for ack_tx in orphaned_acks
            .into_iter()
            .chain(partial_acks)
            .chain(queued_submit_acks)
        {
            let _ = ack_tx.send(Err(unsent_err.clone()));
        }

        let acked = self.shared.frontend.acked_count();
        self.pending_flushes
            .settle_all(acked, final_result.as_ref().err());

        // Publish final Closed result LAST so every accepted ticket and flush is already ready
        // when `close().await` returns (`A8a`).
        self.shared.frontend.lifecycle.finish(final_result);
    }

    async fn run(mut self) {
        let _finish_guard = FinishOnDrop::new(
            self.shared.frontend.lifecycle.clone(),
            self.shared.frontend.permits.clone(),
            self.shared.frontend.context.clone(),
            DROPPED_ABORT_MSG,
        );

        let exit = self.drive().await;
        match exit {
            RunExit::Clean(final_ack) => self.finish_clean(final_ack).await,
            RunExit::Terminate(first_outcome) => self.terminate(first_outcome).await,
            RunExit::Aborted(reason) => self.abort(reason).await,
        }
    }

    async fn drive(&mut self) -> RunExit {
        let mut closing = false;
        let abort = self.shared.frontend.abort.clone();
        let mut abort_fut = pin!(abort.cancelled());
        let session_lifecycle = self.session.lifecycle().clone();
        let mut session_closing_fut = pin!(session_lifecycle.wait_closing_or_closed());
        let head_waiter_notify = self.shared.head_waiter_notify.clone();
        let mut head_notified = pin!(head_waiter_notify.notified());

        loop {
            if closing && self.partial_batch.is_empty() && self.pending_batch_acks.is_empty() {
                return RunExit::Clean(None);
            }

            // For positive linger, flush before pulling more commands if deadline already elapsed.
            if !self.partial_batch.is_empty() && !self.linger.is_zero() && self.linger.elapsed() {
                if !self.try_cut_and_submit() {
                    return RunExit::Terminate(None);
                }
                continue;
            }

            let linger_active = !self.partial_batch.is_empty() && self.linger.is_armed();

            tokio::select! {
                biased;

                // Deliver completed batch outcomes strictly in submission order (A6c, A7).
                batch_ack = async {
                    (&mut self
                        .pending_batch_acks
                        .front_mut()
                        .expect("guarded by !is_empty()")
                        .ticket)
                        .await
                }, if !self.pending_batch_acks.is_empty() => {
                    let pending = self
                        .pending_batch_acks
                        .pop_front()
                        .expect("pending_batch_acks was non-empty");
                    if batch_ack.is_err() {
                        return RunExit::Terminate(Some((batch_ack, pending)));
                    }
                    let ack = batch_ack.expect("checked is_err");
                    if closing && self.partial_batch.is_empty() && self.pending_batch_acks.is_empty() {
                        return RunExit::Clean(Some((ack, pending)));
                    }
                    self.settle_successful_batch_ack(ack, pending.ack_txs, pending.permit);
                    if self.is_partial_batch_full() {
                        debug!("flushing partial batch early for backpressure waiter");
                        if !self.try_cut_and_submit() {
                            return RunExit::Terminate(None);
                        }
                    }
                }

                _ = abort_fut.as_mut() => {
                    return RunExit::Aborted(self.shared.frontend.abort.reason());
                }

                // A8b / A9: if the owned append session fails while no batch is in flight (for
                // example, a record is lingering in `partial_batch`), wake and settle immediately
                // rather than waiting out `linger`.
                _ = session_closing_fut.as_mut(), if !closing => {
                    return RunExit::Terminate(None);
                }

                _ = self.linger.wait(), if linger_active => {
                    if !self.try_cut_and_submit() {
                        return RunExit::Terminate(None);
                    }
                }

                Some(cmd) = self.cmd_rx.recv() => {
                    match cmd {
                        Command::Submit(sub) => {
                            // A5a: measure positive linger from acceptance time so a delayed
                            // dequeue never co-batches a record accepted past the deadline.
                            let linger_expired_for_sub = !self.partial_batch.is_empty()
                                && !self.linger.is_zero()
                                && self.linger.elapsed_at(sub.accepted_at);
                            let overflows = !self.partial_batch.is_empty()
                                && self.partial_batch.would_overflow(sub.record_bytes);
                            if (linger_expired_for_sub || overflows) && !self.try_cut_and_submit() {
                                self.partial_batch.push(sub);
                                return RunExit::Terminate(None);
                            }

                            let was_empty = self.partial_batch.is_empty();
                            let accepted_at = sub.accepted_at;
                            self.partial_batch.push(sub);

                            if self.is_partial_batch_full() {
                                if !self.try_cut_and_submit() {
                                    return RunExit::Terminate(None);
                                }
                            } else if was_empty {
                                self.linger.arm_at(accepted_at);
                            }
                        }
                        Command::Flush(flush) => {
                            let acked = self.shared.frontend.acked_count();
                            let needs_cut = flush.target_id > acked;
                            self.pending_flushes.push(flush, acked);
                            if needs_cut
                                && !self.partial_batch.is_empty()
                                && !self.try_cut_and_submit()
                            {
                                return RunExit::Terminate(None);
                            }
                        }
                        Command::Close => {
                            closing = true;
                            if !self.partial_batch.is_empty() && !self.try_cut_and_submit() {
                                return RunExit::Terminate(None);
                            }
                            // Close the owned session now so its final ack closes the HTTP/2
                            // request (`T10`) atomically with clean close (`A8a`).
                            self.session.start_close();
                        }
                    }
                }

                // When `linger == 0`, coalesce any immediately-queued commands above, then submit
                // as soon as the command channel is drained without touching the timer wheel.
                _ = std::future::ready(()), if self.linger.is_zero() && !self.partial_batch.is_empty() => {
                    if !self.try_cut_and_submit() {
                        return RunExit::Terminate(None);
                    }
                }

                // Wake when the FIFO head capacity waiter changes (`A5`).
                _ = head_notified.as_mut() => {
                    head_notified.set(head_waiter_notify.notified());
                    if self.is_partial_batch_full() {
                        debug!("flushing partial batch early for backpressure waiter");
                        if !self.try_cut_and_submit() {
                            return RunExit::Terminate(None);
                        }
                    }
                }
            }
        }
    }

    async fn finish_clean(mut self, final_ack: Option<(AppendAck, PendingBatchAck)>) {
        // Propagate the actual owned-session close result (`A3b`, `A8b`) while preserving the
        // successful final batch ack (`A6c`).
        let session_close_res = self.session.close().await;
        let settled = self
            .collect_pending_batch_outcomes(final_ack.map(|(ack, p)| (Ok(ack), p)))
            .await;
        debug!(ok = session_close_res.is_ok(), "producer closed");
        self.settle_remaining(settled, Vec::new(), session_close_res);
    }

    /// Settle all remaining batches using exact outcomes from the owned append session
    /// (`A6c`, `A8`, `A9`), then fail any records still being batched or queued with
    /// `SessionClosedError` (`A6a`).
    async fn terminate(
        mut self,
        first_outcome: Option<(Result<AppendAck, AppendSessionError>, PendingBatchAck)>,
    ) {
        // Drain every remaining batch already submitted to the owned session so every record
        // receives the exact outcome reported by AppendSession strictly in submission order (A6c).
        let settled = self.collect_pending_batch_outcomes(first_outcome).await;

        // Obtain the owned session's exact failure (`A8`). If the owned session had nothing in
        // flight when an abort closed it cleanly, this producer still had unsubmitted work, so the
        // failure is `AbortedError` (`A8c`, `E6`).
        let session_failure = match self.session.close().await {
            Err(err) => err,
            Ok(()) => {
                debug_assert!(
                    self.shared.frontend.abort.is_cancelled(),
                    "owned session closed cleanly without abort while terminating producer"
                );
                AppendSessionError::Aborted(AbortedError::new_with_context(
                    self.shared.frontend.abort.reason(),
                    self.shared.frontend.context.clone(),
                ))
            }
        };

        debug!(err = %session_failure, "terminating producer on session failure");
        self.settle_remaining(settled, Vec::new(), Err(session_failure));
    }

    async fn abort(mut self, reason: &'static str) {
        let aborted = AppendSessionError::Aborted(AbortedError::new_with_context(
            reason,
            self.shared.frontend.context.clone(),
        ));
        let queued_cmds = {
            let _gate = self.shared.frontend.gate.lock().unwrap();
            drain_queued_commands(&mut self.cmd_rx)
        };
        let has_unsubmitted = !self.orphaned_acks.is_empty()
            || !self.partial_batch.is_empty()
            || queued_cmds
                .iter()
                .any(|cmd| matches!(cmd, Command::Submit(_)));

        debug!(
            reason,
            pending_batches = self.pending_batch_acks.len(),
            partial_records = self.partial_batch.len(),
            "aborting producer"
        );

        self.session.abort_dropped();
        let settled = self.collect_pending_batch_outcomes(None).await;
        let session_res = self.session.close().await;

        let final_result = match session_res {
            Err(session_err) => Err(session_err),
            Ok(()) if has_unsubmitted => Err(aborted),
            Ok(()) => Ok(()),
        };

        self.settle_remaining(settled, queued_cmds, final_result);
    }
}

struct PartialBatch {
    acc: BatchAccumulator,
    permit: Option<AppendPermit>,
    ack_txs: Vec<RecordAckTx>,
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

    fn len(&self) -> usize {
        self.acc.len()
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

    fn take(&mut self) -> Option<(AppendInput, Vec<RecordAckTx>, AppendPermit)> {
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

    fn drain_acks(&mut self) -> Vec<RecordAckTx> {
        self.acc.clear();
        self.permit = None;
        std::mem::take(&mut self.ack_txs)
    }
}

struct PendingBatchAck {
    ticket: BatchSubmitTicket,
    ack_txs: Vec<RecordAckTx>,
    permit: AppendPermit,
}

fn dispatch_acks(batch_ack: Result<AppendAck, AppendSessionError>, ack_txs: Vec<RecordAckTx>) {
    match batch_ack {
        Ok(batch_ack) => {
            for (offset, ack_tx) in ack_txs.into_iter().enumerate() {
                let seq_num = batch_ack.start.seq_num + offset as u64;
                let _ = ack_tx.send(Ok(RecordAck {
                    seq_num,
                    batch: batch_ack.clone(),
                }));
            }
        }
        Err(err) => {
            for ack_tx in ack_txs {
                let _ = ack_tx.send(Err(err.clone()));
            }
        }
    }
}
