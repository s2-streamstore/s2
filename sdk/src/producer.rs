//! High-level producer for appending individual records to streams.
//!
//! See [`Producer`].

use std::{collections::VecDeque, fmt, pin::pin, sync::Arc, time::Duration};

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
    error::{AbortedError, AppendSessionError, ErrorContext, ValidationError},
    session::{
        AppendPermit, AppendPermits, AppendSessionCore, BatchSubmitTicket, Command, FinishOnDrop,
        FlushQueue, SessionAbort, SessionFrontend, StreamHeaders, SubmitTicket,
        define_submit_ticket, validate_max_unacked_bytes, validate_reserve_bytes,
    },
    types::{
        AppendAck, AppendInput, AppendRecord, BasinName, FencingToken, ONE_MIB, RECORD_BATCH_MAX,
        StreamConfig, StreamName,
    },
};

const EXPLICIT_ABORT_MSG: &str = "producer aborted";
const DROPPED_ABORT_MSG: &str = "producer dropped without calling close";

type RecordAckTx = oneshot::Sender<Result<RecordAck, AppendSessionError>>;

define_submit_ticket! {
    /// A [`Future`] that resolves to a [`RecordAck`] once the record is appended.
    ///
    /// Once resolved, re-polling returns the same outcome without panicking, and
    /// [`try_ack`](Self::try_ack) returns `None`.
    pub struct RecordSubmitTicket(
        RecordAck,
        "Poll the ticket without blocking, returning `Some` once the record outcome is ready."
    );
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
        let (frontend, cmd_rx) = SessionFrontend::new_with_owned(
            MatchSeqState::from_option(config.match_seq_num),
            abort,
            Some(permits),
            Some(session.lifecycle().clone()),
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
            .map_err(|e| self.shared.frontend.context().format_validation(e))?;
        let bytes = record.metered_bytes();
        validate_record_size(bytes, self.shared.max_batch_bytes)
            .map_err(|e| self.shared.frontend.context().format_validation(e))?;
        let permit = self.reserve(bytes).await?;
        match permit.submit_validated(record, bytes) {
            Ok(ticket) => Ok(ticket),
            Err(AppendSessionError::SessionClosed(_))
                if self.shared.frontend.is_terminally_closing() =>
            {
                let _ = self.shared.frontend.lifecycle().wait_closed().await;
                Err(self
                    .shared
                    .frontend
                    .lifecycle()
                    .session_closed_err(self.shared.frontend.context()))
            }
            Err(err) => Err(err),
        }
    }

    /// Reserve capacity for a record of up to `bytes` metered bytes to be submitted.
    ///
    /// Useful in [`select!`](tokio::select) loops where you want to interleave submission with
    /// other async work. See [`submit`](Self::submit) for a simpler API.
    ///
    /// Capacity is granted FIFO. Validated before waiting; `bytes` must be between `8` and
    /// `max_batch_bytes`. If the producer closes or begins closing while waiting, returns
    /// [`SessionClosedError`](crate::error::SessionClosedError).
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
            self.shared.frontend.context(),
        )?;
        let append_permit = self.shared.frontend.reserve(bytes).await?;
        Ok(RecordSubmitPermit {
            append_permit,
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
    /// acknowledged, and otherwise fails with the session's failure (never
    /// [`SessionClosedError`](crate::error::SessionClosedError)).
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
    shared: Arc<ProducerShared>,
}

impl fmt::Debug for RecordSubmitPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordSubmitPermit")
            .field("reserved_bytes", &self.reserved_bytes())
            .finish_non_exhaustive()
    }
}

impl RecordSubmitPermit {
    /// Return the number of metered bytes reserved by this permit.
    #[must_use]
    pub fn reserved_bytes(&self) -> usize {
        self.append_permit.reserved_bytes()
    }

    /// Submit the record using this permit.
    ///
    /// Accepts an [`AppendRecord`] or [`CommandRecord`](crate::types::CommandRecord). Any excess
    /// reserved capacity above the record's actual metered byte size is released immediately so
    /// waiting callers can proceed.
    ///
    /// Fails with [`ValidationError`] (releasing the reservation and leaving the producer open) if
    /// the record's metered size exceeds the reserved bytes or if advancing `match_seq_num` would
    /// overflow `u64`. Fails with [`SessionClosedError`](crate::error::SessionClosedError) if the
    /// producer closed or began closing after the permit was reserved.
    pub fn submit(
        self,
        record: impl Into<AppendRecord>,
    ) -> Result<RecordSubmitTicket, AppendSessionError> {
        let record = record.into();
        record
            .validate_for_write()
            .map_err(|e| self.shared.frontend.context().format_validation(e))?;
        let metered = record.metered_bytes();
        self.submit_validated(record, metered)
    }

    fn submit_validated(
        mut self,
        record: AppendRecord,
        metered: usize,
    ) -> Result<RecordSubmitTicket, AppendSessionError> {
        let frontend = &self.shared.frontend;
        let ctx = frontend.context();
        self.append_permit.fit_and_shrink(metered, "record", ctx)?;

        let (ack_tx, ack_rx) = oneshot::channel();
        let permit = self.append_permit;
        frontend.accept(|match_seq| {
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

        Ok(RecordSubmitTicket(SubmitTicket::from_frontend(
            ack_rx, frontend,
        )))
    }
}

type SettledBatchOutcome = (Result<AppendAck, AppendSessionError>, PendingBatchAck);

enum RunExit {
    Clean(Option<Box<SettledBatchOutcome>>),
    Terminate(Option<Box<SettledBatchOutcome>>),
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
    /// Returns `Err(RunExit::Terminate(None))` if the owned session has already closed/failed
    /// (stashing the batch's tickets in `orphaned_acks` so `finish` settles them in order).
    fn try_cut_and_submit(&mut self) -> Result<(), RunExit> {
        self.linger.disarm();
        let Some((input, ack_txs, permit)) = self.partial_batch.take() else {
            return Ok(());
        };
        match self.session.submit(input, None) {
            Ok(ticket) => {
                self.pending_batch_acks.push_back(PendingBatchAck {
                    ticket,
                    ack_txs,
                    permit,
                });
                Ok(())
            }
            Err(_) => {
                drop(permit);
                self.orphaned_acks.extend(ack_txs);
                Err(RunExit::Terminate(None))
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
                    .head_waiter_bytes()
                    .is_some_and(|w| self.partial_batch.would_overflow(w)))
    }

    fn cut_if_full(&mut self) -> Result<(), RunExit> {
        if self.is_partial_batch_full() {
            debug!("flushing partial batch early for backpressure waiter");
            self.try_cut_and_submit()?;
        }
        Ok(())
    }

    fn handle_batch_ack(
        &mut self,
        batch_ack: Result<AppendAck, AppendSessionError>,
        closing: bool,
    ) -> Result<(), RunExit> {
        let pending = self
            .pending_batch_acks
            .pop_front()
            .expect("pending_batch_acks was non-empty");
        let ack = match batch_ack {
            Ok(ack) => ack,
            Err(err) => return Err(RunExit::Terminate(Some(Box::new((Err(err), pending))))),
        };
        if closing && self.partial_batch.is_empty() && self.pending_batch_acks.is_empty() {
            return Err(RunExit::Clean(Some(Box::new((Ok(ack), pending)))));
        }
        let count = pending.ack_txs.len();
        // Release permit and commit `(unacked_bytes, unacked_records, acked_records, last_ack)`
        // atomically BEFORE waking tickets or flushes (`A9`).
        let new_acked = self
            .shared
            .frontend
            .commit_ack(count, ack.clone(), Some(pending.permit));
        // Dispatch tickets BEFORE advancing `settled_tickets_through` or waking flushes so
        // `ticket.try_ack()` is always ready once `flush()` returns (`A7`, `A9`).
        dispatch_acks(Ok(ack), pending.ack_txs);
        self.shared.frontend.mark_tickets_settled(new_acked);
        self.pending_flushes.resolve_through(new_acked);
        self.cut_if_full()
    }

    fn handle_command(
        &mut self,
        cmd: Command<ProducerSubmit>,
        closing: &mut bool,
    ) -> Result<(), RunExit> {
        match cmd {
            Command::Submit(sub) => {
                // A5a: measure positive linger from acceptance time so a delayed dequeue never
                // co-batches a record accepted past the deadline.
                let linger_expired_for_sub = !self.partial_batch.is_empty()
                    && !self.linger.is_zero()
                    && self.linger.elapsed_at(sub.accepted_at);
                let overflows = !self.partial_batch.is_empty()
                    && self.partial_batch.would_overflow(sub.record_bytes);
                if (linger_expired_for_sub || overflows)
                    && let Err(exit) = self.try_cut_and_submit()
                {
                    self.partial_batch.push(sub);
                    return Err(exit);
                }

                let was_empty = self.partial_batch.is_empty();
                let accepted_at = sub.accepted_at;
                self.partial_batch.push(sub);

                if self.is_partial_batch_full() {
                    self.try_cut_and_submit()?;
                } else if was_empty {
                    self.linger.arm_at(accepted_at);
                }
            }
            Command::Flush(flush) => {
                let settled = self.shared.frontend.settled_tickets_through();
                let needs_cut = flush.target_id > settled;
                self.pending_flushes.push(flush, settled);
                if needs_cut && !self.partial_batch.is_empty() {
                    self.try_cut_and_submit()?;
                }
            }
            Command::Close => {
                *closing = true;
                if !self.partial_batch.is_empty() {
                    self.try_cut_and_submit()?;
                }
                // Close the owned session now so its final ack closes the HTTP/2 request (`T10`)
                // atomically with clean close (`A8a`).
                self.session.start_close();
            }
        }
        Ok(())
    }

    async fn run(mut self) {
        let _finish_guard = FinishOnDrop::from_frontend(&self.shared.frontend);
        let exit = match self.drive().await {
            Ok(()) => RunExit::Clean(None),
            Err(exit) => exit,
        };
        self.finish(exit).await;
    }

    async fn drive(&mut self) -> Result<(), RunExit> {
        let mut closing = false;
        let abort = self.shared.frontend.abort_handle().clone();
        let mut abort_fut = pin!(abort.cancelled());
        let session_lifecycle = self.session.lifecycle().clone();
        let mut session_closing_fut = pin!(session_lifecycle.wait_closing_or_closed());
        let head_waiter_notify = self.shared.head_waiter_notify.clone();
        let mut head_notified = pin!(head_waiter_notify.notified());

        loop {
            if closing && self.partial_batch.is_empty() && self.pending_batch_acks.is_empty() {
                return Ok(());
            }

            let linger_active = !self.partial_batch.is_empty() && self.linger.is_armed();

            tokio::select! {
                biased;

                // Deliver completed batch outcomes strictly in submission order (A6, A7).
                batch_ack = async {
                    (&mut self
                        .pending_batch_acks
                        .front_mut()
                        .expect("guarded by !is_empty()")
                        .ticket)
                        .await
                }, if !self.pending_batch_acks.is_empty() => {
                    self.handle_batch_ack(batch_ack, closing)?;
                }

                _ = abort_fut.as_mut() => {
                    return Err(RunExit::Aborted(self.shared.frontend.abort_handle().reason()));
                }

                // A8b / A9: if the owned append session fails while no batch is in flight (for
                // example, a record is lingering in `partial_batch`), wake and settle immediately
                // rather than waiting out `linger`.
                _ = session_closing_fut.as_mut(), if !closing => {
                    return Err(RunExit::Terminate(None));
                }

                // Drain already-accepted commands BEFORE firing `linger.wait()` so records
                // accepted within the same positive linger window reach `linger.elapsed_at(...)`
                // and coalesce even if the producer task woke late (`A5`, `A5a`).
                Some(cmd) = self.cmd_rx.recv() => {
                    self.handle_command(cmd, &mut closing)?;
                }

                _ = self.linger.wait(), if linger_active => {
                    self.try_cut_and_submit()?;
                }

                // When `linger == 0`, coalesce any immediately-queued commands above, then submit
                // as soon as the command channel is drained without touching the timer wheel.
                _ = std::future::ready(()), if self.linger.is_zero() && !self.partial_batch.is_empty() => {
                    self.try_cut_and_submit()?;
                }

                // Wake when the FIFO head capacity waiter changes (`A5`).
                _ = head_notified.as_mut() => {
                    head_notified.set(head_waiter_notify.notified());
                    self.cut_if_full()?;
                }
            }
        }
    }

    /// Unified producer settlement for clean close, session failure, and abort (`A6`, `A6a`,
    /// `A7`, `A8`, `A9`).
    async fn finish(mut self, exit: RunExit) {
        // Close the acceptance gate immediately before awaiting the owned session so no new
        // `submit()` can sneak in during teardown (`A3b`, `A4c`, `A8b`).
        self.shared.frontend.close_gate();

        let (first_outcome, abort_reason) = match exit {
            RunExit::Clean(first) => (first, None),
            RunExit::Terminate(first) => {
                let abort = self.shared.frontend.abort_handle();
                (first, abort.is_cancelled().then(|| abort.reason()))
            }
            RunExit::Aborted(reason) => (None, Some(reason)),
        };

        // Wait for the owned session to settle first; its abort token is a child of ours, and
        // `close().await` guarantees every submitted batch ticket is already ready (`A8a`).
        let session_close_res = self.session.close().await;

        let mut settled_batches = Vec::with_capacity(
            self.pending_batch_acks.len() + usize::from(first_outcome.is_some()),
        );
        let mut record_one = |batch_ack: Result<AppendAck, AppendSessionError>,
                              ack_txs: Vec<RecordAckTx>,
                              permit: AppendPermit| {
            let count = ack_txs.len();
            if let Ok(ref ack) = batch_ack {
                self.shared
                    .frontend
                    .commit_ack(count, ack.clone(), Some(permit));
            } else {
                drop(permit);
            }
            settled_batches.push((batch_ack, ack_txs));
        };
        if let Some(first) = first_outcome {
            let (batch_ack, pending) = *first;
            record_one(batch_ack, pending.ack_txs, pending.permit);
        }
        while let Some(PendingBatchAck {
            ticket,
            ack_txs,
            permit,
        }) = self.pending_batch_acks.pop_front()
        {
            record_one(ticket.await, ack_txs, permit);
        }

        let (queued_cmds, session_failure, ()) =
            self.shared.frontend.seal(&mut self.cmd_rx, |queued| {
                let has_unsubmitted = !self.orphaned_acks.is_empty()
                    || !self.partial_batch.is_empty()
                    || queued.iter().any(|cmd| matches!(cmd, Command::Submit(_)));
                let failure = match session_close_res {
                    Err(err) => Some(err),
                    Ok(()) if has_unsubmitted => {
                        debug_assert!(
                            abort_reason.is_some(),
                            "owned session closed cleanly without abort while producer had unsubmitted work"
                        );
                        abort_reason.map(|reason| {
                            AppendSessionError::Aborted(AbortedError::new_with_context(
                                reason,
                                self.shared.frontend.context().clone(),
                            ))
                        })
                    }
                    Ok(()) => None,
                };
                (failure, ())
            });

        debug!(
            failed = session_failure.is_some(),
            settled_batches = settled_batches.len(),
            partial_records = self.partial_batch.len(),
            "closing producer"
        );

        let unsent_err = self
            .shared
            .frontend
            .session_closed_err(session_failure.clone());
        let orphaned_acks = std::mem::take(&mut self.orphaned_acks);
        let partial_acks = self.partial_batch.drain_acks();
        let settled = self.shared.frontend.settled_tickets_through();

        let mut queued_submit_acks = Vec::new();
        for cmd in queued_cmds {
            match cmd {
                Command::Submit(sub) => {
                    drop(sub.permit);
                    queued_submit_acks.push(sub.ack_tx);
                }
                Command::Flush(flush) => self.pending_flushes.push(flush, settled),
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

        self.shared
            .frontend
            .finish(&mut self.pending_flushes, session_failure);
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
