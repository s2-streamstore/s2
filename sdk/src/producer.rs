//! High-level producer for appending individual records to streams.
//!
//! See [`Producer`].

use std::{fmt, sync::Arc, time::Duration};

pub use crate::session::AppendSessionStatus;
use crate::{
    api::BasinClient,
    batching::BatchingConfig,
    error::{AppendError, ValidationError},
    limits::{ONE_MIB, validate_max_unacked_bytes, validate_record_size, validate_reserve_bytes},
    session::{AppendPermit, SessionKind, SessionShared, StreamHeaders, SubmitTicket},
    types::{AppendAck, AppendRecord, FencingToken, StreamName},
};

/// A [`Future`] that resolves to a [`RecordAck`] once the submitted record is appended.
///
/// Alias for [`SubmitTicket<RecordAck>`].
pub type RecordTicket = SubmitTicket<RecordAck>;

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
    batching: BatchingConfig,
}

impl Default for ProducerConfig {
    fn default() -> Self {
        Self {
            max_unacked_bytes: 5 * ONE_MIB,
            batching: BatchingConfig::default(),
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
        self.batching.linger()
    }

    /// Return the configured maximum records per batch.
    #[must_use]
    pub fn max_batch_records(&self) -> usize {
        self.batching.max_batch_records()
    }

    /// Return the configured maximum metered bytes per batch.
    #[must_use]
    pub fn max_batch_bytes(&self) -> usize {
        self.batching.max_batch_bytes()
    }

    /// Return the configured fencing token, if any.
    #[must_use]
    pub fn fencing_token(&self) -> Option<&FencingToken> {
        self.batching.fencing_token()
    }

    /// Return the configured starting `match_seq_num`, if any.
    #[must_use]
    pub fn match_seq_num(&self) -> Option<u64> {
        self.batching.match_seq_num()
    }

    /// Set the limit on total metered bytes of unacknowledged [`AppendRecord`]s held in memory.
    ///
    /// Must be at least `max(1 MiB, 2 × max_batch_bytes)`; smaller values fail with
    /// [`ValidationError`] in [`S2Stream::producer`](crate::S2Stream::producer).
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
        Self {
            batching: self.batching.with_linger(linger),
            ..self
        }
    }

    /// Set the maximum number of records per batch.
    ///
    /// Must be within `1..=1000`; out-of-range values fail with [`ValidationError`] in
    /// [`S2Stream::producer`](crate::S2Stream::producer).
    ///
    /// Defaults to `1000`.
    pub fn with_max_batch_records(self, max_batch_records: usize) -> Self {
        Self {
            batching: self.batching.with_max_batch_records(max_batch_records),
            ..self
        }
    }

    /// Set the maximum metered bytes per batch.
    ///
    /// Must be within `8..=1 MiB`; out-of-range values fail with [`ValidationError`] in
    /// [`S2Stream::producer`](crate::S2Stream::producer).
    ///
    /// Defaults to `1 MiB`.
    pub fn with_max_batch_bytes(self, max_batch_bytes: usize) -> Self {
        Self {
            batching: self.batching.with_max_batch_bytes(max_batch_bytes),
            ..self
        }
    }

    /// Set the fencing token for all [`AppendInput`](crate::types::AppendInput)s.
    ///
    /// Defaults to `None`.
    pub fn with_fencing_token(self, fencing_token: FencingToken) -> Self {
        Self {
            batching: self.batching.with_fencing_token(fencing_token),
            ..self
        }
    }

    /// Set the match sequence number for the initial [`AppendInput`](crate::types::AppendInput).
    /// It will be auto-incremented for subsequent ones.
    ///
    /// Defaults to `None`.
    pub fn with_match_seq_num(self, match_seq_num: u64) -> Self {
        Self {
            batching: self.batching.with_match_seq_num(match_seq_num),
            ..self
        }
    }

    /// Validate this producer configuration.
    ///
    /// [`S2Stream::producer`](crate::S2Stream::producer) calls this automatically. Calling
    /// `validate()` directly lets callers storing a [`ProducerConfig`] for lazy per-stream opening
    /// fail fast at startup without duplicating SDK bounds.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `max_unacked_bytes` is below `1 MiB` or below
    /// `2 × max_batch_bytes`, or if `max_batch_records`, `max_batch_bytes`, or `fencing_token` is
    /// invalid.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_max_unacked_bytes(self.max_unacked_bytes)?;
        self.batching.validate()?;
        let min_bytes = self.batching.max_batch_bytes().saturating_mul(2);
        if self.max_unacked_bytes < min_bytes {
            return Err(format!(
                "max_unacked_bytes ({}) must be at least 2 * max_batch_bytes ({min_bytes})",
                self.max_unacked_bytes
            )
            .into());
        }
        Ok(())
    }
}

/// Atomic state snapshot of a [`Producer`], returned by [`Producer::state`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ProducerState {
    /// Lifecycle status of the producer (carrying the terminal failure when
    /// [`AppendSessionStatus::Failed`]).
    pub status: AppendSessionStatus,
    /// Metered bytes currently reserved by outstanding [`RecordPermit`]s, buffered in a partial
    /// batch, or awaiting acknowledgement (`0` once [`Closed`](AppendSessionStatus::Closed) or
    /// [`Failed`](AppendSessionStatus::Failed)).
    pub unacked_bytes: usize,
    /// Accepted records currently awaiting an outcome (`0` once
    /// [`Closed`](AppendSessionStatus::Closed) or [`Failed`](AppendSessionStatus::Failed)).
    pub unacked_records: usize,
    /// Cumulative number of records durably acknowledged by this producer (retained after close).
    pub acked_records: u64,
    /// Most recent durably acknowledged [`AppendAck`], if any (retained after close).
    pub last_ack: Option<AppendAck>,
}

impl ProducerState {
    /// Return whether the producer was [`AppendSessionStatus::Open`] when snapshotted.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.status.is_open()
    }

    /// Return the producer's terminal failure if [`status`](Self::status) is
    /// [`AppendSessionStatus::Failed`].
    #[must_use]
    pub fn failure(&self) -> Option<&AppendError> {
        self.status.failure()
    }

    /// Consume this snapshot and return the producer's terminal failure if
    /// [`status`](Self::status) is [`AppendSessionStatus::Failed`].
    #[must_use]
    pub fn into_failure(self) -> Option<AppendError> {
        self.status.into_failure()
    }
}

/// High-level interface for submitting individual [`AppendRecord`]s.
///
/// Handles batching of records into [`AppendInput`](crate::types::AppendInput)s automatically
/// based on [`ProducerConfig`], and owns an internal append session. Opening a producer sends no
/// request until the first batch is ready.
///
/// `Producer` is `Send + Sync` and every method takes `&self`. It is intentionally `!Clone` so
/// dropping the owning handle aborts the producer; wrap it in [`std::sync::Arc`] when sharing
/// across tasks or storing producers in a multi-stream map (taking care not to hold an external
/// lock across `.await`, and calling [`close`](Self::close) before dropping the last `Arc`).
#[must_use = "producers do nothing unless records are submitted"]
pub struct Producer {
    shared: Arc<SessionShared>,
    max_batch_bytes: usize,
}

impl fmt::Debug for Producer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state();
        f.debug_struct("Producer")
            .field("basin", self.shared.basin())
            .field("stream", self.shared.stream())
            .field("max_batch_bytes", &self.max_batch_bytes)
            .field("status", &state.status)
            .field("unacked_bytes", &state.unacked_bytes)
            .field("unacked_records", &state.unacked_records)
            .field("acked_records", &state.acked_records)
            .field("last_ack", &state.last_ack)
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
        let max_batch_bytes = config.max_batch_bytes();
        let shared = SessionShared::new(client, stream, headers, SessionKind::Producer(config));
        Self {
            shared,
            max_batch_bytes,
        }
    }

    /// Submit a record for appending.
    ///
    /// Accepts an [`AppendRecord`] or [`CommandRecord`](crate::types::CommandRecord).
    ///
    /// Validates the record and its size against `max_batch_bytes` before waiting for capacity;
    /// `match_seq_num` bounds are checked at acceptance after verifying the producer is still open.
    /// Waits when the unacknowledged bytes limit is reached, providing backpressure. For explicit
    /// control, use [`reserve`](Self::reserve) followed by [`RecordPermit::submit`].
    ///
    /// Use [`flush`](Self::flush) to establish a non-terminal durability boundary, and call
    /// [`close`](Self::close) when finished to flush remaining records and release resources.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe while waiting for capacity. Dropping the future before it
    /// resolves accepts nothing and releases any partially acquired reservation.
    ///
    /// # Panics
    ///
    /// Panics if the producer was neither constructed nor first used within a Tokio runtime.
    pub async fn submit(
        &self,
        record: impl Into<AppendRecord>,
    ) -> Result<RecordTicket, AppendError> {
        let submitted_at = self.shared.capture_submit_instant();
        let record = record.into();
        let bytes = record
            .validate_for_write()
            .map_err(|e| self.shared.context().format_validation(e))?;
        validate_record_size(bytes, self.max_batch_bytes)
            .map_err(|e| self.shared.context().format_validation(e))?;
        self.shared.submit_record(record, bytes, submitted_at).await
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
    /// is ordered when [`RecordPermit::submit`] is called.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe. Dropping the future before completion accepts nothing.
    ///
    /// # Panics
    ///
    /// Panics if the producer was neither constructed nor first used within a Tokio runtime.
    pub async fn reserve(&self, bytes: usize) -> Result<RecordPermit, AppendError> {
        validate_reserve_bytes(bytes, self.max_batch_bytes, self.shared.context())?;
        let append_permit = self.shared.reserve(bytes).await?;
        Ok(RecordPermit { append_permit })
    }

    /// Return an atomic snapshot of this producer's lifecycle status, queue depth, cumulative
    /// acks, and most recent acknowledgement.
    ///
    /// Every field in the returned [`ProducerState`] reflects the same consistent point in the
    /// producer's lifecycle (including any parent [`S2::close`](crate::S2::close)), avoiding torn
    /// reads between lifecycle status, failure, and `unacked_*` counters. When
    /// [`status`](ProducerState::status) is [`AppendSessionStatus::Failed`], the carried error
    /// matches what [`close`](Self::close) returns and what
    /// [`SessionClosedError::failure`](crate::error::SessionClosedError::failure) exposes;
    /// `acked_records`, `last_ack`, and terminal `status` are retained after close.
    #[must_use]
    pub fn state(&self) -> ProducerState {
        let snap = self.shared.snapshot();
        ProducerState {
            status: snap.status,
            unacked_bytes: snap.unacked_bytes,
            unacked_records: snap.unacked_count,
            acked_records: snap.acked_count,
            last_ack: snap.last_ack,
        }
    }

    /// Flush all records accepted before this call and wait for them to become durable.
    ///
    /// Immediately submits any partial batch without waiting for `linger`. Returns `Ok(())` once
    /// every record accepted before `flush()` began has been acknowledged, or fails with the
    /// session's failure if any covered record fails. A failure affecting only later records, or
    /// closing the producer, does not fail `flush()` once covered records succeed.
    ///
    /// When no accepted records are pending, `flush()` short-circuits in O(1) under a single lock
    /// check without allocating or subscribing to a channel.
    ///
    /// Calling `flush()` after the producer has closed succeeds if all accepted records were
    /// acknowledged, and otherwise fails with the session's failure (never
    /// [`SessionClosedError`](crate::error::SessionClosedError)). Inspect
    /// [`state`](Self::state) or call [`close`](Self::close) to observe a failure that occurred
    /// after all accepted records were already acknowledged.
    ///
    /// # Cancel safety
    ///
    /// Dropping a `flush()` future cancels only the wait; the flush request remains submitted and
    /// accepted records continue draining in the background.
    pub async fn flush(&self) -> Result<(), AppendError> {
        self.shared.flush().await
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
    pub async fn close(&self) -> Result<(), AppendError> {
        self.shared.close().await
    }

    /// Immediately abort the producer and its owned append session without waiting for buffered
    /// or in-flight records.
    ///
    /// Equivalent to dropping the producer early while keeping the handle alive (for example, when
    /// the handle is shared behind an `Arc`). Calling `abort()` after the producer has already
    /// closed is a no-op.
    pub fn abort(&self) {
        self.shared.abort("aborted");
    }
}

impl Drop for Producer {
    fn drop(&mut self) {
        self.shared.abort("dropped without calling close");
    }
}

/// A permit to submit a record after reserving capacity.
#[must_use = "a permit reserves producer capacity; call `.submit(...)` to enqueue the record"]
pub struct RecordPermit {
    append_permit: AppendPermit,
}

impl fmt::Debug for RecordPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordPermit")
            .field("reserved_bytes", &self.reserved_bytes())
            .finish_non_exhaustive()
    }
}

impl RecordPermit {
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
    /// the record violates protocol limits (such as exceeding `1 MiB` metered bytes or a `36`-byte
    /// fence command body), if its metered size exceeds the reserved bytes, or if advancing
    /// `match_seq_num` would overflow `u64`. Fails with
    /// [`SessionClosedError`](crate::error::SessionClosedError) if the producer closed or began
    /// closing after the permit was reserved.
    pub fn submit(self, record: impl Into<AppendRecord>) -> Result<RecordTicket, AppendError> {
        let submitted_at = self.append_permit.shared().capture_submit_instant();
        let record = record.into();
        let metered = record
            .validate_for_write()
            .map_err(|e| self.append_permit.shared().context().format_validation(e))?;
        self.append_permit
            .accept_record(record, metered, submitted_at)
    }
}
