//! Utilities for batching [`AppendRecord`]s into [`AppendInput`]s.
//!
//! - [`BatchAccumulator`] — imperative, push-based accumulation of suitably-sized batches (single
//!   batch or reusable across [`take`](BatchAccumulator::take) calls).
//! - [`BatchIter`] / [`TryBatchIter`] — lazy [`Iterator`] adapters over sync record iterators (with
//!   eager [`batch_iter`] / [`try_batch_iter`] conveniences).
//! - [`Batcher`] / [`TryBatcher`] — async [`Stream`] adapters with `linger` support.

use std::{
    convert::Infallible,
    fmt,
    future::Future,
    iter::FusedIterator,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use futures_core::{FusedStream, Stream};
use pin_project_lite::pin_project;
use tokio::time::{Instant, Sleep};

use crate::{
    error::ValidationError,
    types::{AppendInput, AppendRecord, BatchLimits, FencingToken, RECORD_BATCH_MAX},
};

pub(crate) const RECORD_BATCH_MIN: BatchLimits = BatchLimits { count: 1, bytes: 8 };

pub(crate) fn validate_max_batch_bytes(max_batch_bytes: usize) -> Result<(), ValidationError> {
    if max_batch_bytes < RECORD_BATCH_MIN.bytes {
        return Err(ValidationError::new(format!(
            "max_batch_bytes ({max_batch_bytes}) must be at least {}",
            RECORD_BATCH_MIN.bytes
        )));
    }
    if max_batch_bytes > RECORD_BATCH_MAX.bytes {
        return Err(ValidationError::new(format!(
            "max_batch_bytes ({max_batch_bytes}) must not exceed {}",
            RECORD_BATCH_MAX.bytes
        )));
    }
    Ok(())
}

pub(crate) fn validate_max_batch_records(max_batch_records: usize) -> Result<(), ValidationError> {
    if max_batch_records < RECORD_BATCH_MIN.count {
        return Err(ValidationError::new(format!(
            "max_batch_records ({max_batch_records}) must be at least {}",
            RECORD_BATCH_MIN.count
        )));
    }
    if max_batch_records > RECORD_BATCH_MAX.count {
        return Err(ValidationError::new(format!(
            "max_batch_records ({max_batch_records}) must not exceed {}",
            RECORD_BATCH_MAX.count
        )));
    }
    Ok(())
}

pub(crate) fn validate_record_size(
    metered_bytes: usize,
    max_batch_bytes: usize,
) -> Result<(), ValidationError> {
    if metered_bytes > max_batch_bytes {
        return Err(ValidationError::new(format!(
            "record size in metered bytes ({metered_bytes}) exceeds max_batch_bytes ({max_batch_bytes})",
        )));
    }
    Ok(())
}

fn match_seq_overflow_error() -> ValidationError {
    ValidationError::new("match_seq_num overflow: batch end sequence number exceeds u64::MAX")
}

/// Tracks automatic `match_seq_num` advancement across records and batches (`A5`).
///
/// Accepting a record at `seq_num = n` produces a batch whose `end` sequence number is at least
/// `n + 1`, so `n` must be strictly less than `u64::MAX` (`A5`, `D5`). `None` disables chaining
/// and `Some(u64::MAX)` represents exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MatchSeqState(pub(crate) Option<u64>);

impl MatchSeqState {
    /// Claim the sequence number for the next record and advance state (`A5`).
    pub(crate) fn claim_next(&mut self) -> Result<Option<u64>, ValidationError> {
        let Some(n) = self.0 else {
            return Ok(None);
        };
        let Some(next) = n.checked_add(1) else {
            return Err(match_seq_overflow_error());
        };
        self.0 = Some(next);
        Ok(Some(n))
    }
}

/// Configuration for [`Batcher`], [`TryBatcher`], [`BatchIter`], [`TryBatchIter`],
/// [`batch_iter`], [`try_batch_iter`], and [`BatchAccumulator::from_config`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub struct BatcherConfig {
    linger: Duration,
    max_batch_records: usize,
    max_batch_bytes: usize,
    fencing_token: Option<FencingToken>,
    match_seq_num: Option<u64>,
}

impl Default for BatcherConfig {
    fn default() -> Self {
        Self {
            linger: Duration::from_millis(5),
            max_batch_records: RECORD_BATCH_MAX.count,
            max_batch_bytes: RECORD_BATCH_MAX.bytes,
            fencing_token: None,
            match_seq_num: None,
        }
    }
}

impl BatcherConfig {
    /// Create a new [`BatcherConfig`] with default settings.
    pub fn new() -> Self {
        Self::default()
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

    /// Set how long to wait after the first record in a batch arrives before flushing it.
    ///
    /// Defaults to `5ms`. Ignored by [`BatchAccumulator::from_config`], [`BatchIter`],
    /// [`TryBatchIter`], [`batch_iter`], and [`try_batch_iter`].
    pub fn with_linger(self, linger: Duration) -> Self {
        Self { linger, ..self }
    }

    /// Set the maximum number of records per batch.
    ///
    /// Must be within `1..=1000`; out-of-range values fail with [`ValidationError`] in
    /// [`Batcher::new`], [`TryBatcher::new`], [`BatchIter::new`], [`TryBatchIter::new`],
    /// [`batch_iter`], [`try_batch_iter`], or [`BatchAccumulator::from_config`].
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
    /// [`Batcher::new`], [`TryBatcher::new`], [`BatchIter::new`], [`TryBatchIter::new`],
    /// [`batch_iter`], [`try_batch_iter`], or [`BatchAccumulator::from_config`].
    ///
    /// Defaults to `1 MiB`.
    pub fn with_max_batch_bytes(self, max_batch_bytes: usize) -> Self {
        Self {
            max_batch_bytes,
            ..self
        }
    }

    /// Set the fencing token attached to every emitted [`AppendInput`].
    pub fn with_fencing_token(self, fencing_token: FencingToken) -> Self {
        Self {
            fencing_token: Some(fencing_token),
            ..self
        }
    }

    /// Set the starting `match_seq_num` for the first emitted [`AppendInput`].
    ///
    /// Subsequent batches advance by the previous batch's record count.
    pub fn with_match_seq_num(self, match_seq_num: u64) -> Self {
        Self {
            match_seq_num: Some(match_seq_num),
            ..self
        }
    }

    /// Validate this batcher configuration.
    ///
    /// [`Batcher::new`], [`TryBatcher::new`], [`BatchIter::new`], [`TryBatchIter::new`],
    /// [`batch_iter`], [`try_batch_iter`], and [`BatchAccumulator::from_config`] call this
    /// automatically. Calling `validate()` directly lets callers check parsed configuration
    /// eagerly at startup.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `max_batch_records` is outside `1..=1000`,
    /// `max_batch_bytes` is outside `8..=1 MiB`, or `fencing_token` exceeds 36 bytes.
    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_max_batch_records(self.max_batch_records)?;
        validate_max_batch_bytes(self.max_batch_bytes)?;
        if let Some(ref token) = self.fencing_token {
            token.validate()?;
        }
        Ok(())
    }
}

/// Outcome of attempting to add a record to a [`BatchAccumulator`].
#[derive(Clone, PartialEq, Eq, Hash)]
#[must_use = "handle `BatchPush::Full(record)` so the overflowed record is not dropped"]
pub enum BatchPush {
    /// The record was added to the current batch.
    Added,
    /// The record is valid on its own, but adding it would exceed the accumulator's record count
    /// or metered byte limit.
    ///
    /// The original record is returned untouched so the caller can [`take`](BatchAccumulator::take)
    /// the current batch and push this record into the next one.
    Full(AppendRecord),
}

impl fmt::Debug for BatchPush {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Added => f.write_str("Added"),
            Self::Full(record) => f
                .debug_struct("Full")
                .field("metered_bytes", &record.metered_bytes())
                .finish_non_exhaustive(),
        }
    }
}

/// Imperative accumulator for building suitably-sized [`AppendInput`] batches.
///
/// Enforces record count (`1..=1000`) and metered byte (`8..=1 MiB`) limits, validates each
/// pushed record up front, and optionally stamps a [`FencingToken`] and auto-incrementing
/// `match_seq_num` across [`take`](Self::take) calls.
///
/// Batches produced by [`take`](Self::take) or [`finish`](Self::finish) have already validated
/// their records and cached `metered_bytes`, so passing them to
/// [`S2Stream::append`](crate::S2Stream::append) or
/// [`AppendSession::submit`](crate::append_session::AppendSession::submit) skips re-scanning the
/// records.
///
/// # Examples
///
/// ```rust
/// # use s2_sdk::batching::{BatchAccumulator, BatchPush};
/// # use s2_sdk::types::{AppendRecord, BatchLimits, RECORD_BATCH_MAX};
/// let mut acc = BatchAccumulator::with_limits(BatchLimits {
///     count: 2,
///     ..RECORD_BATCH_MAX
/// })?;
/// let mut ready = Vec::new();
/// for payload in ["one", "two", "three"] {
///     if let BatchPush::Full(overflow) = acc.try_push(AppendRecord::new(payload))? {
///         ready.push(acc.take().unwrap());
///         let _ = acc.try_push(overflow)?;
///     }
/// }
/// if let Some(last) = acc.finish() {
///     ready.push(last);
/// }
/// assert_eq!(ready.len(), 2);
/// assert_eq!(ready[0].records().len(), 2);
/// assert_eq!(ready[1].records().len(), 1);
/// # Ok::<(), s2_sdk::error::ValidationError>(())
/// ```
#[derive(Clone)]
#[must_use = "accumulated batches do nothing until taken or finished"]
pub struct BatchAccumulator {
    limits: BatchLimits,
    fencing_token: Option<FencingToken>,
    next_match_seq: Option<u64>,
    records: Vec<AppendRecord>,
    next_cap: usize,
    metered_bytes: usize,
}

impl Default for BatchAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for BatchAccumulator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchAccumulator")
            .field("limits", &self.limits)
            .field("fencing_token", &self.fencing_token)
            .field("match_seq_num", &self.next_match_seq)
            .field("len", &self.records.len())
            .field("metered_bytes", &self.metered_bytes)
            .finish_non_exhaustive()
    }
}

impl BatchAccumulator {
    /// Create a new [`BatchAccumulator`] using [`RECORD_BATCH_MAX`] (`1000` records, `1 MiB`
    /// metered bytes).
    pub fn new() -> Self {
        Self {
            limits: RECORD_BATCH_MAX,
            fencing_token: None,
            next_match_seq: None,
            records: Vec::new(),
            next_cap: 0,
            metered_bytes: 0,
        }
    }

    /// Create a new [`BatchAccumulator`] with custom record count and metered byte limits.
    ///
    /// Use struct update syntax with [`RECORD_BATCH_MAX`] to tighten just one limit, e.g.
    /// `BatchLimits { bytes: 256 * 1024, ..RECORD_BATCH_MAX }`.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `limits.count` is outside `1..=1000` or `limits.bytes` is
    /// outside `8..=1 MiB`.
    pub fn with_limits(limits: BatchLimits) -> Result<Self, ValidationError> {
        validate_max_batch_records(limits.count)?;
        validate_max_batch_bytes(limits.bytes)?;
        Ok(Self {
            limits,
            fencing_token: None,
            next_match_seq: None,
            records: Vec::new(),
            next_cap: 0,
            metered_bytes: 0,
        })
    }

    pub(crate) fn from_validated_config(config: BatcherConfig, cap: usize) -> Self {
        debug_assert!(config.validate().is_ok());
        Self {
            limits: BatchLimits {
                count: config.max_batch_records,
                bytes: config.max_batch_bytes,
            },
            fencing_token: config.fencing_token,
            next_match_seq: config.match_seq_num,
            records: Vec::with_capacity(cap),
            next_cap: 0,
            metered_bytes: 0,
        }
    }

    pub(crate) fn new_validated_limits(
        limits: BatchLimits,
        fencing_token: Option<FencingToken>,
    ) -> Self {
        debug_assert!(validate_max_batch_records(limits.count).is_ok());
        debug_assert!(validate_max_batch_bytes(limits.bytes).is_ok());
        debug_assert!(fencing_token.as_ref().is_none_or(|t| t.validate().is_ok()));
        Self {
            limits,
            fencing_token,
            next_match_seq: None,
            records: Vec::new(),
            next_cap: 0,
            metered_bytes: 0,
        }
    }

    /// Create a new [`BatchAccumulator`] from a [`BatcherConfig`].
    ///
    /// Respects `max_batch_records`, `max_batch_bytes`, `fencing_token`, and auto-incrementing
    /// `match_seq_num`. `linger` is ignored.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `config` is invalid.
    pub fn from_config(config: BatcherConfig) -> Result<Self, ValidationError> {
        config.validate()?;
        Ok(Self::from_validated_config(config, 0))
    }

    /// Attach a [`FencingToken`] to every [`AppendInput`] produced by this accumulator.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `fencing_token` exceeds `36` bytes (for example, an
    /// oversized token returned by the service).
    pub fn with_fencing_token(self, fencing_token: FencingToken) -> Result<Self, ValidationError> {
        fencing_token.validate()?;
        Ok(Self {
            fencing_token: Some(fencing_token),
            ..self
        })
    }

    /// Set the starting `match_seq_num` for the current (or next) [`AppendInput`] produced by
    /// this accumulator.
    ///
    /// Each [`take`](Self::take) advances `match_seq_num` by the taken batch's record count;
    /// [`clear`](Self::clear) leaves it unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if records are already buffered and
    /// `match_seq_num + len()` would overflow `u64::MAX`.
    pub fn with_match_seq_num(self, match_seq_num: u64) -> Result<Self, ValidationError> {
        if !self.records.is_empty()
            && match_seq_num
                .checked_add(self.records.len() as u64)
                .is_none()
        {
            return Err(match_seq_overflow_error());
        }
        Ok(Self {
            next_match_seq: Some(match_seq_num),
            ..self
        })
    }

    /// Return the configured batch limits.
    #[must_use]
    pub fn limits(&self) -> BatchLimits {
        self.limits
    }

    /// Return the configured fencing token, if any.
    #[must_use]
    pub fn fencing_token(&self) -> Option<&FencingToken> {
        self.fencing_token.as_ref()
    }

    /// Return the `match_seq_num` that will be stamped on the current (or next) batch returned by
    /// [`take`](Self::take), if sequence-number chaining is enabled.
    ///
    /// Advances by each taken batch's record count; [`clear`](Self::clear) leaves it unchanged.
    #[must_use]
    pub fn match_seq_num(&self) -> Option<u64> {
        self.next_match_seq
    }

    /// Return the records currently buffered in this accumulator.
    #[must_use]
    pub fn records(&self) -> &[AppendRecord] {
        &self.records
    }

    /// Return the number of records currently buffered.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Return whether no records are currently buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Return the total metered bytes of the currently buffered records.
    #[must_use]
    pub fn metered_bytes(&self) -> usize {
        self.metered_bytes
    }

    /// Return how many more records can fit before reaching `limits().count`.
    #[must_use]
    pub fn remaining_records(&self) -> usize {
        self.limits.count.saturating_sub(self.records.len())
    }

    /// Return how many more metered bytes can fit before reaching `limits().bytes`.
    #[must_use]
    pub fn remaining_bytes(&self) -> usize {
        self.limits.bytes.saturating_sub(self.metered_bytes)
    }

    /// Return whether no further record can fit in the current batch.
    ///
    /// True once `records().len() == limits().count` or fewer than `8` metered bytes remain
    /// (since every record is at least `8` metered bytes, `D3`/`A5`).
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.records.len() >= self.limits.count || self.remaining_bytes() < RECORD_BATCH_MIN.bytes
    }

    /// Return whether a record of `metered_bytes` fits in the remaining count and byte budget.
    ///
    /// Pure capacity check; does not validate fence command bodies or `match_seq_num` overflow.
    #[must_use]
    pub fn can_fit_bytes(&self, metered_bytes: usize) -> bool {
        self.records.len() < self.limits.count && metered_bytes <= self.remaining_bytes()
    }

    /// Return whether `record` fits in the remaining count and byte budget.
    ///
    /// Pure capacity check; does not validate fence command bodies or `match_seq_num` overflow.
    #[must_use]
    pub fn can_fit(&self, record: &AppendRecord) -> bool {
        self.can_fit_bytes(record.metered_bytes())
    }

    /// Validate `record` and add it to the current batch if it fits.
    ///
    /// Record validity (`metered_bytes <= limits().bytes`, `<= 36`-byte fence command body) is
    /// checked *before* checking remaining batch capacity:
    ///
    /// - Returns `Err(ValidationError)` if `record` is invalid on its own or if adding it to the
    ///   current batch would overflow `match_seq_num` past `u64::MAX`, leaving the buffered batch
    ///   untouched.
    /// - Returns `Ok(BatchPush::Full(record))` if `record` is valid but does not fit in the current
    ///   non-empty batch; `record` is returned untouched and is guaranteed to fit after
    ///   [`take`](Self::take) (barring `match_seq_num` exhaustion).
    /// - Returns `Ok(BatchPush::Added)` once the record has been appended to the current batch.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `record` exceeds `limits().bytes`, is a fence command with
    /// a body exceeding `36` bytes, or would overflow `match_seq_num` past `u64::MAX`.
    pub fn try_push(
        &mut self,
        record: impl Into<AppendRecord>,
    ) -> Result<BatchPush, ValidationError> {
        match self.try_push_metered(record.into())? {
            InternalPush::Added => Ok(BatchPush::Added),
            InternalPush::Full(record, _) => Ok(BatchPush::Full(record)),
        }
    }

    fn try_push_metered(&mut self, record: AppendRecord) -> Result<InternalPush, ValidationError> {
        let record_bytes = record.validate_for_write()?;
        validate_record_size(record_bytes, self.limits.bytes)?;
        self.try_push_validated_bytes(record, record_bytes)
    }

    fn try_push_validated_bytes(
        &mut self,
        record: AppendRecord,
        record_bytes: usize,
    ) -> Result<InternalPush, ValidationError> {
        if !self.records.is_empty() && !self.can_fit_bytes(record_bytes) {
            return Ok(InternalPush::Full(record, record_bytes));
        }

        if let Some(start) = self.next_match_seq
            && start.checked_add(self.records.len() as u64 + 1).is_none()
        {
            return Err(match_seq_overflow_error());
        }

        self.push_inner(record, record_bytes);
        Ok(InternalPush::Added)
    }

    fn push_inner(&mut self, record: AppendRecord, record_bytes: usize) {
        if self.records.is_empty() && self.next_cap > 0 {
            self.records.reserve_exact(self.next_cap);
        }
        self.metered_bytes += record_bytes;
        self.records.push(record);
    }

    /// Push a record whose size, fence command, and `match_seq_num` were already validated
    /// (used by `ProducerBatcher` after `Producer::submit` acceptance).
    pub(crate) fn push_validated(
        &mut self,
        record: AppendRecord,
        record_bytes: usize,
        match_seq_num: Option<u64>,
    ) {
        debug_assert!(self.can_fit_bytes(record_bytes));
        if self.records.is_empty() {
            self.next_match_seq = match_seq_num;
        } else {
            debug_assert_eq!(
                self.next_match_seq.map(|s| s + self.records.len() as u64),
                match_seq_num
            );
        }
        self.push_inner(record, record_bytes);
    }

    /// Take the buffered records as an [`AppendInput`] and reset the accumulator for reuse.
    ///
    /// Returns `None` if no records are buffered. When `match_seq_num` chaining is enabled,
    /// advances [`match_seq_num`](Self::match_seq_num) by the taken batch's record count.
    #[must_use]
    pub fn take(&mut self) -> Option<AppendInput> {
        if self.records.is_empty() {
            return None;
        }
        let len = self.records.len();
        self.next_cap = len;
        let records = std::mem::take(&mut self.records);
        let metered_bytes = std::mem::take(&mut self.metered_bytes);
        let mut input = AppendInput::from_validated_parts(records, metered_bytes);
        if let Some(seq) = self.next_match_seq {
            debug_assert!(seq.checked_add(len as u64).is_some());
            input = input.with_match_seq_num(seq);
            self.next_match_seq = Some(seq + len as u64);
        }
        if let Some(ref token) = self.fencing_token {
            input = input.with_fencing_token(token.clone());
        }
        Some(input)
    }

    /// Take the buffered records as an [`AppendInput`] if the batch is full
    /// ([`is_full`](Self::is_full)), resetting the accumulator for reuse.
    ///
    /// Useful in eager-flushing loops after [`try_push`](Self::try_push) returns
    /// [`BatchPush::Added`].
    #[must_use]
    pub fn take_if_full(&mut self) -> Option<AppendInput> {
        if self.is_full() { self.take() } else { None }
    }

    /// Consume the accumulator and return the buffered records as an [`AppendInput`], or `None`
    /// if empty.
    #[must_use]
    pub fn finish(mut self) -> Option<AppendInput> {
        if self.records.is_empty() {
            return None;
        }
        let mut input = AppendInput::from_validated_parts(self.records, self.metered_bytes);
        if let Some(seq) = self.next_match_seq {
            input = input.with_match_seq_num(seq);
        }
        if let Some(token) = self.fencing_token.take() {
            input = input.with_fencing_token(token);
        }
        Some(input)
    }

    /// Discard all buffered records and release the backing buffer without advancing
    /// [`match_seq_num`](Self::match_seq_num).
    pub fn clear(&mut self) {
        self.records = Vec::new();
        self.next_cap = 0;
        self.metered_bytes = 0;
    }
}

enum InternalPush {
    Added,
    Full(AppendRecord, usize),
}

/// Error yielded by [`TryBatcher`], [`TryBatchIter`], or [`try_batch_iter`] when either the input
/// fails or batch validation fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TryBatchError<E> {
    /// Invalid [`BatcherConfig`], a record exceeded `max_batch_bytes`, or advancing
    /// `match_seq_num` overflowed `u64`.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// The underlying record source yielded an error.
    #[error(transparent)]
    Input(E),
}

struct BatchIterCore {
    op: &'static str,
    acc: BatchAccumulator,
    overflowed_record: Option<(AppendRecord, usize)>,
    exhausted: bool,
}

impl BatchIterCore {
    fn from_validated(op: &'static str, config: BatcherConfig, initial_cap: usize) -> Self {
        Self {
            op,
            acc: BatchAccumulator::from_validated_config(config, initial_cap),
            overflowed_record: None,
            exhausted: false,
        }
    }

    fn fail<E>(&mut self, err: TryBatchError<E>) -> Option<Result<AppendInput, TryBatchError<E>>> {
        self.acc.clear();
        self.overflowed_record = None;
        self.exhausted = true;
        Some(Err(err))
    }

    fn fail_validation<E>(
        &mut self,
        err: ValidationError,
    ) -> Option<Result<AppendInput, TryBatchError<E>>> {
        let err = batch_validation_error(self.op, err);
        self.fail(TryBatchError::Validation(err))
    }

    fn next_with<E>(
        &mut self,
        mut next_input: impl FnMut() -> Option<Result<AppendRecord, E>>,
    ) -> Option<Result<AppendInput, TryBatchError<E>>> {
        if self.exhausted {
            return None;
        }

        if self.acc.is_empty()
            && let Some((record, record_bytes)) = self.overflowed_record.take()
        {
            match self.acc.try_push_validated_bytes(record, record_bytes) {
                Ok(InternalPush::Added) => {
                    if let Some(batch) = self.acc.take_if_full() {
                        return Some(Ok(batch));
                    }
                }
                Ok(InternalPush::Full(_, _)) => {
                    unreachable!("validated overflow record must fit in empty accumulator");
                }
                Err(err) => return self.fail_validation(err),
            }
        }

        loop {
            match next_input() {
                Some(Ok(record)) => match self.acc.try_push_metered(record) {
                    Ok(InternalPush::Added) => {
                        if let Some(batch) = self.acc.take_if_full() {
                            return Some(Ok(batch));
                        }
                    }
                    Ok(InternalPush::Full(overflow, record_bytes)) => {
                        self.overflowed_record = Some((overflow, record_bytes));
                        return Some(Ok(self.acc.take().expect("non-empty batch overflowed")));
                    }
                    Err(err) => return self.fail_validation(err),
                },
                Some(Err(err)) => return self.fail(TryBatchError::Input(err)),
                None => {
                    self.exhausted = true;
                    return self.acc.take().map(Ok);
                }
            }
        }
    }
}

/// A lazy [`Iterator`] that batches [`AppendRecord`]s from an infallible iterator into
/// [`AppendInput`]s.
///
/// Respects `max_batch_records`, `max_batch_bytes`, `fencing_token`, and auto-incrementing
/// `match_seq_num` from [`BatcherConfig`] (`linger` is ignored). Pulls from the input iterator
/// only as batches are requested.
///
/// On a validation error (such as a record exceeding `max_batch_bytes` or `match_seq_num`
/// overflowing `u64`), any partial batch is dropped, the error is yielded once, and the iterator
/// terminates.
///
/// # Examples
///
/// ```rust
/// # use s2_sdk::batching::{BatchIter, BatcherConfig};
/// # use s2_sdk::types::AppendRecord;
/// let records = [AppendRecord::new("one"), AppendRecord::new("two")];
/// let batches: Vec<_> = BatchIter::new(records, BatcherConfig::new().with_max_batch_records(1))?
///     .collect::<Result<_, _>>()?;
/// assert_eq!(batches.len(), 2);
/// # Ok::<(), s2_sdk::error::ValidationError>(())
/// ```
#[must_use = "iterators are lazy and do nothing unless consumed"]
pub struct BatchIter<I> {
    records: I,
    core: BatchIterCore,
}

impl<I> BatchIter<I> {
    /// Create a new [`BatchIter`] over an infallible iterator of records.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `config` is invalid (such as `max_batch_records`,
    /// `max_batch_bytes`, or `fencing_token` out of range).
    pub fn new<R>(
        records: impl IntoIterator<IntoIter = I, Item = R>,
        config: BatcherConfig,
    ) -> Result<Self, ValidationError>
    where
        I: Iterator<Item = R>,
        R: Into<AppendRecord>,
    {
        config
            .validate()
            .map_err(|e| batch_validation_error("batch_iter", e))?;
        let iter = records.into_iter();
        let initial_cap = iter.size_hint().0.min(config.max_batch_records);
        Ok(Self {
            records: iter,
            core: BatchIterCore::from_validated("batch_iter", config, initial_cap),
        })
    }
}

impl<I, R> Iterator for BatchIter<I>
where
    I: Iterator<Item = R>,
    R: Into<AppendRecord>,
{
    type Item = Result<AppendInput, ValidationError>;

    fn next(&mut self) -> Option<Self::Item> {
        match self
            .core
            .next_with(|| self.records.next().map(|r| Ok::<_, Infallible>(r.into())))
        {
            None => None,
            Some(Ok(input)) => Some(Ok(input)),
            Some(Err(TryBatchError::Validation(err))) => Some(Err(err)),
            Some(Err(TryBatchError::Input(never))) => match never {},
        }
    }
}

impl<I, R> FusedIterator for BatchIter<I>
where
    I: Iterator<Item = R>,
    R: Into<AppendRecord>,
{
}

impl<I> fmt::Debug for BatchIter<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchIter")
            .field("accumulator", &self.core.acc)
            .field("exhausted", &self.core.exhausted)
            .finish_non_exhaustive()
    }
}

/// A lazy [`Iterator`] that batches records from a fallible iterator (`Result<R, E>`) into
/// [`AppendInput`]s.
///
/// Respects `max_batch_records`, `max_batch_bytes`, `fencing_token`, and auto-incrementing
/// `match_seq_num` from [`BatcherConfig`] (`linger` is ignored). Pulls from the input iterator
/// only as batches are requested.
///
/// If the input iterator yields an error or a record fails validation, any partial batch is
/// dropped, the error is yielded once, and the iterator terminates.
#[must_use = "iterators are lazy and do nothing unless consumed"]
pub struct TryBatchIter<I> {
    records: I,
    core: BatchIterCore,
}

impl<I> TryBatchIter<I> {
    /// Create a new [`TryBatchIter`] over a fallible iterator of records.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `config` is invalid (such as `max_batch_records`,
    /// `max_batch_bytes`, or `fencing_token` out of range).
    pub fn new<R, E>(
        records: impl IntoIterator<IntoIter = I, Item = Result<R, E>>,
        config: BatcherConfig,
    ) -> Result<Self, ValidationError>
    where
        I: Iterator<Item = Result<R, E>>,
        R: Into<AppendRecord>,
    {
        config
            .validate()
            .map_err(|e| batch_validation_error("try_batch_iter", e))?;
        let iter = records.into_iter();
        let initial_cap = iter.size_hint().0.min(config.max_batch_records);
        Ok(Self {
            records: iter,
            core: BatchIterCore::from_validated("try_batch_iter", config, initial_cap),
        })
    }
}

impl<I, R, E> Iterator for TryBatchIter<I>
where
    I: Iterator<Item = Result<R, E>>,
    R: Into<AppendRecord>,
{
    type Item = Result<AppendInput, TryBatchError<E>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.core
            .next_with(|| self.records.next().map(|res| res.map(Into::into)))
    }
}

impl<I, R, E> FusedIterator for TryBatchIter<I>
where
    I: Iterator<Item = Result<R, E>>,
    R: Into<AppendRecord>,
{
}

impl<I> fmt::Debug for TryBatchIter<I> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TryBatchIter")
            .field("accumulator", &self.core.acc)
            .field("exhausted", &self.core.exhausted)
            .finish_non_exhaustive()
    }
}

/// Eagerly batch an in-memory iterator of records into [`AppendInput`]s.
///
/// Respects `max_batch_records`, `max_batch_bytes`, `fencing_token`, and auto-incrementing
/// `match_seq_num` from `config` (`linger` does not apply to an already-materialized iterator).
/// For lazy batching without materializing all batches in memory, use [`BatchIter`].
///
/// # Errors
///
/// Returns [`ValidationError`] if `config` is invalid, if any record exceeds `max_batch_bytes`, or
/// if advancing `match_seq_num` overflows `u64`.
///
/// ```rust
/// # use s2_sdk::batching::{BatcherConfig, batch_iter};
/// # use s2_sdk::types::AppendRecord;
/// let records = [AppendRecord::new("one"), AppendRecord::new("two")];
/// let inputs = batch_iter(records, BatcherConfig::new())?;
/// assert_eq!(inputs.len(), 1);
/// # Ok::<(), s2_sdk::error::ValidationError>(())
/// ```
pub fn batch_iter(
    records: impl IntoIterator<Item = impl Into<AppendRecord>>,
    config: BatcherConfig,
) -> Result<Vec<AppendInput>, ValidationError> {
    BatchIter::new(records, config)?.collect()
}

/// Eagerly batch a fallible in-memory iterator of records into [`AppendInput`]s.
///
/// Respects `max_batch_records`, `max_batch_bytes`, `fencing_token`, and auto-incrementing
/// `match_seq_num` from `config` (`linger` does not apply to an already-materialized iterator).
/// For lazy batching without materializing all batches in memory, use [`TryBatchIter`].
///
/// # Errors
///
/// Returns [`TryBatchError::Validation`] if `config` is invalid, if any record exceeds
/// `max_batch_bytes`, or if advancing `match_seq_num` overflows `u64`; returns
/// [`TryBatchError::Input`] on the first input error.
pub fn try_batch_iter<R, E>(
    records: impl IntoIterator<Item = Result<R, E>>,
    config: BatcherConfig,
) -> Result<Vec<AppendInput>, TryBatchError<E>>
where
    R: Into<AppendRecord>,
{
    TryBatchIter::new(records, config)
        .map_err(TryBatchError::Validation)?
        .collect()
}

fn batch_validation_error(op: &'static str, err: ValidationError) -> ValidationError {
    ValidationError::new(format!("{op}: {err}"))
}

pin_project! {
    /// A [`Stream`] that batches [`AppendRecord`]s from an infallible record stream into
    /// [`AppendInput`]s.
    ///
    /// Respects `linger`, `max_batch_records`, and `max_batch_bytes`, attaches optional
    /// `fencing_token` and auto-incrementing `match_seq_num`, and applies backpressure by not
    /// polling the input stream while a completed batch awaits consumption.
    ///
    /// Provides an inherent [`next`](Self::next) method when `S: Unpin` so callers do not need to
    /// import `StreamExt`.
    #[must_use = "streams do nothing unless polled"]
    pub struct Batcher<S> {
        #[pin]
        records: S,
        core: BatcherCore,
    }
}

impl<S> Batcher<S> {
    /// Create a new [`Batcher`] over an infallible stream of records.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `config` is invalid (such as `max_batch_records`,
    /// `max_batch_bytes`, or `fencing_token` out of range).
    pub fn new<R>(records: S, config: BatcherConfig) -> Result<Self, ValidationError>
    where
        S: Stream<Item = R>,
        R: Into<AppendRecord>,
    {
        Ok(Self {
            records,
            core: BatcherCore::new("batcher", config)?,
        })
    }

    /// Return the next completed batch, or `None` when the input stream ends.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe and can be used inside [`tokio::select!`].
    ///
    /// # Panics
    ///
    /// Panics if polling needs to wait on a non-zero `linger` timer outside a Tokio runtime with
    /// time enabled.
    pub async fn next<R>(&mut self) -> Option<Result<AppendInput, ValidationError>>
    where
        S: Stream<Item = R> + Unpin,
        R: Into<AppendRecord>,
    {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }
}

/// Polling [`Stream`] directly requires an active Tokio runtime with time enabled when waiting on
/// a non-zero `linger` timer, and behaves identically to [`Batcher::next`].
impl<S, R> Stream for Batcher<S>
where
    S: Stream<Item = R>,
    R: Into<AppendRecord>,
{
    type Item = Result<AppendInput, ValidationError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        match this
            .core
            .poll_next_with(cx, |cx| match this.records.as_mut().poll_next(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Ready(Some(record)) => Poll::Ready(Some(Ok::<_, Infallible>(record.into()))),
            }) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(Ok(input))) => Poll::Ready(Some(Ok(input))),
            Poll::Ready(Some(Err(TryBatchError::Validation(err)))) => Poll::Ready(Some(Err(err))),
            Poll::Ready(Some(Err(TryBatchError::Input(never)))) => match never {},
        }
    }
}

impl<S, R> FusedStream for Batcher<S>
where
    S: Stream<Item = R>,
    R: Into<AppendRecord>,
{
    fn is_terminated(&self) -> bool {
        self.core.terminated
    }
}

pin_project! {
    /// A [`Stream`] that batches records from a fallible stream (`Result<R, E>`) into
    /// [`AppendInput`]s.
    ///
    /// If the input stream yields an error, any partial batch is dropped and the stream terminates
    /// immediately with [`TryBatchError::Input`].
    ///
    /// Provides an inherent [`next`](Self::next) method when `S: Unpin` so callers do not need to
    /// import `StreamExt`.
    #[must_use = "streams do nothing unless polled"]
    pub struct TryBatcher<S> {
        #[pin]
        records: S,
        core: BatcherCore,
    }
}

impl<S> TryBatcher<S> {
    /// Create a new [`TryBatcher`] over a fallible stream of records.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `config` is invalid (such as `max_batch_records`,
    /// `max_batch_bytes`, or `fencing_token` out of range).
    pub fn new<R, E>(records: S, config: BatcherConfig) -> Result<Self, ValidationError>
    where
        S: Stream<Item = Result<R, E>>,
        R: Into<AppendRecord>,
    {
        Ok(Self {
            records,
            core: BatcherCore::new("try_batcher", config)?,
        })
    }

    /// Return the next completed batch, or `None` when the input stream ends.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe and can be used inside [`tokio::select!`].
    ///
    /// # Panics
    ///
    /// Panics if polling needs to wait on a non-zero `linger` timer outside a Tokio runtime with
    /// time enabled.
    pub async fn next<R, E>(&mut self) -> Option<Result<AppendInput, TryBatchError<E>>>
    where
        S: Stream<Item = Result<R, E>> + Unpin,
        R: Into<AppendRecord>,
    {
        std::future::poll_fn(|cx| Pin::new(&mut *self).poll_next(cx)).await
    }
}

/// Polling [`Stream`] directly requires an active Tokio runtime with time enabled when waiting on
/// a non-zero `linger` timer, and behaves identically to [`TryBatcher::next`].
impl<S, R, E> Stream for TryBatcher<S>
where
    S: Stream<Item = Result<R, E>>,
    R: Into<AppendRecord>,
{
    type Item = Result<AppendInput, TryBatchError<E>>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();
        this.core
            .poll_next_with(cx, |cx| match this.records.as_mut().poll_next(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Ready(Some(Ok(record))) => Poll::Ready(Some(Ok(record.into()))),
                Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            })
    }
}

impl<S, R, E> FusedStream for TryBatcher<S>
where
    S: Stream<Item = Result<R, E>>,
    R: Into<AppendRecord>,
{
    fn is_terminated(&self) -> bool {
        self.core.terminated
    }
}

impl<S> fmt::Debug for Batcher<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Batcher")
            .field("accumulator", &self.core.acc)
            .field("linger", &self.core.linger.duration)
            .field("terminated", &self.core.terminated)
            .finish_non_exhaustive()
    }
}

impl<S> fmt::Debug for TryBatcher<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TryBatcher")
            .field("accumulator", &self.core.acc)
            .field("linger", &self.core.linger.duration)
            .field("terminated", &self.core.terminated)
            .finish_non_exhaustive()
    }
}

/// Lazily-boxed Tokio [`Sleep`] that rebinds cleanly if moved across Tokio runtimes.
///
/// Boxing keeps caller-owned `Send` streams (`Batcher`, `TryBatcher`, `ReadSession`) `Unpin`, and
/// checking `Handle::current().id()` prevents resetting a timer bound to a dropped runtime's wheel.
#[derive(Default)]
pub(crate) struct ReusableSleep {
    pub(crate) sleep: Option<(tokio::runtime::Id, Pin<Box<Sleep>>)>,
}

impl ReusableSleep {
    pub(crate) fn poll_until(&mut self, deadline: Instant, cx: &mut Context<'_>) -> Poll<()> {
        if Instant::now() >= deadline {
            return Poll::Ready(());
        }
        let runtime_id = tokio::runtime::Handle::current().id();
        if self.sleep.as_ref().is_some_and(|(id, _)| *id != runtime_id) {
            self.sleep = None;
        }
        let (_, sleep) = self
            .sleep
            .get_or_insert_with(|| (runtime_id, Box::pin(tokio::time::sleep_until(deadline))));
        if sleep.deadline() != deadline {
            sleep.as_mut().reset(deadline);
        }
        sleep.as_mut().poll(cx)
    }
}

/// Reusable linger timer shared by [`BatcherCore`] and [`Producer`](crate::producer::Producer).
///
/// Tracks the logical deadline separately from the Tokio timer wheel so records arriving before
/// the deadline never reset a `Sleep` unnecessarily.
pub(crate) struct Linger {
    duration: Duration,
    deadline: Option<Instant>,
    sleep: ReusableSleep,
}

impl Linger {
    pub(crate) fn new(duration: Duration) -> Self {
        Self {
            duration,
            deadline: None,
            sleep: ReusableSleep::default(),
        }
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.duration.is_zero()
    }

    pub(crate) fn arm_now(&mut self) {
        if !self.duration.is_zero() {
            self.deadline = Instant::now().checked_add(self.duration);
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.deadline = None;
    }

    pub(crate) fn elapsed(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    pub(crate) fn poll_sleep(&mut self, cx: &mut Context<'_>) -> bool {
        self.deadline
            .is_some_and(|dl| self.sleep.poll_until(dl, cx).is_ready())
    }

    pub(crate) fn is_armed(&self) -> bool {
        self.deadline.is_some()
    }

    pub(crate) async fn wait(&mut self) {
        std::future::poll_fn(|cx| {
            if self.poll_sleep(cx) {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

struct BatcherCore {
    op: &'static str,
    acc: BatchAccumulator,
    overflowed_record: Option<(AppendRecord, usize)>,
    linger: Linger,
    exhausted: bool,
    terminated: bool,
}

impl BatcherCore {
    fn new(op: &'static str, config: BatcherConfig) -> Result<Self, ValidationError> {
        let linger = Linger::new(config.linger);
        let acc =
            BatchAccumulator::from_config(config).map_err(|e| batch_validation_error(op, e))?;
        Ok(Self {
            op,
            acc,
            overflowed_record: None,
            linger,
            exhausted: false,
            terminated: false,
        })
    }

    fn take_batch(&mut self) -> AppendInput {
        self.linger.disarm();
        self.acc.take().expect("take_batch called on empty batch")
    }

    fn fail<E>(
        &mut self,
        err: TryBatchError<E>,
    ) -> Poll<Option<Result<AppendInput, TryBatchError<E>>>> {
        self.acc.clear();
        self.overflowed_record = None;
        self.linger.disarm();
        self.exhausted = true;
        Poll::Ready(Some(Err(err)))
    }

    fn fail_validation<E>(
        &mut self,
        err: ValidationError,
    ) -> Poll<Option<Result<AppendInput, TryBatchError<E>>>> {
        let err = batch_validation_error(self.op, err);
        self.fail(TryBatchError::Validation(err))
    }

    fn poll_next_with<E>(
        &mut self,
        cx: &mut Context<'_>,
        mut poll_input: impl FnMut(&mut Context<'_>) -> Poll<Option<Result<AppendRecord, E>>>,
    ) -> Poll<Option<Result<AppendInput, TryBatchError<E>>>> {
        if self.exhausted {
            self.terminated = true;
            return Poll::Ready(None);
        }

        // Seed from a previously overflowed record before polling the input again.
        // Its linger starts now, once the emitted batch has been consumed (`A5b`).
        if self.acc.is_empty()
            && let Some((record, record_bytes)) = self.overflowed_record.take()
        {
            match self.acc.try_push_validated_bytes(record, record_bytes) {
                Ok(InternalPush::Added) => {}
                Ok(InternalPush::Full(_, _)) => {
                    unreachable!("validated overflow record must fit in empty accumulator");
                }
                Err(err) => return self.fail_validation(err),
            }
            if self.acc.is_full() {
                return Poll::Ready(Some(Ok(self.take_batch())));
            }
            self.linger.arm_now();
        }

        loop {
            // For positive linger, flush immediately if the linger deadline has already elapsed
            // before pulling another input record (without touching the timer wheel per record).
            // For zero linger, poll ready input records first so burst submissions coalesce into a
            // single batch within the same tick.
            if !self.acc.is_empty() && self.linger.elapsed() {
                return Poll::Ready(Some(Ok(self.take_batch())));
            }

            match poll_input(cx) {
                Poll::Ready(Some(Ok(record))) => {
                    let was_empty = self.acc.is_empty();
                    match self.acc.try_push_metered(record) {
                        Ok(InternalPush::Added) => {
                            if self.acc.is_full() {
                                return Poll::Ready(Some(Ok(self.take_batch())));
                            }
                            if was_empty {
                                self.linger.arm_now();
                            }
                        }
                        Ok(InternalPush::Full(overflow, record_bytes)) => {
                            self.overflowed_record = Some((overflow, record_bytes));
                            return Poll::Ready(Some(Ok(self.take_batch())));
                        }
                        Err(err) => return self.fail_validation(err),
                    }
                }
                Poll::Ready(Some(Err(err))) => {
                    return self.fail(TryBatchError::Input(err));
                }
                Poll::Ready(None) => {
                    if !self.acc.is_empty() {
                        self.exhausted = true;
                        return Poll::Ready(Some(Ok(self.take_batch())));
                    }
                    self.exhausted = true;
                    self.terminated = true;
                    return Poll::Ready(None);
                }
                Poll::Pending => {
                    if !self.acc.is_empty() && (self.linger.is_zero() || self.linger.poll_sleep(cx))
                    {
                        return Poll::Ready(Some(Ok(self.take_batch())));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use assert_matches::assert_matches;
    use futures_util::StreamExt;

    use super::*;

    // spec: r1 A5, A5b
    #[tokio::test(start_paused = true)]
    async fn batches_flush_after_linger_when_stream_remains_open() -> Result<(), ValidationError> {
        let records: Vec<_> = (0..2)
            .map(|i| AppendRecord::new(format!("record{i}")))
            .collect();
        let records = futures_util::stream::iter(records).chain(futures_util::stream::pending());
        let config = BatcherConfig::new().with_linger(Duration::from_millis(5));
        let mut batcher = Batcher::new(records, config)?;
        let next_batch = tokio::spawn(async move { batcher.next().await });

        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(6)).await;

        let input = next_batch.await.unwrap().unwrap()?;
        assert_eq!(input.records().len(), 2);
        Ok(())
    }

    // spec: r1 A5b
    #[tokio::test]
    async fn batcher_does_not_read_input_while_completed_batch_waits() -> Result<(), ValidationError>
    {
        let polls = Arc::new(AtomicUsize::new(0));
        let polls_clone = polls.clone();
        let source = futures_util::stream::iter(0..5).map(move |i| {
            polls_clone.fetch_add(1, Ordering::SeqCst);
            AppendRecord::new(format!("r{i}"))
        });

        let config = BatcherConfig::new().with_max_batch_records(2);
        let mut batcher = Batcher::new(source, config)?;

        let first = batcher.next().await.unwrap()?;
        assert_eq!(first.records().len(), 2);
        // Must have polled only the 2 records needed for the first batch (A5b backpressure).
        assert_eq!(polls.load(Ordering::SeqCst), 2);

        let second = batcher.next().await.unwrap()?;
        assert_eq!(second.records().len(), 2);
        assert_eq!(polls.load(Ordering::SeqCst), 4);

        let third = batcher.next().await.unwrap()?;
        assert_eq!(third.records().len(), 1);
        assert_eq!(polls.load(Ordering::SeqCst), 5);
        assert!(batcher.next().await.is_none());
        Ok(())
    }

    // spec: r1 C2
    #[test]
    fn try_batch_iter_validates_config_before_input_error() {
        let err = try_batch_iter(
            [Err::<AppendRecord, _>("boom")],
            BatcherConfig::new().with_max_batch_records(0),
        )
        .unwrap_err();
        assert_matches!(err, TryBatchError::Validation(_));
    }

    // spec: r1 A5, A5b
    #[tokio::test(start_paused = true)]
    async fn batcher_emits_immediately_when_fewer_than_8_bytes_remain()
    -> Result<(), ValidationError> {
        // Fewer than 8 bytes remaining in max_batch_bytes -> full immediately without linger.
        let r1 = AppendRecord::new("abcdef"); // 14 metered bytes
        let stream = futures_util::stream::iter([r1]).chain(futures_util::stream::pending());
        let mut batcher = Batcher::new(
            stream,
            BatcherConfig::new()
                .with_max_batch_bytes(21) // 21 - 14 = 7 < 8
                .with_linger(Duration::from_secs(60)),
        )?;
        let batch = tokio::time::timeout(Duration::from_millis(1), batcher.next())
            .await
            .expect("must emit immediately without waiting for linger")
            .unwrap()?;
        assert_eq!(batch.records().len(), 1);
        Ok(())
    }

    // spec: r1 A5b
    #[tokio::test(start_paused = true)]
    async fn batcher_overflow_record_starts_fresh_linger_after_emitted_batch_consumed()
    -> Result<(), ValidationError> {
        // Each record is 14 bytes; max_batch_bytes = 25 leaves 11 >= 8 bytes after one record
        // (not full on its own), while r2 (14 bytes) overflows r1 (14 + 14 = 28 > 25).
        let r1 = AppendRecord::new("abcdef");
        let r2 = AppendRecord::new("ghijkl");
        let stream = futures_util::stream::iter([r1, r2]).chain(futures_util::stream::pending());
        let mut batcher = Batcher::new(
            stream,
            BatcherConfig::new()
                .with_max_batch_bytes(25)
                .with_linger(Duration::from_millis(50)),
        )?;

        let first = batcher.next().await.unwrap()?;
        assert_eq!(first.records().len(), 1);

        // Wait 100ms BEFORE polling for the next batch: r2's linger must NOT start until the
        // consumer polls again after consuming `first` (`A5b`).
        tokio::time::advance(Duration::from_millis(100)).await;
        let next_fut = batcher.next();
        tokio::pin!(next_fut);
        assert!(futures_util::poll!(next_fut.as_mut()).is_pending());

        tokio::time::advance(Duration::from_millis(49)).await;
        assert!(futures_util::poll!(next_fut.as_mut()).is_pending());

        tokio::time::advance(Duration::from_millis(1)).await;
        let second = next_fut.await.unwrap()?;
        assert_eq!(second.records().len(), 1);
        Ok(())
    }

    #[test]
    fn batcher_linger_rebinds_across_tokio_runtimes() {
        let rt1 = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let input = futures_util::stream::once(std::future::ready(AppendRecord::new("a")))
            .chain(futures_util::stream::pending());
        let mut batcher = Batcher::new(
            input,
            BatcherConfig::new().with_linger(Duration::from_millis(40)),
        )
        .unwrap();

        rt1.block_on(async {
            let next = batcher.next();
            tokio::pin!(next);
            assert!(futures_util::poll!(next.as_mut()).is_pending());
        });
        drop(rt1);

        let rt2 = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt2.block_on(async {
            let batch = tokio::time::timeout(Duration::from_secs(1), batcher.next())
                .await
                .expect("linger timer must rebind to the new Tokio runtime")
                .unwrap()
                .unwrap();
            assert_eq!(batch.records().len(), 1);
        });
    }

    // spec: r1 C2, A2a, A2c, A5
    #[test]
    fn batch_accumulator_limits_budget_validation_and_reuse() {
        let mut acc = BatchAccumulator::new();
        assert_eq!(acc.limits(), RECORD_BATCH_MAX);
        assert!(acc.is_empty());
        assert_eq!(acc.len(), 0);
        assert_eq!(acc.metered_bytes(), 0);
        assert_eq!(acc.remaining_records(), RECORD_BATCH_MAX.count);
        assert_eq!(acc.remaining_bytes(), RECORD_BATCH_MAX.bytes);
        assert!(!acc.is_full());
        assert!(!acc.can_fit_bytes(usize::MAX));
        assert!(acc.take().is_none());
        assert!(BatchAccumulator::default().finish().is_none());

        // Out-of-range limits fail eagerly.
        assert!(
            BatchAccumulator::with_limits(BatchLimits {
                count: 0,
                ..RECORD_BATCH_MAX
            })
            .is_err()
        );
        assert!(
            BatchAccumulator::with_limits(BatchLimits {
                count: RECORD_BATCH_MAX.count + 1,
                ..RECORD_BATCH_MAX
            })
            .is_err()
        );
        assert!(
            BatchAccumulator::with_limits(BatchLimits {
                bytes: 7,
                ..RECORD_BATCH_MAX
            })
            .is_err()
        );
        assert!(
            BatchAccumulator::with_limits(BatchLimits {
                bytes: RECORD_BATCH_MAX.bytes + 1,
                ..RECORD_BATCH_MAX
            })
            .is_err()
        );

        // Exact boundary limits succeed.
        assert!(BatchAccumulator::with_limits(BatchLimits { count: 1, bytes: 8 }).is_ok());
        assert!(BatchAccumulator::with_limits(RECORD_BATCH_MAX).is_ok());

        // Byte-limited accumulator: 25 bytes fits one 14-byte record (11 >= 8 left -> not full),
        // rejects a second 14-byte record with Full(record), and validates oversized/invalid
        // records *before* checking remaining capacity without disturbing buffered state.
        let mut acc = BatchAccumulator::with_limits(BatchLimits {
            count: 3,
            bytes: 25,
        })
        .unwrap();
        let r1 = AppendRecord::new("abcdef"); // 14 bytes
        let r2 = AppendRecord::new("ghijkl"); // 14 bytes
        let r_small = AppendRecord::new("xy"); // 10 bytes (14 + 10 = 24 -> 1 byte left < 8 -> full)
        assert!(acc.can_fit(&r1));
        assert_eq!(acc.try_push(r1.clone()).unwrap(), BatchPush::Added);
        assert_eq!(acc.len(), 1);
        assert_eq!(acc.records(), std::slice::from_ref(&r1));
        assert_eq!(acc.metered_bytes(), 14);
        assert_eq!(acc.remaining_records(), 2);
        assert_eq!(acc.remaining_bytes(), 11);
        assert!(!acc.is_full());
        assert!(!acc.can_fit(&r2));
        assert!(acc.can_fit(&r_small));

        // Invalid record (> limits.bytes) fails with ValidationError, NOT Full, leaving r1 intact.
        let too_big = AppendRecord::new(vec![0u8; 18]); // 26 > 25 bytes
        assert!(acc.try_push(too_big).is_err());
        assert_eq!(acc.len(), 1);

        // Invalid fence command fails with ValidationError, leaving r1 intact.
        let bad_fence = AppendRecord::new(vec![b'z'; 37])
            .with_headers([crate::types::Header::new("", "fence")]);
        assert!(BatchAccumulator::new().try_push(bad_fence).is_err());

        // Valid overflowing record returns Full(r2), leaving r1 intact.
        assert_eq!(
            acc.try_push(r2.clone()).unwrap(),
            BatchPush::Full(r2.clone())
        );
        assert_eq!(acc.len(), 1);

        // Smaller record fits and makes remaining_bytes = 1 (< 8) -> is_full() == true.
        assert!(acc.take_if_full().is_none());
        assert_eq!(acc.try_push(r_small.clone()).unwrap(), BatchPush::Added);
        assert_eq!(acc.remaining_bytes(), 1);
        assert!(acc.is_full());

        let first = acc.take_if_full().unwrap();
        assert_eq!(first.records(), &[r1, r_small]);
        assert_eq!(first.metered_bytes(), 24);
        assert!(acc.is_empty());
        assert!(acc.take_if_full().is_none());

        // Returned overflow record now fits into the reset accumulator.
        assert_eq!(acc.try_push(r2.clone()).unwrap(), BatchPush::Added);
        let second = acc.finish().unwrap();
        assert_eq!(second.records(), &[r2]);
        assert_eq!(second.metered_bytes(), 14);
    }

    // spec: r1 A5
    #[test]
    fn batch_accumulator_fencing_match_seq_chaining_clear_and_overflow() {
        let token: FencingToken = "tok-1".parse().unwrap();
        let mut acc = BatchAccumulator::with_limits(BatchLimits {
            count: 2,
            bytes: 25,
        })
        .unwrap()
        .with_fencing_token(token.clone())
        .unwrap()
        .with_match_seq_num(10)
        .unwrap();

        assert_eq!(acc.fencing_token(), Some(&token));
        assert_eq!(acc.match_seq_num(), Some(10));

        assert_eq!(
            acc.try_push(AppendRecord::new("a")).unwrap(),
            BatchPush::Added
        );
        assert_eq!(acc.match_seq_num(), Some(10));

        // clear() discards buffered records without advancing match_seq_num.
        acc.clear();
        assert!(acc.is_empty());
        assert_eq!(acc.match_seq_num(), Some(10));

        // Two records fit, take() stamps seq 10 and advances to 12.
        assert_eq!(
            acc.try_push(AppendRecord::new("a")).unwrap(),
            BatchPush::Added
        );
        assert_eq!(
            acc.try_push(AppendRecord::new("b")).unwrap(),
            BatchPush::Added
        );
        assert!(acc.is_full());
        let b1 = acc.take().unwrap();
        assert_eq!(b1.match_seq_num(), Some(10));
        assert_eq!(b1.fencing_token(), Some(&token));
        assert_eq!(acc.match_seq_num(), Some(12));

        // Overflow near u64::MAX:
        // Case 1: record fits in partial batch -> fails without mutating partial batch.
        let mut acc = BatchAccumulator::with_limits(BatchLimits {
            count: 2,
            bytes: 64,
        })
        .unwrap()
        .with_match_seq_num(u64::MAX - 1)
        .unwrap();
        assert_eq!(
            acc.try_push(AppendRecord::new("a")).unwrap(),
            BatchPush::Added
        );
        assert!(acc.try_push(AppendRecord::new("b")).is_err());
        assert_eq!(acc.len(), 1);
        let emitted = acc.take().unwrap();
        assert_eq!(emitted.match_seq_num(), Some(u64::MAX - 1));
        assert_eq!(acc.match_seq_num(), Some(u64::MAX));
        assert!(acc.try_push(AppendRecord::new("c")).is_err());

        // Case 2: record does NOT fit in partial batch -> returns Full(record) first so partial
        // batch with end == u64::MAX can be taken, then next push fails with overflow.
        let mut acc = BatchAccumulator::with_limits(BatchLimits {
            count: 2,
            bytes: 20,
        })
        .unwrap()
        .with_match_seq_num(u64::MAX - 1)
        .unwrap();
        assert_eq!(
            acc.try_push(AppendRecord::new("aa")).unwrap(),
            BatchPush::Added
        ); // 10 bytes
        let overflow_rec = AppendRecord::new("bbbbbbb"); // 15 bytes (> 10 remaining, <= 20 limit)
        assert_eq!(
            acc.try_push(overflow_rec.clone()).unwrap(),
            BatchPush::Full(overflow_rec.clone())
        );
        let b_last = acc.take().unwrap();
        assert_eq!(b_last.match_seq_num(), Some(u64::MAX - 1));
        assert_eq!(b_last.records().len(), 1);
        assert!(acc.try_push(overflow_rec).is_err());

        // Case 3: setting with_match_seq_num(u64::MAX) after buffering records fails with
        // ValidationError rather than allowing an invalid batch to be emitted, while
        // with_match_seq_num(u64::MAX - 1) with 1 buffered record succeeds and advances to
        // u64::MAX.
        let mut acc = BatchAccumulator::new();
        assert_eq!(
            acc.try_push(AppendRecord::new("a")).unwrap(),
            BatchPush::Added
        );
        assert!(acc.clone().with_match_seq_num(u64::MAX).is_err());
        let mut acc = acc.with_match_seq_num(u64::MAX - 1).unwrap();
        let valid_input = acc.take().unwrap();
        assert!(valid_input.validate().is_ok());
        assert_eq!(valid_input.match_seq_num(), Some(u64::MAX - 1));
        assert_eq!(acc.match_seq_num(), Some(u64::MAX));
        assert!(acc.try_push(AppendRecord::new("b")).is_err());

        // Debug does not leak record bodies on BatchAccumulator or BatchPush::Full (L3).
        let mut acc = BatchAccumulator::with_limits(BatchLimits {
            count: 1,
            ..RECORD_BATCH_MAX
        })
        .unwrap();
        let _ = acc
            .try_push(AppendRecord::new("super-secret-body"))
            .unwrap();
        let dbg = format!("{acc:?}");
        assert!(!dbg.contains("super-secret-body"), "{dbg}");

        let full = acc
            .try_push(AppendRecord::new("another-secret-body"))
            .unwrap();
        let full_dbg = format!("{full:?}");
        assert!(!full_dbg.contains("another-secret-body"), "{full_dbg}");
        assert!(full_dbg.contains("Full"), "{full_dbg}");
    }

    // spec: r1 C2, A5, A5b
    #[test]
    fn batch_iter_is_lazy_fused_and_respects_config() -> Result<(), ValidationError> {
        // Invalid config fails before calling IntoIterator::into_iter() on either lazy constructor.
        struct PanicIntoIter<T>(std::marker::PhantomData<T>);
        impl<T> IntoIterator for PanicIntoIter<T> {
            type Item = T;
            type IntoIter = std::iter::Empty<T>;
            fn into_iter(self) -> Self::IntoIter {
                panic!("into_iter() must not be called when BatcherConfig is invalid");
            }
        }
        assert!(
            BatchIter::new(
                PanicIntoIter::<AppendRecord>(std::marker::PhantomData),
                BatcherConfig::new().with_max_batch_records(0),
            )
            .is_err()
        );
        assert!(
            TryBatchIter::new(
                PanicIntoIter::<Result<AppendRecord, &'static str>>(std::marker::PhantomData),
                BatcherConfig::new().with_max_batch_records(0),
            )
            .is_err()
        );

        let pulled = Arc::new(AtomicUsize::new(0));
        let pulled_clone = pulled.clone();
        let source = (0..5).map(move |i| {
            pulled_clone.fetch_add(1, Ordering::SeqCst);
            AppendRecord::new(format!("r{i}"))
        });

        let mut iter = BatchIter::new(source, BatcherConfig::new().with_max_batch_records(2))?;
        assert_eq!(pulled.load(Ordering::SeqCst), 0);

        let first = iter.next().unwrap()?;
        assert_eq!(first.records().len(), 2);
        assert_eq!(pulled.load(Ordering::SeqCst), 2);

        let second = iter.next().unwrap()?;
        assert_eq!(second.records().len(), 2);
        assert_eq!(pulled.load(Ordering::SeqCst), 4);

        let third = iter.next().unwrap()?;
        assert_eq!(third.records().len(), 1);
        assert_eq!(pulled.load(Ordering::SeqCst), 5);

        assert!(iter.next().is_none());
        assert!(iter.next().is_none());

        // TryBatchIter validates config eagerly before polling the input iterator, and stays fused
        // even over a non-fused iterator that yields again after None or Err.
        let mut called = false;
        let bad = TryBatchIter::new(
            std::iter::from_fn(|| {
                called = true;
                Some(Err::<AppendRecord, _>("boom"))
            }),
            BatcherConfig::new().with_max_batch_records(0),
        );
        assert!(bad.is_err());
        assert!(!called);

        let mut step = 0usize;
        let non_fused = std::iter::from_fn(move || {
            step += 1;
            match step {
                1 => Some(Ok(AppendRecord::new("a"))),
                2 => Some(Err("upstream")),
                _ => Some(Ok(AppendRecord::new("should-never-be-polled"))),
            }
        });
        let mut try_iter = TryBatchIter::new(non_fused, BatcherConfig::new())?;
        assert_matches!(try_iter.next(), Some(Err(TryBatchError::Input("upstream"))));
        assert!(try_iter.next().is_none());
        assert!(try_iter.next().is_none());
        Ok(())
    }
}
