//! Utilities for batching [`AppendRecord`]s into [`AppendInput`]s.

use std::{
    convert::Infallible,
    fmt,
    future::Future,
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
            return Err(ValidationError::new(
                "match_seq_num overflow: batch end sequence number exceeds u64::MAX",
            ));
        };
        self.0 = Some(next);
        Ok(Some(n))
    }
}

/// Configuration for [`Batcher`], [`TryBatcher`], [`batch_iter`], and [`try_batch_iter`].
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
    /// Defaults to `5ms`. Ignored by [`batch_iter`] and [`try_batch_iter`].
    pub fn with_linger(self, linger: Duration) -> Self {
        Self { linger, ..self }
    }

    /// Set the maximum number of records per batch.
    ///
    /// Must be within `1..=1000`; out-of-range values fail with [`ValidationError`] in
    /// [`Batcher::new`], [`TryBatcher::new`], [`batch_iter`], or [`try_batch_iter`].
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
    /// [`Batcher::new`], [`TryBatcher::new`], [`batch_iter`], or [`try_batch_iter`].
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
    /// [`Batcher::new`], [`TryBatcher::new`], [`batch_iter`], and [`try_batch_iter`] call this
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

/// Error yielded by [`TryBatcher`] or [`try_batch_iter`] when either the input fails or batch
/// validation fails.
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

/// Eagerly batch an in-memory iterator of records into [`AppendInput`]s.
///
/// Respects `max_batch_records`, `max_batch_bytes`, `fencing_token`, and auto-incrementing
/// `match_seq_num` from `config` (`linger` does not apply to an already-materialized iterator).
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
    match try_batch_iter_with_op(
        "batch_iter",
        records.into_iter().map(Ok::<_, Infallible>),
        config,
    ) {
        Ok(inputs) => Ok(inputs),
        Err(TryBatchError::Validation(err)) => Err(err),
        Err(TryBatchError::Input(never)) => match never {},
    }
}

/// Eagerly batch a fallible in-memory iterator of records into [`AppendInput`]s.
///
/// Respects `max_batch_records`, `max_batch_bytes`, `fencing_token`, and auto-incrementing
/// `match_seq_num` from `config` (`linger` does not apply to an already-materialized iterator).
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
    try_batch_iter_with_op("try_batch_iter", records, config)
}

fn batch_validation_error(op: &'static str, err: ValidationError) -> ValidationError {
    ValidationError::new(format!("{op}: {err}"))
}

fn try_batch_iter_with_op<R, E>(
    op: &'static str,
    records: impl IntoIterator<Item = Result<R, E>>,
    config: BatcherConfig,
) -> Result<Vec<AppendInput>, TryBatchError<E>>
where
    R: Into<AppendRecord>,
{
    config
        .validate()
        .map_err(|e| batch_validation_error(op, e))?;
    let iter = records.into_iter();
    let initial_cap = iter.size_hint().0.min(config.max_batch_records);
    let mut inputs = Vec::new();
    let mut match_seq = MatchSeqState(config.match_seq_num);
    let mut acc = BatchAccumulator::with_capacity(
        config.max_batch_records,
        config.max_batch_bytes,
        config.fencing_token,
        initial_cap,
    );

    for item in iter {
        let record = item.map_err(TryBatchError::Input)?.into();
        let record_bytes = record
            .validate_for_write()
            .map_err(|e| batch_validation_error(op, e))?;
        validate_record_size(record_bytes, config.max_batch_bytes)
            .map_err(|e| batch_validation_error(op, e))?;

        if !acc.is_empty() && acc.would_overflow(record_bytes) {
            inputs.push(acc.take());
        }

        let seq = match_seq
            .claim_next()
            .map_err(|e| batch_validation_error(op, e))?;
        acc.push(record, record_bytes, seq);

        if acc.is_full() {
            inputs.push(acc.take());
        }
    }

    if !acc.is_empty() {
        inputs.push(acc.take());
    }

    Ok(inputs)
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
            .field("config", &self.core.config)
            .field("buffered_records", &self.core.acc.len())
            .field("terminated", &self.core.terminated)
            .finish_non_exhaustive()
    }
}

impl<S> fmt::Debug for TryBatcher<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TryBatcher")
            .field("config", &self.core.config)
            .field("buffered_records", &self.core.acc.len())
            .field("terminated", &self.core.terminated)
            .finish_non_exhaustive()
    }
}

pub(crate) struct BatchAccumulator {
    max_batch_records: usize,
    max_batch_bytes: usize,
    fencing_token: Option<FencingToken>,
    records: Vec<AppendRecord>,
    next_cap: usize,
    metered_bytes: usize,
    batch_match_seq: Option<u64>,
}

impl BatchAccumulator {
    pub(crate) fn with_capacity(
        max_batch_records: usize,
        max_batch_bytes: usize,
        fencing_token: Option<FencingToken>,
        cap: usize,
    ) -> Self {
        Self {
            max_batch_records,
            max_batch_bytes,
            fencing_token,
            records: Vec::with_capacity(cap),
            next_cap: 0,
            metered_bytes: 0,
            batch_match_seq: None,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.records.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    pub(crate) fn is_full(&self) -> bool {
        self.records.len() >= self.max_batch_records
            || self.max_batch_bytes.saturating_sub(self.metered_bytes) < RECORD_BATCH_MIN.bytes
    }

    pub(crate) fn would_overflow(&self, record_bytes: usize) -> bool {
        self.records.len() + 1 > self.max_batch_records
            || self.metered_bytes + record_bytes > self.max_batch_bytes
    }

    pub(crate) fn push(
        &mut self,
        record: AppendRecord,
        record_bytes: usize,
        match_seq_num: Option<u64>,
    ) {
        if self.records.is_empty() {
            if self.next_cap > 0 {
                self.records.reserve_exact(self.next_cap);
            }
            self.batch_match_seq = match_seq_num;
        }
        self.metered_bytes += record_bytes;
        self.records.push(record);
    }

    pub(crate) fn take(&mut self) -> AppendInput {
        self.next_cap = self.records.len().min(self.max_batch_records);
        let records = std::mem::take(&mut self.records);
        let metered_bytes = std::mem::take(&mut self.metered_bytes);
        let mut input = AppendInput::from_parts(records, metered_bytes);
        if let Some(seq) = self.batch_match_seq.take() {
            input = input.with_match_seq_num(seq);
        }
        if let Some(ref token) = self.fencing_token {
            input = input.with_fencing_token(token.clone());
        }
        input
    }

    pub(crate) fn clear(&mut self) {
        self.records = Vec::new();
        self.next_cap = 0;
        self.metered_bytes = 0;
        self.batch_match_seq = None;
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
    config: BatcherConfig,
    acc: BatchAccumulator,
    match_seq: MatchSeqState,
    overflowed_record: Option<(AppendRecord, usize)>,
    linger: Linger,
    exhausted: bool,
    terminated: bool,
}

impl BatcherCore {
    fn new(op: &'static str, config: BatcherConfig) -> Result<Self, ValidationError> {
        config
            .validate()
            .map_err(|e| batch_validation_error(op, e))?;
        let match_seq = MatchSeqState(config.match_seq_num);
        let acc = BatchAccumulator::with_capacity(
            config.max_batch_records,
            config.max_batch_bytes,
            config.fencing_token.clone(),
            0,
        );
        let linger = Linger::new(config.linger);
        Ok(Self {
            op,
            config,
            acc,
            match_seq,
            overflowed_record: None,
            linger,
            exhausted: false,
            terminated: false,
        })
    }

    fn push_record(
        &mut self,
        record: AppendRecord,
        record_bytes: usize,
    ) -> Result<(), ValidationError> {
        let seq = self.match_seq.claim_next()?;
        self.acc.push(record, record_bytes, seq);
        Ok(())
    }

    fn take_batch(&mut self) -> AppendInput {
        self.linger.disarm();
        self.acc.take()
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
            if let Err(err) = self.push_record(record, record_bytes) {
                return self.fail_validation(err);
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
                    let record_bytes = match record.validate_for_write() {
                        Ok(bytes) => bytes,
                        Err(err) => return self.fail_validation(err),
                    };
                    if let Err(err) =
                        validate_record_size(record_bytes, self.config.max_batch_bytes)
                    {
                        return self.fail_validation(err);
                    }

                    if !self.acc.is_empty() && self.acc.would_overflow(record_bytes) {
                        self.overflowed_record = Some((record, record_bytes));
                        return Poll::Ready(Some(Ok(self.take_batch())));
                    }

                    let was_empty = self.acc.is_empty();
                    if let Err(err) = self.push_record(record, record_bytes) {
                        return self.fail_validation(err);
                    }

                    if self.acc.is_full() {
                        return Poll::Ready(Some(Ok(self.take_batch())));
                    }

                    if was_empty {
                        self.linger.arm_now();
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
}
