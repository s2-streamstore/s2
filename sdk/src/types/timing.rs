use std::{fmt, ops::Range, sync::Arc};

use tokio::time::Instant;

use super::run_callback_isolated;
use crate::types::{AppendAck, BasinName, ReadBatch, SequencedRecord, StreamName};

/// Per-record monotonic instants captured on a [`Producer`](crate::producer::Producer).
///
/// Instants come from [`tokio::time::Instant`] (shared process-wide with
/// [`AppendTimingEvent`] and [`ReadTimingEvent`]) and satisfy
/// `submitted_at <= accepted_at <= event.submitted_at()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RecordTiming {
    /// Sequence number assigned to this record within the acknowledged batch.
    pub seq_num: u64,
    /// Monotonic instant when [`Producer::submit`](crate::producer::Producer::submit) took effect
    /// (when first polled, before waiting for `max_unacked_bytes` capacity), or when
    /// [`RecordPermit::submit`](crate::producer::RecordPermit::submit) was called.
    pub submitted_at: Instant,
    /// Monotonic instant when the record was accepted after `max_unacked_bytes` capacity was
    /// granted (equal to `submitted_at` for
    /// [`RecordPermit::submit`](crate::producer::RecordPermit::submit)).
    pub accepted_at: Instant,
}

impl RecordTiming {
    /// Construct a [`RecordTiming`].
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(seq_num: u64, submitted_at: Instant, accepted_at: Instant) -> Self {
        Self {
            seq_num,
            submitted_at,
            accepted_at,
        }
    }
}

/// Monotonic lifecycle timing event emitted once per durably acknowledged logical batch by
/// [`TimingConfig::with_on_append`].
///
/// Instants come from [`tokio::time::Instant`] (shared process-wide with [`ReadTimingEvent`]) and
/// satisfy `submitted_at <= accepted_at <= first_sent_at <= sent_at <= acked_at`.
///
/// `AppendTimingEvent` is cheaply [`Clone`]able (`records()` is backed by `Arc<[RecordTiming]>`),
/// `Send`, `Sync`, and `'static`, so callbacks can forward clones over channels without copying
/// per-record arrays.
#[derive(Clone, PartialEq, Eq)]
pub struct AppendTimingEvent {
    operation: &'static str,
    basin: BasinName,
    stream: StreamName,
    ack: AppendAck,
    metered_bytes: usize,
    num_records: usize,
    submitted_at: Instant,
    accepted_at: Instant,
    first_sent_at: Instant,
    sent_at: Instant,
    acked_at: Instant,
    send_attempts: u32,
    records: Option<Arc<[RecordTiming]>>,
}

impl AppendTimingEvent {
    /// Construct an [`AppendTimingEvent`] with all lifecycle instants initialized to `at`,
    /// `send_attempts == 1`, and `records == None`.
    ///
    /// Chain [`with_submitted_at`](Self::with_submitted_at),
    /// [`with_accepted_at`](Self::with_accepted_at),
    /// [`with_first_sent_at`](Self::with_first_sent_at),
    /// [`with_sent_at`](Self::with_sent_at), [`with_acked_at`](Self::with_acked_at),
    /// [`with_send_attempts`](Self::with_send_attempts), and
    /// [`with_records`](Self::with_records) as needed.
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(
        operation: &'static str,
        basin: BasinName,
        stream: StreamName,
        ack: AppendAck,
        metered_bytes: usize,
        num_records: usize,
        at: Instant,
    ) -> Self {
        Self {
            operation,
            basin,
            stream,
            ack,
            metered_bytes,
            num_records,
            submitted_at: at,
            accepted_at: at,
            first_sent_at: at,
            sent_at: at,
            acked_at: at,
            send_attempts: 1,
            records: None,
        }
    }

    /// Override `submitted_at` on this timing event fixture.
    #[must_use]
    pub fn with_submitted_at(mut self, submitted_at: Instant) -> Self {
        self.submitted_at = submitted_at;
        self
    }

    /// Override `accepted_at` on this timing event fixture.
    #[must_use]
    pub fn with_accepted_at(mut self, accepted_at: Instant) -> Self {
        self.accepted_at = accepted_at;
        self
    }

    /// Override `first_sent_at` on this timing event fixture.
    #[must_use]
    pub fn with_first_sent_at(mut self, first_sent_at: Instant) -> Self {
        self.first_sent_at = first_sent_at;
        self
    }

    /// Override `sent_at` on this timing event fixture.
    #[must_use]
    pub fn with_sent_at(mut self, sent_at: Instant) -> Self {
        self.sent_at = sent_at;
        self
    }

    /// Override `acked_at` on this timing event fixture.
    #[must_use]
    pub fn with_acked_at(mut self, acked_at: Instant) -> Self {
        self.acked_at = acked_at;
        self
    }

    /// Override `send_attempts` on this timing event fixture.
    #[must_use]
    pub fn with_send_attempts(mut self, send_attempts: u32) -> Self {
        self.send_attempts = send_attempts;
        self
    }

    /// Attach per-record timings (for `operation == "producer"`) to this timing event fixture.
    #[must_use]
    pub fn with_records(mut self, records: impl Into<Arc<[RecordTiming]>>) -> Self {
        self.records = Some(records.into());
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_parts(
        operation: &'static str,
        basin: BasinName,
        stream: StreamName,
        ack: AppendAck,
        metered_bytes: usize,
        num_records: usize,
        submitted_at: Instant,
        accepted_at: Instant,
        first_sent_at: Instant,
        sent_at: Instant,
        acked_at: Instant,
        send_attempts: u32,
        records: Option<Arc<[RecordTiming]>>,
    ) -> Self {
        Self {
            operation,
            basin,
            stream,
            ack,
            metered_bytes,
            num_records,
            submitted_at,
            accepted_at,
            first_sent_at,
            sent_at,
            acked_at,
            send_attempts,
            records,
        }
    }

    /// Operation name that produced this acknowledgement (`"append"`, `"append_session"`, or
    /// `"producer"`).
    #[must_use]
    pub fn operation(&self) -> &'static str {
        self.operation
    }

    /// Basin name for this append.
    #[must_use]
    pub fn basin(&self) -> &BasinName {
        &self.basin
    }

    /// Stream name for this append.
    #[must_use]
    pub fn stream(&self) -> &StreamName {
        &self.stream
    }

    /// Validated acknowledgement for this batch (`start`, `end`, and `tail`).
    #[must_use]
    pub fn ack(&self) -> &AppendAck {
        &self.ack
    }

    /// Total metered bytes of the batch.
    #[must_use]
    pub fn metered_bytes(&self) -> usize {
        self.metered_bytes
    }

    /// Number of records in the batch.
    #[must_use]
    pub fn num_records(&self) -> usize {
        self.num_records
    }

    /// Monotonic instant when the batch was submitted:
    /// - on unary [`S2Stream::append`](crate::S2Stream::append) and
    ///   [`AppendSession::submit`](crate::session::AppendSession::submit): when first polled
    ///   (before waiting for `max_unacked_bytes` capacity);
    /// - on [`BatchPermit::submit`](crate::session::BatchPermit::submit): when `submit()` was
    ///   called (excluding `reserve()` wait and permit hold time);
    /// - on [`Producer`](crate::producer::Producer): when the completed batch was cut by the
    ///   producer worker and queued for transport (if the worker is connecting or backing off,
    ///   cutting waits until the worker resumes draining).
    #[must_use]
    pub fn submitted_at(&self) -> Instant {
        self.submitted_at
    }

    /// Monotonic instant when the batch was accepted after `max_unacked_bytes` capacity was
    /// granted (equal to [`submitted_at`](Self::submitted_at) on unary `append()`,
    /// [`BatchPermit::submit`](crate::session::BatchPermit::submit), and
    /// [`Producer`](crate::producer::Producer) batches).
    #[must_use]
    pub fn accepted_at(&self) -> Instant {
        self.accepted_at
    }

    /// Monotonic instant captured immediately before the SDK first handed any of the batch's
    /// bytes to the HTTP/2 transport on any attempt.
    #[must_use]
    pub fn first_sent_at(&self) -> Instant {
        self.first_sent_at
    }

    /// Monotonic instant captured immediately before the SDK first handed any of the batch's
    /// bytes to the HTTP/2 transport on the winning attempt whose acknowledgement settled it
    /// (equal to [`first_sent_at`](Self::first_sent_at) when settled on its first sent attempt).
    #[must_use]
    pub fn sent_at(&self) -> Instant {
        self.sent_at
    }

    /// Monotonic instant when the valid [`AppendAck`] was received and passed validation.
    #[must_use]
    pub fn acked_at(&self) -> Instant {
        self.acked_at
    }

    /// Number of attempts on which this batch was handed to the transport (`>= 1`).
    ///
    /// Unaffected by retry-budget resets or planned reconnect handovers that did not re-send the
    /// batch; counts resends caused by retries and mid-flight handovers.
    #[must_use]
    pub fn send_attempts(&self) -> u32 {
        self.send_attempts
    }

    /// Per-record timings in batch order when `operation() == "producer"`, or `None` for unary
    /// `append()` and `AppendSession`.
    #[must_use]
    pub fn records(&self) -> Option<&[RecordTiming]> {
        self.records.as_deref()
    }
}

impl fmt::Debug for AppendTimingEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("AppendTimingEvent");
        ds.field("operation", &self.operation)
            .field("basin", &self.basin.as_ref())
            .field("stream", &self.stream.as_ref())
            .field("ack", &self.ack)
            .field("metered_bytes", &self.metered_bytes)
            .field("num_records", &self.num_records)
            .field("submitted_at", &self.submitted_at)
            .field("accepted_at", &self.accepted_at)
            .field("first_sent_at", &self.first_sent_at)
            .field("sent_at", &self.sent_at)
            .field("acked_at", &self.acked_at)
            .field("send_attempts", &self.send_attempts);
        if let Some(records) = &self.records {
            ds.field("records", &records.as_ref());
        }
        ds.finish()
    }
}

/// Exclusive upper bound of the valid `u64` sequence-number domain (`u64::MAX + 1`).
const MAX_SEQ_NUM_END: u128 = (u64::MAX as u128) + 1;

#[derive(Debug, Clone)]
enum SeqNumRanges {
    Single(Range<u128>),
    Many(Arc<[Range<u128>]>),
}

impl SeqNumRanges {
    fn from_records(records: &[SequencedRecord]) -> Self {
        let mut iter = records.iter().map(|r| u128::from(r.seq_num));
        let Some(first) = iter.next() else {
            return Self::Many(Arc::from([]));
        };
        let mut start = first;
        let mut end = first + 1;
        let mut ranges: Option<Vec<Range<u128>>> = None;
        for seq in iter {
            if seq == end {
                end += 1;
            } else {
                let vec = ranges.get_or_insert_with(|| Vec::with_capacity(2));
                vec.push(start..end);
                start = seq;
                end = seq + 1;
            }
        }
        match ranges {
            None => Self::Single(start..end),
            Some(mut vec) => {
                vec.push(start..end);
                Self::Many(Arc::from(vec))
            }
        }
    }

    fn from_ranges(ranges: impl IntoIterator<Item = Range<u128>>) -> (Self, usize) {
        let mut iter = ranges.into_iter().filter_map(|r| {
            let end = r.end.min(MAX_SEQ_NUM_END);
            (r.start < end).then_some(r.start..end)
        });
        let Some(first) = iter.next() else {
            return (Self::Many(Arc::from([])), 0);
        };
        let mut total = (first.end - first.start).min(usize::MAX as u128) as usize;
        let Some(second) = iter.next() else {
            return (Self::Single(first), total);
        };
        total = total.saturating_add((second.end - second.start).min(usize::MAX as u128) as usize);
        let mut vec = Vec::with_capacity(2 + iter.size_hint().0);
        vec.push(first);
        vec.push(second);
        for r in iter {
            total = total.saturating_add((r.end - r.start).min(usize::MAX as u128) as usize);
            vec.push(r);
        }
        (Self::Many(Arc::from(vec)), total)
    }

    fn as_slice(&self) -> &[Range<u128>] {
        match self {
            Self::Single(single) => std::slice::from_ref(single),
            Self::Many(many) => many,
        }
    }
}

impl PartialEq for SeqNumRanges {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for SeqNumRanges {}

/// Monotonic delivery timing event emitted once per decoded non-empty read batch by
/// [`TimingConfig::with_on_read`].
///
/// [`received_at`](Self::received_at) comes from the same [`tokio::time::Instant`] clock as
/// [`AppendTimingEvent`], enabling clock-skew-free same-process end-to-end latency correlation.
///
/// `ReadTimingEvent` is cheaply [`Clone`]able, `Send`, `Sync`, and `'static`.
#[derive(Clone, PartialEq, Eq)]
pub struct ReadTimingEvent {
    operation: &'static str,
    basin: BasinName,
    stream: StreamName,
    seq_num_ranges: SeqNumRanges,
    num_records: usize,
    metered_bytes: usize,
    attempt: u32,
    received_at: Instant,
}

impl ReadTimingEvent {
    /// Construct a [`ReadTimingEvent`] covering the contiguous half-open range
    /// `start_seq_num..(start_seq_num + num_records)` (clamped to `..=u64::MAX` so `num_records()`
    /// always matches the covered sequence numbers) with `attempt == 1`.
    ///
    /// Chain [`with_seq_num_ranges`](Self::with_seq_num_ranges) and
    /// [`with_attempt`](Self::with_attempt) as needed.
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(
        operation: &'static str,
        basin: BasinName,
        stream: StreamName,
        start_seq_num: u64,
        num_records: usize,
        metered_bytes: usize,
        received_at: Instant,
    ) -> Self {
        let start = u128::from(start_seq_num);
        let end = start
            .saturating_add(num_records as u128)
            .min(MAX_SEQ_NUM_END);
        let (seq_num_ranges, num_records) = if start < end {
            (SeqNumRanges::Single(start..end), (end - start) as usize)
        } else {
            (SeqNumRanges::Many(Arc::from([])), 0)
        };
        Self {
            operation,
            basin,
            stream,
            seq_num_ranges,
            num_records,
            metered_bytes,
            attempt: 1,
            received_at,
        }
    }

    /// Override `seq_num_ranges` (for sparse batches) on this timing event fixture, clamping
    /// endpoints to the valid `u64` sequence-number domain, dropping empty ranges, and updating
    /// `num_records()` to match the covered range lengths.
    #[must_use]
    pub fn with_seq_num_ranges(mut self, ranges: impl IntoIterator<Item = Range<u128>>) -> Self {
        let (seq_num_ranges, num_records) = SeqNumRanges::from_ranges(ranges);
        self.seq_num_ranges = seq_num_ranges;
        self.num_records = num_records;
        self
    }

    /// Override `attempt` on this timing event fixture.
    #[must_use]
    pub fn with_attempt(mut self, attempt: u32) -> Self {
        self.attempt = attempt;
        self
    }

    pub(crate) fn from_batch(
        operation: &'static str,
        basin: BasinName,
        stream: StreamName,
        batch: &ReadBatch,
        metered_bytes: usize,
        attempt: u32,
        received_at: Instant,
    ) -> Self {
        Self {
            operation,
            basin,
            stream,
            seq_num_ranges: SeqNumRanges::from_records(&batch.records),
            num_records: batch.records.len(),
            metered_bytes,
            attempt,
            received_at,
        }
    }

    /// Operation name that delivered this batch (`"read"`, `"read_session"`, or
    /// `"read_batch_session"`).
    #[must_use]
    pub fn operation(&self) -> &'static str {
        self.operation
    }

    /// Basin name for this read.
    #[must_use]
    pub fn basin(&self) -> &BasinName {
        &self.basin
    }

    /// Stream name for this read.
    #[must_use]
    pub fn stream(&self) -> &StreamName {
        &self.stream
    }

    /// Ordered, maximal contiguous half-open `[start, end)` ranges covering the sequence numbers
    /// delivered in this batch (normally a single range).
    ///
    /// Endpoints use `u128` so an exclusive upper bound remains representable even if a unary
    /// [`S2Stream::read`](crate::S2Stream::read) returns a record with `seq_num == u64::MAX`.
    /// Use [`seq_nums`](Self::seq_nums) to iterate delivered sequence numbers directly as `u64`.
    #[must_use]
    pub fn seq_num_ranges(&self) -> &[Range<u128>] {
        self.seq_num_ranges.as_slice()
    }

    /// Iterate over every sequence number delivered in this batch in order as `u64`.
    pub fn seq_nums(&self) -> impl Iterator<Item = u64> + '_ {
        self.seq_num_ranges()
            .iter()
            .flat_map(|r| r.start..r.end.min(MAX_SEQ_NUM_END))
            .map(|seq| seq as u64)
    }

    /// Number of records in the batch (`>= 1`).
    #[must_use]
    pub fn num_records(&self) -> usize {
        self.num_records
    }

    /// Total metered bytes of the batch.
    #[must_use]
    pub fn metered_bytes(&self) -> usize {
        self.metered_bytes
    }

    /// 1-based attempt number that delivered this batch, captured before the session retry budget
    /// resets (`> 1` on the first batch delivered after one or more retries).
    #[must_use]
    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Monotonic instant when the batch finished decoding (and passed session validation on
    /// [`ReadSession`](crate::session::ReadSession) /
    /// [`ReadBatchSession`](crate::session::ReadBatchSession)).
    #[must_use]
    pub fn received_at(&self) -> Instant {
        self.received_at
    }
}

impl fmt::Debug for ReadTimingEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadTimingEvent")
            .field("operation", &self.operation)
            .field("basin", &self.basin.as_ref())
            .field("stream", &self.stream.as_ref())
            .field("seq_num_ranges", &self.seq_num_ranges.as_slice())
            .field("num_records", &self.num_records)
            .field("metered_bytes", &self.metered_bytes)
            .field("attempt", &self.attempt)
            .field("received_at", &self.received_at)
            .finish()
    }
}

pub(crate) type OnReadCallback = Arc<dyn Fn(&ReadTimingEvent) + Send + Sync>;

#[derive(Default)]
enum CallbackSlot<F: ?Sized> {
    #[default]
    Inherit,
    Disabled,
    Enabled(Arc<F>),
}

impl<F: ?Sized> Clone for CallbackSlot<F> {
    fn clone(&self) -> Self {
        match self {
            Self::Inherit => Self::Inherit,
            Self::Disabled => Self::Disabled,
            Self::Enabled(cb) => Self::Enabled(Arc::clone(cb)),
        }
    }
}

impl<F: ?Sized> CallbackSlot<F> {
    fn inherit(self, parent: &Self) -> Self {
        match self {
            Self::Inherit => parent.clone(),
            other => other,
        }
    }

    fn as_ref(&self) -> Option<&Arc<F>> {
        match self {
            Self::Enabled(cb) => Some(cb),
            Self::Inherit | Self::Disabled => None,
        }
    }

    fn debug_label(&self) -> Option<&'static str> {
        match self {
            Self::Inherit => None,
            Self::Disabled => Some("disabled"),
            Self::Enabled(_) => Some(".."),
        }
    }
}

/// Opt-in synchronous timing observer configuration for append and read operations.
///
/// Configured on [`S2Config::with_timing`](crate::types::S2Config::with_timing) or overridden on
/// derived handles via [`S2::with_timing`](crate::S2::with_timing),
/// [`S2Basin::with_timing`](crate::S2Basin::with_timing), or
/// [`S2Stream::with_timing`](crate::S2Stream::with_timing) while sharing the parent client's
/// HTTP/2 connection pool and [`S2::close`](crate::S2::close) lifecycle.
///
/// Callbacks left unset inherit from the parent handle, setting a callback replaces (never
/// chains) any inherited callback, and [`without_on_append`](Self::without_on_append) /
/// [`without_on_read`](Self::without_on_read) suppress an inherited callback without reading
/// timing clocks or allocating per-batch timing state.
#[derive(Default, Clone)]
#[must_use]
pub struct TimingConfig {
    on_append: CallbackSlot<dyn Fn(&AppendTimingEvent) + Send + Sync>,
    on_read: CallbackSlot<dyn Fn(&ReadTimingEvent) + Send + Sync>,
}

impl fmt::Debug for TimingConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TimingConfig")
            .field("on_append", &self.on_append.debug_label())
            .field("on_read", &self.on_read.debug_label())
            .finish()
    }
}

impl TimingConfig {
    /// Create a new [`TimingConfig`] with both callbacks left unset (inheriting from a parent
    /// handle, or disabled at the root).
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a synchronous callback invoked once per durably acknowledged logical batch
    /// ([`S2Stream::append`](crate::S2Stream::append),
    /// [`AppendSession`](crate::session::AppendSession), or
    /// [`Producer`](crate::producer::Producer)).
    ///
    /// Replaces (never chains) any parent callback when set on a derived handle. Within a session,
    /// callbacks run inline and serially in acknowledgement order after committing session state
    /// and before settling tickets, `flush()`, or `close()`, with no internal SDK locks held.
    /// Callbacks should remain fast and non-blocking:
    /// - Inspecting `state()` or calling `abort()` / [`S2::close`](crate::S2::close) is safe and
    ///   cannot undo the committed acknowledgement. Because `close()` returns a lazy future, to
    ///   initiate graceful close from inside a callback without deadlocking the session worker,
    ///   spawn it on a task or poll it once non-blockingly (`now_or_never()`) rather than awaiting
    ///   completion inline; blocking on `close()`, `flush()`, or a ticket would deadlock.
    /// - Never invoked for failed or aborted appends.
    /// - Unwinding panics are caught and ignored (logged at `debug` level; the process panic hook
    ///   still runs before unwinding is caught, and panics cannot be caught under `panic =
    ///   "abort"`).
    pub fn with_on_append(
        self,
        callback: impl Fn(&AppendTimingEvent) + Send + Sync + 'static,
    ) -> Self {
        Self {
            on_append: CallbackSlot::Enabled(Arc::new(callback)),
            ..self
        }
    }

    /// Suppress any inherited append timing callback on a derived handle without reading timing
    /// clocks or allocating per-batch timing state.
    pub fn without_on_append(self) -> Self {
        Self {
            on_append: CallbackSlot::Disabled,
            ..self
        }
    }

    /// Register a synchronous callback invoked once per decoded non-empty read batch
    /// ([`S2Stream::read`](crate::S2Stream::read),
    /// [`ReadSession`](crate::session::ReadSession), or
    /// [`ReadBatchSession`](crate::session::ReadBatchSession)).
    ///
    /// Replaces (never chains) any parent callback when set on a derived handle. On sessions,
    /// runs inline once per non-empty batch after the atomic session state update for that batch
    /// (or its first record) and before returning the item to iteration, with no internal SDK
    /// locks held. Heartbeats carrying no records and failed/aborted reads do not invoke
    /// `on_read`. Unwinding panics are caught and ignored (logged at `debug` level).
    pub fn with_on_read(self, callback: impl Fn(&ReadTimingEvent) + Send + Sync + 'static) -> Self {
        Self {
            on_read: CallbackSlot::Enabled(Arc::new(callback)),
            ..self
        }
    }

    /// Suppress any inherited read timing callback on a derived handle without reading timing
    /// clocks.
    pub fn without_on_read(self) -> Self {
        Self {
            on_read: CallbackSlot::Disabled,
            ..self
        }
    }

    /// Fill callbacks left unset here from `parent`.
    pub(crate) fn inherit(self, parent: &Self) -> Self {
        Self {
            on_append: self.on_append.inherit(&parent.on_append),
            on_read: self.on_read.inherit(&parent.on_read),
        }
    }

    pub(crate) fn has_on_append(&self) -> bool {
        self.on_append.as_ref().is_some()
    }

    pub(crate) fn has_on_read(&self) -> bool {
        self.on_read.as_ref().is_some()
    }

    pub(crate) fn on_read_callback(&self) -> Option<OnReadCallback> {
        self.on_read.as_ref().cloned()
    }

    pub(crate) fn notify_append(&self, make_event: impl FnOnce() -> AppendTimingEvent) {
        let Some(callback) = self.on_append.as_ref() else {
            return;
        };
        let event = make_event();
        if run_callback_isolated(|| callback(&event)) {
            tracing::debug!(
                op = event.operation(),
                basin = %event.basin(),
                stream = %event.stream(),
                "on_append callback panicked; ignoring"
            );
        }
    }

    pub(crate) fn notify_read(&self, make_event: impl FnOnce() -> ReadTimingEvent) {
        let Some(callback) = self.on_read.as_ref() else {
            return;
        };
        invoke_on_read(callback, &make_event());
    }
}

pub(crate) fn invoke_on_read(callback: &OnReadCallback, event: &ReadTimingEvent) {
    if run_callback_isolated(|| callback(event)) {
        tracing::debug!(
            op = event.operation(),
            basin = %event.basin(),
            stream = %event.stream(),
            "on_read callback panicked; ignoring"
        );
    }
}

/// Monotonic lifecycle timer for one logical append batch (used on unary `append()`,
/// `AppendSession`, and `Producer`).
pub(crate) struct AppendTimer {
    submitted_at: Instant,
    accepted_at: Instant,
    first_sent_at: Option<Instant>,
    sent_at: Option<Instant>,
    send_attempts: u32,
}

impl AppendTimer {
    pub(crate) fn new(submitted_at: Instant, accepted_at: Instant) -> Self {
        Self {
            submitted_at,
            accepted_at,
            first_sent_at: None,
            sent_at: None,
            send_attempts: 0,
        }
    }

    pub(crate) fn record_send_at(&mut self, at: Instant) {
        self.first_sent_at.get_or_insert(at);
        self.sent_at = Some(at);
        self.send_attempts = self.send_attempts.saturating_add(1);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn into_event(
        self,
        operation: &'static str,
        basin: BasinName,
        stream: StreamName,
        ack: AppendAck,
        metered_bytes: usize,
        num_records: usize,
        acked_at: Instant,
        records: Option<Arc<[RecordTiming]>>,
    ) -> AppendTimingEvent {
        debug_assert!(
            self.send_attempts > 0,
            "append settled without recording a transport send"
        );
        let first_sent_at = self.first_sent_at.unwrap_or(self.accepted_at);
        let sent_at = self.sent_at.unwrap_or(first_sent_at);
        AppendTimingEvent::from_parts(
            operation,
            basin,
            stream,
            ack,
            metered_bytes,
            num_records,
            self.submitted_at,
            self.accepted_at,
            first_sent_at,
            sent_at,
            acked_at,
            self.send_attempts.max(1),
            records,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Header, StreamPosition};

    fn assert_clone_send_sync_static<T: Clone + Send + Sync + 'static>() {}

    #[test]
    fn timing_events_are_clone_send_sync_static() {
        assert_clone_send_sync_static::<RecordTiming>();
        assert_clone_send_sync_static::<AppendTimingEvent>();
        assert_clone_send_sync_static::<ReadTimingEvent>();
        assert_clone_send_sync_static::<TimingConfig>();
    }

    #[test]
    fn seq_num_ranges_coalesce_contiguous_preserve_gaps_and_handle_u64_max() {
        let make = |seqs: &[u64]| -> Vec<SequencedRecord> {
            seqs.iter()
                .map(|&seq_num| SequencedRecord::new(seq_num, "", Vec::<Header>::new(), 1))
                .collect()
        };

        let contiguous = SeqNumRanges::from_records(&make(&[10, 11, 12]));
        assert!(matches!(contiguous, SeqNumRanges::Single(_)));
        assert_eq!(contiguous.as_slice(), std::slice::from_ref(&(10..13)));

        let sparse_a = SeqNumRanges::from_records(&make(&[10, 12, 13]));
        let sparse_b = SeqNumRanges::from_records(&make(&[10, 11, 13]));
        assert_eq!(sparse_a.as_slice(), &[10..11, 12..14]);
        assert_eq!(sparse_b.as_slice(), &[10..12, 13..14]);
        assert_ne!(sparse_a, sparse_b);

        // Unary reads can observe `u64::MAX` without overflow or empty ranges.
        let max_single = ReadBatch::new(make(&[u64::MAX]), None);
        let ev_max_single = ReadTimingEvent::from_batch(
            "read",
            "test-basin".parse().unwrap(),
            "test-stream".parse().unwrap(),
            &max_single,
            max_single.metered_bytes(),
            1,
            Instant::now(),
        );
        let max_u128 = u128::from(u64::MAX);
        assert_eq!(
            ev_max_single.seq_num_ranges(),
            std::slice::from_ref(&(max_u128..(max_u128 + 1)))
        );
        assert_eq!(ev_max_single.num_records(), 1);
        assert_eq!(ev_max_single.seq_nums().collect::<Vec<_>>(), vec![u64::MAX]);

        let max_pair = ReadBatch::new(make(&[u64::MAX - 1, u64::MAX]), None);
        let ev_max_pair = ReadTimingEvent::from_batch(
            "read",
            "test-basin".parse().unwrap(),
            "test-stream".parse().unwrap(),
            &max_pair,
            max_pair.metered_bytes(),
            1,
            Instant::now(),
        );
        assert_eq!(
            ev_max_pair.seq_num_ranges(),
            std::slice::from_ref(&((max_u128 - 1)..(max_u128 + 1)))
        );
        assert_eq!(ev_max_pair.num_records(), 2);
        assert_eq!(
            ev_max_pair.seq_nums().collect::<Vec<_>>(),
            vec![u64::MAX - 1, u64::MAX]
        );
    }

    #[test]
    fn timing_event_fixture_constructors_and_panic_on_drop_isolation() {
        let now = Instant::now();
        let basin: BasinName = "test-basin".parse().unwrap();
        let stream: StreamName = "test-stream".parse().unwrap();
        let ack = AppendAck::new(
            StreamPosition::new(5, 100),
            StreamPosition::new(6, 100),
            StreamPosition::new(6, 100),
        );
        let a_ev =
            AppendTimingEvent::new("producer", basin.clone(), stream.clone(), ack, 12, 1, now)
                .with_send_attempts(2)
                .with_records([RecordTiming::new(5, now, now)]);
        assert_eq!(a_ev.send_attempts(), 2);
        assert_eq!(a_ev.records().unwrap().len(), 1);

        let r_ev = ReadTimingEvent::new(
            "read_session",
            basin.clone(),
            stream.clone(),
            10,
            1,
            42,
            now,
        )
        .with_seq_num_ranges([10..11, 12..14])
        .with_attempt(3);
        assert_eq!(r_ev.attempt(), 3);
        assert_eq!(r_ev.num_records(), 3);
        assert_eq!(r_ev.seq_nums().collect::<Vec<_>>(), vec![10, 12, 13]);

        // Clamping preserves consistency between seq_num_ranges, num_records, and seq_nums.
        let clamped_new =
            ReadTimingEvent::new("read", basin.clone(), stream.clone(), u64::MAX, 3, 12, now);
        assert_eq!(clamped_new.num_records(), 1);
        assert_eq!(clamped_new.seq_nums().collect::<Vec<_>>(), vec![u64::MAX]);

        let clamped_ranges = ReadTimingEvent::new("read", basin, stream, 0, 0, 12, now)
            .with_seq_num_ranges([
                5..5,
                u128::from(u64::MAX)..(u128::from(u64::MAX) + 100),
                (u128::from(u64::MAX) + 5)..(u128::from(u64::MAX) + 50),
            ]);
        assert_eq!(clamped_ranges.num_records(), 1);
        assert_eq!(
            clamped_ranges.seq_nums().collect::<Vec<_>>(),
            vec![u64::MAX]
        );

        struct PanicOnDrop;
        impl Drop for PanicOnDrop {
            fn drop(&mut self) {
                panic!("destructor boom");
            }
        }
        assert!(run_callback_isolated(|| std::panic::panic_any(PanicOnDrop)));
    }

    #[test]
    fn timing_config_inheritance_replacement_and_suppression() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let a_hits = Arc::new(AtomicUsize::new(0));
        let b_hits = Arc::new(AtomicUsize::new(0));
        let r_hits = Arc::new(AtomicUsize::new(0));

        let parent = TimingConfig::new()
            .with_on_append({
                let hits = Arc::clone(&a_hits);
                move |_| {
                    hits.fetch_add(1, Ordering::SeqCst);
                }
            })
            .with_on_read({
                let hits = Arc::clone(&r_hits);
                move |_| {
                    hits.fetch_add(1, Ordering::SeqCst);
                }
            });
        assert!(format!("{parent:?}").contains("on_append: Some(\"..\")"));
        assert!(format!("{parent:?}").contains("on_read: Some(\"..\")"));

        // Inherit both.
        let inherited = TimingConfig::new().inherit(&parent);
        assert!(inherited.has_on_append());
        assert!(inherited.has_on_read());

        // Replace append only; read inherited.
        let replaced = TimingConfig::new()
            .with_on_append({
                let hits = Arc::clone(&b_hits);
                move |_| {
                    hits.fetch_add(1, Ordering::SeqCst);
                }
            })
            .inherit(&parent);
        assert!(replaced.has_on_append());
        assert!(replaced.has_on_read());

        // Suppress append only; read still inherited, and grandchildren stay suppressed.
        let suppressed = TimingConfig::new().without_on_append().inherit(&parent);
        assert!(!suppressed.has_on_append());
        assert!(suppressed.has_on_read());
        assert!(format!("{suppressed:?}").contains("on_append: Some(\"disabled\")"));

        let grandchild = TimingConfig::new().inherit(&suppressed);
        assert!(!grandchild.has_on_append());
        assert!(grandchild.has_on_read());

        let now = Instant::now();
        let make_append = || {
            let mut timer = AppendTimer::new(now, now);
            timer.record_send_at(now);
            timer.into_event(
                "append",
                "test-basin".parse().unwrap(),
                "test-stream".parse().unwrap(),
                AppendAck::new(
                    StreamPosition::new(0, 1),
                    StreamPosition::new(1, 1),
                    StreamPosition::new(1, 1),
                ),
                10,
                1,
                now,
                None,
            )
        };
        inherited.notify_append(make_append);
        replaced.notify_append(make_append);
        suppressed.notify_append(make_append);
        grandchild.notify_append(make_append);
        assert_eq!(a_hits.load(Ordering::SeqCst), 1);
        assert_eq!(b_hits.load(Ordering::SeqCst), 1);
    }
}
