use std::{fmt, hash::Hash, ops::Deref, str::FromStr};

use bytes::Bytes;
use rand::RngExt;
use s2_api::v1 as api;
use s2_common::record::MAX_FENCING_TOKEN_LENGTH;

use super::{RECORD_BATCH_MAX, ReadRetryPolicy, StreamConfig};
use crate::error::{ProtocolError, ValidationError};

/// Token for fencing appends to a stream.
///
/// **Note:** It must not exceed 36 bytes in length.
///
/// See [`CommandRecord::fence`] and [`AppendInput::fencing_token`].
#[derive(Debug, Default, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FencingToken(String);

impl FencingToken {
    pub(crate) fn from_server(value: String) -> Self {
        Self(value)
    }

    pub(crate) fn validate(&self) -> Result<(), ValidationError> {
        Self::validate_len(self.0.len())
    }

    pub(crate) fn validate_len(len: usize) -> Result<(), ValidationError> {
        if len > MAX_FENCING_TOKEN_LENGTH {
            return Err(ValidationError::new(format!(
                "fencing token exceeds {MAX_FENCING_TOKEN_LENGTH} bytes in length",
            )));
        }
        Ok(())
    }

    /// Generate a random alphanumeric fencing token of `n` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `n` exceeds `36`.
    pub fn generate(n: usize) -> Result<Self, ValidationError> {
        Self::validate_len(n)?;
        Ok(Self(
            rand::rng()
                .sample_iter(&rand::distr::Alphanumeric)
                .take(n)
                .map(char::from)
                .collect(),
        ))
    }
}

impl FromStr for FencingToken {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::validate_len(s.len())?;
        Ok(FencingToken(s.to_string()))
    }
}

impl TryFrom<&str> for FencingToken {
    type Error = ValidationError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl TryFrom<String> for FencingToken {
    type Error = ValidationError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::validate_len(s.len())?;
        Ok(Self(s))
    }
}

impl From<FencingToken> for String {
    fn from(value: FencingToken) -> Self {
        value.0
    }
}

impl AsRef<str> for FencingToken {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FencingToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Deref for FencingToken {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// A position in a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamPosition {
    /// Sequence number assigned by the service.
    pub seq_num: u64,
    /// Timestamp. When assigned by the service, represents milliseconds since Unix epoch.
    /// User-specified timestamps are passed through as-is.
    pub timestamp: u64,
}

impl StreamPosition {
    /// Construct a stream position.
    #[must_use]
    pub fn new(seq_num: u64, timestamp: u64) -> Self {
        Self { seq_num, timestamp }
    }

    pub(crate) fn from_proto(value: api::stream::proto::StreamPosition) -> Self {
        Self {
            seq_num: value.seq_num,
            timestamp: value.timestamp,
        }
    }

    pub(crate) fn from_api(value: api::stream::StreamPosition) -> Self {
        Self {
            seq_num: value.seq_num,
            timestamp: value.timestamp,
        }
    }
}

impl fmt::Display for StreamPosition {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "seq_num={}, timestamp={}", self.seq_num, self.timestamp)
    }
}

/// A name-value pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub struct Header {
    /// Name.
    pub name: Bytes,
    /// Value.
    pub value: Bytes,
}

impl Header {
    /// Create a new [`Header`] with the given name and value.
    pub fn new(name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }

    pub(crate) fn into_proto(self) -> api::stream::proto::Header {
        api::stream::proto::Header {
            name: self.name,
            value: self.value,
        }
    }

    pub(crate) fn from_proto(value: api::stream::proto::Header) -> Self {
        Self {
            name: value.name,
            value: value.value,
        }
    }
}

fn record_metered_bytes(headers: &[Header], body: &[u8]) -> usize {
    let mut total = 8usize.saturating_add(headers.len().saturating_mul(2));
    for h in headers {
        total = total
            .saturating_add(h.name.len())
            .saturating_add(h.value.len());
    }
    total.saturating_add(body.len())
}

/// A record to append.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub struct AppendRecord {
    body: Bytes,
    headers: Vec<Header>,
    timestamp: Option<u64>,
}

impl AppendRecord {
    /// Create a new [`AppendRecord`] with the given record body.
    ///
    /// Size and command constraints (`1 MiB` metered limit, `36`-byte fencing token limit) are
    /// validated when the record is appended or submitted (`A2`).
    pub fn new(body: impl Into<Bytes>) -> Self {
        Self {
            body: body.into(),
            headers: Vec::default(),
            timestamp: None,
        }
    }

    /// Return the body of this record.
    #[must_use]
    pub fn body(&self) -> &Bytes {
        &self.body
    }

    /// Return the headers of this record.
    #[must_use]
    pub fn headers(&self) -> &[Header] {
        &self.headers
    }

    /// Return the timestamp of this record, if set.
    #[must_use]
    pub fn timestamp(&self) -> Option<u64> {
        self.timestamp
    }

    /// Return the metered byte size of this record.
    ///
    /// Computed as `8 + 2 * headers.len() + sum(name.len() + value.len()) + body.len()`.
    /// Use this size when reserving capacity on an
    /// [`AppendSession`](crate::append_session::AppendSession) or
    /// [`Producer`](crate::producer::Producer).
    #[must_use]
    pub fn metered_bytes(&self) -> usize {
        record_metered_bytes(&self.headers, &self.body)
    }

    /// Set the headers for this record.
    pub fn with_headers(self, headers: impl IntoIterator<Item = Header>) -> Self {
        Self {
            headers: headers.into_iter().collect(),
            ..self
        }
    }

    /// Set the timestamp for this record.
    ///
    /// Precise semantics depend on [`StreamConfig::timestamping`].
    pub fn with_timestamp(self, timestamp: u64) -> Self {
        Self {
            timestamp: Some(timestamp),
            ..self
        }
    }

    /// Validate this record against the protocol record limits (`A2`).
    ///
    /// [`S2Stream::append`](crate::S2Stream::append),
    /// [`AppendSession::submit`](crate::append_session::AppendSession::submit),
    /// [`Producer::submit`](crate::producer::Producer::submit), and the standalone batchers in
    /// [`batching`](crate::batching) call this automatically. Calling `validate()` directly lets
    /// callers reject oversized records or invalid fence commands before doing pre-write work.
    ///
    /// Note that this checks the protocol `1 MiB` ceiling; a
    /// [`Producer`](crate::producer::Producer), [`Batcher`](crate::batching::Batcher),
    /// [`BatchIter`](crate::batching::BatchIter), or
    /// [`BatchAccumulator`](crate::batching::BatchAccumulator) configured with a smaller
    /// `max_batch_bytes` limit can still reject a smaller record.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if the record's metered size exceeds `1 MiB` or if it is a
    /// fence command record whose body exceeds `36` bytes.
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.validate_for_write().map(|_| ())
    }

    pub(crate) fn validate_fence_command(&self) -> Result<(), ValidationError> {
        if self.headers.len() == 1
            && self.headers[0].name.is_empty()
            && self.headers[0].value.as_ref() == CommandRecord::FENCE
        {
            FencingToken::validate_len(self.body.len())?;
        }
        Ok(())
    }

    pub(crate) fn validate_for_write(&self) -> Result<usize, ValidationError> {
        let metered_bytes = self.metered_bytes();
        if metered_bytes > RECORD_BATCH_MAX.bytes {
            return Err(ValidationError::new(format!(
                "record size in metered bytes ({metered_bytes}) exceeds {}",
                RECORD_BATCH_MAX.bytes
            )));
        }
        self.validate_fence_command()?;
        Ok(metered_bytes)
    }

    pub(crate) fn into_proto(self) -> api::stream::proto::AppendRecord {
        api::stream::proto::AppendRecord {
            timestamp: self.timestamp,
            headers: self.headers.into_iter().map(Header::into_proto).collect(),
            body: self.body,
        }
    }
}

/// Command to signal an operation on a stream.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Command {
    /// Fence operation.
    Fence {
        /// Fencing token.
        fencing_token: FencingToken,
    },
    /// Trim operation.
    Trim {
        /// Trim point.
        trim_point: u64,
    },
}

/// Command record for signaling operations to the service.
///
/// See [here](https://s2.dev/docs/rest/records/overview#command-records) for more information.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub struct CommandRecord {
    command: Command,
    timestamp: Option<u64>,
}

impl CommandRecord {
    const FENCE: &[u8] = b"fence";
    const TRIM: &[u8] = b"trim";

    /// Create a command record from a [`Command`].
    pub fn new(command: Command) -> Self {
        Self {
            command,
            timestamp: None,
        }
    }

    /// Create a fence command record with the given fencing token.
    ///
    /// Fencing is strongly consistent, and subsequent appends that specify a
    /// fencing token will fail if it does not match.
    pub fn fence(fencing_token: FencingToken) -> Self {
        Self::new(Command::Fence { fencing_token })
    }

    /// Create a trim command record with the given trim point.
    ///
    /// Trim point is the desired earliest sequence number for the stream.
    ///
    /// Trimming is eventually consistent, and trimmed records may be visible
    /// for a brief period.
    pub fn trim(trim_point: u64) -> Self {
        Self::new(Command::Trim { trim_point })
    }

    /// Return the command carried by this record.
    #[must_use]
    pub fn command(&self) -> &Command {
        &self.command
    }

    /// Return the timestamp of this record, if set.
    #[must_use]
    pub fn timestamp(&self) -> Option<u64> {
        self.timestamp
    }

    /// Return the metered byte size of this command record.
    #[must_use]
    pub fn metered_bytes(&self) -> usize {
        // 8 (record overhead) + 2 * 1 (one header) + 0 (empty header name) + header value + body
        match &self.command {
            Command::Fence { fencing_token } => 10 + Self::FENCE.len() + fencing_token.len(),
            Command::Trim { .. } => 10 + Self::TRIM.len() + 8,
        }
    }

    /// Set the timestamp for this record.
    pub fn with_timestamp(self, timestamp: u64) -> Self {
        Self {
            timestamp: Some(timestamp),
            ..self
        }
    }
}

impl From<Command> for CommandRecord {
    fn from(command: Command) -> Self {
        Self::new(command)
    }
}

impl From<CommandRecord> for AppendRecord {
    fn from(value: CommandRecord) -> Self {
        let (header_value, body) = match value.command {
            Command::Fence { fencing_token } => {
                // Only transfer ownership zero-copy when tightly sized; `Bytes::from(String)`
                // would otherwise retain arbitrary spare capacity and allocate a `Shared` header.
                let body = if fencing_token.0.len() == fencing_token.0.capacity() {
                    Bytes::from(fencing_token.0)
                } else {
                    Bytes::copy_from_slice(fencing_token.as_bytes())
                };
                (CommandRecord::FENCE, body)
            }
            Command::Trim { trim_point } => (
                CommandRecord::TRIM,
                Bytes::copy_from_slice(&trim_point.to_be_bytes()),
            ),
        };
        Self {
            body,
            headers: vec![Header::new("", header_value)],
            timestamp: value.timestamp,
        }
    }
}

/// Input for [`append`](crate::S2Stream::append),
/// [`append_with_stream_config`](crate::S2Stream::append_with_stream_config), and
/// [`AppendSession::submit`](crate::append_session::AppendSession::submit).
///
/// A valid batch contains between `1` and `1000` records with a total metered size not exceeding
/// `1 MiB` (`A2`). Validation is performed when the input is passed to an append operation (or
/// eagerly via [`AppendInput::validate`]).
///
/// See [`BatchAccumulator`](crate::batching::BatchAccumulator) for building suitably-sized
/// batches imperatively, [`BatchIter`](crate::batching::BatchIter) /
/// [`batch_iter`](crate::batching::batch_iter) for iterators, and
/// [`Batcher`](crate::batching::Batcher) for async record streams.
#[derive(Clone)]
#[must_use]
pub struct AppendInput {
    records: Vec<AppendRecord>,
    metered_bytes: usize,
    match_seq_num: Option<u64>,
    fencing_token: Option<FencingToken>,
    /// True when `records` and `metered_bytes` were produced by a validated batching source
    /// (`BatchAccumulator`, `BatchIter`, `TryBatchIter`, `Batcher`, `TryBatcher`, or
    /// `ProducerBatcher`).
    records_validated: bool,
}

impl PartialEq for AppendInput {
    fn eq(&self, other: &Self) -> bool {
        self.records == other.records
            && self.match_seq_num == other.match_seq_num
            && self.fencing_token == other.fencing_token
    }
}

impl Eq for AppendInput {}

impl Hash for AppendInput {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.records.hash(state);
        self.match_seq_num.hash(state);
        self.fencing_token.hash(state);
    }
}

impl fmt::Debug for AppendInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppendInput")
            .field("records", &self.records)
            .field("match_seq_num", &self.match_seq_num)
            .field("fencing_token", &self.fencing_token)
            .finish()
    }
}

impl AppendInput {
    pub(crate) fn from_parts(records: Vec<AppendRecord>, metered_bytes: usize) -> Self {
        Self {
            records,
            metered_bytes,
            match_seq_num: None,
            fencing_token: None,
            records_validated: false,
        }
    }

    pub(crate) fn from_validated_parts(records: Vec<AppendRecord>, metered_bytes: usize) -> Self {
        debug_assert!(!records.is_empty());
        debug_assert!(records.len() <= RECORD_BATCH_MAX.count);
        debug_assert!(metered_bytes <= RECORD_BATCH_MAX.bytes);
        Self {
            records,
            metered_bytes,
            match_seq_num: None,
            fencing_token: None,
            records_validated: true,
        }
    }

    /// Create a new [`AppendInput`] from an iterator of records (such as an array, [`Vec`], or
    /// iterator of [`AppendRecord`] or [`CommandRecord`]).
    ///
    /// Consumes the entire iterator eagerly into memory; to accumulate a single suitably-sized
    /// batch use [`BatchAccumulator`](crate::batching::BatchAccumulator), for large finite
    /// iterators use [`BatchIter`](crate::batching::BatchIter) or
    /// [`batch_iter`](crate::batching::batch_iter), and for unbounded record streams use
    /// [`Batcher`](crate::batching::Batcher) or [`Producer`](crate::producer::Producer). If you
    /// already have a `Vec<AppendRecord>`, [`AppendInput::from`] reuses its allocation directly.
    ///
    /// For a single record, you can also use [`AppendInput::from`] or pass an [`AppendRecord`] or
    /// [`CommandRecord`] directly to [`S2Stream::append`](crate::S2Stream::append) and
    /// [`AppendSession::submit`](crate::append_session::AppendSession::submit).
    pub fn new<I, R>(records: I) -> Self
    where
        I: IntoIterator<Item = R>,
        R: Into<AppendRecord>,
    {
        let iter = records.into_iter();
        let cap = iter.size_hint().0.min(RECORD_BATCH_MAX.count);
        let mut records = Vec::with_capacity(cap);
        let mut metered_bytes = 0usize;
        for record in iter {
            let record = record.into();
            metered_bytes = metered_bytes.saturating_add(record.metered_bytes());
            records.push(record);
        }
        Self::from_parts(records, metered_bytes)
    }

    /// Return the records to append atomically.
    #[must_use]
    pub fn records(&self) -> &[AppendRecord] {
        &self.records
    }

    /// Return the expected sequence number for the first record in the batch, if set.
    #[must_use]
    pub fn match_seq_num(&self) -> Option<u64> {
        self.match_seq_num
    }

    /// Return the fencing token to match against the stream's current fencing token, if set.
    #[must_use]
    pub fn fencing_token(&self) -> Option<&FencingToken> {
        self.fencing_token.as_ref()
    }

    /// Return the total metered byte size of the records in this input.
    #[must_use]
    pub fn metered_bytes(&self) -> usize {
        self.metered_bytes
    }

    /// Validate this append input against protocol batch and record limits (`A2`).
    ///
    /// [`S2Stream::append`](crate::S2Stream::append),
    /// [`S2Stream::append_with_stream_config`](crate::S2Stream::append_with_stream_config), and
    /// [`AppendSession::submit`](crate::append_session::AppendSession::submit) call this
    /// automatically. Calling `validate()` directly lets callers reject invalid batches before
    /// doing pre-write work.
    ///
    /// Batches produced by [`BatchAccumulator`](crate::batching::BatchAccumulator),
    /// [`BatchIter`](crate::batching::BatchIter), [`TryBatchIter`](crate::batching::TryBatchIter),
    /// [`batch_iter`](crate::batching::batch_iter),
    /// [`try_batch_iter`](crate::batching::try_batch_iter),
    /// [`Batcher`](crate::batching::Batcher), and [`TryBatcher`](crate::batching::TryBatcher)
    /// already have their records validated, so validating or submitting them skips re-scanning
    /// the records.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if the batch is empty, contains more than `1000` records,
    /// exceeds `1 MiB` in metered bytes, contains an invalid record (such as a `> 36`-byte fence
    /// command), has a fencing token exceeding `36` bytes, or would overflow `u64` when adding
    /// `records().len()` to `match_seq_num()`.
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.validate_for_write()
    }

    pub(crate) fn validate_for_write(&self) -> Result<(), ValidationError> {
        if !self.records_validated {
            if self.records.is_empty() {
                return Err(ValidationError::new("batch is empty"));
            }
            if self.records.len() > RECORD_BATCH_MAX.count {
                return Err(ValidationError::new(format!(
                    "number of records in the batch ({}) exceeds {}",
                    self.records.len(),
                    RECORD_BATCH_MAX.count
                )));
            }
            if self.metered_bytes > RECORD_BATCH_MAX.bytes {
                // Check individual records first so a single oversized record gets the specific
                // per-record size error before reporting the aggregate batch size error.
                for record in &self.records {
                    record.validate_for_write()?;
                }
                return Err(ValidationError::new(format!(
                    "batch size in metered bytes ({}) exceeds {}",
                    self.metered_bytes, RECORD_BATCH_MAX.bytes
                )));
            }
            for record in &self.records {
                record.validate_fence_command()?;
            }
        }
        if let Some(match_seq_num) = self.match_seq_num
            && match_seq_num
                .checked_add(self.records.len() as u64)
                .is_none()
        {
            return Err(ValidationError::new(format!(
                "match_seq_num ({match_seq_num}) + record count ({}) exceeds u64::MAX",
                self.records.len()
            )));
        }
        if let Some(token) = &self.fencing_token {
            token.validate()?;
        }
        Ok(())
    }

    /// Set the expected sequence number for the first record in the batch.
    pub fn with_match_seq_num(self, match_seq_num: u64) -> Self {
        Self {
            match_seq_num: Some(match_seq_num),
            ..self
        }
    }

    /// Set the fencing token to match against the stream's current fencing token.
    pub fn with_fencing_token(self, fencing_token: FencingToken) -> Self {
        Self {
            fencing_token: Some(fencing_token),
            ..self
        }
    }

    pub(crate) fn into_proto(self) -> api::stream::proto::AppendInput {
        api::stream::proto::AppendInput {
            records: self
                .records
                .into_iter()
                .map(AppendRecord::into_proto)
                .collect(),
            match_seq_num: self.match_seq_num,
            fencing_token: self.fencing_token.map(|t| t.0),
        }
    }
}

impl<R: Into<AppendRecord>> FromIterator<R> for AppendInput {
    fn from_iter<T: IntoIterator<Item = R>>(iter: T) -> Self {
        Self::new(iter)
    }
}

impl From<AppendRecord> for AppendInput {
    fn from(record: AppendRecord) -> Self {
        let metered_bytes = record.metered_bytes();
        Self::from_parts(vec![record], metered_bytes)
    }
}

impl From<CommandRecord> for AppendInput {
    fn from(record: CommandRecord) -> Self {
        Self::from(AppendRecord::from(record))
    }
}

impl<const N: usize> From<[AppendRecord; N]> for AppendInput {
    fn from(records: [AppendRecord; N]) -> Self {
        Self::new(records)
    }
}

impl<const N: usize> From<[CommandRecord; N]> for AppendInput {
    fn from(records: [CommandRecord; N]) -> Self {
        Self::new(records)
    }
}

impl From<Vec<AppendRecord>> for AppendInput {
    fn from(records: Vec<AppendRecord>) -> Self {
        let metered_bytes = records
            .iter()
            .fold(0usize, |acc, r| acc.saturating_add(r.metered_bytes()));
        Self::from_parts(records, metered_bytes)
    }
}

impl From<Vec<CommandRecord>> for AppendInput {
    fn from(records: Vec<CommandRecord>) -> Self {
        Self::new(records)
    }
}

/// Acknowledgement for an [`AppendInput`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct AppendAck {
    /// Sequence number and timestamp of the first record that was appended.
    pub start: StreamPosition,
    /// Sequence number of the last record that was appended + 1, and timestamp of the last record
    /// that was appended.
    ///
    /// The difference between `end.seq_num` and `start.seq_num` will be the number of records
    /// appended.
    pub end: StreamPosition,
    /// Sequence number that will be assigned to the next record on the stream, and timestamp of
    /// the last record on the stream.
    ///
    /// This can be greater than the `end` position in case of concurrent appends.
    pub tail: StreamPosition,
}

impl AppendAck {
    /// Construct an append acknowledgement.
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(start: StreamPosition, end: StreamPosition, tail: StreamPosition) -> Self {
        Self { start, end, tail }
    }

    pub(crate) fn try_from_proto(
        value: api::stream::proto::AppendAck,
        expected_records: u64,
        match_seq_num: Option<u64>,
    ) -> Result<Self, ProtocolError> {
        let start = StreamPosition::from_proto(
            value
                .start
                .ok_or_else(|| ProtocolError::new("append ack missing start position"))?,
        );
        let end = StreamPosition::from_proto(
            value
                .end
                .ok_or_else(|| ProtocolError::new("append ack missing end position"))?,
        );
        let tail = StreamPosition::from_proto(
            value
                .tail
                .ok_or_else(|| ProtocolError::new("append ack missing tail position"))?,
        );
        let ack = Self { start, end, tail };
        ack.validate(expected_records, match_seq_num)?;
        Ok(ack)
    }

    pub(crate) fn validate(
        &self,
        expected_records: u64,
        match_seq_num: Option<u64>,
    ) -> Result<(), ProtocolError> {
        let Some(expected_end_seq) = self.start.seq_num.checked_add(expected_records) else {
            return Err(ProtocolError::new(format!(
                "append ack start.seq_num ({}) + record count ({expected_records}) overflows u64",
                self.start.seq_num
            )));
        };
        if self.end.seq_num != expected_end_seq {
            return Err(ProtocolError::new(format!(
                "append ack end.seq_num ({}) does not equal start.seq_num ({}) + record count ({expected_records})",
                self.end.seq_num, self.start.seq_num
            )));
        }
        if let Some(expected_start) = match_seq_num
            && self.start.seq_num != expected_start
        {
            return Err(ProtocolError::new(format!(
                "append ack start.seq_num ({}) does not match expected match_seq_num ({expected_start})",
                self.start.seq_num
            )));
        }
        if self.end.timestamp < self.start.timestamp {
            return Err(ProtocolError::new(format!(
                "append ack end.timestamp ({}) is less than start.timestamp ({})",
                self.end.timestamp, self.start.timestamp
            )));
        }
        if expected_records == 1 && self.end.timestamp != self.start.timestamp {
            return Err(ProtocolError::new(format!(
                "single-record append ack end.timestamp ({}) does not equal start.timestamp ({})",
                self.end.timestamp, self.start.timestamp
            )));
        }
        if self.tail.seq_num < self.end.seq_num {
            return Err(ProtocolError::new(format!(
                "append ack tail.seq_num ({}) is less than end.seq_num ({})",
                self.tail.seq_num, self.end.seq_num
            )));
        }
        if self.tail.timestamp < self.end.timestamp {
            return Err(ProtocolError::new(format!(
                "append ack tail.timestamp ({}) is less than end.timestamp ({})",
                self.tail.timestamp, self.end.timestamp
            )));
        }
        if self.tail.seq_num == self.end.seq_num && self.tail.timestamp != self.end.timestamp {
            return Err(ProtocolError::new(format!(
                "append ack tail.timestamp ({}) does not equal end.timestamp ({}) when tail.seq_num == end.seq_num",
                self.tail.timestamp, self.end.timestamp
            )));
        }
        Ok(())
    }

    pub(crate) fn validate_monotonic(&self, prev: &Self) -> Result<(), ProtocolError> {
        if self.start.seq_num < prev.end.seq_num {
            return Err(ProtocolError::new(format!(
                "append ack start.seq_num ({}) precedes previous ack end.seq_num ({})",
                self.start.seq_num, prev.end.seq_num
            )));
        }
        if self.start.timestamp < prev.end.timestamp {
            return Err(ProtocolError::new(format!(
                "append ack start.timestamp ({}) precedes previous ack end.timestamp ({})",
                self.start.timestamp, prev.end.timestamp
            )));
        }
        if self.tail.seq_num < prev.tail.seq_num {
            return Err(ProtocolError::new(format!(
                "append ack tail.seq_num ({}) regresses below previous ack tail.seq_num ({})",
                self.tail.seq_num, prev.tail.seq_num
            )));
        }
        if self.tail.timestamp < prev.tail.timestamp {
            return Err(ProtocolError::new(format!(
                "append ack tail.timestamp ({}) regresses below previous ack tail.timestamp ({})",
                self.tail.timestamp, prev.tail.timestamp
            )));
        }
        Ok(())
    }
}

/// Starting position for reading from a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadStart {
    /// Read from this sequence number.
    SeqNum(u64),
    /// Read from this timestamp.
    Timestamp(u64),
    /// Read from N records before the tail (`TailOffset(0)` starts at the tail).
    TailOffset(u64),
}

impl ReadStart {
    /// Start reading from the current tail of the stream (`TailOffset(0)`).
    pub const TAIL: Self = Self::TailOffset(0);
}

/// Input for [`read`](crate::S2Stream::read), [`read_session`](crate::S2Stream::read_session),
/// and [`read_batch_session`](crate::S2Stream::read_batch_session) operations.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub struct ReadInput {
    start: ReadStart,
    clamp: bool,
    count: Option<u64>,
    bytes: Option<u64>,
    until: Option<u64>,
    wait_secs: Option<u32>,
    stream_config: Option<StreamConfig>,
    retry_policy: ReadRetryPolicy,
}

impl From<ReadStart> for ReadInput {
    fn from(start: ReadStart) -> Self {
        Self::new(start)
    }
}

impl ReadInput {
    /// Create a new [`ReadInput`] starting at `start`.
    ///
    /// Use `ReadStart::SeqNum(0)` to read from the beginning of the stream, or [`ReadStart::TAIL`]
    /// (`ReadStart::TailOffset(0)`) to start at the tail.
    pub fn new(start: ReadStart) -> Self {
        Self {
            start,
            clamp: false,
            count: None,
            bytes: None,
            until: None,
            wait_secs: None,
            stream_config: None,
            retry_policy: ReadRetryPolicy::default(),
        }
    }

    /// Return the starting position.
    #[must_use]
    pub fn start(&self) -> ReadStart {
        self.start
    }

    /// Return whether to start from the tail if the requested starting position is beyond it.
    #[must_use]
    pub fn clamp(&self) -> bool {
        self.clamp
    }

    /// Return the limit on number of records, if set.
    #[must_use]
    pub fn count(&self) -> Option<u64> {
        self.count
    }

    /// Return the limit on total metered bytes of records, if set.
    #[must_use]
    pub fn bytes(&self) -> Option<u64> {
        self.bytes
    }

    /// Return the exclusive stop timestamp, if set.
    #[must_use]
    pub fn until(&self) -> Option<u64> {
        self.until
    }

    /// Return the number of seconds to wait for new records before stopping, if set.
    #[must_use]
    pub fn wait_secs(&self) -> Option<u32> {
        self.wait_secs
    }

    /// Return the stream configuration to apply if the stream is created on read, if set.
    #[must_use]
    pub fn stream_config(&self) -> Option<&StreamConfig> {
        self.stream_config.as_ref()
    }

    /// Return the configured retry policy (`T5b`).
    #[must_use]
    pub fn retry_policy(&self) -> ReadRetryPolicy {
        self.retry_policy
    }

    /// Set the starting position.
    pub fn with_start(self, start: ReadStart) -> Self {
        Self { start, ..self }
    }

    /// Set whether to start from tail if the requested starting position is beyond it.
    ///
    /// Defaults to `false` (errors if position is beyond tail).
    pub fn with_clamp(self, clamp: bool) -> Self {
        Self { clamp, ..self }
    }

    /// Set the limit on number of records.
    ///
    /// Defaults to `1000` for non-streaming [`read`](crate::S2Stream::read).
    ///
    /// For [`read_session`](crate::S2Stream::read_session) and
    /// [`read_batch_session`](crate::S2Stream::read_batch_session), `count` must be at least `1`
    /// when set (`0` fails with
    /// [`ReadError::Validation`](crate::error::ReadError::Validation) when the
    /// session is opened).
    pub fn with_count(self, count: u64) -> Self {
        Self {
            count: Some(count),
            ..self
        }
    }

    /// Set the limit on total metered bytes of records.
    ///
    /// Defaults to `1 MiB` for non-streaming [`read`](crate::S2Stream::read).
    ///
    /// For [`read_session`](crate::S2Stream::read_session) and
    /// [`read_batch_session`](crate::S2Stream::read_batch_session), `bytes` must be at least `1`
    /// when set (`0` fails with
    /// [`ReadError::Validation`](crate::error::ReadError::Validation) when the
    /// session is opened).
    pub fn with_bytes(self, bytes: u64) -> Self {
        Self {
            bytes: Some(bytes),
            ..self
        }
    }

    /// Set the timestamp at which to stop (exclusive).
    ///
    /// Defaults to `None`.
    pub fn with_until(self, until: u64) -> Self {
        Self {
            until: Some(until),
            ..self
        }
    }

    /// Set the number of seconds to wait for new records before stopping.
    ///
    /// Will be clamped to `60` seconds by the server for [`read`](crate::S2Stream::read), which
    /// replays `wait_secs` unchanged on each retry with a per-attempt timeout of
    /// `request_timeout + wait_secs`.
    ///
    /// Defaults to:
    /// - `0` (no wait) for [`read`](crate::S2Stream::read).
    /// - `0` (no wait) for [`read_session`](crate::S2Stream::read_session) and
    ///   [`read_batch_session`](crate::S2Stream::read_batch_session) if `count`, `bytes`, or
    ///   `until` is specified.
    /// - Infinite wait for [`read_session`](crate::S2Stream::read_session) and
    ///   [`read_batch_session`](crate::S2Stream::read_batch_session) if none of `count`, `bytes`,
    ///   or `until` is specified.
    pub fn with_wait_secs(self, wait_secs: u32) -> Self {
        Self {
            wait_secs: Some(wait_secs),
            ..self
        }
    }

    /// Set the stream configuration to apply if the stream is created on read.
    ///
    /// Unset fields inherit the basin's default stream configuration. Ignored if the stream
    /// already exists.
    pub fn with_stream_config(self, stream_config: StreamConfig) -> Self {
        Self {
            stream_config: Some(stream_config),
            ..self
        }
    }

    /// Set the retry policy for retryable failures (`T5b`).
    ///
    /// Applies to unary [`S2Stream::read`](crate::S2Stream::read),
    /// [`S2Stream::read_session`](crate::S2Stream::read_session), and
    /// [`S2Stream::read_batch_session`](crate::S2Stream::read_batch_session).
    /// Non-retryable failures and [`S2::close`](crate::S2::close) stop retries immediately;
    /// dropping a unary `read` future cancels the call, whereas dropping a session `next()`
    /// future cancels only that wait (closing or dropping the session stops it).
    ///
    /// Defaults to [`ReadRetryPolicy::Budgeted`].
    pub fn with_retry_policy(self, retry_policy: ReadRetryPolicy) -> Self {
        Self {
            retry_policy,
            ..self
        }
    }

    pub(crate) fn take_stream_config(&mut self) -> Option<StreamConfig> {
        self.stream_config.take()
    }

    pub(crate) fn validate_for_session(&self) -> Result<(), ValidationError> {
        if self.count == Some(0) {
            return Err(ValidationError::new(
                "read session count must be at least 1",
            ));
        }
        if self.bytes == Some(0) {
            return Err(ValidationError::new(
                "read session bytes must be at least 1",
            ));
        }
        Ok(())
    }

    pub(crate) fn into_api_parts(
        self,
    ) -> (
        api::stream::ReadStart,
        api::stream::ReadEnd,
        Option<StreamConfig>,
    ) {
        let (seq_num, timestamp, tail_offset) = match self.start {
            ReadStart::SeqNum(n) => (Some(n), None, None),
            ReadStart::Timestamp(t) => (None, Some(t), None),
            ReadStart::TailOffset(0) => (None, None, None),
            ReadStart::TailOffset(o) => (None, None, Some(o)),
        };
        let start = api::stream::ReadStart {
            seq_num,
            timestamp,
            tail_offset,
            clamp: self.clamp.then_some(true),
        };
        let end = api::stream::ReadEnd {
            count: self.count,
            bytes: self.bytes,
            until: self.until,
            wait: self.wait_secs,
        };
        (start, end, self.stream_config)
    }
}

/// Record that is durably sequenced on a stream.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct SequencedRecord {
    /// Sequence number assigned to this record.
    pub seq_num: u64,
    /// Body of this record.
    pub body: Bytes,
    /// Headers for this record.
    pub headers: Vec<Header>,
    /// Timestamp for this record.
    pub timestamp: u64,
}

impl SequencedRecord {
    /// Construct a sequenced record.
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(seq_num: u64, body: impl Into<Bytes>, headers: Vec<Header>, timestamp: u64) -> Self {
        Self {
            seq_num,
            body: body.into(),
            headers,
            timestamp,
        }
    }

    /// Whether this is a command record (exactly one header with an empty name).
    #[must_use]
    pub fn is_command_record(&self) -> bool {
        self.headers.len() == 1 && self.headers[0].name.is_empty()
    }

    /// Decode this record as a recognized [`Command`] (`fence` or `trim`), if applicable.
    ///
    /// Returns `None` for regular records, unrecognized future command types, or malformed
    /// command payloads. Use [`is_command_record`](Self::is_command_record) to distinguish any
    /// command record (including unrecognized future commands) from regular data records.
    #[must_use]
    pub fn command(&self) -> Option<Command> {
        if !self.is_command_record() {
            return None;
        }
        match self.headers[0].value.as_ref() {
            CommandRecord::FENCE => {
                let token = std::str::from_utf8(&self.body).ok()?;
                Some(Command::Fence {
                    fencing_token: FencingToken::from_server(token.to_owned()),
                })
            }
            CommandRecord::TRIM => {
                let bytes: [u8; 8] = self.body.as_ref().try_into().ok()?;
                Some(Command::Trim {
                    trim_point: u64::from_be_bytes(bytes),
                })
            }
            _ => None,
        }
    }

    /// Return the metered byte size of this record.
    ///
    /// Computed as `8 + 2 * headers.len() + sum(name.len() + value.len()) + body.len()`.
    #[must_use]
    pub fn metered_bytes(&self) -> usize {
        record_metered_bytes(&self.headers, &self.body)
    }

    pub(crate) fn from_proto(value: api::stream::proto::SequencedRecord) -> Self {
        Self {
            seq_num: value.seq_num,
            body: value.body,
            headers: value.headers.into_iter().map(Header::from_proto).collect(),
            timestamp: value.timestamp,
        }
    }
}

/// Batch of records returned by [`read`](crate::S2Stream::read) or streamed by
/// [`read_batch_session`](crate::S2Stream::read_batch_session).
#[derive(Debug, Default, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ReadBatch {
    /// Records that are durably sequenced on the stream.
    ///
    /// It can be empty only for a [`read`](crate::S2Stream::read) operation when the
    /// stop condition was already met.
    pub records: Vec<SequencedRecord>,
    /// Sequence number that will be assigned to the next record on the stream, and timestamp of
    /// the last record.
    ///
    /// Present only when reading recent records or upon reaching the tail.
    pub tail: Option<StreamPosition>,
}

impl ReadBatch {
    /// Construct a read batch.
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(records: Vec<SequencedRecord>, tail: Option<StreamPosition>) -> Self {
        Self { records, tail }
    }

    /// Return the sum of metered byte sizes across all records in this batch.
    #[must_use]
    pub fn metered_bytes(&self) -> usize {
        self.records
            .iter()
            .fold(0usize, |acc, r| acc.saturating_add(r.metered_bytes()))
    }

    pub(crate) fn from_proto(batch: api::stream::proto::ReadBatch) -> Self {
        Self {
            records: batch
                .records
                .into_iter()
                .map(SequencedRecord::from_proto)
                .collect(),
            tail: batch.tail.map(StreamPosition::from_proto),
        }
    }
}
