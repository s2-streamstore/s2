#[cfg(feature = "axum")]
pub mod extract;

pub mod json;
pub mod proto;
pub mod s2s;
pub mod sse;

use std::time::Duration;

use futures_core::stream::BoxStream;
use itertools::Itertools as _;
use jiff::Timestamp;
use s2_common::{
    config::OptionalStreamConfig,
    encryption::EncryptionKey,
    record,
    stream::{StreamName, StreamNamePrefix, StreamNameStartAfter},
};
use serde::{Deserialize, Serialize};

use super::{
    MaybeKnown,
    config::{EncryptionAlgorithm, StreamConfig},
};
use crate::{data::Format, mime::JsonOrProto};

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct StreamInfo {
    /// Stream name.
    pub name: StreamName,
    /// Creation time in RFC 3339 format.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub created_at: Timestamp,
    /// Deletion time in RFC 3339 format, if the stream is being deleted.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub deleted_at: Option<Timestamp>,
    /// Encryption algorithm for this stream, if encryption is enabled.
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<EncryptionAlgorithm>))]
    pub cipher: Option<MaybeKnown<EncryptionAlgorithm>>,
}

impl From<s2_common::stream::StreamInfo> for StreamInfo {
    fn from(value: s2_common::stream::StreamInfo) -> Self {
        Self {
            name: value.name,
            created_at: value.created_at,
            deleted_at: value.deleted_at,
            cipher: value
                .cipher
                .map(|cipher| EncryptionAlgorithm::from(cipher).into()),
        }
    }
}

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Query))]
pub struct ListStreamsRequest {
    /// Filter to streams whose names begin with this prefix.
    /// It must not contain NUL bytes.
    #[cfg_attr(feature = "utoipa", param(value_type = String, default = "", required = false))]
    pub prefix: Option<StreamNamePrefix>,
    /// Filter to streams whose names lexicographically start after this string.
    /// It must not contain NUL bytes.
    #[cfg_attr(feature = "utoipa", param(value_type = String, default = "", required = false))]
    pub start_after: Option<StreamNameStartAfter>,
    /// Number of results, up to a maximum of 1000.
    #[cfg_attr(feature = "utoipa", param(value_type = usize, maximum = 1000, default = 1000, required = false))]
    pub limit: Option<usize>,
}

super::impl_list_request_conversions!(ListStreamsRequest, StreamNamePrefix, StreamNameStartAfter);

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ListStreamsResponse {
    /// Matching streams.
    #[cfg_attr(feature = "utoipa", schema(max_items = 1000))]
    pub streams: Vec<StreamInfo>,
    /// Indicates that there are more results that match the criteria.
    pub has_more: bool,
}

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateStreamRequest {
    /// Stream name that is unique to the basin.
    /// It can be between 1 and 253 bytes in length, and must not contain NUL bytes.
    pub stream: StreamName,
    /// Stream configuration.
    pub config: Option<StreamConfig>,
}

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
/// Position of a record in a stream.
pub struct StreamPosition {
    /// Sequence number assigned by the service.
    pub seq_num: record::SeqNum,
    /// Timestamp, which may be client-specified or assigned by the service.
    /// If it is assigned by the service, it will represent milliseconds since Unix epoch.
    pub timestamp: record::Timestamp,
}

impl From<record::StreamPosition> for StreamPosition {
    fn from(pos: record::StreamPosition) -> Self {
        Self {
            seq_num: pos.seq_num,
            timestamp: pos.timestamp,
        }
    }
}

impl From<StreamPosition> for record::StreamPosition {
    fn from(pos: StreamPosition) -> Self {
        Self {
            seq_num: pos.seq_num,
            timestamp: pos.timestamp,
        }
    }
}

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TailResponse {
    /// Sequence number that will be assigned to the next record on the stream, and timestamp of the last record.
    pub tail: StreamPosition,
}

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Query))]
pub struct ReadStart {
    /// Start from a sequence number.
    #[cfg_attr(feature = "utoipa", param(value_type = record::SeqNum, required = false))]
    pub seq_num: Option<record::SeqNum>,
    /// Start from a timestamp.
    #[cfg_attr(feature = "utoipa", param(value_type = record::Timestamp, required = false))]
    pub timestamp: Option<record::Timestamp>,
    /// Start from number of records before the next sequence number.
    #[cfg_attr(feature = "utoipa", param(value_type = u64, required = false))]
    pub tail_offset: Option<u64>,
    /// Start reading from the tail if the requested position is beyond it (`seq_num > tail.seq_num` or `timestamp > tail.timestamp`).
    /// Without `clamp`, such a request returns `416 Range Not Satisfiable`.
    #[cfg_attr(feature = "utoipa", param(value_type = bool, required = false))]
    pub clamp: Option<bool>,
}

impl TryFrom<ReadStart> for s2_common::stream::ReadStart {
    type Error = s2_common::ValidationError;

    fn try_from(value: ReadStart) -> Result<Self, Self::Error> {
        let from = match (value.seq_num, value.timestamp, value.tail_offset) {
            (Some(seq_num), None, None) => s2_common::stream::ReadFrom::SeqNum(seq_num),
            (None, Some(timestamp), None) => s2_common::stream::ReadFrom::Timestamp(timestamp),
            (None, None, Some(tail_offset)) => s2_common::stream::ReadFrom::TailOffset(tail_offset),
            (None, None, None) => s2_common::stream::ReadFrom::TailOffset(0),
            _ => {
                return Err(s2_common::ValidationError(
                    "only one of seq_num, timestamp, or tail_offset can be provided".to_owned(),
                ));
            }
        };
        let clamp = value.clamp.unwrap_or(false);
        Ok(Self { from, clamp })
    }
}

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Query))]
pub struct ReadEnd {
    /// Record count limit.
    /// Non-streaming reads are capped by the default limit of 1000 records.
    #[cfg_attr(feature = "utoipa", param(value_type = u64, required = false))]
    pub count: Option<u64>,
    /// Metered bytes limit.
    /// Non-streaming reads are capped by the default limit of 1 MiB.
    #[cfg_attr(feature = "utoipa", param(value_type = u64, required = false))]
    pub bytes: Option<u64>,
    /// Exclusive timestamp to read until.
    /// Since record timestamps never decrease, a read at the tail stops without waiting once `tail.timestamp >= until`.
    #[cfg_attr(feature = "utoipa", param(value_type = record::Timestamp, required = false))]
    pub until: Option<record::Timestamp>,
    /// Duration in seconds to wait for new records.
    /// The default duration is 0 if there is a bound on `count`, `bytes`, or `until`, and otherwise infinite.
    /// Non-streaming reads are always bounded on `count` and `bytes`, so you can achieve long poll semantics by specifying a non-zero duration up to 60 seconds.
    /// In the context of an SSE or S2S streaming read, the duration will bound how much time can elapse between records throughout the lifetime of the session.
    /// When `wait` is 0 (explicitly or by default), a unary read that reaches the tail with no records returns `416` unless stopped first by `count`, `bytes`, or `until`.
    /// When a streaming read ends cleanly at the tail without exhausting `count` or `bytes`, its final message carries `tail` (see `ReadBatch.tail`).
    #[cfg_attr(feature = "utoipa", param(value_type = u32, required = false))]
    pub wait: Option<u32>,
}

impl From<ReadEnd> for s2_common::stream::ReadEnd {
    fn from(value: ReadEnd) -> Self {
        Self {
            limit: s2_common::read_extent::ReadLimit::from_count_and_bytes(
                value.count,
                value.bytes,
            ),
            until: value.until.into(),
            wait: value.wait.map(|w| Duration::from_secs(w as u64)),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ReadRequest {
    /// Unary
    Unary {
        encryption_key: Option<EncryptionKey>,
        /// Parsed `s2-stream-config` header; empty if absent.
        create_stream_config_patch: OptionalStreamConfig,
        format: Format,
        response_mime: JsonOrProto,
    },
    /// Server-Sent Events streaming response
    EventStream {
        encryption_key: Option<EncryptionKey>,
        /// Parsed `s2-stream-config` header; empty if absent.
        create_stream_config_patch: OptionalStreamConfig,
        format: Format,
        last_event_id: Option<sse::LastEventId>,
    },
    /// S2S streaming response
    S2s {
        encryption_key: Option<EncryptionKey>,
        /// Parsed `s2-stream-config` header; empty if absent.
        create_stream_config_patch: OptionalStreamConfig,
        response_compression: s2s::CompressionAlgorithm,
    },
}

pub enum AppendRequest {
    /// Unary
    Unary {
        encryption_key: Option<EncryptionKey>,
        /// Parsed `s2-stream-config` header; empty if absent.
        create_stream_config_patch: OptionalStreamConfig,
        input: s2_common::stream::AppendInput,
        response_mime: JsonOrProto,
    },
    /// S2S bi-directional streaming
    S2s {
        encryption_key: Option<EncryptionKey>,
        /// Parsed `s2-stream-config` header; empty if absent.
        create_stream_config_patch: OptionalStreamConfig,
        inputs: BoxStream<'static, Result<s2_common::stream::AppendInput, AppendInputStreamError>>,
        response_compression: s2s::CompressionAlgorithm,
    },
}

impl std::fmt::Debug for AppendRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppendRequest::Unary {
                encryption_key,
                create_stream_config_patch,
                input,
                response_mime: response,
            } => f
                .debug_struct("AppendRequest::Unary")
                .field("encryption_key", encryption_key)
                .field("create_stream_config_patch", create_stream_config_patch)
                .field("input", input)
                .field("response", response)
                .finish(),
            AppendRequest::S2s {
                encryption_key,
                create_stream_config_patch,
                response_compression,
                ..
            } => f
                .debug_struct("AppendRequest::S2s")
                .field("encryption_key", encryption_key)
                .field("create_stream_config_patch", create_stream_config_patch)
                .field("response_compression", response_compression)
                .finish(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AppendInputStreamError {
    #[error("Failed to decode S2S frame: {0}")]
    FrameDecode(#[from] std::io::Error),
    #[error(transparent)]
    Validation(#[from] s2_common::ValidationError),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct Header(pub String, pub String);

#[rustfmt::skip]
/// Record that is durably sequenced on a stream.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SequencedRecord {
    /// Sequence number assigned by the service.
    pub seq_num: record::SeqNum,
    /// Timestamp for this record.
    pub timestamp: record::Timestamp,
    /// Series of name-value pairs for this record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(required = false))]
    pub headers: Vec<Header>,
    /// Body of the record.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(required = false))]
    pub body: String,
}

impl SequencedRecord {
    pub fn encode(format: Format, record: record::SequencedRecord) -> Self {
        let (record::StreamPosition { seq_num, timestamp }, record) = record.into_parts();
        let (headers, body) = record.into_parts();
        Self {
            seq_num,
            timestamp,
            headers: headers
                .into_iter()
                .map(|h| Header(format.encode(&h.name), format.encode(&h.value)))
                .collect(),
            body: format.encode(&body),
        }
    }
}

#[rustfmt::skip]
/// Record to be appended to a stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AppendRecord {
    /// Timestamp for this record.
    /// The service will always ensure monotonicity by adjusting it up if necessary to the maximum observed timestamp.
    /// Refer to stream timestamping configuration for the finer semantics around whether a client-specified timestamp is required, and whether it will be capped at the arrival time.
    pub timestamp: Option<record::Timestamp>,
    /// Series of name-value pairs for this record.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(required = false))]
    pub headers: Vec<Header>,
    /// Body of the record.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    #[cfg_attr(feature = "utoipa", schema(required = false))]
    pub body: String,
}

impl AppendRecord {
    pub fn decode(
        self,
        format: Format,
    ) -> Result<s2_common::stream::AppendRecord, s2_common::ValidationError> {
        let headers = self
            .headers
            .into_iter()
            .map(|Header(name, value)| {
                Ok::<record::Header, s2_common::ValidationError>(record::Header {
                    name: format.decode(name)?,
                    value: format.decode(value)?,
                })
            })
            .try_collect()?;

        let body = format.decode(self.body)?;

        let record = record::Record::try_from_parts(headers, body)
            .map_err(|e| e.to_string())?
            .into();

        let parts = s2_common::stream::AppendRecordParts {
            timestamp: self.timestamp,
            record,
        };

        s2_common::stream::AppendRecord::try_from(parts)
            .map_err(|e| s2_common::ValidationError(e.to_string()))
    }
}

#[rustfmt::skip]
/// Payload of an `append` request.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AppendInput {
    /// Batch of records to append atomically, which must contain at least one record, and no more than 1000.
    /// The total size of a batch of records may not exceed 1 MiB of metered bytes.
    pub records: Vec<AppendRecord>,
    /// Enforce that the sequence number assigned to the first record matches.
    /// When set, `start.seq_num` in the resulting `AppendAck` equals `match_seq_num`.
    pub match_seq_num: Option<record::SeqNum>,
    /// Enforce a fencing token, which starts out as an empty string that can be overridden by a `fence` command record.
    pub fencing_token: Option<record::FencingToken>,
}

impl AppendInput {
    pub fn decode(
        self,
        format: Format,
    ) -> Result<s2_common::stream::AppendInput, s2_common::ValidationError> {
        let records: Vec<s2_common::stream::AppendRecord> = self
            .records
            .into_iter()
            .map(|record| record.decode(format))
            .try_collect()?;

        Ok(s2_common::stream::AppendInput {
            records: s2_common::stream::AppendRecordBatch::try_from(records)?,
            match_seq_num: self.match_seq_num,
            fencing_token: self.fencing_token,
        })
    }
}

#[rustfmt::skip]
/// Success response to an `append` request.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AppendAck {
    /// Sequence number and timestamp of the first record that was appended.
    pub start: StreamPosition,
    /// Sequence number of the last record that was appended `+ 1`, and timestamp of the last record that was appended.
    /// `end.seq_num` equals `start.seq_num` plus the number of records appended, and `end.timestamp >= start.timestamp` (equal when appending one record).
    pub end: StreamPosition,
    /// Sequence number that will be assigned to the next record on the stream, and timestamp of the last record on the stream.
    /// `tail.seq_num >= end.seq_num` and `tail.timestamp >= end.timestamp`; `tail` can be greater than `end` in case of concurrent appends.
    pub tail: StreamPosition,
}

impl From<s2_common::stream::AppendAck> for AppendAck {
    fn from(ack: s2_common::stream::AppendAck) -> Self {
        Self {
            start: ack.start.into(),
            end: ack.end.into(),
            tail: ack.tail.into(),
        }
    }
}

#[rustfmt::skip]
/// Aborted due to a failed condition.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum AppendConditionFailed {
    /// Fencing token did not match.
    /// The expected fencing token is returned.
    #[cfg_attr(feature = "utoipa", schema(title = "fencing token"))]
    FencingTokenMismatch(record::FencingToken),
    /// Sequence number did not match the tail of the stream.
    /// The expected next sequence number is returned.
    #[cfg_attr(feature = "utoipa", schema(title = "seq num"))]
    SeqNumMismatch(record::SeqNum),
}

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ReadBatch {
    /// Records that are durably sequenced on the stream, retrieved based on the requested criteria.
    /// This can only be empty in response to a unary read (i.e. not SSE), if the request cannot be satisfied without violating an explicit bound (`count`, `bytes`, `until`, or `wait`).
    pub records: Vec<SequencedRecord>,
    /// Sequence number that will be assigned to the next record on the stream, and timestamp of the last record.
    /// Present only when reading recent records or upon reaching the tail. On a `200` unary read that reaches the tail without exhausting the effective `count` or `bytes` limit, `tail` is always populated; when a streaming read ends cleanly at the tail without exhausting `count` or `bytes`, the final message is either a `batch` with `tail.seq_num` one past its last record or a trailing `ping` event carrying `tail`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tail: Option<StreamPosition>,
}

impl ReadBatch {
    pub fn encode(format: Format, batch: s2_common::stream::ReadBatch) -> Self {
        Self {
            records: batch
                .records
                .into_iter()
                .map(|record| SequencedRecord::encode(format, record))
                .collect(),
            tail: batch.tail.map(Into::into),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::StreamInfo;

    #[test]
    fn stream_info_deserializes_with_omitted_deleted_at() {
        let info: StreamInfo =
            serde_json::from_str(r#"{"name":"my-stream","created_at":"2026-01-01T00:00:00Z"}"#)
                .expect("deleted_at is optional per OpenAPI");
        assert_eq!(info.name.as_ref(), "my-stream");
        assert!(info.deleted_at.is_none());
    }
}
