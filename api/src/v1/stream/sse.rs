use std::str::FromStr;

use s2_common::http::ParseableHeader;
use serde::Serialize;

use super::{ReadBatch, StreamPosition};
use crate::v1::error::{ErrorInfo, ErrorResponse, StandardError};

pub static LAST_EVENT_ID_HEADER: http::HeaderName = http::HeaderName::from_static("last-event-id");

#[rustfmt::skip]
#[derive(Debug)]
#[cfg_attr(feature = "utoipa", derive(utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Header))]
pub struct LastEventIdHeader {
    /// Resume an SSE read session (`Accept: text/event-stream`) after the `id` of the last delivered `batch` event (`seq_num,count,bytes`).
    /// Ignored for non-SSE reads. Overrides the starting position to `seq_num + 1`, subtracts delivered `count` and `bytes` from the request's bounds, and ignores `clamp`.
    #[cfg_attr(feature = "utoipa", param(required = false, rename = "last-event-id", value_type = String, pattern = "^[0-9]+,[0-9]+,[0-9]+$"))]
    pub last_event_id: String,
}

#[derive(Debug, Clone, Copy)]
pub struct LastEventId {
    /// Sequence number of the last delivered record.
    pub seq_num: u64,
    /// Total records delivered.
    pub count: u64,
    /// Total metered bytes delivered.
    pub bytes: u64,
}

impl ParseableHeader for LastEventId {
    fn name() -> &'static http::HeaderName {
        &LAST_EVENT_ID_HEADER
    }
}

impl Serialize for LastEventId {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.to_string().serialize(serializer)
    }
}

impl std::fmt::Display for LastEventId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self {
            seq_num,
            count,
            bytes,
        } = self;
        write!(f, "{seq_num},{count},{bytes}")
    }
}

impl FromStr for LastEventId {
    type Err = s2_common::ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut iter = s.splitn(3, ",");

        fn get_next<T>(
            iter: &mut std::str::SplitN<&str>,
            field: &str,
        ) -> Result<T, s2_common::ValidationError>
        where
            T: FromStr,
            <T as FromStr>::Err: std::fmt::Display,
        {
            let item = iter
                .next()
                .ok_or_else(|| format!("missing {field} in Last-Event-Id"))?;
            item.parse()
                .map_err(|e| format!("invalid {field} in Last-Event-ID: {e}").into())
        }

        let seq_num = get_next(&mut iter, "seq_num")?;
        let count = get_next(&mut iter, "count")?;
        let bytes = get_next(&mut iter, "bytes")?;

        Ok(Self {
            seq_num,
            count,
            bytes,
        })
    }
}

macro_rules! event {
    ($name:ident, $val:expr) => {
        #[derive(Serialize)]
        #[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $name,
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                $val
            }
        }
    };
}

event!(Batch, "batch");
event!(Error, "error");
event!(Ping, "ping");

#[derive(Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(untagged)]
pub enum ReadEvent {
    #[cfg_attr(feature = "utoipa", schema(title = "batch"))]
    Batch {
        #[cfg_attr(feature = "utoipa", schema(inline))]
        event: Batch,
        data: ReadBatch,
        #[cfg_attr(feature = "utoipa", schema(value_type = String, pattern = "^[0-9]+,[0-9]+,[0-9]+$"))]
        id: LastEventId,
    },
    #[cfg_attr(feature = "utoipa", schema(title = "error"))]
    Error {
        #[cfg_attr(feature = "utoipa", schema(inline))]
        event: Error,
        data: ErrorEventData,
    },
    #[cfg_attr(feature = "utoipa", schema(title = "ping"))]
    Ping {
        #[cfg_attr(feature = "utoipa", schema(inline))]
        event: Ping,
        data: PingEventData,
    },
    #[cfg_attr(feature = "utoipa", schema(title = "done"))]
    #[serde(skip)]
    Done {
        #[cfg_attr(feature = "utoipa", schema(value_type = String, pattern = r"^\[DONE\]$"))]
        data: DoneEventData,
    },
}

#[cfg(feature = "axum")]
fn elapsed_since_epoch() -> std::time::Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .expect("healthy clock")
}

#[cfg(feature = "axum")]
pub fn read_batch_event(
    format: crate::data::Format,
    batch: &s2_common::stream::ReadBatch,
    id: LastEventId,
) -> Result<axum::response::sse::Event, axum::Error> {
    axum::response::sse::Event::default()
        .event(Batch::Batch)
        .id(id.to_string())
        .json_data(super::json::serialize_read_batch(format, batch))
}

#[cfg(feature = "axum")]
pub fn error_event(
    data: impl Into<ErrorEventData>,
) -> Result<axum::response::sse::Event, axum::Error> {
    axum::response::sse::Event::default()
        .event(Error::Error)
        .json_data(data.into())
}

#[cfg(feature = "axum")]
pub fn ping_event(
    tail: s2_common::record::StreamPosition,
) -> Result<axum::response::sse::Event, axum::Error> {
    axum::response::sse::Event::default()
        .event(Ping::Ping)
        .json_data(PingEventData {
            timestamp: elapsed_since_epoch().as_millis() as u64,
            tail: tail.into(),
        })
}

#[cfg(feature = "axum")]
pub fn done_event() -> Result<axum::response::sse::Event, axum::Error> {
    Ok(axum::response::sse::Event::default().data(DoneEventData))
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename = "[DONE]")]
pub struct DoneEventData;

impl AsRef<str> for DoneEventData {
    fn as_ref(&self) -> &str {
        "[DONE]"
    }
}

/// Payload of an SSE `error` event emitted when a read session terminates with an error, carrying the HTTP status code alongside the error details.
#[rustfmt::skip]
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ErrorEventData {
    /// HTTP status code of the error.
    pub status: u16,
    #[serde(flatten)]
    pub info: ErrorInfo,
}

impl From<StandardError> for ErrorEventData {
    fn from(error: StandardError) -> Self {
        Self {
            status: error.status.as_u16(),
            info: error.info,
        }
    }
}

impl TryFrom<ErrorResponse> for ErrorEventData {
    type Error = ErrorResponse;

    fn try_from(response: ErrorResponse) -> Result<Self, Self::Error> {
        match response {
            ErrorResponse::Standard(error) => Ok(error.into()),
            other => Err(other),
        }
    }
}

/// Heartbeat carrying the tail, sent only when the server has nothing earlier to send.
/// Emitted upon reaching the tail (when entering live following, or before `[DONE]` if the last `batch` did not already report it) and at least every 15 seconds while waiting for new records.
#[rustfmt::skip]
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct PingEventData {
    /// Time the ping was emitted, as Unix epoch milliseconds.
    pub timestamp: u64,
    /// Sequence number that will be assigned to the next record on the stream, and timestamp of the last record.
    pub tail: StreamPosition,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{
        error::ErrorCode,
        stream::{AppendConditionFailed, TailResponse},
    };

    #[test]
    fn error_event_data_try_from_error_response() {
        let standard = ErrorResponse::Standard(StandardError {
            status: ErrorCode::RateLimited.status(),
            info: ErrorInfo {
                code: ErrorCode::RateLimited.into(),
                message: "slow down".to_owned(),
            },
        });
        let data = ErrorEventData::try_from(standard).expect("standard error converts");
        assert_eq!(data.status, 429);
        assert_eq!(data.info.code, "rate_limited");
        assert_eq!(data.info.message, "slow down");

        let unwritten = ErrorResponse::Unwritten(TailResponse {
            tail: StreamPosition {
                seq_num: 10,
                timestamp: 1_000,
            },
        });
        assert!(matches!(
            ErrorEventData::try_from(unwritten),
            Err(ErrorResponse::Unwritten(_))
        ));

        let cond_failed =
            ErrorResponse::AppendConditionFailed(AppendConditionFailed::SeqNumMismatch(5));
        assert!(matches!(
            ErrorEventData::try_from(cond_failed),
            Err(ErrorResponse::AppendConditionFailed(_))
        ));
    }
}
