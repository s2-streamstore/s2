//! Export of a basin's records to object storage owned by the customer.

use jiff::Timestamp;
pub use s2_common::{basin::BasinName, export::ExportName};
use serde::{Deserialize, Serialize};

pub use super::MaybeKnown;

#[rustfmt::skip]
#[derive(Debug)]
#[cfg_attr(feature = "utoipa", derive(utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Path))]
pub struct ExportNamePathSegment {
    /// Export name.
    pub name: ExportName,
}

/// An S3 bucket, written to through an IAM role that S2 assumes.
#[rustfmt::skip]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AwsS3ExportDestination {
    /// Bucket name. It must be a general purpose bucket in the region reported by export setup.
    pub bucket: String,
    /// Key prefix under which objects are written, without leading or trailing slashes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
    /// ARN of the role S2 assumes to write to the bucket.
    /// Its trust policy must allow the AWS account and require the external ID reported by export setup.
    pub role_arn: String,
    /// ID of the AWS account that owns the bucket. Writes to a bucket owned by another account fail.
    pub bucket_owner: String,
}

/// Where a basin is exported to. Exactly one kind applies.
#[rustfmt::skip]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ExportDestination {
    /// An AWS S3 bucket.
    AwsS3(AwsS3ExportDestination),
}

/// What is needed to let S2 write to an AWS S3 bucket.
#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct AwsS3ExportRequirements {
    /// Region the bucket must be in.
    pub region: String,
    /// ID of the AWS account S2 assumes the role from. The role's trust policy must allow it.
    pub aws_account_id: String,
    /// External ID S2 presents when assuming the role.
    /// The role's trust policy must require it in an `sts:ExternalId` condition.
    /// It is the same for every basin of the S2 account, and is not a secret.
    pub external_id: String,
}

/// What is needed to set up an export of the basin, per kind of destination.
#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExportSetupInfo {
    /// For an AWS S3 bucket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_s3: Option<AwsS3ExportRequirements>,
}

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ConfigureExportRequest {
    /// Where to export to.
    /// A different bucket, prefix, or bucket owner starts a new generation, which exports the basin from the beginning.
    /// The same destination with a different role only replaces the role.
    pub destination: ExportDestination,
}

/// How far an export generation has come.
#[rustfmt::skip]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ExportGenerationState {
    /// Accepted, and not yet capturing records.
    Pending,
    /// Capturing records and delivering them.
    Capturing,
    /// No longer capturing; delivering what was captured.
    Stopping,
    /// Ended with everything captured delivered.
    Delivered,
    /// Ended without having captured anything.
    Cancelled,
    /// Ended by S2; may not have delivered everything captured.
    Abandoned,
}

/// Whether S2 could write to a generation's destination.
#[rustfmt::skip]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ExportDestinationState {
    /// Not checked yet.
    Unchecked,
    /// S2 wrote a test object to the destination.
    Validated,
    /// The destination refused S2. See `rejection`.
    Rejected,
}

/// One run of an export to one destination.
#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExportGenerationInfo {
    /// Identifies the generation. Later generations have higher numbers.
    /// It is part of the key of every object the generation writes.
    pub generation: u64,
    /// Where the generation exports to.
    #[cfg_attr(feature = "utoipa", schema(value_type = ExportDestination))]
    pub destination: MaybeKnown<ExportDestination>,
    /// How far the generation has come.
    #[cfg_attr(feature = "utoipa", schema(value_type = ExportGenerationState))]
    pub state: MaybeKnown<ExportGenerationState>,
    /// Whether S2 could write to `destination`.
    #[cfg_attr(feature = "utoipa", schema(value_type = ExportDestinationState))]
    pub destination_state: MaybeKnown<ExportDestinationState>,
    /// Why the destination refused S2, when `destination_state` is `rejected`.
    /// A generation rejected before capturing ends as `cancelled`.
    /// One rejected after a role change keeps delivering with the role it had.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<String>,
    /// Creation time in RFC 3339 format.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub created_at: Timestamp,
    /// Completion time in RFC 3339 format, once the generation has ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub finished_at: Option<Timestamp>,
}

/// A named export on a basin and its generations, oldest first.
/// Recent ended generations are kept for up to 90 days.
#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExportInfo {
    /// Customer-chosen name for this export.
    pub name: ExportName,
    pub generations: Vec<ExportGenerationInfo>,
}

/// Named exports on a basin, ordered by name.
#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ListExportsResponse {
    /// Matching exports.
    pub exports: Vec<ExportInfo>,
    /// Indicates that there are more exports that match the criteria.
    pub has_more: bool,
}

/// Query parameters for batch export status across basins.
#[rustfmt::skip]
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema, utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Query))]
pub struct ExportStatusRequest {
    /// Basin names, as a repeated parameter. Between 1 and 50 basins are required.
    #[cfg_attr(feature = "utoipa", param(rename = "basin", value_type = Vec<String>, min_items = 1, max_items = 50))]
    pub basins: Vec<BasinName>,
}

// Hand-written because `basin` repeats, which derived query (de)serialization rejects.
impl Serialize for ExportStatusRequest {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(None)?;
        for basin in &self.basins {
            map.serialize_entry("basin", basin)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for ExportStatusRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{IgnoredAny, MapAccess, Visitor};

        #[derive(Deserialize)]
        #[serde(field_identifier, rename_all = "snake_case")]
        enum Field {
            Basin,
            #[serde(other)]
            Other,
        }

        struct RequestVisitor;

        impl<'de> Visitor<'de> for RequestVisitor {
            type Value = ExportStatusRequest;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("export status parameters")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut basins = Vec::new();
                while let Some(field) = map.next_key()? {
                    match field {
                        Field::Basin => basins.push(map.next_value()?),
                        Field::Other => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(ExportStatusRequest { basins })
            }
        }

        deserializer.deserialize_map(RequestVisitor)
    }
}

/// Classification of an active export delivery error.
#[rustfmt::skip]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ExportDeliveryErrorKind {
    /// The destination refused the request (for example, invalid permissions or missing bucket);
    /// delivery will be retried automatically while the error persists.
    Destination,
    /// A temporary destination or network error; delivery will be retried automatically.
    Transient,
    /// An internal service error; delivery will be retried automatically.
    Internal,
}

/// Active delivery error holding back export delivery for a generation.
#[rustfmt::skip]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExportDeliveryError {
    /// Broad error classification.
    #[cfg_attr(feature = "utoipa", schema(value_type = ExportDeliveryErrorKind))]
    pub kind: MaybeKnown<ExportDeliveryErrorKind>,
    /// Destination error code when `kind` is `destination`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Summary of the failure and how to resolve it.
    pub message: String,
    /// Most recent delivery failure timestamp in the current retry streak, in RFC 3339 format.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub last_failed_at: Timestamp,
    /// Earliest eligible time for the next retry attempt, in RFC 3339 format; may be in the past
    /// while a retry is in progress.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub retry_at: Timestamp,
    /// Consecutive failure count recorded for the current retry streak.
    pub consecutive_failures: u32,
}

/// Delivery state of an export generation toward its destination.
#[rustfmt::skip]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExportDeliveryStatus {
    /// Time pending delivery state was sampled, in RFC 3339 format.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub sampled_at: Option<Timestamp>,
    /// Most recent time data was delivered to the destination, in RFC 3339 format, when observed
    /// recently.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub last_delivered_at: Option<Timestamp>,
    /// Time when the oldest pending undelivered export data was captured for delivery, in RFC 3339
    /// format. When omitted, no data was pending if `sampled_at` is present, or pending state is
    /// unknown if `sampled_at` is omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub oldest_pending_at: Option<Timestamp>,
    /// Active delivery error, if delivery is currently failing. May coexist with
    /// `destination_state: validated`, which reflects the last configuration check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ExportDeliveryError>,
}

/// Initial historical backfill progress for an export generation.
///
/// Reflects historical capture progress (exact on small basins, estimated from a subset of streams
/// on large basins); delivery of recently captured data to the destination may still be completing.
#[rustfmt::skip]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExportBackfillStatus {
    /// Time backfill progress was sampled, in RFC 3339 format.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub sampled_at: Timestamp,
    /// Whether initial historical backfill is complete (when `estimated` is `true`, `complete:
    /// true` means no unfinished streams were found in the checked subset). May be `false` even
    /// when `streams_complete == streams_checked` if stream discovery is still finishing or
    /// another observed stream still has historical data remaining.
    pub complete: bool,
    /// Number of checked eligible streams whose historical data has been captured.
    pub streams_complete: u32,
    /// Total eligible streams checked in this backfill snapshot.
    pub streams_checked: u32,
    /// Whether progress is estimated from a subset of streams, as on large basins. When `false`,
    /// every eligible stream in the basin was checked; when `true`, the counts describe only the
    /// checked subset and `complete: true` means no unfinished streams were found.
    pub estimated: bool,
}

/// Approximate end-to-end export lag from record ingestion to destination delivery across recently
/// active streams of a capturing generation whose per-stream initial backfill is complete.
///
/// Streams still completing initial historical backfill are excluded. Omitted while all observed
/// active streams are still backfilling or when lag sampling is unavailable.
#[rustfmt::skip]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExportLagStatus {
    /// Time the lag sample was recorded, in RFC 3339 format.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub sampled_at: Timestamp,
    /// Median sampled export lag in seconds across recently active backfilled streams. Omitted
    /// when `active_streams_sampled` is `0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p50_seconds: Option<u32>,
    /// 90th-percentile sampled export lag in seconds across recently active backfilled streams.
    /// Omitted when `active_streams_sampled` is `0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p90_seconds: Option<u32>,
    /// Highest export lag observed, in seconds, incorporating pending undelivered data even after
    /// stream write activity pauses. On large basins not every stream is checked, so the true
    /// maximum may be higher. Omitted when no lag was observed and coverage was insufficient to
    /// report `0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_seconds: Option<u32>,
    /// Number of recently active backfilled streams included in the percentile sample.
    pub active_streams_sampled: u32,
}

/// Operational status of one export generation on a basin.
#[rustfmt::skip]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExportGenerationStatus {
    /// Basin name.
    pub basin: BasinName,
    /// Customer-chosen export name.
    pub export: ExportName,
    /// Generation identifier.
    pub generation: u64,
    /// How far the generation has come.
    #[cfg_attr(feature = "utoipa", schema(value_type = ExportGenerationState))]
    pub state: MaybeKnown<ExportGenerationState>,
    /// Whether S2 could write to the generation's destination.
    #[cfg_attr(feature = "utoipa", schema(value_type = ExportDestinationState))]
    pub destination_state: MaybeKnown<ExportDestinationState>,
    /// Why the destination refused S2, when `destination_state` is `rejected`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection: Option<String>,
    /// Creation time in RFC 3339 format.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub created_at: Timestamp,
    /// Completion time in RFC 3339 format, once the generation has ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub finished_at: Option<Timestamp>,
    /// Delivery state, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<ExportDeliveryStatus>,
    /// Initial backfill progress for capturing generations, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backfill: Option<ExportBackfillStatus>,
    /// Recent sampled lag across active streams for capturing generations, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lag: Option<ExportLagStatus>,
}

/// Export statuses across requested basins.
///
/// Includes all active or stopping generations plus the most recent ended generation per export
/// (within the 90-day retention window). Requested basins that do not exist or have no exports are
/// omitted; any requested basin outside the caller's authorization scope causes the request to fail
/// with `403`. Duplicate basin names count toward the 50-basin request limit and are deduplicated
/// in the response.
#[rustfmt::skip]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ExportStatusResponse {
    /// Statuses of matching generations, ordered by basin, export name, and generation.
    pub generations: Vec<ExportGenerationStatus>,
}
