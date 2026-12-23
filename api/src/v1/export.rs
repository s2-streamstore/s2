//! Export of a basin's records to object storage owned by the customer.

use jiff::Timestamp;
pub use s2_common::export::ExportName;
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
