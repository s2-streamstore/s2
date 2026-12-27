//! The Cloud bucket export format, version 1: basin config snapshots, `status/` completion
//! proofs, and the `catalog/`, `checkpoints/` and `data/` Parquet files of one generation.
//!
//! A basin's objects are under `…/<basin>/<kind>/gen=<generation>/`, with `<kind>` one
//! of `config`, `catalog`, `checkpoints`, `data`, and `status`.

use std::{
    collections::BTreeMap,
    ops::{Range, RangeTo},
    sync::Arc,
};

use arrow_array::{
    Array, BinaryArray, BooleanArray, Decimal128Array, Int32Array, Int64Array, ListArray,
    RecordBatch, StringArray, StructArray, TimestampMicrosecondArray,
};
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use s2_common::{
    base32::decode_crockford_lower,
    record::{Header, SeqNum, Timestamp},
};

/// The version of the format this importer reads.
///
/// The exporter bumps it only for a change that a reader of the previous version would get
/// wrong, such as a column changing meaning, or adding a new `kind` value in `data/` or a new
/// `event_kind` value in `catalog/` (strictly matched here), and writes breaking versions under
/// a new family prefix rather than in place. Additive changes do not bump it:
/// columns are read by name, unknown columns, JSON fields and footer entries are ignored, and
/// unknown `deletion_reason` values fall back to `None`, so a reader of version N reads every
/// export of version N, however much newer.
pub const FORMAT_VERSION: u32 = 1;

/// Why an object of the export could not be read.
#[derive(Debug, thiserror::Error)]
pub enum FormatError {
    #[error("unsupported export format version {0}, this importer reads {FORMAT_VERSION}")]
    UnsupportedVersion(String),
    #[error("Parquet file without {FORMAT_VERSION_METADATA_KEY}")]
    MissingVersion,
    #[error("missing or mistyped {0} column")]
    Column(&'static str),
    /// A row whose columns contradict each other.
    #[error("{0}")]
    Row(String),
    #[error(transparent)]
    Parquet(#[from] parquet::errors::ParquetError),
    #[error(transparent)]
    Arrow(#[from] arrow_schema::ArrowError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

type Result<T> = std::result::Result<T, FormatError>;

macro_rules! bail {
    ($($arg:tt)*) => {
        return Err(FormatError::Row(format!($($arg)*)))
    };
}

/// Footer key-value entry that every exported Parquet file carries.
const FORMAT_VERSION_METADATA_KEY: &str = "s2.export.format_version";

/// The immutable ID a stream had in the exporting service, in its text form.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct SourceStreamId(Arc<str>);

impl SourceStreamId {
    /// Byte length of an exported stream ID (`Ubid160`).
    const BYTE_LEN: usize = 20;

    /// The ID's bytes: 20 of them, as lowercase Crockford base32.
    pub fn to_bytes(&self) -> std::result::Result<Bytes, String> {
        let bytes = decode_crockford_lower(&self.0).map_err(|e| e.to_string())?;
        if bytes.len() != Self::BYTE_LEN {
            return Err(format!(
                "expected {} bytes, got {}",
                Self::BYTE_LEN,
                bytes.len()
            ));
        }
        Ok(Bytes::from(bytes))
    }
}

impl From<&str> for SourceStreamId {
    fn from(value: &str) -> Self {
        Self(value.into())
    }
}

impl std::fmt::Display for SourceStreamId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// A basin's configuration at one revision.
#[derive(Debug, serde::Deserialize)]
pub struct BasinConfigSnapshot {
    pub format_version: u32,
    pub generation: u64,
    pub basin: String,
    /// RFC 3339 UTC timestamp identifying the exact basin incarnation.
    #[serde(default)]
    pub basin_created_at: Option<jiff::Timestamp>,
    /// Public S2 location name (e.g. `aws:us-east-1`) where the basin lived.
    #[serde(default)]
    pub location: Option<String>,
    /// Customer-chosen export label (`/v1/basins/{basin}/exports/{name}`).
    #[serde(default)]
    pub export_name: Option<String>,
    pub revision: u64,
    #[serde(default)]
    pub observed_at: Option<jiff::Timestamp>,
    pub config: s2_api::v1::config::BasinConfig,
}

pub fn decode_basin_config(bytes: &[u8]) -> Result<BasinConfigSnapshot> {
    let snapshot: BasinConfigSnapshot = serde_json::from_slice(bytes)?;
    if snapshot.format_version != FORMAT_VERSION {
        return Err(FormatError::UnsupportedVersion(
            snapshot.format_version.to_string(),
        ));
    }
    Ok(snapshot)
}

/// Exact per-kind, per-lane counts of objects committed for a delivered generation.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeliveredObjectCounts {
    /// Number of `config/gen=<gen>/*` JSON snapshots delivered.
    pub config: u64,
    /// Number of `catalog/gen=<gen>/lane=<writer>/*` Parquet objects per writer.
    #[serde(default)]
    pub catalog: BTreeMap<String, u64>,
    /// Number of `checkpoints/gen=<gen>/lane=<writer>/*` Parquet objects per writer.
    #[serde(default)]
    pub checkpoints: BTreeMap<String, u64>,
    /// Number of `data/gen=<gen>/lane=<writer>/*` Parquet objects per writer (omits zero-count
    /// lanes).
    #[serde(default)]
    pub data: BTreeMap<String, u64>,
}

/// Completion proof written to `status/gen=<gen>/delivered.json` strictly after every `config/`,
/// `catalog/`, `checkpoints/`, and `data/` object of a delivered generation. Never staged for an
/// abandoned or cancelled generation; if present in the bucket, it is authoritative even if a
/// racing abandon recorded `abandoned` in the control plane before the proof row's
/// acknowledgement committed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GenerationDeliveredProof {
    pub format_version: u32,
    pub generation: u64,
    pub basin: String,
    /// RFC 3339 UTC timestamp identifying the exact basin incarnation.
    pub basin_created_at: jiff::Timestamp,
    /// Customer-chosen export label (`/v1/basins/{basin}/exports/{name}`).
    pub export_name: String,
    /// Terminal outcome (`"delivered"`).
    pub outcome: String,
    /// When the exporting service staged the completion proof after all owed files drained.
    pub finished_at: jiff::Timestamp,
    pub objects: DeliveredObjectCounts,
}

pub fn decode_delivered_proof(bytes: &[u8]) -> Result<GenerationDeliveredProof> {
    let proof: GenerationDeliveredProof = serde_json::from_slice(bytes)?;
    if proof.format_version != FORMAT_VERSION {
        return Err(FormatError::UnsupportedVersion(
            proof.format_version.to_string(),
        ));
    }
    if proof.outcome != "delivered" {
        bail!(
            "unexpected completion proof outcome {:?}, expected \"delivered\"",
            proof.outcome
        );
    }
    Ok(proof)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordRow {
    pub stream_name: Arc<str>,
    pub stream_id: SourceStreamId,
    pub seq_num: SeqNum,
    pub timestamp: Timestamp,
    pub metered_size: u32,
    pub body: RecordBody,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordBody {
    Envelope {
        headers: Vec<Header>,
        body: Bytes,
    },
    Command {
        headers: Vec<Header>,
        body: Bytes,
    },
    /// The record as stored, still encrypted with the stream's key.
    Encrypted {
        ciphertext: Bytes,
    },
}

/// The command state of a stream at a position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandState {
    /// The commands before this position are reflected in the state.
    pub applied_point: RangeTo<SeqNum>,
    pub fencing_token: String,
    /// The records before this position were trimmed by command.
    pub explicit_trim_point: RangeTo<SeqNum>,
}

impl Default for CommandState {
    fn default() -> Self {
        Self {
            applied_point: ..0,
            fencing_token: String::new(),
            explicit_trim_point: ..0,
        }
    }
}

/// What a checkpoint row says about its range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckpointEvidence {
    /// Only locates the range in a data file.
    RangeOnly,
    /// Certifies the range's end as a restore point: the timestamp of the record before it and
    /// the exact command state there.
    Certified {
        tail_timestamp: Timestamp,
        command_state: CommandState,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointRow {
    pub stream_name: Arc<str>,
    pub stream_id: SourceStreamId,
    /// First sequence number the generation protects for this stream.
    pub base: SeqNum,
    pub seqs: Range<SeqNum>,
    /// Basin-relative key (`data/gen=<gen>/lane=<lane>/<file>.parquet`) of the data file holding
    /// the range. `None` for an empty range.
    pub data_file: Option<String>,
    pub evidence: CheckpointEvidence,
}

/// The request that first marked a stream for deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DeletionReason {
    /// The stream itself was deleted.
    StreamDeleted,
    /// The stream was empty and configured to be deleted when empty.
    DeleteOnEmpty,
    /// The stream's basin was deleted, directly or with its account.
    BasinDeleted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogEvent {
    /// The stream as it was observed while capturing.
    Snapshot,
    /// The stream was deleted and sealed at `seal_point`: it holds no record at or past it.
    Deleted {
        seal_point: SeqNum,
        /// `None` when the export does not say, as in files written before it recorded one, or
        /// names a reason this reader does not know.
        reason: Option<DeletionReason>,
    },
    /// The generation stopped and covers at least the stream's records before `stop_target`.
    Stop { stop_target: RangeTo<SeqNum> },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogRow {
    pub stream_id: SourceStreamId,
    pub stream_name: String,
    /// How many earlier holders of `stream_name` the generation saw retire.
    pub name_incarnation: u64,
    pub event: CatalogEvent,
    pub cipher: Option<String>,
    /// Microseconds since the Unix epoch.
    pub created_at: i64,
    pub config_version: u64,
    pub config_json: String,
    /// Whether the stream had any exportable record when observed.
    pub has_data: bool,
}

/// Rows of a catalog or checkpoint object decoded at once. They are small.
const INDEX_BATCH_ROWS: usize = 1024;

fn batches(bytes: Bytes, batch_rows: usize) -> Result<impl Iterator<Item = Result<RecordBatch>>> {
    let builder = ParquetRecordBatchReaderBuilder::try_new(bytes)?.with_batch_size(batch_rows);
    let version = builder
        .metadata()
        .file_metadata()
        .key_value_metadata()
        .into_iter()
        .flatten()
        .find(|kv| kv.key == FORMAT_VERSION_METADATA_KEY)
        .and_then(|kv| kv.value.as_deref())
        .ok_or(FormatError::MissingVersion)?;
    if version != FORMAT_VERSION.to_string() {
        return Err(FormatError::UnsupportedVersion(version.to_owned()));
    }
    Ok(builder.build()?.map(|batch| Ok(batch?)))
}

fn column<'a, T: 'static>(batch: &'a RecordBatch, name: &'static str) -> Result<&'a T> {
    batch
        .column_by_name(name)
        .and_then(|column| column.as_any().downcast_ref::<T>())
        .ok_or(FormatError::Column(name))
}

/// Integer columns are signed, though nothing they hold is negative.
fn unsigned(value: i64, column: &'static str) -> Result<u64> {
    u64::try_from(value).map_err(|_| FormatError::Row(format!("negative {column} {value}")))
}

/// A timestamp is any `u64`. Its column holds it saturated at `i64::MAX`, and its overflow
/// column holds it exactly when it saturated.
fn timestamp_of(timestamp: i64, overflow: Option<i128>) -> Result<Timestamp> {
    match overflow {
        None => unsigned(timestamp, "timestamp"),
        Some(exact) if timestamp == i64::MAX && exact > i128::from(i64::MAX) => {
            match Timestamp::try_from(exact) {
                Ok(exact) => Ok(exact),
                Err(_) => bail!("timestamp overflow {exact} exceeds u64"),
            }
        }
        Some(exact) => bail!("timestamp {timestamp} contradicts its overflow {exact}"),
    }
}

fn optional<T>(array: &impl Array, i: usize, value: impl FnOnce() -> T) -> Option<T> {
    (!array.is_null(i)).then(value)
}

fn headers_of(list: &ListArray, i: usize) -> Result<Option<Vec<Header>>> {
    if list.is_null(i) {
        return Ok(None);
    }
    let item = list.value(i);
    let structs = item
        .as_any()
        .downcast_ref::<StructArray>()
        .ok_or(FormatError::Column("headers"))?;
    let field = |index: usize| {
        structs
            .columns()
            .get(index)
            .and_then(|column| column.as_any().downcast_ref::<BinaryArray>())
            .ok_or(FormatError::Column("headers"))
    };
    let (names, values) = (field(0)?, field(1)?);
    Ok(Some(
        (0..structs.len())
            .map(|j| Header {
                name: Bytes::copy_from_slice(names.value(j)),
                value: Bytes::copy_from_slice(values.value(j)),
            })
            .collect(),
    ))
}

/// Decodes a data object `batch_rows` rows at a time, so that a large object is never held
/// decoded in full.
pub fn decode_records(
    bytes: Bytes,
    batch_rows: usize,
) -> Result<impl Iterator<Item = Result<Vec<RecordRow>>>> {
    Ok(batches(bytes, batch_rows)?.map(|batch| record_rows(batch?)))
}

fn record_rows(batch: RecordBatch) -> Result<Vec<RecordRow>> {
    let mut out = Vec::with_capacity(batch.num_rows());
    {
        let stream_names = column::<StringArray>(&batch, "stream")?;
        let stream_ids = column::<StringArray>(&batch, "stream_id")?;
        let seq_nums = column::<Int64Array>(&batch, "seq_num")?;
        let timestamps = column::<Int64Array>(&batch, "timestamp")?;
        let timestamp_overflows = column::<Decimal128Array>(&batch, "timestamp_overflow")?;
        let kinds = column::<StringArray>(&batch, "kind")?;
        let headers = column::<ListArray>(&batch, "headers")?;
        let bodies = column::<BinaryArray>(&batch, "body")?;
        let ciphertexts = column::<BinaryArray>(&batch, "ciphertext")?;
        let metered_sizes = column::<Int32Array>(&batch, "metered_size")?;

        // Rows are sorted by stream, so consecutive rows mostly share these.
        let mut stream: Option<(Arc<str>, SourceStreamId)> = None;
        for i in 0..batch.num_rows() {
            let seq_num = unsigned(seq_nums.value(i), "seq_num")?;
            let body = optional(bodies, i, || Bytes::copy_from_slice(bodies.value(i)));
            let ciphertext = optional(ciphertexts, i, || {
                Bytes::copy_from_slice(ciphertexts.value(i))
            });
            let body = match (kinds.value(i), headers_of(headers, i)?, body, ciphertext) {
                ("envelope", Some(headers), Some(body), None) => {
                    RecordBody::Envelope { headers, body }
                }
                ("command", Some(headers), Some(body), None) => {
                    RecordBody::Command { headers, body }
                }
                ("encrypted_envelope", None, None, Some(ciphertext)) => {
                    RecordBody::Encrypted { ciphertext }
                }
                (kind, ..) => bail!(
                    "record {seq_num}: kind {kind:?} does not match its headers, body and \
                     ciphertext columns"
                ),
            };
            let (stream_name, stream_id) = match &stream {
                Some((name, id))
                    if **name == *stream_names.value(i) && *id.0 == *stream_ids.value(i) =>
                {
                    (name.clone(), id.clone())
                }
                _ => {
                    let fresh = (stream_names.value(i).into(), stream_ids.value(i).into());
                    stream.insert(fresh).clone()
                }
            };
            out.push(RecordRow {
                stream_name,
                stream_id,
                seq_num,
                timestamp: timestamp_of(
                    timestamps.value(i),
                    optional(timestamp_overflows, i, || timestamp_overflows.value(i)),
                )?,
                metered_size: match u32::try_from(metered_sizes.value(i)) {
                    Ok(metered_size) => metered_size,
                    Err(_) => bail!("record {seq_num}: negative metered_size"),
                },
                body,
            });
        }
    }
    Ok(out)
}

pub fn decode_checkpoints(bytes: Bytes) -> Result<Vec<CheckpointRow>> {
    let mut out = Vec::new();
    for batch in batches(bytes, INDEX_BATCH_ROWS)? {
        let batch = batch?;
        let stream_names = column::<StringArray>(&batch, "stream")?;
        let stream_ids = column::<StringArray>(&batch, "stream_id")?;
        let bases = column::<Int64Array>(&batch, "base")?;
        let first_seqs = column::<Int64Array>(&batch, "first_seq")?;
        let end_seqs = column::<Int64Array>(&batch, "end_seq")?;
        let data_files = column::<StringArray>(&batch, "data_file")?;
        let tail_timestamps = column::<Int64Array>(&batch, "tail_timestamp")?;
        let tail_timestamp_overflows =
            column::<Decimal128Array>(&batch, "tail_timestamp_overflow")?;
        let applied_points = column::<Int64Array>(&batch, "applied_point")?;
        let fencing_tokens = column::<StringArray>(&batch, "fencing_token")?;
        let explicit_trim_points = column::<Int64Array>(&batch, "explicit_trim_point")?;

        for i in 0..batch.num_rows() {
            let stream_id = stream_ids.value(i);
            let tail_timestamp_overflow = optional(tail_timestamp_overflows, i, || {
                tail_timestamp_overflows.value(i)
            });
            let certificate = (
                optional(tail_timestamps, i, || tail_timestamps.value(i)),
                optional(applied_points, i, || applied_points.value(i)),
                optional(fencing_tokens, i, || fencing_tokens.value(i).to_owned()),
                optional(explicit_trim_points, i, || explicit_trim_points.value(i)),
            );
            let evidence = match certificate {
                (None, None, None, None) if tail_timestamp_overflow.is_none() => {
                    CheckpointEvidence::RangeOnly
                }
                (
                    Some(tail_timestamp),
                    Some(applied_point),
                    Some(fencing_token),
                    Some(explicit_trim_point),
                ) => CheckpointEvidence::Certified {
                    tail_timestamp: timestamp_of(tail_timestamp, tail_timestamp_overflow)?,
                    command_state: CommandState {
                        applied_point: ..unsigned(applied_point, "applied_point")?,
                        fencing_token,
                        explicit_trim_point: ..unsigned(
                            explicit_trim_point,
                            "explicit_trim_point",
                        )?,
                    },
                },
                _ => bail!("checkpoint row of {stream_id} is partly certified"),
            };
            let seqs = unsigned(first_seqs.value(i), "first_seq")?
                ..unsigned(end_seqs.value(i), "end_seq")?;
            if seqs.start > seqs.end {
                bail!("checkpoint row of {stream_id} has inverted range {seqs:?}");
            }
            let data_file = optional(data_files, i, || data_files.value(i).to_owned());
            if seqs.start < seqs.end && data_file.is_none() {
                bail!(
                    "checkpoint row of {stream_id} covers non-empty range {seqs:?} without data_file"
                );
            }
            out.push(CheckpointRow {
                stream_name: stream_names.value(i).into(),
                stream_id: stream_id.into(),
                base: unsigned(bases.value(i), "base")?,
                seqs,
                data_file,
                evidence,
            });
        }
    }
    Ok(out)
}

pub fn decode_catalog(bytes: Bytes) -> Result<Vec<CatalogRow>> {
    let mut out = Vec::new();
    for batch in batches(bytes, INDEX_BATCH_ROWS)? {
        let batch = batch?;
        let stream_ids = column::<StringArray>(&batch, "stream_id")?;
        let stream_names = column::<StringArray>(&batch, "stream")?;
        let name_incarnations = column::<Int64Array>(&batch, "stream_name_incarnation")?;
        let event_kinds = column::<StringArray>(&batch, "event_kind")?;
        let seal_points = column::<Int64Array>(&batch, "seal_point")?;
        let stop_targets = column::<Int64Array>(&batch, "stop_target")?;
        let ciphers = column::<StringArray>(&batch, "cipher")?;
        let created_ats = column::<TimestampMicrosecondArray>(&batch, "created_at")?;
        let config_versions = column::<Int64Array>(&batch, "config_version")?;
        let config_jsons = column::<StringArray>(&batch, "config_json")?;
        let has_datas = column::<BooleanArray>(&batch, "has_data")?;
        // Files written before the export recorded a deletion reason have no such column.
        let deletion_reasons = match batch.column_by_name("deletion_reason") {
            Some(reasons) => Some(
                reasons
                    .as_any()
                    .downcast_ref::<StringArray>()
                    .ok_or(FormatError::Column("deletion_reason"))?,
            ),
            None => None,
        };

        for i in 0..batch.num_rows() {
            let stream_id = stream_ids.value(i);
            let event = match (
                event_kinds.value(i),
                optional(seal_points, i, || seal_points.value(i)),
                optional(stop_targets, i, || stop_targets.value(i)),
            ) {
                ("snapshot", None, None) => CatalogEvent::Snapshot,
                ("deleted", Some(seal_point), None) => CatalogEvent::Deleted {
                    seal_point: unsigned(seal_point, "seal_point")?,
                    reason: deletion_reasons
                        .filter(|reasons| !reasons.is_null(i))
                        .and_then(|reasons| match reasons.value(i) {
                            "stream_deleted" => Some(DeletionReason::StreamDeleted),
                            "delete_on_empty" => Some(DeletionReason::DeleteOnEmpty),
                            "basin_deleted" => Some(DeletionReason::BasinDeleted),
                            _ => None,
                        }),
                },
                ("stop", None, Some(stop_target)) => CatalogEvent::Stop {
                    stop_target: ..unsigned(stop_target, "stop_target")?,
                },
                (kind, ..) => bail!(
                    "catalog row of {stream_id}: kind {kind:?} does not match its seal_point \
                     and stop_target columns"
                ),
            };
            out.push(CatalogRow {
                stream_id: stream_id.into(),
                stream_name: stream_names.value(i).to_owned(),
                name_incarnation: unsigned(name_incarnations.value(i), "stream_name_incarnation")?,
                event,
                cipher: optional(ciphers, i, || ciphers.value(i).to_owned()),
                created_at: created_ats.value(i),
                config_version: unsigned(config_versions.value(i), "config_version")?,
                config_json: config_jsons.value(i).to_owned(),
                has_data: has_datas.value(i),
            });
        }
    }
    Ok(out)
}
