//! The Cloud bucket export format, version 1: basin config snapshots and the `catalog/`,
//! `checkpoints/` and `data/` Parquet files of one generation.

use std::{ops::Range, sync::Arc};

use arrow_array::{
    Array, BinaryArray, BooleanArray, ListArray, RecordBatch, StringArray, StructArray,
    UInt32Array, UInt64Array,
};
use bytes::Bytes;
use eyre::{bail, eyre};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use s2_common::record::{Header, SeqNum, Timestamp};

pub const FORMAT_VERSION: u32 = 1;

/// Footer key-value entry that every exported Parquet file carries.
const FORMAT_VERSION_METADATA_KEY: &str = "s2.export.format_version";

/// The immutable ID a stream had in the exporting service, in its text form.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct SourceStreamId(Arc<str>);

impl SourceStreamId {
    const LEN: usize = 20;

    /// Decodes the ID's bytes from lowercase Crockford base32.
    pub fn to_bytes(&self) -> eyre::Result<Bytes> {
        const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
        let text = self.0.as_bytes();
        if text.len() != Self::LEN * 8 / 5 {
            bail!("stream ID {self} is not {} characters", Self::LEN * 8 / 5);
        }
        let mut out = Vec::with_capacity(Self::LEN);
        let (mut acc, mut bits) = (0u16, 0u8);
        for byte in text {
            let symbol = ALPHABET
                .iter()
                .position(|candidate| candidate == byte)
                .ok_or_else(|| eyre!("stream ID {self} is not Crockford base32"))?;
            acc = (acc << 5) | symbol as u16;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
                acc &= (1 << bits) - 1;
            }
        }
        Ok(out.into())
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
    pub revision: u64,
    pub config: s2_api::v1::config::BasinConfig,
}

pub fn decode_basin_config(bytes: &[u8]) -> eyre::Result<BasinConfigSnapshot> {
    let snapshot: BasinConfigSnapshot = serde_json::from_slice(bytes)?;
    if snapshot.format_version != FORMAT_VERSION {
        bail!(
            "unsupported export format version {}",
            snapshot.format_version
        );
    }
    Ok(snapshot)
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
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandState {
    pub applied_point: SeqNum,
    pub fencing_token: Bytes,
    pub explicit_trim_point: SeqNum,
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
    /// Key of the data file holding the range. `None` for an empty range.
    pub data_file: Option<String>,
    pub evidence: CheckpointEvidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatalogEvent {
    /// The stream as it was observed while capturing.
    Snapshot,
    /// The stream was deleted.
    Deleted,
    /// The generation stopped and covers the stream through at least `stop_target`.
    Stop { stop_target: SeqNum },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogRow {
    pub stream_id: SourceStreamId,
    pub stream_name: String,
    /// How many earlier holders of `stream_name` the generation saw retire.
    pub name_incarnation: u64,
    pub event: CatalogEvent,
    pub cipher: Option<String>,
    /// Seconds since the Unix epoch.
    pub created_at: u32,
    pub config_version: u64,
    pub config_json: String,
    /// Whether the stream had any exportable record when observed.
    pub has_data: bool,
}

/// Rows of a catalog or checkpoint object decoded at once. They are small.
const INDEX_BATCH_ROWS: usize = 1024;

fn batches(
    bytes: Bytes,
    batch_rows: usize,
) -> eyre::Result<impl Iterator<Item = eyre::Result<RecordBatch>>> {
    let builder = ParquetRecordBatchReaderBuilder::try_new(bytes)?.with_batch_size(batch_rows);
    let version = builder
        .metadata()
        .file_metadata()
        .key_value_metadata()
        .into_iter()
        .flatten()
        .find(|kv| kv.key == FORMAT_VERSION_METADATA_KEY)
        .and_then(|kv| kv.value.as_deref())
        .ok_or_else(|| eyre!("Parquet file without {FORMAT_VERSION_METADATA_KEY}"))?;
    if version != FORMAT_VERSION.to_string() {
        bail!("unsupported export format version {version}");
    }
    Ok(builder.build()?.map(|batch| Ok(batch?)))
}

fn column<'a, T: 'static>(batch: &'a RecordBatch, name: &str) -> eyre::Result<&'a T> {
    batch
        .column_by_name(name)
        .and_then(|column| column.as_any().downcast_ref::<T>())
        .ok_or_else(|| eyre!("missing or mistyped {name} column"))
}

fn optional<T>(array: &impl Array, i: usize, value: impl FnOnce() -> T) -> Option<T> {
    (!array.is_null(i)).then(value)
}

fn headers_of(list: &ListArray, i: usize) -> eyre::Result<Option<Vec<Header>>> {
    if list.is_null(i) {
        return Ok(None);
    }
    let item = list.value(i);
    let structs = item
        .as_any()
        .downcast_ref::<StructArray>()
        .ok_or_else(|| eyre!("headers item is not a struct"))?;
    let field = |index: usize| {
        structs
            .columns()
            .get(index)
            .and_then(|column| column.as_any().downcast_ref::<BinaryArray>())
            .ok_or_else(|| eyre!("header field {index} is not binary"))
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
) -> eyre::Result<impl Iterator<Item = eyre::Result<Vec<RecordRow>>>> {
    Ok(batches(bytes, batch_rows)?.map(|batch| record_rows(batch?)))
}

fn record_rows(batch: RecordBatch) -> eyre::Result<Vec<RecordRow>> {
    let mut out = Vec::with_capacity(batch.num_rows());
    {
        let stream_names = column::<StringArray>(&batch, "stream_name")?;
        let stream_ids = column::<StringArray>(&batch, "stream_id")?;
        let seq_nums = column::<UInt64Array>(&batch, "seq_num")?;
        let timestamps = column::<UInt64Array>(&batch, "timestamp")?;
        let kinds = column::<StringArray>(&batch, "kind")?;
        let headers = column::<ListArray>(&batch, "headers")?;
        let bodies = column::<BinaryArray>(&batch, "body")?;
        let ciphertexts = column::<BinaryArray>(&batch, "ciphertext")?;
        let metered_sizes = column::<UInt32Array>(&batch, "metered_size")?;

        // Rows are sorted by stream, so consecutive rows mostly share these.
        let mut stream: Option<(Arc<str>, SourceStreamId)> = None;
        for i in 0..batch.num_rows() {
            let seq_num = seq_nums.value(i);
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
                timestamp: timestamps.value(i),
                metered_size: metered_sizes.value(i),
                body,
            });
        }
    }
    Ok(out)
}

pub fn decode_checkpoints(bytes: Bytes) -> eyre::Result<Vec<CheckpointRow>> {
    let mut out = Vec::new();
    for batch in batches(bytes, INDEX_BATCH_ROWS)? {
        let batch = batch?;
        let stream_names = column::<StringArray>(&batch, "stream_name")?;
        let stream_ids = column::<StringArray>(&batch, "stream_id")?;
        let bases = column::<UInt64Array>(&batch, "base")?;
        let first_seqs = column::<UInt64Array>(&batch, "first_seq")?;
        let end_seqs = column::<UInt64Array>(&batch, "end_seq")?;
        let data_files = column::<StringArray>(&batch, "data_file")?;
        let tail_timestamps = column::<UInt64Array>(&batch, "tail_timestamp")?;
        let applied_points = column::<UInt64Array>(&batch, "applied_point")?;
        let fencing_tokens = column::<BinaryArray>(&batch, "fencing_token")?;
        let explicit_trim_points = column::<UInt64Array>(&batch, "explicit_trim_point")?;

        for i in 0..batch.num_rows() {
            let stream_id = stream_ids.value(i);
            let certificate = (
                optional(tail_timestamps, i, || tail_timestamps.value(i)),
                optional(applied_points, i, || applied_points.value(i)),
                optional(fencing_tokens, i, || {
                    Bytes::copy_from_slice(fencing_tokens.value(i))
                }),
                optional(explicit_trim_points, i, || explicit_trim_points.value(i)),
            );
            let evidence = match certificate {
                (None, None, None, None) => CheckpointEvidence::RangeOnly,
                (
                    Some(tail_timestamp),
                    Some(applied_point),
                    Some(fencing_token),
                    Some(explicit_trim_point),
                ) => CheckpointEvidence::Certified {
                    tail_timestamp,
                    command_state: CommandState {
                        applied_point,
                        fencing_token,
                        explicit_trim_point,
                    },
                },
                _ => bail!("checkpoint row of {stream_id} is partly certified"),
            };
            let seqs = first_seqs.value(i)..end_seqs.value(i);
            if seqs.start > seqs.end {
                bail!("checkpoint row of {stream_id} has inverted range {seqs:?}");
            }
            out.push(CheckpointRow {
                stream_name: stream_names.value(i).into(),
                stream_id: stream_id.into(),
                base: bases.value(i),
                seqs,
                data_file: optional(data_files, i, || data_files.value(i).to_owned()),
                evidence,
            });
        }
    }
    Ok(out)
}

pub fn decode_catalog(bytes: Bytes) -> eyre::Result<Vec<CatalogRow>> {
    let mut out = Vec::new();
    for batch in batches(bytes, INDEX_BATCH_ROWS)? {
        let batch = batch?;
        let stream_ids = column::<StringArray>(&batch, "stream_id")?;
        let stream_names = column::<StringArray>(&batch, "stream_name")?;
        let name_incarnations = column::<UInt64Array>(&batch, "name_incarnation")?;
        let event_kinds = column::<StringArray>(&batch, "event_kind")?;
        let seal_points = column::<UInt64Array>(&batch, "seal_point")?;
        let stop_targets = column::<UInt64Array>(&batch, "stop_target")?;
        let ciphers = column::<StringArray>(&batch, "cipher")?;
        let created_ats = column::<UInt32Array>(&batch, "created_at")?;
        let config_versions = column::<UInt64Array>(&batch, "config_version")?;
        let config_jsons = column::<StringArray>(&batch, "config_json")?;
        let has_datas = column::<BooleanArray>(&batch, "has_data")?;

        for i in 0..batch.num_rows() {
            let stream_id = stream_ids.value(i);
            let event = match (
                event_kinds.value(i),
                seal_points.is_null(i),
                optional(stop_targets, i, || stop_targets.value(i)),
            ) {
                ("snapshot", true, None) => CatalogEvent::Snapshot,
                ("deleted", false, None) => CatalogEvent::Deleted,
                ("stop", true, Some(stop_target)) => CatalogEvent::Stop { stop_target },
                (kind, ..) => bail!(
                    "catalog row of {stream_id}: kind {kind:?} does not match its seal_point \
                     and stop_target columns"
                ),
            };
            out.push(CatalogRow {
                stream_id: stream_id.into(),
                stream_name: stream_names.value(i).to_owned(),
                name_incarnation: name_incarnations.value(i),
                event,
                cipher: optional(ciphers, i, || ciphers.value(i).to_owned()),
                created_at: created_ats.value(i),
                config_version: config_versions.value(i),
                config_json: config_jsons.value(i).to_owned(),
                has_data: has_datas.value(i),
            });
        }
    }
    Ok(out)
}
