use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use s2_common::{
    basin::BasinName,
    config::{BasinConfig, OptionalStreamConfig, RetentionPolicy, StreamConfig},
    encryption::EncryptionAlgorithm,
    record::{FencingToken, Metered, Record, SeqNum, StreamPosition, Timestamp},
    stream::{StreamName, StreamNamePrefix},
};
use s2_storage::record::{EncryptedRecord, StoredRecord};
use slatedb::{
    IsolationLevel, WriteBatch,
    config::{PutOptions, Ttl},
    object_store::{ObjectStore, ObjectStoreExt, path::Path},
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::{
    format::{
        self, BasinConfigSnapshot, FormatError, GenerationDeliveredProof, RecordBody, RecordRow,
        SourceStreamId,
    },
    plan::{
        self, ArchiveIndex, CatalogMode, DeletedStreams, RestorePoint, StreamPlan, StreamState,
    },
};
use crate::{
    backend::{
        doe, error::StorageError, kv, resolve_stream_config, store::db_txn_commit_durable,
        timestamp::TimestampSecs,
    },
    stream_id::StreamId,
};

/// Record bytes buffered before they are written to the database.
const WRITE_BATCH_BYTES: usize = 8 * 1024 * 1024;

/// Rows of a data object decoded at once. A record is at most 1 MiB, so this bounds what one
/// data object holds decoded, on top of its compressed bytes.
const DECODE_BATCH_ROWS: usize = 128;

pub const DEFAULT_DATA_CONCURRENCY: usize = 8;

/// Selects which streams of an export to restore. Empty selects every stream.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StreamFilter {
    /// Exact stream names to restore.
    pub names: BTreeSet<String>,
    /// Stream name prefixes to restore.
    pub prefixes: Vec<String>,
}

impl StreamFilter {
    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.prefixes.is_empty()
    }

    pub fn matches(&self, stream_name: &str) -> bool {
        self.is_empty()
            || self.names.contains(stream_name)
            || self
                .prefixes
                .iter()
                .any(|prefix| stream_name.starts_with(prefix))
    }
}

#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Whether to validate the generation as delivered (`Some(CatalogMode::Finished)`), treat
    /// it as possibly incomplete (`Some(CatalogMode::Unconfirmed)`), or auto-detect from
    /// `status/gen=<gen>/delivered.json` (`None`, default).
    ///
    /// When `None` or `Some(CatalogMode::Finished)`, `status/gen=<gen>/delivered.json` is
    /// checked before listing the generation; if present, its metadata and per-lane object
    /// counts are verified against the listing and finished-mode checks apply.
    pub mode: Option<CatalogMode>,
    /// Name of the basin to create. Defaults to the exported basin's name.
    pub basin: Option<BasinName>,
    /// Restricts which streams are restored (and which data objects are fetched).
    pub stream_filter: StreamFilter,
    /// Leave out the streams that were deleted along with their basin, as streams deleted on
    /// their own always are. Without it they are restored through the position they were
    /// sealed at, so an export of a basin that was later deleted restores what it held.
    pub apply_basin_deletion: bool,
    /// Data objects fetched and decoded at once. Memory use grows with it: each holds its
    /// compressed bytes and a few batches of decoded records.
    pub data_concurrency: usize,
    /// Retention age for every restored stream, counted from the start of the import: the
    /// imported records expire that long after it, and later appends that long after they are
    /// written, so records expire in order.
    ///
    /// Without it the restored streams keep their records forever, whatever retention they
    /// were exported with. Lite fixes a record's expiry when it is written and the export does
    /// not say when that was, so the exported retention cannot be resumed. The basin's default
    /// stream configuration is restored as exported either way.
    pub retention: Option<Duration>,
    /// Counters the import updates as it runs, for the caller to show progress from.
    pub progress: Arc<ImportProgress>,
    /// Cancelling this token aborts the import cleanly and rolls back any keys already written.
    pub cancel: CancellationToken,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            mode: None,
            basin: None,
            stream_filter: StreamFilter::default(),
            apply_basin_deletion: false,
            data_concurrency: DEFAULT_DATA_CONCURRENCY,
            retention: None,
            progress: Arc::default(),
            cancel: CancellationToken::new(),
        }
    }
}

/// How far a running import has got. Every counter only grows.
#[derive(Debug, Default)]
pub struct ImportProgress {
    /// Catalog and checkpoint objects to read, and how many have finished.
    pub index_objects: AtomicU64,
    pub index_objects_read: AtomicU64,
    /// Data objects to read and their total size. Zero until planning is done.
    pub data_objects: AtomicU64,
    pub data_bytes: AtomicU64,
    /// Data objects fully decoded so far, and their total size.
    pub data_objects_read: AtomicU64,
    pub data_bytes_read: AtomicU64,
    /// Records written to the database so far, and their size as stored.
    pub records: AtomicU64,
    pub record_bytes: AtomicU64,
    /// Records found in more than one data object and written once.
    pub duplicate_records: AtomicU64,
}

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    /// The export contradicts itself, so nothing was loaded.
    #[error("the export is inconsistent:\n{}", .0.join("\n"))]
    Inconsistent(Vec<String>),
    #[error("the export has no basin configuration yet")]
    NoBasinConfig,
    /// The database already holds the basin, or preexisting data for its streams.
    #[error(
        "basin `{0}` already exists or has data in the database; import into a new basin or empty database"
    )]
    OutputNotEmpty(BasinName),
    /// The import was interrupted by a cancellation signal and rolled back.
    #[error("import interrupted")]
    Interrupted,
    /// An explicitly requested `--stream` does not exist in the export.
    #[error("stream `{0}` was not found in the export")]
    StreamNotFound(String),
    /// A `--stream-prefix` filter matched no streams in the export.
    #[error("no streams in the export matched the stream filter")]
    NoMatchingStreams,
    /// An object of the export could not be decoded.
    #[error("object {key}: {source}")]
    Object {
        key: String,
        #[source]
        source: FormatError,
    },
    /// The export holds a value that Lite does not accept.
    #[error("{subject}: invalid {field}: {reason}")]
    Invalid {
        subject: String,
        field: &'static str,
        reason: String,
    },
    /// The data objects do not hold the records that the checkpoints describe.
    #[error("stream {stream}: {problem}")]
    Records {
        stream: SourceStreamId,
        problem: String,
    },
    #[error("reading the export: {0}")]
    Source(#[from] slatedb::object_store::Error),
    #[error("writing the database: {0}")]
    Database(#[from] StorageError),
    #[error("decoding task: {0}")]
    Task(#[from] tokio::task::JoinError),
}

impl ImportError {
    fn invalid(
        subject: impl std::fmt::Display,
        field: &'static str,
        reason: impl std::fmt::Display,
    ) -> Self {
        Self::Invalid {
            subject: subject.to_string(),
            field,
            reason: reason.to_string(),
        }
    }
}

impl From<slatedb::Error> for ImportError {
    fn from(error: slatedb::Error) -> Self {
        Self::Database(error.into())
    }
}

impl From<kv::DeserializationError> for ImportError {
    fn from(error: kv::DeserializationError) -> Self {
        Self::Database(error.into())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ImportReport {
    pub basin: BasinName,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_name: Option<String>,
    pub mode: CatalogMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered_proof: Option<GenerationDeliveredProof>,
    /// The basin configuration object that was restored.
    pub config_key: String,
    /// The retention age given to every restored stream. Without one their records never
    /// expire.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_secs: Option<u64>,
    /// Every stream name the import considered, by name: those whose latest holder is live or,
    /// unless basin deletion was applied, was deleted only because its basin was.
    pub streams: Vec<StreamReport>,
    /// Stream names left out because their latest holder was deleted, by what deleted it. Not
    /// narrowed by a stream filter.
    #[serde(skip_serializing_if = "DeletedStreams::is_empty")]
    pub deleted_streams: DeletedStreams,
    pub stats: ImportStats,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ImportStats {
    /// Data objects read, and their total size.
    pub data_objects: u64,
    pub data_bytes: u64,
    /// Records written, and their size as stored.
    pub records: u64,
    pub record_bytes: u64,
    /// Records found in more than one data object and written once.
    pub duplicate_records: u64,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct StreamReport {
    pub stream: String,
    pub stream_name_incarnation: u64,
    pub source_stream_id: SourceStreamId,
    pub outcome: StreamOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamOutcome {
    /// The stream was restored with the records of `[start, end)` and its tail at `end`.
    Restored {
        /// First sequence number the export protects.
        base: SeqNum,
        start: SeqNum,
        end: SeqNum,
        /// The retention age the stream was exported with, if it had one. The restored stream
        /// has the import's retention instead.
        #[serde(skip_serializing_if = "Option::is_none")]
        exported_retention_secs: Option<u64>,
        /// How far `end` falls short of the position the export promised when it stopped.
        #[serde(skip_serializing_if = "Option::is_none")]
        stop_shortfall: Option<u64>,
        /// The stream was deleted along with its basin, and `end` is where it was sealed.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        basin_deleted: bool,
    },
    /// The export does not certify a position for the stream yet, so it was skipped.
    Pending { reason: String },
    /// The stream was created after the export was asked to stop, so it was skipped.
    NotCovered,
}

#[derive(Debug, Clone)]
pub struct InspectOptions {
    /// See [`ImportOptions::mode`].
    pub mode: Option<CatalogMode>,
    /// Restricts which streams are included in the report and byte totals.
    pub stream_filter: StreamFilter,
    /// See [`ImportOptions::apply_basin_deletion`].
    pub apply_basin_deletion: bool,
    /// When true, include per-stream details in [`InspectReport::streams`]; otherwise emit only
    /// aggregate counts in [`InspectReport::summary`].
    pub include_streams: bool,
    /// Index files (`catalog/` and `checkpoints/`) to fetch and decode at once.
    pub concurrency: usize,
    /// Counters updated while reading the export's index.
    pub progress: Arc<ImportProgress>,
}

/// Summary of an export generation built from `config/`, `catalog/`, `checkpoints/`, optional
/// `status/gen=<gen>/delivered.json`, and a listing of `data/` keys, without reading any `data/`
/// object bytes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct InspectReport {
    pub basin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basin_created_at: Option<jiff::Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_name: Option<String>,
    pub generation: u64,
    pub mode: CatalogMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delivered_proof: Option<GenerationDeliveredProof>,
    pub config_key: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub available_generations: Vec<u64>,
    pub inconsistencies: Vec<String>,
    /// Stream names left out because their latest holder was deleted, by what deleted it. Not
    /// narrowed by a stream filter.
    #[serde(skip_serializing_if = "DeletedStreams::is_empty")]
    pub deleted_streams: DeletedStreams,
    pub summary: InspectSummary,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub streams: Vec<InspectStreamReport>,
    pub stats: InspectStats,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct InspectStreamSummary {
    pub total: u64,
    pub ready: u64,
    pub pending: u64,
    pub not_covered: u64,
    pub encrypted: u64,
    pub with_stop_shortfall: u64,
    /// Streams included although they were deleted along with their basin.
    #[serde(skip_serializing_if = "is_zero")]
    pub basin_deleted: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct InspectSummary {
    pub streams: InspectStreamSummary,
    pub records: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_tail_timestamp: Option<Timestamp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tail_timestamp: Option<Timestamp>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct InspectStreamReport {
    pub stream: String,
    pub stream_name_incarnation: u64,
    pub source_stream_id: SourceStreamId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    /// The stream was deleted along with its basin, and is restored through its seal.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub basin_deleted: bool,
    pub state: InspectStreamState,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InspectStreamState {
    Ready {
        base: SeqNum,
        start: SeqNum,
        end: SeqNum,
        #[serde(skip_serializing_if = "Option::is_none")]
        tail_timestamp: Option<Timestamp>,
        applied_point: SeqNum,
        explicit_trim_point: SeqNum,
        has_fencing_token: bool,
        data_files: u64,
        data_bytes: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        stop_shortfall: Option<u64>,
    },
    Pending {
        reason: String,
    },
    NotCovered,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct InspectStats {
    pub catalog_objects: u64,
    pub checkpoint_objects: u64,
    /// Distinct data objects referenced by the selected streams' restore points, and their size.
    pub data_objects: u64,
    pub data_bytes: u64,
    /// All data objects present under this generation in the bucket, and their size.
    pub bucket_data_objects: u64,
    pub bucket_data_bytes: u64,
    pub elapsed_ms: u64,
}

/// Maximum `metered_size` representable in `s2-storage`'s 3-byte varlen record frame.
const MAX_STORED_METERED_SIZE: usize = 0xFF_FFFF;

/// One stream being restored.
struct Target<'a> {
    plan: &'a StreamPlan,
    point: &'a RestorePoint,
    name: StreamName,
    stream_id: StreamId,
    meta: PreparedStreamMeta,
    /// Disjoint, non-adjacent runs of loaded sequence numbers, by start.
    loaded: BTreeMap<SeqNum, SeqNum>,
}

/// Stream metadata validated before any write to the database.
struct PreparedStreamMeta {
    config: StreamConfig,
    exported_retention: RetentionPolicy,
    cipher: Option<EncryptionAlgorithm>,
    encryption_aad: Option<Bytes>,
    fencing_token: FencingToken,
    created_at: jiff::Timestamp,
    tail: StreamPosition,
}

impl PreparedStreamMeta {
    fn prepare(
        stream: &StreamPlan,
        point: &RestorePoint,
        basin_config: &BasinConfig,
        retention_policy: RetentionPolicy,
    ) -> Result<Self, ImportError> {
        let subject = stream_subject(&stream.stream_id);
        let config: s2_api::v1::config::StreamConfig = serde_json::from_str(&stream.config_json)
            .map_err(|e| ImportError::invalid(&subject, "config", e))?;
        let config = OptionalStreamConfig::try_from(config)
            .map_err(|e| ImportError::invalid(&subject, "config", e))?;
        let mut config = resolve_stream_config(config, basin_config.default_stream_config.clone());
        // The imported records carry the import's expiry, and the stream's later appends must
        // expire no earlier, or the stream would end up with a gap.
        let exported_retention = std::mem::replace(&mut config.retention_policy, retention_policy);
        let cipher = stream
            .cipher
            .as_deref()
            .map(EncryptionAlgorithm::from_str)
            .transpose()
            .map_err(|e| ImportError::invalid(&subject, "cipher", e))?;
        // The records stay encrypted as they were, authenticated by the ID the stream had then.
        let encryption_aad = match cipher {
            Some(_) => Some(
                stream
                    .stream_id
                    .to_bytes()
                    .map_err(|e| ImportError::invalid(&subject, "ID", e))?,
            ),
            None => None,
        };
        let fencing_token = FencingToken::from_str(&point.command_state.fencing_token)
            .map_err(|e| ImportError::invalid(&subject, "fencing token", e))?;
        let created_at = jiff::Timestamp::from_microsecond(stream.created_at)
            .map_err(|e| ImportError::invalid(&subject, "created_at", e))?;
        let tail = StreamPosition {
            seq_num: point.end,
            timestamp: point.tail_timestamp.unwrap_or_default(),
        };
        Ok(Self {
            config,
            exported_retention,
            cipher,
            encryption_aad,
            fencing_token,
            created_at,
            tail,
        })
    }
}

/// What decoding needs to know of a stream being restored.
struct Route {
    stream_id: StreamId,
    stream_name: StreamName,
    start: SeqNum,
    end: SeqNum,
}

/// A record ready to be written.
struct Entry {
    source: SourceStreamId,
    position: StreamPosition,
    key: Bytes,
    value: Bytes,
}

impl Target<'_> {
    /// Records `seq_num` as loaded. Returns false if it already was.
    fn mark_loaded(&mut self, seq_num: SeqNum) -> bool {
        let before = self
            .loaded
            .range(..=seq_num)
            .next_back()
            .map(|(start, end)| (*start, *end));
        if before.is_some_and(|(_, end)| seq_num < end) {
            return false;
        }
        let mut start = seq_num;
        let mut end = seq_num + 1;
        if let Some((before_start, before_end)) = before
            && before_end == seq_num
        {
            start = before_start;
        }
        if let Some(after_end) = self.loaded.remove(&end) {
            end = after_end;
        }
        self.loaded.insert(start, end);
        true
    }
}

fn select_streams<'a>(
    streams: &'a [StreamPlan],
    filter: &StreamFilter,
) -> Result<Vec<&'a StreamPlan>, ImportError> {
    if !filter.names.is_empty() {
        let available: std::collections::HashSet<&str> =
            streams.iter().map(|s| s.stream_name.as_str()).collect();
        for name in &filter.names {
            if !available.contains(name.as_str()) {
                return Err(ImportError::StreamNotFound(name.clone()));
            }
        }
    }
    let selected: Vec<&StreamPlan> = streams
        .iter()
        .filter(|stream| filter.matches(&stream.stream_name))
        .collect();
    if !filter.is_empty() && selected.is_empty() {
        return Err(ImportError::NoMatchingStreams);
    }
    Ok(selected)
}

/// Parses a caller-supplied basin prefix verbatim, avoiding `Path::from`'s percent-encoding of
/// valid S3 key characters such as `#`, `%`, or `~`.
fn parse_basin_prefix(basin_prefix: &str) -> Result<Path, ImportError> {
    Path::parse(basin_prefix.trim_matches('/')).map_err(|err| ImportError::Source(err.into()))
}

/// Lists every export generation number (`gen=<generation>`) present under `basin_prefix`.
pub async fn list_generations(
    source: &dyn ObjectStore,
    basin_prefix: &str,
) -> Result<Vec<u64>, ImportError> {
    let base = parse_basin_prefix(basin_prefix)?;
    let list_one = |kind: &'static str| {
        let prefix = base.clone().join(kind);
        async move { source.list_with_delimiter(Some(&prefix)).await }
    };
    let (config, catalog, checkpoints, data, status) = tokio::try_join!(
        list_one("config"),
        list_one("catalog"),
        list_one("checkpoints"),
        list_one("data"),
        list_one("status"),
    )?;
    let mut generations = BTreeSet::new();
    for result in [config, catalog, checkpoints, data, status] {
        for prefix in result.common_prefixes {
            if let Some(generation) = prefix.parts().next_back().and_then(|part| {
                part.as_ref()
                    .strip_prefix("gen=")
                    .and_then(|rest| rest.parse::<u64>().ok())
            }) {
                generations.insert(generation);
            }
        }
    }
    Ok(generations.into_iter().collect())
}

/// Inspects and validates an export generation using only its `config/`, `catalog/`,
/// `checkpoints/`, and `data/` key listing — without downloading any `data/` object bytes.
pub async fn inspect(
    source: &dyn ObjectStore,
    basin_prefix: &str,
    generation: u64,
    options: InspectOptions,
) -> Result<InspectReport, ImportError> {
    let started = Instant::now();
    let concurrency = options.concurrency.max(1);
    let base = parse_basin_prefix(basin_prefix)?;
    let no_cancel = CancellationToken::new();
    let (effective_mode, index, config_objects, data_objects, delivered_proof) = read_index(
        source,
        &base,
        generation,
        options.mode,
        concurrency,
        &options.progress,
        &no_cancel,
    )
    .await?;
    let mut plan = plan::plan(effective_mode, &index, options.apply_basin_deletion);
    if let Some(proof) = &delivered_proof {
        verify_delivered_proof_counts(proof, generation, &index, &mut plan.inconsistencies);
    }
    let config_key = match plan.config_key.clone() {
        Some(key) => key,
        None if !plan.inconsistencies.is_empty() => {
            return Err(ImportError::Inconsistent(plan.inconsistencies));
        }
        None => return Err(ImportError::NoBasinConfig),
    };
    let config_path = &config_objects[&config_key];
    let snapshot =
        format::decode_basin_config(&get(source, config_path).await?).map_err(|source| {
            ImportError::Object {
                key: config_key.clone(),
                source,
            }
        })?;
    verify_config_and_proof(
        &snapshot,
        &config_key,
        generation,
        delivered_proof.as_ref(),
        &mut plan.inconsistencies,
    );
    let selected_streams = select_streams(&plan.streams, &options.stream_filter)?;

    let mut referenced_data_files = BTreeSet::new();
    let mut summary = InspectSummary::default();
    let mut streams = if options.include_streams {
        Vec::with_capacity(selected_streams.len())
    } else {
        Vec::new()
    };
    for stream in selected_streams {
        summary.streams.total += 1;
        if stream.cipher.is_some() {
            summary.streams.encrypted += 1;
        }
        if stream.basin_deletion_seal.is_some() {
            summary.streams.basin_deleted += 1;
        }
        let state = match &stream.state {
            StreamState::Ready(point) => {
                summary.streams.ready += 1;
                summary.records += point.end.saturating_sub(point.start);
                if point.stop_shortfall.is_some() {
                    summary.streams.with_stop_shortfall += 1;
                }
                if let Some(ts) = point.tail_timestamp {
                    summary.min_tail_timestamp =
                        Some(summary.min_tail_timestamp.map_or(ts, |cur| cur.min(ts)));
                    summary.max_tail_timestamp =
                        Some(summary.max_tail_timestamp.map_or(ts, |cur| cur.max(ts)));
                }
                let mut stream_data_bytes = 0u64;
                for rel_key in &point.data_files {
                    referenced_data_files.insert(rel_key.as_str());
                    if options.include_streams
                        && let Some((_, size)) = data_objects.get(rel_key)
                    {
                        stream_data_bytes += *size;
                    }
                }
                options
                    .include_streams
                    .then_some(InspectStreamState::Ready {
                        base: point.base,
                        start: point.start,
                        end: point.end,
                        tail_timestamp: point.tail_timestamp,
                        applied_point: point.command_state.applied_point.end,
                        explicit_trim_point: point.command_state.explicit_trim_point.end,
                        has_fencing_token: !point.command_state.fencing_token.is_empty(),
                        data_files: point.data_files.len() as u64,
                        data_bytes: stream_data_bytes,
                        stop_shortfall: point.stop_shortfall,
                    })
            }
            StreamState::Pending(reason) => {
                summary.streams.pending += 1;
                options
                    .include_streams
                    .then(|| InspectStreamState::Pending {
                        reason: reason.clone(),
                    })
            }
            StreamState::NotCovered => {
                summary.streams.not_covered += 1;
                options
                    .include_streams
                    .then_some(InspectStreamState::NotCovered)
            }
        };
        if let Some(state) = state {
            streams.push(InspectStreamReport {
                stream: stream.stream_name.clone(),
                stream_name_incarnation: stream.name_incarnation,
                source_stream_id: stream.stream_id.clone(),
                cipher: stream.cipher.clone(),
                basin_deleted: stream.basin_deletion_seal.is_some(),
                state,
            });
        }
    }

    let data_bytes: u64 = referenced_data_files
        .iter()
        .filter_map(|rel_key| data_objects.get(*rel_key).map(|(_, size)| *size))
        .sum();
    let bucket_data_bytes: u64 = data_objects.values().map(|(_, size)| *size).sum();

    let export_name = snapshot
        .export_name
        .or_else(|| delivered_proof.as_ref().map(|p| p.export_name.clone()));
    let basin_created_at = snapshot
        .basin_created_at
        .or_else(|| delivered_proof.as_ref().map(|p| p.basin_created_at));

    Ok(InspectReport {
        basin: snapshot.basin,
        basin_created_at,
        location: snapshot.location,
        export_name,
        generation,
        mode: effective_mode,
        delivered_proof,
        config_key,
        available_generations: Vec::new(),
        inconsistencies: plan.inconsistencies,
        deleted_streams: plan.deleted,
        summary,
        streams,
        stats: InspectStats {
            catalog_objects: index.catalog.len() as u64,
            checkpoint_objects: index.checkpoints.len() as u64,
            data_objects: referenced_data_files.len() as u64,
            data_bytes,
            bucket_data_objects: data_objects.len() as u64,
            bucket_data_bytes,
            elapsed_ms: started.elapsed().as_millis() as u64,
        },
    })
}

/// Imports generation `generation` of the basin under `basin_prefix` of `source` into `db` as
/// one basin.
///
/// `basin_prefix` is the basin's `…/<basin>` prefix. `db` must have no other writer and must
/// not already hold the basin. The basin becomes visible only once every stream has been loaded and
/// verified.
pub async fn import(
    db: &slatedb::Db,
    source: &dyn ObjectStore,
    basin_prefix: &str,
    generation: u64,
    options: ImportOptions,
) -> Result<ImportReport, ImportError> {
    let started = Instant::now();
    let retention_policy = match options.retention {
        Some(age) => RetentionPolicy::Age(age)
            .validate()
            .map_err(|e| ImportError::invalid("import options", "retention", e))?,
        None => RetentionPolicy::Infinite(),
    };
    let ttl = match retention_policy {
        RetentionPolicy::Age(age) => {
            let age = i64::try_from(age.as_millis()).unwrap_or(i64::MAX);
            Ttl::ExpireAtMillis(jiff::Timestamp::now().as_millisecond().saturating_add(age))
        }
        RetentionPolicy::Infinite() => Ttl::NoExpiry,
    };
    let progress = options.progress.clone();
    let concurrency = options.data_concurrency.max(1);
    let base = parse_basin_prefix(basin_prefix)?;
    let (effective_mode, index, config_objects, data_objects, delivered_proof) = read_index(
        source,
        &base,
        generation,
        options.mode,
        concurrency,
        &progress,
        &options.cancel,
    )
    .await?;
    if options.cancel.is_cancelled() {
        return Err(ImportError::Interrupted);
    }
    let mut plan = plan::plan(effective_mode, &index, options.apply_basin_deletion);
    if let Some(proof) = &delivered_proof {
        verify_delivered_proof_counts(proof, generation, &index, &mut plan.inconsistencies);
    }
    if !plan.inconsistencies.is_empty() {
        return Err(ImportError::Inconsistent(plan.inconsistencies));
    }
    let config_key = plan.config_key.clone().ok_or(ImportError::NoBasinConfig)?;
    let config_path = &config_objects[&config_key];
    let config_bytes = tokio::select! {
        biased;
        () = options.cancel.cancelled() => return Err(ImportError::Interrupted),
        res = get(source, config_path) => res?,
    };
    let snapshot =
        format::decode_basin_config(&config_bytes).map_err(|source| ImportError::Object {
            key: config_key.clone(),
            source,
        })?;
    verify_config_and_proof(
        &snapshot,
        &config_key,
        generation,
        delivered_proof.as_ref(),
        &mut plan.inconsistencies,
    );
    if !plan.inconsistencies.is_empty() {
        return Err(ImportError::Inconsistent(plan.inconsistencies));
    }
    let export_name = snapshot
        .export_name
        .or_else(|| delivered_proof.as_ref().map(|p| p.export_name.clone()));
    let basin = match options.basin {
        Some(basin) => basin,
        None => BasinName::from_str(&snapshot.basin)
            .map_err(|e| ImportError::invalid(&config_key, "basin name", e))?,
    };
    let basin_config = BasinConfig::try_from(snapshot.config)
        .map_err(|e| ImportError::invalid(&config_key, "config", e))?;

    let selected_streams = select_streams(&plan.streams, &options.stream_filter)?;

    let mut targets: HashMap<&SourceStreamId, Target<'_>> = HashMap::new();
    let mut routes = HashMap::new();
    let mut data_files = BTreeSet::new();
    for stream in &selected_streams {
        let StreamState::Ready(point) = &stream.state else {
            continue;
        };
        let name = StreamName::from_str(&stream.stream_name)
            .map_err(|e| ImportError::invalid(stream_subject(&stream.stream_id), "name", e))?;
        let meta = PreparedStreamMeta::prepare(stream, point, &basin_config, retention_policy)?;
        data_files.extend(&point.data_files);
        let stream_id = StreamId::new(&basin, &name);
        routes.insert(
            stream.stream_id.clone(),
            Route {
                stream_id,
                stream_name: name.clone(),
                start: point.start,
                end: point.end,
            },
        );
        targets.insert(
            &stream.stream_id,
            Target {
                plan: stream,
                point,
                stream_id,
                name,
                meta,
                loaded: BTreeMap::new(),
            },
        );
    }

    if options.cancel.is_cancelled() {
        return Err(ImportError::Interrupted);
    }

    // SlateDB fences out any earlier writer when opened, so an existing `BasinImportPending`
    // without a committed `BasinMeta` belongs to a crashed or killed import. Clean up its
    // recorded target streams before re-checking `ensure_output_empty`.
    if db
        .get(kv::basin_import_pending::ser_key(&basin))
        .await?
        .is_some()
        && db.get(kv::basin_meta::ser_key(&basin)).await?.is_none()
        && db
            .get(kv::basin_deletion_pending::ser_key(&basin))
            .await?
            .is_none()
    {
        tracing::warn!(%basin, "cleaning up incomplete import from a previous run");
        cleanup_pending_import(db, &basin).await?;
    }

    ensure_output_empty(db, &basin, &targets).await?;
    if options.cancel.is_cancelled() {
        return Err(ImportError::Interrupted);
    }

    // Mark the basin as mid-import durably (including every target stream name) before writing
    // any record keys so a crash or kill before `write_stream_meta` / `basin_meta` cannot leave
    // silent residue and can always be cleaned up by a later run or `--abort`.
    let mut pending_streams: Vec<StreamName> =
        targets.values().map(|target| target.name.clone()).collect();
    pending_streams.sort();
    let pending_txn = db.begin(IsolationLevel::SerializableSnapshot)?;
    pending_txn.put_bytes(
        kv::basin_import_pending::ser_key(&basin),
        kv::basin_import_pending::ser_value(&kv::basin_import_pending::BasinImportPending {
            streams: pending_streams,
        }),
    )?;
    db_txn_commit_durable(pending_txn).await?;

    // Data objects are fetched and decoded concurrently, on blocking threads since decoding is
    // CPU-bound. A single writer applies their records, so that it alone tracks what is loaded;
    // the bounded channel holds decoding back when the database is the slower side.
    let data_files: Vec<(&Path, u64)> = data_files
        .into_iter()
        .map(|rel_key| {
            let (full_path, size) = &data_objects[rel_key];
            (full_path, *size)
        })
        .collect();
    let data_bytes = data_files.iter().map(|(_, size)| size).sum();
    progress.data_bytes.store(data_bytes, Ordering::Relaxed);
    progress
        .data_objects
        .store(data_files.len() as u64, Ordering::Relaxed);

    let routes = Arc::new(routes);
    // Child token so internal decode/write failures stop sibling tasks without masking their
    // error as `ImportError::Interrupted`, while external cancellation stops everything.
    let cancel = options.cancel.child_token();
    let (entries_tx, entries_rx) = mpsc::channel(concurrency);
    let decode_cancel = cancel.clone();
    let decode = async move {
        let result = futures::stream::iter(data_files)
            .map(|(data_file, size)| {
                let (routes, entries_tx, cancel) =
                    (routes.clone(), entries_tx.clone(), decode_cancel.clone());
                let progress = &progress;
                async move {
                    let bytes = tokio::select! {
                        biased;
                        () = cancel.cancelled() => return Ok(()),
                        res = get(source, data_file) => res?,
                    };
                    if cancel.is_cancelled() {
                        return Ok(());
                    }
                    tokio::task::spawn_blocking(move || {
                        decode_rows(bytes, &routes, &entries_tx, &cancel)
                    })
                    .await?
                    .map_err(|error| match error {
                        DecodeError::Format(source) => ImportError::Object {
                            key: data_file.to_string(),
                            source,
                        },
                        DecodeError::Records { stream, problem } => {
                            ImportError::Records { stream, problem }
                        }
                    })?;
                    progress.data_objects_read.fetch_add(1, Ordering::Relaxed);
                    progress.data_bytes_read.fetch_add(size, Ordering::Relaxed);
                    Ok::<(), ImportError>(())
                }
            })
            .buffer_unordered(concurrency)
            .try_collect::<()>()
            .await;
        if result.is_err() {
            decode_cancel.cancel();
        }
        result
    };

    let load_result = async {
        // Wait for both tasks rather than short-circuiting with `try_join!`: dropping
        // `load_entries` mid-`db.write(batch)` lets SlateDB apply an already-queued batch after
        // `cleanup_failed_import` has scanned and cleared `BasinImportPending`.
        let (decode_res, write_res) = tokio::join!(
            decode,
            load_entries(
                db,
                &mut targets,
                entries_rx,
                ttl,
                &options.progress,
                &cancel
            )
        );
        decode_res?;
        write_res?;
        if options.cancel.is_cancelled() {
            return Err(ImportError::Interrupted);
        }

        for target in targets.values() {
            if options.cancel.is_cancelled() {
                return Err(ImportError::Interrupted);
            }
            verify_records(db, target).await?;
        }
        for target in targets.values() {
            if options.cancel.is_cancelled() {
                return Err(ImportError::Interrupted);
            }
            write_stream_meta(db, &basin, target).await?;
        }
        if options.cancel.is_cancelled() {
            return Err(ImportError::Interrupted);
        }

        // The basin row makes the streams visible, so it goes last and atomically clears the
        // in-flight import marker.
        let txn = db.begin(IsolationLevel::SerializableSnapshot)?;
        txn.put_bytes(
            kv::basin_meta::ser_key(&basin),
            kv::basin_meta::ser_value(&kv::basin_meta::BasinMeta {
                config: basin_config,
                created_at: jiff::Timestamp::now(),
                deleted_at: None,
                creation_idempotency_key: None,
            }),
        )?;
        txn.delete(kv::basin_import_pending::ser_key(&basin))?;
        db_txn_commit_durable(txn).await?;
        Ok::<(), ImportError>(())
    }
    .await;
    if let Err(err) = load_result {
        // Best-effort rollback of keys written by this failed or interrupted run.
        // `BasinImportPending` is removed only if every delete commits durably, so a failed
        // cleanup or crash can always be finished by a later run or `--abort`.
        if let Err(cleanup_err) = cleanup_pending_import(db, &basin).await {
            tracing::warn!(%basin, error = %cleanup_err, "failed to clean up incomplete import");
        }
        return Err(err);
    }

    let streams = selected_streams
        .into_iter()
        .map(|stream| StreamReport {
            stream: stream.stream_name.clone(),
            stream_name_incarnation: stream.name_incarnation,
            source_stream_id: stream.stream_id.clone(),
            outcome: match &stream.state {
                StreamState::Ready(point) => StreamOutcome::Restored {
                    base: point.base,
                    start: point.start,
                    end: point.end,
                    exported_retention_secs: targets
                        .get(&stream.stream_id)
                        .and_then(|target| target.meta.exported_retention.age())
                        .map(|age| age.as_secs()),
                    stop_shortfall: point.stop_shortfall,
                    basin_deleted: stream.basin_deletion_seal.is_some(),
                },
                StreamState::Pending(reason) => StreamOutcome::Pending {
                    reason: reason.clone(),
                },
                StreamState::NotCovered => StreamOutcome::NotCovered,
            },
        })
        .collect();
    Ok(ImportReport {
        basin,
        export_name,
        mode: effective_mode,
        delivered_proof,
        config_key,
        retention_secs: options.retention.map(|age| age.as_secs()),
        streams,
        deleted_streams: plan.deleted,
        stats: ImportStats {
            data_objects: options.progress.data_objects.load(Ordering::Relaxed),
            data_bytes,
            records: options.progress.records.load(Ordering::Relaxed),
            record_bytes: options.progress.record_bytes.load(Ordering::Relaxed),
            duplicate_records: options.progress.duplicate_records.load(Ordering::Relaxed),
            elapsed_ms: started.elapsed().as_millis() as u64,
        },
    })
}

async fn get(source: &dyn ObjectStore, path: &Path) -> Result<Bytes, ImportError> {
    Ok(source.get(path).await?.bytes().await?)
}

fn stream_subject(stream_id: &SourceStreamId) -> String {
    format!("stream {stream_id}")
}

enum IndexFileKind {
    Catalog,
    Checkpoints,
}

enum DecodedIndexFile {
    Catalog(String, Vec<format::CatalogRow>),
    Checkpoints(String, Vec<format::CheckpointRow>),
}

async fn list_kind(
    source: &dyn ObjectStore,
    basin_prefix: &Path,
    kind: &'static str,
    generation: u64,
) -> Result<Vec<slatedb::object_store::ObjectMeta>, ImportError> {
    let prefix = basin_prefix
        .clone()
        .join(kind)
        .join(format!("gen={generation}"));
    Ok(source.list(Some(&prefix)).try_collect().await?)
}

/// Extracts `<writer>` from `[...]<kind>/gen=<generation>/lane=<writer>/<filename>`.
fn lane_of_key<'a>(key: &'a str, kind: &str, generation: u64) -> Option<&'a str> {
    let marker = format!("{kind}/gen={generation}/");
    let rest = key
        .rsplit_once(&marker)
        .and_then(|(prefix, rest)| (prefix.is_empty() || prefix.ends_with('/')).then_some(rest))?;
    let (lane_seg, file_seg) = rest.split_once('/')?;
    if file_seg.is_empty() || file_seg.contains('/') {
        return None;
    }
    lane_seg
        .strip_prefix("lane=")
        .filter(|lane| !lane.is_empty())
}

fn verify_lane_counts<'a>(
    kind: &str,
    generation: u64,
    keys: impl IntoIterator<Item = &'a str>,
    expected: &BTreeMap<String, u64>,
    inconsistencies: &mut Vec<String>,
) {
    let mut actual: BTreeMap<&str, u64> = BTreeMap::new();
    for key in keys {
        match lane_of_key(key, kind, generation) {
            Some(lane) => *actual.entry(lane).or_default() += 1,
            None => inconsistencies.push(format!(
                "completion proof: unexpected {kind} object key {key}"
            )),
        }
    }
    let lanes: BTreeSet<&str> = expected
        .keys()
        .map(String::as_str)
        .chain(actual.keys().copied())
        .collect();
    for lane in lanes {
        let exp = expected.get(lane).copied().unwrap_or(0);
        let got = actual.get(lane).copied().unwrap_or(0);
        if exp != got {
            inconsistencies.push(format!(
                "completion proof expects {exp} {kind} objects for lane {lane}, found {got}"
            ));
        }
    }
}

fn verify_delivered_proof_counts(
    proof: &GenerationDeliveredProof,
    generation: u64,
    index: &ArchiveIndex,
    inconsistencies: &mut Vec<String>,
) {
    if proof.generation != generation {
        inconsistencies.push(format!(
            "completion proof is for generation {}, expected {generation}",
            proof.generation
        ));
    }
    let got_config = index.config_keys.len() as u64;
    if proof.objects.config != got_config {
        inconsistencies.push(format!(
            "completion proof expects {} config objects, found {got_config}",
            proof.objects.config
        ));
    }
    verify_lane_counts(
        "catalog",
        generation,
        index.catalog.keys().map(String::as_str),
        &proof.objects.catalog,
        inconsistencies,
    );
    verify_lane_counts(
        "checkpoints",
        generation,
        index.checkpoints.keys().map(String::as_str),
        &proof.objects.checkpoints,
        inconsistencies,
    );
    verify_lane_counts(
        "data",
        generation,
        index.data_keys.iter().map(String::as_str),
        &proof.objects.data,
        inconsistencies,
    );
}

fn verify_config_and_proof(
    snapshot: &BasinConfigSnapshot,
    config_key: &str,
    generation: u64,
    delivered_proof: Option<&GenerationDeliveredProof>,
    inconsistencies: &mut Vec<String>,
) {
    if snapshot.generation != generation {
        inconsistencies.push(format!(
            "basin config {config_key} is for generation {}, expected {generation}",
            snapshot.generation
        ));
    }
    let Some(proof) = delivered_proof else {
        return;
    };
    if proof.basin != snapshot.basin {
        inconsistencies.push(format!(
            "completion proof is for basin {:?}, but basin config is for {:?}",
            proof.basin, snapshot.basin
        ));
    }
    if let Some(created_at) = snapshot.basin_created_at
        && created_at != proof.basin_created_at
    {
        inconsistencies.push(format!(
            "completion proof basin_created_at {} disagrees with basin config {}",
            proof.basin_created_at, created_at
        ));
    }
    if let Some(export_name) = snapshot.export_name.as_deref()
        && export_name != proof.export_name
    {
        inconsistencies.push(format!(
            "completion proof export_name {:?} disagrees with basin config {:?}",
            proof.export_name, export_name
        ));
    }
}

async fn read_delivered_proof(
    source: &dyn ObjectStore,
    basin_prefix: &Path,
    generation: u64,
    cancel: &CancellationToken,
) -> Result<Option<GenerationDeliveredProof>, ImportError> {
    let path = basin_prefix
        .clone()
        .join("status")
        .join(format!("gen={generation}"))
        .join("delivered.json");
    let result = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(ImportError::Interrupted),
        res = source.get(&path) => res,
    };
    let bytes = match result {
        Ok(res) => tokio::select! {
            biased;
            () = cancel.cancelled() => return Err(ImportError::Interrupted),
            res = res.bytes() => res?,
        },
        Err(slatedb::object_store::Error::NotFound { .. }) => return Ok(None),
        Err(err) => return Err(ImportError::Source(err)),
    };
    let proof = format::decode_delivered_proof(&bytes).map_err(|source| ImportError::Object {
        key: path.to_string(),
        source,
    })?;
    Ok(Some(proof))
}

/// Checks `status/gen=<generation>/delivered.json` (unless explicitly unconfirmed), lists the
/// generation, and reads its catalog and checkpoint objects concurrently. Also returns the parsed
/// `Path` of each config object and the parsed `Path` and size of each data object keyed by its
/// basin-relative path, so listed keys are never re-encoded through `Path::from`.
#[allow(clippy::type_complexity)]
async fn read_index(
    source: &dyn ObjectStore,
    basin_prefix: &Path,
    generation: u64,
    requested_mode: Option<CatalogMode>,
    concurrency: usize,
    progress: &ImportProgress,
    cancel: &CancellationToken,
) -> Result<
    (
        CatalogMode,
        ArchiveIndex,
        HashMap<String, Path>,
        HashMap<String, (Path, u64)>,
        Option<GenerationDeliveredProof>,
    ),
    ImportError,
> {
    // Check `status/gen=<gen>/delivered.json` strictly BEFORE listing `config/`, `catalog/`,
    // `checkpoints/`, and `data/`. The exporting service writes `delivered.json` only after every
    // other object of the generation is durable, so observing it first guarantees the subsequent
    // listings cannot miss an object counted in the proof.
    let delivered_proof = match requested_mode {
        Some(CatalogMode::Unconfirmed) => None,
        None | Some(CatalogMode::Finished) => {
            read_delivered_proof(source, basin_prefix, generation, cancel).await?
        }
    };
    let effective_mode = match requested_mode {
        Some(mode) => mode,
        None if delivered_proof.is_some() => CatalogMode::Finished,
        None => CatalogMode::Unconfirmed,
    };

    let mut index = ArchiveIndex::default();
    let mut config_objects = HashMap::new();
    let mut data_objects = HashMap::new();
    let basin_str = basin_prefix.as_ref();

    // Each kind of object has the generations of the basin under its own prefix.
    let (config_objs, catalog_objs, checkpoint_objs, data_objs) = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(ImportError::Interrupted),
        res = async {
            tokio::try_join!(
                list_kind(source, basin_prefix, "config", generation),
                list_kind(source, basin_prefix, "catalog", generation),
                list_kind(source, basin_prefix, "checkpoints", generation),
                list_kind(source, basin_prefix, "data", generation),
            )
        } => res?,
    };

    // Config snapshots live directly under `<basin_prefix>/config/gen=<gen>/<file>`. Ignore
    // deeper objects so an export nested beneath an export-shaped custom prefix (e.g.
    // `config/gen=1/<basin>/config/gen=1/...`) cannot be mistaken for this prefix's config.
    let config_depth = basin_prefix.parts().count() + 3;
    for object in config_objs {
        if object.location.parts().count() != config_depth {
            continue;
        }
        let key = object.location.to_string();
        config_objects.insert(key.clone(), object.location);
        index.config_keys.insert(key);
    }
    for object in data_objs {
        let key = object.location.to_string();
        let rel_key = if basin_str.is_empty() {
            key
        } else {
            key.strip_prefix(basin_str)
                .and_then(|rest| rest.strip_prefix('/'))
                .expect("listed data object is under basin_prefix")
                .to_owned()
        };
        data_objects.insert(rel_key.clone(), (object.location, object.size));
        index.data_keys.insert(rel_key);
    }

    let index_files: Vec<(IndexFileKind, Path)> = catalog_objs
        .into_iter()
        .map(|obj| (IndexFileKind::Catalog, obj.location))
        .chain(
            checkpoint_objs
                .into_iter()
                .map(|obj| (IndexFileKind::Checkpoints, obj.location)),
        )
        .collect();
    progress
        .index_objects
        .store(index_files.len() as u64, Ordering::Relaxed);

    let decoded: Vec<DecodedIndexFile> = futures::stream::iter(index_files)
        .map(|(kind, path)| {
            let cancel = cancel.clone();
            async move {
                let bytes = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Err(ImportError::Interrupted),
                    res = get(source, &path) => res?,
                };
                if cancel.is_cancelled() {
                    return Err(ImportError::Interrupted);
                }
                let key = path.to_string();
                let decoded = tokio::task::spawn_blocking(move || match kind {
                    IndexFileKind::Catalog => format::decode_catalog(bytes)
                        .map(|rows| DecodedIndexFile::Catalog(key.clone(), rows))
                        .map_err(|source| ImportError::Object { key, source }),
                    IndexFileKind::Checkpoints => format::decode_checkpoints(bytes)
                        .map(|rows| DecodedIndexFile::Checkpoints(key.clone(), rows))
                        .map_err(|source| ImportError::Object { key, source }),
                })
                .await??;
                progress.index_objects_read.fetch_add(1, Ordering::Relaxed);
                Ok::<_, ImportError>(decoded)
            }
        })
        .buffer_unordered(concurrency)
        .try_collect()
        .await?;

    for file in decoded {
        match file {
            DecodedIndexFile::Catalog(key, rows) => {
                index.catalog.insert(key, rows);
            }
            DecodedIndexFile::Checkpoints(key, rows) => {
                index.checkpoints.insert(key, rows);
            }
        }
    }
    Ok((
        effective_mode,
        index,
        config_objects,
        data_objects,
        delivered_proof,
    ))
}

async fn prefix_non_empty(db: &slatedb::Db, prefix: Bytes) -> Result<bool, ImportError> {
    let end = kv::increment_bytes(prefix.clone().into()).expect("non-empty");
    Ok(db.scan(prefix..end).await?.next().await?.is_some())
}

/// Lite derives a stream's ID from its name, so anything left under the basin's names by an
/// earlier import or pending deletion would surface as part of this one.
async fn ensure_output_empty(
    db: &slatedb::Db,
    basin: &BasinName,
    targets: &HashMap<&SourceStreamId, Target<'_>>,
) -> Result<(), ImportError> {
    let stream_metas = kv::stream_meta::ser_key_prefix(basin, &StreamNamePrefix::default())
        ..kv::stream_meta::ser_key_prefix_end(basin, &StreamNamePrefix::default());
    if db.get(kv::basin_meta::ser_key(basin)).await?.is_some()
        || db
            .get(kv::basin_deletion_pending::ser_key(basin))
            .await?
            .is_some()
        || db
            .get(kv::basin_import_pending::ser_key(basin))
            .await?
            .is_some()
        || db.scan(stream_metas).await?.next().await?.is_some()
    {
        return Err(ImportError::OutputNotEmpty(basin.clone()));
    }
    for target in targets.values() {
        let stream_id = target.stream_id;
        if db
            .get(kv::stream_id_mapping::ser_key(stream_id))
            .await?
            .is_some()
            || db
                .get(kv::stream_tail_position::ser_key(stream_id))
                .await?
                .is_some()
            || db
                .get(kv::stream_trim_point::ser_key(stream_id))
                .await?
                .is_some()
            || prefix_non_empty(db, kv::stream_record_data::ser_key_prefix(stream_id)).await?
            || prefix_non_empty(db, kv::stream_record_timestamp::ser_key_prefix(stream_id)).await?
        {
            return Err(ImportError::OutputNotEmpty(basin.clone()));
        }
    }
    Ok(())
}

fn stored_record(row: &RecordRow) -> Result<Metered<StoredRecord>, String> {
    let metered_size = row.metered_size as usize;
    if metered_size > MAX_STORED_METERED_SIZE {
        return Err(format!(
            "metered size {metered_size} exceeds maximum {MAX_STORED_METERED_SIZE}"
        ));
    }
    let record = match &row.body {
        RecordBody::Envelope { headers, body } | RecordBody::Command { headers, body } => {
            let record =
                Record::try_from_parts(headers.clone(), body.clone()).map_err(|e| e.to_string())?;
            let is_command = matches!(record, Record::Command(_));
            if is_command != matches!(row.body, RecordBody::Command { .. }) {
                return Err("the record's kind does not match its headers".to_owned());
            }
            // Trust the exported `metered_size` just like `s2-storage`'s framing decoder does, so
            // historical records sized under an earlier metering formula still import cleanly.
            StoredRecord::Plaintext(record)
        }
        RecordBody::Encrypted { ciphertext } => StoredRecord::Encrypted {
            metered_size,
            record: EncryptedRecord::try_from(ciphertext.clone()).map_err(|e| e.to_string())?,
        },
    };
    Ok(Metered::with_size(metered_size, record))
}

async fn write(db: &slatedb::Db, batch: WriteBatch, bytes: usize) -> Result<(), slatedb::Error> {
    // SlateDB rejects an empty batch.
    if bytes == 0 {
        return Ok(());
    }
    // Durability is awaited once, when the basin row is committed.
    db.write(batch).await?;
    Ok(())
}

enum DecodeError {
    Format(FormatError),
    Records {
        stream: SourceStreamId,
        problem: String,
    },
}

/// Turns the rows of one data object that fall within a restored range into database entries.
fn decode_rows(
    bytes: Bytes,
    routes: &HashMap<SourceStreamId, Route>,
    entries: &mpsc::Sender<Vec<Entry>>,
    cancel: &CancellationToken,
) -> Result<(), DecodeError> {
    let batches = format::decode_records(bytes, DECODE_BATCH_ROWS).map_err(DecodeError::Format)?;
    for rows in batches {
        if cancel.is_cancelled() {
            return Ok(());
        }
        let mut batch = Vec::new();
        for row in rows.map_err(DecodeError::Format)? {
            let Some(route) = routes.get(&row.stream_id) else {
                continue;
            };
            if row.seq_num < route.start || row.seq_num >= route.end {
                continue;
            }
            let problem = |problem: String| DecodeError::Records {
                stream: row.stream_id.clone(),
                problem: format!("seq {}: {problem}", row.seq_num),
            };
            if *row.stream_name != *route.stream_name {
                return Err(problem(format!(
                    "recorded under the name {:?} but the stream is {:?}",
                    row.stream_name, route.stream_name
                )));
            }
            let record = stored_record(&row).map_err(problem)?;
            let position = StreamPosition {
                seq_num: row.seq_num,
                timestamp: row.timestamp,
            };
            batch.push(Entry {
                source: row.stream_id,
                position,
                key: kv::stream_record_data::ser_key(route.stream_id, position),
                value: kv::stream_record_data::ser_value(record.as_ref()),
            });
        }
        if !batch.is_empty() && entries.blocking_send(batch).is_err() {
            // The writer failed, and reports why.
            return Ok(());
        }
    }
    Ok(())
}

async fn load_entries(
    db: &slatedb::Db,
    targets: &mut HashMap<&SourceStreamId, Target<'_>>,
    mut entries: mpsc::Receiver<Vec<Entry>>,
    ttl: Ttl,
    progress: &ImportProgress,
    cancel: &CancellationToken,
) -> Result<(), ImportError> {
    let result = async {
        let put_options = PutOptions { ttl };
        let mut batch = WriteBatch::new();
        let mut batch_bytes = 0;
        loop {
            let entries = tokio::select! {
                biased;
                () = cancel.cancelled() => return Ok(()),
                maybe = entries.recv() => match maybe {
                    Some(entries) => entries,
                    None => break,
                },
            };
            for entry in entries {
                if cancel.is_cancelled() {
                    return Ok(());
                }
                let Entry {
                    source,
                    position,
                    key,
                    value,
                } = entry;
                let target = targets.get_mut(&source).expect("routed to a target");
                if !target.mark_loaded(position.seq_num) {
                    // Data objects can overlap. Every copy of a position must be the same record.
                    write(db, std::mem::take(&mut batch), batch_bytes).await?;
                    batch_bytes = 0;
                    if db.get(&key).await?.as_ref() != Some(&value) {
                        return Err(ImportError::Records {
                            stream: source,
                            problem: format!(
                                "seq {}: two copies of the record differ",
                                position.seq_num
                            ),
                        });
                    }
                    progress.duplicate_records.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                progress.records.fetch_add(1, Ordering::Relaxed);
                progress
                    .record_bytes
                    .fetch_add(value.len() as u64, Ordering::Relaxed);
                batch_bytes += key.len() + value.len();
                batch.put_with_options(key, value, &put_options);
                batch.put_with_options(
                    kv::stream_record_timestamp::ser_key(target.stream_id, position),
                    kv::stream_record_timestamp::ser_value(),
                    &put_options,
                );
                if batch_bytes >= WRITE_BATCH_BYTES {
                    write(db, std::mem::take(&mut batch), batch_bytes).await?;
                    batch_bytes = 0;
                }
            }
        }
        if cancel.is_cancelled() {
            return Ok(());
        }
        write(db, batch, batch_bytes).await?;
        Ok(())
    }
    .await;
    if result.is_err() {
        cancel.cancel();
    }
    result
}

/// Checks that the database holds exactly the records of the target's range, in order.
///
/// It scans the timestamp index, which is ordered by timestamp and then sequence number and has
/// no values, so the records themselves are not read back.
async fn verify_records(db: &slatedb::Db, target: &Target<'_>) -> Result<(), ImportError> {
    let point = target.point;
    let problem = |problem: String| ImportError::Records {
        stream: target.plan.stream_id.clone(),
        problem,
    };
    let missing = match target.loaded.first_key_value() {
        None => (point.start < point.end).then_some(point.start),
        Some((start, _)) if *start != point.start => Some(point.start),
        Some((_, end)) => (*end != point.end).then_some(*end),
    };
    if let Some(missing) = missing {
        return Err(problem(format!(
            "seq {missing} of [{}, {}) is in no data object",
            point.start, point.end
        )));
    }

    let prefix = kv::stream_record_timestamp::ser_key_prefix(target.stream_id);
    let end = kv::increment_bytes(prefix.clone().into()).expect("non-empty");
    let mut records = db.scan(prefix..end).await?;
    let mut expected = point.start;
    let mut last_timestamp: Option<Timestamp> = None;
    while let Some(entry) = records.next().await? {
        let (_, position) = kv::stream_record_timestamp::deser_key(entry.key)?;
        if position.seq_num != expected || expected >= point.end {
            return Err(problem(format!(
                "found seq {} at timestamp {} where seq {expected} of [{}, {}) was expected; \
                 timestamps must not go backwards",
                position.seq_num, position.timestamp, point.start, point.end
            )));
        }
        last_timestamp = Some(position.timestamp);
        expected += 1;
    }
    if expected != point.end {
        return Err(problem(format!(
            "loaded through {expected} of [{}, {})",
            point.start, point.end
        )));
    }
    if let Some(last) = last_timestamp
        && point.tail_timestamp != Some(last)
    {
        return Err(problem(format!(
            "its last record has timestamp {last} but its checkpoint says {:?}",
            point.tail_timestamp
        )));
    }
    Ok(())
}

async fn write_stream_meta(
    db: &slatedb::Db,
    basin: &BasinName,
    target: &Target<'_>,
) -> Result<(), ImportError> {
    let meta = &target.meta;
    let stream_id = target.stream_id;
    let txn = db.begin(IsolationLevel::SerializableSnapshot)?;
    txn.put_bytes(
        kv::stream_meta::ser_key(basin, &target.name),
        kv::stream_meta::ser_value(&kv::stream_meta::StreamMeta {
            config: meta.config.clone(),
            cipher: meta.cipher,
            created_at: meta.created_at,
            deleted_at: None,
            creation_idempotency_key: None,
            encryption_aad: meta.encryption_aad.clone(),
        }),
    )?;
    txn.put_bytes(
        kv::stream_id_mapping::ser_key(stream_id),
        kv::stream_id_mapping::ser_value(basin, &target.name),
    )?;
    txn.put_bytes(
        kv::stream_tail_position::ser_key(stream_id),
        kv::stream_tail_position::ser_value(meta.tail),
    )?;
    if meta.fencing_token != FencingToken::default() {
        txn.put_bytes(
            kv::stream_fencing_token::ser_key(stream_id),
            kv::stream_fencing_token::ser_value(&meta.fencing_token),
        )?;
    }
    if let Some(min_age) = meta.config.delete_on_empty.min_age() {
        doe::schedule(&txn, stream_id, TimestampSecs::after(min_age)).await?;
    }
    txn.commit().await?;
    Ok(())
}

async fn delete_prefix(db: &slatedb::Db, prefix: Bytes) -> Result<(), StorageError> {
    const DELETE_BATCH_KEYS: usize = 10_000;
    let end = kv::increment_bytes(prefix.clone().into()).expect("non-empty");
    let mut it = db.scan(prefix..end).await?;
    let mut batch = WriteBatch::new();
    let mut count = 0;
    while let Some(entry) = it.next().await? {
        batch.delete(entry.key);
        count += 1;
        if count >= DELETE_BATCH_KEYS {
            db.write(batch).await?.await_durable().await?;
            batch = WriteBatch::new();
            count = 0;
        }
    }
    if !batch.is_empty() {
        db.write(batch).await?.await_durable().await?;
    }
    Ok(())
}

/// Cleans up an incomplete import for `basin` left by a crashed or killed import run.
///
/// Returns `Ok(true)` if a pending import marker was found and cleaned up, or `Ok(false)` if
/// no incomplete import existed for `basin`.
pub async fn abort_import(db: &slatedb::Db, basin: &BasinName) -> Result<bool, ImportError> {
    Ok(cleanup_pending_import(db, basin).await?)
}

async fn cleanup_pending_import(db: &slatedb::Db, basin: &BasinName) -> Result<bool, StorageError> {
    let Some(raw) = db.get(kv::basin_import_pending::ser_key(basin)).await? else {
        return Ok(false);
    };
    if db.get(kv::basin_meta::ser_key(basin)).await?.is_some()
        || db
            .get(kv::basin_deletion_pending::ser_key(basin))
            .await?
            .is_some()
    {
        return Err(StorageError::InvariantViolation(format!(
            "basin `{basin}` already exists or is being deleted alongside an incomplete import marker"
        )));
    }
    let pending = kv::basin_import_pending::deser_value(raw)?;
    let mut streams: BTreeSet<StreamName> = pending.streams.into_iter().collect();

    // Also include any `StreamMeta` rows already written under `basin`, defensively.
    let stream_metas = kv::stream_meta::ser_key_prefix(basin, &StreamNamePrefix::default())
        ..kv::stream_meta::ser_key_prefix_end(basin, &StreamNamePrefix::default());
    let mut it = db.scan(stream_metas).await?;
    while let Some(entry) = it.next().await? {
        let (_, name) = kv::stream_meta::deser_key(entry.key)?;
        streams.insert(name);
    }

    for name in streams {
        let stream_id = StreamId::new(basin, &name);
        delete_prefix(db, kv::stream_record_data::ser_key_prefix(stream_id)).await?;
        delete_prefix(db, kv::stream_record_timestamp::ser_key_prefix(stream_id)).await?;
        let txn = db.begin(IsolationLevel::SerializableSnapshot)?;
        txn.delete(kv::stream_meta::ser_key(basin, &name))?;
        txn.delete(kv::stream_id_mapping::ser_key(stream_id))?;
        txn.delete(kv::stream_tail_position::ser_key(stream_id))?;
        txn.delete(kv::stream_fencing_token::ser_key(stream_id))?;
        doe::clear(&txn, stream_id).await?;
        db_txn_commit_durable(txn).await?;
    }
    let txn = db.begin(IsolationLevel::SerializableSnapshot)?;
    txn.delete(kv::basin_import_pending::ser_key(basin))?;
    db_txn_commit_durable(txn).await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use arrow_array::{
        ArrayRef, BinaryArray, BooleanArray, Decimal128Array, Int32Array, Int64Array, RecordBatch,
        StringArray, TimestampMicrosecondArray,
        builder::{BinaryBuilder, ListBuilder, StructBuilder},
    };
    use arrow_schema::{DataType, Field, Fields, Schema, TimeUnit};
    use parquet::{
        arrow::ArrowWriter,
        file::{metadata::KeyValue, properties::WriterProperties},
    };
    use s2_api::v1::error::{ErrorCode, ErrorResponse};
    use s2_common::record::MeteredSize as _;
    use slatedb::object_store::{PutPayload, memory::InMemory};

    use super::*;

    fn write_parquet(schema: Arc<Schema>, batch: &RecordBatch) -> Bytes {
        let mut buf = Vec::new();
        let props = WriterProperties::builder()
            .set_key_value_metadata(Some(vec![KeyValue::new(
                "s2.export.format_version".to_owned(),
                "1".to_owned(),
            )]))
            .build();
        let mut writer = ArrowWriter::try_new(&mut buf, schema, Some(props)).unwrap();
        writer.write(batch).unwrap();
        writer.close().unwrap();
        Bytes::from(buf)
    }

    /// A catalog row: `(stream_id, name)` and, for a tombstone, its seal point and reason.
    type CatalogFixture<'a> = (&'a str, &'a str, Option<(i64, Option<&'a str>)>);

    fn make_catalog_parquet(streams: &[(&str, &str)]) -> Bytes {
        let rows: Vec<CatalogFixture<'_>> = streams
            .iter()
            .map(|(id, name)| (*id, *name, None))
            .collect();
        make_catalog_rows_parquet(&rows, false)
    }

    /// `with_reason_column: false` writes the file as before the export recorded a reason.
    fn make_catalog_rows_parquet(rows: &[CatalogFixture<'_>], with_reason_column: bool) -> Bytes {
        let ts_type = DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into()));
        let mut fields = vec![
            Field::new("basin", DataType::Utf8, false),
            Field::new("generation", DataType::Int64, false),
            Field::new("stream", DataType::Utf8, false),
            Field::new("stream_id", DataType::Utf8, false),
            Field::new("stream_name_incarnation", DataType::Int64, false),
            Field::new("event_time", ts_type.clone(), false),
            Field::new("event_kind", DataType::Utf8, false),
            Field::new("seal_point", DataType::Int64, true),
        ];
        let n = rows.len();
        let mut columns = vec![
            Arc::new(StringArray::from(vec!["test-basin"; n])) as ArrayRef,
            Arc::new(Int64Array::from(vec![1i64; n])),
            Arc::new(StringArray::from(
                rows.iter().map(|(_, name, _)| *name).collect::<Vec<_>>(),
            )),
            Arc::new(StringArray::from(
                rows.iter().map(|(id, ..)| *id).collect::<Vec<_>>(),
            )),
            Arc::new(Int64Array::from(vec![0i64; n])),
            Arc::new(
                TimestampMicrosecondArray::from(vec![1_700_000_000_000_000i64; n])
                    .with_timezone("UTC"),
            ),
            Arc::new(StringArray::from(
                rows.iter()
                    .map(|(.., tombstone)| match tombstone {
                        Some(_) => "deleted",
                        None => "snapshot",
                    })
                    .collect::<Vec<_>>(),
            )),
            Arc::new(Int64Array::from(
                rows.iter()
                    .map(|(.., tombstone)| tombstone.map(|(seal_point, _)| seal_point))
                    .collect::<Vec<_>>(),
            )),
        ];
        if with_reason_column {
            fields.push(Field::new("deletion_reason", DataType::Utf8, true));
            columns.push(Arc::new(StringArray::from(
                rows.iter()
                    .map(|(.., tombstone)| tombstone.and_then(|(_, reason)| reason))
                    .collect::<Vec<_>>(),
            )));
        }
        fields.extend([
            Field::new("stop_target", DataType::Int64, true),
            Field::new("cipher", DataType::Utf8, true),
            Field::new("created_at", ts_type.clone(), false),
            Field::new("deleted_at", ts_type, true),
            Field::new("config_version", DataType::Int64, false),
            Field::new("config_json", DataType::Utf8, false),
            Field::new("has_data", DataType::Boolean, false),
        ]);
        columns.extend([
            Arc::new(Int64Array::from(vec![None; n])) as ArrayRef,
            Arc::new(StringArray::from(vec![Option::<&str>::None; n])),
            Arc::new(
                TimestampMicrosecondArray::from(vec![1_700_000_000_000_000i64; n])
                    .with_timezone("UTC"),
            ),
            Arc::new(
                TimestampMicrosecondArray::from(vec![Option::<i64>::None; n]).with_timezone("UTC"),
            ),
            Arc::new(Int64Array::from(vec![1i64; n])),
            Arc::new(StringArray::from(vec!["{}"; n])),
            Arc::new(BooleanArray::from(vec![true; n])),
        ]);
        let schema = Arc::new(Schema::new(fields));
        let batch = RecordBatch::try_new(schema.clone(), columns).unwrap();
        write_parquet(schema, &batch)
    }

    fn make_checkpoint_parquet(
        stream_id: &str,
        stream_name: &str,
        end_seq: i64,
        tail_ts: i64,
        data_file: &str,
    ) -> Bytes {
        let schema = Arc::new(Schema::new(vec![
            Field::new("basin", DataType::Utf8, false),
            Field::new("generation", DataType::Int64, false),
            Field::new("stream", DataType::Utf8, false),
            Field::new("stream_id", DataType::Utf8, false),
            Field::new("base", DataType::Int64, false),
            Field::new("first_seq", DataType::Int64, false),
            Field::new("end_seq", DataType::Int64, false),
            Field::new("data_file", DataType::Utf8, true),
            Field::new("tail_timestamp", DataType::Int64, true),
            Field::new("tail_timestamp_overflow", DataType::Decimal128(20, 0), true),
            Field::new("applied_point", DataType::Int64, true),
            Field::new("fencing_token", DataType::Utf8, true),
            Field::new("explicit_trim_point", DataType::Int64, true),
        ]));
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(StringArray::from(vec!["test-basin"])) as ArrayRef,
                Arc::new(Int64Array::from(vec![1])),
                Arc::new(StringArray::from(vec![stream_name])),
                Arc::new(StringArray::from(vec![stream_id])),
                Arc::new(Int64Array::from(vec![0])),
                Arc::new(Int64Array::from(vec![0])),
                Arc::new(Int64Array::from(vec![end_seq])),
                Arc::new(StringArray::from(vec![Some(data_file)])),
                Arc::new(Int64Array::from(vec![Some(tail_ts)])),
                Arc::new(
                    Decimal128Array::from(vec![Option::<i128>::None])
                        .with_precision_and_scale(20, 0)
                        .unwrap(),
                ),
                Arc::new(Int64Array::from(vec![Some(0)])),
                Arc::new(StringArray::from(vec![Some("")])),
                Arc::new(Int64Array::from(vec![Some(0)])),
            ],
        )
        .unwrap();
        write_parquet(schema, &batch)
    }

    fn make_data_parquet(stream_id: &str, stream_name: &str, body: &[u8], ts: i64) -> Bytes {
        let header_fields = Fields::from(vec![
            Field::new("name", DataType::Binary, false),
            Field::new("value", DataType::Binary, false),
        ]);
        let headers_field = Arc::new(Field::new(
            "element",
            DataType::Struct(header_fields.clone()),
            false,
        ));
        let schema = Arc::new(Schema::new(vec![
            Field::new("basin", DataType::Utf8, false),
            Field::new("generation", DataType::Int64, false),
            Field::new("stream", DataType::Utf8, false),
            Field::new("stream_id", DataType::Utf8, false),
            Field::new("seq_num", DataType::Int64, false),
            Field::new("timestamp", DataType::Int64, false),
            Field::new("timestamp_overflow", DataType::Decimal128(20, 0), true),
            Field::new("kind", DataType::Utf8, false),
            Field::new("headers", DataType::List(headers_field.clone()), true),
            Field::new("body", DataType::Binary, true),
            Field::new("ciphertext", DataType::Binary, true),
            Field::new("metered_size", DataType::Int32, false),
        ]));
        let mut headers = ListBuilder::new(StructBuilder::new(
            header_fields,
            vec![
                Box::new(BinaryBuilder::new()),
                Box::new(BinaryBuilder::new()),
            ],
        ))
        .with_field(headers_field);
        headers.append(true);
        let metered_size = Record::try_from_parts(vec![], Bytes::copy_from_slice(body))
            .unwrap()
            .metered_size() as i32;
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(StringArray::from(vec!["test-basin"])) as ArrayRef,
                Arc::new(Int64Array::from(vec![1])),
                Arc::new(StringArray::from(vec![stream_name])),
                Arc::new(StringArray::from(vec![stream_id])),
                Arc::new(Int64Array::from(vec![0])),
                Arc::new(Int64Array::from(vec![ts])),
                Arc::new(
                    Decimal128Array::from(vec![Option::<i128>::None])
                        .with_precision_and_scale(20, 0)
                        .unwrap(),
                ),
                Arc::new(StringArray::from(vec!["envelope"])),
                Arc::new(headers.finish()),
                Arc::new(BinaryArray::from_opt_vec(vec![Some(body)])),
                Arc::new(BinaryArray::from_opt_vec(vec![None])),
                Arc::new(Int32Array::from(vec![metered_size])),
            ],
        )
        .unwrap();
        write_parquet(schema, &batch)
    }

    async fn put_obj(store: &InMemory, key: &str, bytes: Bytes) {
        store
            .put(&Path::parse(key).unwrap(), PutPayload::from_bytes(bytes))
            .await
            .unwrap();
    }

    async fn seed_two_stream_export_at(store: &InMemory, prefix: &str, corrupt_beta_data: bool) {
        let config_json = Bytes::from_static(
            br#"{"format_version":1,"generation":1,"basin":"test-basin","revision":1,"observed_at":"2026-12-18T00:00:00Z","config":{}}"#,
        );
        put_obj(
            store,
            &format!("{prefix}/config/gen=1/fffffffe_rev=1.json"),
            config_json,
        )
        .await;
        let id_a = "00000000000000000000000000000001";
        let id_b = "00000000000000000000000000000002";
        put_obj(
            store,
            &format!("{prefix}/catalog/gen=1/lane=r0/00000001_00000000.parquet"),
            make_catalog_parquet(&[(id_a, "alpha"), (id_b, "beta")]),
        )
        .await;
        let rel_a = "data/gen=1/lane=r0/00000001_00000000.parquet";
        let rel_b = "data/gen=1/lane=r0/00000001_00000001.parquet";
        put_obj(
            store,
            &format!("{prefix}/checkpoints/gen=1/lane=r0/00000001_00000000.parquet"),
            make_checkpoint_parquet(id_a, "alpha", 1, 1000, rel_a),
        )
        .await;
        put_obj(
            store,
            &format!("{prefix}/checkpoints/gen=1/lane=r0/00000001_00000001.parquet"),
            make_checkpoint_parquet(id_b, "beta", 1, 2000, rel_b),
        )
        .await;
        put_obj(
            store,
            &format!("{prefix}/{rel_a}"),
            make_data_parquet(id_a, "alpha", b"hello-alpha", 1000),
        )
        .await;
        let beta_bytes = if corrupt_beta_data {
            Bytes::from_static(b"not-a-parquet-file")
        } else {
            make_data_parquet(id_b, "beta", b"hello-beta", 2000)
        };
        put_obj(store, &format!("{prefix}/{rel_b}"), beta_bytes).await;
    }

    async fn seed_two_stream_export(store: &InMemory, corrupt_beta_data: bool) {
        seed_two_stream_export_at(store, "p/test-basin", corrupt_beta_data).await;
    }

    #[tokio::test]
    async fn stream_filter_skips_unrelated_data_files_and_rejects_unknown_streams() {
        // `beta`'s data object is corrupt: if the filtered import ever fetched it, it would fail.
        let source = InMemory::new();
        seed_two_stream_export(&source, true).await;

        let db_store = Arc::new(InMemory::new());
        let db = slatedb::Db::builder("", db_store).build().await.unwrap();

        // Unknown `--stream` fails before touching the database.
        let missing = import(
            &db,
            &source,
            "p/test-basin",
            1,
            ImportOptions {
                stream_filter: StreamFilter {
                    names: BTreeSet::from(["nonexistent".to_owned()]),
                    prefixes: vec![],
                },
                data_concurrency: 4,
                ..Default::default()
            },
        )
        .await;
        assert!(matches!(missing, Err(ImportError::StreamNotFound(name)) if name == "nonexistent"));

        // Selecting only `alpha` succeeds, skips `beta`'s corrupt data file, tracks index progress,
        // and clears `BasinImportPending` on commit.
        let progress = Arc::new(ImportProgress::default());
        let report = import(
            &db,
            &source,
            "p/test-basin",
            1,
            ImportOptions {
                stream_filter: StreamFilter {
                    names: BTreeSet::from(["alpha".to_owned()]),
                    prefixes: vec![],
                },
                data_concurrency: 4,
                progress: progress.clone(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(report.streams.len(), 1);
        assert_eq!(report.streams[0].stream, "alpha");
        assert_eq!(report.stats.data_objects, 1);
        assert_eq!(report.stats.records, 1);
        assert_eq!(progress.index_objects.load(Ordering::Relaxed), 3);
        assert_eq!(progress.index_objects_read.load(Ordering::Relaxed), 3);

        let basin = BasinName::from_str("test-basin").unwrap();
        assert!(
            db.get(kv::basin_import_pending::ser_key(&basin))
                .await
                .unwrap()
                .is_none()
        );
        db.close().await.unwrap();
    }

    #[tokio::test]
    async fn failed_import_rolls_back_and_pending_marker_blocks_exposure_and_adoption() {
        use bytesize::ByteSize;
        use s2_common::{
            basin::ListBasinsRequest, resources::ProvisionMode, stream::ListStreamsRequest,
        };

        use crate::backend::{
            Backend,
            error::{CheckTailError, ListStreamsError, ProvisionBasinError},
        };

        // 1. An in-process failure mid-load rolls back written records and clears the pending
        // marker, allowing a clean retry against a repaired export.
        let broken_source = InMemory::new();
        seed_two_stream_export(&broken_source, true).await;

        let db_store = Arc::new(InMemory::new());
        let db = slatedb::Db::builder("", db_store.clone())
            .build()
            .await
            .unwrap();
        let first = import(
            &db,
            &broken_source,
            "p/test-basin",
            1,
            ImportOptions {
                data_concurrency: 1,
                ..Default::default()
            },
        )
        .await;
        assert!(matches!(first, Err(ImportError::Object { .. })));

        // 1b. An interrupted import (Ctrl-C / cancellation token) returns `Interrupted` and
        // leaves no pending marker or partial data behind.
        let pre_cancelled = CancellationToken::new();
        pre_cancelled.cancel();
        let interrupted = import(
            &db,
            &broken_source,
            "p/test-basin",
            1,
            ImportOptions {
                cancel: pre_cancelled,
                ..Default::default()
            },
        )
        .await;
        assert!(matches!(interrupted, Err(ImportError::Interrupted)));

        let clean_source = InMemory::new();
        seed_two_stream_export(&clean_source, false).await;
        let retry = import(
            &db,
            &clean_source,
            "p/test-basin",
            1,
            ImportOptions {
                data_concurrency: 4,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(retry.stats.records, 2);
        db.close().await.unwrap();

        // 2. A crash/SIGKILL that leaves `BasinImportPending` plus partially written records
        // (including records written before `StreamMeta`) must stay invisible after restart,
        // refuse basin creation with a clear non-retryable 409 error, and be recoverable via
        // either `abort_import` or re-running `import` (even with a different stream filter).
        let basin = BasinName::from_str("test-basin").unwrap();
        let alpha = StreamName::from_str("alpha").unwrap();
        let beta = StreamName::from_str("beta").unwrap();
        let alpha_id = StreamId::new(&basin, &alpha);
        let beta_id = StreamId::new(&basin, &beta);

        let seed_crashed_db = || {
            let basin = basin.clone();
            let alpha = alpha.clone();
            let beta = beta.clone();
            async move {
                let crashed_store = Arc::new(InMemory::new());
                let db = slatedb::Db::builder("", crashed_store.clone())
                    .build()
                    .await
                    .unwrap();
                let pos = StreamPosition {
                    seq_num: 0,
                    timestamp: 1000,
                };
                let rec = Record::try_from_parts(vec![], Bytes::from_static(b"leftover")).unwrap();
                let stored = StoredRecord::Plaintext(rec);
                let txn = db.begin(IsolationLevel::SerializableSnapshot).unwrap();
                txn.put_bytes(
                    kv::basin_import_pending::ser_key(&basin),
                    kv::basin_import_pending::ser_value(
                        &kv::basin_import_pending::BasinImportPending {
                            streams: vec![alpha.clone(), beta.clone()],
                        },
                    ),
                )
                .unwrap();
                // `alpha` has records written before any `StreamMeta`; `beta` has partial metadata.
                txn.put_bytes(
                    kv::stream_record_data::ser_key(alpha_id, pos),
                    kv::stream_record_data::ser_value((&stored).into()),
                )
                .unwrap();
                txn.put_bytes(
                    kv::stream_record_timestamp::ser_key(alpha_id, pos),
                    kv::stream_record_timestamp::ser_value(),
                )
                .unwrap();
                txn.put_bytes(
                    kv::stream_meta::ser_key(&basin, &beta),
                    kv::stream_meta::ser_value(&kv::stream_meta::StreamMeta {
                        config: StreamConfig::default(),
                        cipher: None,
                        created_at: jiff::Timestamp::now(),
                        deleted_at: None,
                        creation_idempotency_key: None,
                        encryption_aad: None,
                    }),
                )
                .unwrap();
                txn.put_bytes(
                    kv::stream_id_mapping::ser_key(beta_id),
                    kv::stream_id_mapping::ser_value(&basin, &beta),
                )
                .unwrap();
                txn.put_bytes(
                    kv::stream_tail_position::ser_key(beta_id),
                    kv::stream_tail_position::ser_value(StreamPosition::MIN),
                )
                .unwrap();
                db_txn_commit_durable(txn).await.unwrap();
                db.close().await.unwrap();
                crashed_store
            }
        };

        // 2a. Before recovery, the crashed basin stays invisible and `provision_basin` returns
        // a non-retryable 409 `basin_import_pending` error. After `abort_import`, creating the
        // basin and stream `alpha` starts cleanly at `StreamPosition::MIN`.
        let crashed_store = seed_crashed_db().await;
        let reopened = slatedb::Db::builder("", crashed_store.clone())
            .build()
            .await
            .unwrap();
        let backend = Backend::new(reopened, ByteSize::mib(10));
        let basins = backend
            .list_basins(ListBasinsRequest::default())
            .await
            .unwrap();
        assert!(basins.values.is_empty());
        assert!(matches!(
            backend
                .list_streams(basin.clone(), ListStreamsRequest::default())
                .await,
            Err(ListStreamsError::BasinNotFound(_))
        ));
        assert!(matches!(
            backend
                .open_for_check_tail(&basin, &beta, OptionalStreamConfig::default())
                .await,
            Err(CheckTailError::BasinNotFound(_))
        ));
        for mode in [
            ProvisionMode::CreateOnly {
                request_token: None,
            },
            ProvisionMode::Ensure,
        ] {
            let err = backend
                .provision_basin(basin.clone(), BasinConfig::default(), mode)
                .await
                .unwrap_err();
            assert!(matches!(err, ProvisionBasinError::BasinImportPending(_)));
            let resp = crate::handlers::v1::error::ServiceError::from(err).to_response();
            match resp {
                ErrorResponse::Standard(std_err) => {
                    assert_eq!(std_err.status, http::StatusCode::CONFLICT);
                    assert_eq!(std_err.info.code, ErrorCode::BasinImportPending);
                }
                other => panic!("expected Standard 409 error, got {other:?}"),
            }
        }
        backend.close().await.unwrap();

        let db_for_abort = slatedb::Db::builder("", crashed_store.clone())
            .build()
            .await
            .unwrap();
        assert!(abort_import(&db_for_abort, &basin).await.unwrap());
        assert!(!abort_import(&db_for_abort, &basin).await.unwrap());
        let backend = Backend::new(db_for_abort, ByteSize::mib(10));
        backend
            .provision_basin(
                basin.clone(),
                BasinConfig::default(),
                ProvisionMode::CreateOnly {
                    request_token: None,
                },
            )
            .await
            .unwrap();
        backend
            .provision_stream(
                basin.clone(),
                alpha.clone(),
                OptionalStreamConfig::default(),
                ProvisionMode::CreateOnly {
                    request_token: None,
                },
            )
            .await
            .unwrap();
        let tail = backend
            .open_for_check_tail(&basin, &alpha, OptionalStreamConfig::default())
            .await
            .unwrap()
            .check_tail()
            .await
            .unwrap();
        assert_eq!(tail, StreamPosition::MIN);
        backend.close().await.unwrap();

        // 2b. Re-running `import` directly over a crashed import automatically cleans up all
        // streams recorded in `BasinImportPending` (even ones excluded by a new stream filter).
        let crashed_store2 = seed_crashed_db().await;
        let reopened2 = slatedb::Db::builder("", crashed_store2.clone())
            .build()
            .await
            .unwrap();
        let recovered = import(
            &reopened2,
            &clean_source,
            "p/test-basin",
            1,
            ImportOptions {
                stream_filter: StreamFilter {
                    names: BTreeSet::from(["beta".to_owned()]),
                    prefixes: vec![],
                },
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(recovered.streams.len(), 1);
        assert_eq!(recovered.streams[0].stream, "beta");
        assert!(
            !prefix_non_empty(&reopened2, kv::stream_record_data::ser_key_prefix(alpha_id))
                .await
                .unwrap()
        );
        reopened2.close().await.unwrap();
    }

    #[tokio::test]
    async fn invalid_retention_and_special_prefix_and_orphaned_data_file() {
        // 1. Sub-second and zero retention values fail before touching the source or database.
        let source = InMemory::new();
        let prefix = "archive#1/a%20b~c/test-basin";
        seed_two_stream_export_at(&source, prefix, false).await;

        let db = slatedb::Db::builder("", Arc::new(InMemory::new()))
            .build()
            .await
            .unwrap();
        for bad in [
            Duration::ZERO,
            Duration::from_millis(500),
            Duration::from_millis(1500),
        ] {
            let err = import(
                &db,
                &source,
                prefix,
                1,
                ImportOptions {
                    data_concurrency: 4,
                    retention: Some(bad),
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, ImportError::Invalid { .. }),
                "expected invalid retention for {bad:?}, got {err:?}"
            );
        }

        // 2. Special characters (`#`, `%`, `~`) in the prefix round-trip verbatim without
        // double percent-encoding across `list_generations`, `inspect`, and `import`.
        assert_eq!(list_generations(&source, prefix).await.unwrap(), vec![1]);
        let inspected = inspect(
            &source,
            prefix,
            1,
            InspectOptions {
                mode: Some(CatalogMode::Finished),
                stream_filter: StreamFilter::default(),
                apply_basin_deletion: false,
                include_streams: false,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap();
        assert!(inspected.inconsistencies.is_empty());
        let imported = import(
            &db,
            &source,
            prefix,
            1,
            ImportOptions {
                mode: Some(CatalogMode::Finished),
                data_concurrency: 4,
                retention: Some(Duration::from_secs(60)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(imported.stats.records, 2);
        assert_eq!(imported.retention_secs, Some(60));
        db.close().await.unwrap();

        // 3. A nested export under an export-shaped custom prefix (`config/gen=1/test-basin`)
        // must not be mistaken for a root export at `""`.
        let nested_source = InMemory::new();
        seed_two_stream_export_at(&nested_source, "config/gen=1/test-basin", false).await;
        let err = inspect(
            &nested_source,
            "",
            1,
            InspectOptions {
                mode: None,
                stream_filter: StreamFilter::default(),
                apply_basin_deletion: false,
                include_streams: false,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ImportError::NoBasinConfig), "{err:?}");

        // 4. Removing a companion checkpoint file leaves an orphaned `data/` object: `Finished`
        // flags an inconsistency while `Unconfirmed` remains tolerant.
        source
            .delete(
                &Path::parse(format!(
                    "{prefix}/checkpoints/gen=1/lane=r0/00000001_00000001.parquet"
                ))
                .unwrap(),
            )
            .await
            .unwrap();
        let unconfirmed = inspect(
            &source,
            prefix,
            1,
            InspectOptions {
                mode: Some(CatalogMode::Unconfirmed),
                stream_filter: StreamFilter::default(),
                apply_basin_deletion: false,
                include_streams: false,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap();
        assert!(unconfirmed.inconsistencies.is_empty());

        let finished = inspect(
            &source,
            prefix,
            1,
            InspectOptions {
                mode: Some(CatalogMode::Finished),
                stream_filter: StreamFilter::default(),
                apply_basin_deletion: false,
                include_streams: false,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap();
        assert!(
            finished
                .inconsistencies
                .iter()
                .any(|msg| msg.contains("has no companion checkpoint")),
            "{:?}",
            finished.inconsistencies
        );
    }

    #[tokio::test]
    async fn list_generations_discovers_sorted_generations_across_subprefixes() {
        let source = InMemory::new();
        let prefix = "p/test-basin";
        for key in [
            format!("{prefix}/config/gen=100/fffffffe_rev=1.json"),
            format!("{prefix}/data/gen=50/lane=r0/00000001_00000000.parquet"),
            format!("{prefix}/checkpoints/gen=250/lane=r0/00000001_00000000.parquet"),
            format!("{prefix}/status/gen=300/delivered.json"),
            format!("{prefix}/config/gen=not-a-number/ignore.json"),
        ] {
            put_obj(&source, &key, Bytes::from_static(b"{}")).await;
        }
        assert_eq!(
            list_generations(&source, prefix).await.unwrap(),
            vec![50, 100, 250, 300]
        );
    }

    #[tokio::test]
    async fn inspect_validates_index_without_reading_data_and_reports_inconsistencies() {
        // `beta`'s data object is corrupt: `inspect` must never fetch `data/` bytes.
        let source = InMemory::new();
        seed_two_stream_export(&source, true).await;
        let prefix = "p/test-basin";

        let full = inspect(
            &source,
            prefix,
            1,
            InspectOptions {
                mode: Some(CatalogMode::Unconfirmed),
                stream_filter: StreamFilter::default(),
                apply_basin_deletion: false,
                include_streams: false,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap();
        assert_eq!(full.basin, "test-basin");
        assert!(full.inconsistencies.is_empty());
        assert!(full.streams.is_empty());
        assert_eq!(full.summary.streams.total, 2);
        assert_eq!(full.summary.streams.ready, 2);
        assert_eq!(full.summary.records, 2);
        assert_eq!(full.summary.min_tail_timestamp, Some(1000));
        assert_eq!(full.summary.max_tail_timestamp, Some(2000));
        assert_eq!(full.stats.data_objects, 2);
        assert_eq!(full.stats.bucket_data_objects, 2);
        assert_eq!(full.stats.data_bytes, full.stats.bucket_data_bytes);

        let filtered = inspect(
            &source,
            prefix,
            1,
            InspectOptions {
                mode: Some(CatalogMode::Unconfirmed),
                stream_filter: StreamFilter {
                    names: BTreeSet::from(["alpha".to_owned()]),
                    prefixes: vec![],
                },
                apply_basin_deletion: false,
                include_streams: true,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap();
        assert_eq!(filtered.summary.streams.total, 1);
        assert_eq!(filtered.streams.len(), 1);
        assert_eq!(filtered.streams[0].stream, "alpha");
        assert_eq!(filtered.stats.data_objects, 1);
        assert_eq!(filtered.stats.bucket_data_objects, 2);
        assert!(filtered.stats.data_bytes < filtered.stats.bucket_data_bytes);

        // Removing a checkpointed data file surfaces an inconsistency under `--finished` without
        // hiding the structured report.
        source
            .delete(
                &Path::parse(format!(
                    "{prefix}/data/gen=1/lane=r0/00000001_00000001.parquet"
                ))
                .unwrap(),
            )
            .await
            .unwrap();
        let broken = inspect(
            &source,
            prefix,
            1,
            InspectOptions {
                mode: Some(CatalogMode::Finished),
                stream_filter: StreamFilter::default(),
                apply_basin_deletion: false,
                include_streams: false,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap();
        assert!(!broken.inconsistencies.is_empty());
        assert_eq!(broken.stats.bucket_data_objects, 1);
    }

    /// A stream deleted with its basin is restored through its seal unless basin deletion is
    /// applied; a stream deleted for another reason, or for one the export does not give, never
    /// is.
    #[tokio::test]
    async fn basin_deleted_streams_are_restored_through_their_seal_unless_applied() {
        let source = InMemory::new();
        seed_two_stream_export(&source, false).await;
        let prefix = "p/test-basin";
        let id_a = "00000000000000000000000000000001";
        let id_b = "00000000000000000000000000000002";
        let id_c = "00000000000000000000000000000003";
        let id_d = "00000000000000000000000000000004";
        let id_e = "00000000000000000000000000000005";
        // `alpha` and `beta` are certified through 1. `beta`'s seal is there; `alpha`'s is past
        // it, as when its final checkpoint has not been delivered yet.
        put_obj(
            &source,
            &format!("{prefix}/catalog/gen=1/lane=r0/00000001_00000001.parquet"),
            make_catalog_rows_parquet(
                &[
                    (id_a, "alpha", Some((2, Some("basin_deleted")))),
                    (id_b, "beta", Some((1, Some("basin_deleted")))),
                    (id_c, "gamma", Some((0, Some("stream_deleted")))),
                    (id_e, "epsilon", Some((0, Some("basin_deleted")))),
                ],
                true,
            ),
        )
        .await;
        put_obj(
            &source,
            &format!("{prefix}/catalog/gen=1/lane=r0/00000001_00000002.parquet"),
            make_catalog_rows_parquet(&[(id_d, "delta", Some((0, None)))], false),
        )
        .await;

        let inspect_with = |mode, apply_basin_deletion| {
            let source = &source;
            async move {
                inspect(
                    source,
                    prefix,
                    1,
                    InspectOptions {
                        mode: Some(mode),
                        stream_filter: StreamFilter::default(),
                        apply_basin_deletion,
                        include_streams: true,
                        concurrency: 4,
                        progress: Default::default(),
                    },
                )
                .await
                .unwrap()
            }
        };

        let applied = inspect_with(CatalogMode::Unconfirmed, true).await;
        assert!(applied.streams.is_empty());
        assert_eq!(
            applied.deleted_streams,
            DeletedStreams {
                stream_deleted: 1,
                delete_on_empty: 0,
                basin_deleted: 3,
                unknown: 1,
            }
        );

        // A finished generation holds every stream through its seal.
        let finished = inspect_with(CatalogMode::Finished, false).await;
        assert_eq!(finished.inconsistencies.len(), 1, "{finished:?}");
        assert!(finished.inconsistencies[0].contains(id_a));

        let db = slatedb::Db::builder("", Arc::new(InMemory::new()))
            .build()
            .await
            .unwrap();
        let report = import(
            &db,
            &source,
            prefix,
            1,
            ImportOptions {
                data_concurrency: 4,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        db.close().await.unwrap();
        assert_eq!(
            report.deleted_streams,
            DeletedStreams {
                stream_deleted: 1,
                unknown: 1,
                ..Default::default()
            }
        );
        let outcomes: Vec<_> = report
            .streams
            .iter()
            .map(|stream| (stream.stream.as_str(), &stream.outcome))
            .collect();
        assert!(
            matches!(
                outcomes[..],
                [
                    ("alpha", StreamOutcome::Pending { .. }),
                    (
                        "beta",
                        StreamOutcome::Restored {
                            end: 1,
                            basin_deleted: true,
                            ..
                        }
                    ),
                    (
                        "epsilon",
                        StreamOutcome::Restored {
                            end: 0,
                            basin_deleted: true,
                            ..
                        }
                    ),
                ]
            ),
            "{outcomes:?}"
        );
        assert_eq!(report.stats.records, 1);

        // A zero `basin_deleted` seal that contradicts a certified positive checkpoint must be
        // flagged as inconsistent rather than silently restoring an empty stream.
        put_obj(
            &source,
            &format!("{prefix}/catalog/gen=1/lane=r0/00000001_00000003.parquet"),
            make_catalog_rows_parquet(&[(id_b, "beta", Some((0, Some("basin_deleted"))))], true),
        )
        .await;
        let contradicted = inspect_with(CatalogMode::Finished, false).await;
        assert!(
            contradicted
                .inconsistencies
                .iter()
                .any(|msg| msg.contains(id_b) && msg.contains("sealed at 0")),
            "{:?}",
            contradicted.inconsistencies
        );

        // A `basin_deleted` seal lower than a recorded `stop_target` is an inconsistency rather
        // than silently overriding the higher stop target.
        let mut index = ArchiveIndex::default();
        index
            .config_keys
            .insert("config/gen=1/00000001.json".into());
        let sid = SourceStreamId::from(id_b);
        index.catalog.insert(
            "catalog/gen=1/lane=r0/00000001_00000000.parquet".into(),
            vec![
                format::CatalogRow {
                    stream_id: sid.clone(),
                    stream_name: "beta".into(),
                    name_incarnation: 0,
                    event: format::CatalogEvent::Stop { stop_target: ..5 },
                    cipher: None,
                    created_at: 0,
                    config_version: 1,
                    config_json: "{}".into(),
                    has_data: true,
                },
                format::CatalogRow {
                    stream_id: sid,
                    stream_name: "beta".into(),
                    name_incarnation: 0,
                    event: format::CatalogEvent::Deleted {
                        seal_point: 1,
                        reason: Some(format::DeletionReason::BasinDeleted),
                    },
                    cipher: None,
                    created_at: 0,
                    config_version: 1,
                    config_json: "{}".into(),
                    has_data: true,
                },
            ],
        );
        let plan = plan::plan(CatalogMode::Finished, &index, false);
        assert!(
            plan.inconsistencies
                .iter()
                .any(|msg| msg.contains(id_b) && msg.contains("stop target 5 exceeds seal at 1")),
            "{:?}",
            plan.inconsistencies
        );
        assert!(matches!(plan.streams[0].state, StreamState::Pending(_)));
    }

    #[tokio::test]
    async fn rollback_waits_for_inflight_write_batch_before_cleanup() {
        use bytesize::ByteSize;
        use s2_common::resources::ProvisionMode;

        use crate::backend::Backend;

        // Build a single data object whose first `DECODE_BATCH_ROWS` rows exceed
        // `WRITE_BATCH_BYTES` (triggering an async `db.write(batch)` in `load_entries`),
        // immediately followed by a malformed row in the next decode batch.
        let id = "00000000000000000000000000000001";
        let prefix = "p/test-basin";
        let rel = "data/gen=1/lane=r0/00000001_00000000.parquet";
        let valid_rows = DECODE_BATCH_ROWS;
        let total_rows = valid_rows + 1;
        let body = vec![b'x'; (WRITE_BATCH_BYTES / valid_rows) + 4096];
        let metered_size = Record::try_from_parts(vec![], Bytes::copy_from_slice(&body))
            .unwrap()
            .metered_size() as i32;

        let header_fields = Fields::from(vec![
            Field::new("name", DataType::Binary, false),
            Field::new("value", DataType::Binary, false),
        ]);
        let headers_field = Arc::new(Field::new(
            "element",
            DataType::Struct(header_fields.clone()),
            false,
        ));
        let schema = Arc::new(Schema::new(vec![
            Field::new("basin", DataType::Utf8, false),
            Field::new("generation", DataType::Int64, false),
            Field::new("stream", DataType::Utf8, false),
            Field::new("stream_id", DataType::Utf8, false),
            Field::new("seq_num", DataType::Int64, false),
            Field::new("timestamp", DataType::Int64, false),
            Field::new("timestamp_overflow", DataType::Decimal128(20, 0), true),
            Field::new("kind", DataType::Utf8, false),
            Field::new("headers", DataType::List(headers_field.clone()), true),
            Field::new("body", DataType::Binary, true),
            Field::new("ciphertext", DataType::Binary, true),
            Field::new("metered_size", DataType::Int32, false),
        ]));
        let mut headers = ListBuilder::new(StructBuilder::new(
            header_fields,
            vec![
                Box::new(BinaryBuilder::new()),
                Box::new(BinaryBuilder::new()),
            ],
        ))
        .with_field(headers_field);
        for _ in 0..total_rows {
            headers.append(true);
        }
        let mut names = vec!["stream1"; valid_rows];
        names.push("wrong-name");
        let seqs: Vec<i64> = (0..total_rows as i64).collect();
        let timestamps: Vec<i64> = (1000..1000 + total_rows as i64).collect();
        let bodies: Vec<Option<&[u8]>> = vec![Some(body.as_slice()); total_rows];
        let batch = RecordBatch::try_new(
            schema.clone(),
            vec![
                Arc::new(StringArray::from(vec!["test-basin"; total_rows])) as ArrayRef,
                Arc::new(Int64Array::from(vec![1; total_rows])),
                Arc::new(StringArray::from(names)),
                Arc::new(StringArray::from(vec![id; total_rows])),
                Arc::new(Int64Array::from(seqs)),
                Arc::new(Int64Array::from(timestamps)),
                Arc::new(
                    Decimal128Array::from(vec![Option::<i128>::None; total_rows])
                        .with_precision_and_scale(20, 0)
                        .unwrap(),
                ),
                Arc::new(StringArray::from(vec!["envelope"; total_rows])),
                Arc::new(headers.finish()),
                Arc::new(BinaryArray::from_opt_vec(bodies)),
                Arc::new(BinaryArray::from_opt_vec(vec![None; total_rows])),
                Arc::new(Int32Array::from(vec![metered_size; total_rows])),
            ],
        )
        .unwrap();
        let bad_data = write_parquet(schema, &batch);

        let source = InMemory::new();
        put_obj(
            &source,
            &format!("{prefix}/config/gen=1/fffffffe_rev=1.json"),
            Bytes::from_static(
                br#"{"format_version":1,"generation":1,"basin":"test-basin","revision":1,"observed_at":"2026-12-18T00:00:00Z","config":{}}"#,
            ),
        )
        .await;
        put_obj(
            &source,
            &format!("{prefix}/catalog/gen=1/lane=r0/00000001_00000000.parquet"),
            make_catalog_parquet(&[(id, "stream1")]),
        )
        .await;
        put_obj(
            &source,
            &format!("{prefix}/checkpoints/gen=1/lane=r0/00000001_00000000.parquet"),
            make_checkpoint_parquet(
                id,
                "stream1",
                total_rows as i64,
                1000 + total_rows as i64 - 1,
                rel,
            ),
        )
        .await;
        put_obj(&source, &format!("{prefix}/{rel}"), bad_data).await;

        let basin = BasinName::from_str("test-basin").unwrap();
        let stream = StreamName::from_str("stream1").unwrap();
        for _ in 0..3 {
            let db_store = Arc::new(InMemory::new());
            let db = slatedb::Db::builder("", db_store.clone())
                .build()
                .await
                .unwrap();
            let err = import(
                &db,
                &source,
                prefix,
                1,
                ImportOptions {
                    data_concurrency: 4,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err();
            assert!(matches!(err, ImportError::Records { .. }), "{err:?}");

            // No orphaned record keys or pending marker may survive rollback; recreating the basin
            // and stream fresh and checking tail must succeed with `StreamPosition::MIN`.
            let backend = Backend::new(db, ByteSize::mib(10));
            backend
                .provision_basin(
                    basin.clone(),
                    BasinConfig::default(),
                    ProvisionMode::CreateOnly {
                        request_token: None,
                    },
                )
                .await
                .unwrap();
            backend
                .provision_stream(
                    basin.clone(),
                    stream.clone(),
                    OptionalStreamConfig::default(),
                    ProvisionMode::CreateOnly {
                        request_token: None,
                    },
                )
                .await
                .unwrap();
            let tail = backend
                .open_for_check_tail(&basin, &stream, OptionalStreamConfig::default())
                .await
                .unwrap()
                .check_tail()
                .await
                .unwrap();
            assert_eq!(tail, StreamPosition::MIN);
            backend.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn delivered_proof_auto_detects_finished_verifies_counts_and_metadata() {
        let source = InMemory::new();
        let prefix = "p/test-basin";
        seed_two_stream_export_at(&source, prefix, false).await;

        // Replace config snapshot with the richer v1 shape including basin_created_at, location,
        // and export_name.
        let rich_config = Bytes::from_static(
            br#"{
                "format_version": 1,
                "generation": 1,
                "basin": "test-basin",
                "basin_created_at": "2026-12-01T00:00:00Z",
                "location": "aws:us-east-1",
                "export_name": "analytics",
                "revision": 1,
                "observed_at": "2026-12-18T00:00:00Z",
                "config": {}
            }"#,
        );
        put_obj(
            &source,
            &format!("{prefix}/config/gen=1/fffffffe_rev=1.json"),
            rich_config,
        )
        .await;

        // 1. Without `status/gen=1/delivered.json`, auto mode stays `Unconfirmed` and surfaces
        // the richer config metadata.
        let unconfirmed = inspect(
            &source,
            prefix,
            1,
            InspectOptions {
                mode: None,
                stream_filter: StreamFilter::default(),
                apply_basin_deletion: false,
                include_streams: false,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap();
        assert_eq!(unconfirmed.mode, CatalogMode::Unconfirmed);
        assert!(unconfirmed.delivered_proof.is_none());
        assert_eq!(unconfirmed.location.as_deref(), Some("aws:us-east-1"));
        assert_eq!(unconfirmed.export_name.as_deref(), Some("analytics"));
        assert_eq!(
            unconfirmed.basin_created_at,
            Some("2026-12-01T00:00:00Z".parse().unwrap())
        );

        // 2. Adding a valid `status/gen=1/delivered.json` matching exact per-lane object counts
        // auto-promotes both `inspect` and `import` to `Finished`.
        let valid_proof = Bytes::from_static(
            br#"{
                "format_version": 1,
                "generation": 1,
                "basin": "test-basin",
                "basin_created_at": "2026-12-01T00:00:00Z",
                "export_name": "analytics",
                "outcome": "delivered",
                "finished_at": "2026-12-18T00:05:00Z",
                "objects": {
                    "config": 1,
                    "catalog": { "r0": 1 },
                    "checkpoints": { "r0": 2 },
                    "data": { "r0": 2 }
                }
            }"#,
        );
        let proof_key = format!("{prefix}/status/gen=1/delivered.json");
        put_obj(&source, &proof_key, valid_proof.clone()).await;

        let auto_inspected = inspect(
            &source,
            prefix,
            1,
            InspectOptions {
                mode: None,
                stream_filter: StreamFilter::default(),
                apply_basin_deletion: false,
                include_streams: false,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap();
        assert_eq!(auto_inspected.mode, CatalogMode::Finished);
        assert!(
            auto_inspected.inconsistencies.is_empty(),
            "{:?}",
            auto_inspected.inconsistencies
        );
        assert_eq!(
            auto_inspected
                .delivered_proof
                .as_ref()
                .map(|p| p.objects.data.get("r0").copied()),
            Some(Some(2))
        );

        let db = slatedb::Db::builder("", Arc::new(InMemory::new()))
            .build()
            .await
            .unwrap();
        let imported = import(&db, &source, prefix, 1, ImportOptions::default())
            .await
            .unwrap();
        assert_eq!(imported.mode, CatalogMode::Finished);
        assert_eq!(imported.export_name.as_deref(), Some("analytics"));
        assert!(imported.delivered_proof.is_some());
        assert_eq!(imported.stats.records, 2);
        db.close().await.unwrap();

        // 3. A metadata contradiction between `delivered.json` and `config/` is flagged, and a
        // non-"delivered" outcome fails decoding.
        put_obj(
            &source,
            &proof_key,
            Bytes::from_static(
                br#"{
                    "format_version": 1,
                    "generation": 1,
                    "basin": "test-basin",
                    "basin_created_at": "2026-12-01T00:00:00Z",
                    "export_name": "other-export",
                    "outcome": "delivered",
                    "finished_at": "2026-12-18T00:05:00Z",
                    "objects": {
                        "config": 1,
                        "catalog": { "r0": 1 },
                        "checkpoints": { "r0": 2 },
                        "data": { "r0": 2 }
                    }
                }"#,
            ),
        )
        .await;
        let mismatched = inspect(
            &source,
            prefix,
            1,
            InspectOptions {
                mode: None,
                stream_filter: StreamFilter::default(),
                apply_basin_deletion: false,
                include_streams: false,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap();
        assert!(
            mismatched
                .inconsistencies
                .iter()
                .any(|msg| msg.contains("export_name")),
            "{:?}",
            mismatched.inconsistencies
        );

        put_obj(
            &source,
            &proof_key,
            Bytes::from_static(
                br#"{
                    "format_version": 1,
                    "generation": 1,
                    "basin": "test-basin",
                    "basin_created_at": "2026-12-01T00:00:00Z",
                    "export_name": "analytics",
                    "outcome": "abandoned",
                    "finished_at": "2026-12-18T00:05:00Z",
                    "objects": { "config": 1 }
                }"#,
            ),
        )
        .await;
        let bad_outcome = inspect(
            &source,
            prefix,
            1,
            InspectOptions {
                mode: None,
                stream_filter: StreamFilter::default(),
                apply_basin_deletion: false,
                include_streams: false,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(bad_outcome, ImportError::Object { .. }),
            "{bad_outcome:?}"
        );

        // 4. Restore valid proof, then delete one data file: auto mode catches the count mismatch
        // and refuses import, while explicit `Some(CatalogMode::Unconfirmed)` salvages `alpha`.
        put_obj(&source, &proof_key, valid_proof).await;
        source
            .delete(
                &Path::parse(format!(
                    "{prefix}/data/gen=1/lane=r0/00000001_00000001.parquet"
                ))
                .unwrap(),
            )
            .await
            .unwrap();

        let broken = inspect(
            &source,
            prefix,
            1,
            InspectOptions {
                mode: None,
                stream_filter: StreamFilter::default(),
                apply_basin_deletion: false,
                include_streams: false,
                concurrency: 4,
                progress: Default::default(),
            },
        )
        .await
        .unwrap();
        assert_eq!(broken.mode, CatalogMode::Finished);
        assert!(
            broken
                .inconsistencies
                .iter()
                .any(|msg| msg
                    .contains("completion proof expects 2 data objects for lane r0, found 1")),
            "{:?}",
            broken.inconsistencies
        );

        let db2 = slatedb::Db::builder("", Arc::new(InMemory::new()))
            .build()
            .await
            .unwrap();
        let refused = import(&db2, &source, prefix, 1, ImportOptions::default())
            .await
            .unwrap_err();
        assert!(
            matches!(refused, ImportError::Inconsistent(_)),
            "{refused:?}"
        );

        let salvaged = import(
            &db2,
            &source,
            prefix,
            1,
            ImportOptions {
                mode: Some(CatalogMode::Unconfirmed),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(salvaged.mode, CatalogMode::Unconfirmed);
        assert!(salvaged.delivered_proof.is_none());
        assert_eq!(salvaged.stats.records, 1);
        db2.close().await.unwrap();
    }
}
