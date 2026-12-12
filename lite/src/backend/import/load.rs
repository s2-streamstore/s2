use std::{
    collections::{BTreeMap, HashMap},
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
    config::{BasinConfig, OptionalStreamConfig, RetentionPolicy},
    encryption::EncryptionAlgorithm,
    record::{FencingToken, Metered, MeteredSize, Record, SeqNum, StreamPosition, Timestamp},
    stream::{StreamName, StreamNamePrefix},
};
use s2_storage::record::{EncryptedRecord, StoredRecord};
use slatedb::{
    IsolationLevel, WriteBatch,
    config::{PutOptions, Ttl},
    object_store::{ObjectStore, ObjectStoreExt, path::Path},
};
use tokio::sync::mpsc;

use super::{
    format::{self, FormatError, RecordBody, RecordRow, SourceStreamId},
    plan::{self, ArchiveIndex, CatalogMode, RestorePoint, StreamPlan, StreamState},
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

#[derive(Debug, Clone)]
pub struct ImportOptions {
    /// Whether the exporting service reported the generation as delivered.
    pub mode: CatalogMode,
    /// Name of the basin to create. Defaults to the exported basin's name.
    pub basin: Option<BasinName>,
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
}

/// How far a running import has got. Every counter only grows.
#[derive(Debug, Default)]
pub struct ImportProgress {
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
    /// The database already holds the basin, or part of an earlier import of it.
    #[error("basin `{0}` already has data in the database; import into an empty database")]
    OutputNotEmpty(BasinName),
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
    pub mode: CatalogMode,
    /// The basin configuration object that was restored.
    pub config_key: String,
    /// The retention age given to every restored stream. Without one their records never
    /// expire.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retention_secs: Option<u64>,
    /// Every stream name the export holds a live stream for, by name.
    pub streams: Vec<StreamReport>,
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
    pub name: String,
    pub name_incarnation: u64,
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
    },
    /// The export does not certify a position for the stream yet, so it was skipped.
    Pending { reason: String },
    /// The stream was created after the export was asked to stop, so it was skipped.
    NotCovered,
}

/// One stream being restored.
struct Target<'a> {
    plan: &'a StreamPlan,
    point: &'a RestorePoint,
    name: StreamName,
    stream_id: StreamId,
    /// Disjoint, non-adjacent runs of loaded sequence numbers, by start.
    loaded: BTreeMap<SeqNum, SeqNum>,
}

/// What decoding needs to know of a stream being restored.
struct Route {
    stream_id: StreamId,
    stream_name: String,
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

/// Imports generation `generation` of the basin under `basin_prefix` of `source` into `db` as
/// one basin.
///
/// `basin_prefix` is the basin's `…/basin=<basin>` prefix. `db` must have no other writer and must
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
    let ttl = match options.retention {
        Some(age) => {
            let age = i64::try_from(age.as_millis()).unwrap_or(i64::MAX);
            Ttl::ExpireAtMillis(jiff::Timestamp::now().as_millisecond().saturating_add(age))
        }
        None => Ttl::NoExpiry,
    };
    let retention_policy = match options.retention {
        Some(age) => RetentionPolicy::Age(age),
        None => RetentionPolicy::Infinite(),
    };
    let progress = options.progress.clone();
    let (index, data_objects) = read_index(source, &Path::from(basin_prefix), generation).await?;
    let plan = plan::plan(options.mode, &index);
    if !plan.inconsistencies.is_empty() {
        return Err(ImportError::Inconsistent(plan.inconsistencies));
    }
    let config_key = plan.config_key.clone().ok_or(ImportError::NoBasinConfig)?;
    let snapshot =
        format::decode_basin_config(&get(source, &config_key).await?).map_err(|source| {
            ImportError::Object {
                key: config_key.clone(),
                source,
            }
        })?;
    let basin = match options.basin {
        Some(basin) => basin,
        None => BasinName::from_str(&snapshot.basin)
            .map_err(|e| ImportError::invalid(&config_key, "basin name", e))?,
    };
    let basin_config = BasinConfig::try_from(snapshot.config)
        .map_err(|e| ImportError::invalid(&config_key, "config", e))?;

    ensure_output_empty(db, &basin).await?;

    let mut targets: HashMap<&SourceStreamId, Target<'_>> = HashMap::new();
    let mut routes = HashMap::new();
    let mut data_files = std::collections::BTreeSet::new();
    for stream in &plan.streams {
        let StreamState::Ready(point) = &stream.state else {
            continue;
        };
        let name = StreamName::from_str(&stream.stream_name)
            .map_err(|e| ImportError::invalid(stream_subject(&stream.stream_id), "name", e))?;
        data_files.extend(&point.data_files);
        routes.insert(
            stream.stream_id.clone(),
            Route {
                stream_id: StreamId::new(&basin, &name),
                stream_name: stream.stream_name.clone(),
                start: point.start,
                end: point.end,
            },
        );
        targets.insert(
            &stream.stream_id,
            Target {
                plan: stream,
                point,
                stream_id: StreamId::new(&basin, &name),
                name,
                loaded: BTreeMap::new(),
            },
        );
    }

    // Data objects are fetched and decoded concurrently, on blocking threads since decoding is
    // CPU-bound. A single writer applies their records, so that it alone tracks what is loaded;
    // the bounded channel holds decoding back when the database is the slower side.
    let data_files: Vec<(&String, u64)> = data_files
        .into_iter()
        .map(|rel_key| {
            let (full_key, size) = &data_objects[rel_key];
            (full_key, *size)
        })
        .collect();
    let data_bytes = data_files.iter().map(|(_, size)| size).sum();
    progress.data_bytes.store(data_bytes, Ordering::Relaxed);
    progress
        .data_objects
        .store(data_files.len() as u64, Ordering::Relaxed);

    let concurrency = options.data_concurrency.max(1);
    let routes = Arc::new(routes);
    let (entries_tx, entries_rx) = mpsc::channel(concurrency);
    let decode = async move {
        futures::stream::iter(data_files)
            .map(|(data_file, size)| {
                let (routes, entries_tx) = (routes.clone(), entries_tx.clone());
                let progress = &progress;
                async move {
                    let bytes = get(source, data_file).await?;
                    tokio::task::spawn_blocking(move || decode_rows(bytes, &routes, &entries_tx))
                        .await?
                        .map_err(|error| match error {
                            DecodeError::Format(source) => ImportError::Object {
                                key: data_file.clone(),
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
            .await
    };
    tokio::try_join!(
        decode,
        load_entries(db, &mut targets, entries_rx, ttl, &options.progress)
    )?;

    let mut exported_retention = HashMap::new();
    for (source_stream_id, target) in &targets {
        verify_records(db, target).await?;
        let exported =
            write_stream_meta(db, &basin, &basin_config, retention_policy, target).await?;
        exported_retention.insert((*source_stream_id).clone(), exported);
    }

    // The basin row makes the streams visible, so it goes last.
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
    db_txn_commit_durable(txn).await?;

    let streams = plan
        .streams
        .iter()
        .map(|stream| StreamReport {
            name: stream.stream_name.clone(),
            name_incarnation: stream.name_incarnation,
            source_stream_id: stream.stream_id.clone(),
            outcome: match &stream.state {
                StreamState::Ready(point) => StreamOutcome::Restored {
                    base: point.base,
                    start: point.start,
                    end: point.end,
                    exported_retention_secs: exported_retention
                        .get(&stream.stream_id)
                        .and_then(|policy| policy.age())
                        .map(|age| age.as_secs()),
                    stop_shortfall: point.stop_shortfall,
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
        mode: options.mode,
        config_key,
        retention_secs: options.retention.map(|age| age.as_secs()),
        streams,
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

async fn get(source: &dyn ObjectStore, key: &str) -> Result<Bytes, ImportError> {
    Ok(source.get(&Path::from(key)).await?.bytes().await?)
}

fn stream_subject(stream_id: &SourceStreamId) -> String {
    format!("stream {stream_id}")
}

/// Lists the generation and reads its catalog and checkpoint objects. Also returns the full object
/// key and size of each data object, keyed by its basin-relative path.
async fn read_index(
    source: &dyn ObjectStore,
    basin_prefix: &Path,
    generation: u64,
) -> Result<(ArchiveIndex, HashMap<String, (String, u64)>), ImportError> {
    let mut index = ArchiveIndex::default();
    let mut data_objects = HashMap::new();
    let basin_str = basin_prefix.as_ref();
    // Each kind of object has the generations of the basin under its own prefix.
    let mut objects = Vec::new();
    for kind in ["config", "catalog", "checkpoints", "data"] {
        let prefix = basin_prefix
            .clone()
            .join(kind)
            .join(format!("gen={generation}"));
        let listed: Vec<_> = source.list(Some(&prefix)).try_collect().await?;
        objects.extend(listed.into_iter().map(|object| (kind, object)));
    }
    for (kind, object) in objects {
        let key = object.location.to_string();
        match kind {
            "config" => {
                index.config_keys.insert(key);
            }
            "data" => {
                let rel_key = if basin_str.is_empty() {
                    key.clone()
                } else {
                    key.strip_prefix(basin_str)
                        .and_then(|rest| rest.strip_prefix('/'))
                        .expect("listed data object is under basin_prefix")
                        .to_owned()
                };
                data_objects.insert(rel_key.clone(), (key, object.size));
                index.data_keys.insert(rel_key);
            }
            "catalog" => {
                let rows = match format::decode_catalog(get(source, &key).await?) {
                    Ok(rows) => rows,
                    Err(source) => return Err(ImportError::Object { key, source }),
                };
                index.catalog.insert(key, rows);
            }
            "checkpoints" => {
                let rows = match format::decode_checkpoints(get(source, &key).await?) {
                    Ok(rows) => rows,
                    Err(source) => return Err(ImportError::Object { key, source }),
                };
                index.checkpoints.insert(key, rows);
            }
            _ => {}
        }
    }
    Ok((index, data_objects))
}

/// Lite derives a stream's ID from its name, so anything left under the basin's names by an
/// earlier import would surface as part of this one.
async fn ensure_output_empty(db: &slatedb::Db, basin: &BasinName) -> Result<(), ImportError> {
    let stream_metas = kv::stream_meta::ser_key_prefix(basin, &StreamNamePrefix::default())
        ..kv::stream_meta::ser_key_prefix_end(basin, &StreamNamePrefix::default());
    if db.get(kv::basin_meta::ser_key(basin)).await?.is_some()
        || db.scan(stream_metas).await?.next().await?.is_some()
    {
        return Err(ImportError::OutputNotEmpty(basin.clone()));
    }
    Ok(())
}

fn stored_record(row: &RecordRow) -> Result<Metered<StoredRecord>, String> {
    let metered_size = row.metered_size as usize;
    let record = match &row.body {
        RecordBody::Envelope { headers, body } | RecordBody::Command { headers, body } => {
            let record =
                Record::try_from_parts(headers.clone(), body.clone()).map_err(|e| e.to_string())?;
            let is_command = matches!(record, Record::Command(_));
            if is_command != matches!(row.body, RecordBody::Command { .. }) {
                return Err("the record's kind does not match its headers".to_owned());
            }
            if record.metered_size() != metered_size {
                return Err(format!(
                    "the record's metered size is {} but the export says {metered_size}",
                    record.metered_size()
                ));
            }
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
) -> Result<(), DecodeError> {
    let batches = format::decode_records(bytes, DECODE_BATCH_ROWS).map_err(DecodeError::Format)?;
    for rows in batches {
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
) -> Result<(), ImportError> {
    let put_options = PutOptions { ttl };
    let mut batch = WriteBatch::new();
    let mut batch_bytes = 0;
    while let Some(entries) = entries.recv().await {
        for entry in entries {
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
    write(db, batch, batch_bytes).await?;
    Ok(())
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
    basin_config: &BasinConfig,
    retention_policy: RetentionPolicy,
    target: &Target<'_>,
) -> Result<RetentionPolicy, ImportError> {
    let stream = target.plan;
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
    let fencing_token = std::str::from_utf8(&target.point.command_state.fencing_token)
        .map_err(|e| ImportError::invalid(&subject, "fencing token", e))
        .and_then(|token| {
            FencingToken::from_str(token)
                .map_err(|e| ImportError::invalid(&subject, "fencing token", e))
        })?;
    let created_at = jiff::Timestamp::from_microsecond(stream.created_at)
        .map_err(|e| ImportError::invalid(&subject, "created_at", e))?;
    let tail = StreamPosition {
        seq_num: target.point.end,
        timestamp: target.point.tail_timestamp.unwrap_or_default(),
    };

    let stream_id = target.stream_id;
    let txn = db.begin(IsolationLevel::SerializableSnapshot)?;
    txn.put_bytes(
        kv::stream_meta::ser_key(basin, &target.name),
        kv::stream_meta::ser_value(&kv::stream_meta::StreamMeta {
            config: config.clone(),
            cipher,
            created_at,
            deleted_at: None,
            creation_idempotency_key: None,
            encryption_aad,
        }),
    )?;
    txn.put_bytes(
        kv::stream_id_mapping::ser_key(stream_id),
        kv::stream_id_mapping::ser_value(basin, &target.name),
    )?;
    txn.put_bytes(
        kv::stream_tail_position::ser_key(stream_id),
        kv::stream_tail_position::ser_value(tail),
    )?;
    if fencing_token != FencingToken::default() {
        txn.put_bytes(
            kv::stream_fencing_token::ser_key(stream_id),
            kv::stream_fencing_token::ser_value(&fencing_token),
        )?;
    }
    if let Some(min_age) = config.delete_on_empty.min_age() {
        doe::schedule(&txn, stream_id, TimestampSecs::after(min_age)).await?;
    }
    txn.commit().await?;
    Ok(exported_retention)
}
