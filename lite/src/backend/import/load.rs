use std::{
    collections::{BTreeMap, HashMap},
    str::FromStr,
    sync::Arc,
};

use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use s2_common::{
    basin::BasinName,
    config::{BasinConfig, OptionalStreamConfig},
    encryption::EncryptionAlgorithm,
    record::{FencingToken, Metered, MeteredSize, Record, SeqNum, StreamPosition, Timestamp},
    stream::{StreamName, StreamNamePrefix},
};
use s2_storage::record::{EncryptedRecord, StoredRecord};
use slatedb::{
    IsolationLevel, WriteBatch,
    object_store::{ObjectStore, ObjectStoreExt, path::Path},
};
use tokio::sync::mpsc;

use super::{
    format::{self, RecordBody, RecordRow, SourceStreamId},
    plan::{self, ArchiveIndex, CatalogMode, RestorePoint, StreamPlan, StreamState},
};
use crate::{
    backend::{
        doe, kv, resolve_stream_config, store::db_txn_commit_durable, timestamp::TimestampSecs,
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
    #[error(transparent)]
    Other(#[from] eyre::Report),
}

macro_rules! other_error_from {
    ($($ty:ty),*) => {$(
        impl From<$ty> for ImportError {
            fn from(error: $ty) -> Self {
                Self::Other(error.into())
            }
        }
    )*};
}
other_error_from!(
    slatedb::Error,
    slatedb::object_store::Error,
    crate::backend::error::StorageError,
    kv::DeserializationError
);

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ImportReport {
    pub basin: BasinName,
    pub mode: CatalogMode,
    /// The basin configuration object that was restored.
    pub config_key: String,
    /// Every stream name the export holds a live stream for, by name.
    pub streams: Vec<StreamReport>,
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

/// Imports the generation under `generation_prefix` of `source` into `db` as one basin.
///
/// `generation_prefix` is the generation's `…/basin=<basin>/gen=<generation>` prefix. `db` must
/// have no other writer and must not already hold the basin. The basin becomes visible only
/// once every stream has been loaded and verified.
pub async fn import(
    db: &slatedb::Db,
    source: &dyn ObjectStore,
    generation_prefix: &str,
    options: ImportOptions,
) -> Result<ImportReport, ImportError> {
    let generation_prefix = Path::from(generation_prefix);
    let index = read_index(source, &generation_prefix).await?;
    let plan = plan::plan(options.mode, &index);
    if !plan.inconsistencies.is_empty() {
        return Err(ImportError::Inconsistent(plan.inconsistencies));
    }
    let config_key = plan.config_key.clone().ok_or(ImportError::NoBasinConfig)?;
    let snapshot = format::decode_basin_config(&get(source, &config_key).await?)
        .map_err(|e| e.wrap_err(format!("basin config {config_key}")))?;
    let basin = match options.basin {
        Some(basin) => basin,
        None => BasinName::from_str(&snapshot.basin)
            .map_err(|e| eyre::eyre!("basin name {:?}: {e}", snapshot.basin))?,
    };
    let basin_config = BasinConfig::try_from(snapshot.config)
        .map_err(|e| eyre::eyre!("basin config {config_key}: {e}"))?;

    ensure_output_empty(db, &basin).await?;

    let mut targets: HashMap<&SourceStreamId, Target<'_>> = HashMap::new();
    let mut routes = HashMap::new();
    let mut data_files = std::collections::BTreeSet::new();
    for stream in &plan.streams {
        let StreamState::Ready(point) = &stream.state else {
            continue;
        };
        let name = StreamName::from_str(&stream.stream_name)
            .map_err(|e| eyre::eyre!("stream name {:?}: {e}", stream.stream_name))?;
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
    let concurrency = options.data_concurrency.max(1);
    let routes = Arc::new(routes);
    let (entries_tx, entries_rx) = mpsc::channel(concurrency);
    let decode = async move {
        futures::stream::iter(data_files)
            .map(|data_file| {
                let (routes, entries_tx) = (routes.clone(), entries_tx.clone());
                async move {
                    let bytes = get(source, data_file).await?;
                    tokio::task::spawn_blocking(move || decode_rows(bytes, &routes, &entries_tx))
                        .await
                        .map_err(eyre::Report::from)
                        .and_then(|decoded| decoded)
                        .map_err(|e| e.wrap_err(format!("data object {data_file}")))?;
                    Ok::<(), ImportError>(())
                }
            })
            .buffer_unordered(concurrency)
            .try_collect::<()>()
            .await
    };
    tokio::try_join!(decode, load_entries(db, &mut targets, entries_rx))?;

    for target in targets.values() {
        verify_records(db, target).await?;
        write_stream_meta(db, &basin, &basin_config, target).await?;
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
        streams,
    })
}

async fn get(source: &dyn ObjectStore, key: &str) -> Result<Bytes, ImportError> {
    Ok(source.get(&Path::from(key)).await?.bytes().await?)
}

/// Lists the generation and reads its catalog and checkpoint objects.
async fn read_index(
    source: &dyn ObjectStore,
    generation_prefix: &Path,
) -> Result<ArchiveIndex, ImportError> {
    let mut index = ArchiveIndex::default();
    let objects: Vec<_> = source.list(Some(generation_prefix)).try_collect().await?;
    for object in objects {
        let key = object.location.to_string();
        let Some(kind) = object
            .location
            .prefix_match(generation_prefix)
            .and_then(|mut parts| parts.next())
        else {
            continue;
        };
        match kind.as_ref() {
            "basin" => {
                index.config_keys.insert(key);
            }
            "data" => {
                index.data_keys.insert(key);
            }
            "catalog" => {
                let rows = format::decode_catalog(get(source, &key).await?)
                    .map_err(|e| e.wrap_err(format!("catalog object {key}")))?;
                index.catalog.insert(key, rows);
            }
            "checkpoints" => {
                let rows = format::decode_checkpoints(get(source, &key).await?)
                    .map_err(|e| e.wrap_err(format!("checkpoints object {key}")))?;
                index.checkpoints.insert(key, rows);
            }
            _ => {}
        }
    }
    Ok(index)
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

fn stored_record(row: &RecordRow) -> eyre::Result<Metered<StoredRecord>> {
    let metered_size = row.metered_size as usize;
    let record = match &row.body {
        RecordBody::Envelope { headers, body } | RecordBody::Command { headers, body } => {
            let record = Record::try_from_parts(headers.clone(), body.clone())?;
            let is_command = matches!(record, Record::Command(_));
            if is_command != matches!(row.body, RecordBody::Command { .. }) {
                eyre::bail!("the record's kind does not match its headers");
            }
            if record.metered_size() != metered_size {
                eyre::bail!(
                    "the record's metered size is {} but the export says {metered_size}",
                    record.metered_size()
                );
            }
            StoredRecord::Plaintext(record)
        }
        RecordBody::Encrypted { ciphertext } => StoredRecord::Encrypted {
            metered_size,
            record: EncryptedRecord::try_from(ciphertext.clone())?,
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

/// Turns the rows of one data object that fall within a restored range into database entries.
fn decode_rows(
    bytes: Bytes,
    routes: &HashMap<SourceStreamId, Route>,
    entries: &mpsc::Sender<Vec<Entry>>,
) -> eyre::Result<()> {
    for rows in format::decode_records(bytes, DECODE_BATCH_ROWS)? {
        let mut batch = Vec::new();
        for row in rows? {
            let Some(route) = routes.get(&row.stream_id) else {
                continue;
            };
            if row.seq_num < route.start || row.seq_num >= route.end {
                continue;
            }
            let context = || format!("stream {} seq {}", row.stream_id, row.seq_num);
            if *row.stream_name != *route.stream_name {
                eyre::bail!(
                    "{}: recorded under the name {:?} but the stream is {:?}",
                    context(),
                    row.stream_name,
                    route.stream_name
                );
            }
            let record = stored_record(&row).map_err(|e| e.wrap_err(context()))?;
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
) -> Result<(), ImportError> {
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
                    return Err(eyre::eyre!(
                        "stream {source} seq {}: two copies of the record differ",
                        position.seq_num
                    )
                    .into());
                }
                continue;
            }
            batch_bytes += key.len() + value.len();
            batch.put(key, value);
            batch.put(
                kv::stream_record_timestamp::ser_key(target.stream_id, position),
                kv::stream_record_timestamp::ser_value(),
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
    let source_id = &target.plan.stream_id;
    let missing = match target.loaded.first_key_value() {
        None => (point.start < point.end).then_some(point.start),
        Some((start, _)) if *start != point.start => Some(point.start),
        Some((_, end)) => (*end != point.end).then_some(*end),
    };
    if let Some(missing) = missing {
        return Err(eyre::eyre!(
            "stream {source_id}: seq {missing} of [{}, {}) is in no data object",
            point.start,
            point.end
        )
        .into());
    }

    let prefix = kv::stream_record_timestamp::ser_key_prefix(target.stream_id);
    let end = kv::increment_bytes(prefix.clone().into()).expect("non-empty");
    let mut records = db.scan(prefix..end).await?;
    let mut expected = point.start;
    let mut last_timestamp: Option<Timestamp> = None;
    while let Some(entry) = records.next().await? {
        let (_, position) = kv::stream_record_timestamp::deser_key(entry.key)?;
        if position.seq_num != expected || expected >= point.end {
            return Err(eyre::eyre!(
                "stream {source_id}: found seq {} at timestamp {} where seq {expected} of [{}, \
                 {}) was expected; timestamps must not go backwards",
                position.seq_num,
                position.timestamp,
                point.start,
                point.end
            )
            .into());
        }
        last_timestamp = Some(position.timestamp);
        expected += 1;
    }
    if expected != point.end {
        return Err(eyre::eyre!(
            "stream {source_id}: loaded through {expected} of [{}, {})",
            point.start,
            point.end
        )
        .into());
    }
    if let Some(last) = last_timestamp
        && point.tail_timestamp != Some(last)
    {
        return Err(eyre::eyre!(
            "stream {source_id}: its last record has timestamp {last} but its checkpoint says \
             {:?}",
            point.tail_timestamp
        )
        .into());
    }
    Ok(())
}

async fn write_stream_meta(
    db: &slatedb::Db,
    basin: &BasinName,
    basin_config: &BasinConfig,
    target: &Target<'_>,
) -> Result<(), ImportError> {
    let stream = target.plan;
    let context = |what: &str| format!("stream {}: {what}", stream.stream_id);
    let config: s2_api::v1::config::StreamConfig = serde_json::from_str(&stream.config_json)
        .map_err(|e| eyre::eyre!("{}: {e}", context("config")))?;
    let config = OptionalStreamConfig::try_from(config)
        .map_err(|e| eyre::eyre!("{}: {e}", context("config")))?;
    let config = resolve_stream_config(config, basin_config.default_stream_config.clone());
    let cipher = stream
        .cipher
        .as_deref()
        .map(EncryptionAlgorithm::from_str)
        .transpose()
        .map_err(|e| eyre::eyre!("{}: {e}", context("cipher")))?;
    // The records stay encrypted as they were, authenticated by the ID the stream had then.
    let encryption_aad = match cipher {
        Some(_) => Some(stream.stream_id.to_bytes()?),
        None => None,
    };
    let fencing_token = std::str::from_utf8(&target.point.command_state.fencing_token)
        .map_err(|e| eyre::eyre!("{}: {e}", context("fencing token")))
        .and_then(|token| {
            FencingToken::from_str(token)
                .map_err(|e| eyre::eyre!("{}: {e}", context("fencing token")))
        })?;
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
            created_at: jiff::Timestamp::from_second(stream.created_at.into())
                .expect("u32 seconds are in range"),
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
    Ok(())
}
