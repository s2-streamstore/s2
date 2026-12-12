//! Chooses what an export generation can restore, without reading any record.
//!
//! From the generation's `catalog/` and `checkpoints/` rows, [`plan`] picks for each stream name
//! the stream that holds it and the position that stream can be restored to, and names the
//! `data/` objects needed.

use std::{
    collections::{BTreeMap, BTreeSet},
    ops::RangeTo,
};

use s2_common::record::{SeqNum, Timestamp};

use super::format::{
    CatalogEvent, CatalogRow, CheckpointEvidence, CheckpointRow, CommandState, SourceStreamId,
};

/// How much the caller knows about the generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogMode {
    /// The exporting service reported the generation as delivered before the bucket was first
    /// read: every file the generation committed is in the bucket.
    Finished,
    /// A running or abandoned generation, or one whose outcome is unknown. Any suffix of the
    /// generation's files can be missing.
    Unconfirmed,
}

/// The rows of one generation, by the object that holds them.
#[derive(Debug, Default, Clone)]
pub struct ArchiveIndex {
    /// `config/` objects seen in the listing.
    pub config_keys: BTreeSet<String>,
    pub catalog: BTreeMap<String, Vec<CatalogRow>>,
    pub checkpoints: BTreeMap<String, Vec<CheckpointRow>>,
    /// Basin-relative `data/` object keys seen in the listing.
    pub data_keys: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePoint {
    /// First sequence number the generation protects.
    pub base: SeqNum,
    /// First sequence number to load: `max(base, explicit_trim_point)`, at most `end`.
    pub start: SeqNum,
    /// Exclusive restore end, the stream's tail after the restore.
    pub end: SeqNum,
    /// Timestamp of the record before `end`. `None` only for an empty prefix.
    pub tail_timestamp: Option<Timestamp>,
    pub command_state: CommandState,
    /// Basin-relative keys of the data objects that hold `[start, end)`.
    pub data_files: BTreeSet<String>,
    /// How far `end` falls short of the stream's stop target. Only an unconfirmed plan can
    /// carry a shortfall; a finished one reports it as an inconsistency.
    pub stop_shortfall: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamState {
    Ready(RestorePoint),
    /// The stream exists but nothing certifies a position for it yet.
    Pending(String),
    /// A finished generation holds no restore point for the stream and never will: the stream
    /// was created after the generation was asked to stop.
    NotCovered,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPlan {
    pub stream_name: String,
    pub name_incarnation: u64,
    pub stream_id: SourceStreamId,
    pub cipher: Option<String>,
    pub created_at: i64,
    pub config_json: String,
    pub stop_target: Option<RangeTo<SeqNum>>,
    pub state: StreamState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePlan {
    pub mode: CatalogMode,
    /// The highest basin config revision listed. `None` means the basin cannot be imported yet.
    pub config_key: Option<String>,
    /// One entry per stream name that has a live holder, by name.
    pub streams: Vec<StreamPlan>,
    /// Evidence that contradicts itself. A plan with any is not safe to load.
    pub inconsistencies: Vec<String>,
}

struct Holder<'a> {
    tombstoned: bool,
    stop_target: Option<RangeTo<SeqNum>>,
    has_data: bool,
    /// The row with the highest config version.
    descriptor: &'a CatalogRow,
}

pub fn plan(mode: CatalogMode, index: &ArchiveIndex) -> RestorePlan {
    let mut inconsistencies = Vec::new();

    // Config revisions sort newest first by key.
    let config_key = index.config_keys.first().cloned();

    let mut holders: BTreeMap<&SourceStreamId, Holder<'_>> = BTreeMap::new();
    for row in index.catalog.values().flatten() {
        let holder = holders.entry(&row.stream_id).or_insert(Holder {
            tombstoned: false,
            stop_target: None,
            has_data: false,
            descriptor: row,
        });
        let first = holder.descriptor;
        if first.stream_name != row.stream_name || first.name_incarnation != row.name_incarnation {
            inconsistencies.push(format!(
                "stream {} appears as {:?} incarnation {} and as {:?} incarnation {}",
                row.stream_id,
                first.stream_name,
                first.name_incarnation,
                row.stream_name,
                row.name_incarnation
            ));
            continue;
        }
        holder.has_data |= row.has_data;
        match row.event {
            CatalogEvent::Snapshot => {}
            CatalogEvent::Deleted => holder.tombstoned = true,
            CatalogEvent::Stop { stop_target } => {
                if holder.stop_target.is_some_and(|seen| seen != stop_target) {
                    inconsistencies.push(format!(
                        "stream {} has two stop targets: {:?} and {stop_target:?}",
                        row.stream_id, holder.stop_target
                    ));
                }
                holder.stop_target = Some(stop_target);
            }
        }
        if holder.descriptor.config_version <= row.config_version {
            holder.descriptor = row;
        }
    }

    let mut by_name: BTreeMap<&str, Vec<(&SourceStreamId, &Holder<'_>)>> = BTreeMap::new();
    for (stream_id, holder) in &holders {
        by_name
            .entry(holder.descriptor.stream_name.as_str())
            .or_default()
            .push((stream_id, holder));
    }

    let mut checkpoints: BTreeMap<&SourceStreamId, Vec<&CheckpointRow>> = BTreeMap::new();
    for row in index.checkpoints.values().flatten() {
        checkpoints.entry(&row.stream_id).or_default().push(row);
    }

    let mut streams = Vec::new();
    for (name, mut candidates) in by_name {
        candidates.sort_by_key(|(_, holder)| holder.descriptor.name_incarnation);
        for pair in candidates.windows(2) {
            let incarnation = pair[0].1.descriptor.name_incarnation;
            if incarnation == pair[1].1.descriptor.name_incarnation {
                inconsistencies.push(format!(
                    "name {name:?} incarnation {incarnation} is claimed by {} and {}",
                    pair[0].0, pair[1].0
                ));
            }
        }
        let (stream_id, holder) = candidates.pop().expect("a name has a holder");
        if mode == CatalogMode::Finished {
            // Every increment of the incarnation retired the holder before it, and all those
            // rows were delivered.
            for (earlier, _) in candidates.iter().filter(|(_, h)| !h.tombstoned) {
                inconsistencies.push(format!(
                    "name {name:?}: {earlier} was superseded by {stream_id} but has no tombstone"
                ));
            }
        }
        if holder.tombstoned {
            continue;
        }
        let rows = checkpoints.get(stream_id).map_or(&[][..], Vec::as_slice);
        let state = position(mode, index, stream_id, holder, rows, &mut inconsistencies);
        streams.push(StreamPlan {
            stream_name: name.to_owned(),
            name_incarnation: holder.descriptor.name_incarnation,
            stream_id: (*stream_id).clone(),
            cipher: holder.descriptor.cipher.clone(),
            created_at: holder.descriptor.created_at,
            config_json: holder.descriptor.config_json.clone(),
            stop_target: holder.stop_target,
            state,
        });
    }

    RestorePlan {
        mode,
        config_key,
        streams,
        inconsistencies,
    }
}

fn position(
    mode: CatalogMode,
    index: &ArchiveIndex,
    stream_id: &SourceStreamId,
    holder: &Holder<'_>,
    rows: &[&CheckpointRow],
    inconsistencies: &mut Vec<String>,
) -> StreamState {
    let mut usable: Vec<&CheckpointRow> = Vec::new();
    for row in rows {
        match &row.data_file {
            Some(data_file) if !index.data_keys.contains(data_file) => {
                // A data object is delivered before the checkpoints object that names it, so
                // only a listing taken between the two can miss it.
                if mode == CatalogMode::Finished {
                    inconsistencies.push(format!(
                        "stream {stream_id}: data object {data_file} is not in the bucket"
                    ));
                }
            }
            _ => usable.push(row),
        }
    }
    if let Some(first) = rows.first()
        && rows.iter().any(|row| row.base != first.base)
    {
        inconsistencies.push(format!(
            "stream {stream_id}: checkpoint rows disagree on base"
        ));
        return StreamState::Pending("checkpoint rows disagree on base".to_owned());
    }

    usable.sort_by_key(|row| (row.seqs.start, row.seqs.end));
    let base = usable.first().map_or(0, |row| row.base);
    let mut covered = base;
    for row in &usable {
        if row.seqs.start > covered {
            break;
        }
        covered = covered.max(row.seqs.end);
    }
    let certificate = usable
        .iter()
        .filter(|row| row.seqs.end <= covered && row.seqs.end >= base)
        .filter_map(|row| match &row.evidence {
            CheckpointEvidence::Certified {
                tail_timestamp,
                command_state,
            } => Some((row.seqs.end, *tail_timestamp, command_state)),
            CheckpointEvidence::RangeOnly => None,
        })
        .max_by_key(|(end, ..)| *end);

    let Some((end, tail_timestamp, command_state)) = certificate else {
        return match holder.stop_target.map(|target| target.end) {
            // The stop sampled an empty stream. Data a later catalog row observed is past what
            // this generation owes.
            Some(0) => StreamState::Ready(empty_prefix()),
            Some(target) => {
                if mode == CatalogMode::Finished {
                    inconsistencies.push(format!(
                        "stream {stream_id}: stop target {target} has no certified checkpoint"
                    ));
                }
                StreamState::Pending(format!("stop target {target} is not certified yet"))
            }
            // The stop leaves a row for every stream it covers, so in a finished generation a
            // live stream without one was created after the stop request.
            None if mode == CatalogMode::Finished && (!rows.is_empty() || holder.has_data) => {
                StreamState::NotCovered
            }
            None if !rows.is_empty() => {
                StreamState::Pending("its ranges are not certified yet".to_owned())
            }
            None if holder.has_data => {
                StreamState::Pending("it has data and no checkpoint yet".to_owned())
            }
            None => StreamState::Ready(empty_prefix()),
        };
    };

    let start = base.max(command_state.explicit_trim_point.end).min(end);
    let mut data_files = BTreeSet::new();
    let mut at = start;
    while at < end {
        // The row reaching furthest among those that hold `at`.
        let row = usable
            .iter()
            .filter(|row| row.seqs.contains(&at))
            .max_by_key(|row| row.seqs.end)
            .expect("[base, covered) is covered");
        data_files.extend(row.data_file.clone());
        at = row.seqs.end;
    }

    let stop_shortfall = holder
        .stop_target
        .and_then(|target| target.end.checked_sub(end))
        .filter(|shortfall| *shortfall > 0);
    if let Some(shortfall) = stop_shortfall
        && mode == CatalogMode::Finished
    {
        inconsistencies.push(format!(
            "stream {stream_id}: certified through {end}, {shortfall} short of its stop target"
        ));
    }
    StreamState::Ready(RestorePoint {
        base,
        start,
        end,
        tail_timestamp: Some(tail_timestamp),
        command_state: command_state.clone(),
        data_files,
        stop_shortfall,
    })
}

fn empty_prefix() -> RestorePoint {
    RestorePoint {
        base: 0,
        start: 0,
        end: 0,
        tail_timestamp: None,
        command_state: CommandState::default(),
        data_files: BTreeSet::new(),
        stop_shortfall: None,
    }
}
