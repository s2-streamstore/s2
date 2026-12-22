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
    CatalogEvent, CatalogRow, CheckpointEvidence, CheckpointRow, CommandState, DeletionReason,
    SourceStreamId,
};

/// How much the caller knows about the generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogMode {
    /// Every file the generation committed is in the bucket, confirmed either by
    /// `status/gen=<gen>/delivered.json` or out of band by the caller before the first bucket
    /// read.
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
    /// The position the stream was sealed at when its basin was deleted. `None` for a stream
    /// that was still live when last observed.
    pub basin_deletion_seal: Option<SeqNum>,
    pub state: StreamState,
}

/// Stream names the plan leaves out because their latest holder was deleted, by what deleted it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct DeletedStreams {
    pub stream_deleted: u64,
    pub delete_on_empty: u64,
    pub basin_deleted: u64,
    /// The export does not say what deleted the stream.
    pub unknown: u64,
}

impl DeletedStreams {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn count(&mut self, reason: Option<DeletionReason>) {
        *match reason {
            Some(DeletionReason::StreamDeleted) => &mut self.stream_deleted,
            Some(DeletionReason::DeleteOnEmpty) => &mut self.delete_on_empty,
            Some(DeletionReason::BasinDeleted) => &mut self.basin_deleted,
            None => &mut self.unknown,
        } += 1;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePlan {
    pub mode: CatalogMode,
    /// The highest basin config revision listed. `None` means the basin cannot be imported yet.
    pub config_key: Option<String>,
    /// One entry per stream name to restore, by name: those whose latest holder is live or,
    /// unless basin deletion is applied, was deleted only because its basin was.
    pub streams: Vec<StreamPlan>,
    /// The stream names left out.
    pub deleted: DeletedStreams,
    /// Evidence that contradicts itself. A plan with any is not safe to load.
    pub inconsistencies: Vec<String>,
}

struct Tombstone {
    seal_point: SeqNum,
    reason: Option<DeletionReason>,
}

struct Holder<'a> {
    tombstone: Option<Tombstone>,
    stop_target: Option<RangeTo<SeqNum>>,
    has_data: bool,
    /// The row with the highest config version.
    descriptor: &'a CatalogRow,
}

/// A stream deleted along with its basin was not deleted on its own account, and the export holds
/// it through its seal, so it is restored unless `apply_basin_deletion` is set. A stream deleted
/// for any other reason, or for none the export gives, is always left out.
pub fn plan(mode: CatalogMode, index: &ArchiveIndex, apply_basin_deletion: bool) -> RestorePlan {
    let mut inconsistencies = Vec::new();

    // Config revisions sort newest first by key.
    let config_key = index.config_keys.first().cloned();

    let mut holders: BTreeMap<&SourceStreamId, Holder<'_>> = BTreeMap::new();
    for row in index.catalog.values().flatten() {
        let holder = holders.entry(&row.stream_id).or_insert(Holder {
            tombstone: None,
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
            CatalogEvent::Deleted { seal_point, reason } => {
                if let Some(seen) = &holder.tombstone
                    && (seen.seal_point, seen.reason) != (seal_point, reason)
                {
                    inconsistencies.push(format!(
                        "stream {} has two tombstones: sealed at {} for {:?} and at \
                         {seal_point} for {reason:?}",
                        row.stream_id, seen.seal_point, seen.reason
                    ));
                }
                holder.tombstone = Some(Tombstone { seal_point, reason });
            }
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
    let mut checkpointed_data_files: BTreeSet<&str> = BTreeSet::new();
    for row in index.checkpoints.values().flatten() {
        checkpoints.entry(&row.stream_id).or_default().push(row);
        if let Some(data_file) = row.data_file.as_deref() {
            checkpointed_data_files.insert(data_file);
        }
    }
    if mode == CatalogMode::Finished {
        // Every published data object in a delivered generation has a companion checkpoint
        // naming it; an unreferenced `data/` object means its checkpoint file is missing.
        for data_key in &index.data_keys {
            if !checkpointed_data_files.contains(data_key.as_str()) {
                inconsistencies.push(format!(
                    "data object {data_key} has no companion checkpoint"
                ));
            }
        }
    }

    let mut streams = Vec::new();
    let mut deleted = DeletedStreams::default();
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
            for (earlier, _) in candidates.iter().filter(|(_, h)| h.tombstone.is_none()) {
                inconsistencies.push(format!(
                    "name {name:?}: {earlier} was superseded by {stream_id} but has no tombstone"
                ));
            }
        }
        let basin_deletion_seal = match &holder.tombstone {
            None => None,
            Some(Tombstone {
                seal_point,
                reason: Some(DeletionReason::BasinDeleted),
            }) if !apply_basin_deletion => Some(*seal_point),
            Some(tombstone) => {
                deleted.count(tombstone.reason);
                continue;
            }
        };
        let rows = checkpoints.get(stream_id).map_or(&[][..], Vec::as_slice);
        let state = match basin_deletion_seal {
            None => position(mode, index, stream_id, holder, rows, &mut inconsistencies),
            Some(seal_point) => sealed_position(
                mode,
                index,
                stream_id,
                holder,
                rows,
                seal_point,
                &mut inconsistencies,
            ),
        };
        streams.push(StreamPlan {
            stream_name: name.to_owned(),
            name_incarnation: holder.descriptor.name_incarnation,
            stream_id: (*stream_id).clone(),
            cipher: holder.descriptor.cipher.clone(),
            created_at: holder.descriptor.created_at,
            config_json: holder.descriptor.config_json.clone(),
            stop_target: holder.stop_target,
            basin_deletion_seal,
            state,
        });
    }

    RestorePlan {
        mode,
        config_key,
        streams,
        deleted,
        inconsistencies,
    }
}

/// The position of a stream that was sealed at `seal_point` and then deleted. Its tombstone is
/// written only once the export holds it through the seal, so anything else is a file that has
/// not arrived yet or, in a finished generation, an inconsistency.
fn sealed_position(
    mode: CatalogMode,
    index: &ArchiveIndex,
    stream_id: &SourceStreamId,
    holder: &Holder<'_>,
    rows: &[&CheckpointRow],
    seal_point: SeqNum,
    inconsistencies: &mut Vec<String>,
) -> StreamState {
    if let Some(stop_target) = holder.stop_target
        && stop_target.end > seal_point
    {
        inconsistencies.push(format!(
            "stream {stream_id}: stop target {} exceeds seal at {seal_point}",
            stop_target.end
        ));
        return StreamState::Pending(format!(
            "stop target {} exceeds its seal at {seal_point}",
            stop_target.end
        ));
    }
    // The seal is the stream's final tail, at or past any stop target, so it stands in for one.
    // Even a zero seal runs through `position` so checkpoints certifying records past the seal
    // are caught as inconsistencies rather than silently discarded.
    let holder = Holder {
        tombstone: None,
        stop_target: Some(..seal_point),
        has_data: holder.has_data,
        descriptor: holder.descriptor,
    };
    let end = match position(mode, index, stream_id, &holder, rows, inconsistencies) {
        StreamState::Ready(point) if point.end == seal_point => {
            if let Some(max_end) = rows.iter().map(|row| row.seqs.end).max()
                && max_end > seal_point
            {
                inconsistencies.push(format!(
                    "stream {stream_id}: checkpoint range reaches {max_end} but sealed at \
                     {seal_point}"
                ));
                return StreamState::Pending(format!(
                    "checkpoint range reaches {max_end}, past its seal at {seal_point}"
                ));
            }
            return StreamState::Ready(point);
        }
        StreamState::Ready(point) => point.end,
        other => return other,
    };
    // `position` already reports a finished generation that falls short of the seal.
    if end > seal_point {
        inconsistencies.push(format!(
            "stream {stream_id}: certified through {end} but sealed at {seal_point}"
        ));
    }
    StreamState::Pending(format!(
        "certified through {end}, not yet through its seal at {seal_point}"
    ))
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
