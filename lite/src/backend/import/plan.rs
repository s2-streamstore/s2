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
    /// A running generation, an abandoned generation without a verified `delivered.json`, or one
    /// whose outcome is unknown. Any suffix of the generation's files can be missing.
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
    /// Range of observed `name_incarnation` values across all catalog rows for this stream ID.
    /// Under `export_name:` floor compaction a single stream ID's reported incarnation can
    /// increase across catalog files, so distinct holders of one name are ordered by strictly
    /// disjoint ranges (`prev.max_incarnation < next.min_incarnation`).
    min_incarnation: u64,
    max_incarnation: u64,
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
            min_incarnation: row.name_incarnation,
            max_incarnation: row.name_incarnation,
            descriptor: row,
        });
        let first = holder.descriptor;
        if first.stream_name != row.stream_name {
            inconsistencies.push(format!(
                "stream {} appears as {:?} and as {:?}",
                row.stream_id, first.stream_name, row.stream_name
            ));
            continue;
        }
        holder.min_incarnation = holder.min_incarnation.min(row.name_incarnation);
        holder.max_incarnation = holder.max_incarnation.max(row.name_incarnation);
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
        candidates.sort_by_key(|(_, holder)| (holder.min_incarnation, holder.max_incarnation));
        let mut running_max: Option<(&SourceStreamId, &Holder<'_>)> = None;
        for &(stream_id, holder) in &candidates {
            if let Some((prev_id, prev)) = running_max {
                if prev.max_incarnation >= holder.min_incarnation {
                    if prev.min_incarnation == prev.max_incarnation
                        && holder.min_incarnation == holder.max_incarnation
                    {
                        inconsistencies.push(format!(
                            "name {name:?} incarnation {} is claimed by {prev_id} and {stream_id}",
                            prev.max_incarnation
                        ));
                    } else {
                        inconsistencies.push(format!(
                            "name {name:?} incarnation ranges {}..={} ({prev_id}) and \
                             {}..={} ({stream_id}) overlap",
                            prev.min_incarnation,
                            prev.max_incarnation,
                            holder.min_incarnation,
                            holder.max_incarnation
                        ));
                    }
                }
                if holder.max_incarnation > prev.max_incarnation {
                    running_max = Some((stream_id, holder));
                }
            } else {
                running_max = Some((stream_id, holder));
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
            name_incarnation: holder.max_incarnation,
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
        min_incarnation: holder.min_incarnation,
        max_incarnation: holder.max_incarnation,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog_row(
        stream_id: &str,
        stream_name: &str,
        name_incarnation: u64,
        event: CatalogEvent,
    ) -> CatalogRow {
        CatalogRow {
            stream_id: SourceStreamId::from(stream_id),
            stream_name: stream_name.to_owned(),
            name_incarnation,
            event,
            cipher: None,
            created_at: 0,
            config_version: 1,
            config_json: "{}".to_owned(),
            has_data: false,
        }
    }

    #[test]
    fn holder_incarnation_ranges_allow_growth_and_reject_overlap() {
        // 1. Disjoint increasing incarnations across catalog files for the same stream ID are
        //    accepted and report the holder's highest incarnation.
        let mut index = ArchiveIndex::default();
        index
            .config_keys
            .insert("config/gen=1/00000001.json".into());
        index.catalog.insert(
            "catalog/gen=1/lane=r0/00000001_00000000.parquet".into(),
            vec![
                catalog_row("id-old", "events", 0, CatalogEvent::Snapshot),
                catalog_row(
                    "id-old",
                    "events",
                    1,
                    CatalogEvent::Deleted {
                        seal_point: 0,
                        reason: Some(DeletionReason::StreamDeleted),
                    },
                ),
                catalog_row("id-new", "events", 2, CatalogEvent::Snapshot),
            ],
        );
        index.catalog.insert(
            "catalog/gen=1/lane=lifecycle/00000001_00000000.parquet".into(),
            vec![catalog_row(
                "id-new",
                "events",
                5,
                CatalogEvent::Stop { stop_target: ..0 },
            )],
        );
        let ok = plan(CatalogMode::Finished, &index, false);
        assert!(ok.inconsistencies.is_empty(), "{:?}", ok.inconsistencies);
        assert_eq!(ok.streams.len(), 1);
        assert_eq!(ok.streams[0].stream_id, SourceStreamId::from("id-new"));
        assert_eq!(ok.streams[0].name_incarnation, 5);

        // 2. Overlapping incarnation ranges between distinct stream IDs (including nested ranges)
        //    are rejected as inconsistent.
        let mut overlap = ArchiveIndex::default();
        overlap
            .config_keys
            .insert("config/gen=1/00000001.json".into());
        overlap.catalog.insert(
            "catalog/gen=1/lane=r0/00000001_00000000.parquet".into(),
            vec![
                catalog_row("id-a", "events", 0, CatalogEvent::Snapshot),
                catalog_row(
                    "id-a",
                    "events",
                    6,
                    CatalogEvent::Deleted {
                        seal_point: 0,
                        reason: Some(DeletionReason::StreamDeleted),
                    },
                ),
                catalog_row("id-b", "events", 2, CatalogEvent::Snapshot),
                catalog_row("id-b", "events", 4, CatalogEvent::Stop { stop_target: ..0 }),
            ],
        );
        let bad = plan(CatalogMode::Finished, &overlap, false);
        assert!(
            bad.inconsistencies
                .iter()
                .any(|m| m.contains("overlap") && m.contains("id-a") && m.contains("id-b")),
            "{:?}",
            bad.inconsistencies
        );

        // 3. One stream ID claiming two different names stays inconsistent.
        let mut renamed = ArchiveIndex::default();
        renamed
            .config_keys
            .insert("config/gen=1/00000001.json".into());
        renamed.catalog.insert(
            "catalog/gen=1/lane=r0/00000001_00000000.parquet".into(),
            vec![
                catalog_row("id-a", "events", 0, CatalogEvent::Snapshot),
                catalog_row("id-a", "other", 1, CatalogEvent::Snapshot),
            ],
        );
        let bad_name = plan(CatalogMode::Finished, &renamed, false);
        assert!(
            bad_name
                .inconsistencies
                .iter()
                .any(|m| m.contains("id-a") && m.contains("events") && m.contains("other")),
            "{:?}",
            bad_name.inconsistencies
        );
    }
}
