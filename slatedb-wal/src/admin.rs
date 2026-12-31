//! [`S2WalAdmin`] implementing [`WalAdmin`] across database paths in a basin.

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use s2_sdk::{
    S2Basin,
    error::{ErrorCode, ReadError},
    producer::ProducerConfig,
    session::ReadEvent,
    types::{AppendRecord, ReadInput, ReadStart, StreamName},
};
use slatedb::{
    VersionedManifest,
    object_store::path::Path,
    wal::{WalAdmin, WalError, WalFileRange, WalGc},
};

use crate::{
    config::{S2WalConfig, S2WalConfigError},
    error::{internal_error, map_append_error, map_read_error, map_request_error},
    wal::S2Wal,
};

const MAX_STREAM_NAME_BYTES: usize = 253;

/// Maps a SlateDB database [`Path`] to an S2 [`StreamName`].
pub type StreamNameMapper = Arc<dyn Fn(&Path) -> Result<StreamName, WalError> + Send + Sync>;

/// Default deterministic mapping from a SlateDB database [`Path`] to an S2 [`StreamName`].
///
/// Trims leading/trailing slashes, prepends `prefix` when provided, replaces empty/`"."`/`".."`
/// paths with `"_root"`, and hashes overly long paths with BLAKE3 to stay within S2's 253-byte
/// stream name limit.
pub fn default_stream_name_for_path(
    prefix: Option<&str>,
    path: &Path,
) -> Result<StreamName, WalError> {
    let raw_path = path.as_ref().trim_matches('/');
    let normalized = match raw_path {
        "" | "." | ".." => "_root",
        other => other,
    };

    let candidate = match prefix
        .map(|p| p.trim_matches('/'))
        .filter(|p| !p.is_empty())
    {
        Some(prefix) => format!("{prefix}/{normalized}"),
        None => normalized.to_owned(),
    };

    let final_name = if candidate.len() <= MAX_STREAM_NAME_BYTES {
        candidate
    } else {
        let digest = blake3::hash(candidate.as_bytes()).to_hex();
        let suffix = format!("-{digest}");
        let mut cut = MAX_STREAM_NAME_BYTES.saturating_sub(suffix.len());
        while cut > 0 && !candidate.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}{suffix}", &candidate[..cut])
    };

    final_name.parse::<StreamName>().map_err(internal_error)
}

/// Administrative WAL implementation spanning multiple SlateDB databases in one [`S2Basin`].
#[derive(Clone)]
pub struct S2WalAdmin {
    basin: S2Basin,
    config: S2WalConfig,
    mapper: StreamNameMapper,
}

impl std::fmt::Debug for S2WalAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S2WalAdmin")
            .field("basin", self.basin.name())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl S2WalAdmin {
    /// Creates an [`S2WalAdmin`] using [`default_stream_name_for_path`] with no prefix.
    ///
    /// # Errors
    ///
    /// Returns [`S2WalConfigError`] if `config` fails validation.
    pub fn new(basin: S2Basin, config: S2WalConfig) -> Result<Self, S2WalConfigError> {
        config.validate()?;
        Ok(Self {
            basin,
            config,
            mapper: Arc::new(|path| default_stream_name_for_path(None, path)),
        })
    }

    /// Configures a stream-name prefix applied by [`default_stream_name_for_path`].
    #[must_use]
    pub fn with_stream_prefix(mut self, prefix: impl Into<String>) -> Self {
        let prefix = prefix.into();
        self.mapper = Arc::new(move |path| default_stream_name_for_path(Some(&prefix), path));
        self
    }

    /// Configures a custom [`StreamNameMapper`] from SlateDB [`Path`] to S2 [`StreamName`].
    #[must_use]
    pub fn with_stream_name_mapper(mut self, mapper: StreamNameMapper) -> Self {
        self.mapper = mapper;
        self
    }

    /// Resolves the [`StreamName`] for a database `path`.
    pub fn stream_name(&self, path: &Path) -> Result<StreamName, WalError> {
        (self.mapper)(path)
    }

    /// Constructs an [`S2Wal`] scoped to the database at `path` using the same stream mapping and
    /// configuration as this admin handle.
    pub fn wal(&self, path: &Path) -> Result<S2Wal, WalError> {
        let stream_name = self.stream_name(path)?;
        S2Wal::new(self.basin.clone(), stream_name, self.config.clone()).map_err(internal_error)
    }
}

struct FailingWalGc {
    error: WalError,
}

#[async_trait]
impl WalGc for FailingWalGc {
    async fn collect(
        &self,
        _referenced_ranges: Vec<WalFileRange>,
        _min_age: Duration,
        _dry_run: bool,
    ) -> Result<(), WalError> {
        Err(self.error.clone())
    }
}

#[async_trait]
impl WalAdmin for S2WalAdmin {
    fn garbage_collector(&self, path: &Path) -> Arc<dyn WalGc> {
        match self.wal(path) {
            Ok(wal) => Arc::new(wal),
            Err(error) => Arc::new(FailingWalGc { error }),
        }
    }

    async fn delete_wal(&self, path: &Path, dry_run: bool) -> Result<Vec<String>, WalError> {
        let stream_name = self.stream_name(path)?;
        match self.basin.get_stream_config(stream_name.clone()).await {
            Ok(_) => {}
            Err(err)
                if err.has_error_code(ErrorCode::StreamNotFound)
                    || err.has_error_code(ErrorCode::StreamDeletionPending) =>
            {
                return Ok(Vec::new());
            }
            Err(err) => return Err(map_request_error(err)),
        }

        if !dry_run {
            self.basin
                .delete_stream(stream_name.clone())
                .await
                .map_err(map_request_error)?;
        }

        Ok(vec![format!("s2://{}/{stream_name}", self.basin.name())])
    }

    async fn is_empty(
        &self,
        path: &Path,
        replay_after_wal_id: u64,
        wal_id_last_seen: u64,
    ) -> Result<bool, WalError> {
        if wal_id_last_seen <= replay_after_wal_id {
            return Ok(true);
        }

        let wal = self.wal(path)?;
        let start_s2_seq = replay_after_wal_id;
        let end_s2_seq = wal_id_last_seen;

        let mut session = wal
            .stream()
            .read_session(
                ReadInput::new(ReadStart::SeqNum(start_s2_seq))
                    .with_count(end_s2_seq - start_s2_seq)
                    .with_wait_secs(0),
            )
            .map_err(map_read_error)?;

        let mut expected_s2_seq = start_s2_seq;
        while expected_s2_seq < end_s2_seq {
            match session.next_event().await {
                Some(Ok(ReadEvent::Heartbeat(tail))) => {
                    if tail.seq_num > expected_s2_seq {
                        return Err(WalError::WalTruncated(expected_s2_seq.saturating_add(1)));
                    }
                }
                Some(Ok(ReadEvent::Record(rec))) => {
                    if rec.seq_num > expected_s2_seq {
                        return Err(WalError::WalTruncated(expected_s2_seq.saturating_add(1)));
                    }
                    if rec.seq_num >= end_s2_seq {
                        break;
                    }
                    expected_s2_seq = rec.seq_num.saturating_add(1);
                    if !rec.is_command() {
                        return Ok(false);
                    }
                }
                Some(Err(ReadError::ReadUnwritten(_))) => return Ok(true),
                Some(Err(err)) if err.has_error_code(ErrorCode::StreamNotFound) => return Ok(true),
                Some(Err(err)) => return Err(map_read_error(err)),
                None => break,
            }
        }

        Ok(true)
    }

    async fn clone_wal(
        &self,
        from_path: &Path,
        from_manifest: VersionedManifest,
        to_path: &Path,
    ) -> Result<(u64, u64), WalError> {
        let replay_after_wal_id = from_manifest.replay_after_wal_id();
        let wal_id_last_seen = from_manifest
            .next_wal_sst_id()
            .checked_sub(1)
            .ok_or_else(|| {
                internal_error(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "source manifest must have a positive next WAL file ID",
                ))
            })?;

        if wal_id_last_seen <= replay_after_wal_id {
            return Ok((0, 0));
        }

        let from_wal = self.wal(from_path)?;
        let to_wal = self.wal(to_path)?;
        to_wal.ensure_stream_exists().await?;

        let to_stream = to_wal.writer_stream()?;
        let already_copied = to_stream
            .check_tail()
            .await
            .map_err(map_read_error)?
            .seq_num;

        let start_s2_seq = replay_after_wal_id;
        let end_s2_seq = wal_id_last_seen;

        let mut source_session = from_wal
            .stream()
            .read_session(
                ReadInput::new(ReadStart::SeqNum(start_s2_seq))
                    .with_count(end_s2_seq - start_s2_seq)
                    .with_wait_secs(0),
            )
            .map_err(map_read_error)?;

        let producer = to_stream
            .producer(
                ProducerConfig::new()
                    .with_linger(Duration::ZERO)
                    .with_max_batch_records(self.config.max_batch_records())
                    .with_max_batch_bytes(self.config.max_batch_bytes())
                    .with_max_unacked_bytes(self.config.max_unacked_bytes())
                    .with_match_seq_num(already_copied),
            )
            .map_err(|err| map_append_error(&err))?;

        let mut expected_s2_seq = start_s2_seq;
        let mut total_data_records = 0u64;

        while expected_s2_seq < end_s2_seq {
            match source_session.next_event().await {
                Some(Ok(ReadEvent::Heartbeat(tail))) => {
                    if tail.seq_num > expected_s2_seq {
                        producer.abort();
                        return Err(WalError::WalTruncated(expected_s2_seq.saturating_add(1)));
                    }
                }
                Some(Ok(ReadEvent::Record(rec))) => {
                    if rec.seq_num > expected_s2_seq {
                        producer.abort();
                        return Err(WalError::WalTruncated(expected_s2_seq.saturating_add(1)));
                    }
                    if rec.seq_num >= end_s2_seq {
                        break;
                    }
                    expected_s2_seq = rec.seq_num.saturating_add(1);
                    if rec.is_command() {
                        continue;
                    }

                    if total_data_records >= already_copied {
                        let copy = AppendRecord::new(rec.body).with_headers(rec.headers);
                        if let Err(err) = producer.submit(copy).await {
                            producer.abort();
                            return Err(map_append_error(&err));
                        }
                    }
                    total_data_records = total_data_records.saturating_add(1);
                }
                Some(Err(ReadError::ReadUnwritten(_))) => {
                    producer.abort();
                    return Err(WalError::WalTruncated(expected_s2_seq.saturating_add(1)));
                }
                Some(Err(err)) => {
                    producer.abort();
                    return Err(map_read_error(err));
                }
                None => {
                    if source_session
                        .last_observed_tail()
                        .is_some_and(|tail| tail.seq_num > expected_s2_seq)
                    {
                        producer.abort();
                        return Err(WalError::WalTruncated(expected_s2_seq.saturating_add(1)));
                    }
                    break;
                }
            }
        }

        producer
            .close()
            .await
            .map_err(|err| map_append_error(&err))?;

        // Destination stream records live at S2 `seq_num` `0..total_data_records`, corresponding to
        // WAL file IDs `1..=total_data_records` (exclusive replay start `0`).
        Ok((0, total_data_records))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_stream_name_handles_normal_root_and_long_paths() {
        assert_eq!(
            default_stream_name_for_path(None, &Path::from("/my/db"))
                .unwrap()
                .as_ref(),
            "my/db"
        );
        assert_eq!(
            default_stream_name_for_path(Some("wal/"), &Path::from("/my/db"))
                .unwrap()
                .as_ref(),
            "wal/my/db"
        );
        assert_eq!(
            default_stream_name_for_path(None, &Path::from(""))
                .unwrap()
                .as_ref(),
            "_root"
        );

        let long = Path::from(format!("/{}", "a".repeat(300)));
        let mapped = default_stream_name_for_path(Some("wal"), &long).unwrap();
        assert!(mapped.len() <= MAX_STREAM_NAME_BYTES);
        assert_eq!(
            mapped,
            default_stream_name_for_path(Some("wal"), &long).unwrap()
        );
    }
}
