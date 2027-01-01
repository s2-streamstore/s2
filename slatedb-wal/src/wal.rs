//! [`S2Wal`] implementing [`WriterInit`], [`WalReader`], and [`WalGc`].

use std::{
    ops::Bound,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use parking_lot::Mutex;
use s2_sdk::{
    S2Basin, S2Stream,
    error::{AppendError, ErrorCode},
    types::{
        AppendInput, AppendRetryPolicy, CommandRecord, CreateStreamInput, FencingToken, ReadInput,
        ReadStart, RetryConfig, StreamName,
    },
};
use slatedb::wal::{
    WalError, WalFileRange, WalGc, WalIterator, WalReader, WriterInit, WriterInitResult,
    WriterManifest,
};

use crate::{
    config::{S2WalConfig, S2WalConfigError},
    crypto::StreamCrypto,
    error::{data_error, internal_error, map_append_error, map_read_error, map_request_error},
    reader::S2WalIterator,
    writer::S2WalWriter,
};

const FENCING_TOKEN_PREFIX: &str = "slatedb-e-";

fn format_fencing_token(epoch: u64) -> Result<FencingToken, WalError> {
    format!("{FENCING_TOKEN_PREFIX}{epoch}")
        .parse()
        .map_err(internal_error)
}

fn parse_fencing_token_epoch(token: &FencingToken) -> Result<u64, WalError> {
    let raw = token.as_ref();
    if raw.is_empty() {
        return Ok(0);
    }
    let Some(rest) = raw.strip_prefix(FENCING_TOKEN_PREFIX) else {
        return Err(data_error(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unrecognized S2 WAL fencing token {raw:?}"),
        )));
    };
    rest.parse::<u64>().map_err(|err| {
        data_error(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid S2 WAL fencing token {raw:?}: {err}"),
        ))
    })
}

/// Computes the minimum WAL file ID referenced across all non-empty `referenced_ranges`.
pub(crate) fn min_referenced_wal_id(referenced_ranges: &[WalFileRange]) -> Option<u64> {
    let mut min_id: Option<u64> = None;
    for range in referenced_ranges {
        let start = match range.0 {
            Bound::Included(n) => n,
            Bound::Excluded(n) => match n.checked_add(1) {
                Some(next) => next,
                None => continue,
            },
            Bound::Unbounded => 0,
        };
        let is_empty = match range.1 {
            Bound::Excluded(end) => start >= end,
            Bound::Included(end) => start > end,
            Bound::Unbounded => false,
        };
        if is_empty {
            continue;
        }
        min_id = Some(min_id.map_or(start, |cur| cur.min(start)));
    }
    min_id
}

/// S2-backed WAL handle scoped to one SlateDB database stream.
///
/// Implements [`WriterInit`] (for [`slatedb::DbBuilder::with_wal_writer`]), [`WalReader`] (for
/// [`slatedb::DbReaderBuilder::with_wal_reader`]), and [`WalGc`] (for
/// [`slatedb::GarbageCollectorBuilder::with_wal_gc`]).
#[derive(Clone)]
pub struct S2Wal {
    basin: S2Basin,
    stream_name: StreamName,
    config: S2WalConfig,
    last_trimmed: Arc<Mutex<Option<u64>>>,
}

impl std::fmt::Debug for S2Wal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S2Wal")
            .field("basin", self.basin.name())
            .field("stream_name", &self.stream_name)
            .field("config", &self.config)
            .finish()
    }
}

impl S2Wal {
    /// Creates an [`S2Wal`] for `stream_name` in `basin` with the given `config`.
    ///
    /// # Errors
    ///
    /// Returns [`S2WalConfigError`] if `config` fails validation.
    pub fn new(
        basin: S2Basin,
        stream_name: StreamName,
        config: S2WalConfig,
    ) -> Result<Self, S2WalConfigError> {
        config.validate()?;
        Ok(Self {
            basin,
            stream_name,
            config,
            last_trimmed: Arc::new(Mutex::new(None)),
        })
    }

    /// Returns the basin handle backing this WAL.
    #[must_use]
    pub fn basin(&self) -> &S2Basin {
        &self.basin
    }

    /// Returns the S2 stream name backing this WAL.
    #[must_use]
    pub fn stream_name(&self) -> &StreamName {
        &self.stream_name
    }

    /// Returns the WAL configuration.
    #[must_use]
    pub fn config(&self) -> &S2WalConfig {
        &self.config
    }

    /// Returns an [`S2Stream`] handle with any configured S2 server-side encryption key applied.
    #[must_use]
    pub fn stream(&self) -> S2Stream {
        let stream = self.basin.stream(self.stream_name.clone());
        match self.config.s2_encryption_key() {
            Some(key) => stream.with_encryption_key(key.clone()),
            None => stream,
        }
    }

    pub(crate) fn stream_crypto(&self) -> Option<StreamCrypto> {
        self.config
            .encryption()
            .cloned()
            .map(|encryption| StreamCrypto::new(encryption, self.basin.name(), &self.stream_name))
    }

    pub(crate) fn writer_stream(&self) -> Result<S2Stream, WalError> {
        self.stream()
            .with_retry(
                RetryConfig::new().with_append_retry_policy(self.config.append_retry_policy()),
            )
            .map_err(internal_error)
    }

    /// Creates the backing S2 stream if missing, leaving any existing stream's configuration
    /// intact.
    pub(crate) async fn ensure_stream_exists(&self) -> Result<(), WalError> {
        let input = CreateStreamInput::new(self.stream_name.clone())
            .with_config(self.config.stream_config().clone());
        match self.basin.create_stream(input).await {
            Ok(_) => Ok(()),
            Err(err) if err.has_error_code(ErrorCode::ResourceAlreadyExists) => Ok(()),
            Err(err) => Err(map_request_error(err)),
        }
    }

    async fn resolve_age_bound(
        &self,
        stream: &S2Stream,
        min_age: Duration,
    ) -> Result<Option<u64>, WalError> {
        if min_age.is_zero() {
            return Ok(None);
        }
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
            .min(u128::from(u64::MAX)) as u64;
        let age_ms = min_age.as_millis().min(u128::from(u64::MAX)) as u64;
        let cutoff_ms = now_ms.saturating_sub(age_ms);

        let batch = match stream
            .read(
                ReadInput::new(ReadStart::Timestamp(cutoff_ms))
                    .with_count(1)
                    .with_clamp(true),
            )
            .await
        {
            Ok(batch) => batch,
            Err(err) if err.has_error_code(ErrorCode::StreamNotFound) => return Ok(Some(0)),
            Err(err) => return Err(map_read_error(err)),
        };

        let bound = batch
            .records
            .first()
            .map(|r| r.seq_num)
            .or_else(|| batch.tail.map(|t| t.seq_num))
            .unwrap_or(0);
        Ok(Some(bound))
    }
}

#[async_trait]
impl WriterInit for S2Wal {
    async fn fence_and_init(
        &self,
        manifest: &mut WriterManifest,
    ) -> Result<WriterInitResult, WalError> {
        self.ensure_stream_exists().await?;

        let epoch = manifest.epoch();
        let new_token = format_fencing_token(epoch)?;
        let mut expected_token = if epoch <= 1 {
            FencingToken::default()
        } else {
            format_fencing_token(epoch - 1)?
        };

        let fence_stream = self
            .stream()
            .with_retry(
                RetryConfig::new().with_append_retry_policy(AppendRetryPolicy::NoSideEffects),
            )
            .map_err(internal_error)?;

        // Monotonic compare-and-swap on S2's fencing token so a stale writer can never clobber a
        // newer epoch's active token.
        let fence_ack = loop {
            let input = AppendInput::from(CommandRecord::fence(new_token.clone()))
                .with_fencing_token(expected_token.clone());
            match fence_stream.append(input).await {
                Ok(ack) => break ack,
                Err(AppendError::FencingTokenMismatch(mismatch)) => {
                    let current_epoch = parse_fencing_token_epoch(&mismatch.current_fencing_token)?;
                    if current_epoch >= epoch {
                        return Err(WalError::Fenced);
                    }
                    expected_token = mismatch.current_fencing_token;
                }
                Err(err) => return Err(map_append_error(&err)),
            }
        };

        let fence_wal_id = fence_ack.end.seq_num;
        let replay_range = WalFileRange(
            Bound::Excluded(manifest.replay_after_wal_id()),
            Bound::Included(fence_wal_id),
        );
        let replay_iterator: Box<dyn WalIterator> = Box::new(S2WalIterator::open(
            &self.stream(),
            replay_range,
            self.config.max_reassembly_bytes(),
            self.stream_crypto(),
        )?);

        let producer = self
            .writer_stream()?
            .producer(
                self.config
                    .producer_config()
                    .clone()
                    .with_fencing_token(new_token),
            )
            .map_err(|err| map_append_error(&err))?;

        let wal_writer = Box::new(S2WalWriter::new(
            producer,
            epoch,
            fence_wal_id,
            self.config.max_part_bytes(),
            self.config.max_wal_files_before_l0_flush(),
            self.stream_crypto(),
        ));

        Ok(WriterInitResult {
            replay_iterator,
            wal_writer,
        })
    }
}

#[async_trait]
impl WalReader for S2Wal {
    async fn iterator(
        &self,
        wal_file_id_range: WalFileRange,
    ) -> Result<Box<dyn WalIterator>, WalError> {
        Ok(Box::new(S2WalIterator::open(
            &self.stream(),
            wal_file_id_range,
            self.config.max_reassembly_bytes(),
            self.stream_crypto(),
        )?))
    }

    async fn last_wal_file_id(&self, replay_after_wal_id: u64) -> Result<u64, WalError> {
        match self.stream().check_tail().await {
            Ok(tail) => Ok(tail.seq_num.max(replay_after_wal_id)),
            Err(err) if err.has_error_code(ErrorCode::StreamNotFound) => Ok(replay_after_wal_id),
            Err(err) => Err(map_read_error(err)),
        }
    }
}

#[async_trait]
impl WalGc for S2Wal {
    async fn collect(
        &self,
        referenced_ranges: Vec<WalFileRange>,
        min_age: Duration,
        dry_run: bool,
    ) -> Result<(), WalError> {
        let Some(min_kept_wal_id) = min_referenced_wal_id(&referenced_ranges) else {
            return Ok(());
        };
        let mut trim_point = min_kept_wal_id.saturating_sub(1);
        if trim_point == 0 {
            return Ok(());
        }

        // Skip age and earliest-record reads when the candidate already cannot advance past the
        // last trim point (clamping by `min_age` can only lower `trim_point`).
        if self
            .last_trimmed
            .lock()
            .is_some_and(|prev| trim_point <= prev)
        {
            return Ok(());
        }

        let stream = self.stream();
        if let Some(age_bound) = self.resolve_age_bound(&stream, min_age).await? {
            trim_point = trim_point.min(age_bound);
        }
        if trim_point == 0
            || self
                .last_trimmed
                .lock()
                .is_some_and(|prev| trim_point <= prev)
        {
            return Ok(());
        }

        // Probe the earliest remaining record so a restarted GC does not append redundant no-op
        // `trim` command records onto an idle stream.
        let earliest = match stream
            .read(
                ReadInput::new(ReadStart::SeqNum(0))
                    .with_count(1)
                    .with_clamp(true),
            )
            .await
        {
            Ok(batch) => batch
                .records
                .first()
                .map(|r| r.seq_num)
                .or_else(|| batch.tail.map(|t| t.seq_num)),
            Err(err) if err.has_error_code(ErrorCode::StreamNotFound) => return Ok(()),
            Err(err) => return Err(map_read_error(err)),
        };

        if earliest.is_none_or(|first_seq| first_seq >= trim_point) {
            *self.last_trimmed.lock() = Some(trim_point);
            return Ok(());
        }

        if dry_run {
            return Ok(());
        }

        match stream.append(CommandRecord::trim(trim_point)).await {
            Ok(_) => {
                *self.last_trimmed.lock() = Some(trim_point);
                Ok(())
            }
            Err(err) if err.has_error_code(ErrorCode::StreamNotFound) => Ok(()),
            Err(err) => Err(map_append_error(&err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_referenced_wal_id_skips_empty_ranges_and_picks_global_min() {
        assert_eq!(min_referenced_wal_id(&[]), None);
        assert_eq!(
            min_referenced_wal_id(&[
                WalFileRange(Bound::Excluded(5), Bound::Excluded(6)),
                WalFileRange(Bound::Excluded(u64::MAX), Bound::Unbounded),
            ]),
            None
        );
        assert_eq!(
            min_referenced_wal_id(&[
                WalFileRange(Bound::Excluded(2), Bound::Excluded(6)),
                WalFileRange(Bound::Included(5), Bound::Unbounded),
            ]),
            Some(3)
        );
        assert_eq!(
            min_referenced_wal_id(&[
                WalFileRange(Bound::Excluded(5), Bound::Excluded(6)),
                WalFileRange(Bound::Included(5), Bound::Unbounded),
            ]),
            Some(5)
        );
    }
}
