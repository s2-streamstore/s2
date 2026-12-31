//! Configuration for [`crate::S2Wal`] and [`crate::S2WalAdmin`].

use std::time::Duration;

use s2_sdk::{
    producer::ProducerConfig,
    types::{AppendRetryPolicy, EncryptionKey, RetentionPolicy, StreamConfig},
};

use crate::framing::MAX_RECORD_FRAMING_OVERHEAD_BYTES;

/// One mebibyte in bytes.
pub const ONE_MIB: usize = 1024 * 1024;

/// Default maximum payload bytes per physical S2 record (`1 MiB - 64 B`).
///
/// S2 limits each record to `1 MiB` metered bytes, and our split-record headers add at most
/// `34` metered bytes of framing overhead.
pub const DEFAULT_MAX_PART_BYTES: usize = ONE_MIB - 64;

/// Default maximum reassembled logical batch size (`64 MiB`).
pub const DEFAULT_MAX_REASSEMBLY_BYTES: usize = 64 * ONE_MIB;

/// Default maximum unacknowledged metered bytes buffered by the S2 producer (`5 MiB`).
pub const DEFAULT_MAX_UNACKED_BYTES: usize = 5 * ONE_MIB;

/// Default linger duration for batching appends in the S2 producer (`5 ms`).
pub const DEFAULT_LINGER: Duration = Duration::from_millis(5);

/// Default maximum records per S2 append batch (`1000`).
pub const DEFAULT_MAX_BATCH_RECORDS: usize = 1_000;

/// Default maximum metered bytes per S2 append batch (`1 MiB`).
pub const DEFAULT_MAX_BATCH_BYTES: usize = ONE_MIB;

/// Validation error for [`S2WalConfig`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid S2 WAL configuration: {0}")]
pub struct S2WalConfigError(String);

impl S2WalConfigError {
    fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// Configuration for [`crate::S2Wal`] and [`crate::S2WalAdmin`].
#[derive(Clone)]
pub struct S2WalConfig {
    linger: Duration,
    max_batch_records: usize,
    max_batch_bytes: usize,
    max_unacked_bytes: usize,
    max_part_bytes: usize,
    max_reassembly_bytes: usize,
    max_wal_files_before_l0_flush: Option<u64>,
    stream_config: StreamConfig,
    encryption_key: Option<EncryptionKey>,
    append_retry_policy: AppendRetryPolicy,
}

impl std::fmt::Debug for S2WalConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S2WalConfig")
            .field("linger", &self.linger)
            .field("max_batch_records", &self.max_batch_records)
            .field("max_batch_bytes", &self.max_batch_bytes)
            .field("max_unacked_bytes", &self.max_unacked_bytes)
            .field("max_part_bytes", &self.max_part_bytes)
            .field("max_reassembly_bytes", &self.max_reassembly_bytes)
            .field(
                "max_wal_files_before_l0_flush",
                &self.max_wal_files_before_l0_flush,
            )
            .field("stream_config", &self.stream_config)
            .field(
                "encryption_key",
                &self.encryption_key.as_ref().map(|_| "<redacted>"),
            )
            .field("append_retry_policy", &self.append_retry_policy)
            .finish()
    }
}

impl Default for S2WalConfig {
    fn default() -> Self {
        Self {
            linger: DEFAULT_LINGER,
            max_batch_records: DEFAULT_MAX_BATCH_RECORDS,
            max_batch_bytes: DEFAULT_MAX_BATCH_BYTES,
            max_unacked_bytes: DEFAULT_MAX_UNACKED_BYTES,
            max_part_bytes: DEFAULT_MAX_PART_BYTES,
            max_reassembly_bytes: DEFAULT_MAX_REASSEMBLY_BYTES,
            max_wal_files_before_l0_flush: None,
            stream_config: StreamConfig::new().with_retention_policy(RetentionPolicy::Infinite),
            encryption_key: None,
            append_retry_policy: AppendRetryPolicy::NoSideEffects,
        }
    }
}

impl S2WalConfig {
    /// Creates a new configuration with defaults suitable for a SlateDB WAL:
    /// - `RetentionPolicy::Infinite` on created streams (GC trims explicitly)
    /// - `AppendRetryPolicy::NoSideEffects` (avoids duplicate records on ambiguous failures)
    /// - `5 ms` linger, `5 MiB` unacked buffer, `1 MiB - 64 B` max part size, `64 MiB` max
    ///   reassembly size.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets how long the S2 producer waits to batch records before sending.
    #[must_use]
    pub fn with_linger(mut self, linger: Duration) -> Self {
        self.linger = linger;
        self
    }

    /// Sets the maximum number of physical S2 records per append batch (`1..=1000`).
    #[must_use]
    pub fn with_max_batch_records(mut self, max_batch_records: usize) -> Self {
        self.max_batch_records = max_batch_records;
        self
    }

    /// Sets the maximum metered bytes per S2 append batch (up to `1 MiB`).
    #[must_use]
    pub fn with_max_batch_bytes(mut self, max_batch_bytes: usize) -> Self {
        self.max_batch_bytes = max_batch_bytes;
        self
    }

    /// Sets the maximum unacknowledged metered bytes held in memory by the S2 producer.
    ///
    /// Must be at least `max(1 MiB, 2 * max_batch_bytes)`.
    #[must_use]
    pub fn with_max_unacked_bytes(mut self, max_unacked_bytes: usize) -> Self {
        self.max_unacked_bytes = max_unacked_bytes;
        self
    }

    /// Sets the maximum payload bytes placed in a single physical S2 record before splitting a
    /// large SlateDB write batch into multiple parts.
    ///
    /// Must be at least `1` and at most `max_batch_bytes - 34`.
    #[must_use]
    pub fn with_max_part_bytes(mut self, max_part_bytes: usize) -> Self {
        self.max_part_bytes = max_part_bytes;
        self
    }

    /// Sets the maximum reassembled logical batch size in bytes when reading split batches.
    #[must_use]
    pub fn with_max_reassembly_bytes(mut self, max_reassembly_bytes: usize) -> Self {
        self.max_reassembly_bytes = max_reassembly_bytes;
        self
    }

    /// Requests an early SlateDB memtable flush when `last_flushed_wal_id - replay_after_wal_id`
    /// reaches or exceeds `max_wal_files`.
    #[must_use]
    pub fn with_max_wal_files_before_l0_flush(mut self, max_wal_files: Option<u64>) -> Self {
        self.max_wal_files_before_l0_flush = max_wal_files;
        self
    }

    /// Sets the [`StreamConfig`] used when creating a missing WAL stream.
    ///
    /// Retention should normally remain [`RetentionPolicy::Infinite`] so S2 does not expire WAL
    /// records referenced by SlateDB manifests or checkpoints before `WalGc` runs.
    #[must_use]
    pub fn with_stream_config(mut self, stream_config: StreamConfig) -> Self {
        self.stream_config = stream_config;
        self
    }

    /// Sets an optional per-stream server-side [`EncryptionKey`].
    #[must_use]
    pub fn with_encryption_key(mut self, encryption_key: EncryptionKey) -> Self {
        self.encryption_key = Some(encryption_key);
        self
    }

    /// Sets the retry policy applied to writer appends.
    ///
    /// Defaults to [`AppendRetryPolicy::NoSideEffects`].
    #[must_use]
    pub fn with_append_retry_policy(mut self, append_retry_policy: AppendRetryPolicy) -> Self {
        self.append_retry_policy = append_retry_policy;
        self
    }

    /// Returns the configured linger duration.
    #[must_use]
    pub fn linger(&self) -> Duration {
        self.linger
    }

    /// Returns the configured maximum records per S2 append batch.
    #[must_use]
    pub fn max_batch_records(&self) -> usize {
        self.max_batch_records
    }

    /// Returns the configured maximum metered bytes per S2 append batch.
    #[must_use]
    pub fn max_batch_bytes(&self) -> usize {
        self.max_batch_bytes
    }

    /// Returns the configured maximum unacknowledged metered bytes.
    #[must_use]
    pub fn max_unacked_bytes(&self) -> usize {
        self.max_unacked_bytes
    }

    /// Returns the configured maximum payload bytes per physical S2 record.
    #[must_use]
    pub fn max_part_bytes(&self) -> usize {
        self.max_part_bytes
    }

    /// Returns the configured maximum reassembled logical batch size in bytes.
    #[must_use]
    pub fn max_reassembly_bytes(&self) -> usize {
        self.max_reassembly_bytes
    }

    /// Returns the configured early memtable flush threshold in WAL files, if any.
    #[must_use]
    pub fn max_wal_files_before_l0_flush(&self) -> Option<u64> {
        self.max_wal_files_before_l0_flush
    }

    /// Returns the stream configuration applied when creating missing WAL streams.
    #[must_use]
    pub fn stream_config(&self) -> &StreamConfig {
        &self.stream_config
    }

    /// Returns the configured encryption key, if any.
    #[must_use]
    pub fn encryption_key(&self) -> Option<&EncryptionKey> {
        self.encryption_key.as_ref()
    }

    /// Returns the configured append retry policy.
    #[must_use]
    pub fn append_retry_policy(&self) -> AppendRetryPolicy {
        self.append_retry_policy
    }

    /// Validates all configuration bounds.
    ///
    /// # Errors
    ///
    /// Returns [`S2WalConfigError`] if any producer, part-size, or reassembly bound is invalid.
    pub fn validate(&self) -> Result<(), S2WalConfigError> {
        self.to_producer_config()
            .validate()
            .map_err(|e| S2WalConfigError::new(e.to_string()))?;

        let max_allowed_part = self
            .max_batch_bytes
            .saturating_sub(MAX_RECORD_FRAMING_OVERHEAD_BYTES);
        if self.max_part_bytes == 0 {
            return Err(S2WalConfigError::new("max_part_bytes must be at least 1"));
        }
        if self.max_part_bytes > max_allowed_part {
            return Err(S2WalConfigError::new(format!(
                "max_part_bytes ({}) exceeds max_batch_bytes ({}) minus framing overhead ({MAX_RECORD_FRAMING_OVERHEAD_BYTES})",
                self.max_part_bytes, self.max_batch_bytes
            )));
        }
        if self.max_reassembly_bytes < self.max_part_bytes {
            return Err(S2WalConfigError::new(format!(
                "max_reassembly_bytes ({}) must be at least max_part_bytes ({})",
                self.max_reassembly_bytes, self.max_part_bytes
            )));
        }
        if self.max_wal_files_before_l0_flush == Some(0) {
            return Err(S2WalConfigError::new(
                "max_wal_files_before_l0_flush must be greater than 0",
            ));
        }
        Ok(())
    }

    pub(crate) fn to_producer_config(&self) -> ProducerConfig {
        ProducerConfig::new()
            .with_linger(self.linger)
            .with_max_batch_records(self.max_batch_records)
            .with_max_batch_bytes(self.max_batch_bytes)
            .with_max_unacked_bytes(self.max_unacked_bytes)
    }
}
