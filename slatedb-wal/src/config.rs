//! Configuration for [`crate::S2Wal`] and [`crate::S2WalAdmin`].

use s2_sdk::{
    producer::ProducerConfig,
    types::{AppendRetryPolicy, EncryptionKey, RetentionPolicy, StreamConfig},
};

use crate::{crypto::WalEncryption, framing::MAX_RECORD_FRAMING_OVERHEAD_BYTES};

pub(crate) const ONE_MIB: usize = 1024 * 1024;

/// Default maximum payload bytes per physical S2 record (`1 MiB - 128 B`).
///
/// S2 caps each record at `1 MiB` metered bytes; split-record framing (`34 B`) plus AEGIS-256
/// client-side encryption (`52 B`) adds at most `86` bytes of overhead.
pub const DEFAULT_MAX_PART_BYTES: usize = ONE_MIB - 128;

/// Default maximum reassembled logical write-batch size (`64 MiB`).
pub const DEFAULT_MAX_REASSEMBLY_BYTES: usize = 64 * ONE_MIB;

/// Validation error for [`S2WalConfig`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid S2 WAL configuration: {0}")]
pub struct S2WalConfigError(String);

impl S2WalConfigError {
    pub(crate) fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// Configuration for [`crate::S2Wal`] and [`crate::S2WalAdmin`].
#[derive(Clone)]
pub struct S2WalConfig {
    producer_config: ProducerConfig,
    max_part_bytes: usize,
    max_reassembly_bytes: usize,
    max_wal_files_before_l0_flush: Option<u64>,
    stream_config: StreamConfig,
    encryption: Option<WalEncryption>,
    s2_encryption_key: Option<EncryptionKey>,
    append_retry_policy: AppendRetryPolicy,
}

impl std::fmt::Debug for S2WalConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S2WalConfig")
            .field("producer_config", &self.producer_config)
            .field("max_part_bytes", &self.max_part_bytes)
            .field("max_reassembly_bytes", &self.max_reassembly_bytes)
            .field(
                "max_wal_files_before_l0_flush",
                &self.max_wal_files_before_l0_flush,
            )
            .field("stream_config", &self.stream_config)
            .field("encryption", &self.encryption)
            .field(
                "s2_encryption_key",
                &self.s2_encryption_key.as_ref().map(|_| "<redacted>"),
            )
            .field("append_retry_policy", &self.append_retry_policy)
            .finish()
    }
}

impl Default for S2WalConfig {
    fn default() -> Self {
        Self {
            producer_config: ProducerConfig::default(),
            max_part_bytes: DEFAULT_MAX_PART_BYTES,
            max_reassembly_bytes: DEFAULT_MAX_REASSEMBLY_BYTES,
            max_wal_files_before_l0_flush: None,
            stream_config: StreamConfig::new().with_retention_policy(RetentionPolicy::Infinite),
            encryption: None,
            s2_encryption_key: None,
            append_retry_policy: AppendRetryPolicy::NoSideEffects,
        }
    }
}

impl S2WalConfig {
    /// Creates a configuration with WAL-safe defaults:
    /// - `RetentionPolicy::Infinite` on created streams (GC trims explicitly)
    /// - `AppendRetryPolicy::NoSideEffects` (prevents duplicate records on ambiguous failures)
    /// - Default [`ProducerConfig`] (`5 ms` linger, `5 MiB` unacked buffer, `1 MiB` batch)
    /// - `1 MiB - 128 B` max physical part payload and `64 MiB` max reassembled batch size
    /// - Client-side encryption disabled (opt-in via [`Self::with_encryption`]).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the S2 [`ProducerConfig`] controlling linger, batch sizing, and unacked backpressure.
    ///
    /// Do not set `fencing_token` or `match_seq_num` on the producer config: [`crate::S2Wal`]
    /// assigns the fencing token per writer epoch and omits `match_seq_num` so concurrent `WalGc`
    /// trims do not conflict with active writers.
    #[must_use]
    pub fn with_producer_config(mut self, producer_config: ProducerConfig) -> Self {
        self.producer_config = producer_config;
        self
    }

    /// Sets the maximum payload bytes per physical S2 record before splitting a write batch into
    /// multiple parts (`1..=producer_config.max_batch_bytes() - 34`).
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

    /// Sets optional end-to-end client-side WAL encryption.
    ///
    /// When configured, WAL record payloads are encrypted and authenticated locally on the client
    /// before being sent to S2 so S2 never receives plaintext `RowEntry` data or key material.
    #[must_use]
    pub fn with_encryption(mut self, encryption: WalEncryption) -> Self {
        self.encryption = Some(encryption);
        self
    }

    /// Sets an optional S2 server-side stream [`EncryptionKey`] sent via the `s2-encryption-key`
    /// header when the target S2 basin has a `stream_cipher` configured.
    ///
    /// For end-to-end client-side encryption where S2 never sees plaintext or key material, use
    /// [`Self::with_encryption`] instead.
    #[must_use]
    pub fn with_s2_encryption_key(mut self, encryption_key: EncryptionKey) -> Self {
        self.s2_encryption_key = Some(encryption_key);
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

    /// Returns the configured S2 [`ProducerConfig`].
    #[must_use]
    pub fn producer_config(&self) -> &ProducerConfig {
        &self.producer_config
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

    /// Returns the configured end-to-end client-side WAL encryption, if any.
    #[must_use]
    pub fn encryption(&self) -> Option<&WalEncryption> {
        self.encryption.as_ref()
    }

    /// Returns the configured S2 server-side encryption key header, if any.
    #[must_use]
    pub fn s2_encryption_key(&self) -> Option<&EncryptionKey> {
        self.s2_encryption_key.as_ref()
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
        self.producer_config
            .validate()
            .map_err(|e| S2WalConfigError::new(e.to_string()))?;

        if self.producer_config.fencing_token().is_some() {
            return Err(S2WalConfigError::new(
                "producer_config.fencing_token must not be set; S2Wal manages fencing tokens per epoch",
            ));
        }
        if self.producer_config.match_seq_num().is_some() {
            return Err(S2WalConfigError::new(
                "producer_config.match_seq_num must not be set; concurrent WalGc trims advance stream sequence numbers",
            ));
        }

        let max_batch_bytes = self.producer_config.max_batch_bytes();
        let record_overhead = MAX_RECORD_FRAMING_OVERHEAD_BYTES
            + self
                .encryption
                .as_ref()
                .map_or(0, |enc| enc.cipher().record_overhead_bytes());
        let max_allowed_part = max_batch_bytes.saturating_sub(record_overhead);
        if self.max_part_bytes == 0 {
            return Err(S2WalConfigError::new("max_part_bytes must be at least 1"));
        }
        if self.max_part_bytes > max_allowed_part {
            return Err(S2WalConfigError::new(format!(
                "max_part_bytes ({}) exceeds max_batch_bytes ({max_batch_bytes}) minus record overhead ({record_overhead})",
                self.max_part_bytes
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
}
