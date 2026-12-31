//! S2-backed pluggable WAL implementation for SlateDB.
//!
//! This crate implements SlateDB's pluggable WAL traits (`slatedb::wal::{WriterInit, WalWriter,
//! WalObserver, WalReader, WalIterator, WalGc, WalAdmin}`) on top of [S2](https://s2.dev) streams
//! using [`s2_sdk`].
//!
//! # Model
//!
//! - Each SlateDB database maps to one S2 stream (configured with `RetentionPolicy::Infinite` by
//!   default so expiration is controlled explicitly by [`slatedb::wal::WalGc`]).
//! - SlateDB's 1-based WAL file IDs map directly to S2's 0-based sequence numbers via `wal_file_id
//!   = s2_seq_num + 1`.
//! - Fencing uses a monotonic compare-and-swap on S2's `CommandRecord::fence` token so stale
//!   writers cannot clobber newer epochs.
//! - Large write batches exceeding S2's 1 MiB record limit are transparently split into zero-copy
//!   parts with a 4-byte `PartHeader` and reassembled atomically on read.

#![warn(missing_docs)]

mod admin;
mod codec;
mod config;
mod error;
mod framing;
mod reader;
mod wal;
mod writer;

pub use admin::{S2WalAdmin, StreamNameMapper, default_stream_name_for_path};
pub use config::{
    DEFAULT_LINGER, DEFAULT_MAX_BATCH_BYTES, DEFAULT_MAX_BATCH_RECORDS, DEFAULT_MAX_PART_BYTES,
    DEFAULT_MAX_REASSEMBLY_BYTES, DEFAULT_MAX_UNACKED_BYTES, ONE_MIB, S2WalConfig,
    S2WalConfigError,
};
pub use wal::S2Wal;
