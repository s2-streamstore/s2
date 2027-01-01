//! S2-backed pluggable WAL implementation for SlateDB.
//!
//! Implements SlateDB's `slatedb::wal` traits ([`S2Wal`] for `WriterInit`, `WalReader`, and
//! `WalGc`; [`S2WalAdmin`] for `WalAdmin`) on top of [S2](https://s2.dev) streams via [`s2_sdk`].
//!
//! See `DESIGN.md` in this crate for the full wire format, fencing, truncation, and cloning
//! design.

#![warn(missing_docs)]

mod admin;
mod codec;
mod config;
mod crypto;
mod error;
mod framing;
mod reader;
mod wal;
mod writer;

pub use admin::{S2WalAdmin, StreamNameMapper, default_stream_name_for_path};
pub use config::{
    DEFAULT_MAX_PART_BYTES, DEFAULT_MAX_REASSEMBLY_BYTES, S2WalConfig, S2WalConfigError,
};
pub use crypto::{WalCipher, WalEncryption};
pub use wal::S2Wal;
