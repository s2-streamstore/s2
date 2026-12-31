//! Binary codec for SlateDB `RowEntry` write batches.
//!
//! Format v1 (all integers big-endian):
//! - `version: u8` (`0x01`)
//! - `flags: u8` (`0x00`, reserved)
//! - `entry_count: u32`
//! - `entries[entry_count]`:
//!   - `value_kind: u8` (`0` = Value, `1` = Merge, `2` = Tombstone)
//!   - `ts_flags: u8` (bit `0` = `create_ts`, bit `1` = `expire_ts`)
//!   - `seq: u64`
//!   - `create_ts: i64` (if bit `0` set)
//!   - `expire_ts: i64` (if bit `1` set)
//!   - `key_len: u32`, `key: [u8; key_len]`
//!   - `val_len: u32`, `val: [u8; val_len]` (only for `Value` / `Merge`)
//! - `checksum: u64` (`xxh3_64` over all preceding bytes)

use bytes::{Buf, BufMut, Bytes, BytesMut};
use slatedb::{RowEntry, ValueDeletable};
use xxhash_rust::xxh3::Xxh3;

use crate::framing::LogicalPayload;

const FORMAT_VERSION: u8 = 0x01;
const HEADER_LEN: usize = 1 + 1 + 4;
const CHECKSUM_LEN: usize = 8;
const MIN_ENTRY_BYTES: usize = 1 + 1 + 8 + 4;

const VALUE_KIND_VALUE: u8 = 0;
const VALUE_KIND_MERGE: u8 = 1;
const VALUE_KIND_TOMBSTONE: u8 = 2;

const TS_FLAG_CREATE: u8 = 0x01;
const TS_FLAG_EXPIRE: u8 = 0x02;
const TS_FLAGS_KNOWN_MASK: u8 = TS_FLAG_CREATE | TS_FLAG_EXPIRE;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum CodecError {
    #[error("write batch exceeds maximum encodable entry count or field length")]
    LengthOverflow,
    #[error("truncated WAL batch payload")]
    Truncated,
    #[error("unsupported WAL batch format version {0}")]
    UnsupportedVersion(u8),
    #[error("unsupported WAL batch flags {0:#x}")]
    UnsupportedFlags(u8),
    #[error("invalid WAL entry value kind {0}")]
    InvalidValueKind(u8),
    #[error("invalid WAL entry timestamp flags {0:#x}")]
    InvalidTimestampFlags(u8),
    #[error("WAL batch checksum mismatch: expected {expected:#018x}, computed {computed:#018x}")]
    ChecksumMismatch { expected: u64, computed: u64 },
    #[error("WAL batch has {0} unexpected trailing bytes")]
    TrailingBytes(usize),
}

pub(crate) fn encode_batch(entries: &[RowEntry]) -> Result<Bytes, CodecError> {
    let entry_count = u32::try_from(entries.len()).map_err(|_| CodecError::LengthOverflow)?;

    let mut capacity = HEADER_LEN + CHECKSUM_LEN;
    for entry in entries {
        capacity = capacity
            .saturating_add(MIN_ENTRY_BYTES)
            .saturating_add(entry.key.len());
        if entry.create_ts.is_some() {
            capacity = capacity.saturating_add(8);
        }
        if entry.expire_ts.is_some() {
            capacity = capacity.saturating_add(8);
        }
        if let Some(val) = entry.value.as_bytes() {
            capacity = capacity.saturating_add(4 + val.len());
        }
    }

    let mut buf = BytesMut::with_capacity(capacity);
    buf.put_u8(FORMAT_VERSION);
    buf.put_u8(0);
    buf.put_u32(entry_count);

    for entry in entries {
        let (kind, val_bytes) = match &entry.value {
            ValueDeletable::Value(v) => (VALUE_KIND_VALUE, Some(v)),
            ValueDeletable::Merge(v) => (VALUE_KIND_MERGE, Some(v)),
            ValueDeletable::Tombstone => (VALUE_KIND_TOMBSTONE, None),
        };
        let mut ts_flags = 0u8;
        if entry.create_ts.is_some() {
            ts_flags |= TS_FLAG_CREATE;
        }
        if entry.expire_ts.is_some() {
            ts_flags |= TS_FLAG_EXPIRE;
        }

        buf.put_u8(kind);
        buf.put_u8(ts_flags);
        buf.put_u64(entry.seq);
        if let Some(ts) = entry.create_ts {
            buf.put_i64(ts);
        }
        if let Some(ts) = entry.expire_ts {
            buf.put_i64(ts);
        }

        let key_len = u32::try_from(entry.key.len()).map_err(|_| CodecError::LengthOverflow)?;
        buf.put_u32(key_len);
        buf.put_slice(&entry.key);

        if let Some(val) = val_bytes {
            let val_len = u32::try_from(val.len()).map_err(|_| CodecError::LengthOverflow)?;
            buf.put_u32(val_len);
            buf.put_slice(val);
        }
    }

    let checksum = xxhash_rust::xxh3::xxh3_64(&buf);
    buf.put_u64(checksum);
    Ok(buf.freeze())
}

/// Verifies the trailing `xxh3_64` checksum first, then decodes without forcing chunked payloads
/// into a contiguous allocation.
pub(crate) fn decode_batch(mut payload: LogicalPayload) -> Result<Vec<RowEntry>, CodecError> {
    let total_len = payload.remaining();
    if total_len < HEADER_LEN + CHECKSUM_LEN {
        return Err(CodecError::Truncated);
    }

    let body_len = total_len - CHECKSUM_LEN;
    let computed = compute_xxh3(&payload, body_len);
    let mut body = payload.take_prefix(body_len);
    let expected = read_u64(&mut payload)?;
    if computed != expected {
        return Err(CodecError::ChecksumMismatch { expected, computed });
    }

    let version = read_u8(&mut body)?;
    if version != FORMAT_VERSION {
        return Err(CodecError::UnsupportedVersion(version));
    }
    let flags = read_u8(&mut body)?;
    if flags != 0 {
        return Err(CodecError::UnsupportedFlags(flags));
    }

    let entry_count = read_u32(&mut body)? as usize;
    let max_possible = body.remaining() / MIN_ENTRY_BYTES;
    let mut entries = Vec::with_capacity(entry_count.min(max_possible));

    for _ in 0..entry_count {
        let kind = read_u8(&mut body)?;
        let ts_flags = read_u8(&mut body)?;
        if ts_flags & !TS_FLAGS_KNOWN_MASK != 0 {
            return Err(CodecError::InvalidTimestampFlags(ts_flags));
        }
        let seq = read_u64(&mut body)?;
        let create_ts = if ts_flags & TS_FLAG_CREATE != 0 {
            Some(read_i64(&mut body)?)
        } else {
            None
        };
        let expire_ts = if ts_flags & TS_FLAG_EXPIRE != 0 {
            Some(read_i64(&mut body)?)
        } else {
            None
        };

        let key_len = read_u32(&mut body)? as usize;
        let key = read_bytes(&mut body, key_len)?;

        let value = match kind {
            VALUE_KIND_VALUE => {
                let val_len = read_u32(&mut body)? as usize;
                ValueDeletable::Value(read_bytes(&mut body, val_len)?)
            }
            VALUE_KIND_MERGE => {
                let val_len = read_u32(&mut body)? as usize;
                ValueDeletable::Merge(read_bytes(&mut body, val_len)?)
            }
            VALUE_KIND_TOMBSTONE => ValueDeletable::Tombstone,
            other => return Err(CodecError::InvalidValueKind(other)),
        };

        entries.push(RowEntry {
            key,
            value,
            seq,
            create_ts,
            expire_ts,
        });
    }

    if body.remaining() > 0 {
        return Err(CodecError::TrailingBytes(body.remaining()));
    }

    Ok(entries)
}

fn compute_xxh3(payload: &LogicalPayload, mut len: usize) -> u64 {
    match payload {
        LogicalPayload::Single(bytes) => xxhash_rust::xxh3::xxh3_64(&bytes[..len]),
        LogicalPayload::Chunked(chunked) => {
            let mut hasher = Xxh3::new();
            let mut cursor = chunked.clone();
            while len > 0 {
                let slice = cursor.chunk();
                let take = slice.len().min(len);
                hasher.update(&slice[..take]);
                cursor.advance(take);
                len -= take;
            }
            hasher.digest()
        }
    }
}

fn read_u8(buf: &mut impl Buf) -> Result<u8, CodecError> {
    if buf.remaining() < 1 {
        return Err(CodecError::Truncated);
    }
    Ok(buf.get_u8())
}

fn read_u32(buf: &mut impl Buf) -> Result<u32, CodecError> {
    if buf.remaining() < 4 {
        return Err(CodecError::Truncated);
    }
    Ok(buf.get_u32())
}

fn read_u64(buf: &mut impl Buf) -> Result<u64, CodecError> {
    if buf.remaining() < 8 {
        return Err(CodecError::Truncated);
    }
    Ok(buf.get_u64())
}

fn read_i64(buf: &mut impl Buf) -> Result<i64, CodecError> {
    if buf.remaining() < 8 {
        return Err(CodecError::Truncated);
    }
    Ok(buf.get_i64())
}

fn read_bytes(buf: &mut impl Buf, len: usize) -> Result<Bytes, CodecError> {
    if buf.remaining() < len {
        return Err(CodecError::Truncated);
    }
    Ok(buf.copy_to_bytes(len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::ChunkedBytes;

    fn sample_entries() -> Vec<RowEntry> {
        vec![
            RowEntry {
                key: Bytes::from_static(b"k1"),
                value: ValueDeletable::Value(Bytes::from_static(b"v1")),
                seq: 7,
                create_ts: Some(1_700_000_000_000),
                expire_ts: Some(1_700_000_060_000),
            },
            RowEntry {
                key: Bytes::from_static(b"k2"),
                value: ValueDeletable::Merge(Bytes::from_static(b"delta")),
                seq: 7,
                create_ts: Some(-42),
                expire_ts: None,
            },
            RowEntry {
                key: Bytes::from_static(b"k3"),
                value: ValueDeletable::Tombstone,
                seq: 7,
                create_ts: None,
                expire_ts: None,
            },
        ]
    }

    #[test]
    fn round_trip_single_and_chunked() {
        let entries = sample_entries();
        let encoded = encode_batch(&entries).expect("encode");

        assert_eq!(
            decode_batch(LogicalPayload::Single(encoded.clone())).expect("decode single"),
            entries
        );

        // Odd stride forces integers, keys, values, and checksum to straddle chunk boundaries.
        let chunks: Vec<Bytes> = (0..encoded.len())
            .step_by(7)
            .map(|start| encoded.slice(start..(start + 7).min(encoded.len())))
            .collect();
        let chunked = ChunkedBytes::new(chunks, encoded.len());
        assert_eq!(
            decode_batch(LogicalPayload::Chunked(chunked)).expect("decode chunked"),
            entries
        );
    }

    #[test]
    fn rejects_corruption_before_parsing_and_rejects_truncation() {
        let encoded = encode_batch(&sample_entries()).expect("encode");

        // Corrupting the header/entry_count bytes must fail on checksum before any decode work.
        let mut corrupt_header = encoded.to_vec();
        corrupt_header[2] ^= 0xff;
        assert!(matches!(
            decode_batch(LogicalPayload::Single(Bytes::from(corrupt_header))),
            Err(CodecError::ChecksumMismatch { .. })
        ));

        // Payload shorter than header + checksum fails with Truncated.
        let too_short = encoded.slice(..HEADER_LEN + CHECKSUM_LEN - 1);
        assert_eq!(
            decode_batch(LogicalPayload::Single(too_short)),
            Err(CodecError::Truncated)
        );
    }
}
