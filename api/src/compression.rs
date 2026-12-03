//! Internal compression and buffer sizing helpers shared across workspace crates.

use std::io::Write as _;

use flate2::{Compression, write::GzEncoder};

/// Minimum uncompressed payload length (1 KiB) required before attempting compression (`C6`).
pub const COMPRESSION_THRESHOLD_BYTES: usize = 1024;

/// Zstd compression level shared across S2S frames and unary HTTP bodies.
pub const ZSTD_COMPRESSION_LEVEL: i32 = 1;

/// Maximum zstd decoder window log (2^24 = 16 MiB).
///
/// Covers standard streaming zstd encoders (e.g. 8 MiB default `windowLog=23`) while bounding
/// decoder memory well below libzstd's 128 MiB default.
pub const ZSTD_MAX_WINDOW_LOG: u32 = 24;

/// Fallibly allocate a `Vec<u8>` with at least `capacity` bytes, returning
/// [`std::io::ErrorKind::OutOfMemory`] instead of aborting on allocation failure.
pub(crate) fn try_vec_with_capacity(capacity: usize) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(capacity)
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::OutOfMemory))?;
    Ok(buf)
}

/// Trim unused trailing capacity from `buf` when it exceeds `max(buf.len() / 8, min_slack)` bytes.
pub fn shrink_if_excess_slack(buf: &mut Vec<u8>, min_slack: usize) {
    let max_slack = (buf.len() / 8).max(min_slack);
    if buf.capacity().saturating_sub(buf.len()) > max_slack {
        buf.shrink_to_fit();
    }
}

/// `Write` adapter backed by a pre-allocated `Vec<u8>` that aborts writes once total length would
/// exceed `max_len`, preventing growth reallocations and wasted compression work on incompressible
/// inputs.
struct CappedVecWriter<'a> {
    buf: Vec<u8>,
    max_len: usize,
    exceeded: &'a mut bool,
}

impl std::io::Write for CappedVecWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if *self.exceeded || self.buf.len().saturating_add(data.len()) > self.max_len {
            *self.exceeded = true;
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Compress `raw` with gzip (`Compression::fast()`) immediately after `prefix` in a single
/// fallibly-allocated bounded buffer.
///
/// Aborts compression early and returns `Ok(None)` if the compressed payload cannot be strictly
/// smaller than `raw.len()`.
pub fn gzip_compress_if_smaller(raw: &[u8], prefix: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
    let Some(max_payload_len) = raw.len().checked_sub(1) else {
        return Ok(None);
    };
    let max_len = prefix
        .len()
        .checked_add(max_payload_len)
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::OutOfMemory))?;
    let mut buf = try_vec_with_capacity(max_len)?;
    buf.extend_from_slice(prefix);

    let mut exceeded = false;
    let result = {
        let mut encoder = GzEncoder::new(
            CappedVecWriter {
                buf,
                max_len,
                exceeded: &mut exceeded,
            },
            Compression::fast(),
        );
        encoder
            .write_all(raw)
            .and_then(|()| encoder.finish())
            .map(|writer| writer.buf)
    };
    match result {
        Ok(buf) => Ok(Some(buf)),
        Err(_) if exceeded => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use flate2::bufread::MultiGzDecoder;

    use super::*;

    fn incompressible_bytes(len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for byte in &mut out {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state >> 56) as u8;
        }
        out
    }

    #[test]
    fn try_vec_with_capacity_reports_out_of_memory() {
        let err = try_vec_with_capacity(usize::MAX).expect_err("should fail");
        assert_eq!(err.kind(), std::io::ErrorKind::OutOfMemory);
    }

    #[test]
    fn shrink_if_excess_slack_reduces_only_when_above_threshold() {
        let mut oversized = Vec::with_capacity(64 * 1024);
        oversized.extend_from_slice(&[0xAB; 512]);
        assert!(oversized.capacity() >= 64 * 1024);
        shrink_if_excess_slack(&mut oversized, 4096);
        assert!(
            oversized.capacity() < 4096,
            "expected capacity to shrink, got {}",
            oversized.capacity()
        );

        let mut within_floor = Vec::with_capacity(4096);
        within_floor.extend_from_slice(&[0xCD; 2048]);
        let before = within_floor.capacity();
        shrink_if_excess_slack(&mut within_floor, 4096);
        assert_eq!(within_floor.capacity(), before);

        // Slack above min_slack (4096) but within len / 8 (8192) is preserved.
        let mut within_ratio = Vec::with_capacity(64 * 1024 + 6000);
        within_ratio.resize(64 * 1024, 0xEF);
        let before = within_ratio.capacity();
        shrink_if_excess_slack(&mut within_ratio, 4096);
        assert_eq!(within_ratio.capacity(), before);
    }

    #[test]
    fn gzip_compress_if_smaller_aborts_on_incompressible_and_bounds_compressible_capacity() {
        assert!(
            gzip_compress_if_smaller(&[], &[1, 2, 3, 4])
                .unwrap()
                .is_none()
        );

        // `zlib-rs` level 1 emits fixed Huffman codes that expand incompressible inputs by
        // ~5.5–7.5%; the capped writer must abort early and return `None` without reallocating.
        for len in [COMPRESSION_THRESHOLD_BYTES, 64 * 1024] {
            let random = incompressible_bytes(len);
            assert!(
                gzip_compress_if_smaller(&random, &[0, 0, 0, 0x40])
                    .unwrap()
                    .is_none(),
                "expected incompressible {len}-byte input to fall back"
            );
        }

        // Compressible input preserves prefix, stays strictly smaller, never grows past its
        // initial cap, and round-trips through `MultiGzDecoder`.
        let prefix = [0xAA, 0xBB, 0xCC, 0x40];
        let raw = vec![b'a'; 64 * 1024];
        let out = gzip_compress_if_smaller(&raw, &prefix)
            .unwrap()
            .expect("compressible input should shrink");
        assert_eq!(&out[..prefix.len()], &prefix);
        assert!(out.len() - prefix.len() < raw.len());
        assert!(
            out.capacity() < prefix.len() + raw.len() + 4096,
            "expected no doubling reallocation, got capacity {}",
            out.capacity()
        );

        let mut decoded = Vec::new();
        MultiGzDecoder::new(&out[prefix.len()..])
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, raw);
    }

    #[test]
    fn gzip_compress_if_smaller_respects_exact_cap_boundary() {
        let gzip_len = |raw: &[u8]| -> usize {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(raw).unwrap();
            enc.finish().unwrap().len()
        };

        // Sweep prefix-of-incompressible + repeating-tail lengths to hit both exact boundaries:
        // `gz_len == raw.len() - 1` (must compress) and `gz_len == raw.len()` (must fall back).
        let base = incompressible_bytes(2048);
        let mut exact_smaller = None;
        let mut exact_equal = None;
        for rand_len in 800..=1024 {
            let mut candidate = base[..rand_len].to_vec();
            candidate.resize(1024, b'a');
            let gz = gzip_len(&candidate);
            if gz == candidate.len() - 1 && exact_smaller.is_none() {
                exact_smaller = Some(candidate);
            } else if gz == candidate.len() && exact_equal.is_none() {
                exact_equal = Some(candidate);
            }
            if exact_smaller.is_some() && exact_equal.is_some() {
                break;
            }
        }

        let prefix = [1u8, 2, 3, 4];
        let smaller = exact_smaller.expect("should find input with gzip len == raw.len() - 1");
        let compressed = gzip_compress_if_smaller(&smaller, &prefix)
            .unwrap()
            .expect("gzip len == raw.len() - 1 must succeed");
        assert_eq!(&compressed[..prefix.len()], &prefix);
        assert_eq!(compressed.len(), prefix.len() + smaller.len() - 1);
        let mut decoded = Vec::new();
        MultiGzDecoder::new(&compressed[prefix.len()..])
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, smaller);

        let equal = exact_equal.expect("should find input with gzip len == raw.len()");
        assert!(
            gzip_compress_if_smaller(&equal, &prefix).unwrap().is_none(),
            "gzip len == raw.len() must fall back to None"
        );
    }
}
