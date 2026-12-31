//! Internal compression and buffer helpers shared across S2 crates.
//!
//! No semver guarantees are provided outside lockstep S2 releases (`s2-sdk`, `s2-lite`,
//! `s2-cloud`).

#[cfg(feature = "axum")]
mod http;

#[cfg(any(feature = "gzip", feature = "zstd"))]
use std::io;

#[cfg(feature = "gzip")]
use flate2::{Compression, write::GzEncoder};

#[cfg(feature = "axum")]
#[doc(hidden)]
pub use self::http::ResponseCompressionRequest;
#[cfg(feature = "axum")]
pub use self::http::{
    NotAcceptable, RequestDecompressionLayer, ResponseCompressionLayer, UnsupportedContentEncoding,
    decompress_request, request_decompression_layer, response_compression_layer,
    response_compression_layer_with_sse,
};

/// Minimum uncompressed payload length (1 KiB) required before attempting compression (`C6`).
pub const THRESHOLD_BYTES: usize = 1024;

/// Maximum zstd decoder window log (2^23 = 8 MiB).
///
/// Matches the RFC 9659 HTTP `zstd` content-coding ceiling (covering standard libzstd levels 1–19
/// and Go `klauspost/compress/zstd` defaults) while bounding per-decoder memory well below
/// libzstd's 128 MiB (`windowLog=27`) default.
pub const ZSTD_MAX_WINDOW_LOG: u32 = 23;

#[cfg(feature = "zstd")]
const ZSTD_LEVEL: i32 = 1;

/// HTTP / S2S compression algorithm supported by `s2-api`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Encoding {
    Gzip,
    Zstd,
}

#[cfg(feature = "axum")]
impl Encoding {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
        }
    }

    pub(crate) fn compress_if_smaller(self, raw: &[u8]) -> io::Result<Option<Vec<u8>>> {
        match self {
            Self::Gzip => gzip_if_smaller(raw, &[]),
            Self::Zstd => zstd_if_smaller(raw, &[]),
        }
    }
}

/// Parse an RFC 9110 §12.4.2 weight parameter (`q=<qvalue>` or `Q=<qvalue>`), returning
/// `Some(true)` for positive weights (`0.001`..=`1.000`), `Some(false)` for zero (`0`..`0.000`),
/// and `None` for malformed parameters.
fn parse_qvalue_accepted(param: &str) -> Option<bool> {
    let q = param
        .strip_prefix("q=")
        .or_else(|| param.strip_prefix("Q="))?;
    let (whole, frac) = match q.split_once('.') {
        Some((whole, frac)) if frac.len() <= 3 => (whole, frac),
        Some(_) => return None,
        None => (q, ""),
    };
    match whole {
        "0" if frac.bytes().all(|b| b.is_ascii_digit()) => Some(frac.bytes().any(|b| b != b'0')),
        "1" if frac.bytes().all(|b| b == b'0') => Some(true),
        _ => None,
    }
}

/// Negotiate the content coding from `Accept-Encoding` headers per RFC 9110 §12.5.3, always
/// preferring `zstd > gzip > identity` for explicitly advertised acceptable (`q > 0`) codings.
///
/// Only explicit `zstd`, `gzip`, and `x-gzip` (alias for `gzip`) tokens enable compression;
/// wildcard `*` defaults to `identity` rather than guessing an unadvertised decoder, and only
/// affects `identity` exclusion (`*;q=0`). Supports multiple header values, comma-separated
/// entries, case-insensitive matching, and RFC 9110 §12.4.2 `q=0` exclusions.
///
/// Returns `Ok(Some(encoding))` for `zstd`/`gzip`, `Ok(None)` for `identity`, or `Err(())` when
/// the client excluded `identity` (`identity;q=0` or `*;q=0` without a positive explicit
/// `identity`) and neither `zstd` nor `gzip` was explicitly accepted.
pub(crate) fn negotiate_accept_encoding(
    headers: &::http::HeaderMap,
) -> Result<Option<Encoding>, ()> {
    accepted_encodings(headers).preferred()
}

struct AcceptedEncodings {
    zstd: bool,
    gzip: bool,
    identity: bool,
}

impl AcceptedEncodings {
    fn preferred(&self) -> Result<Option<Encoding>, ()> {
        if self.zstd {
            Ok(Some(Encoding::Zstd))
        } else if self.gzip {
            Ok(Some(Encoding::Gzip))
        } else if self.identity {
            Ok(None)
        } else {
            Err(())
        }
    }
}

fn accepted_encodings(headers: &::http::HeaderMap) -> AcceptedEncodings {
    let mut zstd = false;
    let mut gzip = false;
    let mut identity: Option<bool> = None;
    let mut wildcard: Option<bool> = None;

    for header_value in headers.get_all(::http::header::ACCEPT_ENCODING) {
        let Ok(value) = header_value.to_str() else {
            continue;
        };
        for item in value.split(',') {
            let (coding, accepted) = match item.split_once(';') {
                Some((coding, param)) => {
                    let Some(accepted) = parse_qvalue_accepted(param.trim_ascii()) else {
                        continue;
                    };
                    (coding.trim_ascii(), accepted)
                }
                None => (item.trim_ascii(), true),
            };
            if coding.eq_ignore_ascii_case("zstd") {
                zstd |= accepted;
            } else if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
                gzip |= accepted;
            } else if coding.eq_ignore_ascii_case("identity") {
                identity = identity.max(Some(accepted));
            } else if coding == "*" {
                wildcard = wildcard.max(Some(accepted));
            }
        }
    }

    AcceptedEncodings {
        zstd,
        gzip,
        identity: identity.or(wildcard).unwrap_or(true),
    }
}

/// Validates that `first_byte` starts a standard RFC 8878 zstd frame (`0x28`) or skippable frame
/// (`0x50..=0x5F`).
///
/// Rejects legacy pre-1.0 zstd frame formats before handing bytes to libzstd, since libzstd's
/// legacy decoders (when compiled in via transitive Cargo features) do not enforce
/// `ZSTD_d_windowLogMax`.
#[cfg(feature = "zstd")]
pub(crate) fn check_zstd_frame_start(first_byte: u8) -> io::Result<()> {
    match first_byte {
        0x28 | 0x50..=0x5F => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported zstd frame format",
        )),
    }
}

/// Multi-member gzip decoder over any [`io::BufRead`] source.
#[cfg(feature = "gzip")]
pub struct GzipDecoder<R>(flate2::bufread::MultiGzDecoder<R>);

#[cfg(feature = "gzip")]
impl<R: io::BufRead> GzipDecoder<R> {
    /// Creates a new multi-member gzip decoder reading from `reader`.
    pub fn new(reader: R) -> Self {
        Self(flate2::bufread::MultiGzDecoder::new(reader))
    }
}

#[cfg(feature = "gzip")]
impl<R: io::BufRead> io::Read for GzipDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

#[cfg(feature = "zstd")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ZstdFrameState {
    Start,
    InFrame { output_full: bool },
    BetweenFrames,
}

/// Bounded multi-frame zstd decoder over any [`io::BufRead`] source.
///
/// Validates standard RFC 8878 frame magic at every frame boundary and bounds window allocation to
/// [`ZSTD_MAX_WINDOW_LOG`] via `WindowLogMax` (libzstd may still decode small single-chunk
/// known-size frames directly into the caller's output buffer without allocating a window).
/// Supports non-blocking readers that return [`io::ErrorKind::WouldBlock`] between chunks.
#[cfg(feature = "zstd")]
pub struct ZstdDecoder<R> {
    reader: R,
    decoder: zstd::stream::raw::Decoder<'static>,
    state: ZstdFrameState,
}

#[cfg(feature = "zstd")]
impl<R> ZstdDecoder<R> {
    /// Creates a new bounded zstd decoder reading from `reader`.
    pub fn new(reader: R) -> io::Result<Self> {
        let mut decoder = zstd::stream::raw::Decoder::new()?;
        decoder.set_parameter(zstd::stream::raw::DParameter::WindowLogMax(
            ZSTD_MAX_WINDOW_LOG,
        ))?;
        Ok(Self {
            reader,
            decoder,
            state: ZstdFrameState::Start,
        })
    }

    #[cfg(feature = "axum")]
    pub(crate) fn get_mut(&mut self) -> &mut R {
        &mut self.reader
    }
}

#[cfg(feature = "zstd")]
impl<R: io::BufRead> io::Read for ZstdDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use zstd::stream::raw::{InBuffer, Operation as _, OutBuffer};

        if buf.is_empty() {
            return Ok(0);
        }

        loop {
            let output_full = self.state == ZstdFrameState::InFrame { output_full: true };
            let input = match self.reader.fill_buf() {
                Ok(filled) if !filled.is_empty() => filled,
                Ok(_) if output_full => &[][..],
                Ok(_) => {
                    return if self.state == ZstdFrameState::BetweenFrames {
                        Ok(0)
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "incomplete zstd stream",
                        ))
                    };
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock && output_full => &[][..],
                Err(err) => return Err(err),
            };

            if !input.is_empty() {
                match self.state {
                    ZstdFrameState::Start => {
                        check_zstd_frame_start(input[0])?;
                        self.state = ZstdFrameState::InFrame { output_full: false };
                    }
                    ZstdFrameState::BetweenFrames => {
                        check_zstd_frame_start(input[0])?;
                        self.decoder.reinit()?;
                        self.state = ZstdFrameState::InFrame { output_full: false };
                    }
                    ZstdFrameState::InFrame { .. } => {}
                }
            }

            let mut src = InBuffer::around(input);
            let mut dst = OutBuffer::around(buf);
            let hint = self.decoder.run(&mut src, &mut dst)?;

            let bytes_read = src.pos();
            let bytes_written = dst.pos();
            let input_non_empty = !input.is_empty();
            self.reader.consume(bytes_read);

            self.state = if hint == 0 {
                ZstdFrameState::BetweenFrames
            } else {
                ZstdFrameState::InFrame {
                    output_full: bytes_written == buf.len(),
                }
            };

            if bytes_written > 0 {
                return Ok(bytes_written);
            }

            if bytes_read == 0 && input_non_empty {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "zstd decoder made no progress",
                ));
            }
        }
    }
}

/// Fallibly allocate a `Vec<u8>` with at least `capacity` bytes, returning
/// [`io::ErrorKind::OutOfMemory`] instead of aborting on allocation failure.
#[cfg(any(feature = "gzip", feature = "zstd"))]
pub(crate) fn try_vec_with_capacity(capacity: usize) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(capacity)
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    Ok(buf)
}

/// Trim unused trailing capacity from `buf` when it exceeds `max(buf.len() / 8, min_slack)` bytes.
pub fn trim_excess_capacity(buf: &mut Vec<u8>, min_slack: usize) {
    let max_slack = (buf.len() / 8).max(min_slack);
    if buf.capacity().saturating_sub(buf.len()) > max_slack {
        buf.shrink_to_fit();
    }
}

/// `Write` adapter backed by a pre-allocated `Vec<u8>` that aborts writes once total length would
/// exceed `cap`, preventing growth reallocations on incompressible inputs.
#[cfg(feature = "gzip")]
struct CappedWriter {
    buf: Vec<u8>,
    cap: usize,
    exceeded: bool,
}

#[cfg(feature = "gzip")]
impl io::Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.exceeded || self.buf.len().saturating_add(data.len()) > self.cap {
            self.exceeded = true;
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Compress `raw` with gzip (`Compression::fast()`) immediately after `prefix` in a single
/// fallibly-allocated bounded buffer.
///
/// Aborts writes and returns `Ok(None)` if the compressed payload cannot be strictly smaller than
/// `raw.len()`.
#[cfg(feature = "gzip")]
pub fn gzip_if_smaller(raw: &[u8], prefix: &[u8]) -> io::Result<Option<Vec<u8>>> {
    use io::Write as _;

    let Some(max_payload_len) = raw.len().checked_sub(1) else {
        return Ok(None);
    };
    let cap = prefix
        .len()
        .checked_add(max_payload_len)
        .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))?;
    let mut buf = try_vec_with_capacity(cap)?;
    buf.extend_from_slice(prefix);

    let mut encoder = GzEncoder::new(
        CappedWriter {
            buf,
            cap,
            exceeded: false,
        },
        Compression::fast(),
    );
    match encoder.write_all(raw).and_then(|()| encoder.try_finish()) {
        Ok(()) => Ok(Some(encoder.finish()?.buf)),
        Err(_) if encoder.get_ref().exceeded => Ok(None),
        Err(err) => Err(err),
    }
}

/// Compress `raw` with single-shot zstd (`level = 1`) immediately after `prefix` in a single
/// fallibly-allocated output buffer.
///
/// Returns `Ok(None)` if the compressed payload is not strictly smaller than `raw.len()`.
#[cfg(feature = "zstd")]
pub fn zstd_if_smaller(raw: &[u8], prefix: &[u8]) -> io::Result<Option<Vec<u8>>> {
    if raw.is_empty() {
        return Ok(None);
    }
    let cap = prefix
        .len()
        .checked_add(zstd::zstd_safe::compress_bound(raw.len()))
        .ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))?;
    let mut buf = try_vec_with_capacity(cap)?;
    buf.extend_from_slice(prefix);
    let mut cursor = io::Cursor::new(buf);
    cursor.set_position(prefix.len() as u64);
    zstd::bulk::Compressor::new(ZSTD_LEVEL)?.compress_to_buffer(raw, &mut cursor)?;
    let out = cursor.into_inner();
    if out.len() - prefix.len() >= raw.len() {
        return Ok(None);
    }
    Ok(Some(out))
}

#[cfg(test)]
pub(crate) mod tests {
    #[cfg(any(feature = "gzip", feature = "zstd"))]
    use std::io::{Read as _, Write as _};

    use ::http::{HeaderMap, HeaderValue, header};
    #[cfg(feature = "gzip")]
    use flate2::bufread::MultiGzDecoder;
    use rstest::rstest;

    use super::*;

    const ZSTD: Result<Option<Encoding>, ()> = Ok(Some(Encoding::Zstd));
    const GZIP: Result<Option<Encoding>, ()> = Ok(Some(Encoding::Gzip));
    const IDENTITY: Result<Option<Encoding>, ()> = Ok(None);
    const NOT_ACCEPTABLE: Result<Option<Encoding>, ()> = Err(());

    #[rstest]
    // Missing or empty headers default to identity.
    #[case(&[], IDENTITY)]
    #[case(&[""], IDENTITY)]
    #[case(&["   \t  "], IDENTITY)]
    #[case(&[", ,"], IDENTITY)]
    // Single encodings, aliases, case-insensitivity, and OWS.
    #[case(&["zstd"], ZSTD)]
    #[case(&["gzip"], GZIP)]
    #[case(&["x-gzip"], GZIP)]
    #[case(&["identity"], IDENTITY)]
    #[case(&["br, deflate"], IDENTITY)]
    #[case(&["ZSTD"], ZSTD)]
    #[case(&["gZiP"], GZIP)]
    #[case(&["X-GZIP"], GZIP)]
    #[case(&["IDENTITY"], IDENTITY)]
    #[case(&[" gzip\t; q=0.5 ,\tzstd ;\tQ=0.8\t"], ZSTD)]
    // Server always prefers zstd > gzip > identity for any acceptable (`q > 0`) coding.
    #[case(&["gzip, zstd"], ZSTD)]
    #[case(&["zstd, gzip"], ZSTD)]
    #[case(&["gzip, identity"], GZIP)]
    #[case(&["zstd, gzip, identity"], ZSTD)]
    #[case(&["gzip;q=0.5, zstd;q=0.5, identity;q=0.5"], ZSTD)]
    #[case(&["gzip;q=0.5, identity;q=0.5"], GZIP)]
    #[case(&["zstd;q=0.5, gzip;q=0.8"], ZSTD)]
    #[case(&["zstd;q=0.8, gzip;q=0.5"], ZSTD)]
    #[case(&["zstd;q=0.5, identity;q=0.8"], ZSTD)]
    #[case(&["gzip;q=0.5, identity"], GZIP)]
    #[case(&["zstd;q=0.999, gzip;q=1.000"], ZSTD)]
    #[case(&["zstd;q=0.001"], ZSTD)]
    #[case(&["zstd;q=1."], ZSTD)]
    #[case(&["zstd;q=1.000"], ZSTD)]
    #[case(&["zstd;q=0."], IDENTITY)]
    #[case(&["zstd;q=0.000"], IDENTITY)]
    // `x-gzip` alias with weights and exclusions.
    #[case(&["zstd;q=0, x-gzip;q=0.8"], GZIP)]
    #[case(&["zstd;q=0.5, x-gzip;q=0.8"], ZSTD)]
    #[case(&["gzip, x-gzip;q=0"], GZIP)]
    #[case(&["gzip;q=0, x-gzip;q=0.5"], GZIP)]
    // `q=0` exclusions and unsatisfiable identity exclusions.
    #[case(&["zstd;q=0, gzip"], GZIP)]
    #[case(&["zstd;q=0, gzip;q=0"], IDENTITY)]
    #[case(&["identity;q=0"], NOT_ACCEPTABLE)]
    #[case(&["identity;q=0.000"], NOT_ACCEPTABLE)]
    #[case(&["identity;q=0."], NOT_ACCEPTABLE)]
    #[case(&["identity;q=0.001"], IDENTITY)]
    #[case(&["br, identity;q=0"], NOT_ACCEPTABLE)]
    #[case(&["identity;q=0, gzip"], GZIP)]
    // Wildcard `*` never enables compression on its own (defaults to `identity`) and only governs
    // `identity` exclusion via `*;q=0`.
    #[case(&["*"], IDENTITY)]
    #[case(&["*;q=0.5"], IDENTITY)]
    #[case(&["*;q=0"], NOT_ACCEPTABLE)]
    #[case(&["*;q=0, identity"], IDENTITY)]
    #[case(&["*;q=0, gzip"], GZIP)]
    #[case(&["*;q=0, x-gzip;q=0.5"], GZIP)]
    #[case(&["identity;q=0, *"], NOT_ACCEPTABLE)]
    #[case(&["zstd;q=0, *"], IDENTITY)]
    #[case(&["*, zstd;q=0"], IDENTITY)]
    #[case(&["zstd;q=0, gzip;q=0, *"], IDENTITY)]
    #[case(&["zstd;q=0, gzip;q=0, identity;q=0, *"], NOT_ACCEPTABLE)]
    #[case(&["zstd;q=0.5, *;q=0.8"], ZSTD)]
    #[case(&["zstd;q=0.5, gzip;q=0.5, *;q=0.8"], ZSTD)]
    #[case(&["gzip;q=0.8, *;q=0.5"], GZIP)]
    #[case(&["br, *;q=0"], NOT_ACCEPTABLE)]
    // Malformed q-values / parameters are ignored.
    #[case(&["zstd;q=1.001"], IDENTITY)]
    #[case(&["zstd;q=1.5"], IDENTITY)]
    #[case(&["zstd;q=-0.5"], IDENTITY)]
    #[case(&["zstd;q=.5"], IDENTITY)]
    #[case(&["zstd;q=0.0001"], IDENTITY)]
    #[case(&["zstd;q=abc"], IDENTITY)]
    #[case(&["zstd;q =0.5"], IDENTITY)]
    #[case(&["zstd;q= 0.5"], IDENTITY)]
    #[case(&["zstd;foo=bar"], IDENTITY)]
    #[case(&["zstd;"], IDENTITY)]
    #[case(&["zstd;q=bad, gzip"], GZIP)]
    #[case(&["zstd;q=0.0000, *"], IDENTITY)]
    #[case(&["zstd; q = 0, *"], IDENTITY)]
    #[case(&["zstd;q=0.0000, gzip;q=0.0000, *"], IDENTITY)]
    #[case(&["zstd;q=bad, zstd"], ZSTD)]
    #[case(&["identity;q=bad"], IDENTITY)]
    #[case(&["*;q=bad"], IDENTITY)]
    // Multiple `Accept-Encoding` header lines combine as comma-separated entries.
    #[case(&["gzip;q=0.5", "zstd;q=0.8"], ZSTD)]
    #[case(&["br", "identity;q=0"], NOT_ACCEPTABLE)]
    #[case(&["*;q=0", "gzip"], GZIP)]
    fn negotiate_accept_encoding_cases(
        #[case] values: &[&'static str],
        #[case] expected: Result<Option<Encoding>, ()>,
    ) {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(header::ACCEPT_ENCODING, HeaderValue::from_static(value));
        }
        assert_eq!(negotiate_accept_encoding(&headers), expected);
    }

    #[test]
    fn negotiate_accept_encoding_skips_non_utf8_header_values() {
        let mut headers = HeaderMap::new();
        headers.append(
            header::ACCEPT_ENCODING,
            HeaderValue::from_bytes(b"\xFF").unwrap(),
        );
        assert_eq!(negotiate_accept_encoding(&headers), IDENTITY);
        headers.append(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(negotiate_accept_encoding(&headers), GZIP);
    }

    #[cfg(any(feature = "gzip", feature = "zstd"))]
    pub(crate) fn incompressible_bytes(len: usize) -> Vec<u8> {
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

    #[cfg(any(feature = "gzip", feature = "zstd"))]
    #[test]
    fn try_vec_with_capacity_reports_out_of_memory() {
        let err = try_vec_with_capacity(usize::MAX).expect_err("should fail");
        assert_eq!(err.kind(), io::ErrorKind::OutOfMemory);
    }

    #[test]
    fn trim_excess_capacity_reduces_only_when_above_threshold() {
        let mut oversized = Vec::with_capacity(64 * 1024);
        oversized.extend_from_slice(&[0xAB; 512]);
        assert!(oversized.capacity() >= 64 * 1024);
        trim_excess_capacity(&mut oversized, 4096);
        assert!(
            oversized.capacity() < 4096,
            "expected capacity to shrink, got {}",
            oversized.capacity()
        );

        let mut within_floor = Vec::with_capacity(4096);
        within_floor.extend_from_slice(&[0xCD; 2048]);
        let before = within_floor.capacity();
        trim_excess_capacity(&mut within_floor, 4096);
        assert_eq!(within_floor.capacity(), before);

        // Exact boundary: slack == max_slack (8192 for len = 64 KiB) is preserved, while
        // max_slack + 1 triggers shrinking.
        let mut at_boundary = Vec::with_capacity(64 * 1024 + 8192);
        at_boundary.resize(64 * 1024, 0xEF);
        let before = at_boundary.capacity();
        trim_excess_capacity(&mut at_boundary, 4096);
        assert_eq!(at_boundary.capacity(), before);

        let mut over_boundary = Vec::with_capacity(64 * 1024 + 8193);
        over_boundary.resize(64 * 1024, 0xEF);
        trim_excess_capacity(&mut over_boundary, 4096);
        assert_eq!(over_boundary.capacity(), 64 * 1024);
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn gzip_if_smaller_aborts_on_incompressible_and_matches_direct_encoder() {
        assert!(gzip_if_smaller(&[], &[1, 2, 3, 4]).unwrap().is_none());

        // `zlib-rs` level 1 emits fixed Huffman codes that expand incompressible inputs by
        // ~5.5–7.5%; the capped writer must abort and return `None`.
        for len in [THRESHOLD_BYTES, 64 * 1024] {
            let random = incompressible_bytes(len);
            assert!(
                gzip_if_smaller(&random, &[0, 0, 0, 0x40])
                    .unwrap()
                    .is_none(),
                "expected incompressible {len}-byte input to fall back"
            );
        }

        // Compressible input preserves prefix, matches raw `GzEncoder` byte-for-byte, stays within
        // its exact pre-allocated cap, and round-trips through `MultiGzDecoder`.
        let prefix = [0xAA, 0xBB, 0xCC, 0x40];
        let raw = vec![b'a'; 64 * 1024];
        let out = gzip_if_smaller(&raw, &prefix)
            .unwrap()
            .expect("compressible input should shrink");
        let mut reference = GzEncoder::new(Vec::new(), Compression::fast());
        reference.write_all(&raw).unwrap();
        let expected_payload = reference.finish().unwrap();

        assert_eq!(&out[..prefix.len()], &prefix);
        assert_eq!(&out[prefix.len()..], expected_payload.as_slice());
        assert!(out.len() - prefix.len() < raw.len());
        assert!(
            out.capacity() < prefix.len() + raw.len(),
            "expected capacity bounded by cap, got {}",
            out.capacity()
        );

        let mut decoded = Vec::new();
        MultiGzDecoder::new(&out[prefix.len()..])
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, raw);
    }

    #[cfg(feature = "gzip")]
    #[test]
    fn gzip_if_smaller_respects_exact_cap_boundary() {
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
        let compressed = gzip_if_smaller(&smaller, &prefix)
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
            gzip_if_smaller(&equal, &prefix).unwrap().is_none(),
            "gzip len == raw.len() must fall back to None"
        );
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn zstd_if_smaller_preserves_prefix_and_falls_back_on_incompressible() {
        assert!(zstd_if_smaller(&[], &[1, 2, 3, 4]).unwrap().is_none());

        let random = incompressible_bytes(4096);
        assert!(
            zstd_if_smaller(&random, &[0, 0, 0, 0x20])
                .unwrap()
                .is_none()
        );

        let prefix = [0x11, 0x22, 0x33, 0x20];
        let raw = vec![b'z'; 64 * 1024];
        let out = zstd_if_smaller(&raw, &prefix)
            .unwrap()
            .expect("compressible input should shrink");
        let expected_payload = zstd::bulk::compress(&raw, ZSTD_LEVEL).unwrap();
        assert_eq!(&out[..prefix.len()], &prefix);
        assert_eq!(&out[prefix.len()..], expected_payload.as_slice());
        assert!(out.len() - prefix.len() < raw.len());
        assert_eq!(
            zstd::zstd_safe::get_frame_content_size(&out[prefix.len()..]).unwrap(),
            Some(raw.len() as u64)
        );
        let decoded = zstd::bulk::decompress(&out[prefix.len()..], raw.len()).unwrap();
        assert_eq!(decoded, raw);
    }

    #[cfg(feature = "zstd")]
    pub(crate) fn legacy_v07_zstd_frame(window_log: u32, payload: &[u8]) -> Vec<u8> {
        assert!((10..=30).contains(&window_log));
        assert!(payload.len() <= u16::MAX as usize);
        let len = payload.len() as u16;
        let mut frame = Vec::with_capacity(12 + payload.len());
        frame.extend_from_slice(&[0x27, 0xB5, 0x2F, 0xFD]);
        frame.push(0x00);
        frame.push(((window_log - 10) as u8) << 3);
        frame.extend_from_slice(&[0x40, (len >> 8) as u8, (len & 0xFF) as u8]);
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&[0xC0, 0x00, 0x00]);
        frame
    }

    #[cfg(feature = "zstd")]
    #[test]
    fn zstd_decoder_roundtrips_multiframe_and_rejects_legacy_and_oversized_windows() {
        let mut multi = zstd::bulk::compress(b"hello ", 1).unwrap();
        // RFC 8878 skippable frame (magic 0x184D2A50, 3-byte payload).
        multi.extend_from_slice(&[0x50, 0x2A, 0x4D, 0x18, 3, 0, 0, 0, 1, 2, 3]);
        multi.extend_from_slice(&zstd::bulk::compress(b"world", 1).unwrap());

        let mut decoded = Vec::new();
        ZstdDecoder::new(multi.as_slice())
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, b"hello world");

        // Rejects empty slice.
        let mut out = Vec::new();
        assert_eq!(
            ZstdDecoder::new([].as_slice())
                .unwrap()
                .read_to_end(&mut out)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );

        // Rejects legacy v0.7 frames both standalone and after a valid modern frame.
        let legacy = legacy_v07_zstd_frame(27, b"legacy");
        assert_eq!(
            ZstdDecoder::new(legacy.as_slice())
                .unwrap()
                .read_to_end(&mut out)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let mut mixed = zstd::bulk::compress(b"", 1).unwrap();
        mixed.extend_from_slice(&legacy);
        assert_eq!(
            ZstdDecoder::new(mixed.as_slice())
                .unwrap()
                .read_to_end(&mut out)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );

        // Rejects modern frames with window_log > ZSTD_MAX_WINDOW_LOG.
        let mut enc = zstd::stream::Encoder::new(Vec::new(), 1).unwrap();
        enc.window_log(ZSTD_MAX_WINDOW_LOG + 1).unwrap();
        enc.write_all(b"over window").unwrap();
        let over = enc.finish().unwrap();
        ZstdDecoder::new(over.as_slice())
            .unwrap()
            .read_to_end(&mut out)
            .expect_err("window_log above ZSTD_MAX_WINDOW_LOG should fail");
    }
}
