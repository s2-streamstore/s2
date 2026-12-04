//! Bounded streaming HTTP request-body decompression (`gzip` and `zstd`).

use std::io::{self, Read as _};

use axum::{
    BoxError,
    body::{Body, BodyDataStream},
    extract::Request,
    response::{IntoResponse, Response},
};
use bytes::{Buf as _, Bytes};
use futures_util::{StreamExt as _, stream};
use http::{HeaderValue, StatusCode, header};
use zstd::stream::raw::{DParameter, InBuffer, Operation as _, OutBuffer};

use super::{ZSTD_MAX_WINDOW_LOG, check_zstd_frame_start};

const DECODE_CHUNK_BYTES: usize = 16 * 1024;
const ACCEPTED_ENCODINGS: &str = "zstd,gzip";

/// Rejection returned by [`decompress_request`] when `Content-Encoding` is unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedContentEncoding {
    accept_encoding: &'static str,
}

impl UnsupportedContentEncoding {
    /// Returns the `Accept-Encoding` header value advertised on the `415` response.
    pub const fn accept_encoding(self) -> &'static str {
        self.accept_encoding
    }
}

impl IntoResponse for UnsupportedContentEncoding {
    fn into_response(self) -> Response {
        Response::builder()
            .status(StatusCode::UNSUPPORTED_MEDIA_TYPE)
            .header(
                header::ACCEPT_ENCODING,
                HeaderValue::from_static(self.accept_encoding),
            )
            .body(Body::empty())
            .expect("valid response builder")
    }
}

/// Axum middleware layer type returned by [`request_decompression_layer`].
pub type RequestDecompressionLayer = axum::middleware::MapRequestLayer<
    fn(Request) -> std::future::Ready<Result<Request, UnsupportedContentEncoding>>,
    (),
    (Request,),
>;

/// Returns a middleware layer that transparently decompresses `gzip` and `zstd` request bodies
/// while bounding the zstd decoder window to [`ZSTD_MAX_WINDOW_LOG`].
pub fn request_decompression_layer() -> RequestDecompressionLayer {
    axum::middleware::map_request(
        (|req| std::future::ready(decompress_request(req)))
            as fn(Request) -> std::future::Ready<Result<Request, UnsupportedContentEncoding>>,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContentEncoding {
    Identity,
    Gzip,
    Zstd,
}

fn parse_content_encoding(headers: &http::HeaderMap) -> Result<Option<ContentEncoding>, ()> {
    let mut values = headers.get_all(header::CONTENT_ENCODING).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let raw = first.to_str().map_err(|_| ())?.trim();
    if raw.eq_ignore_ascii_case("identity") {
        Ok(Some(ContentEncoding::Identity))
    } else if raw.eq_ignore_ascii_case("gzip") {
        Ok(Some(ContentEncoding::Gzip))
    } else if raw.eq_ignore_ascii_case("zstd") {
        Ok(Some(ContentEncoding::Zstd))
    } else {
        Err(())
    }
}

/// Inspects `Content-Encoding` on `req` and wraps the request body in a streaming decoder when
/// compressed with `gzip` or `zstd`.
///
/// - Requests without `Content-Encoding` or with `Content-Encoding: identity` pass through
///   unmodified.
/// - `s2s/proto` requests use message-level compression and reject non-identity `Content-Encoding`
///   with `415 Unsupported Media Type`.
/// - Unsupported or stacked `Content-Encoding` values are rejected with `415 Unsupported Media
///   Type` and an `Accept-Encoding` header listing accepted encodings.
/// - `zstd` decoding enforces [`ZSTD_MAX_WINDOW_LOG`] consistently with S2S frame decoding.
pub fn decompress_request(req: Request) -> Result<Request, UnsupportedContentEncoding> {
    let parsed = parse_content_encoding(req.headers());
    if matches!(parsed, Ok(None) | Ok(Some(ContentEncoding::Identity))) {
        return Ok(req);
    }

    let is_s2s = crate::mime::content_type(req.headers())
        .as_ref()
        .is_some_and(crate::mime::is_s2s_proto);

    let encoding = match parsed {
        Ok(Some(enc)) if !is_s2s => enc,
        Ok(Some(_)) => {
            return Err(UnsupportedContentEncoding {
                accept_encoding: "identity",
            });
        }
        Err(()) => {
            return Err(UnsupportedContentEncoding {
                accept_encoding: if is_s2s {
                    "identity"
                } else {
                    ACCEPTED_ENCODINGS
                },
            });
        }
        Ok(None) => unreachable!("handled above"),
    };

    let (mut parts, body) = req.into_parts();
    parts.headers.remove(header::CONTENT_ENCODING);
    parts.headers.remove(header::CONTENT_LENGTH);

    let decoded_body = match encoding {
        ContentEncoding::Identity => unreachable!("handled above"),
        ContentEncoding::Gzip => Body::from_stream(gzip_body_stream(body.into_data_stream())),
        ContentEncoding::Zstd => Body::from_stream(zstd_body_stream(body.into_data_stream())),
    };

    Ok(Request::from_parts(parts, decoded_body))
}

fn unwrap_axum_error(mut err: BoxError) -> BoxError {
    loop {
        match err.downcast::<axum::Error>() {
            Ok(inner) => err = inner.into_inner(),
            Err(original) => return original,
        }
    }
}

async fn next_non_empty_chunk(body: &mut BodyDataStream) -> Result<Option<Bytes>, BoxError> {
    loop {
        match body.next().await {
            Some(Ok(chunk)) if chunk.is_empty() => continue,
            Some(Ok(chunk)) => return Ok(Some(chunk)),
            Some(Err(err)) => return Err(unwrap_axum_error(err.into_inner())),
            None => return Ok(None),
        }
    }
}

struct ChunkReader {
    chunk: Bytes,
    eof: bool,
}

impl io::Read for ChunkReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.chunk.is_empty() {
            return if self.eof {
                Ok(0)
            } else {
                Err(io::Error::from(io::ErrorKind::WouldBlock))
            };
        }
        let n = buf.len().min(self.chunk.len());
        buf[..n].copy_from_slice(&self.chunk[..n]);
        self.chunk.advance(n);
        Ok(n)
    }
}

impl io::BufRead for ChunkReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.chunk.is_empty() && !self.eof {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        Ok(self.chunk.as_ref())
    }

    fn consume(&mut self, amt: usize) {
        self.chunk.advance(amt);
    }
}

struct GzipStreamState {
    body: BodyDataStream,
    decoder: Option<flate2::bufread::MultiGzDecoder<ChunkReader>>,
    out_buf: Vec<u8>,
}

fn gzip_body_stream(
    body: BodyDataStream,
) -> impl futures_core::Stream<Item = Result<Bytes, BoxError>> {
    stream::try_unfold(
        GzipStreamState {
            body,
            decoder: None,
            out_buf: Vec::new(),
        },
        next_gzip_chunk,
    )
}

async fn next_gzip_chunk(
    mut state: GzipStreamState,
) -> Result<Option<(Bytes, GzipStreamState)>, BoxError> {
    loop {
        if state.decoder.is_none() {
            let Some(chunk) = next_non_empty_chunk(&mut state.body).await? else {
                return Err(
                    io::Error::new(io::ErrorKind::UnexpectedEof, "incomplete gzip stream").into(),
                );
            };
            let reader = ChunkReader { chunk, eof: false };
            state.decoder = Some(flate2::bufread::MultiGzDecoder::new(reader));
            state.out_buf.resize(DECODE_CHUNK_BYTES, 0);
        }

        let decoder = state.decoder.as_mut().expect("initialized above");
        match decoder.read(&mut state.out_buf) {
            Ok(0) => return Ok(None),
            Ok(n) => {
                let out = Bytes::copy_from_slice(&state.out_buf[..n]);
                return Ok(Some((out, state)));
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                debug_assert!(decoder.get_ref().chunk.is_empty());
                match next_non_empty_chunk(&mut state.body).await? {
                    Some(chunk) => decoder.get_mut().chunk = chunk,
                    None => decoder.get_mut().eof = true,
                }
            }
            Err(err) => return Err(err.into()),
        }
    }
}

struct ZstdStreamState {
    body: BodyDataStream,
    decoder: Option<zstd::stream::raw::Decoder<'static>>,
    chunk: Bytes,
    out_buf: Vec<u8>,
    at_frame_start: bool,
    output_full: bool,
    finished_frame: bool,
}

fn zstd_body_stream(
    body: BodyDataStream,
) -> impl futures_core::Stream<Item = Result<Bytes, BoxError>> {
    stream::try_unfold(
        ZstdStreamState {
            body,
            decoder: None,
            chunk: Bytes::new(),
            out_buf: Vec::new(),
            at_frame_start: true,
            output_full: false,
            finished_frame: false,
        },
        next_zstd_chunk,
    )
}

async fn next_zstd_chunk(
    mut state: ZstdStreamState,
) -> Result<Option<(Bytes, ZstdStreamState)>, BoxError> {
    loop {
        if state.chunk.is_empty() && !state.output_full {
            match next_non_empty_chunk(&mut state.body).await? {
                Some(chunk) => state.chunk = chunk,
                None => {
                    if state.finished_frame {
                        return Ok(None);
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "incomplete zstd stream",
                    )
                    .into());
                }
            }
        }

        if state.at_frame_start && !state.chunk.is_empty() {
            check_zstd_frame_start(state.chunk[0])?;
        }

        let decoder = match state.decoder.as_mut() {
            Some(decoder) => decoder,
            None => {
                let mut decoder = zstd::stream::raw::Decoder::new()?;
                decoder.set_parameter(DParameter::WindowLogMax(ZSTD_MAX_WINDOW_LOG))?;
                state.out_buf.resize(DECODE_CHUNK_BYTES, 0);
                state.decoder.insert(decoder)
            }
        };

        if state.at_frame_start && !state.chunk.is_empty() {
            if state.finished_frame {
                decoder.reinit()?;
                state.finished_frame = false;
            }
            state.at_frame_start = false;
        }

        let mut input = InBuffer::around(state.chunk.as_ref());
        let mut output = OutBuffer::around(state.out_buf.as_mut_slice());
        let hint = decoder.run(&mut input, &mut output)?;

        let bytes_read = input.pos();
        let bytes_written = output.pos();
        state.chunk.advance(bytes_read);

        if hint == 0 {
            state.finished_frame = true;
            state.at_frame_start = true;
            state.output_full = false;
        } else {
            state.output_full = bytes_written == state.out_buf.len();
        }

        if bytes_written > 0 {
            let out = Bytes::copy_from_slice(&state.out_buf[..bytes_written]);
            return Ok(Some((out, state)));
        }

        if bytes_read == 0 && !state.chunk.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zstd decoder made no progress",
            )
            .into());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use axum::body::{self, Body};
    use bytes::Bytes;
    use flate2::{Compression, GzBuilder, write::GzEncoder};
    use futures_util::stream;
    use http::{Request, StatusCode, header};

    use super::*;

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn zstd_bytes(data: &[u8]) -> Vec<u8> {
        zstd::bulk::compress(data, 1).unwrap()
    }

    fn zstd_with_window_log(window_log: u32, data: &[u8]) -> Vec<u8> {
        let mut enc = zstd::stream::Encoder::new(Vec::new(), 1).unwrap();
        enc.window_log(window_log).unwrap();
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn chunked_body(data: &[u8], chunk_size: usize) -> Body {
        let chunks: Vec<io::Result<Bytes>> = data
            .chunks(chunk_size)
            .flat_map(|c| [Ok(Bytes::new()), Ok(Bytes::copy_from_slice(c))])
            .collect();
        Body::from_stream(stream::iter(chunks))
    }

    async fn read_body(req: Request<Body>) -> Result<Bytes, axum::Error> {
        body::to_bytes(req.into_body(), usize::MAX).await
    }

    #[test]
    fn identity_and_uncompressed_pass_through_unchanged() {
        futures::executor::block_on(async {
            for encoding in [None, Some("identity"), Some(" IDENTITY ")] {
                let mut builder = Request::builder()
                    .method("POST")
                    .uri("/test")
                    .header(header::CONTENT_LENGTH, "5");
                if let Some(enc) = encoding {
                    builder = builder.header(header::CONTENT_ENCODING, enc);
                }
                let req = builder.body(Body::from("hello")).unwrap();
                let out = decompress_request(req).expect("should pass through");
                assert_eq!(out.headers()[header::CONTENT_LENGTH], "5");
                assert_eq!(read_body(out).await.unwrap(), Bytes::from_static(b"hello"));
            }
        });
    }

    #[test]
    fn rejects_unsupported_and_stacked_encodings() {
        for headers in [
            vec!["br"],
            vec!["deflate"],
            vec!["gzip, zstd"],
            vec!["gzip", "zstd"],
            vec![""],
        ] {
            let mut builder = Request::builder().method("POST").uri("/test");
            for value in &headers {
                builder = builder.header(header::CONTENT_ENCODING, *value);
            }
            let req = builder.body(Body::from("payload")).unwrap();
            let err = decompress_request(req)
                .expect_err(&format!("expected 415 for {headers:?}"))
                .into_response();
            assert_eq!(err.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
            assert_eq!(err.headers()[header::ACCEPT_ENCODING], "zstd,gzip");
        }
    }

    #[test]
    fn s2s_proto_rejects_non_identity_content_encoding() {
        for encoding in ["zstd", "gzip", "br"] {
            let req = Request::builder()
                .method("POST")
                .uri("/v1/streams/s/records")
                .header(header::CONTENT_TYPE, "s2s/proto")
                .header(header::CONTENT_ENCODING, encoding)
                .body(Body::from("data"))
                .unwrap();
            let err = decompress_request(req)
                .expect_err("s2s/proto should reject encoding")
                .into_response();
            assert_eq!(err.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
            assert_eq!(err.headers()[header::ACCEPT_ENCODING], "identity");
        }

        for encoding in [None, Some("identity")] {
            let mut builder = Request::builder()
                .method("POST")
                .uri("/v1/streams/s/records")
                .header(header::CONTENT_TYPE, "s2s/proto");
            if let Some(enc) = encoding {
                builder = builder.header(header::CONTENT_ENCODING, enc);
            }
            let req = builder.body(Body::from("raw-frames")).unwrap();
            let out = decompress_request(req).expect("s2s/proto without encoding should pass");
            assert_eq!(
                futures::executor::block_on(read_body(out)).unwrap(),
                Bytes::from_static(b"raw-frames")
            );
        }
    }

    #[test]
    fn decompresses_gzip_single_multi_member_and_chunked() {
        futures::executor::block_on(async {
            let payload: Vec<u8> = (0..50_000u32).flat_map(|i| i.to_le_bytes()).collect();
            let compressed = gzip_bytes(&payload);

            // Single chunk, case-insensitive header, headers stripped.
            let req = Request::builder()
                .method("POST")
                .uri("/test")
                .header(header::CONTENT_ENCODING, " GZIP ")
                .header(header::CONTENT_LENGTH, compressed.len().to_string())
                .body(Body::from(compressed.clone()))
                .unwrap();
            let out = decompress_request(req).unwrap();
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            assert!(!out.headers().contains_key(header::CONTENT_LENGTH));
            assert_eq!(read_body(out).await.unwrap().as_ref(), payload.as_slice());

            // Multi-member gzip split across tiny chunks (including empty chunks).
            let mut multi = gzip_bytes(b"first member ");
            multi.extend_from_slice(&gzip_bytes(b"second member"));
            for chunk_size in [1, 3, 7, 13, multi.len()] {
                let req = Request::builder()
                    .method("POST")
                    .uri("/test")
                    .header(header::CONTENT_ENCODING, "gzip")
                    .body(chunked_body(&multi, chunk_size))
                    .unwrap();
                let out = decompress_request(req).unwrap();
                assert_eq!(
                    read_body(out).await.unwrap(),
                    Bytes::from_static(b"first member second member"),
                    "chunk_size={chunk_size}"
                );
            }

            // Valid empty gzip payload decodes to empty bytes.
            let empty_gz = gzip_bytes(b"");
            let req = Request::builder()
                .method("POST")
                .uri("/test")
                .header(header::CONTENT_ENCODING, "gzip")
                .body(Body::from(empty_gz))
                .unwrap();
            let out = decompress_request(req).unwrap();
            assert!(read_body(out).await.unwrap().is_empty());
        });
    }

    #[test]
    fn gzip_rejects_empty_truncated_corrupt_and_trailing_garbage() {
        futures::executor::block_on(async {
            let valid = gzip_bytes(b"hello world");

            let mut truncated_header = valid.clone();
            truncated_header.truncate(5);

            let mut truncated_trailer = valid.clone();
            truncated_trailer.truncate(valid.len() - 3);

            let mut bad_crc = valid.clone();
            let crc_idx = bad_crc.len() - 6;
            bad_crc[crc_idx] ^= 0xFF;

            let mut trailing_garbage = valid.clone();
            trailing_garbage.extend_from_slice(b"junk");

            for (label, data) in [
                ("empty body", Vec::new()),
                ("truncated header", truncated_header),
                ("truncated trailer", truncated_trailer),
                ("bad crc", bad_crc),
                ("trailing garbage", trailing_garbage),
            ] {
                let req = Request::builder()
                    .method("POST")
                    .uri("/test")
                    .header(header::CONTENT_ENCODING, "gzip")
                    .body(chunked_body(&data, 3))
                    .unwrap();
                let out = decompress_request(req).unwrap();
                read_body(out)
                    .await
                    .expect_err(&format!("expected error for {label}"));
            }
        });
    }

    #[test]
    fn decompresses_zstd_single_multi_frame_exact_chunk_and_split() {
        futures::executor::block_on(async {
            // Exact multiple of DECODE_CHUNK_BYTES and larger payload across multiple chunks.
            for len in [0, 17, DECODE_CHUNK_BYTES, DECODE_CHUNK_BYTES * 3 + 11] {
                let payload: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
                let compressed = zstd_bytes(&payload);
                for chunk_size in [1, 5, compressed.len().max(1)] {
                    let req = Request::builder()
                        .method("POST")
                        .uri("/test")
                        .header(header::CONTENT_ENCODING, "ZSTD")
                        .header(header::CONTENT_LENGTH, compressed.len().to_string())
                        .body(chunked_body(&compressed, chunk_size))
                        .unwrap();
                    let out = decompress_request(req).unwrap();
                    assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
                    assert!(!out.headers().contains_key(header::CONTENT_LENGTH));
                    assert_eq!(
                        read_body(out).await.unwrap().as_ref(),
                        payload.as_slice(),
                        "len={len} chunk_size={chunk_size}"
                    );
                }
            }

            // Concatenated frames including an empty frame in between.
            let mut multi = zstd_bytes(b"alpha-");
            multi.extend_from_slice(&zstd_bytes(b""));
            multi.extend_from_slice(&zstd_bytes(b"beta"));
            for chunk_size in [1, 4, multi.len()] {
                let req = Request::builder()
                    .method("POST")
                    .uri("/test")
                    .header(header::CONTENT_ENCODING, "zstd")
                    .body(chunked_body(&multi, chunk_size))
                    .unwrap();
                let out = decompress_request(req).unwrap();
                assert_eq!(
                    read_body(out).await.unwrap(),
                    Bytes::from_static(b"alpha-beta"),
                    "multi chunk_size={chunk_size}"
                );
            }
        });
    }

    #[test]
    fn zstd_rejects_empty_truncated_corrupt_and_trailing_garbage() {
        futures::executor::block_on(async {
            let valid = zstd_bytes(b"hello world");

            let mut truncated = valid.clone();
            truncated.truncate(valid.len() - 2);

            let mut trailing = valid.clone();
            trailing.push(0xFF);

            for (label, data) in [
                ("empty body", Vec::new()),
                ("truncated", truncated),
                ("garbage", b"not a zstd frame".to_vec()),
                ("trailing byte", trailing),
            ] {
                let req = Request::builder()
                    .method("POST")
                    .uri("/test")
                    .header(header::CONTENT_ENCODING, "zstd")
                    .body(chunked_body(&data, 2))
                    .unwrap();
                let out = decompress_request(req).unwrap();
                read_body(out)
                    .await
                    .expect_err(&format!("expected error for {label}"));
            }
        });
    }

    #[test]
    fn zstd_enforces_window_log_max_including_across_frames() {
        assert_eq!(ZSTD_MAX_WINDOW_LOG, 24);
        futures::executor::block_on(async {
            let payload = b"window log bound check";

            let within = zstd_with_window_log(ZSTD_MAX_WINDOW_LOG, payload);
            let req = Request::builder()
                .method("POST")
                .uri("/test")
                .header(header::CONTENT_ENCODING, "zstd")
                .body(Body::from(within))
                .unwrap();
            let out = decompress_request(req).unwrap();
            assert_eq!(read_body(out).await.unwrap().as_ref(), payload.as_slice());

            for over_log in [ZSTD_MAX_WINDOW_LOG + 1, 27] {
                let over = zstd_with_window_log(over_log, payload);
                // Unknown content size ensures libzstd takes the streaming allocation path rather
                // than its small known-size single-pass shortcut (which allocates no window).
                assert_eq!(
                    zstd::zstd_safe::get_frame_content_size(&over).unwrap(),
                    None,
                    "streaming encoder should emit unknown content size"
                );
                let req = Request::builder()
                    .method("POST")
                    .uri("/test")
                    .header(header::CONTENT_ENCODING, "zstd")
                    .body(Body::from(over))
                    .unwrap();
                let out = decompress_request(req).unwrap();
                read_body(out)
                    .await
                    .expect_err(&format!("window_log={over_log} should fail"));
            }

            // Re-initialization between concatenated frames must preserve window_log_max.
            let mut mixed = zstd_with_window_log(16, b"ok");
            mixed.extend_from_slice(&zstd_with_window_log(ZSTD_MAX_WINDOW_LOG + 1, b"too large"));
            let req = Request::builder()
                .method("POST")
                .uri("/test")
                .header(header::CONTENT_ENCODING, "zstd")
                .body(Body::from(mixed))
                .unwrap();
            let out = decompress_request(req).unwrap();
            read_body(out)
                .await
                .expect_err("second frame above ZSTD_MAX_WINDOW_LOG should fail");
        });
    }

    #[test]
    fn zstd_handles_skippable_and_checksummed_frames_and_rejects_legacy_magic() {
        futures::executor::block_on(async {
            // Standalone skippable frame decodes to empty bytes.
            let skippable = [0x50u8, 0x2A, 0x4D, 0x18, 4, 0, 0, 0, 1, 2, 3, 4];
            let req = Request::builder()
                .method("POST")
                .uri("/test")
                .header(header::CONTENT_ENCODING, "zstd")
                .body(chunked_body(&skippable, 3))
                .unwrap();
            let out = decompress_request(req).unwrap();
            assert!(read_body(out).await.unwrap().is_empty());

            // Skippable frame followed by checksummed modern frame.
            let mut enc = zstd::stream::Encoder::new(Vec::new(), 1).unwrap();
            enc.include_checksum(true).unwrap();
            enc.write_all(b"checksummed payload").unwrap();
            let checksummed = enc.finish().unwrap();

            let mut combined = skippable.to_vec();
            combined.extend_from_slice(&checksummed);
            let req = Request::builder()
                .method("POST")
                .uri("/test")
                .header(header::CONTENT_ENCODING, "zstd")
                .body(chunked_body(&combined, 2))
                .unwrap();
            let out = decompress_request(req).unwrap();
            assert_eq!(
                read_body(out).await.unwrap(),
                Bytes::from_static(b"checksummed payload")
            );

            // Legacy v0.7 frame magic rejected both standalone and after a modern frame.
            let mut legacy = vec![0x27, 0xB5, 0x2F, 0xFD, 0x00, 0x88, 0x40, 0x00, 0x02];
            legacy.extend_from_slice(b"{}");
            legacy.extend_from_slice(&[0xC0, 0x00, 0x00]);

            let mut after_modern = zstd_bytes(b"");
            after_modern.extend_from_slice(&legacy);

            for (label, data) in [
                ("standalone legacy", legacy),
                ("legacy after modern", after_modern),
            ] {
                let req = Request::builder()
                    .method("POST")
                    .uri("/test")
                    .header(header::CONTENT_ENCODING, "zstd")
                    .body(chunked_body(&data, 3))
                    .unwrap();
                let out = decompress_request(req).unwrap();
                read_body(out)
                    .await
                    .expect_err(&format!("{label} should be rejected"));
            }
        });
    }

    #[test]
    fn gzip_decodes_extended_headers_split_across_chunks() {
        futures::executor::block_on(async {
            let mut enc = GzBuilder::new()
                .extra(b"extra-meta".to_vec())
                .filename("payload.json")
                .comment("optional header comment")
                .write(Vec::new(), Compression::fast());
            enc.write_all(b"extended header body").unwrap();
            let compressed = enc.finish().unwrap();

            let req = Request::builder()
                .method("POST")
                .uri("/test")
                .header(header::CONTENT_ENCODING, "gzip")
                .body(chunked_body(&compressed, 1))
                .unwrap();
            let out = decompress_request(req).unwrap();
            assert_eq!(
                read_body(out).await.unwrap(),
                Bytes::from_static(b"extended header body")
            );
        });
    }

    #[test]
    fn rejects_non_utf8_content_encoding_and_preserves_upstream_body_errors() {
        let req = Request::builder()
            .method("POST")
            .uri("/test")
            .header(
                header::CONTENT_ENCODING,
                HeaderValue::from_bytes(b"\xFF").unwrap(),
            )
            .body(Body::from("data"))
            .unwrap();
        let resp = decompress_request(req)
            .expect_err("non-UTF-8 Content-Encoding should return 415")
            .into_response();
        assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(resp.headers()[header::ACCEPT_ENCODING], "zstd,gzip");

        #[derive(Debug)]
        struct UpstreamMarkerError;
        impl std::fmt::Display for UpstreamMarkerError {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("upstream marker")
            }
        }
        impl std::error::Error for UpstreamMarkerError {}

        futures::executor::block_on(async {
            for (encoding, prefix) in [
                ("gzip", gzip_bytes(b"hello")[..8].to_vec()),
                ("zstd", zstd_bytes(b"hello")[..6].to_vec()),
            ] {
                let body = Body::from_stream(stream::iter(vec![
                    Ok::<Bytes, BoxError>(Bytes::from(prefix)),
                    Err(Box::new(UpstreamMarkerError) as BoxError),
                ]));
                let req = Request::builder()
                    .method("POST")
                    .uri("/test")
                    .header(header::CONTENT_ENCODING, encoding)
                    .body(body)
                    .unwrap();
                let out = decompress_request(req).unwrap();
                let mut stream = out.into_body().into_data_stream();
                let mut saw_upstream_err = false;
                while let Some(item) = stream.next().await {
                    if let Err(err) = item {
                        // `Body::from_stream` adds two `axum::Error` layers (StreamBody + boxed);
                        // verify at most two layers wrap the upstream error, matching
                        // `axum_core::extract::rejection::FailedToBufferBody::from_err`.
                        let inner = match err.into_inner().downcast::<axum::Error>() {
                            Ok(e) => e.into_inner(),
                            Err(e) => e,
                        };
                        assert!(
                            inner.is::<UpstreamMarkerError>(),
                            "{encoding} should preserve upstream error type across decompression"
                        );
                        saw_upstream_err = true;
                        break;
                    }
                }
                assert!(saw_upstream_err, "{encoding} should surface upstream error");
            }
        });
    }

    #[test]
    fn streaming_decompression_respects_body_limit() {
        futures::executor::block_on(async {
            // 512 KiB of compressible data expands past a 64 KiB body limit and fails
            // incrementally once the limit is reached.
            let big = vec![b'0'; 512 * 1024];
            for (encoding, compressed) in [("gzip", gzip_bytes(&big)), ("zstd", zstd_bytes(&big))] {
                let req = Request::builder()
                    .method("POST")
                    .uri("/echo")
                    .header(header::CONTENT_ENCODING, encoding)
                    .body(Body::from(compressed))
                    .unwrap();
                let out = decompress_request(req).unwrap();
                let err = body::to_bytes(out.into_body(), 64 * 1024)
                    .await
                    .expect_err(&format!("encoding={encoding} should exceed 64 KiB limit"));
                assert!(
                    err.to_string().contains("length limit exceeded"),
                    "encoding={encoding} unexpected error: {err}"
                );
            }
        });
    }
}
