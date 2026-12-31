//! HTTP request-body decompression and response-body compression (`gzip` and `zstd`).

mod sse;

use std::{
    future::{Ready, ready},
    io::{self, Read as _},
};

use axum::{
    BoxError,
    body::{Body, BodyDataStream, HttpBody as _},
    extract::{FromRequestParts, Request},
    response::{IntoResponse, Response},
};
use bytes::{Buf as _, Bytes};
use futures_util::{
    StreamExt as _,
    future::{BoxFuture, Either},
    stream,
};
use http::{HeaderValue, Method, StatusCode, header, request::Parts};

use super::{
    Encoding, THRESHOLD_BYTES, ZstdDecoder, accepted_encodings, check_zstd_frame_start,
    trim_excess_capacity,
};

const DECODE_CHUNK_BYTES: usize = 16 * 1024;
const RESPONSE_MIN_SLACK_BYTES: usize = 4096;
const MAX_BUFFERED_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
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
    fn(Request) -> Ready<Result<Request, UnsupportedContentEncoding>>,
    (),
    (Request,),
>;

fn decompress_request_ready(req: Request) -> Ready<Result<Request, UnsupportedContentEncoding>> {
    ready(decompress_request(req))
}

/// Returns a middleware layer that transparently decompresses `gzip` and `zstd` request bodies
/// while bounding the zstd decoder window to [`super::ZSTD_MAX_WINDOW_LOG`].
pub fn request_decompression_layer() -> RequestDecompressionLayer {
    axum::middleware::map_request(decompress_request_ready as _)
}

fn parse_content_encoding(headers: &http::HeaderMap) -> Result<Option<Encoding>, ()> {
    let mut values = headers.get_all(header::CONTENT_ENCODING).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let raw = first.to_str().map_err(|_| ())?.trim();
    if raw.eq_ignore_ascii_case("identity") {
        Ok(None)
    } else if raw.eq_ignore_ascii_case("gzip") {
        Ok(Some(Encoding::Gzip))
    } else if raw.eq_ignore_ascii_case("zstd") {
        Ok(Some(Encoding::Zstd))
    } else {
        Err(())
    }
}

fn is_s2s_request(headers: &http::HeaderMap) -> bool {
    crate::mime::content_type(headers)
        .as_ref()
        .is_some_and(crate::mime::is_s2s_proto)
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
/// - `zstd` decoding enforces [`super::ZSTD_MAX_WINDOW_LOG`] consistently with S2S frame decoding.
/// - Decompressed bodies stream data frames only; HTTP trailers on compressed requests are not
///   forwarded.
pub fn decompress_request(req: Request) -> Result<Request, UnsupportedContentEncoding> {
    let encoding = match parse_content_encoding(req.headers()) {
        Ok(None) => return Ok(req),
        _ if is_s2s_request(req.headers()) => {
            return Err(UnsupportedContentEncoding {
                accept_encoding: "identity",
            });
        }
        Ok(Some(encoding)) => encoding,
        Err(()) => {
            return Err(UnsupportedContentEncoding {
                accept_encoding: ACCEPTED_ENCODINGS,
            });
        }
    };

    let (mut parts, body) = req.into_parts();
    parts.headers.remove(header::CONTENT_ENCODING);
    parts.headers.remove(header::CONTENT_LENGTH);

    let decoded_body = Body::from_stream(decode_body_stream(encoding, body.into_data_stream()));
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

enum BodyDecoder {
    Gzip(Box<flate2::bufread::MultiGzDecoder<ChunkReader>>),
    Zstd(ZstdDecoder<ChunkReader>),
}

impl BodyDecoder {
    fn new(encoding: Encoding, first_chunk: Bytes) -> io::Result<Self> {
        let reader = ChunkReader {
            chunk: first_chunk,
            eof: false,
        };
        match encoding {
            Encoding::Gzip => Ok(Self::Gzip(Box::new(flate2::bufread::MultiGzDecoder::new(
                reader,
            )))),
            Encoding::Zstd => {
                check_zstd_frame_start(reader.chunk[0])?;
                Ok(Self::Zstd(ZstdDecoder::new(reader)?))
            }
        }
    }

    fn reader_mut(&mut self) -> &mut ChunkReader {
        match self {
            Self::Gzip(decoder) => decoder.get_mut(),
            Self::Zstd(decoder) => decoder.get_mut(),
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Gzip(decoder) => decoder.read(buf),
            Self::Zstd(decoder) => decoder.read(buf),
        }
    }
}

struct DecodeStreamState {
    encoding: Encoding,
    body: BodyDataStream,
    decoder: Option<BodyDecoder>,
    out_buf: Vec<u8>,
}

fn decode_body_stream(
    encoding: Encoding,
    body: BodyDataStream,
) -> impl futures_core::Stream<Item = Result<Bytes, BoxError>> {
    stream::try_unfold(
        DecodeStreamState {
            encoding,
            body,
            decoder: None,
            out_buf: Vec::new(),
        },
        next_decoded_chunk,
    )
}

async fn next_decoded_chunk(
    mut state: DecodeStreamState,
) -> Result<Option<(Bytes, DecodeStreamState)>, BoxError> {
    let decoder = match state.decoder.as_mut() {
        Some(decoder) => decoder,
        None => {
            let Some(chunk) = next_non_empty_chunk(&mut state.body).await? else {
                return Ok(None);
            };
            let decoder = state
                .decoder
                .insert(BodyDecoder::new(state.encoding, chunk)?);
            state.out_buf.resize(DECODE_CHUNK_BYTES, 0);
            decoder
        }
    };

    loop {
        match decoder.read(&mut state.out_buf) {
            Ok(0) => return Ok(None),
            Ok(n) => return Ok(Some((Bytes::copy_from_slice(&state.out_buf[..n]), state))),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                debug_assert!(decoder.reader_mut().chunk.is_empty());
                match next_non_empty_chunk(&mut state.body).await? {
                    Some(chunk) => decoder.reader_mut().chunk = chunk,
                    None => decoder.reader_mut().eof = true,
                }
            }
            Err(err) => return Err(err.into()),
        }
    }
}

/// Rejection returned by [`response_compression_layer`] when `Accept-Encoding` excludes
/// `identity` and no supported compression coding is acceptable (`406 Not Acceptable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotAcceptable;

impl IntoResponse for NotAcceptable {
    fn into_response(self) -> Response {
        Response::builder()
            .status(StatusCode::NOT_ACCEPTABLE)
            .header(header::VARY, HeaderValue::from_static("accept-encoding"))
            .body(Body::empty())
            .expect("valid response builder")
    }
}

/// Request metadata extracted by [`response_compression_layer`] prior to invoking the inner
/// service.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseCompressionRequest {
    unary: Option<Encoding>,
    sse_enabled: bool,
    sse_gzip: bool,
}

fn is_event_stream_request(headers: &http::HeaderMap) -> bool {
    crate::mime::accept(headers)
        .as_ref()
        .is_some_and(crate::mime::is_event_stream)
}

impl FromRequestParts<bool> for ResponseCompressionRequest {
    type Rejection = NotAcceptable;

    async fn from_request_parts(
        parts: &mut Parts,
        &sse_enabled: &bool,
    ) -> Result<Self, Self::Rejection> {
        let accepted = accepted_encodings(&parts.headers);
        let encoding = match accepted.preferred() {
            Ok(encoding) => encoding,
            // Preserve the existing 406 bypass for S2S and SSE clients, including
            // SSE clients that exclude identity without offering gzip.
            Err(())
                if is_s2s_request(&parts.headers) || is_event_stream_request(&parts.headers) =>
            {
                None
            }
            Err(()) => return Err(NotAcceptable),
        };
        // `HEAD` skips response-body compression while still setting `Vary: accept-encoding` on
        // otherwise-eligible responses to match `GET` (RFC 9110 §9.3.2).
        let head = parts.method == Method::HEAD;
        Ok(Self {
            unary: if head { None } else { encoding },
            sse_enabled,
            sse_gzip: !head && accepted.gzip,
        })
    }
}

/// Axum middleware layer type returned by [`response_compression_layer`].
pub type ResponseCompressionLayer = axum::middleware::MapResponseLayer<
    fn(
        ResponseCompressionRequest,
        Response,
    ) -> Either<Ready<Response>, BoxFuture<'static, Response>>,
    bool,
    (ResponseCompressionRequest,),
>;

/// Returns a middleware layer that compresses eligible unary HTTP responses with `zstd` or
/// `gzip` based on `Accept-Encoding` negotiation (RFC 9110 §12.5.3), always preferring
/// `zstd > gzip > identity` for explicitly advertised acceptable (`q > 0`) codings (wildcard `*`
/// defaults to `identity` rather than guessing an unadvertised decoder).
///
/// - Successful SSE responses stream as a single gzip member when gzip is explicitly accepted. Each
///   event is flushed independently, including small events.
/// - Only unary responses whose `body.size_hint().exact()` is within `[THRESHOLD_BYTES, 8 MiB]` are
///   buffered and compressed; unknown-size streaming bodies and oversized responses pass through
///   untouched without buffering. HTTP trailers on buffered responses are not forwarded.
/// - Skips compressing `HEAD` requests (still appending `Vary: accept-encoding` when otherwise
///   eligible), bodyless statuses (`1xx`, `204`, `205`, `304`), responses that already carry
///   `Content-Encoding` or `Content-Range`, and `s2s/proto` responses.
/// - Sets `Vary: accept-encoding` (appending without duplicating case-insensitively) on every
///   compression-eligible response, including `identity` and incompressible fallbacks.
/// - Rejects unsatisfiable `Accept-Encoding` (e.g. `identity;q=0` or `*;q=0`) with `406 Not
///   Acceptable` before invoking the inner service (bypassed for `Content-Type: s2s/proto` and
///   `Accept: text/event-stream` requests). Once an encoding is negotiated, small or incompressible
///   responses still fall back to uncompressed rather than failing post-handler.
/// - Apply inside tracing, metrics, and CORS layers on an Axum router whose inner service returns
///   `Response<axum::body::Body>` with `Error = Infallible`, so outer layers observe `406`
///   responses and `size_hint().exact()` reaches this layer intact.
pub fn response_compression_layer() -> ResponseCompressionLayer {
    response_compression_layer_with_sse(true)
}

/// Like [`response_compression_layer`], with an opt-out for SSE compression.
/// When disabled, event streams pass through without modifying headers or bodies.
pub fn response_compression_layer_with_sse(enabled: bool) -> ResponseCompressionLayer {
    axum::middleware::map_response_with_state(enabled, compress_response_layer_fn as _)
}

fn status_has_no_body(status: StatusCode) -> bool {
    status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::RESET_CONTENT
        || status == StatusCode::NOT_MODIFIED
}

fn append_vary_accept_encoding(headers: &mut http::HeaderMap) {
    let already_present = headers.get_all(header::VARY).iter().any(|value| {
        value.as_bytes().split(|&b| b == b',').any(|token| {
            let token = token.trim_ascii();
            token == b"*" || token.eq_ignore_ascii_case(b"accept-encoding")
        })
    });
    if !already_present {
        headers.append(header::VARY, HeaderValue::from_static("accept-encoding"));
    }
}

fn compress_response_layer_fn(
    req: ResponseCompressionRequest,
    res: Response,
) -> Either<Ready<Response>, BoxFuture<'static, Response>> {
    if status_has_no_body(res.status())
        || res.headers().contains_key(header::CONTENT_ENCODING)
        || res.headers().contains_key(header::CONTENT_RANGE)
    {
        return Either::Left(ready(res));
    }
    if let Some(mime) = crate::mime::content_type(res.headers()) {
        if crate::mime::is_s2s_proto(&mime) {
            return Either::Left(ready(res));
        }
        if crate::mime::is_event_stream(&mime) {
            return Either::Left(ready(sse::response(req, res)));
        }
    }
    let Some(exact_len) = res
        .body()
        .size_hint()
        .exact()
        .and_then(|len| usize::try_from(len).ok())
        .filter(|len| (THRESHOLD_BYTES..=MAX_BUFFERED_RESPONSE_BYTES).contains(len))
    else {
        return Either::Left(ready(res));
    };

    let (mut parts, body) = res.into_parts();
    append_vary_accept_encoding(&mut parts.headers);

    let Some(encoding) = req.unary else {
        return Either::Left(ready(Response::from_parts(parts, body)));
    };

    Either::Right(Box::pin(compress_response_body(
        parts, body, exact_len, encoding,
    )))
}

async fn compress_response_body(
    parts: http::response::Parts,
    body: Body,
    exact_len: usize,
    encoding: Encoding,
) -> Response {
    let raw = match axum::body::to_bytes(body, exact_len).await {
        Ok(raw) => raw,
        Err(err) => {
            let err_body = Body::from_stream(stream::once(ready(Err::<Bytes, _>(err))));
            return Response::from_parts(parts, err_body);
        }
    };
    compress_buffered_response(parts, raw, encoding, |data| {
        encoding.compress_if_smaller(data)
    })
}

fn compress_buffered_response(
    mut parts: http::response::Parts,
    raw: Bytes,
    encoding: Encoding,
    compress: impl FnOnce(&[u8]) -> io::Result<Option<Vec<u8>>>,
) -> Response {
    if raw.len() < THRESHOLD_BYTES {
        return Response::from_parts(parts, Body::from(raw));
    }
    match compress(&raw) {
        Ok(Some(mut compressed)) => {
            debug_assert!(compressed.len() < raw.len());
            trim_excess_capacity(&mut compressed, RESPONSE_MIN_SLACK_BYTES);
            parts.headers.insert(
                header::CONTENT_ENCODING,
                HeaderValue::from_static(encoding.as_str()),
            );
            parts
                .headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(compressed.len()));
            parts.headers.remove(header::ACCEPT_RANGES);
            Response::from_parts(parts, Body::from(compressed))
        }
        Ok(None) | Err(_) => Response::from_parts(parts, Body::from(raw)),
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
    use rstest::rstest;

    use super::*;
    use crate::compression::{ZSTD_MAX_WINDOW_LOG, tests::legacy_v07_zstd_frame};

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

    fn encoded_request(encoding: &str, body: Body) -> Request<Body> {
        Request::builder()
            .method("POST")
            .uri("/test")
            .header(header::CONTENT_ENCODING, encoding)
            .body(body)
            .unwrap()
    }

    async fn read_body(req: Request<Body>) -> Result<Bytes, axum::Error> {
        body::to_bytes(req.into_body(), usize::MAX).await
    }

    async fn decode_body(encoding: &str, body: Body) -> Result<Bytes, axum::Error> {
        let out = decompress_request(encoded_request(encoding, body)).unwrap();
        read_body(out).await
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
                let out = decompress_request(builder.body(Body::from("hello")).unwrap()).unwrap();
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
            let err = decompress_request(builder.body(Body::from("payload")).unwrap())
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
            let out = decompress_request(builder.body(Body::from("raw-frames")).unwrap()).unwrap();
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
                .body(Body::from(compressed))
                .unwrap();
            let out = decompress_request(req).unwrap();
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            assert!(!out.headers().contains_key(header::CONTENT_LENGTH));
            assert_eq!(read_body(out).await.unwrap().as_ref(), payload.as_slice());

            // Multi-member gzip split across tiny chunks (including empty chunks).
            let mut multi = gzip_bytes(b"first member ");
            multi.extend_from_slice(&gzip_bytes(b"second member"));
            for chunk_size in [1, 3, 7, 13, multi.len()] {
                assert_eq!(
                    decode_body("gzip", chunked_body(&multi, chunk_size))
                        .await
                        .unwrap(),
                    Bytes::from_static(b"first member second member"),
                    "chunk_size={chunk_size}"
                );
            }

            // Empty body and valid empty gzip payload both decode to empty bytes.
            for body in [Body::empty(), Body::from(gzip_bytes(b""))] {
                assert!(decode_body("gzip", body).await.unwrap().is_empty());
            }
        });
    }

    #[test]
    fn gzip_rejects_truncated_corrupt_and_trailing_garbage() {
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
                ("truncated header", truncated_header),
                ("truncated trailer", truncated_trailer),
                ("bad crc", bad_crc),
                ("trailing garbage", trailing_garbage),
            ] {
                decode_body("gzip", chunked_body(&data, 3))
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
                assert_eq!(
                    decode_body("zstd", chunked_body(&multi, chunk_size))
                        .await
                        .unwrap(),
                    Bytes::from_static(b"alpha-beta"),
                    "multi chunk_size={chunk_size}"
                );
            }
            // Empty body decodes to empty bytes.
            assert!(decode_body("zstd", Body::empty()).await.unwrap().is_empty());
        });
    }

    #[test]
    fn zstd_rejects_truncated_corrupt_and_trailing_garbage() {
        futures::executor::block_on(async {
            let valid = zstd_bytes(b"hello world");

            let mut truncated = valid.clone();
            truncated.truncate(valid.len() - 2);

            let mut trailing = valid.clone();
            trailing.push(0xFF);

            for (label, data) in [
                ("truncated", truncated),
                ("garbage", b"not a zstd frame".to_vec()),
                ("trailing byte", trailing),
            ] {
                decode_body("zstd", chunked_body(&data, 2))
                    .await
                    .expect_err(&format!("expected error for {label}"));
            }
        });
    }

    #[test]
    fn zstd_enforces_window_log_max_including_across_frames() {
        assert_eq!(ZSTD_MAX_WINDOW_LOG, 23);
        futures::executor::block_on(async {
            let payload = b"window log bound check";

            let within = zstd_with_window_log(ZSTD_MAX_WINDOW_LOG, payload);
            assert_eq!(
                decode_body("zstd", Body::from(within))
                    .await
                    .unwrap()
                    .as_ref(),
                payload.as_slice()
            );

            for over_log in [ZSTD_MAX_WINDOW_LOG + 1, 27] {
                let over = zstd_with_window_log(over_log, payload);
                // Unknown content size ensures libzstd takes the streaming allocation path rather
                // than its small known-size single-pass shortcut (which allocates no window).
                assert_eq!(
                    zstd::zstd_safe::get_frame_content_size(&over).unwrap(),
                    None,
                    "streaming encoder should emit unknown content size"
                );
                decode_body("zstd", Body::from(over))
                    .await
                    .expect_err(&format!("window_log={over_log} should fail"));
            }

            // Re-initialization between concatenated frames must preserve window_log_max.
            let mut mixed = zstd_with_window_log(16, b"ok");
            mixed.extend_from_slice(&zstd_with_window_log(ZSTD_MAX_WINDOW_LOG + 1, b"too large"));
            decode_body("zstd", Body::from(mixed))
                .await
                .expect_err("second frame above ZSTD_MAX_WINDOW_LOG should fail");
        });
    }

    #[test]
    fn zstd_handles_skippable_and_checksummed_frames_and_rejects_legacy_magic() {
        futures::executor::block_on(async {
            // Standalone skippable frame decodes to empty bytes.
            let skippable = [0x50u8, 0x2A, 0x4D, 0x18, 4, 0, 0, 0, 1, 2, 3, 4];
            assert!(
                decode_body("zstd", chunked_body(&skippable, 3))
                    .await
                    .unwrap()
                    .is_empty()
            );

            // Skippable frame followed by checksummed modern frame.
            let mut enc = zstd::stream::Encoder::new(Vec::new(), 1).unwrap();
            enc.include_checksum(true).unwrap();
            enc.write_all(b"checksummed payload").unwrap();
            let checksummed = enc.finish().unwrap();

            let mut combined = skippable.to_vec();
            combined.extend_from_slice(&checksummed);
            assert_eq!(
                decode_body("zstd", chunked_body(&combined, 2))
                    .await
                    .unwrap(),
                Bytes::from_static(b"checksummed payload")
            );

            // Legacy v0.7 frame magic rejected both standalone and after a modern frame.
            let legacy = legacy_v07_zstd_frame(27, b"{}");
            let mut after_modern = zstd_bytes(b"");
            after_modern.extend_from_slice(&legacy);

            for (label, data) in [
                ("standalone legacy", legacy),
                ("legacy after modern", after_modern),
            ] {
                decode_body("zstd", chunked_body(&data, 3))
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

            assert_eq!(
                decode_body("gzip", chunked_body(&compressed, 1))
                    .await
                    .unwrap(),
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
                let out = decompress_request(encoded_request(encoding, body)).unwrap();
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
                let out =
                    decompress_request(encoded_request(encoding, Body::from(compressed))).unwrap();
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

    fn get_req(accept_encoding: Option<&str>) -> Request<Body> {
        let mut builder = Request::builder().method("GET").uri("/test");
        if let Some(ae) = accept_encoding {
            builder = builder.header(header::ACCEPT_ENCODING, ae);
        }
        builder.body(Body::empty()).unwrap()
    }

    fn decode_compressed(encoding: &str, data: &[u8]) -> Vec<u8> {
        let mut decoded = Vec::new();
        match encoding {
            "zstd" => ZstdDecoder::new(data)
                .unwrap()
                .read_to_end(&mut decoded)
                .unwrap(),
            "gzip" => flate2::bufread::MultiGzDecoder::new(data)
                .read_to_end(&mut decoded)
                .unwrap(),
            other => panic!("unexpected encoding: {other}"),
        };
        decoded
    }

    async fn read_response_body(res: Response) -> Bytes {
        body::to_bytes(res.into_body(), usize::MAX).await.unwrap()
    }

    async fn run_response_compression(
        req: Request<Body>,
        res: Response,
    ) -> Result<Response, NotAcceptable> {
        let (mut parts, _body) = req.into_parts();
        let ctx = ResponseCompressionRequest::from_request_parts(&mut parts, &true).await?;
        Ok(compress_response_layer_fn(ctx, res).await)
    }

    fn vary_values(res: &Response) -> Vec<&str> {
        res.headers()
            .get_all(header::VARY)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect()
    }

    #[rstest]
    #[case(Method::GET, "identity;q=0")]
    #[case(Method::GET, "*;q=0")]
    #[case(Method::GET, "br, identity;q=0")]
    #[case(Method::GET, "br, *;q=0")]
    #[case(Method::HEAD, "identity;q=0")]
    fn response_compression_rejects_unsatisfiable_accept_encoding(
        #[case] method: Method,
        #[case] ae: &str,
    ) {
        futures::executor::block_on(async {
            let req = Request::builder()
                .method(method)
                .uri("/v1/basins")
                .header(header::ACCEPT_ENCODING, ae)
                .body(Body::empty())
                .unwrap();
            let resp = run_response_compression(req, Response::new(Body::empty()))
                .await
                .expect_err("expected 406")
                .into_response();
            assert_eq!(resp.status(), StatusCode::NOT_ACCEPTABLE);
            assert_eq!(vary_values(&resp), vec!["accept-encoding"]);
            assert!(read_response_body(resp).await.is_empty());
        });
    }

    #[rstest]
    #[case::s2s(Method::POST, header::CONTENT_TYPE, "s2s/proto", "*;q=0", "s2s/proto")]
    #[case::sse(
        Method::GET,
        header::ACCEPT,
        "text/event-stream",
        "identity;q=0",
        "text/event-stream"
    )]
    fn response_compression_bypasses_406_for_s2s_and_sse(
        #[case] method: Method,
        #[case] req_header: header::HeaderName,
        #[case] req_header_val: &str,
        #[case] ae: &str,
        #[case] resp_content_type: &str,
    ) {
        futures::executor::block_on(async {
            let req = Request::builder()
                .method(method)
                .uri("/v1/streams/s/records")
                .header(req_header, req_header_val)
                .header(header::ACCEPT_ENCODING, ae)
                .body(Body::empty())
                .unwrap();
            let resp = run_response_compression(
                req,
                Response::builder()
                    .header(header::CONTENT_TYPE, resp_content_type)
                    .body(Body::from(vec![b'a'; 2048]))
                    .unwrap(),
            )
            .await
            .expect("streaming request should not be rejected with 406");
            assert_eq!(resp.status(), StatusCode::OK);
            assert!(!resp.headers().contains_key(header::CONTENT_ENCODING));
            assert_eq!(
                resp.headers().contains_key(header::VARY),
                resp_content_type == "text/event-stream"
            );
        });
    }

    #[test]
    fn response_compression_skips_below_threshold() {
        futures::executor::block_on(async {
            let below = vec![b'a'; THRESHOLD_BYTES - 1];
            let res = Response::builder()
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_LENGTH, below.len().to_string())
                .body(Body::from(below.clone()))
                .unwrap();
            let out = run_response_compression(get_req(Some("zstd, gzip")), res)
                .await
                .unwrap();
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            assert!(!out.headers().contains_key(header::VARY));
            assert_eq!(out.headers()[header::ACCEPT_RANGES], "bytes");
            assert_eq!(
                out.headers()[header::CONTENT_LENGTH],
                below.len().to_string().as_str()
            );
            assert_eq!(read_response_body(out).await.as_ref(), below.as_slice());
        });
    }

    #[rstest]
    #[case("zstd", "zstd")]
    #[case("gzip", "gzip")]
    #[case("x-gzip", "gzip")]
    fn response_compression_compresses_eligible_responses(
        #[values(THRESHOLD_BYTES, 64 * 1024)] len: usize,
        #[case] ae: &str,
        #[case] expected_ce: &str,
    ) {
        futures::executor::block_on(async {
            let raw: Vec<u8> = (0..len).map(|i| b'a' + (i % 4) as u8).collect();
            let res = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_LENGTH, raw.len().to_string())
                .header(header::ACCEPT_RANGES, "bytes")
                .body(Body::from(raw.clone()))
                .unwrap();
            let out = run_response_compression(get_req(Some(ae)), res)
                .await
                .unwrap();
            assert_eq!(out.headers()[header::CONTENT_ENCODING], expected_ce);
            assert_eq!(vary_values(&out), vec!["accept-encoding"]);
            assert!(!out.headers().contains_key(header::ACCEPT_RANGES));

            let content_length: usize = out.headers()[header::CONTENT_LENGTH]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            let compressed = read_response_body(out).await;
            assert_eq!(content_length, compressed.len());
            assert!(compressed.len() < raw.len());

            if expected_ce == "zstd" {
                assert_eq!(
                    zstd::zstd_safe::get_frame_content_size(&compressed).unwrap(),
                    Some(raw.len() as u64),
                    "zstd frame must pledge exact uncompressed length"
                );
            }
            assert_eq!(decode_compressed(expected_ce, &compressed), raw);
            let compressed_len = compressed.len();
            let compressed_cap = compressed.try_into_mut().unwrap().capacity();
            assert!(
                compressed_cap
                    <= compressed_len + (compressed_len / 8).max(RESPONSE_MIN_SLACK_BYTES),
                "retained excessive capacity {compressed_cap} for len {compressed_len}"
            );
        });
    }

    #[test]
    fn response_compression_compresses_error_responses() {
        futures::executor::block_on(async {
            let err_body = vec![b'e'; 2048];
            let res = Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(err_body.clone()))
                .unwrap();
            let out = run_response_compression(get_req(Some("zstd")), res)
                .await
                .unwrap();
            assert_eq!(out.status(), StatusCode::BAD_REQUEST);
            assert_eq!(out.headers()[header::CONTENT_ENCODING], "zstd");
            assert_eq!(vary_values(&out), vec!["accept-encoding"]);
            let compressed = read_response_body(out).await;
            assert_eq!(decode_compressed("zstd", &compressed), err_body);
        });
    }

    #[rstest]
    #[case::missing(None)]
    #[case::identity(Some("identity"))]
    #[case::excluded_codings(Some("zstd;q=0, gzip;q=0, identity"))]
    fn response_compression_identity_sets_vary_without_compressing(#[case] ae: Option<&str>) {
        futures::executor::block_on(async {
            let raw = vec![b'a'; 2048];
            let res = Response::builder()
                .header(header::ACCEPT_RANGES, "bytes")
                .body(Body::from(raw.clone()))
                .unwrap();
            let out = run_response_compression(get_req(ae), res).await.unwrap();
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            assert_eq!(vary_values(&out), vec!["accept-encoding"]);
            assert_eq!(out.headers()[header::ACCEPT_RANGES], "bytes");
            assert_eq!(read_response_body(out).await.as_ref(), raw.as_slice());
        });
    }

    #[rstest]
    #[case("zstd")]
    #[case("gzip")]
    fn response_compression_incompressible_falls_back_with_vary(#[case] ae: &str) {
        futures::executor::block_on(async {
            let incompressible = crate::compression::tests::incompressible_bytes(4096);
            let res = Response::builder()
                .header(header::ACCEPT_RANGES, "bytes")
                .header(header::CONTENT_LENGTH, incompressible.len().to_string())
                .body(Body::from(incompressible.clone()))
                .unwrap();
            let out = run_response_compression(get_req(Some(ae)), res)
                .await
                .unwrap();
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            assert_eq!(vary_values(&out), vec!["accept-encoding"]);
            assert_eq!(out.headers()[header::ACCEPT_RANGES], "bytes");
            assert_eq!(
                out.headers()[header::CONTENT_LENGTH],
                incompressible.len().to_string().as_str()
            );
            assert_eq!(
                read_response_body(out).await.as_ref(),
                incompressible.as_slice()
            );
        });
    }

    #[test]
    fn response_compression_compressor_error_falls_back_with_vary() {
        futures::executor::block_on(async {
            let raw = vec![b'a'; 2048];
            let (mut parts, _) = Response::builder()
                .header(header::ACCEPT_RANGES, "bytes")
                .body(())
                .unwrap()
                .into_parts();
            append_vary_accept_encoding(&mut parts.headers);
            let out =
                compress_buffered_response(parts, Bytes::from(raw.clone()), Encoding::Zstd, |_| {
                    Err(io::Error::from(io::ErrorKind::OutOfMemory))
                });
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            assert_eq!(vary_values(&out), vec!["accept-encoding"]);
            assert_eq!(out.headers()[header::ACCEPT_RANGES], "bytes");
            assert_eq!(read_response_body(out).await.as_ref(), raw.as_slice());
        });
    }

    #[rstest]
    #[case::empty(&[], &["accept-encoding"])]
    #[case::appends_after_existing(&["origin"], &["origin", "accept-encoding"])]
    #[case::dedups_case_insensitive(&["Accept-Encoding"], &["Accept-Encoding"])]
    #[case::dedups_in_comma_list(
        &["Origin, ACCEPT-ENCODING, Accept"],
        &["Origin, ACCEPT-ENCODING, Accept"],
    )]
    #[case::does_not_match_substring(
        &["X-Accept-Encoding"],
        &["X-Accept-Encoding", "accept-encoding"],
    )]
    #[case::honors_wildcard(&["*"], &["*"])]
    #[case::dedups_across_multiple_headers(
        &["Origin", "accept-encoding"],
        &["Origin", "accept-encoding"],
    )]
    fn response_compression_vary_appending_and_dedup(
        #[case] initial: &[&'static str],
        #[case] expected: &[&str],
    ) {
        let mut headers = http::HeaderMap::new();
        for v in initial {
            headers.append(header::VARY, HeaderValue::from_static(v));
        }
        append_vary_accept_encoding(&mut headers);
        let actual: Vec<&str> = headers
            .get_all(header::VARY)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(actual, expected);
    }

    #[rstest]
    #[case::already_encoded(StatusCode::OK, header::CONTENT_ENCODING, "br", Some("br"))]
    #[case::partial_content(
        StatusCode::PARTIAL_CONTENT,
        header::CONTENT_RANGE,
        "bytes 0-2047/4096",
        None
    )]
    fn response_compression_skips_preencoded_and_partial_responses(
        #[case] status: StatusCode,
        #[case] header_name: header::HeaderName,
        #[case] header_val: &str,
        #[case] expected_ce: Option<&str>,
    ) {
        futures::executor::block_on(async {
            let payload = vec![b'a'; 2048];
            let res = Response::builder()
                .status(status)
                .header(header_name, header_val)
                .body(Body::from(payload.clone()))
                .unwrap();
            let out = run_response_compression(get_req(Some("zstd")), res)
                .await
                .unwrap();
            assert_eq!(
                out.headers()
                    .get(header::CONTENT_ENCODING)
                    .map(|v| v.to_str().unwrap()),
                expected_ce
            );
            assert!(!out.headers().contains_key(header::VARY));
            assert_eq!(read_response_body(out).await.as_ref(), payload.as_slice());
        });
    }

    #[rstest]
    #[case("text/event-stream")]
    #[case("text/event-stream; charset=utf-8")]
    #[case("TEXT/EVENT-STREAM")]
    #[case("s2s/proto")]
    #[case("S2S/PROTO")]
    fn response_compression_never_uses_zstd_for_streams(#[case] ct: &str) {
        futures::executor::block_on(async {
            let payload = vec![b'a'; 2048];
            let res = Response::builder()
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(payload.clone()))
                .unwrap();
            let out = run_response_compression(get_req(Some("zstd")), res)
                .await
                .unwrap();
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            assert_eq!(
                out.headers().contains_key(header::VARY),
                !ct.eq_ignore_ascii_case("s2s/proto")
            );
            assert_eq!(read_response_body(out).await.as_ref(), payload.as_slice());
        });
    }

    #[test]
    fn response_compression_passes_through_unknown_size_stream_without_polling() {
        futures::executor::block_on(async {
            let polled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let polled_clone = polled.clone();
            let stream_body = Body::from_stream(stream::poll_fn(move |_| {
                polled_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                std::task::Poll::Ready(None::<io::Result<Bytes>>)
            }));
            assert!(stream_body.size_hint().exact().is_none());
            let out = run_response_compression(get_req(Some("zstd")), Response::new(stream_body))
                .await
                .unwrap();
            assert!(
                !polled.load(std::sync::atomic::Ordering::SeqCst),
                "unknown-size streaming body must not be polled by response compression middleware"
            );
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            assert!(!out.headers().contains_key(header::VARY));
        });
    }

    #[rstest]
    #[case::eligible(2048, true)]
    #[case::below_threshold(0, false)]
    fn response_compression_head_skips_compression_and_sets_vary_when_eligible(
        #[case] body_len: usize,
        #[case] expect_vary: bool,
    ) {
        futures::executor::block_on(async {
            let payload = vec![b'a'; body_len];
            let req = Request::builder()
                .method(Method::HEAD)
                .uri("/test")
                .header(header::ACCEPT_ENCODING, "zstd")
                .body(Body::empty())
                .unwrap();
            let out = run_response_compression(req, Response::new(Body::from(payload.clone())))
                .await
                .unwrap();
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            if expect_vary {
                assert_eq!(vary_values(&out), vec!["accept-encoding"]);
            } else {
                assert!(!out.headers().contains_key(header::VARY));
            }
            assert_eq!(read_response_body(out).await.as_ref(), payload.as_slice());
        });
    }

    #[rstest]
    #[case(StatusCode::CONTINUE)]
    #[case(StatusCode::SWITCHING_PROTOCOLS)]
    #[case(StatusCode::NO_CONTENT)]
    #[case(StatusCode::RESET_CONTENT)]
    #[case(StatusCode::NOT_MODIFIED)]
    fn response_compression_skips_bodyless_statuses(#[case] status: StatusCode) {
        futures::executor::block_on(async {
            let res = Response::builder()
                .status(status)
                .body(Body::from(vec![b'a'; 2048]))
                .unwrap();
            let out = run_response_compression(get_req(Some("zstd")), res)
                .await
                .unwrap();
            assert_eq!(out.status(), status);
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            assert!(!out.headers().contains_key(header::VARY));
        });
    }

    #[test]
    fn response_compression_skips_responses_above_max_buffered_bytes() {
        futures::executor::block_on(async {
            let oversized_len = MAX_BUFFERED_RESPONSE_BYTES + 1;
            let res = Response::new(Body::from(vec![0u8; oversized_len]));
            let out = run_response_compression(get_req(Some("zstd")), res)
                .await
                .unwrap();
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            assert!(!out.headers().contains_key(header::VARY));
            assert_eq!(out.body().size_hint().exact(), Some(oversized_len as u64));
        });
    }

    #[rstest]
    #[case::stream_error(Body::from_stream(stream::once(ready(Err::<Bytes, _>(
        io::Error::other("boom"),
    )))))]
    #[case::exceeds_exact_len(Body::from(vec![b'a'; 4096]))]
    fn response_compression_propagates_body_read_errors(#[case] failing_body: Body) {
        futures::executor::block_on(async {
            let (mut parts, _) = Response::builder()
                .header(header::ACCEPT_RANGES, "bytes")
                .body(())
                .unwrap()
                .into_parts();
            append_vary_accept_encoding(&mut parts.headers);
            let out = compress_response_body(parts, failing_body, 2048, Encoding::Zstd).await;
            assert!(!out.headers().contains_key(header::CONTENT_ENCODING));
            assert_eq!(vary_values(&out), vec!["accept-encoding"]);
            assert_eq!(out.headers()[header::ACCEPT_RANGES], "bytes");
            body::to_bytes(out.into_body(), usize::MAX)
                .await
                .expect_err("body error must reach the caller");
        });
    }

    #[test]
    fn response_compression_layer_attaches_to_axum_router() {
        let _router: axum::Router = axum::Router::new()
            .route("/", axum::routing::get(|| async { "ok" }))
            .route_layer((response_compression_layer(), request_decompression_layer()));
    }
}
