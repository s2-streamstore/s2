//! A single gzip member for the whole response. Independent, byte-aligned
//! DEFLATE blocks let idle streams retain only their checksum and framing state.
//! Some HTTP decoders silently stop after the first member of concatenated gzip.

use std::{cell::RefCell, io, task::Poll};

use axum::{BoxError, body::Body, response::Response};
use bytes::Bytes;
use flate2::{Compress, Compression, Crc, FlushCompress, Status};
use futures_util::{StreamExt as _, stream};
use http::{HeaderValue, StatusCode, header};

use super::{
    RESPONSE_MIN_SLACK_BYTES, ResponseCompressionRequest, THRESHOLD_BYTES,
    append_vary_accept_encoding, trim_excess_capacity, unwrap_axum_error,
};
use crate::compression::try_vec_with_capacity;

const HEADER: &[u8] = &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
const SYNC: &[u8] = &[0, 0, 0, 0xff, 0xff];
const FINAL: &[u8] = &[1, 0, 0, 0xff, 0xff];
const MAX_STORED: usize = u16::MAX as usize;

pub(super) fn response(req: ResponseCompressionRequest, mut res: Response) -> Response {
    if !req.sse_enabled || res.status() != StatusCode::OK {
        return res;
    }
    let headers = res.headers_mut();
    append_vary_accept_encoding(headers);
    if !req.sse_gzip {
        return res;
    }
    headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    headers.remove(header::CONTENT_LENGTH);
    headers.remove(header::ACCEPT_RANGES);
    if !headers.get_all(header::CACHE_CONTROL).iter().any(|v| {
        v.as_bytes()
            .split(|&b| b == b',')
            .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"no-transform"))
    }) {
        headers.append(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-transform"),
        );
    }
    res.map(gzip)
}

fn gzip(body: Body) -> Body {
    let mut input = body.into_data_stream();
    let mut crc = Crc::new();
    let mut prefix = HEADER;
    let mut done = false;
    Body::from_stream(stream::poll_fn(move |cx| {
        while !done {
            let result: Result<Bytes, BoxError> = match std::task::ready!(input.poll_next_unpin(cx))
            {
                Some(Ok(bytes)) if bytes.is_empty() => continue,
                Some(Ok(bytes)) => {
                    crc.update(&bytes);
                    encode(&bytes, std::mem::take(&mut prefix)).map_err(Into::into)
                }
                Some(Err(err)) => Err(unwrap_axum_error(err.into_inner())),
                None => {
                    done = true;
                    Ok([
                        prefix,
                        FINAL,
                        &crc.sum().to_le_bytes(),
                        &crc.amount().to_le_bytes(),
                    ]
                    .concat()
                    .into())
                }
            };
            // A failed body must never acquire a valid gzip trailer.
            done |= result.is_err();
            return Poll::Ready(Some(result));
        }
        Poll::Ready(None)
    }))
}

fn encode(raw: &[u8], prefix: &[u8]) -> io::Result<Bytes> {
    let blocks = raw.len().div_ceil(MAX_STORED);
    let capacity = raw
        .len()
        .checked_add(prefix.len() + 5 * blocks + SYNC.len())
        .ok_or(io::ErrorKind::OutOfMemory)?;
    let mut out = try_vec_with_capacity(capacity)?;
    out.extend_from_slice(prefix);
    if raw.len() >= THRESHOLD_BYTES {
        out.resize(capacity, 0);
        if let Some(len) = deflate(raw, &mut out[prefix.len()..]) {
            out.truncate(prefix.len() + len);
            trim_excess_capacity(&mut out, RESPONSE_MIN_SLACK_BYTES);
            return Ok(out.into());
        }
        out.truncate(prefix.len());
    }

    for block in raw.chunks(MAX_STORED) {
        let len = block.len() as u16;
        out.push(0); // Non-final stored block (RFC 1951 §3.2.4).
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(block);
    }
    // Go's compress/flate can hold a non-empty stored block until the next
    // block arrives. Flush even tiny pings immediately.
    out.extend_from_slice(SYNC);
    Ok(out.into())
}

fn deflate(raw: &[u8], out: &mut [u8]) -> Option<usize> {
    thread_local! {
        static DEFLATE: RefCell<Compress> = RefCell::new(Compress::new(Compression::new(2), false));
    }
    DEFLATE.with_borrow_mut(|encoder| {
        encoder.reset();
        let status = encoder.compress(raw, out, FlushCompress::Sync).ok()?;
        let len = encoder.total_out() as usize;
        // Even with all input consumed, a full buffer can leave sync-flush
        // bytes pending. Only accept a complete flush that beats stored size.
        (status == Status::Ok && encoder.total_in() == raw.len() as u64 && len < out.len())
            .then_some(len)
    })
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use axum::response::{IntoResponse as _, Sse, sse::Event};
    use flate2::{read::DeflateDecoder, write::GzDecoder};
    use futures_util::TryStreamExt as _;

    use super::*;
    use crate::compression::tests::incompressible_bytes;

    #[test]
    fn sync_flush_never_accepts_partial_output() {
        for len in [1024, 16384, 65536] {
            let mut raw = incompressible_bytes(len);
            for zeros in [0, len / 4] {
                raw[..zeros].fill(0);
                let mut out = vec![0; len + 256];
                let exact = deflate(&raw, &mut out).unwrap();
                for cap in exact - 12..=exact + 12 {
                    let result = deflate(&raw, &mut out[..cap]);
                    assert_eq!(result, (cap > exact).then_some(exact));
                    if let Some(n) = result {
                        let mut decoded = Vec::new();
                        DeflateDecoder::new(out[..n].chain(FINAL))
                            .read_to_end(&mut decoded)
                            .unwrap();
                        assert_eq!(decoded, raw);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn mixed_frames_decode_immediately_in_one_member() {
        let frames = [
            vec![],
            b"event: ping\n\n".to_vec(),
            vec![b'a'; 1023],
            vec![b'a'; 1024],
            vec![b'b'; 1024 * 1024 + 1],
            incompressible_bytes(65534),
            incompressible_bytes(65535),
            incompressible_bytes(65536),
            incompressible_bytes(131070),
            b"event: error\ndata: {}\n\n".to_vec(),
        ];
        let body = Body::from_stream(stream::iter(frames.clone().map(Ok::<_, io::Error>)));
        let mut chunks = gzip(body).into_data_stream();
        let mut decoder = GzDecoder::new(Vec::new());
        for raw in &frames[1..] {
            let chunk = chunks.try_next().await.unwrap().unwrap();
            if raw.len() == 1023 {
                assert_eq!(chunk.len(), 1033);
            } else if raw.len() == 1024 {
                assert!(chunk.len() < raw.len());
            }
            assert!(chunk.ends_with(&SYNC[1..]));
            decoder.write_all(&chunk).unwrap();
            decoder.flush().unwrap();
            assert_eq!(decoder.get_ref().len(), raw.len());
            assert_eq!(decoder.get_ref(), raw);
            decoder.get_mut().clear();
        }
        let trailer = chunks.try_next().await.unwrap().unwrap();
        assert_eq!(trailer.len(), 13);
        decoder.write_all(&trailer).unwrap();
        decoder.finish().unwrap();
        assert!(chunks.next().await.is_none());
    }

    #[tokio::test]
    async fn only_clean_eof_finishes_the_member() {
        let empty = axum::body::to_bytes(gzip(Body::empty()), 23).await.unwrap();
        assert_eq!(empty.len(), 23);
        let mut decoded = Vec::new();
        flate2::read::GzDecoder::new(&empty[..])
            .read_to_end(&mut decoded)
            .unwrap();
        assert!(decoded.is_empty());

        let events = stream::iter([
            Ok(Event::default().data("one")),
            Ok(Event::default().data("two")),
            Err(io::Error::other("broken stream")),
        ]);
        let mut chunks = gzip(Sse::new(events).into_response().into_body()).into_data_stream();
        let mut bytes = chunks.try_next().await.unwrap().unwrap().to_vec();
        bytes.extend_from_slice(&chunks.try_next().await.unwrap().unwrap());
        assert_eq!(
            chunks.try_next().await.unwrap_err().to_string(),
            "broken stream"
        );
        assert!(chunks.next().await.is_none());
        let err = flate2::read::GzDecoder::new(&bytes[..])
            .read_to_end(&mut decoded)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(decoded, b"data: one\n\ndata: two\n\n");
    }
}
