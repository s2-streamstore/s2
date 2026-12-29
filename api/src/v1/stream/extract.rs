use std::{io, time::Duration};

use axum::{
    extract::{FromRequest, FromRequestParts, Request},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use futures_core::Stream;
use futures_util::StreamExt as _;
use http::{StatusCode, request::Parts};
use s2_common::{
    encryption::EncryptionKey,
    http::{ParseableHeader, extract::HeaderRejection},
};
use tokio::time::{Instant, timeout_at};

use super::{AppendInput, AppendInputStreamError, AppendRequest, ReadRequest, proto, s2s};
use crate::{
    data::{
        Format, Json, Proto,
        extract::{JsonExtractionRejection, ProtoRejection},
    },
    mime::JsonOrProto,
    v1::{config::StreamConfigHeader, stream::sse::LastEventId},
};

/// Maximum time allowed to finish reading an S2S append frame once any of its bytes have been
/// observed.
///
/// Insert into Axum request extensions (for example via [`axum::Extension`]) to override the
/// default `5s` timeout for [`AppendRequest`]. Idle sessions between frames are not timed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S2sFrameReadTimeout(Duration);

impl S2sFrameReadTimeout {
    pub const fn new(timeout: Duration) -> Self {
        Self(timeout)
    }

    pub const fn get(self) -> Duration {
        self.0
    }
}

impl Default for S2sFrameReadTimeout {
    fn default() -> Self {
        Self(Duration::from_secs(5))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AppendRequestRejection {
    #[error(transparent)]
    HeaderRejection(#[from] HeaderRejection),
    #[error(transparent)]
    JsonRejection(#[from] JsonExtractionRejection),
    #[error(transparent)]
    ProtoRejection(#[from] ProtoRejection),
    #[error(transparent)]
    Validation(#[from] s2_common::ValidationError),
}

impl IntoResponse for AppendRequestRejection {
    fn into_response(self) -> Response {
        match self {
            AppendRequestRejection::HeaderRejection(e) => e.into_response(),
            AppendRequestRejection::JsonRejection(e) => e.into_response(),
            AppendRequestRejection::ProtoRejection(e) => e.into_response(),
            AppendRequestRejection::Validation(e) => {
                (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()).into_response()
            }
        }
    }
}

impl<S> FromRequest<S> for AppendRequest
where
    S: Send + Sync,
{
    type Rejection = AppendRequestRejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let content_type = crate::mime::content_type(req.headers());
        let encryption_key = parse_header_opt::<EncryptionKey>(req.headers())?;
        let create_stream_config_patch = parse_header_opt::<StreamConfigHeader>(req.headers())?
            .map(|header| header.0)
            .unwrap_or_default();

        if content_type.as_ref().is_some_and(crate::mime::is_s2s_proto) {
            let response_compression =
                s2s::CompressionAlgorithm::from_accept_encoding(req.headers());
            let frame_timeout = req
                .extensions()
                .get::<S2sFrameReadTimeout>()
                .copied()
                .unwrap_or_default()
                .get();

            // `io::Error::other` preserves the `axum::Error` / `hyper::Error`
            // source chain for callers that classify body read disconnects.
            let body_stream = req
                .into_body()
                .into_data_stream()
                .map(|result| result.map_err(io::Error::other));

            let inputs = decode_s2s_append_inputs(body_stream, frame_timeout);

            return Ok(Self::S2s {
                encryption_key,
                create_stream_config_patch,
                inputs: Box::pin(inputs),
                response_compression,
            });
        }

        let request_mime = content_type
            .as_ref()
            .and_then(JsonOrProto::from_mime)
            .unwrap_or(JsonOrProto::Json);

        let response_mime = crate::mime::accept(req.headers())
            .as_ref()
            .and_then(JsonOrProto::from_mime)
            .unwrap_or(JsonOrProto::Json);

        let input = match request_mime {
            JsonOrProto::Proto => {
                let Proto(input) = Proto::<proto::AppendInput>::from_request(req, state).await?;
                input.try_into()?
            }
            JsonOrProto::Json => {
                let format = parse_header_opt::<Format>(req.headers())?.unwrap_or_default();
                let Json(input) = Json::<AppendInput>::from_request(req, state).await?;
                input.decode(format)?
            }
        };

        Ok(Self::Unary {
            encryption_key,
            create_stream_config_patch,
            input,
            response_mime,
        })
    }
}

impl<S> FromRequestParts<S> for ReadRequest
where
    S: Send + Sync,
{
    type Rejection = HeaderRejection;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let content_type = crate::mime::content_type(&parts.headers);
        let encryption_key = parse_header_opt::<EncryptionKey>(&parts.headers)?;
        let create_stream_config_patch = parse_header_opt::<StreamConfigHeader>(&parts.headers)?
            .map(|header| header.0)
            .unwrap_or_default();

        if content_type.as_ref().is_some_and(crate::mime::is_s2s_proto) {
            let response_compression =
                s2s::CompressionAlgorithm::from_accept_encoding(&parts.headers);
            return Ok(Self::S2s {
                encryption_key,
                create_stream_config_patch,
                response_compression,
            });
        }

        let format = parse_header_opt::<Format>(&parts.headers)?.unwrap_or_default();

        let accept = crate::mime::accept(&parts.headers);

        if accept.as_ref().is_some_and(crate::mime::is_event_stream) {
            let last_event_id = parse_header_opt::<LastEventId>(&parts.headers)?;
            return Ok(Self::EventStream {
                encryption_key,
                create_stream_config_patch,
                format,
                last_event_id,
            });
        }

        let response_mime = accept
            .as_ref()
            .and_then(JsonOrProto::from_mime)
            .unwrap_or(JsonOrProto::Json);

        Ok(Self::Unary {
            encryption_key,
            create_stream_config_patch,
            format,
            response_mime,
        })
    }
}

fn parse_header_opt<T>(headers: &http::HeaderMap) -> Result<Option<T>, HeaderRejection>
where
    T: ParseableHeader,
    T::Err: std::fmt::Display,
{
    match s2_common::http::extract::parse_header(headers) {
        Ok(value) => Ok(Some(value)),
        Err(HeaderRejection::MissingHeader(_)) => Ok(None),
        Err(e) => Err(e)?,
    }
}

struct S2sAppendDecodeState<S> {
    body_stream: S,
    decoder: s2s::ChunkFrameDecoder,
    chunk: Bytes,
    frame_deadline: Option<Instant>,
    frame_timeout: Duration,
}

fn decode_s2s_append_inputs<S>(
    body_stream: S,
    frame_timeout: Duration,
) -> impl Stream<Item = Result<s2_common::stream::AppendInput, AppendInputStreamError>>
where
    S: Stream<Item = Result<Bytes, io::Error>> + Unpin,
{
    let state = S2sAppendDecodeState {
        body_stream,
        decoder: s2s::ChunkFrameDecoder::new(),
        chunk: Bytes::new(),
        frame_deadline: None,
        frame_timeout,
    };

    futures_util::stream::try_unfold(state, |mut state| async move {
        let data = loop {
            match state.decoder.decode_next(&mut state.chunk)? {
                Some(s2s::SessionMessage::Regular(data)) => {
                    state.frame_deadline = None;
                    break data;
                }
                Some(s2s::SessionMessage::Terminal(_)) => {
                    return Err(AppendInputStreamError::FrameDecode(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Unexpected terminal frame as input",
                    )));
                }
                None => {
                    // Only arm a completion deadline once partial frame bytes are buffered;
                    // idle sessions waiting at a frame boundary stay unbounded, and trailing
                    // bytes from an earlier chunk only start timing once we begin reading the
                    // next frame (avoiding false timeouts under server-side backpressure).
                    if state.decoder.buffered_len() > 0 && state.frame_deadline.is_none() {
                        state.frame_deadline = Instant::now().checked_add(state.frame_timeout);
                    }

                    let next = match state.frame_deadline {
                        Some(deadline) => timeout_at(deadline, state.body_stream.next())
                            .await
                            .map_err(|_| AppendInputStreamError::FrameTimeout {
                                buffered_bytes: state.decoder.buffered_len(),
                            })?,
                        None => state.body_stream.next().await,
                    };

                    match next {
                        Some(Ok(chunk)) => state.chunk = chunk,
                        Some(Err(err)) => return Err(err.into()),
                        None => {
                            state.decoder.finish()?;
                            return Ok(None);
                        }
                    }
                }
            }
        };
        let input = data.try_into_proto::<proto::AppendInput>()?;
        let input = s2_common::stream::AppendInput::try_from(input)?;
        Ok(Some((input, state)))
    })
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use futures::channel::mpsc;
    use futures_util::stream;

    use super::*;

    fn make_append_frame(body: &[u8]) -> Bytes {
        let input = proto::AppendInput {
            records: vec![proto::AppendRecord {
                timestamp: None,
                headers: vec![],
                body: Bytes::copy_from_slice(body),
            }],
            match_seq_num: None,
            fencing_token: None,
        };
        s2s::SessionMessage::regular(s2s::CompressionAlgorithm::None, &input)
            .unwrap()
            .encode()
    }

    async fn s2s_append_stream_from<S>(
        body_stream: S,
        timeout: Option<S2sFrameReadTimeout>,
    ) -> futures_core::stream::BoxStream<
        'static,
        Result<s2_common::stream::AppendInput, AppendInputStreamError>,
    >
    where
        S: Stream<Item = Result<Bytes, io::Error>> + Send + 'static,
    {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/v1/streams/test/records")
            .header(http::header::CONTENT_TYPE, "s2s/proto");
        if let Some(timeout) = timeout {
            builder = builder.extension(timeout);
        }
        let req = builder.body(Body::from_stream(body_stream)).unwrap();
        let AppendRequest::S2s { inputs, .. } =
            AppendRequest::from_request(req, &()).await.unwrap()
        else {
            panic!("expected s2s append request");
        };
        inputs
    }

    async fn s2s_append_stream(
        chunks: Vec<Result<Bytes, io::Error>>,
    ) -> futures_core::stream::BoxStream<
        'static,
        Result<s2_common::stream::AppendInput, AppendInputStreamError>,
    > {
        s2s_append_stream_from(stream::iter(chunks), None).await
    }

    fn single_record_body(input: s2_common::stream::AppendInput) -> Vec<u8> {
        let record = input.records.into_iter().next().unwrap();
        let (_, body) = record.into_parts().record.into_inner().into_parts();
        body.to_vec()
    }

    async fn extract_s2s_inputs(
        chunks: Vec<Result<Bytes, io::Error>>,
    ) -> Vec<Result<Vec<u8>, AppendInputStreamError>> {
        let mut inputs = s2s_append_stream(chunks).await;
        let mut out = Vec::new();
        while let Some(item) = inputs.next().await {
            out.push(item.map(single_record_body));
        }
        out
    }

    async fn assert_pending<F: std::future::Future + Unpin>(fut: &mut F)
    where
        F::Output: std::fmt::Debug,
    {
        tokio::select! {
            biased;
            result = fut => panic!("expected pending, got: {result:?}"),
            _ = tokio::task::yield_now() => {}
        }
    }

    #[test]
    fn s2s_frame_read_timeout_defaults_to_5s() {
        assert_eq!(S2sFrameReadTimeout::default().get(), Duration::from_secs(5));
        assert_eq!(
            S2sFrameReadTimeout::new(Duration::from_millis(250)).get(),
            Duration::from_millis(250)
        );
    }

    #[tokio::test]
    async fn s2s_append_extractor_decodes_straddled_multi_frame_stream() {
        let f0 = make_append_frame(b"first");
        let f1 = make_append_frame(b"second");
        let f2 = make_append_frame(b"third");

        // Split 3-byte prefix of f0, empty chunk, combined rest of f0 + full f1 + prefix of f2,
        // then rest of f2.
        let mut combined = Vec::new();
        combined.extend_from_slice(&f0[2..]);
        combined.extend_from_slice(&f1);
        combined.extend_from_slice(&f2[..2]);
        let results = extract_s2s_inputs(vec![
            Ok(Bytes::copy_from_slice(&f0[..1])),
            Ok(Bytes::copy_from_slice(&f0[1..2])),
            Ok(Bytes::new()),
            Ok(Bytes::from(combined)),
            Ok(Bytes::copy_from_slice(&f2[2..])),
        ])
        .await;
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].as_ref().unwrap(), b"first");
        assert_eq!(results[1].as_ref().unwrap(), b"second");
        assert_eq!(results[2].as_ref().unwrap(), b"third");
    }

    #[tokio::test]
    async fn s2s_append_extractor_rejects_truncated_eof() {
        let f0 = make_append_frame(b"first");
        let f1 = make_append_frame(b"second");
        let truncated = extract_s2s_inputs(vec![
            Ok(f0),
            Ok(Bytes::copy_from_slice(&f1[..f1.len() - 2])),
        ])
        .await;
        assert_eq!(truncated.len(), 2);
        assert_eq!(truncated[0].as_ref().unwrap(), b"first");
        assert!(matches!(
            truncated[1],
            Err(AppendInputStreamError::FrameDecode(ref e))
                if e.kind() == io::ErrorKind::UnexpectedEof
        ));
    }

    #[tokio::test]
    async fn s2s_append_extractor_rejects_terminal_frame() {
        let terminal = s2s::SessionMessage::Terminal(s2s::TerminalMessage {
            status: 400,
            body: Bytes::from_static(b"{}"),
        })
        .encode();
        let results = extract_s2s_inputs(vec![Ok(terminal)]).await;
        assert_eq!(results.len(), 1);
        assert!(matches!(
            results[0],
            Err(AppendInputStreamError::FrameDecode(ref e))
                if e.kind() == io::ErrorKind::InvalidData
        ));
    }

    #[tokio::test]
    async fn s2s_append_extractor_preserves_axum_transport_error() {
        let results = extract_s2s_inputs(vec![Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "peer reset",
        ))])
        .await;
        assert_eq!(results.len(), 1);
        let Err(AppendInputStreamError::FrameDecode(ref err)) = results[0] else {
            panic!("expected FrameDecode");
        };
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(
            err.get_ref()
                .and_then(|e| e.downcast_ref::<axum::Error>())
                .is_some(),
            "expected FrameDecode error to wrap axum::Error"
        );
    }

    #[tokio::test]
    async fn s2s_append_extractor_releases_exact_end_chunk_while_append_input_is_held() {
        use std::sync::atomic::Ordering;

        let f0 = make_append_frame(b"single-chunk");
        let f1 = make_append_frame(b"straddled-frame");
        let (c0, d0) = s2s::test_util::tracked_bytes(&f0);
        let (c1, d1) = s2s::test_util::tracked_bytes(&f1[..5]);
        let (c2, d2) = s2s::test_util::tracked_bytes(&f1[5..]);

        let mut inputs = s2s_append_stream(vec![Ok(c0), Ok(c1), Ok(c2)]).await;

        // Hold yielded `AppendInput` alive and verify the exact-end transport chunk has
        // already dropped before polling the stream again (proves both copying proto decode
        // and immediate chunk release across the yield boundary).
        let held0 = inputs.next().await.unwrap().unwrap();
        assert!(
            d0.load(Ordering::SeqCst),
            "exact-end single-chunk transport buffer must drop before next poll while AppendInput is held"
        );

        let held1 = inputs.next().await.unwrap().unwrap();
        assert!(
            d1.load(Ordering::SeqCst),
            "straddled prefix chunk must drop"
        );
        assert!(
            d2.load(Ordering::SeqCst),
            "exact-end straddled tail chunk must drop before next poll while AppendInput is held"
        );

        assert!(inputs.next().await.is_none());
        drop((held0, held1));
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_does_not_timeout_while_idle() {
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(rx, None).await;

        // Idle before any bytes arrive (including empty chunks) must never time out.
        {
            let mut next = Box::pin(inputs.next());
            assert_pending(&mut next).await;

            tx.unbounded_send(Ok(Bytes::new())).unwrap();
            assert_pending(&mut next).await;

            tokio::time::advance(Duration::from_secs(40)).await;
            assert_pending(&mut next).await;

            tx.unbounded_send(Ok(make_append_frame(b"after-idle")))
                .unwrap();
            let first = next.await.expect("first item").expect("first frame");
            assert_eq!(single_record_body(first), b"after-idle");
        }

        // Idle between complete frames must also never time out.
        {
            let mut next = Box::pin(inputs.next());
            assert_pending(&mut next).await;

            tokio::time::advance(Duration::from_secs(40)).await;
            assert_pending(&mut next).await;

            tx.unbounded_send(Ok(make_append_frame(b"second-after-idle")))
                .unwrap();
            let second = next.await.expect("second item").expect("second frame");
            assert_eq!(single_record_body(second), b"second-after-idle");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_times_out_incomplete_frame() {
        let body = stream::once(async { Ok::<_, io::Error>(Bytes::from_static(&[0, 0, 2])) })
            .chain(stream::pending());
        let mut inputs = s2s_append_stream_from(body, None).await;

        let mut next = Box::pin(inputs.next());
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_millis(4_999)).await;
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_millis(1)).await;
        let err = next.await.expect("stream item").expect_err("timeout");
        assert!(matches!(
            err,
            AppendInputStreamError::FrameTimeout { buffered_bytes: 3 }
        ));
        assert_eq!(
            err.to_string(),
            "S2S frame read timed out with 3 buffered bytes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_respects_custom_timeout_extension() {
        let body = stream::once(async { Ok::<_, io::Error>(Bytes::from_static(&[0, 0])) })
            .chain(stream::pending());
        let mut inputs = s2s_append_stream_from(
            body,
            Some(S2sFrameReadTimeout::new(Duration::from_millis(250))),
        )
        .await;

        let mut next = Box::pin(inputs.next());
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_millis(249)).await;
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_millis(1)).await;
        let err = next.await.expect("stream item").expect_err("timeout");
        assert!(matches!(
            err,
            AppendInputStreamError::FrameTimeout { buffered_bytes: 2 }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_trickle_and_empty_chunks_do_not_reset_deadline() {
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(rx, None).await;

        let mut next = Box::pin(inputs.next());
        assert_pending(&mut next).await;

        tx.unbounded_send(Ok(Bytes::from_static(&[0]))).unwrap();
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_secs(2)).await;
        tx.unbounded_send(Ok(Bytes::new())).unwrap();
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_secs(1)).await;
        tx.unbounded_send(Ok(Bytes::from_static(&[0, 10]))).unwrap();
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_secs(1)).await;
        tx.unbounded_send(Ok(Bytes::from_static(&[0, 1]))).unwrap();
        assert_pending(&mut next).await;

        // 4s have elapsed since the first byte; 1s later the original 5s deadline expires.
        tokio::time::advance(Duration::from_secs(1)).await;
        let err = next.await.expect("stream item").expect_err("timeout");
        assert!(matches!(
            err,
            AppendInputStreamError::FrameTimeout { buffered_bytes: 5 }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_buffered_next_frame_times_out_and_tolerates_backpressure() {
        // Case 1: stalled trailing prefix times out 5s after the consumer begins reading it,
        // without spuriously timing out during prior consumer backpressure.
        let mut combined = Vec::from(make_append_frame(b"first").as_ref());
        combined.extend_from_slice(&[0, 0, 2]);
        let body = stream::once(async { Ok::<_, io::Error>(Bytes::from(combined)) })
            .chain(stream::pending());
        let mut inputs = s2s_append_stream_from(body, None).await;

        let first = inputs
            .next()
            .await
            .expect("first item")
            .expect("first frame");
        assert_eq!(single_record_body(first), b"first");

        // Simulate consumer backpressure longer than the 5s frame timeout before polling again.
        tokio::time::advance(Duration::from_secs(10)).await;

        let mut next = Box::pin(inputs.next());
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_millis(4_999)).await;
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_millis(1)).await;
        let err = next.await.expect("second item").expect_err("timeout");
        assert!(matches!(
            err,
            AppendInputStreamError::FrameTimeout { buffered_bytes: 3 }
        ));

        // Case 2: healthy trailing frame completes after backpressure once the consumer resumes.
        let f0 = make_append_frame(b"first");
        let f1 = make_append_frame(b"second");
        let mut chunk0 = Vec::from(f0.as_ref());
        chunk0.extend_from_slice(&f1[..3]);
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(rx, None).await;

        tx.unbounded_send(Ok(Bytes::from(chunk0))).unwrap();
        let first = inputs
            .next()
            .await
            .expect("first item")
            .expect("first frame");
        assert_eq!(single_record_body(first), b"first");

        tokio::time::advance(Duration::from_secs(10)).await;

        let mut next = Box::pin(inputs.next());
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_secs(1)).await;
        tx.unbounded_send(Ok(Bytes::copy_from_slice(&f1[3..])))
            .unwrap();
        let second = next.await.expect("second item").expect("second frame");
        assert_eq!(single_record_body(second), b"second");
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_resets_deadline_after_frame_completes() {
        let f0 = make_append_frame(b"first");
        let f1 = make_append_frame(b"second");
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(rx, None).await;

        // Frame 0 completes 4s after its first byte, with trailing prefix of Frame 1 in the same
        // chunk. Frame 1 then completes 4s later (8s total > 5s single-frame timeout).
        {
            let mut next = Box::pin(inputs.next());
            tx.unbounded_send(Ok(Bytes::copy_from_slice(&f0[..3])))
                .unwrap();
            assert_pending(&mut next).await;

            tokio::time::advance(Duration::from_secs(4)).await;
            let mut rest_and_next = Vec::from(&f0[3..]);
            rest_and_next.extend_from_slice(&f1[..3]);
            tx.unbounded_send(Ok(Bytes::from(rest_and_next))).unwrap();
            let first = next.await.expect("first item").expect("first frame");
            assert_eq!(single_record_body(first), b"first");
        }

        {
            let mut next = Box::pin(inputs.next());
            assert_pending(&mut next).await;

            tokio::time::advance(Duration::from_secs(4)).await;
            assert_pending(&mut next).await;

            tx.unbounded_send(Ok(Bytes::copy_from_slice(&f1[3..])))
                .unwrap();
            let second = next.await.expect("second item").expect("second frame");
            assert_eq!(single_record_body(second), b"second");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_max_timeout_does_not_panic() {
        let f0 = make_append_frame(b"max-timeout");
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs =
            s2s_append_stream_from(rx, Some(S2sFrameReadTimeout::new(Duration::MAX))).await;

        let mut next = Box::pin(inputs.next());
        tx.unbounded_send(Ok(Bytes::copy_from_slice(&f0[..3])))
            .unwrap();
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_secs(60)).await;
        assert_pending(&mut next).await;

        tx.unbounded_send(Ok(Bytes::copy_from_slice(&f0[3..])))
            .unwrap();
        let frame = next.await.expect("item").expect("frame");
        assert_eq!(single_record_body(frame), b"max-timeout");
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_preserves_axum_transport_error_mid_frame() {
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(rx, None).await;

        let mut next = Box::pin(inputs.next());
        tx.unbounded_send(Ok(Bytes::from_static(&[0, 0, 5])))
            .unwrap();
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_secs(1)).await;
        tx.unbounded_send(Err(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "peer reset",
        )))
        .unwrap();

        let err = next.await.expect("item").expect_err("transport error");
        let AppendInputStreamError::FrameDecode(ref io_err) = err else {
            panic!("expected FrameDecode, got {err:?}");
        };
        assert_eq!(io_err.kind(), io::ErrorKind::Other);
        assert!(
            io_err
                .get_ref()
                .and_then(|e| e.downcast_ref::<axum::Error>())
                .is_some(),
            "expected FrameDecode error to wrap axum::Error"
        );
    }
}
