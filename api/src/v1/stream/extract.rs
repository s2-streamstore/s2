use std::{
    future::{self, Future as _},
    io,
    pin::Pin,
    task::Poll,
    time::Duration,
};

use axum::{
    body::BodyDataStream,
    extract::{FromRequest, FromRequestParts, Request},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use futures_core::Stream;
use http::{StatusCode, request::Parts};
use s2_common::{
    encryption::EncryptionKey,
    http::{ParseableHeader, extract::HeaderRejection},
};
use tokio::time::{Instant, Sleep};

use super::{AppendInput, AppendInputStreamError, AppendRequest, ReadRequest, proto, s2s};
use crate::{
    data::{
        Format, Json, Proto,
        extract::{JsonExtractionRejection, ProtoRejection},
    },
    mime::JsonOrProto,
    v1::{config::StreamConfigHeader, stream::sse::LastEventId},
};

/// Maximum time allowed to complete a partial S2S append frame while waiting for more body chunks.
///
/// Insert into Axum request extensions (for example via [`axum::Extension`]) to override the
/// default `5s` timeout for [`AppendRequest`]. Idle sessions waiting at a frame boundary are not
/// timed out.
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

            let inputs =
                decode_s2s_append_inputs(req.into_body().into_data_stream(), frame_timeout);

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

fn decode_s2s_append_inputs(
    body_stream: BodyDataStream,
    frame_timeout: Duration,
) -> impl Stream<Item = Result<s2_common::stream::AppendInput, AppendInputStreamError>> {
    futures_util::stream::try_unfold(
        (body_stream, s2s::ChunkFrameDecoder::new(), Bytes::new()),
        move |(mut body_stream, mut decoder, mut chunk)| async move {
            let mut deadline_armed = false;
            let mut deadline = std::pin::pin!(None::<Sleep>);

            let data = loop {
                match decoder.decode_next(&mut chunk)? {
                    Some(s2s::SessionMessage::Regular(data)) => break data,
                    Some(s2s::SessionMessage::Terminal(_)) => {
                        return Err(AppendInputStreamError::FrameDecode(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Unexpected terminal frame as input",
                        )));
                    }
                    None => {
                        // Arm the completion deadline once partial frame bytes are buffered;
                        // idle waits at a frame boundary stay unbounded, and trailing bytes
                        // from an earlier chunk only start timing when reading the next frame.
                        if !deadline_armed && decoder.buffered_len() > 0 {
                            deadline_armed = true;
                            if let Some(at) = Instant::now().checked_add(frame_timeout) {
                                deadline.set(Some(tokio::time::sleep_until(at)));
                            }
                        }

                        let next = future::poll_fn(|cx| {
                            if let Poll::Ready(item) = Pin::new(&mut body_stream).poll_next(cx) {
                                return Poll::Ready(Ok(item));
                            }
                            if let Some(sleep) = deadline.as_mut().as_pin_mut()
                                && sleep.poll(cx).is_ready()
                            {
                                return Poll::Ready(Err(AppendInputStreamError::FrameTimeout {
                                    buffered_bytes: decoder.buffered_len(),
                                }));
                            }
                            Poll::Pending
                        })
                        .await?;

                        match next {
                            // `io::Error::other` preserves the `axum::Error` / `hyper::Error`
                            // source chain for callers that classify body read disconnects.
                            Some(next) => chunk = next.map_err(io::Error::other)?,
                            None => {
                                decoder.finish()?;
                                return Ok(None);
                            }
                        }
                    }
                }
            };
            let input = data.try_into_proto::<proto::AppendInput>()?;
            let input = s2_common::stream::AppendInput::try_from(input)?;
            Ok(Some((input, (body_stream, decoder, chunk))))
        },
    )
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use futures::channel::mpsc;
    use futures_util::{StreamExt as _, stream};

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
        let assert_wraps_axum_error = |err: AppendInputStreamError| {
            let AppendInputStreamError::FrameDecode(io_err) = err else {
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
        };

        // Idle (no deadline armed) and mid-frame (deadline armed) both preserve `axum::Error`.
        for chunks in [
            vec![Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "peer reset",
            ))],
            vec![
                Ok(Bytes::from_static(&[0, 0, 5])),
                Err(io::Error::new(io::ErrorKind::ConnectionReset, "peer reset")),
            ],
        ] {
            let mut results = extract_s2s_inputs(chunks).await;
            assert_eq!(results.len(), 1);
            assert_wraps_axum_error(results.pop().unwrap().unwrap_err());
        }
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

        // Idle before any bytes arrive (including empty chunks) and idle between complete frames.
        for payload in [&b"after-initial-idle"[..], &b"after-between-frame-idle"[..]] {
            let mut next = Box::pin(inputs.next());
            assert_pending(&mut next).await;

            tx.unbounded_send(Ok(Bytes::new())).unwrap();
            assert_pending(&mut next).await;

            tokio::time::advance(Duration::from_secs(40)).await;
            assert_pending(&mut next).await;

            tx.unbounded_send(Ok(make_append_frame(payload))).unwrap();
            let frame = next.await.expect("item").expect("frame");
            assert_eq!(single_record_body(frame), payload);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_times_out_incomplete_frame() {
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(rx, None).await;

        let mut next = Box::pin(inputs.next());
        assert_pending(&mut next).await;

        // Trickle partial bytes and empty chunks; none may reset the 5s default deadline.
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

        tokio::time::advance(Duration::from_millis(999)).await;
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_millis(1)).await;
        let err = next.await.expect("stream item").expect_err("timeout");
        assert!(matches!(
            err,
            AppendInputStreamError::FrameTimeout { buffered_bytes: 5 }
        ));
        assert_eq!(
            err.to_string(),
            "S2S frame read timed out with 5 buffered bytes"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_respects_timeout_extension() {
        // Custom short timeout overrides the 5s default.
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
        assert!(matches!(
            next.await,
            Some(Err(AppendInputStreamError::FrameTimeout {
                buffered_bytes: 2
            }))
        ));

        // Overflowing duration (`Duration::MAX`) must not panic and allows completion.
        let frame = make_append_frame(b"max-timeout");
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs =
            s2s_append_stream_from(rx, Some(S2sFrameReadTimeout::new(Duration::MAX))).await;

        let mut next = Box::pin(inputs.next());
        tx.unbounded_send(Ok(Bytes::copy_from_slice(&frame[..3])))
            .unwrap();
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_secs(60)).await;
        assert_pending(&mut next).await;

        tx.unbounded_send(Ok(Bytes::copy_from_slice(&frame[3..])))
            .unwrap();
        let decoded = next.await.expect("item").expect("frame");
        assert_eq!(single_record_body(decoded), b"max-timeout");
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_multi_frame_deadline_reset_and_backpressure() {
        let f0 = make_append_frame(b"first");
        let f1 = make_append_frame(b"second");
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(rx, None).await;

        // Frame 0 takes 4s to complete, and its final chunk carries a trailing prefix of Frame 1.
        {
            let mut next = Box::pin(inputs.next());
            tx.unbounded_send(Ok(Bytes::copy_from_slice(&f0[..3])))
                .unwrap();
            assert_pending(&mut next).await;

            tokio::time::advance(Duration::from_secs(4)).await;
            let mut rest_and_prefix = Vec::from(&f0[3..]);
            rest_and_prefix.extend_from_slice(&f1[..3]);
            tx.unbounded_send(Ok(Bytes::from(rest_and_prefix))).unwrap();
            let first = next.await.expect("first item").expect("first frame");
            assert_eq!(single_record_body(first), b"first");
        }

        // Consumer backpressure (> 5s pause) before polling Frame 1 must not expire its budget;
        // once polled, Frame 1 gets a fresh 5s window (completing after 4s) and carries a stalled
        // trailing prefix of Frame 2.
        tokio::time::advance(Duration::from_secs(10)).await;
        {
            let mut next = Box::pin(inputs.next());
            assert_pending(&mut next).await;

            tokio::time::advance(Duration::from_secs(4)).await;
            assert_pending(&mut next).await;

            let mut rest_and_stalled = Vec::from(&f1[3..]);
            rest_and_stalled.extend_from_slice(&[0, 0, 2]);
            tx.unbounded_send(Ok(Bytes::from(rest_and_stalled)))
                .unwrap();
            let second = next.await.expect("second item").expect("second frame");
            assert_eq!(single_record_body(second), b"second");
        }

        // Stalled trailing prefix of Frame 2 times out 5s after the consumer begins reading it.
        tokio::time::advance(Duration::from_secs(10)).await;
        let mut next = Box::pin(inputs.next());
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_millis(4_999)).await;
        assert_pending(&mut next).await;

        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(matches!(
            next.await,
            Some(Err(AppendInputStreamError::FrameTimeout {
                buffered_bytes: 3
            }))
        ));
    }
}
