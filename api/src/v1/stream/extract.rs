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
use tokio::time::Sleep;

use super::{AppendInput, AppendInputStreamError, AppendRequest, ReadRequest, proto, s2s};
use crate::{
    data::{
        Format, Json, Proto,
        extract::{JsonExtractionRejection, ProtoRejection},
    },
    mime::JsonOrProto,
    v1::{config::StreamConfigHeader, stream::sse::LastEventId},
};

/// Server-side timeouts for decoding an S2S append request stream.
///
/// Insert into Axum request extensions (for example via [`axum::Extension`]) to configure timeouts
/// for [`AppendRequest`]. Both timeouts default to `None` (unbounded).
///
/// - `frame`: maximum total time allowed to complete a partial S2S frame once its bytes are
///   buffered and the extractor waits for more body chunks. Trickle and empty chunks do not reset
///   this deadline.
/// - `idle`: maximum time allowed while waiting at a frame boundary with no buffered partial bytes
///   (before the first frame or between complete frames). Empty chunks do not reset this deadline.
///
/// Ready body chunks, EOF, and transport errors take precedence over an expired deadline.
/// `Some(Duration::ZERO)` times out immediately whenever reading the body would block
/// (`Poll::Pending`); overflowing durations saturate at Tokio's maximum sleep duration.
///
/// Arming either timeout requires a Tokio runtime with the time driver enabled (at a frame
/// boundary when `idle` is `Some`, or mid-frame when `frame` is `Some`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct S2sAppendTimeouts {
    frame: Option<Duration>,
    idle: Option<Duration>,
}

impl S2sAppendTimeouts {
    /// Set the maximum time allowed to complete a partial S2S frame (`None` disables).
    pub const fn with_frame(mut self, frame: Option<Duration>) -> Self {
        self.frame = frame;
        self
    }

    /// Set the maximum time allowed while idle at a frame boundary (`None` disables).
    pub const fn with_idle(mut self, idle: Option<Duration>) -> Self {
        self.idle = idle;
        self
    }

    /// Maximum time allowed to complete a partial S2S frame, if enabled.
    pub const fn frame(self) -> Option<Duration> {
        self.frame
    }

    /// Maximum time allowed while idle at a frame boundary, if enabled.
    pub const fn idle(self) -> Option<Duration> {
        self.idle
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
            let timeouts = req
                .extensions()
                .get::<S2sAppendTimeouts>()
                .copied()
                .unwrap_or_default();

            let inputs = decode_s2s_append_inputs(req.into_body().into_data_stream(), timeouts);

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

const MAX_CONSECUTIVE_EMPTY_CHUNKS: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeadlinePhase {
    Idle,
    Frame,
}

fn decode_s2s_append_inputs(
    body_stream: BodyDataStream,
    timeouts: S2sAppendTimeouts,
) -> impl Stream<Item = Result<s2_common::stream::AppendInput, AppendInputStreamError>> {
    futures_util::stream::try_unfold(
        (body_stream, s2s::ChunkFrameDecoder::new(), Bytes::new()),
        move |(mut body_stream, mut decoder, mut chunk)| async move {
            let mut phase: Option<DeadlinePhase> = None;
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
                        // Arm the idle deadline at a frame boundary and replace it with the frame
                        // deadline once partial bytes are buffered. Trailing bytes from an earlier
                        // chunk enter `Frame` only once reading the next frame begins.
                        let next_phase = if decoder.buffered_len() > 0 {
                            DeadlinePhase::Frame
                        } else {
                            DeadlinePhase::Idle
                        };
                        if phase != Some(next_phase) {
                            phase = Some(next_phase);
                            let duration = match next_phase {
                                DeadlinePhase::Idle => timeouts.idle,
                                DeadlinePhase::Frame => timeouts.frame,
                            };
                            deadline.set(duration.map(tokio::time::sleep));
                        }

                        let timeout_error = |buffered_bytes| match next_phase {
                            DeadlinePhase::Idle => AppendInputStreamError::IdleTimeout,
                            DeadlinePhase::Frame => {
                                AppendInputStreamError::FrameTimeout { buffered_bytes }
                            }
                        };

                        let next = future::poll_fn(|cx| {
                            let mut empty_chunks = 0;
                            loop {
                                match Pin::new(&mut body_stream).poll_next(cx) {
                                    Poll::Ready(Some(Ok(next_chunk))) if next_chunk.is_empty() => {
                                        if let Some(sleep) = deadline.as_mut().as_pin_mut()
                                            && sleep.poll(cx).is_ready()
                                        {
                                            return Poll::Ready(Err(timeout_error(
                                                decoder.buffered_len(),
                                            )));
                                        }
                                        empty_chunks += 1;
                                        if empty_chunks >= MAX_CONSECUTIVE_EMPTY_CHUNKS {
                                            cx.waker().wake_by_ref();
                                            return Poll::Pending;
                                        }
                                    }
                                    Poll::Ready(item) => return Poll::Ready(Ok(item)),
                                    Poll::Pending => {
                                        if let Some(sleep) = deadline.as_mut().as_pin_mut()
                                            && sleep.poll(cx).is_ready()
                                        {
                                            return Poll::Ready(Err(timeout_error(
                                                decoder.buffered_len(),
                                            )));
                                        }
                                        return Poll::Pending;
                                    }
                                }
                            }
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
    use tokio::time::Instant;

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
        timeouts: Option<S2sAppendTimeouts>,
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
        if let Some(timeouts) = timeouts {
            builder = builder.extension(timeouts);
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

    fn assert_wraps_axum_error(err: AppendInputStreamError) {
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
        // Idle (no deadline armed) and mid-frame (deadline armed) both preserve `axum::Error`.
        for (chunks, timeouts) in [
            (
                vec![Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "peer reset",
                ))],
                None,
            ),
            (
                vec![
                    Ok(Bytes::from_static(&[0, 0, 5])),
                    Err(io::Error::new(io::ErrorKind::ConnectionReset, "peer reset")),
                ],
                Some(S2sAppendTimeouts::default().with_frame(Some(Duration::from_secs(5)))),
            ),
        ] {
            let mut inputs = s2s_append_stream_from(stream::iter(chunks), timeouts).await;
            let err = inputs.next().await.unwrap().unwrap_err();
            assert_wraps_axum_error(err);
            assert!(inputs.next().await.is_none());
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
    async fn s2s_append_extractor_idle_unbounded_by_default_and_honors_idle_timeout() {
        // Default (`frame: None`, `idle: None`): unbounded while idle and mid-frame.
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(rx, None).await;

        for payload in [&b"after-initial-idle"[..], &b"after-between-frame-idle"[..]] {
            assert!(futures::poll!(inputs.next()).is_pending());
            tx.unbounded_send(Ok(Bytes::new())).unwrap();
            assert!(futures::poll!(inputs.next()).is_pending());

            tokio::time::advance(Duration::from_secs(60)).await;
            assert!(futures::poll!(inputs.next()).is_pending());

            let frame = make_append_frame(payload);
            tx.unbounded_send(Ok(frame.slice(..3))).unwrap();
            assert!(futures::poll!(inputs.next()).is_pending());
            tokio::time::advance(Duration::from_secs(60)).await;
            assert!(futures::poll!(inputs.next()).is_pending());

            tx.unbounded_send(Ok(frame.slice(3..))).unwrap();
            let Poll::Ready(Some(Ok(decoded))) = futures::poll!(inputs.next()) else {
                panic!("expected decoded frame");
            };
            assert_eq!(single_record_body(decoded), payload);
        }

        // Configured `idle`: times out before the first frame without resetting on empty chunks.
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(
            rx,
            Some(S2sAppendTimeouts::default().with_idle(Some(Duration::from_secs(2)))),
        )
        .await;

        let armed_at = Instant::now();
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_secs(1)).await;
        tx.unbounded_send(Ok(Bytes::new())).unwrap();
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_millis(999)).await;
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_millis(1)).await;
        let Poll::Ready(Some(Err(err))) = futures::poll!(inputs.next()) else {
            panic!("expected immediate idle timeout without clock auto-advance");
        };
        assert_eq!(armed_at.elapsed(), Duration::from_secs(2));
        assert!(matches!(err, AppendInputStreamError::IdleTimeout));
        assert_eq!(err.to_string(), "S2S append session timed out while idle");

        // `Idle -> Frame` transition replaces the idle timer with `frame` (`None` disarms it),
        // then arms a fresh `Idle` timer after the frame completes.
        let frame = make_append_frame(b"mid-frame");
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(
            rx,
            Some(S2sAppendTimeouts::default().with_idle(Some(Duration::from_secs(2)))),
        )
        .await;

        assert!(futures::poll!(inputs.next()).is_pending());
        tokio::time::advance(Duration::from_secs(1)).await;
        tx.unbounded_send(Ok(frame.slice(..3))).unwrap();
        assert!(futures::poll!(inputs.next()).is_pending());

        // Exceeding the 2s idle budget while mid-frame with `frame: None` must NOT fire
        // IdleTimeout.
        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(futures::poll!(inputs.next()).is_pending());

        tx.unbounded_send(Ok(frame.slice(3..))).unwrap();
        let Poll::Ready(Some(Ok(decoded))) = futures::poll!(inputs.next()) else {
            panic!("expected completed frame");
        };
        assert_eq!(single_record_body(decoded), b"mid-frame");

        // Fresh idle wait after completion expires at exact 2s.
        let armed_at = Instant::now();
        assert!(futures::poll!(inputs.next()).is_pending());
        tokio::time::advance(Duration::from_millis(1_999)).await;
        assert!(futures::poll!(inputs.next()).is_pending());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(matches!(
            futures::poll!(inputs.next()),
            Poll::Ready(Some(Err(AppendInputStreamError::IdleTimeout)))
        ));
        assert_eq!(armed_at.elapsed(), Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_times_out_incomplete_frame() {
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(
            rx,
            Some(S2sAppendTimeouts::default().with_frame(Some(Duration::from_secs(5)))),
        )
        .await;

        assert!(futures::poll!(inputs.next()).is_pending());

        // Trickle partial bytes and empty chunks; none may reset the 5s frame deadline.
        let armed_at = Instant::now();
        tx.unbounded_send(Ok(Bytes::from_static(&[0]))).unwrap();
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_secs(2)).await;
        tx.unbounded_send(Ok(Bytes::new())).unwrap();
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_secs(1)).await;
        tx.unbounded_send(Ok(Bytes::from_static(&[0, 10]))).unwrap();
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_secs(1)).await;
        tx.unbounded_send(Ok(Bytes::from_static(&[0, 1]))).unwrap();
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_millis(999)).await;
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_millis(1)).await;
        let Poll::Ready(Some(Err(err))) = futures::poll!(inputs.next()) else {
            panic!("expected immediate frame timeout at 5s without clock auto-advance");
        };
        assert_eq!(armed_at.elapsed(), Duration::from_secs(5));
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
    async fn s2s_append_extractor_always_ready_empty_chunks_cannot_starve_deadlines() {
        // Idle phase with an always-ready stream of empty chunks.
        let idle_body = stream::repeat_with(|| Ok::<_, io::Error>(Bytes::new()));
        let mut inputs = s2s_append_stream_from(
            idle_body,
            Some(S2sAppendTimeouts::default().with_idle(Some(Duration::from_secs(2)))),
        )
        .await;

        let armed_at = Instant::now();
        assert!(futures::poll!(inputs.next()).is_pending());
        tokio::time::advance(Duration::from_millis(1_999)).await;
        assert!(futures::poll!(inputs.next()).is_pending());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(matches!(
            futures::poll!(inputs.next()),
            Poll::Ready(Some(Err(AppendInputStreamError::IdleTimeout)))
        ));
        assert_eq!(armed_at.elapsed(), Duration::from_secs(2));

        // Frame phase with a partial prefix followed by always-ready empty chunks.
        let frame_body = stream::once(async { Ok::<_, io::Error>(Bytes::from_static(&[0, 0, 5])) })
            .chain(stream::repeat_with(|| Ok::<_, io::Error>(Bytes::new())));
        let mut inputs = s2s_append_stream_from(
            frame_body,
            Some(S2sAppendTimeouts::default().with_frame(Some(Duration::from_secs(5)))),
        )
        .await;

        let armed_at = Instant::now();
        assert!(futures::poll!(inputs.next()).is_pending());
        tokio::time::advance(Duration::from_millis(4_999)).await;
        assert!(futures::poll!(inputs.next()).is_pending());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(matches!(
            futures::poll!(inputs.next()),
            Poll::Ready(Some(Err(AppendInputStreamError::FrameTimeout {
                buffered_bytes: 3
            })))
        ));
        assert_eq!(armed_at.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_respects_timeout_overrides_and_edge_durations() {
        // Short frame timeout expires at its exact upper bound.
        let body = stream::once(async { Ok::<_, io::Error>(Bytes::from_static(&[0, 0])) })
            .chain(stream::pending());
        let mut inputs = s2s_append_stream_from(
            body,
            Some(S2sAppendTimeouts::default().with_frame(Some(Duration::from_millis(250)))),
        )
        .await;

        let armed_at = Instant::now();
        assert!(futures::poll!(inputs.next()).is_pending());
        tokio::time::advance(Duration::from_millis(249)).await;
        assert!(futures::poll!(inputs.next()).is_pending());
        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(matches!(
            futures::poll!(inputs.next()),
            Poll::Ready(Some(Err(AppendInputStreamError::FrameTimeout {
                buffered_bytes: 2
            })))
        ));
        assert_eq!(armed_at.elapsed(), Duration::from_millis(250));

        // `Some(Duration::MAX)` saturates without panicking and allows long stalled frames.
        let frame = make_append_frame(b"max-duration");
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(
            rx,
            Some(S2sAppendTimeouts::default().with_frame(Some(Duration::MAX))),
        )
        .await;

        tx.unbounded_send(Ok(frame.slice(..3))).unwrap();
        assert!(futures::poll!(inputs.next()).is_pending());
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(futures::poll!(inputs.next()).is_pending());

        tx.unbounded_send(Ok(frame.slice(3..))).unwrap();
        let Poll::Ready(Some(Ok(decoded))) = futures::poll!(inputs.next()) else {
            panic!("expected decoded frame");
        };
        assert_eq!(single_record_body(decoded), b"max-duration");

        // `Some(Duration::ZERO)`: immediate timeout on `Pending`, but queued data / EOF / errors
        // win.
        let zero = S2sAppendTimeouts::default()
            .with_frame(Some(Duration::ZERO))
            .with_idle(Some(Duration::ZERO));

        let mut inputs =
            s2s_append_stream_from(stream::pending::<Result<Bytes, io::Error>>(), Some(zero)).await;
        assert!(matches!(
            futures::poll!(inputs.next()),
            Poll::Ready(Some(Err(AppendInputStreamError::IdleTimeout)))
        ));

        let stalled_partial =
            stream::once(async { Ok::<_, io::Error>(Bytes::from_static(&[0, 0, 5])) })
                .chain(stream::pending());
        let mut inputs = s2s_append_stream_from(stalled_partial, Some(zero)).await;
        assert!(matches!(
            futures::poll!(inputs.next()),
            Poll::Ready(Some(Err(AppendInputStreamError::FrameTimeout {
                buffered_bytes: 3
            })))
        ));

        let frame = make_append_frame(b"zero-queued");
        let queued_chunks = stream::iter(vec![Ok(frame.slice(..3)), Ok(frame.slice(3..))]);
        let mut inputs = s2s_append_stream_from(queued_chunks, Some(zero)).await;
        let Poll::Ready(Some(Ok(decoded))) = futures::poll!(inputs.next()) else {
            panic!("queued fragmented frame must succeed under zero timeout");
        };
        assert_eq!(single_record_body(decoded), b"zero-queued");
        assert!(matches!(futures::poll!(inputs.next()), Poll::Ready(None)));

        let queued_eof = stream::iter(vec![Ok(Bytes::from_static(&[0, 0, 5]))]);
        let mut inputs = s2s_append_stream_from(queued_eof, Some(zero)).await;
        assert!(matches!(
            futures::poll!(inputs.next()),
            Poll::Ready(Some(Err(AppendInputStreamError::FrameDecode(ref e))))
                if e.kind() == io::ErrorKind::UnexpectedEof
        ));

        let queued_err = stream::iter(vec![
            Ok(Bytes::from_static(&[0, 0, 5])),
            Err(io::Error::new(io::ErrorKind::ConnectionReset, "reset")),
        ]);
        let mut inputs = s2s_append_stream_from(queued_err, Some(zero)).await;
        let Poll::Ready(Some(Err(err))) = futures::poll!(inputs.next()) else {
            panic!("queued transport error must beat zero timeout");
        };
        assert_wraps_axum_error(err);
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_body_ready_takes_precedence_over_expired_deadline() {
        let timeouts = Some(S2sAppendTimeouts::default().with_frame(Some(Duration::from_secs(5))));

        // Multi-chunk remainder queued after deadline elapses while consumer isn't polling.
        let frame = make_append_frame(b"queued-after-expiry");
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(rx, timeouts).await;

        tx.unbounded_send(Ok(frame.slice(..3))).unwrap();
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_secs(6)).await;
        for piece in frame[3..].chunks(4) {
            tx.unbounded_send(Ok(Bytes::copy_from_slice(piece)))
                .unwrap();
        }
        let Poll::Ready(Some(Ok(decoded))) = futures::poll!(inputs.next()) else {
            panic!("already-queued remainder must beat expired frame deadline");
        };
        assert_eq!(single_record_body(decoded), b"queued-after-expiry");

        // Queued truncated EOF after deadline elapses still yields UnexpectedEof, not FrameTimeout.
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(rx, timeouts).await;

        tx.unbounded_send(Ok(Bytes::from_static(&[0, 0, 5])))
            .unwrap();
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_secs(6)).await;
        drop(tx);
        assert!(matches!(
            futures::poll!(inputs.next()),
            Poll::Ready(Some(Err(AppendInputStreamError::FrameDecode(ref e))))
                if e.kind() == io::ErrorKind::UnexpectedEof
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn s2s_append_extractor_multi_frame_deadline_reset_and_backpressure() {
        let f0 = make_append_frame(b"first");
        let f1 = make_append_frame(b"second");
        let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
        let mut inputs = s2s_append_stream_from(
            rx,
            Some(S2sAppendTimeouts::default().with_frame(Some(Duration::from_secs(5)))),
        )
        .await;

        // Frame 0 takes 4s to complete, and its final chunk carries a trailing prefix of Frame 1.
        tx.unbounded_send(Ok(f0.slice(..3))).unwrap();
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_secs(4)).await;
        let mut rest_and_prefix = Vec::from(&f0[3..]);
        rest_and_prefix.extend_from_slice(&f1[..3]);
        tx.unbounded_send(Ok(Bytes::from(rest_and_prefix))).unwrap();
        let Poll::Ready(Some(Ok(first))) = futures::poll!(inputs.next()) else {
            panic!("expected first frame");
        };
        assert_eq!(single_record_body(first), b"first");

        // Consumer backpressure (> 5s pause) before polling Frame 1 must not expire its budget;
        // once polled, Frame 1 gets a fresh 5s window (completing after 4s) and carries a stalled
        // trailing prefix of Frame 2.
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_secs(4)).await;
        assert!(futures::poll!(inputs.next()).is_pending());

        let mut rest_and_stalled = Vec::from(&f1[3..]);
        rest_and_stalled.extend_from_slice(&[0, 0, 2]);
        tx.unbounded_send(Ok(Bytes::from(rest_and_stalled)))
            .unwrap();
        let Poll::Ready(Some(Ok(second))) = futures::poll!(inputs.next()) else {
            panic!("expected second frame");
        };
        assert_eq!(single_record_body(second), b"second");

        // Stalled trailing prefix of Frame 2 times out at exact 5s after polling begins.
        tokio::time::advance(Duration::from_secs(10)).await;
        let armed_at = Instant::now();
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_millis(4_999)).await;
        assert!(futures::poll!(inputs.next()).is_pending());

        tokio::time::advance(Duration::from_millis(1)).await;
        assert!(matches!(
            futures::poll!(inputs.next()),
            Poll::Ready(Some(Err(AppendInputStreamError::FrameTimeout {
                buffered_bytes: 3
            })))
        ));
        assert_eq!(armed_at.elapsed(), Duration::from_secs(5));
    }
}
