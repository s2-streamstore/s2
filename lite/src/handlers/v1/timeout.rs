use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    extract::{FromRequest, FromRequestParts, MatchedPath, NestedPath, Query, Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http::{HeaderMap, Method, Uri, request::Parts};
use s2_api::v1::{
    error::{ErrorCode, ErrorInfo, ErrorResponse, StandardError},
    stream::extract::S2sAppendTimeouts,
};

use super::MAX_UNARY_READ_WAIT;
use crate::http_trace::ResponseError;

pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_APPEND_SESSION_FRAME_TIMEOUT: Duration = Duration::from_secs(10);

/// Timeout configuration for v1 HTTP handlers and streaming sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandlerTimeouts {
    /// Base timeout for unary `/v1` requests, streaming session setup, S2S append
    /// batch acknowledgments, and streaming read DB catch-up batches.
    ///
    /// Unary long-poll reads automatically extend this by `min(wait, 60s)`.
    /// `None` disables request and session processing timeouts.
    pub request: Option<Duration>,
    /// Maximum total time allowed to complete a partial S2S append frame once its
    /// first byte is buffered. `None` disables.
    pub append_session_frame: Option<Duration>,
    /// Maximum idle time allowed at a frame boundary on an S2S append session.
    /// `None` disables.
    pub append_session_idle: Option<Duration>,
}

impl Default for HandlerTimeouts {
    fn default() -> Self {
        Self {
            request: Some(DEFAULT_REQUEST_TIMEOUT),
            append_session_frame: Some(DEFAULT_APPEND_SESSION_FRAME_TIMEOUT),
            append_session_idle: None,
        }
    }
}

impl HandlerTimeouts {
    pub const fn disabled() -> Self {
        Self {
            request: None,
            append_session_frame: None,
            append_session_idle: None,
        }
    }

    pub fn s2s_append(self) -> S2sAppendTimeouts {
        S2sAppendTimeouts::default()
            .with_frame(self.append_session_frame)
            .with_idle(self.append_session_idle)
    }
}

#[derive(Clone, Debug)]
struct BodyReadTracker(Arc<AtomicBool>);

impl BodyReadTracker {
    fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    fn set(&self, reading: bool) {
        self.0.store(reading, Ordering::Relaxed);
    }

    fn is_reading(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// Wrapper extractor that marks the active request as reading its HTTP body so a
/// timeout while awaiting client bytes is reported as `408 request_timeout`
/// rather than `504 upstream_timeout`.
pub(crate) struct RequestBody<T>(pub T);

impl<S, T> FromRequest<S> for RequestBody<T>
where
    S: Send + Sync,
    T: FromRequest<S>,
{
    type Rejection = T::Rejection;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let tracker = req.extensions().get::<BodyReadTracker>().cloned();
        if let Some(tracker) = &tracker {
            tracker.set(true);
        }
        let result = T::from_request(req, state).await;
        if let Some(tracker) = &tracker {
            tracker.set(false);
        }
        result.map(Self)
    }
}

/// Per-request timeout propagated to data-plane handlers for S2S append batch
/// acknowledgments and streaming read DB catch-up batches.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RequestTimeout(pub Option<Duration>);

impl<S: Send + Sync> FromRequestParts<S> for RequestTimeout {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<Self>()
            .copied()
            .unwrap_or(Self(Some(DEFAULT_REQUEST_TIMEOUT))))
    }
}

pub(crate) async fn timeout_middleware(
    State(timeouts): State<HandlerTimeouts>,
    mut req: Request,
    next: Next,
) -> Response {
    let route_path = matched_route_path(&req);
    let is_read_route = route_path == Some(super::paths::streams::records::READ);
    let is_append_route = route_path == Some(super::paths::streams::records::APPEND);
    let is_s2s = is_s2s_request(req.headers());
    let is_read_method = req.method() == Method::GET || req.method() == Method::HEAD;
    let is_s2s_append = is_append_route && req.method() == Method::POST && is_s2s;
    let has_unary_body =
        !is_s2s_append && matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH);

    if is_read_route || is_append_route {
        req.extensions_mut()
            .insert(RequestTimeout(timeouts.request));
        if is_s2s_append && req.extensions().get::<S2sAppendTimeouts>().is_none() {
            req.extensions_mut().insert(timeouts.s2s_append());
        }
    }

    let Some(base) = timeouts.request else {
        return next.run(req).await;
    };

    let timeout = effective_request_timeout(
        is_read_route,
        is_read_method,
        is_s2s,
        req.headers(),
        req.uri(),
        base,
    );
    let body_tracker = has_unary_body.then(|| {
        let tracker = BodyReadTracker::new();
        req.extensions_mut().insert(tracker.clone());
        tracker
    });

    match tokio::time::timeout(timeout, next.run(req)).await {
        Ok(response) => response,
        Err(_) => {
            let code = if body_tracker
                .as_ref()
                .is_some_and(BodyReadTracker::is_reading)
            {
                ErrorCode::RequestTimeout
            } else {
                ErrorCode::UpstreamTimeout
            };
            timeout_response(code)
        }
    }
}

fn matched_route_path(req: &Request) -> Option<&str> {
    let matched = req.extensions().get::<MatchedPath>()?.as_str();
    Some(match req.extensions().get::<NestedPath>() {
        Some(nested) => matched.strip_prefix(nested.as_str()).unwrap_or(matched),
        None => matched,
    })
}

fn effective_request_timeout(
    is_read_route: bool,
    is_read_method: bool,
    is_s2s: bool,
    headers: &HeaderMap,
    uri: &Uri,
    base: Duration,
) -> Duration {
    if is_read_route
        && is_read_method
        && !is_s2s
        && !is_event_stream(headers)
        && let Ok(Query(end)) = Query::<s2_api::v1::stream::ReadEnd>::try_from_uri(uri)
        && let Some(wait) = end.wait
    {
        base.saturating_add(Duration::from_secs(u64::from(wait)).min(MAX_UNARY_READ_WAIT))
    } else {
        base
    }
}

fn is_s2s_request(headers: &HeaderMap) -> bool {
    s2_api::mime::content_type(headers)
        .as_ref()
        .is_some_and(s2_api::mime::is_s2s_proto)
}

fn is_event_stream(headers: &HeaderMap) -> bool {
    s2_api::mime::accept(headers)
        .as_ref()
        .is_some_and(s2_api::mime::is_event_stream)
}

fn timeout_response(code: ErrorCode) -> Response {
    let mut response = ErrorResponse::Standard(StandardError {
        status: code.status(),
        info: ErrorInfo {
            code,
            message: "Request timed out".to_owned(),
        },
    })
    .into_response();
    let log_message = match code {
        ErrorCode::RequestTimeout => "client request body timed out",
        ErrorCode::UpstreamTimeout => "upstream request timed out",
        _ => "request timed out",
    };
    response.extensions_mut().insert(ResponseError {
        code: code.as_str(),
        message: log_message.to_owned(),
    });
    response
}

#[cfg(test)]
mod tests {
    use axum::body::Body;
    use bytes::{Bytes, BytesMut};
    use bytesize::ByteSize;
    use futures::StreamExt as _;
    use http::{HeaderName, StatusCode, header};
    use s2_api::v1::stream::{
        proto,
        s2s::{CompressionAlgorithm, FrameDecoder, SessionMessage},
    };
    use s2_common::{
        basin::BasinName,
        config::{BasinConfig, OptionalStreamConfig},
        record::{Metered, Record},
        resources::ProvisionMode,
        stream::{AppendInput, AppendRecord, AppendRecordParts, StreamName},
    };
    use slatedb::{
        Db,
        config::{FlushOptions, FlushType, Settings},
        object_store::{
            memory::InMemory,
            throttle::{ThrottleConfig, ThrottledStore},
        },
    };
    use tokio::time::Instant;
    use tokio_util::codec::Decoder as _;
    use tower::ServiceExt as _;

    use super::*;
    use crate::backend::Backend;

    async fn setup_app(
        timeouts: HandlerTimeouts,
        flush_interval: Option<Duration>,
        append_inflight_bytes: ByteSize,
    ) -> (axum::Router, Backend, Db) {
        let store = Arc::new(InMemory::new());
        let db = Db::builder(format!("/tmp/timeout-test-{}", uuid::Uuid::new_v4()), store)
            .with_settings(Settings {
                flush_interval,
                ..Default::default()
            })
            .build()
            .await
            .expect("build db");
        let backend = Backend::new(db.clone(), append_inflight_bytes);
        let app = crate::handlers::router(timeouts).with_state(backend.clone());
        (app, backend, db)
    }

    async fn seed_basin_and_stream(
        backend: &Backend,
        db: &Db,
        basin: &str,
        stream: &str,
        basin_config: BasinConfig,
    ) {
        let basin: BasinName = basin.parse().unwrap();
        let stream: StreamName = stream.parse().unwrap();
        let task = tokio::spawn({
            let backend = backend.clone();
            async move {
                backend
                    .provision_basin(basin.clone(), basin_config, ProvisionMode::Ensure)
                    .await
                    .expect("provision basin");
                backend
                    .provision_stream(
                        basin,
                        stream,
                        OptionalStreamConfig::default(),
                        ProvisionMode::Ensure,
                    )
                    .await
                    .expect("provision stream");
            }
        });
        while !task.is_finished() {
            db.flush().await.expect("flush db");
            tokio::task::yield_now().await;
        }
        task.await.expect("seed task");
    }

    async fn response_json(resp: Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("read body");
        serde_json::from_slice(&bytes).expect("parse json")
    }

    fn s2s_append_frame(body: &[u8]) -> Bytes {
        let input = proto::AppendInput {
            records: vec![proto::AppendRecord {
                timestamp: None,
                headers: vec![],
                body: Bytes::copy_from_slice(body),
            }],
            match_seq_num: None,
            fencing_token: None,
        };
        SessionMessage::regular(CompressionAlgorithm::None, &input)
            .expect("encode s2s frame")
            .encode()
    }

    fn decode_s2s_frames(body: Bytes) -> Vec<SessionMessage> {
        let mut buf = BytesMut::from(body.as_ref());
        let mut out = Vec::new();
        while let Some(msg) = FrameDecoder.decode(&mut buf).expect("decode s2s frame") {
            out.push(msg);
        }
        assert!(buf.is_empty(), "trailing undecoded s2s bytes");
        out
    }

    async fn assert_times_out_at(
        app: &axum::Router,
        req: Request,
        expected_delay: Duration,
        expected_status: StatusCode,
        expected_code: &str,
    ) -> Response {
        let mut fut = std::pin::pin!(app.clone().oneshot(req));
        tokio::time::advance(expected_delay - Duration::from_millis(1)).await;
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut fut)
                .await
                .is_err(),
            "request completed before {expected_delay:?}"
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        let resp = fut.await.expect("service infallible");
        assert_eq!(resp.status(), expected_status);
        let (parts, body) = resp.into_parts();
        let bytes = axum::body::to_bytes(body, usize::MAX)
            .await
            .expect("read error body");
        let json: serde_json::Value = serde_json::from_slice(&bytes).expect("parse error json");
        assert_eq!(
            json,
            serde_json::json!({
                "code": expected_code,
                "message": "Request timed out",
            })
        );
        Response::from_parts(parts, Body::from(bytes))
    }

    #[test]
    fn effective_timeout_adjusts_only_for_unary_reads() {
        let base = Duration::from_secs(10);
        let compute =
            |is_read_route: bool, method: Method, query: &str, hdr: Option<(HeaderName, &str)>| {
                let mut b = Request::builder()
                    .method(method)
                    .uri(format!("/streams/s/records?{query}"));
                if let Some((k, v)) = hdr {
                    b = b.header(k, v);
                }
                let req = b.body(Body::empty()).unwrap();
                effective_request_timeout(
                    is_read_route,
                    req.method() == Method::GET || req.method() == Method::HEAD,
                    is_s2s_request(req.headers()),
                    req.headers(),
                    req.uri(),
                    base,
                )
            };

        assert_eq!(
            compute(true, Method::GET, "wait=25", None),
            Duration::from_secs(35)
        );
        assert_eq!(
            compute(true, Method::GET, "seq_num=0&wait=%33%30", None),
            Duration::from_secs(40)
        );
        assert_eq!(
            compute(true, Method::GET, "wait=120", None),
            Duration::from_secs(70)
        );
        assert_eq!(
            compute(true, Method::HEAD, "wait=20", None),
            Duration::from_secs(30)
        );
        assert_eq!(
            compute(
                true,
                Method::GET,
                "wait=30",
                Some((header::ACCEPT, "text/event-stream")),
            ),
            base
        );
        assert_eq!(
            compute(
                true,
                Method::GET,
                "wait=30",
                Some((header::CONTENT_TYPE, "s2s/proto")),
            ),
            base
        );
        assert_eq!(compute(true, Method::POST, "wait=30", None), base);
        assert_eq!(compute(false, Method::GET, "wait=30", None), base);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn slow_request_body_returns_408_and_preserves_cors() {
        let base = Duration::from_secs(2);
        let (app, backend, db) = setup_app(
            HandlerTimeouts {
                request: Some(base),
                ..HandlerTimeouts::default()
            },
            None,
            ByteSize::mib(10),
        )
        .await;
        seed_basin_and_stream(&backend, &db, "slow-body", "s", BasinConfig::default()).await;
        let app = app.layer(tower_http::cors::CorsLayer::very_permissive());

        let stalled = |prefix: &'static [u8]| {
            Body::from_stream(
                futures::stream::once(async move {
                    Ok::<_, std::io::Error>(Bytes::from_static(prefix))
                })
                .chain(futures::stream::pending()),
            )
        };

        let cases = [
            Request::builder()
                .method(Method::POST)
                .uri("/v1/basins")
                .header(header::ORIGIN, "https://example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(stalled(b"{"))
                .unwrap(),
            Request::builder()
                .method(Method::PUT)
                .uri("/v1/basins/slow-ensure")
                .header(header::ORIGIN, "https://example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .body(stalled(b"{"))
                .unwrap(),
            Request::builder()
                .method(Method::POST)
                .uri("/v1/basins")
                .header(header::ORIGIN, "https://example.com")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_ENCODING, "zstd")
                // Valid RFC 8878 zstd frame magic + descriptor header, then stall mid-frame.
                .body(stalled(&[0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00]))
                .unwrap(),
            Request::builder()
                .method(Method::POST)
                .uri("/v1/streams/s/records")
                .header(header::ORIGIN, "https://example.com")
                .header("s2-basin", "slow-body")
                .header(header::CONTENT_TYPE, "application/json")
                .body(stalled(b"{"))
                .unwrap(),
        ];

        for req in cases {
            let resp = assert_times_out_at(
                &app,
                req,
                base,
                StatusCode::REQUEST_TIMEOUT,
                "request_timeout",
            )
            .await;
            assert!(
                resp.headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
                "CORS headers must wrap timeout responses"
            );
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn slow_backend_returns_504_and_disabled_timeout_does_not_abort() {
        let base = Duration::from_secs(2);
        // `flush_interval: None` blocks durable commits until `db.flush()` is called.
        let (app, backend, db) = setup_app(
            HandlerTimeouts {
                request: Some(base),
                ..HandlerTimeouts::default()
            },
            None,
            ByteSize::mib(10),
        )
        .await;
        seed_basin_and_stream(
            &backend,
            &db,
            "slow-backend",
            "s",
            BasinConfig {
                create_stream_on_append: true,
                ..Default::default()
            },
        )
        .await;

        let reqs = [
            Request::builder()
                .method(Method::POST)
                .uri("/v1/basins")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"basin":"blocked-basin"}"#))
                .unwrap(),
            Request::builder()
                .method(Method::POST)
                .uri("/v1/streams/s/records")
                .header("s2-basin", "slow-backend")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"records":[{"body":"hello"}]}"#))
                .unwrap(),
            // S2S append setup blocking on auto-create / durability returns 504 (not 408).
            Request::builder()
                .method(Method::POST)
                .uri("/v1/streams/missing-stream/records")
                .header("s2-basin", "slow-backend")
                .header(header::CONTENT_TYPE, "s2s/proto")
                .body(Body::empty())
                .unwrap(),
        ];

        for req in reqs {
            assert_times_out_at(
                &app,
                req,
                base,
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
            )
            .await;
        }

        // Disabled request timeout lets a long-blocked request finish once storage flushes.
        let disabled_app = crate::handlers::router(HandlerTimeouts::disabled()).with_state(backend);
        let req = Request::builder()
            .method(Method::POST)
            .uri("/v1/basins")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"basin":"eventual-basin"}"#))
            .unwrap();
        let mut fut = std::pin::pin!(disabled_app.oneshot(req));
        tokio::time::advance(Duration::from_secs(3600)).await;
        assert!(
            tokio::time::timeout(Duration::ZERO, &mut fut)
                .await
                .is_err()
        );
        db.flush().await.expect("flush db");
        assert_eq!(fut.await.unwrap().status(), StatusCode::CREATED);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn unary_long_poll_read_extends_and_caps_timeout() {
        let base = Duration::from_secs(2);
        let (app, backend, db) = setup_app(
            HandlerTimeouts {
                request: Some(base),
                ..HandlerTimeouts::default()
            },
            None,
            ByteSize::mib(10),
        )
        .await;
        seed_basin_and_stream(
            &backend,
            &db,
            "long-poll",
            "s",
            BasinConfig {
                create_stream_on_read: true,
                ..Default::default()
            },
        )
        .await;

        // Healthy unary long polls (including percent-encoded `wait`) outlive `base` (2s) up to
        // the 60s wait cap.
        for (wait_param, expected_elapsed) in [("15", 15), ("%31%35", 15), ("120", 60)] {
            let started = Instant::now();
            let req = Request::builder()
                .method(Method::GET)
                .uri(format!("/v1/streams/s/records?seq_num=0&wait={wait_param}"))
                .header("s2-basin", "long-poll")
                .body(Body::empty())
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            assert_eq!(started.elapsed(), Duration::from_secs(expected_elapsed));
            let json = response_json(resp).await;
            assert_eq!(json["records"], serde_json::json!([]));
            assert_eq!(json["tail"]["seq_num"], 0);
        }

        // A stalled unary long poll with wait=120 times out at base + 60s = 62s (not 2s or 122s).
        let stalled = Request::builder()
            .method(Method::GET)
            .uri("/v1/streams/missing/records?seq_num=0&wait=120")
            .header("s2-basin", "long-poll")
            .body(Body::empty())
            .unwrap();
        assert_times_out_at(
            &app,
            stalled,
            base + MAX_UNARY_READ_WAIT,
            StatusCode::GATEWAY_TIMEOUT,
            "upstream_timeout",
        )
        .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn streaming_read_setup_uses_base_timeout_and_live_stream_outlives_it() {
        let base = Duration::from_secs(2);
        let (app, backend, db) = setup_app(
            HandlerTimeouts {
                request: Some(base),
                ..HandlerTimeouts::default()
            },
            None,
            ByteSize::mib(10),
        )
        .await;
        seed_basin_and_stream(
            &backend,
            &db,
            "stream-read",
            "existing",
            BasinConfig {
                create_stream_on_read: true,
                ..Default::default()
            },
        )
        .await;

        // 1. Established SSE stream runs the full wait=10s (5x base) and terminates cleanly.
        let started = Instant::now();
        let sse_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/streams/existing/records?seq_num=0&wait=10")
                    .header("s2-basin", "stream-read")
                    .header(header::ACCEPT, "text/event-stream")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), StatusCode::OK);
        let sse_body = axum::body::to_bytes(sse_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(10));
        let sse_text = std::str::from_utf8(&sse_body).unwrap();
        assert!(sse_text.contains("data: [DONE]"), "got: {sse_text}");
        assert!(!sse_text.contains("event: error"), "got: {sse_text}");

        // 2. Established S2S stream runs the full wait=10s (5x base) with only Regular frames.
        let started = Instant::now();
        let s2s_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/streams/existing/records?seq_num=0&wait=10")
                    .header("s2-basin", "stream-read")
                    .header(header::CONTENT_TYPE, "s2s/proto")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(s2s_resp.status(), StatusCode::OK);
        let s2s_body = axum::body::to_bytes(s2s_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(10));
        let frames = decode_s2s_frames(s2s_body);
        assert!(!frames.is_empty());
        assert!(
            frames
                .iter()
                .all(|f| matches!(f, SessionMessage::Regular(_))),
            "expected only regular frames, got {frames:?}"
        );

        // 3. Setup stalls on missing stream auto-create -> times out at base (2s), NOT 2s + 30s.
        for (hdr_name, hdr_val) in [
            (header::ACCEPT, "text/event-stream"),
            (header::CONTENT_TYPE, "s2s/proto"),
        ] {
            let req = Request::builder()
                .method(Method::GET)
                .uri("/v1/streams/missing/records?seq_num=0&wait=30")
                .header("s2-basin", "stream-read")
                .header(hdr_name, hdr_val)
                .body(Body::empty())
                .unwrap();
            assert_times_out_at(
                &app,
                req,
                base,
                StatusCode::GATEWAY_TIMEOUT,
                "upstream_timeout",
            )
            .await;
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn s2s_append_frame_idle_durability_and_admission_timeouts() {
        let s2s_post = |basin: &str, stream: &str, body: Body| {
            Request::builder()
                .method(Method::POST)
                .uri(format!("/v1/streams/{stream}/records"))
                .header("s2-basin", basin)
                .header(header::CONTENT_TYPE, "s2s/proto")
                .body(body)
                .unwrap()
        };

        // 1. Frame timeout via HandlerTimeouts (no per-request extension).
        let (app, backend, db) = setup_app(
            HandlerTimeouts {
                request: Some(Duration::from_secs(5)),
                append_session_frame: Some(Duration::from_secs(1)),
                append_session_idle: None,
            },
            None,
            ByteSize::mib(10),
        )
        .await;
        seed_basin_and_stream(&backend, &db, "s2s-frame", "s", BasinConfig::default()).await;

        let started = Instant::now();
        let body_stream =
            futures::stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(&[0, 0, 5, 0]))])
                .chain(futures::stream::pending());
        let resp = app
            .oneshot(s2s_post("s2s-frame", "s", Body::from_stream(body_stream)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        let [SessionMessage::Terminal(term)]: [_; 1] = decode_s2s_frames(body).try_into().unwrap()
        else {
            panic!("expected terminal frame timeout");
        };
        assert_eq!(term.status, StatusCode::REQUEST_TIMEOUT.as_u16());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&term.body).unwrap()["code"],
            "request_timeout"
        );

        // 2. Opt-in idle timeout via HandlerTimeouts (no per-request extension).
        let (app, backend, db) = setup_app(
            HandlerTimeouts {
                request: Some(Duration::from_secs(5)),
                append_session_frame: Some(Duration::from_secs(5)),
                append_session_idle: Some(Duration::from_secs(2)),
            },
            Some(Duration::from_millis(5)),
            ByteSize::mib(10),
        )
        .await;
        seed_basin_and_stream(&backend, &db, "s2s-idle", "s", BasinConfig::default()).await;

        let started = Instant::now();
        let body_stream = futures::stream::iter([Ok::<_, std::io::Error>(s2s_append_frame(b"ok"))])
            .chain(futures::stream::pending());
        let resp = app
            .oneshot(s2s_post("s2s-idle", "s", Body::from_stream(body_stream)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert!(
            started.elapsed() >= Duration::from_secs(2)
                && started.elapsed() < Duration::from_secs(3),
            "unexpected elapsed: {:?}",
            started.elapsed()
        );
        let [SessionMessage::Regular(_), SessionMessage::Terminal(term)]: [_; 2] =
            decode_s2s_frames(body).try_into().unwrap()
        else {
            panic!("expected ack + terminal idle timeout");
        };
        assert_eq!(term.status, StatusCode::REQUEST_TIMEOUT.as_u16());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&term.body).unwrap()["code"],
            "request_timeout"
        );

        // 3. Default `append_session_idle: None` + idle gap >> `request` timeout succeeds.
        let (app, backend, db) = setup_app(
            HandlerTimeouts {
                request: Some(Duration::from_secs(1)),
                append_session_frame: Some(Duration::from_secs(5)),
                append_session_idle: None,
            },
            Some(Duration::from_millis(5)),
            ByteSize::mib(10),
        )
        .await;
        seed_basin_and_stream(&backend, &db, "s2s-idle-ok", "s", BasinConfig::default()).await;

        let body_stream = async_stream::stream! {
            yield Ok::<_, std::io::Error>(s2s_append_frame(b"first"));
            tokio::time::sleep(Duration::from_secs(30)).await;
            yield Ok::<_, std::io::Error>(s2s_append_frame(b"second"));
        };
        let resp = app
            .oneshot(s2s_post("s2s-idle-ok", "s", Body::from_stream(body_stream)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let frames = decode_s2s_frames(body);
        assert_eq!(frames.len(), 2);
        assert!(
            frames
                .iter()
                .all(|f| matches!(f, SessionMessage::Regular(_)))
        );

        // 4. Stalled WAL durability on S2S append batch emits 504 upstream_timeout at exact bound.
        let (app, backend, db) = setup_app(
            HandlerTimeouts {
                request: Some(Duration::from_secs(2)),
                append_session_frame: Some(Duration::from_secs(5)),
                append_session_idle: None,
            },
            None,
            ByteSize::mib(10),
        )
        .await;
        seed_basin_and_stream(&backend, &db, "s2s-durability", "s", BasinConfig::default()).await;

        let started = Instant::now();
        let body_stream =
            futures::stream::iter([Ok::<_, std::io::Error>(s2s_append_frame(b"stalled"))])
                .chain(futures::stream::pending());
        let resp = app
            .oneshot(s2s_post(
                "s2s-durability",
                "s",
                Body::from_stream(body_stream),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        let [SessionMessage::Terminal(term)]: [_; 1] = decode_s2s_frames(body).try_into().unwrap()
        else {
            panic!("expected terminal upstream_timeout");
        };
        assert_eq!(term.status, StatusCode::GATEWAY_TIMEOUT.as_u16());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&term.body).unwrap()["code"],
            "upstream_timeout"
        );

        // 5. A timed-out append keeps its admission bytes reserved until durability completes,
        // blocking a second 900 KiB session on `s2` with 504 upstream_timeout before submission,
        // and releases capacity once flushed.
        let (app, backend, db) = setup_app(
            HandlerTimeouts {
                request: Some(Duration::from_secs(2)),
                append_session_frame: Some(Duration::from_secs(5)),
                append_session_idle: None,
            },
            None,
            // Clamped to RECORD_BATCH_MAX (1 MiB) inside Backend::new.
            ByteSize::mib(1),
        )
        .await;
        seed_basin_and_stream(&backend, &db, "s2s-admit", "s", BasinConfig::default()).await;
        seed_basin_and_stream(&backend, &db, "s2s-admit", "s2", BasinConfig::default()).await;

        let basin: BasinName = "s2s-admit".parse().unwrap();
        let s1: StreamName = "s".parse().unwrap();
        let s2: StreamName = "s2".parse().unwrap();
        // Warm both streamers while DB is durable so neither init blocks on the unflushed write.
        let _s1_warm = backend
            .open_for_append(&basin, &s1, None, OptionalStreamConfig::default())
            .await
            .unwrap();
        let _s2_warm = backend
            .open_for_append(&basin, &s2, None, OptionalStreamConfig::default())
            .await
            .unwrap();

        let big_payload = vec![b'x'; 900 * 1024];
        let unary_big_body = format!(
            r#"{{"records":[{{"body":"{}"}}]}}"#,
            std::str::from_utf8(&big_payload).unwrap()
        );
        // Unary append on `s` acquires 900 KiB, submits to streamer, and times out at 2s while
        // durability is stalled — its semaphore permit must stay held by the streamer.
        assert_times_out_at(
            &app,
            Request::builder()
                .method(Method::POST)
                .uri("/v1/streams/s/records")
                .header("s2-basin", "s2s-admit")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(unary_big_body))
                .unwrap(),
            Duration::from_secs(2),
            StatusCode::GATEWAY_TIMEOUT,
            "upstream_timeout",
        )
        .await;

        // Second 900 KiB S2S session on `s2` must block on admission and time out at 2s.
        let started = Instant::now();
        let body_stream =
            futures::stream::iter([Ok::<_, std::io::Error>(s2s_append_frame(&big_payload))])
                .chain(futures::stream::pending());
        let resp = app
            .clone()
            .oneshot(s2s_post("s2s-admit", "s2", Body::from_stream(body_stream)))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        let [SessionMessage::Terminal(term)]: [_; 1] = decode_s2s_frames(body).try_into().unwrap()
        else {
            panic!("expected terminal upstream_timeout on blocked admission");
        };
        assert_eq!(term.status, StatusCode::GATEWAY_TIMEOUT.as_u16());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&term.body).unwrap()["code"],
            "upstream_timeout"
        );

        // Flush `s`'s pending write: `s` reaches seq 1, `s2` stays at seq 0 (proving `s2` never
        // got past admission), and the released 900 KiB permit allows a subsequent append on `s2`.
        db.flush().await.expect("flush db");
        let s1_tail = backend
            .open_for_check_tail(&basin, &s1, OptionalStreamConfig::default())
            .await
            .unwrap()
            .check_tail()
            .await
            .unwrap();
        assert_eq!(s1_tail.seq_num, 1);
        let s2_tail = backend
            .open_for_check_tail(&basin, &s2, OptionalStreamConfig::default())
            .await
            .unwrap()
            .check_tail()
            .await
            .unwrap();
        assert_eq!(s2_tail.seq_num, 0);

        let rec = AppendRecord::try_from(AppendRecordParts {
            timestamp: None,
            record: Metered::from(
                Record::try_from_parts(vec![], Bytes::from(big_payload)).unwrap(),
            ),
        })
        .unwrap();
        let follow_up = tokio::spawn({
            let backend = backend.clone();
            async move {
                backend
                    .open_for_append(&basin, &s2, None, OptionalStreamConfig::default())
                    .await
                    .unwrap()
                    .append(AppendInput {
                        records: vec![rec].try_into().unwrap(),
                        match_seq_num: None,
                        fencing_token: None,
                    })
                    .await
                    .expect("released permit allows follow-up append")
            }
        });
        while !follow_up.is_finished() {
            db.flush().await.expect("flush db");
            tokio::task::yield_now().await;
        }
        assert_eq!(follow_up.await.unwrap().end.seq_num, 1);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn streaming_read_db_catchup_timeout_emits_504_on_sse_and_s2s() {
        let store = Arc::new(ThrottledStore::new(
            InMemory::new(),
            ThrottleConfig::default(),
        ));
        let db_path = format!("/tmp/timeout-read-catchup-{}", uuid::Uuid::new_v4());

        // Seed a record and flush it out to L0 SSTs, then reopen with block cache disabled so
        // DbScan must fetch from object storage.
        let seed_db = Db::builder(db_path.clone(), store.clone())
            .with_settings(Settings {
                flush_interval: Some(Duration::from_millis(5)),
                ..Default::default()
            })
            .build()
            .await
            .expect("build seed db");
        let seed_backend = Backend::new(seed_db.clone(), ByteSize::mib(10));
        seed_basin_and_stream(
            &seed_backend,
            &seed_db,
            "catchup-timeout",
            "s",
            BasinConfig::default(),
        )
        .await;
        let basin: BasinName = "catchup-timeout".parse().unwrap();
        let stream: StreamName = "s".parse().unwrap();
        let rec = AppendRecord::try_from(AppendRecordParts {
            timestamp: None,
            record: Metered::from(
                Record::try_from_parts(vec![], Bytes::from_static(b"stored-in-sst")).unwrap(),
            ),
        })
        .unwrap();
        seed_backend
            .open_for_append(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .append(AppendInput {
                records: vec![rec].try_into().unwrap(),
                match_seq_num: None,
                fencing_token: None,
            })
            .await
            .unwrap();
        seed_db
            .flush_with_options(FlushOptions {
                flush_type: FlushType::MemTable,
            })
            .await
            .expect("flush memtable to L0");
        seed_db.close().await.expect("close seed db");

        let db = Db::builder(db_path, store.clone())
            .with_db_cache_disabled()
            .with_settings(Settings {
                flush_interval: None,
                ..Default::default()
            })
            .build()
            .await
            .expect("reopen db");
        let backend = Backend::new(db.clone(), ByteSize::mib(10));
        let tail = backend
            .open_for_check_tail(&basin, &stream, OptionalStreamConfig::default())
            .await
            .unwrap()
            .check_tail()
            .await
            .unwrap();
        assert_eq!(tail.seq_num, 1);

        let app = crate::handlers::router(HandlerTimeouts {
            request: Some(Duration::from_secs(2)),
            ..HandlerTimeouts::default()
        })
        .with_state(backend);

        store.config_mut(|cfg| {
            cfg.wait_get_per_call = Duration::from_secs(10);
        });

        // SSE: returns 200 OK headers, then emits `event: error` with 504 upstream_timeout at 2s.
        let started = Instant::now();
        let sse_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/streams/s/records?seq_num=0&wait=0")
                    .header("s2-basin", "catchup-timeout")
                    .header(header::ACCEPT, "text/event-stream")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), StatusCode::OK);
        let sse_body = axum::body::to_bytes(sse_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        let sse_text = std::str::from_utf8(&sse_body).unwrap();
        assert!(sse_text.contains("event: error"), "got: {sse_text}");
        assert!(
            sse_text.contains("\"code\":\"upstream_timeout\""),
            "got: {sse_text}"
        );
        assert!(sse_text.contains("\"status\":504"), "got: {sse_text}");

        // S2S: returns 200 OK headers, then emits terminal frame 504 upstream_timeout at 2s.
        let started = Instant::now();
        let s2s_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/streams/s/records?seq_num=0&wait=0")
                    .header("s2-basin", "catchup-timeout")
                    .header(header::CONTENT_TYPE, "s2s/proto")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(s2s_resp.status(), StatusCode::OK);
        let s2s_body = axum::body::to_bytes(s2s_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(2));
        let [SessionMessage::Terminal(term)]: [_; 1] =
            decode_s2s_frames(s2s_body).try_into().unwrap()
        else {
            panic!("expected terminal upstream_timeout on S2S read");
        };
        assert_eq!(term.status, StatusCode::GATEWAY_TIMEOUT.as_u16());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&term.body).unwrap()["code"],
            "upstream_timeout"
        );

        // Unary long poll: middleware enforces the single `base + wait` (12s) budget, so a 3s
        // storage scan succeeds instead of hitting a shorter nested 2s scan timeout.
        store.config_mut(|cfg| {
            cfg.wait_get_per_call = Duration::from_secs(3);
        });
        let unary_resp = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/v1/streams/s/records?seq_num=0&wait=10")
                    .header("s2-basin", "catchup-timeout")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unary_resp.status(), StatusCode::OK);
        let unary_json = response_json(unary_resp).await;
        assert_eq!(unary_json["records"].as_array().unwrap().len(), 1);

        store.config_mut(|cfg| {
            cfg.wait_get_per_call = Duration::ZERO;
        });
        db.close().await.expect("close db");
    }
}
