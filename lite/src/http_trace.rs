//! HTTP request-path logging and session lifecycle tracing for `s2-lite`.
//!
//! - Classifies `/v1/streams/{stream}/records` requests from HTTP method and headers using the same
//!   `s2_api::mime` rules as `AppendRequest` and `ReadRequest`, recording `mode` (`unary` vs
//!   `session`) and `protocol` (`s2s` or `sse`) on the request span.
//! - Logs streaming sessions at initiation (`session started`) rather than completion, logging
//!   normal closure at `debug` while surfacing mid-stream errors inside the request span.
//! - Logs unary and control-plane requests at completion (`request completed` / `request failed`)
//!   with structured error metadata and no duplicate `INFO` + `ERROR` logging on `5xx`.
//! - Keeps healthy probes (`/health`, `/ping`, `/metrics`) and static dashboard requests
//!   (`/dashboard*`) at `debug` while still escalating `5xx` responses to `error`.

use std::{
    fmt,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::{Body, BodyDataStream},
    middleware::Next,
    response::Response,
};
use bytes::Bytes;
use futures::Stream;
use http::{HeaderMap, Method, Request, StatusCode};
use s2_api::v1::stream::AppendInputStreamError;
use s2_common::basin::BASIN_HEADER;
use tokio::time::Instant;
use tracing::{Instrument as _, Level, Span, debug, error, field, info, warn};

use crate::handlers::v1::error::ServiceError;

const ATTEMPT_HEADER: &str = "s2-attempt";
const MAX_LOGGED_BASIN_LEN: usize = 64;

static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Structured error metadata attached to error responses for request-path logging.
#[derive(Debug, Clone)]
pub(crate) struct ResponseError {
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteClass {
    Api,
    Operational,
    Dashboard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionProtocol {
    S2s,
    Sse,
}

impl SessionProtocol {
    const fn as_str(self) -> &'static str {
        match self {
            Self::S2s => "s2s",
            Self::Sse => "sse",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestMode {
    Unary,
    Session(SessionProtocol),
}

impl RequestMode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unary => "unary",
            Self::Session(_) => "session",
        }
    }

    const fn protocol(self) -> Option<SessionProtocol> {
        match self {
            Self::Unary => None,
            Self::Session(protocol) => Some(protocol),
        }
    }

    const fn is_session(self) -> bool {
        matches!(self, Self::Session(_))
    }
}

fn classify_route(path: &str) -> RouteClass {
    if matches!(path, "/health" | "/ping" | "/metrics") {
        RouteClass::Operational
    } else if path == "/dashboard" || path.starts_with("/dashboard/") {
        RouteClass::Dashboard
    } else {
        RouteClass::Api
    }
}

fn is_records_path(path: &str) -> bool {
    path.strip_prefix("/v1/streams/")
        .and_then(|rest| rest.strip_suffix("/records"))
        .is_some_and(|stream| !stream.is_empty() && !stream.contains('/'))
}

fn classify_request_mode(method: &Method, path: &str, headers: &HeaderMap) -> Option<RequestMode> {
    if !is_records_path(path) {
        return None;
    }

    match *method {
        Method::POST => {
            if s2_api::mime::content_type(headers)
                .as_ref()
                .is_some_and(s2_api::mime::is_s2s_proto)
            {
                Some(RequestMode::Session(SessionProtocol::S2s))
            } else {
                Some(RequestMode::Unary)
            }
        }
        Method::GET => {
            if s2_api::mime::content_type(headers)
                .as_ref()
                .is_some_and(s2_api::mime::is_s2s_proto)
            {
                Some(RequestMode::Session(SessionProtocol::S2s))
            } else if s2_api::mime::accept(headers)
                .as_ref()
                .is_some_and(s2_api::mime::is_event_stream)
            {
                Some(RequestMode::Session(SessionProtocol::Sse))
            } else {
                Some(RequestMode::Unary)
            }
        }
        // Axum routes `HEAD` to `get(read)` and strips the response body, so no live session runs.
        Method::HEAD => Some(RequestMode::Unary),
        _ => None,
    }
}

struct LogToken<'a>(&'a str);

impl fmt::Display for LogToken<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self
            .0
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b == b'"' || b == b'\\')
        {
            write!(f, "{:?}", self.0)
        } else {
            f.write_str(self.0)
        }
    }
}

fn extract_basin_for_log(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(&BASIN_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.is_empty())
        .map(|s| &s[..s.floor_char_boundary(MAX_LOGGED_BASIN_LEN)])
}

fn extract_retry_attempt(headers: &HeaderMap) -> Option<u32> {
    headers
        .get(ATTEMPT_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&attempt| attempt > 1)
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn response_log_level(route_class: RouteClass, status: StatusCode) -> Level {
    if status == StatusCode::NOT_IMPLEMENTED {
        Level::WARN
    } else if status.is_server_error() {
        Level::ERROR
    } else if status.is_client_error() {
        match route_class {
            RouteClass::Dashboard => Level::DEBUG,
            RouteClass::Api | RouteClass::Operational => Level::INFO,
        }
    } else {
        match route_class {
            RouteClass::Api => Level::INFO,
            RouteClass::Operational | RouteClass::Dashboard => Level::DEBUG,
        }
    }
}

struct RequestCancelGuard {
    span: Option<Span>,
    started: Instant,
}

impl RequestCancelGuard {
    fn new(span: Span, started: Instant) -> Self {
        Self {
            span: Some(span),
            started,
        }
    }

    fn disarm(&mut self) -> Span {
        self.span.take().expect("cancel guard disarmed once")
    }
}

impl Drop for RequestCancelGuard {
    fn drop(&mut self) {
        if let Some(span) = self.span.take() {
            let _enter = span.enter();
            debug!(
                elapsed_ms = duration_ms(self.started.elapsed()),
                "request cancelled"
            );
        }
    }
}

struct SessionBodyStream {
    inner: BodyDataStream,
    span: Span,
    started: Instant,
    bytes_sent: u64,
    closed: bool,
}

impl Stream for SessionBodyStream {
    type Item = Result<Bytes, axum::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.closed {
            return Poll::Ready(None);
        }
        let _enter = this.span.enter();
        match Pin::new(&mut this.inner).poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                this.bytes_sent = this.bytes_sent.saturating_add(chunk.len() as u64);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.closed = true;
                error!(
                    error = %err,
                    duration_ms = duration_ms(this.started.elapsed()),
                    bytes_sent = this.bytes_sent,
                    "session stream error"
                );
                Poll::Ready(Some(Err(err)))
            }
            Poll::Ready(None) => {
                this.closed = true;
                debug!(
                    reason = field::display("ended"),
                    duration_ms = duration_ms(this.started.elapsed()),
                    bytes_sent = this.bytes_sent,
                    "session closed"
                );
                Poll::Ready(None)
            }
        }
    }
}

impl Drop for SessionBodyStream {
    fn drop(&mut self) {
        if !self.closed {
            let _enter = self.span.enter();
            debug!(
                reason = field::display("client_disconnected"),
                duration_ms = duration_ms(self.started.elapsed()),
                bytes_sent = self.bytes_sent,
                "session closed"
            );
        }
    }
}

/// Axum middleware that creates a structured request span and logs request/session lifecycle
/// events.
pub(crate) async fn trace_request(request: Request<Body>, next: Next) -> Response {
    let request_id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let route_class = classify_route(request.uri().path());

    let (mode, span) = {
        let (mode, basin, attempt) = if route_class == RouteClass::Api {
            (
                classify_request_mode(request.method(), request.uri().path(), request.headers()),
                extract_basin_for_log(request.headers()),
                extract_retry_attempt(request.headers()),
            )
        } else {
            (None, None, None)
        };
        let uri = request
            .uri()
            .path_and_query()
            .map_or_else(|| request.uri().path(), http::uri::PathAndQuery::as_str);
        let span = tracing::info_span!(
            "request",
            id = request_id,
            method = %request.method(),
            uri = field::display(uri),
            version = ?request.version(),
            basin = basin.map(|b| field::display(LogToken(b))),
            mode = mode.map(|m| field::display(m.as_str())),
            protocol = mode
                .and_then(RequestMode::protocol)
                .map(|p| field::display(p.as_str())),
            attempt,
        );
        (mode, span)
    };

    let guard_span = span.clone();
    async move {
        let started = Instant::now();
        let mut cancel_guard = RequestCancelGuard::new(guard_span, started);

        debug!("request started");

        let mut response = next.run(request).await;
        let span = cancel_guard.disarm();

        let now = Instant::now();
        let latency_ms = duration_ms(now.saturating_duration_since(started));
        let status = response.status();
        let response_error = response.extensions_mut().remove::<ResponseError>();

        if mode.is_some_and(RequestMode::is_session) && status.is_success() {
            info!(status = status.as_u16(), latency_ms, "session started");
            return response.map(|body| {
                Body::from_stream(SessionBodyStream {
                    inner: body.into_data_stream(),
                    span,
                    started: now,
                    bytes_sent: 0,
                    closed: false,
                })
            });
        }

        log_response(route_class, status, latency_ms, response_error.as_ref());
        response
    }
    .instrument(span)
    .await
}

fn log_response(
    route_class: RouteClass,
    status: StatusCode,
    latency_ms: u64,
    response_error: Option<&ResponseError>,
) {
    let status_code = status.as_u16();
    let message = if status.is_client_error() || status.is_server_error() {
        "request failed"
    } else {
        "request completed"
    };
    let error_code = response_error.map(|e| field::display(e.code));
    let error = response_error.map(|e| e.message.as_str());

    match response_log_level(route_class, status) {
        Level::ERROR => error!(
            status = status_code,
            error_code, error, latency_ms, "{message}"
        ),
        Level::WARN => warn!(
            status = status_code,
            error_code, error, latency_ms, "{message}"
        ),
        Level::INFO => info!(
            status = status_code,
            error_code, error, latency_ms, "{message}"
        ),
        _ => debug!(
            status = status_code,
            error_code, error, latency_ms, "{message}"
        ),
    }
}

fn is_client_body_disconnect(err: &ServiceError) -> bool {
    matches!(
        err,
        ServiceError::AppendInputStream(AppendInputStreamError::FrameDecode(io_err))
            if io_err
                .get_ref()
                .and_then(|e| e.downcast_ref::<axum::Error>())
                .is_some()
    )
}

/// Logs an error that terminates an already-initiated S2S or SSE session.
pub(crate) fn log_session_error(err: &ServiceError, duration: Duration) {
    let duration_ms = duration_ms(duration);
    if is_client_body_disconnect(err) {
        debug!(error = %err, duration_ms, "session input disconnected");
        return;
    }

    let (status, info) = err.log_info();
    let status_code = status.as_u16();
    if status.is_server_error() {
        error!(
            status = status_code,
            error_code = field::display(info.code),
            error = info.message.as_str(),
            duration_ms,
            "session terminated with error"
        );
    } else {
        info!(
            status = status_code,
            error_code = field::display(info.code),
            error = info.message.as_str(),
            duration_ms,
            "session terminated with error"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        fmt, io,
        net::{IpAddr, Ipv4Addr},
        sync::{Arc, Mutex},
        time::Duration,
    };

    use axum::body::{self, Body};
    use bytes::Bytes;
    use bytesize::ByteSize;
    use futures::{channel::mpsc, stream};
    use http::{HeaderValue, Request, StatusCode, header};
    use rstest::rstest;
    use s2_api::v1::stream::{proto, s2s};
    use s2_common::{
        basin::{BASIN_HEADER, BasinName},
        config::{BasinConfig, OptionalStreamConfig},
        encryption::{EncryptionAlgorithm, EncryptionKey, S2_ENCRYPTION_KEY_HEADER},
        record::{EnvelopeRecord, Metered, Record},
        resources::ProvisionMode,
        stream::{AppendInput, AppendRecord, AppendRecordBatch, AppendRecordParts, StreamName},
    };
    use slatedb::{Db, config::Settings, object_store::memory::InMemory};
    use tower::ServiceExt as _;
    use tracing::{Level, Subscriber, field::Visit, instrument::WithSubscriber as _};
    use tracing_subscriber::{
        Layer,
        layer::{Context as LayerContext, SubscriberExt as _},
        registry::LookupSpan,
    };
    use uuid::Uuid;

    use super::*;
    use crate::{backend::Backend, dashboard, handlers};

    #[derive(Debug, Clone)]
    struct RecordedEvent {
        level: Level,
        target: String,
        message: String,
        fields: BTreeMap<String, String>,
        span_fields: BTreeMap<String, String>,
    }

    #[derive(Default)]
    struct FieldCollector(BTreeMap<String, String>);

    impl Visit for FieldCollector {
        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_owned(), value.to_owned());
        }

        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
            self.0.insert(field.name().to_owned(), format!("{value:?}"));
        }
    }

    #[derive(Clone, Default)]
    struct LogCapture {
        events: Arc<Mutex<Vec<RecordedEvent>>>,
    }

    impl LogCapture {
        fn subscriber(&self) -> impl Subscriber + Send + Sync {
            tracing_subscriber::registry().with(self.clone())
        }

        fn events(&self) -> Vec<RecordedEvent> {
            self.events.lock().unwrap().clone()
        }

        fn clear(&self) {
            self.events.lock().unwrap().clear();
        }

        fn http_events(&self) -> Vec<RecordedEvent> {
            self.events()
                .into_iter()
                .filter(|e| e.target == "s2_lite::http_trace")
                .collect()
        }

        fn info_events(&self) -> Vec<RecordedEvent> {
            self.http_events()
                .into_iter()
                .filter(|e| e.level == Level::INFO)
                .collect()
        }

        fn non_debug_events(&self) -> Vec<RecordedEvent> {
            self.http_events()
                .into_iter()
                .filter(|e| e.level != Level::DEBUG)
                .collect()
        }

        fn events_named(&self, message: &str) -> Vec<RecordedEvent> {
            self.http_events()
                .into_iter()
                .filter(|e| e.message == message)
                .collect()
        }
    }

    impl<S> Layer<S> for LogCapture
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
    {
        fn on_new_span(
            &self,
            attrs: &tracing::span::Attributes<'_>,
            id: &tracing::span::Id,
            ctx: LayerContext<'_, S>,
        ) {
            let mut collector = FieldCollector::default();
            attrs.record(&mut collector);
            if let Some(span) = ctx.span(id) {
                span.extensions_mut().insert(collector.0);
            }
        }

        fn on_event(&self, event: &tracing::Event<'_>, ctx: LayerContext<'_, S>) {
            let mut collector = FieldCollector::default();
            event.record(&mut collector);
            let message = collector.0.remove("message").unwrap_or_default();

            let mut span_fields = BTreeMap::new();
            if let Some(scope) = ctx.event_scope(event) {
                for span in scope.from_root() {
                    if span.name() == "request"
                        && let Some(fields) = span.extensions().get::<BTreeMap<String, String>>()
                    {
                        span_fields.extend(fields.clone());
                    }
                }
            }

            self.events.lock().unwrap().push(RecordedEvent {
                level: *event.metadata().level(),
                target: event.metadata().target().to_owned(),
                message,
                fields: collector.0,
                span_fields,
            });
        }
    }

    async fn setup_app(
        basin_config: BasinConfig,
    ) -> (axum::Router, Backend, BasinName, StreamName) {
        let db = Db::builder(
            format!("/tmp/http-trace-test-{}", Uuid::new_v4()),
            Arc::new(InMemory::new()),
        )
        .with_settings(Settings {
            flush_interval: Some(Duration::from_millis(5)),
            ..Default::default()
        })
        .build()
        .await
        .expect("create in-memory db");
        let backend = Backend::new(db, ByteSize::mib(10));
        let basin: BasinName = "test-basin".parse().unwrap();
        let stream: StreamName = "test-stream".parse().unwrap();
        backend
            .provision_basin(
                basin.clone(),
                basin_config,
                ProvisionMode::CreateOnly {
                    request_token: None,
                },
            )
            .await
            .expect("create basin");
        backend
            .provision_stream(
                basin.clone(),
                stream.clone(),
                OptionalStreamConfig::default(),
                ProvisionMode::CreateOnly {
                    request_token: None,
                },
            )
            .await
            .expect("create stream");

        let server_info = dashboard::ServerInfo {
            version: "0.0.0-test",
            started_at: "2026-01-01T00:00:00Z".into(),
            store: dashboard::StoreInfo::Memory,
            wal: None,
            path: String::new(),
            flush_interval_ms: Some(5),
            tls: "none",
            bind_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 80,
            cors: false,
            init_file: None,
            append_inflight_bytes: 10 * 1024 * 1024,
        };
        let app = handlers::router(handlers::HandlerTimeouts::default())
            .merge(dashboard::router(&server_info))
            .with_state(backend.clone())
            .layer(axum::middleware::from_fn(trace_request));
        (app, backend, basin, stream)
    }

    async fn send(app: &axum::Router, req: Request<Body>) -> Response {
        app.clone().oneshot(req).await.unwrap()
    }

    fn make_s2s_append_frame(body: &[u8], match_seq_num: Option<u64>) -> Bytes {
        let input = proto::AppendInput {
            records: vec![proto::AppendRecord {
                timestamp: None,
                headers: vec![],
                body: Bytes::copy_from_slice(body),
            }],
            match_seq_num,
            fencing_token: None,
        };
        s2s::SessionMessage::regular(s2s::CompressionAlgorithm::None, &input)
            .unwrap()
            .encode()
    }

    fn envelope_input(body: &'static [u8]) -> AppendInput {
        let record = Metered::from(Record::Envelope(
            EnvelopeRecord::try_from_parts(vec![], Bytes::from_static(body)).unwrap(),
        ));
        let record = AppendRecord::try_from(AppendRecordParts {
            timestamp: None,
            record,
        })
        .unwrap();
        AppendInput {
            records: AppendRecordBatch::try_from(vec![record]).unwrap(),
            match_seq_num: None,
            fencing_token: None,
        }
    }

    #[test]
    fn classify_request_mode_edge_cases() {
        let cases = [
            (
                Method::POST,
                "/v1/streams/s/records",
                Some("application/json"),
                Some("text/event-stream"),
                Some(RequestMode::Unary),
            ),
            (
                Method::POST,
                "/v1/streams/foo%2Fbar/records",
                Some("S2S/PROTO"),
                None,
                Some(RequestMode::Session(SessionProtocol::S2s)),
            ),
            (
                Method::GET,
                "/v1/streams/s/records",
                None,
                Some("application/json"),
                Some(RequestMode::Unary),
            ),
            (
                Method::GET,
                "/v1/streams/s/records",
                Some("s2s/proto"),
                Some("text/event-stream"),
                Some(RequestMode::Session(SessionProtocol::S2s)),
            ),
            (
                Method::GET,
                "/v1/streams/records/records",
                None,
                Some("text/event-stream"),
                Some(RequestMode::Session(SessionProtocol::Sse)),
            ),
            (
                Method::HEAD,
                "/v1/streams/s/records",
                None,
                Some("text/event-stream"),
                Some(RequestMode::Unary),
            ),
            (
                Method::GET,
                "/v1/streams/s/records/tail",
                None,
                Some("text/event-stream"),
                None,
            ),
            (Method::GET, "/v1/streams/records", None, None, None),
            (Method::GET, "/v1/streams//records", None, None, None),
            (Method::GET, "/v1/streams/a/b/records", None, None, None),
            (
                Method::DELETE,
                "/v1/streams/s/records",
                Some("s2s/proto"),
                None,
                None,
            ),
            (
                Method::POST,
                "/v1/basins",
                Some("application/json"),
                None,
                None,
            ),
        ];

        for (method, path, content_type, accept, expected) in cases {
            let mut headers = HeaderMap::new();
            if let Some(ct) = content_type {
                headers.insert(header::CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
            }
            if let Some(ac) = accept {
                headers.insert(header::ACCEPT, HeaderValue::from_str(ac).unwrap());
            }
            assert_eq!(
                classify_request_mode(&method, path, &headers),
                expected,
                "{method} {path} ct={content_type:?} accept={accept:?}"
            );
        }
    }

    #[tokio::test]
    async fn unary_requests_log_at_completion_with_span_context() {
        let (app, backend, basin, stream) = setup_app(BasinConfig::default()).await;
        let capture = LogCapture::default();

        async {
            // Unary append with sensitive auth header and s2-attempt=1 (omitted).
            let resp = send(
                &app,
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/streams/{stream}/records"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, "Bearer super-secret-token")
                    .header(ATTEMPT_HEADER, "1")
                    .body(Body::from(r#"{"records":[{"body":"hello"}]}"#))
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);

            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].message, "request completed");
            assert_eq!(info[0].fields["status"], "200");
            assert!(info[0].fields.contains_key("latency_ms"));
            assert_eq!(info[0].span_fields["basin"], basin.as_ref());
            assert_eq!(info[0].span_fields["mode"], "unary");
            assert!(!info[0].span_fields.contains_key("protocol"));
            assert!(!info[0].span_fields.contains_key("attempt"));
            assert!(
                capture
                    .events()
                    .iter()
                    .all(|e| !format!("{e:?}").contains("super-secret-token"))
            );

            // Unary read with s2-attempt=3 surfaces retry count.
            capture.clear();
            let resp = send(
                &app,
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/streams/{stream}/records?seq_num=0"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .header(header::ACCEPT, "application/protobuf")
                    .header(ATTEMPT_HEADER, "3")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].span_fields["mode"], "unary");
            assert_eq!(info[0].span_fields["attempt"], "3");

            // HEAD with Accept: text/event-stream is unary (no session started).
            capture.clear();
            let resp = send(
                &app,
                Request::builder()
                    .method("HEAD")
                    .uri(format!("/v1/streams/{stream}/records?seq_num=0&wait=0"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .header(header::ACCEPT, "text/event-stream")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].message, "request completed");
            assert_eq!(info[0].span_fields["mode"], "unary");
            assert!(!info[0].span_fields.contains_key("protocol"));

            // Non-records routes omit mode and protocol.
            capture.clear();
            let resp = send(
                &app,
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/streams/{stream}/records/tail"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].span_fields["basin"], basin.as_ref());
            assert!(!info[0].span_fields.contains_key("mode"));
            assert!(!info[0].span_fields.contains_key("protocol"));
        }
        .with_subscriber(capture.subscriber())
        .await;

        backend.close().await.unwrap();
    }

    #[tokio::test]
    async fn s2s_append_session_logs_at_initiation_not_completion() {
        let (app, backend, basin, stream) = setup_app(BasinConfig::default()).await;
        let capture = LogCapture::default();

        async {
            let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
            let resp = send(
                &app,
                Request::builder()
                    .method("POST")
                    .uri(format!("http://127.0.0.1:8080/v1/streams/{stream}/records"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .header(header::CONTENT_TYPE, "s2s/proto")
                    .body(Body::from_stream(rx))
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);

            // Logged at initiation BEFORE any frames are sent or read.
            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].message, "session started");
            assert_eq!(info[0].fields["status"], "200");
            assert_eq!(
                info[0].span_fields["uri"],
                format!("/v1/streams/{stream}/records")
            );
            assert_eq!(info[0].span_fields["basin"], basin.as_ref());
            assert_eq!(info[0].span_fields["mode"], "session");
            assert_eq!(info[0].span_fields["protocol"], "s2s");
            let session_id = info[0].span_fields["id"].clone();

            tx.unbounded_send(Ok(make_s2s_append_frame(b"item-1", None)))
                .unwrap();
            drop(tx);
            let body = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert!(!body.is_empty());

            // No completion event at INFO; close is logged only at DEBUG with matching id.
            assert_eq!(capture.info_events().len(), 1);
            let closed = capture.events_named("session closed");
            assert_eq!(closed.len(), 1);
            assert_eq!(closed[0].level, Level::DEBUG);
            assert_eq!(closed[0].fields["reason"], "ended");
            assert_eq!(closed[0].fields["bytes_sent"], body.len().to_string());
            assert_eq!(closed[0].span_fields["id"], session_id);
        }
        .with_subscriber(capture.subscriber())
        .await;

        backend.close().await.unwrap();
    }

    #[rstest]
    #[case::s2s(Some("s2s/proto"), None, "s2s")]
    #[case::sse(None, Some("text/event-stream"), "sse")]
    #[tokio::test]
    async fn read_sessions_log_at_initiation_not_completion(
        #[case] content_type: Option<&str>,
        #[case] accept: Option<&str>,
        #[case] expected_protocol: &str,
    ) {
        let (app, backend, basin, stream) = setup_app(BasinConfig::default()).await;
        let capture = LogCapture::default();

        let build_read = |query: &str| {
            let mut req = Request::builder()
                .method("GET")
                .uri(format!("/v1/streams/{stream}/records?{query}"))
                .header(BASIN_HEADER.as_str(), basin.as_ref());
            if let Some(ct) = content_type {
                req = req.header(header::CONTENT_TYPE, ct);
            }
            if let Some(ac) = accept {
                req = req.header(header::ACCEPT, ac);
            }
            req.body(Body::empty()).unwrap()
        };

        async {
            // Unbounded tailing read logs at initiation BEFORE body is polled; drop -> disconnect.
            let resp = send(&app, build_read("seq_num=0")).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].message, "session started");
            assert_eq!(info[0].span_fields["mode"], "session");
            assert_eq!(info[0].span_fields["protocol"], expected_protocol);
            let session_id = info[0].span_fields["id"].clone();

            drop(resp);
            assert_eq!(capture.info_events().len(), 1);
            let closed = capture.events_named("session closed");
            assert_eq!(closed.len(), 1);
            assert_eq!(closed[0].level, Level::DEBUG);
            assert_eq!(closed[0].fields["reason"], "client_disconnected");
            assert_eq!(closed[0].span_fields["id"], session_id);

            // Bounded read (wait=0) drains to EOF: still only logged at initiation at INFO.
            capture.clear();
            let resp = send(&app, build_read("seq_num=0&wait=0")).await;
            assert_eq!(resp.status(), StatusCode::OK);
            let body = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert!(!body.is_empty());

            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].message, "session started");
            let closed = capture.events_named("session closed");
            assert_eq!(closed.len(), 1);
            assert_eq!(closed[0].level, Level::DEBUG);
            assert_eq!(closed[0].fields["reason"], "ended");
            assert_eq!(closed[0].fields["bytes_sent"], body.len().to_string());
            assert_eq!(closed[0].span_fields["id"], info[0].span_fields["id"]);
        }
        .with_subscriber(capture.subscriber())
        .await;

        backend.close().await.unwrap();
    }

    #[tokio::test]
    async fn session_initiation_failures_log_failed_not_started() {
        let (app, backend, basin, stream) = setup_app(BasinConfig::default()).await;
        let capture = LogCapture::default();

        async {
            let cases = [
                (
                    Request::builder()
                        .method("GET")
                        .uri("/v1/streams/missing/records?seq_num=0")
                        .header(BASIN_HEADER.as_str(), basin.as_ref())
                        .header(header::CONTENT_TYPE, "s2s/proto")
                        .body(Body::empty())
                        .unwrap(),
                    StatusCode::NOT_FOUND,
                    Some("stream_not_found"),
                    "s2s",
                ),
                (
                    Request::builder()
                        .method("GET")
                        .uri(format!("/v1/streams/{stream}/records?seq_num=99"))
                        .header(BASIN_HEADER.as_str(), basin.as_ref())
                        .header(header::ACCEPT, "text/event-stream")
                        .body(Body::empty())
                        .unwrap(),
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    Some("unwritten"),
                    "sse",
                ),
                (
                    Request::builder()
                        .method("POST")
                        .uri(format!("/v1/streams/{stream}/records"))
                        .header(BASIN_HEADER.as_str(), basin.as_ref())
                        .header(header::CONTENT_TYPE, "s2s/proto")
                        .header(header::CONTENT_ENCODING, "zstd")
                        .body(Body::empty())
                        .unwrap(),
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    None,
                    "s2s",
                ),
            ];

            for (req, expected_status, expected_code, expected_protocol) in cases {
                capture.clear();
                let resp = send(&app, req).await;
                assert_eq!(resp.status(), expected_status);
                let info = capture.info_events();
                assert_eq!(info.len(), 1);
                assert_eq!(info[0].message, "request failed");
                assert_eq!(
                    info[0].fields["status"],
                    expected_status.as_u16().to_string()
                );
                assert_eq!(
                    info[0].fields.get("error_code").map(String::as_str),
                    expected_code
                );
                assert_eq!(info[0].span_fields["mode"], "session");
                assert_eq!(info[0].span_fields["protocol"], expected_protocol);
            }
        }
        .with_subscriber(capture.subscriber())
        .await;

        backend.close().await.unwrap();
    }

    #[tokio::test]
    async fn mid_stream_session_errors_log_in_request_span() {
        let encrypted_config = BasinConfig {
            stream_cipher: Some(EncryptionAlgorithm::Aegis256),
            ..Default::default()
        };
        let (app, backend, basin, stream) = setup_app(encrypted_config).await;
        let key_a = EncryptionKey::new([1u8; 32]);
        let key_b = EncryptionKey::new([2u8; 32]);
        backend
            .open_for_append(
                &basin,
                &stream,
                Some(key_a.clone()),
                OptionalStreamConfig::default(),
            )
            .await
            .unwrap()
            .append(envelope_input(b"secret-record"))
            .await
            .unwrap();

        let capture = LogCapture::default();

        async {
            // 1. S2S append SeqNumMismatch (412) and malformed frame (400).
            for (body, expected_status, expected_code) in [
                (
                    Body::from(make_s2s_append_frame(b"bad-seq", Some(999))),
                    "412",
                    "seq_num_mismatch",
                ),
                (
                    Body::from(Bytes::from_static(&[0x00, 0x00, 0x05, 0x00])),
                    "400",
                    "bad_frame",
                ),
            ] {
                capture.clear();
                let resp = send(
                    &app,
                    Request::builder()
                        .method("POST")
                        .uri(format!("/v1/streams/{stream}/records"))
                        .header(BASIN_HEADER.as_str(), basin.as_ref())
                        .header(header::CONTENT_TYPE, "s2s/proto")
                        .header(S2_ENCRYPTION_KEY_HEADER.as_str(), key_a.to_header_value())
                        .body(body)
                        .unwrap(),
                )
                .await;
                assert_eq!(resp.status(), StatusCode::OK);
                let _ = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();

                let info = capture.info_events();
                assert_eq!(info.len(), 2);
                assert_eq!(info[0].message, "session started");
                assert_eq!(info[1].message, "session terminated with error");
                assert_eq!(info[1].fields["status"], expected_status);
                assert_eq!(info[1].fields["error_code"], expected_code);
                assert_eq!(info[1].span_fields["id"], info[0].span_fields["id"]);
                assert_eq!(info[1].span_fields["protocol"], "s2s");
            }

            // 2. S2S append transport disconnect logs at DEBUG, not INFO bad_frame.
            capture.clear();
            let disconnect_body = Body::from_stream(stream::iter([Err::<Bytes, io::Error>(
                io::Error::new(io::ErrorKind::ConnectionReset, "peer reset"),
            )]));
            let resp = send(
                &app,
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/streams/{stream}/records"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .header(header::CONTENT_TYPE, "s2s/proto")
                    .header(S2_ENCRYPTION_KEY_HEADER.as_str(), key_a.to_header_value())
                    .body(disconnect_body)
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);
            let _ = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert_eq!(capture.info_events().len(), 1);
            let disconnects = capture.events_named("session input disconnected");
            assert_eq!(disconnects.len(), 1);
            assert_eq!(disconnects[0].level, Level::DEBUG);

            // 3. S2S and SSE read DecryptionFailed (400) mid-stream.
            for (ct, ac, proto) in [
                (Some("s2s/proto"), None, "s2s"),
                (None, Some("text/event-stream"), "sse"),
            ] {
                capture.clear();
                let mut req = Request::builder()
                    .method("GET")
                    .uri(format!("/v1/streams/{stream}/records?seq_num=0&wait=0"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .header(S2_ENCRYPTION_KEY_HEADER.as_str(), key_b.to_header_value());
                if let Some(ct) = ct {
                    req = req.header(header::CONTENT_TYPE, ct);
                }
                if let Some(ac) = ac {
                    req = req.header(header::ACCEPT, ac);
                }
                let resp = send(&app, req.body(Body::empty()).unwrap()).await;
                assert_eq!(resp.status(), StatusCode::OK);
                let _ = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();

                let info = capture.info_events();
                assert_eq!(info.len(), 2, "protocol={proto}");
                assert_eq!(info[0].message, "session started");
                assert_eq!(info[1].message, "session terminated with error");
                assert_eq!(info[1].fields["status"], "400");
                assert_eq!(info[1].fields["error_code"], "decryption_failed");
                assert_eq!(info[1].span_fields["id"], info[0].span_fields["id"]);
                assert_eq!(info[1].span_fields["protocol"], proto);
            }

            // 4. Mid-stream 5xx session error logs at ERROR inside the request span.
            capture.clear();
            let (tx, rx) = mpsc::unbounded::<Result<Bytes, io::Error>>();
            let resp = send(
                &app,
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/streams/{stream}/records"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .header(header::CONTENT_TYPE, "s2s/proto")
                    .header(S2_ENCRYPTION_KEY_HEADER.as_str(), key_a.to_header_value())
                    .body(Body::from_stream(rx))
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::OK);

            backend.close().await.unwrap();
            tx.unbounded_send(Ok(make_s2s_append_frame(b"after-close", None)))
                .unwrap();
            drop(tx);
            let _ = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();

            let started = capture.events_named("session started");
            let errs = capture.events_named("session terminated with error");
            assert_eq!(started.len(), 1);
            assert_eq!(errs.len(), 1);
            assert_eq!(errs[0].level, Level::ERROR);
            assert!(matches!(errs[0].fields["status"].as_str(), "500" | "503"));
            assert_eq!(errs[0].span_fields["id"], started[0].span_fields["id"]);
        }
        .with_subscriber(capture.subscriber())
        .await;
    }

    #[tokio::test]
    async fn error_levels_and_route_filtering() {
        let (app, backend, basin, _) = setup_app(BasinConfig::default()).await;
        let capture = LogCapture::default();

        async {
            // DELETE missing stream -> single INFO 404, no stray ERROR from Backend::delete_stream.
            let resp = send(
                &app,
                Request::builder()
                    .method("DELETE")
                    .uri("/v1/streams/missing")
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            assert!(
                capture
                    .events()
                    .iter()
                    .all(|e| e.level != Level::ERROR && e.level != Level::WARN)
            );
            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].message, "request failed");
            assert_eq!(info[0].fields["status"], "404");
            assert_eq!(info[0].fields["error_code"], "stream_not_found");

            // 501 Not Implemented -> single WARN, not ERROR.
            capture.clear();
            let resp = send(
                &app,
                Request::get("/v1/locations").body(Body::empty()).unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::NOT_IMPLEMENTED);
            let non_debug = capture.non_debug_events();
            assert_eq!(non_debug.len(), 1);
            assert_eq!(non_debug[0].level, Level::WARN);
            assert_eq!(non_debug[0].fields["status"], "501");
            assert_eq!(non_debug[0].fields["error_code"], "not_implemented");
            assert!(!non_debug[0].span_fields.contains_key("basin"));

            // Healthy operational & dashboard routes log at DEBUG only.
            capture.clear();
            for path in [
                "/health",
                "/ping",
                "/metrics",
                "/dashboard",
                "/dashboard/config.json",
                "/dashboard/assets/missing.js",
            ] {
                let resp = send(&app, Request::get(path).body(Body::empty()).unwrap()).await;
                assert!(resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND);
            }
            assert!(capture.non_debug_events().is_empty());

            // Closed DB triggers single ERROR each on 500 Storage and 503 Unhealthy.
            backend.close().await.unwrap();
            for (path, expected_status, expected_code) in [
                ("/v1/basins", StatusCode::INTERNAL_SERVER_ERROR, "storage"),
                ("/health", StatusCode::SERVICE_UNAVAILABLE, "unhealthy"),
            ] {
                capture.clear();
                let resp = send(&app, Request::get(path).body(Body::empty()).unwrap()).await;
                assert_eq!(resp.status(), expected_status);
                let non_debug = capture.non_debug_events();
                assert_eq!(non_debug.len(), 1);
                assert_eq!(non_debug[0].level, Level::ERROR);
                assert_eq!(non_debug[0].message, "request failed");
                assert_eq!(
                    non_debug[0].fields["status"],
                    expected_status.as_u16().to_string()
                );
                assert_eq!(non_debug[0].fields["error_code"], expected_code);
                assert!(!non_debug[0].fields["error"].is_empty());
            }
        }
        .with_subscriber(capture.subscriber())
        .await;
    }

    #[tokio::test]
    async fn cancelled_in_flight_request_logs_at_debug() {
        let (app, backend, basin, stream) = setup_app(BasinConfig::default()).await;
        let capture = LogCapture::default();

        async {
            let mut fut = Box::pin(send(
                &app,
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/streams/{stream}/records?seq_num=0&wait=60"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .body(Body::empty())
                    .unwrap(),
            ));
            assert!(futures::poll!(&mut fut).is_pending());
            drop(fut);

            assert!(capture.non_debug_events().is_empty());
            let cancelled = capture.events_named("request cancelled");
            assert_eq!(cancelled.len(), 1);
            assert!(cancelled[0].fields.contains_key("elapsed_ms"));
            assert_eq!(cancelled[0].span_fields["mode"], "unary");
            assert_eq!(cancelled[0].span_fields["basin"], basin.as_ref());
        }
        .with_subscriber(capture.subscriber())
        .await;

        backend.close().await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_middleware_responses_include_error_code() {
        let db = Db::builder(
            format!("/tmp/http-trace-timeout-{}", Uuid::new_v4()),
            Arc::new(InMemory::new()),
        )
        .with_settings(Settings {
            flush_interval: None,
            ..Default::default()
        })
        .build()
        .await
        .expect("create in-memory db");
        let backend = Backend::new(db, ByteSize::mib(10));
        let app = handlers::router(handlers::HandlerTimeouts {
            request: Some(Duration::from_millis(50)),
            ..handlers::HandlerTimeouts::default()
        })
        .with_state(backend.clone())
        .layer(axum::middleware::from_fn(trace_request));
        let capture = LogCapture::default();

        async {
            // Stalled client body -> 408 request_timeout (INFO).
            let stalled_body = Body::from_stream(stream::pending::<Result<Bytes, io::Error>>());
            let resp = send(
                &app,
                Request::builder()
                    .method("POST")
                    .uri("/v1/basins")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(stalled_body)
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
            let wire = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert!(
                std::str::from_utf8(&wire)
                    .unwrap()
                    .contains("Request timed out")
            );

            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].message, "request failed");
            assert_eq!(info[0].fields["status"], "408");
            assert_eq!(info[0].fields["error_code"], "request_timeout");
            assert_eq!(info[0].fields["error"], "client request body timed out");

            // Stalled backend flush -> 504 upstream_timeout (ERROR).
            capture.clear();
            let resp = send(
                &app,
                Request::builder()
                    .method("POST")
                    .uri("/v1/basins")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"basin":"timeout-basin"}"#))
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
            let wire = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert!(
                std::str::from_utf8(&wire)
                    .unwrap()
                    .contains("Request timed out")
            );

            let non_debug = capture.non_debug_events();
            assert_eq!(non_debug.len(), 1);
            assert_eq!(non_debug[0].level, Level::ERROR);
            assert_eq!(non_debug[0].message, "request failed");
            assert_eq!(non_debug[0].fields["status"], "504");
            assert_eq!(non_debug[0].fields["error_code"], "upstream_timeout");
            assert_eq!(non_debug[0].fields["error"], "upstream request timed out");
        }
        .with_subscriber(capture.subscriber())
        .await;

        backend.close().await.unwrap();
    }

    #[test]
    fn log_token_omits_quotes_for_clean_tokens_and_quotes_special_chars() {
        assert_eq!(LogToken("my-basin").to_string(), "my-basin");
        assert_eq!(LogToken("bad basin").to_string(), r#""bad basin""#);
        assert_eq!(LogToken("bad\"basin").to_string(), r#""bad\"basin""#);
    }

    #[tokio::test]
    async fn error_logs_do_not_echo_json_payloads_fencing_tokens_or_header_values() {
        let (app, backend, basin, stream) = setup_app(BasinConfig::default()).await;
        let capture = LogCapture::default();

        async {
            // 1. JSON data error must not echo rejected request body text into logs, while
            // preserving the wire response.
            let secret_payload = "secret-record-body-in-timestamp";
            let resp = send(
                &app,
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/streams/{stream}/records"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        r#"{{"records":[{{"timestamp":"{secret_payload}","body":"x"}}]}}"#
                    )))
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let wire_body = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert!(
                std::str::from_utf8(&wire_body)
                    .unwrap()
                    .contains(secret_payload),
                "wire response should remain unchanged"
            );
            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].fields["error_code"], "bad_json");
            assert_eq!(info[0].fields["error"], "invalid JSON payload");
            assert!(
                capture
                    .events()
                    .iter()
                    .all(|e| !format!("{e:?}").contains(secret_payload))
            );

            // 2. Fencing token mismatch must not log expected or actual token values.
            capture.clear();
            let actual_token = "actual-fence-tok";
            let wrong_token = "wrong-fence-tok";
            let fence_resp = send(
                &app,
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/streams/{stream}/records"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        r#"{{"records":[{{"headers":[["","fence"]],"body":"{actual_token}"}}]}}"#
                    )))
                    .unwrap(),
            )
            .await;
            assert_eq!(fence_resp.status(), StatusCode::OK);

            capture.clear();
            let resp = send(
                &app,
                Request::builder()
                    .method("POST")
                    .uri(format!("/v1/streams/{stream}/records"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(format!(
                        r#"{{"records":[{{"body":"x"}}],"fencing_token":"{wrong_token}"}}"#
                    )))
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
            let wire_body = body::to_bytes(resp.into_body(), usize::MAX).await.unwrap();
            assert!(
                std::str::from_utf8(&wire_body)
                    .unwrap()
                    .contains(actual_token),
                "wire response should still return actual fencing token"
            );
            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].fields["error_code"], "fencing_token_mismatch");
            assert_eq!(info[0].fields["error"], "fencing token mismatch");
            for secret in [actual_token, wrong_token] {
                assert!(
                    capture
                        .events()
                        .iter()
                        .all(|e| !format!("{e:?}").contains(secret))
                );
            }

            // 3. Invalid header value logs the header name without echoing the raw value.
            capture.clear();
            let secret_header_val = "secret-bad-format-value";
            let resp = send(
                &app,
                Request::builder()
                    .method("GET")
                    .uri(format!("/v1/streams/{stream}/records?seq_num=0"))
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .header("s2-format", secret_header_val)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            let info = capture.info_events();
            assert_eq!(info.len(), 1);
            assert_eq!(info[0].fields["error_code"], "bad_header");
            assert_eq!(info[0].fields["error"], "invalid header `s2-format`");
            assert!(
                capture
                    .events()
                    .iter()
                    .all(|e| !format!("{e:?}").contains(secret_header_val))
            );
        }
        .with_subscriber(capture.subscriber())
        .await;

        backend.close().await.unwrap();
    }
}
