use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    io::Write as _,
    net::SocketAddr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Wake, Waker},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use flate2::{Compression as GzCompression, write::GzEncoder};
use futures_util::FutureExt as _;
use h2::server::SendResponse;
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use prost::Message as _;
use s2_api::v1::stream::{
    proto::{
        AppendAck as ProtoAppendAck, AppendInput as ProtoAppendInput, ReadBatch as ProtoReadBatch,
        SequencedRecord as ProtoSequencedRecord, StreamPosition as ProtoStreamPosition,
    },
    s2s::{FrameDecoder, SessionMessage},
};
use s2_sdk::{
    S2, S2Stream,
    error::AppendError,
    producer::{Producer, ProducerConfig, RecordPermit, RecordTicket},
    session::{AppendSession, AppendSessionConfig, AppendSessionStatus, BatchPermit, BatchTicket},
    types::{
        AppendAck, AppendInput, AppendRecord, BasinName, RetryConfig, S2Config, S2Endpoints,
        StreamName,
    },
};
use serde::Deserialize;
use tokio::{
    net::TcpListener,
    sync::{Notify, mpsc},
    task::JoinHandle,
};
use tokio_util::codec::Decoder;

pub type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;
pub type RequestHandler =
    Arc<dyn Fn(usize, Request<h2::RecvStream>, SendResponse<Bytes>) -> BoxFuture + Send + Sync>;

/// Canned unary HTTP response served by [`MockH2Server::from_responses`].
#[derive(Debug, Clone)]
pub struct CannedResponse {
    pub status: StatusCode,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub body: Bytes,
}

impl CannedResponse {
    pub fn new(status: u16, body: impl Into<Bytes>) -> Self {
        Self {
            status: StatusCode::from_u16(status).expect("valid HTTP status"),
            headers: Vec::new(),
            body: body.into(),
        }
    }

    pub fn with_header(
        mut self,
        name: impl TryInto<HeaderName, Error: std::fmt::Debug>,
        value: impl TryInto<HeaderValue, Error: std::fmt::Debug>,
    ) -> Self {
        self.headers
            .push((name.try_into().unwrap(), value.try_into().unwrap()));
        self
    }
}

/// Loopback HTTP/2 (h2c) mock server for SDK conformance tests.
pub struct MockH2Server {
    addr: SocketAddr,
    connection_count: Arc<AtomicUsize>,
    request_count: Arc<AtomicUsize>,
    connections: Arc<Mutex<BTreeMap<usize, tokio::task::AbortHandle>>>,
    task: JoinHandle<()>,
}

impl MockH2Server {
    /// Start a mock HTTP/2 server with a custom per-request handler.
    pub async fn start<F, Fut>(handler: F) -> Self
    where
        F: Fn(usize, Request<h2::RecvStream>, SendResponse<Bytes>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self::start_configured(None, handler).await
    }

    /// Start a mock HTTP/2 server with an explicit `SETTINGS_INITIAL_WINDOW_SIZE` (for testing
    /// flow-control-blocked uploads and incremental `WINDOW_UPDATE` progress).
    pub async fn start_with_initial_window<F, Fut>(initial_window_size: u32, handler: F) -> Self
    where
        F: Fn(usize, Request<h2::RecvStream>, SendResponse<Bytes>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Self::start_configured(Some(initial_window_size), handler).await
    }

    async fn start_configured<F, Fut>(initial_window_size: Option<u32>, handler: F) -> Self
    where
        F: Fn(usize, Request<h2::RecvStream>, SendResponse<Bytes>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let handler: RequestHandler =
            Arc::new(move |conn_id, req, respond| Box::pin(handler(conn_id, req, respond)));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let addr = listener.local_addr().expect("listener local_addr");
        let connection_count = Arc::new(AtomicUsize::new(0));
        let request_count = Arc::new(AtomicUsize::new(0));
        let connections = Arc::new(Mutex::new(BTreeMap::new()));

        let conn_counter = connection_count.clone();
        let req_counter = request_count.clone();
        let conns_map = connections.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else {
                    break;
                };
                let _ = socket.set_nodelay(true);
                let conn_id = conn_counter.fetch_add(1, Ordering::SeqCst);
                let handler = handler.clone();
                let req_counter = req_counter.clone();
                let conns_cleanup = conns_map.clone();
                let conn_handle = tokio::spawn(async move {
                    let mut builder = h2::server::Builder::new();
                    if let Some(win) = initial_window_size {
                        builder.initial_window_size(win);
                    }
                    let Ok(mut conn) = builder.handshake(socket).await else {
                        conns_cleanup.lock().unwrap().remove(&conn_id);
                        return;
                    };
                    while let Some(Ok((req, respond))) = conn.accept().await {
                        req_counter.fetch_add(1, Ordering::SeqCst);
                        let handler = handler.clone();
                        tokio::spawn(async move {
                            handler(conn_id, req, respond).await;
                        });
                    }
                    conns_cleanup.lock().unwrap().remove(&conn_id);
                });
                conns_map
                    .lock()
                    .unwrap()
                    .insert(conn_id, conn_handle.abort_handle());
            }
        });

        Self {
            addr,
            connection_count,
            request_count,
            connections,
            task,
        }
    }

    /// Abruptly drop the underlying TCP connection for `conn_id` without sending `GOAWAY` or
    /// `RST_STREAM` (exercises real TCP-EOF / connection-break handling).
    pub fn disconnect_connection(&self, conn_id: usize) {
        if let Some(handle) = self.connections.lock().unwrap().remove(&conn_id) {
            handle.abort();
        }
    }

    /// Start a mock server that pops responses in FIFO order (repeating the last response if
    /// more requests arrive than configured).
    pub async fn from_responses(responses: impl IntoIterator<Item = CannedResponse>) -> Self {
        let queue = Arc::new(Mutex::new(responses.into_iter().collect::<VecDeque<_>>()));
        Self::start(move |_conn_id, req, mut respond| {
            let queue = queue.clone();
            async move {
                let _ = drain_body(&mut req.into_body()).await;
                let canned = {
                    let mut guard = queue.lock().expect("lock queue");
                    if guard.len() > 1 {
                        guard.pop_front().expect("non-empty queue")
                    } else {
                        guard
                            .front()
                            .cloned()
                            .unwrap_or_else(|| CannedResponse::new(500, "exhausted mock queue"))
                    }
                };
                let mut resp = Response::builder().status(canned.status);
                for (k, v) in canned.headers {
                    resp = resp.header(k, v);
                }
                let resp = resp.body(()).expect("valid response");
                if canned.body.is_empty() {
                    let _ = respond.send_response(resp, true);
                } else if let Ok(mut send_stream) = respond.send_response(resp, false) {
                    let _ = send_stream.send_data(canned.body, true);
                }
            }
        })
        .await
    }

    pub fn endpoint_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn connection_count(&self) -> usize {
        self.connection_count.load(Ordering::SeqCst)
    }

    pub fn request_count(&self) -> usize {
        self.request_count.load(Ordering::SeqCst)
    }

    pub fn client(&self, retry: RetryConfig) -> S2 {
        self.client_with(|cfg| cfg.with_retry(retry))
    }

    pub fn client_with(&self, configure: impl FnOnce(S2Config) -> S2Config) -> S2 {
        let endpoints = S2Endpoints::single(self.endpoint_url()).expect("valid endpoints");
        let config = configure(S2Config::new("test-token").with_endpoints(endpoints));
        S2::new(config).expect("valid S2 client")
    }

    pub fn stream(&self, retry: RetryConfig) -> S2Stream {
        self.stream_with(|cfg| cfg.with_retry(retry))
    }

    pub fn stream_with(&self, configure: impl FnOnce(S2Config) -> S2Config) -> S2Stream {
        let (basin_name, stream_name) = test_basin_and_stream();
        self.client_with(configure)
            .basin(basin_name)
            .stream(stream_name)
    }
}

impl Drop for MockH2Server {
    fn drop(&mut self) {
        self.task.abort();
        for handle in self.connections.lock().unwrap().values() {
            handle.abort();
        }
    }
}

/// Raw TCP listener that accepts connections and never sends a TLS ServerHello.
pub struct StallingTlsServer {
    addr: SocketAddr,
    accepted: Arc<Notify>,
    task: JoinHandle<()>,
}

impl StallingTlsServer {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind stalling listener");
        let addr = listener.local_addr().expect("stalling local_addr");
        let accepted = Arc::new(Notify::new());
        let accepted_tx = accepted.clone();
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
                accepted_tx.notify_waiters();
            }
        });
        Self {
            addr,
            accepted,
            task,
        }
    }

    pub fn endpoint_url(&self) -> String {
        format!("https://{}", self.addr)
    }

    pub async fn wait_accepted(&self) {
        self.accepted.notified().await;
    }

    pub fn client_with(&self, configure: impl FnOnce(S2Config) -> S2Config) -> S2 {
        let endpoints = S2Endpoints::single(self.endpoint_url()).expect("valid endpoints");
        let config = configure(
            S2Config::new("test-token")
                .with_endpoints(endpoints)
                .with_tls(
                    s2_sdk::types::TlsConfig::new().with_insecure_skip_cert_verification(true),
                ),
        );
        S2::new(config).expect("valid S2 client")
    }
}

impl Drop for StallingTlsServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Ergonomic wrapper around an open `s2s/proto` HTTP/2 response stream.
pub struct S2sResponder(h2::SendStream<Bytes>);

impl S2sResponder {
    pub fn open(mut respond: SendResponse<Bytes>) -> Option<Self> {
        let resp = Response::builder()
            .status(200)
            .header("content-type", "s2s/proto")
            .body(())
            .expect("valid s2s response");
        respond.send_response(resp, false).ok().map(Self)
    }

    pub fn send_regular(&mut self, payload: &[u8], reconnect_advised: bool, end_stream: bool) {
        let _ = self.0.send_data(
            encode_s2s_regular_frame(payload, reconnect_advised),
            end_stream,
        );
    }

    pub fn send_ack(&mut self, start: u64, end: u64, reconnect_advised: bool, end_stream: bool) {
        self.send_regular(&proto_append_ack(start, end), reconnect_advised, end_stream);
    }

    pub fn send_raw(&mut self, bytes: Bytes, end_stream: bool) {
        let _ = self.0.send_data(bytes, end_stream);
    }

    pub fn send_terminal(&mut self, status: u16, body: &[u8]) {
        let _ = self
            .0
            .send_data(encode_s2s_terminal_frame(status, body), true);
    }

    pub fn send_eof(&mut self) {
        let _ = self.0.send_data(Bytes::new(), true);
    }

    pub fn reset(&mut self, reason: h2::Reason) {
        self.0.send_reset(reason);
    }

    pub async fn wait_reset(&mut self) -> Result<h2::Reason, h2::Error> {
        std::future::poll_fn(|cx| self.0.poll_reset(cx)).await
    }

    /// Push `frame` chunks using HTTP/2 send flow control until the stream receive window is
    /// completely exhausted (`capacity() == 0` and `poll_capacity` returns `Poll::Pending`),
    /// proving the peer has buffered the full window without releasing credit. Returns the total
    /// number of bytes pushed before exhaustion.
    pub async fn saturate_stream_window(&mut self, frame: &Bytes) -> usize {
        let mut total_sent = 0;
        loop {
            self.0.reserve_capacity(frame.len());
            let poll_cap =
                std::future::poll_fn(|cx| std::task::Poll::Ready(self.0.poll_capacity(cx)));
            match poll_cap.await {
                std::task::Poll::Ready(Some(Ok(cap))) if cap > 0 => {
                    let n = cap.min(frame.len());
                    let _ = self.0.send_data(frame.slice(..n), false);
                    total_sent += n;
                    // Yield so the h2 connection driver can flush DATA frames to the socket.
                    tokio::task::yield_now().await;
                }
                std::task::Poll::Pending => {
                    // Confirm capacity stays exhausted briefly rather than seeing a transient
                    // `Pending` while a `WINDOW_UPDATE` is still in flight.
                    let reopened = tokio::time::timeout(
                        Duration::from_millis(20),
                        std::future::poll_fn(|cx| self.0.poll_capacity(cx)),
                    )
                    .await;
                    if let Ok(Some(Ok(cap))) = reopened
                        && cap > 0
                    {
                        let n = cap.min(frame.len());
                        let _ = self.0.send_data(frame.slice(..n), false);
                        total_sent += n;
                        tokio::task::yield_now().await;
                        continue;
                    }
                    return total_sent;
                }
                _ => return total_sent,
            }
        }
    }
}

pub fn send_json(mut respond: SendResponse<Bytes>, status: u16, body: impl Into<Bytes>) {
    let body = body.into();
    let resp = Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(())
        .expect("valid json response");
    if body.is_empty() {
        let _ = respond.send_response(resp, true);
    } else if let Ok(mut send) = respond.send_response(resp, false) {
        let _ = send.send_data(body, true);
    }
}

pub fn send_proto(mut respond: SendResponse<Bytes>, body: impl Into<Bytes>) {
    let resp = Response::builder()
        .status(200)
        .header("content-type", "application/protobuf")
        .body(())
        .expect("valid proto response");
    if let Ok(mut send) = respond.send_response(resp, false) {
        let _ = send.send_data(body.into(), true);
    }
}

pub fn send_tail_json(respond: SendResponse<Bytes>, status: u16, seq_num: u64, timestamp: u64) {
    send_json(
        respond,
        status,
        format!(r#"{{"tail":{{"seq_num":{seq_num},"timestamp":{timestamp}}}}}"#),
    );
}

pub async fn advance_virtual_time(duration: Duration) {
    tokio::time::pause();
    tokio::time::advance(duration).await;
    tokio::time::resume();
}

pub async fn read_append_input(
    body: &mut h2::RecvStream,
    buf: &mut BytesMut,
) -> Option<s2_api::v1::stream::proto::AppendInput> {
    match read_one_s2s_frame(body, buf, true).await? {
        SessionMessage::Regular(regular) => {
            let payload = regular.decompressed().expect("valid compressed s2s frame");
            Some(
                s2_api::v1::stream::proto::AppendInput::decode(payload)
                    .expect("valid AppendInput protobuf"),
            )
        }
        SessionMessage::Terminal(_) => None,
    }
}

pub async fn drain_body(body: &mut h2::RecvStream) -> Bytes {
    let mut out = BytesMut::new();
    while let Some(Ok(chunk)) = body.data().await {
        let len = chunk.len();
        out.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(len);
    }
    out.freeze()
}

pub fn header_str<'a>(req: &'a Request<h2::RecvStream>, name: &str) -> Option<&'a str> {
    req.headers().get(name).and_then(|v| v.to_str().ok())
}

pub fn query_pairs(uri: &http::Uri) -> BTreeMap<String, String> {
    uri.query()
        .and_then(|q| serde_urlencoded::from_str::<Vec<(String, String)>>(q).ok())
        .map(|pairs| pairs.into_iter().collect())
        .unwrap_or_default()
}

pub fn no_retry_config() -> RetryConfig {
    RetryConfig::new().with_max_attempts(1)
}

pub fn fast_retry_config(max_attempts: u32) -> RetryConfig {
    RetryConfig::new()
        .with_max_attempts(max_attempts)
        .with_min_base_delay(Duration::ZERO)
        .with_max_base_delay(Duration::ZERO)
}

pub fn test_basin_and_stream() -> (BasinName, StreamName) {
    (
        "test-basin".parse().expect("valid basin"),
        "test-stream".parse().expect("valid stream"),
    )
}

pub fn sample_append_input() -> AppendInput {
    AppendInput::from(AppendRecord::new("payload"))
}

pub fn sized_append_input(body_len: usize) -> AppendInput {
    AppendInput::from(AppendRecord::new(vec![b'x'; body_len]))
}

pub fn encode_s2s_terminal_frame(status: u16, body: &[u8]) -> Bytes {
    let frame_len = 1 + 2 + body.len();
    let mut out = Vec::with_capacity(3 + frame_len);
    out.push(((frame_len >> 16) & 0xff) as u8);
    out.push(((frame_len >> 8) & 0xff) as u8);
    out.push((frame_len & 0xff) as u8);
    out.push(0x80); // terminal, uncompressed
    out.extend_from_slice(&status.to_be_bytes());
    out.extend_from_slice(body);
    Bytes::from(out)
}

pub fn encode_s2s_regular_frame(payload: &[u8], reconnect_advised: bool) -> Bytes {
    let frame_len = 1 + payload.len();
    let mut out = Vec::with_capacity(3 + frame_len);
    out.push(((frame_len >> 16) & 0xff) as u8);
    out.push(((frame_len >> 8) & 0xff) as u8);
    out.push((frame_len & 0xff) as u8);
    out.push(if reconnect_advised { 0x10 } else { 0x00 });
    out.extend_from_slice(payload);
    Bytes::from(out)
}

pub fn proto_append_ack(start: u64, end: u64) -> Vec<u8> {
    ProtoAppendAck {
        start: Some(ProtoStreamPosition {
            seq_num: start,
            timestamp: 1000,
        }),
        end: Some(ProtoStreamPosition {
            seq_num: end,
            timestamp: 1000,
        }),
        tail: Some(ProtoStreamPosition {
            seq_num: end,
            timestamp: 1000,
        }),
    }
    .encode_to_vec()
}

pub fn proto_read_batch(seq_num: u64, tail_seq: u64) -> Vec<u8> {
    ProtoReadBatch {
        records: vec![ProtoSequencedRecord {
            seq_num,
            timestamp: 1000u64.saturating_add(seq_num),
            headers: vec![],
            body: Bytes::from_static(b"rec"),
        }],
        tail: Some(ProtoStreamPosition {
            seq_num: tail_seq,
            timestamp: 1000u64.saturating_add(tail_seq),
        }),
    }
    .encode_to_vec()
}

pub fn proto_read_batch_records_base(
    seq_nums: &[u64],
    tail_seq: Option<u64>,
    base_ts: u64,
) -> Vec<u8> {
    ProtoReadBatch {
        records: seq_nums
            .iter()
            .map(|&seq_num| ProtoSequencedRecord {
                seq_num,
                timestamp: base_ts.saturating_add(seq_num),
                headers: vec![],
                body: Bytes::from(format!("rec-{seq_num}")),
            })
            .collect(),
        tail: tail_seq.map(|seq_num| ProtoStreamPosition {
            seq_num,
            timestamp: base_ts.saturating_add(seq_num),
        }),
    }
    .encode_to_vec()
}

pub fn proto_read_batch_records(seq_nums: &[u64], tail_seq: Option<u64>) -> Vec<u8> {
    proto_read_batch_records_base(seq_nums, tail_seq, 1000)
}

pub fn proto_heartbeat(tail_seq: u64) -> Vec<u8> {
    proto_read_batch_records(&[], Some(tail_seq))
}

pub fn proto_heartbeat_at(tail_seq: u64, timestamp: u64) -> Vec<u8> {
    ProtoReadBatch {
        records: vec![],
        tail: Some(ProtoStreamPosition {
            seq_num: tail_seq,
            timestamp,
        }),
    }
    .encode_to_vec()
}

pub async fn read_exact_h2_bytes(body: &mut h2::RecvStream, min_bytes: usize) -> usize {
    let mut total = 0;
    while total < min_bytes {
        match body.data().await {
            Some(Ok(chunk)) => total += chunk.len(),
            _ => break,
        }
    }
    total
}

pub async fn read_one_s2s_frame(
    body: &mut h2::RecvStream,
    buf: &mut BytesMut,
    release_flow_control: bool,
) -> Option<SessionMessage> {
    let mut decoder = FrameDecoder;
    loop {
        if let Ok(Some(msg)) = decoder.decode(buf) {
            return Some(msg);
        }
        match body.data().await {
            Some(Ok(chunk)) => {
                let len = chunk.len();
                buf.extend_from_slice(&chunk);
                if release_flow_control {
                    let _ = body.flow_control().release_capacity(len);
                }
            }
            _ => return None,
        }
    }
}

pub fn gzip_bytes(input: &[u8]) -> Bytes {
    let mut enc = GzEncoder::new(Vec::new(), GzCompression::default());
    enc.write_all(input).expect("gzip write");
    Bytes::from(enc.finish().expect("gzip finish"))
}

pub fn zstd_bytes(input: &[u8]) -> Bytes {
    Bytes::from(zstd::bulk::compress(input, 0).expect("zstd compress"))
}

pub fn specs_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../api/specs")
        .join(rel)
}

pub fn read_json<T: for<'de> Deserialize<'de>>(rel: &str) -> T {
    let path = specs_path(rel);
    let data = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&data)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()))
}

pub fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(hex.len().is_multiple_of(2), "odd hex length: {hex}");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

pub fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}

/// Shared representation of vector entries that branch on `if_representable` / `otherwise` (`D4`).
///
/// Rust's `u64` covers the full `0..=2^64 - 1` API range, so `resolve_u64` checks `all_u64`
/// (whether every input integer is representable as `u64` without overflow).
#[derive(Deserialize)]
#[serde(untagged)]
pub enum Conditional<T> {
    Branch { if_representable: T, otherwise: T },
    Direct(T),
}

impl<T> Conditional<T> {
    pub fn resolve(&self, representable: bool) -> &T {
        match self {
            Self::Branch {
                if_representable,
                otherwise,
            } => {
                if representable {
                    if_representable
                } else {
                    otherwise
                }
            }
            Self::Direct(v) => v,
        }
    }
}

/// Deserializes a decimal-string-encoded `u64` from shared conformance vector JSON files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct U64Str(pub u64);

impl<'de> Deserialize<'de> for U64Str {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        s.parse::<u64>().map(Self).map_err(serde::de::Error::custom)
    }
}

/// Mock HTTP/2 server that acks every unary or session `AppendInput` starting at its
/// `match_seq_num` (default `0`), and answers `GET` requests with an empty tail.
pub async fn start_echo_match_seq_append_server() -> MockH2Server {
    MockH2Server::start(|_conn_id, req, respond| async move {
        if req.method() == http::Method::GET {
            send_tail_json(respond, 200, 0, 0);
        } else if header_str(&req, "content-type") == Some("s2s/proto") {
            let Some(mut s2s) = S2sResponder::open(respond) else {
                return;
            };
            let mut body = req.into_body();
            let mut buf = BytesMut::new();
            while let Some(input) = read_append_input(&mut body, &mut buf).await {
                let start = input.match_seq_num.unwrap_or(0);
                let end = start + input.records.len() as u64;
                s2s.send_ack(start, end, false, false);
            }
            s2s.send_eof();
        } else {
            let mut body = req.into_body();
            let raw = drain_body(&mut body).await;
            let input = ProtoAppendInput::decode(raw).expect("valid unary AppendInput");
            let start = input.match_seq_num.unwrap_or(0);
            let end = start + input.records.len() as u64;
            send_proto(respond, proto_append_ack(start, end));
        }
    })
    .await
}

/// Mock HTTP/2 server that accepts `s2s/proto` append streams and monotonically acks every batch
/// starting from sequence number `0`.
pub async fn auto_ack_s2s_server() -> MockH2Server {
    MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        let mut seq = 0u64;
        while let Some(input) = read_append_input(&mut body, &mut buf).await {
            let next = seq + input.records.len() as u64;
            s2s.send_ack(seq, next, false, false);
            seq = next;
        }
        s2s.send_eof();
    })
    .await
}

/// Compact structured name for [`AppendError`] chains, e.g. `"SessionClosed(Aborted)"`,
/// `"Indefinite(SeqNumMismatch)"`, `"Server(503)"`, `"SessionClosed(None)"`.
pub fn err_kind(err: &AppendError) -> String {
    match err {
        AppendError::SessionClosed(c) => match c.failure() {
            Some(inner) => format!("SessionClosed({})", err_kind(inner)),
            None => "SessionClosed(None)".to_owned(),
        },
        AppendError::IndefiniteAppend(w) => {
            format!("Indefinite({})", err_kind(w.final_attempt_error()))
        }
        AppendError::SeqNumMismatch(_) => "SeqNumMismatch".to_owned(),
        AppendError::FencingTokenMismatch(_) => "FencingTokenMismatch".to_owned(),
        AppendError::Server(se) => format!("Server({})", se.status.as_u16()),
        AppendError::Validation(_) => "Validation".to_owned(),
        AppendError::Connect(_) => "Connect".to_owned(),
        AppendError::ConnectionLost(_) => "ConnectionLost".to_owned(),
        AppendError::Timeout(_) => "Timeout".to_owned(),
        AppendError::Protocol(_) => "Protocol".to_owned(),
        AppendError::ClientClosed(_) => "ClientClosed".to_owned(),
        AppendError::Aborted(_) => "Aborted".to_owned(),
        _ => "Unknown".to_owned(),
    }
}

/// Drain an HTTP/2 request body until `RST_STREAM(CANCEL)` arrives (`T10`), asserting the reset
/// was actively observed and returning total DATA bytes received before the reset.
pub async fn drain_until_cancel(body: &mut h2::RecvStream, context: &str) -> usize {
    let mut total = 0usize;
    let mut saw_cancel = false;
    while let Ok(Some(item)) = tokio::time::timeout(Duration::from_secs(2), body.data()).await {
        match item {
            Ok(chunk) => total += chunk.len(),
            Err(err) => {
                saw_cancel = err.is_reset() && err.reason() == Some(h2::Reason::CANCEL);
                break;
            }
        }
    }
    assert!(saw_cancel, "{context}");
    total
}

/// Build a custom `Waker` that invokes `inspect` synchronously on wake and tracks wakeup state.
pub fn inspect_waker(
    f: impl Fn() + Send + Sync + 'static,
) -> (Waker, Arc<AtomicBool>, Arc<Notify>) {
    struct InspectWake<F> {
        inspect: F,
        woken: Arc<AtomicBool>,
        notify: Arc<Notify>,
    }
    impl<F: Fn() + Send + Sync> Wake for InspectWake<F> {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            (self.inspect)();
            self.woken.store(true, Ordering::SeqCst);
            self.notify.notify_one();
        }
    }
    let woken = Arc::new(AtomicBool::new(false));
    let notify = Arc::new(Notify::new());
    let waker = Waker::from(Arc::new(InspectWake {
        inspect: f,
        woken: woken.clone(),
        notify: notify.clone(),
    }));
    (waker, woken, notify)
}

/// Channel-driven mock HTTP/2 server for step-by-step deterministic tests without nested closures
/// or `Arc<Notify>` boilerplate. Automatically answers `GET` requests (e.g. `check_tail` warm-ups).
pub struct ScriptedServer {
    pub server: MockH2Server,
    rx: mpsc::UnboundedReceiver<ScriptedRequest>,
}

pub struct ScriptedRequest {
    pub conn_id: usize,
    pub attempt_header: Option<String>,
    pub body: h2::RecvStream,
    pub respond: SendResponse<Bytes>,
}

pub struct ScriptedAttempt {
    pub conn_id: usize,
    pub attempt_header: Option<String>,
    pub body: h2::RecvStream,
    pub buf: BytesMut,
    pub s2s: S2sResponder,
}

impl ScriptedServer {
    pub async fn start() -> Self {
        Self::new(None).await
    }

    pub async fn with_initial_window(window: u32) -> Self {
        Self::new(Some(window)).await
    }

    async fn new(window: Option<u32>) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let handler = move |conn_id, req: Request<h2::RecvStream>, respond: SendResponse<Bytes>| {
            let tx = tx.clone();
            async move {
                if req.method() == http::Method::GET {
                    send_tail_json(respond, 200, 0, 0);
                    return;
                }
                let attempt_header = header_str(&req, "s2-attempt").map(str::to_owned);
                let _ = tx.send(ScriptedRequest {
                    conn_id,
                    attempt_header,
                    body: req.into_body(),
                    respond,
                });
            }
        };
        let server = match window {
            Some(w) => MockH2Server::start_with_initial_window(w, handler).await,
            None => MockH2Server::start(handler).await,
        };
        Self { server, rx }
    }

    pub fn client(&self, retry: RetryConfig) -> S2 {
        self.server.client(retry)
    }

    pub fn stream(&self, retry: RetryConfig) -> S2Stream {
        self.server.stream(retry)
    }

    pub fn stream_with(&self, configure: impl FnOnce(S2Config) -> S2Config) -> S2Stream {
        self.server.stream_with(configure)
    }

    pub async fn next_request(&mut self) -> ScriptedRequest {
        tokio::time::timeout(Duration::from_secs(2), self.rx.recv())
            .await
            .expect("timed out waiting for scripted request")
            .expect("scripted server channel closed")
    }

    pub async fn accept(&mut self) -> ScriptedAttempt {
        let req = self.next_request().await;
        req.open_s2s()
    }
}

impl ScriptedRequest {
    pub fn open_s2s(self) -> ScriptedAttempt {
        let s2s = S2sResponder::open(self.respond).expect("open 200 OK s2s stream");
        ScriptedAttempt {
            conn_id: self.conn_id,
            attempt_header: self.attempt_header,
            body: self.body,
            buf: BytesMut::new(),
            s2s,
        }
    }
}

impl ScriptedAttempt {
    pub async fn recv(&mut self) -> ProtoAppendInput {
        tokio::time::timeout(
            Duration::from_secs(2),
            read_append_input(&mut self.body, &mut self.buf),
        )
        .await
        .expect("timed out waiting for AppendInput frame")
        .expect("append stream ended before expected AppendInput")
    }

    pub async fn recv_no_release(&mut self) -> ProtoAppendInput {
        let msg = tokio::time::timeout(
            Duration::from_secs(2),
            read_one_s2s_frame(&mut self.body, &mut self.buf, false),
        )
        .await
        .expect("timed out waiting for AppendInput frame")
        .expect("append stream ended before expected AppendInput");
        let SessionMessage::Regular(frame) = msg else {
            panic!("expected regular s2s frame");
        };
        let payload = frame.decompressed().expect("valid compressed s2s frame");
        ProtoAppendInput::decode(payload).expect("valid AppendInput protobuf")
    }

    pub fn ack(&mut self, start: u64, end: u64) {
        self.s2s.send_ack(start, end, false, false);
    }

    pub fn ack_advised(&mut self, start: u64, end: u64) {
        self.s2s.send_ack(start, end, true, false);
    }

    pub fn raw(&mut self, bytes: Bytes, eos: bool) {
        self.s2s.send_raw(bytes, eos);
    }

    pub fn terminal(&mut self, status: u16, body: &[u8]) {
        self.s2s.send_terminal(status, body);
    }

    pub fn eof(&mut self) {
        self.s2s.send_eof();
    }

    pub fn reset(&mut self, reason: h2::Reason) {
        self.s2s.reset(reason);
    }

    pub async fn wait_reset(&mut self) -> Option<h2::Reason> {
        tokio::time::timeout(Duration::from_secs(2), self.s2s.wait_reset())
            .await
            .expect("timed out waiting for stream reset")
            .ok()
    }
}

/// Uniform handle over [`AppendSession`] and [`Producer`] for running shared concurrency, race,
/// and lifecycle tests across both surfaces without copy-pasting test bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleMode {
    Session,
    Producer,
}

impl HandleMode {
    pub const ALL: [Self; 2] = [Self::Session, Self::Producer];
}

pub struct AppendHandleState {
    pub status: AppendSessionStatus,
    pub unacked_bytes: usize,
    pub unacked_count: usize,
    pub acked_count: u64,
    pub last_ack: Option<AppendAck>,
}

pub enum AppendHandle {
    Session(AppendSession),
    Producer(Producer),
}

#[derive(Debug)]
pub enum AppendTicket {
    Batch(BatchTicket),
    Record(RecordTicket),
}

#[derive(Debug)]
pub enum AppendPermitHandle {
    Batch(BatchPermit),
    Record(RecordPermit),
}

impl AppendHandle {
    pub fn open(mode: HandleMode, stream: &S2Stream) -> Self {
        match mode {
            HandleMode::Session => Self::Session(
                stream
                    .append_session(AppendSessionConfig::new())
                    .expect("open append session"),
            ),
            HandleMode::Producer => Self::Producer(
                stream
                    .producer(ProducerConfig::new().with_linger(Duration::ZERO))
                    .expect("open producer"),
            ),
        }
    }

    pub fn open_with_linger(mode: HandleMode, stream: &S2Stream, linger: Duration) -> Self {
        match mode {
            HandleMode::Session => Self::open(mode, stream),
            HandleMode::Producer => Self::Producer(
                stream
                    .producer(ProducerConfig::new().with_linger(linger))
                    .expect("open producer"),
            ),
        }
    }

    pub fn open_with_max_unacked_bytes(mode: HandleMode, stream: &S2Stream, bytes: usize) -> Self {
        match mode {
            HandleMode::Session => Self::Session(
                stream
                    .append_session(AppendSessionConfig::new().with_max_unacked_bytes(bytes))
                    .expect("open append session"),
            ),
            HandleMode::Producer => Self::Producer(
                stream
                    .producer(
                        ProducerConfig::new()
                            .with_max_unacked_bytes(bytes)
                            .with_max_batch_bytes((1024 * 1024).min(bytes / 2))
                            .with_linger(Duration::ZERO),
                    )
                    .expect("open producer"),
            ),
        }
    }

    pub async fn reserve(&self, bytes: usize) -> Result<AppendPermitHandle, AppendError> {
        match self {
            Self::Session(s) => s.reserve(bytes).await.map(AppendPermitHandle::Batch),
            Self::Producer(p) => p.reserve(bytes).await.map(AppendPermitHandle::Record),
        }
    }

    pub async fn submit_sample(&self) -> Result<AppendTicket, AppendError> {
        match self {
            Self::Session(s) => s
                .submit(sample_append_input())
                .await
                .map(AppendTicket::Batch),
            Self::Producer(p) => p
                .submit(AppendRecord::new("payload"))
                .await
                .map(AppendTicket::Record),
        }
    }

    pub async fn submit_sized(&self, body_len: usize) -> Result<AppendTicket, AppendError> {
        match self {
            Self::Session(s) => s
                .submit(sized_append_input(body_len))
                .await
                .map(AppendTicket::Batch),
            Self::Producer(p) => p
                .submit(AppendRecord::new(vec![b'x'; body_len]))
                .await
                .map(AppendTicket::Record),
        }
    }

    pub fn state(&self) -> AppendHandleState {
        match self {
            Self::Session(s) => {
                let st = s.state();
                AppendHandleState {
                    status: st.status,
                    unacked_bytes: st.unacked_bytes,
                    unacked_count: st.unacked_batches,
                    acked_count: st.acked_batches,
                    last_ack: st.last_ack,
                }
            }
            Self::Producer(p) => {
                let st = p.state();
                AppendHandleState {
                    status: st.status,
                    unacked_bytes: st.unacked_bytes,
                    unacked_count: st.unacked_records,
                    acked_count: st.acked_records,
                    last_ack: st.last_ack,
                }
            }
        }
    }

    pub fn status(&self) -> AppendSessionStatus {
        self.state().status
    }

    pub fn is_open(&self) -> bool {
        self.state().status.is_open()
    }

    pub fn unacked_bytes(&self) -> usize {
        self.state().unacked_bytes
    }

    pub fn unacked_count(&self) -> usize {
        self.state().unacked_count
    }

    pub fn acked_count(&self) -> u64 {
        self.state().acked_count
    }

    pub fn last_ack(&self) -> Option<AppendAck> {
        self.state().last_ack
    }

    pub async fn flush(&self) -> Result<(), AppendError> {
        match self {
            Self::Session(s) => s.flush().await,
            Self::Producer(p) => p.flush().await,
        }
    }

    pub async fn close(&self) -> Result<(), AppendError> {
        match self {
            Self::Session(s) => s.close().await,
            Self::Producer(p) => p.close().await,
        }
    }

    pub fn abort(&self) {
        match self {
            Self::Session(s) => s.abort(),
            Self::Producer(p) => p.abort(),
        }
    }
}

impl AppendPermitHandle {
    pub fn submit_sample(self) -> Result<AppendTicket, AppendError> {
        match self {
            Self::Batch(p) => p.submit(sample_append_input()).map(AppendTicket::Batch),
            Self::Record(p) => p
                .submit(AppendRecord::new("payload"))
                .map(AppendTicket::Record),
        }
    }
}

impl AppendTicket {
    pub fn poll_now(&mut self) -> Option<Result<u64, AppendError>> {
        self.now_or_never()
    }
}

impl Future for AppendTicket {
    type Output = Result<u64, AppendError>;

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        match self.get_mut() {
            Self::Batch(t) => Pin::new(t).poll(cx).map(|r| r.map(|a| a.start.seq_num)),
            Self::Record(t) => Pin::new(t).poll(cx).map(|r| r.map(|a| a.seq_num)),
        }
    }
}

/// Assert that unary `append()` and `AppendSession::submit()` both accept a valid `AppendInput`
/// (returning the expected `match_seq_num` ack range) or both reject an invalid `AppendInput`
/// with `ValidationError` before sending any HTTP request (`A2`).
pub async fn assert_append_input_validation(
    server: &MockH2Server,
    stream: &S2Stream,
    label: &str,
    input: AppendInput,
    expect_valid: bool,
) {
    let expected_start = input.match_seq_num().unwrap_or(0);
    let expected_end = expected_start.wrapping_add(input.records().len() as u64);
    let reqs_before = server.request_count();

    let unary_res = stream.append(input.clone()).await;
    if expect_valid {
        let ack = unary_res.unwrap_or_else(|e| panic!("{label}: unary expected valid, got {e:?}"));
        assert_eq!(ack.start.seq_num, expected_start, "{label}");
        assert_eq!(ack.end.seq_num, expected_end, "{label}");

        let session = stream.append_session(Default::default()).unwrap();
        let ticket = session
            .submit(input)
            .await
            .unwrap_or_else(|e| panic!("{label}: session expected valid, got {e:?}"));
        let session_ack = ticket.await.unwrap();
        assert_eq!(session_ack.start.seq_num, expected_start, "{label}");
        assert_eq!(session_ack.end.seq_num, expected_end, "{label}");
        session.close().await.unwrap();
    } else {
        let Err(s2_sdk::error::AppendError::Validation(unary_err)) = unary_res else {
            panic!("{label}: unary expected ValidationError, got {unary_res:?}");
        };
        let unary_msg = unary_err.to_string();
        assert!(
            unary_msg.contains("append")
                && unary_msg.contains("test-basin")
                && unary_msg.contains("test-stream"),
            "{label}: unary validation error missing E7 context: {unary_msg}"
        );
        let session = stream.append_session(Default::default()).unwrap();
        let session_res = session.submit(input).await;
        let Err(s2_sdk::error::AppendError::Validation(session_err)) = session_res else {
            panic!("{label}: session expected ValidationError, got {session_res:?}");
        };
        let session_msg = session_err.to_string();
        assert!(
            session_msg.contains("append_session")
                && session_msg.contains("test-basin")
                && session_msg.contains("test-stream"),
            "{label}: session validation error missing E7 context: {session_msg}"
        );
        assert_eq!(
            server.request_count(),
            reqs_before,
            "{label}: invalid batch must not send any HTTP request"
        );
        session.close().await.unwrap();
    }
}
