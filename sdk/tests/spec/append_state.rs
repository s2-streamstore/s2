use std::{collections::HashMap, future::Future, pin::Pin, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use prost::Message as _;
use s2_api::v1::stream::proto::{
    AppendAck as ProtoAppendAck, StreamPosition as ProtoStreamPosition,
};
use s2_sdk::{
    S2,
    error::{AppendError, S2Error},
    producer::{ProducerConfig, RecordAck, RecordTicket},
    session::{AppendSessionConfig, AppendSessionStatus, BatchTicket},
    types::{
        AppendAck, AppendInput, AppendRecord, AppendRetryPolicy, FencingToken, S2Config,
        S2Endpoints, StreamPosition,
    },
};
use serde::{Deserialize, Deserializer};
use tokio::{net::TcpListener, sync::mpsc};

use crate::support::*;

const STEP_TIMEOUT: Duration = Duration::from_secs(3);

async fn step_timeout<F: Future>(label: &str, what: &str, fut: F) -> F::Output {
    tokio::time::timeout(STEP_TIMEOUT, fut)
        .await
        .unwrap_or_else(|_| panic!("{label}: timed out waiting for {what}"))
}

#[derive(Deserialize)]
struct AppendStateFile {
    cases: Vec<AppendStateCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AppendStateCase {
    rule: String,
    name: String,
    mode: String,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    max_attempts: Option<u32>,
    #[serde(default)]
    append_retry_policy: Option<String>,
    #[serde(default)]
    connect_error: bool,
    #[serde(default)]
    max_unacked_bytes: Option<usize>,
    #[serde(default)]
    max_batch_bytes: Option<usize>,
    #[serde(default)]
    max_batch_records: Option<usize>,
    #[serde(default)]
    fencing_token: Option<String>,
    #[serde(default)]
    match_seq_num: Option<U64Str>,
    steps: Conditional<Vec<AppendStateStep>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PosSpec {
    seq_num: U64Str,
    timestamp: U64Str,
}

impl PosSpec {
    fn to_pos(&self) -> StreamPosition {
        StreamPosition::new(self.seq_num.0, self.timestamp.0)
    }

    fn to_proto(&self) -> ProtoStreamPosition {
        ProtoStreamPosition {
            seq_num: self.seq_num.0,
            timestamp: self.timestamp.0,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckSpec {
    start: PosSpec,
    end: PosSpec,
    tail: PosSpec,
}

impl AckSpec {
    fn to_ack(&self) -> AppendAck {
        AppendAck::new(self.start.to_pos(), self.end.to_pos(), self.tail.to_pos())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordAckExpect {
    seq_num: U64Str,
    #[serde(default)]
    batch: Option<AckSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordSpec {
    body_len: usize,
    #[serde(default)]
    timestamp: Option<U64Str>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorResponseSpec {
    status: u16,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    assignable_seq_num: Option<String>,
    #[serde(default)]
    current_fencing_token: Option<String>,
}

#[derive(Default)]
enum Nullable<T> {
    #[default]
    Omitted,
    Null,
    Some(T),
}

fn deserialize_nullable<'de, D, T>(deserializer: D) -> Result<Nullable<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(|opt| match opt {
        Some(v) => Nullable::Some(v),
        None => Nullable::Null,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorExpect {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    assignable_seq_num: Option<U64Str>,
    #[serde(default)]
    current_fencing_token: Option<String>,
    #[serde(default)]
    has_no_side_effects: Option<bool>,
    #[serde(default)]
    is_retryable: Option<bool>,
    #[serde(default)]
    final_attempt_error: Option<Box<ErrorExpect>>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    failure: Nullable<Box<ErrorExpect>>,
    #[serde(default)]
    root_cause: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateExpect {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    is_open: Option<bool>,
    unacked_bytes: usize,
    #[serde(default)]
    unacked_batches: Option<usize>,
    #[serde(default)]
    acked_batches: Option<u64>,
    #[serde(default)]
    unacked_records: Option<usize>,
    #[serde(default)]
    acked_records: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    last_ack: Nullable<AckSpec>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    failure: Nullable<Box<ErrorExpect>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SubmitExpect {
    Status(String), // "accepted" | "pending"
    Error { error: ErrorExpect },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AwaitExpect {
    Status(String), // "ok" | "accepted"
    Ack { ack: AckSpec },
    RecordAck { record_ack: RecordAckExpect },
    Error { error: ErrorExpect },
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum AppendStateStep {
    Check {
        expect: StateExpect,
    },
    Submit {
        id: String,
        #[serde(default)]
        records: Option<Vec<RecordSpec>>,
        #[serde(default)]
        body_len: Option<usize>,
        #[serde(default)]
        timestamp: Option<U64Str>,
        #[serde(default)]
        match_seq_num: Option<U64Str>,
        #[serde(default)]
        fencing_token: Option<String>,
        expect: SubmitExpect,
    },
    CancelSubmit {
        id: String,
    },
    ExpectRequest {
        attempt: u32,
        #[serde(default)]
        new_connection: bool,
        #[serde(default)]
        response: Option<ErrorResponseSpec>,
    },
    ExpectSend {
        record_count: usize,
        #[serde(default)]
        match_seq_num: Option<U64Str>,
        #[serde(default)]
        fencing_token: Option<String>,
    },
    ExpectAttemptClosed,
    SendAck {
        start: PosSpec,
        end: PosSpec,
        tail: PosSpec,
        #[serde(default)]
        reconnect_advised: bool,
    },
    SendError {
        status: u16,
        #[serde(default)]
        code: Option<String>,
        #[serde(default)]
        message: Option<String>,
        #[serde(default)]
        assignable_seq_num: Option<String>,
        #[serde(default)]
        current_fencing_token: Option<String>,
    },
    SendCleanEnd,
    SendTruncatedEnd,
    SendMalformedFrame,
    Disconnect,
    Flush {
        id: String,
        #[serde(default)]
        pending: bool,
        #[serde(default)]
        expect: Option<AwaitExpect>,
        #[serde(default)]
        state: Option<StateExpect>,
    },
    Close {
        id: String,
        #[serde(default)]
        pending: bool,
        #[serde(default)]
        expect: Option<AwaitExpect>,
        #[serde(default)]
        state: Option<StateExpect>,
    },
    Abort,
    ClientClose,
    Await {
        id: String,
        expect: AwaitExpect,
        #[serde(default)]
        state: Option<StateExpect>,
    },
}

struct IncomingRequest {
    conn_id: usize,
    attempt_header: Option<String>,
    body: h2::RecvStream,
    respond: h2::server::SendResponse<Bytes>,
}

struct ActiveAttempt {
    conn_id: usize,
    s2s: Option<S2sResponder>,
    body: h2::RecvStream,
    buf: BytesMut,
    server_ended_response: bool,
    saw_expect_send: bool,
}

impl ActiveAttempt {
    async fn assert_no_extra_sends(&mut self, label: &str) {
        if !self.saw_expect_send {
            return;
        }
        if let Some(extra) = step_timeout(
            label,
            "request stream to end without unexpected extra AppendInput",
            read_append_input(&mut self.body, &mut self.buf),
        )
        .await
        {
            panic!(
                "{label}: SDK sent unexpected extra AppendInput ({} records) on attempt",
                extra.records.len()
            );
        }
    }
}

enum Ticket {
    Batch(BatchTicket),
    Record(RecordTicket),
}

enum TicketOutcome {
    Batch(Result<AppendAck, AppendError>),
    Record(Result<RecordAck, AppendError>),
}

type PendingSubmitFuture = Pin<Box<dyn Future<Output = Result<Ticket, AppendError>> + Send>>;
type PendingOpFuture = Pin<Box<dyn Future<Output = Result<(), AppendError>> + Send>>;

fn s2_error_type_name(err: &S2Error) -> &'static str {
    match err {
        S2Error::Server(_) => "ServerError",
        S2Error::SeqNumMismatch(_) => "SeqNumMismatchError",
        S2Error::FencingTokenMismatch(_) => "FencingTokenMismatchError",
        S2Error::IndefiniteAppend(_) => "IndefiniteAppendError",
        S2Error::SessionClosed(_) => "SessionClosedError",
        S2Error::Validation(_) => "ValidationError",
        S2Error::Connect(_) => "ConnectError",
        S2Error::ConnectionLost(_) => "ConnectionLostError",
        S2Error::Timeout(_) => "TimeoutError",
        S2Error::Protocol(_) => "ProtocolError",
        S2Error::ClientClosed(_) => "ClientClosedError",
        S2Error::Aborted(_) => "AbortedError",
        _ => "UnknownError",
    }
}

fn error_type_name(err: &AppendError) -> &'static str {
    s2_error_type_name(&S2Error::from(err.clone()))
}

fn assert_error(label: &str, err: &AppendError, exp: &ErrorExpect) {
    assert_eq!(
        error_type_name(err),
        exp.kind.as_str(),
        "{label}: error type mismatch, got {err:?}"
    );
    if let Some(expected) = exp.has_no_side_effects {
        assert_eq!(
            err.has_no_side_effects(),
            expected,
            "{label}: has_no_side_effects mismatch on {err:?}"
        );
    }
    if let Some(expected) = exp.is_retryable {
        assert_eq!(
            err.is_retryable(),
            expected,
            "{label}: is_retryable mismatch on {err:?}"
        );
    }
    if let Some(expected_rc) = &exp.root_cause {
        assert_eq!(
            error_type_name(err.root_cause()),
            expected_rc.as_str(),
            "{label}: root_cause mismatch on {err:?}"
        );
    }

    if exp.status.is_some() || exp.code.is_some() {
        let se = err
            .server_error()
            .unwrap_or_else(|| panic!("{label}: expected server_error() on {err:?}"));
        if let Some(status) = exp.status {
            assert_eq!(se.status.as_u16(), status, "{label}: status on {err:?}");
        }
        if let Some(code) = &exp.code {
            assert_eq!(
                se.code.as_deref(),
                Some(code.as_str()),
                "{label}: code on {err:?}"
            );
        }
    }

    match err {
        AppendError::SeqNumMismatch(e) => {
            if let Some(seq) = exp.assignable_seq_num {
                assert_eq!(
                    e.assignable_seq_num, seq.0,
                    "{label}: assignable_seq_num on {err:?}"
                );
            }
        }
        AppendError::FencingTokenMismatch(e) => {
            if let Some(tok) = &exp.current_fencing_token {
                assert_eq!(
                    &*e.current_fencing_token, tok,
                    "{label}: current_fencing_token on {err:?}"
                );
            }
        }
        AppendError::IndefiniteAppend(w) => {
            if let Some(inner_exp) = &exp.final_attempt_error {
                assert_error(
                    &format!("{label}.final_attempt_error"),
                    w.final_attempt_error(),
                    inner_exp,
                );
            }
        }
        AppendError::SessionClosed(c) => match &exp.failure {
            Nullable::Omitted => {}
            Nullable::Null => assert!(
                c.failure().is_none(),
                "{label}: expected failure == None, got {:?}",
                c.failure()
            ),
            Nullable::Some(inner_exp) => {
                let failure = c
                    .failure()
                    .unwrap_or_else(|| panic!("{label}: expected failure == Some, got None"));
                assert_error(&format!("{label}.failure"), failure, inner_exp);
            }
        },
        _ => {}
    }

    // E1 / E5c: upcasting to S2Error preserves classification and root_cause.
    let s2_err: S2Error = err.clone().into();
    assert_eq!(
        s2_err.has_no_side_effects(),
        err.has_no_side_effects(),
        "{label}: S2Error has_no_side_effects"
    );
    assert_eq!(
        s2_err.is_retryable(),
        err.is_retryable(),
        "{label}: S2Error is_retryable"
    );
    assert_eq!(
        s2_error_type_name(s2_err.root_cause()),
        error_type_name(err.root_cause()),
        "{label}: S2Error root_cause"
    );
}

fn status_name(status: &AppendSessionStatus) -> &'static str {
    match status {
        AppendSessionStatus::Open => "open",
        AppendSessionStatus::Closing => "closing",
        AppendSessionStatus::Closed => "closed",
        AppendSessionStatus::Failed(_) => "failed",
    }
}

fn assert_state(label: &str, handle: &AppendHandle, exp: &StateExpect) {
    let (
        status,
        unacked_bytes,
        unacked_batches,
        acked_batches,
        unacked_records,
        acked_records,
        last_ack,
    ) = match handle {
        AppendHandle::Session(s) => {
            let st = s.state();
            (
                st.status,
                st.unacked_bytes,
                Some(st.unacked_batches),
                Some(st.acked_batches),
                None,
                None,
                st.last_ack,
            )
        }
        AppendHandle::Producer(p) => {
            let st = p.state();
            (
                st.status,
                st.unacked_bytes,
                None,
                None,
                Some(st.unacked_records),
                Some(st.acked_records),
                st.last_ack,
            )
        }
    };
    if let Some(expected_status) = exp.status.as_deref() {
        assert_eq!(
            status_name(&status),
            expected_status,
            "{label}: status ({status:?})"
        );
    }
    if let Some(expected_open) = exp.is_open {
        assert_eq!(status.is_open(), expected_open, "{label}: is_open");
    }
    assert_eq!(unacked_bytes, exp.unacked_bytes, "{label}: unacked_bytes");
    if let Some(expected) = exp.unacked_batches {
        assert_eq!(
            unacked_batches.expect("session mode"),
            expected,
            "{label}: unacked_batches"
        );
    }
    if let Some(expected) = exp.acked_batches {
        assert_eq!(
            acked_batches.expect("session mode"),
            expected,
            "{label}: acked_batches"
        );
    }
    if let Some(expected) = exp.unacked_records {
        assert_eq!(
            unacked_records.expect("producer mode"),
            expected,
            "{label}: unacked_records"
        );
    }
    if let Some(expected) = exp.acked_records {
        assert_eq!(
            acked_records.expect("producer mode"),
            expected,
            "{label}: acked_records"
        );
    }
    match &exp.last_ack {
        Nullable::Omitted => {}
        Nullable::Null => assert!(
            last_ack.is_none(),
            "{label}: expected last_ack == None, got {:?}",
            last_ack
        ),
        Nullable::Some(expected) => {
            assert_eq!(last_ack, Some(expected.to_ack()), "{label}: last_ack")
        }
    }
    match &exp.failure {
        Nullable::Omitted => {}
        Nullable::Null => assert!(
            status.failure().is_none(),
            "{label}: expected failure == None, got {:?}",
            status.failure()
        ),
        Nullable::Some(inner_exp) => {
            let failure = status
                .failure()
                .unwrap_or_else(|| panic!("{label}: expected failure == Some, got {status:?}"));
            assert_error(&format!("{label}.state.failure"), failure, inner_exp);
        }
    }
}

fn build_error_body(
    status: u16,
    code: Option<&str>,
    message: Option<&str>,
    assignable_seq_num: Option<&str>,
    current_fencing_token: Option<&str>,
) -> String {
    if status == 412 {
        if let Some(seq) = assignable_seq_num {
            return format!(r#"{{"seq_num_mismatch":{seq}}}"#);
        }
        if let Some(tok) = current_fencing_token {
            return serde_json::json!({ "fencing_token_mismatch": tok }).to_string();
        }
    }
    let mut obj = serde_json::Map::new();
    if let Some(c) = code {
        obj.insert("code".to_owned(), serde_json::Value::String(c.to_owned()));
    }
    obj.insert(
        "message".to_owned(),
        serde_json::Value::String(message.unwrap_or_default().to_owned()),
    );
    serde_json::Value::Object(obj).to_string()
}

fn assert_op_result(label: &str, res: Result<(), AppendError>, exp: &AwaitExpect) {
    match exp {
        AwaitExpect::Status(s) => {
            assert_eq!(s, "ok", "{label}: unexpected op status {s:?}");
            res.unwrap_or_else(|e| panic!("{label}: expected ok, got {e:?}"));
        }
        AwaitExpect::Error { error } => {
            let err = res.expect_err(&format!("{label}: expected error {}", error.kind));
            assert_error(label, &err, error);
        }
        _ => panic!("{label}: unexpected expect variant for flush/close"),
    }
}

struct AppendStateRunner {
    case_label: String,
    mock_server: Option<MockH2Server>,
    req_rx: mpsc::UnboundedReceiver<IncomingRequest>,
    client: S2,
    handle: Arc<AppendHandle>,
    active: Option<ActiveAttempt>,
    prev_conn_id: Option<usize>,
    expected_requests: usize,
    pending_submits: HashMap<String, PendingSubmitFuture>,
    tickets: HashMap<String, Ticket>,
    pending_ops: HashMap<String, PendingOpFuture>,
}

impl AppendStateRunner {
    async fn new(case: &AppendStateCase) -> Self {
        let case_label = format!("[{}][{}] {}", case.rule, case.mode, case.name);
        assert!(
            case.transport.as_deref().is_none_or(|t| t == "s2s"),
            "{case_label}: unsupported transport {:?}",
            case.transport
        );
        let (req_tx, req_rx) = mpsc::unbounded_channel::<IncomingRequest>();
        let (mock_server, endpoint_url) = if case.connect_error {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);
            (None, format!("http://{addr}"))
        } else {
            let server = MockH2Server::start(move |conn_id, req, respond| {
                let req_tx = req_tx.clone();
                async move {
                    let attempt_header = header_str(&req, "s2-attempt").map(str::to_owned);
                    let _ = req_tx.send(IncomingRequest {
                        conn_id,
                        attempt_header,
                        body: req.into_body(),
                        respond,
                    });
                }
            })
            .await;
            let url = server.endpoint_url();
            (Some(server), url)
        };

        let mut retry = fast_retry_config(case.max_attempts.unwrap_or(3));
        if let Some(policy) = &case.append_retry_policy {
            retry = retry.with_append_retry_policy(match policy.as_str() {
                "all" => AppendRetryPolicy::All,
                "no_side_effects" => AppendRetryPolicy::NoSideEffects,
                other => panic!("{case_label}: unknown append_retry_policy {other:?}"),
            });
        }

        let endpoints = S2Endpoints::single(endpoint_url).expect("valid endpoints");
        let client = S2::new(
            S2Config::new("test-token")
                .with_endpoints(endpoints)
                .with_retry(retry),
        )
        .expect("valid S2 client");
        let (basin_name, stream_name) = test_basin_and_stream();
        let stream = client.basin(basin_name).stream(stream_name);

        let handle = Arc::new(match case.mode.as_str() {
            "session" => {
                let mut cfg = AppendSessionConfig::new();
                if let Some(b) = case.max_unacked_bytes {
                    cfg = cfg.with_max_unacked_bytes(b);
                }
                AppendHandle::Session(
                    stream
                        .append_session(cfg)
                        .unwrap_or_else(|e| panic!("{case_label}: open session failed: {e:?}")),
                )
            }
            "producer" => {
                let mut cfg = ProducerConfig::new().with_linger(Duration::from_secs(60));
                if let Some(b) = case.max_unacked_bytes {
                    cfg = cfg.with_max_unacked_bytes(b);
                }
                if let Some(b) = case.max_batch_bytes {
                    cfg = cfg.with_max_batch_bytes(b);
                }
                if let Some(n) = case.max_batch_records {
                    cfg = cfg.with_max_batch_records(n);
                }
                if let Some(ft) = &case.fencing_token {
                    cfg = cfg.with_fencing_token(ft.parse::<FencingToken>().unwrap());
                }
                if let Some(seq) = case.match_seq_num {
                    cfg = cfg.with_match_seq_num(seq.0);
                }
                AppendHandle::Producer(
                    stream
                        .producer(cfg)
                        .unwrap_or_else(|e| panic!("{case_label}: open producer failed: {e:?}")),
                )
            }
            other => panic!("{case_label}: unknown mode {other:?}"),
        });

        Self {
            case_label,
            mock_server,
            req_rx,
            client,
            handle,
            active: None,
            prev_conn_id: None,
            expected_requests: 0,
            pending_submits: HashMap::new(),
            tickets: HashMap::new(),
            pending_ops: HashMap::new(),
        }
    }

    fn active_mut(&mut self, label: &str, op: &str) -> &mut ActiveAttempt {
        self.active
            .as_mut()
            .unwrap_or_else(|| panic!("{label}: {op} with no active attempt"))
    }

    async fn run_step(&mut self, step_idx: usize, step: &AppendStateStep) {
        let label = format!("{} (step {step_idx})", self.case_label);
        match step {
            AppendStateStep::Check { expect } => assert_state(&label, &self.handle, expect),
            AppendStateStep::Submit {
                id,
                records,
                body_len,
                timestamp,
                match_seq_num,
                fencing_token,
                expect,
            } => {
                self.step_submit(
                    &label,
                    id,
                    records.as_deref(),
                    *body_len,
                    *timestamp,
                    *match_seq_num,
                    fencing_token.as_deref(),
                    expect,
                )
                .await;
            }
            AppendStateStep::CancelSubmit { id } => {
                let fut = self
                    .pending_submits
                    .remove(id)
                    .unwrap_or_else(|| panic!("{label}: no pending submit {id:?} to cancel"));
                drop(fut);
            }
            AppendStateStep::ExpectRequest {
                attempt,
                new_connection,
                response,
            } => {
                self.step_expect_request(&label, *attempt, *new_connection, response.as_ref())
                    .await;
            }
            AppendStateStep::ExpectSend {
                record_count,
                match_seq_num,
                fencing_token,
            } => {
                self.step_expect_send(
                    &label,
                    *record_count,
                    *match_seq_num,
                    fencing_token.as_deref(),
                )
                .await;
            }
            AppendStateStep::ExpectAttemptClosed => self.step_expect_attempt_closed(&label).await,
            AppendStateStep::SendAck {
                start,
                end,
                tail,
                reconnect_advised,
            } => {
                let cur = self.active_mut(&label, "send_ack");
                let payload = ProtoAppendAck {
                    start: Some(start.to_proto()),
                    end: Some(end.to_proto()),
                    tail: Some(tail.to_proto()),
                }
                .encode_to_vec();
                cur.s2s
                    .as_mut()
                    .expect("s2s response still open")
                    .send_regular(&payload, *reconnect_advised, false);
            }
            AppendStateStep::SendError {
                status,
                code,
                message,
                assignable_seq_num,
                current_fencing_token,
            } => {
                let cur = self.active_mut(&label, "send_error");
                let body = build_error_body(
                    *status,
                    code.as_deref(),
                    message.as_deref(),
                    assignable_seq_num.as_deref(),
                    current_fencing_token.as_deref(),
                );
                cur.s2s
                    .take()
                    .expect("s2s response still open")
                    .send_terminal(*status, body.as_bytes());
                cur.server_ended_response = true;
            }
            AppendStateStep::SendCleanEnd => {
                let cur = self.active_mut(&label, "send_clean_end");
                cur.s2s.take().expect("s2s response still open").send_eof();
                cur.server_ended_response = true;
            }
            AppendStateStep::SendTruncatedEnd => {
                let cur = self.active_mut(&label, "send_truncated_end");
                cur.s2s
                    .take()
                    .expect("s2s response still open")
                    .send_raw(Bytes::from_static(&[0x00, 0x05]), true);
                cur.server_ended_response = true;
            }
            AppendStateStep::SendMalformedFrame => {
                let cur = self.active_mut(&label, "send_malformed_frame");
                cur.s2s
                    .as_mut()
                    .expect("s2s response still open")
                    .send_regular(&[0xff, 0xff], false, false);
            }
            AppendStateStep::Disconnect => {
                let cur = self.active_mut(&label, "disconnect");
                let conn_id = cur.conn_id;
                cur.s2s = None;
                cur.server_ended_response = true;
                // Abrupt TCP drop without GOAWAY or RST_STREAM (`vectors/README.md`).
                self.mock_server
                    .as_ref()
                    .expect("mock server active")
                    .disconnect_connection(conn_id);
            }
            AppendStateStep::Flush {
                id,
                pending,
                expect,
                state,
            } => {
                self.step_session_op(&label, false, id, *pending, expect.as_ref(), state.as_ref())
                    .await;
            }
            AppendStateStep::Close {
                id,
                pending,
                expect,
                state,
            } => {
                self.step_session_op(&label, true, id, *pending, expect.as_ref(), state.as_ref())
                    .await;
            }
            AppendStateStep::Abort => self.handle.abort(),
            AppendStateStep::ClientClose => self.client.close(),
            AppendStateStep::Await { id, expect, state } => {
                self.step_await(&label, id, expect, state.as_ref()).await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn step_submit(
        &mut self,
        label: &str,
        id: &str,
        records: Option<&[RecordSpec]>,
        body_len: Option<usize>,
        timestamp: Option<U64Str>,
        match_seq_num: Option<U64Str>,
        fencing_token: Option<&str>,
        expect: &SubmitExpect,
    ) {
        let built: Result<PendingSubmitFuture, AppendError> = match &*self.handle {
            AppendHandle::Session(_) => {
                let rec_specs =
                    records.unwrap_or_else(|| panic!("{label}: session submit requires records"));
                let build_batch = || -> Result<AppendInput, AppendError> {
                    let mut recs = Vec::with_capacity(rec_specs.len());
                    for r in rec_specs {
                        let mut rec = AppendRecord::new(vec![0u8; r.body_len]);
                        if let Some(ts) = r.timestamp {
                            rec = rec.with_timestamp(ts.0);
                        }
                        recs.push(rec);
                    }
                    let mut input = AppendInput::new(recs);
                    if let Some(seq) = match_seq_num {
                        input = input.with_match_seq_num(seq.0);
                    }
                    if let Some(ft) = fencing_token {
                        input = input.with_fencing_token(ft.parse::<FencingToken>()?);
                    }
                    Ok(input)
                };
                build_batch().map(|input| {
                    let handle = self.handle.clone();
                    Box::pin(async move {
                        let AppendHandle::Session(sess) = &*handle else {
                            unreachable!();
                        };
                        sess.submit(input).await.map(Ticket::Batch)
                    }) as PendingSubmitFuture
                })
            }
            AppendHandle::Producer(_) => {
                let len = body_len
                    .unwrap_or_else(|| panic!("{label}: producer submit requires body_len"));
                let mut rec = AppendRecord::new(vec![0u8; len]);
                if let Some(ts) = timestamp {
                    rec = rec.with_timestamp(ts.0);
                }
                let handle = self.handle.clone();
                Ok(Box::pin(async move {
                    let AppendHandle::Producer(prod) = &*handle else {
                        unreachable!();
                    };
                    prod.submit(rec).await.map(Ticket::Record)
                }) as PendingSubmitFuture)
            }
        };

        match (built, expect) {
            (Err(err), SubmitExpect::Error { error }) => assert_error(label, &err, error),
            (Err(err), _) => panic!("{label}: unexpected local validation error {err:?}"),
            (Ok(mut fut), SubmitExpect::Status(status)) if status == "pending" => {
                assert!(
                    futures_util::poll!(fut.as_mut()).is_pending(),
                    "{label}: expected submit {id:?} to be pending"
                );
                self.pending_submits.insert(id.to_owned(), fut);
            }
            (Ok(mut fut), SubmitExpect::Status(status)) if status == "accepted" => {
                let res = match futures_util::poll!(fut.as_mut()) {
                    std::task::Poll::Ready(r) => r,
                    std::task::Poll::Pending => {
                        step_timeout(label, &format!("submit {id:?}"), fut).await
                    }
                };
                let ticket = res.unwrap_or_else(|e| {
                    panic!("{label}: expected submit {id:?} accepted, got {e:?}")
                });
                self.tickets.insert(id.to_owned(), ticket);
            }
            (Ok(fut), SubmitExpect::Error { error }) => {
                let err = step_timeout(label, &format!("submit {id:?} error"), fut)
                    .await
                    .err()
                    .unwrap_or_else(|| {
                        panic!(
                            "{label}: expected submit {id:?} error {}, got Ok",
                            error.kind
                        )
                    });
                assert_error(label, &err, error);
            }
            (Ok(_), SubmitExpect::Status(other)) => {
                panic!("{label}: unexpected submit expect status {other:?}");
            }
        }
    }

    async fn step_expect_request(
        &mut self,
        label: &str,
        attempt: u32,
        new_connection: bool,
        response: Option<&ErrorResponseSpec>,
    ) {
        if let Some(mut prev) = self.active.take() {
            prev.assert_no_extra_sends(label).await;
        }

        let req = step_timeout(
            label,
            &format!("HTTP request (attempt {attempt})"),
            self.req_rx.recv(),
        )
        .await
        .unwrap_or_else(|| panic!("{label}: request channel closed"));
        assert_eq!(
            req.attempt_header.as_deref(),
            Some(attempt.to_string().as_str()),
            "{label}: s2-attempt header mismatch"
        );
        if new_connection {
            let prev = self
                .prev_conn_id
                .unwrap_or_else(|| panic!("{label}: new_connection with no prior conn"));
            assert_ne!(
                req.conn_id, prev,
                "{label}: expected new HTTP/2 connection (prev conn_id={prev})"
            );
        }
        self.prev_conn_id = Some(req.conn_id);
        self.expected_requests += 1;

        if let Some(resp) = response {
            let body = build_error_body(
                resp.status,
                resp.code.as_deref(),
                resp.message.as_deref(),
                resp.assignable_seq_num.as_deref(),
                resp.current_fencing_token.as_deref(),
            );
            send_json(req.respond, resp.status, body);
        } else {
            let s2s = S2sResponder::open(req.respond)
                .unwrap_or_else(|| panic!("{label}: failed to open 200 s2s response"));
            self.active = Some(ActiveAttempt {
                conn_id: req.conn_id,
                s2s: Some(s2s),
                body: req.body,
                buf: BytesMut::new(),
                server_ended_response: false,
                saw_expect_send: false,
            });
        }
    }

    async fn step_expect_send(
        &mut self,
        label: &str,
        record_count: usize,
        match_seq_num: Option<U64Str>,
        fencing_token: Option<&str>,
    ) {
        let cur = self.active_mut(label, "expect_send");
        cur.saw_expect_send = true;
        let input = step_timeout(
            label,
            "AppendInput",
            read_append_input(&mut cur.body, &mut cur.buf),
        )
        .await
        .unwrap_or_else(|| panic!("{label}: request stream ended before AppendInput"));
        assert_eq!(
            input.records.len(),
            record_count,
            "{label}: sent record_count mismatch"
        );
        assert_eq!(
            input.match_seq_num,
            match_seq_num.map(|s| s.0),
            "{label}: sent match_seq_num mismatch"
        );
        assert_eq!(
            input.fencing_token.as_deref(),
            fencing_token,
            "{label}: sent fencing_token mismatch"
        );
    }

    async fn step_expect_attempt_closed(&mut self, label: &str) {
        let mut cur = self
            .active
            .take()
            .unwrap_or_else(|| panic!("{label}: expect_attempt_closed with no active attempt"));
        if cur.saw_expect_send {
            cur.assert_no_extra_sends(label).await;
        } else {
            step_timeout(label, "attempt request body to close", async {
                while let Some(Ok(chunk)) = cur.body.data().await {
                    let _ = cur.body.flow_control().release_capacity(chunk.len());
                }
            })
            .await;
        }
        if !cur.server_ended_response
            && let Some(mut s2s) = cur.s2s.take()
        {
            let _ = step_timeout(label, "attempt stream reset", s2s.wait_reset()).await;
        }
    }

    async fn step_session_op(
        &mut self,
        label: &str,
        is_close: bool,
        id: &str,
        pending: bool,
        expect: Option<&AwaitExpect>,
        state: Option<&StateExpect>,
    ) {
        let op_name = if is_close { "close" } else { "flush" };
        let handle = self.handle.clone();
        let mut fut: PendingOpFuture = if is_close {
            Box::pin(async move { handle.close().await })
        } else {
            Box::pin(async move { handle.flush().await })
        };

        if pending {
            // Assert `Pending` so premature completion of a pending flush/close fails immediately.
            assert!(
                futures_util::poll!(fut.as_mut()).is_pending(),
                "{label}: expected {op_name} {id:?} to remain pending on first poll"
            );
            self.pending_ops.insert(id.to_owned(), fut);
        } else {
            let res = step_timeout(label, &format!("{op_name} {id:?}"), fut).await;
            if let Some(exp) = expect {
                assert_op_result(label, res, exp);
            }
        }
        if let Some(st) = state {
            assert_state(label, &self.handle, st);
        }
    }

    async fn step_await(
        &mut self,
        label: &str,
        id: &str,
        expect: &AwaitExpect,
        state: Option<&StateExpect>,
    ) {
        if let Some(fut) = self.pending_submits.remove(id) {
            let res = step_timeout(label, &format!("pending submit {id:?}"), fut).await;
            match expect {
                AwaitExpect::Status(s) if s == "accepted" => {
                    let ticket = res
                        .unwrap_or_else(|e| panic!("{label}: expected {id:?} accepted, got {e:?}"));
                    self.tickets.insert(id.to_owned(), ticket);
                }
                AwaitExpect::Error { error } => {
                    let err = res.err().unwrap_or_else(|| {
                        panic!("{label}: expected {id:?} error {}, got Ok", error.kind)
                    });
                    assert_error(label, &err, error);
                }
                _ => panic!("{label}: unexpected await expect for pending submit {id:?}"),
            }
        } else if let Some(ticket) = self.tickets.get_mut(id) {
            let outcome = step_timeout(label, &format!("ticket {id:?}"), async {
                match ticket {
                    Ticket::Batch(t) => TicketOutcome::Batch(t.await),
                    Ticket::Record(t) => TicketOutcome::Record(t.await),
                }
            })
            .await;

            match (outcome, expect) {
                (TicketOutcome::Batch(Ok(ack)), AwaitExpect::Ack { ack: exp_ack }) => {
                    assert_eq!(ack, exp_ack.to_ack(), "{label}: batch ack mismatch");
                }
                (TicketOutcome::Record(Ok(ack)), AwaitExpect::RecordAck { record_ack }) => {
                    assert_eq!(
                        ack.seq_num, record_ack.seq_num.0,
                        "{label}: record ack seq_num mismatch"
                    );
                    if let Some(exp_batch) = &record_ack.batch {
                        assert_eq!(
                            ack.batch,
                            exp_batch.to_ack(),
                            "{label}: record ack batch mismatch"
                        );
                    }
                }
                (TicketOutcome::Batch(Err(err)), AwaitExpect::Error { error })
                | (TicketOutcome::Record(Err(err)), AwaitExpect::Error { error }) => {
                    assert_error(label, &err, error);
                }
                (TicketOutcome::Batch(res), _) => {
                    panic!("{label}: unexpected batch ticket outcome {res:?}");
                }
                (TicketOutcome::Record(res), _) => {
                    panic!("{label}: unexpected record ticket outcome {res:?}");
                }
            }
        } else if let Some(fut) = self.pending_ops.remove(id) {
            let res = step_timeout(label, &format!("pending op {id:?}"), fut).await;
            assert_op_result(label, res, expect);
        } else {
            panic!("{label}: unknown await id {id:?}");
        }

        if let Some(st) = state {
            assert_state(label, &self.handle, st);
        }
    }

    async fn finish(mut self) {
        let is_closed = matches!(
            self.handle.status(),
            AppendSessionStatus::Closed | AppendSessionStatus::Failed(_)
        );
        if is_closed {
            // Idempotent wait ensures the session background task has exited before verifying
            // no unexpected extra requests were opened.
            let _ = step_timeout(
                &self.case_label,
                "closed session task completion",
                self.handle.close(),
            )
            .await;
        }
        tokio::task::yield_now().await;
        if let Some(mut cur) = self.active.take() {
            if is_closed || cur.server_ended_response {
                cur.assert_no_extra_sends(&self.case_label).await;
            } else if cur.saw_expect_send
                && let Some(Some(extra)) = futures_util::FutureExt::now_or_never(read_append_input(
                    &mut cur.body,
                    &mut cur.buf,
                ))
            {
                panic!(
                    "{}: SDK sent unexpected extra AppendInput ({} records) on attempt",
                    self.case_label,
                    extra.records.len()
                );
            }
        }
        if let Some(server) = &self.mock_server {
            assert_eq!(
                server.request_count(),
                self.expected_requests,
                "{}: SDK opened an unexpected extra HTTP request",
                self.case_label
            );
        }
        assert!(
            self.req_rx.try_recv().is_err(),
            "{}: SDK opened an unexpected extra HTTP request",
            self.case_label
        );
    }
}

async fn run_append_state_case(case: &AppendStateCase) {
    let mut runner = AppendStateRunner::new(case).await;
    // All 64-bit u64 values in append_state.json are representable in Rust.
    for (step_idx, step) in case.steps.resolve(true).iter().enumerate() {
        runner.run_step(step_idx, step).await;
    }
    runner.finish().await;
}

// spec: r1 A1, A2, A3, A3a, A4a, A4b, A4c, A5, A5a, A6a, A7, A8a, A8b, A8c, A9
// spec: r1 A9a, A9b, A9c, A9d, A9e, C12, E5, E5c, E6, T2c, T4, T5a, T6a, T6b, T9
#[tokio::test]
async fn spec_vectors_append_state() {
    let file: AppendStateFile = read_json("sdk/vectors/append_state.json");
    assert!(!file.cases.is_empty());

    for case in &file.cases {
        run_append_state_case(case).await;
    }
}
