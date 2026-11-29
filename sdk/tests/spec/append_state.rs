use std::{collections::HashMap, future::Future, pin::Pin, sync::Arc, time::Duration};

use bytes::{Bytes, BytesMut};
use prost::Message as _;
use s2_api::v1::stream::proto::{
    AppendAck as ProtoAppendAck, StreamPosition as ProtoStreamPosition,
};
use s2_sdk::{
    S2,
    append_session::{AppendSession, AppendSessionConfig, BatchSubmitTicket},
    error::{AppendSessionError, S2Error},
    producer::{Producer, ProducerConfig, RecordAck, RecordSubmitTicket},
    types::{
        AppendAck, AppendInput, AppendRecord, AppendRecordBatch, AppendRetryPolicy, FencingToken,
        S2Config, S2Endpoints, StreamPosition,
    },
};
use serde::{Deserialize, Deserializer};
use tokio::{net::TcpListener, sync::mpsc};

use crate::support::*;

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
    #[allow(dead_code)]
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
    max_unacked_batches: Option<usize>,
    #[serde(default)]
    max_batch_bytes: Option<usize>,
    #[serde(default)]
    max_batch_records: Option<usize>,
    #[serde(default)]
    fencing_token: Option<String>,
    #[serde(default)]
    match_seq_num: Option<String>,
    steps: Vec<StepOrBranch>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StepOrBranch {
    Branch {
        if_representable: Vec<AppendStateStep>,
        #[allow(dead_code)]
        otherwise: Vec<AppendStateStep>,
    },
    Step(Box<AppendStateStep>),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PosSpec {
    seq_num: String,
    timestamp: String,
}

impl PosSpec {
    fn to_pos(&self) -> StreamPosition {
        StreamPosition::new(
            self.seq_num.parse().unwrap(),
            self.timestamp.parse().unwrap(),
        )
    }

    fn to_proto(&self) -> ProtoStreamPosition {
        ProtoStreamPosition {
            seq_num: self.seq_num.parse().unwrap(),
            timestamp: self.timestamp.parse().unwrap(),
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
    seq_num: String,
    #[serde(default)]
    batch: Option<AckSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordSpec {
    body_len: usize,
    #[serde(default)]
    timestamp: Option<String>,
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
    assignable_seq_num: Option<String>,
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
    is_open: bool,
    unacked_bytes: usize,
    #[serde(default)]
    unacked_batches: Option<usize>,
    #[serde(default)]
    acked_batches: Option<u64>,
    #[serde(default)]
    unacked_records: Option<usize>,
    #[serde(default)]
    acked_records: Option<u64>,
    last_ack: Option<AckSpec>,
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
        timestamp: Option<String>,
        #[serde(default)]
        match_seq_num: Option<String>,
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
        match_seq_num: Option<String>,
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
    s2s: Option<S2sResponder>,
    body: h2::RecvStream,
    buf: BytesMut,
    server_ended_response: bool,
}

enum AppendHandle {
    Session(Arc<AppendSession>),
    Producer(Arc<Producer>),
}

enum Ticket {
    Batch(BatchSubmitTicket),
    Record(RecordSubmitTicket),
}

enum TicketOutcome {
    Batch(Result<AppendAck, AppendSessionError>),
    Record(Result<RecordAck, AppendSessionError>),
}

type PendingSubmitFuture = Pin<Box<dyn Future<Output = Result<Ticket, AppendSessionError>> + Send>>;
type PendingOpFuture = Pin<Box<dyn Future<Output = Result<(), AppendSessionError>> + Send>>;

fn error_type_name(err: &AppendSessionError) -> &'static str {
    match err {
        AppendSessionError::Server(_) => "ServerError",
        AppendSessionError::SeqNumMismatch(_) => "SeqNumMismatchError",
        AppendSessionError::FencingTokenMismatch(_) => "FencingTokenMismatchError",
        AppendSessionError::IndefiniteAppend(_) => "IndefiniteAppendError",
        AppendSessionError::SessionClosed(_) => "SessionClosedError",
        AppendSessionError::Validation(_) => "ValidationError",
        AppendSessionError::Connect(_) => "ConnectError",
        AppendSessionError::ConnectionLost(_) => "ConnectionLostError",
        AppendSessionError::Timeout(_) => "TimeoutError",
        AppendSessionError::Protocol(_) => "ProtocolError",
        AppendSessionError::ClientClosed(_) => "ClientClosedError",
        AppendSessionError::Aborted(_) => "AbortedError",
        _ => "UnknownError",
    }
}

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

fn assert_error(label: &str, err: &AppendSessionError, exp: &ErrorExpect) {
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

    match err {
        AppendSessionError::Server(se) => {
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
        AppendSessionError::SeqNumMismatch(e) => {
            if let Some(status) = exp.status {
                assert_eq!(
                    e.server_error().status.as_u16(),
                    status,
                    "{label}: status on {err:?}"
                );
            }
            if let Some(seq) = &exp.assignable_seq_num {
                assert_eq!(
                    e.assignable_seq_num,
                    seq.parse::<u64>().unwrap(),
                    "{label}: assignable_seq_num on {err:?}"
                );
            }
        }
        AppendSessionError::FencingTokenMismatch(e) => {
            if let Some(status) = exp.status {
                assert_eq!(
                    e.server_error().status.as_u16(),
                    status,
                    "{label}: status on {err:?}"
                );
            }
            if let Some(tok) = &exp.current_fencing_token {
                assert_eq!(
                    &*e.current_fencing_token, tok,
                    "{label}: current_fencing_token on {err:?}"
                );
            }
        }
        AppendSessionError::IndefiniteAppend(w) => {
            if let Some(inner_exp) = &exp.final_attempt_error {
                assert_error(
                    &format!("{label}.final_attempt_error"),
                    w.final_attempt_error(),
                    inner_exp,
                );
            }
        }
        AppendSessionError::SessionClosed(c) => match &exp.failure {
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

fn assert_state(label: &str, handle: &AppendHandle, exp: &StateExpect) {
    let expected_last_ack = exp.last_ack.as_ref().map(AckSpec::to_ack);
    match handle {
        AppendHandle::Session(s) => {
            assert_eq!(s.is_open(), exp.is_open, "{label}: is_open");
            assert_eq!(
                s.unacked_bytes(),
                exp.unacked_bytes,
                "{label}: unacked_bytes"
            );
            if let Some(ub) = exp.unacked_batches {
                assert_eq!(s.unacked_batches(), ub, "{label}: unacked_batches");
            }
            if let Some(ab) = exp.acked_batches {
                assert_eq!(s.acked_batches(), ab, "{label}: acked_batches");
            }
            assert_eq!(s.last_ack(), expected_last_ack, "{label}: last_ack");
        }
        AppendHandle::Producer(p) => {
            assert_eq!(p.is_open(), exp.is_open, "{label}: is_open");
            assert_eq!(
                p.unacked_bytes(),
                exp.unacked_bytes,
                "{label}: unacked_bytes"
            );
            if let Some(ur) = exp.unacked_records {
                assert_eq!(p.unacked_records(), ur, "{label}: unacked_records");
            }
            if let Some(ar) = exp.acked_records {
                assert_eq!(p.acked_records(), ar, "{label}: acked_records");
            }
            assert_eq!(p.last_ack(), expected_last_ack, "{label}: last_ack");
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

fn assert_op_result(label: &str, res: Result<(), AppendSessionError>, exp: &AwaitExpect) {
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

async fn run_append_state_case(case: &AppendStateCase) {
    let case_label = format!("[{}][{}] {}", case.rule, case.mode, case.name);

    let (req_tx, mut req_rx) = mpsc::unbounded_channel::<IncomingRequest>();
    let (_mock_server, endpoint_url) = if case.connect_error {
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

    let endpoints = S2Endpoints::for_endpoint(endpoint_url).expect("valid endpoints");
    let client = S2::new(
        S2Config::new("test-token")
            .with_endpoints(endpoints)
            .with_retry(retry),
    )
    .expect("valid S2 client");
    let (basin_name, stream_name) = test_basin_and_stream();
    let stream = client.basin(basin_name).stream(stream_name);

    let handle = match case.mode.as_str() {
        "session" => {
            let mut cfg = AppendSessionConfig::new();
            if let Some(b) = case.max_unacked_bytes {
                cfg = cfg.with_max_unacked_bytes(b);
            }
            if let Some(n) = case.max_unacked_batches {
                cfg = cfg.with_max_unacked_batches(n);
            }
            AppendHandle::Session(Arc::new(
                stream
                    .append_session(cfg)
                    .unwrap_or_else(|e| panic!("{case_label}: open session failed: {e:?}")),
            ))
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
            if let Some(seq) = &case.match_seq_num {
                cfg = cfg.with_match_seq_num(seq.parse::<u64>().unwrap());
            }
            AppendHandle::Producer(Arc::new(
                stream
                    .producer(cfg)
                    .unwrap_or_else(|e| panic!("{case_label}: open producer failed: {e:?}")),
            ))
        }
        other => panic!("{case_label}: unknown mode {other:?}"),
    };

    // Flatten conditional step branches (all 64-bit u64 values in append_state.json are
    // representable in Rust).
    let mut flat_steps: Vec<&AppendStateStep> = Vec::new();
    for item in &case.steps {
        match item {
            StepOrBranch::Step(s) => flat_steps.push(s.as_ref()),
            StepOrBranch::Branch {
                if_representable, ..
            } => {
                flat_steps.extend(if_representable.iter());
            }
        }
    }

    let mut active: Option<ActiveAttempt> = None;
    let mut prev_conn_id: Option<usize> = None;
    let mut pending_submits: HashMap<String, PendingSubmitFuture> = HashMap::new();
    let mut tickets: HashMap<String, Ticket> = HashMap::new();
    let mut pending_ops: HashMap<String, PendingOpFuture> = HashMap::new();

    for (step_idx, step) in flat_steps.into_iter().enumerate() {
        let label = format!("{case_label} (step {step_idx})");

        match step {
            AppendStateStep::Check { expect } => {
                assert_state(&label, &handle, expect);
            }
            AppendStateStep::Submit {
                id,
                records,
                body_len,
                timestamp,
                match_seq_num,
                fencing_token,
                expect,
            } => {
                let built: Result<PendingSubmitFuture, AppendSessionError> = match &handle {
                    AppendHandle::Session(sess) => {
                        let rec_specs = records
                            .as_ref()
                            .unwrap_or_else(|| panic!("{label}: session submit requires records"));
                        let build_batch = || -> Result<AppendInput, AppendSessionError> {
                            let mut recs = Vec::with_capacity(rec_specs.len());
                            for r in rec_specs {
                                let mut rec = AppendRecord::new(vec![0u8; r.body_len])?;
                                if let Some(ts) = &r.timestamp {
                                    rec = rec.with_timestamp(ts.parse::<u64>().unwrap());
                                }
                                recs.push(rec);
                            }
                            let batch = AppendRecordBatch::try_from_iter(recs)?;
                            let mut input = AppendInput::new(batch);
                            if let Some(seq) = match_seq_num {
                                input = input.with_match_seq_num(seq.parse::<u64>().unwrap());
                            }
                            if let Some(ft) = fencing_token {
                                input = input.with_fencing_token(ft.parse::<FencingToken>()?);
                            }
                            Ok(input)
                        };
                        build_batch().map(|input| {
                            let sess = sess.clone();
                            Box::pin(async move { sess.submit(input).await.map(Ticket::Batch) })
                                as PendingSubmitFuture
                        })
                    }
                    AppendHandle::Producer(prod) => {
                        let len = body_len.unwrap_or_else(|| {
                            panic!("{label}: producer submit requires body_len")
                        });
                        let build_rec = || -> Result<AppendRecord, AppendSessionError> {
                            let mut rec = AppendRecord::new(vec![0u8; len])?;
                            if let Some(ts) = timestamp {
                                rec = rec.with_timestamp(ts.parse::<u64>().unwrap());
                            }
                            Ok(rec)
                        };
                        build_rec().map(|rec| {
                            let prod = prod.clone();
                            Box::pin(async move { prod.submit(rec).await.map(Ticket::Record) })
                                as PendingSubmitFuture
                        })
                    }
                };

                match (built, expect) {
                    (Err(err), SubmitExpect::Error { error }) => {
                        assert_error(&label, &err, error);
                    }
                    (Err(err), _) => {
                        panic!("{label}: unexpected local validation error {err:?}");
                    }
                    (Ok(mut fut), SubmitExpect::Status(status)) if status == "pending" => {
                        assert!(
                            futures_util::poll!(fut.as_mut()).is_pending(),
                            "{label}: expected submit {id:?} to be pending"
                        );
                        pending_submits.insert(id.clone(), fut);
                    }
                    (Ok(mut fut), SubmitExpect::Status(status)) if status == "accepted" => {
                        let res = match futures_util::poll!(fut.as_mut()) {
                            std::task::Poll::Ready(r) => r,
                            std::task::Poll::Pending => {
                                tokio::time::timeout(Duration::from_secs(3), fut)
                                    .await
                                    .unwrap_or_else(|_| {
                                        panic!("{label}: timed out waiting for submit {id:?}")
                                    })
                            }
                        };
                        let ticket = res.unwrap_or_else(|e| {
                            panic!("{label}: expected submit {id:?} accepted, got {e:?}")
                        });
                        tickets.insert(id.clone(), ticket);
                    }
                    (Ok(fut), SubmitExpect::Error { error }) => {
                        let err = tokio::time::timeout(Duration::from_secs(3), fut)
                            .await
                            .unwrap_or_else(|_| {
                                panic!("{label}: timed out waiting for submit {id:?} error")
                            })
                            .err()
                            .unwrap_or_else(|| {
                                panic!(
                                    "{label}: expected submit {id:?} error {}, got Ok",
                                    error.kind
                                )
                            });
                        assert_error(&label, &err, error);
                    }
                    (Ok(_), SubmitExpect::Status(other)) => {
                        panic!("{label}: unexpected submit expect status {other:?}");
                    }
                }
            }
            AppendStateStep::CancelSubmit { id } => {
                let fut = pending_submits
                    .remove(id)
                    .unwrap_or_else(|| panic!("{label}: no pending submit {id:?} to cancel"));
                drop(fut);
            }
            AppendStateStep::ExpectRequest {
                attempt,
                new_connection,
                response,
            } => {
                let req = tokio::time::timeout(Duration::from_secs(3), req_rx.recv())
                    .await
                    .unwrap_or_else(|_| {
                        panic!("{label}: timed out waiting for HTTP request (attempt {attempt})")
                    })
                    .unwrap_or_else(|| panic!("{label}: request channel closed"));
                assert_eq!(
                    req.attempt_header.as_deref(),
                    Some(attempt.to_string().as_str()),
                    "{label}: s2-attempt header mismatch"
                );
                if *new_connection {
                    let prev = prev_conn_id
                        .unwrap_or_else(|| panic!("{label}: new_connection with no prior conn"));
                    assert_ne!(
                        req.conn_id, prev,
                        "{label}: expected new HTTP/2 connection (prev conn_id={prev})"
                    );
                }
                prev_conn_id = Some(req.conn_id);

                if let Some(resp) = response {
                    let body = build_error_body(
                        resp.status,
                        resp.code.as_deref(),
                        resp.message.as_deref(),
                        resp.assignable_seq_num.as_deref(),
                        resp.current_fencing_token.as_deref(),
                    );
                    send_json(req.respond, resp.status, body);
                    active = None;
                } else {
                    let s2s = S2sResponder::open(req.respond)
                        .unwrap_or_else(|| panic!("{label}: failed to open 200 s2s response"));
                    active = Some(ActiveAttempt {
                        s2s: Some(s2s),
                        body: req.body,
                        buf: BytesMut::new(),
                        server_ended_response: false,
                    });
                }
            }
            AppendStateStep::ExpectSend {
                record_count,
                match_seq_num,
                fencing_token,
            } => {
                let cur = active
                    .as_mut()
                    .unwrap_or_else(|| panic!("{label}: expect_send with no active attempt"));
                let input = tokio::time::timeout(
                    Duration::from_secs(3),
                    read_append_input(&mut cur.body, &mut cur.buf),
                )
                .await
                .unwrap_or_else(|_| panic!("{label}: timed out waiting for AppendInput"))
                .unwrap_or_else(|| panic!("{label}: request stream ended before AppendInput"));
                assert_eq!(
                    input.records.len(),
                    *record_count,
                    "{label}: sent record_count mismatch"
                );
                let expected_seq = match_seq_num.as_deref().map(|s| s.parse::<u64>().unwrap());
                assert_eq!(
                    input.match_seq_num, expected_seq,
                    "{label}: sent match_seq_num mismatch"
                );
                assert_eq!(
                    input.fencing_token.as_deref(),
                    fencing_token.as_deref(),
                    "{label}: sent fencing_token mismatch"
                );
            }
            AppendStateStep::ExpectAttemptClosed => {
                let mut cur = active.take().unwrap_or_else(|| {
                    panic!("{label}: expect_attempt_closed with no active attempt")
                });
                tokio::time::timeout(Duration::from_secs(3), async {
                    // Request body direction must close or reset (`T10`).
                    while let Some(Ok(chunk)) = cur.body.data().await {
                        let _ = cur.body.flow_control().release_capacity(chunk.len());
                    }
                    // If server left response open (e.g. malformed frame or unsolicited ack),
                    // client must also cancel/reset the response stream (`T10`).
                    if !cur.server_ended_response
                        && let Some(mut s2s) = cur.s2s.take()
                    {
                        let _ = s2s.wait_reset().await;
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("{label}: timed out waiting for attempt to close"));
            }
            AppendStateStep::SendAck {
                start,
                end,
                tail,
                reconnect_advised,
            } => {
                let cur = active
                    .as_mut()
                    .unwrap_or_else(|| panic!("{label}: send_ack with no active attempt"));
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
                let cur = active
                    .as_mut()
                    .unwrap_or_else(|| panic!("{label}: send_error with no active attempt"));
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
                let cur = active
                    .as_mut()
                    .unwrap_or_else(|| panic!("{label}: send_clean_end with no active attempt"));
                cur.s2s.take().expect("s2s response still open").send_eof();
                cur.server_ended_response = true;
            }
            AppendStateStep::SendTruncatedEnd => {
                let cur = active.as_mut().unwrap_or_else(|| {
                    panic!("{label}: send_truncated_end with no active attempt")
                });
                // Truncated 2-byte S2S frame length prefix + END_STREAM (`T9`).
                cur.s2s
                    .take()
                    .expect("s2s response still open")
                    .send_raw(Bytes::from_static(&[0x00, 0x05]), true);
                cur.server_ended_response = true;
            }
            AppendStateStep::SendMalformedFrame => {
                let cur = active.as_mut().unwrap_or_else(|| {
                    panic!("{label}: send_malformed_frame with no active attempt")
                });
                // Complete regular S2S frame carrying invalid protobuf bytes without END_STREAM.
                cur.s2s
                    .as_mut()
                    .expect("s2s response still open")
                    .send_regular(&[0xff, 0xff], false, false);
            }
            AppendStateStep::Disconnect => {
                let cur = active
                    .as_mut()
                    .unwrap_or_else(|| panic!("{label}: disconnect with no active attempt"));
                cur.s2s
                    .take()
                    .expect("s2s response still open")
                    .reset(h2::Reason::INTERNAL_ERROR);
                cur.server_ended_response = true;
            }
            AppendStateStep::Flush {
                id,
                pending,
                expect,
                state,
            } => {
                let mut fut: PendingOpFuture = match &handle {
                    AppendHandle::Session(s) => {
                        let s = s.clone();
                        Box::pin(async move { s.flush().await })
                    }
                    AppendHandle::Producer(p) => {
                        let p = p.clone();
                        Box::pin(async move { p.flush().await })
                    }
                };
                if *pending {
                    match futures_util::poll!(fut.as_mut()) {
                        std::task::Poll::Pending => {
                            pending_ops.insert(id.clone(), fut);
                        }
                        std::task::Poll::Ready(res) => {
                            pending_ops.insert(id.clone(), Box::pin(std::future::ready(res)));
                        }
                    }
                } else {
                    let res = tokio::time::timeout(Duration::from_secs(3), fut)
                        .await
                        .unwrap_or_else(|_| panic!("{label}: timed out waiting for flush {id:?}"));
                    if let Some(exp) = expect {
                        assert_op_result(&label, res, exp);
                    }
                }
                if let Some(st) = state {
                    assert_state(&label, &handle, st);
                }
            }
            AppendStateStep::Close {
                id,
                pending,
                expect,
                state,
            } => {
                let mut fut: PendingOpFuture = match &handle {
                    AppendHandle::Session(s) => {
                        let s = s.clone();
                        Box::pin(async move { s.close().await })
                    }
                    AppendHandle::Producer(p) => {
                        let p = p.clone();
                        Box::pin(async move { p.close().await })
                    }
                };
                if *pending {
                    match futures_util::poll!(fut.as_mut()) {
                        std::task::Poll::Pending => {
                            pending_ops.insert(id.clone(), fut);
                        }
                        std::task::Poll::Ready(res) => {
                            pending_ops.insert(id.clone(), Box::pin(std::future::ready(res)));
                        }
                    }
                } else {
                    let res = tokio::time::timeout(Duration::from_secs(3), fut)
                        .await
                        .unwrap_or_else(|_| panic!("{label}: timed out waiting for close {id:?}"));
                    if let Some(exp) = expect {
                        assert_op_result(&label, res, exp);
                    }
                }
                if let Some(st) = state {
                    assert_state(&label, &handle, st);
                }
            }
            AppendStateStep::Abort => match &handle {
                AppendHandle::Session(s) => s.abort(),
                AppendHandle::Producer(p) => p.abort(),
            },
            AppendStateStep::Await { id, expect, state } => {
                if let Some(fut) = pending_submits.remove(id) {
                    let res = tokio::time::timeout(Duration::from_secs(3), fut)
                        .await
                        .unwrap_or_else(|_| {
                            panic!("{label}: timed out awaiting pending submit {id:?}")
                        });
                    match expect {
                        AwaitExpect::Status(s) if s == "accepted" => {
                            let ticket = res.unwrap_or_else(|e| {
                                panic!("{label}: expected {id:?} accepted, got {e:?}")
                            });
                            tickets.insert(id.clone(), ticket);
                        }
                        AwaitExpect::Error { error } => {
                            let err = res.err().unwrap_or_else(|| {
                                panic!("{label}: expected {id:?} error {}, got Ok", error.kind)
                            });
                            assert_error(&label, &err, error);
                        }
                        _ => panic!("{label}: unexpected await expect for pending submit {id:?}"),
                    }
                } else if let Some(ticket) = tickets.remove(id) {
                    let outcome = tokio::time::timeout(Duration::from_secs(3), async move {
                        match ticket {
                            Ticket::Batch(t) => TicketOutcome::Batch(t.await),
                            Ticket::Record(t) => TicketOutcome::Record(t.await),
                        }
                    })
                    .await
                    .unwrap_or_else(|_| panic!("{label}: timed out awaiting ticket {id:?}"));

                    match (outcome, expect) {
                        (TicketOutcome::Batch(Ok(ack)), AwaitExpect::Ack { ack: exp_ack }) => {
                            assert_eq!(ack, exp_ack.to_ack(), "{label}: batch ack mismatch");
                        }
                        (TicketOutcome::Record(Ok(ack)), AwaitExpect::RecordAck { record_ack }) => {
                            assert_eq!(
                                ack.seq_num,
                                record_ack.seq_num.parse::<u64>().unwrap(),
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
                            assert_error(&label, &err, error);
                        }
                        (TicketOutcome::Batch(res), _) => {
                            panic!("{label}: unexpected batch ticket outcome {res:?}");
                        }
                        (TicketOutcome::Record(res), _) => {
                            panic!("{label}: unexpected record ticket outcome {res:?}");
                        }
                    }
                } else if let Some(fut) = pending_ops.remove(id) {
                    let res = tokio::time::timeout(Duration::from_secs(3), fut)
                        .await
                        .unwrap_or_else(|_| {
                            panic!("{label}: timed out awaiting pending op {id:?}")
                        });
                    assert_op_result(&label, res, expect);
                } else {
                    panic!("{label}: unknown await id {id:?}");
                }

                if let Some(st) = state {
                    assert_state(&label, &handle, st);
                }
            }
        }
    }

    assert!(
        req_rx.try_recv().is_err(),
        "{case_label}: SDK opened an unexpected extra HTTP request"
    );
    drop(pending_submits);
    drop(pending_ops);
    drop(tickets);
    drop(handle);
    drop(active);
}

// spec: r1 A1, A2, A3, A4a, A4b, A4c, A5, A6a, A7, A8a, A8b, A8c, A9a, A9b, A9c, A9d, A9e, E5,
// E5c, E6, T2c, T4, T5a, T6a, T6b, T9
#[tokio::test]
async fn spec_vectors_append_state() {
    let file: AppendStateFile = read_json("sdk/vectors/append_state.json");
    assert!(!file.cases.is_empty());

    for case in &file.cases {
        run_append_state_case(case).await;
    }
}
