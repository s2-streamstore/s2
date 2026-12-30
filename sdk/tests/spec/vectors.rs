use std::{
    collections::{BTreeMap, BTreeSet},
    env::VarError,
    str::FromStr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use prost::Message as _;
use s2_api::v1::{
    error::ErrorCode,
    stream::{
        proto::{
            AppendAck as ProtoAppendAck, AppendInput as ProtoAppendInput,
            ReadBatch as ProtoReadBatch, SequencedRecord as ProtoSequencedRecord,
            StreamPosition as ProtoStreamPosition,
        },
        s2s::{FrameDecoder, SessionMessage},
    },
};
use s2_sdk::{
    S2,
    batching::{
        BatchAccumulator, BatchIter, BatchPush, Batcher, BatchingConfig, TryBatchError,
        TryBatchIter, TryBatcher,
    },
    error::{AppendError, ReadError, RequestError, S2Error, ValidationError},
    producer::ProducerConfig,
    session::{AppendSessionConfig, AppendSessionStatus, ReadBatchSession, ReadSession},
    types::{
        AccessTokenId, AccessTokenScope, AccountMetricSet, AppendInput, AppendRecord, BasinConfig,
        BasinMetricSet, BasinName, BasinReconfiguration, CommandRecord, Compression,
        CreateBasinInput, CreateNetworkPolicyInput, CreateStreamInput, DeleteOnEmptyConfig,
        DeleteOnEmptyReconfiguration, EncryptionAlgorithm, EncryptionKey, EnsureBasinInput,
        EnsureStreamInput, FencingToken, Header, IssueAccessTokenInput, ListAccessTokensInput,
        Metric, MetricUnit, NetworkPolicy, NetworkPolicySlug, Operation, OperationGroupPermissions,
        PrivateNet, PrivateNetPolicy, PublicNetPolicy, ReadInput, ReadStart, ResourceSet,
        RetentionPolicy, RetryConfig, S2Config, S2Endpoints, SequencedRecord, StreamConfig,
        StreamMetricSet, StreamReconfiguration, TimeseriesInterval, Timestamp, TimestampingConfig,
        TimestampingMode,
    },
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio_util::codec::Decoder;

use crate::support::*;

// ---------------------------------------------------------------------------
// Conformance inventory: every sdk/vectors/*.json file must have a runner
// ---------------------------------------------------------------------------

#[test]
fn spec_vectors_all_files_registered() {
    let dir = specs_path("sdk/vectors");
    let actual: BTreeSet<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .into_string()
                .expect("utf8 filename")
        })
        .filter(|name| name.ends_with(".json"))
        .collect();

    let registered: BTreeSet<String> = [
        "acks.json",
        "append_state.json",
        "batcher.json",
        "batcher_state.json",
        "dates.json",
        "endpoints.json",
        "errors.json",
        "keys.json",
        "names.json",
        "numbers.json",
        "read_state.json",
        "records.json",
        "retry_after.json",
        "s2s-frames.json",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    assert_eq!(
        actual, registered,
        "every JSON file in api/specs/sdk/vectors/ must have a registered conformance runner"
    );
}

// ---------------------------------------------------------------------------
// E4a: error-codes.json parity
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ErrorCodesFile {
    codes: Vec<ErrorCodeEntry>,
}

#[derive(Deserialize)]
struct ErrorCodeEntry {
    code: String,
    status: u16,
    retryable: bool,
    side_effects: String,
}

// spec: r1 E4a
#[test]
fn spec_error_codes_parity() {
    let file: ErrorCodesFile = read_json("s2/v1/error-codes.json");
    let mut seen = BTreeSet::new();

    for entry in &file.codes {
        let code = ErrorCode::from_str(&entry.code)
            .unwrap_or_else(|_| panic!("missing ErrorCode variant for {:?}", entry.code));
        assert!(
            seen.insert(code.to_string()),
            "duplicate code in error-codes.json: {}",
            entry.code
        );
        assert_eq!(
            code.status().as_u16(),
            entry.status,
            "status mismatch for {}",
            entry.code
        );
        assert_eq!(
            code.is_retryable(),
            entry.retryable,
            "retryable mismatch for {}",
            entry.code
        );
        let expected_no_side_effects = match entry.side_effects.as_str() {
            "none" => true,
            "maybe" => false,
            other => panic!("unexpected side_effects {other:?} for {}", entry.code),
        };
        assert_eq!(
            code.has_no_side_effects(),
            expected_no_side_effects,
            "side_effects mismatch for {}",
            entry.code
        );
        let serialized = serde_json::to_string(&code).expect("ErrorCode serializes");
        assert_eq!(
            serialized,
            format!("\"{}\"", entry.code),
            "serde snake_case mismatch for {}",
            entry.code
        );
        let deserialized: ErrorCode =
            serde_json::from_str(&serialized).expect("ErrorCode deserializes");
        assert_eq!(deserialized, code);
    }

    let sdk_codes: BTreeSet<String> = ErrorCode::ALL.iter().map(ToString::to_string).collect();
    assert_eq!(
        sdk_codes, seen,
        "ErrorCode variants must match error-codes.json 1:1"
    );
}

// ---------------------------------------------------------------------------
// C1, C3: endpoints.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct EndpointsFile {
    cases: Vec<EndpointCase>,
}

#[derive(Deserialize)]
struct EndpointCase {
    rule: String,
    name: String,
    endpoints: Option<EndpointsInput>,
    env: Option<BTreeMap<String, String>>,
    access_token: Option<String>,
    basin: String,
    expect: EndpointExpect,
}

#[derive(Deserialize)]
struct EndpointsInput {
    account: Option<String>,
    basin: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum EndpointExpect {
    Error {
        error: String,
    },
    Ok {
        account_origin: String,
        basin_origin: String,
        s2_basin_header: bool,
    },
}

// spec: r1 C1, C3
#[test]
fn spec_vectors_endpoints() {
    let file: EndpointsFile = read_json("sdk/vectors/endpoints.json");
    assert!(!file.cases.is_empty());

    for case in &file.cases {
        let label = format!("[{}] {}", case.rule, case.name);
        let basin: BasinName = case.basin.parse().expect("valid basin in vector");

        if let Some(env) = &case.env {
            let result =
                S2Config::from_env_with(|key| env.get(key).cloned().ok_or(VarError::NotPresent))
                    .and_then(|config| {
                        let endpoints = config.endpoints().clone();
                        S2::new(config)?;
                        Ok(endpoints)
                    });

            assert_endpoint_expect(&label, &basin, result, &case.expect);
        } else if let Some(token) = &case.access_token {
            let result = S2::new(S2Config::new(token.clone())).map(|_| S2Endpoints::cloud());
            assert_endpoint_expect(&label, &basin, result, &case.expect);
        } else if let Some(endpoints) = &case.endpoints {
            let result: Result<S2Endpoints, ValidationError> =
                match (&endpoints.account, &endpoints.basin) {
                    (Some(account), Some(basin_ep)) => S2Endpoints::new(account, basin_ep),
                    (Some(account), None) => S2Endpoints::from_env_with(|key| match key {
                        "S2_ACCOUNT_ENDPOINT" => Ok(account.clone()),
                        _ => Err(VarError::NotPresent),
                    }),
                    (None, Some(basin_ep)) => S2Endpoints::from_env_with(|key| match key {
                        "S2_BASIN_ENDPOINT" => Ok(basin_ep.clone()),
                        _ => Err(VarError::NotPresent),
                    }),
                    (None, None) => Ok(S2Endpoints::cloud()),
                }
                .and_then(|ep| {
                    S2::new(S2Config::new("token").with_endpoints(ep.clone()))?;
                    Ok(ep)
                });
            assert_endpoint_expect(&label, &basin, result, &case.expect);
        } else {
            let config = S2Config::new("token");
            let ep = config.endpoints().clone();
            let result = S2::new(config).map(|_| ep);
            assert_endpoint_expect(&label, &basin, result, &case.expect);
        }
    }
}

fn assert_endpoint_expect(
    label: &str,
    basin: &BasinName,
    result: Result<S2Endpoints, ValidationError>,
    expect: &EndpointExpect,
) {
    match expect {
        EndpointExpect::Error { error } => {
            assert_eq!(error, "ValidationError", "{label}");
            let _ = result.expect_err(&format!("{label}: expected ValidationError"));
        }
        EndpointExpect::Ok {
            account_origin,
            basin_origin,
            s2_basin_header,
        } => {
            let ep = result.unwrap_or_else(|e| panic!("{label}: unexpected error {e}"));
            assert_eq!(ep.account_endpoint(), *account_origin, "{label}");
            assert_eq!(ep.basin_origin(basin), *basin_origin, "{label}");
            assert_eq!(ep.uses_basin_header(), *s2_basin_header, "{label}");
        }
    }
}

// ---------------------------------------------------------------------------
// C9: names.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct NamesFile {
    cases: Vec<NameCase>,
}

#[derive(Deserialize)]
struct NameCase {
    rule: String,
    basin: String,
    expect: String,
}

// spec: r1 C9
#[test]
fn spec_vectors_names() {
    let file: NamesFile = read_json("sdk/vectors/names.json");
    assert!(!file.cases.is_empty());

    for case in &file.cases {
        let parsed = case.basin.parse::<BasinName>();
        match case.expect.as_str() {
            "valid" => assert!(
                parsed.is_ok(),
                "[{}] expected valid basin name {:?}, got {:?}",
                case.rule,
                case.basin,
                parsed
            ),
            "ValidationError" => assert!(
                parsed.is_err(),
                "[{}] expected ValidationError for basin name {:?}",
                case.rule,
                case.basin
            ),
            other => panic!("unexpected expect value {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// C4: keys.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct KeysFile {
    cases: Vec<KeyCase>,
}

#[derive(Deserialize)]
struct KeyCase {
    rule: String,
    name: String,
    text: Option<String>,
    bytes_hex: Option<String>,
    expect: KeyExpect,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum KeyExpect {
    Header { header: String },
    Error { error: String },
}

// spec: r1 C4
#[tokio::test]
async fn spec_vectors_keys() {
    let file: KeysFile = read_json("sdk/vectors/keys.json");
    assert!(!file.cases.is_empty());

    let seen_header = Arc::new(Mutex::new(None::<String>));
    let server = MockH2Server::start({
        let seen_header = seen_header.clone();
        move |_conn_id, req, respond| {
            let seen_header = seen_header.clone();
            async move {
                *seen_header.lock().unwrap() =
                    header_str(&req, "s2-encryption-key").map(str::to_owned);
                send_proto(respond, proto_read_batch_records(&[], Some(0)));
            }
        }
    })
    .await;
    let (basin_name, stream_name) = test_basin_and_stream();
    let client = server.client(no_retry_config());
    let basin = client.basin(basin_name);

    for case in &file.cases {
        let label = format!("[{}] {}", case.rule, case.name);
        let result = match (&case.text, &case.bytes_hex) {
            (Some(text), None) => text.parse::<EncryptionKey>(),
            (None, Some(hex)) => EncryptionKey::from_bytes(&decode_hex(hex)),
            _ => panic!("{label}: case must set exactly one of text or bytes_hex"),
        };

        match &case.expect {
            KeyExpect::Header { header } => {
                let key = result.unwrap_or_else(|e| panic!("{label}: unexpected error {e}"));
                *seen_header.lock().unwrap() = None;
                let stream = basin.stream(stream_name.clone()).with_encryption_key(key);
                let _ = stream
                    .read(ReadInput::new(ReadStart::TAIL))
                    .await
                    .expect("mock read ok");
                assert_eq!(
                    seen_header.lock().unwrap().as_deref(),
                    Some(header.as_str()),
                    "{label}"
                );
            }
            KeyExpect::Error { error } => {
                assert_eq!(error, "ValidationError", "{label}");
                assert!(result.is_err(), "{label}: expected ValidationError");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// A2d, C2, D5, R2: numbers.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct NumbersFile {
    cases: Vec<NumberCase>,
}

#[derive(Deserialize)]
struct NumberCase {
    rule: String,
    field: String,
    value: Option<String>,
    millis: Option<String>,
    expect: String,
}

async fn assert_batching_cfg(
    stream: &s2_sdk::S2Stream,
    label: &str,
    batcher_cfg: BatchingConfig,
    prod_cfg: ProducerConfig,
    expect_valid: bool,
) {
    let batcher = Batcher::new(
        futures_util::stream::empty::<AppendRecord>(),
        batcher_cfg.clone(),
    );
    let try_batcher = TryBatcher::new(
        futures_util::stream::empty::<Result<AppendRecord, ()>>(),
        batcher_cfg.clone(),
    );
    let batch_iter_lazy = BatchIter::new(std::iter::empty::<AppendRecord>(), batcher_cfg.clone());
    let try_batch_iter_lazy = TryBatchIter::new(
        std::iter::empty::<Result<AppendRecord, ()>>(),
        batcher_cfg.clone(),
    );
    let acc_res = BatchAccumulator::from_config(batcher_cfg);
    let prod = stream.producer(prod_cfg);
    assert_eq!(batcher.is_ok(), expect_valid, "{label}");
    assert_eq!(try_batcher.is_ok(), expect_valid, "{label}");
    assert_eq!(batch_iter_lazy.is_ok(), expect_valid, "{label}");
    assert_eq!(try_batch_iter_lazy.is_ok(), expect_valid, "{label}");
    assert_eq!(acc_res.is_ok(), expect_valid, "{label}");
    assert_eq!(prod.is_ok(), expect_valid, "{label}");
    if !expect_valid {
        assert!(matches!(prod, Err(AppendError::Validation(_))), "{label}");
    }
    if let Ok(p) = prod {
        p.close().await.unwrap();
    }
}

// spec: r1 A2d, A2e, C2, D5, R2
#[tokio::test]
async fn spec_vectors_numbers() {
    let file: NumbersFile = read_json("sdk/vectors/numbers.json");
    assert!(!file.cases.is_empty());

    let dummy_record = AppendRecord::new("");
    let http_endpoints = S2Endpoints::single("http://localhost:8080").unwrap();
    let (basin_name, stream_name) = test_basin_and_stream();
    let seen_query = Arc::new(Mutex::new(BTreeMap::<String, String>::new()));
    let unary_server = MockH2Server::start({
        let seen_query = seen_query.clone();
        move |_conn_id, req, respond| {
            let seen_query = seen_query.clone();
            async move {
                *seen_query.lock().unwrap() = query_pairs(req.uri());
                if req.method() == http::Method::POST {
                    if header_str(&req, "content-type") == Some("s2s/proto") {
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
                        let bytes = drain_body(&mut body).await;
                        let input =
                            ProtoAppendInput::decode(bytes).expect("valid unary AppendInput");
                        let start = input.match_seq_num.unwrap_or(0);
                        let end = start + input.records.len() as u64;
                        send_proto(respond, proto_append_ack(start, end));
                    }
                } else {
                    send_proto(respond, proto_read_batch_records(&[], Some(0)));
                }
            }
        }
    })
    .await;
    let client = unary_server.client(no_retry_config());
    let stream = client.basin(basin_name).stream(stream_name);
    let mut skipped_unrepresentable = 0usize;

    for case in &file.cases {
        let label = format!(
            "[{}] {} = {:?}",
            case.rule,
            case.field,
            case.value.as_deref().or(case.millis.as_deref())
        );

        let expect_valid = match case.expect.as_str() {
            "valid" | "valid_if_representable" => true,
            "ValidationError" => false,
            other => panic!("{label}: unexpected expect {other:?}"),
        };

        let mut skip_unrepresentable = || {
            assert!(!expect_valid, "{label}: expected valid Rust value");
            skipped_unrepresentable += 1;
            eprintln!("numbers.json: skipped unrepresentable Rust case {label}");
        };

        if let Some(raw) = &case.value {
            let mut check_u64 = |verify: &dyn Fn(u64)| match raw.parse::<u64>() {
                Ok(v) => {
                    assert!(expect_valid, "{label}");
                    verify(v);
                }
                Err(_) => skip_unrepresentable(),
            };
            match case.field.as_str() {
                "record.timestamp" => check_u64(&|v| {
                    assert_eq!(
                        AppendRecord::new("").with_timestamp(v).timestamp(),
                        Some(v),
                        "{label}"
                    );
                }),
                "append.match_seq_num" => match raw.parse::<u64>() {
                    Ok(v) => {
                        let input = AppendInput::from(dummy_record.clone()).with_match_seq_num(v);
                        assert_eq!(input.match_seq_num(), Some(v), "{label}");
                        assert_append_input_validation(
                            &unary_server,
                            &stream,
                            &label,
                            input,
                            expect_valid,
                        )
                        .await;
                    }
                    Err(_) => skip_unrepresentable(),
                },
                "batching.match_seq_num" => match raw.parse::<u64>() {
                    Ok(v) => {
                        assert_batching_cfg(
                            &stream,
                            &label,
                            BatchingConfig::new().with_match_seq_num(v),
                            ProducerConfig::new().with_match_seq_num(v),
                            expect_valid,
                        )
                        .await;
                    }
                    Err(_) => skip_unrepresentable(),
                },
                "read.start.seq_num" => check_u64(&|v| {
                    let input = ReadInput::new(ReadStart::SeqNum(v));
                    assert_eq!(input.start(), ReadStart::SeqNum(v), "{label}");
                }),
                "read.start.timestamp" => check_u64(&|v| {
                    let input = ReadInput::new(ReadStart::Timestamp(v));
                    assert_eq!(input.start(), ReadStart::Timestamp(v), "{label}");
                }),
                "read.start.tail_offset" => check_u64(&|v| {
                    let input = ReadInput::new(ReadStart::TailOffset(v));
                    assert_eq!(input.start(), ReadStart::TailOffset(v), "{label}");
                }),
                "read.stop.count" | "read.stop.bytes" => {
                    let (param, apply_limit): (&str, fn(ReadInput, u64) -> ReadInput) =
                        if case.field == "read.stop.count" {
                            ("count", ReadInput::with_count)
                        } else {
                            ("bytes", ReadInput::with_bytes)
                        };
                    match raw.parse::<u64>() {
                        Ok(v) => {
                            let input = apply_limit(ReadInput::new(ReadStart::TAIL), v);
                            seen_query.lock().unwrap().clear();
                            let before = unary_server.request_count();
                            let res = stream.read(input).await;
                            if expect_valid {
                                res.unwrap_or_else(|e| panic!("{label}: unary read failed: {e:?}"));
                                assert_eq!(
                                    seen_query.lock().unwrap().get(param).map(String::as_str),
                                    Some(raw.as_str()),
                                    "{label}: unary read query param `{param}`"
                                );
                            } else {
                                assert!(
                                    matches!(res, Err(ReadError::Validation(_))),
                                    "{label}: expected ValidationError, got {res:?}"
                                );
                                assert_eq!(
                                    unary_server.request_count(),
                                    before,
                                    "{label}: invalid unary read must not send a request"
                                );
                            }
                        }
                        Err(_) => skip_unrepresentable(),
                    }
                }
                "read_session.stop.count" | "read_session.stop.bytes" => {
                    let apply_limit: fn(ReadInput, u64) -> ReadInput =
                        if case.field == "read_session.stop.count" {
                            ReadInput::with_count
                        } else {
                            ReadInput::with_bytes
                        };
                    match raw.parse::<u64>() {
                        Ok(v) => {
                            let input = apply_limit(ReadInput::new(ReadStart::TAIL), v);
                            let rs = stream.read_session(input);
                            let rbs = stream.read_batch_session(input);
                            assert_eq!(rs.is_ok(), expect_valid, "{label}");
                            assert_eq!(rbs.is_ok(), expect_valid, "{label}");
                            if !expect_valid {
                                assert!(matches!(rs, Err(ReadError::Validation(_))), "{label}");
                                assert!(matches!(rbs, Err(ReadError::Validation(_))), "{label}");
                            }
                        }
                        Err(_) => skip_unrepresentable(),
                    }
                }
                "read.stop.until" => check_u64(&|v| {
                    assert_eq!(
                        ReadInput::new(ReadStart::TAIL).with_until(v).until(),
                        Some(v),
                        "{label}"
                    );
                }),
                "trim.seq_num" => check_u64(&|v| {
                    let rec: AppendRecord = CommandRecord::trim(v).into();
                    assert_eq!(rec.body().as_ref(), &v.to_be_bytes(), "{label}");
                }),
                "client.max_attempts" => match raw.parse::<u32>() {
                    Ok(v) => {
                        let retry = RetryConfig::new().with_max_attempts(v);
                        let cfg = S2Config::new("token")
                            .with_endpoints(http_endpoints.clone())
                            .with_retry(retry);
                        assert_eq!(S2::new(cfg).is_ok(), expect_valid, "{label}");
                    }
                    Err(_) => skip_unrepresentable(),
                },
                "session.max_unacked_bytes" => match raw.parse::<usize>() {
                    Ok(v) => {
                        let sess = stream
                            .append_session(AppendSessionConfig::new().with_max_unacked_bytes(v));
                        assert_eq!(sess.is_ok(), expect_valid, "{label}");
                        if !expect_valid {
                            assert!(matches!(sess, Err(AppendError::Validation(_))), "{label}");
                        }
                    }
                    Err(_) => skip_unrepresentable(),
                },
                "producer.max_unacked_bytes" => match raw.parse::<usize>() {
                    Ok(v) => {
                        let prod = stream.producer(ProducerConfig::new().with_max_unacked_bytes(v));
                        assert_eq!(prod.is_ok(), expect_valid, "{label}");
                        if !expect_valid {
                            assert!(matches!(prod, Err(AppendError::Validation(_))), "{label}");
                        }
                    }
                    Err(_) => skip_unrepresentable(),
                },
                "batching.max_batch_records" => match raw.parse::<usize>() {
                    Ok(v) => {
                        assert_batching_cfg(
                            &stream,
                            &label,
                            BatchingConfig::new().with_max_batch_records(v),
                            ProducerConfig::new().with_max_batch_records(v),
                            expect_valid,
                        )
                        .await;
                    }
                    Err(_) => skip_unrepresentable(),
                },
                "batching.max_batch_bytes" => match raw.parse::<usize>() {
                    Ok(v) => {
                        assert_batching_cfg(
                            &stream,
                            &label,
                            BatchingConfig::new().with_max_batch_bytes(v),
                            ProducerConfig::new().with_max_batch_bytes(v),
                            expect_valid,
                        )
                        .await;
                    }
                    Err(_) => skip_unrepresentable(),
                },
                other => panic!("unhandled value field {other:?}"),
            }
        } else if let Some(raw_ms) = &case.millis {
            let parse_whole_secs_u64 = || {
                raw_ms
                    .parse::<u128>()
                    .ok()
                    .filter(|ms| ms % 1000 == 0)
                    .and_then(|ms| u64::try_from(ms / 1000).ok())
            };
            match case.field.as_str() {
                "read.stop.wait" => {
                    match parse_whole_secs_u64().and_then(|s| u32::try_from(s).ok()) {
                        Some(secs) => {
                            assert!(expect_valid, "{label}");
                            assert_eq!(
                                ReadInput::new(ReadStart::TAIL)
                                    .with_wait_secs(secs)
                                    .wait_secs(),
                                Some(secs),
                                "{label}"
                            );
                        }
                        None => skip_unrepresentable(),
                    }
                }
                "stream_config.retention_age" => match parse_whole_secs_u64() {
                    Some(secs) => {
                        assert!(expect_valid, "{label}");
                        assert_eq!(
                            s2_sdk::types::StreamConfig::new()
                                .with_retention_policy(RetentionPolicy::AgeSecs(secs))
                                .retention_policy(),
                            Some(&RetentionPolicy::AgeSecs(secs)),
                            "{label}"
                        );
                    }
                    None => skip_unrepresentable(),
                },
                "stream_config.delete_on_empty.min_age" => match parse_whole_secs_u64() {
                    Some(secs) => {
                        assert!(expect_valid, "{label}");
                        assert_eq!(
                            DeleteOnEmptyConfig::new()
                                .with_min_age_secs(secs)
                                .min_age_secs(),
                            secs,
                            "{label}"
                        );
                        assert_eq!(
                            DeleteOnEmptyReconfiguration::new()
                                .with_min_age_secs(secs)
                                .min_age_secs(),
                            s2_sdk::types::Reconfigure::Set(secs),
                            "{label}"
                        );
                    }
                    None => skip_unrepresentable(),
                },
                other => match raw_ms.parse::<u64>() {
                    Ok(ms) => {
                        let dur = Duration::from_millis(ms);
                        match other {
                            "client.connection_timeout" => {
                                let cfg = S2Config::new("token")
                                    .with_endpoints(http_endpoints.clone())
                                    .with_connection_timeout(dur);
                                assert_eq!(S2::new(cfg).is_ok(), expect_valid, "{label}");
                            }
                            "client.request_timeout" => {
                                let cfg = S2Config::new("token")
                                    .with_endpoints(http_endpoints.clone())
                                    .with_request_timeout(dur);
                                assert_eq!(S2::new(cfg).is_ok(), expect_valid, "{label}");
                            }
                            "client.min_base_delay" => {
                                let retry = RetryConfig::new()
                                    .with_min_base_delay(dur)
                                    .with_max_base_delay(dur.max(Duration::from_secs(1)));
                                let cfg = S2Config::new("token")
                                    .with_endpoints(http_endpoints.clone())
                                    .with_retry(retry);
                                assert_eq!(S2::new(cfg).is_ok(), expect_valid, "{label}");
                            }
                            "client.max_base_delay" => {
                                let retry = RetryConfig::new()
                                    .with_min_base_delay(dur.min(Duration::from_millis(100)))
                                    .with_max_base_delay(dur);
                                let cfg = S2Config::new("token")
                                    .with_endpoints(http_endpoints.clone())
                                    .with_retry(retry);
                                assert_eq!(S2::new(cfg).is_ok(), expect_valid, "{label}");
                            }
                            "batching.linger" => {
                                assert_batching_cfg(
                                    &stream,
                                    &label,
                                    BatchingConfig::new().with_linger(dur),
                                    ProducerConfig::new().with_linger(dur),
                                    expect_valid,
                                )
                                .await;
                            }
                            other => panic!("unhandled millis field {other:?}"),
                        }
                    }
                    Err(_) => skip_unrepresentable(),
                },
            }
        } else {
            panic!("{label}: case must have value or millis");
        }
    }

    eprintln!("numbers.json: skipped {skipped_unrepresentable} unrepresentable Rust cases");
    assert!(skipped_unrepresentable > 0);
    // Additional C2 config validation checks through S2::new (empty token, Http2Config,
    // min_base_delay > max_base_delay).
    assert!(S2::new(S2Config::new("token").with_endpoints(http_endpoints.clone())).is_ok());
    assert!(S2::new(S2Config::new("").with_endpoints(http_endpoints.clone())).is_err());
    assert!(
        S2::new(
            S2Config::new("token")
                .with_endpoints(http_endpoints.clone())
                .with_http2(s2_sdk::types::Http2Config::new()),
        )
        .is_ok()
    );
    assert!(
        S2::new(
            S2Config::new("token")
                .with_endpoints(http_endpoints.clone())
                .with_http2(s2_sdk::types::Http2Config::new().with_max_concurrent_requests(0)),
        )
        .is_err()
    );

    let bad_retry = RetryConfig::new()
        .with_min_base_delay(Duration::from_secs(2))
        .with_max_base_delay(Duration::from_secs(1));
    let _err: ValidationError = S2::new(
        S2Config::new("token")
            .with_endpoints(http_endpoints.clone())
            .with_retry(bad_retry),
    )
    .expect_err("min_base_delay > max_base_delay must fail S2::new");

    let equal_retry = RetryConfig::new()
        .with_min_base_delay(Duration::ZERO)
        .with_max_base_delay(Duration::ZERO);
    assert!(
        S2::new(
            S2Config::new("token")
                .with_endpoints(http_endpoints)
                .with_retry(equal_retry),
        )
        .is_ok()
    );
}

// ---------------------------------------------------------------------------
// A2a, A2b, A2c, A2e, D2, D3: records.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RecordsFile {
    cases: Vec<serde_json::Value>,
}

// spec: r1 A2a, A2b, A2c, A2e, D2, D3
#[tokio::test]
async fn spec_vectors_records() {
    let file: RecordsFile = read_json("sdk/vectors/records.json");
    assert!(!file.cases.is_empty());

    let server = start_echo_match_seq_append_server().await;
    let stream = server.stream(no_retry_config());

    for case in &file.cases {
        let rule = case["rule"].as_str().unwrap();
        let name = case["name"].as_str().unwrap();
        let label = format!("[{rule}] {name}");

        if let Some(rec) = case.get("record") {
            if let Some(body_hex) = rec.get("body_hex").and_then(|v| v.as_str()) {
                let body = decode_hex(body_hex);
                let headers: Vec<Header> = rec["headers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|pair| {
                        Header::new(
                            decode_hex(pair[0].as_str().unwrap()),
                            decode_hex(pair[1].as_str().unwrap()),
                        )
                    })
                    .collect();
                let expected = case["expect"]["metered_bytes"].as_u64().unwrap() as usize;
                let append_rec = AppendRecord::new(body.clone()).with_headers(headers.clone());
                assert_eq!(append_rec.metered_bytes(), expected, "{label}");
                let seq_rec = SequencedRecord::new(0, body, headers, 0);
                assert_eq!(seq_rec.metered_bytes(), expected, "{label}");
            } else {
                let body_len = rec["body_len"].as_u64().unwrap() as usize;
                let expect_valid = match case["expect"].as_str().unwrap() {
                    "valid" => true,
                    "ValidationError" => false,
                    other => panic!("{label}: unexpected expect {other:?}"),
                };
                let record = AppendRecord::new(vec![0u8; body_len]);
                assert_eq!(
                    record.validate().is_ok(),
                    expect_valid,
                    "{label}: AppendRecord::validate()"
                );
                let mut acc = BatchAccumulator::new();
                assert_eq!(
                    matches!(acc.try_push(record.clone()), Ok(BatchPush::Pushed)),
                    expect_valid,
                    "{label}: BatchAccumulator::try_push()"
                );
                assert_append_input_validation(
                    &server,
                    &stream,
                    &label,
                    AppendInput::from(record.clone()),
                    expect_valid,
                )
                .await;

                // Also verify Producer::submit and BatchIter enforce A2a record size limits.
                let reqs_before = server.request_count();
                let prod = stream
                    .producer(ProducerConfig::new().with_linger(Duration::ZERO))
                    .unwrap();
                let prod_res = prod.submit(record.clone()).await;
                let iter_res: Result<Vec<_>, _> = BatchIter::new([record], BatchingConfig::new())
                    .unwrap()
                    .collect();
                if expect_valid {
                    let ticket = prod_res
                        .unwrap_or_else(|e| panic!("{label}: producer expected valid, got {e:?}"));
                    ticket.await.unwrap();
                    assert!(iter_res.is_ok(), "{label}: BatchIter expected valid");
                } else {
                    let Err(AppendError::Validation(prod_err)) = prod_res else {
                        panic!("{label}: producer expected ValidationError, got {prod_res:?}");
                    };
                    let prod_msg = prod_err.to_string();
                    assert!(
                        prod_msg.contains("producer")
                            && prod_msg.contains("test-basin")
                            && prod_msg.contains("test-stream"),
                        "{label}: producer validation error missing E7 context: {prod_msg}"
                    );
                    assert_eq!(
                        server.request_count(),
                        reqs_before,
                        "{label}: invalid record must not send any HTTP request"
                    );
                    let Err(iter_err) = iter_res else {
                        panic!("{label}: BatchIter expected ValidationError, got Ok");
                    };
                    assert!(
                        iter_err.to_string().starts_with("batch_iter: "),
                        "{label}: BatchIter validation error missing E7 context: {iter_err}"
                    );
                }
                prod.close().await.unwrap();
            }
        } else if let Some(batch) = case.get("batch") {
            let count = batch["count"].as_u64().unwrap() as usize;
            let body_len = batch["body_len"].as_u64().unwrap() as usize;
            let match_seq = batch
                .get("match_seq_num")
                .and_then(|v| v.as_str())
                .map(|s| s.parse::<u64>().unwrap());
            let representable = match_seq.is_none_or(|seq| seq.checked_add(count as u64).is_some());
            let expect = if let Some(cond) = case["expect"].as_object() {
                if representable {
                    cond["if_representable"].as_str().unwrap()
                } else {
                    cond["otherwise"].as_str().unwrap()
                }
            } else {
                case["expect"].as_str().unwrap()
            };
            let expect_valid = match expect {
                "valid" => true,
                "ValidationError" => false,
                other => panic!("{label}: unexpected expect {other:?}"),
            };
            let records: Vec<AppendRecord> = (0..count)
                .map(|_| AppendRecord::new(vec![0u8; body_len]))
                .collect();
            let mut input = AppendInput::new(records);
            if let Some(seq) = match_seq {
                input = input.with_match_seq_num(seq);
            }
            assert_eq!(
                input.validate().is_ok(),
                expect_valid,
                "{label}: AppendInput::validate()"
            );
            assert_append_input_validation(&server, &stream, &label, input, expect_valid).await;
        } else if let Some(ft) = case.get("fencing_token").and_then(|v| v.as_str()) {
            let res = ft.parse::<FencingToken>();
            match case["expect"].as_str().unwrap() {
                "valid" => {
                    let token = res.unwrap_or_else(|e| panic!("{label}: {e}"));
                    let cfg = BatchingConfig::new().with_fencing_token(token.clone());
                    let mut acc = BatchAccumulator::from_config(cfg.clone())
                        .unwrap_or_else(|e| panic!("{label} (BatchAccumulator): {e}"));
                    assert!(matches!(
                        acc.try_push(AppendRecord::new("a")),
                        Ok(BatchPush::Pushed)
                    ));
                    assert_eq!(acc.take().unwrap().fencing_token(), Some(&token));
                    let batch = BatchIter::new([AppendRecord::new("a")], cfg)
                        .unwrap_or_else(|e| panic!("{label} (BatchIter): {e}"))
                        .next()
                        .unwrap()
                        .unwrap();
                    assert_eq!(batch.fencing_token(), Some(&token));
                }
                "ValidationError" => assert!(res.is_err(), "{label}"),
                other => panic!("{label}: unexpected expect {other:?}"),
            }
        } else if let Some(fence) = case.get("fence") {
            let token: FencingToken = fence["token"].as_str().unwrap().parse().unwrap();
            let mut cmd = CommandRecord::fence(token);
            if let Some(ts) = fence.get("timestamp").and_then(|v| v.as_str()) {
                cmd = cmd.with_timestamp(ts.parse().unwrap());
            }
            let rec: AppendRecord = cmd.into();
            assert_command_record(&label, &rec, &case["expect"]);
        } else if let Some(trim) = case.get("trim") {
            let seq_num: u64 = trim["seq_num"].as_str().unwrap().parse().unwrap();
            let mut cmd = CommandRecord::trim(seq_num);
            if let Some(ts) = trim.get("timestamp").and_then(|v| v.as_str()) {
                cmd = cmd.with_timestamp(ts.parse().unwrap());
            }
            let rec: AppendRecord = cmd.into();
            let expect = case["expect"]
                .get("if_representable")
                .unwrap_or(&case["expect"]);
            assert_command_record(&label, &rec, expect);
        } else if let Some(is_cmd) = case.get("is_command_record") {
            let headers: Vec<Header> = is_cmd["headers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|pair| {
                    Header::new(
                        decode_hex(pair[0].as_str().unwrap()),
                        decode_hex(pair[1].as_str().unwrap()),
                    )
                })
                .collect();
            let rec = SequencedRecord::new(0, Bytes::new(), headers, 0);
            assert_eq!(
                rec.is_command(),
                case["expect"].as_bool().unwrap(),
                "{label}"
            );
        } else {
            panic!("{label}: unhandled record vector shape");
        }
    }
}

fn assert_command_record(label: &str, rec: &AppendRecord, expect: &serde_json::Value) {
    let expected_headers: Vec<(Vec<u8>, Vec<u8>)> = expect["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| {
            (
                decode_hex(pair[0].as_str().unwrap()),
                decode_hex(pair[1].as_str().unwrap()),
            )
        })
        .collect();
    let actual_headers: Vec<(Vec<u8>, Vec<u8>)> = rec
        .headers()
        .iter()
        .map(|h| (h.name.to_vec(), h.value.to_vec()))
        .collect();
    assert_eq!(actual_headers, expected_headers, "{label}: headers");
    assert_eq!(
        encode_hex(rec.body()),
        expect["body_hex"].as_str().unwrap(),
        "{label}: body"
    );
    let expected_ts = expect
        .get("timestamp")
        .and_then(|v| v.as_str())
        .map(|s| s.parse::<u64>().unwrap());
    assert_eq!(rec.timestamp(), expected_ts, "{label}: timestamp");
}

// ---------------------------------------------------------------------------
// C6, F1, T9: s2s-frames.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct S2sFramesFile {
    cases: Vec<S2sFrameCase>,
}

#[derive(Deserialize)]
struct S2sFrameCase {
    rule: String,
    name: String,
    bytes: Vec<BytePiece>,
    expect: S2sFrameExpect,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BytePiece {
    Hex { hex: String },
    Zeros { zeros: usize },
}

#[derive(Deserialize)]
struct S2sFrameExpect {
    messages: Vec<ExpectedMessage>,
    end: ExpectedEnd,
}

#[derive(Deserialize)]
struct ExpectedMessage {
    payload_hex: Option<String>,
    payload_len: Option<usize>,
    payload_sha256: Option<String>,
    reconnect_advised: bool,
}

#[derive(Deserialize)]
struct ExpectedEnd {
    #[serde(rename = "type")]
    kind: String,
    status: Option<u16>,
    code: Option<String>,
    message: Option<String>,
}

// spec: r1 C6, E2, F1, T9
#[tokio::test]
async fn spec_vectors_s2s_frames() {
    let file: S2sFramesFile = read_json("sdk/vectors/s2s-frames.json");
    assert!(!file.cases.is_empty());

    let pending_wire = Arc::new(Mutex::new(Bytes::new()));
    let server = MockH2Server::start({
        let pending_wire = pending_wire.clone();
        move |_conn_id, _req, respond| {
            let pending_wire = pending_wire.clone();
            async move {
                let wire = pending_wire.lock().unwrap().clone();
                if let Some(mut s2s) = S2sResponder::open(respond) {
                    s2s.send_raw(wire, true);
                }
            }
        }
    })
    .await;
    let stream_none = server.stream(no_retry_config());
    #[cfg(feature = "gzip")]
    let stream_gzip = server.stream_with(|cfg| {
        cfg.with_compression(Compression::Gzip)
            .with_retry(no_retry_config())
    });
    #[cfg(feature = "zstd")]
    let stream_zstd = server.stream_with(|cfg| {
        cfg.with_compression(Compression::Zstd)
            .with_retry(no_retry_config())
    });

    for case in &file.cases {
        #[cfg(not(feature = "gzip"))]
        if case.name.contains("gzip") {
            continue;
        }
        #[cfg(not(feature = "zstd"))]
        if case.name.contains("zstd") {
            continue;
        }
        let label = format!("[{}] {}", case.rule, case.name);
        let mut wire = Vec::new();
        for piece in &case.bytes {
            match piece {
                BytePiece::Hex { hex } => wire.extend_from_slice(&decode_hex(hex)),
                BytePiece::Zeros { zeros } => wire.resize(wire.len() + *zeros, 0),
            }
        }

        // 1. Decode regular payloads via FrameDecoder and track the offset where the terminal or
        //    trailing failure starts so we can also replay it through a real ReadSession!
        let mut decoder = FrameDecoder;
        let mut buf = BytesMut::from(wire.as_slice());
        let mut messages = Vec::new();
        let mut end_slice_offset = wire.len();
        loop {
            let remaining_before = buf.len();
            match decoder.decode(&mut buf) {
                Ok(Some(SessionMessage::Regular(data))) => {
                    let reconnect_advised = data.reconnect_advised();
                    match data.decompressed() {
                        Ok(payload) => messages.push((payload, reconnect_advised)),
                        Err(_) => {
                            end_slice_offset = wire.len() - remaining_before;
                            break;
                        }
                    }
                }
                Ok(Some(SessionMessage::Terminal(_))) | Err(_) => {
                    end_slice_offset = wire.len() - remaining_before;
                    break;
                }
                Ok(None) => {
                    if !buf.is_empty() {
                        end_slice_offset = wire.len() - remaining_before;
                    }
                    break;
                }
            }
        }

        assert_eq!(
            messages.len(),
            case.expect.messages.len(),
            "{label}: message count mismatch"
        );
        for (idx, ((payload, advised), expected)) in
            messages.iter().zip(&case.expect.messages).enumerate()
        {
            assert_eq!(
                *advised, expected.reconnect_advised,
                "{label}: msg[{idx}] reconnect_advised"
            );
            if let Some(hex) = &expected.payload_hex {
                assert_eq!(encode_hex(payload), *hex, "{label}: msg[{idx}] payload_hex");
            }
            if let Some(len) = expected.payload_len {
                assert_eq!(payload.len(), len, "{label}: msg[{idx}] payload_len");
            }
            if let Some(expected_sha) = &expected.payload_sha256 {
                let digest = Sha256::digest(payload);
                assert_eq!(
                    encode_hex(&digest),
                    *expected_sha,
                    "{label}: msg[{idx}] payload_sha256"
                );
            }
        }

        // 2. Replay the ending bytes through a real ReadSession so terminal/error parsing goes
        //    through the SDK's real ReadError::from_terminal_message & stream decoder!
        let replay_stream = [
            #[cfg(feature = "gzip")]
            ("gzip", &stream_gzip),
            #[cfg(feature = "zstd")]
            ("zstd", &stream_zstd),
        ]
        .into_iter()
        .find_map(|(needle, s): (&str, &_)| case.name.contains(needle).then_some(s))
        .unwrap_or(&stream_none);

        *pending_wire.lock().unwrap() = Bytes::copy_from_slice(&wire[end_slice_offset..]);
        let mut sess = replay_stream
            .read_session(ReadInput::new(ReadStart::TAIL).with_count(1))
            .unwrap();
        let outcome = sess.next().await;
        match case.expect.end.kind.as_str() {
            "clean" => assert!(
                outcome.is_none(),
                "{label}: expected clean EOF, got {outcome:?}"
            ),
            "ServerError" => match outcome {
                Some(Err(ReadError::Server(s))) => {
                    assert_eq!(Some(s.status.as_u16()), case.expect.end.status, "{label}");
                    assert_eq!(s.code, case.expect.end.code, "{label}");
                    if let Some(expected_msg) = &case.expect.end.message {
                        assert_eq!(&s.message, expected_msg, "{label}");
                    }
                }
                other => panic!("{label}: expected ServerError, got {other:?}"),
            },
            "ProtocolError" => assert!(
                matches!(outcome, Some(Err(ReadError::Protocol(_)))),
                "{label}: expected ProtocolError, got {outcome:?}"
            ),
            "ConnectionLostError" => assert!(
                matches!(outcome, Some(Err(ReadError::ConnectionLost(_)))),
                "{label}: expected ConnectionLostError, got {outcome:?}"
            ),
            other => panic!("{label}: unexpected end type {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// D4: dates.json — wall-clock and metrics timestamps
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct DatesFile {
    cases: Vec<DateCase>,
}

#[derive(Deserialize)]
struct DateCase {
    rule: String,
    name: String,
    field: String,
    epoch_secs: String,
    #[serde(default)]
    subsec_millis: i32,
    expect: serde_json::Value,
}

// spec: r1 D4, E7
#[tokio::test]
async fn spec_d4_wall_clock_and_metrics_timestamps() {
    let file: DatesFile = read_json("sdk/vectors/dates.json");
    assert!(!file.cases.is_empty());

    let scope = AccessTokenScope::from_op_groups(OperationGroupPermissions::all_read_write());
    let last_query: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let last_query_srv = last_query.clone();
    let server = MockH2Server::start(move |_conn_id, req, respond| {
        let last_query = last_query_srv.clone();
        async move {
            if req.uri().path().starts_with("/v1/metrics") {
                *last_query.lock().unwrap() = req.uri().query().map(str::to_owned);
                send_json(respond, 200, r#"{"values":[]}"#);
            } else {
                send_json(respond, 200, r#"{"access_token":"tok-secret"}"#);
            }
        }
    })
    .await;
    let s2 = server.client(no_retry_config());
    let (basin_name, stream_name) = test_basin_and_stream();

    for case in &file.cases {
        let label = format!("[{}] {}", case.rule, case.name);
        let secs: i64 = case.epoch_secs.parse().expect("valid i64 epoch_secs");
        let nanos: i32 = case.subsec_millis * 1_000_000;
        let ts = Timestamp::new(secs, nanos);

        match case.field.as_str() {
            "access_token.expires_at" => {
                let expect_valid = match case.expect.as_str() {
                    Some("valid") => true,
                    Some("ValidationError") => false,
                    other => panic!("{label}: unexpected expect {other:?}"),
                };
                match ts {
                    Ok(ts) => {
                        let before = server.request_count();
                        let res = s2
                            .issue_access_token(
                                IssueAccessTokenInput::new(
                                    "tok-d4".parse().unwrap(),
                                    scope.clone(),
                                )
                                .with_expires_at(ts),
                            )
                            .await;
                        if expect_valid {
                            assert!(res.is_ok(), "{label}: ts={ts}, got {res:?}");
                            assert_eq!(server.request_count(), before + 1, "{label}");
                        } else {
                            let err = res.expect_err(&format!("{label}: expected ValidationError"));
                            assert!(
                                matches!(err, RequestError::Validation(_)),
                                "{label}: {err:?}"
                            );
                            assert!(err.has_no_side_effects(), "{label}");
                            assert!(!err.is_retryable(), "{label}");
                            assert_eq!(
                                server.request_count(),
                                before,
                                "{label}: invalid expires_at must fail before sending request"
                            );
                        }
                    }
                    Err(_) => {
                        // jiff::Timestamp::MAX is 9999-12-30T22:00:00.999999999Z (253402207200),
                        // documented on IssueAccessTokenInput::with_expires_at and in D4.
                        assert!(
                            !expect_valid || secs > Timestamp::MAX.as_second(),
                            "{label}: unexpectedly unrepresentable in jiff::Timestamp"
                        );
                    }
                }
            }
            "metrics.timestamp" => {
                let ts = ts.unwrap_or_else(|e| panic!("{label}: unexpected Timestamp err {e}"));
                let before = server.request_count();
                if case.expect.as_str() == Some("ValidationError") {
                    for (sub_label, res, expected_ctx) in [
                        (
                            "account start",
                            s2.get_account_metrics(AccountMetricSet::ActiveBasins(
                                ts..Timestamp::UNIX_EPOCH,
                            ))
                            .await,
                            "get_account_metrics",
                        ),
                        (
                            "account end",
                            s2.get_account_metrics(AccountMetricSet::ActiveBasins(
                                Timestamp::UNIX_EPOCH..ts,
                            ))
                            .await,
                            "get_account_metrics",
                        ),
                        (
                            "account ops start",
                            s2.get_account_metrics(AccountMetricSet::AccountOps(
                                ts..Timestamp::UNIX_EPOCH,
                                None,
                            ))
                            .await,
                            "get_account_metrics",
                        ),
                        (
                            "basin start",
                            s2.get_basin_metrics(
                                basin_name.clone(),
                                BasinMetricSet::Storage(ts..Timestamp::UNIX_EPOCH),
                            )
                            .await,
                            "get_basin_metrics (basin=test-basin)",
                        ),
                        (
                            "stream end",
                            s2.get_stream_metrics(
                                basin_name.clone(),
                                stream_name.clone(),
                                StreamMetricSet::Storage(Timestamp::UNIX_EPOCH..ts),
                            )
                            .await,
                            "get_stream_metrics (basin=test-basin, stream=test-stream)",
                        ),
                    ] {
                        let err = res.expect_err(&format!("{label} ({sub_label})"));
                        assert!(
                            matches!(err, RequestError::Validation(_)),
                            "{label} ({sub_label}): {err:?}"
                        );
                        assert!(err.has_no_side_effects(), "{label} ({sub_label})");
                        assert!(!err.is_retryable(), "{label} ({sub_label})");
                        assert!(
                            err.to_string().contains(expected_ctx),
                            "{label} ({sub_label}): missing E7 context `{expected_ctx}` in `{err}`"
                        );
                    }
                    assert_eq!(
                        server.request_count(),
                        before,
                        "{label}: invalid metrics timestamps must fail before sending request"
                    );
                } else {
                    let expected_secs =
                        case.expect["unix_secs"].as_str().expect("unix_secs string");
                    let _: i64 = expected_secs.parse().expect("valid i64 unix_secs");
                    for set in [
                        AccountMetricSet::ActiveBasins(ts..ts),
                        AccountMetricSet::AccountOps(ts..ts, None),
                    ] {
                        s2.get_account_metrics(set)
                            .await
                            .unwrap_or_else(|e| panic!("{label}: unexpected error {e}"));
                        let query = last_query
                            .lock()
                            .unwrap()
                            .clone()
                            .expect("metrics query captured");
                        let params: Vec<(&str, &str)> =
                            query.split('&').filter_map(|p| p.split_once('=')).collect();
                        let start = params
                            .iter()
                            .find_map(|&(k, v)| (k == "start").then_some(v));
                        let end = params.iter().find_map(|&(k, v)| (k == "end").then_some(v));
                        assert_eq!(
                            start,
                            Some(expected_secs),
                            "{label}: expected exact start={expected_secs} in `{query}`"
                        );
                        assert_eq!(
                            end,
                            Some(expected_secs),
                            "{label}: expected exact end={expected_secs} in `{query}`"
                        );
                    }
                }
            }
            other => panic!("{label}: unexpected field {other:?}"),
        }
    }

    // Distinct fractional endpoints ensure `start` and `end` are neither swapped nor duplicated.
    let start_ts: Timestamp = "2025-01-01T00:00:01.900Z".parse().unwrap();
    let end_ts: Timestamp = "2025-01-01T00:00:10.750Z".parse().unwrap();
    s2.get_account_metrics(AccountMetricSet::AccountOps(start_ts..end_ts, None))
        .await
        .expect("distinct fractional range succeeds");
    let query = last_query
        .lock()
        .unwrap()
        .clone()
        .expect("metrics query captured");
    let params: Vec<(&str, &str)> = query.split('&').filter_map(|p| p.split_once('=')).collect();
    assert_eq!(
        params
            .iter()
            .find_map(|&(k, v)| (k == "start").then_some(v)),
        Some("1735689601"),
        "expected floored start in `{query}`"
    );
    assert_eq!(
        params.iter().find_map(|&(k, v)| (k == "end").then_some(v)),
        Some("1735689610"),
        "expected floored end in `{query}`"
    );
}

#[derive(Deserialize)]
struct ErrorsFile {
    cases: Vec<ErrorCase>,
}

#[derive(Deserialize)]
struct ErrorCase {
    rule: String,
    name: String,
    call: String,
    status: u16,
    body: String,
    expect: serde_json::Value,
}

// spec: r1 E1, E2, E2a, E2b, E4a, E4b, E4c, E4e, F4, C8
#[tokio::test]
async fn spec_vectors_errors() {
    let file: ErrorsFile = read_json("sdk/vectors/errors.json");
    assert!(!file.cases.is_empty());

    let mut responses: Vec<CannedResponse> = file
        .cases
        .iter()
        .map(|c| CannedResponse::new(c.status, c.body.clone()))
        .collect();
    // Extra E4c check: known code paired with mismatched HTTP status falls back to HTTP status.
    responses.push(CannedResponse::new(
        400,
        r#"{"code":"unavailable","message":"mismatch"}"#,
    ));
    let server = MockH2Server::from_responses(responses).await;
    let stream = server.stream(no_retry_config());

    for case in &file.cases {
        let label = format!("[{}] {}", case.rule, case.name);
        let expect = case.expect.get("if_representable").unwrap_or(&case.expect);
        let expected_type = expect["type"].as_str().unwrap();
        let expected_status = expect["status"].as_u64().unwrap() as u16;
        let expected_code = expect["code"].as_str();
        let expected_message = expect["message"].as_str().unwrap();
        let expected_retryable = expect["is_retryable"].as_bool().unwrap();
        let expected_no_side_effects = expect["has_no_side_effects"].as_bool().unwrap();

        match case.call.as_str() {
            "append" => {
                let err = stream
                    .append(sample_append_input())
                    .await
                    .expect_err(&format!("{label}: expected append error"));

                assert_eq!(err.is_retryable(), expected_retryable, "{label}: retryable");
                assert_eq!(
                    err.has_no_side_effects(),
                    expected_no_side_effects,
                    "{label}: has_no_side_effects"
                );

                match expected_type {
                    "ServerError" => {
                        let AppendError::Server(se) = &err else {
                            panic!("{label}: expected AppendError::Server, got {err:?}");
                        };
                        assert_eq!(se.status.as_u16(), expected_status, "{label}");
                        assert_eq!(se.code.as_deref(), expected_code, "{label}");
                        assert_eq!(se.message, expected_message, "{label}");
                    }
                    "SeqNumMismatchError" => {
                        let AppendError::SeqNumMismatch(e) = &err else {
                            panic!("{label}: expected AppendError::SeqNumMismatch, got {err:?}");
                        };
                        let expected_seq: u64 = expect["assignable_seq_num"]
                            .as_str()
                            .unwrap()
                            .parse()
                            .unwrap();
                        assert_eq!(e.assignable_seq_num, expected_seq, "{label}");
                        assert_eq!(e.server_error().status.as_u16(), expected_status, "{label}");
                        assert_eq!(e.server_error().code.as_deref(), expected_code, "{label}");
                        assert_eq!(e.server_error().message, expected_message, "{label}");
                    }
                    "FencingTokenMismatchError" => {
                        let AppendError::FencingTokenMismatch(e) = &err else {
                            panic!(
                                "{label}: expected AppendError::FencingTokenMismatch, got {err:?}"
                            );
                        };
                        let expected_tok = expect["current_fencing_token"].as_str().unwrap();
                        assert_eq!(&*e.current_fencing_token, expected_tok, "{label}");
                        assert_eq!(e.server_error().status.as_u16(), expected_status, "{label}");
                        assert_eq!(e.server_error().code.as_deref(), expected_code, "{label}");
                        assert_eq!(e.server_error().message, expected_message, "{label}");
                    }
                    other => panic!("{label}: unexpected append error type {other:?}"),
                }

                // E1: converting into S2Error preserves classification and server_error().
                let base: S2Error = err.into();
                assert_eq!(base.is_retryable(), expected_retryable, "{label}: S2Error");
                assert_eq!(
                    base.has_no_side_effects(),
                    expected_no_side_effects,
                    "{label}: S2Error"
                );
                let se = base.server_error().expect("S2Error exposes ServerError");
                assert_eq!(se.status.as_u16(), expected_status, "{label}: S2Error");
                assert_eq!(se.code.as_deref(), expected_code, "{label}: S2Error");
            }
            "read" => {
                let err = stream
                    .read(ReadInput::new(ReadStart::TAIL))
                    .await
                    .expect_err(&format!("{label}: expected read error"));

                assert_eq!(err.is_retryable(), expected_retryable, "{label}: retryable");
                assert_eq!(
                    err.has_no_side_effects(),
                    expected_no_side_effects,
                    "{label}: has_no_side_effects"
                );

                match expected_type {
                    "ReadUnwrittenError" => {
                        let ReadError::ReadUnwritten(e) = &err else {
                            panic!("{label}: expected ReadError::ReadUnwritten, got {err:?}");
                        };
                        let expected_seq: u64 =
                            expect["tail"]["seq_num"].as_str().unwrap().parse().unwrap();
                        let expected_ts: u64 = expect["tail"]["timestamp"]
                            .as_str()
                            .unwrap()
                            .parse()
                            .unwrap();
                        assert_eq!(e.tail.seq_num, expected_seq, "{label}");
                        assert_eq!(e.tail.timestamp, expected_ts, "{label}");
                        assert_eq!(e.server_error().status.as_u16(), expected_status, "{label}");
                        assert_eq!(e.server_error().code.as_deref(), expected_code, "{label}");
                        assert_eq!(e.server_error().message, expected_message, "{label}");
                    }
                    "ServerError" => {
                        let ReadError::Server(se) = &err else {
                            panic!("{label}: expected ReadError::Server, got {err:?}");
                        };
                        assert_eq!(se.status.as_u16(), expected_status, "{label}");
                        assert_eq!(se.code.as_deref(), expected_code, "{label}");
                        assert_eq!(se.message, expected_message, "{label}");
                    }
                    other => panic!("{label}: unexpected read error type {other:?}"),
                }

                let base: S2Error = err.into();
                assert_eq!(base.is_retryable(), expected_retryable, "{label}: S2Error");
                assert!(
                    base.has_no_side_effects(),
                    "{label}: read S2Error is definite"
                );
                let se = base.server_error().expect("S2Error exposes ServerError");
                assert_eq!(se.status.as_u16(), expected_status, "{label}: S2Error");
            }
            other => panic!("{label}: unexpected call {other:?}"),
        }
    }

    // E4c: status/code mismatch falls back to HTTP status classification.
    let mismatch = stream
        .append(sample_append_input())
        .await
        .expect_err("400 mismatch must fail");
    assert!(!mismatch.is_retryable());
    assert!(!mismatch.has_no_side_effects());
    let AppendError::Server(se) = mismatch else {
        panic!("expected ServerError, got {mismatch:?}");
    };
    assert_eq!(se.status.as_u16(), 400);
    assert_eq!(se.code.as_deref(), Some("unavailable"));
}

// spec: r1 F2, F3
#[tokio::test]
async fn spec_f2_f3_open_enums_tagged_unions_and_closed_request_enums() {
    // F2: Every server-returned enum and externally tagged `oneOf` union preserves unknown wire
    // name / tag in `Unknown(String)` end-to-end across HTTP responses.
    let server = MockH2Server::from_responses([
        CannedResponse::new(
            200,
            r#"{
                "values": [
                    {"histogram":{"name":"latency","buckets":[1,2]}},
                    {"scalar":{"name":"x","unit":"microseconds","value":1.0}},
                    {"accumulation":{"name":"y","unit":"bytes","interval":"week","values":[]}}
                ]
            }"#,
        ),
        CannedResponse::new(
            200,
            r#"{
                "stream_cipher": "chacha20-poly1305",
                "default_stream_config": {
                    "retention_policy": {"max_bytes": 1048576},
                    "timestamping": {"mode": "hybrid"}
                }
            }"#,
        ),
        CannedResponse::new(
            200,
            r#"[{"name":"aws:us-east-1","is_private":false,"private_net":{"gcp":{"service_attachment":"projects/p/regions/r/serviceAttachments/s"}}}]"#,
        ),
        CannedResponse::new(
            200,
            r#"{
                "id": "pol.a1b2c3d4",
                "slug": "pol",
                "created_at": "2026-01-01T00:00:00Z",
                "policy": {
                    "public_net": {"asn": [64512]},
                    "private_net": {"gcp": {"psc_ids": ["1"]}}
                }
            }"#,
        ),
        CannedResponse::new(
            200,
            r#"{
                "access_tokens": [{
                    "id": "tok-1",
                    "auto_prefix_streams": false,
                    "scope": {
                        "ops": ["future-op"],
                        "basins": {"glob": "prod-*"},
                        "streams": {"regex": "events-.*"},
                        "access_tokens": {"tag": "ci"}
                    }
                }],
                "has_more": false
            }"#,
        ),
    ])
    .await;
    let s2 = server.client(no_retry_config());
    let (basin_name, _) = test_basin_and_stream();

    let metrics = s2
        .get_account_metrics(AccountMetricSet::ActiveBasins(
            Timestamp::UNIX_EPOCH..(Timestamp::UNIX_EPOCH + Duration::from_secs(60)),
        ))
        .await
        .unwrap();
    assert!(matches!(
        &metrics[0],
        Metric::Unknown(tag) if tag == "histogram"
    ));
    assert!(matches!(
        &metrics[1],
        Metric::Scalar(s) if s.unit == MetricUnit::Unknown("microseconds".to_owned())
    ));
    assert!(matches!(
        &metrics[2],
        Metric::Accumulation(a) if a.interval == TimeseriesInterval::Unknown("week".to_owned())
    ));

    let basin_cfg = s2.get_basin_config(basin_name).await.unwrap();
    assert_eq!(
        basin_cfg.stream_cipher(),
        Some(&EncryptionAlgorithm::Unknown(
            "chacha20-poly1305".to_owned()
        ))
    );
    let stream_cfg = basin_cfg.default_stream_config().unwrap();
    assert_eq!(
        stream_cfg.retention_policy(),
        Some(&RetentionPolicy::Unknown("max_bytes".to_owned()))
    );
    assert_eq!(
        stream_cfg.timestamping().unwrap().mode(),
        Some(&TimestampingMode::Unknown("hybrid".to_owned()))
    );

    let locations = s2.list_locations().await.unwrap();
    assert_eq!(
        locations[0].private_net,
        Some(PrivateNet::Unknown("gcp".to_owned()))
    );

    let pol = s2
        .get_network_policy("pol".parse::<NetworkPolicySlug>().unwrap())
        .await
        .unwrap();
    assert_eq!(
        pol.policy.public_net(),
        Some(&PublicNetPolicy::Unknown("asn".to_owned()))
    );
    assert_eq!(
        pol.policy.private_net(),
        Some(&PrivateNetPolicy::Unknown("gcp".to_owned()))
    );

    let tokens = s2
        .list_access_tokens(ListAccessTokensInput::new())
        .await
        .unwrap();
    let scope = &tokens.values[0].scope;
    assert!(
        scope
            .ops()
            .contains(&Operation::Unknown("future-op".to_owned()))
    );
    assert_eq!(scope.basins(), &ResourceSet::Unknown("glob".to_owned()));
    assert_eq!(scope.streams(), &ResourceSet::Unknown("regex".to_owned()));
    assert_eq!(
        scope.access_tokens(),
        &ResourceSet::Unknown("tag".to_owned())
    );

    // F3: Client-sent-only enums are closed (no Unknown variant). ReadStart is exhaustive;
    // Compression (whose codec variants are Cargo-feature-gated) and metric-set enums are
    // `#[non_exhaustive]` while remaining closed (verified exhaustively in
    // `sdk/src/types/tests.rs`).
    fn check_closed_request_enums(
        c: Compression,
        f: ReadStart,
        am: AccountMetricSet,
        bm: BasinMetricSet,
        sm: StreamMetricSet,
    ) {
        match c {
            Compression::None => {}
            #[cfg(feature = "gzip")]
            Compression::Gzip => {}
            #[cfg(feature = "zstd")]
            Compression::Zstd => {}
            _ => {}
        }
        match f {
            ReadStart::SeqNum(_) | ReadStart::Timestamp(_) | ReadStart::TailOffset(_) => {}
        }
        match am {
            AccountMetricSet::ActiveBasins(_)
            | AccountMetricSet::AccountOps(_, _)
            | AccountMetricSet::EstimatedBillableUsage(_, _)
            | AccountMetricSet::TokenActivity(_) => {}
            _ => {}
        }
        match bm {
            BasinMetricSet::Storage(_)
            | BasinMetricSet::AppendOps(_, _)
            | BasinMetricSet::ReadOps(_, _)
            | BasinMetricSet::ReadThroughput(_, _)
            | BasinMetricSet::AppendThroughput(_, _)
            | BasinMetricSet::BasinOps(_, _)
            | BasinMetricSet::ExportThroughput(_, _)
            | BasinMetricSet::ExportLag(_, _) => {}
            _ => {}
        }
        if let StreamMetricSet::Storage(_) = sm {}
    }
    let range = Timestamp::from_second(0).unwrap()..Timestamp::from_second(60).unwrap();
    check_closed_request_enums(
        Compression::None,
        ReadStart::SeqNum(0),
        AccountMetricSet::ActiveBasins(range.clone()),
        BasinMetricSet::Storage(range.clone()),
        StreamMetricSet::Storage(range),
    );
}

// spec: r1 F2
#[tokio::test]
async fn spec_f2_unknown_tagged_union_inputs_rejected_and_open_string_enums_sent() {
    let (basin_name, stream_name) = test_basin_and_stream();
    let unused_server = MockH2Server::from_responses([]).await;
    let s2 = unused_server.client(no_retry_config());
    let basin = s2.basin(basin_name.clone());
    let stream = basin.stream(stream_name.clone());

    let unknown_rp = RetentionPolicy::Unknown("max_bytes".to_owned());
    let unknown_stream_cfg = StreamConfig::new().with_retention_policy(unknown_rp.clone());
    let unknown_basin_cfg =
        BasinConfig::new().with_default_stream_config(unknown_stream_cfg.clone());

    // F2: Every input carrying an unrecognized externally-tagged union variant fails with
    // ValidationError when snapshotted (C10), before any HTTP request is sent.
    let err = s2
        .create_basin(
            CreateBasinInput::new(basin_name.clone()).with_config(unknown_basin_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RequestError::Validation(ref v) if v.message.contains("create_basin") && v.message.contains("max_bytes")),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());

    let err = s2
        .ensure_basin(EnsureBasinInput::new(basin_name.clone()).with_config(unknown_basin_cfg))
        .await
        .unwrap_err();
    assert!(
        matches!(err, RequestError::Validation(ref v) if v.message.contains("ensure_basin")),
        "{err:?}"
    );

    let err = s2
        .reconfigure_basin(
            basin_name.clone(),
            BasinReconfiguration::new().with_default_stream_config(
                StreamReconfiguration::new().with_retention_policy(unknown_rp.clone()),
            ),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RequestError::Validation(ref v) if v.message.contains("reconfigure_basin")),
        "{err:?}"
    );

    let err = basin
        .create_stream(
            CreateStreamInput::new(stream_name.clone()).with_config(unknown_stream_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RequestError::Validation(ref v) if v.message.contains("create_stream")),
        "{err:?}"
    );

    let err = basin
        .ensure_stream(
            EnsureStreamInput::new(stream_name.clone()).with_config(unknown_stream_cfg.clone()),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RequestError::Validation(ref v) if v.message.contains("ensure_stream")),
        "{err:?}"
    );

    let err = basin
        .reconfigure_stream(
            stream_name.clone(),
            StreamReconfiguration::new().with_retention_policy(unknown_rp),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, RequestError::Validation(ref v) if v.message.contains("reconfigure_stream")),
        "{err:?}"
    );

    let err = stream.with_stream_config(unknown_stream_cfg).unwrap_err();
    assert!(
        err.message.contains("with_stream_config") && err.message.contains("max_bytes"),
        "{err:?}"
    );

    let slug: NetworkPolicySlug = "pol".parse().unwrap();
    let err = s2
        .create_network_policy(CreateNetworkPolicyInput::new(
            slug.clone(),
            NetworkPolicy::new().with_public_net(PublicNetPolicy::Unknown("asn".to_owned())),
        ))
        .await
        .unwrap_err();
    assert!(
        matches!(err, RequestError::Validation(ref v) if v.message.contains("create_network_policy") && v.message.contains("asn")),
        "{err:?}"
    );

    let err = s2
        .create_network_policy(CreateNetworkPolicyInput::new(
            slug,
            NetworkPolicy::new().with_private_net(PrivateNetPolicy::Unknown("gcp".to_owned())),
        ))
        .await
        .unwrap_err();
    assert!(
        matches!(err, RequestError::Validation(ref v) if v.message.contains("create_network_policy") && v.message.contains("gcp")),
        "{err:?}"
    );

    let tok_id: AccessTokenId = "tok-f2".parse().unwrap();
    for bad_scope in [
        AccessTokenScope::from_ops([Operation::Read])
            .with_basins(ResourceSet::Unknown("glob".to_owned())),
        AccessTokenScope::from_ops([Operation::Read])
            .with_streams(ResourceSet::Unknown("regex".to_owned())),
        AccessTokenScope::from_ops([Operation::Read])
            .with_access_tokens(ResourceSet::Unknown("tag".to_owned())),
    ] {
        let err = s2
            .issue_access_token(IssueAccessTokenInput::new(tok_id.clone(), bad_scope))
            .await
            .unwrap_err();
        assert!(
            matches!(err, RequestError::Validation(ref v) if v.message.contains("issue_access_token")),
            "{err:?}"
        );
    }

    assert_eq!(
        unused_server.request_count(),
        0,
        "F2: unrecognized tagged-union inputs must fail before any request is sent"
    );

    // F2: Unrecognized open string-enum values ARE sent by their wire name, and reconfiguring
    // while leaving a tagged-union field unchanged or resetting it succeeds.
    let captured = Arc::new(Mutex::new(Vec::<(String, String, Bytes)>::new()));
    let wire_server = MockH2Server::start({
        let captured = captured.clone();
        move |_conn_id, req, respond| {
            let captured = captured.clone();
            async move {
                let path = req.uri().path().to_owned();
                let query = req.uri().query().unwrap_or("").to_owned();
                let body = drain_body(&mut req.into_body()).await;
                captured.lock().unwrap().push((path.clone(), query, body));
                let payload = if path == "/v1/basins" {
                    r#"{"name":"test-basin","created_at":"2026-01-01T00:00:00Z"}"#
                } else if path.starts_with("/v1/basins/") {
                    r#"{"stream_cipher":"xchacha20"}"#
                } else if path.starts_with("/v1/streams/") {
                    r#"{}"#
                } else if path == "/v1/access-tokens" {
                    r#"{"access_token":"s2_tok_secret"}"#
                } else {
                    r#"{"values":[]}"#
                };
                send_json(respond, 200, payload);
            }
        }
    })
    .await;
    let s2 = wire_server.client(no_retry_config());
    let basin = s2.basin(basin_name.clone());

    s2.create_basin(
        CreateBasinInput::new(basin_name.clone()).with_config(
            BasinConfig::new()
                .with_stream_cipher(EncryptionAlgorithm::Unknown("chacha20-poly1305".to_owned()))
                .with_default_stream_config(
                    StreamConfig::new()
                        .with_storage_class("cold")
                        .with_timestamping(
                            TimestampingConfig::new()
                                .with_mode(TimestampingMode::Unknown("hybrid".to_owned())),
                        ),
                ),
        ),
    )
    .await
    .unwrap();

    // Reconfigure leaving retention_policy unchanged while sending an unknown cipher string.
    s2.reconfigure_basin(
        basin_name.clone(),
        BasinReconfiguration::new()
            .with_stream_cipher(EncryptionAlgorithm::Unknown("xchacha20".to_owned()))
            .with_default_stream_config(StreamReconfiguration::new().with_storage_class("cold")),
    )
    .await
    .unwrap();

    // Reconfigure resetting retention_policy to server default.
    basin
        .reconfigure_stream(
            stream_name,
            StreamReconfiguration::new().reset_retention_policy(),
        )
        .await
        .unwrap();

    // Issue access token with an unknown Operation wire name.
    s2.issue_access_token(IssueAccessTokenInput::new(
        tok_id,
        AccessTokenScope::from_ops([Operation::Unknown("future-op".to_owned())]),
    ))
    .await
    .unwrap();

    // Request metrics with an unknown TimeseriesInterval wire name.
    let range = Timestamp::from_second(0).unwrap()..Timestamp::from_second(60).unwrap();
    s2.get_account_metrics(AccountMetricSet::AccountOps(
        range,
        Some(TimeseriesInterval::Unknown("week".to_owned())),
    ))
    .await
    .unwrap();

    let calls = captured.lock().unwrap();
    assert_eq!(calls.len(), 5);

    let create_body: serde_json::Value = serde_json::from_slice(&calls[0].2).unwrap();
    assert_eq!(create_body["config"]["stream_cipher"], "chacha20-poly1305");
    assert_eq!(
        create_body["config"]["default_stream_config"]["storage_class"],
        "cold"
    );
    assert_eq!(
        create_body["config"]["default_stream_config"]["timestamping"]["mode"],
        "hybrid"
    );

    let reconf_basin_body: serde_json::Value = serde_json::from_slice(&calls[1].2).unwrap();
    assert_eq!(reconf_basin_body["stream_cipher"], "xchacha20");
    assert!(
        reconf_basin_body["default_stream_config"]
            .get("retention_policy")
            .is_none()
    );

    let reconf_stream_body: serde_json::Value = serde_json::from_slice(&calls[2].2).unwrap();
    assert_eq!(
        reconf_stream_body.get("retention_policy"),
        Some(&serde_json::Value::Null)
    );

    let token_body: serde_json::Value = serde_json::from_slice(&calls[3].2).unwrap();
    assert_eq!(token_body["scope"]["ops"], serde_json::json!(["future-op"]));

    assert!(
        calls[4].1.contains("interval=week"),
        "expected interval=week in query {:?}",
        calls[4].1
    );
}

// ---------------------------------------------------------------------------
// D4, R1, R6, R7, R8, R9, R10a, R10b, R10c, T6a, T6b: read_state.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ReadStateFile {
    cases: Vec<ReadStateCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadStateCase {
    rule: String,
    name: String,
    start: ReadStateStart,
    stop: Option<ReadStateStop>,
    steps: Vec<ReadStateStep>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadStateStart {
    seq_num: Option<String>,
    timestamp: Option<String>,
    tail_offset: Option<String>,
    clamp: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadStateStop {
    count: Option<String>,
    bytes: Option<String>,
    until: Option<String>,
    wait: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadStatePos {
    seq_num: String,
    timestamp: String,
}

impl ReadStatePos {
    fn parse(&self) -> (u64, u64) {
        (
            self.seq_num.parse().unwrap(),
            self.timestamp.parse().unwrap(),
        )
    }

    fn is_representable(&self) -> bool {
        self.seq_num.parse::<u64>().is_ok() && self.timestamp.parse::<u64>().is_ok()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadStateRecord {
    seq_num: String,
    timestamp: String,
    #[serde(default)]
    body_len: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum IterationExpect {
    Clean,
    Record(String),
    Error(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadStateExpect {
    next_seq_num: Option<String>,
    last_observed_tail: Option<ReadStatePos>,
    is_caught_up: bool,
    #[serde(default)]
    is_open: Option<bool>,
    #[serde(default)]
    iteration: Option<IterationExpect>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StepExpect {
    Conditional {
        if_representable: Box<ReadStateExpect>,
        otherwise: Box<ReadStateExpect>,
    },
    Direct(Box<ReadStateExpect>),
}

impl StepExpect {
    fn resolve(&self, representable: bool) -> &ReadStateExpect {
        match self {
            Self::Direct(exp) => exp,
            Self::Conditional {
                if_representable,
                otherwise,
            } => {
                if representable {
                    if_representable
                } else {
                    otherwise
                }
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RequestParamExpect {
    Bool(bool),
    Str(String),
}

type ExpectRequest = BTreeMap<String, Option<RequestParamExpect>>;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum ReadStateStep {
    Check {
        expect: StepExpect,
    },
    ReceiveBatch {
        records: Vec<ReadStateRecord>,
        tail: Option<ReadStatePos>,
        #[serde(default)]
        reconnect_advised: bool,
    },
    ReceiveHeartbeat {
        tail: ReadStatePos,
        #[serde(default)]
        reconnect_advised: bool,
    },
    ReceiveCleanEnd,
    ReceiveError {
        status: u16,
        code: Option<String>,
        message: Option<String>,
        tail: Option<ReadStatePos>,
    },
    Disconnect,
    NextRequest {
        #[serde(default)]
        until_caught_up: bool,
        expect_request: Option<ExpectRequest>,
    },
    Pull {
        expect: StepExpect,
    },
    PullUntilCaughtUp {
        expect: StepExpect,
    },
    Close {
        #[expect(
            dead_code,
            reason = "Rust drops ReadSession on close with no post-drop handle"
        )]
        expect: Option<StepExpect>,
    },
    Abort {
        expect: Option<StepExpect>,
    },
}

enum ReadStateAction {
    Batch {
        records: Vec<(u64, u64, usize)>,
        tail: Option<(u64, u64)>,
        reconnect_advised: bool,
    },
    CleanEnd,
    Error {
        status: u16,
        code: Option<String>,
        message: Option<String>,
        tail: Option<(u64, u64)>,
    },
    Disconnect,
}

struct AttemptControl {
    tx: tokio::sync::mpsc::UnboundedSender<ReadStateAction>,
    opened_rx: Option<tokio::sync::oneshot::Receiver<BTreeMap<String, String>>>,
}

struct AttemptServerSlot {
    rx: tokio::sync::mpsc::UnboundedReceiver<ReadStateAction>,
    opened_tx: tokio::sync::oneshot::Sender<BTreeMap<String, String>>,
}

fn preallocate_attempts(count: usize) -> (Vec<AttemptControl>, Vec<Option<AttemptServerSlot>>) {
    let mut controls = Vec::with_capacity(count);
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let (opened_tx, opened_rx) = tokio::sync::oneshot::channel();
        controls.push(AttemptControl {
            tx,
            opened_rx: Some(opened_rx),
        });
        slots.push(Some(AttemptServerSlot { rx, opened_tx }));
    }
    (controls, slots)
}

enum ReadStateSession {
    Records(ReadSession),
    Batches(ReadBatchSession),
}

impl ReadStateSession {
    fn next_seq_num(&self) -> Option<u64> {
        match self {
            Self::Records(s) => s.next_seq_num(),
            Self::Batches(s) => s.next_seq_num(),
        }
    }

    fn last_observed_tail(&self) -> Option<s2_sdk::types::StreamPosition> {
        match self {
            Self::Records(s) => s.last_observed_tail(),
            Self::Batches(s) => s.last_observed_tail(),
        }
    }

    fn is_caught_up(&self) -> bool {
        match self {
            Self::Records(s) => s.is_caught_up(),
            Self::Batches(s) => s.is_caught_up(),
        }
    }

    fn is_open(&self) -> bool {
        match self {
            Self::Records(s) => s.is_open(),
            Self::Batches(s) => s.is_open(),
        }
    }

    async fn next_record(
        &mut self,
        until_caught_up: bool,
    ) -> Option<Result<SequencedRecord, ReadError>> {
        match self {
            Self::Records(s) => {
                if until_caught_up {
                    s.until_caught_up().next().await
                } else {
                    s.next().await
                }
            }
            Self::Batches(s) => {
                let next_batch = if until_caught_up {
                    s.until_caught_up().next().await
                } else {
                    s.next().await
                };
                match next_batch {
                    None => None,
                    Some(Err(e)) => Some(Err(e)),
                    Some(Ok(batch)) => {
                        assert_eq!(
                            batch.records.len(),
                            1,
                            "batch-view parity runner expects single-record batches"
                        );
                        Some(Ok(batch.records.into_iter().next().unwrap()))
                    }
                }
            }
        }
    }
}

type PullOutput = (ReadStateSession, Option<Result<SequencedRecord, ReadError>>);

struct ReadStateSessionSlot {
    session: Option<ReadStateSession>,
    pending: Option<(bool, tokio::task::JoinHandle<PullOutput>)>,
}

impl ReadStateSessionSlot {
    fn new(session: ReadStateSession) -> Self {
        Self {
            session: Some(session),
            pending: None,
        }
    }

    fn session_ref(&self, label: &str) -> &ReadStateSession {
        self.session
            .as_ref()
            .unwrap_or_else(|| panic!("{label}: session not available for state check"))
    }

    fn ensure_pulling(&mut self, until_caught_up: bool) {
        if self.pending.is_none()
            && let Some(mut session) = self.session.take()
        {
            self.pending = Some((
                until_caught_up,
                tokio::spawn(async move {
                    let item = session.next_record(until_caught_up).await;
                    (session, item)
                }),
            ));
        }
    }

    async fn pull(
        &mut self,
        label: &str,
        until_caught_up: bool,
    ) -> Option<Result<SequencedRecord, ReadError>> {
        if let Some((pending_cu, handle)) = self.pending.take() {
            assert_eq!(
                pending_cu, until_caught_up,
                "{label}: pending pull mode mismatch (pending until_caught_up={pending_cu}, expected {until_caught_up})"
            );
            let (session, item) = tokio::time::timeout(Duration::from_secs(3), handle)
                .await
                .unwrap_or_else(|_| panic!("{label}: pending pull timed out"))
                .expect("pull task did not panic");
            self.session = Some(session);
            item
        } else {
            let session = self
                .session
                .as_mut()
                .unwrap_or_else(|| panic!("{label}: pull called without active session"));
            tokio::time::timeout(Duration::from_secs(3), session.next_record(until_caught_up))
                .await
                .unwrap_or_else(|_| panic!("{label}: pull timed out"))
        }
    }

    async fn close(&mut self) {
        if let Some((_, handle)) = self.pending.take() {
            handle.abort();
            let _ = handle.await;
        }
        self.session = None;
    }
}

fn case_is_representable(case: &ReadStateCase) -> bool {
    let opt_u64 = |v: &Option<String>| v.as_deref().is_none_or(|s| s.parse::<u64>().is_ok());
    if !opt_u64(&case.start.seq_num)
        || !opt_u64(&case.start.timestamp)
        || !opt_u64(&case.start.tail_offset)
    {
        return false;
    }
    if let Some(stop) = &case.stop
        && (!opt_u64(&stop.count)
            || !opt_u64(&stop.bytes)
            || !opt_u64(&stop.until)
            || stop
                .wait
                .as_deref()
                .is_some_and(|s| s.parse::<u32>().is_err()))
    {
        return false;
    }
    for step in &case.steps {
        match step {
            ReadStateStep::ReceiveBatch { records, tail, .. } => {
                if tail.as_ref().is_some_and(|t| !t.is_representable()) {
                    return false;
                }
                for r in records {
                    let Some(seq) = r.seq_num.parse::<u64>().ok() else {
                        return false;
                    };
                    if seq.checked_add(1).is_none() || r.timestamp.parse::<u64>().is_err() {
                        return false;
                    }
                }
            }
            ReadStateStep::ReceiveHeartbeat { tail, .. } if !tail.is_representable() => {
                return false;
            }
            ReadStateStep::ReceiveError { tail, .. }
                if tail.as_ref().is_some_and(|t| !t.is_representable()) =>
            {
                return false;
            }
            _ => {}
        }
    }
    true
}

fn case_supports_batch_view(case: &ReadStateCase) -> bool {
    let mut pending_multi = false;
    for step in &case.steps {
        match step {
            ReadStateStep::ReceiveBatch { records, .. } if records.len() > 1 => {
                pending_multi = true;
            }
            ReadStateStep::Pull { expect } | ReadStateStep::PullUntilCaughtUp { expect }
                if pending_multi =>
            {
                let is_error = match expect {
                    StepExpect::Direct(e) => {
                        matches!(e.iteration, Some(IterationExpect::Error(_)))
                    }
                    StepExpect::Conditional {
                        if_representable,
                        otherwise,
                    } => {
                        matches!(if_representable.iteration, Some(IterationExpect::Error(_)))
                            && matches!(otherwise.iteration, Some(IterationExpect::Error(_)))
                    }
                };
                if !is_error {
                    return false;
                }
                pending_multi = false;
            }
            _ => {}
        }
    }
    !pending_multi
}

fn pos_tuple(pos: s2_sdk::types::StreamPosition) -> (u64, u64) {
    (pos.seq_num, pos.timestamp)
}

fn assert_read_error_kind(label: &str, err: &ReadError, expected: &str) {
    match expected {
        "ProtocolError" => assert!(
            matches!(err, ReadError::Protocol(_)),
            "{label}: expected ProtocolError, got {err:?}"
        ),
        "ReadUnwrittenError" => assert!(
            matches!(err, ReadError::ReadUnwritten(_)),
            "{label}: expected ReadUnwrittenError, got {err:?}"
        ),
        "ServerError" => assert!(
            matches!(err, ReadError::Server(_)),
            "{label}: expected ServerError, got {err:?}"
        ),
        "AbortedError" => assert!(
            matches!(err, ReadError::Aborted(_)),
            "{label}: expected AbortedError, got {err:?}"
        ),
        "ConnectionLostError" => assert!(
            matches!(err, ReadError::ConnectionLost(_)),
            "{label}: expected ConnectionLostError, got {err:?}"
        ),
        other => panic!("{label}: unexpected error type {other:?}"),
    }
}

fn assert_expect_request(
    label: &str,
    params: &BTreeMap<String, String>,
    expect_request: &ExpectRequest,
) {
    for (k, v) in expect_request {
        match v {
            None => assert!(
                !params.contains_key(k),
                "{label}: expected query param {k:?} to be omitted, got {params:?}"
            ),
            Some(RequestParamExpect::Bool(b)) => assert_eq!(
                params.get(k).map(String::as_str),
                Some(if *b { "true" } else { "false" }),
                "{label}: query param {k:?} mismatch in {params:?}"
            ),
            Some(RequestParamExpect::Str(s)) => assert_eq!(
                params.get(k).map(String::as_str),
                Some(s.as_str()),
                "{label}: query param {k:?} mismatch in {params:?}"
            ),
        }
    }
}

struct ReadStateHarness {
    client: S2,
    slot: ReadStateSessionSlot,
    attempts: Vec<AttemptControl>,
    server_attempt: Arc<AtomicUsize>,
    expects_initial_request: bool,
    target_attempt: usize,
}

impl ReadStateHarness {
    fn assert_no_unexpected_requests(&self, label: &str) {
        let expected_max = if self.expects_initial_request {
            self.target_attempt + 1
        } else {
            0
        };
        let opened = self.server_attempt.load(Ordering::SeqCst);
        assert!(
            opened <= expected_max,
            "{label}: SDK opened {opened} request(s), expected at most {expected_max}"
        );
    }

    fn push_action(&self, action: ReadStateAction) {
        let _ = self.attempts[self.target_attempt].tx.send(action);
    }

    fn take_opened_rx(
        &mut self,
        attempt_idx: usize,
    ) -> tokio::sync::oneshot::Receiver<BTreeMap<String, String>> {
        self.attempts[attempt_idx]
            .opened_rx
            .take()
            .expect("opened_rx not yet consumed")
    }

    fn assert_expect(&self, label: &str, expect: &ReadStateExpect) {
        self.assert_no_unexpected_requests(label);
        let session = self.slot.session_ref(label);
        let expected_next: Option<u64> = expect.next_seq_num.as_deref().map(|s| s.parse().unwrap());
        let expected_tail = expect.last_observed_tail.as_ref().map(ReadStatePos::parse);

        assert_eq!(
            session.next_seq_num(),
            expected_next,
            "{label}: next_seq_num"
        );
        assert_eq!(
            session.last_observed_tail().map(pos_tuple),
            expected_tail,
            "{label}: last_observed_tail"
        );
        assert_eq!(
            session.is_caught_up(),
            expect.is_caught_up,
            "{label}: is_caught_up"
        );
        if let Some(expected_open) = expect.is_open {
            assert_eq!(session.is_open(), expected_open, "{label}: is_open");
        }
    }

    async fn await_replacement_request(
        &mut self,
        label: &str,
        until_caught_up: bool,
        expect_request: Option<&ExpectRequest>,
    ) {
        self.slot.ensure_pulling(until_caught_up);
        let opened_rx = self.take_opened_rx(self.target_attempt);
        let params = tokio::time::timeout(Duration::from_secs(3), opened_rx)
            .await
            .unwrap_or_else(|_| panic!("{label}: replacement request did not open"))
            .unwrap();
        self.assert_no_unexpected_requests(label);
        if let Some(req_exp) = expect_request {
            assert_expect_request(label, &params, req_exp);
        }
    }
}

async fn handle_read_state_request(
    req: http::Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    server_slots: Arc<Mutex<Vec<Option<AttemptServerSlot>>>>,
    server_attempt: Arc<AtomicUsize>,
) {
    let idx = server_attempt.fetch_add(1, Ordering::SeqCst);
    let slot = {
        let mut guard = server_slots.lock().unwrap();
        guard.get_mut(idx).and_then(Option::take)
    };
    let Some(AttemptServerSlot { mut rx, opened_tx }) = slot else {
        if let Some(mut s2s) = S2sResponder::open(respond) {
            s2s.reset(h2::Reason::INTERNAL_ERROR);
        }
        return;
    };
    let _ = opened_tx.send(query_pairs(req.uri()));

    let mut respond = Some(respond);
    let mut s2s: Option<S2sResponder> = None;
    let ensure_s2s = |s2s: &mut Option<S2sResponder>,
                      respond: &mut Option<h2::server::SendResponse<Bytes>>|
     -> bool {
        if s2s.is_none() {
            let Some(r) = respond.take() else {
                return false;
            };
            *s2s = S2sResponder::open(r);
        }
        s2s.is_some()
    };

    while let Some(action) = rx.recv().await {
        match action {
            ReadStateAction::Batch {
                records,
                tail,
                reconnect_advised,
            } => {
                if !ensure_s2s(&mut s2s, &mut respond) {
                    break;
                }
                let payload = ProtoReadBatch {
                    records: records
                        .into_iter()
                        .map(|(seq_num, timestamp, body_len)| ProtoSequencedRecord {
                            seq_num,
                            timestamp,
                            headers: vec![],
                            body: Bytes::from(vec![0u8; body_len]),
                        })
                        .collect(),
                    tail: tail
                        .map(|(seq_num, timestamp)| ProtoStreamPosition { seq_num, timestamp }),
                }
                .encode_to_vec();
                s2s.as_mut()
                    .unwrap()
                    .send_regular(&payload, reconnect_advised, false);
            }
            ReadStateAction::CleanEnd => {
                if ensure_s2s(&mut s2s, &mut respond) {
                    s2s.take().unwrap().send_eof();
                }
                break;
            }
            ReadStateAction::Error {
                status,
                code,
                message,
                tail,
            } => {
                let body = if status == 416
                    && let Some((seq_num, timestamp)) = tail
                {
                    format!(r#"{{"tail":{{"seq_num":{seq_num},"timestamp":{timestamp}}}}}"#)
                } else {
                    let mut obj = serde_json::Map::new();
                    if let Some(c) = code {
                        obj.insert("code".to_owned(), serde_json::Value::String(c));
                    }
                    obj.insert(
                        "message".to_owned(),
                        serde_json::Value::String(message.unwrap_or_default()),
                    );
                    serde_json::Value::Object(obj).to_string()
                };
                if let Some(mut s) = s2s.take() {
                    s.send_terminal(status, body.as_bytes());
                } else if let Some(r) = respond.take() {
                    send_json(r, status, body);
                }
                break;
            }
            ReadStateAction::Disconnect => {
                if ensure_s2s(&mut s2s, &mut respond) {
                    s2s.take().unwrap().reset(h2::Reason::INTERNAL_ERROR);
                }
                break;
            }
        }
    }
}

async fn run_read_state_case(case: &ReadStateCase, batch_view: bool) {
    let view = if batch_view { "batch" } else { "record" };
    let case_label = format!("[{}][{view}] {}", case.rule, case.name);
    let representable = case_is_representable(case);
    let server_attempt = Arc::new(AtomicUsize::new(0));
    let expects_initial_request = case.steps.iter().any(|s| {
        matches!(
            s,
            ReadStateStep::ReceiveBatch { .. }
                | ReadStateStep::ReceiveHeartbeat { .. }
                | ReadStateStep::ReceiveCleanEnd
                | ReadStateStep::ReceiveError { .. }
                | ReadStateStep::Disconnect
                | ReadStateStep::NextRequest { .. }
        )
    });
    let max_allowed_attempts = if expects_initial_request {
        1 + case
            .steps
            .iter()
            .filter(|s| matches!(s, ReadStateStep::NextRequest { .. }))
            .count()
    } else {
        0
    };
    let (attempts, server_slots) = preallocate_attempts(max_allowed_attempts);
    let server_slots = Arc::new(Mutex::new(server_slots));

    let server = MockH2Server::start({
        let server_slots = server_slots.clone();
        let server_attempt = server_attempt.clone();
        move |_conn_id, req, respond| {
            handle_read_state_request(req, respond, server_slots.clone(), server_attempt.clone())
        }
    })
    .await;

    let start = if let Some(s) = &case.start.seq_num {
        ReadStart::SeqNum(s.parse().unwrap())
    } else if let Some(t) = &case.start.timestamp {
        ReadStart::Timestamp(t.parse().unwrap())
    } else if let Some(o) = &case.start.tail_offset {
        ReadStart::TailOffset(o.parse().unwrap())
    } else {
        ReadStart::TAIL
    };
    let mut input = ReadInput::new(start);
    if let Some(clamp) = case.start.clamp {
        input = input.with_clamp(clamp);
    }
    if let Some(stop) = &case.stop {
        if let Some(c) = &stop.count {
            input = input.with_count(c.parse().unwrap());
        }
        if let Some(b) = &stop.bytes {
            input = input.with_bytes(b.parse().unwrap());
        }
        if let Some(u) = &stop.until {
            input = input.with_until(u.parse().unwrap());
        }
        if let Some(w) = &stop.wait {
            input = input.with_wait_secs(w.parse().unwrap());
        }
    }

    let client = server.client(fast_retry_config(3));
    let (basin_name, stream_name) = test_basin_and_stream();
    let stream = client.basin(basin_name).stream(stream_name);
    let session = if batch_view {
        ReadStateSession::Batches(
            stream
                .read_batch_session(input)
                .unwrap_or_else(|e| panic!("{case_label}: failed to open batch session: {e:?}")),
        )
    } else {
        ReadStateSession::Records(
            stream
                .read_session(input)
                .unwrap_or_else(|e| panic!("{case_label}: failed to open session: {e:?}")),
        )
    };
    let mut h = ReadStateHarness {
        client,
        slot: ReadStateSessionSlot::new(session),
        attempts,
        server_attempt,
        expects_initial_request,
        target_attempt: 0,
    };

    for (step_idx, step) in case.steps.iter().enumerate() {
        let label = format!("{case_label} (step {step_idx})");

        match step {
            ReadStateStep::Check { expect } => {
                h.assert_expect(&label, expect.resolve(representable));
            }
            ReadStateStep::ReceiveBatch {
                records,
                tail,
                reconnect_advised,
            } => {
                let records: Vec<(u64, u64, usize)> = records
                    .iter()
                    .map(|r| {
                        (
                            r.seq_num.parse().unwrap(),
                            r.timestamp.parse().unwrap(),
                            r.body_len as usize,
                        )
                    })
                    .collect();
                let tail = tail.as_ref().map(ReadStatePos::parse);

                h.push_action(ReadStateAction::Batch {
                    records,
                    tail,
                    reconnect_advised: *reconnect_advised,
                });
            }
            ReadStateStep::ReceiveHeartbeat {
                tail,
                reconnect_advised,
            } => {
                let tail = tail.parse();
                h.push_action(ReadStateAction::Batch {
                    records: vec![],
                    tail: Some(tail),
                    reconnect_advised: *reconnect_advised,
                });
            }
            ReadStateStep::ReceiveCleanEnd => {
                h.push_action(ReadStateAction::CleanEnd);
            }
            ReadStateStep::ReceiveError {
                status,
                code,
                message,
                tail,
            } => {
                h.push_action(ReadStateAction::Error {
                    status: *status,
                    code: code.clone(),
                    message: message.clone(),
                    tail: tail.as_ref().map(ReadStatePos::parse),
                });
            }
            ReadStateStep::Disconnect => {
                h.push_action(ReadStateAction::Disconnect);
            }
            ReadStateStep::NextRequest {
                until_caught_up,
                expect_request,
            } => {
                h.target_attempt += 1;
                h.await_replacement_request(&label, *until_caught_up, expect_request.as_ref())
                    .await;
            }
            ReadStateStep::Pull { expect } | ReadStateStep::PullUntilCaughtUp { expect } => {
                let until_caught_up = matches!(step, ReadStateStep::PullUntilCaughtUp { .. });
                let exp = expect.resolve(representable);
                let outcome = h.slot.pull(&label, until_caught_up).await;
                match exp
                    .iteration
                    .as_ref()
                    .expect("pull expect must carry iteration")
                {
                    IterationExpect::Clean => assert!(
                        outcome.is_none(),
                        "{label}: expected clean end, got {outcome:?}"
                    ),
                    IterationExpect::Record(rec_seq) => {
                        let expected_seq: u64 = rec_seq.parse().unwrap();
                        let rec = outcome
                            .unwrap_or_else(|| {
                                panic!("{label}: expected record {expected_seq}, got clean end")
                            })
                            .unwrap_or_else(|e| {
                                panic!("{label}: expected record {expected_seq}, got error {e:?}")
                            });
                        assert_eq!(rec.seq_num, expected_seq, "{label}: record seq_num");
                    }
                    IterationExpect::Error(err_name) => {
                        let err = outcome
                            .unwrap_or_else(|| {
                                panic!("{label}: expected error {err_name}, got clean end")
                            })
                            .expect_err(&format!("{label}: expected error {err_name}"));
                        assert_read_error_kind(&label, &err, err_name);
                    }
                }
                h.assert_expect(&label, exp);
            }
            ReadStateStep::Close { .. } => {
                // Rust has no post-drop ReadSession handle (`R9b`); dropping closes the session.
                // Assert that every trailing step only exercises post-close handle operations so a
                // future vector with representable post-close expectations cannot be silently
                // skipped.
                for trailing in &case.steps[step_idx + 1..] {
                    assert!(
                        matches!(
                            trailing,
                            ReadStateStep::Pull { .. }
                                | ReadStateStep::PullUntilCaughtUp { .. }
                                | ReadStateStep::Close { .. }
                                | ReadStateStep::Abort { .. }
                        ),
                        "{label}: unexpected step after close"
                    );
                }
                h.slot.close().await;
                break;
            }
            ReadStateStep::Abort { expect } => {
                h.client.close();
                if let Some(exp) = expect {
                    h.assert_expect(&label, exp.resolve(representable));
                }
            }
        }
    }

    h.assert_no_unexpected_requests(&case_label);
    // Clean up any trailing pending pull task before dropping the server.
    h.slot.close().await;
    h.assert_no_unexpected_requests(&case_label);
}

// spec: r1 D4, R1, R6, R6a, R7, R7a, R7b, R7c, R7d, R8, R8a, R8b, R8c, R9, R9a, R9b, R9c, R9d, R10a
// spec: r1 R10b, R10c, T6a, T6b
#[tokio::test]
async fn spec_vectors_read_state() {
    let file: ReadStateFile = read_json("sdk/vectors/read_state.json");
    assert!(!file.cases.is_empty());

    let mut batch_view_cases = 0usize;
    for case in &file.cases {
        run_read_state_case(case, false).await;
        if case_supports_batch_view(case) {
            run_read_state_case(case, true).await;
            batch_view_cases += 1;
        }
    }
    assert!(
        batch_view_cases >= 30,
        "expected batch-view parity runner to cover single/zero-record cases, ran {batch_view_cases}"
    );
}

// ---------------------------------------------------------------------------
// A1, D4: acks.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AcksFile {
    cases: Vec<AckCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckCase {
    rule: String,
    name: String,
    #[serde(default)]
    record_count: Option<usize>,
    #[serde(default)]
    match_seq_num: Option<String>,
    #[serde(default)]
    has_in_flight: Option<bool>,
    #[serde(default)]
    prev_ack: Option<AckTripleSpec>,
    ack: AckTripleSpec,
    expect: Conditional<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckTripleSpec {
    start: Option<ReadStatePos>,
    end: Option<ReadStatePos>,
    tail: Option<ReadStatePos>,
}

impl AckTripleSpec {
    fn is_representable(&self) -> bool {
        self.start
            .as_ref()
            .is_none_or(ReadStatePos::is_representable)
            && self.end.as_ref().is_none_or(ReadStatePos::is_representable)
            && self
                .tail
                .as_ref()
                .is_none_or(ReadStatePos::is_representable)
    }

    fn to_proto(&self) -> ProtoAppendAck {
        let to_pos = |p: &Option<ReadStatePos>| {
            p.as_ref().map(|pos| {
                let (seq_num, timestamp) = pos.parse();
                ProtoStreamPosition { seq_num, timestamp }
            })
        };
        ProtoAppendAck {
            start: to_pos(&self.start),
            end: to_pos(&self.end),
            tail: to_pos(&self.tail),
        }
    }

    fn to_sdk_ack(&self) -> s2_sdk::types::AppendAck {
        let to_pos = |p: &Option<ReadStatePos>| {
            let (seq_num, timestamp) = p.as_ref().expect("valid ack position").parse();
            s2_sdk::types::StreamPosition::new(seq_num, timestamp)
        };
        s2_sdk::types::AppendAck::new(to_pos(&self.start), to_pos(&self.end), to_pos(&self.tail))
    }
}

// spec: r1 A1, D4
#[tokio::test]
async fn spec_vectors_acks() {
    let file: AcksFile = read_json("sdk/vectors/acks.json");
    assert!(!file.cases.is_empty());

    let batch_with_count = |count: usize, match_seq_num: Option<u64>| {
        let mut input = AppendInput::new((0..count).map(|_| AppendRecord::new("")));
        if let Some(seq) = match_seq_num {
            input = input.with_match_seq_num(seq);
        }
        input
    };

    for case in &file.cases {
        let label = format!("[{}] {}", case.rule, case.name);
        let representable = case.ack.is_representable()
            && case
                .prev_ack
                .as_ref()
                .is_none_or(AckTripleSpec::is_representable)
            && case
                .match_seq_num
                .as_deref()
                .is_none_or(|s| s.parse::<u64>().is_ok());
        let expect = case.expect.resolve(representable).as_str();
        let has_in_flight = case.has_in_flight.unwrap_or(true);
        let match_seq = case
            .match_seq_num
            .as_deref()
            .map(|s| s.parse::<u64>().unwrap());
        let candidate_proto = case.ack.to_proto().encode_to_vec();

        // 1. Unary append cases (no prev_ack and has_in_flight = true).
        if case.prev_ack.is_none() && has_in_flight {
            let count = case.record_count.expect("record_count required");
            let payload = candidate_proto.clone();
            let unary_server = MockH2Server::start(move |_conn_id, req, respond| {
                let payload = payload.clone();
                async move {
                    let mut body = req.into_body();
                    let _ = drain_body(&mut body).await;
                    send_proto(respond, payload);
                }
            })
            .await;
            let stream = unary_server.stream(no_retry_config());
            let res = stream.append(batch_with_count(count, match_seq)).await;
            match expect {
                "valid" => {
                    let ack =
                        res.unwrap_or_else(|e| panic!("{label}: unary expected valid: {e:?}"));
                    assert_eq!(ack, case.ack.to_sdk_ack(), "{label}: unary ack");
                }
                "ProtocolError" => {
                    let err = res.expect_err(&format!("{label}: unary expected ProtocolError"));
                    assert!(
                        matches!(err, AppendError::Protocol(_)),
                        "{label}: unary expected ProtocolError, got {err:?}"
                    );
                    assert!(!err.has_no_side_effects(), "{label}: unary indefinite");
                    assert!(!err.is_retryable(), "{label}: unary non-retryable");
                }
                other => panic!("{label}: unexpected expect {other:?}"),
            }
        }

        // 2. Session cases (run EVERY case through a real AppendSession to verify A1 + A9
        //    atomicity).
        let prev_proto = case.prev_ack.as_ref().map(|p| p.to_proto().encode_to_vec());
        let candidate_for_sess = candidate_proto.clone();
        let sess_server = MockH2Server::start(move |_conn_id, req, respond| {
            let prev_proto = prev_proto.clone();
            let candidate_for_sess = candidate_for_sess.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if let Some(prev_bytes) = prev_proto {
                    let _ = read_append_input(&mut body, &mut buf).await;
                    s2s.send_regular(&prev_bytes, false, false);
                }
                if has_in_flight {
                    let _ = read_append_input(&mut body, &mut buf).await;
                }
                s2s.send_regular(&candidate_for_sess, false, false);
                // Keep response stream open until client closes or resets on ProtocolError.
                let _ = s2s.wait_reset().await;
            }
        })
        .await;

        let stream = sess_server.stream(no_retry_config());
        let session = stream.append_session(AppendSessionConfig::new()).unwrap();

        let prev_expected = if let Some(prev) = &case.prev_ack {
            let prev_sdk = prev.to_sdk_ack();
            let prev_count = (prev_sdk.end.seq_num - prev_sdk.start.seq_num) as usize;
            let t0 = session
                .submit(batch_with_count(prev_count, None))
                .await
                .unwrap();
            let ack0 = t0.await.unwrap();
            assert_eq!(ack0, prev_sdk, "{label}: setup prev_ack");
            let st0 = session.state();
            assert_eq!(st0.acked_batches, 1, "{label}: setup acked_batches");
            assert_eq!(
                st0.last_ack,
                Some(prev_sdk.clone()),
                "{label}: setup last_ack"
            );
            Some(prev_sdk)
        } else {
            None
        };

        let base_acked = u64::from(prev_expected.is_some());
        if has_in_flight {
            let count = case.record_count.expect("record_count required");
            let ticket = session
                .submit(batch_with_count(count, match_seq))
                .await
                .unwrap();
            let res = ticket.await;
            match expect {
                "valid" => {
                    let ack = res
                        .unwrap_or_else(|e| panic!("{label}: session expected valid, got {e:?}"));
                    assert_eq!(ack, case.ack.to_sdk_ack(), "{label}: session ack");
                    let st = session.state();
                    assert_eq!(st.acked_batches, base_acked + 1, "{label}");
                    assert_eq!(st.last_ack, Some(ack), "{label}");
                    session.close().await.unwrap();
                }
                "ProtocolError" => {
                    let err = res.expect_err(&format!("{label}: session expected ProtocolError"));
                    assert!(
                        matches!(err, AppendError::Protocol(_)),
                        "{label}: session expected ProtocolError, got {err:?}"
                    );
                    assert!(!err.has_no_side_effects(), "{label}: session indefinite");
                    assert!(!err.is_retryable(), "{label}: session non-retryable");
                    // A1 / A9: atomic rejection preserves prior acked_batches and last_ack.
                    let st = session.state();
                    assert!(
                        matches!(
                            st.status,
                            AppendSessionStatus::Failed(AppendError::Protocol(_))
                        ),
                        "{label}: session failed with ProtocolError, got {:?}",
                        st.status
                    );
                    assert_eq!(st.unacked_bytes, 0, "{label}: unacked_bytes zero");
                    assert_eq!(st.unacked_batches, 0, "{label}: unacked_batches zero");
                    assert_eq!(
                        st.acked_batches, base_acked,
                        "{label}: acked_batches preserved"
                    );
                    assert_eq!(st.last_ack, prev_expected, "{label}: last_ack preserved");
                    let close_err = session.close().await.unwrap_err();
                    assert!(
                        matches!(close_err, AppendError::Protocol(_)),
                        "{label}: close error {close_err:?}"
                    );
                }
                other => panic!("{label}: unexpected expect {other:?}"),
            }
        } else {
            assert_eq!(expect, "ProtocolError", "{label}");
            // Unsolicited ack while idle: close() fails with ProtocolError without mutating state.
            let close_err = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    if !session.state().is_open() {
                        break session.close().await.unwrap_err();
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{label}: timed out waiting for unsolicited ack failure"));
            assert!(
                matches!(close_err, AppendError::Protocol(_)),
                "{label}: expected ProtocolError, got {close_err:?}"
            );
            let st = session.state();
            assert!(matches!(
                st.status,
                AppendSessionStatus::Failed(AppendError::Protocol(_))
            ));
            assert_eq!(
                st.acked_batches, base_acked,
                "{label}: acked_batches preserved"
            );
            assert_eq!(st.last_ack, prev_expected, "{label}: last_ack preserved");
        }
    }
}

// ---------------------------------------------------------------------------
// A2, A5, A5b, D5: batcher.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct BatcherFile {
    cases: Vec<BatcherCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatcherCase {
    rule: String,
    name: String,
    options: BatcherOptionsSpec,
    records: Vec<BatcherRecordSpec>,
    input_end: BatcherInputEnd,
    expect: Conditional<BatcherExpectSpec>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BatcherOptionsSpec {
    #[serde(default)]
    max_batch_records: Option<usize>,
    #[serde(default)]
    max_batch_bytes: Option<usize>,
    #[serde(default)]
    fencing_token: Option<String>,
    #[serde(default)]
    match_seq_num: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatcherRecordSpec {
    body_len: usize,
    #[serde(default)]
    timestamp: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BatcherInputEnd {
    Clean(String),
    Error { error: String },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedBatchSpec {
    records: Vec<usize>,
    #[serde(default)]
    match_seq_num: Option<String>,
    #[serde(default)]
    fencing_token: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatcherExpectSpec {
    batches: Vec<ExpectedBatchSpec>,
    end: String,
}

// spec: r1 A2, A5, A5b, A5c, D5
#[tokio::test]
async fn spec_vectors_batcher() {
    let file: BatcherFile = read_json("sdk/vectors/batcher.json");
    assert!(!file.cases.is_empty());

    let mut skipped_rust_type_enforced = 0usize;

    for case in &file.cases {
        let label = format!("[{}] {}", case.rule, case.name);

        let representable = case
            .options
            .match_seq_num
            .as_deref()
            .is_none_or(|s| s.parse::<u64>().is_ok())
            && case.records.iter().all(|r| {
                r.timestamp
                    .as_deref()
                    .is_none_or(|t| t.parse::<u64>().is_ok())
            })
            && match &case.expect {
                Conditional::Direct(_) => true,
                Conditional::Branch {
                    if_representable, ..
                } => if_representable.batches.iter().all(|b| {
                    b.match_seq_num.as_deref().is_none_or(|s| {
                        s.parse::<u64>()
                            .ok()
                            .and_then(|seq| seq.checked_add(b.records.len() as u64))
                            .is_some()
                    })
                }),
            };

        let expect = case.expect.resolve(representable);

        // Skip cases whose invalid record timestamp Rust's `u64` type already rejects statically.
        if case.records.iter().any(|r| {
            r.timestamp
                .as_deref()
                .is_some_and(|t| t.parse::<u64>().is_err())
        }) {
            assert_eq!(expect.end, "ValidationError", "{label}");
            skipped_rust_type_enforced += 1;
            eprintln!("batcher.json: skipped unrepresentable u64 timestamp case {label}");
            continue;
        }

        // Build BatchingConfig with 60s linger per vectors/README.md.
        let mut cfg = BatchingConfig::new().with_linger(Duration::from_secs(60));
        if let Some(n) = case.options.max_batch_records {
            cfg = cfg.with_max_batch_records(n);
        }
        if let Some(b) = case.options.max_batch_bytes {
            cfg = cfg.with_max_batch_bytes(b);
        }
        if let Some(ft) = &case.options.fencing_token {
            cfg = cfg.with_fencing_token(ft.parse::<FencingToken>().expect("valid fencing_token"));
        }
        if let Some(seq) = &case.options.match_seq_num {
            cfg = cfg.with_match_seq_num(seq.parse::<u64>().unwrap());
        }

        let assert_batches = |surface: &str, actual: &[AppendInput]| {
            assert_eq!(
                actual.len(),
                expect.batches.len(),
                "{label} ({surface}): batch count mismatch"
            );
            for (bi, (got, exp)) in actual.iter().zip(&expect.batches).enumerate() {
                assert_eq!(
                    got.records().len(),
                    exp.records.len(),
                    "{label} ({surface}) batch[{bi}]: record count"
                );
                for (ri, (got_rec, &exp_idx)) in got.records().iter().zip(&exp.records).enumerate()
                {
                    assert_eq!(
                        got_rec.body().len(),
                        case.records[exp_idx].body_len,
                        "{label} ({surface}) batch[{bi}] rec[{ri}]: body_len"
                    );
                    if !got_rec.body().is_empty() {
                        assert_eq!(
                            got_rec.body()[0],
                            (exp_idx % 251) as u8,
                            "{label} ({surface}) batch[{bi}] rec[{ri}]: record identity"
                        );
                    }
                }
                let exp_seq = exp
                    .match_seq_num
                    .as_deref()
                    .map(|s| s.parse::<u64>().unwrap());
                assert_eq!(
                    got.match_seq_num(),
                    exp_seq,
                    "{label} ({surface}) batch[{bi}]: match_seq_num"
                );
                assert_eq!(
                    got.fencing_token().map(|t| t.as_ref()),
                    exp.fencing_token.as_deref(),
                    "{label} ({surface}) batch[{bi}]: fencing_token"
                );
            }
        };

        let upstream_error = match &case.input_end {
            BatcherInputEnd::Clean(s) => {
                assert_eq!(s, "clean", "{label}");
                None
            }
            BatcherInputEnd::Error { error } => Some(error.clone()),
        };

        let built_records: Vec<AppendRecord> = case
            .records
            .iter()
            .enumerate()
            .map(|(idx, r)| {
                let mut rec = AppendRecord::new(vec![(idx % 251) as u8; r.body_len]);
                if let Some(ts) = &r.timestamp {
                    rec = rec.with_timestamp(ts.parse::<u64>().unwrap());
                }
                rec
            })
            .collect();

        let try_items = || {
            let records = built_records.iter().cloned().map(Ok);
            let tail = upstream_error.clone().map(Err).into_iter();
            records.chain(tail)
        };

        // 1. Run TryBatcher on ALL cases (including > 1 MiB record validation and upstream errors).
        {
            let mut batcher =
                TryBatcher::new(futures_util::stream::iter(try_items()), cfg.clone()).unwrap();
            let mut actual = Vec::new();
            let mut end = "clean".to_owned();
            while let Some(item) = batcher.next().await {
                match item {
                    Ok(batch) => actual.push(batch),
                    Err(TryBatchError::Validation(err)) => {
                        assert!(
                            err.to_string().starts_with("try_batcher: "),
                            "{label} (TryBatcher): validation error missing E7 context: {err}"
                        );
                        end = "ValidationError".to_owned();
                        break;
                    }
                    Err(TryBatchError::Input(e)) => {
                        end = e;
                        break;
                    }
                }
            }
            assert!(
                batcher.next().await.is_none(),
                "{label} (TryBatcher): stream must terminate after end"
            );
            assert_batches("TryBatcher", &actual);
            assert_eq!(end, expect.end, "{label} (TryBatcher): end");
        }

        // 2. Run lazy TryBatchIter on ALL cases.
        {
            let mut iter = TryBatchIter::new(try_items(), cfg.clone()).unwrap();
            let mut actual = Vec::new();
            let mut end = "clean".to_owned();
            for item in &mut iter {
                match item {
                    Ok(batch) => actual.push(batch),
                    Err(TryBatchError::Validation(err)) => {
                        assert!(
                            err.to_string().starts_with("try_batch_iter: "),
                            "{label} (TryBatchIter): validation error missing E7 context: {err}"
                        );
                        end = "ValidationError".to_owned();
                        break;
                    }
                    Err(TryBatchError::Input(e)) => {
                        end = e;
                        break;
                    }
                }
            }
            assert!(
                iter.next().is_none(),
                "{label} (TryBatchIter): iterator must terminate after end"
            );
            assert_batches("TryBatchIter", &actual);
            assert_eq!(end, expect.end, "{label} (TryBatchIter): end");
        }

        // 3. Run infallible Batcher and lazy BatchIter on all clean-input cases (including > 1 MiB
        //    records).
        if upstream_error.is_none() {
            let mut batcher = Batcher::new(
                futures_util::stream::iter(built_records.clone()),
                cfg.clone(),
            )
            .unwrap();
            let mut actual = Vec::new();
            let mut end = "clean".to_owned();
            while let Some(item) = batcher.next().await {
                match item {
                    Ok(batch) => actual.push(batch),
                    Err(err) => {
                        assert!(
                            err.to_string().starts_with("batcher: "),
                            "{label} (Batcher): validation error missing E7 context: {err}"
                        );
                        end = "ValidationError".to_owned();
                        break;
                    }
                }
            }
            assert!(
                batcher.next().await.is_none(),
                "{label} (Batcher): stream must terminate after end"
            );
            assert_batches("Batcher", &actual);
            assert_eq!(end, expect.end, "{label} (Batcher): end");

            let mut lazy_iter = BatchIter::new(built_records.clone(), cfg.clone()).unwrap();
            let mut actual = Vec::new();
            let mut end = "clean".to_owned();
            for item in &mut lazy_iter {
                match item {
                    Ok(batch) => actual.push(batch),
                    Err(err) => {
                        assert!(
                            err.to_string().starts_with("batch_iter: "),
                            "{label} (BatchIter): validation error missing E7 context: {err}"
                        );
                        end = "ValidationError".to_owned();
                        break;
                    }
                }
            }
            assert!(
                lazy_iter.next().is_none(),
                "{label} (BatchIter): iterator must terminate after end"
            );
            assert_batches("BatchIter", &actual);
            assert_eq!(end, expect.end, "{label} (BatchIter): end");

            let mut acc = BatchAccumulator::from_config(cfg).unwrap();
            let mut actual = Vec::new();
            let mut end = "clean".to_owned();
            let mut push_one = |rec: AppendRecord,
                                allow_full: bool|
             -> Result<Option<AppendRecord>, ValidationError> {
                match acc.try_push(rec)? {
                    BatchPush::Pushed => {
                        if acc.is_full() {
                            actual.push(acc.take().expect("full accumulator must yield a batch"));
                        }
                        Ok(None)
                    }
                    BatchPush::Full(rec) => {
                        assert!(
                            allow_full,
                            "{label} (BatchAccumulator): validated record must fit in empty accumulator"
                        );
                        actual.push(acc.take().expect("Full implies non-empty accumulator"));
                        Ok(Some(rec))
                    }
                }
            };
            for rec in built_records {
                let res = push_one(rec, true).and_then(|pending| match pending {
                    Some(rec) => push_one(rec, false).map(|_| ()),
                    None => Ok(()),
                });
                if let Err(err) = res {
                    assert!(
                        err.to_string().starts_with("batch_accumulator: "),
                        "{label} (BatchAccumulator): validation error missing E7 context: {err}"
                    );
                    end = "ValidationError".to_owned();
                    break;
                }
            }
            if end == "clean"
                && let Some(batch) = acc.take()
            {
                actual.push(batch);
            }
            assert_batches("BatchAccumulator", &actual);
            assert_eq!(end, expect.end, "{label} (BatchAccumulator): end");
        }
    }

    assert_eq!(
        skipped_rust_type_enforced, 1,
        "expected exactly 1 unrepresentable u64 timestamp skip in batcher.json"
    );
}

// ---------------------------------------------------------------------------
// A5b: batcher_state.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatcherStateFile {
    cases: Vec<BatcherStateCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatcherStateCase {
    rule: String,
    name: String,
    #[serde(default)]
    input: Option<String>,
    options: BatcherStateOptions,
    steps: Vec<BatcherStateStep>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BatcherStateOptions {
    linger_ms: u64,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum BatcherStateStep {
    Offer {
        body_hex: String,
        #[serde(default)]
        expect: Option<String>,
    },
    ExpectBatch {
        bodies_hex: Vec<String>,
    },
    Stop,
    ExpectSource {
        if_cancel_safe: Vec<String>,
        otherwise_one_of: Vec<Vec<String>>,
    },
}

struct BatcherFifoState {
    queue: std::collections::VecDeque<AppendRecord>,
    waker: Option<std::task::Waker>,
    polls: usize,
}

/// Caller-retained, cancel-safe FIFO source borrowed by `Batcher` / `TryBatcher` (`A5b`).
struct BatcherFifoSource {
    state: Mutex<BatcherFifoState>,
}

impl BatcherFifoSource {
    fn new() -> Self {
        Self {
            state: Mutex::new(BatcherFifoState {
                queue: std::collections::VecDeque::new(),
                waker: None,
                polls: 0,
            }),
        }
    }

    fn offer(&self, record: AppendRecord) {
        let waker = {
            let mut state = self.state.lock().unwrap();
            state.queue.push_back(record);
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    fn poll_count(&self) -> usize {
        self.state.lock().unwrap().polls
    }

    fn remaining_bodies(&self) -> Vec<Vec<u8>> {
        self.state
            .lock()
            .unwrap()
            .queue
            .iter()
            .map(|r| r.body().to_vec())
            .collect()
    }

    fn poll_next_record(
        &self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<AppendRecord>> {
        let mut state = self.state.lock().unwrap();
        state.polls += 1;
        if let Some(record) = state.queue.pop_front() {
            std::task::Poll::Ready(Some(record))
        } else {
            state.waker = Some(cx.waker().clone());
            std::task::Poll::Pending
        }
    }

    fn stream(&self) -> BatcherFifoStream<'_> {
        BatcherFifoStream { source: self }
    }

    fn try_stream(&self) -> TryBatcherFifoStream<'_> {
        TryBatcherFifoStream { source: self }
    }
}

struct BatcherFifoStream<'a> {
    source: &'a BatcherFifoSource,
}

impl futures_core::Stream for BatcherFifoStream<'_> {
    type Item = AppendRecord;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.source.poll_next_record(cx)
    }
}

struct TryBatcherFifoStream<'a> {
    source: &'a BatcherFifoSource,
}

impl futures_core::Stream for TryBatcherFifoStream<'_> {
    type Item = Result<AppendRecord, String>;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.source.poll_next_record(cx).map(|opt| opt.map(Ok))
    }
}

enum DynBatcher<'a> {
    Batcher(Batcher<BatcherFifoStream<'a>>),
    TryBatcher(TryBatcher<TryBatcherFifoStream<'a>>),
}

impl DynBatcher<'_> {
    async fn next_batch(&mut self) -> Option<AppendInput> {
        match self {
            Self::Batcher(b) => b.next().await.map(|res| res.expect("valid batch")),
            Self::TryBatcher(b) => b.next().await.map(|res| res.expect("valid try batch")),
        }
    }
}

async fn run_batcher_state_case(case: &BatcherStateCase, try_mode: bool) {
    let surface = if try_mode { "TryBatcher" } else { "Batcher" };
    let label = format!("[{}] {} ({surface})", case.rule, case.name);
    if let Some(input) = &case.input {
        assert_eq!(input, "pull", "{label}: unexpected input mode");
    }

    let linger = Duration::from_millis(case.options.linger_ms);
    let cfg = BatchingConfig::new().with_linger(linger);
    let source = BatcherFifoSource::new();
    let mut batcher = Some(if try_mode {
        DynBatcher::TryBatcher(TryBatcher::new(source.try_stream(), cfg).unwrap())
    } else {
        DynBatcher::Batcher(Batcher::new(source.stream(), cfg).unwrap())
    });

    let mut paused_polls: Option<usize> = None;
    let mut stopped_polls: Option<usize> = None;

    for (step_idx, step) in case.steps.iter().enumerate() {
        match step {
            BatcherStateStep::Offer { body_hex, expect } => {
                let body = decode_hex(body_hex);
                let before_remaining = source.remaining_bodies();
                source.offer(AppendRecord::new(body.clone()));
                // Give any hypothetical background receiver a chance to run.
                tokio::task::yield_now().await;

                if let Some(polls_at_pause) = paused_polls {
                    assert_eq!(
                        source.poll_count(),
                        polls_at_pause,
                        "{label} step {step_idx}: batcher must not poll source while paused"
                    );
                }
                if let Some(polls_at_stop) = stopped_polls {
                    assert_eq!(
                        source.poll_count(),
                        polls_at_stop,
                        "{label} step {step_idx}: stopped batcher must not poll source"
                    );
                }
                if let Some(expect) = expect {
                    assert_eq!(
                        expect, "unconsumed",
                        "{label} step {step_idx}: unexpected offer expectation"
                    );
                    let mut expected_remaining = before_remaining;
                    expected_remaining.push(body);
                    assert_eq!(
                        source.remaining_bodies(),
                        expected_remaining,
                        "{label} step {step_idx}: offered record must remain unconsumed in source"
                    );
                }
            }
            BatcherStateStep::ExpectBatch { bodies_hex } => {
                if let Some(polls_at_pause) = paused_polls {
                    assert_eq!(
                        source.poll_count(),
                        polls_at_pause,
                        "{label} step {step_idx}: batcher must not poll source before next pull"
                    );
                }
                let active = batcher
                    .as_mut()
                    .unwrap_or_else(|| panic!("{label} step {step_idx}: batcher already stopped"));
                let batch = {
                    let next_fut = active.next_batch();
                    tokio::pin!(next_fut);
                    match futures_util::poll!(next_fut.as_mut()) {
                        std::task::Poll::Ready(batch) => batch,
                        std::task::Poll::Pending => {
                            // First poll received available records and armed the linger timer.
                            tokio::time::advance(linger).await;
                            match futures_util::poll!(next_fut.as_mut()) {
                                std::task::Poll::Ready(batch) => batch,
                                std::task::Poll::Pending => panic!(
                                    "{label} step {step_idx}: batch did not flush after {linger:?} linger"
                                ),
                            }
                        }
                    }
                }
                .unwrap_or_else(|| panic!("{label} step {step_idx}: batcher ended unexpectedly"));

                let got_bodies: Vec<Vec<u8>> =
                    batch.records().iter().map(|r| r.body().to_vec()).collect();
                let expected_bodies: Vec<Vec<u8>> =
                    bodies_hex.iter().map(|h| decode_hex(h)).collect();
                assert_eq!(
                    got_bodies, expected_bodies,
                    "{label} step {step_idx}: batch bodies mismatch"
                );
                paused_polls = Some(source.poll_count());
            }
            BatcherStateStep::Stop => {
                tokio::task::yield_now().await;
                if let Some(polls_at_pause) = paused_polls.take() {
                    assert_eq!(
                        source.poll_count(),
                        polls_at_pause,
                        "{label} step {step_idx}: batcher must not poll source before stop"
                    );
                }
                // Rust consumer stop: drop the batcher borrowing the source.
                batcher = None;
                tokio::task::yield_now().await;
                stopped_polls = Some(source.poll_count());
            }
            BatcherStateStep::ExpectSource {
                if_cancel_safe,
                otherwise_one_of,
            } => {
                let _ = otherwise_one_of;
                tokio::task::yield_now().await;
                if let Some(polls_at_stop) = stopped_polls {
                    assert_eq!(
                        source.poll_count(),
                        polls_at_stop,
                        "{label} step {step_idx}: stopped batcher must not poll source"
                    );
                }
                let expected_bodies: Vec<Vec<u8>> =
                    if_cancel_safe.iter().map(|h| decode_hex(h)).collect();
                assert_eq!(
                    source.remaining_bodies(),
                    expected_bodies,
                    "{label} step {step_idx}: remaining FIFO records mismatch"
                );
            }
        }
    }
}

// spec: r1 A5b
#[tokio::test(start_paused = true)]
async fn spec_vectors_batcher_state() {
    let file: BatcherStateFile = read_json("sdk/vectors/batcher_state.json");
    assert!(!file.cases.is_empty());

    for case in &file.cases {
        assert_eq!(case.rule, "A5b", "unexpected rule in batcher_state.json");
        run_batcher_state_case(case, false).await;
        run_batcher_state_case(case, true).await;
    }
}

// ---------------------------------------------------------------------------
// T3: retry_after.json
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct RetryAfterFile {
    cases: Vec<RetryAfterCase>,
}

#[derive(Deserialize)]
struct RetryAfterCase {
    rule: String,
    name: String,
    values: Vec<String>,
    expect: Option<u64>,
}

// spec: r1 T3
#[tokio::test]
async fn spec_vectors_retry_after() {
    let file: RetryAfterFile = read_json("sdk/vectors/retry_after.json");
    assert!(!file.cases.is_empty());

    let mut header_sets: Vec<Vec<String>> = Vec::new();
    for case in &file.cases {
        assert_eq!(case.rule, "T3", "unexpected rule in retry_after.json");
        let label = format!("[{}] {}", case.rule, case.name);
        let values: Vec<&str> = case.values.iter().map(String::as_str).collect();
        let expected = case.expect.map(Duration::from_millis);
        assert_eq!(
            s2_sdk::parse_retry_after_ms_values(&values),
            expected,
            "{label}: values={values:?}"
        );
        if case.values.len() > 1 {
            header_sets.push(case.values.clone());
        }
    }
    assert!(
        !header_sets.is_empty(),
        "expected repeated-header cases in retry_after.json"
    );

    // Exercise repeated retry-after-ms headers over real HTTP/2 responses on both unary and
    // streaming session handshake paths (catching any `HeaderMap::get` regression).
    // Include both the exact repeated-header cases from `retry_after.json` and 30 s variants under
    // a 10 s timeout with zero base backoff so honoring any single header value would time out
    // while leaving generous margin on slow CI runners.
    header_sets.extend([
        vec!["30000".to_owned(), "40000".to_owned()],
        vec!["30000".to_owned(), "30000".to_owned()],
        vec!["".to_owned(), "30000".to_owned()],
    ]);

    let zero_retry = RetryConfig::new()
        .with_max_attempts((header_sets.len() + 1) as u32)
        .with_min_base_delay(Duration::ZERO)
        .with_max_base_delay(Duration::ZERO);

    // 1. Unary HTTP/2 path (`list_basins`).
    let mut unary_responses: Vec<CannedResponse> = header_sets
        .iter()
        .map(|vals| {
            let mut resp = CannedResponse::new(
                429,
                r#"{"code":"rate_limited","message":"repeated retry-after-ms"}"#,
            )
            .with_header("content-type", "application/json");
            for v in vals {
                resp = resp.with_header("retry-after-ms", v.as_str());
            }
            resp
        })
        .collect();
    unary_responses.push(
        CannedResponse::new(200, r#"{"basins":[],"has_more":false}"#)
            .with_header("content-type", "application/json"),
    );
    let unary_server = MockH2Server::from_responses(unary_responses).await;
    let page = tokio::time::timeout(
        Duration::from_secs(10),
        unary_server
            .client(zero_retry.clone())
            .list_basins(s2_sdk::types::ListBasinsInput::new()),
    )
    .await
    .expect("T3: repeated retry-after-ms headers on unary 429 must be ignored, not slept")
    .expect("unary list_basins must succeed after retries");
    assert!(page.values.is_empty());
    assert_eq!(unary_server.request_count(), header_sets.len() + 1);

    // 2. Streaming session handshake HTTP/2 path (`read_session`).
    let session_sets = Arc::new(header_sets);
    let session_attempts = Arc::new(AtomicUsize::new(0));
    let session_server = MockH2Server::start({
        let session_sets = session_sets.clone();
        let session_attempts = session_attempts.clone();
        move |_conn_id, _req, mut respond| {
            let session_sets = session_sets.clone();
            let session_attempts = session_attempts.clone();
            async move {
                let idx = session_attempts.fetch_add(1, Ordering::SeqCst);
                if let Some(vals) = session_sets.get(idx) {
                    let mut builder = http::Response::builder()
                        .status(429)
                        .header("content-type", "application/json");
                    for v in vals {
                        builder = builder.header("retry-after-ms", v.as_str());
                    }
                    let resp = builder.body(()).unwrap();
                    if let Ok(mut send) = respond.send_response(resp, false) {
                        let _ = send.send_data(
                            Bytes::from_static(
                                br#"{"code":"rate_limited","message":"repeated retry-after-ms"}"#,
                            ),
                            true,
                        );
                    }
                } else if let Some(mut s2s) = S2sResponder::open(respond) {
                    s2s.send_regular(&proto_read_batch(0, 1), false, true);
                }
            }
        }
    })
    .await;
    let mut rs = session_server
        .stream(zero_retry)
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
        .unwrap();
    let rec = tokio::time::timeout(Duration::from_secs(10), rs.next())
        .await
        .expect("T3: repeated retry-after-ms headers on session handshake 429 must be ignored")
        .expect("expected record")
        .expect("read_session must succeed after retries");
    assert_eq!(rec.seq_num, 0);
    assert!(rs.next().await.is_none());
    assert_eq!(session_server.request_count(), session_sets.len() + 1);
}

// spec: r1 D1
#[test]
fn header_and_stream_position_allow_exhaustive_construction_and_destructuring() {
    use s2_sdk::types::StreamPosition;

    let Header { name, value } = Header {
        name: Bytes::from_static(b"k"),
        value: Bytes::from_static(b"v"),
    };
    assert_eq!(name, Bytes::from_static(b"k"));
    assert_eq!(value, Bytes::from_static(b"v"));

    let StreamPosition { seq_num, timestamp } = StreamPosition {
        seq_num: 1,
        timestamp: 2,
    };
    assert_eq!((seq_num, timestamp), (1, 2));
}
