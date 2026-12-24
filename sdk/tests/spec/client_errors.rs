use std::{
    error::Error as StdError,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use base64ct::Encoding as _;
use bytes::{Bytes, BytesMut};
use prost::Message as _;
use s2_api::v1::{
    self as api,
    stream::{
        proto::{
            ReadBatch as ProtoReadBatch, SequencedRecord as ProtoSequencedRecord,
            StreamPosition as ProtoStreamPosition,
        },
        s2s::SessionMessage,
    },
};
use s2_sdk::{
    S2, S2Basin, S2Stream,
    error::{AppendError, ReadError, RequestError, S2Error},
    producer::{Producer, ProducerConfig},
    session::{
        AppendSession, AppendSessionConfig, AppendSessionStatus, ReadBatchSession, ReadSession,
        UntilCaughtUp,
    },
    types::{
        AccessTokenScope, AppendRecord, AppendRetryPolicy, Compression, CreateBasinInput,
        CreateStreamInput, EncryptionKey, Header, Http2Config, IssueAccessTokenInput,
        ListBasinsInput, Operation, ReadInput, ReadStart, RetryConfig, S2Config, S2Endpoints,
        Timestamp,
    },
};

use crate::support::*;

// spec: r1 C8
#[tokio::test]
async fn spec_c8_redirects_are_never_followed() {
    let target = MockH2Server::from_responses([CannedResponse::new(200, "ok")]).await;
    let location = format!("{}/v1/streams/test-stream/records", target.endpoint_url());
    let (basin_name, stream_name) = test_basin_and_stream();

    for status in [301u16, 302, 307, 308] {
        let origin = MockH2Server::from_responses([
            CannedResponse::new(status, "").with_header("location", location.as_str()),
            CannedResponse::new(status, "").with_header("location", location.as_str()),
        ])
        .await;
        let s2 = origin.client(no_retry_config());
        let stream = s2.basin(basin_name.clone()).stream(stream_name.clone());

        let append_err = stream
            .append(sample_append_input())
            .await
            .expect_err("redirect must fail append");
        let AppendError::Server(se) = &append_err else {
            panic!("expected ServerError for {status}, got {append_err:?}");
        };
        assert_eq!(se.status.as_u16(), status);
        assert_eq!(se.code, None);
        assert_eq!(se.message, status.to_string());
        assert!(!append_err.is_retryable());
        assert!(!append_err.has_no_side_effects());

        let read_err = stream
            .read(ReadInput::new(ReadStart::TAIL))
            .await
            .expect_err("redirect must fail read");
        let ReadError::Server(se) = &read_err else {
            panic!("expected ServerError for {status}, got {read_err:?}");
        };
        assert_eq!(se.status.as_u16(), status);
        assert!(!read_err.is_retryable());
        assert!(read_err.has_no_side_effects());
    }

    assert_eq!(
        target.request_count(),
        0,
        "redirect target server must never be contacted"
    );
}

// spec: r1 C6, E2, T9
#[tokio::test]
async fn spec_c6_e2_compressed_and_corrupt_error_bodies() {
    let (basin_name, stream_name) = test_basin_and_stream();

    let plain_draining = Bytes::from_static(br#"{"code":"server_draining","message":"draining"}"#);
    let gzip_body = gzip_bytes(br#"{"code":"server_draining","message":"draining"}"#);
    let zstd_body = zstd_bytes(br#"{"code":"unavailable","message":"busy"}"#);

    // 1. Under `Compression::None`, only `identity` is accepted: `identity` error bodies decode,
    //    while `gzip`, `zstd`, and `br` error bodies (on both unary calls and session handshakes)
    //    fall back to plain `ServerError` (`C6`, `E2`).
    let none_server = MockH2Server::from_responses([
        CannedResponse::new(503, plain_draining.clone())
            .with_header("content-encoding", "identity"),
        CannedResponse::new(503, gzip_body.clone()).with_header("content-encoding", "gzip"),
        CannedResponse::new(503, zstd_body.clone()).with_header("content-encoding", "zstd"),
        CannedResponse::new(502, Bytes::from_static(b"brotli bytes"))
            .with_header("content-encoding", "br"),
        CannedResponse::new(503, gzip_body.clone()).with_header("content-encoding", "gzip"),
    ])
    .await;
    let none_stream = none_server
        .client(no_retry_config())
        .basin(basin_name.clone())
        .stream(stream_name.clone());

    let err = none_stream.append(sample_append_input()).await.unwrap_err();
    let AppendError::Server(se) = &err else {
        panic!("expected ServerError, got {err:?}");
    };
    assert_eq!(se.status.as_u16(), 503);
    assert_eq!(se.code.as_deref(), Some("server_draining"));
    assert_eq!(se.message, "draining");
    assert!(err.is_retryable());
    assert!(err.has_no_side_effects());

    for expected_status in [503u16, 503, 502] {
        let err = none_stream.append(sample_append_input()).await.unwrap_err();
        let AppendError::Server(se) = &err else {
            panic!("expected plain ServerError for unconfigured error encoding, got {err:?}");
        };
        assert_eq!(se.status.as_u16(), expected_status);
        assert_eq!(se.code, None);
        assert_eq!(se.message, expected_status.to_string());
        assert!(err.is_retryable());
        assert!(!err.has_no_side_effects());
    }

    // Non-2xx session handshake with an unconfigured `Content-Encoding` also falls back to plain
    // `ServerError` (`StreamingResponse::into_bytes_with_retire_handle`).
    let mut rs = none_stream
        .read_session(ReadInput::new(ReadStart::TAIL))
        .unwrap();
    let err = rs.next().await.unwrap().unwrap_err();
    let ReadError::Server(se) = &err else {
        panic!("expected plain ServerError for unconfigured session handshake error, got {err:?}");
    };
    assert_eq!(se.status.as_u16(), 503);
    assert_eq!(se.code, None);
    assert_eq!(se.message, "503");

    // 2. Strict C6 on 2xx unary responses and s2s session frames: unexpected encodings fail with
    //    `ProtocolError` (`T9`).
    let proto_ack_bytes = proto_append_ack(0, 1);
    let gzip_ack = gzip_bytes(&proto_ack_bytes);
    let zstd_ack = zstd_bytes(&proto_ack_bytes);
    let strict_unary_server = MockH2Server::from_responses([
        CannedResponse::new(200, Bytes::from(proto_ack_bytes))
            .with_header("content-type", "application/protobuf")
            .with_header("content-encoding", "identity"),
        CannedResponse::new(200, gzip_ack.clone())
            .with_header("content-type", "application/protobuf")
            .with_header("content-encoding", "gzip"),
        CannedResponse::new(200, zstd_ack.clone())
            .with_header("content-type", "application/protobuf")
            .with_header("content-encoding", "zstd"),
    ])
    .await;
    let strict_none_stream = strict_unary_server.stream(no_retry_config());
    assert_eq!(
        strict_none_stream
            .append(sample_append_input())
            .await
            .unwrap()
            .end
            .seq_num,
        1
    );
    assert!(matches!(
        strict_none_stream.append(sample_append_input()).await,
        Err(AppendError::Protocol(_))
    ));
    assert!(matches!(
        strict_none_stream.append(sample_append_input()).await,
        Err(AppendError::Protocol(_))
    ));

    // Build raw S2S frames carrying a valid `ReadBatch` compressed with gzip (`CC=10`) and zstd
    // (`CC=01`) directly so this works regardless of which codec features are enabled on `s2-sdk`.
    let raw_batch = proto_read_batch(0, 1);
    let make_raw_s2s_frame = |comp_bits: u8, payload: &[u8]| -> Bytes {
        let len = 1 + payload.len();
        let mut frame = Vec::with_capacity(3 + len);
        frame.push(((len >> 16) & 0xFF) as u8);
        frame.push(((len >> 8) & 0xFF) as u8);
        frame.push((len & 0xFF) as u8);
        frame.push(comp_bits << 5);
        frame.extend_from_slice(payload);
        Bytes::from(frame)
    };
    let gzip_s2s_frame = make_raw_s2s_frame(2, &gzip_bytes(&raw_batch));
    let zstd_s2s_frame = make_raw_s2s_frame(1, &zstd_bytes(&raw_batch));

    let pending_s2s_frame = Arc::new(Mutex::new(Bytes::new()));
    let strict_s2s_server = MockH2Server::start({
        let pending_s2s_frame = pending_s2s_frame.clone();
        move |_conn_id, _req, respond| {
            let pending_s2s_frame = pending_s2s_frame.clone();
            async move {
                let wire = pending_s2s_frame.lock().unwrap().clone();
                if let Some(mut s2s) = S2sResponder::open(respond) {
                    s2s.send_raw(wire, true);
                }
            }
        }
    })
    .await;

    // `Compression::None` rejects both gzip and zstd s2s frames with `ProtocolError`.
    let none_s2s = strict_s2s_server.stream(no_retry_config());
    for frame in [gzip_s2s_frame.clone(), zstd_s2s_frame.clone()] {
        *pending_s2s_frame.lock().unwrap() = frame;
        let mut rs = none_s2s
            .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
            .unwrap();
        assert!(matches!(rs.next().await, Some(Err(ReadError::Protocol(_)))));
    }

    // 3. Per-codec strict C6 checks for each enabled codec: matching error bodies, 2xx responses,
    //    and s2s frames decode; the other codec and corrupt error bodies fail or fall back (`E2`,
    //    `T9`).
    struct CodecCase {
        compression: Compression,
        encoding: &'static str,
        other_encoding: &'static str,
        s2s_bits: u8,
        err_body: Bytes,
        err_code: &'static str,
        err_msg: &'static str,
        err_definite: bool,
        other_err_body: Bytes,
        ack_body: Bytes,
        other_ack_body: Bytes,
        s2s_frame: Bytes,
        other_s2s_frame: Bytes,
    }
    let enabled_codecs: Vec<CodecCase> = vec![
        #[cfg(feature = "gzip")]
        CodecCase {
            compression: Compression::Gzip,
            encoding: "gzip",
            other_encoding: "zstd",
            s2s_bits: 2,
            err_body: gzip_body.clone(),
            err_code: "server_draining",
            err_msg: "draining",
            err_definite: true,
            other_err_body: zstd_body.clone(),
            ack_body: gzip_ack.clone(),
            other_ack_body: zstd_ack.clone(),
            s2s_frame: gzip_s2s_frame.clone(),
            other_s2s_frame: zstd_s2s_frame.clone(),
        },
        #[cfg(feature = "zstd")]
        CodecCase {
            compression: Compression::Zstd,
            encoding: "zstd",
            other_encoding: "gzip",
            s2s_bits: 1,
            err_body: zstd_body.clone(),
            err_code: "unavailable",
            err_msg: "busy",
            err_definite: false,
            other_err_body: gzip_body.clone(),
            ack_body: zstd_ack.clone(),
            other_ack_body: gzip_ack.clone(),
            s2s_frame: zstd_s2s_frame.clone(),
            other_s2s_frame: gzip_s2s_frame.clone(),
        },
    ];

    for case in &enabled_codecs {
        let err_server = MockH2Server::from_responses([
            CannedResponse::new(503, case.err_body.clone())
                .with_header("content-encoding", case.encoding),
            CannedResponse::new(503, case.other_err_body.clone())
                .with_header("content-encoding", case.other_encoding),
            CannedResponse::new(500, Bytes::from_static(b"not valid compressed bytes"))
                .with_header("content-encoding", case.encoding),
        ])
        .await;
        let err_stream = err_server.stream_with(|cfg| {
            cfg.with_compression(case.compression)
                .with_retry(no_retry_config())
        });

        let err = err_stream.append(sample_append_input()).await.unwrap_err();
        let AppendError::Server(se) = &err else {
            panic!("expected ServerError for {}, got {err:?}", case.encoding);
        };
        assert_eq!(se.status.as_u16(), 503);
        assert_eq!(se.code.as_deref(), Some(case.err_code));
        assert_eq!(se.message, case.err_msg);
        assert!(err.is_retryable());
        assert_eq!(err.has_no_side_effects(), case.err_definite);

        for expected_status in [503u16, 500] {
            let err = err_stream.append(sample_append_input()).await.unwrap_err();
            let AppendError::Server(se) = &err else {
                panic!(
                    "expected plain ServerError for {}, got {err:?}",
                    case.encoding
                );
            };
            assert_eq!(se.status.as_u16(), expected_status);
            assert_eq!(se.code, None);
            assert_eq!(se.message, expected_status.to_string());
            assert!(err.is_retryable());
            assert!(!err.has_no_side_effects());
        }

        let unary_server = MockH2Server::from_responses([
            CannedResponse::new(200, case.ack_body.clone())
                .with_header("content-type", "application/protobuf")
                .with_header("content-encoding", case.encoding),
            CannedResponse::new(200, case.other_ack_body.clone())
                .with_header("content-type", "application/protobuf")
                .with_header("content-encoding", case.other_encoding),
        ])
        .await;
        let unary_stream = unary_server.stream_with(|cfg| {
            cfg.with_compression(case.compression)
                .with_retry(no_retry_config())
        });
        assert_eq!(
            unary_stream
                .append(sample_append_input())
                .await
                .unwrap()
                .end
                .seq_num,
            1
        );
        assert!(matches!(
            unary_stream.append(sample_append_input()).await,
            Err(AppendError::Protocol(_))
        ));

        let s2s_stream = strict_s2s_server.stream_with(|cfg| {
            cfg.with_compression(case.compression)
                .with_retry(no_retry_config())
        });
        *pending_s2s_frame.lock().unwrap() = case.s2s_frame.clone();
        let mut rs = s2s_stream
            .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
            .unwrap();
        assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 0);

        *pending_s2s_frame.lock().unwrap() = case.other_s2s_frame.clone();
        let mut rs = s2s_stream
            .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
            .unwrap();
        assert!(matches!(rs.next().await, Some(Err(ReadError::Protocol(_)))));
    }

    // 4. C6: Unary requests compress with configured encoding & advertise only that encoding
    //    (`identity` for `None`); session requests advertise the same `Accept-Encoding` and
    //    compress frames only when payload >= 1 KiB.
    let seen_unary = Arc::new(Mutex::new(Vec::<(Option<String>, Option<String>)>::new()));
    let seen_session_ae = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let seen_session_compressions = Arc::new(Mutex::new(Vec::<u8>::new()));
    let comp_server = MockH2Server::start({
        let seen_unary = seen_unary.clone();
        let seen_session_ae = seen_session_ae.clone();
        let seen_session_compressions = seen_session_compressions.clone();
        move |_conn_id, req, respond| {
            let seen_unary = seen_unary.clone();
            let seen_session_ae = seen_session_ae.clone();
            let seen_session_compressions = seen_session_compressions.clone();
            async move {
                if header_str(&req, "content-type") == Some("s2s/proto") {
                    seen_session_ae
                        .lock()
                        .unwrap()
                        .push(header_str(&req, "accept-encoding").map(str::to_owned));
                    let Some(mut s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    let mut body = req.into_body();
                    let mut buf = BytesMut::new();
                    let mut next_seq = 0u64;
                    while let Some(msg @ SessionMessage::Regular(_)) =
                        read_one_s2s_frame(&mut body, &mut buf, true).await
                    {
                        let comp_bits = (msg.encode()[3] & 0b0110_0000) >> 5;
                        seen_session_compressions.lock().unwrap().push(comp_bits);
                        s2s.send_ack(next_seq, next_seq + 1, false, false);
                        next_seq += 1;
                    }
                    s2s.send_eof();
                } else {
                    let ce = header_str(&req, "content-encoding").map(str::to_owned);
                    let ae = header_str(&req, "accept-encoding").map(str::to_owned);
                    seen_unary.lock().unwrap().push((ce, ae));
                    let _ = drain_body(&mut req.into_body()).await;
                    send_proto(respond, proto_append_ack(0, 1));
                }
            }
        }
    })
    .await;

    let make_compressed_stream = |compression: Compression| {
        comp_server.stream_with(|cfg| {
            cfg.with_compression(compression)
                .with_retry(no_retry_config())
        })
    };
    let large_input = sized_append_input(2048);
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let incompressible_body: Vec<u8> = (0..2048)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 56) as u8
        })
        .collect();
    let incompressible_input = AppendRecord::new(incompressible_body);

    let mut expected_unary = Vec::new();
    let mut expected_session_ae = Vec::new();
    let mut expected_session_comp = Vec::new();

    // `Compression::None` sends `Accept-Encoding: identity` on both unary calls and sessions.
    let none_comp_stream = make_compressed_stream(Compression::None);
    none_comp_stream.append(large_input.clone()).await.unwrap();
    expected_unary.push((None, Some("identity".to_owned())));
    let none_session = none_comp_stream
        .append_session(AppendSessionConfig::new())
        .unwrap();
    none_session
        .submit(large_input.clone())
        .await
        .unwrap()
        .await
        .unwrap();
    none_session.close().await.unwrap();
    expected_session_ae.push(Some("identity".to_owned()));
    expected_session_comp.push(0);

    for case in &enabled_codecs {
        let stream = make_compressed_stream(case.compression);
        stream.append(sample_append_input()).await.unwrap();
        stream.append(incompressible_input.clone()).await.unwrap();
        stream.append(large_input.clone()).await.unwrap();
        // Below 1 KiB and incompressible >= 1 KiB omit Content-Encoding while advertising
        // Accept-Encoding; compressible >= 1 KiB sends the configured encoding.
        expected_unary.extend([
            (None, Some(case.encoding.to_owned())),
            (None, Some(case.encoding.to_owned())),
            (
                Some(case.encoding.to_owned()),
                Some(case.encoding.to_owned()),
            ),
        ]);

        let session = stream.append_session(AppendSessionConfig::new()).unwrap();
        session
            .submit(sample_append_input())
            .await
            .unwrap()
            .await
            .unwrap();
        session
            .submit(large_input.clone())
            .await
            .unwrap()
            .await
            .unwrap();
        session.close().await.unwrap();
        expected_session_ae.push(Some(case.encoding.to_owned()));
        expected_session_comp.extend([0, case.s2s_bits]);
    }

    assert_eq!(
        *seen_unary.lock().unwrap(),
        expected_unary,
        "C6: unary requests skip compression below 1 KiB or on size growth, compress compressible >= 1 KiB bodies, and always advertise only the configured encoding (`identity` for `None`)"
    );
    assert_eq!(
        *seen_session_ae.lock().unwrap(),
        expected_session_ae,
        "C6: session requests advertise only the configured encoding (`identity` for `None`)"
    );
    assert_eq!(
        *seen_session_compressions.lock().unwrap(),
        expected_session_comp,
        "C6: session frames < 1 KiB stay uncompressed; >= 1 KiB use configured encoding"
    );
}

// spec: r1 E2, E2a, E2b, E4e, F1
#[tokio::test]
async fn spec_e2_typed_412_416_extra_fields_and_fallbacks() {
    let (basin_name, stream_name) = test_basin_and_stream();

    let server = MockH2Server::from_responses([
        CannedResponse::new(412, r#"{"seq_num_mismatch": 7, "future_field": true}"#),
        CannedResponse::new(412, r#"{"fencing_token_mismatch": "tok", "extra": 123}"#),
        CannedResponse::new(412, r#"{"seq_num_mismatch": 18446744073709551616}"#),
        CannedResponse::new(
            416,
            r#"{"tail": {"seq_num": 9, "timestamp": 1000, "extra": "ok"}, "other": 1}"#,
        ),
        CannedResponse::new(416, r#"{"tail": "not-an-object"}"#),
    ])
    .await;
    let s2 = server.client(no_retry_config());
    let stream = s2.basin(basin_name).stream(stream_name);

    // 1. 412 seq_num_mismatch with unknown field
    let err = stream.append(sample_append_input()).await.unwrap_err();
    let AppendError::SeqNumMismatch(e) = &err else {
        panic!("expected SeqNumMismatch, got {err:?}");
    };
    assert_eq!(e.assignable_seq_num, 7);
    assert_eq!(e.server_error().status.as_u16(), 412);
    assert!(!err.is_retryable());
    assert!(err.has_no_side_effects());

    // 2. 412 fencing_token_mismatch with unknown field
    let err = stream.append(sample_append_input()).await.unwrap_err();
    let AppendError::FencingTokenMismatch(e) = &err else {
        panic!("expected FencingTokenMismatch, got {err:?}");
    };
    assert_eq!(&*e.current_fencing_token, "tok");
    assert_eq!(e.server_error().status.as_u16(), 412);

    // 3. 412 out-of-range u64 falls back to plain ServerError, still definite & non-retryable (E4e)
    let err = stream.append(sample_append_input()).await.unwrap_err();
    let AppendError::Server(se) = &err else {
        panic!("expected plain ServerError on u64 overflow 412, got {err:?}");
    };
    assert_eq!(se.status.as_u16(), 412);
    assert!(!err.is_retryable());
    assert!(err.has_no_side_effects());

    // 4. 416 with extra fields still produces ReadUnwrittenError
    let err = stream
        .read(ReadInput::new(ReadStart::TAIL))
        .await
        .unwrap_err();
    let ReadError::ReadUnwritten(e) = &err else {
        panic!("expected ReadUnwritten, got {err:?}");
    };
    assert_eq!(e.tail.seq_num, 9);
    assert_eq!(e.tail.timestamp, 1000);
    assert_eq!(e.server_error().status.as_u16(), 416);

    // 5. 416 malformed body falls back to plain ServerError, still definite on read
    let err = stream
        .read(ReadInput::new(ReadStart::TAIL))
        .await
        .unwrap_err();
    let ReadError::Server(se) = &err else {
        panic!("expected plain ServerError on malformed 416, got {err:?}");
    };
    assert_eq!(se.status.as_u16(), 416);
    assert!(!err.is_retryable());
    assert!(err.has_no_side_effects());
}

// spec: r1 E1, E5, E5a, E5b, E5c, E7
#[tokio::test]
async fn spec_e5_e7_indefinite_append_wrapping_and_context() {
    let fast_retry_all = fast_retry_config(2).with_append_retry_policy(AppendRetryPolicy::All);

    // Case 1: indefinite attempt 1 + definite attempt 2 -> wrapped in IndefiniteAppendError
    let server = MockH2Server::from_responses([
        CannedResponse::new(503, r#"{"code":"unavailable","message":"busy"}"#),
        CannedResponse::new(412, r#"{"seq_num_mismatch":5}"#),
    ])
    .await;
    let stream = server.stream(fast_retry_all.clone());

    let err = stream.append(sample_append_input()).await.unwrap_err();
    assert!(!err.is_retryable());
    assert!(!err.has_no_side_effects());
    assert!(
        err.server_error().is_none(),
        "E5a: wrapper hides ServerError"
    );
    assert!(
        matches!(
            err.root_cause(),
            AppendError::SeqNumMismatch(e) if e.assignable_seq_num == 5
        ),
        "E5c: root_cause unwraps IndefiniteAppend"
    );
    assert_eq!(
        err.root_cause().server_error().unwrap().status.as_u16(),
        412
    );
    let display = err.to_string();
    assert!(display.contains("append"), "E7: {display}");
    assert!(display.contains("test-basin"), "E7: {display}");
    assert!(display.contains("test-stream"), "E7: {display}");
    assert!(display.contains("after 2 attempts"), "E7: {display}");

    let AppendError::IndefiniteAppend(wrapped) = &err else {
        panic!("expected IndefiniteAppend, got {err:?}");
    };
    assert!(matches!(
        wrapped.final_attempt_error(),
        AppendError::SeqNumMismatch(e) if e.assignable_seq_num == 5
    ));
    let source = wrapped
        .source()
        .expect("E5b: IndefiniteAppendError sets source");
    assert!(
        source.downcast_ref::<AppendError>().is_some(),
        "E5b: source must downcast directly to AppendError"
    );

    let base: S2Error = err.into();
    assert!(base.server_error().is_none(), "E1/E5a: S2Error wrapper");
    assert!(!base.has_no_side_effects());
    assert!(!base.is_retryable());
    assert!(
        matches!(
            base.root_cause(),
            S2Error::SeqNumMismatch(e) if e.assignable_seq_num == 5
        ),
        "E5c: S2Error::root_cause unwraps IndefiniteAppend"
    );

    // Case 2: indefinite attempt 1 + indefinite attempt 2 -> NOT wrapped
    let server = MockH2Server::from_responses([
        CannedResponse::new(503, r#"{"code":"unavailable","message":"busy 1"}"#),
        CannedResponse::new(503, r#"{"code":"unavailable","message":"busy 2"}"#),
    ])
    .await;
    let err = server
        .stream(fast_retry_all.clone())
        .append(sample_append_input())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppendError::Server(ref se) if se.message == "busy 2"),
        "indefinite final error must not be wrapped: {err:?}"
    );
    assert!(err.to_string().contains("after 2 attempts"));

    // Case 3: definite attempt 1 + definite attempt 2 -> NOT wrapped
    let server = MockH2Server::from_responses([
        CannedResponse::new(503, r#"{"code":"server_draining","message":"draining"}"#),
        CannedResponse::new(404, r#"{"code":"stream_not_found","message":"missing"}"#),
    ])
    .await;
    let err = server
        .stream(fast_retry_all)
        .append(sample_append_input())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppendError::Server(ref se) if se.code.as_deref() == Some("stream_not_found")),
        "definite earlier attempt must not trigger IndefiniteAppend: {err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(err.to_string().contains("after 2 attempts"));

    // Case 4: single attempt omits attempt count from Display (E7)
    let server = MockH2Server::from_responses([CannedResponse::new(
        404,
        r#"{"code":"stream_not_found","message":"missing"}"#,
    )])
    .await;
    let err = server
        .stream(no_retry_config())
        .append(sample_append_input())
        .await
        .unwrap_err();
    let display = err.to_string();
    assert!(display.contains("append"), "E7: {display}");
    assert!(display.contains("test-basin"), "E7: {display}");
    assert!(display.contains("test-stream"), "E7: {display}");
    assert!(!display.contains("attempts"), "E7: {display}");
}

// spec: r1 E2, E2a, E2b, E5a, E5b, E5c, E6, T9
#[tokio::test]
async fn spec_e2_e6_s2s_terminal_frames_end_to_end() {
    // 1. Append session receiving 412 seq_num_mismatch terminal frame.
    let server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let _ = body.data().await;
        s2s.send_terminal(412, br#"{"seq_num_mismatch":12}"#);
    })
    .await;

    let session = server
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();

    let ticket = session
        .submit(sample_append_input())
        .await
        .expect("initial submit accepted");
    let err = ticket.await.expect_err("terminal frame must fail ticket");
    let AppendError::SeqNumMismatch(e) = &err else {
        panic!("expected AppendError::SeqNumMismatch, got {err:?}");
    };
    assert_eq!(e.assignable_seq_num, 12);
    assert_eq!(e.server_error().status.as_u16(), 412);
    assert!(!err.is_retryable());
    assert!(err.has_no_side_effects());

    // E6: subsequent submit after terminal failure fails with SessionClosedError carrying failure.
    let closed_err = match session.submit(sample_append_input()).await {
        Err(e) => e,
        Ok(t) => t.await.expect_err("failed session must fail"),
    };
    let AppendError::SessionClosed(closed) = &closed_err else {
        panic!("expected SessionClosedError on closed session, got {closed_err:?}");
    };
    assert!(closed_err.has_no_side_effects());
    assert!(!closed_err.is_retryable());
    assert!(
        closed_err.server_error().is_none(),
        "E5a: SessionClosedError must not match as inner ServerError"
    );
    assert!(matches!(
        closed.failure(),
        Some(AppendError::SeqNumMismatch(inner)) if inner.assignable_seq_num == 12
    ));
    assert!(
        matches!(
            closed_err.root_cause(),
            AppendError::SeqNumMismatch(inner) if inner.assignable_seq_num == 12
        ),
        "E5c: root_cause unwraps SessionClosed"
    );
    let source = closed
        .source()
        .expect("E5b: SessionClosedError sets source");
    assert!(
        source.downcast_ref::<AppendError>().is_some(),
        "E5b: source must downcast directly to AppendError"
    );
    assert!(
        closed.to_string().contains("12"),
        "E6: message includes failure message: {}",
        closed
    );

    // 2. Read session receiving 416 tail terminal frame.
    let read_server = MockH2Server::start(|_conn_id, _req, respond| async move {
        if let Some(mut s2s) = S2sResponder::open(respond) {
            s2s.send_terminal(416, br#"{"tail":{"seq_num":5,"timestamp":1234}}"#);
        }
    })
    .await;

    let mut sess = read_server
        .stream(no_retry_config())
        .read_session(ReadInput::new(ReadStart::TAIL))
        .expect("open read session");
    let read_err = sess
        .next()
        .await
        .expect("expected terminal error item")
        .expect_err("expected terminal error");
    let ReadError::ReadUnwritten(e) = &read_err else {
        panic!("expected ReadError::ReadUnwritten, got {read_err:?}");
    };
    assert_eq!(e.tail.seq_num, 5);
    assert_eq!(e.tail.timestamp, 1234);
    assert_eq!(e.server_error().status.as_u16(), 416);
    assert!(!read_err.is_retryable());
    assert!(read_err.has_no_side_effects());
}

// spec: r1 C12
#[tokio::test]
async fn spec_c12_client_close_aborts_inflight_and_sessions_and_rejects_new_calls() {
    let (basin_name, stream_name) = test_basin_and_stream();

    // Server holds all requests open indefinitely (except GET /records s2s sends 200 headers
    // immediately so ReadSession enters its active streaming state) and signals when all 4
    // expected requests have arrived so close() deterministically aborts in-flight calls.
    let arrived = Arc::new(AtomicUsize::new(0));
    let all_arrived = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let arrived = arrived.clone();
        let all_arrived = all_arrived.clone();
        move |_conn_id, req, respond| {
            let arrived = arrived.clone();
            let all_arrived = all_arrived.clone();
            async move {
                let is_s2s = header_str(&req, "content-type") == Some("s2s/proto");
                let is_post = req.method() == http::Method::POST;
                let mut body = req.into_body();
                let _hold_send = if is_s2s {
                    let Some(s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    if is_post {
                        // Wait until the append session's batch frame actually arrives on the wire
                        // so `append_ticket` is guaranteed `sent` (`A6a`, `C12`).
                        let mut buf = BytesMut::new();
                        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                    }
                    Some(s2s)
                } else {
                    let _keep_respond = respond;
                    if arrived.fetch_add(1, Ordering::SeqCst) + 1 >= 4 {
                        all_arrived.notify_waiters();
                    }
                    std::future::pending::<()>().await;
                    unreachable!()
                };
                if arrived.fetch_add(1, Ordering::SeqCst) + 1 >= 4 {
                    all_arrived.notify_waiters();
                }
                let _keep = (body, _hold_send);
                std::future::pending::<()>().await;
            }
        }
    })
    .await;

    let s2 = server.client(no_retry_config());
    let basin = s2.basin(basin_name.clone());
    let stream = basin.stream(stream_name.clone());

    let append_session = stream
        .append_session(AppendSessionConfig::new())
        .expect("open append session");
    let producer = stream
        .producer(ProducerConfig::new().with_linger(Duration::from_secs(60)))
        .expect("open producer");
    let mut read_session = stream
        .read_session(ReadInput::new(ReadStart::TAIL))
        .expect("open read session");

    let append_ticket = append_session
        .submit(sample_append_input())
        .await
        .expect("submit batch");
    let producer_ticket = producer
        .submit(AppendRecord::new("rec"))
        .await
        .expect("submit record");

    let unary_append = tokio::spawn({
        let stream = stream.clone();
        async move { stream.append(sample_append_input()).await }
    });
    let unary_read = tokio::spawn({
        let stream = stream.clone();
        async move { stream.read(ReadInput::new(ReadStart::TAIL)).await }
    });
    let read_next = tokio::spawn(async move { read_session.next().await });

    // Wait deterministically until all 4 HTTP requests (append session, read session, unary
    // append, unary read) have reached the server.
    if arrived.load(Ordering::SeqCst) < 4 {
        tokio::time::timeout(Duration::from_secs(2), all_arrived.notified())
            .await
            .expect("all 4 in-flight requests must reach mock server");
    }

    // Close is synchronous, does not wait for the server, and is idempotent.
    s2.close();
    s2.close();

    // All in-flight calls and sessions fail immediately with AbortedError (well before 5s timeout).
    let append_err = tokio::time::timeout(Duration::from_secs(1), unary_append)
        .await
        .expect("unary append must abort promptly")
        .unwrap()
        .expect_err("unary append must fail");
    assert!(
        matches!(append_err, AppendError::Aborted(_)),
        "{append_err:?}"
    );
    assert!(!append_err.has_no_side_effects());
    assert!(!append_err.is_retryable());

    let read_err = tokio::time::timeout(Duration::from_secs(1), unary_read)
        .await
        .expect("unary read must abort promptly")
        .unwrap()
        .expect_err("unary read must fail");
    assert!(matches!(read_err, ReadError::Aborted(_)), "{read_err:?}");
    assert!(read_err.has_no_side_effects());

    let ticket_err = tokio::time::timeout(Duration::from_secs(1), append_ticket)
        .await
        .expect("append session ticket must abort promptly")
        .expect_err("append session ticket must fail");
    assert!(
        matches!(ticket_err, AppendError::Aborted(_)),
        "sent append batch must resolve to AbortedError, got {ticket_err:?}"
    );
    let append_close_err = tokio::time::timeout(Duration::from_secs(1), append_session.close())
        .await
        .expect("append session close must resolve promptly")
        .expect_err("append session close must report AbortedError");
    assert!(
        matches!(append_close_err, AppendError::Aborted(_)),
        "append session close must report AbortedError, got {append_close_err:?}"
    );

    let prod_err = tokio::time::timeout(Duration::from_secs(1), producer_ticket)
        .await
        .expect("producer ticket must abort promptly")
        .expect_err("producer ticket must fail");
    assert!(
        matches!(
            prod_err,
            AppendError::SessionClosed(ref e)
                if matches!(e.failure(), Some(AppendError::Aborted(_)))
        ),
        "unsent producer record must resolve to SessionClosedError(Some(Aborted)), got {prod_err:?}"
    );
    let prod_close_err = tokio::time::timeout(Duration::from_secs(1), producer.close())
        .await
        .expect("producer close must resolve promptly")
        .expect_err("producer close must report AbortedError");
    assert!(
        matches!(prod_close_err, AppendError::Aborted(_)),
        "producer close must report AbortedError, got {prod_close_err:?}"
    );

    let read_item = tokio::time::timeout(Duration::from_secs(1), read_next)
        .await
        .expect("read session must abort promptly")
        .unwrap()
        .expect("read session yields AbortedError");
    assert!(
        matches!(read_item, Err(ReadError::Aborted(_))),
        "{read_item:?}"
    );

    // New calls on closed client or handles fail immediately with ClientClosedError.
    assert!(matches!(
        s2.list_basins(ListBasinsInput::new()).await,
        Err(RequestError::ClientClosed(_))
    ));
    assert!(matches!(
        stream.read(ReadInput::new(ReadStart::TAIL)).await,
        Err(ReadError::ClientClosed(_))
    ));
    assert!(matches!(
        stream.append(sample_append_input()).await,
        Err(AppendError::ClientClosed(_))
    ));
    assert!(matches!(
        stream.append_session(AppendSessionConfig::new()),
        Err(AppendError::ClientClosed(_))
    ));
    assert!(matches!(
        stream.producer(ProducerConfig::new()),
        Err(AppendError::ClientClosed(_))
    ));
    assert!(matches!(
        stream.read_session(ReadInput::new(ReadStart::TAIL)),
        Err(ReadError::ClientClosed(_))
    ));
    assert!(matches!(
        stream.read_batch_session(ReadInput::new(ReadStart::TAIL)),
        Err(ReadError::ClientClosed(_))
    ));
    // C12: stateless input/option validation precedes `ClientClosedError` uniformly across all
    // client and handle methods (`A2`, `C2`, `C9`, `D4`, `D5`, `R2`).
    assert!(matches!(
        s2.issue_access_token(
            IssueAccessTokenInput::new("tok".parse().unwrap(), AccessTokenScope::default())
                .with_expires_at(Timestamp::MIN)
        )
        .await,
        Err(RequestError::Validation(_))
    ));
    let invalid_fence_record =
        AppendRecord::new(vec![b'x'; 37]).with_headers([Header::new("", "fence")]);
    assert!(matches!(
        stream.append(invalid_fence_record.clone()).await,
        Err(AppendError::Validation(_))
    ));
    assert!(matches!(
        stream
            .with_stream_config(s2_sdk::types::StreamConfig::new())
            .unwrap()
            .append(invalid_fence_record)
            .await,
        Err(AppendError::Validation(_))
    ));
    assert!(
        stream
            .with_stream_config(s2_sdk::types::StreamConfig::new().with_retention_policy(
                s2_sdk::types::RetentionPolicy::Unknown("future_retention".to_owned()),
            ),)
            .is_err()
    );
    let overflow_match_seq = sample_append_input().with_match_seq_num(u64::MAX);
    assert!(matches!(
        stream.append(overflow_match_seq).await,
        Err(AppendError::Validation(_))
    ));
    assert!(matches!(
        stream
            .read(ReadInput::new(ReadStart::TAIL).with_count(0))
            .await,
        Err(ReadError::Validation(_))
    ));
    assert!(matches!(
        stream
            .read(ReadInput::new(ReadStart::TAIL).with_bytes(0))
            .await,
        Err(ReadError::Validation(_))
    ));
    assert!(matches!(
        stream.read_session(ReadInput::new(ReadStart::TAIL).with_count(0)),
        Err(ReadError::Validation(_))
    ));
    assert!(matches!(
        stream.read_batch_session(ReadInput::new(ReadStart::TAIL).with_bytes(0)),
        Err(ReadError::Validation(_))
    ));
    assert!(matches!(
        stream.append_session(AppendSessionConfig::new().with_max_unacked_bytes(0)),
        Err(AppendError::Validation(_))
    ));
    assert!(matches!(
        stream.producer(ProducerConfig::new().with_max_batch_records(0)),
        Err(AppendError::Validation(_))
    ));
    assert!(
        s2.clone()
            .with_retry(RetryConfig::new().with_max_attempts(0))
            .is_err()
    );
    assert!(
        stream
            .clone()
            .with_retry(RetryConfig::new().with_max_attempts(0))
            .is_err()
    );

    // Dropping S2 without calling close() keeps sessions alive.
    let ack_server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        if let Some(Ok(_)) = body.data().await {
            s2s.send_ack(0, 1, false, true);
        }
    })
    .await;
    let s2_drop = ack_server.client(no_retry_config());
    let live_session = s2_drop
        .basin(basin_name.clone())
        .stream(stream_name.clone())
        .append_session(AppendSessionConfig::new())
        .expect("open session");
    drop(s2_drop);
    let ack = live_session
        .submit(sample_append_input())
        .await
        .expect("submit after dropping S2")
        .await
        .expect("ack after dropping S2");
    assert_eq!(ack.end.seq_num, 1);

    // C12: closing client aborts a connection still being established (TLS handshake stall).
    let stall = StallingTlsServer::start().await;
    let stall_s2 = stall.client_with(|cfg| {
        cfg.with_connection_timeout(Duration::from_secs(10))
            .with_request_timeout(Duration::from_secs(10))
            .with_retry(no_retry_config())
    });
    let accepted = stall.wait_accepted();
    let dial_task = tokio::spawn({
        let s2 = stall_s2.clone();
        async move { s2.list_basins(ListBasinsInput::new()).await }
    });
    tokio::time::timeout(Duration::from_secs(2), accepted)
        .await
        .expect("TCP connection must be accepted before close()");
    stall_s2.close();
    let dial_err = tokio::time::timeout(Duration::from_secs(1), dial_task)
        .await
        .expect("in-progress connect must abort promptly on close()")
        .unwrap()
        .expect_err("must fail with Aborted");
    assert!(matches!(dial_err, RequestError::Aborted(_)), "{dial_err:?}");
}

// spec: r1 T7a
#[tokio::test]
async fn spec_t7a_connection_timeout_bounds_tls_handshake() {
    let stall = StallingTlsServer::start().await;
    let s2 = stall.client_with(|cfg| {
        cfg.with_connection_timeout(Duration::from_millis(150))
            .with_request_timeout(Duration::from_secs(5))
            .with_retry(no_retry_config())
    });

    let start = tokio::time::Instant::now();
    let err = s2
        .list_basins(ListBasinsInput::new())
        .await
        .expect_err("stalled TLS handshake must time out");
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_secs(2),
        "TLS handshake must be bounded by connection_timeout (150ms), took {elapsed:?}"
    );
    assert!(
        matches!(err, RequestError::Connect(_)),
        "T7a: connection_timeout must fail with ConnectError, got {err:?}"
    );
    assert!(err.is_retryable());
    assert!(err.has_no_side_effects());
}

// spec: r1 T4, T5a, T6
#[tokio::test]
async fn spec_t4_s2_attempt_header_unary_and_sessions() {
    let fast_retry_3 = fast_retry_config(3);

    // 1. Unary s2-attempt header: 1, 2, 3
    let unary_attempts = Arc::new(Mutex::new(Vec::<String>::new()));
    let unary_server = MockH2Server::start({
        let attempts = unary_attempts.clone();
        move |_conn_id, req, respond| {
            let attempts = attempts.clone();
            async move {
                let hdr = header_str(&req, "s2-attempt").unwrap_or("").to_owned();
                let idx = {
                    let mut guard = attempts.lock().unwrap();
                    guard.push(hdr);
                    guard.len()
                };
                if idx < 3 {
                    send_json(respond, 503, r#"{"code":"unavailable","message":"busy"}"#);
                } else {
                    send_json(respond, 200, r#"{"basins":[],"has_more":false}"#);
                }
            }
        }
    })
    .await;

    unary_server
        .client(fast_retry_3.clone())
        .list_basins(ListBasinsInput::new())
        .await
        .expect("unary succeeds on attempt 3");
    assert_eq!(
        *unary_attempts.lock().unwrap(),
        vec!["1", "2", "3"],
        "T4: unary s2-attempt header"
    );

    // 2. AppendSession s2-attempt header across progress, retries, handover, and immediate drain
    let append_attempts = Arc::new(Mutex::new(Vec::<String>::new()));
    let append_server = MockH2Server::start({
        let attempts = append_attempts.clone();
        move |_conn_id, req, respond| {
            let attempts = attempts.clone();
            async move {
                let hdr = header_str(&req, "s2-attempt").unwrap_or("").to_owned();
                let idx = {
                    let mut guard = attempts.lock().unwrap();
                    guard.push(hdr);
                    guard.len()
                };
                match idx {
                    1 => {
                        // Ack batch 1, then drop connection when batch 2 arrives.
                        let Some(mut s2s) = S2sResponder::open(respond) else {
                            return;
                        };
                        let mut body = req.into_body();
                        let _ = body.data().await;
                        s2s.send_ack(0, 1, false, false);
                        let _ = body.data().await;
                        // Close cleanly while batch 2 is unacked -> ConnectionLost -> retry 0.
                        s2s.send_eof();
                    }
                    2 => {
                        // Retry 0: fail immediately with 503 unavailable -> retry 1.
                        send_json(respond, 503, r#"{"code":"unavailable","message":"busy"}"#);
                    }
                    3 => {
                        // Retry 1: ack batch 2 with reconnect-advised bit -> handover (attempt 1).
                        let Some(mut s2s) = S2sResponder::open(respond) else {
                            return;
                        };
                        let mut body = req.into_body();
                        let _ = body.data().await;
                        s2s.send_ack(1, 2, true, true);
                    }
                    4 => {
                        // Handover request ends immediately with server_draining before any ack ->
                        // counts as retry 0 (T6) -> next request sends s2-attempt: 2.
                        if let Some(mut s2s) = S2sResponder::open(respond) {
                            s2s.send_terminal(
                                503,
                                br#"{"code":"server_draining","message":"draining"}"#,
                            );
                        }
                    }
                    _ => {
                        // Attempt 2: ack batch 3 and close cleanly when client finishes.
                        let Some(mut s2s) = S2sResponder::open(respond) else {
                            return;
                        };
                        let mut body = req.into_body();
                        let _ = body.data().await;
                        s2s.send_ack(2, 3, false, false);
                        let _ = drain_body(&mut body).await;
                        s2s.send_eof();
                    }
                }
            }
        }
    })
    .await;

    let session = append_server
        .stream(
            fast_retry_3
                .clone()
                .with_append_retry_policy(AppendRetryPolicy::All),
        )
        .append_session(AppendSessionConfig::new())
        .expect("open session");

    for expected_end in 1u64..=3 {
        let ack = tokio::time::timeout(Duration::from_secs(3), async {
            session
                .submit(sample_append_input())
                .await
                .unwrap()
                .await
                .unwrap()
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "ack {expected_end} timed out; attempts={:?}",
                *append_attempts.lock().unwrap()
            )
        });
        assert_eq!(ack.end.seq_num, expected_end);
    }
    tokio::time::timeout(Duration::from_secs(3), session.close())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "close timed out; attempts={:?}",
                *append_attempts.lock().unwrap()
            )
        })
        .unwrap();

    assert_eq!(
        *append_attempts.lock().unwrap(),
        vec!["1", "2", "3", "1", "2"],
        "T4/T5a/T6: append session s2-attempt header sequence"
    );

    // 3. ReadSession s2-attempt header + T6 immediate server_draining exhaustion
    let read_attempts = Arc::new(Mutex::new(Vec::<String>::new()));
    let read_server = MockH2Server::start({
        let attempts = read_attempts.clone();
        move |_conn_id, req, respond| {
            let attempts = attempts.clone();
            async move {
                let hdr = header_str(&req, "s2-attempt").unwrap_or("").to_owned();
                let idx = {
                    let mut guard = attempts.lock().unwrap();
                    guard.push(hdr);
                    guard.len()
                };
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                if idx == 1 {
                    // Progress (batch 0), then server_draining -> handover (attempt 1, no budget
                    // used).
                    s2s.send_regular(&proto_read_batch(0, 1), false, false);
                }
                s2s.send_terminal(503, br#"{"code":"server_draining","message":"draining"}"#);
            }
        }
    })
    .await;

    let mut read_session = read_server
        .stream(fast_retry_3)
        .read_session(ReadInput::new(ReadStart::TAIL))
        .expect("open read session");
    let first = tokio::time::timeout(Duration::from_secs(3), read_session.next())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "read first timed out; attempts={:?}",
                *read_attempts.lock().unwrap()
            )
        })
        .unwrap()
        .unwrap();
    assert_eq!(first.seq_num, 0);
    let err = tokio::time::timeout(Duration::from_secs(3), read_session.next())
        .await
        .unwrap_or_else(|_| {
            panic!(
                "read err timed out; attempts={:?}",
                *read_attempts.lock().unwrap()
            )
        })
        .expect("should terminate with server_draining")
        .expect_err("must exhaust budget on immediate server_draining");
    assert!(
        matches!(err, ReadError::Server(ref se) if se.code.as_deref() == Some("server_draining")),
        "{err:?}"
    );
    assert_eq!(
        *read_attempts.lock().unwrap(),
        vec!["1", "1", "2", "3"],
        "T4/T6: read session handover then budgeted retries on immediate server_draining"
    );
}

// spec: r1 T6, T6c
#[tokio::test]
async fn spec_t6_connection_retirement_on_server_draining_and_hot_server() {
    let fast_retry_2 = fast_retry_config(2);

    // Helper: serve first status+body, then 200 empty basins list, recording conn_id per request.
    async fn run_unary_retirement_case(
        retry: RetryConfig,
        first_status: u16,
        first_body: &'static [u8],
    ) -> Vec<usize> {
        let seen_conns = Arc::new(Mutex::new(Vec::<usize>::new()));
        let count = Arc::new(AtomicUsize::new(0));
        let server = MockH2Server::start({
            let seen_conns = seen_conns.clone();
            let count = count.clone();
            move |conn_id, _req, respond| {
                let seen_conns = seen_conns.clone();
                let count = count.clone();
                async move {
                    seen_conns.lock().unwrap().push(conn_id);
                    if count.fetch_add(1, Ordering::SeqCst) == 0 {
                        send_json(respond, first_status, first_body);
                    } else {
                        send_json(respond, 200, r#"{"basins":[],"has_more":false}"#);
                    }
                }
            }
        })
        .await;

        server
            .client(retry)
            .list_basins(ListBasinsInput::new())
            .await
            .expect("retry must succeed");
        seen_conns.lock().unwrap().clone()
    }

    // 1. Unary server_draining retires connection -> retry opens a new connection.
    let conns = run_unary_retirement_case(
        fast_retry_2.clone(),
        503,
        br#"{"code":"server_draining","message":"draining"}"#,
    )
    .await;
    assert_eq!(conns.len(), 2);
    assert_ne!(
        conns[0], conns[1],
        "T6/T6c: unary server_draining must retire connection"
    );

    // 2. Unary hot_server retires connection -> retry opens a new connection.
    let conns = run_unary_retirement_case(
        fast_retry_2.clone(),
        502,
        br#"{"code":"hot_server","message":"hot"}"#,
    )
    .await;
    assert_eq!(conns.len(), 2);
    assert_ne!(
        conns[0], conns[1],
        "T6/T6c: unary hot_server must retire connection"
    );

    // 3. Ordinary retryable 503 unavailable keeps using the same pooled connection.
    let conns = run_unary_retirement_case(
        fast_retry_2.clone(),
        503,
        br#"{"code":"unavailable","message":"busy"}"#,
    )
    .await;
    assert_eq!(conns.len(), 2);
    assert_eq!(
        conns[0], conns[1],
        "ordinary 503 unavailable should reuse pooled connection"
    );

    // 4. Session hot_server retires connection AND consumes retry budget even after progress (T6c).
    let session_conns = Arc::new(Mutex::new(Vec::<usize>::new()));
    let session_server = MockH2Server::start({
        let session_conns = session_conns.clone();
        move |conn_id, _req, respond| {
            let session_conns = session_conns.clone();
            async move {
                let idx = {
                    let mut guard = session_conns.lock().unwrap();
                    guard.push(conn_id);
                    guard.len()
                };
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                if idx == 1 {
                    s2s.send_regular(&proto_read_batch(0, 1), false, false);
                }
                s2s.send_terminal(502, br#"{"code":"hot_server","message":"hot"}"#);
            }
        }
    })
    .await;

    let mut read_session = session_server
        .stream(fast_retry_2)
        .read_session(ReadInput::new(ReadStart::TAIL))
        .expect("open read session");
    let _ = read_session.next().await.unwrap().unwrap();
    let err = read_session
        .next()
        .await
        .expect("must fail after hot_server consumes budget")
        .expect_err("hot_server must exhaust budget");
    assert!(
        matches!(err, ReadError::Server(ref se) if se.code.as_deref() == Some("hot_server")),
        "{err:?}"
    );
    let conns = session_conns.lock().unwrap().clone();
    assert_eq!(conns.len(), 2, "T6c: hot_server consumes retry budget");
    assert_ne!(
        conns[0], conns[1],
        "T6c: session hot_server must retire connection"
    );
}

// spec: r1 E3, E4d, T1, T2c
#[tokio::test]
async fn spec_refused_stream_classified_as_definite_and_retried_under_no_side_effects() {
    // 1. With max_attempts = 1: REFUSED_STREAM is ConnectionLostError with has_no_side_effects =
    //    true.
    let server = MockH2Server::start(|_conn_id, _req, mut respond| async move {
        respond.send_reset(h2::Reason::REFUSED_STREAM);
    })
    .await;
    let err = server
        .stream(no_retry_config().with_append_retry_policy(AppendRetryPolicy::NoSideEffects))
        .append(sample_append_input())
        .await
        .expect_err("REFUSED_STREAM must fail with max_attempts = 1");
    assert!(
        matches!(err, AppendError::ConnectionLost(_)),
        "expected ConnectionLost, got {err:?}"
    );
    assert!(err.is_retryable());
    assert!(
        err.has_no_side_effects(),
        "REFUSED_STREAM must be definite (has_no_side_effects == true)"
    );

    // 2. With max_attempts = 2 + AppendRetryPolicy::NoSideEffects: REFUSED_STREAM is retried!
    let count = Arc::new(AtomicUsize::new(0));
    let server = MockH2Server::start({
        let count = count.clone();
        move |_conn_id, _req, mut respond| {
            let count = count.clone();
            async move {
                if count.fetch_add(1, Ordering::SeqCst) == 0 {
                    respond.send_reset(h2::Reason::REFUSED_STREAM);
                } else {
                    send_proto(respond, proto_append_ack(0, 1));
                }
            }
        }
    })
    .await;
    let ack = server
        .stream(fast_retry_config(2).with_append_retry_policy(AppendRetryPolicy::NoSideEffects))
        .append(sample_append_input())
        .await
        .expect("NoSideEffects must retry definite REFUSED_STREAM");
    assert_eq!(ack.end.seq_num, 1);
    assert_eq!(count.load(Ordering::SeqCst), 2);
}

// spec: r1 C5, C7, C10, C11, D1, A1
#[tokio::test]
async fn spec_c5_c7_c10_c11_d1_a1_transport_user_agent_inputs_concurrency_and_binary_records() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<S2>();
    assert_send_sync::<S2Basin>();
    assert_send_sync::<S2Stream>();
    assert_send_sync::<AppendSession>();
    assert_send_sync::<Producer>();
    assert_send_sync::<ReadSession>();
    assert_send_sync::<ReadBatchSession>();
    assert_send_sync::<UntilCaughtUp<'_, ReadSession>>();
    assert_send_sync::<UntilCaughtUp<'_, ReadBatchSession>>();

    let seen_user_agents = Arc::new(Mutex::new(Vec::<String>::new()));
    let stored = Arc::new(Mutex::new(Vec::<api::stream::proto::AppendRecord>::new()));

    let server = MockH2Server::start({
        let seen_user_agents = seen_user_agents.clone();
        let stored = stored.clone();
        move |_conn_id, req, respond| {
            let seen_user_agents = seen_user_agents.clone();
            let stored = stored.clone();
            async move {
                if let Some(ua) = header_str(&req, "user-agent") {
                    seen_user_agents.lock().unwrap().push(ua.to_owned());
                }
                let method = req.method().clone();
                let path = req.uri().path().to_owned();
                let req_bytes = drain_body(&mut req.into_body()).await;

                if method == http::Method::POST && path.ends_with("/records") {
                    let input = api::stream::proto::AppendInput::decode(req_bytes).unwrap();
                    let count = input.records.len() as u64;
                    *stored.lock().unwrap() = input.records;
                    send_proto(respond, proto_append_ack(0, count));
                } else if method == http::Method::GET && path.ends_with("/records") {
                    let records: Vec<ProtoSequencedRecord> = stored
                        .lock()
                        .unwrap()
                        .iter()
                        .enumerate()
                        .map(|(i, r)| ProtoSequencedRecord {
                            seq_num: i as u64,
                            timestamp: r.timestamp.unwrap_or(500),
                            headers: r.headers.clone(),
                            body: r.body.clone(),
                        })
                        .collect();
                    let batch = ProtoReadBatch {
                        tail: Some(ProtoStreamPosition {
                            seq_num: records.len() as u64,
                            timestamp: 500,
                        }),
                        records,
                    }
                    .encode_to_vec();
                    send_proto(respond, batch);
                } else {
                    send_tail_json(respond, 200, 1, 500);
                }
            }
        }
    })
    .await;

    let stream = server.stream(no_retry_config());

    // D1 + A1 + C10: arbitrary non-UTF-8 binary body and ordered duplicate binary headers.
    let mut raw_body = vec![0x00, 0xff, 0xfe, 0x80, 0x42];
    let headers = vec![
        Header::new(
            Bytes::from_static(&[0x01, 0xff]),
            Bytes::from_static(b"first"),
        ),
        Header::new(
            Bytes::from_static(&[0x01, 0xff]),
            Bytes::from_static(&[0x00, 0xab]),
        ),
    ];
    let rec = AppendRecord::new(raw_body.clone())
        .with_headers(headers.clone())
        .with_timestamp(777);
    // Mutating caller's original Vec after constructing the record has no effect (C10).
    raw_body.fill(0x99);
    let ack = stream.append(rec).await.unwrap();
    assert_eq!(ack.start.seq_num, 0);
    assert_eq!(ack.end.seq_num, 1);
    assert_eq!(ack.tail.seq_num, 1);

    let read_batch = stream
        .read(ReadInput::new(ReadStart::SeqNum(0)))
        .await
        .unwrap();
    assert_eq!(read_batch.records.len(), 1);
    let got = &read_batch.records[0];
    assert_eq!(got.body.as_ref(), &[0x00, 0xff, 0xfe, 0x80, 0x42]);
    assert_eq!(got.headers.len(), 2);
    assert_eq!(got.headers[0].name.as_ref(), &[0x01, 0xff]);
    assert_eq!(got.headers[0].value.as_ref(), b"first");
    assert_eq!(got.headers[1].name.as_ref(), &[0x01, 0xff]);
    assert_eq!(got.headers[1].value.as_ref(), &[0x00, 0xab]);
    assert_eq!(got.timestamp, 777);

    // C11: concurrent calls on cloned handles across tasks succeed cleanly.
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let s = stream.clone();
        tasks.push(tokio::spawn(async move { s.check_tail().await.unwrap() }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap().seq_num, 1);
    }

    // C7: user-agent matches s2-sdk-rust/<version>.
    let expected_ua = concat!("s2-sdk-rust/", env!("CARGO_PKG_VERSION"));
    let uas = seen_user_agents.lock().unwrap();
    assert!(!uas.is_empty());
    assert!(uas.iter().all(|ua| ua == expected_ua), "{uas:?}");
}

/// Raw HTTP/2 peer that completes the h2 handshake, optionally pushes an initial burst of response
/// DATA frames on the first request stream, synchronizes delivery via a server PING/PONG, and then
/// counts client keep-alive PINGs without ACKing them (`C13b`).
struct RawH2KeepalivePeer {
    addr: std::net::SocketAddr,
    synced_rx: tokio::sync::oneshot::Receiver<()>,
    saw_ping: Arc<tokio::sync::Notify>,
    saw_ping_count: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl RawH2KeepalivePeer {
    async fn start(burst_frames: Vec<Bytes>) -> Self {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (synced_tx, synced_rx) = tokio::sync::oneshot::channel::<()>();
        let saw_ping = Arc::new(tokio::sync::Notify::new());
        let saw_ping_count = Arc::new(AtomicUsize::new(0));

        let task = tokio::spawn({
            let saw_ping = saw_ping.clone();
            let saw_ping_count = saw_ping_count.clone();
            async move {
                let mut synced_tx = Some(synced_tx);
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut preface = [0u8; 24];
                if sock.read_exact(&mut preface).await.is_err() {
                    return;
                }
                // Empty server SETTINGS frame.
                let _ = sock
                    .write_all(&[0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00])
                    .await;
                let _ = sock.flush().await;

                let mut hdr = [0u8; 9];
                let mut synced = false;
                while sock.read_exact(&mut hdr).await.is_ok() {
                    let len =
                        ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
                    let frame_type = hdr[3];
                    let flags = hdr[4];
                    let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
                    let mut payload = vec![0u8; len];
                    if len > 0 && sock.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    if frame_type == 0x04 && (flags & 0x01) == 0 {
                        let _ = sock
                            .write_all(&[0x00, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00])
                            .await;
                        let _ = sock.flush().await;
                    } else if frame_type == 0x01 && !synced {
                        synced = true;
                        if !burst_frames.is_empty() {
                            let sid = stream_id.to_be_bytes();
                            // HPACK `:status: 200` (0x88) with END_HEADERS (0x04).
                            let _ = sock
                                .write_all(&[
                                    0x00, 0x00, 0x01, 0x01, 0x04, sid[0], sid[1], sid[2], sid[3],
                                    0x88,
                                ])
                                .await;
                            for frame in &burst_frames {
                                let flen = frame.len();
                                let data_hdr = [
                                    ((flen >> 16) & 0xff) as u8,
                                    ((flen >> 8) & 0xff) as u8,
                                    (flen & 0xff) as u8,
                                    0x00,
                                    0x00,
                                    sid[0],
                                    sid[1],
                                    sid[2],
                                    sid[3],
                                ];
                                let _ = sock.write_all(&data_hdr).await;
                                let _ = sock.write_all(frame).await;
                            }
                        }
                        let mut ping = [0u8; 17];
                        ping[2] = 8;
                        ping[3] = 0x06;
                        ping[9..17].copy_from_slice(b"sync1234");
                        let _ = sock.write_all(&ping).await;
                        let _ = sock.flush().await;
                    } else if frame_type == 0x06 && (flags & 0x01) != 0 {
                        if payload.as_slice() == b"sync1234"
                            && let Some(tx) = synced_tx.take()
                        {
                            let _ = tx.send(());
                        }
                    } else if frame_type == 0x06 && (flags & 0x01) == 0 {
                        saw_ping_count.fetch_add(1, Ordering::SeqCst);
                        saw_ping.notify_waiters();
                    }
                }
            }
        });

        Self {
            addr,
            synced_rx,
            saw_ping,
            saw_ping_count,
            task,
        }
    }

    fn client(&self) -> S2 {
        S2::new(
            S2Config::new("test-token")
                .with_endpoints(S2Endpoints::single(format!("http://{}", self.addr)).unwrap())
                .with_request_timeout(Duration::from_secs(120))
                .with_retry(no_retry_config()),
        )
        .unwrap()
    }

    async fn wait_synced(&mut self, msg: &str) {
        tokio::time::timeout(Duration::from_secs(3), &mut self.synced_rx)
            .await
            .expect(msg)
            .unwrap();
    }

    async fn wait_ping(&self, msg: &str) {
        if self.saw_ping_count.load(Ordering::SeqCst) == 0 {
            tokio::time::timeout(Duration::from_secs(3), self.saw_ping.notified())
                .await
                .expect(msg);
        }
        assert!(self.saw_ping_count.load(Ordering::SeqCst) >= 1, "{msg}");
    }
}

impl Drop for RawH2KeepalivePeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// spec: r1 C13, C13a, C13b
#[tokio::test]
async fn spec_c13b_http2_keepalive_ping_timeout_maps_to_connection_lost_and_spills_over() {
    let (basin_name, stream_name) = test_basin_and_stream();

    // 1. C13 + C13a: verify real pooled connection reuse & spillover when cap is reached.
    let release_first = Arc::new(tokio::sync::Notify::new());
    let first_arrived = Arc::new(tokio::sync::Notify::new());
    let req_conns = Arc::new(Mutex::new(Vec::<usize>::new()));
    let pool_server = MockH2Server::start({
        let release_first = release_first.clone();
        let first_arrived = first_arrived.clone();
        let req_conns = req_conns.clone();
        move |conn_id, _req, respond| {
            let release_first = release_first.clone();
            let first_arrived = first_arrived.clone();
            let req_conns = req_conns.clone();
            async move {
                let idx = {
                    let mut guard = req_conns.lock().unwrap();
                    guard.push(conn_id);
                    guard.len()
                };
                if idx == 1 {
                    first_arrived.notify_one();
                    release_first.notified().await;
                }
                send_tail_json(respond, 200, 0, 0);
            }
        }
    })
    .await;

    let stream = pool_server.stream_with(|cfg| {
        cfg.with_http2(Http2Config::new().with_max_concurrent_requests(1))
            .with_retry(no_retry_config())
    });

    let req1 = tokio::spawn({
        let stream = stream.clone();
        async move { stream.check_tail().await }
    });
    first_arrived.notified().await;
    // While req1 holds the sole slot on connection 0, req2 must spill over to connection 1.
    let tail2 = stream.check_tail().await.unwrap();
    assert_eq!(tail2.seq_num, 0);
    release_first.notify_one();
    assert_eq!(req1.await.unwrap().unwrap().seq_num, 0);
    let conns = req_conns.lock().unwrap().clone();
    assert_eq!(conns.len(), 2);
    assert_ne!(
        conns[0], conns[1],
        "C13a: spillover must open a 2nd connection"
    );

    // Sequential request reuses an existing pooled connection instead of opening a 3rd.
    assert_eq!(stream.check_tail().await.unwrap().seq_num, 0);
    assert_eq!(pool_server.connection_count(), 2);

    // 2. C13b: Raw HTTP/2 peer completes handshake and accepts request HEADERS, then ignores
    //    keep-alive PING frames. After 20s (PING sent) + 10s (PING timeout), the SDK closes the
    //    connection and MUST classify it as ConnectionLostError (not TimeoutError).
    let mut peer = RawH2KeepalivePeer::start(Vec::new()).await;
    let ping_client = peer.client();
    let ping_stream = ping_client.basin(basin_name).stream(stream_name);

    let call = tokio::spawn(async move { ping_stream.check_tail().await });
    peer.wait_synced("client must complete HTTP/2 handshake and send HEADERS")
        .await;

    advance_virtual_time(Duration::from_secs(21)).await;
    peer.wait_ping("C13b: client must send HTTP/2 keep-alive PING within 20s")
        .await;

    advance_virtual_time(Duration::from_secs(11)).await;
    let err = tokio::time::timeout(Duration::from_secs(3), call)
        .await
        .expect("keep-alive PING timeout must fail active request promptly")
        .unwrap()
        .expect_err("keep-alive PING timeout must fail active request");
    assert!(
        matches!(err, ReadError::ConnectionLost(_)),
        "C13b: HTTP/2 keep-alive PING timeout must classify as ConnectionLostError, got {err:?}"
    );
    assert!(err.is_retryable());
}

// spec: r1 T2, T2a, T2b, T7, T7b, M1
#[tokio::test]
async fn spec_t2_t7_t7b_m1_retry_safety_request_tokens_and_timeouts() {
    let (basin_name, stream_name) = test_basin_and_stream();
    let fast_retry_3 = fast_retry_config(3);

    // 1. T2b + M1: create_basin and create_stream reuse identical s2-request-token across retries;
    //    T2a: check_tail and delete_stream retry indefinite 503.
    let basin_tokens = Arc::new(Mutex::new(Vec::<String>::new()));
    let stream_tokens = Arc::new(Mutex::new(Vec::<String>::new()));
    let delete_attempts = Arc::new(AtomicUsize::new(0));
    let tail_attempts = Arc::new(AtomicUsize::new(0));

    let server = MockH2Server::start({
        let basin_tokens = basin_tokens.clone();
        let stream_tokens = stream_tokens.clone();
        let delete_attempts = delete_attempts.clone();
        let tail_attempts = tail_attempts.clone();
        move |_conn_id, req, respond| {
            let basin_tokens = basin_tokens.clone();
            let stream_tokens = stream_tokens.clone();
            let delete_attempts = delete_attempts.clone();
            let tail_attempts = tail_attempts.clone();
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_owned();
                let req_token = header_str(&req, "s2-request-token").map(str::to_owned);
                let _ = drain_body(&mut req.into_body()).await;

                let (status, payload): (u16, &[u8]) = if method == http::Method::POST
                    && path == "/v1/basins"
                {
                    let mut guard = basin_tokens.lock().unwrap();
                    guard.push(req_token.unwrap_or_default());
                    if guard.len() == 1 {
                        (503, br#"{"code":"unavailable","message":"retry"}"#)
                    } else {
                        (
                            201,
                            br#"{"name":"test-basin","created_at":"2026-01-01T00:00:00Z"}"#,
                        )
                    }
                } else if method == http::Method::POST && path == "/v1/streams" {
                    let mut guard = stream_tokens.lock().unwrap();
                    guard.push(req_token.unwrap_or_default());
                    if guard.len() == 1 {
                        (503, br#"{"code":"unavailable","message":"retry"}"#)
                    } else {
                        (
                            201,
                            br#"{"name":"test-stream","created_at":"2026-01-01T00:00:00Z","deleted_at":null}"#,
                        )
                    }
                } else if method == http::Method::DELETE && path.starts_with("/v1/streams/") {
                    if delete_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                        (503, br#"{"code":"unavailable","message":"retry"}"#)
                    } else {
                        (202, b"")
                    }
                } else if method == http::Method::GET && path.ends_with("/records/tail") {
                    if tail_attempts.fetch_add(1, Ordering::SeqCst) == 0 {
                        (503, br#"{"code":"unavailable","message":"retry"}"#)
                    } else {
                        (200, br#"{"tail":{"seq_num":7,"timestamp":700}}"#)
                    }
                } else {
                    (404, br#"{"code":"not_found","message":"unexpected"}"#)
                };

                send_json(respond, status, payload);
            }
        }
    })
    .await;

    let s2 = server.client(fast_retry_3.clone());
    let created_basin = s2
        .create_basin(CreateBasinInput::new(basin_name.clone()))
        .await
        .unwrap();
    assert_eq!(created_basin.name, basin_name);
    let bt = basin_tokens.lock().unwrap().clone();
    assert_eq!(bt.len(), 2);
    assert!(!bt[0].is_empty());
    assert_eq!(
        bt[0], bt[1],
        "T2b: create_basin must reuse s2-request-token"
    );

    let basin = s2.basin(basin_name);
    let created_stream = basin
        .create_stream(CreateStreamInput::new(stream_name.clone()))
        .await
        .unwrap();
    assert_eq!(created_stream.name, stream_name);
    let st = stream_tokens.lock().unwrap().clone();
    assert_eq!(st.len(), 2);
    assert!(!st[0].is_empty());
    assert_eq!(
        st[0], st[1],
        "T2b: create_stream must reuse s2-request-token"
    );

    assert_eq!(
        basin
            .stream(stream_name.clone())
            .check_tail()
            .await
            .unwrap()
            .seq_num,
        7
    );
    assert_eq!(tail_attempts.load(Ordering::SeqCst), 2);
    basin.delete_stream(stream_name).await.unwrap();
    assert_eq!(delete_attempts.load(Ordering::SeqCst), 2);

    // 2. T7 + T7b: per-attempt request_timeout (unary succeeds on retry when attempt 1 times out,
    //    unary read with `wait` uses `request_timeout + wait`, session times out if headers stall).
    let attempt_counter = Arc::new(AtomicUsize::new(0));
    let timeout_server = MockH2Server::start({
        let attempt_counter = attempt_counter.clone();
        move |_conn_id, req, respond| {
            let attempt_counter = attempt_counter.clone();
            async move {
                let path = req.uri().path().to_owned();
                let is_s2s = header_str(&req, "content-type") == Some("s2s/proto");
                let params = query_pairs(req.uri());
                if is_s2s {
                    // Stall response headers so ReadSession hits T7b request_timeout.
                    let _keep = respond;
                    std::future::pending::<()>().await;
                } else if path.ends_with("/records/tail") {
                    if attempt_counter.fetch_add(1, Ordering::SeqCst) == 0 {
                        // Stall attempt 1 past request_timeout (150ms).
                        let _keep = respond;
                        std::future::pending::<()>().await;
                    } else {
                        send_tail_json(respond, 200, 9, 900);
                    }
                } else if params.get("wait").map(String::as_str) == Some("1") {
                    // Respond at 350ms: exceeds request_timeout (150ms) alone, but well within
                    // request_timeout + wait (1150ms)!
                    tokio::time::sleep(Duration::from_millis(350)).await;
                    send_proto(respond, proto_read_batch_records(&[0], Some(1)));
                }
            }
        }
    })
    .await;

    let stream_t = timeout_server.stream_with(|cfg| {
        cfg.with_request_timeout(Duration::from_millis(150))
            .with_retry(fast_retry_3)
    });

    // Attempt 1 times out, attempt 2 succeeds -> proves timeout is per-attempt (T7).
    assert_eq!(stream_t.check_tail().await.unwrap().seq_num, 9);
    assert_eq!(attempt_counter.load(Ordering::SeqCst), 2);

    // Unary read with wait=1s succeeds when response arrives at 350ms > 150ms request_timeout.
    let batch = stream_t
        .read(ReadInput::new(ReadStart::SeqNum(0)).with_wait_secs(1))
        .await
        .expect("T7b: unary read timeout must be request_timeout + wait");
    assert_eq!(batch.records.len(), 1);

    // Session open headers stall past request_timeout -> fails with TimeoutError (T7b).
    let mut sess = timeout_server
        .stream_with(|cfg| {
            cfg.with_request_timeout(Duration::from_millis(150))
                .with_retry(no_retry_config())
        })
        .read_session(ReadInput::new(ReadStart::TAIL))
        .unwrap();
    let err = sess.next().await.unwrap().unwrap_err();
    assert!(matches!(err, ReadError::Timeout(_)), "{err:?}");
    assert!(err.is_retryable());
}

// spec: r1 E4, E8, L1, L2, L3
#[tokio::test(flavor = "current_thread")]
async fn spec_e4_e8_l1_l2_l3_logging_levels_secret_redaction_and_unobserved_errors() {
    use std::sync::{OnceLock, atomic::AtomicU64};

    use tracing::{
        Dispatch, Event, Id, Level, Metadata, Subscriber,
        field::{Field, Visit},
        level_filters::LevelFilter,
        span::{Attributes, Record},
    };

    struct AlwaysOffSubscriber;
    impl Subscriber for AlwaysOffSubscriber {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            false
        }
        fn max_level_hint(&self) -> Option<LevelFilter> {
            Some(LevelFilter::OFF)
        }
        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _span: &Id, _values: &Record<'_>) {}
        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
        fn event(&self, _event: &Event<'_>) {}
        fn enter(&self, _span: &Id) {}
        fn exit(&self, _span: &Id) {}
    }

    #[derive(Clone, Default)]
    struct CaptureSubscriber {
        next_id: Arc<AtomicU64>,
        events: Arc<Mutex<Vec<(String, Level, String)>>>,
    }

    struct StringVisitor(String);
    impl Visit for StringVisitor {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write as _;
            let _ = write!(self.0, "{}={:?} ", field.name(), value);
        }
    }

    impl Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_u64(self.next_id.fetch_add(1, Ordering::Relaxed) + 1)
        }
        fn record(&self, _span: &Id, _values: &Record<'_>) {}
        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let meta = event.metadata();
            let mut visitor = StringVisitor(String::new());
            event.record(&mut visitor);
            self.events
                .lock()
                .unwrap()
                .push((meta.target().to_owned(), *meta.level(), visitor.0));
        }
        fn enter(&self, _span: &Id) {}
        fn exit(&self, _span: &Id) {}
    }

    // Work around a `tracing-core` callsite interest caching bug under parallel tests: when at
    // most one `Dispatch` is registered, `Dispatchers::has_just_one` stays `true`, so any
    // callsite first reached on a sibling test thread (which has no thread-local subscriber)
    // evaluates `NoSubscriber::register_callsite` and permanently caches `Interest::never()`.
    // Registering two `LevelFilter::OFF` dispatches first disables that fast path before the
    // global max level is raised, ensuring newly-registered callsites consult all active
    // dispatchers and cache `Interest::sometimes()`.
    static MULTI_DISPATCH_GUARD: OnceLock<[Dispatch; 2]> = OnceLock::new();
    let _ = MULTI_DISPATCH_GUARD.get_or_init(|| {
        [
            Dispatch::new(AlwaysOffSubscriber),
            Dispatch::new(AlwaysOffSubscriber),
        ]
    });

    let capture = CaptureSubscriber::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    const CLIENT_TOKEN: &str = "tok_SUPER_SECRET_CLIENT_TOKEN_98765";
    const RAW_ENC_KEY: &[u8; 32] = b"KEY_SUPER_SECRET_ENC_KEY_67890!!";
    const RAW_ENC_KEY_STR: &str = "KEY_SUPER_SECRET_ENC_KEY_67890!!";
    const ISSUED_TOKEN: &str = "tok_SUPER_SECRET_ISSUED_TOKEN_43210";
    const SECRET_BODY: &str = "BODY_SUPER_SECRET_RECORD_PAYLOAD_55555";

    let enc_key = EncryptionKey::from_bytes(RAW_ENC_KEY).unwrap();
    let enc_key_b64 = base64ct::Base64::encode_string(RAW_ENC_KEY);

    let (basin_name, stream_name) = test_basin_and_stream();
    let issue_calls = Arc::new(AtomicUsize::new(0));
    let issue_calls_srv = issue_calls.clone();
    let server = MockH2Server::start(move |_conn_id, req, respond| {
        let issue_calls = issue_calls_srv.clone();
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_owned();
            if header_str(&req, "content-type") != Some("s2s/proto") {
                let _ = drain_body(&mut req.into_body()).await;
            }
            if method == http::Method::POST && path == "/v1/access-tokens" {
                let call = issue_calls.fetch_add(1, Ordering::SeqCst);
                if call == 0 {
                    send_json(
                        respond,
                        200,
                        format!(r#"{{"access_token":"{ISSUED_TOKEN}"}}"#),
                    );
                } else {
                    // Malformed 200 carrying the issued token as a bare JSON string: Serde must
                    // not echo the token into the SDK-generated `ProtocolError` (`L3`).
                    send_json(respond, 200, format!(r#""{ISSUED_TOKEN}""#));
                }
                return;
            }
            // Echo secrets in a proxy-style 503 body so retries + terminal failures verify SDK
            // debug logs redact untrusted server/proxy bodies (`L3`).
            send_json(
                respond,
                503,
                format!(
                    r#"{{"code":"unavailable","message":"proxy echoed Authorization: Bearer {CLIENT_TOKEN} enc={enc_key_b64} body={SECRET_BODY}"}}"#,
                    enc_key_b64 = base64ct::Base64::encode_string(RAW_ENC_KEY),
                ),
            );
        }
    })
    .await;

    let endpoints = S2Endpoints::single(server.endpoint_url()).unwrap();
    let config = S2Config::new(CLIENT_TOKEN)
        .with_endpoints(endpoints)
        .with_retry(fast_retry_config(2));
    let s2 = S2::new(config.clone()).unwrap();
    let basin = s2.basin(basin_name);
    let stream = basin
        .stream(stream_name)
        .with_encryption_key(enc_key.clone());

    // L3: formatted/debug representations of settings, client, handles, and key redact secrets.
    let formatted_objects = vec![
        format!("{config:?}"),
        format!("{s2:?}"),
        format!("{basin:?}"),
        format!("{stream:?}"),
        format!("{enc_key:?}"),
    ];
    for text in &formatted_objects {
        assert!(
            !text.contains(CLIENT_TOKEN),
            "L3: token leaked in Debug: {text}"
        );
        assert!(
            !text.contains(RAW_ENC_KEY_STR),
            "L3: raw key leaked in Debug: {text}"
        );
        assert!(
            !text.contains(&enc_key_b64),
            "L3: base64 key leaked in Debug: {text}"
        );
    }

    // M5 + L3: issue_access_token returns secret without logging it, and a malformed JSON
    // response carrying a bare token string does not leak that token into ProtocolError.
    let issued = s2
        .issue_access_token(IssueAccessTokenInput::new(
            "l3-tok".parse().unwrap(),
            AccessTokenScope::from_ops([Operation::ListBasins]),
        ))
        .await
        .unwrap();
    assert_eq!(issued, ISSUED_TOKEN);

    let bad_issue_err = s2
        .issue_access_token(IssueAccessTokenInput::new(
            "l3-tok-bad".parse().unwrap(),
            AccessTokenScope::from_ops([Operation::ListBasins]),
        ))
        .await
        .unwrap_err();
    assert!(
        matches!(bad_issue_err, RequestError::Protocol(_)),
        "expected ProtocolError, got {bad_issue_err:?}"
    );
    for text in [format!("{bad_issue_err}"), format!("{bad_issue_err:?}")] {
        assert!(
            !text.contains(ISSUED_TOKEN),
            "L3: issued token leaked in ProtocolError: {text}"
        );
    }

    // Unary append failure + E4 predicates (verbatim E2 body returned to caller, never logged).
    let secret_record = AppendRecord::new(SECRET_BODY);
    let append_err = stream.append(secret_record.clone()).await.unwrap_err();
    assert!(append_err.is_retryable());
    assert!(!append_err.has_no_side_effects());
    let s2_err: S2Error = append_err.clone().into();
    assert!(s2_err.is_retryable());
    assert!(!s2_err.has_no_side_effects());

    // E8: AppendSession ticket dropped unawaited, and ReadSession error delivered cleanly.
    let append_sess = stream.append_session(AppendSessionConfig::new()).unwrap();
    let unawaited_ticket = append_sess.submit(secret_record).await.unwrap();
    drop(unawaited_ticket);
    let close_err = append_sess.close().await.unwrap_err();
    assert!(close_err.is_retryable());

    let mut read_sess = stream
        .read_session(ReadInput::new(ReadStart::TAIL))
        .unwrap();
    let read_err = read_sess.next().await.unwrap().unwrap_err();
    assert!(read_err.is_retryable());
    assert!(read_err.has_no_side_effects());

    // L1 + L2 + L3: All s2_sdk tracing events are DEBUG or TRACE (never INFO/WARN/ERROR),
    // and no event contains any secret!
    let events = capture.events.lock().unwrap();
    let sdk_events: Vec<_> = events
        .iter()
        .filter(|(target, _, _)| target.starts_with("s2_sdk"))
        .collect();
    for expected_target in [
        "s2_sdk::api",
        "s2_sdk::session::append",
        "s2_sdk::session::read",
    ] {
        assert!(
            sdk_events
                .iter()
                .any(|(target, _, _)| target == expected_target),
            "expected SDK debug events from {expected_target} during retries; got {sdk_events:?}"
        );
    }
    for (target, level, msg) in &sdk_events {
        assert!(
            *level == Level::DEBUG || *level == Level::TRACE,
            "L1/L2: SDK emitted log above debug level: {level} {target}: {msg}"
        );
        for secret in [
            CLIENT_TOKEN,
            RAW_ENC_KEY_STR,
            &enc_key_b64,
            ISSUED_TOKEN,
            SECRET_BODY,
        ] {
            assert!(
                !msg.contains(secret),
                "L3: secret `{secret}` leaked in log ({target}): {msg}"
            );
        }
    }
    // Also verify non-proxy SDK error messages (e.g. ValidationError) never leak secrets (`L3`).
    for text in [format!("{bad_issue_err}"), format!("{bad_issue_err:?}")] {
        for secret in [
            CLIENT_TOKEN,
            RAW_ENC_KEY_STR,
            &enc_key_b64,
            ISSUED_TOKEN,
            SECRET_BODY,
        ] {
            assert!(
                !text.contains(secret),
                "L3: secret `{secret}` leaked in SDK error: {text}"
            );
        }
    }
}

// spec: r1 E2, T2c
#[tokio::test]
async fn spec_e2_t2c_json_array_503_body_is_indefinite_and_not_retried_under_no_side_effects() {
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_srv = attempts.clone();
    let server = MockH2Server::start(move |_conn_id, req, respond| {
        let attempts = attempts_srv.clone();
        async move {
            let _ = drain_body(&mut req.into_body()).await;
            attempts.fetch_add(1, Ordering::SeqCst);
            send_json(respond, 503, r#"["server_draining","maintenance"]"#);
        }
    })
    .await;

    let s2 = S2::new(
        S2Config::new("token")
            .with_endpoints(S2Endpoints::single(server.endpoint_url()).unwrap())
            .with_retry(
                fast_retry_config(3).with_append_retry_policy(AppendRetryPolicy::NoSideEffects),
            ),
    )
    .unwrap();
    let (basin_name, stream_name) = test_basin_and_stream();
    let stream = s2.basin(basin_name).stream(stream_name);

    let err = stream
        .append(AppendRecord::new("payload"))
        .await
        .unwrap_err();
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "E2/T2c: JSON array 503 body must NOT be classified as definite server_draining or replayed under NoSideEffects"
    );
    let AppendError::Server(server_err) = err else {
        panic!("expected plain ServerError, got {err:?}");
    };
    assert_eq!(server_err.status, http::StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(server_err.code, None);
    assert_eq!(server_err.message, r#"["server_draining","maintenance"]"#);
    assert!(server_err.is_retryable());
    assert!(!server_err.has_no_side_effects());
}

// spec: r1 T3
#[tokio::test]
async fn spec_t3_retry_backoff_delivers_bounded_exponential_delay() {
    let attempt_times = Arc::new(Mutex::new(Vec::<std::time::Instant>::new()));
    let server = MockH2Server::start({
        let attempt_times = attempt_times.clone();
        move |_conn_id, _req, respond| {
            let attempt_times = attempt_times.clone();
            async move {
                let n = {
                    let mut times = attempt_times.lock().unwrap();
                    times.push(std::time::Instant::now());
                    times.len()
                };
                if n < 3 {
                    send_json(respond, 503, r#"{"code":"unavailable","message":"busy"}"#);
                } else {
                    send_tail_json(respond, 200, 0, 0);
                }
            }
        }
    })
    .await;

    let retry = RetryConfig::new()
        .with_max_attempts(3)
        .with_min_base_delay(Duration::from_millis(40))
        .with_max_base_delay(Duration::from_millis(200));
    server.stream(retry).check_tail().await.unwrap();

    let times = attempt_times.lock().unwrap().clone();
    assert_eq!(times.len(), 3);
    let d1 = times[1].duration_since(times[0]);
    let d2 = times[2].duration_since(times[1]);
    // Full-base + [0, base] jitter: delay 1 in [40ms, 80ms], delay 2 in [80ms, 160ms] (with CI
    // scheduling slack on upper bound).
    assert!(d1 >= Duration::from_millis(35), "delay 1 too short: {d1:?}");
    assert!(d2 >= Duration::from_millis(70), "delay 2 too short: {d2:?}");
}

// spec: r1 A4c, A8c, A9, C12, E6
#[tokio::test]
async fn producer_client_close_during_cut_or_reserve_wait_reports_aborted() {
    let (basin_name, stream_name) = test_basin_and_stream();

    let server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(s2s) = S2sResponder::open(respond) else {
            return;
        };
        let _keep = (req, s2s);
        std::future::pending::<()>().await;
    })
    .await;

    // 1. Concurrent client.close() + producer.close() with linger = 0 (exercises client.close()
    //    racing right after Producer::submit).
    for _ in 0..8 {
        let s2 = server.client(no_retry_config());
        let stream = s2.basin(basin_name.clone()).stream(stream_name.clone());
        let producer = stream
            .producer(ProducerConfig::new().with_linger(Duration::ZERO))
            .expect("open producer");
        let ticket = producer
            .submit(AppendRecord::new("r"))
            .await
            .expect("submit record");
        s2.close();

        let close_err = tokio::time::timeout(Duration::from_secs(1), producer.close())
            .await
            .expect("producer close must resolve promptly")
            .unwrap_err();
        assert_eq!(err_kind(&close_err), "Aborted");

        let ticket_err = tokio::time::timeout(Duration::from_secs(1), ticket)
            .await
            .expect("ticket must resolve promptly")
            .unwrap_err();
        assert!(
            matches!(
                err_kind(&ticket_err).as_str(),
                "Aborted" | "SessionClosed(Aborted)"
            ),
            "ticket must report Aborted or SessionClosed(Aborted), got {ticket_err:?}"
        );
    }

    // 2. Producer::reserve() blocked on capacity while owned session is idle (only a partial batch
    //    is buffered) and client.close() fires -> reserve() MUST return SessionClosed(Aborted),
    //    never SessionClosed(None)!
    let s2 = server.client(no_retry_config());
    let stream = s2.basin(basin_name).stream(stream_name);
    let max_unacked = 1024 * 1024usize;
    let producer = stream
        .producer(
            ProducerConfig::new()
                .with_max_unacked_bytes(max_unacked)
                .with_max_batch_bytes(512 * 1024)
                .with_linger(Duration::from_secs(60)),
        )
        .expect("open producer");

    // Fill almost all capacity with a single partial batch (not full, so owned session stays idle)
    // and reserve the remaining slack so the next reserve() blocks.
    let fill = producer
        .submit(AppendRecord::new(vec![b'a'; 500 * 1024]))
        .await
        .expect("submit partial record");
    let hold_permit = producer
        .reserve(500 * 1024)
        .await
        .expect("reserve remaining capacity");

    let mut blocked_reserve = Box::pin(producer.reserve(100 * 1024));
    assert!(futures_util::poll!(blocked_reserve.as_mut()).is_pending());

    s2.close();

    let reserve_err = tokio::time::timeout(Duration::from_secs(1), blocked_reserve)
        .await
        .expect("blocked reserve must wake promptly")
        .unwrap_err();
    assert_eq!(err_kind(&reserve_err), "SessionClosed(Aborted)");

    drop(hold_permit);
    let fill_err = tokio::time::timeout(Duration::from_secs(1), fill)
        .await
        .expect("fill ticket must resolve")
        .unwrap_err();
    assert!(
        matches!(
            err_kind(&fill_err).as_str(),
            "Aborted" | "SessionClosed(Aborted)"
        ),
        "{fill_err:?}"
    );
    assert_eq!(err_kind(&producer.close().await.unwrap_err()), "Aborted");
}

#[test]
fn public_error_fixture_constructors_preserve_predicates_and_upcasts() {
    use s2_sdk::{
        error::{
            AbortedError, ClientClosedError, ConnectError, ConnectionLostError, ErrorCode,
            FencingTokenMismatchError, IndefiniteAppendError, ProtocolError, ReadUnwrittenError,
            SeqNumMismatchError, ServerError, SessionClosedError, StatusCode, TimeoutError,
            ValidationError,
        },
        types::StreamPosition,
    };

    // 1. Typed 412/416 server errors attach default HTTP status ServerErrors and preserve
    //    predicates across enum conversions.
    let tail = StreamPosition::new(10, 1_700_000_000_000);
    let unwritten = ReadUnwrittenError::new(tail);
    assert_eq!(unwritten.tail, tail);
    assert_eq!(
        unwritten.server_error().status,
        StatusCode::RANGE_NOT_SATISFIABLE
    );
    assert!(unwritten.server_error().has_no_side_effects());
    let read_unwritten: ReadError = unwritten.into();
    assert!(!read_unwritten.is_retryable() && read_unwritten.has_no_side_effects());
    assert_eq!(
        read_unwritten.server_error().unwrap().status,
        StatusCode::RANGE_NOT_SATISFIABLE
    );
    let s2_unwritten = S2Error::from(read_unwritten);
    assert!(!s2_unwritten.is_retryable() && s2_unwritten.has_no_side_effects());
    assert_eq!(
        s2_unwritten.server_error().unwrap().status,
        StatusCode::RANGE_NOT_SATISFIABLE
    );

    let seq_mismatch = SeqNumMismatchError::new(42);
    assert_eq!(seq_mismatch.assignable_seq_num, 42);
    assert_eq!(
        seq_mismatch.server_error().status,
        StatusCode::PRECONDITION_FAILED
    );
    let append_seq: AppendError = seq_mismatch.into();
    assert!(!append_seq.is_retryable() && append_seq.has_no_side_effects());
    assert_eq!(
        append_seq.server_error().unwrap().status,
        StatusCode::PRECONDITION_FAILED
    );
    let s2_seq = S2Error::from(append_seq);
    assert!(!s2_seq.is_retryable() && s2_seq.has_no_side_effects());

    let fence_mismatch = FencingTokenMismatchError::new("tok-1".parse().unwrap());
    assert_eq!(&*fence_mismatch.current_fencing_token, "tok-1");
    assert_eq!(
        fence_mismatch.server_error().status,
        StatusCode::PRECONDITION_FAILED
    );
    let sess_fence: AppendError = fence_mismatch.into();
    assert!(!sess_fence.is_retryable() && sess_fence.has_no_side_effects());
    let s2_fence = S2Error::from(sess_fence);
    assert!(!s2_fence.is_retryable() && s2_fence.has_no_side_effects());
    assert_eq!(
        s2_fence.server_error().unwrap().status,
        StatusCode::PRECONDITION_FAILED
    );

    // 2. Leaf SDK errors: predicates and read-only upcasts.
    let validation = S2Error::from(ValidationError::new("bad input"));
    assert!(!validation.is_retryable() && validation.has_no_side_effects());

    let connect = RequestError::from(ConnectError::new("dns failed"));
    assert!(connect.is_retryable() && connect.has_no_side_effects());
    let s2_connect = S2Error::from(connect);
    assert!(s2_connect.is_retryable() && s2_connect.has_no_side_effects());

    let lost_indef = ConnectionLostError::new("reset");
    assert!(lost_indef.is_retryable() && !lost_indef.has_no_side_effects());
    assert!(!AppendError::from(lost_indef.clone()).has_no_side_effects());
    assert!(ReadError::from(lost_indef.clone()).has_no_side_effects());
    assert!(S2Error::from(ReadError::from(lost_indef)).has_no_side_effects());

    let lost_def = ConnectionLostError::new("refused").with_no_side_effects(true);
    assert!(lost_def.is_retryable() && lost_def.has_no_side_effects());
    assert!(AppendError::from(lost_def).has_no_side_effects());

    let timeout = TimeoutError::new("ack timeout");
    assert!(timeout.is_retryable() && !timeout.has_no_side_effects());
    assert!(!AppendError::from(timeout.clone()).has_no_side_effects());
    assert!(S2Error::from(ReadError::from(timeout)).has_no_side_effects());

    let proto_indef = ProtocolError::new("bad frame");
    assert!(!proto_indef.is_retryable() && !proto_indef.has_no_side_effects());
    assert!(S2Error::from(ReadError::from(proto_indef.clone())).has_no_side_effects());
    assert!(!AppendError::from(proto_indef).has_no_side_effects());

    let closed = ClientClosedError::new();
    let closed_default = ClientClosedError::default();
    assert_eq!(closed.to_string(), closed_default.to_string());
    let s2_closed = S2Error::from(closed);
    assert!(!s2_closed.is_retryable() && s2_closed.has_no_side_effects());

    let aborted = AbortedError::new("client closed");
    assert!(!aborted.is_retryable() && !aborted.has_no_side_effects());
    assert!(!AppendError::from(aborted.clone()).has_no_side_effects());
    assert!(S2Error::from(ReadError::from(aborted)).has_no_side_effects());

    // 3. Wrappers preserve source(), predicates, and nested upcasts.
    let rate_limited = AppendError::from(
        ServerError::new(StatusCode::TOO_MANY_REQUESTS, "slow down")
            .with_code(ErrorCode::RateLimited),
    );
    let indef = IndefiniteAppendError::new(rate_limited);
    assert!(indef.is_retryable());
    assert!(!indef.has_no_side_effects());
    assert!(
        indef
            .source()
            .and_then(|s| s.downcast_ref::<AppendError>())
            .is_some()
    );
    let s2_indef: S2Error = indef.into();
    assert!(s2_indef.is_retryable() && !s2_indef.has_no_side_effects());
    assert!(s2_indef.server_error().is_none());

    let clean_closed = SessionClosedError::<AppendError>::new(None);
    assert!(clean_closed.source().is_none());
    let clean_closed_err = AppendError::from(clean_closed);
    assert!(!clean_closed_err.is_retryable() && clean_closed_err.has_no_side_effects());

    let failed_closed =
        SessionClosedError::new(Some(AppendError::Timeout(TimeoutError::new("ack timeout"))));
    assert!(
        failed_closed
            .source()
            .and_then(|s| s.downcast_ref::<AppendError>())
            .is_some()
    );
    let failed_closed_err = AppendError::from(failed_closed);
    assert!(!failed_closed_err.is_retryable() && failed_closed_err.has_no_side_effects());
    assert!(
        !failed_closed_err
            .session_failure()
            .unwrap()
            .has_no_side_effects()
    );
    let s2_failed_closed: S2Error = failed_closed_err.into();
    assert!(!s2_failed_closed.is_retryable() && s2_failed_closed.has_no_side_effects());
    assert!(
        !s2_failed_closed
            .session_failure()
            .unwrap()
            .has_no_side_effects()
    );
}

#[tokio::test]
async fn with_retry_overrides_pool_sharing_and_validation() {
    use s2_api::v1::stream::proto::AppendAck as ProtoAppendAck;

    let (basin_name, stream_name) = test_basin_and_stream();

    // 1. Validation: min_base_delay > max_base_delay and max_attempts == 0 fail with
    //    ValidationError on S2, S2Basin, and S2Stream.
    let bad_retry = RetryConfig::new()
        .with_min_base_delay(Duration::from_millis(50))
        .with_max_base_delay(Duration::from_millis(10));
    let zero_attempts = RetryConfig::new().with_max_attempts(0);
    let dummy_server = MockH2Server::from_responses([CannedResponse::new(200, "{}")]).await;
    let dummy_s2 = dummy_server.client(no_retry_config());
    let dummy_basin = dummy_s2.basin(basin_name.clone());
    let dummy_stream = dummy_basin.stream(stream_name.clone());
    assert!(dummy_s2.clone().with_retry(bad_retry.clone()).is_err());
    assert!(dummy_basin.clone().with_retry(bad_retry.clone()).is_err());
    assert!(dummy_stream.clone().with_retry(bad_retry).is_err());
    assert!(dummy_s2.clone().with_retry(zero_attempts.clone()).is_err());
    assert!(
        dummy_basin
            .clone()
            .with_retry(zero_attempts.clone())
            .is_err()
    );
    assert!(dummy_stream.with_retry(zero_attempts).is_err());

    // 2. Unary op + backoff + sibling isolation + single shared HTTP/2 connection pool.
    let tail_calls = Arc::new(AtomicUsize::new(0));
    let append_calls = Arc::new(AtomicUsize::new(0));
    let read_sess_calls = Arc::new(AtomicUsize::new(0));
    let append_sess_calls = Arc::new(AtomicUsize::new(0));
    let hold_read_gate = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let tail_calls = tail_calls.clone();
        let append_calls = append_calls.clone();
        let read_sess_calls = read_sess_calls.clone();
        let append_sess_calls = append_sess_calls.clone();
        let hold_read_gate = hold_read_gate.clone();
        move |_conn_id, req, mut respond| {
            let tail_calls = tail_calls.clone();
            let append_calls = append_calls.clone();
            let read_sess_calls = read_sess_calls.clone();
            let append_sess_calls = append_sess_calls.clone();
            let hold_read_gate = hold_read_gate.clone();
            async move {
                let path = req.uri().path().to_owned();
                let is_s2s = req
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.starts_with("s2s/"));
                let method = req.method().clone();
                if path.ends_with("/tail") {
                    let _ = drain_body(&mut req.into_body()).await;
                    let n = tail_calls.fetch_add(1, Ordering::SeqCst);
                    // Fail attempts 0, 1, and 3; succeed on 2 and 4+.
                    if matches!(n, 0 | 1 | 3) {
                        send_json(
                            respond,
                            503,
                            r#"{"code":"unavailable","message":"retry me"}"#,
                        );
                    } else {
                        send_json(respond, 200, r#"{"tail":{"seq_num":7,"timestamp":1000}}"#);
                    }
                    return;
                }
                if method == http::Method::POST && !is_s2s {
                    // Unary append: drain request body so it is classified as sent (indefinite),
                    // then fail attempts 0 and 2 with 503 and succeed on 1 and 3.
                    let _ = drain_body(&mut req.into_body()).await;
                    let n = append_calls.fetch_add(1, Ordering::SeqCst);
                    if n == 0 || n == 2 {
                        send_json(
                            respond,
                            503,
                            r#"{"code":"unavailable","message":"indefinite"}"#,
                        );
                    } else {
                        let ack = ProtoAppendAck {
                            start: Some(ProtoStreamPosition {
                                seq_num: 0,
                                timestamp: 1000,
                            }),
                            end: Some(ProtoStreamPosition {
                                seq_num: 1,
                                timestamp: 1000,
                            }),
                            tail: Some(ProtoStreamPosition {
                                seq_num: 1,
                                timestamp: 1000,
                            }),
                        }
                        .encode_to_vec();
                        let resp = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/protobuf")
                            .body(())
                            .unwrap();
                        if let Ok(mut s) = respond.send_response(resp, false) {
                            let _ = s.send_data(Bytes::from(ack), true);
                        }
                    }
                    return;
                }
                if method == http::Method::POST && is_s2s {
                    // AppendSession / Producer: fail first request for each pair with 503, succeed
                    // on the next.
                    let n = append_sess_calls.fetch_add(1, Ordering::SeqCst);
                    if n.is_multiple_of(2) {
                        send_json(
                            respond,
                            503,
                            r#"{"code":"unavailable","message":"retry session"}"#,
                        );
                    } else if let Some(mut s2s) = S2sResponder::open(respond) {
                        let mut body = req.into_body();
                        let mut buf = BytesMut::new();
                        if read_one_s2s_frame(&mut body, &mut buf, true)
                            .await
                            .is_some()
                        {
                            s2s.send_ack(0, 1, false, true);
                        }
                    }
                    return;
                }
                if method == http::Method::GET && is_s2s {
                    let n = read_sess_calls.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        send_json(
                            respond,
                            503,
                            r#"{"code":"unavailable","message":"retry read"}"#,
                        );
                    } else if n == 1 {
                        if let Some(mut s2s) = S2sResponder::open(respond) {
                            s2s.send_regular(&proto_read_batch(0, 1), false, true);
                        }
                    } else if let Some(mut s2s) = S2sResponder::open(respond) {
                        // Hold open at seq 0 until test triggers client.close() (C12 check).
                        s2s.send_regular(&proto_heartbeat(0), false, false);
                        hold_read_gate.notified().await;
                    }
                }
            }
        }
    })
    .await;

    // Base S2 has max_attempts = 1 and AppendRetryPolicy::NoSideEffects.
    let base_retry = RetryConfig::new()
        .with_max_attempts(1)
        .with_min_base_delay(Duration::from_millis(1))
        .with_max_base_delay(Duration::from_millis(1))
        .with_append_retry_policy(AppendRetryPolicy::NoSideEffects);
    let base_s2 = server.client(base_retry);
    let patient_retry = RetryConfig::new()
        .with_max_attempts(3)
        .with_min_base_delay(Duration::from_millis(15))
        .with_max_base_delay(Duration::from_millis(15))
        .with_append_retry_policy(AppendRetryPolicy::All);

    // Derived S2 with patient retries succeeds on check_tail after two 503s (with >= 30ms backoff).
    let patient_s2 = base_s2.clone().with_retry(patient_retry).unwrap();
    let t0 = std::time::Instant::now();
    let tail = patient_s2
        .basin(basin_name.clone())
        .stream(stream_name.clone())
        .check_tail()
        .await
        .unwrap();
    assert_eq!(tail.seq_num, 7);
    assert!(
        t0.elapsed() >= Duration::from_millis(25),
        "expected backoff delay from overridden min_base_delay=15ms, got {:?}",
        t0.elapsed()
    );

    // Sibling original base_s2 still has max_attempts=1 and fails on attempt 1 (call #3 -> 503).
    assert!(
        base_s2
            .basin(basin_name.clone())
            .stream(stream_name.clone())
            .check_tail()
            .await
            .is_err()
    );

    // 3. Unary append() honors overridden append_retry_policy on S2Stream::with_retry.
    let base_stream = base_s2
        .basin(basin_name.clone())
        .stream(stream_name.clone());
    let no_side_effects_3 = RetryConfig::new()
        .with_max_attempts(3)
        .with_min_base_delay(Duration::from_millis(1))
        .with_max_base_delay(Duration::from_millis(1))
        .with_append_retry_policy(AppendRetryPolicy::NoSideEffects);
    let all_3 = no_side_effects_3
        .clone()
        .with_append_retry_policy(AppendRetryPolicy::All);
    // Call #0 -> 503 (body sent = indefinite): NoSideEffects must NOT retry.
    let nse_stream = base_stream.clone().with_retry(no_side_effects_3).unwrap();
    assert!(nse_stream.append(AppendRecord::new("a")).await.is_err());
    assert_eq!(append_calls.load(Ordering::SeqCst), 1);
    // Call #1 succeeds? Wait: call #1 is success, call #2 -> 503 then call #3 succeeds.
    // Let's consume call #1 with base_stream, then verify all_3 retries call #2 -> #3.
    base_stream.append(AppendRecord::new("b")).await.unwrap();
    let all_stream = base_stream.clone().with_retry(all_3.clone()).unwrap();
    all_stream.append(AppendRecord::new("c")).await.unwrap();
    assert_eq!(append_calls.load(Ordering::SeqCst), 4);

    // 4. AppendSession & Producer inherit S2Basin::with_retry.
    let patient_basin = base_s2.basin(basin_name.clone()).with_retry(all_3).unwrap();
    let sess = patient_basin
        .stream(stream_name.clone())
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let st = sess.submit(AppendRecord::new("s")).await.unwrap();
    assert_eq!(st.await.unwrap().end.seq_num, 1);
    sess.close().await.unwrap();

    let prod = patient_basin
        .stream(stream_name.clone())
        .producer(ProducerConfig::new().with_linger(Duration::ZERO))
        .unwrap();
    let pt = prod.submit(AppendRecord::new("p")).await.unwrap();
    assert_eq!(pt.await.unwrap().seq_num, 0);
    prod.close().await.unwrap();

    // 5. ReadSession inherits S2Stream::with_retry.
    let mut rs = all_stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
        .unwrap();
    assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 0);
    assert!(rs.next().await.is_none());

    // 6. All requests across base & derived handles shared the single pooled HTTP/2 connection!
    assert_eq!(
        server.connection_count(),
        1,
        "derived with_retry handles must share the underlying HTTP/2 connection pool"
    );

    // 7. Closing base_s2 immediately aborts derived handles and their active sessions (C12/R9d).
    //    Per R7c/R8a, an already-caught-up session preserves `is_caught_up == true` and
    //    `until_caught_up()` ends cleanly while normal iteration still fails with `AbortedError`;
    //    an open, non-caught-up session fails both `until_caught_up()` and `next()` with
    //    `AbortedError`.
    let mut live_rs = all_stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), live_rs.until_caught_up().next())
            .await
            .expect("read session must catch up via until_caught_up")
            .is_none()
    );
    assert!(live_rs.is_caught_up());

    let mut pending_rs = all_stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();
    assert!(!pending_rs.is_caught_up());

    base_s2.close();
    assert!(
        live_rs.is_caught_up(),
        "R7c/R9d: aborting an already-caught-up session preserves is_caught_up"
    );
    assert!(
        live_rs.until_caught_up().next().await.is_none(),
        "R8a: until_caught_up on already-caught-up session ends cleanly even with pending abort"
    );
    let abort_err = live_rs.next().await.unwrap().unwrap_err();
    assert!(
        matches!(abort_err, ReadError::Aborted(_)),
        "expected AbortedError on derived session after base S2::close(), got {abort_err:?}"
    );
    assert!(live_rs.is_caught_up());
    assert!(matches!(
        pending_rs.until_caught_up().next().await,
        Some(Err(ReadError::Aborted(_)))
    ));
    assert!(matches!(
        all_stream.check_tail().await,
        Err(ReadError::ClientClosed(_))
    ));
    hold_read_gate.notify_waiters();
}

// spec: r1 C12, C13, C14, L3
#[tokio::test]
async fn spec_c14_with_access_token_shares_pool_lifecycle_and_isolates_tokens() {
    use s2_sdk::types::{
        BasinMetricSet, ListStreamsInput, RetentionPolicy, StreamConfig, StreamMetricSet,
    };

    #[derive(Debug, PartialEq, Eq)]
    struct SeenRequest {
        method: String,
        path: String,
        auth: String,
        encryption_key: Option<String>,
        stream_config: Option<String>,
    }

    let (basin_name, stream_name) = test_basin_and_stream();
    let seen: Arc<Mutex<Vec<SeenRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_srv = seen.clone();
    let hold_read_gate = Arc::new(tokio::sync::Notify::new());
    let hold_read_gate_srv = hold_read_gate.clone();

    let server = MockH2Server::start(move |_conn_id, req, respond| {
        let seen = seen_srv.clone();
        let hold_read_gate = hold_read_gate_srv.clone();
        async move {
            let method = req.method().as_str().to_string();
            let path = req.uri().path().to_string();
            let auth = header_str(&req, "authorization").unwrap_or("").to_string();
            let encryption_key = header_str(&req, "s2-encryption-key").map(str::to_owned);
            let stream_config = header_str(&req, "s2-stream-config").map(str::to_owned);
            let is_s2s = header_str(&req, "content-type") == Some("s2s/proto");
            seen.lock().unwrap().push(SeenRequest {
                method: method.clone(),
                path: path.clone(),
                auth: auth.clone(),
                encryption_key,
                stream_config,
            });

            if path == "/v1/basins" {
                send_json(respond, 200, r#"{"basins":[],"has_more":false}"#);
            } else if path == "/v1/streams" {
                send_json(respond, 200, r#"{"streams":[],"has_more":false}"#);
            } else if path.starts_with("/v1/metrics/") {
                send_json(respond, 200, r#"{"values":[]}"#);
            } else if path.ends_with("/records/tail") {
                send_json(respond, 200, r#"{"tail":{"seq_num":42,"timestamp":1000}}"#);
            } else if path.ends_with("/records") && is_s2s && method == "GET" {
                if let Some(mut s2s) = S2sResponder::open(respond) {
                    if auth == "Bearer test-token" {
                        s2s.send_regular(&proto_read_batch(0, 1), false, false);
                        hold_read_gate.notified().await;
                        s2s.send_regular(&proto_read_batch(1, 2), false, true);
                    } else {
                        s2s.send_regular(&proto_read_batch(0, 1), false, true);
                    }
                }
            } else if path.ends_with("/records") && is_s2s && method == "POST" {
                if let Some(mut s2s) = S2sResponder::open(respond) {
                    let mut body = req.into_body();
                    while let Some(chunk) = body.data().await {
                        if let Ok(bytes) = chunk {
                            let _ = body.flow_control().release_capacity(bytes.len());
                            if !bytes.is_empty() {
                                s2s.send_regular(&proto_append_ack(0, 1), false, true);
                                break;
                            }
                        }
                    }
                }
            } else if path.ends_with("/records") && method == "POST" {
                let mut body = req.into_body();
                while let Some(chunk) = body.data().await {
                    if let Ok(bytes) = chunk {
                        let _ = body.flow_control().release_capacity(bytes.len());
                    }
                }
                send_proto(respond, proto_append_ack(0, 1));
            } else {
                send_json(respond, 404, r#"{"code":"not_found","message":"nope"}"#);
            }
        }
    })
    .await;

    let base_s2 = server.client(RetryConfig::new().with_max_attempts(1));
    let base_basin = base_s2.basin(basin_name.clone());
    let enc_key_1 = EncryptionKey::from_bytes(&[1u8; 32]).unwrap();
    let enc_key_2 = EncryptionKey::from_bytes(&[2u8; 32]).unwrap();
    let enc_hdr_1 = base64ct::Base64::encode_string(&[1u8; 32]);
    let enc_hdr_2 = base64ct::Base64::encode_string(&[2u8; 32]);
    let stream_cfg = StreamConfig::new().with_retention_policy(RetentionPolicy::Infinite);
    let expected_cfg = Some(
        r#"{"storage_class":null,"retention_policy":{"infinite":{}},"timestamping":null,"delete_on_empty":null}"#
            .to_string(),
    );
    let metric_start = Timestamp::from_second(1_700_000_000).unwrap();
    let metric_end = Timestamp::from_second(1_700_003_600).unwrap();

    let configured_stream = base_basin
        .stream(stream_name.clone())
        .with_encryption_key(enc_key_1)
        .with_stream_config(stream_cfg)
        .unwrap();

    // Invalid tokens fail immediately on all three handle levels with operation context and L3
    // redaction (never echoing the rejected token).
    let secret = "SECRET-BAD-TOKEN";
    for bad in [
        "",
        &format!("{secret}\n"),
        &format!("{secret}\r"),
        &format!("{secret}\0"),
    ] {
        let s2_err = base_s2.with_access_token(bad).unwrap_err();
        let basin_err = base_basin.with_access_token(bad).unwrap_err();
        let stream_err = configured_stream.with_access_token(bad).unwrap_err();
        assert!(s2_err.to_string().contains("S2::with_access_token"));
        assert!(basin_err.to_string().contains("S2Basin::with_access_token"));
        assert!(
            stream_err
                .to_string()
                .contains("S2Stream::with_access_token")
        );
        for err in [&s2_err, &basin_err, &stream_err] {
            assert!(!err.to_string().contains(secret));
        }
    }

    // Open a read session BEFORE deriving token-overridden handles to verify it keeps its token.
    let mut held_rs = configured_stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(2))
        .unwrap();
    assert_eq!(held_rs.next().await.unwrap().unwrap().seq_num, 0);

    let derived_s2 = base_s2.with_access_token("derived-client-token").unwrap();
    let derived_basin = base_basin.with_access_token("derived-basin-token").unwrap();
    let derived_stream = configured_stream
        .with_access_token("derived-stream-token")
        .unwrap();
    let chained_stream = derived_stream.with_encryption_key(enc_key_2);

    // L3: Debug formatting must not leak overridden tokens.
    assert!(!format!("{derived_s2:?}").contains("derived-client-token"));
    assert!(!format!("{derived_basin:?}").contains("derived-basin-token"));
    assert!(!format!("{derived_stream:?}").contains("derived-stream-token"));

    base_s2.list_basins(ListBasinsInput::new()).await.unwrap();
    derived_s2
        .list_basins(ListBasinsInput::new())
        .await
        .unwrap();
    derived_basin
        .list_streams(ListStreamsInput::new())
        .await
        .unwrap();
    derived_basin
        .get_metrics(BasinMetricSet::Storage(metric_start..metric_end))
        .await
        .unwrap();
    assert_eq!(
        derived_basin
            .stream(stream_name.clone())
            .check_tail()
            .await
            .unwrap()
            .seq_num,
        42
    );
    assert_eq!(derived_stream.check_tail().await.unwrap().seq_num, 42);
    derived_stream
        .get_metrics(StreamMetricSet::Storage(metric_start..metric_end))
        .await
        .unwrap();
    derived_stream.append(sample_append_input()).await.unwrap();
    chained_stream.append(sample_append_input()).await.unwrap();

    let mut derived_rs = derived_stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
        .unwrap();
    assert_eq!(derived_rs.next().await.unwrap().unwrap().seq_num, 0);
    assert!(derived_rs.next().await.is_none());

    let derived_as = derived_stream
        .append_session(AppendSessionConfig::new())
        .unwrap();
    derived_as
        .submit(sample_append_input())
        .await
        .unwrap()
        .await
        .unwrap();
    derived_as.close().await.unwrap();

    // Parent handle still uses its original token; already-opened session finishes cleanly.
    assert_eq!(configured_stream.check_tail().await.unwrap().seq_num, 42);
    hold_read_gate.notify_one();
    assert_eq!(held_rs.next().await.unwrap().unwrap().seq_num, 1);
    assert!(held_rs.next().await.is_none());

    let records_path = format!("/v1/streams/{stream_name}/records");
    let tail_path = format!("/v1/streams/{stream_name}/records/tail");
    let basin_metrics_path = format!("/v1/metrics/{basin_name}");
    let stream_metrics_path = format!("/v1/metrics/{basin_name}/{stream_name}");

    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            SeenRequest {
                method: "GET".to_string(),
                path: records_path.clone(),
                auth: "Bearer test-token".to_string(),
                encryption_key: Some(enc_hdr_1.clone()),
                stream_config: expected_cfg.clone(),
            },
            SeenRequest {
                method: "GET".to_string(),
                path: "/v1/basins".to_string(),
                auth: "Bearer test-token".to_string(),
                encryption_key: None,
                stream_config: None,
            },
            SeenRequest {
                method: "GET".to_string(),
                path: "/v1/basins".to_string(),
                auth: "Bearer derived-client-token".to_string(),
                encryption_key: None,
                stream_config: None,
            },
            SeenRequest {
                method: "GET".to_string(),
                path: "/v1/streams".to_string(),
                auth: "Bearer derived-basin-token".to_string(),
                encryption_key: None,
                stream_config: None,
            },
            SeenRequest {
                method: "GET".to_string(),
                path: basin_metrics_path,
                auth: "Bearer derived-basin-token".to_string(),
                encryption_key: None,
                stream_config: None,
            },
            SeenRequest {
                method: "GET".to_string(),
                path: tail_path.clone(),
                auth: "Bearer derived-basin-token".to_string(),
                encryption_key: None,
                stream_config: None,
            },
            SeenRequest {
                method: "GET".to_string(),
                path: tail_path.clone(),
                auth: "Bearer derived-stream-token".to_string(),
                encryption_key: None,
                stream_config: expected_cfg.clone(),
            },
            SeenRequest {
                method: "GET".to_string(),
                path: stream_metrics_path,
                auth: "Bearer derived-stream-token".to_string(),
                encryption_key: None,
                stream_config: None,
            },
            SeenRequest {
                method: "POST".to_string(),
                path: records_path.clone(),
                auth: "Bearer derived-stream-token".to_string(),
                encryption_key: Some(enc_hdr_1.clone()),
                stream_config: expected_cfg.clone(),
            },
            SeenRequest {
                method: "POST".to_string(),
                path: records_path.clone(),
                auth: "Bearer derived-stream-token".to_string(),
                encryption_key: Some(enc_hdr_2),
                stream_config: expected_cfg.clone(),
            },
            SeenRequest {
                method: "GET".to_string(),
                path: records_path.clone(),
                auth: "Bearer derived-stream-token".to_string(),
                encryption_key: Some(enc_hdr_1.clone()),
                stream_config: expected_cfg.clone(),
            },
            SeenRequest {
                method: "POST".to_string(),
                path: records_path,
                auth: "Bearer derived-stream-token".to_string(),
                encryption_key: Some(enc_hdr_1),
                stream_config: expected_cfg.clone(),
            },
            SeenRequest {
                method: "GET".to_string(),
                path: tail_path,
                auth: "Bearer test-token".to_string(),
                encryption_key: None,
                stream_config: expected_cfg,
            },
        ]
    );
    assert_eq!(server.connection_count(), 1);

    // Shared close lifecycle: closing a derived client closes parent and all derived handles.
    derived_s2.close();
    assert!(matches!(
        base_s2.list_basins(ListBasinsInput::new()).await,
        Err(RequestError::ClientClosed(_))
    ));
    assert!(matches!(
        derived_basin.list_streams(ListStreamsInput::new()).await,
        Err(RequestError::ClientClosed(_))
    ));
    assert!(matches!(
        derived_stream.check_tail().await,
        Err(ReadError::ClientClosed(_))
    ));
    assert!(matches!(
        derived_stream.append_session(AppendSessionConfig::new()),
        Err(AppendError::ClientClosed(_))
    ));
}

// spec: r1 C13b
#[tokio::test]
async fn spec_c13b_draining_buffered_data_does_not_postpone_keepalive_ping() {
    let (basin_name, stream_name) = test_basin_and_stream();
    let burst: Vec<Bytes> = (0u64..3)
        .map(|seq| encode_s2s_regular_frame(&proto_read_batch(seq, 3), false))
        .collect();
    let mut peer = RawH2KeepalivePeer::start(burst).await;
    let client = peer.client();
    let stream = client.basin(basin_name).stream(stream_name);
    let mut rs = stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();

    // Pull record 0 so the HTTP/2 request opens and all 3 DATA frames arrive in h2's buffer.
    assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 0);
    peer.wait_synced("client must read all 3 burst DATA frames and ACK sync PING")
        .await;

    // Wire is now completely silent. Advance 15s, dequeue buffered record 1 (must NOT postpone
    // keep-alive!), then advance 7s more (22s total wire silence, only 7s since dequeue).
    advance_virtual_time(Duration::from_secs(15)).await;
    assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 1);

    advance_virtual_time(Duration::from_secs(7)).await;
    peer.wait_ping("C13b: draining buffered DATA must not postpone keep-alive PING past 20s")
        .await;

    drop(rs);
    client.close();
}

// spec: r1 C12
#[tokio::test]
async fn spec_c12_close_closes_live_and_handshaking_sockets() {
    use std::io::Read as _;

    async fn assert_close_tears_down_socket(scheme: &str) {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = std_listener.local_addr().unwrap();
        let (first_byte_tx, first_byte_rx) = tokio::sync::oneshot::channel::<()>();
        let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
        // Waiting for at least 1 client byte (HTTP/2 connection preface or TLS ClientHello)
        // deterministically proves the connection is live/handshaking without sleeps.
        let server_thread = std::thread::spawn(move || {
            let (mut sock, _) = std_listener.accept().unwrap();
            let mut first_byte_tx = Some(first_byte_tx);
            let mut buf = [0u8; 512];
            loop {
                match sock.read(&mut buf) {
                    Ok(0) | Err(_) => {
                        let _ = eof_tx.send(());
                        break;
                    }
                    Ok(_) => {
                        if let Some(tx) = first_byte_tx.take() {
                            let _ = tx.send(());
                        }
                    }
                }
            }
        });

        let mut cfg = S2Config::new("test-token")
            .with_endpoints(S2Endpoints::single(format!("{scheme}://{addr}")).unwrap())
            .with_connection_timeout(Duration::from_secs(30))
            .with_retry(no_retry_config());
        if scheme == "https" {
            cfg = cfg.with_tls(
                s2_sdk::types::TlsConfig::new().with_insecure_skip_cert_verification(true),
            );
        }
        let client = S2::new(cfg).unwrap();
        let (basin_name, stream_name) = test_basin_and_stream();
        let stream = client.basin(basin_name).stream(stream_name);
        let req = tokio::spawn(async move { stream.check_tail().await });
        tokio::time::timeout(Duration::from_secs(2), first_byte_rx)
            .await
            .unwrap_or_else(|_| panic!("client must send initial {scheme} handshake bytes"))
            .unwrap();

        let close_start = std::time::Instant::now();
        client.close();
        assert!(
            close_start.elapsed() < Duration::from_millis(200),
            "C12: S2::close() must return without waiting on network I/O"
        );

        let err = tokio::time::timeout(Duration::from_secs(1), req)
            .await
            .expect("in-flight unary call must settle on S2::close()")
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(err, ReadError::Aborted(_)),
            "C12: in-flight call must fail with AbortedError, got {err:?}"
        );
        tokio::time::timeout(Duration::from_secs(1), eof_rx)
            .await
            .unwrap_or_else(|_| panic!("C12: S2::close() must close {scheme} socket promptly"))
            .unwrap();

        let _ = server_thread.join();
    }

    // 1. Live HTTP/2 connection (preface sent on ActivityIo).
    assert_close_tears_down_socket("http").await;
    // 2. Stalled TLS handshake (ClientHello sent inside canceled dial future).
    assert_close_tears_down_socket("https").await;
}

// spec: r1 E3, T9
#[tokio::test]
async fn spec_s2s_non_200_2xx_handshake_fails_with_protocol_error() {
    let server = MockH2Server::start(|_conn_id, _req, mut respond| async move {
        let resp = http::Response::builder().status(204).body(()).unwrap();
        let _ = respond.send_response(resp, true);
    })
    .await;
    let stream = server.stream(no_retry_config());

    // Bounded ReadSession (count=1) receiving 204 No Content must fail with ProtocolError,
    // NOT report a clean empty stop.
    let mut rs = stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
        .unwrap();
    let err = rs
        .next()
        .await
        .expect("204 handshake must yield an error, not clean end")
        .expect_err("204 handshake must fail ReadSession");
    assert!(
        matches!(err, ReadError::Protocol(_)),
        "expected ProtocolError on 204 read session handshake, got {err:?}"
    );

    // AppendSession receiving 204 No Content must also fail with ProtocolError.
    let sess = stream
        .append_session(AppendSessionConfig::default())
        .unwrap();
    let ticket = sess.submit(sample_append_input()).await.unwrap();
    let err = sess
        .close()
        .await
        .expect_err("204 handshake must fail AppendSession");
    assert!(
        matches!(err, AppendError::Protocol(_)),
        "expected ProtocolError on 204 append session handshake, got {err:?}"
    );
    assert!(ticket.await.is_err());
}

// spec: r1 T3
#[tokio::test]
async fn spec_t3_session_handshakes_honor_retry_after_ms_above_max_base_delay() {
    use tokio::time::Instant;

    let retry_cfg = RetryConfig::new()
        .with_max_attempts(3)
        .with_min_base_delay(Duration::from_millis(5))
        .with_max_base_delay(Duration::from_millis(10));

    // 1. ReadSession handshake 429 with retry-after-ms=160 (above max_base_delay=10ms), then
    //    malformed retry-after-ms ignored, then 200 OK.
    let read_times = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let read_server = MockH2Server::start({
        let read_times = read_times.clone();
        move |_conn_id, _req, mut respond| {
            let read_times = read_times.clone();
            async move {
                let attempt = {
                    let mut times = read_times.lock().unwrap();
                    times.push(Instant::now());
                    times.len()
                };
                match attempt {
                    1 => {
                        let resp = http::Response::builder()
                            .status(429)
                            .header("content-type", "application/json")
                            .header("retry-after-ms", "160")
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(
                                Bytes::from_static(
                                    br#"{"code":"rate_limited","message":"slow down"}"#,
                                ),
                                true,
                            );
                        }
                    }
                    2 => {
                        let resp = http::Response::builder()
                            .status(429)
                            .header("content-type", "application/json")
                            .header("retry-after-ms", "bogus")
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(
                                Bytes::from_static(
                                    br#"{"code":"rate_limited","message":"malformed header"}"#,
                                ),
                                true,
                            );
                        }
                    }
                    _ => {
                        if let Some(mut s2s) = S2sResponder::open(respond) {
                            s2s.send_regular(&proto_read_batch(0, 1), false, true);
                        }
                    }
                }
            }
        }
    })
    .await;

    let mut rs = read_server
        .stream(retry_cfg.clone())
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
        .unwrap();
    assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 0);
    assert!(rs.next().await.is_none());
    let times = read_times.lock().unwrap().clone();
    assert_eq!(times.len(), 3);
    let gap1 = times[1].saturating_duration_since(times[0]);
    assert!(
        gap1 >= Duration::from_millis(140),
        "T3: ReadSession handshake must honor retry-after-ms=160 uncapped by max_base_delay, got {gap1:?}"
    );

    // 2. AppendSession handshake 429 with retry-after-ms=160 (above max_base_delay=10ms), then 200
    //    OK with AppendAck.
    let append_times = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let append_server = MockH2Server::start({
        let append_times = append_times.clone();
        move |_conn_id, req, mut respond| {
            let append_times = append_times.clone();
            async move {
                let attempt = {
                    let mut times = append_times.lock().unwrap();
                    times.push(Instant::now());
                    times.len()
                };
                if attempt == 1 {
                    let resp = http::Response::builder()
                        .status(429)
                        .header("content-type", "application/json")
                        .header("retry-after-ms", "160")
                        .body(())
                        .unwrap();
                    if let Ok(mut send) = respond.send_response(resp, false) {
                        let _ = send.send_data(
                            Bytes::from_static(br#"{"code":"rate_limited","message":"slow down"}"#),
                            true,
                        );
                    }
                } else if let Some(mut s2s) = S2sResponder::open(respond) {
                    let mut body = req.into_body();
                    let mut buf = BytesMut::new();
                    let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                    s2s.send_regular(&proto_append_ack(0, 1), false, true);
                }
            }
        }
    })
    .await;

    let sess = append_server
        .stream(retry_cfg)
        .append_session(AppendSessionConfig::default())
        .unwrap();
    let ticket = sess.submit(sample_append_input()).await.unwrap();
    let ack = ticket.await.unwrap();
    assert_eq!(ack.end.seq_num, 1);
    sess.close().await.unwrap();
    let times = append_times.lock().unwrap().clone();
    assert_eq!(times.len(), 2);
    let gap = times[1].saturating_duration_since(times[0]);
    assert!(
        gap >= Duration::from_millis(140),
        "T3: AppendSession handshake must honor retry-after-ms=160 uncapped by max_base_delay, got {gap:?}"
    );
}

// spec: r1 E7, M6, M7
#[tokio::test]
async fn plain_string_list_and_resource_set_validation() {
    use s2_sdk::types::{
        ListAccessTokensInput, ListAllAccessTokensInput, ListAllBasinsInput,
        ListAllNetworkPoliciesInput, ListAllStreamsInput, ListNetworkPoliciesInput,
        ListStreamsInput, ResourceSet,
    };

    let server = MockH2Server::start(|_conn_id, _req, respond| async move {
        send_json(respond, 200, "{}");
    })
    .await;
    let client = server.client(no_retry_config());
    let (basin_name, _stream_name) = test_basin_and_stream();
    let basin = client.basin(basin_name);

    // Plain-string list prefix/start_after and ResourceSet::Prefix fail at call time with E7
    // context and zero HTTP requests.
    let assert_val = |label: &str, err: RequestError, ctx: &str| {
        assert!(
            matches!(err, RequestError::Validation(_)),
            "{label}: {err:?}"
        );
        assert!(err.has_no_side_effects(), "{label}");
        assert!(!err.is_retryable(), "{label}");
        assert!(
            err.to_string().contains(ctx),
            "{label}: missing `{ctx}` in `{err}`"
        );
    };
    assert_val(
        "list_basins prefix",
        client
            .list_basins(ListBasinsInput::new().with_prefix("INVALID"))
            .await
            .unwrap_err(),
        "list_basins",
    );
    assert_val(
        "list_all_basins lazy",
        client
            .list_all_basins(ListAllBasinsInput::new().with_start_after("INVALID"))
            .next()
            .await
            .unwrap()
            .unwrap_err(),
        "list_all_basins",
    );
    assert_val(
        "list_streams prefix",
        basin
            .list_streams(ListStreamsInput::new().with_prefix("bad\0stream"))
            .await
            .unwrap_err(),
        "list_streams (basin=test-basin)",
    );
    assert_val(
        "list_all_streams lazy",
        basin
            .list_all_streams(ListAllStreamsInput::new().with_start_after("bad\0"))
            .next()
            .await
            .unwrap()
            .unwrap_err(),
        "list_all_streams (basin=test-basin)",
    );
    assert_val(
        "list_access_tokens prefix",
        client
            .list_access_tokens(ListAccessTokensInput::new().with_prefix("bad\0tok"))
            .await
            .unwrap_err(),
        "list_access_tokens",
    );
    assert_val(
        "list_all_access_tokens lazy",
        client
            .list_all_access_tokens(ListAllAccessTokensInput::new().with_prefix("bad\0tok"))
            .next()
            .await
            .unwrap()
            .unwrap_err(),
        "list_all_access_tokens",
    );
    assert_val(
        "list_network_policies prefix",
        client
            .list_network_policies(ListNetworkPoliciesInput::new().with_prefix("bad slug!"))
            .await
            .unwrap_err(),
        "list_network_policies",
    );
    assert_val(
        "list_all_network_policies lazy",
        client
            .list_all_network_policies(ListAllNetworkPoliciesInput::new().with_start_after("bad!"))
            .next()
            .await
            .unwrap()
            .unwrap_err(),
        "list_all_network_policies",
    );
    assert_val(
        "issue_access_token ResourceSet::Prefix",
        client
            .issue_access_token(IssueAccessTokenInput::new(
                "tok-1".parse().unwrap(),
                AccessTokenScope::from_ops([Operation::Read])
                    .with_basins(ResourceSet::prefix("INVALID")),
            ))
            .await
            .unwrap_err(),
        "issue_access_token",
    );
    assert_eq!(
        server.request_count(),
        0,
        "validation failures must send zero HTTP requests"
    );
}

#[tokio::test]
async fn handle_ergonomics_from_name_borrow_modifiers_and_read_input() {
    use s2_sdk::types::ReadRetryPolicy;

    let server = MockH2Server::start(|_conn_id, req, respond| async move {
        let path = req.uri().path();
        if path.starts_with("/v1/basins") {
            send_json(
                respond,
                201,
                r#"{"name":"test-basin","created_at":"2026-01-01T00:00:00Z"}"#,
            );
        } else if path.starts_with("/v1/streams") {
            send_json(
                respond,
                201,
                r#"{"name":"test-stream","created_at":"2026-01-01T00:00:00Z"}"#,
            );
        } else {
            send_json(respond, 200, r#"{}"#);
        }
    })
    .await;
    let client = server.client(no_retry_config());
    let (basin_name, stream_name) = test_basin_and_stream();
    let basin = client.basin(basin_name.clone());
    let stream = basin.stream(stream_name.clone());

    // 1. From<BasinName> / From<StreamName> work directly on create_* and ensure_*.
    assert_eq!(
        client.create_basin(basin_name.clone()).await.unwrap().name,
        basin_name
    );
    assert_eq!(
        client
            .ensure_basin(basin_name.clone())
            .await
            .unwrap()
            .inner()
            .name,
        basin_name
    );
    assert_eq!(
        basin.create_stream(stream_name.clone()).await.unwrap().name,
        stream_name
    );
    assert_eq!(
        basin
            .ensure_stream(stream_name.clone())
            .await
            .unwrap()
            .inner()
            .name,
        stream_name
    );

    // 2. `&self` on with_retry and with_encryption_key leaves parent handles usable.
    let retry2 = RetryConfig::new().with_max_attempts(2);
    let _client2 = client.with_retry(retry2.clone()).unwrap();
    let _basin2 = basin.with_retry(retry2.clone()).unwrap();
    let _stream2 = stream.with_retry(retry2).unwrap();
    let key = EncryptionKey::from_bytes(&[7u8; 32]).unwrap();
    let enc_stream = stream.with_encryption_key(key);
    assert!(format!("{enc_stream:?}").contains("has_encryption_key: true"));
    assert!(format!("{enc_stream:?}").contains("has_stream_config: false"));
    assert!(format!("{stream:?}").contains("has_encryption_key: false"));
    let cfg_stream = enc_stream
        .with_stream_config(s2_sdk::types::StreamConfig::new())
        .unwrap();
    assert!(format!("{cfg_stream:?}").contains("has_encryption_key: true"));
    assert!(format!("{cfg_stream:?}").contains("has_stream_config: true"));
    assert!(format!("{enc_stream:?}").contains("has_stream_config: false"));

    // 3. Unified ReadInput builders & ReadRetryPolicy conversions.
    let read_input = ReadInput::new(ReadStart::SeqNum(0))
        .with_count(5)
        .with_clamp(true)
        .with_retry_policy(ReadRetryPolicy::Unbounded);
    assert_eq!(read_input.start(), ReadStart::SeqNum(0));
    assert_eq!(read_input.count(), Some(5));
    assert!(read_input.clamp());
    assert_eq!(read_input.retry_policy(), ReadRetryPolicy::Unbounded);
    let _ = stream.read_session(read_input).unwrap();
    let _ = stream.read_batch_session(ReadStart::TAIL).unwrap();
}

// spec: r1 C1, C2
#[test]
fn public_config_validate_checks_bounds_and_cross_field_constraints() {
    use s2_sdk::{
        batching::BatchingConfig, producer::ProducerConfig, session::AppendSessionConfig,
        types::Http2Config,
    };

    // Valid defaults pass on every config type.
    S2Config::new("token").validate().unwrap();
    RetryConfig::new().validate().unwrap();
    Http2Config::new().validate().unwrap();
    AppendSessionConfig::new().validate().unwrap();
    ProducerConfig::new().validate().unwrap();
    BatchingConfig::new().validate().unwrap();

    // S2Config: empty/invalid static token, zero timeouts, nested invalid retry/http2.
    assert!(S2Config::new("").validate().is_err());
    assert!(S2Config::new("bad\ntoken").validate().is_err());
    assert!(
        S2Config::new("token")
            .with_connection_timeout(Duration::ZERO)
            .validate()
            .is_err()
    );
    assert!(
        S2Config::new("token")
            .with_request_timeout(Duration::ZERO)
            .validate()
            .is_err()
    );
    assert!(
        S2Config::new("token")
            .with_retry(RetryConfig::new().with_max_attempts(0))
            .validate()
            .is_err()
    );
    assert!(
        S2Config::new("token")
            .with_http2(Http2Config::new().with_max_concurrent_requests(0))
            .validate()
            .is_err()
    );

    // RetryConfig: max_attempts == 0 and min > max.
    assert!(RetryConfig::new().with_max_attempts(0).validate().is_err());
    assert!(
        RetryConfig::new()
            .with_min_base_delay(Duration::from_secs(2))
            .with_max_base_delay(Duration::from_secs(1))
            .validate()
            .is_err()
    );

    // Http2Config: out-of-range limit and connection_window < max_concurrent * stream_window.
    assert!(
        Http2Config::new()
            .with_max_concurrent_requests(Http2Config::MAX_CONCURRENT_REQUESTS + 1)
            .validate()
            .is_err()
    );
    assert!(
        Http2Config::new()
            .with_max_concurrent_requests(10)
            .with_stream_receive_window(100_000)
            .with_connection_receive_window(500_000)
            .validate()
            .is_err()
    );

    // AppendSessionConfig: max_unacked_bytes < 1 MiB.
    assert!(
        AppendSessionConfig::new()
            .with_max_unacked_bytes(1024 * 1024 - 1)
            .validate()
            .is_err()
    );

    // ProducerConfig: max_unacked_bytes < 1 MiB, < 2 * max_batch_bytes, and batching bounds.
    assert!(
        ProducerConfig::new()
            .with_max_unacked_bytes(1024 * 1024 - 1)
            .validate()
            .is_err()
    );
    assert!(
        ProducerConfig::new()
            .with_max_batch_bytes(1024 * 1024)
            .with_max_unacked_bytes(1024 * 1024)
            .validate()
            .is_err()
    );
    assert!(
        ProducerConfig::new()
            .with_max_batch_records(0)
            .validate()
            .is_err()
    );

    // BatchingConfig: max_batch_records and max_batch_bytes bounds.
    assert!(
        BatchingConfig::new()
            .with_max_batch_records(0)
            .validate()
            .is_err()
    );
    assert!(
        BatchingConfig::new()
            .with_max_batch_bytes(7)
            .validate()
            .is_err()
    );
}

// spec: r1 C4, F2
#[tokio::test]
async fn spec_c4_stream_handle_with_stream_config_headers_and_scoping() {
    use s2_api::v1::stream::{
        proto::{AppendAck as ProtoAppendAck, ReadBatch as ProtoReadBatch},
        s2s::FrameDecoder,
    };
    use s2_sdk::types::{RetentionPolicy, StreamConfig};
    use tokio_util::codec::Decoder as _;

    #[derive(Debug, Clone)]
    struct RecordedRequest {
        method: String,
        path: String,
        stream_config: Option<String>,
        encryption_key: Option<String>,
    }

    let recorded = Arc::new(Mutex::new(Vec::<RecordedRequest>::new()));

    let server = MockH2Server::start({
        let recorded = recorded.clone();
        move |_conn_id, req, respond| {
            let recorded = recorded.clone();
            async move {
                let method = req.method().as_str().to_owned();
                let path = req.uri().path().to_owned();
                let stream_config = header_str(&req, "s2-stream-config").map(str::to_owned);
                let encryption_key = header_str(&req, "s2-encryption-key").map(str::to_owned);
                let is_s2s = header_str(&req, "content-type") == Some("s2s/proto");
                recorded.lock().unwrap().push(RecordedRequest {
                    method: method.clone(),
                    path: path.clone(),
                    stream_config,
                    encryption_key,
                });

                if path.ends_with("/records/tail") {
                    let _ = drain_body(&mut req.into_body()).await;
                    send_json(respond, 200, r#"{"tail":{"seq_num":0,"timestamp":10}}"#);
                    return;
                }

                if method == "POST" && is_s2s {
                    let mut body = req.into_body();
                    let Some(mut s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    let mut buf = BytesMut::new();
                    let mut dec = FrameDecoder;
                    while let Some(Ok(chunk)) = body.data().await {
                        let _ = body.flow_control().release_capacity(chunk.len());
                        buf.extend_from_slice(&chunk);
                        while let Ok(Some(SessionMessage::Regular(_))) = dec.decode(&mut buf) {
                            let ack = ProtoAppendAck {
                                start: Some(ProtoStreamPosition {
                                    seq_num: 0,
                                    timestamp: 10,
                                }),
                                end: Some(ProtoStreamPosition {
                                    seq_num: 1,
                                    timestamp: 10,
                                }),
                                tail: Some(ProtoStreamPosition {
                                    seq_num: 1,
                                    timestamp: 10,
                                }),
                            };
                            s2s.send_regular(&ack.encode_to_vec(), false, false);
                        }
                    }
                    s2s.send_eof();
                    return;
                }

                if method == "POST" {
                    let _ = drain_body(&mut req.into_body()).await;
                    let ack = ProtoAppendAck {
                        start: Some(ProtoStreamPosition {
                            seq_num: 0,
                            timestamp: 10,
                        }),
                        end: Some(ProtoStreamPosition {
                            seq_num: 1,
                            timestamp: 10,
                        }),
                        tail: Some(ProtoStreamPosition {
                            seq_num: 1,
                            timestamp: 10,
                        }),
                    };
                    send_proto(respond, ack.encode_to_vec());
                    return;
                }

                if is_s2s {
                    let _ = drain_body(&mut req.into_body()).await;
                    if let Some(mut s2s) = S2sResponder::open(respond) {
                        s2s.send_regular(&proto_read_batch(0, 10), false, false);
                        s2s.send_eof();
                    }
                    return;
                }

                let _ = drain_body(&mut req.into_body()).await;
                let batch = ProtoReadBatch {
                    records: vec![],
                    tail: Some(ProtoStreamPosition {
                        seq_num: 0,
                        timestamp: 10,
                    }),
                };
                send_proto(respond, batch.encode_to_vec());
            }
        }
    })
    .await;

    let base_stream = server.stream(no_retry_config());
    let key = EncryptionKey::from_bytes(&[9u8; 32]).unwrap();
    let cfg_v1 = StreamConfig::new().with_retention_policy(RetentionPolicy::AgeSecs(3600));
    let cfg_v2 = StreamConfig::new().with_retention_policy(RetentionPolicy::Infinite);
    let configured = base_stream
        .with_encryption_key(key)
        .with_stream_config(cfg_v1)
        .unwrap()
        .with_retry(fast_retry_config(2))
        .unwrap();

    // 1. All 6 data-plane operations send compact JSON `s2-stream-config` alongside
    //    `s2-encryption-key`.
    configured.append(sample_append_input()).await.unwrap();
    configured.read(ReadStart::SeqNum(0)).await.unwrap();

    let sess = configured
        .append_session(AppendSessionConfig::new())
        .unwrap();
    sess.submit(sample_append_input())
        .await
        .unwrap()
        .await
        .unwrap();
    sess.close().await.unwrap();

    let prod = configured
        .producer(ProducerConfig::new().with_linger(Duration::ZERO))
        .unwrap();
    prod.submit(AppendRecord::new("hi"))
        .await
        .unwrap()
        .await
        .unwrap();
    prod.close().await.unwrap();

    let mut rs = configured.read_session(ReadStart::SeqNum(0)).unwrap();
    assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 0);
    drop(rs);

    let mut rbs = configured.read_batch_session(ReadStart::SeqNum(0)).unwrap();
    assert_eq!(rbs.next().await.unwrap().unwrap().records.len(), 1);
    drop(rbs);

    // 2. `check_tail` sends `s2-stream-config` and omits `s2-encryption-key`.
    configured.check_tail().await.unwrap();

    // 3. Sibling handle omits both headers; calling `with_stream_config` again replaces config.
    base_stream.append(sample_append_input()).await.unwrap();
    configured
        .with_stream_config(cfg_v2)
        .unwrap()
        .append(sample_append_input())
        .await
        .unwrap();

    let entries = recorded.lock().unwrap().clone();
    assert_eq!(entries.len(), 9, "expected 9 requests: {entries:?}");

    let expected_v1 = r#"{"storage_class":null,"retention_policy":{"age":3600},"timestamping":null,"delete_on_empty":null}"#;
    let expected_v2 = r#"{"storage_class":null,"retention_policy":{"infinite":{}},"timestamping":null,"delete_on_empty":null}"#;
    for (i, entry) in entries[..6].iter().enumerate() {
        assert_eq!(
            entry.stream_config.as_deref(),
            Some(expected_v1),
            "data-plane call {i} ({} {}) must carry compact s2-stream-config",
            entry.method,
            entry.path
        );
        assert!(
            entry.encryption_key.is_some(),
            "data-plane call {i} must preserve s2-encryption-key"
        );
    }

    // check_tail
    assert!(entries[6].path.ends_with("/records/tail"));
    assert_eq!(
        entries[6].stream_config.as_deref(),
        Some(expected_v1),
        "check_tail must carry compact s2-stream-config"
    );
    assert_eq!(
        entries[6].encryption_key, None,
        "check_tail must omit s2-encryption-key"
    );

    // sibling handle
    assert_eq!(
        entries[7].stream_config, None,
        "sibling stream handle must omit s2-stream-config"
    );
    assert_eq!(
        entries[7].encryption_key, None,
        "sibling stream handle must omit s2-encryption-key"
    );

    // second with_stream_config overrides earlier value
    assert_eq!(entries[8].stream_config.as_deref(), Some(expected_v2));
    assert!(entries[8].encryption_key.is_some());
}

// spec: r1 T11, C13, T3, T5b
#[tokio::test]
async fn spec_t11_on_retry_callback_unary_inheritance_and_panics() {
    use s2_sdk::types::{ListStreamsInput, ReadRetryPolicy, RetryEvent};

    let (basin_name, stream_name) = test_basin_and_stream();

    // 1. Account, basin, and stream unary calls fire on_retry with accurate operation, scope,
    //    attempt, max_attempts, delay (including retry-after-ms), and error; never fire on the
    //    final exhausted attempt or non-retryable errors.
    let server = MockH2Server::from_responses([
        // list_basins (max_attempts = 3): fails 2x then succeeds -> 2 events
        CannedResponse::new(503, r#"{"code":"unavailable","message":"busy-1"}"#)
            .with_header("retry-after-ms", "25"),
        CannedResponse::new(503, r#"{"code":"unavailable","message":"busy-2"}"#),
        CannedResponse::new(200, r#"{"basins":[],"has_more":false}"#),
        // list_streams (max_attempts = 3): fails 3x (exhausted) -> only 2 events, not 3
        CannedResponse::new(503, r#"{"code":"unavailable","message":"s-1"}"#),
        CannedResponse::new(503, r#"{"code":"unavailable","message":"s-2"}"#),
        CannedResponse::new(503, r#"{"code":"unavailable","message":"s-3"}"#),
        // check_tail: non-retryable 404 -> 0 events
        CannedResponse::new(404, r#"{"code":"stream_not_found","message":"missing"}"#),
        // unary read with Unbounded (overrides max_attempts=3 -> max_attempts=None): 4x 503 then
        // OK
        CannedResponse::new(503, r#"{"code":"unavailable","message":"u-1"}"#),
        CannedResponse::new(503, r#"{"code":"unavailable","message":"u-2"}"#),
        CannedResponse::new(503, r#"{"code":"unavailable","message":"u-3"}"#),
        CannedResponse::new(503, r#"{"code":"unavailable","message":"u-4"}"#),
        CannedResponse::new(200, proto_read_batch_records(&[0], Some(1)))
            .with_header("content-type", "application/protobuf"),
    ])
    .await;

    let events = Arc::new(Mutex::new(Vec::<RetryEvent>::new()));
    let client = server.client(
        RetryConfig::new()
            .with_max_attempts(3)
            .with_min_base_delay(Duration::ZERO)
            .with_max_base_delay(Duration::ZERO)
            .with_on_retry({
                let events = events.clone();
                move |e| events.lock().unwrap().push(e.clone())
            }),
    );

    client.list_basins(ListBasinsInput::new()).await.unwrap();
    let basin = client.basin(basin_name.clone());
    assert!(basin.list_streams(ListStreamsInput::new()).await.is_err());
    let stream = basin.stream(stream_name.clone());
    assert!(stream.check_tail().await.is_err());
    let batch = stream
        .read(ReadInput::new(ReadStart::SeqNum(0)).with_retry_policy(ReadRetryPolicy::Unbounded))
        .await
        .unwrap();
    assert_eq!(batch.records.len(), 1);

    let recorded = events.lock().unwrap().clone();
    assert_eq!(recorded.len(), 8, "events: {recorded:?}");

    // list_basins: attempts 1 and 2, retry-after-ms=25ms reflected on attempt 1
    assert_eq!(recorded[0].operation(), "list_basins");
    assert_eq!(recorded[0].basin(), None);
    assert_eq!(recorded[0].stream(), None);
    assert_eq!(recorded[0].attempt(), 1);
    assert_eq!(recorded[0].max_attempts(), Some(3));
    assert_eq!(recorded[0].delay(), Duration::from_millis(25));
    assert!(recorded[0].error().is_retryable());
    assert!(recorded[0].error().has_no_side_effects());
    assert_eq!(
        recorded[0].error().server_error().unwrap().message,
        "busy-1"
    );
    assert!(format!("{:?}", recorded[0]).contains("list_basins"));

    assert_eq!(recorded[1].operation(), "list_basins");
    assert_eq!(recorded[1].attempt(), 2);
    assert_eq!(recorded[1].max_attempts(), Some(3));
    assert_eq!(recorded[1].delay(), Duration::ZERO);

    // list_streams: exhausted after 3 attempts -> events for attempts 1 and 2 only
    assert_eq!(recorded[2].operation(), "list_streams");
    assert_eq!(recorded[2].basin(), Some(&basin_name));
    assert_eq!(recorded[2].stream(), None);
    assert_eq!(recorded[2].attempt(), 1);
    assert_eq!(recorded[2].max_attempts(), Some(3));
    assert_eq!(recorded[3].operation(), "list_streams");
    assert_eq!(recorded[3].attempt(), 2);

    // unbounded unary read: 4 retry events with max_attempts == None and attempt 1..=4
    for (idx, ev) in recorded[4..8].iter().enumerate() {
        assert_eq!(ev.operation(), "read");
        assert_eq!(ev.basin(), Some(&basin_name));
        assert_eq!(ev.stream(), Some(&stream_name));
        assert_eq!(ev.attempt(), (idx + 1) as u32);
        assert_eq!(ev.max_attempts(), None);
        assert!(ev.error().has_no_side_effects());
    }

    // 2. Derived handle override inherits parent callback when unset, and overrides without
    //    affecting sibling handles (C13).
    let inherit_server = MockH2Server::from_responses([
        CannedResponse::new(503, r#"{"code":"unavailable","message":"p"}"#),
        CannedResponse::new(200, r#"{"tail":{"seq_num":1,"timestamp":10}}"#),
        CannedResponse::new(503, r#"{"code":"unavailable","message":"c"}"#),
        CannedResponse::new(200, r#"{"tail":{"seq_num":2,"timestamp":20}}"#),
    ])
    .await;
    let parent_events = Arc::new(AtomicUsize::new(0));
    let child_events = Arc::new(AtomicUsize::new(0));
    let base_stream = inherit_server.stream(
        RetryConfig::new()
            .with_max_attempts(3)
            .with_min_base_delay(Duration::ZERO)
            .with_max_base_delay(Duration::ZERO)
            .with_on_retry({
                let n = parent_events.clone();
                move |_| {
                    n.fetch_add(1, Ordering::SeqCst);
                }
            }),
    );
    let inherited = base_stream
        .with_retry(RetryConfig::new().with_max_attempts(2))
        .unwrap();
    let overridden = base_stream
        .with_retry(RetryConfig::new().with_on_retry({
            let n = child_events.clone();
            move |_| {
                n.fetch_add(1, Ordering::SeqCst);
            }
        }))
        .unwrap();
    assert_eq!(inherited.check_tail().await.unwrap().seq_num, 1);
    assert_eq!(overridden.check_tail().await.unwrap().seq_num, 2);
    assert_eq!(parent_events.load(Ordering::SeqCst), 1);
    assert_eq!(child_events.load(Ordering::SeqCst), 1);

    // 3. Panicking callback is caught and ignored; retry still succeeds (T11).
    let panic_server = MockH2Server::from_responses([
        CannedResponse::new(503, r#"{"code":"unavailable","message":"transient"}"#),
        CannedResponse::new(200, r#"{"tail":{"seq_num":42,"timestamp":100}}"#),
    ])
    .await;
    let panic_hits = Arc::new(AtomicUsize::new(0));
    let panic_stream = panic_server.stream(
        RetryConfig::new()
            .with_max_attempts(2)
            .with_min_base_delay(Duration::ZERO)
            .with_max_base_delay(Duration::ZERO)
            .with_on_retry({
                let hits = panic_hits.clone();
                move |_| {
                    hits.fetch_add(1, Ordering::SeqCst);
                    panic!("observer bug");
                }
            }),
    );
    assert_eq!(panic_stream.check_tail().await.unwrap().seq_num, 42);
    assert_eq!(panic_hits.load(Ordering::SeqCst), 1);

    // 4. Closing the client inside on_retry aborts immediately without sleeping or retrying.
    let close_server = MockH2Server::from_responses([CannedResponse::new(
        503,
        r#"{"code":"unavailable","message":"close-me"}"#,
    )
    .with_header("retry-after-ms", "30000")])
    .await;
    let client_slot: Arc<Mutex<Option<S2>>> = Arc::new(Mutex::new(None));
    let close_client = close_server.client(
        RetryConfig::new()
            .with_max_attempts(3)
            .with_min_base_delay(Duration::ZERO)
            .with_max_base_delay(Duration::ZERO)
            .with_on_retry({
                let slot = client_slot.clone();
                move |_| {
                    if let Some(c) = slot.lock().unwrap().as_ref() {
                        c.close();
                    }
                }
            }),
    );
    *client_slot.lock().unwrap() = Some(close_client.clone());
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        close_client
            .basin(basin_name)
            .stream(stream_name)
            .check_tail(),
    )
    .await
    .expect("closing client inside on_retry must abort without sleeping")
    .unwrap_err();
    assert!(matches!(err, ReadError::Aborted(_)), "{err:?}");
    assert_eq!(close_server.request_count(), 1);
}

// spec: r1 T11, T5a, T5b, T6, T9
#[tokio::test]
async fn spec_t11_on_retry_callback_sessions_handovers_and_lock_freedom() {
    use s2_sdk::types::{ReadRetryPolicy, RetryEvent};

    let (basin_name, stream_name) = test_basin_and_stream();

    // 1. ReadSession with Unbounded: fires on transient errors (max_attempts == None), resets
    //    attempt counter after progress (T5a), never fires on T6a reconnect advice or T6b
    //    server_draining after progress, and DOES fire on server_draining without progress (T6).
    let read_req_num = Arc::new(AtomicUsize::new(0));
    let read_server = MockH2Server::start({
        let n = read_req_num.clone();
        move |_conn_id, _req, respond| {
            let n = n.clone();
            async move {
                match n.fetch_add(1, Ordering::SeqCst) + 1 {
                    // Req 1 & 2: 503 unavailable -> on_retry attempts 1, 2
                    1 | 2 => send_json(respond, 503, r#"{"code":"unavailable","message":"down"}"#),
                    // Req 3: progress (seq 0) + reconnect_advised -> T6a planned handover (NO
                    // event)
                    3 => {
                        if let Some(mut s2s) = S2sResponder::open(respond) {
                            s2s.send_regular(&proto_read_batch_records(&[0], Some(1)), true, true);
                        }
                    }
                    // Req 4: progress (seq 1) + server_draining -> T6b planned handover (NO event)
                    4 => {
                        if let Some(mut s2s) = S2sResponder::open(respond) {
                            s2s.send_regular(
                                &proto_read_batch_records(&[1], Some(2)),
                                false,
                                false,
                            );
                            s2s.send_terminal(
                                503,
                                br#"{"code":"server_draining","message":"draining"}"#,
                            );
                        }
                    }
                    // Req 5: immediate server_draining without progress -> counts as retry (attempt
                    // 1)
                    5 => {
                        if let Some(mut s2s) = S2sResponder::open(respond) {
                            s2s.send_terminal(
                                503,
                                br#"{"code":"server_draining","message":"draining-no-progress"}"#,
                            );
                        }
                    }
                    // Req 6: deliver seq 2 and finish bounded count=3
                    _ => {
                        if let Some(mut s2s) = S2sResponder::open(respond) {
                            s2s.send_regular(&proto_read_batch_records(&[2], Some(3)), false, true);
                        }
                    }
                }
            }
        }
    })
    .await;

    let read_events = Arc::new(Mutex::new(Vec::<RetryEvent>::new()));
    let mut rs = read_server
        .stream(
            RetryConfig::new()
                .with_max_attempts(2)
                .with_min_base_delay(Duration::ZERO)
                .with_max_base_delay(Duration::ZERO)
                .with_on_retry({
                    let events = read_events.clone();
                    move |e| events.lock().unwrap().push(e.clone())
                }),
        )
        .read_session(
            ReadInput::new(ReadStart::SeqNum(0))
                .with_count(3)
                .with_retry_policy(ReadRetryPolicy::Unbounded),
        )
        .unwrap();

    for expected_seq in 0u64..3 {
        assert_eq!(rs.next().await.unwrap().unwrap().seq_num, expected_seq);
    }
    assert!(rs.next().await.is_none());

    let recorded = read_events.lock().unwrap().clone();
    assert_eq!(recorded.len(), 3, "read session events: {recorded:?}");
    assert_eq!(recorded[0].operation(), "read_session");
    assert_eq!(recorded[0].basin(), Some(&basin_name));
    assert_eq!(recorded[0].stream(), Some(&stream_name));
    assert_eq!(recorded[0].attempt(), 1);
    assert_eq!(recorded[0].max_attempts(), None);
    assert_eq!(recorded[1].attempt(), 2);
    assert_eq!(recorded[1].max_attempts(), None);
    // After progress + planned handovers, immediate server_draining resets to attempt 1.
    assert_eq!(recorded[2].attempt(), 1);
    assert_eq!(recorded[2].max_attempts(), None);
    assert_eq!(
        recorded[2].error().server_error().unwrap().code.as_deref(),
        Some("server_draining")
    );

    // 2. ReadSession: closing client inside on_retry aborts immediately without sleeping; panicking
    //    callback still retries.
    let rs_panic_server = MockH2Server::from_responses([
        CannedResponse::new(503, r#"{"code":"unavailable","message":"retry"}"#),
        CannedResponse::new(
            200,
            encode_s2s_regular_frame(&proto_read_batch(0, 1), false),
        )
        .with_header("content-type", "s2s/proto"),
    ])
    .await;
    let rs_panic_op = Arc::new(Mutex::new(None::<String>));
    let mut rs_panic = rs_panic_server
        .stream(
            RetryConfig::new()
                .with_max_attempts(2)
                .with_min_base_delay(Duration::ZERO)
                .with_max_base_delay(Duration::ZERO)
                .with_on_retry({
                    let op = rs_panic_op.clone();
                    move |e| {
                        *op.lock().unwrap() = Some(e.operation().to_owned());
                        panic!("read observer panic");
                    }
                }),
        )
        .read_batch_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
        .unwrap();
    assert_eq!(rs_panic.next().await.unwrap().unwrap().records.len(), 1);
    assert_eq!(
        rs_panic_op.lock().unwrap().as_deref(),
        Some("read_batch_session")
    );

    let rs_close_server = MockH2Server::from_responses([CannedResponse::new(
        503,
        r#"{"code":"unavailable","message":"close"}"#,
    )
    .with_header("retry-after-ms", "30000")])
    .await;
    let rs_client_slot: Arc<Mutex<Option<S2>>> = Arc::new(Mutex::new(None));
    let rs_close_client = rs_close_server.client(
        RetryConfig::new()
            .with_max_attempts(3)
            .with_min_base_delay(Duration::ZERO)
            .with_max_base_delay(Duration::ZERO)
            .with_on_retry({
                let slot = rs_client_slot.clone();
                move |_| {
                    if let Some(c) = slot.lock().unwrap().as_ref() {
                        c.close();
                    }
                }
            }),
    );
    *rs_client_slot.lock().unwrap() = Some(rs_close_client.clone());
    let mut rs_close = rs_close_client
        .basin(basin_name.clone())
        .stream(stream_name.clone())
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();
    let err = tokio::time::timeout(Duration::from_secs(2), rs_close.next())
        .await
        .expect("closing client in read session on_retry must abort immediately")
        .unwrap()
        .unwrap_err();
    assert!(matches!(err, ReadError::Aborted(_)), "{err:?}");
    assert_eq!(rs_close_server.request_count(), 1);

    // 3. AppendSession & Producer: fires with operation == "producer" / "append_session", resets
    //    attempt on ack (T5a), never fires on T6a handover, T6b draining-with-progress, or T9
    //    dropped idle ending.
    let append_req_num = Arc::new(AtomicUsize::new(0));
    let send_idle_eof = Arc::new(tokio::sync::Notify::new());
    let idle_attempt_closed = Arc::new(tokio::sync::Notify::new());
    let append_server = MockH2Server::start({
        let n = append_req_num.clone();
        let send_idle_eof = send_idle_eof.clone();
        let idle_attempt_closed = idle_attempt_closed.clone();
        move |_conn_id, req, respond| {
            let n = n.clone();
            let send_idle_eof = send_idle_eof.clone();
            let idle_attempt_closed = idle_attempt_closed.clone();
            async move {
                match n.fetch_add(1, Ordering::SeqCst) + 1 {
                    // Req 1: 503 unavailable -> on_retry attempt 1
                    1 => send_json(respond, 503, r#"{"code":"unavailable","message":"busy"}"#),
                    // Req 2: ack batch 0, then drop idle stream (T9 dropped idle ending -> NO
                    // event) once the client has observed the ack.
                    2 => {
                        let Some(mut s2s) = S2sResponder::open(respond) else {
                            return;
                        };
                        let mut body = req.into_body();
                        let _ = body.data().await;
                        s2s.send_ack(0, 1, false, false);
                        send_idle_eof.notified().await;
                        s2s.send_eof();
                        while let Some(Ok(_)) = body.data().await {}
                        idle_attempt_closed.notify_one();
                    }
                    // Req 3: ack batch 1 with reconnect_advised (keeping response open so only
                    // T6a—not T9 EOF—drives handover) -> NO event
                    3 => {
                        let Some(mut s2s) = S2sResponder::open(respond) else {
                            return;
                        };
                        let mut body = req.into_body();
                        let _ = body.data().await;
                        s2s.send_ack(1, 2, true, false);
                        while let Some(Ok(_)) = body.data().await {}
                    }
                    // Req 4: ack batch 2, wait for batch 3 on the same attempt, then send
                    // server_draining while batch 3 is in flight -> T6b draining-with-progress (NO
                    // event)
                    4 => {
                        let Some(mut s2s) = S2sResponder::open(respond) else {
                            return;
                        };
                        let mut body = req.into_body();
                        let _ = body.data().await;
                        s2s.send_ack(2, 3, false, false);
                        let _ = body.data().await;
                        s2s.send_terminal(
                            503,
                            br#"{"code":"server_draining","message":"draining"}"#,
                        );
                    }
                    // Req 5: 503 unavailable -> on_retry attempt 1 (budget reset by prior acks)
                    5 => send_json(respond, 503, r#"{"code":"unavailable","message":"busy-2"}"#),
                    // Req 6: ack batch 3 and finish
                    _ => {
                        let Some(mut s2s) = S2sResponder::open(respond) else {
                            return;
                        };
                        let mut body = req.into_body();
                        let _ = body.data().await;
                        s2s.send_ack(3, 4, false, false);
                        let _ = drain_body(&mut body).await;
                        s2s.send_eof();
                    }
                }
            }
        }
    })
    .await;

    let prod_events = Arc::new(Mutex::new(Vec::<RetryEvent>::new()));
    let producer = append_server
        .stream(
            RetryConfig::new()
                .with_max_attempts(3)
                .with_min_base_delay(Duration::ZERO)
                .with_max_base_delay(Duration::ZERO)
                .with_on_retry({
                    let events = prod_events.clone();
                    move |e| events.lock().unwrap().push(e.clone())
                }),
        )
        .producer(ProducerConfig::new().with_linger(Duration::ZERO))
        .unwrap();

    let t0 = producer.submit(AppendRecord::new("r0")).await.unwrap();
    assert_eq!(t0.await.unwrap().seq_num, 0);
    // Trigger req 2's idle EOF only after r0 is acknowledged, and wait for the client to drop it
    // under T9/T10 before submitting r1.
    send_idle_eof.notify_one();
    idle_attempt_closed.notified().await;
    let t1 = producer.submit(AppendRecord::new("r1")).await.unwrap();
    assert_eq!(t1.await.unwrap().seq_num, 1);
    let t2 = producer.submit(AppendRecord::new("r2")).await.unwrap();
    assert_eq!(t2.await.unwrap().seq_num, 2);
    let t3 = producer.submit(AppendRecord::new("r3")).await.unwrap();
    assert_eq!(t3.await.unwrap().seq_num, 3);
    producer.close().await.unwrap();

    let recorded = prod_events.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2, "producer events: {recorded:?}");
    for ev in &recorded {
        assert_eq!(ev.operation(), "producer");
        assert_eq!(ev.basin(), Some(&basin_name));
        assert_eq!(ev.stream(), Some(&stream_name));
        assert_eq!(ev.attempt(), 1);
        assert_eq!(ev.max_attempts(), Some(3));
    }

    // 4. Producer: panicking callback does not kill background worker; callback inspecting session
    //    state and calling `producer.abort()` does not deadlock and aborts immediately.
    let panic_append_server = MockH2Server::start({
        let count = Arc::new(AtomicUsize::new(0));
        move |_conn_id, req, respond| {
            let count = count.clone();
            async move {
                if count.fetch_add(1, Ordering::SeqCst) == 0 {
                    send_json(respond, 503, r#"{"code":"unavailable","message":"busy"}"#);
                } else if let Some(mut s2s) = S2sResponder::open(respond) {
                    let mut body = req.into_body();
                    let _ = body.data().await;
                    s2s.send_ack(0, 1, false, true);
                }
            }
        }
    })
    .await;
    let panic_append_op = Arc::new(Mutex::new(None::<String>));
    let panic_sess = panic_append_server
        .stream(
            RetryConfig::new()
                .with_max_attempts(2)
                .with_min_base_delay(Duration::ZERO)
                .with_max_base_delay(Duration::ZERO)
                .with_on_retry({
                    let op = panic_append_op.clone();
                    move |e| {
                        *op.lock().unwrap() = Some(e.operation().to_owned());
                        panic!("append worker observer panic");
                    }
                }),
        )
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let ack = panic_sess
        .submit(sample_append_input())
        .await
        .unwrap()
        .await
        .unwrap();
    assert_eq!(ack.end.seq_num, 1);
    assert_eq!(
        panic_append_op.lock().unwrap().as_deref(),
        Some("append_session")
    );
    panic_sess.close().await.unwrap();

    let abort_server = MockH2Server::start(|_conn_id, _req, mut respond| async move {
        let resp = http::Response::builder()
            .status(503)
            .header("content-type", "application/json")
            .header("retry-after-ms", "30000")
            .body(())
            .unwrap();
        if let Ok(mut send) = respond.send_response(resp, false) {
            let _ = send.send_data(
                Bytes::from_static(br#"{"code":"unavailable","message":"abort-me"}"#),
                true,
            );
        }
    })
    .await;
    let prod_slot: Arc<Mutex<Option<std::sync::Weak<Producer>>>> = Arc::new(Mutex::new(None));
    let observed_in_cb = Arc::new(Mutex::new(None::<(bool, usize)>));
    let abort_prod = Arc::new(
        abort_server
            .stream(
                RetryConfig::new()
                    .with_max_attempts(3)
                    .with_min_base_delay(Duration::ZERO)
                    .with_max_base_delay(Duration::ZERO)
                    .with_on_retry({
                        let slot = prod_slot.clone();
                        let obs = observed_in_cb.clone();
                        move |_| {
                            if let Some(p) = slot
                                .lock()
                                .unwrap()
                                .as_ref()
                                .and_then(std::sync::Weak::upgrade)
                            {
                                let st = p.state();
                                *obs.lock().unwrap() = Some((st.is_open(), st.unacked_records));
                                p.abort();
                            }
                        }
                    }),
            )
            .producer(ProducerConfig::new().with_linger(Duration::ZERO))
            .unwrap(),
    );
    *prod_slot.lock().unwrap() = Some(Arc::downgrade(&abort_prod));

    let ticket = abort_prod.submit(AppendRecord::new("x")).await.unwrap();
    let err = tokio::time::timeout(Duration::from_secs(2), abort_prod.flush())
        .await
        .expect("aborting producer inside on_retry must not deadlock or sleep")
        .unwrap_err();
    assert!(matches!(err, AppendError::Aborted(_)), "{err:?}");
    assert!(ticket.await.is_err());
    assert_eq!(*observed_in_cb.lock().unwrap(), Some((true, 1)));
    assert_eq!(abort_server.request_count(), 1);

    // 5. Draining Producer::close() (A8a) keeps retrying accepted batches and firing on_retry.
    let closing_req_num = Arc::new(AtomicUsize::new(0));
    let release_first_503 = Arc::new(tokio::sync::Notify::new());
    let first_req_arrived = Arc::new(tokio::sync::Notify::new());
    let closing_server = MockH2Server::start({
        let n = closing_req_num.clone();
        let arrived = first_req_arrived.clone();
        let release = release_first_503.clone();
        move |_conn_id, req, respond| {
            let n = n.clone();
            let arrived = arrived.clone();
            let release = release.clone();
            async move {
                if n.fetch_add(1, Ordering::SeqCst) == 0 {
                    arrived.notify_one();
                    release.notified().await;
                    send_json(
                        respond,
                        503,
                        r#"{"code":"unavailable","message":"draining"}"#,
                    );
                } else if let Some(mut s2s) = S2sResponder::open(respond) {
                    let mut body = req.into_body();
                    let _ = body.data().await;
                    s2s.send_ack(0, 1, false, false);
                    let _ = drain_body(&mut body).await;
                    s2s.send_eof();
                }
            }
        }
    })
    .await;
    let closing_events = Arc::new(Mutex::new(Vec::<RetryEvent>::new()));
    let closing_prod = closing_server
        .stream(
            RetryConfig::new()
                .with_max_attempts(2)
                .with_min_base_delay(Duration::ZERO)
                .with_max_base_delay(Duration::ZERO)
                .with_on_retry({
                    let events = closing_events.clone();
                    move |e| events.lock().unwrap().push(e.clone())
                }),
        )
        .producer(ProducerConfig::new().with_linger(Duration::ZERO))
        .unwrap();
    let closing_ticket = closing_prod
        .submit(AppendRecord::new("drain"))
        .await
        .unwrap();
    first_req_arrived.notified().await;
    let close_fut = closing_prod.close();
    tokio::pin!(close_fut);
    // Poll once so the producer enters the `closing` phase before the 503 arrives.
    assert!(futures_util::poll!(&mut close_fut).is_pending());
    assert!(matches!(
        closing_prod.state().status,
        AppendSessionStatus::Closing
    ));
    release_first_503.notify_one();
    close_fut.await.unwrap();
    assert_eq!(closing_ticket.await.unwrap().seq_num, 0);
    let recorded = closing_events.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1, "closing events: {recorded:?}");
    assert_eq!(recorded[0].operation(), "producer");
    assert_eq!(recorded[0].attempt(), 1);
    assert_eq!(recorded[0].max_attempts(), Some(2));
}
