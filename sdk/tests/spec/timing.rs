use std::{
    collections::BTreeMap,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::BytesMut;
use futures_util::FutureExt as _;
use http::Method;
use s2_sdk::{
    S2,
    error::{AppendError, ReadError},
    producer::{Producer, ProducerConfig, RecordTicket},
    session::{
        AppendSession, AppendSessionConfig, AppendSessionStatus, BatchTicket, ReadBatchEvent,
        ReadEvent,
    },
    types::{
        AppendInput, AppendRecord, AppendTimingEvent, ReadInput, ReadStart, ReadTimingEvent,
        S2Config, S2Endpoints, TimingConfig,
    },
};
use tokio::{sync::Notify, time::Instant};

use crate::support::*;

// ---------------------------------------------------------------------------
// C13, A10, R11: handle inheritance, replacement, suppression, pool sharing
// ---------------------------------------------------------------------------

// spec: r1 C12, C13, A10, R11
#[tokio::test]
async fn spec_a10_r11_config_inheritance_replacement_suppression_pool_sharing_and_isolation() {
    let seq = Arc::new(AtomicUsize::new(0));
    let server = MockH2Server::start({
        let seq = seq.clone();
        move |_conn_id, req, respond| {
            let seq = seq.clone();
            async move {
                let method = req.method().clone();
                let is_s2s = header_str(&req, "content-type") == Some("s2s/proto");
                let mut body = req.into_body();
                if is_s2s && method == Method::POST {
                    let Some(mut tx) = S2sResponder::open(respond) else {
                        return;
                    };
                    let mut buf = BytesMut::new();
                    while let Some(input) = read_append_input(&mut body, &mut buf).await {
                        let start = seq.fetch_add(input.records.len(), Ordering::SeqCst) as u64;
                        tx.send_ack(start, start + input.records.len() as u64, false, false);
                    }
                    return;
                }
                let _ = drain_body(&mut body).await;
                if method == Method::POST {
                    let start = seq.fetch_add(1, Ordering::SeqCst) as u64;
                    send_proto(respond, proto_append_ack(start, start + 1));
                } else {
                    send_proto(respond, proto_read_batch_records(&[0], Some(1)));
                }
            }
        }
    })
    .await;

    let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
    let push = |label: &'static str| {
        let log = log.clone();
        move |_: &AppendTimingEvent| log.lock().unwrap().push(label)
    };
    let push_read = |label: &'static str| {
        let log = log.clone();
        move |_: &ReadTimingEvent| log.lock().unwrap().push(label)
    };

    let root = server.client_with(|cfg| {
        cfg.with_retry(no_retry_config()).with_timing(
            TimingConfig::new()
                .with_on_append(push("root:append"))
                .with_on_read(push_read("root:read")),
        )
    });
    let (basin_name, stream_name) = test_basin_and_stream();

    // Inherited through with_retry, with_access_token, basin(), and stream().
    let inherited_stream = root
        .with_retry(no_retry_config())
        .unwrap()
        .with_access_token("token-2")
        .unwrap()
        .basin(basin_name.clone())
        .stream(stream_name.clone());

    // Open a session BEFORE deriving overrides to verify already-opened session isolation.
    let opened_before = inherited_stream
        .append_session(AppendSessionConfig::new())
        .unwrap();

    // Replace on_append on S2Basin (on_read still inherited from root).
    let basin_replaced = root
        .basin(basin_name.clone())
        .with_timing(TimingConfig::new().with_on_append(push("basin:append")))
        .stream(stream_name.clone());

    // Suppress on_append on S2Stream (on_read still inherited); grandchild keeps suppression.
    let suppressed_append = basin_replaced.with_timing(TimingConfig::new().without_on_append());
    let grandchild = suppressed_append.with_timing(TimingConfig::new());

    // Suppress both on S2 root -> zero callbacks.
    let fully_disabled = root
        .with_timing(TimingConfig::new().without_on_append().without_on_read())
        .basin(basin_name)
        .stream(stream_name);

    inherited_stream
        .append(sample_append_input())
        .await
        .unwrap();
    inherited_stream.read(ReadStart::SeqNum(0)).await.unwrap();

    basin_replaced.append(sample_append_input()).await.unwrap();
    basin_replaced.read(ReadStart::SeqNum(0)).await.unwrap();

    suppressed_append
        .append(sample_append_input())
        .await
        .unwrap();
    suppressed_append.read(ReadStart::SeqNum(0)).await.unwrap();

    grandchild.append(sample_append_input()).await.unwrap();
    grandchild.read(ReadStart::SeqNum(0)).await.unwrap();

    fully_disabled.append(sample_append_input()).await.unwrap();
    fully_disabled.read(ReadStart::SeqNum(0)).await.unwrap();

    // Session opened before overrides still fires root:append.
    let ticket = opened_before.submit(sample_append_input()).await.unwrap();
    ticket.await.unwrap();
    opened_before.close().await.unwrap();

    assert_eq!(
        *log.lock().unwrap(),
        vec![
            "root:append",
            "root:read",
            "basin:append",
            "root:read",
            "root:read",
            "root:read",
            "root:append",
        ]
    );

    // Every derived timing handle shared the parent client's single pooled HTTP/2 connection.
    assert_eq!(
        server.connection_count(),
        1,
        "C13: with_timing handles must share the pooled HTTP/2 connection"
    );

    // Parent S2::close() closes derived timing handles immediately (C12).
    root.close();
    let err = basin_replaced
        .append(sample_append_input())
        .await
        .unwrap_err();
    assert!(matches!(err, AppendError::ClientClosed(_)));
}

// ---------------------------------------------------------------------------
// A10: unary append() timing, retries, pre-send connect failures, and panics
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct FailFirstDialConnector {
    attempts: Arc<AtomicUsize>,
    delay: Duration,
    inner: hyper_util::client::legacy::connect::HttpConnector,
}

impl tower_service::Service<http::Uri> for FailFirstDialConnector {
    type Response = hyper_util::rt::TokioIo<tokio::net::TcpStream>;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, dst: http::Uri) -> Self::Future {
        let n = self.attempts.fetch_add(1, Ordering::SeqCst);
        let delay = self.delay;
        let mut inner = self.inner.clone();
        Box::pin(async move {
            if n == 0 {
                tokio::time::sleep(delay).await;
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "synthetic pre-send dial failure",
                )) as Self::Error);
            }
            inner.call(dst).await.map_err(Into::into)
        })
    }
}

// spec: r1 A1, A10, T11
#[tokio::test]
async fn spec_a10_unary_append_timing_retries_pre_send_failures_and_panics() {
    let (basin_name, stream_name) = test_basin_and_stream();

    // 1. Retried append (503 after send with retry-after-ms=25ms, then 200 OK), followed by
    //    terminal 400 and invalid AppendAck (ProtocolError -> must not invoke on_append).
    let server = MockH2Server::from_responses([
        CannedResponse::new(503, r#"{"code":"unavailable","message":"busy"}"#)
            .with_header("retry-after-ms", "25"),
        CannedResponse::new(200, proto_append_ack(10, 12))
            .with_header("content-type", "application/protobuf"),
        CannedResponse::new(400, r#"{"code":"bad_request","message":"nope"}"#),
        // Invalid ack: claims 1 record when 2 were submitted -> ProtocolError.
        CannedResponse::new(200, proto_append_ack(20, 21))
            .with_header("content-type", "application/protobuf"),
    ])
    .await;

    let events = Arc::new(Mutex::new(Vec::<AppendTimingEvent>::new()));
    let stream = server.stream_with(|cfg| {
        cfg.with_retry(fast_retry_config(3))
            .with_timing(TimingConfig::new().with_on_append({
                let events = events.clone();
                move |ev| events.lock().unwrap().push(ev.clone())
            }))
    });

    let input = AppendInput::new([AppendRecord::new("one"), AppendRecord::new("two")]);
    let expected_bytes = input.metered_bytes();

    let ack = stream.append(input.clone()).await.unwrap();
    assert_eq!(ack.start.seq_num, 10);
    assert_eq!(ack.end.seq_num, 12);

    // Terminal 400 and invalid ack must NOT fire on_append.
    assert!(matches!(
        stream.append(input.clone()).await,
        Err(AppendError::Server(_))
    ));
    assert!(matches!(
        stream.append(input).await,
        Err(AppendError::Protocol(_))
    ));

    let recorded = events.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1, "only the valid settled append fires");
    let ev = &recorded[0];
    assert_eq!(ev.operation(), "append");
    assert_eq!(ev.basin(), &basin_name);
    assert_eq!(ev.stream(), &stream_name);
    assert_eq!(ev.ack(), &ack);
    assert_eq!(ev.metered_bytes(), expected_bytes);
    assert_eq!(ev.num_records(), 2);
    assert_eq!(ev.send_attempts(), 2);
    assert!(ev.records().is_none());
    assert_eq!(ev.submitted_at(), ev.accepted_at());
    assert!(ev.accepted_at() <= ev.first_sent_at());
    assert!(ev.first_sent_at() < ev.sent_at());
    assert!(ev.sent_at().duration_since(ev.first_sent_at()) >= Duration::from_millis(20));
    assert!(ev.sent_at() <= ev.acked_at());
    assert!(format!("{ev:?}").contains("append"));

    // 2. Pre-send connection failure must NOT increment send_attempts; delay shows up in
    //    `first_sent_at - accepted_at`.
    let ok_server =
        MockH2Server::from_responses([CannedResponse::new(200, proto_append_ack(0, 1))
            .with_header("content-type", "application/protobuf")])
        .await;
    let pre_send_events = Arc::new(Mutex::new(Vec::<AppendTimingEvent>::new()));
    let dial_attempts = Arc::new(AtomicUsize::new(0));
    let connector = FailFirstDialConnector {
        attempts: dial_attempts.clone(),
        delay: Duration::from_millis(30),
        inner: hyper_util::client::legacy::connect::HttpConnector::new(),
    };
    let endpoints = S2Endpoints::single(ok_server.endpoint_url()).unwrap();
    let cfg = S2Config::new("test-token")
        .with_endpoints(endpoints)
        .with_retry(fast_retry_config(2))
        .with_timing(TimingConfig::new().with_on_append({
            let events = pre_send_events.clone();
            move |ev| events.lock().unwrap().push(ev.clone())
        }));
    let pre_send_client = S2::new_with_connector(cfg, connector).unwrap();
    let pre_send_stream = pre_send_client
        .basin(basin_name.clone())
        .stream(stream_name.clone());

    let ack = pre_send_stream.append(sample_append_input()).await.unwrap();
    assert_eq!(ack.start.seq_num, 0);
    assert_eq!(dial_attempts.load(Ordering::SeqCst), 2);
    let pre_ev = pre_send_events.lock().unwrap()[0].clone();
    assert_eq!(
        pre_ev.send_attempts(),
        1,
        "A10: pre-send connect failure must not count as a transport send"
    );
    assert_eq!(pre_ev.first_sent_at(), pre_ev.sent_at());
    assert!(
        pre_ev.first_sent_at().duration_since(pre_ev.accepted_at()) >= Duration::from_millis(25)
    );

    // 3. Flow-controlled 503 before any DATA chunk is handed to h2 must NOT count as a transport
    //    send or fix `first_sent_at` on unary `append()`.
    let zero_win_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let zero_win_addr = zero_win_listener.local_addr().unwrap();
    let zero_win_posts = Arc::new(AtomicUsize::new(0));
    let zero_win_task = tokio::spawn({
        let zero_win_posts = zero_win_posts.clone();
        async move {
            for conn_idx in 0usize..2 {
                let Ok((socket, _)) = zero_win_listener.accept().await else {
                    break;
                };
                let _ = socket.set_nodelay(true);
                let zero_win_posts = zero_win_posts.clone();
                tokio::spawn(async move {
                    let mut builder = h2::server::Builder::new();
                    if conn_idx == 0 {
                        // Zero initial stream window on conn 0 so POST DATA stays blocked until
                        // the early 503 server_draining response retires conn 0.
                        builder.initial_window_size(0);
                    }
                    let Ok(mut conn) = builder.handshake(socket).await else {
                        return;
                    };
                    while let Some(Ok((req, respond))) = conn.accept().await {
                        let zero_win_posts = zero_win_posts.clone();
                        tokio::spawn(async move {
                            if req.method() == Method::GET {
                                send_tail_json(respond, 200, 0, 1000);
                                return;
                            }
                            let n = zero_win_posts.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                send_json(
                                    respond,
                                    503,
                                    r#"{"code":"server_draining","message":"draining"}"#,
                                );
                            } else {
                                let mut body = req.into_body();
                                let _ = drain_body(&mut body).await;
                                send_proto(respond, proto_append_ack(0, 1));
                            }
                        });
                    }
                });
            }
        }
    });

    let zero_win_events = Arc::new(Mutex::new(Vec::<AppendTimingEvent>::new()));
    let zero_win_endpoints =
        S2Endpoints::single(format!("http://{zero_win_addr}")).expect("valid endpoint");
    let zero_win_client = S2::new(
        S2Config::new("test-token")
            .with_endpoints(zero_win_endpoints)
            .with_retry(fast_retry_config(2))
            .with_timing(TimingConfig::new().with_on_append({
                let events = zero_win_events.clone();
                move |ev| events.lock().unwrap().push(ev.clone())
            })),
    )
    .unwrap();
    let zero_win_stream = zero_win_client
        .basin(basin_name.clone())
        .stream(stream_name.clone());
    // Complete H2 handshake + SETTINGS(INITIAL_WINDOW_SIZE=0) on conn 0 first.
    zero_win_stream.check_tail().await.unwrap();
    let zw_ack = zero_win_stream.append(sample_append_input()).await.unwrap();
    assert_eq!(zw_ack.start.seq_num, 0);
    assert_eq!(zero_win_posts.load(Ordering::SeqCst), 2);
    let zw_ev = zero_win_events.lock().unwrap()[0].clone();
    assert_eq!(
        zw_ev.send_attempts(),
        1,
        "A10: flow-controlled 503 before any DATA send_data must not count as a send attempt"
    );
    assert_eq!(zw_ev.first_sent_at(), zw_ev.sent_at());
    assert!(zw_ev.first_sent_at().duration_since(zw_ev.accepted_at()) >= Duration::from_millis(20));
    zero_win_task.abort();

    // 3b. A1: an early 200 AppendAck arriving before any DATA chunk is handed to h2 must fail
    //     with ProtocolError (non-retryable) whether timing is disabled or enabled, and even after
    //     a prior sent 503 attempt (never leaking attempt 1's sent_at or firing on_append).
    let early_ok_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let early_ok_addr = early_ok_listener.local_addr().unwrap();
    let release_early_body = Arc::new(Notify::new());
    let early_ok_task = tokio::spawn({
        let release_early_body = release_early_body.clone();
        async move {
            for conn_idx in 0usize..2 {
                let Ok((socket, _)) = early_ok_listener.accept().await else {
                    break;
                };
                let _ = socket.set_nodelay(true);
                let release_early_body = release_early_body.clone();
                tokio::spawn(async move {
                    let mut builder = h2::server::Builder::new();
                    if conn_idx == 0 {
                        builder.initial_window_size(0);
                    } else {
                        // Use the 65,535-byte connection window and hold attempt 1's RecvStream
                        // open without releasing capacity so attempt 1 exhausts the connection
                        // window to 0 and attempt 2 cannot hand off any DATA before the early 200.
                        builder.initial_connection_window_size(65_535);
                    }
                    let Ok(mut conn) = builder.handshake(socket).await else {
                        return;
                    };
                    let conn_posts = Arc::new(AtomicUsize::new(0));
                    while let Some(Ok((req, respond))) = conn.accept().await {
                        let conn_posts = conn_posts.clone();
                        let release_early_body = release_early_body.clone();
                        tokio::spawn(async move {
                            if req.method() == Method::GET {
                                send_tail_json(respond, 200, 0, 1000);
                                return;
                            }
                            let post_n = conn_posts.fetch_add(1, Ordering::SeqCst);
                            if conn_idx == 1 && post_n == 0 {
                                let mut body = req.into_body();
                                let mut received = 0usize;
                                while received < 65_535 {
                                    let Some(Ok(chunk)) = body.data().await else {
                                        break;
                                    };
                                    received += chunk.len();
                                }
                                send_json(
                                    respond,
                                    503,
                                    r#"{"code":"unavailable","message":"busy"}"#,
                                );
                                // Keep `body` alive so h2 does not reclaim the 65,535-byte
                                // connection window before attempt 2 opens on this connection.
                                release_early_body.notified().await;
                                drop(body);
                            } else {
                                send_proto(respond, proto_append_ack(0, 1));
                            }
                        });
                    }
                });
            }
        }
    });
    let early_ok_endpoints =
        S2Endpoints::single(format!("http://{early_ok_addr}")).expect("valid endpoint");

    // Disabled-timing client hits conn 0 (zero stream window -> early 200 -> ProtocolError).
    let early_disabled = S2::new(
        S2Config::new("test-token")
            .with_endpoints(early_ok_endpoints.clone())
            .with_retry(fast_retry_config(2)),
    )
    .unwrap()
    .basin(basin_name.clone())
    .stream(stream_name.clone());
    early_disabled.check_tail().await.unwrap();
    assert!(matches!(
        early_disabled.append(sample_append_input()).await,
        Err(AppendError::Protocol(_))
    ));

    // Enabled-timing client hits conn 1: attempt 1 sends 65,535 bytes (exhausting connection
    // window) then gets 503 unavailable; attempt 2 reuses conn 1 with 0 window and receives early
    // 200 before any DATA -> ProtocolError, zero on_append callbacks (attempt 1's sent_at never
    // leaks).
    let early_events = Arc::new(Mutex::new(Vec::<AppendTimingEvent>::new()));
    let early_enabled = S2::new(
        S2Config::new("test-token")
            .with_endpoints(early_ok_endpoints)
            .with_retry(fast_retry_config(2))
            .with_timing(TimingConfig::new().with_on_append({
                let events = early_events.clone();
                move |ev| events.lock().unwrap().push(ev.clone())
            })),
    )
    .unwrap()
    .basin(basin_name.clone())
    .stream(stream_name.clone());
    early_enabled.check_tail().await.unwrap();
    let large_input = AppendInput::new([AppendRecord::new(vec![b'x'; 70 * 1024])]);
    let early_res = early_enabled.append(large_input).await;
    assert!(
        matches!(early_res, Err(AppendError::Protocol(_))),
        "expected ProtocolError for early 200 on attempt 2, got {early_res:?}"
    );
    assert!(
        early_events.lock().unwrap().is_empty(),
        "early 200 before DATA handoff must not invoke on_append"
    );
    release_early_body.notify_waiters();
    early_ok_task.abort();

    // 3c. A1 / T10: if 200 headers arrive before any DATA handoff and upload window opens while
    //     collecting the response body, the client must not retroactively upload DATA or accept
    //     the early ack.
    let late_window_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let late_window_addr = late_window_listener.local_addr().unwrap();
    let (leaked_tx, leaked_rx) = tokio::sync::oneshot::channel::<usize>();
    let late_window_task = tokio::spawn(async move {
        let Ok((socket, _)) = late_window_listener.accept().await else {
            return;
        };
        let _ = socket.set_nodelay(true);
        let Ok(mut conn) = h2::server::Builder::new()
            .initial_connection_window_size(65_535)
            .handshake(socket)
            .await
        else {
            return;
        };
        let held_body: Arc<Mutex<Option<h2::RecvStream>>> = Arc::new(Mutex::new(None));
        let leaked_tx = Arc::new(Mutex::new(Some(leaked_tx)));
        let posts = Arc::new(AtomicUsize::new(0));
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            let held_body = held_body.clone();
            let leaked_tx = leaked_tx.clone();
            let posts = posts.clone();
            tokio::spawn(async move {
                if req.method() == Method::GET {
                    send_tail_json(respond, 200, 0, 1000);
                    return;
                }
                if posts.fetch_add(1, Ordering::SeqCst) == 0 {
                    let mut body = req.into_body();
                    let mut received = 0usize;
                    while received < 65_535 {
                        let Some(Ok(chunk)) = body.data().await else {
                            break;
                        };
                        received += chunk.len();
                    }
                    *held_body.lock().unwrap() = Some(body);
                    send_json(respond, 503, r#"{"code":"unavailable","message":"busy"}"#);
                } else {
                    let mut body = req.into_body();
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/protobuf")
                        .body(())
                        .unwrap();
                    let Ok(mut send) = respond.send_response(resp, false) else {
                        return;
                    };
                    // Give the client time to observe the early 200 headers, then release the
                    // exhausted connection window before sending the response body.
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    let _ = held_body.lock().unwrap().take();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    let _ = send.send_data(proto_append_ack(0, 1).into(), true);
                    let leaked = drain_until_cancel(
                        &mut body,
                        "early 200 before DATA handoff must not upload during body collection",
                    )
                    .await;
                    if let Some(tx) = leaked_tx.lock().unwrap().take() {
                        let _ = tx.send(leaked);
                    }
                }
            });
        }
    });
    let late_window_events = Arc::new(Mutex::new(Vec::<AppendTimingEvent>::new()));
    let late_window_stream = S2::new(
        S2Config::new("test-token")
            .with_endpoints(
                S2Endpoints::single(format!("http://{late_window_addr}")).expect("valid endpoint"),
            )
            .with_retry(fast_retry_config(2))
            .with_timing(TimingConfig::new().with_on_append({
                let events = late_window_events.clone();
                move |ev| events.lock().unwrap().push(ev.clone())
            })),
    )
    .unwrap()
    .basin(basin_name)
    .stream(stream_name);
    late_window_stream.check_tail().await.unwrap();
    let late_window_res = late_window_stream
        .append(AppendInput::new([AppendRecord::new(vec![b'y'; 70 * 1024])]))
        .await;
    assert!(
        matches!(late_window_res, Err(AppendError::Protocol(_))),
        "expected ProtocolError when 200 headers precede window opening, got {late_window_res:?}"
    );
    assert!(
        late_window_events.lock().unwrap().is_empty(),
        "early 200 before DATA handoff must not invoke on_append"
    );
    assert_eq!(
        leaked_rx.await.unwrap(),
        0,
        "client must not retroactively send DATA after early 200 headers"
    );
    late_window_task.abort();

    // 3d. Non-append unary requests (e.g. create_stream) still continue uploading while
    //     collecting a 2xx response if the server sends 2xx headers before opening the window.
    let non_append_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let non_append_addr = non_append_listener.local_addr().unwrap();
    let non_append_task = tokio::spawn(async move {
        let Ok((socket, _)) = non_append_listener.accept().await else {
            return;
        };
        let _ = socket.set_nodelay(true);
        let Ok(mut conn) = h2::server::Builder::new()
            .initial_connection_window_size(65_535)
            .handshake(socket)
            .await
        else {
            return;
        };
        let held_body: Arc<Mutex<Option<h2::RecvStream>>> = Arc::new(Mutex::new(None));
        while let Some(Ok((req, mut respond))) = conn.accept().await {
            let held_body = held_body.clone();
            tokio::spawn(async move {
                if req.method() == Method::GET {
                    send_tail_json(respond, 200, 0, 1000);
                    return;
                }
                if req.uri().path().ends_with("/records") {
                    let mut body = req.into_body();
                    let mut received = 0usize;
                    while received < 65_535 {
                        let Some(Ok(chunk)) = body.data().await else {
                            break;
                        };
                        received += chunk.len();
                    }
                    *held_body.lock().unwrap() = Some(body);
                    send_json(respond, 503, r#"{"code":"unavailable","message":"busy"}"#);
                    return;
                }
                // Non-append JSON POST (`create_stream`): send 201 headers while connection window
                // is exhausted, release the window, read the request body to completion, then
                // finish the response body.
                let mut body = req.into_body();
                let resp = http::Response::builder()
                    .status(201)
                    .header("content-type", "application/json")
                    .body(())
                    .unwrap();
                let Ok(mut send) = respond.send_response(resp, false) else {
                    return;
                };
                tokio::time::sleep(Duration::from_millis(15)).await;
                let _ = held_body.lock().unwrap().take();
                let req_body = drain_body(&mut body).await;
                assert!(
                    !req_body.is_empty(),
                    "non-append unary request must finish uploading while collecting 2xx response"
                );
                let _ = send.send_data(
                    bytes::Bytes::from_static(
                        br#"{"name":"my-stream","created_at":"2026-01-01T00:00:00Z"}"#,
                    ),
                    true,
                );
            });
        }
    });
    let non_append_client = S2::new(
        S2Config::new("test-token")
            .with_endpoints(
                S2Endpoints::single(format!("http://{non_append_addr}")).expect("valid endpoint"),
            )
            .with_retry(no_retry_config())
            .with_request_timeout(Duration::from_secs(2)),
    )
    .unwrap();
    let (non_append_basin_name, non_append_stream_name) = test_basin_and_stream();
    let non_append_basin = non_append_client.basin(non_append_basin_name);
    let non_append_stream = non_append_basin.stream(non_append_stream_name.clone());
    non_append_stream.check_tail().await.unwrap();
    // Exhaust connection window with a failed append.
    let _ = non_append_stream
        .append(AppendInput::new([AppendRecord::new(vec![b'z'; 70 * 1024])]))
        .await;
    // Now `create_stream` must still upload its JSON body after early 201 headers and succeed.
    let created = non_append_basin
        .create_stream(s2_sdk::types::CreateStreamInput::new(
            non_append_stream_name,
        ))
        .await
        .expect("non-append unary request must continue uploading while collecting 2xx response");
    assert_eq!(created.name.as_ref(), "my-stream");
    non_append_task.abort();

    // 4. Panicking on_append is caught and ignored; append() still succeeds.
    let panic_hits = Arc::new(AtomicUsize::new(0));
    let panic_stream = ok_server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let hits = panic_hits.clone();
                move |_| {
                    hits.fetch_add(1, Ordering::SeqCst);
                    panic!("observer boom");
                }
            }))
    });
    assert_eq!(
        panic_stream
            .append(sample_append_input())
            .await
            .unwrap()
            .start
            .seq_num,
        0
    );
    assert_eq!(panic_hits.load(Ordering::SeqCst), 1);
}

// ---------------------------------------------------------------------------
// A10: AppendSession ordering, backpressure, permits, handovers, reentrancy
// ---------------------------------------------------------------------------

// spec: r1 A10, A7, A8, A9, T6a, T6b, T11
#[tokio::test]
async fn spec_a10_append_session_ordering_backpressure_permits_handovers_and_reentrancy() {
    // Part 1: Strict A9/ticket/flush/close ordering + backpressure + permit.submit + delayed poll.
    let ack_gates: Arc<Mutex<Vec<Arc<Notify>>>> = Arc::new(Mutex::new(Vec::new()));
    let next_seq = Arc::new(AtomicUsize::new(0));
    let server = MockH2Server::start({
        let ack_gates = ack_gates.clone();
        let next_seq = next_seq.clone();
        move |_conn_id, req, respond| {
            let ack_gates = ack_gates.clone();
            let next_seq = next_seq.clone();
            async move {
                let Some(mut tx) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                while let Some(input) = read_append_input(&mut body, &mut buf).await {
                    let gate = {
                        let mut g = ack_gates.lock().unwrap();
                        if g.is_empty() {
                            None
                        } else {
                            Some(g.remove(0))
                        }
                    };
                    if let Some(gate) = gate {
                        gate.notified().await;
                    }
                    let start = next_seq.fetch_add(input.records.len(), Ordering::SeqCst) as u64;
                    tx.send_ack(start, start + input.records.len() as u64, false, false);
                }
            }
        }
    })
    .await;

    let events = Arc::new(Mutex::new(Vec::<AppendTimingEvent>::new()));
    let session_slot: Arc<Mutex<Option<Arc<AppendSession>>>> = Arc::new(Mutex::new(None));
    let ticket_slot: Arc<Mutex<Option<BatchTicket>>> = Arc::new(Mutex::new(None));
    let observed_states = Arc::new(Mutex::new(Vec::<(u64, usize, bool)>::new()));
    let ticket_settled_during_cb = Arc::new(AtomicBool::new(false));

    let stream = server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let events = events.clone();
                let session_slot = session_slot.clone();
                let ticket_slot = ticket_slot.clone();
                let observed_states = observed_states.clone();
                let ticket_settled_during_cb = ticket_settled_during_cb.clone();
                move |ev| {
                    events.lock().unwrap().push(ev.clone());
                    if let Some(sess) = session_slot.lock().unwrap().as_ref() {
                        let st = sess.state();
                        observed_states.lock().unwrap().push((
                            st.acked_batches,
                            st.unacked_batches,
                            matches!(st.status, AppendSessionStatus::Closed),
                        ));
                    }
                    if ev.ack().start.seq_num == 0
                        && let Some(t) = ticket_slot.lock().unwrap().as_mut()
                        && t.now_or_never().is_some()
                    {
                        ticket_settled_during_cb.store(true, Ordering::SeqCst);
                    }
                }
            }))
    });

    // 1 MiB max_unacked_bytes so two 700 KiB batches trigger backpressure.
    let session = Arc::new(
        stream
            .append_session(AppendSessionConfig::new().with_max_unacked_bytes(1024 * 1024))
            .unwrap(),
    );
    *session_slot.lock().unwrap() = Some(session.clone());

    let gate0 = Arc::new(Notify::new());
    ack_gates.lock().unwrap().push(gate0.clone());

    let b0 = sized_append_input(700 * 1024);
    let b1 = sized_append_input(700 * 1024);

    let t0 = session.submit(b0).await.unwrap();
    *ticket_slot.lock().unwrap() = Some(t0);

    // Delayed first poll: construct future, sleep 30ms, then start polling (blocked on capacity).
    let mut b1_fut = std::pin::pin!(session.submit(b1));
    tokio::time::sleep(Duration::from_millis(30)).await;
    let first_poll_at = Instant::now();
    assert!(futures_util::poll!(b1_fut.as_mut()).is_pending());
    tokio::time::sleep(Duration::from_millis(35)).await;

    // Release batch 0 ack -> frees capacity for batch 1.
    gate0.notify_one();
    let t1 = b1_fut.await.unwrap();
    t1.await.unwrap();
    let t0 = ticket_slot.lock().unwrap().take().unwrap();
    assert_eq!(t0.await.unwrap().start.seq_num, 0);

    // Test split reserve() + hold 30ms + permit.submit() -> submitted_at == accepted_at.
    let permit = session.reserve(64).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;
    let permit_submit_at = Instant::now();
    let t2 = permit.submit(sample_append_input()).unwrap();
    t2.await.unwrap();

    // Final ack during Closing: state() inside on_append already observes status == Closed.
    let gate3 = Arc::new(Notify::new());
    ack_gates.lock().unwrap().push(gate3.clone());
    let t3 = session.submit(sample_append_input()).await.unwrap();
    let close_task = tokio::spawn({
        let session = session.clone();
        async move { session.close().await }
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    gate3.notify_one();
    let (close_res, ack3) = tokio::join!(close_task, t3);
    close_res.unwrap().unwrap();
    ack3.unwrap();

    assert!(
        !ticket_settled_during_cb.load(Ordering::SeqCst),
        "A10: affected ticket must not settle before on_append returns"
    );

    let recorded = events.lock().unwrap().clone();
    assert_eq!(recorded.len(), 4);
    assert_eq!(
        recorded
            .iter()
            .map(|e| e.ack().start.seq_num)
            .collect::<Vec<_>>(),
        vec![0, 1, 2, 3],
        "callbacks must run serially in ack order"
    );
    // Batch 1: first polled at `first_poll_at`, then waited >= 30ms for capacity.
    assert!(recorded[1].submitted_at() >= first_poll_at);
    assert!(
        recorded[1]
            .accepted_at()
            .duration_since(recorded[1].submitted_at())
            >= Duration::from_millis(25)
    );
    // Batch 2 (permit.submit): excludes reserve() wait and 30ms permit hold time.
    assert_eq!(recorded[2].submitted_at(), recorded[2].accepted_at());
    assert!(recorded[2].submitted_at() >= permit_submit_at);
    // Final ack during Closing: state() inside on_append already saw acked=4, unacked=0, Closed.
    let states = observed_states.lock().unwrap().clone();
    assert_eq!(states[3], (4, 0, true));

    // Part 2: T6a planned handover (no resend -> send_attempts == 1) vs T6b server_draining
    //         resend (send_attempts == 2, first_sent_at < sent_at).
    let attempt_no = Arc::new(AtomicUsize::new(0));
    let handover_server = MockH2Server::start({
        let attempt_no = attempt_no.clone();
        move |_conn_id, req, respond| {
            let attempt_no = attempt_no.clone();
            async move {
                let n = attempt_no.fetch_add(1, Ordering::SeqCst);
                let Some(mut tx) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                match n {
                    0 => {
                        // Attempt 1: ack batch 0 with reconnect_advised=true (T6a), let batch 1
                        // wait in inflight unsent while draining, then end cleanly.
                        let _ = read_append_input(&mut body, &mut buf).await.unwrap();
                        tx.send_ack(0, 1, true, true);
                    }
                    1 => {
                        // Attempt 2: receive batch 1 AND batch 2; ack batch 1, then send
                        // server_draining terminal error (T6b) before acking batch 2 so batch 2
                        // must be resent on attempt 3!
                        let _ = read_append_input(&mut body, &mut buf).await.unwrap();
                        let _ = read_append_input(&mut body, &mut buf).await.unwrap();
                        tx.send_ack(1, 2, false, false);
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        tx.send_terminal(
                            503,
                            br#"{"code":"server_draining","message":"draining"}"#,
                        );
                    }
                    _ => {
                        // Attempt 3: receive resent batch 2 and ack cleanly.
                        while read_append_input(&mut body, &mut buf).await.is_some() {
                            tx.send_ack(2, 3, false, false);
                        }
                    }
                }
            }
        }
    })
    .await;

    let handover_events = Arc::new(Mutex::new(Vec::<AppendTimingEvent>::new()));
    let handover_stream = handover_server.stream_with(|cfg| {
        cfg.with_retry(fast_retry_config(3))
            .with_timing(TimingConfig::new().with_on_append({
                let events = handover_events.clone();
                move |ev| events.lock().unwrap().push(ev.clone())
            }))
    });
    let h_sess = handover_stream
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let ht0 = h_sess.submit(sample_append_input()).await.unwrap();
    ht0.await.unwrap(); // triggers T6a handover after ack 0
    let ht1 = h_sess.submit(sample_append_input()).await.unwrap();
    let ht2 = h_sess.submit(sample_append_input()).await.unwrap();
    ht1.await.unwrap();
    ht2.await.unwrap();
    h_sess.close().await.unwrap();

    let h_recorded = handover_events.lock().unwrap().clone();
    assert_eq!(h_recorded.len(), 3);
    assert_eq!(h_recorded[0].send_attempts(), 1);
    assert_eq!(
        h_recorded[1].send_attempts(),
        1,
        "T6a handover without resending must report send_attempts == 1"
    );
    assert_eq!(h_recorded[1].first_sent_at(), h_recorded[1].sent_at());
    assert_eq!(
        h_recorded[2].send_attempts(),
        2,
        "T6b server_draining resend must report send_attempts == 2"
    );
    assert!(h_recorded[2].first_sent_at() < h_recorded[2].sent_at());

    // Part 3: Reentrant abort() + panic inside on_append must NOT undo committed ack 0 and must
    //         still settle ticket 0 cleanly while failing batch 1 without firing on_append.
    let abort_gate = Arc::new(Notify::new());
    let reentrant_server = MockH2Server::start({
        let abort_gate = abort_gate.clone();
        move |_conn_id, req, respond| {
            let abort_gate = abort_gate.clone();
            async move {
                let Some(mut tx) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                let _ = read_append_input(&mut body, &mut buf).await.unwrap();
                let _ = read_append_input(&mut body, &mut buf).await.unwrap();
                tx.send_ack(0, 1, false, false);
                abort_gate.notified().await;
            }
        }
    })
    .await;

    let reentrant_events = Arc::new(Mutex::new(Vec::<AppendTimingEvent>::new()));
    let r_sess_slot: Arc<Mutex<Option<Arc<AppendSession>>>> = Arc::new(Mutex::new(None));
    let r_stream = reentrant_server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let events = reentrant_events.clone();
                let slot = r_sess_slot.clone();
                move |ev| {
                    events.lock().unwrap().push(ev.clone());
                    if let Some(sess) = slot.lock().unwrap().as_ref() {
                        sess.abort();
                    }
                    panic!("panic after reentrant abort");
                }
            }))
    });
    let r_sess = Arc::new(r_stream.append_session(AppendSessionConfig::new()).unwrap());
    *r_sess_slot.lock().unwrap() = Some(r_sess.clone());

    let rt0 = r_sess.submit(sample_append_input()).await.unwrap();
    let rt1 = r_sess.submit(sample_append_input()).await.unwrap();
    let ack0 = rt0
        .await
        .expect("committed ack 0 must survive abort + panic");
    assert_eq!(ack0.start.seq_num, 0);
    assert!(rt1.await.is_err(), "batch 1 must fail after abort");
    assert!(r_sess.close().await.is_err());
    abort_gate.notify_one();
    assert_eq!(
        reentrant_events.lock().unwrap().len(),
        1,
        "only committed batch 0 fires on_append"
    );
}

// ---------------------------------------------------------------------------
// A10: multi-threaded strict flush/close/ticket ordering & reentrant actions
// ---------------------------------------------------------------------------

// spec: r1 A10, A7, A8, A9, C12
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a10_multi_thread_strict_ordering_and_reentrant_callbacks() {
    // 1. Multi-threaded strict ordering: hold `on_append` on an AtomicBool while concurrent
    //    `ticket`, `flush()`, and `close()` (both pre-existing AND started *after* callback entry
    //    while `state().status` is already `Closed`) run on other worker threads. None may finish
    //    until `on_append` returns.
    let ack_gate = Arc::new(Notify::new());
    let server = MockH2Server::start({
        let ack_gate = ack_gate.clone();
        move |_conn_id, req, respond| {
            let ack_gate = ack_gate.clone();
            async move {
                let Some(mut tx) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                let mut seq = 0u64;
                while let Some(input) = read_append_input(&mut body, &mut buf).await {
                    ack_gate.notified().await;
                    let end = seq + input.records.len() as u64;
                    tx.send_ack(seq, end, false, false);
                    seq = end;
                }
            }
        }
    })
    .await;

    struct ReleaseOnDrop(Arc<AtomicBool>);
    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    let entered = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let release_guard = ReleaseOnDrop(release.clone());
    let stream = server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let entered = entered.clone();
                let release = release.clone();
                move |_| {
                    entered.store(true, Ordering::Release);
                    let cb_deadline = std::time::Instant::now() + Duration::from_secs(5);
                    while !release.load(Ordering::Acquire)
                        && std::time::Instant::now() < cb_deadline
                    {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            }))
    });

    let session = Arc::new(stream.append_session(AppendSessionConfig::new()).unwrap());
    let mut ticket = session.submit(sample_append_input()).await.unwrap();
    let flush_before = tokio::spawn({
        let session = session.clone();
        async move { session.flush().await }
    });
    let close_before = tokio::spawn({
        let session = session.clone();
        async move { session.close().await }
    });

    // Wait for `close_before` to move the session into `Closing`, then release the ack.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !matches!(session.state().status, AppendSessionStatus::Closing) {
        assert!(
            std::time::Instant::now() < deadline,
            "session did not enter Closing"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    ack_gate.notify_one();

    // Wait on the OS thread until the worker is blocked inside `on_append`.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !entered.load(Ordering::Acquire) {
        assert!(
            std::time::Instant::now() < deadline,
            "on_append was never entered"
        );
        std::thread::sleep(Duration::from_millis(1));
    }

    // While `on_append` is blocked, A9 state already shows the committed ack and `Closed`.
    let st = session.state();
    assert_eq!(st.acked_batches, 1);
    assert_eq!(st.unacked_batches, 0);
    assert!(matches!(st.status, AppendSessionStatus::Closed));

    // Poll concurrent `flush()` and `close()` directly on this thread while `on_append` is blocked
    // (after state is already Closed), proving both futures actually poll to `Pending` rather than
    // settling early.
    let mut flush_during = std::pin::pin!(session.flush());
    let mut close_during = std::pin::pin!(session.close());

    // Use OS sleep (the blocked worker thread may own Tokio's timer driver).
    std::thread::sleep(Duration::from_millis(30));

    // Poll `ticket`, `flush_during`, and `close_during` directly on the test thread so LIFO-slot
    // scheduling cannot mask an early settlement.
    assert!(
        (&mut ticket).now_or_never().is_none(),
        "A10: ticket must not settle while on_append is running"
    );
    assert!(
        (&mut flush_during).now_or_never().is_none(),
        "A10: concurrent flush() started during on_append must remain Pending"
    );
    assert!(
        (&mut close_during).now_or_never().is_none(),
        "A10: concurrent close() started during on_append must remain Pending"
    );
    assert!(
        !flush_before.is_finished(),
        "A10: pre-existing flush() must not finish while on_append is running"
    );
    assert!(
        !close_before.is_finished(),
        "A10: pre-existing close() must not finish while on_append is running"
    );

    drop(release_guard);

    assert_eq!(ticket.await.unwrap().start.seq_num, 0);
    flush_before.await.unwrap().unwrap();
    close_before.await.unwrap().unwrap();
    flush_during.await.unwrap();
    close_during.await.unwrap();

    // 2. Reentrant `S2::close()`, reentrant graceful `session.close().now_or_never()` (idle), and
    //    reentrant `submit()` + `close().now_or_never()` inside `on_append`.
    let (basin_name, stream_name) = test_basin_and_stream();

    // 2a. Reentrant `S2::close()` inside `on_append`: batch 0 settles Ok, batch 1 fails,
    //     on_append fires once.
    let hold_b1 = Arc::new(Notify::new());
    let s2_close_server = MockH2Server::start({
        let hold_b1 = hold_b1.clone();
        move |_conn_id, req, respond| {
            let hold_b1 = hold_b1.clone();
            async move {
                let Some(mut tx) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                let _ = read_append_input(&mut body, &mut buf).await.unwrap();
                let _ = read_append_input(&mut body, &mut buf).await.unwrap();
                tx.send_ack(0, 1, false, false);
                hold_b1.notified().await;
            }
        }
    })
    .await;

    let client_slot: Arc<Mutex<Option<S2>>> = Arc::new(Mutex::new(None));
    let s2_close_hits = Arc::new(AtomicUsize::new(0));
    let client = s2_close_server.client_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let client_slot = client_slot.clone();
                let hits = s2_close_hits.clone();
                move |_| {
                    hits.fetch_add(1, Ordering::SeqCst);
                    if let Some(c) = client_slot.lock().unwrap().as_ref() {
                        c.close();
                    }
                }
            }))
    });
    *client_slot.lock().unwrap() = Some(client.clone());
    let sess_c = client
        .basin(basin_name.clone())
        .stream(stream_name.clone())
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let tc0 = sess_c.submit(sample_append_input()).await.unwrap();
    let tc1 = sess_c.submit(sample_append_input()).await.unwrap();
    assert_eq!(tc0.await.unwrap().start.seq_num, 0);
    assert!(tc1.await.is_err());
    assert!(sess_c.close().await.is_err());
    hold_b1.notify_one();
    assert_eq!(s2_close_hits.load(Ordering::SeqCst), 1);

    // 2b. Reentrant graceful `close().now_or_never()` on idle session + reentrant
    //     `submit()` followed by `close().now_or_never()`.
    let echo_server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut tx) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        let mut seq = 0u64;
        while let Some(input) = read_append_input(&mut body, &mut buf).await {
            let end = seq + input.records.len() as u64;
            tx.send_ack(seq, end, false, false);
            seq = end;
        }
    })
    .await;

    // 2b-i: idle `close().now_or_never()` returns None (waits for callback + settlement), then
    // finishes cleanly and rejects subsequent submits.
    let idle_sess_slot: Arc<Mutex<Option<Arc<AppendSession>>>> = Arc::new(Mutex::new(None));
    let idle_close_polled_pending = Arc::new(AtomicBool::new(false));
    let idle_stream = echo_server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let slot = idle_sess_slot.clone();
                let pending = idle_close_polled_pending.clone();
                move |_| {
                    if let Some(s) = slot.lock().unwrap().as_ref() {
                        pending.store(s.close().now_or_never().is_none(), Ordering::SeqCst);
                    }
                }
            }))
    });
    let idle_sess = Arc::new(
        idle_stream
            .append_session(AppendSessionConfig::new())
            .unwrap(),
    );
    *idle_sess_slot.lock().unwrap() = Some(idle_sess.clone());
    let ti0 = idle_sess.submit(sample_append_input()).await.unwrap();
    assert_eq!(ti0.await.unwrap().start.seq_num, 0);
    assert!(idle_close_polled_pending.load(Ordering::SeqCst));
    idle_sess.close().await.unwrap();
    assert!(matches!(
        idle_sess.submit(sample_append_input()).await,
        Err(AppendError::SessionClosed(_))
    ));

    // 2b-ii: reentrant `submit()` + `close().now_or_never()` on ack 0 -> batch 1 drains cleanly
    // before close finishes, and both batches fire `on_append` in order [0, 1].
    let sc_sess_slot: Arc<Mutex<Option<Arc<AppendSession>>>> = Arc::new(Mutex::new(None));
    let sc_ticket1: Arc<Mutex<Option<BatchTicket>>> = Arc::new(Mutex::new(None));
    let sc_seqs = Arc::new(Mutex::new(Vec::<u64>::new()));
    let sc_close_polled_pending = Arc::new(AtomicBool::new(false));
    let sc_stream = echo_server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let slot = sc_sess_slot.clone();
                let ticket1 = sc_ticket1.clone();
                let seqs = sc_seqs.clone();
                let pending = sc_close_polled_pending.clone();
                move |ev| {
                    seqs.lock().unwrap().push(ev.ack().start.seq_num);
                    if ev.ack().start.seq_num == 0
                        && let Some(s) = slot.lock().unwrap().as_ref()
                    {
                        let t1 = s
                            .submit(sample_append_input())
                            .now_or_never()
                            .expect("capacity free for reentrant submit")
                            .expect("reentrant submit succeeds");
                        *ticket1.lock().unwrap() = Some(t1);
                        pending.store(s.close().now_or_never().is_none(), Ordering::SeqCst);
                    }
                }
            }))
    });
    let sc_sess = Arc::new(
        sc_stream
            .append_session(AppendSessionConfig::new())
            .unwrap(),
    );
    *sc_sess_slot.lock().unwrap() = Some(sc_sess.clone());
    let ts0 = sc_sess.submit(sample_append_input()).await.unwrap();
    assert_eq!(ts0.await.unwrap().start.seq_num, 0);
    sc_sess.close().await.unwrap();
    assert!(
        sc_close_polled_pending.load(Ordering::SeqCst),
        "A10: reentrant close().now_or_never() must remain pending until drained"
    );
    let ts1 = sc_ticket1.lock().unwrap().take().expect("reentrant ticket");
    assert_eq!(ts1.await.unwrap().start.seq_num, 1);
    assert_eq!(*sc_seqs.lock().unwrap(), vec![0, 1]);

    // 3. Delayed `Into` conversions verify public entry capture for `submitted_at`, post-debit
    //    capture for uncontended `accepted_at` (on `AppendSession` and `Producer`), and entry
    //    capture with `submitted_at == accepted_at` on `BatchPermit::submit` and
    //    `RecordPermit::submit`.
    struct SlowAppendInput {
        delay: Duration,
        converted_at: Arc<Mutex<Option<Instant>>>,
    }
    impl From<SlowAppendInput> for AppendInput {
        fn from(value: SlowAppendInput) -> Self {
            std::thread::sleep(value.delay);
            *value.converted_at.lock().unwrap() = Some(Instant::now());
            sample_append_input()
        }
    }

    struct SlowAppendRecord {
        delay: Duration,
        converted_at: Arc<Mutex<Option<Instant>>>,
    }
    impl From<SlowAppendRecord> for AppendRecord {
        fn from(value: SlowAppendRecord) -> Self {
            std::thread::sleep(value.delay);
            *value.converted_at.lock().unwrap() = Some(Instant::now());
            AppendRecord::new("slow-rec")
        }
    }

    let delay = Duration::from_millis(20);
    let entry_events = Arc::new(Mutex::new(Vec::<AppendTimingEvent>::new()));
    let entry_stream = echo_server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let events = entry_events.clone();
                move |ev| events.lock().unwrap().push(ev.clone())
            }))
    });

    // 3a. AppendSession::submit() and BatchPermit::submit().
    let asess = entry_stream
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let batch_conv_done = Arc::new(Mutex::new(None));
    let t_slow_batch = asess
        .submit(SlowAppendInput {
            delay,
            converted_at: batch_conv_done.clone(),
        })
        .await
        .unwrap();
    t_slow_batch.await.unwrap();

    let bpermit = asess.reserve(64).await.unwrap();
    let permit_batch_conv_done = Arc::new(Mutex::new(None));
    let t_slow_bpermit = bpermit
        .submit(SlowAppendInput {
            delay,
            converted_at: permit_batch_conv_done.clone(),
        })
        .unwrap();
    t_slow_bpermit.await.unwrap();
    asess.close().await.unwrap();

    // 3b. Producer::submit() and RecordPermit::submit().
    let prod = entry_stream
        .producer(ProducerConfig::new().with_linger(Duration::ZERO))
        .unwrap();
    let rec_conv_done = Arc::new(Mutex::new(None));
    let t_slow_rec = prod
        .submit(SlowAppendRecord {
            delay,
            converted_at: rec_conv_done.clone(),
        })
        .await
        .unwrap();
    t_slow_rec.await.unwrap();

    let rpermit = prod.reserve(64).await.unwrap();
    let permit_rec_conv_done = Arc::new(Mutex::new(None));
    let t_slow_rpermit = rpermit
        .submit(SlowAppendRecord {
            delay,
            converted_at: permit_rec_conv_done.clone(),
        })
        .unwrap();
    t_slow_rpermit.await.unwrap();
    prod.close().await.unwrap();

    let entry_evs = entry_events.lock().unwrap().clone();
    assert_eq!(entry_evs.len(), 4);

    // AppendSession::submit (uncontended): submitted_at before Into, accepted_at after debit.
    let batch_done = batch_conv_done.lock().unwrap().unwrap();
    assert!(entry_evs[0].submitted_at() < batch_done);
    assert!(entry_evs[0].accepted_at() >= batch_done);
    assert!(
        entry_evs[0]
            .accepted_at()
            .duration_since(entry_evs[0].submitted_at())
            >= Duration::from_millis(15)
    );

    // BatchPermit::submit: submitted_at == accepted_at captured at submit() entry (before Into).
    let bpermit_done = permit_batch_conv_done.lock().unwrap().unwrap();
    assert_eq!(entry_evs[1].submitted_at(), entry_evs[1].accepted_at());
    assert!(
        bpermit_done.duration_since(entry_evs[1].submitted_at()) >= Duration::from_millis(15),
        "A10: BatchPermit::submit must capture timestamp before Into conversion"
    );

    // Producer::submit (uncontended): record.submitted_at before Into, record.accepted_at after
    // debit.
    let rec_done = rec_conv_done.lock().unwrap().unwrap();
    let p_rec = entry_evs[2].records().unwrap()[0];
    assert!(p_rec.submitted_at < rec_done);
    assert!(p_rec.accepted_at >= rec_done);
    assert!(p_rec.accepted_at.duration_since(p_rec.submitted_at) >= Duration::from_millis(15));

    // RecordPermit::submit: record.submitted_at == record.accepted_at captured before Into.
    let rpermit_done = permit_rec_conv_done.lock().unwrap().unwrap();
    let rp_rec = entry_evs[3].records().unwrap()[0];
    assert_eq!(rp_rec.submitted_at, rp_rec.accepted_at);
    assert!(
        rpermit_done.duration_since(rp_rec.submitted_at) >= Duration::from_millis(15),
        "A10: RecordPermit::submit must capture timestamp before Into conversion"
    );
}

// ---------------------------------------------------------------------------
// A10 & R11: slow callback watchdog reset & panicking-Drop payload isolation
// ---------------------------------------------------------------------------

struct PanicOnDrop;

impl Drop for PanicOnDrop {
    fn drop(&mut self) {
        panic!("panic while dropping callback panic payload");
    }
}

// spec: r1 A10, R11, T7c, T11
#[tokio::test]
async fn spec_a10_r11_slow_callback_watchdog_and_panic_on_drop_isolation() {
    // 1. A slow `on_append` exceeding `request_timeout` must NOT trigger a false `T7c` ack timeout
    //    on the next pipelined batch.
    let slow_server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut tx) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        let _ = read_append_input(&mut body, &mut buf).await.unwrap();
        let _ = read_append_input(&mut body, &mut buf).await.unwrap();
        tx.send_ack(0, 1, false, false);
        tokio::time::sleep(Duration::from_millis(25)).await;
        tx.send_ack(1, 2, false, false);
        // Keep the HTTP/2 stream open until the client closes cleanly so `h2` doesn't send
        // `RST_STREAM(CANCEL)` while the client is blocked inside `on_append`.
        while read_append_input(&mut body, &mut buf).await.is_some() {}
    })
    .await;

    let slow_stream = slow_server.stream_with(|cfg| {
        cfg.with_request_timeout(Duration::from_millis(120))
            .with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append(|ev| {
                if ev.ack().start.seq_num == 0 {
                    std::thread::sleep(Duration::from_millis(180));
                }
            }))
    });
    let slow_sess = slow_stream
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let st0 = slow_sess.submit(sample_append_input()).await.unwrap();
    let st1 = slow_sess.submit(sample_append_input()).await.unwrap();
    assert_eq!(st0.await.unwrap().start.seq_num, 0);
    assert_eq!(
        st1.await
            .expect("slow on_append on batch 0 must not falsely time out batch 1")
            .start
            .seq_num,
        1
    );
    slow_sess.close().await.unwrap();

    // 2. `panic_any(PanicOnDrop)` inside `AppendSession::on_append` and `ReadSession::on_read` must
    //    not unwind the worker or undo a committed ack / delivered record.
    let panic_drop_server = MockH2Server::start(|_conn_id, req, respond| async move {
        let method = req.method().clone();
        let Some(mut tx) = S2sResponder::open(respond) else {
            return;
        };
        if method == Method::GET {
            tx.send_regular(&proto_read_batch_records(&[0], Some(1)), false, true);
            return;
        }
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        let mut seq = 0u64;
        while let Some(input) = read_append_input(&mut body, &mut buf).await {
            let end = seq + input.records.len() as u64;
            tx.send_ack(seq, end, false, false);
            seq = end;
        }
    })
    .await;

    let pd_stream = panic_drop_server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config()).with_timing(
            TimingConfig::new()
                .with_on_append(|_| std::panic::panic_any(PanicOnDrop))
                .with_on_read(|_| std::panic::panic_any(PanicOnDrop)),
        )
    });
    let pd_sess = pd_stream
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let pt0 = pd_sess.submit(sample_append_input()).await.unwrap();
    let pt1 = pd_sess.submit(sample_append_input()).await.unwrap();
    assert_eq!(pt0.await.unwrap().start.seq_num, 0);
    assert_eq!(pt1.await.unwrap().start.seq_num, 1);
    pd_sess.close().await.unwrap();

    let mut pd_read = pd_stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
        .unwrap();
    assert_eq!(pd_read.next().await.unwrap().unwrap().seq_num, 0);
    assert!(pd_read.next().await.is_none());

    // 3. `panic_any(PanicOnDrop)` inside `RetryConfig::with_on_retry` is also isolated (T11).
    let retry_pd_server = MockH2Server::from_responses([
        CannedResponse::new(503, r#"{"code":"unavailable","message":"busy"}"#),
        CannedResponse::new(200, proto_append_ack(0, 1))
            .with_header("content-type", "application/protobuf"),
    ])
    .await;
    let retry_pd_stream = retry_pd_server.stream_with(|cfg| {
        cfg.with_retry(fast_retry_config(2).with_on_retry(|_| {
            std::panic::panic_any(PanicOnDrop);
        }))
    });
    assert_eq!(
        retry_pd_stream
            .append(sample_append_input())
            .await
            .unwrap()
            .start
            .seq_num,
        0
    );
}

// spec: r1 A10, T7c
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spec_a10_t7c_slow_callback_timeout_extension_is_bounded_for_stalled_server() {
    let hold_stream = Arc::new(Notify::new());
    let server = MockH2Server::start({
        let hold_stream = hold_stream.clone();
        move |_conn_id, req, respond| {
            let hold_stream = hold_stream.clone();
            async move {
                let Some(mut tx) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                let _ = read_append_input(&mut body, &mut buf).await.unwrap();
                let _ = read_append_input(&mut body, &mut buf).await.unwrap();
                // Ack batch 0 immediately, then withhold batch 1's ack indefinitely.
                tx.send_ack(0, 1, false, false);
                hold_stream.notified().await;
            }
        }
    })
    .await;

    let callback_returned_at: Arc<Mutex<Option<tokio::time::Instant>>> = Arc::new(Mutex::new(None));
    let request_timeout = Duration::from_millis(120);
    let callback_sleep = Duration::from_millis(180);
    let stream = server.stream_with(|cfg| {
        cfg.with_request_timeout(request_timeout)
            .with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let returned_at = callback_returned_at.clone();
                move |ev| {
                    if ev.ack().start.seq_num == 0 {
                        std::thread::sleep(callback_sleep);
                        *returned_at.lock().unwrap() = Some(tokio::time::Instant::now());
                    }
                }
            }))
    });

    let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
    let t0 = sess.submit(sample_append_input()).await.unwrap();
    let t1 = sess.submit(sample_append_input()).await.unwrap();
    assert_eq!(t0.await.unwrap().start.seq_num, 0);
    let err = t1
        .await
        .expect_err("stalled server must still time out batch 1 after callback returns");
    let timed_out_at = tokio::time::Instant::now();
    assert!(
        matches!(err, AppendError::Timeout(_)),
        "expected TimeoutError for stalled batch 1, got {err:?}"
    );
    let cb_done = callback_returned_at
        .lock()
        .unwrap()
        .expect("callback ran for batch 0");
    let post_callback_wait = timed_out_at.saturating_duration_since(cb_done);
    assert!(
        post_callback_wait >= Duration::from_millis(90),
        "T7c timer must start after on_append returns (post-callback wait: {post_callback_wait:?})"
    );
    assert!(
        post_callback_wait < Duration::from_millis(600),
        "T7c timeout must remain bounded near request_timeout (post-callback wait: {post_callback_wait:?})"
    );
    let _ = sess.close().await;
    hold_stream.notify_one();
}

// ---------------------------------------------------------------------------
// A10: Producer per-record timings, linger, backpressure, permits, single fire
// ---------------------------------------------------------------------------

// spec: r1 A10, A5, A7, A8, A9
#[tokio::test]
async fn spec_a10_producer_per_record_timings_linger_backpressure_permits_and_single_invocation() {
    let ack_gates: Arc<Mutex<Vec<Arc<Notify>>>> = Arc::new(Mutex::new(Vec::new()));
    let next_seq = Arc::new(AtomicUsize::new(0));
    let server = MockH2Server::start({
        let ack_gates = ack_gates.clone();
        let next_seq = next_seq.clone();
        move |_conn_id, req, respond| {
            let ack_gates = ack_gates.clone();
            let next_seq = next_seq.clone();
            async move {
                let Some(mut tx) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                while let Some(input) = read_append_input(&mut body, &mut buf).await {
                    let gate = {
                        let mut g = ack_gates.lock().unwrap();
                        if g.is_empty() {
                            None
                        } else {
                            Some(g.remove(0))
                        }
                    };
                    if let Some(gate) = gate {
                        gate.notified().await;
                    }
                    let start = next_seq.fetch_add(input.records.len(), Ordering::SeqCst) as u64;
                    tx.send_ack(start, start + input.records.len() as u64, false, false);
                }
            }
        }
    })
    .await;

    let events = Arc::new(Mutex::new(Vec::<AppendTimingEvent>::new()));
    let producer_slot: Arc<Mutex<Option<Arc<Producer>>>> = Arc::new(Mutex::new(None));
    let observed_acked = Arc::new(Mutex::new(Vec::<(u64, u64)>::new()));
    let ticket_settled_in_cb = Arc::new(AtomicBool::new(false));
    let watched_ticket: Arc<Mutex<Option<RecordTicket>>> = Arc::new(Mutex::new(None));

    let stream = server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let events = events.clone();
                let producer_slot = producer_slot.clone();
                let observed_acked = observed_acked.clone();
                let ticket_settled_in_cb = ticket_settled_in_cb.clone();
                let watched_ticket = watched_ticket.clone();
                move |ev| {
                    events.lock().unwrap().push(ev.clone());
                    if let Some(p) = producer_slot.lock().unwrap().as_ref() {
                        observed_acked
                            .lock()
                            .unwrap()
                            .push((p.state().acked_records, ev.ack().end.seq_num));
                    }
                    if ev.ack().start.seq_num == 0
                        && let Some(t) = watched_ticket.lock().unwrap().as_mut()
                        && t.now_or_never().is_some()
                    {
                        ticket_settled_in_cb.store(true, Ordering::SeqCst);
                    }
                }
            }))
    });

    // 1. Multi-record linger batch (including dropped middle ticket to verify sparse ticket pruning
    //    still retains all 3 RecordTiming entries!).
    let producer = Arc::new(
        stream
            .producer(
                ProducerConfig::new()
                    .with_linger(Duration::from_millis(40))
                    .with_max_batch_bytes(512 * 1024)
                    .with_max_unacked_bytes(1024 * 1024),
            )
            .unwrap(),
    );
    *producer_slot.lock().unwrap() = Some(producer.clone());

    let rt0 = producer.submit(AppendRecord::new("r0")).await.unwrap();
    *watched_ticket.lock().unwrap() = Some(rt0);
    // Drop middle ticket immediately (ticket-free / abandoned pattern).
    drop(producer.submit(AppendRecord::new("r1")).await.unwrap());
    // Submit third record via RecordPermit after holding permit 15ms.
    let permit = producer.reserve(32).await.unwrap();
    tokio::time::sleep(Duration::from_millis(15)).await;
    let permit_submit_at = Instant::now();
    let rt2 = permit.submit(AppendRecord::new("r2")).unwrap();

    rt2.await.unwrap();
    let rt0 = watched_ticket.lock().unwrap().take().unwrap();
    assert_eq!(rt0.await.unwrap().seq_num, 0);

    // 2. Backpressure on Producer::submit(): fill 1 MiB max_unacked_bytes with two 450 KiB batches
    //    (each hits max_batch_bytes=512 KiB), then submit a third 450 KiB record which must wait
    //    until batch 1 is acked.
    let gate_bp = Arc::new(Notify::new());
    ack_gates.lock().unwrap().push(gate_bp.clone());
    let big = AppendRecord::new(vec![b'a'; 450 * 1024]);
    let bp0 = producer.submit(big.clone()).await.unwrap();
    let bp1 = producer.submit(big.clone()).await.unwrap();
    let mut bp2_fut = std::pin::pin!(producer.submit(big));
    assert!(futures_util::poll!(bp2_fut.as_mut()).is_pending());
    tokio::time::sleep(Duration::from_millis(35)).await;
    gate_bp.notify_one();
    let bp2 = bp2_fut.await.unwrap();
    producer.flush().await.unwrap();
    let _ = (bp0.await.unwrap(), bp1.await.unwrap(), bp2.await.unwrap());
    producer.close().await.unwrap();

    assert!(
        !ticket_settled_in_cb.load(Ordering::SeqCst),
        "A10: RecordTicket must not settle before Producer on_append returns"
    );
    let acked_snapshots = observed_acked.lock().unwrap().clone();
    assert_eq!(acked_snapshots.len(), 4);
    for (acked_records, ack_end) in acked_snapshots {
        assert!(
            acked_records >= ack_end,
            "A9/A10: producer.state().acked_records ({acked_records}) must already include ack.end ({ack_end}) inside on_append"
        );
    }

    let recorded = events.lock().unwrap().clone();
    // Exactly 1 event for the 3-record linger batch + 3 events for the 3 big batches (never a
    // second "append_session" event).
    assert_eq!(recorded.len(), 4);
    assert!(recorded.iter().all(|e| e.operation() == "producer"));

    let b0 = &recorded[0];
    assert_eq!(b0.num_records(), 3);
    assert_eq!(b0.submitted_at(), b0.accepted_at());
    assert!(b0.accepted_at() <= b0.first_sent_at());
    assert!(b0.first_sent_at() <= b0.sent_at());
    assert!(b0.sent_at() <= b0.acked_at());
    let recs = b0
        .records()
        .expect("producer event carries per-record timings");
    assert_eq!(
        recs.len(),
        3,
        "abandoned ticket must still appear in records()"
    );
    assert_eq!(
        recs.iter().map(|r| r.seq_num).collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    for r in recs {
        assert!(r.submitted_at <= r.accepted_at);
        assert!(r.accepted_at <= b0.submitted_at());
    }
    // Linger interval: record 0 waited ~40ms before batch cut.
    assert!(b0.submitted_at().duration_since(recs[0].accepted_at) >= Duration::from_millis(25));
    // Record 2 came from permit.submit(): submitted_at == accepted_at >= permit_submit_at.
    assert_eq!(recs[2].submitted_at, recs[2].accepted_at);
    assert!(recs[2].submitted_at >= permit_submit_at);

    // Clone shares Arc<[RecordTiming]> without copying the slice.
    let cloned = b0.clone();
    assert!(std::ptr::eq(
        b0.records().unwrap().as_ptr(),
        cloned.records().unwrap().as_ptr()
    ));

    // Record 5 (bp2) waited >= 35ms for capacity.
    let bp2_ev = recorded
        .iter()
        .find(|e| e.records().unwrap().iter().any(|r| r.seq_num == 5))
        .expect("bp2 event present");
    let bp2_rec = bp2_ev
        .records()
        .unwrap()
        .iter()
        .find(|r| r.seq_num == 5)
        .unwrap();
    assert!(bp2_rec.accepted_at.duration_since(bp2_rec.submitted_at) >= Duration::from_millis(25));
}

// ---------------------------------------------------------------------------
// R11: unary read(), ReadSession, ReadBatchSession
// ---------------------------------------------------------------------------

// spec: r1 R3, R11, R6, R7, R8, R9, T11
#[tokio::test]
async fn spec_r11_unary_read_and_sessions_ranges_attempts_state_ordering_and_panics() {
    let (basin_name, stream_name) = test_basin_and_stream();

    // 1. Unary read(): retried sparse batch [10, 12, 13], empty batch skipped, 416 skipped, highest
    //    valid [u64::MAX - 2, u64::MAX - 1] batch, invalid u64::MAX rejected with ProtocolError
    //    (both with and without timing), and panic caught.
    let unary_server = MockH2Server::from_responses([
        CannedResponse::new(503, r#"{"code":"unavailable","message":"busy"}"#),
        CannedResponse::new(200, proto_read_batch_records(&[10, 12, 13], Some(14)))
            .with_header("content-type", "application/protobuf"),
        CannedResponse::new(200, proto_read_batch_records(&[], Some(14)))
            .with_header("content-type", "application/protobuf"),
        CannedResponse::new(416, r#"{"tail":{"seq_num":14,"timestamp":1014}}"#),
        CannedResponse::new(
            200,
            proto_read_batch_records(&[u64::MAX - 2, u64::MAX - 1], None),
        )
        .with_header("content-type", "application/protobuf"),
        CannedResponse::new(200, proto_read_batch_records(&[u64::MAX], None))
            .with_header("content-type", "application/protobuf"),
        CannedResponse::new(200, proto_read_batch_records(&[u64::MAX], None))
            .with_header("content-type", "application/protobuf"),
        CannedResponse::new(200, proto_read_batch_records(&[0], Some(1)))
            .with_header("content-type", "application/protobuf"),
    ])
    .await;

    let unary_events = Arc::new(Mutex::new(Vec::<ReadTimingEvent>::new()));
    let unary_stream = unary_server.stream_with(|cfg| {
        cfg.with_retry(fast_retry_config(3))
            .with_timing(TimingConfig::new().with_on_read({
                let events = unary_events.clone();
                move |ev| events.lock().unwrap().push(ev.clone())
            }))
    });

    let before_read = tokio::time::Instant::now();
    let batch = unary_stream.read(ReadStart::SeqNum(10)).await.unwrap();
    let after_read = tokio::time::Instant::now();
    assert_eq!(batch.records.len(), 3);
    let empty = unary_stream.read(ReadStart::SeqNum(14)).await.unwrap();
    assert!(empty.records.is_empty());
    assert!(matches!(
        unary_stream.read(ReadStart::SeqNum(99)).await,
        Err(ReadError::ReadUnwritten(_))
    ));
    let top_pair = unary_stream
        .read(ReadStart::SeqNum(u64::MAX - 2))
        .await
        .unwrap();
    assert_eq!(top_pair.records.len(), 2);
    // R3: u64::MAX record has no representable successor -> ProtocolError without invoking on_read.
    assert!(matches!(
        unary_stream.read(ReadStart::SeqNum(u64::MAX)).await,
        Err(ReadError::Protocol(_))
    ));
    let disabled_unary = unary_stream.with_timing(TimingConfig::new().without_on_read());
    assert!(matches!(
        disabled_unary.read(ReadStart::SeqNum(u64::MAX)).await,
        Err(ReadError::Protocol(_))
    ));

    let recorded = unary_events.lock().unwrap().clone();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].operation(), "read");
    assert_eq!(recorded[0].basin(), &basin_name);
    assert_eq!(recorded[0].stream(), &stream_name);
    assert_eq!(recorded[0].seq_num_ranges(), &[10..11, 12..14]);
    assert_eq!(recorded[0].seq_nums().collect::<Vec<_>>(), vec![10, 12, 13]);
    assert_eq!(recorded[0].num_records(), 3);
    assert_eq!(recorded[0].metered_bytes(), batch.metered_bytes());
    assert_eq!(recorded[0].attempt(), 2);
    assert!(recorded[0].received_at() >= before_read && recorded[0].received_at() <= after_read);
    assert!(format!("{:?}", recorded[0]).contains("read"));

    assert_eq!(
        recorded[1].seq_num_ranges(),
        std::slice::from_ref(&((u64::MAX - 2)..u64::MAX))
    );
    assert_eq!(
        recorded[1].seq_nums().collect::<Vec<_>>(),
        vec![u64::MAX - 2, u64::MAX - 1]
    );
    assert_eq!(recorded[1].num_records(), 2);

    // Panicking unary on_read still returns Ok(batch).
    let panic_stream = unary_stream.with_timing(TimingConfig::new().with_on_read(|_| {
        panic!("read observer panic");
    }));
    assert_eq!(
        panic_stream
            .read(ReadStart::SeqNum(0))
            .await
            .unwrap()
            .records
            .len(),
        1
    );

    // 2. ReadSession: multi-record batch fires ONCE (not on buffered records), heartbeats skipped,
    //    attempt > 1 on recovery batch and resets to 1 after recovery batch OR recovery heartbeat,
    //    and invalid R6 batch fails with ProtocolError without firing on_read.
    let attempt_counter = Arc::new(AtomicUsize::new(0));
    let sess_server = MockH2Server::start({
        let attempt_counter = attempt_counter.clone();
        move |_conn_id, _req, respond| {
            let attempt_counter = attempt_counter.clone();
            async move {
                match attempt_counter.fetch_add(1, Ordering::SeqCst) {
                    0 => {
                        // Attempt 1 fails with 503 -> triggers retry to attempt 2.
                        send_json(respond, 503, r#"{"code":"unavailable","message":"r1"}"#);
                    }
                    1 => {
                        // Attempt 2 delivers sparse recovery batch [0, 2, 3] (attempt == 2), then
                        // second batch [4] on same attempt (budget reset -> attempt == 1), then
                        // disconnects with terminal 503.
                        let Some(mut tx) = S2sResponder::open(respond) else {
                            return;
                        };
                        tx.send_regular(&proto_read_batch_records(&[0, 2, 3], None), false, false);
                        tx.send_regular(&proto_read_batch_records(&[4], None), false, false);
                        tx.send_terminal(503, br#"{"code":"unavailable","message":"r2"}"#);
                    }
                    2 => {
                        // Attempt 3 fails with 503 -> triggers retry to attempt 4.
                        send_json(respond, 503, r#"{"code":"unavailable","message":"r3"}"#);
                    }
                    3 => {
                        // Attempt 4 sends a heartbeat first (T5a progress resets budget!), then
                        // delivers batch [5] (attempt must be 1!), then invalid regressed batch
                        // [3] (R6 ProtocolError -> must NOT fire on_read).
                        let Some(mut tx) = S2sResponder::open(respond) else {
                            return;
                        };
                        tx.send_regular(&proto_heartbeat(5), false, false);
                        tx.send_regular(&proto_read_batch_records(&[5], Some(6)), false, false);
                        tx.send_regular(&proto_read_batch_records(&[3], Some(6)), false, true);
                    }
                    _ => {}
                }
            }
        }
    })
    .await;

    let sess_events = Arc::new(Mutex::new(Vec::<ReadTimingEvent>::new()));
    let sess_stream = sess_server.stream_with(|cfg| {
        cfg.with_retry(fast_retry_config(4))
            .with_timing(TimingConfig::new().with_on_read({
                let events = sess_events.clone();
                move |ev| events.lock().unwrap().push(ev.clone())
            }))
    });

    let mut rs = sess_stream.read_session(ReadStart::SeqNum(0)).unwrap();
    // Pull records 0, 2, 3 from batch 1: on_read must fire ONLY on record 0.
    assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 0);
    assert_eq!(sess_events.lock().unwrap().len(), 1);
    assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 2);
    assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 3);
    assert_eq!(sess_events.lock().unwrap().len(), 1);

    // Record 4 from batch 2.
    assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 4);
    assert_eq!(sess_events.lock().unwrap().len(), 2);

    // Heartbeat via next_event() -> does NOT fire on_read!
    assert!(matches!(
        rs.next_event().await.unwrap().unwrap(),
        ReadEvent::Heartbeat(pos) if pos.seq_num == 5
    ));
    assert_eq!(sess_events.lock().unwrap().len(), 2);

    // Record 5 after heartbeat recovery -> attempt == 1!
    assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 5);
    assert_eq!(sess_events.lock().unwrap().len(), 3);

    // Invalid regressed batch [3] -> ProtocolError, still 3 events.
    assert!(matches!(
        rs.next().await.unwrap(),
        Err(ReadError::Protocol(_))
    ));
    assert_eq!(sess_events.lock().unwrap().len(), 3);

    let s_ev = sess_events.lock().unwrap().clone();
    assert_eq!(s_ev[0].operation(), "read_session");
    assert_eq!(s_ev[0].seq_num_ranges(), &[0..1, 2..4]);
    assert_eq!(s_ev[0].num_records(), 3);
    assert_eq!(s_ev[0].attempt(), 2);
    assert_eq!(s_ev[1].seq_num_ranges(), std::slice::from_ref(&(4..5)));
    assert_eq!(s_ev[1].attempt(), 1);
    assert_eq!(s_ev[2].seq_num_ranges(), std::slice::from_ref(&(5..6)));
    assert_eq!(
        s_ev[2].attempt(),
        1,
        "heartbeat resets T5a budget so subsequent batch reports attempt == 1"
    );

    // 3. Reentrant S2::close() inside on_read on BOTH non-exhausting multi-record batch (delivers
    //    record 0 matching next_seq_num() == 1, next pull Aborted) AND exhausting count: 1 batch
    //    (delivers record 0, is_open() == false, next pull None clean end per R9), plus
    //    ReadBatchSession with count: 2 and panicking callback.
    let close_server = MockH2Server::start(|_conn_id, _req, respond| async move {
        let Some(mut tx) = S2sResponder::open(respond) else {
            return;
        };
        tx.send_regular(&proto_read_batch_records(&[0, 1, 2], Some(3)), false, false);
        tokio::time::sleep(Duration::from_secs(5)).await;
    })
    .await;

    // 3a. Non-exhausting ReadSession: S2::close() inside on_read preserves record 0 (R7a).
    let client_a_slot: Arc<Mutex<Option<S2>>> = Arc::new(Mutex::new(None));
    let client_a = close_server.client_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_read({
                let slot = client_a_slot.clone();
                move |_| {
                    if let Some(c) = slot.lock().unwrap().as_ref() {
                        c.close();
                    }
                }
            }))
    });
    *client_a_slot.lock().unwrap() = Some(client_a.clone());
    let mut rs_a = client_a
        .basin(basin_name.clone())
        .stream(stream_name.clone())
        .read_session(ReadStart::SeqNum(0))
        .unwrap();
    let rec0 = rs_a
        .next()
        .await
        .unwrap()
        .expect("record 0 must not be lost");
    assert_eq!(rec0.seq_num, 0);
    assert_eq!(rs_a.next_seq_num(), Some(1));
    assert!(!rs_a.is_open());
    assert!(matches!(
        rs_a.next().await.unwrap(),
        Err(ReadError::Aborted(_))
    ));

    // 3b. Exhausting ReadBatchSession (count: 3 on a 3-record batch): S2::close() + panic inside
    //     on_read still delivers the batch and ends cleanly (None) per R9.
    let client_b_slot: Arc<Mutex<Option<S2>>> = Arc::new(Mutex::new(None));
    let batch_events = Arc::new(Mutex::new(Vec::<ReadTimingEvent>::new()));
    let client_b = close_server.client_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_read({
                let slot = client_b_slot.clone();
                let events = batch_events.clone();
                move |ev| {
                    events.lock().unwrap().push(ev.clone());
                    if let Some(c) = slot.lock().unwrap().as_ref() {
                        c.close();
                    }
                    panic!("panic in read_batch_session on_read");
                }
            }))
    });
    *client_b_slot.lock().unwrap() = Some(client_b.clone());
    let mut rbs = client_b
        .basin(basin_name)
        .stream(stream_name)
        .read_batch_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(3))
        .unwrap();
    let delivered = match rbs.next_event().await.unwrap().unwrap() {
        ReadBatchEvent::Batch(b) => b,
        ReadBatchEvent::Heartbeat(_) => panic!("expected batch"),
    };
    assert_eq!(delivered.records.len(), 3);
    assert!(!rbs.is_open());
    assert!(
        rbs.next().await.is_none(),
        "R9: exhausting batch already closed cleanly before S2::close() in on_read"
    );
    let b_ev = batch_events.lock().unwrap();
    assert_eq!(b_ev.len(), 1);
    assert_eq!(b_ev[0].operation(), "read_batch_session");
    assert_eq!(b_ev[0].seq_num_ranges(), std::slice::from_ref(&(0..3)));
}

// ---------------------------------------------------------------------------
// A10 + R11: Same-process Producer + ReadBatchSession E2E correlation
// ---------------------------------------------------------------------------

// spec: r1 C13, A10, R11
#[tokio::test]
async fn spec_a10_r11_same_process_e2e_correlation() {
    let fanout: Arc<Mutex<Option<S2sResponder>>> = Arc::new(Mutex::new(None));
    let seq = Arc::new(AtomicUsize::new(0));
    let read_observed_gate = Arc::new(Notify::new());
    let server = MockH2Server::start({
        let fanout = fanout.clone();
        let seq = seq.clone();
        let read_observed_gate = read_observed_gate.clone();
        move |_conn_id, req, respond| {
            let fanout = fanout.clone();
            let seq = seq.clone();
            let read_observed_gate = read_observed_gate.clone();
            async move {
                let method = req.method().clone();
                if method == Method::GET && req.uri().path().ends_with("/tail") {
                    let cur = seq.load(Ordering::SeqCst) as u64;
                    send_tail_json(respond, 200, cur, 1000);
                    return;
                }
                if method == Method::GET {
                    let Some(mut tx) = S2sResponder::open(respond) else {
                        return;
                    };
                    tx.send_regular(&proto_heartbeat(0), false, false);
                    *fanout.lock().unwrap() = Some(tx);
                    return;
                }
                let Some(mut ack_tx) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                while let Some(input) = read_append_input(&mut body, &mut buf).await {
                    let start = seq.fetch_add(input.records.len(), Ordering::SeqCst) as u64;
                    let end = start + input.records.len() as u64;
                    let seqs: Vec<u64> = (start..end).collect();
                    // Fan out to the live reader and wait until `on_read` fires before sending
                    // `AppendAck`, deterministically exercising `received_at <= acked_at` while
                    // `received_at >= sent_at`.
                    if let Some(read_tx) = fanout.lock().unwrap().as_mut() {
                        read_tx.send_regular(
                            &proto_read_batch_records(&seqs, Some(end)),
                            false,
                            false,
                        );
                    }
                    read_observed_gate.notified().await;
                    ack_tx.send_ack(start, end, false, false);
                }
            }
        }
    })
    .await;

    let append_events = Arc::new(Mutex::new(Vec::<AppendTimingEvent>::new()));
    let read_events = Arc::new(Mutex::new(Vec::<ReadTimingEvent>::new()));
    let base_stream = server.stream(no_retry_config());
    let observed = base_stream.with_timing(
        TimingConfig::new()
            .with_on_append({
                let events = append_events.clone();
                move |ev| events.lock().unwrap().push(ev.clone())
            })
            .with_on_read({
                let events = read_events.clone();
                let gate = read_observed_gate.clone();
                move |ev| {
                    events.lock().unwrap().push(ev.clone());
                    gate.notify_one();
                }
            }),
    );

    // Verify pooled HTTP/2 connection sharing between parent and derived timing handle (C13).
    base_stream.check_tail().await.unwrap();
    observed.check_tail().await.unwrap();
    assert_eq!(server.connection_count(), 1);

    let mut reader = observed.read_batch_session(ReadStart::TAIL).unwrap();
    {
        let mut catchup = reader.until_caught_up();
        assert!(catchup.next().await.is_none());
    }
    assert!(read_events.lock().unwrap().is_empty());

    let producer = observed
        .producer(ProducerConfig::new().with_linger(Duration::ZERO))
        .unwrap();
    let t0 = producer.submit(AppendRecord::new("m0")).await.unwrap();
    let batch = reader.next().await.unwrap().unwrap();
    assert_eq!(batch.records[0].seq_num, 0);
    t0.await.unwrap();
    producer.close().await.unwrap();
    drop(reader);
    *fanout.lock().unwrap() = None;

    assert_eq!(server.connection_count(), 1);

    let a_events = append_events.lock().unwrap().clone();
    let r_events = read_events.lock().unwrap().clone();
    assert_eq!(a_events.len(), 1);
    assert_eq!(r_events.len(), 1);

    // Join in memory by exact seq_num from A10 and R11 callbacks.
    let mut sent_by_seq = BTreeMap::new();
    for ev in &a_events {
        for rec in ev.records().unwrap() {
            sent_by_seq.insert(rec.seq_num, (ev.sent_at(), ev.acked_at()));
        }
    }
    for r_ev in &r_events {
        for seq_num in r_ev.seq_nums() {
            let (sent_at, acked_at) = sent_by_seq[&seq_num];
            assert!(
                r_ev.received_at() >= sent_at,
                "same-process E2E received_at must be >= sent_at"
            );
            assert!(
                r_ev.received_at() <= acked_at,
                "fanout arrived before delayed ack, demonstrating received_at <= acked_at"
            );
        }
    }
}
