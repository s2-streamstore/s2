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

// spec: r1 A10, T11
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

    // 3. Panicking on_append is caught and ignored; append() still succeeds.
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
    let cb_gate_enter = Arc::new(Notify::new());
    let cb_gate_release = Arc::new(Notify::new());
    let cb_returned = Arc::new(AtomicBool::new(false));
    let gate_on_seq = Arc::new(AtomicUsize::new(usize::MAX));

    let stream = server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let events = events.clone();
                let session_slot = session_slot.clone();
                let ticket_slot = ticket_slot.clone();
                let observed_states = observed_states.clone();
                let ticket_settled_during_cb = ticket_settled_during_cb.clone();
                let cb_gate_enter = cb_gate_enter.clone();
                let cb_gate_release = cb_gate_release.clone();
                let cb_returned = cb_returned.clone();
                let gate_on_seq = gate_on_seq.clone();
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
                    if ev.ack().start.seq_num as usize == gate_on_seq.load(Ordering::SeqCst) {
                        cb_gate_enter.notify_one();
                        // Block synchronously for a tiny window so a concurrent flush()/close()
                        // task can run and prove it cannot complete before on_append returns.
                        std::thread::sleep(Duration::from_millis(35));
                        cb_returned.store(true, Ordering::SeqCst);
                        let _ = &cb_gate_release;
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
    let before_first_poll = Instant::now();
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

    // Test final ack during Closing: concurrent flush() and close() must NOT return before
    // on_append finishes, while state() inside on_append already observes status == Closed.
    gate_on_seq.store(3, Ordering::SeqCst);
    let gate3 = Arc::new(Notify::new());
    ack_gates.lock().unwrap().push(gate3.clone());
    let t3 = session.submit(sample_append_input()).await.unwrap();
    let flush_task = tokio::spawn({
        let session = session.clone();
        let cb_returned = cb_returned.clone();
        async move {
            session.flush().await.unwrap();
            assert!(
                cb_returned.load(Ordering::SeqCst),
                "A10: flush() must not resolve before on_append returns"
            );
        }
    });
    let close_task = tokio::spawn({
        let session = session.clone();
        let cb_returned = cb_returned.clone();
        async move {
            session.close().await.unwrap();
            assert!(
                cb_returned.load(Ordering::SeqCst),
                "A10: close() must not resolve before on_append returns"
            );
        }
    });
    // Wait until session enters Closing, then release the final ack.
    tokio::time::sleep(Duration::from_millis(15)).await;
    gate3.notify_one();
    let (flush_res, close_res, ack3) = tokio::join!(flush_task, close_task, t3);
    flush_res.unwrap();
    close_res.unwrap();
    let _ = (ack3.unwrap(), before_first_poll);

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
    let ticket_settled_in_cb = Arc::new(AtomicBool::new(false));
    let watched_ticket: Arc<Mutex<Option<RecordTicket>>> = Arc::new(Mutex::new(None));

    let stream = server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_timing(TimingConfig::new().with_on_append({
                let events = events.clone();
                let producer_slot = producer_slot.clone();
                let ticket_settled_in_cb = ticket_settled_in_cb.clone();
                let watched_ticket = watched_ticket.clone();
                move |ev| {
                    events.lock().unwrap().push(ev.clone());
                    if let Some(p) = producer_slot.lock().unwrap().as_ref() {
                        assert!(p.state().acked_records >= ev.ack().end.seq_num);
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

// spec: r1 R11, R6, R7, R8, R9, T11
#[tokio::test]
async fn spec_r11_unary_read_and_sessions_ranges_attempts_state_ordering_and_panics() {
    let (basin_name, stream_name) = test_basin_and_stream();

    // 1. Unary read(): retried sparse batch [10, 12, 13], empty batch skipped, 416 skipped, panic
    //    caught.
    let unary_server = MockH2Server::from_responses([
        CannedResponse::new(503, r#"{"code":"unavailable","message":"busy"}"#),
        CannedResponse::new(200, proto_read_batch_records(&[10, 12, 13], Some(14)))
            .with_header("content-type", "application/protobuf"),
        CannedResponse::new(200, proto_read_batch_records(&[], Some(14)))
            .with_header("content-type", "application/protobuf"),
        CannedResponse::new(416, r#"{"tail":{"seq_num":14,"timestamp":1014}}"#),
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

    let batch = unary_stream.read(ReadStart::SeqNum(10)).await.unwrap();
    assert_eq!(batch.records.len(), 3);
    let empty = unary_stream.read(ReadStart::SeqNum(14)).await.unwrap();
    assert!(empty.records.is_empty());
    assert!(matches!(
        unary_stream.read(ReadStart::SeqNum(99)).await,
        Err(ReadError::ReadUnwritten(_))
    ));

    let recorded = unary_events.lock().unwrap().clone();
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].operation(), "read");
    assert_eq!(recorded[0].basin(), &basin_name);
    assert_eq!(recorded[0].stream(), &stream_name);
    assert_eq!(recorded[0].seq_num_ranges(), &[10..11, 12..14]);
    assert_eq!(recorded[0].seq_nums().collect::<Vec<_>>(), vec![10, 12, 13]);
    assert_eq!(recorded[0].num_records(), 3);
    assert_eq!(recorded[0].metered_bytes(), batch.metered_bytes());
    assert_eq!(recorded[0].attempt(), 2);
    assert!(format!("{:?}", recorded[0]).contains("read"));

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
    let server = MockH2Server::start({
        let fanout = fanout.clone();
        let seq = seq.clone();
        move |_conn_id, req, respond| {
            let fanout = fanout.clone();
            let seq = seq.clone();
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
                    // Fan out to the live reader BEFORE delaying and sending the AppendAck,
                    // exercising `received_at <= acked_at` while `received_at >= sent_at`.
                    if let Some(read_tx) = fanout.lock().unwrap().as_mut() {
                        read_tx.send_regular(
                            &proto_read_batch_records(&seqs, Some(end)),
                            false,
                            false,
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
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
                move |ev| events.lock().unwrap().push(ev.clone())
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
