use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use s2_sdk::{
    error::ReadError,
    session::ReadSession,
    types::{EncryptionKey, ReadInput, ReadRetryPolicy, ReadStart, RetentionPolicy, StreamConfig},
};

use crate::support::*;

async fn poll_until_tail_observed(
    session: &mut ReadSession,
    expected_seq_num: u64,
    expected_timestamp: u64,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while session
        .last_observed_tail()
        .map(|t| (t.seq_num, t.timestamp))
        != Some((expected_seq_num, expected_timestamp))
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for heartbeat tail ({expected_seq_num}, {expected_timestamp}), last observed: {:?}",
            session.last_observed_tail()
        );
        match tokio::time::timeout(Duration::from_millis(20), session.next()).await {
            Err(_) => {}
            Ok(item) => panic!("heartbeat must not yield an item, got {item:?}"),
        }
    }
}

// spec: r1 C4, R1, R2, R3, R4
#[tokio::test]
async fn spec_r2_r3_r4_unary_read_stop_options_empty_batch_416_and_check_tail() {
    let captured = Arc::new(Mutex::new(Vec::<(
        String,
        BTreeMap<String, String>,
        bool,
        bool,
    )>::new()));

    let server = MockH2Server::start({
        let captured = captured.clone();
        move |_conn_id, req, respond| {
            let captured = captured.clone();
            async move {
                let path = req.uri().path().to_owned();
                let params = query_pairs(req.uri());
                let has_enc = req.headers().contains_key("s2-encryption-key");
                let has_cfg = req.headers().contains_key("s2-stream-config");
                let idx = {
                    let mut guard = captured.lock().unwrap();
                    guard.push((path.clone(), params.clone(), has_enc, has_cfg));
                    guard.len()
                };
                if path.ends_with("/records/tail") {
                    send_tail_json(respond, 200, 42, 4200);
                } else if idx == 2 {
                    // Empty batch when stop condition met before any record (R3).
                    send_proto(respond, proto_read_batch_records(&[], Some(42)));
                } else {
                    // 416 response surfaces as ReadUnwrittenError (R3).
                    send_tail_json(respond, 416, 42, 4200);
                }
            }
        }
    })
    .await;

    let key = EncryptionKey::from_bytes(&[0x11u8; 32]).unwrap();
    let cfg = StreamConfig::new().with_retention_policy(RetentionPolicy::AgeSecs(3600));
    let stream = server
        .stream(no_retry_config())
        .with_encryption_key(key)
        .with_stream_config(cfg)
        .unwrap();

    // R4 + C4: check_tail returns tail position, sends s2-stream-config, and omits
    // s2-encryption-key.
    let tail = stream.check_tail().await.unwrap();
    assert_eq!(tail.seq_num, 42);
    assert_eq!(tail.timestamp, 4200);

    // R2 + R3: unary read with omitted stop options sends none of count/bytes/until/wait and
    // returns empty server batch verbatim.
    let empty_batch = stream.read(ReadInput::new(ReadStart::TAIL)).await.unwrap();
    assert!(empty_batch.records.is_empty());
    assert_eq!(empty_batch.tail.unwrap().seq_num, 42);

    // R2 + R3: explicit count/bytes/until/wait=0 serialized; beyond-tail 416 surfaces as
    // ReadUnwrittenError.
    let err = stream
        .read(
            ReadInput::new(ReadStart::SeqNum(100))
                .with_count(10)
                .with_bytes(1024)
                .with_until(9999)
                .with_wait_secs(0),
        )
        .await
        .unwrap_err();
    let ReadError::ReadUnwritten(unwritten) = err else {
        panic!("expected ReadError::ReadUnwritten, got {err:?}");
    };
    assert_eq!(unwritten.tail.seq_num, 42);

    let log = captured.lock().unwrap();
    // Call 1: check_tail -> sends s2-stream-config, omits s2-encryption-key
    assert!(
        !log[0].2,
        "R4/C4: check_tail must not send s2-encryption-key"
    );
    assert!(log[0].3, "R4/C4: check_tail must send s2-stream-config");
    // Call 2: ReadInput::new(ReadStart::TAIL) -> tail_offset=0 elided (R1) and omitted stop params
    // left unset (R2).
    assert!(
        log[1].1.is_empty(),
        "R1/R2: tail_offset=0 and omitted stop options must be unset: {:?}",
        log[1].1
    );
    assert!(log[1].2, "C4: read must send s2-encryption-key");
    assert!(log[1].3, "C4: read must send s2-stream-config");
    // Call 3: explicit start + stop params
    assert_eq!(log[2].1.get("seq_num").map(String::as_str), Some("100"));
    assert_eq!(log[2].1.get("count").map(String::as_str), Some("10"));
    assert_eq!(log[2].1.get("bytes").map(String::as_str), Some("1024"));
    assert_eq!(log[2].1.get("until").map(String::as_str), Some("9999"));
    assert_eq!(log[2].1.get("wait").map(String::as_str), Some("0"));
}

// spec: r1 R5, R6, R6a, R6b, R6c, R7, R7a, R7b, R7c, R8, R8a, R8b, R8c
#[tokio::test]
async fn spec_r5_r6_r7_r8_read_session_records_batches_readahead_state_and_caught_up() {
    use futures_util::FutureExt as _;

    let fast_retry = fast_retry_config(3);

    // 1. R5 + R6 + R6c + R7 + R7a + R7b + R7c + R8 + R8a-R8c: Walk the exact on-demand spec Example
    //    table over loopback HTTP/2 using `until_caught_up()` and normal iteration!
    let opened_notify = Arc::new(tokio::sync::Notify::new());
    let send_step4_hb = Arc::new(tokio::sync::Notify::new());
    let send_step5_rec5_6 = Arc::new(tokio::sync::Notify::new());
    let break_conn = Arc::new(tokio::sync::Notify::new());
    let allow_reconnect_hb = Arc::new(tokio::sync::Notify::new());
    let attempt_num = Arc::new(AtomicUsize::new(0));

    let server = MockH2Server::start({
        let opened_notify = opened_notify.clone();
        let send_step4_hb = send_step4_hb.clone();
        let send_step5_rec5_6 = send_step5_rec5_6.clone();
        let break_conn = break_conn.clone();
        let allow_reconnect_hb = allow_reconnect_hb.clone();
        let attempt_num = attempt_num.clone();
        move |_conn_id, _req, respond| {
            let opened_notify = opened_notify.clone();
            let send_step4_hb = send_step4_hb.clone();
            let send_step5_rec5_6 = send_step5_rec5_6.clone();
            let break_conn = break_conn.clone();
            let allow_reconnect_hb = allow_reconnect_hb.clone();
            let attempt_num = attempt_num.clone();
            async move {
                let idx = attempt_num.fetch_add(1, Ordering::SeqCst) + 1;
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                if idx == 1 {
                    opened_notify.notify_one();
                    // Records 0-4 with tail 5
                    s2s.send_regular(
                        &proto_read_batch_records(&[0, 1, 2, 3, 4], Some(5)),
                        false,
                        false,
                    );
                    send_step4_hb.notified().await;
                    // Distinct timestamp lets the test verify step 4's heartbeat was decoded;
                    // subsequent records and heartbeats advance from base_ts = 2000 (`R6`).
                    s2s.send_regular(&proto_heartbeat_at(5, 2000), false, false);
                    send_step5_rec5_6.notified().await;
                    s2s.send_regular(
                        &proto_read_batch_records_base(&[5, 6], Some(7), 2000),
                        false,
                        false,
                    );
                    break_conn.notified().await;
                    // Break active request with RST_STREAM
                    s2s.reset(h2::Reason::INTERNAL_ERROR);
                } else {
                    allow_reconnect_hb.notified().await;
                    // Non-tailing batch [7, 8] (clears is_caught_up), then heartbeat tail=9.
                    s2s.send_regular(
                        &proto_read_batch_records_base(&[7, 8], None, 2000),
                        false,
                        false,
                    );
                    s2s.send_regular(&proto_heartbeat_at(9, 2009), false, false);
                    std::future::pending::<()>().await;
                }
            }
        }
    })
    .await;

    let stream = server.stream(fast_retry);

    let mut session = stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .expect("R5: sync open succeeds");
    // R5: opening sends NO request until iteration first pulls!
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        attempt_num.load(Ordering::SeqCst),
        0,
        "R5: opening a read session must not send a request before the first pull"
    );

    assert_eq!(session.next_seq_num(), Some(0));
    assert_eq!(session.last_observed_tail(), None);
    assert!(!session.is_caught_up());

    // First pull via `until_caught_up()` initiates the request (`R5`/`R8`) and delivers records
    // 0..=4, then stops cleanly once `is_caught_up` becomes `true` while leaving the session open.
    {
        let mut catching_up = session.until_caught_up();
        let r0 = catching_up.next().await.unwrap().unwrap();
        tokio::time::timeout(Duration::from_secs(2), opened_notify.notified())
            .await
            .expect("R5: first pull must initiate request");
        assert_eq!(r0.seq_num, 0);
        assert_eq!(catching_up.session().next_seq_num(), Some(1));
        assert_eq!(
            catching_up.session().last_observed_tail().unwrap().seq_num,
            5
        );
        assert!(!catching_up.session().is_caught_up());

        for expected in 1..=4 {
            let rec = catching_up.next().await.unwrap().unwrap();
            assert_eq!(rec.seq_num, expected);
        }
        assert!(catching_up.session().is_caught_up());
        assert!(catching_up.next().await.is_none());
    }
    assert_eq!(session.next_seq_num(), Some(5));
    assert_eq!(session.last_observed_tail().unwrap().seq_num, 5);
    assert!(session.is_caught_up());
    // R8a: repeated `until_caught_up()` while already caught up ends immediately with zero I/O.
    assert!(session.until_caught_up().next().await.is_none());

    // Step 4: heartbeat tail=5 (ts=2000) is NOT decoded while parked, and IS decoded while
    // pulling at the tail (keeping is_caught_up=true).
    send_step4_hb.notify_one();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_ne!(
        session.last_observed_tail().map(|t| t.timestamp),
        Some(2000),
        "R6b: parked session must not decode heartbeats before pulling"
    );
    // Cancel normal pulls briefly until the queued heartbeat is decoded without yielding a record.
    poll_until_tail_observed(&mut session, 5, 2000).await;
    assert!(session.is_caught_up());

    // Steps 5–6: server sends records [5, 6] with tail=7 -> pull delivers record 5 ->
    // next_seq_num=6, last_observed_tail=7, is_caught_up=false; then `until_caught_up()` delivers
    // record 6 and ends cleanly (`R8b`).
    send_step5_rec5_6.notify_one();
    let r5 = session.next().await.unwrap().unwrap();
    assert_eq!(r5.seq_num, 5);
    assert_eq!(session.next_seq_num(), Some(6));
    assert_eq!(session.last_observed_tail().unwrap().seq_num, 7);
    assert!(!session.is_caught_up());

    {
        let mut cu = session.until_caught_up();
        let r6 = cu.next().await.unwrap().unwrap();
        assert_eq!(r6.seq_num, 6);
        assert!(cu.next().await.is_none());
    }
    assert_eq!(session.next_seq_num(), Some(7));
    assert!(session.is_caught_up());

    // Steps 7–9: active request breaks -> observed while pulling, preserving `is_caught_up = true`
    // (`R7c`); then Attempt 2 sends non-tailing `[7, 8]` (clearing `is_caught_up`), and heartbeat
    // `tail = 9` catches up again via `until_caught_up()` (`R7c`/`R8b`).
    break_conn.notify_one();
    // While parked, the session does NOT reconnect or mutate state (`R6b`, `R7`).
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        attempt_num.load(Ordering::SeqCst),
        1,
        "R6b: parked session must not reconnect on server reset until pulled"
    );
    assert!(session.is_caught_up());

    // Drive iteration until Attempt 2 opens, then cancel the pull (`T8`) to verify `is_caught_up`
    // is preserved across disconnect & retry (`R7c`).
    {
        let mut r7_pull = Box::pin(session.next());
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut tick = tokio::time::interval(Duration::from_millis(5));
            loop {
                tokio::select! {
                    res = &mut r7_pull => panic!("unexpected result before Attempt 2 responds: {res:?}"),
                    _ = tick.tick() => {
                        if attempt_num.load(Ordering::SeqCst) >= 2 {
                            break;
                        }
                    }
                }
            }
        })
        .await
        .expect("session must reconnect onto Attempt 2 after reset");
        drop(r7_pull);
    }
    assert_eq!(session.next_seq_num(), Some(7));
    assert_eq!(session.last_observed_tail().unwrap().seq_num, 7);
    assert!(
        session.is_caught_up(),
        "R7c: disconnect and retry must preserve is_caught_up"
    );
    assert!(session.until_caught_up().next().await.is_none());

    // Release Attempt 2's non-tailing batch `[7, 8]` (clears `is_caught_up`) and heartbeat `9`.
    allow_reconnect_hb.notify_one();
    let r7 = tokio::time::timeout(Duration::from_secs(3), session.next())
        .await
        .expect("Attempt 2 must deliver record 7")
        .unwrap()
        .unwrap();
    assert_eq!(r7.seq_num, 7);
    assert_eq!(session.next_seq_num(), Some(8));
    assert_eq!(session.last_observed_tail().unwrap().seq_num, 7);
    assert!(!session.is_caught_up());

    // `until_caught_up()` delivers record 8 and then stops cleanly on heartbeat `9` (`R8`/`R8b`).
    {
        let mut cu = session.until_caught_up();
        let r8 = tokio::time::timeout(Duration::from_secs(3), cu.next())
            .await
            .expect("must deliver record 8")
            .unwrap()
            .unwrap();
        assert_eq!(r8.seq_num, 8);
        assert_eq!(cu.session().next_seq_num(), Some(9));
        assert_eq!(cu.session().last_observed_tail().unwrap().seq_num, 7);
        assert!(!cu.session().is_caught_up());

        assert!(
            tokio::time::timeout(Duration::from_secs(3), cu.next())
                .await
                .expect("until_caught_up must end cleanly on heartbeat 9")
                .is_none()
        );
    }
    assert_eq!(session.next_seq_num(), Some(9));
    assert_eq!(session.last_observed_tail().unwrap().seq_num, 9);
    assert!(session.is_caught_up());
    drop(session);

    // 2. R6a + R8: ReadBatchSession delivers whole non-empty batches, skips empty heartbeats on
    //    normal iteration, and stops on heartbeat or tailing batch under `until_caught_up()`.
    let batch_server = MockH2Server::start(|_conn_id, _req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        s2s.send_regular(&proto_heartbeat(0), false, false);
        s2s.send_regular(&proto_read_batch_records(&[0, 1], Some(2)), false, false);
        s2s.send_regular(&proto_heartbeat(2), false, true);
    })
    .await;

    let mut batch_session = batch_server
        .stream(no_retry_config())
        .read_batch_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(2))
        .unwrap();
    // Initial heartbeat catches up at seq 0 under `until_caught_up()` while keeping session open!
    assert!(batch_session.until_caught_up().next().await.is_none());
    assert!(batch_session.is_caught_up());
    assert_eq!(batch_session.next_seq_num(), Some(0));

    let b = batch_session.next().await.unwrap().unwrap();
    assert_eq!(b.records.len(), 2);
    assert_eq!(batch_session.next_seq_num(), Some(2));
    assert!(batch_session.is_caught_up());
    assert!(batch_session.next().await.is_none());
    assert!(batch_session.is_caught_up());
    assert!(batch_session.until_caught_up().next().await.is_none());

    // 3. R6b: Zero decoded batches ahead + deterministic synchronous draining (`now_or_never`) of
    //    already-buffered frames! All 4 small S2S frames are coalesced into a single HTTP/2 DATA
    //    chunk so once batch 0 is decoded, batches 1..3 are guaranteed already buffered in the
    //    client without loopback timing dependence.
    let ra_reqs = Arc::new(AtomicUsize::new(0));
    let readahead_server = MockH2Server::start({
        let ra_reqs = ra_reqs.clone();
        move |_conn_id, _req, respond| {
            let ra_reqs = ra_reqs.clone();
            async move {
                ra_reqs.fetch_add(1, Ordering::SeqCst);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut coalesced = Vec::new();
                for b_idx in 0u64..4 {
                    let s0 = b_idx * 2;
                    let s1 = s0 + 1;
                    coalesced.extend_from_slice(&encode_s2s_regular_frame(
                        &proto_read_batch_records(&[s0, s1], Some(s1 + 1)),
                        false,
                    ));
                }
                s2s.send_raw(bytes::Bytes::from(coalesced), false);
                std::future::pending::<()>().await;
            }
        }
    })
    .await;

    let mut ra_session = readahead_server
        .stream(no_retry_config())
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();

    // Before pulling anything: 0 requests sent and 0 batches decoded.
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert_eq!(ra_reqs.load(Ordering::SeqCst), 0);
    assert_eq!(ra_session.last_observed_tail(), None);

    // Pull record 0 of B0 -> ONLY B0 (tail=2) is decoded; B1..B3 remain undecoded even though
    // their bytes are already in the client decoder buffer!
    assert_eq!(ra_session.next().await.unwrap().unwrap().seq_num, 0);
    assert_eq!(
        ra_session.last_observed_tail().map(|t| t.seq_num),
        Some(2),
        "R6b: while delivering B0, session must decode 0 batches ahead"
    );

    // Finish B0 (record 1) -> STILL 0 batches decoded ahead (tail stays 2 until next pull)!
    assert_eq!(ra_session.next().await.unwrap().unwrap().seq_num, 1);
    assert_eq!(
        ra_session.last_observed_tail().map(|t| t.seq_num),
        Some(2),
        "R6b: between batches, session must decode 0 batches ahead"
    );

    // Pull record 2 of B1 -> decodes B1 (tail=4), NOT B2 (tail=6)!
    assert_eq!(ra_session.next().await.unwrap().unwrap().seq_num, 2);
    assert_eq!(
        ra_session.last_observed_tail().map(|t| t.seq_num),
        Some(4),
        "R6b: while delivering B1, session must decode 0 batches ahead"
    );

    // All remaining small batches (B1 tail, B2, B3) are already buffered in the client, so
    // `now_or_never()` deterministically drains records 3..=7 without a single Pending!
    let mut drained = Vec::new();
    while let Some(item) = ra_session.next().now_or_never() {
        drained.push(item.unwrap().unwrap().seq_num);
    }
    assert_eq!(
        drained,
        vec![3, 4, 5, 6, 7],
        "R6b: on-demand session must synchronously drain already-buffered batches via now_or_never"
    );
    assert_eq!(ra_session.last_observed_tail().map(|t| t.seq_num), Some(8));
    assert!(ra_session.is_caught_up());

    // 4. R6a + R6b: ReadBatchSession also decodes 0 batches ahead and deterministically drains
    //    already-buffered batches via `now_or_never()`.
    let mut ra_batch_session = readahead_server
        .stream(no_retry_config())
        .read_batch_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();
    let b0 = ra_batch_session.next().await.unwrap().unwrap();
    assert_eq!(
        b0.records.iter().map(|r| r.seq_num).collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert_eq!(
        ra_batch_session.last_observed_tail().map(|t| t.seq_num),
        Some(2),
        "R6b: ReadBatchSession must hold 0 decoded batches ahead between pulls"
    );
    let mut drained_batches = Vec::new();
    while let Some(item) = ra_batch_session.next().now_or_never() {
        drained_batches.push(
            item.unwrap()
                .unwrap()
                .records
                .into_iter()
                .map(|r| r.seq_num)
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(
        drained_batches,
        vec![vec![2, 3], vec![4, 5], vec![6, 7]],
        "R6b: ReadBatchSession must synchronously drain already-buffered batches via now_or_never"
    );
}

// spec: r1 R9, R9a, R9b, R9c, R9d
#[tokio::test]
async fn spec_r9_read_session_closing_buffered_delivery_and_abort() {
    let (basin_name, stream_name) = test_basin_and_stream();
    let fast_retry_2 = fast_retry_config(2);

    // 1. R9a + T9: Clean EOF WITHOUT any stop option is ConnectionLostError (retried!), whereas
    //    clean EOF WITH a stop option finishes cleanly.
    let eof_attempts = Arc::new(AtomicUsize::new(0));
    let eof_server = MockH2Server::start({
        let eof_attempts = eof_attempts.clone();
        move |_conn_id, _req, respond| {
            let eof_attempts = eof_attempts.clone();
            async move {
                eof_attempts.fetch_add(1, Ordering::SeqCst);
                if let Some(mut s2s) = S2sResponder::open(respond) {
                    s2s.send_eof();
                }
            }
        }
    })
    .await;

    let stream = eof_server.stream(fast_retry_2);

    // Without stop option -> retried (2 attempts) then fails with ConnectionLostError.
    let mut no_stop = stream
        .read_session(ReadInput::new(ReadStart::TAIL))
        .unwrap();
    let err = no_stop.next().await.unwrap().unwrap_err();
    assert!(
        matches!(err, ReadError::ConnectionLost(_)),
        "T9: clean EOF without stop option must fail with ConnectionLostError, got {err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(err.is_retryable());
    assert_eq!(eof_attempts.load(Ordering::SeqCst), 2);
    assert!(no_stop.next().await.is_none());

    // With stop option -> ends cleanly (None).
    let mut with_stop = stream
        .read_session(ReadInput::new(ReadStart::TAIL).with_count(5))
        .unwrap();
    assert!(with_stop.next().await.is_none());

    // 2. R9c: Terminal failure delivers all already-fetched records FIRST, then yields the
    //    unwrapped failure once, then None!
    let fail_server = MockH2Server::start(|_conn_id, _req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        s2s.send_regular(&proto_read_batch_records(&[0, 1], None), false, false);
        s2s.send_terminal(404, br#"{"code":"stream_not_found","message":"deleted"}"#);
    })
    .await;

    let mut fail_sess = fail_server
        .stream(no_retry_config())
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();
    assert_eq!(fail_sess.next().await.unwrap().unwrap().seq_num, 0);
    assert_eq!(fail_sess.next().await.unwrap().unwrap().seq_num, 1);
    let err = fail_sess.next().await.unwrap().unwrap_err();
    assert!(
        matches!(err, ReadError::Server(ref s) if s.code.as_deref() == Some("stream_not_found")),
        "R9c: expected unwrapped ServerError after buffered records, got {err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(fail_sess.next().await.is_none());

    // 3. R9b: Dropping a pending next() future cancels only the wait without losing records.
    let delayed_connected = Arc::new(tokio::sync::Notify::new());
    let delayed_release = Arc::new(tokio::sync::Notify::new());
    let delayed_server = MockH2Server::start({
        let delayed_connected = delayed_connected.clone();
        let delayed_release = delayed_release.clone();
        move |_conn_id, _req, respond| {
            let delayed_connected = delayed_connected.clone();
            let delayed_release = delayed_release.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                delayed_connected.notify_one();
                delayed_release.notified().await;
                s2s.send_regular(&proto_read_batch_records(&[0, 1], Some(2)), false, false);
                std::future::pending::<()>().await;
            }
        }
    })
    .await;

    let s2_abort = delayed_server.client(no_retry_config());
    let mut sess = s2_abort
        .basin(basin_name)
        .stream(stream_name)
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();

    // Start pulling so R5 opens the stream, wait until connected, then cancel the pending next()
    // future (`T8`/`R9b`) -> session stays alive and delivers record 0 on the next pull!
    {
        let mut pending_next = Box::pin(sess.next());
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                res = &mut pending_next => panic!("unexpected result before release: {res:?}"),
                _ = delayed_connected.notified() => {}
            }
        })
        .await
        .expect("read session must connect on first pull");
        drop(pending_next);
    }
    delayed_release.notify_one();
    assert_eq!(sess.next().await.unwrap().unwrap().seq_num, 0);

    // 4. R9d: Record 1 is STILL buffered in current_batch when s2.close() aborts the session;
    //    record 1 MUST be dropped and iteration MUST yield AbortedError immediately, then None!
    s2_abort.close();
    let abort_err = sess.next().await.unwrap().unwrap_err();
    assert!(
        matches!(abort_err, ReadError::Aborted(_)),
        "R9d: client close must drop buffered records and yield AbortedError, got {abort_err:?}"
    );
    assert!(sess.next().await.is_none());
}

// spec: r1 T7d
#[tokio::test]
async fn spec_t7d_read_session_heartbeat_timeout_and_backpressure_pause() {
    let fast_retry_2 = fast_retry_config(2);

    let attempts = Arc::new(AtomicUsize::new(0));
    let server = MockH2Server::start({
        let attempts = attempts.clone();
        move |_conn_id, _req, respond| {
            let attempts = attempts.clone();
            async move {
                let idx = attempts.fetch_add(1, Ordering::SeqCst) + 1;
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                if idx == 1 {
                    // Send a batch [0, 1] and then go silent!
                    s2s.send_regular(&proto_read_batch_records(&[0, 1], Some(2)), false, false);
                    std::future::pending::<()>().await;
                } else {
                    // On retry after heartbeat timeout, deliver record 2.
                    s2s.send_regular(&proto_read_batch_records(&[2], Some(3)), false, false);
                    std::future::pending::<()>().await;
                }
            }
        }
    })
    .await;

    let mut session = server
        .stream(fast_retry_2.clone())
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();

    // Pull record 0 (record 1 stays in current_batch).
    assert_eq!(session.next().await.unwrap().unwrap().seq_num, 0);

    // Advance 60s (> 20s heartbeat timeout!) while caller has NOT consumed record 1.
    // T7d: time spent consuming current batch MUST NOT count toward the 20s heartbeat timeout!
    advance_virtual_time(Duration::from_secs(60)).await;
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "T7d: heartbeat timer must not fire while consuming current batch"
    );

    // Deliver record 1 (draining current_batch), then park 60s without iterating!
    // T7d: time spent not iterating MUST NOT count toward the 20s heartbeat timeout!
    assert_eq!(session.next().await.unwrap().unwrap().seq_num, 1);
    advance_virtual_time(Duration::from_secs(60)).await;
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "T7d: heartbeat timer must not fire while parked between pulls"
    );

    // Arm the 20s heartbeat timer by waiting on the transport (empty receive buffer), then
    // advance 21s while silent -> heartbeat timeout fires and retries onto attempt 2, delivering
    // record 2! (Deterministic buffered-frame, partial-chunk, and resume-after-cancel T7d cases
    // run with injected streams under `start_paused = true` in `sdk/src/session/read.rs`.)
    let mut next_rec = Box::pin(session.next());
    assert!(futures_util::poll!(next_rec.as_mut()).is_pending());
    advance_virtual_time(Duration::from_secs(21)).await;
    let rec2 = tokio::time::timeout(Duration::from_secs(3), next_rec)
        .await
        .expect("heartbeat timeout must trigger retry after 20s of waiting")
        .unwrap()
        .unwrap();
    assert_eq!(rec2.seq_num, 2);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

// spec: r1 R10, R10a, R10b, R10c, R10d, T5, T5b, T9
#[tokio::test]
async fn spec_r10_t5_t5b_read_session_resume_clamp_wait_416_and_unbounded() {
    let fast_retry_2 = fast_retry_config(2);

    // 1. R10 + R10a + R10b + R10c + R10d: Start with TailOffset(2), clamp=true, count=5, wait=10s:
    //    - Attempt 1: sends heartbeat tail=10 -> resolves start to 10 & starts wait clock (t=0). At
    //      t=3s: sends 2nd heartbeat tail=10 (MUST NOT restart wait clock!). At t=5.1s: breaks
    //      connection!
    //    - Attempt 2: MUST send seq_num=10, NO tail_offset, NO clamp, count=5, wait=5 (ceil(4.9))!
    //      Sends records [10, 11] (restarts wait clock at t=5.1s, decrements count to 3!). At
    //      t=16.5s (11.4s elapsed since records): breaks connection!
    //    - Attempt 3: MUST send seq_num=12, count=3, wait=0 (R10d reached 0; SDK does not close
    //      locally)! Server sends tail heartbeat (12) + clean EOF -> ends cleanly while staying
    //      caught up (`R7c`/`R9a`).
    let seen_queries = Arc::new(Mutex::new(Vec::<BTreeMap<String, String>>::new()));
    let attempt_ctr = Arc::new(AtomicUsize::new(0));
    let send_hb2 = Arc::new(tokio::sync::Notify::new());
    let break_a1 = Arc::new(tokio::sync::Notify::new());
    let break_a2 = Arc::new(tokio::sync::Notify::new());

    let server = MockH2Server::start({
        let seen_queries = seen_queries.clone();
        let attempt_ctr = attempt_ctr.clone();
        let send_hb2 = send_hb2.clone();
        let break_a1 = break_a1.clone();
        let break_a2 = break_a2.clone();
        move |_conn_id, req, respond| {
            let seen_queries = seen_queries.clone();
            let attempt_ctr = attempt_ctr.clone();
            let send_hb2 = send_hb2.clone();
            let break_a1 = break_a1.clone();
            let break_a2 = break_a2.clone();
            async move {
                let idx = attempt_ctr.fetch_add(1, Ordering::SeqCst) + 1;
                seen_queries.lock().unwrap().push(query_pairs(req.uri()));
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                if idx == 1 {
                    s2s.send_regular(&proto_heartbeat(10), false, false);
                    send_hb2.notified().await;
                    s2s.send_regular(&proto_heartbeat_at(10, 2000), false, false);
                    break_a1.notified().await;
                    s2s.reset(h2::Reason::INTERNAL_ERROR);
                } else if idx == 2 {
                    s2s.send_regular(
                        &proto_read_batch_records_base(&[10, 11], Some(12), 2000),
                        false,
                        false,
                    );
                    break_a2.notified().await;
                    s2s.reset(h2::Reason::INTERNAL_ERROR);
                } else {
                    s2s.send_regular(&proto_heartbeat_at(12, 2012), false, true);
                }
            }
        }
    })
    .await;

    let mut session = server
        .stream(fast_retry_2.clone())
        .read_session(
            ReadInput::new(ReadStart::TailOffset(2))
                .with_clamp(true)
                .with_count(5)
                .with_wait_secs(10),
        )
        .unwrap();

    // Pull until caught up so the on-demand session connects and resolves start from hb1!
    assert!(
        tokio::time::timeout(Duration::from_secs(3), session.until_caught_up().next())
            .await
            .expect("client must resolve start from hb1")
            .is_none()
    );
    assert_eq!(session.next_seq_num(), Some(10));

    // Wait 3s, send 2nd heartbeat (decoded while pulling; must NOT reset wait clock!), wait 2.1s
    // more (5.1s total elapsed).
    advance_virtual_time(Duration::from_secs(3)).await;
    send_hb2.notify_one();
    poll_until_tail_observed(&mut session, 10, 2000).await;
    advance_virtual_time(Duration::from_millis(2_100)).await;
    break_a1.notify_one();

    // Attempt 2 delivers records 10 and 11 (restarting wait clock!).
    assert_eq!(session.next().await.unwrap().unwrap().seq_num, 10);
    assert_eq!(session.next().await.unwrap().unwrap().seq_num, 11);

    // Wait 11.4s (> 10s wait) -> break attempt 2 -> Attempt 3 sends wait=0, gets heartbeat + clean
    // EOF.
    advance_virtual_time(Duration::from_millis(11_400)).await;
    break_a2.notify_one();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), session.next())
            .await
            .expect("clean EOF on Attempt 3 must terminate promptly")
            .is_none(),
        "Attempt 3 heartbeat + clean EOF must end cleanly"
    );
    assert!(session.is_caught_up());
    assert_eq!(session.last_observed_tail().unwrap().seq_num, 12);
    assert!(session.until_caught_up().next().await.is_none());

    let qs = seen_queries.lock().unwrap().clone();
    assert_eq!(qs.len(), 3, "{qs:?}");
    // Attempt 1: original relative start + clamp=true + count=5 + wait=10
    assert_eq!(qs[0].get("tail_offset").map(String::as_str), Some("2"));
    assert_eq!(qs[0].get("clamp").map(String::as_str), Some("true"));
    assert_eq!(qs[0].get("count").map(String::as_str), Some("5"));
    assert_eq!(qs[0].get("wait").map(String::as_str), Some("10"));
    // Attempt 2: R10b resolved seq_num=10, clamp OMITTED, R10d wait=ceil(4.9)=5
    assert_eq!(qs[1].get("seq_num").map(String::as_str), Some("10"));
    assert!(!qs[1].contains_key("tail_offset"), "R10b: {:?}", qs[1]);
    assert!(
        !qs[1].contains_key("clamp"),
        "R10b: clamp must be cleared: {:?}",
        qs[1]
    );
    assert_eq!(qs[1].get("count").map(String::as_str), Some("5"));
    assert_eq!(qs[1].get("wait").map(String::as_str), Some("5"));
    // Attempt 3: R10a seq_num=12, R10c count=3, R10d wait=0
    assert_eq!(qs[2].get("seq_num").map(String::as_str), Some("12"));
    assert_eq!(qs[2].get("count").map(String::as_str), Some("3"));
    assert_eq!(qs[2].get("wait").map(String::as_str), Some("0"));

    // 2. T9: 416 on a resumed request ALWAYS surfaces ReadUnwrittenError regardless of stop options
    //    (whether wait > 0, wait = 0, or bounded count with omitted wait).
    for input in [
        ReadInput::new(ReadStart::SeqNum(0)).with_wait_secs(30),
        ReadInput::new(ReadStart::SeqNum(0)).with_wait_secs(0),
        ReadInput::new(ReadStart::SeqNum(0)).with_count(10),
    ] {
        let neg_attempts = Arc::new(AtomicUsize::new(0));
        let neg_break = Arc::new(tokio::sync::Notify::new());
        let neg_server = MockH2Server::start({
            let neg_attempts = neg_attempts.clone();
            let neg_break = neg_break.clone();
            move |_conn_id, _req, respond| {
                let neg_attempts = neg_attempts.clone();
                let neg_break = neg_break.clone();
                async move {
                    let idx = neg_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                    if idx == 1 {
                        if let Some(mut s2s) = S2sResponder::open(respond) {
                            s2s.send_regular(
                                &proto_read_batch_records(&[0], Some(1)),
                                false,
                                false,
                            );
                            neg_break.notified().await;
                            s2s.reset(h2::Reason::INTERNAL_ERROR);
                        }
                    } else {
                        send_tail_json(respond, 416, 1, 100);
                    }
                }
            }
        })
        .await;

        let mut neg_sess = neg_server
            .stream(fast_retry_2.clone())
            .read_session(input)
            .unwrap();
        assert_eq!(neg_sess.next().await.unwrap().unwrap().seq_num, 0);
        neg_break.notify_one();
        let err = neg_sess.next().await.unwrap().unwrap_err();
        assert!(
            matches!(err, ReadError::ReadUnwritten(ref e) if e.tail.seq_num == 1),
            "T9: resumed 416 must always surface ReadUnwrittenError, got {err:?}"
        );
    }

    // 3. T5 + T5b: ReadRetryPolicy::Unbounded retries past max_attempts (2) and succeeds!
    let unbounded_attempts = Arc::new(AtomicUsize::new(0));
    let unbounded_server = MockH2Server::start({
        let unbounded_attempts = unbounded_attempts.clone();
        move |_conn_id, _req, respond| {
            let unbounded_attempts = unbounded_attempts.clone();
            async move {
                let idx = unbounded_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                if idx <= 5 {
                    send_json(respond, 503, r#"{"code":"unavailable","message":"retry"}"#);
                } else if let Some(mut s2s) = S2sResponder::open(respond) {
                    s2s.send_regular(&proto_read_batch_records(&[0], Some(1)), false, true);
                }
            }
        }
    })
    .await;

    let mut unbounded_sess = unbounded_server
        .stream(fast_retry_2)
        .read_session(
            ReadInput::new(ReadStart::SeqNum(0))
                .with_count(1)
                .with_retry_policy(ReadRetryPolicy::Unbounded),
        )
        .unwrap();
    assert_eq!(unbounded_sess.next().await.unwrap().unwrap().seq_num, 0);
    assert!(unbounded_sess.next().await.is_none());
    assert_eq!(unbounded_attempts.load(Ordering::SeqCst), 6);
}

// spec: r1 T3, T4, T5b, T7b, T8, C12, E7
#[tokio::test]
async fn spec_t5b_unary_read_unbounded_retry_policy() {
    use s2_sdk::types::RetryConfig;

    let retry_1 = RetryConfig::new()
        .with_max_attempts(1)
        .with_min_base_delay(Duration::from_millis(1))
        .with_max_base_delay(Duration::from_millis(2));

    // 1. Retries past max_attempts (1), increments `s2-attempt` (1..=5), replays `wait` unchanged
    //    on every attempt, and returns the batch once the server succeeds.
    let seen = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let server = MockH2Server::start({
        let seen = seen.clone();
        move |_conn_id, req, respond| {
            let seen = seen.clone();
            async move {
                let attempt = req
                    .headers()
                    .get("s2-attempt")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                let wait = req.uri().query().and_then(|q| {
                    q.split('&')
                        .filter_map(|p| p.split_once('='))
                        .find_map(|(k, v)| (k == "wait").then(|| v.to_owned()))
                });
                let idx = {
                    let mut guard = seen.lock().unwrap();
                    guard.push((attempt, wait));
                    guard.len()
                };
                if idx <= 4 {
                    send_json(respond, 503, r#"{"code":"unavailable","message":"retry"}"#);
                } else {
                    send_proto(respond, proto_read_batch_records(&[7], Some(8)));
                }
            }
        }
    })
    .await;

    let batch = server
        .stream(retry_1.clone())
        .read(
            ReadInput::new(ReadStart::SeqNum(7))
                .with_wait_secs(5)
                .with_retry_policy(ReadRetryPolicy::Unbounded),
        )
        .await
        .expect("unbounded unary read retries past max_attempts=1");
    assert_eq!(batch.records.len(), 1);
    assert_eq!(batch.records[0].seq_num, 7);
    let recorded = seen.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![
            ("1".to_owned(), Some("5".to_owned())),
            ("2".to_owned(), Some("5".to_owned())),
            ("3".to_owned(), Some("5".to_owned())),
            ("4".to_owned(), Some("5".to_owned())),
            ("5".to_owned(), Some("5".to_owned())),
        ]
    );

    // 2. Non-retryable error after earlier retries stops immediately with exact E7 attempt count.
    let non_retryable_attempts = Arc::new(AtomicUsize::new(0));
    let non_retryable_server = MockH2Server::start({
        let non_retryable_attempts = non_retryable_attempts.clone();
        move |_conn_id, _req, respond| {
            let non_retryable_attempts = non_retryable_attempts.clone();
            async move {
                let idx = non_retryable_attempts.fetch_add(1, Ordering::SeqCst) + 1;
                if idx <= 3 {
                    send_json(respond, 503, r#"{"code":"unavailable","message":"retry"}"#);
                } else {
                    send_json(
                        respond,
                        404,
                        r#"{"code":"stream_not_found","message":"missing"}"#,
                    );
                }
            }
        }
    })
    .await;

    let err = non_retryable_server
        .stream(retry_1.clone())
        .read(ReadInput::new(ReadStart::SeqNum(0)).with_retry_policy(ReadRetryPolicy::Unbounded))
        .await
        .unwrap_err();
    assert!(matches!(err, ReadError::Server(ref e) if e.status == 404));
    assert_eq!(non_retryable_attempts.load(Ordering::SeqCst), 4);
    assert!(
        err.to_string().contains("4 attempts"),
        "E7: expected 4 attempts in `{err}`"
    );

    // 3. T8 cancellation and C12 `S2::close()` stop unbounded unary read during backoff, with zero
    //    leaked retries even past the `retry-after-ms` deadline.
    let first_seen = Arc::new(tokio::sync::Notify::new());
    let backoff_attempts = Arc::new(AtomicUsize::new(0));
    let backoff_server = MockH2Server::start({
        let first_seen = first_seen.clone();
        let backoff_attempts = backoff_attempts.clone();
        move |_conn_id, _req, mut respond| {
            let first_seen = first_seen.clone();
            let backoff_attempts = backoff_attempts.clone();
            async move {
                backoff_attempts.fetch_add(1, Ordering::SeqCst);
                let resp = http::Response::builder()
                    .status(503)
                    .header("content-type", "application/json")
                    .header("retry-after-ms", "80")
                    .body(())
                    .unwrap();
                if let Ok(mut send) = respond.send_response(resp, false) {
                    let _ = send.send_data(
                        bytes::Bytes::from_static(br#"{"code":"unavailable","message":"wait"}"#),
                        true,
                    );
                }
                first_seen.notify_one();
            }
        }
    })
    .await;

    // 3a. T8: dropping future during the 80 ms retry-after backoff cancels cleanly and emits no
    //     second request even after waiting past the 80 ms retry deadline.
    let cancel_stream = backoff_server.stream(retry_1.clone());
    let mut read_fut =
        Box::pin(cancel_stream.read(
            ReadInput::new(ReadStart::SeqNum(0)).with_retry_policy(ReadRetryPolicy::Unbounded),
        ));
    tokio::select! {
        res = &mut read_fut => panic!("read unexpectedly finished before backoff: {res:?}"),
        _ = first_seen.notified() => {}
    }
    // Keep polling `read_fut` briefly (well under the 80 ms retry-after) so the client reads the
    // 503 body and enters the retry-after backoff sleep before dropping.
    tokio::select! {
        res = &mut read_fut => panic!("read unexpectedly finished during backoff: {res:?}"),
        _ = tokio::time::sleep(Duration::from_millis(20)) => {}
    }
    drop(read_fut);
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(backoff_attempts.load(Ordering::SeqCst), 1);

    // 3b. C12: `S2::close()` during the 80 ms retry-after backoff aborts immediately with
    //     AbortedError and emits no subsequent request past the deadline.
    let close_client = backoff_server.client(retry_1);
    let (basin, stream_name) = test_basin_and_stream();
    let close_stream = close_client.basin(basin).stream(stream_name);
    let read_task = tokio::spawn(async move {
        close_stream
            .read(
                ReadInput::new(ReadStart::SeqNum(0)).with_retry_policy(ReadRetryPolicy::Unbounded),
            )
            .await
    });
    first_seen.notified().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    close_client.close();
    let abort_err = tokio::time::timeout(Duration::from_secs(1), read_task)
        .await
        .expect("S2::close() must abort unbounded read promptly")
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(abort_err, ReadError::Aborted(_)),
        "C12: expected Aborted, got {abort_err:?}"
    );
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(backoff_attempts.load(Ordering::SeqCst), 2);
}

// spec: r1 T6a, R7c, R8
#[tokio::test]
async fn spec_t6a_read_session_reconnect_advice_cooldown() {
    let seen_conns = Arc::new(Mutex::new(Vec::<usize>::new()));
    let req_idx = Arc::new(AtomicUsize::new(0));
    let server = MockH2Server::start({
        let seen_conns = seen_conns.clone();
        let req_idx = req_idx.clone();
        move |conn_id, _req, respond| {
            let seen_conns = seen_conns.clone();
            let req_idx = req_idx.clone();
            async move {
                let n = req_idx.fetch_add(1, Ordering::SeqCst);
                seen_conns.lock().unwrap().push(conn_id);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                if n == 0 {
                    // Multi-record batch `[0, 1]` with `tail = 2` and reconnect-advised bit ->
                    // catches up on final record 1 (`T6a`/`R7c`), preserves `is_caught_up = true`,
                    // and opens the replacement request lazily on the next pull on a different
                    // connection.
                    s2s.send_regular(&proto_read_batch_records(&[0, 1], Some(2)), true, false);
                    std::future::pending::<()>().await;
                } else {
                    // Request 2: Record 2 WITH reconnect-advised bit (ignored within 60 s
                    // cooldown!), then Record 3 on the SAME request before clean EOF.
                    s2s.send_regular(&proto_read_batch(2, 3), true, false);
                    s2s.send_regular(&proto_read_batch(3, 4), false, true);
                }
            }
        }
    })
    .await;

    let mut session = server
        .stream(no_retry_config())
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(4))
        .unwrap();

    // Pull records 0 and 1 via `until_caught_up()`; record 1 delivers the advised batch's tail
    // (`is_caught_up = true`) and stops cleanly while deferring handover until the next pull.
    let (rec0, rec1) = {
        let mut cu = session.until_caught_up();
        let rec0 = cu.next().await.unwrap().unwrap();
        assert_eq!(rec0.seq_num, 0);
        assert_eq!(cu.session().next_seq_num(), Some(1));
        assert!(!cu.session().is_caught_up());

        let rec1 = cu.next().await.unwrap().unwrap();
        assert_eq!(rec1.seq_num, 1);
        assert_eq!(cu.session().next_seq_num(), Some(2));
        assert!(cu.session().is_caught_up());
        assert!(cu.next().await.is_none());
        (rec0, rec1)
    };
    assert!(
        session.is_caught_up(),
        "T6a/R7c: is_caught_up must stay true across advised handover"
    );
    assert!(session.until_caught_up().next().await.is_none());
    assert_eq!(
        server.request_count(),
        1,
        "T6/R6b: replacement request must not open until iteration next pulls"
    );

    let mut seqs = vec![rec0.seq_num, rec1.seq_num];
    while let Some(res) = session.next().await {
        seqs.push(res.unwrap().seq_num);
    }
    assert_eq!(seqs, vec![0, 1, 2, 3]);
    let conns = seen_conns.lock().unwrap().clone();
    assert_eq!(
        conns.len(),
        2,
        "T6a: second reconnect advice within 60 s must be ignored"
    );
    assert_ne!(
        conns[0], conns[1],
        "T6a: first reconnect advice must move to a different connection"
    );
}

// spec: r1 R10d
// Regression: ReadSession R10d reduced-wait after fetching a new record must reconnect with
// refreshed remaining wait instead of prematurely terminating on the server's shorter timer.
#[tokio::test]
async fn regression_read_session_r10d_reduced_wait_refreshes_after_record() {
    // Baseline wait = 4s.
    // - Attempt 1 sends heartbeat (starts idle clock), waits for virtual time advance (1.2s), then
    //   resets connection.
    // - Attempt 2 arrives with reduced wait (< 4s), delivers a new record (restarts idle clock to
    //   full 4s!), then server closes cleanly -> client MUST reconnect (Attempt 3) with refreshed
    //   wait!
    let observed_waits = Arc::new(Mutex::new(Vec::<Option<u32>>::new()));
    let attempt_idx = Arc::new(AtomicUsize::new(0));
    let trigger_reset = Arc::new(tokio::sync::Notify::new());
    let r10d_server = MockH2Server::start({
        let observed_waits = observed_waits.clone();
        let attempt_idx = attempt_idx.clone();
        let trigger_reset = trigger_reset.clone();
        move |_conn_id, req, respond| {
            let observed_waits = observed_waits.clone();
            let attempt_idx = attempt_idx.clone();
            let trigger_reset = trigger_reset.clone();
            async move {
                let wait_param = query_pairs(req.uri())
                    .get("wait")
                    .and_then(|v| v.parse::<u32>().ok());
                observed_waits.lock().unwrap().push(wait_param);
                let n = attempt_idx.fetch_add(1, Ordering::SeqCst);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                match n {
                    0 => {
                        s2s.send_regular(&proto_heartbeat(0), false, false);
                        trigger_reset.notified().await;
                        s2s.reset(h2::Reason::INTERNAL_ERROR);
                    }
                    1 => {
                        // Deliver record 0 on the reduced-wait attempt, then clean EOF immediately.
                        s2s.send_regular(&proto_read_batch(0, 1), false, true);
                    }
                    _ => {
                        // Attempt 3: deliver record 1 and end cleanly.
                        s2s.send_regular(&proto_read_batch(1, 2), false, true);
                    }
                }
            }
        }
    })
    .await;

    let mut sess = r10d_server
        .stream(fast_retry_config(3))
        .read_session(
            ReadInput::new(ReadStart::SeqNum(0))
                .with_wait_secs(4)
                .with_count(2),
        )
        .unwrap();

    // Pull until caught up on Attempt 1's heartbeat (`R8`), which initializes `idle_since`.
    assert!(
        tokio::time::timeout(Duration::from_secs(2), sess.until_caught_up().next())
            .await
            .expect("heartbeat must finish until_caught_up")
            .is_none()
    );
    assert_eq!(sess.last_observed_tail().unwrap().seq_num, 0);

    // Advance virtual clock past 1s so remaining_wait drops from 4s to 3s, then reset Attempt 1.
    advance_virtual_time(Duration::from_millis(1200)).await;
    trigger_reset.notify_one();

    let mut seqs = Vec::new();
    while let Some(res) = sess.next().await {
        seqs.push(res.unwrap().seq_num);
    }
    assert_eq!(seqs, vec![0, 1]);
    let waits = observed_waits.lock().unwrap().clone();
    assert_eq!(waits.len(), 3, "must reconnect after reduced-wait attempt");
    assert_eq!(waits[0], Some(4));
    assert!(
        waits[1].unwrap() < 4,
        "attempt 2 should have reduced wait: {waits:?}"
    );
    assert_eq!(
        waits[2],
        Some(4),
        "attempt 3 should refresh wait after new record: {waits:?}"
    );

    // 2. R10d: if the reduced-wait attempt fetched a record WITHOUT catching up (for example, a
    //    pre-tail `until` or partial-`bytes` cutoff with `is_caught_up == false`) and ended
    //    cleanly, the session finishes immediately without opening an unnecessary 3rd attempt.
    let pretail_waits = Arc::new(Mutex::new(Vec::<Option<u32>>::new()));
    let pretail_attempt = Arc::new(AtomicUsize::new(0));
    let pretail_reset = Arc::new(tokio::sync::Notify::new());
    let pretail_server = MockH2Server::start({
        let pretail_waits = pretail_waits.clone();
        let pretail_attempt = pretail_attempt.clone();
        let pretail_reset = pretail_reset.clone();
        move |_conn_id, req, respond| {
            let pretail_waits = pretail_waits.clone();
            let pretail_attempt = pretail_attempt.clone();
            let pretail_reset = pretail_reset.clone();
            async move {
                let wait_param = query_pairs(req.uri())
                    .get("wait")
                    .and_then(|v| v.parse::<u32>().ok());
                pretail_waits.lock().unwrap().push(wait_param);
                let n = pretail_attempt.fetch_add(1, Ordering::SeqCst);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                match n {
                    0 => {
                        s2s.send_regular(&proto_heartbeat(0), false, false);
                        pretail_reset.notified().await;
                        s2s.reset(h2::Reason::INTERNAL_ERROR);
                    }
                    _ => {
                        // Record 0 with tail 5 (`is_caught_up == false`) followed by clean EOF
                        // (e.g. `until` cutoff before tail).
                        s2s.send_regular(&proto_read_batch(0, 5), false, true);
                    }
                }
            }
        }
    })
    .await;

    let mut pretail_sess = pretail_server
        .stream(fast_retry_config(3))
        .read_session(
            ReadInput::new(ReadStart::SeqNum(0))
                .with_wait_secs(4)
                .with_until(1000),
        )
        .unwrap();
    assert!(
        tokio::time::timeout(
            Duration::from_secs(2),
            pretail_sess.until_caught_up().next()
        )
        .await
        .expect("heartbeat must finish until_caught_up")
        .is_none()
    );
    assert_eq!(pretail_sess.last_observed_tail().unwrap().seq_num, 0);

    advance_virtual_time(Duration::from_millis(1200)).await;
    pretail_reset.notify_one();

    let mut pretail_seqs = Vec::new();
    while let Some(res) = pretail_sess.next().await {
        pretail_seqs.push(res.unwrap().seq_num);
    }
    assert_eq!(pretail_seqs, vec![0]);
    assert!(!pretail_sess.is_caught_up());
    let pretail_waits = pretail_waits.lock().unwrap().clone();
    assert_eq!(
        pretail_waits.len(),
        2,
        "R10d: pre-tail clean stop (is_caught_up == false) must not open a 3rd attempt: {pretail_waits:?}"
    );
    assert_eq!(pretail_waits[0], Some(4));
    assert!(pretail_waits[1].unwrap() < 4);

    // 3. R10d sawtooth healing: when a reduced-wait attempt delivers a record and then idles until
    //    the server's shorter timer expires before sending clean EOF (with remaining_wait > 0), the
    //    continuation resets to the full configured `wait` rather than sending another reduced
    //    wait, so the next clean EOF after full `wait` finishes cleanly without opening Attempt 4.
    let heal_waits = Arc::new(Mutex::new(Vec::<Option<u32>>::new()));
    let heal_attempt = Arc::new(AtomicUsize::new(0));
    let heal_reset = Arc::new(tokio::sync::Notify::new());
    let heal_eof2 = Arc::new(tokio::sync::Notify::new());
    let heal_eof3 = Arc::new(tokio::sync::Notify::new());
    let heal_server = MockH2Server::start({
        let heal_waits = heal_waits.clone();
        let heal_attempt = heal_attempt.clone();
        let heal_reset = heal_reset.clone();
        let heal_eof2 = heal_eof2.clone();
        let heal_eof3 = heal_eof3.clone();
        move |_conn_id, req, respond| {
            let heal_waits = heal_waits.clone();
            let heal_attempt = heal_attempt.clone();
            let heal_reset = heal_reset.clone();
            let heal_eof2 = heal_eof2.clone();
            let heal_eof3 = heal_eof3.clone();
            async move {
                let wait_param = query_pairs(req.uri())
                    .get("wait")
                    .and_then(|v| v.parse::<u32>().ok());
                heal_waits.lock().unwrap().push(wait_param);
                let n = heal_attempt.fetch_add(1, Ordering::SeqCst);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                match n {
                    0 => {
                        s2s.send_regular(&proto_heartbeat(0), false, false);
                        heal_reset.notified().await;
                        s2s.reset(h2::Reason::INTERNAL_ERROR);
                    }
                    1 => {
                        s2s.send_regular(&proto_read_batch(0, 1), false, false);
                        heal_eof2.notified().await;
                        s2s.send_eof();
                    }
                    2 => {
                        s2s.send_regular(&proto_read_batch(1, 2), false, false);
                        heal_eof3.notified().await;
                        s2s.send_eof();
                    }
                    _ => {
                        panic!("R10d sawtooth was not healed: unexpected attempt {}", n + 1);
                    }
                }
            }
        }
    })
    .await;

    let mut heal_sess = heal_server
        .stream(fast_retry_config(3))
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_wait_secs(4))
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), heal_sess.until_caught_up().next())
            .await
            .expect("heartbeat must finish until_caught_up")
            .is_none()
    );
    advance_virtual_time(Duration::from_millis(1200)).await;
    heal_reset.notify_one();

    // Attempt 2 runs with reduced wait (3s) and delivers record 0 (caught up).
    assert_eq!(heal_sess.next().await.unwrap().unwrap().seq_num, 0);
    assert!(heal_sess.is_caught_up());

    // Simulate the server's reduced wait expiring 2.5s after record 0 (< full 4s wait).
    advance_virtual_time(Duration::from_millis(2500)).await;
    heal_eof2.notify_one();

    // Attempt 3 must open with full wait = 4s (restarting the idle clock) and deliver record 1.
    assert_eq!(heal_sess.next().await.unwrap().unwrap().seq_num, 1);
    assert!(heal_sess.is_caught_up());

    // After 2.5s on Attempt 3 (sent full wait = 4s), clean EOF finishes cleanly without Attempt 4.
    advance_virtual_time(Duration::from_millis(2500)).await;
    heal_eof3.notify_one();
    assert!(heal_sess.next().await.is_none());

    let waits = heal_waits.lock().unwrap().clone();
    assert_eq!(
        waits.len(),
        3,
        "R10d: continuation must reset to full wait and end sawtooth: {waits:?}"
    );
    assert_eq!(waits[0], Some(4));
    assert!(
        matches!(waits[1], Some(1..=3)),
        "attempt 2 should have reduced wait: {waits:?}"
    );
    assert_eq!(
        waits[2],
        Some(4),
        "attempt 3 must reset to full configured wait: {waits:?}"
    );

    // 4. R10d paused-caller gate: if the full configured `wait` has ALREADY elapsed before the
    //    caller observes clean EOF on the reduced-wait attempt (`remaining_wait == 0`), finish
    //    cleanly without opening an unnecessary 3rd request.
    let paused_waits = Arc::new(Mutex::new(Vec::<Option<u32>>::new()));
    let paused_attempt = Arc::new(AtomicUsize::new(0));
    let paused_reset = Arc::new(tokio::sync::Notify::new());
    let paused_eof2 = Arc::new(tokio::sync::Notify::new());
    let paused_server = MockH2Server::start({
        let paused_waits = paused_waits.clone();
        let paused_attempt = paused_attempt.clone();
        let paused_reset = paused_reset.clone();
        let paused_eof2 = paused_eof2.clone();
        move |_conn_id, req, respond| {
            let paused_waits = paused_waits.clone();
            let paused_attempt = paused_attempt.clone();
            let paused_reset = paused_reset.clone();
            let paused_eof2 = paused_eof2.clone();
            async move {
                let wait_param = query_pairs(req.uri())
                    .get("wait")
                    .and_then(|v| v.parse::<u32>().ok());
                paused_waits.lock().unwrap().push(wait_param);
                let n = paused_attempt.fetch_add(1, Ordering::SeqCst);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                match n {
                    0 => {
                        s2s.send_regular(&proto_heartbeat(0), false, false);
                        paused_reset.notified().await;
                        s2s.reset(h2::Reason::INTERNAL_ERROR);
                    }
                    1 => {
                        s2s.send_regular(&proto_read_batch(0, 1), false, false);
                        paused_eof2.notified().await;
                        s2s.send_eof();
                    }
                    _ => {
                        panic!(
                            "paused caller past full wait must not open attempt {}",
                            n + 1
                        );
                    }
                }
            }
        }
    })
    .await;

    let mut paused_sess = paused_server
        .stream(fast_retry_config(3))
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_wait_secs(4))
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), paused_sess.until_caught_up().next())
            .await
            .expect("heartbeat must finish until_caught_up")
            .is_none()
    );
    advance_virtual_time(Duration::from_millis(1200)).await;
    paused_reset.notify_one();

    assert_eq!(paused_sess.next().await.unwrap().unwrap().seq_num, 0);
    // Caller pauses past the full 4s wait before pulling EOF -> remaining_wait == 0 -> finish.
    advance_virtual_time(Duration::from_millis(4500)).await;
    paused_eof2.notify_one();
    assert!(paused_sess.next().await.is_none());
    let paused_waits = paused_waits.lock().unwrap().clone();
    assert_eq!(
        paused_waits.len(),
        2,
        "R10d: paused caller past full wait must not open a continuation request: {paused_waits:?}"
    );
    assert_eq!(paused_waits[0], Some(4));
    assert!(
        matches!(paused_waits[1], Some(1..=3)),
        "attempt 2 should have reduced wait: {paused_waits:?}"
    );
}

// spec: r1 R7, R9a, R10c, T9
// Regression: resumed bounded read session reaching tail receives heartbeat + clean EOF (resolving
// caught_up across a trimmed gap), resumed 416 surfaces ReadUnwrittenError without mutating R7
// state, and count exhaustion stops cleanly without sending count=0.
#[tokio::test]
async fn regression_read_session_resumed_tail_heartbeat_416_and_count_exhausted() {
    // 1. Resumed bounded count session reaching tail receives heartbeat across trimmed gap + clean
    //    EOF -> resolves caught_up() and advances next_seq_num to 5, keeping is_caught_up = true.
    let resume_attempt = Arc::new(AtomicUsize::new(0));
    let resume_reset_gate = Arc::new(tokio::sync::Notify::new());
    let resume_server = MockH2Server::start({
        let resume_attempt = resume_attempt.clone();
        let resume_reset_gate = resume_reset_gate.clone();
        move |_conn_id, _req, respond| {
            let resume_attempt = resume_attempt.clone();
            let resume_reset_gate = resume_reset_gate.clone();
            async move {
                let n = resume_attempt.fetch_add(1, Ordering::SeqCst);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                if n == 0 {
                    // Record 0 with tail=3 so session is still behind tail after delivering 0.
                    s2s.send_regular(&proto_read_batch(0, 3), false, false);
                    resume_reset_gate.notified().await;
                    s2s.reset(h2::Reason::INTERNAL_ERROR);
                } else {
                    // Resumed bounded read at tail sends heartbeat (5, 5000) then clean EOF.
                    s2s.send_regular(&proto_heartbeat_at(5, 5000), false, true);
                }
            }
        }
    })
    .await;

    let mut resume_sess = resume_server
        .stream(fast_retry_config(2))
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(10))
        .unwrap();

    assert_eq!(resume_sess.next().await.unwrap().unwrap().seq_num, 0);
    assert!(!resume_sess.is_caught_up());
    resume_reset_gate.notify_one();
    assert!(resume_sess.next().await.is_none());
    assert_eq!(resume_sess.next_seq_num(), Some(5));
    assert_eq!(resume_sess.last_observed_tail().unwrap().seq_num, 5);
    assert!(resume_sess.is_caught_up());
    assert!(resume_sess.until_caught_up().next().await.is_none());

    // 2. T9 + R7: resumed 416 (even with tail >= resume_seq_num or < resume_seq_num) surfaces
    //    ReadUnwrittenError without mutating R7 state (`last_observed_tail`, `is_caught_up`).
    for (tail_416, expected_last_tail) in [(1u64, 5u64), (8u64, 5u64)] {
        let recreated_attempt = Arc::new(AtomicUsize::new(0));
        let recreated_reset_gate = Arc::new(tokio::sync::Notify::new());
        let recreated_server = MockH2Server::start({
            let recreated_attempt = recreated_attempt.clone();
            let recreated_reset_gate = recreated_reset_gate.clone();
            move |_conn_id, _req, respond| {
                let recreated_attempt = recreated_attempt.clone();
                let recreated_reset_gate = recreated_reset_gate.clone();
                async move {
                    let n = recreated_attempt.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        if let Some(mut s2s) = S2sResponder::open(respond) {
                            s2s.send_regular(
                                &proto_read_batch_records(&[0, 1, 2, 3, 4], Some(5)),
                                false,
                                false,
                            );
                            recreated_reset_gate.notified().await;
                            s2s.reset(h2::Reason::INTERNAL_ERROR);
                        }
                    } else {
                        send_tail_json(respond, 416, tail_416, tail_416 * 100);
                    }
                }
            }
        })
        .await;

        let mut recreated_sess = recreated_server
            .stream(fast_retry_config(2))
            .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_wait_secs(0))
            .unwrap();
        for expected in 0..5 {
            assert_eq!(
                recreated_sess.next().await.unwrap().unwrap().seq_num,
                expected
            );
        }
        recreated_reset_gate.notify_one();
        let recreated_err = recreated_sess
            .next()
            .await
            .expect("T9: resumed 416 must yield error")
            .expect_err("must be ReadUnwritten");
        assert!(
            matches!(recreated_err, ReadError::ReadUnwritten(ref e) if e.tail.seq_num == tail_416),
            "T9: resumed 416 must surface ReadUnwrittenError, got {recreated_err:?}"
        );
        assert_eq!(
            recreated_sess.last_observed_tail().unwrap().seq_num,
            expected_last_tail,
            "R7: 416 tail must not mutate last_observed_tail"
        );
        assert!(recreated_sess.is_caught_up());
    }

    // 3. Count exhausted + transport reset ends cleanly without retrying with count=0.
    let count_reqs = Arc::new(AtomicUsize::new(0));
    let count_reset_gate = Arc::new(tokio::sync::Notify::new());
    let count_server = MockH2Server::start({
        let count_reqs = count_reqs.clone();
        let count_reset_gate = count_reset_gate.clone();
        move |_conn_id, _req, respond| {
            let count_reqs = count_reqs.clone();
            let count_reset_gate = count_reset_gate.clone();
            async move {
                count_reqs.fetch_add(1, Ordering::SeqCst);
                if let Some(mut s2s) = S2sResponder::open(respond) {
                    s2s.send_regular(&proto_read_batch(0, 1), false, false);
                    count_reset_gate.notified().await;
                    s2s.reset(h2::Reason::INTERNAL_ERROR);
                }
            }
        }
    })
    .await;

    let mut count_sess = count_server
        .stream(fast_retry_config(3))
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
        .unwrap();

    assert_eq!(count_sess.next().await.unwrap().unwrap().seq_num, 0);
    count_reset_gate.notify_one();
    assert!(count_sess.next().await.is_none());
    assert_eq!(
        count_reqs.load(Ordering::SeqCst),
        1,
        "must not reconnect with count=0 after limit exhausted"
    );
}

// spec: r1 T9
#[tokio::test]
async fn spec_t9_416_after_retry_before_any_response_is_read_unwritten() {
    for input in [
        ReadInput::new(ReadStart::SeqNum(5)).with_count(10),
        ReadInput::new(ReadStart::SeqNum(5)).with_wait_secs(0),
    ] {
        let attempts = Arc::new(AtomicUsize::new(0));
        let server = MockH2Server::start({
            let attempts = attempts.clone();
            move |_conn_id, _req, respond| {
                let attempts = attempts.clone();
                async move {
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        send_json(respond, 503, r#"{"code":"unavailable","message":"retry"}"#);
                    } else {
                        send_tail_json(respond, 416, 5, 5000);
                    }
                }
            }
        })
        .await;

        let mut session = server
            .stream(fast_retry_config(2))
            .read_session(input)
            .unwrap();

        let err = session
            .next()
            .await
            .expect("T9: 416 must yield ReadUnwrittenError")
            .expect_err("expected ReadUnwrittenError");
        assert!(
            matches!(err, ReadError::ReadUnwritten(ref e) if e.tail.seq_num == 5),
            "T9: expected ReadUnwrittenError with tail=5, got {err:?}"
        );
        assert_eq!(server.request_count(), 2);
        assert!(session.next().await.is_none());
    }
}

// spec: r1 R2, R5, R6, R9, R9a, R9c, R9d
#[tokio::test]
async fn spec_r2_r6_empty_frame_protocol_error_zero_limits_and_r9_close_boundary() {
    // 1. R6: an empty ReadBatch frame with no records and no tail is invalid and rejected
    //    immediately as ProtocolError without retrying or handing over (even when reconnect_advised
    //    is set).
    for reconnect_advised in [false, true] {
        let attempts = Arc::new(AtomicUsize::new(0));
        let empty_server = MockH2Server::start({
            let attempts = attempts.clone();
            move |_conn_id, _req, respond| {
                let attempts = attempts.clone();
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    if let Some(mut s2s) = S2sResponder::open(respond) {
                        s2s.send_regular(
                            &proto_read_batch_records(&[], None),
                            reconnect_advised,
                            false,
                        );
                        std::future::pending::<()>().await;
                    }
                }
            }
        })
        .await;

        let mut empty_sess = empty_server
            .stream(fast_retry_config(2))
            .read_session(ReadInput::new(ReadStart::SeqNum(0)))
            .unwrap();
        let err = tokio::time::timeout(Duration::from_secs(2), empty_sess.next())
            .await
            .expect("R6: empty tail-less frame must fail immediately")
            .expect("must yield ProtocolError")
            .unwrap_err();
        assert!(
            matches!(err, ReadError::Protocol(_)),
            "R6: expected ProtocolError for empty tail-less frame (advised={reconnect_advised}), got {err:?}"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "R6: invalid empty tail-less frame must fail on first attempt without retry/handover"
        );
        assert!(empty_sess.next().await.is_none());

        // 1b. R2 + R5: count = 0 and bytes = 0 fail immediately with ValidationError on unary
        //     read(), ReadSession, and ReadBatchSession, sending zero requests.
        let before = empty_server.request_count();
        let stream = empty_server.stream(no_retry_config());
        for bad_input in [
            ReadInput::new(ReadStart::SeqNum(0)).with_count(0),
            ReadInput::new(ReadStart::SeqNum(0)).with_bytes(0),
        ] {
            assert!(matches!(
                stream.read(bad_input).await,
                Err(ReadError::Validation(_))
            ));
            assert!(matches!(
                stream.read_session(bad_input),
                Err(ReadError::Validation(_))
            ));
            assert!(matches!(
                stream.read_batch_session(bad_input),
                Err(ReadError::Validation(_))
            ));
        }
        assert_eq!(empty_server.request_count(), before);
    }

    // 2. R9c with zero buffered records: iterating observes the terminal 404 and closes
    //    immediately; a subsequent client.close() has no effect.
    let err_server = MockH2Server::start(|_conn_id, _req, respond| async move {
        if let Some(mut s2s) = S2sResponder::open(respond) {
            s2s.send_terminal(
                404,
                r#"{"code":"stream_not_found","message":"missing"}"#.as_bytes(),
            );
        }
    })
    .await;
    let err_client = err_server.client(no_retry_config());
    let (basin, stream) = test_basin_and_stream();
    let mut err_sess = err_client
        .basin(basin)
        .stream(stream)
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();
    let next_err = err_sess
        .until_caught_up()
        .next()
        .await
        .expect("must yield terminal 404 once")
        .unwrap_err();
    assert!(
        matches!(next_err, ReadError::Server(ref e) if e.status == 404),
        "R8c/R9c: expected 404 on until_caught_up(), got {next_err:?}"
    );
    // Session already closed under R9c -> client.close() must have no effect.
    err_client.close();
    assert!(err_sess.next().await.is_none());
    assert!(err_sess.until_caught_up().next().await.is_none());

    // 3. R9a with zero buffered records: iterating observes clean EOF and closes immediately; a
    //    subsequent client.close() has no effect.
    let eof_server = MockH2Server::start(|_conn_id, _req, respond| async move {
        if let Some(mut s2s) = S2sResponder::open(respond) {
            s2s.send_eof();
        }
    })
    .await;
    let eof_client = eof_server.client(no_retry_config());
    let (basin, stream) = test_basin_and_stream();
    let mut eof_sess = eof_client
        .basin(basin)
        .stream(stream)
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
        .unwrap();
    assert!(eof_sess.until_caught_up().next().await.is_none());
    assert!(!eof_sess.is_caught_up());
    eof_client.close();
    assert!(
        eof_sess.next().await.is_none(),
        "R9: post-close client.close() must not turn clean R9a close into AbortedError"
    );

    // 4. R9a/R9d with buffered records in the current batch (`count = 2`, batch `[0, 1]`, tail=5):
    //    4a: abort (`client.close()`) while record 1 is still buffered discards record 1 and fails
    //    iteration with AbortedError! 4b: draining both buffered records locks in `R9a`
    //    immediately; a subsequent `client.close()` is a no-op and `next()` returns `None`.
    let buffered_server = MockH2Server::start(|_conn_id, _req, respond| async move {
        if let Some(mut s2s) = S2sResponder::open(respond) {
            s2s.send_regular(&proto_read_batch_records(&[0, 1], Some(5)), false, true);
        }
    })
    .await;
    // 4a: abort while parked with record 1 still buffered -> until_caught_up() / next() gets
    // Aborted and discards record 1.
    let c1 = buffered_server.client(no_retry_config());
    let (basin, stream) = test_basin_and_stream();
    let mut s1 = c1
        .basin(basin)
        .stream(stream)
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(2))
        .unwrap();
    assert_eq!(s1.next().await.unwrap().unwrap().seq_num, 0);
    c1.close();
    let next1 = s1
        .until_caught_up()
        .next()
        .await
        .expect("must yield AbortedError")
        .unwrap_err();
    assert!(
        matches!(next1, ReadError::Aborted(_)),
        "R8c/R9d: abort while records remain buffered must fail iteration with AbortedError, got {next1:?}"
    );
    assert_eq!(s1.next_seq_num(), Some(1));
    assert!(s1.next().await.is_none());

    // 4b: drain both buffered records -> R9a locks in immediately, later client.close() is a no-op.
    let c2 = buffered_server.client(no_retry_config());
    let (basin, stream) = test_basin_and_stream();
    let mut s2 = c2
        .basin(basin)
        .stream(stream)
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(2))
        .unwrap();
    assert_eq!(s2.next().await.unwrap().unwrap().seq_num, 0);
    assert_eq!(s2.next().await.unwrap().unwrap().seq_num, 1);
    assert!(!s2.is_caught_up());
    c2.close();
    assert!(
        s2.next().await.is_none(),
        "R9: post-drain client.close() must not overwrite locked-in R9a clean stop"
    );
}

// spec: r1 R6, R7a, R9a, R10c, T10
#[tokio::test]
async fn regression_read_session_stops_on_exhausted_count_and_rejects_u64_max_seq_num() {
    // 1. R10c/R9a/T10: When count=1 is exhausted on a server that keeps the stream open, the
    //    session immediately resets the active HTTP/2 stream upon receiving the exhausting batch
    //    (even while parked before the trailing `next()`), preserves caught-up state, and ends
    //    cleanly without yielding extra records.
    let reset_seen = Arc::new(tokio::sync::Notify::new());
    let reset_reason = Arc::new(Mutex::new(None));
    let server = MockH2Server::start({
        let reset_seen = reset_seen.clone();
        let reset_reason = reset_reason.clone();
        move |_conn_id, _req, respond| {
            let reset_seen = reset_seen.clone();
            let reset_reason = reset_reason.clone();
            async move {
                if let Some(mut s2s) = S2sResponder::open(respond) {
                    s2s.send_regular(&proto_read_batch_records(&[0], Some(1)), false, false);
                    // Wait for the client to cancel/reset the stream immediately per T10; only
                    // if it fails to do so quickly, send extra frames so the trailing `next()`
                    // assertion also catches over-reading.
                    if let Ok(Ok(reason)) =
                        tokio::time::timeout(Duration::from_secs(2), s2s.wait_reset()).await
                    {
                        *reset_reason.lock().unwrap() = Some(reason);
                        reset_seen.notify_one();
                    } else {
                        s2s.send_regular(&proto_heartbeat(1), false, false);
                        s2s.send_regular(&proto_read_batch_records(&[1], Some(2)), false, false);
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            }
        }
    })
    .await;

    // Keep `stream` alive so the HTTP/2 connection stays open in the pool while we assert that
    // the exhausted read session immediately resets its HTTP/2 stream (`T10`).
    let stream = server.stream(no_retry_config());
    let mut sess = stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(1))
        .unwrap();
    let rec = sess.next().await.unwrap().unwrap();
    assert_eq!(rec.seq_num, 0);
    assert!(sess.is_caught_up());
    assert_eq!(sess.last_observed_tail().unwrap().seq_num, 1);
    tokio::time::timeout(Duration::from_secs(2), reset_seen.notified())
        .await
        .expect("T10: client must reset HTTP/2 stream immediately once count=1 is exhausted");
    assert_eq!(*reset_reason.lock().unwrap(), Some(h2::Reason::CANCEL));
    let end = tokio::time::timeout(Duration::from_secs(2), sess.next())
        .await
        .expect("read session must close promptly once count=1 is exhausted");
    assert!(
        end.is_none(),
        "expected clean end after count=1, got {end:?}"
    );

    // 2. R7a + E7: A record at seq_num == u64::MAX has no representable successor `next_seq_num`,
    //    so the session fails with ProtocolError before delivering it — and if it arrived after a
    //    retry, the rendered ProtocolError reports the retry attempt count (`E7`).
    let overflow_attempts = Arc::new(AtomicUsize::new(0));
    let overflow_server = MockH2Server::start({
        let overflow_attempts = overflow_attempts.clone();
        move |_conn_id, _req, respond| {
            let overflow_attempts = overflow_attempts.clone();
            async move {
                let n = overflow_attempts.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    send_json(respond, 503, r#"{"code":"unavailable","message":"retry"}"#);
                } else if let Some(mut s2s) = S2sResponder::open(respond) {
                    s2s.send_regular(&proto_read_batch_records(&[u64::MAX], None), false, true);
                }
            }
        }
    })
    .await;

    let mut overflow_sess = overflow_server
        .stream(fast_retry_config(2))
        .read_session(ReadInput::new(ReadStart::SeqNum(u64::MAX)))
        .unwrap();
    let err = overflow_sess
        .next()
        .await
        .expect("must yield ProtocolError")
        .unwrap_err();
    assert!(
        matches!(err, ReadError::Protocol(_)),
        "expected ProtocolError on u64::MAX seq_num, got {err:?}"
    );
    let rendered = err.to_string();
    assert!(
        rendered.contains("after 2 attempts"),
        "E7: ProtocolError after retry must report attempt count, got: {rendered}"
    );
}

// spec: r1 C13d, R6b
#[tokio::test]
async fn spec_c13d_parked_reader_with_explicit_windows_does_not_stall_sibling_calls() {
    let reader_parked = Arc::new(tokio::sync::Notify::new());
    let window_exhausted = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let reader_parked = reader_parked.clone();
        let window_exhausted = window_exhausted.clone();
        move |_conn_id, req, respond| {
            let reader_parked = reader_parked.clone();
            let window_exhausted = window_exhausted.clone();
            async move {
                if req.uri().path().ends_with("/records/tail") {
                    send_tail_json(respond, 200, 42, 1000);
                    return;
                }
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                // Send record 0 and wait until the reader has consumed it and parked, then
                // saturate its 64 KiB stream receive window using flow-controlled writes until
                // `poll_capacity` returns `Pending`.
                s2s.send_regular(&proto_read_batch_records(&[0], Some(1)), false, false);
                reader_parked.notified().await;
                use prost::Message as _;
                use s2_api::v1::stream::proto::{
                    ReadBatch as ProtoReadBatch, SequencedRecord as ProtoSequencedRecord,
                    StreamPosition as ProtoStreamPosition,
                };
                let batch = ProtoReadBatch {
                    records: vec![ProtoSequencedRecord {
                        seq_num: 1,
                        timestamp: 1000,
                        headers: Vec::new(),
                        body: bytes::Bytes::from(vec![b'x'; 16 * 1024]),
                    }],
                    tail: Some(ProtoStreamPosition {
                        seq_num: 2,
                        timestamp: 1000,
                    }),
                }
                .encode_to_vec();
                let frame = encode_s2s_regular_frame(&batch, false);
                let pushed = s2s.saturate_stream_window(&frame).await;
                assert!(
                    pushed >= 60 * 1024,
                    "expected server to saturate parked reader's 64 KiB stream window, only pushed {pushed} bytes"
                );
                window_exhausted.notify_one();
                std::future::pending::<()>().await;
            }
        }
    })
    .await;

    let stream = server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_request_timeout(Duration::from_secs(2))
            .with_http2(
                s2_sdk::types::Http2Config::new()
                    .with_max_concurrent_requests(2)
                    .with_stream_receive_window(64 * 1024)
                    .with_connection_receive_window(128 * 1024),
            )
    });

    let mut parked_reader = stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();
    assert_eq!(parked_reader.next().await.unwrap().unwrap().seq_num, 0);
    reader_parked.notify_one();
    tokio::time::timeout(Duration::from_secs(2), window_exhausted.notified())
        .await
        .expect("server must observe stream receive window exhaustion");

    // Sibling unary check_tail sharing the same connection must complete promptly without
    // stalling behind the parked reader's saturated 64 KiB stream window (`C13d`).
    let tail = tokio::time::timeout(Duration::from_secs(2), stream.check_tail())
        .await
        .expect("C13d: sibling check_tail must not stall behind parked reader")
        .unwrap();
    assert_eq!(tail.seq_num, 42);
    assert_eq!(
        server.connection_count(),
        1,
        "explicit C13d-valid 2-stream window must share one connection without stalling"
    );
    drop(parked_reader);
}

// spec: r1 T7b, R6b, E7, R9d
#[tokio::test]
async fn spec_t7b_parked_opening_request_timeout_and_e7_abort_attempt_count() {
    // 1. T7b: late 200 headers arriving AFTER request_timeout while the session is parked must fail
    //    with TimeoutError on resume (not be accepted as success).
    let req_seen = Arc::new(tokio::sync::Notify::new());
    let send_late_headers = Arc::new(tokio::sync::Notify::new());
    let late_server = MockH2Server::start({
        let req_seen = req_seen.clone();
        let send_late_headers = send_late_headers.clone();
        move |_conn_id, _req, respond| {
            let req_seen = req_seen.clone();
            let send_late_headers = send_late_headers.clone();
            async move {
                req_seen.notify_one();
                send_late_headers.notified().await;
                if let Some(mut s2s) = S2sResponder::open(respond) {
                    s2s.send_regular(&proto_read_batch_records(&[0], Some(1)), false, false);
                    std::future::pending::<()>().await;
                }
            }
        }
    })
    .await;

    let mut late_sess = late_server
        .stream_with(|cfg| {
            cfg.with_retry(no_retry_config())
                .with_request_timeout(Duration::from_millis(200))
        })
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();
    {
        let mut pull = Box::pin(late_sess.next());
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                res = &mut pull => panic!("unexpected result before headers: {res:?}"),
                _ = req_seen.notified() => {}
            }
        })
        .await
        .expect("server must receive initial read request");
        drop(pull);
    }
    // Park past the 200ms request_timeout, let server try sending 200 late, then resume.
    tokio::time::sleep(Duration::from_millis(350)).await;
    send_late_headers.notify_one();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let err = late_sess
        .next()
        .await
        .expect("must fail with TimeoutError")
        .unwrap_err();
    assert!(
        matches!(err, ReadError::Timeout(_)),
        "T7b: late headers after request_timeout while parked must time out, got {err:?}"
    );

    // 2. T7b + R6b: on-time 200 headers arriving BEFORE request_timeout while parked must still be
    //    consumable when resuming past request_timeout, without decoding batches while parked.
    let on_time_seen = Arc::new(tokio::sync::Notify::new());
    let send_on_time = Arc::new(tokio::sync::Notify::new());
    let on_time_server = MockH2Server::start({
        let on_time_seen = on_time_seen.clone();
        let send_on_time = send_on_time.clone();
        move |_conn_id, _req, respond| {
            let on_time_seen = on_time_seen.clone();
            let send_on_time = send_on_time.clone();
            async move {
                on_time_seen.notify_one();
                send_on_time.notified().await;
                if let Some(mut s2s) = S2sResponder::open(respond) {
                    s2s.send_regular(&proto_read_batch_records(&[0], Some(1)), false, false);
                    std::future::pending::<()>().await;
                }
            }
        }
    })
    .await;

    let mut on_time_sess = on_time_server
        .stream_with(|cfg| {
            cfg.with_retry(no_retry_config())
                .with_request_timeout(Duration::from_millis(500))
        })
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();
    {
        let mut pull = Box::pin(on_time_sess.next());
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                res = &mut pull => panic!("unexpected result before headers: {res:?}"),
                _ = on_time_seen.notified() => {}
            }
        })
        .await
        .expect("server must receive request");
        drop(pull);
    }
    // Send 200 + record 0 well within 500ms, then stay parked past 500ms before resuming.
    send_on_time.notify_one();
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert_eq!(
        on_time_sess.last_observed_tail(),
        None,
        "R6b: on-time opening response must not decode body batches while parked"
    );
    let rec0 = on_time_sess
        .next()
        .await
        .expect("on-time response must still be consumable after parking")
        .unwrap();
    assert_eq!(rec0.seq_num, 0);

    // 3. E7 + R9d: aborting during retry attempt 2 reports "after 2 attempts" on session.next().
    let retry_attempt = Arc::new(AtomicUsize::new(0));
    let attempt2_seen = Arc::new(tokio::sync::Notify::new());
    let retry_abort_server = MockH2Server::start({
        let retry_attempt = retry_attempt.clone();
        let attempt2_seen = attempt2_seen.clone();
        move |_conn_id, _req, respond| {
            let retry_attempt = retry_attempt.clone();
            let attempt2_seen = attempt2_seen.clone();
            async move {
                let n = retry_attempt.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    send_json(respond, 503, r#"{"code":"unavailable","message":"retry"}"#);
                } else {
                    attempt2_seen.notify_one();
                    std::future::pending::<()>().await;
                }
            }
        }
    })
    .await;

    let abort_client = retry_abort_server.client(fast_retry_config(3));
    let (basin, stream) = test_basin_and_stream();
    let mut abort_sess = abort_client
        .basin(basin)
        .stream(stream)
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();
    {
        let mut pull = Box::pin(abort_sess.next());
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                res = &mut pull => panic!("unexpected result before attempt 2: {res:?}"),
                _ = attempt2_seen.notified() => {}
            }
        })
        .await
        .expect("retry attempt 2 must reach server");
        drop(pull);
    }
    // Park session on attempt 2, close client -> next() surfaces AbortedError with attempt count 2
    // (`E7`).
    abort_client.close();
    let next_err = abort_sess.next().await.unwrap().unwrap_err();
    assert!(
        matches!(next_err, ReadError::Aborted(_)),
        "expected AbortedError, got {next_err:?}"
    );
    assert!(
        next_err.to_string().contains("after 2 attempts"),
        "E7: abort during attempt 2 must report attempt count on next(), got: {next_err}"
    );
    assert!(abort_sess.next().await.is_none());
}

// spec: r1 R6b, T8
#[tokio::test]
async fn spec_r6b_t8_partial_frame_survives_canceled_wait() {
    let frame0 = encode_s2s_regular_frame(&proto_read_batch_records(&[0], Some(1)), false);
    let frame1 = encode_s2s_regular_frame(&proto_read_batch_records(&[1], Some(2)), false);
    let frame2 = encode_s2s_regular_frame(&proto_read_batch_records(&[2], Some(3)), false);
    let mid1 = frame1.len() / 2;
    let mid2 = frame2.len() / 2;

    let send_rest_1 = Arc::new(tokio::sync::Notify::new());
    let send_rest_2 = Arc::new(tokio::sync::Notify::new());

    let server = MockH2Server::start({
        let send_rest_1 = send_rest_1.clone();
        let send_rest_2 = send_rest_2.clone();
        move |_conn_id, _req, respond| {
            let frame0 = frame0.clone();
            let frame1 = frame1.clone();
            let frame2 = frame2.clone();
            let send_rest_1 = send_rest_1.clone();
            let send_rest_2 = send_rest_2.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                // Send frame0 plus the first half of frame1 in one HTTP/2 DATA chunk so decoding
                // frame0 deterministically leaves frame1's partial bytes in the decoder buffer
                // before the caller cancels the next wait.
                let mut chunk1 = Vec::with_capacity(frame0.len() + mid1);
                chunk1.extend_from_slice(&frame0);
                chunk1.extend_from_slice(&frame1[..mid1]);
                s2s.send_raw(bytes::Bytes::from(chunk1), false);

                // Likewise, send the remainder of frame1 together with the first half of frame2
                // so decoding frame1 leaves frame2's partial bytes buffered across a second
                // canceled wait.
                send_rest_1.notified().await;
                let mut chunk2 = Vec::with_capacity((frame1.len() - mid1) + mid2);
                chunk2.extend_from_slice(&frame1[mid1..]);
                chunk2.extend_from_slice(&frame2[..mid2]);
                s2s.send_raw(bytes::Bytes::from(chunk2), false);

                send_rest_2.notified().await;
                s2s.send_raw(frame2.slice(mid2..), false);
                std::future::pending::<()>().await;
            }
        }
    })
    .await;

    let mut session = server
        .stream(no_retry_config())
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();

    let rec0 = session.next().await.unwrap().unwrap();
    assert_eq!(rec0.seq_num, 0);
    assert_eq!(rec0.body.as_ref(), b"rec-0");

    // Cancel a pending wait (`T8`) while the first half of frame1 is buffered in the decoder.
    assert!(
        tokio::time::timeout(Duration::from_millis(20), session.next())
            .await
            .is_err()
    );
    send_rest_1.notify_one();
    let rec1 = tokio::time::timeout(Duration::from_secs(2), session.next())
        .await
        .expect("second half of frame1 must complete record 1")
        .unwrap()
        .unwrap();
    assert_eq!(rec1.seq_num, 1);
    assert_eq!(rec1.body.as_ref(), b"rec-1");

    // Cancel a second pending wait while the first half of frame2 is buffered, then complete it.
    assert!(
        tokio::time::timeout(Duration::from_millis(20), session.next())
            .await
            .is_err()
    );
    send_rest_2.notify_one();
    let rec2 = tokio::time::timeout(Duration::from_secs(2), session.next())
        .await
        .expect("second half of frame2 must complete record 2")
        .unwrap()
        .unwrap();
    assert_eq!(rec2.seq_num, 2);
    assert_eq!(rec2.body.as_ref(), b"rec-2");
    assert_eq!(server.request_count(), 1);
}

// spec: r1 C12, R9d
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_c12_r9d_client_close_aborts_established_read_session_never_connection_lost() {
    let server = MockH2Server::start(|_conn_id, _req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        s2s.send_regular(&proto_read_batch(0, 10), false, false);
        std::future::pending::<()>().await;
    })
    .await;

    for iter in 0..25 {
        let client = server.client(no_retry_config());
        let (basin_name, stream_name) = test_basin_and_stream();
        let stream = client.basin(basin_name).stream(stream_name);
        let mut rs = stream
            .read_session(ReadInput::new(ReadStart::SeqNum(0)))
            .unwrap();
        assert_eq!(rs.next().await.unwrap().unwrap().seq_num, 0);

        let reader = tokio::spawn(async move { rs.next().await });
        tokio::task::yield_now().await;
        client.close();

        let err = tokio::time::timeout(Duration::from_secs(2), reader)
            .await
            .expect("read session must settle on S2::close()")
            .unwrap()
            .expect("C12/R9d: S2::close() must yield AbortedError, not clean None")
            .expect_err("expected error after S2::close()");
        assert!(
            matches!(err, ReadError::Aborted(_)),
            "iter {iter}: C12/R9d expected ReadError::Aborted, got {err:?}"
        );
    }
}

// spec: r1 R7d, R8
#[tokio::test]
async fn spec_r7d_read_session_is_open_multi_record_batch_and_debug() {
    let server = MockH2Server::start(|_conn_id, _req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let batch = proto_read_batch_records(&[0, 1], Some(2));
        s2s.send_regular(&batch, false, false);
        s2s.send_eof();
    })
    .await;

    let stream = server.stream(no_retry_config());
    let mut rs = stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(2))
        .unwrap();
    assert!(rs.is_open());
    assert!(format!("{rs:?}").contains("is_open: true"));

    {
        let mut cu = rs.until_caught_up();
        assert!(cu.session().is_open());
        let first = cu.next().await.unwrap().unwrap();
        assert_eq!(first.seq_num, 0);
        // Record 1 of the 2-record batch is still buffered; session stays open until it is
        // delivered.
        assert!(cu.session().is_open());
        let second = cu.next().await.unwrap().unwrap();
        assert_eq!(second.seq_num, 1);
        assert!(!cu.session().is_open());
        assert!(cu.next().await.is_none());
    }

    assert!(!rs.is_open());
    assert!(format!("{rs:?}").contains("is_open: false"));
    assert!(rs.next().await.is_none());
    assert!(!rs.is_open());

    let mut rbs = stream
        .read_batch_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(2))
        .unwrap();
    assert!(rbs.is_open());
    assert!(format!("{rbs:?}").contains("is_open: true"));
    let batch = rbs.next().await.unwrap().unwrap();
    assert_eq!(batch.records.len(), 2);
    assert!(!rbs.is_open());
    assert!(format!("{rbs:?}").contains("is_open: false"));
    assert!(rbs.next().await.is_none());
}

// spec: r1 R6, R6a, R6d, R7, R8, R9, R10, T6a, T8, T11
#[tokio::test]
async fn spec_r6d_read_session_event_iteration_heartbeats_interleaving_and_errors() {
    use s2_sdk::{
        session::{ReadBatchEvent, ReadEvent},
        types::StreamPosition,
    };

    // 1. ReadSession::next_event: anchors relative Tail start on initial heartbeat, updates R7
    //    state atomically before returning, does not consume `count` or `bytes` budgets on
    //    heartbeats (verified via T6a replacement query params and surviving a 1-record batch),
    //    does not synthesize an extra Heartbeat for a non-empty tailing batch, and composes with
    //    `until_caught_up()` (R8a).
    let anchor_req_num = Arc::new(AtomicUsize::new(0));
    let anchor_queries = Arc::new(Mutex::new(Vec::<(Option<u64>, Option<u64>)>::new()));
    let anchor_server = MockH2Server::start({
        let req_num = anchor_req_num.clone();
        let queries = anchor_queries.clone();
        move |_conn_id, req, respond| {
            let req_num = req_num.clone();
            let queries = queries.clone();
            async move {
                let qp = query_pairs(req.uri());
                queries.lock().unwrap().push((
                    qp.get("count").and_then(|v| v.parse::<u64>().ok()),
                    qp.get("bytes").and_then(|v| v.parse::<u64>().ok()),
                ));
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                if req_num.fetch_add(1, Ordering::SeqCst) == 0 {
                    // Heartbeat with reconnect_advised forces a replacement request on the next
                    // pull so we verify neither `count` nor `bytes` was decremented.
                    s2s.send_regular(&proto_heartbeat_at(10, 1000), true, false);
                } else {
                    // Two separate 1-record batches so record 10 proves `count` did not hit 0
                    // early, and record 11 exhausts `count=2` on a tailing batch with no extra
                    // Heartbeat.
                    s2s.send_regular(&proto_read_batch_records(&[10], None), false, false);
                    s2s.send_regular(&proto_read_batch_records(&[11], Some(12)), false, false);
                }
                std::future::pending::<()>().await;
            }
        }
    })
    .await;

    let mut rs = anchor_server
        .stream(no_retry_config())
        .read_session(
            ReadInput::new(ReadStart::TAIL)
                .with_count(2)
                .with_bytes(1024),
        )
        .unwrap();
    assert_eq!(rs.next_seq_num(), None);
    assert!(!rs.is_caught_up());

    let ev = rs.next_event().await.unwrap().unwrap();
    assert_eq!(
        ev,
        ReadEvent::Heartbeat(StreamPosition {
            seq_num: 10,
            timestamp: 1000,
        })
    );
    assert_eq!(rs.next_seq_num(), Some(10));
    assert_eq!(
        rs.last_observed_tail(),
        Some(StreamPosition {
            seq_num: 10,
            timestamp: 1000,
        })
    );
    assert!(rs.is_caught_up());
    assert!(rs.is_open());
    // R8a: already caught up -> ends cleanly immediately with zero network I/O (does not open the
    // T6a replacement request yet).
    assert!(rs.until_caught_up().next().await.is_none());
    assert_eq!(anchor_server.request_count(), 1);

    match rs.next_event().await.unwrap().unwrap() {
        ReadEvent::Record(rec) => assert_eq!(rec.seq_num, 10),
        other => panic!("expected Record(10), got {other:?}"),
    }
    assert!(rs.is_open());
    assert!(!rs.is_caught_up());
    assert_eq!(rs.next_seq_num(), Some(11));

    match rs.next_event().await.unwrap().unwrap() {
        ReadEvent::Record(rec) => assert_eq!(rec.seq_num, 11),
        other => panic!("expected Record(11), got {other:?}"),
    }
    // Count=2 exhausted on the final record of a tailing batch: no synthetic Heartbeat emitted.
    assert!(!rs.is_open());
    assert!(rs.is_caught_up());
    assert_eq!(rs.next_seq_num(), Some(12));
    assert!(rs.next_event().await.is_none());
    // Replacement request after the heartbeat still carried full count=2 and bytes=1024 (R10c).
    assert_eq!(
        *anchor_queries.lock().unwrap(),
        vec![(Some(2), Some(1024)), (Some(2), Some(1024))]
    );

    // 2. Trimmed-gap visibility + T11 retry recovery on quiet stream + T6a handover on heartbeat +
    //    interleaving next() / next_event() without discarding buffered records + heartbeat and
    //    clean EOF in the same final frame.
    let retry_req_num = Arc::new(AtomicUsize::new(0));
    let resumed_seq_nums = Arc::new(Mutex::new(Vec::<Option<u64>>::new()));
    let gap_server = MockH2Server::start({
        let n = retry_req_num.clone();
        let seqs = resumed_seq_nums.clone();
        move |_conn_id, req, respond| {
            let n = n.clone();
            let seqs = seqs.clone();
            async move {
                let q_seq = query_pairs(req.uri())
                    .get("seq_num")
                    .and_then(|v| v.parse::<u64>().ok());
                seqs.lock().unwrap().push(q_seq);
                match n.fetch_add(1, Ordering::SeqCst) {
                    0 => send_json(respond, 503, r#"{"code":"unavailable","message":"blip"}"#),
                    1 => {
                        let Some(mut s2s) = S2sResponder::open(respond) else {
                            return;
                        };
                        // Trimmed gap [5..10) + quiet-stream recovery + T6a reconnect advice.
                        s2s.send_regular(&proto_heartbeat_at(10, 1000), true, false);
                        std::future::pending::<()>().await;
                    }
                    _ => {
                        let Some(mut s2s) = S2sResponder::open(respond) else {
                            return;
                        };
                        s2s.send_regular(
                            &proto_read_batch_records(&[10, 11], Some(12)),
                            false,
                            false,
                        );
                        // Final heartbeat + clean EOF on the same stream (R9a with `until`).
                        s2s.send_regular(&proto_heartbeat_at(12, 3000), false, true);
                    }
                }
            }
        }
    })
    .await;

    let retry_hits = Arc::new(AtomicUsize::new(0));
    let mut rs_gap = gap_server
        .stream(fast_retry_config(3).with_on_retry({
            let hits = retry_hits.clone();
            move |_| {
                hits.fetch_add(1, Ordering::SeqCst);
            }
        }))
        .read_session(ReadInput::new(ReadStart::SeqNum(5)).with_until(9999))
        .unwrap();

    // First pull retries 503 (on_retry fires once), then surfaces Heartbeat(10) showing gap 5->10.
    assert_eq!(
        rs_gap.next_event().await.unwrap().unwrap(),
        ReadEvent::Heartbeat(StreamPosition {
            seq_num: 10,
            timestamp: 1000,
        })
    );
    assert_eq!(retry_hits.load(Ordering::SeqCst), 1);
    assert_eq!(rs_gap.next_seq_num(), Some(10));

    // Next pull opens req 3 at seq_num=10 (T6a handover without another on_retry) via next().
    let r10 = rs_gap.next().await.unwrap().unwrap();
    assert_eq!(r10.seq_num, 10);
    assert_eq!(retry_hits.load(Ordering::SeqCst), 1);

    // Interleave next_event(): must deliver buffered record 11 first without discarding it.
    match rs_gap.next_event().await.unwrap().unwrap() {
        ReadEvent::Record(r11) => assert_eq!(r11.seq_num, 11),
        other => panic!("expected buffered Record(11), got {other:?}"),
    }
    // Next event is the final heartbeat before clean EOF.
    assert_eq!(
        rs_gap.next_event().await.unwrap().unwrap(),
        ReadEvent::Heartbeat(StreamPosition {
            seq_num: 12,
            timestamp: 3000,
        })
    );
    assert!(rs_gap.is_open());
    // Clean EOF closes the session cleanly.
    assert!(rs_gap.next_event().await.is_none());
    assert!(!rs_gap.is_open());
    assert_eq!(
        *resumed_seq_nums.lock().unwrap(),
        vec![Some(5), Some(5), Some(10)]
    );

    // 3. ReadBatchSession::next_event: heartbeats, non-empty tailing batches without synthetic
    //    heartbeats, interleaving with next() (which skips heartbeats per R6a), atomic
    //    ProtocolError on invalid heartbeat, and post-error None on both next_event() and next().
    let batch_server = MockH2Server::start(|_conn_id, _req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        s2s.send_regular(&proto_heartbeat_at(5, 500), false, false);
        s2s.send_regular(&proto_read_batch_records(&[5, 6], Some(7)), false, false);
        s2s.send_regular(&proto_heartbeat_at(7, 1007), false, false);
        s2s.send_regular(&proto_read_batch_records(&[7], Some(8)), false, false);
        // Invalid regressing heartbeat (seq_num 6 < next_seq_num 8).
        s2s.send_regular(&proto_heartbeat_at(6, 1008), false, true);
    })
    .await;

    let mut rbs = batch_server
        .stream(no_retry_config())
        .read_batch_session(ReadInput::new(ReadStart::TAIL))
        .unwrap();
    assert_eq!(
        rbs.next_event().await.unwrap().unwrap(),
        ReadBatchEvent::Heartbeat(StreamPosition {
            seq_num: 5,
            timestamp: 500,
        })
    );
    assert_eq!(rbs.next_seq_num(), Some(5));
    assert!(rbs.is_caught_up());

    match rbs.next_event().await.unwrap().unwrap() {
        ReadBatchEvent::Batch(b) => {
            assert_eq!(b.records.len(), 2);
            assert_eq!(b.records[0].seq_num, 5);
            assert_eq!(b.records[1].seq_num, 6);
            assert_eq!(b.tail.unwrap().seq_num, 7);
        }
        other => panic!("expected Batch([5, 6]), got {other:?}"),
    }
    assert_eq!(rbs.next_seq_num(), Some(7));
    assert!(rbs.is_caught_up());

    // Interleaved next() skips the (7, 1007) heartbeat and yields batch [7].
    let b7 = rbs.next().await.unwrap().unwrap();
    assert_eq!(b7.records.len(), 1);
    assert_eq!(b7.records[0].seq_num, 7);
    assert_eq!(rbs.next_seq_num(), Some(8));
    let tail_before_err = rbs.last_observed_tail();
    assert_eq!(tail_before_err, Some(StreamPosition::new(8, 1008)));
    assert!(rbs.is_caught_up());

    // Invalid heartbeat rejected atomically with ProtocolError without mutating R7 state.
    let err = rbs.next_event().await.unwrap().unwrap_err();
    assert!(matches!(err, ReadError::Protocol(_)), "{err:?}");
    assert!(!rbs.is_open());
    assert_eq!(rbs.next_seq_num(), Some(8));
    assert_eq!(rbs.last_observed_tail(), tail_before_err);
    assert!(rbs.is_caught_up());
    assert!(rbs.next_event().await.is_none());
    assert!(rbs.next().await.is_none());

    // 4. Cancel safety (T8) and S2::close() abort (R9d) on next_event().
    let cancel_gate = Arc::new(tokio::sync::Notify::new());
    let cancel_opened = Arc::new(tokio::sync::Notify::new());
    let cancel_server = MockH2Server::start({
        let gate = cancel_gate.clone();
        let opened = cancel_opened.clone();
        move |_conn_id, _req, respond| {
            let gate = gate.clone();
            let opened = opened.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                opened.notify_one();
                gate.notified().await;
                s2s.send_regular(&proto_heartbeat_at(42, 4200), false, false);
                std::future::pending::<()>().await;
            }
        }
    })
    .await;

    let (basin_name, stream_name) = test_basin_and_stream();
    let client = cancel_server.client(no_retry_config());
    let mut rs_cancel = client
        .basin(basin_name)
        .stream(stream_name)
        .read_session(ReadInput::new(ReadStart::TAIL))
        .unwrap();

    // Cancel a pending next_event() future once the attempt is open, then release the heartbeat.
    tokio::select! {
        _ = rs_cancel.next_event() => panic!("heartbeat should not arrive before gate"),
        _ = cancel_opened.notified() => {}
    }
    cancel_gate.notify_one();
    assert_eq!(
        rs_cancel.next_event().await.unwrap().unwrap(),
        ReadEvent::Heartbeat(StreamPosition {
            seq_num: 42,
            timestamp: 4200,
        })
    );
    assert_eq!(cancel_server.request_count(), 1);

    // S2::close() while parked aborts next_event() with ReadError::Aborted.
    client.close();
    assert!(!rs_cancel.is_open());
    let abort_err = rs_cancel.next_event().await.unwrap().unwrap_err();
    assert!(matches!(abort_err, ReadError::Aborted(_)), "{abort_err:?}");
    assert!(rs_cancel.next_event().await.is_none());
}

// spec: r1 R9b, T10
#[tokio::test]
async fn dropping_read_session_while_opening_resets_request() {
    let req_seen = Arc::new(tokio::sync::Notify::new());
    let (reset_tx, mut reset_rx) = tokio::sync::mpsc::unbounded_channel();
    let server = MockH2Server::start({
        let req_seen = req_seen.clone();
        move |_conn_id, _req, mut respond| {
            let (req_seen, reset_tx) = (req_seen.clone(), reset_tx.clone());
            async move {
                req_seen.notify_one();
                let reason = std::future::poll_fn(|cx| respond.poll_reset(cx)).await;
                let _ = reset_tx.send(reason.unwrap());
            }
        }
    })
    .await;

    let stream = server.stream(no_retry_config());
    let mut session = stream
        .read_session(ReadInput::new(ReadStart::SeqNum(0)))
        .unwrap();
    tokio::select! {
        res = session.next() => panic!("unexpected result before headers: {res:?}"),
        _ = req_seen.notified() => {}
    }
    drop(session);
    let reason = tokio::time::timeout(Duration::from_secs(2), reset_rx.recv())
        .await
        .expect("T10: dropping an opening session must reset its request")
        .unwrap();
    assert_eq!(reason, h2::Reason::CANCEL);
}
