use std::{
    error::Error as StdError,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::BytesMut;
use s2_sdk::{
    append_session::{AppendSession, AppendSessionConfig},
    error::{AppendError, AppendSessionError},
    producer::ProducerConfig,
    types::{
        AppendAck, AppendInput, AppendRecord, AppendRecordBatch, AppendRetryPolicy, RetryConfig,
    },
};

use crate::support::*;

async fn drain_until_cancel(body: &mut h2::RecvStream, context: &str) -> usize {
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

async fn gated_ack_s2s_server(
    gate: Arc<tokio::sync::Notify>,
    on_frame: Option<Arc<tokio::sync::Notify>>,
) -> MockH2Server {
    MockH2Server::start(move |_conn_id, req, respond| {
        let gate = gate.clone();
        let on_frame = on_frame.clone();
        async move {
            let Some(mut s2s) = S2sResponder::open(respond) else {
                return;
            };
            let mut body = req.into_body();
            let mut buf = BytesMut::new();
            let mut seq = 0u64;
            while read_one_s2s_frame(&mut body, &mut buf, true)
                .await
                .is_some()
            {
                if let Some(ref notify) = on_frame {
                    notify.notify_one();
                }
                gate.notified().await;
                s2s.send_ack(seq, seq + 1, false, false);
                seq += 1;
            }
            s2s.send_eof();
        }
    })
    .await
}

async fn auto_ack_s2s_server() -> MockH2Server {
    MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        let mut seq = 0u64;
        while read_one_s2s_frame(&mut body, &mut buf, true)
            .await
            .is_some()
        {
            s2s.send_ack(seq, seq + 1, false, false);
            seq += 1;
        }
        s2s.send_eof();
    })
    .await
}

async fn submit_and_ack(session: &AppendSession, input: AppendInput) -> AppendAck {
    session
        .submit(input)
        .await
        .expect("submit accepted")
        .await
        .expect("ack succeeded")
}

// spec: r1 A2, A2a, A2b, A2c, A2d, A5
#[tokio::test]
async fn spec_a2_validation_before_capacity_and_split_reserve_submit() {
    // Server holds the first batch unacked until released so capacity is full.
    let release = Arc::new(tokio::sync::Notify::new());
    let server = gated_ack_s2s_server(release.clone(), None).await;
    let stream = server.stream(no_retry_config());

    // 1. AppendSession: reserve() validates before waiting for capacity; permit.submit() rejects
    //    batches larger than reserved_bytes, releases reservation, and leaves session open.
    let session = stream
        .append_session(AppendSessionConfig::new().with_max_unacked_batches(1))
        .unwrap();

    // Invalid reserve sizes fail immediately with ValidationError.
    let err = session.reserve(0).await.expect_err("0 bytes invalid");
    assert!(matches!(err, AppendSessionError::Validation(_)), "{err:?}");
    assert!(err.has_no_side_effects());
    let err = session.reserve(7).await.expect_err("7 bytes invalid");
    assert!(matches!(err, AppendSessionError::Validation(_)), "{err:?}");
    let err = session
        .reserve(1024 * 1024 + 1)
        .await
        .expect_err("> 1 MiB invalid");
    assert!(matches!(err, AppendSessionError::Validation(_)), "{err:?}");

    // Split reserve + submit with batch larger than reservation fails with ValidationError,
    // releases reservation, and leaves session open!
    let permit = session.reserve(10).await.unwrap();
    let too_big = sized_append_input(100); // 108 metered bytes > 10 reserved
    let err = permit
        .submit(too_big)
        .expect_err("batch > reservation must fail Validation");
    assert!(matches!(err, AppendSessionError::Validation(_)), "{err:?}");

    // Reservation was released (max_unacked_batches == 1): another submit succeeds immediately!
    let t1 = session.submit(sample_append_input()).await.unwrap();
    // Capacity is now full (1/1). Invalid reserve() STILL fails immediately without blocking!
    let err = tokio::time::timeout(Duration::from_millis(200), session.reserve(1024 * 1024 + 1))
        .await
        .expect("validation must not wait for capacity")
        .unwrap_err();
    assert!(matches!(err, AppendSessionError::Validation(_)), "{err:?}");

    release.notify_one();
    assert_eq!(t1.await.unwrap().end.seq_num, 1);
    session.close().await.unwrap();

    // 2. Producer: record > max_batch_bytes fails immediately before waiting, accepts nothing, and
    //    leaves producer open.
    let producer = stream
        .producer(
            ProducerConfig::new()
                .with_max_batch_bytes(64)
                .with_linger(Duration::from_secs(60)),
        )
        .unwrap();

    let oversized = AppendRecord::new(vec![b'a'; 100]).unwrap();
    let err = producer
        .submit(oversized)
        .await
        .expect_err("record > max_batch_bytes must fail");
    assert!(matches!(err, AppendSessionError::Validation(_)), "{err:?}");
    assert!(err.has_no_side_effects());

    // Split reserve + oversized submit releases reservation and leaves producer open.
    let r_permit = producer.reserve(16).await.unwrap();
    let err = r_permit
        .submit(AppendRecord::new(vec![b'b'; 20]).unwrap())
        .expect_err("record > reservation must fail");
    assert!(matches!(err, AppendSessionError::Validation(_)), "{err:?}");

    // Producer is still open and works normally.
    let t = producer
        .submit(AppendRecord::new("ok").unwrap())
        .await
        .unwrap();
    let close_fut = producer.close();
    release.notify_one();
    close_fut.await.unwrap();
    assert_eq!(t.await.unwrap().seq_num, 0);
    // 3. Invalid session/producer configs fail at open time with E7-contextualized ValidationError.
    let err = stream
        .append_session(AppendSessionConfig::new().with_max_unacked_batches(0))
        .expect_err("0 max_unacked_batches must fail");
    assert!(matches!(err, AppendSessionError::Validation(_)), "{err:?}");
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());
    assert!(err.to_string().contains("append_session"), "{err}");
    assert!(err.to_string().contains("test-basin"), "{err}");
    assert!(err.to_string().contains("test-stream"), "{err}");

    let err = stream
        .producer(ProducerConfig::new().with_max_batch_records(0))
        .expect_err("0 max_batch_records must fail");
    assert!(matches!(err, AppendSessionError::Validation(_)), "{err:?}");
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());
    assert!(err.to_string().contains("producer"), "{err}");
    assert!(err.to_string().contains("test-basin"), "{err}");
    assert!(err.to_string().contains("test-stream"), "{err}");
}

// spec: r1 A3, A3a, A3b, T9
#[tokio::test]
async fn spec_a3_t9_lazy_open_and_idle_disconnect_uses_no_budget() {
    let seen_attempts = Arc::new(Mutex::new(Vec::<String>::new()));
    let trigger_idle_reset = Arc::new(tokio::sync::Notify::new());
    let idle_reset_sent = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let seen_attempts = seen_attempts.clone();
        let trigger_idle_reset = trigger_idle_reset.clone();
        let idle_reset_sent = idle_reset_sent.clone();
        move |_conn_id, req, respond| {
            let seen_attempts = seen_attempts.clone();
            let trigger_idle_reset = trigger_idle_reset.clone();
            let idle_reset_sent = idle_reset_sent.clone();
            async move {
                let hdr = header_str(&req, "s2-attempt").unwrap_or("").to_owned();
                let idx = {
                    let mut g = seen_attempts.lock().unwrap();
                    g.push(hdr);
                    g.len()
                };
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                match idx {
                    1 => {
                        // Ack batch 0, then immediately close cleanly while idle (T9).
                        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                        s2s.send_ack(0, 1, false, true);
                    }
                    2 => {
                        // Ack batch 1, wait until caller observes idle state, then reset stream.
                        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                        s2s.send_ack(1, 2, false, false);
                        trigger_idle_reset.notified().await;
                        s2s.reset(h2::Reason::INTERNAL_ERROR);
                        idle_reset_sent.notify_one();
                    }
                    _ => {
                        // Ack batch 2 and wait for close.
                        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                        s2s.send_ack(2, 3, false, false);
                        let _ = drain_body(&mut body).await;
                        s2s.send_eof();
                    }
                }
            }
        }
    })
    .await;

    // max_attempts = 1: ANY budget consumption would immediately fail the session!
    let stream = server.stream(no_retry_config());

    // 1. Opening and closing idle AppendSession and Producer sends ZERO HTTP requests (A3).
    let idle_sess = stream.append_session(AppendSessionConfig::new()).unwrap();
    let idle_prod = stream.producer(ProducerConfig::new()).unwrap();
    tokio::task::yield_now().await;
    assert_eq!(
        server.request_count(),
        0,
        "A3: opening must send no request"
    );
    idle_sess.close().await.unwrap();
    idle_prod.close().await.unwrap();
    assert_eq!(
        server.request_count(),
        0,
        "A3: closing idle sessions must send no request"
    );

    // 2. Idle clean end and idle stream break cost zero budget and do not open a new request until
    //    the next batch arrives (A3, T9).
    let session = stream.append_session(AppendSessionConfig::new()).unwrap();
    assert_eq!(server.request_count(), 0);

    assert_eq!(
        submit_and_ack(&session, sample_append_input())
            .await
            .end
            .seq_num,
        1
    );
    // Allow the session task to process the clean EOF while idle; must NOT open request #2 yet.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        server.request_count(),
        1,
        "A3: idle clean end must not eagerly open a new request"
    );

    assert_eq!(
        submit_and_ack(&session, sample_append_input())
            .await
            .end
            .seq_num,
        2
    );
    // Trigger RST_STREAM while idle, allow loopback delivery to the client task, and confirm it
    // does not fail or eagerly reconnect.
    let reset_done = idle_reset_sent.notified();
    trigger_idle_reset.notify_one();
    reset_done.await;
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        server.request_count(),
        2,
        "A3/T9: idle break must not eagerly open a new request"
    );

    assert_eq!(
        submit_and_ack(&session, sample_append_input())
            .await
            .end
            .seq_num,
        3
    );
    session.close().await.unwrap();

    assert_eq!(
        *seen_attempts.lock().unwrap(),
        vec!["1", "1", "1"],
        "T9/T4: idle ends consume zero retry budget"
    );
}

// spec: r1 A4, A4a, A4b, A4c, T8
#[tokio::test]
async fn spec_a4_fifo_capacity_cancel_and_closing_wakes_waiters() {
    let ack_gate = Arc::new(tokio::sync::Notify::new());
    let server = gated_ack_s2s_server(ack_gate.clone(), None).await;
    let stream = server.stream(no_retry_config());

    // 1. FIFO capacity: max_unacked_bytes = 1 MiB. Batch 1 takes 700 KiB -> 324 KiB remaining.
    //    Waiter A requests 500 KiB (must wait). Waiter B requests 200 KiB (fits in 324 KiB, but
    //    MUST queue behind Waiter A!).
    let session = Arc::new(
        stream
            .append_session(AppendSessionConfig::new().with_max_unacked_bytes(1024 * 1024))
            .unwrap(),
    );

    let b1 = session
        .submit(sized_append_input(700 * 1024))
        .await
        .unwrap();

    // Poll Waiter A and Waiter B into the FIFO waiter queue deterministically before releasing B1.
    let mut waiter_a = Box::pin(session.reserve(500 * 1024));
    assert!(futures_util::poll!(waiter_a.as_mut()).is_pending());
    let mut waiter_b = Box::pin(session.reserve(200 * 1024));
    assert!(
        futures_util::poll!(waiter_b.as_mut()).is_pending(),
        "A4a: Waiter B must not overtake Waiter A even when 200 KiB fits"
    );

    // Cancel a third waiter before capacity frees (A4c, T8): accepts nothing, session unaffected.
    {
        let mut canceled = Box::pin(session.reserve(100 * 1024));
        assert!(futures_util::poll!(canceled.as_mut()).is_pending());
        drop(canceled);
    }

    // Ack Batch 1 -> Waiter A gets capacity first, then Waiter B!
    ack_gate.notify_one();
    assert_eq!(b1.await.unwrap().end.seq_num, 1);
    let permit_a = waiter_a.await.unwrap();
    let permit_b = waiter_b.await.unwrap();
    drop(permit_a);
    drop(permit_b);

    // 2. Waiting submit() fails immediately with SessionClosedError when close() begins (A4c), even
    //    while Batch 2 is still unacked!
    let b2 = session
        .submit(sized_append_input(700 * 1024))
        .await
        .unwrap();
    let mut blocked_submit = Box::pin(session.submit(sized_append_input(500 * 1024)));
    assert!(futures_util::poll!(blocked_submit.as_mut()).is_pending());

    let close_task = tokio::spawn({
        let session = session.clone();
        async move { session.close().await }
    });

    let err = tokio::time::timeout(Duration::from_secs(1), blocked_submit)
        .await
        .expect("A4c: waiting submit must wake immediately when close() begins")
        .expect_err("must fail with SessionClosed");
    assert!(
        matches!(err, AppendSessionError::SessionClosed(ref c) if c.failure().is_none()),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());

    // Now let Batch 2 finish so close() completes cleanly.
    ack_gate.notify_one();
    assert_eq!(b2.await.unwrap().end.seq_num, 2);
    close_task.await.unwrap().unwrap();

    // 3. Producer rejects reserve()/submit() immediately once its owned AppendSession fails, even
    //    while permit capacity is still available (A4c/A9).
    let fail_server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
        s2s.send_terminal(412, br#"{"seq_num_mismatch":99}"#);
    })
    .await;
    let producer = fail_server
        .stream(no_retry_config())
        .producer(ProducerConfig::new().with_max_batch_records(1))
        .unwrap();
    let t = producer
        .submit(AppendRecord::new("boom").unwrap())
        .await
        .unwrap();
    assert!(matches!(
        t.await.unwrap_err(),
        AppendSessionError::SeqNumMismatch(_)
    ));
    let reserve_err = producer.reserve(16).await.err().unwrap();
    assert!(
        matches!(
            reserve_err,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::SeqNumMismatch(_)))
        ),
        "A4c/A9: producer.reserve must reject immediately once owned session fails: {reserve_err:?}"
    );
    let submit_err = producer
        .submit(AppendRecord::new("after-fail").unwrap())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            submit_err,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::SeqNumMismatch(_)))
        ),
        "A4c/A9: producer.submit must reject immediately once owned session fails: {submit_err:?}"
    );
}

// spec: r1 A5
#[tokio::test]
async fn spec_a5_producer_match_seq_overflow() {
    // Producer match_seq_num overflow rejects submit() with ValidationError without accepting
    // and leaves the producer open to flush/close earlier accepted records (A5). Per A5, end =
    // match_seq_num + record_count <= u64::MAX:
    //   - match_seq_num = u64::MAX rejects even the first record;
    //   - match_seq_num = u64::MAX - 1 accepts 1 record (end = u64::MAX) and rejects the 2nd.
    let wire_match_seq = Arc::new(Mutex::new(None::<u64>));
    let wire_match_seq_srv = wire_match_seq.clone();
    let server = MockH2Server::start(move |_conn_id, req, respond| {
        let wire_match_seq_srv = wire_match_seq_srv.clone();
        async move {
            let Some(mut s2s) = S2sResponder::open(respond) else {
                return;
            };
            let mut body = req.into_body();
            let mut buf = BytesMut::new();
            if let Some(decoded) = read_append_input(&mut body, &mut buf).await {
                *wire_match_seq_srv.lock().unwrap() = decoded.match_seq_num;
                s2s.send_ack(u64::MAX - 1, u64::MAX, false, false);
            }
            let _ = drain_body(&mut body).await;
            s2s.send_eof();
        }
    })
    .await;

    let stream = server.stream(no_retry_config());

    // match_seq_num = u64::MAX cannot fit even a single record (end would overflow u64).
    let at_max = stream
        .producer(
            ProducerConfig::new()
                .with_match_seq_num(u64::MAX)
                .with_linger(Duration::from_secs(60)),
        )
        .unwrap();
    let err = at_max
        .submit(AppendRecord::new("too-far").unwrap())
        .await
        .expect_err("match_seq_num = u64::MAX must reject 1st record with ValidationError");
    assert!(matches!(err, AppendSessionError::Validation(_)), "{err:?}");
    assert!(err.has_no_side_effects());
    at_max.close().await.unwrap();

    // match_seq_num = u64::MAX - 1 accepts 1 record (end = u64::MAX) and rejects the 2nd.
    let producer = stream
        .producer(
            ProducerConfig::new()
                .with_match_seq_num(u64::MAX - 1)
                .with_linger(Duration::from_secs(60)),
        )
        .unwrap();

    let t_max = producer
        .submit(AppendRecord::new("last").unwrap())
        .await
        .unwrap();
    let err = producer
        .submit(AppendRecord::new("overflow").unwrap())
        .await
        .expect_err("overflowing match_seq_num must fail with ValidationError");
    assert!(matches!(err, AppendSessionError::Validation(_)), "{err:?}");
    assert!(err.has_no_side_effects());

    // Producer is still open and closes cleanly delivering the first record with exact wire seq!
    producer.close().await.unwrap();
    let ack = t_max.await.unwrap();
    assert_eq!(ack.seq_num, u64::MAX - 1);
    assert_eq!(*wire_match_seq.lock().unwrap(), Some(u64::MAX - 1));
}

// spec: r1 A5, A5a
#[tokio::test]
async fn spec_a5a_producer_flush_partial_batch_on_backpressure() {
    // 1. Lost-wakeup / multi-task reserve() race: Task X acquires a 600 KiB permit first (nothing
    //    in batcher yet), then Task Y blocks in reserve(600 KiB) on a 1 MiB capacity budget while
    //    linger is 1 hour. When Task X submits its record into the partial batch, no other batch is
    //    in flight and Task Y is already waiting, so A5a MUST flush the partial batch immediately
    //    instead of deadlocking!
    let race_server = auto_ack_s2s_server().await;

    let prod_race = race_server
        .stream(no_retry_config())
        .producer(
            ProducerConfig::new()
                .with_max_unacked_bytes(1024 * 1024)
                .with_max_batch_bytes(1024 * 1024)
                .with_linger(Duration::MAX),
        )
        .unwrap();

    let rec_600k = AppendRecord::new(vec![b'x'; 600 * 1024]).unwrap();
    let size_600k = rec_600k.metered_bytes();
    let permit_x = prod_race.reserve(size_600k).await.unwrap();
    let mut reserve_y = Box::pin(prod_race.reserve(size_600k));
    assert!(futures_util::poll!(reserve_y.as_mut()).is_pending());

    let ticket_x = permit_x.submit(rec_600k.clone()).unwrap();
    let permit_y = tokio::time::timeout(Duration::from_secs(2), reserve_y)
        .await
        .expect("A5a: partial batch must flush immediately when another caller is waiting")
        .unwrap();
    assert_eq!(ticket_x.await.unwrap().seq_num, 0);
    let ticket_y = permit_y.submit(rec_600k).unwrap();
    prod_race.close().await.unwrap();
    assert_eq!(ticket_y.await.unwrap().seq_num, 1);

    // 2. Unified A5 lookahead-full vs coalescing while another batch is in flight: Use a decoupled
    //    reader/ack server so incoming frames are observed immediately even while Batch 1's ack is
    //    gated.
    let make_decoupled_server = || async {
        let (frame_tx, frame_rx) = tokio::sync::mpsc::unbounded_channel::<usize>();
        let allow_ack = Arc::new(tokio::sync::Notify::new());
        let server = MockH2Server::start({
            let allow_ack = allow_ack.clone();
            move |_conn_id, req, respond| {
                let frame_tx = frame_tx.clone();
                let allow_ack = allow_ack.clone();
                async move {
                    let Some(mut s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    let mut body = req.into_body();
                    let mut buf = BytesMut::new();
                    let (ack_tx, mut ack_rx) = tokio::sync::mpsc::unbounded_channel::<u64>();
                    let ack_task = tokio::spawn(async move {
                        let mut seq = 0u64;
                        let mut first = true;
                        while let Some(count) = ack_rx.recv().await {
                            if first {
                                first = false;
                                allow_ack.notified().await;
                            }
                            s2s.send_ack(seq, seq + count, false, false);
                            seq += count;
                        }
                        s2s.send_eof();
                    });
                    while let Some(input) = read_append_input(&mut body, &mut buf).await {
                        let count = input.records.len();
                        let _ = frame_tx.send(count);
                        let _ = ack_tx.send(count as u64);
                    }
                    drop(ack_tx);
                    let _ = ack_task.await;
                }
            }
        })
        .await;
        (server, frame_rx, allow_ack)
    };

    // 2a. Idle-session stall flush (`A5a`): Batch 1 (300 KiB) in flight, Record 2 (600 KiB) in
    //     partial batch, waiter wants 500 KiB (`300 + 600 + 500 > 1024 KiB`). While Batch 1 is in
    //     flight, partial batch must NOT cut prematurely; once Batch 1 acks, the session becomes
    //     idle while the waiter is still blocked (`600 + 500 > 1024 KiB`), so Record 2 flushes
    //     immediately and unblocks the waiter!
    {
        let (server, mut frame_rx, allow_batch1_ack) = make_decoupled_server().await;
        let prod = Arc::new(
            server
                .stream(no_retry_config())
                .producer(
                    ProducerConfig::new()
                        .with_max_unacked_bytes(1024 * 1024)
                        .with_max_batch_bytes(1024 * 1024)
                        .with_linger(Duration::from_secs(3600)),
                )
                .unwrap(),
        );
        let t1 = prod
            .submit(AppendRecord::new(vec![b'a'; 300 * 1024]).unwrap())
            .await
            .unwrap();
        let flush1 = tokio::spawn({
            let prod = prod.clone();
            async move { prod.flush().await }
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), frame_rx.recv())
                .await
                .expect("Batch 1 must reach server"),
            Some(1)
        );

        let t2 = prod
            .submit(AppendRecord::new(vec![b'b'; 600 * 1024]).unwrap())
            .await
            .unwrap();
        let mut reserve_y = Box::pin(prod.reserve(500 * 1024));
        assert!(futures_util::poll!(reserve_y.as_mut()).is_pending());

        // Must NOT cut while Batch 1 is still in flight.
        assert!(
            tokio::time::timeout(Duration::from_millis(80), frame_rx.recv())
                .await
                .is_err(),
            "A5a: must not flush lingering partial batch while another batch is in flight"
        );

        // Once Batch 1 acks, session becomes idle with `reserve_y` still blocked -> flushes!
        allow_batch1_ack.notify_one();
        flush1.await.unwrap().unwrap();
        assert_eq!(t1.await.unwrap().seq_num, 0);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), frame_rx.recv())
                .await
                .expect("A5a: partial batch must flush immediately once session becomes idle with waiter"),
            Some(1)
        );
        assert_eq!(t2.await.unwrap().seq_num, 1);
        let permit_y = tokio::time::timeout(Duration::from_secs(2), reserve_y)
            .await
            .expect("waiting reserve must unblock after acks")
            .unwrap();
        drop(permit_y);
        prod.close().await.unwrap();
    }

    // 2c. Queued accepted records coalesce before an idle-session waiter triggers `A5a` flush:
    //     accept 600 KiB + 300 KiB before the worker runs, then park a 500 KiB waiter. Both
    //     accepted records must coalesce into one 2-record batch (900 KiB <= 1 MiB) rather than
    //     cutting the 600 KiB record alone.
    {
        let (server, mut frame_rx, allow_ack) = make_decoupled_server().await;
        allow_ack.notify_one();
        let prod = server
            .stream(no_retry_config())
            .producer(
                ProducerConfig::new()
                    .with_max_unacked_bytes(1024 * 1024)
                    .with_max_batch_bytes(1024 * 1024)
                    .with_linger(Duration::from_secs(3600)),
            )
            .unwrap();
        let p1 = prod.reserve(600 * 1024).await.unwrap();
        let p2 = prod.reserve(300 * 1024).await.unwrap();
        let mut reserve_3 = Box::pin(prod.reserve(500 * 1024));
        assert!(futures_util::poll!(reserve_3.as_mut()).is_pending());

        let t1 = p1
            .submit(AppendRecord::new(vec![b'a'; 600 * 1024 - 8]).unwrap())
            .unwrap();
        let t2 = p2
            .submit(AppendRecord::new(vec![b'b'; 300 * 1024 - 8]).unwrap())
            .unwrap();

        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), frame_rx.recv())
                .await
                .expect("coalesced batch must reach server"),
            Some(2),
            "A5/A5a: already-accepted records must coalesce before waiter-triggered flush"
        );
        assert_eq!(t1.await.unwrap().seq_num, 0);
        assert_eq!(t2.await.unwrap().seq_num, 1);
        let p3 = tokio::time::timeout(Duration::from_secs(2), reserve_3)
            .await
            .expect("waiting reserve must unblock")
            .unwrap();
        drop(p3);
        prod.close().await.unwrap();
    }

    // 2b. Coalescing when head waiter CAN fit (`A5`): Batch 1 (300 KiB) in flight, Record 2
    //     (400 KiB) in partial batch, head waiter wants 500 KiB (`400 + 500 <= 1024 KiB`): partial
    //     batch MUST NOT cut while Batch 1 is in flight; once Batch 1 acks, Record 3 coalesces
    //     with Record 2 into a single 2-record batch!
    {
        let (server, mut frame_rx, allow_batch1_ack) = make_decoupled_server().await;
        let prod = Arc::new(
            server
                .stream(no_retry_config())
                .producer(
                    ProducerConfig::new()
                        .with_max_unacked_bytes(1024 * 1024)
                        .with_max_batch_bytes(1024 * 1024)
                        .with_linger(Duration::from_secs(3600)),
                )
                .unwrap(),
        );
        let t1 = prod
            .submit(AppendRecord::new(vec![b'a'; 300 * 1024]).unwrap())
            .await
            .unwrap();
        let flush1 = tokio::spawn({
            let prod = prod.clone();
            async move { prod.flush().await }
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), frame_rx.recv())
                .await
                .expect("Batch 1 must reach server"),
            Some(1)
        );

        let t2 = prod
            .submit(AppendRecord::new(vec![b'b'; 400 * 1024]).unwrap())
            .await
            .unwrap();
        let mut reserve_y = Box::pin(prod.reserve(500 * 1024));
        assert!(futures_util::poll!(reserve_y.as_mut()).is_pending());

        // 400 + 500 = 900 KiB <= 1024 KiB -> MUST NOT cut while Batch 1 is in flight.
        assert!(
            tokio::time::timeout(Duration::from_millis(80), frame_rx.recv())
                .await
                .is_err(),
            "A5: must not cut partial batch when head waiter still fits"
        );

        allow_batch1_ack.notify_one();
        flush1.await.unwrap().unwrap();
        assert_eq!(t1.await.unwrap().seq_num, 0);

        let permit_y = tokio::time::timeout(Duration::from_secs(2), reserve_y)
            .await
            .expect("reserve must unblock after Batch 1 acks")
            .unwrap();
        let t3 = permit_y
            .submit(AppendRecord::new(vec![b'c'; 500 * 1024 - 8]).unwrap())
            .unwrap();
        prod.flush().await.unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), frame_rx.recv())
                .await
                .expect("coalesced batch must reach server"),
            Some(2),
            "A5: Record 2 and Record 3 must coalesce into a single 2-record batch"
        );
        assert_eq!(t2.await.unwrap().seq_num, 1);
        assert_eq!(t3.await.unwrap().seq_num, 2);
        prod.close().await.unwrap();
    }
}

// spec: r1 A6, A6a, A6b, A8, A8b, E5, E5c, T10
#[tokio::test]
async fn spec_a6_a9_outcome_table_all_five_scenarios_and_producer_passthrough() {
    // Helper: runs the exact 3-batch scenario (A=40 KiB, B=40 KiB, C=1 KiB) where A and B fill
    // the 65535-byte HTTP/2 initial stream flow-control window so A and B are guaranteed sent while
    // C is guaranteed accepted but NEVER sent!
    #[derive(Clone, Copy)]
    enum Scenario {
        Reject412,
        FailStorage,
        ConnectionLost,
        RetryThen412,
        ClientClose,
    }

    async fn run_scenario(
        scenario: Scenario,
    ) -> (
        AppendSessionError,
        AppendSessionError,
        AppendSessionError,
        AppendSessionError,
    ) {
        let ab_sent = Arc::new(tokio::sync::Notify::new());
        let attempt_num = Arc::new(AtomicUsize::new(0));
        let is_retry = matches!(scenario, Scenario::RetryThen412);
        let is_close = matches!(scenario, Scenario::ClientClose);

        let server = MockH2Server::start({
            let ab_sent = ab_sent.clone();
            let attempt_num = attempt_num.clone();
            move |_conn_id, req, respond| {
                let ab_sent = ab_sent.clone();
                let attempt_num = attempt_num.clone();
                async move {
                    let n = attempt_num.fetch_add(1, Ordering::SeqCst);
                    let Some(mut s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    let mut body = req.into_body();
                    // Read > 42 KiB WITHOUT releasing flow-control capacity so A (40 KiB) and at
                    // least the first chunk of B (40 KiB) are guaranteed sent while the 65535-byte
                    // H2 window blocks C from ever leaving the SDK!
                    let _ = read_exact_h2_bytes(&mut body, 50 * 1024).await;
                    match scenario {
                        Scenario::Reject412 => {
                            s2s.send_terminal(412, br#"{"seq_num_mismatch":99}"#);
                        }
                        Scenario::FailStorage => {
                            s2s.send_terminal(500, br#"{"code":"storage","message":"disk err"}"#);
                        }
                        Scenario::ConnectionLost => {
                            s2s.send_eof();
                        }
                        Scenario::RetryThen412 => {
                            if n == 0 {
                                // Attempt 1: connection lost (indefinite) -> sets prior_uncertainty
                                // on A and B (not C!).
                                s2s.send_eof();
                            } else {
                                // Attempt 2: server rejects A with definite 412.
                                s2s.send_terminal(412, br#"{"seq_num_mismatch":99}"#);
                            }
                        }
                        Scenario::ClientClose => {
                            ab_sent.notify_one();
                            std::future::pending::<()>().await;
                        }
                    }
                }
            }
        })
        .await;

        let retry = if is_retry {
            fast_retry_config(2).with_append_retry_policy(AppendRetryPolicy::All)
        } else {
            no_retry_config()
        };
        let (basin_name, stream_name) = test_basin_and_stream();
        let s2 = server.client(retry);
        let session = s2
            .basin(basin_name)
            .stream(stream_name)
            .append_session(AppendSessionConfig::new())
            .unwrap();

        let ta = session.submit(sized_append_input(40 * 1024)).await.unwrap();
        let tb = session.submit(sized_append_input(40 * 1024)).await.unwrap();
        let tc = session.submit(sized_append_input(1024)).await.unwrap();

        if is_close {
            ab_sent.notified().await;
            s2.close();
        }

        let ea = ta.await.unwrap_err();
        let eb = tb.await.unwrap_err();
        let ec = tc.await.unwrap_err();
        let eclose = session.close().await.unwrap_err();
        (ea, eb, ec, eclose)
    }

    // Row 1: Server rejects A with 412 -> A=412, B=SessionClosed(412), C=SessionClosed(412),
    // close=412
    let (ea, eb, ec, eclose) = run_scenario(Scenario::Reject412).await;
    assert!(
        matches!(ea, AppendSessionError::SeqNumMismatch(_)),
        "{ea:?}"
    );
    assert!(
        matches!(eb, AppendSessionError::SessionClosed(ref c) if matches!(c.failure(), Some(AppendSessionError::SeqNumMismatch(_)))),
        "Row 1 B: {eb:?}"
    );
    assert!(
        matches!(ec, AppendSessionError::SessionClosed(ref c) if matches!(c.failure(), Some(AppendSessionError::SeqNumMismatch(_)))),
        "Row 1 C: {ec:?}"
    );
    assert!(
        matches!(eclose, AppendSessionError::SeqNumMismatch(_)),
        "{eclose:?}"
    );

    // Row 2: Server fails A with storage (indefinite) -> A=storage, B=storage,
    // C=SessionClosed(storage), close=storage
    let (ea, eb, ec, eclose) = run_scenario(Scenario::FailStorage).await;
    assert!(
        matches!(ea, AppendSessionError::Server(ref s) if s.code.as_deref() == Some("storage")),
        "{ea:?}"
    );
    assert!(
        matches!(eb, AppendSessionError::Server(ref s) if s.code.as_deref() == Some("storage")),
        "{eb:?}"
    );
    assert!(
        matches!(ec, AppendSessionError::SessionClosed(ref c) if matches!(c.failure(), Some(AppendSessionError::Server(s)) if s.code.as_deref() == Some("storage"))),
        "Row 2 C: {ec:?}"
    );
    assert!(
        matches!(eclose, AppendSessionError::Server(ref s) if s.code.as_deref() == Some("storage")),
        "{eclose:?}"
    );

    // Row 3: Connection lost -> A=ConnectionLost, B=ConnectionLost,
    // C=SessionClosed(ConnectionLost), close=ConnectionLost
    let (ea, eb, ec, eclose) = run_scenario(Scenario::ConnectionLost).await;
    assert!(
        matches!(ea, AppendSessionError::ConnectionLost(_)),
        "{ea:?}"
    );
    assert!(
        matches!(eb, AppendSessionError::ConnectionLost(_)),
        "{eb:?}"
    );
    assert!(
        matches!(ec, AppendSessionError::SessionClosed(ref c) if matches!(c.failure(), Some(AppendSessionError::ConnectionLost(_)))),
        "Row 3 C: {ec:?}"
    );
    assert!(
        matches!(eclose, AppendSessionError::ConnectionLost(_)),
        "{eclose:?}"
    );

    // Row 4: Connection lost and retried; A and B resent; server rejects A with 412 ->
    //   A = Indefinite(412)
    //   B = Indefinite(412) (strict 2-layer max: SessionClosedError is never wrapped, E5/A6a)
    //   C = SessionClosed(Indefinite(412))
    //   close() = Indefinite(412)
    let (ea, eb, ec, eclose) = run_scenario(Scenario::RetryThen412).await;
    assert!(ea.server_error().is_none(), "E5a: {ea:?}");
    assert!(!ea.has_no_side_effects(), "E5: {ea:?}");
    assert!(
        matches!(
            ea,
            AppendSessionError::IndefiniteAppend(ref w)
                if matches!(w.final_attempt_error(), AppendSessionError::SeqNumMismatch(_))
                    && w.source().and_then(|s| s.downcast_ref::<AppendSessionError>()).is_some()
        ),
        "Row 4 A: {ea:?}"
    );
    assert!(
        matches!(
            eb,
            AppendSessionError::IndefiniteAppend(ref w)
                if matches!(w.final_attempt_error(), AppendSessionError::SeqNumMismatch(_))
        ),
        "Row 4 B: {eb:?}"
    );
    assert!(
        matches!(
            ec,
            AppendSessionError::SessionClosed(ref c)
                if matches!(
                    c.failure(),
                    Some(AppendSessionError::IndefiniteAppend(inner))
                        if matches!(inner.final_attempt_error(), AppendSessionError::SeqNumMismatch(_))
                )
        ),
        "Row 4 C: {ec:?}"
    );
    assert!(
        matches!(eclose, AppendSessionError::IndefiniteAppend(ref w) if matches!(w.final_attempt_error(), AppendSessionError::SeqNumMismatch(_))),
        "Row 4 close: {eclose:?}"
    );
    // E5c: root_cause() unwraps 1- and 2-layer wrappers uniformly while E5a keeps outer
    // server_error() hidden.
    for (label, err) in [
        ("Row 4 A", &ea),
        ("Row 4 B", &eb),
        ("Row 4 C", &ec),
        ("Row 4 close", &eclose),
    ] {
        assert!(err.server_error().is_none(), "E5a {label}: {err:?}");
        assert!(
            matches!(err.root_cause(), AppendSessionError::SeqNumMismatch(_)),
            "E5c {label}: {err:?}"
        );
        let s2_err: s2_sdk::S2Error = err.clone().into();
        assert!(s2_err.server_error().is_none(), "E5a S2Error {label}");
        assert!(
            matches!(s2_err.root_cause(), s2_sdk::S2Error::SeqNumMismatch(_)),
            "E5c S2Error {label}"
        );
    }

    // Row 5: Client closed while A and B await acks -> A=Aborted, B=Aborted,
    // C=SessionClosed(Aborted), close=Aborted
    let (ea, eb, ec, eclose) = run_scenario(Scenario::ClientClose).await;
    assert!(matches!(ea, AppendSessionError::Aborted(_)), "{ea:?}");
    assert!(matches!(eb, AppendSessionError::Aborted(_)), "{eb:?}");
    assert!(
        matches!(ec, AppendSessionError::SessionClosed(ref c) if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))),
        "Row 5 C: {ec:?}"
    );
    assert!(
        matches!(ec.root_cause(), AppendSessionError::Aborted(_)),
        "E5c Row 5 C: {ec:?}"
    );
    assert!(
        matches!(eclose, AppendSessionError::Aborted(_)),
        "{eclose:?}"
    );

    // Row 8 (`A6a`): Attempt 1 fails with `server_draining` (definite); aborted during backoff
    // before Attempt 2 -> A, B, C ALL receive SessionClosed(Aborted), close() receives Aborted!
    {
        let draining_sent = Arc::new(tokio::sync::Notify::new());
        let draining_server = MockH2Server::start({
            let draining_sent = draining_sent.clone();
            move |_conn_id, req, respond| {
                let draining_sent = draining_sent.clone();
                async move {
                    let Some(mut s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    let mut body = req.into_body();
                    let mut buf = BytesMut::new();
                    let _ = read_append_input(&mut body, &mut buf).await;
                    s2s.send_terminal(503, br#"{"code":"server_draining","message":"draining"}"#);
                    draining_sent.notify_one();
                }
            }
        })
        .await;
        let retry = RetryConfig::new()
            .with_max_attempts(3)
            .with_min_base_delay(Duration::from_secs(10))
            .with_max_base_delay(Duration::from_secs(10));
        let sess = draining_server
            .stream(retry)
            .append_session(AppendSessionConfig::new())
            .unwrap();
        let ta = sess.submit(sample_append_input()).await.unwrap();
        let tb = sess.submit(sample_append_input()).await.unwrap();
        draining_sent.notified().await;
        // Wait briefly so Attempt 1 enters the 10s retry backoff sleep before aborting.
        tokio::time::sleep(Duration::from_millis(30)).await;
        sess.abort();

        let ea = ta.await.unwrap_err();
        let eb = tb.await.unwrap_err();
        let eclose = sess.close().await.unwrap_err();
        assert!(
            matches!(ea, AppendSessionError::SessionClosed(ref c) if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))),
            "Row 8 A must be SessionClosed(Aborted), got {ea:?}"
        );
        assert!(
            matches!(eb, AppendSessionError::SessionClosed(ref c) if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))),
            "Row 8 B must be SessionClosed(Aborted), got {eb:?}"
        );
        assert!(
            matches!(eclose, AppendSessionError::Aborted(_)),
            "Row 8 close must be Aborted, got {eclose:?}"
        );
    }

    // T10 + A6: Ack received before terminal error takes effect first, and Producer preserves
    // exact AppendSession outcomes without overriding them.
    let t10_server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
        // Send ack for batch 0 AND 412 rejection for batch 1 in one coalesced write.
        let mut combined = BytesMut::new();
        combined.extend_from_slice(&encode_s2s_regular_frame(&proto_append_ack(0, 1), false));
        combined.extend_from_slice(&encode_s2s_terminal_frame(
            412,
            br#"{"seq_num_mismatch":1}"#,
        ));
        s2s.send_raw(combined.freeze(), true);
    })
    .await;

    let producer = t10_server
        .stream(no_retry_config())
        .producer(
            ProducerConfig::new()
                .with_max_batch_records(1)
                .with_linger(Duration::from_secs(60)),
        )
        .unwrap();
    let r0 = producer
        .submit(AppendRecord::new("r0").unwrap())
        .await
        .unwrap();
    let r1 = producer
        .submit(AppendRecord::new("r1").unwrap())
        .await
        .unwrap();
    assert_eq!(r0.await.unwrap().seq_num, 0);
    assert!(matches!(
        r1.await.unwrap_err(),
        AppendSessionError::SeqNumMismatch(_)
    ));
    assert!(matches!(
        producer.close().await.unwrap_err(),
        AppendSessionError::SeqNumMismatch(_)
    ));
}

// spec: r1 A7, A4c
#[tokio::test]
async fn spec_a7_producer_flush_isolation_and_close_interaction() {
    let batch0_received = Arc::new(tokio::sync::Notify::new());
    let allow_batch0_ack = Arc::new(tokio::sync::Notify::new());
    let batch0_records = Arc::new(AtomicUsize::new(0));
    let server = MockH2Server::start({
        let batch0_received = batch0_received.clone();
        let allow_batch0_ack = allow_batch0_ack.clone();
        let batch0_records = batch0_records.clone();
        move |_conn_id, req, respond| {
            let batch0_received = batch0_received.clone();
            let allow_batch0_ack = allow_batch0_ack.clone();
            let batch0_records = batch0_records.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                // Batch 0 succeeds after gate; Batch 1 fails with 412.
                if let Some(decoded) = read_append_input(&mut body, &mut buf).await {
                    batch0_records.store(decoded.records.len(), Ordering::SeqCst);
                    batch0_received.notify_one();
                    allow_batch0_ack.notified().await;
                    s2s.send_ack(0, decoded.records.len() as u64, false, false);
                }
                if read_one_s2s_frame(&mut body, &mut buf, true)
                    .await
                    .is_some()
                {
                    s2s.send_terminal(412, br#"{"seq_num_mismatch":1}"#);
                }
            }
        }
    })
    .await;

    let stream = server.stream(no_retry_config());

    // 1. Empty flush succeeds immediately without opening a request, and leaves producer reusable;
    //    then with max_batch_records = 10 and long linger, flush() cuts the partial batch
    //    containing t0 so a record accepted after flush() begins is NOT co-batched with t0, and a
    //    failure on that later record + close() does NOT fail flush0!
    let producer = Arc::new(
        stream
            .producer(
                ProducerConfig::new()
                    .with_max_batch_records(10)
                    .with_linger(Duration::from_secs(3600)),
            )
            .unwrap(),
    );
    producer.flush().await.expect("empty flush succeeds");
    assert_eq!(server.request_count(), 0);

    let t0 = producer
        .submit(AppendRecord::new("ok").unwrap())
        .await
        .unwrap();
    let flush0 = tokio::spawn({
        let producer = producer.clone();
        async move { producer.flush().await }
    });
    // Wait until Batch 0 (cut by flush0) reaches the server; then submit t1 and close().
    tokio::time::timeout(Duration::from_secs(2), batch0_received.notified())
        .await
        .expect("A7: flush() must cut and send t0 without waiting for linger");
    assert_eq!(
        batch0_records.load(Ordering::SeqCst),
        1,
        "A7: Batch 0 must contain only t0"
    );
    let t1 = producer
        .submit(AppendRecord::new("fail").unwrap())
        .await
        .unwrap();
    let close_task = tokio::spawn({
        let producer = producer.clone();
        async move { producer.close().await }
    });
    allow_batch0_ack.notify_one();

    // flush0 ONLY covered t0 (which succeeded) -> flush0 MUST return Ok(())!
    flush0
        .await
        .unwrap()
        .expect("A7: later failure and close() must not fail earlier flush()");
    assert_eq!(t0.await.unwrap().seq_num, 0);
    assert!(matches!(
        t1.await.unwrap_err(),
        AppendSessionError::SeqNumMismatch(_)
    ));
    assert!(matches!(
        close_task.await.unwrap().unwrap_err(),
        AppendSessionError::SeqNumMismatch(_)
    ));

    // A later flush() after t1 failed returns the session failure (NEVER SessionClosedError).
    let flush_after_err = producer.flush().await.unwrap_err();
    assert!(
        matches!(flush_after_err, AppendSessionError::SeqNumMismatch(_)),
        "A4c/A7: flush must never return SessionClosedError, got {flush_after_err:?}"
    );

    // 2. flush() after a clean close returns Ok(()) (NEVER SessionClosedError).
    let clean_prod = stream.producer(ProducerConfig::new()).unwrap();
    clean_prod.close().await.unwrap();
    clean_prod
        .flush()
        .await
        .expect("A4c/A7: flush after clean close must return Ok(())");
}

// spec: r1 A8a, A8c, T8
#[tokio::test]
async fn spec_a8_t8_close_idempotent_cancel_wait_and_drop_aborts() {
    let ack_gate = Arc::new(tokio::sync::Notify::new());
    let frame_seen = Arc::new(tokio::sync::Notify::new());
    let server = gated_ack_s2s_server(ack_gate.clone(), Some(frame_seen.clone())).await;
    let stream = server.stream(no_retry_config());

    // 1. Dropping a close(&self) future cancels only the wait (T8); repeated/concurrent close()
    //    calls all return the exact same result (A8a).
    let session = Arc::new(stream.append_session(AppendSessionConfig::new()).unwrap());
    let ticket = session.submit(sample_append_input()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), frame_seen.notified())
        .await
        .expect("first batch must reach server");

    // Start close() and cancel that wait by dropping the future.
    {
        let mut close_fut = Box::pin(session.close());
        assert!(futures_util::poll!(close_fut.as_mut()).is_pending());
        drop(close_fut);
    }

    // Session is now closing (new submit fails immediately with SessionClosed), NOT aborted!
    let closed_err = session.submit(sample_append_input()).await.err().unwrap();
    assert!(matches!(closed_err, AppendSessionError::SessionClosed(_)));

    // Two concurrent close() calls both wait and return Ok(()).
    let c1 = tokio::spawn({
        let session = session.clone();
        async move { session.close().await }
    });
    let c2 = tokio::spawn({
        let session = session.clone();
        async move { session.close().await }
    });
    ack_gate.notify_one();
    assert_eq!(ticket.await.unwrap().end.seq_num, 1);
    c1.await.unwrap().unwrap();
    c2.await.unwrap().unwrap();
    // Subsequent close() also returns the same Ok(()).
    session.close().await.unwrap();

    // 2. Dropping AppendSession without calling close() aborts unacked sent batches with
    //    AbortedError (A8c).
    let drop_sess = stream.append_session(AppendSessionConfig::new()).unwrap();
    let drop_ticket = drop_sess.submit(sample_append_input()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), frame_seen.notified())
        .await
        .expect("batch must be sent on the wire before dropping session");
    drop(drop_sess);
    let err = drop_ticket.await.unwrap_err();
    assert!(matches!(err, AppendSessionError::Aborted(_)), "{err:?}");
    assert!(!err.has_no_side_effects());

    // 3. Dropping Producer with buffered (unsent) records fails all claimable tickets without
    //    flushing them (A8c).
    let drop_prod = stream
        .producer(ProducerConfig::new().with_linger(Duration::from_secs(60)))
        .unwrap();
    let prod_t1 = drop_prod
        .submit(AppendRecord::new("buf-1").unwrap())
        .await
        .unwrap();
    let prod_t2 = drop_prod
        .submit(AppendRecord::new("buf-2").unwrap())
        .await
        .unwrap();
    drop(drop_prod);
    for t in [prod_t1, prod_t2] {
        let err = t.await.unwrap_err();
        assert!(
            matches!(
                err,
                AppendSessionError::SessionClosed(ref c)
                    if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
            ),
            "A8c: dropped producer must fail unsent tickets with SessionClosed(Some(Aborted)), got {err:?}"
        );
    }
}

// spec: r1 T6a
#[tokio::test]
async fn spec_t6a_append_reconnect_advice_cooldown() {
    // T6a: Reconnect advice triggers handover to a new connection, then a second reconnect
    // advice within 60 s is ignored (stays on the same connection!).
    let seen_conns = Arc::new(Mutex::new(Vec::<usize>::new()));
    let req_idx = Arc::new(AtomicUsize::new(0));
    let advice_server = MockH2Server::start({
        let seen_conns = seen_conns.clone();
        let req_idx = req_idx.clone();
        move |conn_id, req, respond| {
            let seen_conns = seen_conns.clone();
            let req_idx = req_idx.clone();
            async move {
                let n = req_idx.fetch_add(1, Ordering::SeqCst);
                seen_conns.lock().unwrap().push(conn_id);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if n == 0 {
                    // Ack batch 0 with reconnect-advised bit -> client drains and closes body.
                    let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                    s2s.send_ack(0, 1, true, false);
                    let _ = drain_body(&mut body).await;
                    s2s.send_eof();
                } else {
                    // Request 2: ack batch 1 WITH reconnect-advised bit (must be ignored within
                    // 60 s cooldown!), then ack batch 2 on the SAME request!
                    let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                    s2s.send_ack(1, 2, true, false);
                    let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                    s2s.send_ack(2, 3, false, false);
                    let _ = drain_body(&mut body).await;
                    s2s.send_eof();
                }
            }
        }
    })
    .await;

    let session = advice_server
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();
    for expected_end in 1u64..=3 {
        assert_eq!(
            submit_and_ack(&session, sample_append_input())
                .await
                .end
                .seq_num,
            expected_end
        );
    }
    session.close().await.unwrap();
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

// spec: r1 T7c
#[tokio::test]
async fn spec_t7c_oldest_batch_ack_timeout() {
    // T7c: Only the oldest unacked batch is timed! With request_timeout = 10s (virtual time):
    //   - Batch 0 and Batch 1 are pipelined together at t = 0.
    //   - Advance 6s (< 10s) -> ack Batch 0.
    //   - Advance 6s (12s > 10s since t = 0, but only 6s since Batch 1 became oldest!) -> ack Batch
    //     1 -> BOTH MUST SUCCEED!
    //   - Batch 2 is never acked -> advance 11s -> fails with TimeoutError!
    let both_received = Arc::new(tokio::sync::Notify::new());
    let send_ack0 = Arc::new(tokio::sync::Notify::new());
    let send_ack1 = Arc::new(tokio::sync::Notify::new());
    let b2_received = Arc::new(tokio::sync::Notify::new());
    let timeout_server = MockH2Server::start({
        let both_received = both_received.clone();
        let send_ack0 = send_ack0.clone();
        let send_ack1 = send_ack1.clone();
        let b2_received = b2_received.clone();
        move |_conn_id, req, respond| {
            let both_received = both_received.clone();
            let send_ack0 = send_ack0.clone();
            let send_ack1 = send_ack1.clone();
            let b2_received = b2_received.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                both_received.notify_one();
                send_ack0.notified().await;
                s2s.send_ack(0, 1, false, false);
                send_ack1.notified().await;
                s2s.send_ack(1, 2, false, false);
                // Never ack Batch 2.
                let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                b2_received.notify_one();
                std::future::pending::<()>().await;
            }
        }
    })
    .await;

    let session = timeout_server
        .stream_with(|cfg| {
            cfg.with_request_timeout(Duration::from_secs(10))
                .with_retry(no_retry_config())
        })
        .append_session(AppendSessionConfig::new())
        .unwrap();

    let t0 = session.submit(sample_append_input()).await.unwrap();
    let t1 = session.submit(sample_append_input()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), both_received.notified())
        .await
        .expect("both batches received");

    advance_virtual_time(Duration::from_secs(6)).await;
    send_ack0.notify_one();
    assert_eq!(t0.await.unwrap().end.seq_num, 1);

    advance_virtual_time(Duration::from_secs(6)).await;
    send_ack1.notify_one();
    assert_eq!(
        t1.await
            .expect("T7c: Batch 1 timer must start when it becomes oldest, not when pipelined")
            .end
            .seq_num,
        2
    );

    let t2 = session.submit(sample_append_input()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), b2_received.notified())
        .await
        .expect("Batch 2 received");
    advance_virtual_time(Duration::from_secs(11)).await;
    let err = t2.await.unwrap_err();
    assert!(matches!(err, AppendSessionError::Timeout(_)), "{err:?}");
    assert!(err.is_retryable());
    assert!(!err.has_no_side_effects());
}

// spec: r1 T7c
#[tokio::test]
async fn spec_t7c_stalled_append_write_times_out_and_slow_progressing_upload_succeeds() {
    // 1. Peer accepts 200 OK headers and stops granting HTTP/2 send capacity mid-batch (while
    //    keeping the connection and stream open). Attempt 1 must time out, retire the wedged
    //    connection, and retry cleanly on a fresh connection.
    let seen_conns = Arc::new(Mutex::new(Vec::<usize>::new()));
    let attempt_ctr = Arc::new(AtomicUsize::new(0));
    let stall_server = MockH2Server::start({
        let seen_conns = seen_conns.clone();
        let attempt_ctr = attempt_ctr.clone();
        move |conn_id, req, respond| {
            let seen_conns = seen_conns.clone();
            let attempt_ctr = attempt_ctr.clone();
            async move {
                seen_conns.lock().unwrap().push(conn_id);
                let attempt = attempt_ctr.fetch_add(1, Ordering::SeqCst);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                if attempt == 0 {
                    // Hold `body` and `s2s` open without calling release_capacity so h2's
                    // 64 KiB initial stream window stalls the 256 KiB upload indefinitely.
                    let _keep_alive = (body, s2s);
                    std::future::pending::<()>().await;
                } else {
                    let mut buf = BytesMut::new();
                    let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                    s2s.send_ack(0, 1, false, true);
                }
            }
        }
    })
    .await;

    let session = stall_server
        .stream_with(|cfg| {
            cfg.with_request_timeout(Duration::from_millis(150))
                .with_retry(
                    RetryConfig::new()
                        .with_max_attempts(2)
                        .with_min_base_delay(Duration::from_millis(10))
                        .with_max_base_delay(Duration::from_millis(10))
                        .with_append_retry_policy(AppendRetryPolicy::All),
                )
        })
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let ticket = session
        .submit(sized_append_input(256 * 1024))
        .await
        .unwrap();
    let ack = tokio::time::timeout(Duration::from_secs(3), ticket)
        .await
        .expect("stalled append write must time out and recover")
        .expect("retry on fresh connection must succeed");
    assert_eq!(ack.end.seq_num, 1);
    session.close().await.unwrap();
    let conns = seen_conns.lock().unwrap().clone();
    assert_eq!(conns.len(), 2, "{conns:?}");
    assert_ne!(
        conns[0], conns[1],
        "stalled write timeout must retire the wedged HTTP/2 connection"
    );

    // 2. With max_attempts = 1, a stalled write must fail the ticket and close() with TimeoutError
    //    instead of hanging forever.
    let permanent_stall = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(s2s) = S2sResponder::open(respond) else {
            return;
        };
        let _keep_alive = (req.into_body(), s2s);
        std::future::pending::<()>().await;
    })
    .await;
    let session = permanent_stall
        .stream_with(|cfg| {
            cfg.with_request_timeout(Duration::from_millis(120))
                .with_retry(no_retry_config())
        })
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let ticket = session
        .submit(sized_append_input(256 * 1024))
        .await
        .unwrap();
    let err = tokio::time::timeout(Duration::from_secs(3), ticket)
        .await
        .expect("stalled write must not hang ticket")
        .unwrap_err();
    assert!(
        matches!(&err, AppendSessionError::Timeout(t) if t.message.contains("append write timed out")),
        "{err:?}"
    );
    let close_err = tokio::time::timeout(Duration::from_secs(1), session.close())
        .await
        .expect("stalled write must not hang close()")
        .unwrap_err();
    assert!(
        matches!(&close_err, AppendSessionError::Timeout(t) if t.message.contains("append write timed out")),
        "{close_err:?}"
    );

    // 3. Slow upload that keeps making forward chunk progress over > 2x request_timeout must NOT
    //    falsely time out, and the T7c ack timer must still start only after the last byte.
    let slow_server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        let mut released_pending = 0usize;
        let mut decoder = s2_api::v1::stream::s2s::FrameDecoder;
        loop {
            if let Ok(Some(_)) = tokio_util::codec::Decoder::decode(&mut decoder, &mut buf) {
                break;
            }
            let Some(Ok(chunk)) = body.data().await else {
                return;
            };
            buf.extend_from_slice(&chunk);
            released_pending += chunk.len();
            // Drip WINDOW_UPDATEs in >=32 KiB steps every 40 ms so the 512 KiB upload takes
            // ~600 ms (> 2x the 250 ms request_timeout) while continuously advancing.
            if released_pending >= 32 * 1024 {
                tokio::time::sleep(Duration::from_millis(40)).await;
                let _ = body.flow_control().release_capacity(released_pending);
                released_pending = 0;
            }
        }
        // After draining the final 64 KiB (~80 ms after client's last byte), wait another 40 ms
        // (~120 ms < 250 ms ack timeout, while total elapsed since submit is > 600 ms).
        tokio::time::sleep(Duration::from_millis(40)).await;
        s2s.send_ack(0, 1, false, true);
    })
    .await;
    let session = slow_server
        .stream_with(|cfg| {
            cfg.with_request_timeout(Duration::from_millis(250))
                .with_retry(no_retry_config())
        })
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let ticket = session
        .submit(sized_append_input(512 * 1024))
        .await
        .unwrap();
    let ack = tokio::time::timeout(Duration::from_secs(3), ticket)
        .await
        .expect("slow progressing upload must complete")
        .expect("slow progressing upload must not falsely time out");
    assert_eq!(ack.end.seq_num, 1);
    session.close().await.unwrap();
}

// spec: r1 T6b
#[tokio::test]
async fn spec_t6b_append_session_server_draining_resend_and_exhaustion() {
    // 1. After progress (Batch 0 acked), terminal 503 server_draining causes AppendSession to
    //    reconnect on a fresh connection and resend ALL unacked batches (Batch 1 and Batch 2)
    //    without spending retry budget (verified with max_attempts = 1!).
    let seen_conns = Arc::new(Mutex::new(Vec::<usize>::new()));
    let attempt2_bodies = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let attempt_ctr = Arc::new(AtomicUsize::new(0));
    let resend_server = MockH2Server::start({
        let seen_conns = seen_conns.clone();
        let attempt2_bodies = attempt2_bodies.clone();
        let attempt_ctr = attempt_ctr.clone();
        move |conn_id, req, respond| {
            let seen_conns = seen_conns.clone();
            let attempt2_bodies = attempt2_bodies.clone();
            let attempt_ctr = attempt_ctr.clone();
            async move {
                let n = attempt_ctr.fetch_add(1, Ordering::SeqCst);
                seen_conns.lock().unwrap().push(conn_id);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if n == 0 {
                    // Read Batch 0, Batch 1, Batch 2; ack Batch 0 (making progress), then fail
                    // with terminal 503 server_draining!
                    for _ in 0..3 {
                        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
                    }
                    s2s.send_ack(0, 1, false, false);
                    s2s.send_terminal(503, br#"{"code":"server_draining","message":"draining"}"#);
                } else {
                    let mut seq = 1u64;
                    while let Some(decoded) = read_append_input(&mut body, &mut buf).await {
                        attempt2_bodies
                            .lock()
                            .unwrap()
                            .push(decoded.records[0].body.to_vec());
                        s2s.send_ack(seq, seq + 1, false, false);
                        seq += 1;
                    }
                    s2s.send_eof();
                }
            }
        }
    })
    .await;

    let session = resend_server
        .stream(no_retry_config()) // max_attempts = 1!
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let t0 = session
        .submit(AppendRecord::new("batch-0").unwrap())
        .await
        .unwrap();
    let t1 = session
        .submit(AppendRecord::new("batch-1").unwrap())
        .await
        .unwrap();
    let t2 = session
        .submit(AppendRecord::new("batch-2").unwrap())
        .await
        .unwrap();
    session.close().await.unwrap();
    assert_eq!(t0.await.unwrap().start.seq_num, 0);
    assert_eq!(t1.await.unwrap().start.seq_num, 1);
    assert_eq!(t2.await.unwrap().start.seq_num, 2);
    assert_eq!(
        *attempt2_bodies.lock().unwrap(),
        vec![b"batch-1".to_vec(), b"batch-2".to_vec()],
        "T6b: must resend every unacked batch in order"
    );
    let conns = seen_conns.lock().unwrap().clone();
    assert_eq!(conns.len(), 2);
    assert_ne!(
        conns[0], conns[1],
        "T6b: server_draining must retire the old connection"
    );

    // 2. Sustained server_draining with NO progress exhausts max_attempts and resolves both
    //    AppendSession::close() and all unacked tickets promptly (T6).
    let draining_server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
        s2s.send_terminal(
            503,
            br#"{"code":"server_draining","message":"still draining"}"#,
        );
    })
    .await;

    let session = draining_server
        .stream(fast_retry_config(2))
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let t0 = session
        .submit(AppendRecord::new("stuck-0").unwrap())
        .await
        .unwrap();
    let t1 = session
        .submit(AppendRecord::new("stuck-1").unwrap())
        .await
        .unwrap();
    let close_err = tokio::time::timeout(Duration::from_secs(3), session.close())
        .await
        .expect("T6: sustained server_draining must not hang close()")
        .expect_err("must fail after exhausting max_attempts");
    assert!(
        matches!(close_err, AppendSessionError::Server(ref s) if s.code.as_deref() == Some("server_draining")),
        "expected Server(server_draining), got {close_err:?}"
    );
    assert_eq!(draining_server.request_count(), 2);
    assert!(t0.await.is_err());
    assert!(t1.await.is_err());
}

// Regression: hyper dropping request body when server sends Ok(ack 0) + terminal 412 must drain
// ack 0 and deliver SeqNumMismatch (not ConnectionLost) to batch 1 (T10, A6a).
#[tokio::test]
async fn regression_append_session_drains_buffered_ack_and_terminal_412_after_body_drop() {
    let server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
        // Drop request body stream right before sending ack 0 + terminal 412 so the client's
        // input_tx.reserve() fails while responses are still in flight.
        drop(body);
        s2s.send_ack(0, 1, false, false);
        s2s.send_terminal(412, br#"{"seq_num_mismatch":1}"#);
    })
    .await;

    let session = server
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();

    let t0 = session.submit(sample_append_input()).await.unwrap();
    let t1 = session.submit(sample_append_input()).await.unwrap();
    // Submit a 3rd batch so `input_tx.reserve()` is actively raced against the server body drop.
    let t2 = session.submit(sample_append_input()).await.unwrap();

    assert_eq!(t0.await.expect("batch 0 must succeed").end.seq_num, 1);
    let err1 = t1.await.expect_err("batch 1 must receive SeqNumMismatch");
    assert!(
        matches!(err1, AppendSessionError::SeqNumMismatch(ref e) if e.assignable_seq_num == 1),
        "expected SeqNumMismatch(1), got {err1:?}"
    );
    let err2 = t2.await.expect_err("batch 2 must receive SessionClosed");
    assert!(
        matches!(
            err2,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::SeqNumMismatch(_)))
        ),
        "expected SessionClosed(SeqNumMismatch), got {err2:?}"
    );
    let close_err = session.close().await.unwrap_err();
    assert!(
        matches!(close_err, AppendSessionError::SeqNumMismatch(_)),
        "{close_err:?}"
    );
}

// spec: r1 A1
#[tokio::test]
async fn spec_a1_malformed_ack_returns_protocol_error() {
    // 1. Unary append: reversed range, count mismatch, and matching count.
    let unary_server = MockH2Server::from_responses([
        // end.seq_num < start.seq_num
        CannedResponse::new(200, proto_append_ack(5, 3))
            .with_header("content-type", "application/protobuf"),
        // end.seq_num - start.seq_num != batch record count (submitted 2, acked 1)
        CannedResponse::new(200, proto_append_ack(10, 11))
            .with_header("content-type", "application/protobuf"),
        // matching count (submitted 2, acked 2) succeeds
        CannedResponse::new(200, proto_append_ack(10, 12))
            .with_header("content-type", "application/protobuf"),
    ])
    .await;

    let stream = unary_server.stream(no_retry_config());
    let two_records = || {
        AppendInput::new(
            AppendRecordBatch::try_from_iter([
                AppendRecord::new("a").unwrap(),
                AppendRecord::new("b").unwrap(),
            ])
            .unwrap(),
        )
    };

    let err_reversed = stream.append(two_records()).await.unwrap_err();
    assert!(
        matches!(err_reversed, AppendError::Protocol(_)),
        "expected ProtocolError when end.seq_num < start.seq_num, got {err_reversed:?}"
    );
    assert!(!err_reversed.is_retryable());
    assert!(!err_reversed.has_no_side_effects());

    let err_mismatch = stream.append(two_records()).await.unwrap_err();
    assert!(
        matches!(err_mismatch, AppendError::Protocol(_)),
        "expected ProtocolError when ack count mismatches batch size, got {err_mismatch:?}"
    );

    let ok_ack = stream.append(two_records()).await.unwrap();
    assert_eq!(ok_ack.start.seq_num, 10);
    assert_eq!(ok_ack.end.seq_num, 12);

    // 2. AppendSession: invalid ack record count delivers ProtocolError to ticket & close().
    let session_server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        let _ = read_one_s2s_frame(&mut body, &mut buf, true).await;
        // Batch had 1 record, but server erroneously acks 2 records [0, 2).
        s2s.send_ack(0, 2, false, true);
    })
    .await;

    let session = session_server
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let ticket = session.submit(sample_append_input()).await.unwrap();
    let err = ticket.await.expect_err("bad ack must yield ProtocolError");
    assert!(
        matches!(err, AppendSessionError::Protocol(_)),
        "expected ProtocolError, got {err:?}"
    );
    let close_err = session.close().await.unwrap_err();
    assert!(
        matches!(close_err, AppendSessionError::Protocol(_)),
        "{close_err:?}"
    );
}

// spec: r1 E7, A8c
#[tokio::test]
async fn session_abort_try_ack_fused_and_validation_context() {
    use futures_core::FusedFuture as _;

    // 1. E7: session validation errors include op/basin/stream context.
    let stall_server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(s2s) = S2sResponder::open(respond) else {
            return;
        };
        let _keep = (req, s2s);
        std::future::pending::<()>().await;
    })
    .await;
    let stream = stall_server.stream(no_retry_config());

    let session = stream.append_session(AppendSessionConfig::new()).unwrap();
    let err = session.reserve(1).await.unwrap_err();
    assert!(matches!(err, AppendSessionError::Validation(_)));
    let msg = err.to_string();
    assert!(
        msg.contains("append_session") && msg.contains("test-basin") && msg.contains("test-stream"),
        "expected E7 context on reserve ValidationError, got: {msg}"
    );

    let permit = session.reserve(8).await.unwrap();
    assert_eq!(permit.reserved_bytes(), 8);
    let err = permit
        .submit(AppendRecord::new("payload longer than 0 bytes").unwrap())
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("append_session") && msg.contains("test-basin") && msg.contains("test-stream"),
        "expected E7 context on permit.submit ValidationError, got: {msg}"
    );

    // Explicit abort() settles pending tickets and close() promptly even while handle stays alive.
    let mut ticket = session.submit(sample_append_input()).await.unwrap();
    assert!(!ticket.is_terminated());
    assert!(ticket.try_ack().is_none());
    session.abort();
    let close_err = tokio::time::timeout(Duration::from_secs(1), session.close())
        .await
        .expect("abort must settle close promptly")
        .unwrap_err();
    assert!(matches!(close_err, AppendSessionError::Aborted(_)));
    let ticket_err = ticket
        .try_ack()
        .expect("ticket settled after close")
        .unwrap_err();
    assert!(ticket.is_terminated());
    assert!(ticket.try_ack().is_none());
    assert!(matches!(
        ticket_err,
        AppendSessionError::Aborted(_) | AppendSessionError::SessionClosed(_)
    ));
    // Awaiting after `try_ack()` returned `Some` returns the cached outcome without panicking.
    let awaited_err = ticket.await.unwrap_err();
    assert!(matches!(
        awaited_err,
        AppendSessionError::Aborted(_) | AppendSessionError::SessionClosed(_)
    ));

    // Same for Producer: E7 validation context + explicit abort() + try_ack() / FusedFuture.
    let producer = stream
        .producer(
            ProducerConfig::new()
                .with_max_batch_bytes(16)
                .with_linger(Duration::from_secs(60)),
        )
        .unwrap();
    let err = producer
        .submit(AppendRecord::new("this record exceeds 16 bytes").unwrap())
        .await
        .unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("producer") && msg.contains("test-basin") && msg.contains("test-stream"),
        "expected E7 context on producer.submit ValidationError, got: {msg}"
    );

    let mut rec_ticket = producer
        .submit(AppendRecord::new("hi").unwrap())
        .await
        .unwrap();
    assert!(!rec_ticket.is_terminated());
    assert!(rec_ticket.try_ack().is_none());
    producer.abort();
    let close_err = tokio::time::timeout(Duration::from_secs(1), producer.close())
        .await
        .expect("producer abort must settle close promptly")
        .unwrap_err();
    assert!(matches!(close_err, AppendSessionError::Aborted(_)));
    let rec_err = rec_ticket
        .try_ack()
        .expect("record ticket settled")
        .unwrap_err();
    assert!(rec_ticket.is_terminated());
    assert!(rec_ticket.try_ack().is_none());
    assert!(matches!(
        rec_err,
        AppendSessionError::Aborted(_) | AppendSessionError::SessionClosed(_)
    ));
    let awaited_rec_err = rec_ticket.await.unwrap_err();
    assert!(matches!(
        awaited_rec_err,
        AppendSessionError::Aborted(_) | AppendSessionError::SessionClosed(_)
    ));
}

// spec: r1 A4c, A6a, A8c, E6
#[tokio::test]
async fn spec_a8c_explicit_abort_append_session_and_producer() {
    // 1. AppendSession::abort() when idle closes cleanly without sending any request, and
    //    subsequent submit()/reserve() fail with SessionClosedError { failure: None }.
    let idle_server = auto_ack_s2s_server().await;
    let idle_stream = idle_server.stream(no_retry_config());
    let idle_session = idle_stream
        .append_session(AppendSessionConfig::new())
        .unwrap();
    idle_session.abort();
    idle_session
        .close()
        .await
        .expect("A8c: aborting an idle AppendSession must close cleanly");
    assert_eq!(idle_server.request_count(), 0);
    let err = idle_session
        .submit(sample_append_input())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppendSessionError::SessionClosed(ref c) if c.failure().is_none()),
        "A4c/E6: {err:?}"
    );
    let err = idle_session.reserve(16).await.err().unwrap();
    assert!(
        matches!(err, AppendSessionError::SessionClosed(ref c) if c.failure().is_none()),
        "A4c/E6: {err:?}"
    );

    // 2. AppendSession::abort() when active with sent batches (A, B) + unsent batch (C blocked by
    //    65 KiB HTTP/2 initial stream window) + waiting reserve():
    //    - A & B -> AbortedError ("append session aborted", indefinite, non-retryable)
    //    - C -> SessionClosedError { failure: Some(Aborted) } (definite)
    //    - waiting reserve() and subsequent submit() -> SessionClosedError { failure: Some(Aborted)
    //      }
    //    - close() -> AbortedError, repeated abort() is a no-op
    let ab_sent = Arc::new(tokio::sync::Notify::new());
    let active_server = MockH2Server::start({
        let ab_sent = ab_sent.clone();
        move |_conn_id, req, respond| {
            let ab_sent = ab_sent.clone();
            async move {
                let Some(s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let _ = read_exact_h2_bytes(&mut body, 50 * 1024).await;
                ab_sent.notify_one();
                let _keep = (body, s2s);
                std::future::pending::<()>().await;
            }
        }
    })
    .await;
    let session = active_server
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new().with_max_unacked_batches(3))
        .unwrap();
    let ta = session.submit(sized_append_input(40 * 1024)).await.unwrap();
    let tb = session.submit(sized_append_input(40 * 1024)).await.unwrap();
    let tc = session.submit(sized_append_input(1024)).await.unwrap();
    ab_sent.notified().await;

    let mut waiting_reserve = Box::pin(session.reserve(16));
    assert!(futures_util::poll!(waiting_reserve.as_mut()).is_pending());

    session.abort();

    let reserve_err = tokio::time::timeout(Duration::from_secs(1), waiting_reserve)
        .await
        .expect("A4c/A8c: waiting reserve must wake immediately on abort")
        .err()
        .unwrap();
    assert!(
        matches!(
            reserve_err,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
        ),
        "waiting reserve: {reserve_err:?}"
    );
    assert!(reserve_err.has_no_side_effects());

    let ea = ta.await.unwrap_err();
    let eb = tb.await.unwrap_err();
    let ec = tc.await.unwrap_err();
    let eclose = session.close().await.unwrap_err();
    assert!(matches!(ea, AppendSessionError::Aborted(_)), "A: {ea:?}");
    assert!(matches!(eb, AppendSessionError::Aborted(_)), "B: {eb:?}");
    assert!(!ea.is_retryable() && !ea.has_no_side_effects());
    assert!(
        ea.to_string().contains("append session aborted") && !ea.to_string().contains("dropped"),
        "expected explicit abort message, got: {ea}"
    );
    assert!(
        matches!(
            ec,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
        ),
        "C (unsent): {ec:?}"
    );
    assert!(ec.has_no_side_effects());
    assert!(
        matches!(eclose, AppendSessionError::Aborted(_)),
        "close: {eclose:?}"
    );
    let post_submit = session.submit(sample_append_input()).await.unwrap_err();
    assert!(
        matches!(
            post_submit,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
        ),
        "post-abort submit: {post_submit:?}"
    );
    session.abort();
    assert!(matches!(
        session.close().await.unwrap_err(),
        AppendSessionError::Aborted(_)
    ));

    // 3. AppendSession::abort() after a clean close() is a no-op.
    let closed_session = idle_stream
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let ack = submit_and_ack(&closed_session, sample_append_input()).await;
    assert_eq!(ack.end.seq_num, 1);
    closed_session.close().await.unwrap();
    closed_session.abort();
    closed_session
        .close()
        .await
        .expect("abort() after clean close() must be a no-op");

    // 4. Producer::abort() when idle closes cleanly without sending any request.
    let prod_idle_server = auto_ack_s2s_server().await;
    let prod_idle_stream = prod_idle_server.stream(no_retry_config());
    let idle_prod = prod_idle_stream.producer(ProducerConfig::new()).unwrap();
    idle_prod.abort();
    idle_prod
        .close()
        .await
        .expect("A8c: aborting an idle Producer must close cleanly");
    assert_eq!(prod_idle_server.request_count(), 0);
    let err = idle_prod
        .submit(AppendRecord::new("after-idle-abort").unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AppendSessionError::SessionClosed(ref c) if c.failure().is_none()),
        "A4c/E6: {err:?}"
    );

    // 5. Producer::abort() with only a lingering partial batch (owned session still idle): close()
    //    -> AbortedError ("producer aborted"), lingering ticket & subsequent submit() ->
    //    SessionClosedError { failure: Some(Aborted) }.
    let partial_prod = prod_idle_stream
        .producer(ProducerConfig::new().with_linger(Duration::from_secs(60)))
        .unwrap();
    let lingering = partial_prod
        .submit(AppendRecord::new("lingering").unwrap())
        .await
        .unwrap();
    partial_prod.abort();
    let close_err = partial_prod.close().await.unwrap_err();
    assert!(matches!(close_err, AppendSessionError::Aborted(_)));
    assert!(
        close_err.to_string().contains("producer aborted")
            && !close_err.to_string().contains("dropped"),
        "expected explicit producer abort message, got: {close_err}"
    );
    let linger_err = lingering.await.unwrap_err();
    assert!(
        matches!(
            linger_err,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
        ),
        "lingering ticket: {linger_err:?}"
    );
    let post_err = partial_prod
        .submit(AppendRecord::new("after").unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(
            post_err,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
        ),
        "post-abort producer submit: {post_err:?}"
    );
    assert_eq!(prod_idle_server.request_count(), 0);

    // 6. Producer::abort() with an in-flight batch (received on server, ack held) + a lingering
    //    partial batch + a waiting reserve():
    //    - in-flight record -> AbortedError
    //    - lingering record -> SessionClosedError { failure: Some(Aborted) }
    //    - waiting reserve() & subsequent submit() -> SessionClosedError { failure: Some(Aborted) }
    //    - close() -> AbortedError
    let batch1_seen = Arc::new(tokio::sync::Notify::new());
    let prod_gate = Arc::new(tokio::sync::Notify::new());
    let prod_server = gated_ack_s2s_server(prod_gate, Some(batch1_seen.clone())).await;
    let prod = Arc::new(
        prod_server
            .stream(no_retry_config())
            .producer(
                ProducerConfig::new()
                    .with_max_unacked_bytes(1024 * 1024)
                    .with_max_batch_bytes(1024 * 1024)
                    .with_linger(Duration::from_secs(60)),
            )
            .unwrap(),
    );
    let t_inflight = prod
        .submit(AppendRecord::new(vec![b'a'; 400 * 1024]).unwrap())
        .await
        .unwrap();
    let flush_task = tokio::spawn({
        let prod = prod.clone();
        async move { prod.flush().await }
    });
    batch1_seen.notified().await;

    let t_partial = prod
        .submit(AppendRecord::new(vec![b'b'; 400 * 1024]).unwrap())
        .await
        .unwrap();
    let mut prod_waiting_reserve = Box::pin(prod.reserve(400 * 1024));
    assert!(futures_util::poll!(prod_waiting_reserve.as_mut()).is_pending());

    prod.abort();

    let wait_err = tokio::time::timeout(Duration::from_secs(1), prod_waiting_reserve)
        .await
        .expect("A4c/A8c: waiting producer reserve must wake immediately on abort")
        .err()
        .unwrap();
    assert!(
        matches!(
            wait_err,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
        ),
        "waiting producer reserve: {wait_err:?}"
    );

    let inflight_err = t_inflight.await.unwrap_err();
    let partial_err = t_partial.await.unwrap_err();
    let flush_err = flush_task.await.unwrap().unwrap_err();
    let close_err = prod.close().await.unwrap_err();
    assert!(
        matches!(inflight_err, AppendSessionError::Aborted(_)),
        "in-flight record: {inflight_err:?}"
    );
    assert!(
        inflight_err.to_string().contains("producer aborted")
            && !inflight_err.to_string().contains("dropped"),
        "expected explicit producer abort message, got: {inflight_err}"
    );
    assert!(
        matches!(
            partial_err,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
        ),
        "lingering partial record: {partial_err:?}"
    );
    assert!(
        matches!(flush_err, AppendSessionError::Aborted(_)),
        "flush: {flush_err:?}"
    );
    assert!(
        matches!(close_err, AppendSessionError::Aborted(_)),
        "close: {close_err:?}"
    );

    // 7. Producer::abort() after clean close() is a no-op.
    let closed_prod = prod_idle_stream.producer(ProducerConfig::new()).unwrap();
    let t_ok = closed_prod
        .submit(AppendRecord::new("ok").unwrap())
        .await
        .unwrap();
    closed_prod.close().await.unwrap();
    assert_eq!(t_ok.await.unwrap().seq_num, 0);
    closed_prod.abort();
    closed_prod
        .close()
        .await
        .expect("Producer::abort() after clean close() must be a no-op");
}

// spec: r1 A9, A9a, A9b, A9c, A9d, A9e
#[tokio::test]
async fn producer_and_append_session_progress_accessors() {
    use std::sync::atomic::AtomicBool;

    use s2_api::v1::stream::{proto::AppendInput as ProtoAppendInput, s2s::SessionMessage};

    // 1. Producer: submit -> flush -> single ack -> terminal failure -> abort.
    let fail_next = Arc::new(AtomicBool::new(false));
    let hold_acks = Arc::new(AtomicBool::new(false));
    let hold_gate = Arc::new(tokio::sync::Notify::new());
    let seen_frame = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let fail_next = fail_next.clone();
        let hold_acks = hold_acks.clone();
        let hold_gate = hold_gate.clone();
        let seen_frame = seen_frame.clone();
        move |_conn_id, req, respond| {
            let fail_next = fail_next.clone();
            let hold_acks = hold_acks.clone();
            let hold_gate = hold_gate.clone();
            let seen_frame = seen_frame.clone();
            async move {
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut next_seq = 0u64;
                while let Some(msg) = read_one_s2s_frame(&mut body, &mut buf, true).await {
                    let count = match msg {
                        SessionMessage::Regular(r) => r
                            .try_into_proto::<ProtoAppendInput>()
                            .expect("valid append input")
                            .records
                            .len() as u64,
                        SessionMessage::Terminal(_) => break,
                    };
                    seen_frame.notify_waiters();
                    if hold_acks.load(Ordering::SeqCst) {
                        hold_gate.notified().await;
                    }
                    if fail_next.load(Ordering::SeqCst) {
                        s2s.send_terminal(412, br#"{"fencing_token_mismatch":"other"}"#);
                        return;
                    }
                    let start = next_seq;
                    next_seq += count;
                    s2s.send_ack(start, next_seq, false, false);
                }
            }
        }
    })
    .await;

    let stream = server.stream(no_retry_config());
    let prod = stream
        .producer(ProducerConfig::new().with_linger(Duration::from_secs(10)))
        .unwrap();
    assert!(prod.is_open());
    assert_eq!(prod.unacked_bytes(), 0);
    assert_eq!(prod.unacked_records(), 0);
    assert_eq!(prod.acked_records(), 0);
    assert_eq!(prod.last_ack(), None);

    let r1 = AppendRecord::new("alpha").unwrap();
    let r2 = AppendRecord::new("beta-2").unwrap();
    let expected_bytes = r1.metered_bytes() + r2.metered_bytes();

    let t1 = prod.submit(r1).await.unwrap();
    let t2 = prod.submit(r2).await.unwrap();
    assert!(prod.is_open());
    assert_eq!(prod.unacked_bytes(), expected_bytes);
    assert_eq!(prod.unacked_records(), 2);
    assert_eq!(prod.acked_records(), 0);
    assert_eq!(prod.last_ack(), None);

    prod.flush().await.unwrap();
    assert!(prod.is_open());
    assert_eq!(prod.unacked_bytes(), 0);
    assert_eq!(prod.unacked_records(), 0);
    assert_eq!(prod.acked_records(), 2);
    let ack1 = t1.await.unwrap();
    assert_eq!(ack1.seq_num, 0);
    assert_eq!(t2.await.unwrap().seq_num, 1);
    assert_eq!(prod.last_ack(), Some(ack1.batch));

    // Single record acked via concurrent flush/ticket completes promptly without waiting out the
    // 10s linger and updates counters before ticket resolves.
    let r3 = AppendRecord::new("gamma").unwrap();
    let t3 = prod.submit(r3).await.unwrap();
    assert_eq!(prod.unacked_records(), 1);
    let (flush_res, ticket_res) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(prod.flush(), t3)
    })
    .await
    .expect("concurrent flush() must complete well below 10s linger");
    flush_res.unwrap();
    let ack3 = ticket_res.unwrap();
    assert_eq!(ack3.seq_num, 2);
    assert_eq!(prod.unacked_bytes(), 0);
    assert_eq!(prod.unacked_records(), 0);
    assert_eq!(prod.acked_records(), 3);

    // Terminal failure settles unacked_bytes and unacked_records back to 0 without advancing
    // acked_records.
    fail_next.store(true, Ordering::SeqCst);
    let t_fail1 = prod
        .submit(AppendRecord::new("fail-1").unwrap())
        .await
        .unwrap();
    let t_fail2 = prod
        .submit(AppendRecord::new("fail-2").unwrap())
        .await
        .unwrap();
    assert_eq!(prod.unacked_records(), 2);
    assert!(prod.flush().await.is_err());
    assert!(t_fail1.await.is_err());
    assert!(t_fail2.await.is_err());
    assert!(prod.close().await.is_err());
    assert_eq!(prod.unacked_bytes(), 0);
    assert_eq!(prod.unacked_records(), 0);
    assert_eq!(prod.acked_records(), 3);

    // Abort on Producer with both in-flight and lingering records drops counters to 0.
    fail_next.store(false, Ordering::SeqCst);
    hold_acks.store(true, Ordering::SeqCst);
    let prod2 = stream
        .producer(ProducerConfig::new().with_linger(Duration::from_secs(10)))
        .unwrap();
    let ta1 = prod2
        .submit(AppendRecord::new("inflight").unwrap())
        .await
        .unwrap();
    let _flush_task = tokio::spawn({
        // Flush first record so it is in flight on the session.
        let seen = seen_frame.clone();
        async move { seen.notified().await }
    });
    let flush_wait = prod2.flush();
    tokio::pin!(flush_wait);
    let mut flushed_sent = false;
    tokio::select! {
        _ = &mut flush_wait => { flushed_sent = true; }
        _ = seen_frame.notified() => {}
    }
    assert!(!flushed_sent);
    let ta2 = prod2
        .submit(AppendRecord::new("lingering").unwrap())
        .await
        .unwrap();
    assert_eq!(prod2.unacked_records(), 2);
    assert!(prod2.unacked_bytes() > 0);
    prod2.abort();
    assert!(prod2.close().await.is_err());
    assert!(ta1.await.is_err());
    assert!(ta2.await.is_err());
    assert_eq!(prod2.unacked_bytes(), 0);
    assert_eq!(prod2.unacked_records(), 0);
    assert_eq!(prod2.acked_records(), 0);
    hold_gate.notify_waiters();

    // 2. AppendSession: submit -> ack -> terminal failure -> abort.
    hold_acks.store(true, Ordering::SeqCst);
    let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
    assert!(sess.is_open());
    assert_eq!(sess.unacked_bytes(), 0);
    assert_eq!(sess.unacked_batches(), 0);
    assert_eq!(sess.acked_batches(), 0);
    assert_eq!(sess.last_ack(), None);

    let b1 = AppendInput::new(
        AppendRecordBatch::try_from_iter([AppendRecord::new("batch-1").unwrap()]).unwrap(),
    );
    let b2 = AppendInput::new(
        AppendRecordBatch::try_from_iter([AppendRecord::new("batch-2-longer").unwrap()]).unwrap(),
    );
    let b1_bytes = b1.metered_bytes();
    let b2_bytes = b2.metered_bytes();

    let st1 = sess.submit(b1).await.unwrap();
    let st2 = sess.submit(b2).await.unwrap();
    assert_eq!(sess.unacked_batches(), 2);
    assert_eq!(sess.unacked_bytes(), b1_bytes + b2_bytes);

    // Release ack for batch 1 only, then batch 2.
    hold_acks.store(false, Ordering::SeqCst);
    hold_gate.notify_waiters();
    let _ = st1.await.unwrap();
    let ack2 = st2.await.unwrap();
    assert!(sess.is_open());
    assert_eq!(sess.unacked_batches(), 0);
    assert_eq!(sess.unacked_bytes(), 0);
    assert_eq!(sess.acked_batches(), 2);
    assert_eq!(sess.last_ack(), Some(ack2.clone()));

    // Terminal failure on AppendSession settles counters to 0 while retaining acked_batches and
    // last_ack.
    fail_next.store(true, Ordering::SeqCst);
    let sf1 = sess
        .submit(AppendRecord::new("sess-fail-1").unwrap())
        .await
        .unwrap();
    let sf2 = sess
        .submit(AppendRecord::new("sess-fail-2").unwrap())
        .await
        .unwrap();
    assert!(sess.close().await.is_err());
    assert!(sf1.await.is_err());
    assert!(sf2.await.is_err());
    assert!(!sess.is_open());
    assert_eq!(sess.unacked_batches(), 0);
    assert_eq!(sess.unacked_bytes(), 0);
    assert_eq!(sess.acked_batches(), 2);
    assert_eq!(sess.last_ack(), Some(ack2));

    // Abort on AppendSession settles counters to 0.
    fail_next.store(false, Ordering::SeqCst);
    hold_acks.store(true, Ordering::SeqCst);
    let sess2 = stream.append_session(AppendSessionConfig::new()).unwrap();
    let sa1 = sess2
        .submit(AppendRecord::new("sess-abort-1").unwrap())
        .await
        .unwrap();
    let sa2 = sess2
        .submit(AppendRecord::new("sess-abort-2").unwrap())
        .await
        .unwrap();
    assert_eq!(sess2.unacked_batches(), 2);
    assert!(sess2.unacked_bytes() > 0);
    sess2.abort();
    assert!(sess2.close().await.is_err());
    assert!(sa1.await.is_err());
    assert!(sa2.await.is_err());
    assert_eq!(sess2.unacked_batches(), 0);
    assert_eq!(sess2.unacked_bytes(), 0);
    hold_gate.notify_waiters();
}

// spec: r1 A1, A6, A8b, A9, T9
#[tokio::test]
async fn regression_unsent_batch_cannot_be_acked_and_producer_wakes_on_session_failure() {
    // 1. A1/A6: While batch 1 is flow-control blocked so batch 2 stays buffered in the local body
    //    channel (`batches_started == 1`), an unsolicited 2nd ack MUST fail with ProtocolError
    //    rather than settling unsent batch 2 as durable.
    let extra_ack_server = MockH2Server::start(|_conn_id, _req, respond| async move {
        // Deliberately never read `req` so H2 stream flow control stalls batch 1 after the initial
        // 64 KiB window and keeps batch 2 unstarted in the local body channel.
        if let Some(mut s2s) = S2sResponder::open(respond) {
            // Wait briefly for batch 1 to start sending and batch 2 to enter the local channel.
            tokio::time::sleep(Duration::from_millis(50)).await;
            s2s.send_ack(0, 1, false, false);
            s2s.send_ack(1, 2, false, false);
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    })
    .await;

    let sess = extra_ack_server
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let big_payload = vec![b'a'; 256 * 1024];
    let t1 = sess
        .submit(AppendRecord::new(big_payload.clone()).unwrap())
        .await
        .unwrap();
    let t2 = sess
        .submit(AppendRecord::new(big_payload).unwrap())
        .await
        .unwrap();
    // Batch 1 started sending, so its ack settles cleanly; batch 2 was never started, so the extra
    // ack must trigger ProtocolError rather than reporting durable success for batch 2.
    assert_eq!(t1.await.unwrap().start.seq_num, 0);
    let err2 = tokio::time::timeout(Duration::from_secs(2), t2)
        .await
        .expect("extra ack must fail promptly")
        .expect_err("unsent batch 2 must NOT be settled as durable");
    assert!(
        matches!(
            err2,
            AppendSessionError::Protocol(_) | AppendSessionError::SessionClosed(_)
        ),
        "expected ProtocolError or SessionClosedError wrapping ProtocolError for unsent batch 2, got {err2:?}"
    );
    let close_err = sess.close().await.unwrap_err();
    assert!(
        matches!(close_err, AppendSessionError::Protocol(_)),
        "expected session failure to be ProtocolError, got {close_err:?}"
    );

    // 2. T9 Row 1 + A8b/A9: On an idle open owned session while Producer holds a lingering record,
    //    a non-decode terminal error (e.g. 403) closes only the idle attempt without failing the
    //    Producer, whereas a decode/protocol error (`ProtocolError`) fails the owned session and
    //    immediately wakes and settles the Producer without waiting out the 10s linger.
    let fail_gate = Arc::new(tokio::sync::Notify::new());
    let attempt_num = Arc::new(AtomicUsize::new(0));
    let perm_err_server = MockH2Server::start({
        let fail_gate = fail_gate.clone();
        let attempt_num = attempt_num.clone();
        move |_conn_id, req, respond| {
            let fail_gate = fail_gate.clone();
            let attempt_num = attempt_num.clone();
            async move {
                let n = attempt_num.fetch_add(1, Ordering::SeqCst);
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                if read_one_s2s_frame(&mut body, &mut buf, true)
                    .await
                    .is_some()
                {
                    s2s.send_ack(n as u64, (n + 1) as u64, false, false);
                }
                fail_gate.notified().await;
                if n == 0 {
                    // Attempt 1 (idle): non-decode 403 is ignored per T9 Row 1.
                    s2s.send_terminal(403, br#"{"code":"permission_denied","message":"revoked"}"#);
                } else {
                    // Attempt 2 (idle): undecodable regular frame fails immediately with
                    // ProtocolError.
                    s2s.send_regular(&[0xff, 0xff], false, false);
                    let _ = s2s.wait_reset().await;
                }
            }
        }
    })
    .await;

    let prod = perm_err_server
        .stream(no_retry_config())
        .producer(ProducerConfig::new().with_linger(Duration::from_secs(10)))
        .unwrap();
    let p1 = prod
        .submit(AppendRecord::new("first").unwrap())
        .await
        .unwrap();
    prod.flush().await.unwrap();
    assert_eq!(p1.await.unwrap().seq_num, 0);

    // 2a. Idle 403 on owned session closes only the idle attempt; lingering record flushes cleanly
    //     on a lazily reopened attempt (`T9` Row 1, `A3`).
    let p2 = prod
        .submit(AppendRecord::new("survives-idle-403").unwrap())
        .await
        .unwrap();
    assert_eq!(prod.unacked_records(), 1);
    fail_gate.notify_one();
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(prod.is_open());
    prod.flush().await.unwrap();
    assert_eq!(p2.await.unwrap().seq_num, 1);

    // 2b. Idle malformed frame (`ProtocolError`) on owned session propagates immediately to a
    //     lingering Producer record without waiting out the 10s linger (`A8b`, `A9`, `T9`).
    let p3 = prod
        .submit(AppendRecord::new("lingering").unwrap())
        .await
        .unwrap();
    assert_eq!(prod.unacked_records(), 1);
    fail_gate.notify_one();

    let p3_err = tokio::time::timeout(Duration::from_secs(2), p3)
        .await
        .expect("producer must wake immediately on owned session failure without waiting out 10s linger")
        .unwrap_err();
    assert!(
        matches!(
            p3_err,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::Protocol(_)))
        ),
        "lingering record must fail with SessionClosedError(ProtocolError), got {p3_err:?}"
    );
    assert!(!prod.is_open());
    assert_eq!(prod.unacked_records(), 0);
    assert_eq!(prod.unacked_bytes(), 0);
    assert_eq!(prod.acked_records(), 2);
    let prod_close_err = prod.close().await.unwrap_err();
    assert!(
        matches!(prod_close_err, AppendSessionError::Protocol(_)),
        "producer close must surface ProtocolError, got {prod_close_err:?}"
    );
}

// spec: r1 A3, C13c, T10
#[tokio::test]
async fn spec_a3_c13c_idle_append_request_closes_after_90s_and_reopens_lazily() {
    let seen_attempts = Arc::new(Mutex::new(Vec::<String>::new()));
    let first_req_closed = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let seen_attempts = seen_attempts.clone();
        let first_req_closed = first_req_closed.clone();
        move |_conn_id, req, respond| {
            let seen_attempts = seen_attempts.clone();
            let first_req_closed = first_req_closed.clone();
            async move {
                let hdr = header_str(&req, "s2-attempt").unwrap_or("").to_owned();
                let idx = {
                    let mut g = seen_attempts.lock().unwrap();
                    g.push(hdr);
                    g.len()
                };
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                while read_append_input(&mut body, &mut buf).await.is_some() {
                    let seq = (idx - 1) as u64;
                    s2s.send_ack(seq, seq + 1, false, false);
                }
                if idx == 1 {
                    let _ = s2s.wait_reset().await;
                    first_req_closed.notify_one();
                }
            }
        }
    })
    .await;

    let sess = server
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();

    let ack1 = sess
        .submit(sample_append_input())
        .await
        .unwrap()
        .await
        .unwrap();
    assert_eq!(ack1.start.seq_num, 0);
    assert!(sess.is_open());

    // Advance virtual time to the 90 s idle append request timeout (`A3`, `C13c`).
    advance_virtual_time(Duration::from_secs(90)).await;
    tokio::time::timeout(Duration::from_secs(2), first_req_closed.notified())
        .await
        .expect("idle active append request must close after 90 s");
    assert!(sess.is_open());
    assert_eq!(sess.acked_batches(), 1);
    assert_eq!(sess.last_ack(), Some(ack1));

    // Next batch lazily reopens a new request with `s2-attempt: 1`.
    let ack2 = sess
        .submit(sample_append_input())
        .await
        .unwrap()
        .await
        .unwrap();
    assert_eq!(ack2.start.seq_num, 1);
    assert_eq!(sess.acked_batches(), 2);
    assert_eq!(*seen_attempts.lock().unwrap(), vec!["1", "1"]);
    sess.close().await.unwrap();
}

// spec: r1 A4, A8a, A8c, A9, A9a, A9e
#[tokio::test]
async fn spec_a8_a9_held_permits_zero_unacked_bytes_on_close_and_do_not_keep_session_open() {
    let server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        while read_append_input(&mut body, &mut buf).await.is_some() {
            // Leave unacked so drop-aborts tests observe AbortedError immediately.
            std::future::pending::<()>().await;
        }
        let _ = s2s.wait_reset().await;
    })
    .await;
    let stream = server.stream(no_retry_config());

    // 1. AppendSession: close() never waits for unsubmitted permits, zeroes unacked_bytes
    //    immediately, rejects permit.submit() with SessionClosedError, and makes drop a no-op.
    {
        let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
        let p1 = sess.reserve(1024).await.unwrap();
        let p2 = sess.reserve(2048).await.unwrap();
        assert!(sess.is_open());
        assert_eq!(sess.unacked_bytes(), 3072);
        assert_eq!(sess.unacked_batches(), 0);

        tokio::time::timeout(Duration::from_secs(1), sess.close())
            .await
            .expect("close must not wait on held permits")
            .unwrap();
        assert!(!sess.is_open());
        assert_eq!(sess.unacked_bytes(), 0);
        assert_eq!(sess.unacked_batches(), 0);

        let err = p1.submit(sample_append_input()).unwrap_err();
        assert!(
            matches!(err, AppendSessionError::SessionClosed(ref c) if c.failure().is_none()),
            "expected clean SessionClosedError, got {err:?}"
        );
        drop(p2);
        assert_eq!(sess.unacked_bytes(), 0);
    }

    // 2. Producer: identical permit behavior on close().
    {
        let prod = stream.producer(ProducerConfig::new()).unwrap();
        let p1 = prod.reserve(512).await.unwrap();
        let p2 = prod.reserve(1024).await.unwrap();
        assert!(prod.is_open());
        assert_eq!(prod.unacked_bytes(), 1536);
        assert_eq!(prod.unacked_records(), 0);

        tokio::time::timeout(Duration::from_secs(1), prod.close())
            .await
            .expect("close must not wait on held permits")
            .unwrap();
        assert!(!prod.is_open());
        assert_eq!(prod.unacked_bytes(), 0);
        assert_eq!(prod.unacked_records(), 0);

        let err = p1.submit(AppendRecord::new("hi").unwrap()).unwrap_err();
        assert!(
            matches!(err, AppendSessionError::SessionClosed(ref c) if c.failure().is_none()),
            "expected clean SessionClosedError, got {err:?}"
        );
        drop(p2);
        assert_eq!(prod.unacked_bytes(), 0);
    }

    // 3. Languages (Ending a session): permits and tickets do NOT keep AppendSession or Producer
    //    open when the handle is dropped.
    {
        let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
        let held_permit = sess.reserve(64).await.unwrap();
        let ticket = sess.submit(sample_append_input()).await.unwrap();
        drop(sess);

        let err = tokio::time::timeout(Duration::from_secs(2), ticket)
            .await
            .expect("dropping session must abort even while permit and ticket are alive")
            .unwrap_err();
        assert!(
            matches!(
                err,
                AppendSessionError::Aborted(_) | AppendSessionError::SessionClosed(_)
            ),
            "expected abort/closed error on drop, got {err:?}"
        );
        let permit_err = held_permit.submit(sample_append_input()).unwrap_err();
        assert!(
            matches!(permit_err, AppendSessionError::SessionClosed(_)),
            "permit after session drop must fail with SessionClosedError, got {permit_err:?}"
        );
    }

    {
        let prod = stream
            .producer(ProducerConfig::new().with_linger(Duration::from_secs(60)))
            .unwrap();
        let held_permit = prod.reserve(64).await.unwrap();
        let ticket = prod.submit(AppendRecord::new("x").unwrap()).await.unwrap();
        drop(prod);

        let err = tokio::time::timeout(Duration::from_secs(2), ticket)
            .await
            .expect("dropping producer must abort even while permit and ticket are alive")
            .unwrap_err();
        assert!(
            matches!(
                err,
                AppendSessionError::SessionClosed(ref c)
                    if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
            ),
            "lingering record on producer drop must fail with SessionClosed(Aborted), got {err:?}"
        );
        let permit_err = held_permit
            .submit(AppendRecord::new("y").unwrap())
            .unwrap_err();
        assert!(
            matches!(permit_err, AppendSessionError::SessionClosed(_)),
            "permit after producer drop must fail with SessionClosedError, got {permit_err:?}"
        );
    }
}

// spec: r1 A2, A4a, A4c, A5
#[tokio::test]
async fn spec_a2_a4a_a5_producer_overflow_checked_at_acceptance_after_closed_and_unblocks_waiters()
{
    let allow_ack = Arc::new(tokio::sync::Notify::new());
    let first_seen = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let allow_ack = allow_ack.clone();
        let first_seen = first_seen.clone();
        move |_conn_id, req, respond| {
            let allow_ack = allow_ack.clone();
            let first_seen = first_seen.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if let Some(input) = read_append_input(&mut body, &mut buf).await {
                    let start = input.match_seq_num.unwrap();
                    let end = start + input.records.len() as u64;
                    first_seen.notify_one();
                    allow_ack.notified().await;
                    s2s.send_ack(start, end, false, false);
                }
                let _ = s2s.wait_reset().await;
            }
        }
    })
    .await;

    let prod = server
        .stream(no_retry_config())
        .producer(
            ProducerConfig::new()
                .with_max_unacked_bytes(1024 * 1024)
                .with_max_batch_bytes(1024 * 1024)
                .with_linger(Duration::from_secs(60))
                .with_match_seq_num(u64::MAX - 1),
        )
        .unwrap();

    // r0 reaches end == u64::MAX so A5 cuts and submits it immediately.
    let t0 = prod
        .submit(AppendRecord::new(vec![b'a'; 600 * 1024]).unwrap())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), first_seen.notified())
        .await
        .expect("r0 must cut immediately on end == u64::MAX");

    // r1 (600 KiB) and r2 (200 KiB) wait in FIFO order for capacity.
    let mut sub1 = Box::pin(prod.submit(AppendRecord::new(vec![b'b'; 600 * 1024]).unwrap()));
    assert!(futures_util::poll!(sub1.as_mut()).is_pending());
    let mut sub2 = Box::pin(prod.submit(AppendRecord::new(vec![b'c'; 200 * 1024]).unwrap()));
    assert!(futures_util::poll!(sub2.as_mut()).is_pending());

    // Ack r0: r1 wakes, fails A5 sequence-number overflow at acceptance, releases permit -> r2
    // immediately wakes and also fails A5 without closing the producer!
    allow_ack.notify_one();
    assert_eq!(t0.await.unwrap().seq_num, u64::MAX - 1);
    assert!(matches!(
        sub1.await.unwrap_err(),
        AppendSessionError::Validation(_)
    ));
    assert!(matches!(
        sub2.await.unwrap_err(),
        AppendSessionError::Validation(_)
    ));
    assert!(prod.is_open());
    assert_eq!(prod.unacked_bytes(), 0);
    assert_eq!(prod.acked_records(), 1);

    // Close producer -> now closed check takes precedence over stateful A5 overflow (`A2`, `A4c`)!
    prod.close().await.unwrap();
    let err_closed = prod
        .submit(AppendRecord::new("valid-size").unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(err_closed, AppendSessionError::SessionClosed(ref c) if c.failure().is_none()),
        "closed check must precede stateful A5 overflow on Producer, got {err_closed:?}"
    );

    // Stateless A2 validation (record > max_batch_bytes) still precedes closed check (`A2`)!
    let prod_small = server
        .stream(no_retry_config())
        .producer(ProducerConfig::new().with_max_batch_bytes(32))
        .unwrap();
    prod_small.close().await.unwrap();
    let err_stateless = prod_small
        .submit(AppendRecord::new(vec![b'z'; 64]).unwrap())
        .await
        .unwrap_err();
    assert!(
        matches!(err_stateless, AppendSessionError::Validation(_)),
        "stateless A2 must precede closed check on Producer, got {err_stateless:?}"
    );
}

// spec: r1 A7, T8
#[tokio::test]
async fn spec_a7_append_session_flush_cancel_safe_and_excludes_held_permits() {
    let allow_ack = Arc::new(tokio::sync::Notify::new());
    let server = gated_ack_s2s_server(allow_ack.clone(), None).await;
    let sess = server
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();

    // Unsubmitted held permit must NOT block flush().
    let held = sess.reserve(128).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), sess.flush())
        .await
        .expect("empty flush must not wait on unsubmitted permit")
        .unwrap();

    let t1 = sess.submit(sample_append_input()).await.unwrap();
    let mut canceled_flush = Box::pin(sess.flush());
    assert!(futures_util::poll!(canceled_flush.as_mut()).is_pending());
    // Dropping flush() cancels only the wait; session stays open and batch continues draining.
    drop(canceled_flush);
    assert!(sess.is_open());

    let mut second_flush = Box::pin(sess.flush());
    assert!(futures_util::poll!(second_flush.as_mut()).is_pending());
    allow_ack.notify_one();
    second_flush.await.unwrap();
    assert_eq!(t1.await.unwrap().end.seq_num, 1);
    assert_eq!(sess.acked_batches(), 1);

    drop(held);
    sess.close().await.unwrap();
}

// spec: r1 C2
#[test]
fn spec_c2_public_config_validate_methods() {
    use s2_sdk::{
        batching::BatcherConfig,
        types::{Http2Config, S2Config},
    };

    assert!(S2Config::new("token").validate().is_ok());
    assert!(S2Config::new("").validate().is_err());
    assert!(
        S2Config::new("token")
            .with_request_timeout(Duration::ZERO)
            .validate()
            .is_err()
    );

    assert!(RetryConfig::new().validate().is_ok());
    assert!(RetryConfig::new().with_max_attempts(0).validate().is_err());
    assert!(
        RetryConfig::new()
            .with_min_base_delay(Duration::from_secs(2))
            .with_max_base_delay(Duration::from_secs(1))
            .validate()
            .is_err()
    );

    assert!(Http2Config::new().validate().is_ok());
    assert!(
        Http2Config::new()
            .with_max_concurrent_requests(0)
            .validate()
            .is_err()
    );

    assert!(AppendSessionConfig::new().validate().is_ok());
    assert!(
        AppendSessionConfig::new()
            .with_max_unacked_bytes(0)
            .validate()
            .is_err()
    );
    assert!(
        AppendSessionConfig::new()
            .with_max_unacked_batches(0)
            .validate()
            .is_err()
    );

    assert!(ProducerConfig::new().validate().is_ok());
    assert!(
        ProducerConfig::new()
            .with_max_batch_records(0)
            .validate()
            .is_err()
    );
    assert!(
        ProducerConfig::new()
            .with_max_batch_bytes(7)
            .validate()
            .is_err()
    );

    assert!(BatcherConfig::new().validate().is_ok());
    assert!(
        BatcherConfig::new()
            .with_max_batch_records(1001)
            .validate()
            .is_err()
    );
}

// spec: r1 A1, A6a, T2c, T7c
#[tokio::test]
async fn spec_a1_t2c_zero_initial_window_rejects_premature_ack_and_retries_no_side_effects() {
    // Part 1: peer advertises SETTINGS_INITIAL_WINDOW_SIZE = 0, opens 200 OK, receives 0 DATA
    // bytes, and sends a syntactically valid ack. Because the batch has not had its first byte
    // written onto HTTP/2, it is not yet `Sent`, so the ack must be rejected with ProtocolError
    // without advancing `last_ack` or `acked_batches`.
    {
        let received_bytes = Arc::new(AtomicUsize::new(0));
        let server = MockH2Server::start_with_initial_window(0, {
            let received_bytes = received_bytes.clone();
            move |_conn_id, req, respond| {
                let received_bytes = received_bytes.clone();
                async move {
                    let Some(mut s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    let mut body = req.into_body();
                    // Give the client time to attempt writing and block on 0 send capacity.
                    if let Ok(Some(Ok(chunk))) =
                        tokio::time::timeout(Duration::from_millis(40), body.data()).await
                    {
                        received_bytes.fetch_add(chunk.len(), Ordering::SeqCst);
                    }
                    s2s.send_ack(0, 1, false, false);
                    let _ = s2s.wait_reset().await;
                }
            }
        })
        .await;

        let sess = server
            .stream(no_retry_config())
            .append_session(AppendSessionConfig::new())
            .unwrap();
        let ticket = sess.submit(sample_append_input()).await.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(3), ticket)
            .await
            .expect("premature ack must fail promptly")
            .unwrap_err();
        // A6a: the batch was never `Sent` (0 bytes left the client) and ProtocolError is
        // indefinite, so the unsent batch's ticket gets SessionClosed(Some(ProtocolError)) while
        // the session closes with ProtocolError.
        assert!(
            matches!(
                err,
                AppendSessionError::SessionClosed(ref closed)
                    if matches!(closed.failure(), Some(AppendSessionError::Protocol(_)))
            ),
            "expected SessionClosed(ProtocolError) for unsent batch on premature ack, got {err:?}"
        );
        assert_eq!(received_bytes.load(Ordering::SeqCst), 0);
        assert!(!sess.is_open());
        assert_eq!(sess.acked_batches(), 0);
        assert_eq!(sess.last_ack(), None);
        assert!(matches!(
            sess.close().await,
            Err(AppendSessionError::Protocol(_))
        ));
    }

    // Part 2: timing out while blocked on zero initial send window must preserve
    // `no_side_effects = true` and retry under `AppendRetryPolicy::NoSideEffects`.
    {
        let attempts = Arc::new(AtomicUsize::new(0));
        let resets_seen = Arc::new(AtomicUsize::new(0));
        let server = MockH2Server::start_with_initial_window(0, {
            let attempts = attempts.clone();
            let resets_seen = resets_seen.clone();
            move |_conn_id, req, respond| {
                let attempts = attempts.clone();
                let resets_seen = resets_seen.clone();
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    let Some(mut s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    let _body = req.into_body();
                    if s2s.wait_reset().await.is_ok() {
                        resets_seen.fetch_add(1, Ordering::SeqCst);
                    }
                }
            }
        })
        .await;

        let retry = RetryConfig::new()
            .with_max_attempts(2)
            .with_min_base_delay(Duration::from_millis(5))
            .with_max_base_delay(Duration::from_millis(10))
            .with_append_retry_policy(AppendRetryPolicy::NoSideEffects);
        let stream = server.stream_with(|cfg| {
            cfg.with_retry(retry)
                .with_request_timeout(Duration::from_millis(120))
        });
        let sess = stream.append_session(AppendSessionConfig::new()).unwrap();

        let ticket = sess.submit(sample_append_input()).await.unwrap();
        let err = tokio::time::timeout(Duration::from_secs(5), ticket)
            .await
            .expect("zero-window timeout must settle")
            .unwrap_err();
        // A6a + T2c: zero bytes left the client, so `NoSideEffects` retries attempt 2, the unsent
        // batch ticket settles as definite `SessionClosed(Timeout)`, and `close()` returns
        // `Timeout`.
        assert!(
            matches!(
                err,
                AppendSessionError::SessionClosed(ref closed)
                    if matches!(closed.failure(), Some(AppendSessionError::Timeout(_)))
            ),
            "expected SessionClosed(Timeout) for unsent zero-window batch, got {err:?}"
        );
        assert!(
            err.has_no_side_effects(),
            "SessionClosedError for unsent batch must report has_no_side_effects == true, got {err:?}"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            2,
            "NoSideEffects policy must retry when zero bytes left the client"
        );
        tokio::time::timeout(Duration::from_secs(2), async {
            while resets_seen.load(Ordering::SeqCst) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("both timed-out zero-window attempts must send RST_STREAM");
        assert!(matches!(
            sess.close().await,
            Err(AppendSessionError::Timeout(_))
        ));
    }
}

// spec: r1 T7c
#[tokio::test]
async fn spec_t7c_slow_window_updates_advance_upload_watchdog_and_stall_times_out() {
    // Part 1: 5 KiB batch over a 1024-byte initial window advancing 1024 bytes every 80 ms
    // (total upload ~400 ms > 220 ms request_timeout) must NOT time out and must ack cleanly.
    {
        let chunks_received = Arc::new(AtomicUsize::new(0));
        let server = MockH2Server::start_with_initial_window(1024, {
            let chunks_received = chunks_received.clone();
            move |_conn_id, req, respond| {
                let chunks_received = chunks_received.clone();
                async move {
                    let Some(mut s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    let mut body = req.into_body();
                    let mut buf = BytesMut::new();
                    let mut decoder = s2_api::v1::stream::s2s::FrameDecoder;
                    loop {
                        if let Ok(Some(s2_api::v1::stream::s2s::SessionMessage::Regular(_))) =
                            tokio_util::codec::Decoder::decode(&mut decoder, &mut buf)
                        {
                            // Wait < request_timeout after final chunk arrives before acking.
                            tokio::time::sleep(Duration::from_millis(80)).await;
                            s2s.send_ack(0, 1, false, false);
                            break;
                        }
                        match body.data().await {
                            Some(Ok(chunk)) => {
                                chunks_received.fetch_add(1, Ordering::SeqCst);
                                let len = chunk.len();
                                buf.extend_from_slice(&chunk);
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                let _ = body.flow_control().release_capacity(len);
                            }
                            _ => break,
                        }
                    }
                    let _ = s2s.wait_reset().await;
                }
            }
        })
        .await;

        let sess = server
            .stream_with(|cfg| {
                cfg.with_retry(no_retry_config())
                    .with_request_timeout(Duration::from_millis(220))
            })
            .append_session(AppendSessionConfig::new())
            .unwrap();

        let ack = tokio::time::timeout(
            Duration::from_secs(5),
            sess.submit(sized_append_input(5 * 1024)).await.unwrap(),
        )
        .await
        .expect("slowly progressing upload must finish")
        .expect("upload with steady window progress must succeed");
        assert_eq!(ack.end.seq_num, 1);
        assert!(
            chunks_received.load(Ordering::SeqCst) >= 5,
            "expected >= 5 flow-controlled chunks, got {}",
            chunks_received.load(Ordering::SeqCst)
        );
        sess.close().await.unwrap();
    }

    // Part 2: stalling flow control after the first 1024-byte chunk must time out with an
    // indefinite RequestTimeout (`has_no_side_effects() == false`).
    {
        let server =
            MockH2Server::start_with_initial_window(1024, |_conn_id, req, respond| async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                // Receive first chunk and intentionally never release capacity.
                let _ = body.data().await;
                let _ = s2s.wait_reset().await;
            })
            .await;

        let sess = server
            .stream_with(|cfg| {
                cfg.with_retry(no_retry_config())
                    .with_request_timeout(Duration::from_millis(150))
            })
            .append_session(AppendSessionConfig::new())
            .unwrap();

        let err = tokio::time::timeout(
            Duration::from_secs(3),
            sess.submit(sized_append_input(5 * 1024)).await.unwrap(),
        )
        .await
        .expect("stalled upload must time out")
        .unwrap_err();
        assert!(
            matches!(err, AppendSessionError::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
        assert!(
            !err.has_no_side_effects(),
            "partially uploaded batch timeout must be indefinite, got {err:?}"
        );
        let _ = sess.close().await;
    }
}

// spec: r1 T10, C13a
#[tokio::test]
async fn spec_t10_c13a_abort_resets_blocked_h2_upload_without_credit_and_preserves_sibling() {
    let append_opened = Arc::new(tokio::sync::Notify::new());
    let append_reset_seen = Arc::new(tokio::sync::Notify::new());
    let append_data_bytes = Arc::new(AtomicUsize::new(0));
    let append_conn_id = Arc::new(Mutex::new(None::<usize>));

    let tail1_seen = Arc::new(tokio::sync::Notify::new());
    let allow_tail1 = Arc::new(tokio::sync::Notify::new());
    let tail_conns = Arc::new(Mutex::new(Vec::<usize>::new()));
    let tail_counter = Arc::new(AtomicUsize::new(0));

    let server = MockH2Server::start_with_initial_window(0, {
        let append_opened = append_opened.clone();
        let append_reset_seen = append_reset_seen.clone();
        let append_data_bytes = append_data_bytes.clone();
        let append_conn_id = append_conn_id.clone();
        let tail1_seen = tail1_seen.clone();
        let allow_tail1 = allow_tail1.clone();
        let tail_conns = tail_conns.clone();
        let tail_counter = tail_counter.clone();
        move |conn_id, req, respond| {
            let append_opened = append_opened.clone();
            let append_reset_seen = append_reset_seen.clone();
            let append_data_bytes = append_data_bytes.clone();
            let append_conn_id = append_conn_id.clone();
            let tail1_seen = tail1_seen.clone();
            let allow_tail1 = allow_tail1.clone();
            let tail_conns = tail_conns.clone();
            let tail_counter = tail_counter.clone();
            async move {
                if req.method() == http::Method::POST {
                    *append_conn_id.lock().unwrap() = Some(conn_id);
                    let Some(mut s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    let mut body = req.into_body();
                    append_opened.notify_one();
                    loop {
                        tokio::select! {
                            res = s2s.wait_reset() => {
                                assert_eq!(
                                    res.expect("peer must send RST_STREAM"),
                                    h2::Reason::CANCEL
                                );
                                append_reset_seen.notify_one();
                                break;
                            }
                            chunk = body.data() => {
                                if let Some(Ok(data)) = chunk {
                                    append_data_bytes.fetch_add(data.len(), Ordering::SeqCst);
                                }
                            }
                        }
                    }
                } else {
                    tail_conns.lock().unwrap().push(conn_id);
                    let n = tail_counter.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        tail1_seen.notify_one();
                        allow_tail1.notified().await;
                        send_tail_json(respond, 200, 41, 1000);
                    } else {
                        send_tail_json(respond, 200, 42, 1000);
                    }
                }
            }
        }
    })
    .await;

    // Cap concurrency to 2 so append + tail1 occupy every slot on the shared connection.
    let stream = server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_http2(s2_sdk::types::Http2Config::new().with_max_concurrent_requests(2))
    });

    let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
    let ticket = sess.submit(sample_append_input()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), append_opened.notified())
        .await
        .expect("append stream must open");

    // Start sibling request on the same HTTP/2 connection while append upload is blocked at 0
    // window.
    let tail1_task = tokio::spawn({
        let stream = stream.clone();
        async move { stream.check_tail().await }
    });
    tokio::time::timeout(Duration::from_secs(2), tail1_seen.notified())
        .await
        .expect("sibling check_tail must reach server");

    // Abort the blocked append session without the peer ever granting send credit.
    sess.abort();
    tokio::time::timeout(Duration::from_secs(2), append_reset_seen.notified())
        .await
        .expect("abort must send RST_STREAM(CANCEL) even while upload is blocked on 0 window");
    assert_eq!(
        append_data_bytes.load(Ordering::SeqCst),
        0,
        "aborted zero-window upload must not transmit DATA bytes"
    );

    let err = ticket.await.unwrap_err();
    // A6a: batch never sent (0 DATA bytes) + indefinite AbortedError -> SessionClosed(Aborted).
    assert!(
        matches!(
            err,
            AppendSessionError::SessionClosed(ref closed)
                if matches!(closed.failure(), Some(AppendSessionError::Aborted(_)))
        ),
        "expected SessionClosed(Aborted) for unsent batch on abort, got {err:?}"
    );
    assert!(matches!(
        sess.close().await,
        Err(AppendSessionError::Aborted(_))
    ));

    // A second check_tail must succeed immediately while tail1 is still open, proving both that
    // the aborted stream released its pool permit and that the shared HTTP/2 connection is healthy.
    let tail2 = tokio::time::timeout(Duration::from_secs(2), stream.check_tail())
        .await
        .expect("aborted append must release pool permit for sibling request")
        .expect("second check_tail must succeed on shared H2 connection");
    assert_eq!(tail2.seq_num, 42);

    allow_tail1.notify_one();
    let tail1 = tokio::time::timeout(Duration::from_secs(2), tail1_task)
        .await
        .expect("tail1 task must finish")
        .unwrap()
        .expect("first sibling check_tail must stay healthy");
    assert_eq!(tail1.seq_num, 41);

    let a_conn = append_conn_id.lock().unwrap().expect("append conn id");
    assert_eq!(
        *tail_conns.lock().unwrap(),
        vec![a_conn, a_conn],
        "all streams must share the same HTTP/2 connection"
    );
}

// spec: r1 A8a, A8b, A9
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a8a_a9_multithreaded_close_returns_only_after_all_tickets_ready() {
    let ack_server = MockH2Server::start(|_conn_id, req, respond| async move {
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
    .await;
    let err_server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        if read_one_s2s_frame(&mut body, &mut buf, true)
            .await
            .is_some()
        {
            s2s.send_terminal(412, br#"{"seq_num_mismatch":99}"#);
        }
    })
    .await;

    for iter in 0..25 {
        // 1. AppendSession clean final-ack close.
        {
            let sess = Arc::new(
                ack_server
                    .stream(no_retry_config())
                    .append_session(AppendSessionConfig::new())
                    .unwrap(),
            );
            let mut ticket = sess.submit(sample_append_input()).await.unwrap();
            let close_task = tokio::spawn({
                let sess = sess.clone();
                async move { sess.close().await }
            });
            close_task.await.unwrap().unwrap();
            assert!(
                matches!(ticket.try_ack(), Some(Ok(_))),
                "iter {iter}: AppendSession clean close returned before final ticket was ready"
            );
        }

        // 2. AppendSession terminal failure close.
        {
            let sess = Arc::new(
                err_server
                    .stream(no_retry_config())
                    .append_session(AppendSessionConfig::new())
                    .unwrap(),
            );
            let mut t1 = sess.submit(sample_append_input()).await.unwrap();
            let mut t2 = sess.submit(sample_append_input()).await.unwrap();
            let mut t3 = sess.submit(sample_append_input()).await.unwrap();
            let close_task = tokio::spawn({
                let sess = sess.clone();
                async move { sess.close().await }
            });
            assert!(close_task.await.unwrap().is_err());
            for (idx, t) in [&mut t1, &mut t2, &mut t3].into_iter().enumerate() {
                assert!(
                    matches!(t.try_ack(), Some(Err(_))),
                    "iter {iter}: AppendSession failed close returned before ticket {idx} was ready"
                );
            }
        }

        // 3. Producer clean final-ack close.
        {
            let prod = Arc::new(
                ack_server
                    .stream(no_retry_config())
                    .producer(ProducerConfig::new().with_linger(Duration::ZERO))
                    .unwrap(),
            );
            let mut tickets = Vec::new();
            for _ in 0..4 {
                tickets.push(prod.submit(AppendRecord::new("r").unwrap()).await.unwrap());
            }
            let close_task = tokio::spawn({
                let prod = prod.clone();
                async move { prod.close().await }
            });
            close_task.await.unwrap().unwrap();
            for (idx, t) in tickets.iter_mut().enumerate() {
                assert!(
                    matches!(t.try_ack(), Some(Ok(_))),
                    "iter {iter}: Producer clean close returned before ticket {idx} was ready"
                );
            }
        }

        // 4. Producer terminal failure close.
        {
            let prod = Arc::new(
                err_server
                    .stream(no_retry_config())
                    .producer(ProducerConfig::new().with_linger(Duration::ZERO))
                    .unwrap(),
            );
            let mut tickets = Vec::new();
            for _ in 0..4 {
                tickets.push(prod.submit(AppendRecord::new("r").unwrap()).await.unwrap());
            }
            let close_task = tokio::spawn({
                let prod = prod.clone();
                async move { prod.close().await }
            });
            assert!(close_task.await.unwrap().is_err());
            for (idx, t) in tickets.iter_mut().enumerate() {
                assert!(
                    matches!(t.try_ack(), Some(Err(_))),
                    "iter {iter}: Producer failed close returned before ticket {idx} was ready"
                );
            }
        }
    }
}

// spec: r1 A7, A9
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a7_a9_multithreaded_flush_exposes_atomic_last_ack() {
    let server = auto_ack_s2s_server().await;

    for iter in 0..30 {
        // AppendSession: flush returning Ok must immediately see the updated last_ack.
        {
            let sess = Arc::new(
                server
                    .stream(no_retry_config())
                    .append_session(AppendSessionConfig::new())
                    .unwrap(),
            );
            let _t1 = sess.submit(sample_append_input()).await.unwrap();
            let flusher = tokio::spawn({
                let sess = sess.clone();
                async move {
                    sess.flush().await.unwrap();
                    let last = sess.last_ack();
                    let acked = sess.acked_batches();
                    (last, acked)
                }
            });
            let (last, acked) = flusher.await.unwrap();
            let ack = last.unwrap_or_else(|| {
                panic!("iter {iter}: AppendSession flush returned Ok with last_ack() == None")
            });
            assert!(acked >= 1, "iter {iter}: acked_batches={acked}");
            assert!(ack.end.seq_num >= 1, "iter {iter}: ack={ack:?}");

            let _t2 = sess.submit(sample_append_input()).await.unwrap();
            sess.flush().await.unwrap();
            let ack2 = sess.last_ack().expect("second last_ack must be present");
            assert!(
                ack2.end.seq_num >= 2,
                "iter {iter}: second flush saw stale last_ack={ack2:?}"
            );
            sess.close().await.unwrap();
        }

        // Producer: flush returning Ok must immediately see the updated last_ack.
        {
            let prod = Arc::new(
                server
                    .stream(no_retry_config())
                    .producer(ProducerConfig::new().with_linger(Duration::ZERO))
                    .unwrap(),
            );
            let _t1 = prod.submit(AppendRecord::new("a").unwrap()).await.unwrap();
            let flusher = tokio::spawn({
                let prod = prod.clone();
                async move {
                    prod.flush().await.unwrap();
                    let last = prod.last_ack();
                    let acked = prod.acked_records();
                    (last, acked)
                }
            });
            let (last, acked) = flusher.await.unwrap();
            let ack = last.unwrap_or_else(|| {
                panic!("iter {iter}: Producer flush returned Ok with last_ack() == None")
            });
            assert!(acked >= 1, "iter {iter}: acked_records={acked}");
            assert!(ack.end.seq_num >= 1, "iter {iter}: ack={ack:?}");

            let _t2 = prod.submit(AppendRecord::new("b").unwrap()).await.unwrap();
            prod.flush().await.unwrap();
            let ack2 = prod.last_ack().expect("second last_ack must be present");
            assert!(
                ack2.end.seq_num >= 2,
                "iter {iter}: second Producer flush saw stale last_ack={ack2:?}"
            );
            prod.close().await.unwrap();
        }
    }
}

// spec: r1 A4c, A9
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a4c_a9_multithreaded_terminal_rejection_observes_zero_unacked() {
    for iter in 0..15 {
        let first_seen = Arc::new(tokio::sync::Notify::new());
        let trigger_fail = Arc::new(tokio::sync::Notify::new());
        let server = MockH2Server::start({
            let first_seen = first_seen.clone();
            let trigger_fail = trigger_fail.clone();
            move |_conn_id, req, respond| {
                let first_seen = first_seen.clone();
                let trigger_fail = trigger_fail.clone();
                async move {
                    let Some(mut s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    let mut body = req.into_body();
                    let mut buf = BytesMut::new();
                    if read_one_s2s_frame(&mut body, &mut buf, true)
                        .await
                        .is_some()
                    {
                        first_seen.notify_one();
                        trigger_fail.notified().await;
                        s2s.send_terminal(412, br#"{"seq_num_mismatch":7}"#);
                    }
                }
            }
        })
        .await;

        // AppendSession capacity waiter waking on terminal failure must see unacked == 0.
        {
            let sess = Arc::new(
                server
                    .stream(no_retry_config())
                    .append_session(AppendSessionConfig::new().with_max_unacked_bytes(1024 * 1024))
                    .unwrap(),
            );
            let _t1 = sess.submit(sized_append_input(600 * 1024)).await.unwrap();
            first_seen.notified().await;

            let waiter = tokio::spawn({
                let sess = sess.clone();
                async move {
                    let res = sess.submit(sized_append_input(600 * 1024)).await;
                    let open = sess.is_open();
                    let bytes = sess.unacked_bytes();
                    let batches = sess.unacked_batches();
                    (res, open, bytes, batches)
                }
            });
            tokio::time::sleep(Duration::from_millis(5)).await;
            trigger_fail.notify_one();

            let (res, open, bytes, batches) = waiter.await.unwrap();
            assert!(
                matches!(res, Err(AppendSessionError::SessionClosed(_))),
                "iter {iter}: expected SessionClosed, got {res:?}"
            );
            assert!(!open, "iter {iter}: session must not be open");
            assert_eq!(bytes, 0, "iter {iter}: session unacked_bytes must be 0");
            assert_eq!(batches, 0, "iter {iter}: session unacked_batches must be 0");
            let _ = sess.close().await;
        }

        // Producer capacity waiter waking on terminal failure must see unacked == 0.
        {
            let prod = Arc::new(
                server
                    .stream(no_retry_config())
                    .producer(
                        ProducerConfig::new()
                            .with_max_unacked_bytes(1024 * 1024)
                            .with_max_batch_bytes(1024 * 1024)
                            .with_linger(Duration::ZERO),
                    )
                    .unwrap(),
            );
            let _t1 = prod
                .submit(AppendRecord::new(vec![b'a'; 600 * 1024]).unwrap())
                .await
                .unwrap();
            first_seen.notified().await;

            let waiter = tokio::spawn({
                let prod = prod.clone();
                async move {
                    let res = prod
                        .submit(AppendRecord::new(vec![b'b'; 600 * 1024]).unwrap())
                        .await;
                    let open = prod.is_open();
                    let bytes = prod.unacked_bytes();
                    let records = prod.unacked_records();
                    (res, open, bytes, records)
                }
            });
            tokio::time::sleep(Duration::from_millis(5)).await;
            trigger_fail.notify_one();

            let (res, open, bytes, records) = waiter.await.unwrap();
            assert!(
                matches!(res, Err(AppendSessionError::SessionClosed(_))),
                "iter {iter}: expected SessionClosed, got {res:?}"
            );
            assert!(!open, "iter {iter}: producer must not be open");
            assert_eq!(bytes, 0, "iter {iter}: producer unacked_bytes must be 0");
            assert_eq!(
                records, 0,
                "iter {iter}: producer unacked_records must be 0"
            );
            let _ = prod.close().await;
        }
    }
}

// spec: r1 A7, A8b, A9
#[tokio::test]
async fn spec_a7_a8b_a9_idle_abort_followed_by_immediate_flush_settles_closed_state() {
    let server = auto_ack_s2s_server().await;
    let stream = server.stream(no_retry_config());

    // AppendSession: idle abort with a held permit followed immediately by flush().await.
    {
        let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
        let held = sess.reserve(128).await.unwrap();
        assert_eq!(sess.unacked_bytes(), 128);
        sess.abort();
        // Immediate flush on current-thread runtime must wait for abort settlement, not take the
        // empty fast path before `is_open()` transitions to false.
        sess.flush().await.unwrap();
        assert!(!sess.is_open());
        assert_eq!(sess.unacked_bytes(), 0);
        assert_eq!(sess.unacked_batches(), 0);
        assert!(matches!(
            held.submit(sample_append_input()),
            Err(AppendSessionError::SessionClosed(_))
        ));
        sess.close().await.unwrap();
    }

    // AppendSession: idle abort with no held permit followed immediately by flush().await.
    {
        let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
        sess.abort();
        sess.flush().await.unwrap();
        assert!(!sess.is_open());
        assert_eq!(sess.unacked_bytes(), 0);
        sess.close().await.unwrap();
    }

    // Producer: idle abort with a held permit followed immediately by flush().await.
    {
        let prod = stream.producer(ProducerConfig::new()).unwrap();
        let held = prod.reserve(128).await.unwrap();
        assert_eq!(prod.unacked_bytes(), 128);
        prod.abort();
        prod.flush().await.unwrap();
        assert!(!prod.is_open());
        assert_eq!(prod.unacked_bytes(), 0);
        assert_eq!(prod.unacked_records(), 0);
        assert!(matches!(
            held.submit(AppendRecord::new("x").unwrap()),
            Err(AppendSessionError::SessionClosed(_))
        ));
        prod.close().await.unwrap();
    }

    // Producer: idle abort with no held permit followed immediately by flush().await.
    {
        let prod = stream.producer(ProducerConfig::new()).unwrap();
        prod.abort();
        prod.flush().await.unwrap();
        assert!(!prod.is_open());
        assert_eq!(prod.unacked_bytes(), 0);
        prod.close().await.unwrap();
    }
}

// spec: r1 A5, A5a
#[tokio::test]
async fn spec_a5_a5a_producer_positive_linger_measured_from_acceptance_time() {
    let batch_sizes = Arc::new(Mutex::new(Vec::<usize>::new()));
    let server = MockH2Server::start({
        let batch_sizes = batch_sizes.clone();
        move |_conn_id, req, respond| {
            let batch_sizes = batch_sizes.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                let mut seq = 0u64;
                while let Some(input) = read_append_input(&mut body, &mut buf).await {
                    let count = input.records.len();
                    batch_sizes.lock().unwrap().push(count);
                    let next = seq + count as u64;
                    s2s.send_ack(seq, next, false, false);
                    seq = next;
                }
                s2s.send_eof();
            }
        }
    })
    .await;

    // On a current-thread runtime, submit() completes synchronously without yielding to
    // ProducerTask when capacity is available. Sleeping past `linger` before submitting record 2
    // means record 1's acceptance-time linger has already elapsed by the time ProducerTask runs,
    // so record 1 must NOT be coalesced with record 2.
    {
        let prod = server
            .stream(no_retry_config())
            .producer(ProducerConfig::new().with_linger(Duration::from_millis(25)))
            .unwrap();
        let t1 = prod.submit(AppendRecord::new("a").unwrap()).await.unwrap();
        std::thread::sleep(Duration::from_millis(60));
        let t2 = prod.submit(AppendRecord::new("b").unwrap()).await.unwrap();
        assert_eq!(t1.await.unwrap().seq_num, 0);
        assert_eq!(t2.await.unwrap().seq_num, 1);
        prod.close().await.unwrap();
        assert_eq!(
            *batch_sizes.lock().unwrap(),
            vec![1, 1],
            "record accepted after previous record's linger deadline must start a new batch"
        );
    }

    // Sanity check: two records accepted well within `linger` still coalesce into one batch.
    batch_sizes.lock().unwrap().clear();
    {
        let prod = server
            .stream(no_retry_config())
            .producer(ProducerConfig::new().with_linger(Duration::from_millis(50)))
            .unwrap();
        let t1 = prod.submit(AppendRecord::new("c").unwrap()).await.unwrap();
        let t2 = prod.submit(AppendRecord::new("d").unwrap()).await.unwrap();
        assert_eq!(t1.await.unwrap().seq_num, 0);
        assert_eq!(t2.await.unwrap().seq_num, 1);
        prod.close().await.unwrap();
        assert_eq!(
            *batch_sizes.lock().unwrap(),
            vec![2],
            "records accepted within linger window must coalesce"
        );
    }

    // Delayed wakeup after acceptance: both records accepted BEFORE record 1's linger deadline,
    // then the task wakes AFTER the deadline has already elapsed. Because `cmd_rx` is drained
    // ahead of `linger.wait()`, record 2 reaches `linger.elapsed_at(accepted_at)` and still
    // coalesces with record 1 into one batch (`A5`, `A5a`).
    batch_sizes.lock().unwrap().clear();
    {
        let prod = server
            .stream(no_retry_config())
            .producer(ProducerConfig::new().with_linger(Duration::from_millis(35)))
            .unwrap();
        let t1 = prod.submit(AppendRecord::new("e").unwrap()).await.unwrap();
        let t2 = prod.submit(AppendRecord::new("f").unwrap()).await.unwrap();
        std::thread::sleep(Duration::from_millis(70));
        assert_eq!(t1.await.unwrap().seq_num, 0);
        assert_eq!(t2.await.unwrap().seq_num, 1);
        prod.close().await.unwrap();
        assert_eq!(
            *batch_sizes.lock().unwrap(),
            vec![2],
            "records accepted within the same linger window must coalesce even when the producer task wakes late"
        );
    }
}

// spec: r1 A3b, A6, A8a, A8b
#[tokio::test]
async fn spec_a6_a8a_producer_final_ack_close_propagates_owned_session_failure() {
    let first_seen = Arc::new(tokio::sync::Notify::new());
    let release_frames = Arc::new(tokio::sync::Notify::new());
    let reset_seen = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let first_seen = first_seen.clone();
        let release_frames = release_frames.clone();
        let reset_seen = reset_seen.clone();
        move |_conn_id, req, respond| {
            let first_seen = first_seen.clone();
            let release_frames = release_frames.clone();
            let reset_seen = reset_seen.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if read_append_input(&mut body, &mut buf).await.is_some() {
                    first_seen.notify_one();
                    release_frames.notified().await;
                    // Deliver the valid ack for batch 0 AND an immediately following unsolicited
                    // ack in the same DATA frame so AppendSession acknowledges batch 0 and then
                    // deterministically fails with ProtocolError before Producer calls
                    // `session.close()`.
                    let mut combined = BytesMut::new();
                    combined.extend_from_slice(&encode_s2s_regular_frame(
                        &proto_append_ack(0, 1),
                        false,
                    ));
                    combined.extend_from_slice(&encode_s2s_regular_frame(
                        &proto_append_ack(1, 2),
                        false,
                    ));
                    s2s.send_raw(combined.freeze(), false);
                }
                let _ = s2s.wait_reset().await;
                reset_seen.notify_one();
            }
        }
    })
    .await;

    let prod = server
        .stream(no_retry_config())
        .producer(ProducerConfig::new().with_linger(Duration::ZERO))
        .unwrap();
    let ticket = prod.submit(AppendRecord::new("r0").unwrap()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), first_seen.notified())
        .await
        .expect("batch 0 must reach server");

    release_frames.notify_one();
    tokio::time::timeout(Duration::from_secs(2), reset_seen.notified())
        .await
        .expect("owned AppendSession must reset after unsolicited trailing ack");

    let close_err = tokio::time::timeout(Duration::from_secs(2), prod.close())
        .await
        .expect("producer close must settle")
        .expect_err("producer close must propagate owned-session ProtocolError");
    assert!(
        matches!(close_err, AppendSessionError::Protocol(_)),
        "expected ProtocolError from owned session close, got {close_err:?}"
    );
    // A6: the already-acknowledged final record must still resolve Ok(RecordAck).
    let rec_ack = ticket
        .await
        .expect("acknowledged final record must preserve Ok(RecordAck)");
    assert_eq!(rec_ack.seq_num, 0);
    assert_eq!(prod.acked_records(), 1);
    assert!(prod.last_ack().is_some());
}

// spec: r1 E2, E4e, T10
#[tokio::test]
async fn spec_e2_early_unary_error_during_partial_upload_preserves_error_body() {
    let post_conn_id = Arc::new(Mutex::new(None::<usize>));
    let get_conn_id = Arc::new(Mutex::new(None::<usize>));
    let server = MockH2Server::start_with_initial_window(1024, {
        let post_conn_id = post_conn_id.clone();
        let get_conn_id = get_conn_id.clone();
        move |conn_id, req, mut respond| {
            let post_conn_id = post_conn_id.clone();
            let get_conn_id = get_conn_id.clone();
            async move {
                if req.method() == http::Method::POST {
                    *post_conn_id.lock().unwrap() = Some(conn_id);
                    let mut body = req.into_body();
                    // Read only the first flow-control-bounded chunk without releasing capacity so
                    // the 32 KiB unary upload is still in progress (`!body_done`).
                    let first = body
                        .data()
                        .await
                        .expect("expected initial upload chunk")
                        .expect("initial upload chunk must not error");
                    assert!(!first.is_empty());
                    assert!(
                        !body.is_end_stream(),
                        "upload must remain incomplete when early error headers are sent"
                    );

                    // Send 412 headers first, pause briefly so any client-side premature empty
                    // END_STREAM (violating Content-Length per RFC 9113 §8.1.1) would trigger an
                    // h2 server PROTOCOL_ERROR reset before the JSON error body is sent.
                    let resp = http::Response::builder()
                        .status(412)
                        .header("content-type", "application/json")
                        .body(())
                        .unwrap();
                    let mut send = respond
                        .send_response(resp, false)
                        .expect("send 412 headers");
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    send.send_data(
                        bytes::Bytes::from_static(br#"{"seq_num_mismatch":12345}"#),
                        true,
                    )
                    .expect("early 412 error body must not be killed by PROTOCOL_ERROR reset");
                } else {
                    *get_conn_id.lock().unwrap() = Some(conn_id);
                    send_tail_json(respond, 200, 99, 1000);
                }
            }
        }
    })
    .await;

    let stream = server.stream(no_retry_config());
    let err = stream
        .append(sized_append_input(32 * 1024))
        .await
        .expect_err("early 412 response must fail unary append");
    match err {
        AppendError::SeqNumMismatch(e) => {
            assert_eq!(e.assignable_seq_num, 12345);
        }
        other => panic!("expected SeqNumMismatch(12345), got {other:?}"),
    }

    let tail = stream
        .check_tail()
        .await
        .expect("subsequent request on same HTTP/2 connection must succeed");
    assert_eq!(tail.seq_num, 99);
    assert_eq!(
        *post_conn_id.lock().unwrap(),
        *get_conn_id.lock().unwrap(),
        "subsequent check_tail should reuse the healthy HTTP/2 connection"
    );
    assert_eq!(server.connection_count(), 1);
}

// spec: r1 A8c, A9, T10
#[tokio::test]
async fn spec_a8c_t10_late_ack_after_sync_abort_cannot_turn_abort_into_success() {
    let batch_received = Arc::new(tokio::sync::Notify::new());
    let send_late_ack = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let batch_received = batch_received.clone();
        let send_late_ack = send_late_ack.clone();
        move |_conn_id, req, respond| {
            let batch_received = batch_received.clone();
            let send_late_ack = send_late_ack.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if read_one_s2s_frame(&mut body, &mut buf, true)
                    .await
                    .is_some()
                {
                    batch_received.notify_one();
                    send_late_ack.notified().await;
                    // Send an ack AFTER `abort()` has already returned on the caller.
                    s2s.send_ack(0, 1, false, false);
                    let _ = s2s.wait_reset().await;
                }
            }
        }
    })
    .await;

    let session = server
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let ticket = session.submit(sample_append_input()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), batch_received.notified())
        .await
        .expect("server must receive batch 0");

    // Synchronously abort and immediately check A9 counters without yielding.
    session.abort();
    assert!(!session.is_open(), "abort() must immediately close is_open");
    assert_eq!(
        session.unacked_batches(),
        0,
        "abort() must immediately zero unacked_batches"
    );
    assert_eq!(
        session.unacked_bytes(),
        0,
        "abort() must immediately zero unacked_bytes"
    );

    // Release the late ack AFTER `abort()` already returned.
    send_late_ack.notify_one();

    let ticket_err = ticket
        .await
        .expect_err("ack arriving after abort() must not resolve Ok");
    assert!(
        matches!(ticket_err, AppendSessionError::Aborted(_)),
        "expected AbortedError on sent batch after abort, got {ticket_err:?}"
    );
    let close_err = session
        .close()
        .await
        .expect_err("aborted session with pending batch must fail close() with AbortedError");
    assert!(
        matches!(close_err, AppendSessionError::Aborted(_)),
        "expected AbortedError from close(), got {close_err:?}"
    );
    assert_eq!(session.acked_batches(), 0);
    assert_eq!(session.last_ack(), None);
}

// spec: r1 A3b, A4c, A8b, A9
#[tokio::test]
async fn spec_a3b_a4c_a8b_producer_rejects_submit_immediately_after_owned_session_failure() {
    let server = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = BytesMut::new();
        if read_one_s2s_frame(&mut body, &mut buf, true)
            .await
            .is_some()
        {
            s2s.send_terminal(412, br#"{"seq_num_mismatch":42}"#);
        }
    })
    .await;

    let prod = server
        .stream(no_retry_config())
        .producer(ProducerConfig::new().with_linger(Duration::ZERO))
        .unwrap();
    let held_permit = prod.reserve(64).await.unwrap();
    let t0 = prod.submit(AppendRecord::new("r0").unwrap()).await.unwrap();
    let err0 = t0.await.expect_err("r0 must fail with 412");
    assert!(
        matches!(err0, AppendSessionError::SeqNumMismatch(ref e) if e.assignable_seq_num == 42),
        "expected SeqNumMismatch(42), got {err0:?}"
    );

    // Held permit submit must immediately reject with SessionClosed(SeqNumMismatch(42)) and
    // leave A9 unacked counters at 0.
    let permit_err = held_permit
        .submit(AppendRecord::new("r1").unwrap())
        .expect_err("permit.submit after owned session failure must fail");
    assert!(
        matches!(
            permit_err,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::SeqNumMismatch(e)) if e.assignable_seq_num == 42)
        ),
        "expected SessionClosed(SeqNumMismatch(42)), got {permit_err:?}"
    );
    assert!(!prod.is_open());
    assert_eq!(prod.unacked_bytes(), 0);
    assert_eq!(prod.unacked_records(), 0);

    // Fresh async submit must also reject immediately without returning a ticket.
    let submit_err = prod
        .submit(AppendRecord::new("r2").unwrap())
        .await
        .expect_err("submit after owned session failure must fail");
    assert!(
        matches!(
            submit_err,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::SeqNumMismatch(e)) if e.assignable_seq_num == 42)
        ),
        "expected SessionClosed(SeqNumMismatch(42)), got {submit_err:?}"
    );
    assert!(matches!(
        prod.close().await,
        Err(AppendSessionError::SeqNumMismatch(ref e)) if e.assignable_seq_num == 42
    ));

    // Also verify the pre-finish window: when a lingering record and a held permit exist and the
    // owned session publishes 412, `unacked_records()` and `unacked_bytes()` must immediately
    // drop to 0 the instant `!prod.is_open()` is observed (even before calling `submit` or
    // awaiting `t0`/`close`).
    let prod2 = server
        .stream(no_retry_config())
        .producer(
            ProducerConfig::new()
                .with_linger(Duration::from_secs(60))
                .with_max_batch_records(1),
        )
        .unwrap();
    let held_permit2 = prod2.reserve(64).await.unwrap();
    let t0_2 = prod2
        .submit(AppendRecord::new("r0").unwrap())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while prod2.is_open() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("producer must close once owned session fails");
    assert_eq!(
        prod2.unacked_records(),
        0,
        "A9: unacked_records must immediately drop to 0 once !prod.is_open() on owned failure"
    );
    assert_eq!(
        prod2.unacked_bytes(),
        0,
        "A9: unacked_bytes must immediately drop to 0 once !prod.is_open() on owned failure"
    );
    let permit_err2 = held_permit2
        .submit(AppendRecord::new("r1").unwrap())
        .expect_err("held permit must reject immediately after owned failure");
    assert!(matches!(
        permit_err2,
        AppendSessionError::SessionClosed(ref c)
            if matches!(c.failure(), Some(AppendSessionError::SeqNumMismatch(e)) if e.assignable_seq_num == 42)
    ));
    let _ = t0_2.await;
    assert!(matches!(
        prod2.close().await,
        Err(AppendSessionError::SeqNumMismatch(ref e)) if e.assignable_seq_num == 42
    ));
}

// spec: r1 E2, E4e, T10
#[tokio::test]
async fn spec_t10_early_complete_412_does_not_leak_queued_unary_data_after_return() {
    let client_returned = Arc::new(tokio::sync::Notify::new());
    let server_done = Arc::new(tokio::sync::Notify::new());
    let post_return_data_bytes = Arc::new(AtomicUsize::new(0));

    let server = MockH2Server::start_with_initial_window(0, {
        let client_returned = client_returned.clone();
        let server_done = server_done.clone();
        let post_return_data_bytes = post_return_data_bytes.clone();
        move |_conn_id, req, mut respond| {
            let client_returned = client_returned.clone();
            let server_done = server_done.clone();
            let post_return_data_bytes = post_return_data_bytes.clone();
            async move {
                if req.method() == http::Method::GET {
                    send_tail_json(respond, 200, 0, 0);
                    return;
                }
                let mut body = req.into_body();
                // Immediately send a complete 412 response (END_STREAM) while stream send window
                // is 0 (already applied by the warm-up GET) so no request DATA has left.
                let resp = http::Response::builder()
                    .status(412)
                    .header("content-type", "application/json")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).expect("send 412");
                send.send_data(
                    bytes::Bytes::from_static(br#"{"seq_num_mismatch":77}"#),
                    true,
                )
                .expect("send 412 body");

                // Wait until the client has returned Err(SeqNumMismatch), then assert the peer
                // actively observes RST_STREAM(CANCEL) with zero leaked request DATA (`T10`).
                client_returned.notified().await;
                let total = drain_until_cancel(
                    &mut body,
                    "T10: early 412 must actively reset unfinished request stream with CANCEL",
                )
                .await;
                post_return_data_bytes.store(total, Ordering::SeqCst);
                server_done.notify_one();
            }
        }
    })
    .await;

    let stream = server.stream(no_retry_config());
    // Warm up the HTTP/2 connection so the server's `SETTINGS_INITIAL_WINDOW_SIZE = 0` is applied
    // before the unary POST starts streaming its body.
    stream.check_tail().await.unwrap();
    let err = stream
        .append(sized_append_input(1024))
        .await
        .expect_err("early 412 must fail unary append");
    assert!(
        matches!(err, AppendError::SeqNumMismatch(ref e) if e.assignable_seq_num == 77),
        "expected SeqNumMismatch(77), got {err:?}"
    );

    client_returned.notify_one();
    tokio::time::timeout(Duration::from_secs(2), server_done.notified())
        .await
        .expect("server must finish observing stream");
    assert_eq!(
        post_return_data_bytes.load(Ordering::SeqCst),
        0,
        "T10: no unary request DATA may be transmitted after error return"
    );
}

// spec: r1 A7, A9
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a7_a9_flush_returns_only_after_ticket_try_ack_is_ready() {
    let server = auto_ack_s2s_server().await;
    let stream = server.stream(no_retry_config());

    let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
    for i in 0..40u64 {
        let mut ticket = sess.submit(sample_append_input()).await.unwrap();
        sess.flush().await.unwrap();
        let ack = ticket
            .try_ack()
            .unwrap_or_else(|| panic!("iter {i}: AppendSession ticket.try_ack() must be Some immediately after flush()"))
            .expect("iter ack must succeed");
        assert_eq!(ack.start.seq_num, i);
        assert_eq!(sess.acked_batches(), i + 1);
        assert_eq!(sess.unacked_batches(), 0);
        assert_eq!(sess.unacked_bytes(), 0);
    }
    sess.close().await.unwrap();

    let prod = stream
        .producer(ProducerConfig::new().with_linger(Duration::ZERO))
        .unwrap();
    for i in 0..40u64 {
        let mut ticket = prod.submit(AppendRecord::new("x").unwrap()).await.unwrap();
        prod.flush().await.unwrap();
        let ack = ticket
            .try_ack()
            .unwrap_or_else(|| {
                panic!("iter {i}: Producer ticket.try_ack() must be Some immediately after flush()")
            })
            .expect("iter record ack must succeed");
        assert_eq!(ack.seq_num, i);
        assert_eq!(prod.acked_records(), i + 1);
        assert_eq!(prod.unacked_records(), 0);
        assert_eq!(prod.unacked_bytes(), 0);
    }
    prod.close().await.unwrap();
}

// spec: r1 E7, A8c
#[tokio::test]
async fn spec_e7_append_abort_after_retry_includes_attempt_count() {
    let attempt_counter = Arc::new(AtomicUsize::new(0));
    let second_attempt_seen = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let attempt_counter = attempt_counter.clone();
        let second_attempt_seen = second_attempt_seen.clone();
        move |_conn_id, req, respond| {
            let attempt_counter = attempt_counter.clone();
            let second_attempt_seen = second_attempt_seen.clone();
            async move {
                let n = attempt_counter.fetch_add(1, Ordering::SeqCst);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if read_one_s2s_frame(&mut body, &mut buf, true)
                    .await
                    .is_some()
                {
                    if n == 0 {
                        // Fail attempt 1 with a retryable ConnectionLostError.
                        s2s.reset(h2::Reason::INTERNAL_ERROR);
                    } else {
                        // Hold attempt 2 open until caller aborts.
                        second_attempt_seen.notify_one();
                        let _ = s2s.wait_reset().await;
                    }
                }
            }
        }
    })
    .await;

    let session = server
        .stream(fast_retry_config(3))
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let held_permit = session.reserve(64).await.unwrap();
    let ticket = session.submit(sample_append_input()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), second_attempt_seen.notified())
        .await
        .expect("attempt 2 must open and receive the retried batch");

    session.abort();
    // Synchronous submit via a held permit BEFORE `close().await` must also preserve attempt
    // count in the wrapped AbortedError cause (`E7`).
    let permit_err = held_permit
        .submit(sample_append_input())
        .expect_err("held permit must reject immediately after abort()");
    match &permit_err {
        AppendSessionError::SessionClosed(closed) => {
            let cause = closed
                .failure()
                .expect("aborted session with pending work must populate failure cause");
            assert!(
                matches!(cause, AppendSessionError::Aborted(_)),
                "expected AbortedError cause, got {cause:?}"
            );
            assert!(
                cause.to_string().contains("after 2 attempts"),
                "E7: synchronous SessionClosed(Aborted) after retry must include attempt count, got: {cause}"
            );
        }
        other => panic!("expected SessionClosed, got {other:?}"),
    }

    let close_err = session
        .close()
        .await
        .expect_err("aborting on attempt 2 must fail close with AbortedError");
    assert!(
        matches!(close_err, AppendSessionError::Aborted(_)),
        "expected AbortedError, got {close_err:?}"
    );
    assert!(
        close_err.to_string().contains("after 2 attempts"),
        "E7: abort error message after retry must include attempt count, got: {close_err}"
    );
    let _ = ticket.await;
}

// spec: r1 C12, A8c, A9
#[tokio::test]
async fn spec_c12_a8c_a9_client_close_immediately_zeroes_unacked_counters_without_yielding() {
    let batch_received = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let batch_received = batch_received.clone();
        move |_conn_id, req, respond| {
            let batch_received = batch_received.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if read_one_s2s_frame(&mut body, &mut buf, true)
                    .await
                    .is_some()
                {
                    batch_received.notify_one();
                    let _ = s2s.wait_reset().await;
                }
            }
        }
    })
    .await;

    let client = server.client(no_retry_config());
    let (basin_name, stream_name) = test_basin_and_stream();
    let stream = client.basin(basin_name).stream(stream_name);

    let session = stream.append_session(AppendSessionConfig::new()).unwrap();
    let sess_permit = session.reserve(128).await.unwrap();
    let sess_ticket = session.submit(sample_append_input()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), batch_received.notified())
        .await
        .expect("server must receive batch");

    let producer = stream
        .producer(ProducerConfig::new().with_linger(Duration::from_secs(60)))
        .unwrap();
    let prod_permit = producer.reserve(128).await.unwrap();
    let prod_ticket = producer
        .submit(AppendRecord::new("lingering").unwrap())
        .await
        .unwrap();

    assert!(session.unacked_batches() > 0 && session.unacked_bytes() > 0);
    assert!(producer.unacked_records() > 0 && producer.unacked_bytes() > 0);

    // Synchronously close the parent client and assert A9 counters drop to 0 immediately WITHOUT
    // yielding to any background task on this current-thread runtime.
    client.close();
    assert!(!session.is_open());
    assert_eq!(session.unacked_batches(), 0);
    assert_eq!(session.unacked_bytes(), 0);
    assert!(!producer.is_open());
    assert_eq!(producer.unacked_records(), 0);
    assert_eq!(producer.unacked_bytes(), 0);

    // Held permits must immediately reject with SessionClosed(Aborted("client closed")).
    assert!(matches!(
        sess_permit.submit(sample_append_input()),
        Err(AppendSessionError::SessionClosed(ref c))
            if matches!(c.failure(), Some(AppendSessionError::Aborted(a)) if a.to_string().contains("client closed"))
    ));
    assert!(matches!(
        prod_permit.submit(AppendRecord::new("after").unwrap()),
        Err(AppendSessionError::SessionClosed(ref c))
            if matches!(c.failure(), Some(AppendSessionError::Aborted(a)) if a.to_string().contains("client closed"))
    ));

    assert!(matches!(
        session.close().await,
        Err(AppendSessionError::Aborted(ref a)) if a.to_string().contains("client closed")
    ));
    assert!(matches!(
        producer.close().await,
        Err(AppendSessionError::Aborted(ref a)) if a.to_string().contains("client closed")
    ));
    assert!(sess_ticket.await.is_err());
    assert!(prod_ticket.await.is_err());
}

// spec: r1 T10
#[tokio::test]
async fn spec_t10_early_complete_2xx_does_not_leak_queued_unary_data_after_return() {
    let client_returned = Arc::new(tokio::sync::Notify::new());
    let server_done = Arc::new(tokio::sync::Notify::new());
    let post_return_data_bytes = Arc::new(AtomicUsize::new(0));

    let server = MockH2Server::start_with_initial_window(0, {
        let client_returned = client_returned.clone();
        let server_done = server_done.clone();
        let post_return_data_bytes = post_return_data_bytes.clone();
        move |_conn_id, req, mut respond| {
            let client_returned = client_returned.clone();
            let server_done = server_done.clone();
            let post_return_data_bytes = post_return_data_bytes.clone();
            async move {
                if req.method() == http::Method::GET {
                    send_tail_json(respond, 200, 0, 0);
                    return;
                }
                let mut body = req.into_body();
                // Immediately send a complete 200 OK protobuf AppendAck (END_STREAM) while stream
                // send window is 0 (already applied by the warm-up GET) so request DATA could not
                // leave before response completion.
                let resp = http::Response::builder()
                    .status(200)
                    .header("content-type", "application/protobuf")
                    .body(())
                    .unwrap();
                let mut send = respond.send_response(resp, false).expect("send 200");
                send.send_data(bytes::Bytes::from(proto_append_ack(0, 1)), true)
                    .expect("send 200 ack body");

                // After client returns Ok(ack), assert the peer actively observes
                // RST_STREAM(CANCEL) with zero leaked request DATA (`T10`).
                client_returned.notified().await;
                let total = drain_until_cancel(
                    &mut body,
                    "T10: early 2xx must actively reset unfinished request stream with CANCEL",
                )
                .await;
                post_return_data_bytes.store(total, Ordering::SeqCst);
                server_done.notify_one();
            }
        }
    })
    .await;

    let stream = server.stream(no_retry_config());
    // Warm up the HTTP/2 connection so the server's `SETTINGS_INITIAL_WINDOW_SIZE = 0` is applied
    // before the unary POST starts streaming its body.
    stream.check_tail().await.unwrap();
    let ack = stream
        .append(sized_append_input(1024))
        .await
        .expect("early 200 OK unary append must succeed");
    assert_eq!(ack.start.seq_num, 0);
    assert_eq!(ack.end.seq_num, 1);

    client_returned.notify_one();
    tokio::time::timeout(Duration::from_secs(2), server_done.notified())
        .await
        .expect("server must finish observing stream");
    assert_eq!(
        post_return_data_bytes.load(Ordering::SeqCst),
        0,
        "T10: no unary request DATA may be transmitted after 2xx response return"
    );
}

// spec: r1 T6a, T10
#[tokio::test]
async fn spec_t6a_t10_half_closed_append_stream_resets_on_early_response_end() {
    let attempt_counter = Arc::new(AtomicUsize::new(0));
    let client_closed = Arc::new(tokio::sync::Notify::new());
    let server_done = Arc::new(tokio::sync::Notify::new());
    let leaked_after_close = Arc::new(AtomicUsize::new(0));

    // Use a 256-byte stream window so batch 0 fits, and once batch 1 starts sending (partially
    // written) its remaining bytes cannot leave without more window credit.
    let server = MockH2Server::start_with_initial_window(256, {
        let attempt_counter = attempt_counter.clone();
        let client_closed = client_closed.clone();
        let server_done = server_done.clone();
        let leaked_after_close = leaked_after_close.clone();
        move |_conn_id, req, respond| {
            let attempt_counter = attempt_counter.clone();
            let client_closed = client_closed.clone();
            let server_done = server_done.clone();
            let leaked_after_close = leaked_after_close.clone();
            async move {
                if req.method() == http::Method::GET {
                    send_tail_json(respond, 200, 0, 0);
                    return;
                }
                let n = attempt_counter.fetch_add(1, Ordering::SeqCst);
                assert_eq!(n, 0);
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                // Read batch 0 without releasing capacity so the remaining stream window is small.
                let frame0 = read_one_s2s_frame(&mut body, &mut buf, false)
                    .await
                    .expect("batch 0");
                let _ = frame0;
                // Wait for batch 1's first chunk to arrive (so batch 1 is partially written and
                // blocked on the 256-byte stream window).
                let first_chunk_b1 = body
                    .data()
                    .await
                    .expect("batch 1 first chunk")
                    .expect("no error");
                assert!(!first_chunk_b1.is_empty());

                // Send ack(0) with reconnect_advised=true (`T6a`): client enters draining while
                // batch 1 is still partially written and blocked on window credit. Immediately fail
                // the response with terminal 412 while holding back window credit so ending the
                // attempt must actively reset the unfinished request stream (`T10`).
                s2s.send_ack(0, 1, false, true);
                s2s.send_terminal(412, br#"{"seq_num_mismatch":99}"#);

                client_closed.notified().await;
                body.flow_control()
                    .release_capacity(first_chunk_b1.len())
                    .expect("release received chunk capacity");
                let extra = drain_until_cancel(
                    &mut body,
                    "T10: ended append attempt must actively reset request stream with CANCEL",
                )
                .await;
                leaked_after_close.store(extra, Ordering::SeqCst);
                server_done.notify_one();
            }
        }
    })
    .await;

    let stream = server.stream(no_retry_config());
    // Warm up the HTTP/2 connection so the server's `SETTINGS_INITIAL_WINDOW_SIZE = 256` is
    // applied before the append stream starts sending frames.
    stream.check_tail().await.unwrap();
    let session = stream.append_session(AppendSessionConfig::new()).unwrap();
    let t0 = session.submit(sample_append_input()).await.unwrap();
    let t1 = session.submit(sized_append_input(1024)).await.unwrap();

    assert_eq!(t0.await.unwrap().end.seq_num, 1);
    assert!(t1.await.is_err());
    assert!(session.close().await.is_err());

    client_closed.notify_one();
    tokio::time::timeout(Duration::from_secs(2), server_done.notified())
        .await
        .expect("server must finish observing stream");
    assert_eq!(
        leaked_after_close.load(Ordering::SeqCst),
        0,
        "T10: no queued request DATA may leave after append attempt ends"
    );
}

// spec: r1 A4c, A8c, E6
#[tokio::test]
async fn spec_a4c_e6_close_then_abort_reserve_surfaces_aborted_cause() {
    let batch_received = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let batch_received = batch_received.clone();
        move |_conn_id, req, respond| {
            let batch_received = batch_received.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if read_one_s2s_frame(&mut body, &mut buf, true)
                    .await
                    .is_some()
                {
                    batch_received.notify_one();
                    let _ = s2s.wait_reset().await;
                }
            }
        }
    })
    .await;

    let session = server
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let ticket = session.submit(sample_append_input()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), batch_received.notified())
        .await
        .expect("server must receive batch");

    // Start graceful `close()` (putting lifecycle into `Closing { failure: None }`), then abort
    // synchronously BEFORE `close()` settles. A subsequent `reserve()`/`submit()` must wait for
    // the aborted outcome and return `SessionClosed(Some(Aborted))` rather than
    // `SessionClosed(None)`.
    let mut close_fut = Box::pin(session.close());
    assert!(futures_util::poll!(close_fut.as_mut()).is_pending());
    session.abort();

    let reserve_err = session
        .reserve(64)
        .await
        .expect_err("reserve after close() + abort() must fail");
    assert!(
        matches!(
            reserve_err,
            AppendSessionError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
        ),
        "A4c/E6: reserve after close() + abort() must surface Aborted cause, got {reserve_err:?}"
    );
    assert!(matches!(
        close_fut.await,
        Err(AppendSessionError::Aborted(_))
    ));
    assert!(matches!(ticket.await, Err(AppendSessionError::Aborted(_))));
}

// spec: r1 A6, A8, A8c, A9, E6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spec_a6_a8_a9_e6_producer_abort_after_owned_ack_stays_consistent() {
    // 1. Deterministic post-ack immediate abort: as soon as the owned session commits ack 0 into
    //    shared accounting, synchronous `abort()` + held-permit `submit()` must observe clean acked
    //    state (`SessionClosed(None)`, `acked_records == 1`, `ticket.try_ack() == Some(Ok)`, and
    //    `close() == Ok(())`) with zero forwarding lag.
    {
        let batch_received = Arc::new(tokio::sync::Notify::new());
        let release_ack = Arc::new(tokio::sync::Notify::new());
        let server = MockH2Server::start({
            let batch_received = batch_received.clone();
            let release_ack = release_ack.clone();
            move |_conn_id, req, respond| {
                let batch_received = batch_received.clone();
                let release_ack = release_ack.clone();
                async move {
                    let Some(mut s2s) = S2sResponder::open(respond) else {
                        return;
                    };
                    let mut body = req.into_body();
                    let mut buf = BytesMut::new();
                    if read_append_input(&mut body, &mut buf).await.is_some() {
                        batch_received.notify_one();
                        release_ack.notified().await;
                        s2s.send_ack(0, 1, false, false);
                        let _ = s2s.wait_reset().await;
                    }
                }
            }
        })
        .await;

        let prod = server
            .stream(no_retry_config())
            .producer(ProducerConfig::new().with_linger(Duration::ZERO))
            .unwrap();
        let held = prod.reserve(64).await.unwrap();
        let mut ticket = prod.submit(AppendRecord::new("r0").unwrap()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), batch_received.notified())
            .await
            .expect("batch 0 must reach server");

        release_ack.notify_one();
        tokio::time::timeout(Duration::from_secs(2), async {
            while prod.acked_records() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("owned session must commit ack 0");

        prod.abort();
        let held_err = held
            .submit(AppendRecord::new("after").unwrap())
            .expect_err("held permit after abort must fail");
        assert!(
            matches!(
                held_err,
                AppendSessionError::SessionClosed(ref c) if c.failure().is_none()
            ),
            "after ack 0 committed, post-abort held permit must report clean SessionClosed(None), got {held_err:?}"
        );
        assert_eq!(prod.acked_records(), 1);
        assert!(prod.last_ack().is_some());
        assert_eq!(prod.unacked_records(), 0);
        assert_eq!(prod.unacked_bytes(), 0);
        let rec_ack = ticket
            .try_ack()
            .expect("committed ack ticket must already be ready before abort returned")
            .expect("committed ack ticket must resolve Ok");
        assert_eq!(rec_ack.seq_num, 0);
        prod.close()
            .await
            .expect("clean abort after ack must close Ok(())");
    }

    // 2. Concurrent race between server ack delivery and `Producer::abort()`: every observable
    //    (held permit error, ticket, A9 counters, and `close()`) must agree on one outcome.
    let batch_received = Arc::new(tokio::sync::Notify::new());
    let release_ack = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let batch_received = batch_received.clone();
        let release_ack = release_ack.clone();
        move |_conn_id, req, respond| {
            let batch_received = batch_received.clone();
            let release_ack = release_ack.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if read_append_input(&mut body, &mut buf).await.is_some() {
                    batch_received.notify_one();
                    release_ack.notified().await;
                    s2s.send_ack(0, 1, false, false);
                    let _ = s2s.wait_reset().await;
                }
            }
        }
    })
    .await;

    for iter in 0..20 {
        let prod = server
            .stream(no_retry_config())
            .producer(ProducerConfig::new().with_linger(Duration::ZERO))
            .unwrap();
        let held = prod.reserve(64).await.unwrap();
        let ticket = prod.submit(AppendRecord::new("r0").unwrap()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), batch_received.notified())
            .await
            .expect("batch 0 must reach server");

        release_ack.notify_one();
        if iter % 2 == 1 {
            tokio::task::yield_now().await;
        }
        prod.abort();
        let held_err = held
            .submit(AppendRecord::new("after").unwrap())
            .expect_err("held permit after abort must fail");
        let close_res = prod.close().await;
        let ticket_res = ticket.await;

        assert_eq!(prod.unacked_records(), 0);
        assert_eq!(prod.unacked_bytes(), 0);
        match close_res {
            Ok(()) => {
                assert_eq!(prod.acked_records(), 1, "iter {iter}");
                assert!(prod.last_ack().is_some(), "iter {iter}");
                assert!(ticket_res.is_ok(), "iter {iter}: {ticket_res:?}");
                assert!(
                    matches!(held_err, AppendSessionError::SessionClosed(ref c) if c.failure().is_none()),
                    "iter {iter}: clean close must match SessionClosed(None), got {held_err:?}"
                );
            }
            Err(AppendSessionError::Aborted(_)) => {
                assert_eq!(prod.acked_records(), 0, "iter {iter}");
                assert!(prod.last_ack().is_none(), "iter {iter}");
                assert!(
                    matches!(ticket_res, Err(AppendSessionError::Aborted(_))),
                    "iter {iter}: {ticket_res:?}"
                );
                assert!(
                    matches!(
                        held_err,
                        AppendSessionError::SessionClosed(ref c)
                            if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
                    ),
                    "iter {iter}: aborted close must match SessionClosed(Some(Aborted)), got {held_err:?}"
                );
            }
            other => panic!("iter {iter}: unexpected close result: {other:?}"),
        }
    }
}

// spec: r1 A8c, E6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spec_a8c_e6_abort_before_terminal_412_wins_atomically() {
    let batch_received = Arc::new(tokio::sync::Notify::new());
    let release_412 = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let batch_received = batch_received.clone();
        let release_412 = release_412.clone();
        move |_conn_id, req, respond| {
            let batch_received = batch_received.clone();
            let release_412 = release_412.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if read_one_s2s_frame(&mut body, &mut buf, true)
                    .await
                    .is_some()
                {
                    batch_received.notify_one();
                    release_412.notified().await;
                    s2s.send_terminal(412, br#"{"seq_num_mismatch":99}"#);
                }
            }
        }
    })
    .await;

    // 1. Deterministic ordering: `abort()` fires first, then server sends terminal 412.
    {
        let sess = server
            .stream(no_retry_config())
            .append_session(AppendSessionConfig::new())
            .unwrap();
        let held = sess.reserve(64).await.unwrap();
        let ticket = sess.submit(sample_append_input()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), batch_received.notified())
            .await
            .expect("batch must reach server");

        sess.abort();
        release_412.notify_one();
        let held_err = held.submit(sample_append_input()).unwrap_err();
        let close_err = sess.close().await.unwrap_err();
        let ticket_err = ticket.await.unwrap_err();

        assert!(
            matches!(close_err, AppendSessionError::Aborted(_)),
            "{close_err:?}"
        );
        assert!(
            matches!(ticket_err, AppendSessionError::Aborted(_)),
            "{ticket_err:?}"
        );
        assert!(
            matches!(
                held_err,
                AppendSessionError::SessionClosed(ref c)
                    if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
            ),
            "{held_err:?}"
        );
    }

    // 2. Concurrent race between terminal 412 and `abort()` on both AppendSession and Producer:
    //    `close()`, `ticket`, and held-permit `submit()` must always agree atomically on either
    //    `Aborted` or `SeqNumMismatch`.
    for iter in 0..20 {
        let sess = server
            .stream(no_retry_config())
            .append_session(AppendSessionConfig::new())
            .unwrap();
        let held = sess.reserve(64).await.unwrap();
        let ticket = sess.submit(sample_append_input()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), batch_received.notified())
            .await
            .expect("batch must reach server");

        release_412.notify_one();
        if iter % 2 == 1 {
            tokio::task::yield_now().await;
        }
        sess.abort();
        let held_err = held.submit(sample_append_input()).unwrap_err();
        let close_err = sess.close().await.unwrap_err();
        let ticket_err = ticket.await.unwrap_err();

        match close_err {
            AppendSessionError::Aborted(_) => {
                assert!(
                    matches!(ticket_err, AppendSessionError::Aborted(_)),
                    "sess iter {iter}: {ticket_err:?}"
                );
                assert!(
                    matches!(
                        held_err,
                        AppendSessionError::SessionClosed(ref c)
                            if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
                    ),
                    "sess iter {iter}: {held_err:?}"
                );
            }
            AppendSessionError::SeqNumMismatch(_) => {
                assert!(
                    matches!(ticket_err, AppendSessionError::SeqNumMismatch(_)),
                    "sess iter {iter}: {ticket_err:?}"
                );
                assert!(
                    matches!(
                        held_err,
                        AppendSessionError::SessionClosed(ref c)
                            if matches!(c.failure(), Some(AppendSessionError::SeqNumMismatch(_)))
                    ),
                    "sess iter {iter}: {held_err:?}"
                );
            }
            other => panic!("sess iter {iter}: unexpected close error: {other:?}"),
        }

        let prod = server
            .stream(no_retry_config())
            .producer(ProducerConfig::new().with_linger(Duration::ZERO))
            .unwrap();
        let held = prod.reserve(64).await.unwrap();
        let ticket = prod.submit(AppendRecord::new("r0").unwrap()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), batch_received.notified())
            .await
            .expect("producer batch must reach server");

        release_412.notify_one();
        if iter % 2 == 1 {
            tokio::task::yield_now().await;
        }
        prod.abort();
        let held_err = held
            .submit(AppendRecord::new("after").unwrap())
            .unwrap_err();
        let close_err = prod.close().await.unwrap_err();
        let ticket_err = ticket.await.unwrap_err();

        match close_err {
            AppendSessionError::Aborted(_) => {
                assert!(
                    matches!(ticket_err, AppendSessionError::Aborted(_)),
                    "prod iter {iter}: {ticket_err:?}"
                );
                assert!(
                    matches!(
                        held_err,
                        AppendSessionError::SessionClosed(ref c)
                            if matches!(c.failure(), Some(AppendSessionError::Aborted(_)))
                    ),
                    "prod iter {iter}: {held_err:?}"
                );
            }
            AppendSessionError::SeqNumMismatch(_) => {
                assert!(
                    matches!(ticket_err, AppendSessionError::SeqNumMismatch(_)),
                    "prod iter {iter}: {ticket_err:?}"
                );
                assert!(
                    matches!(
                        held_err,
                        AppendSessionError::SessionClosed(ref c)
                            if matches!(c.failure(), Some(AppendSessionError::SeqNumMismatch(_)))
                    ),
                    "prod iter {iter}: {held_err:?}"
                );
            }
            other => panic!("prod iter {iter}: unexpected close error: {other:?}"),
        }
    }
}

// spec: r1 A8
#[test]
fn spec_a8_dropped_unpolled_runtime_still_settles_close() {
    let client = s2_sdk::S2::new(s2_sdk::types::S2Config::new("test-token")).unwrap();
    let (basin, stream_name) = test_basin_and_stream();
    let stream = client.basin(basin).stream(stream_name);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (sess, prod) = {
        let _guard = rt.enter();
        let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
        let prod = stream.producer(ProducerConfig::new()).unwrap();
        (sess, prod)
    };
    // Drop the spawning runtime BEFORE either background task is ever polled.
    drop(rt);

    let verify_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    verify_rt.block_on(async move {
        let sess_err = tokio::time::timeout(Duration::from_secs(2), sess.close())
            .await
            .expect("AppendSession::close() must not hang after spawning runtime drops")
            .expect_err("aborted task drop must surface AbortedError");
        assert!(
            matches!(sess_err, AppendSessionError::Aborted(_)),
            "{sess_err:?}"
        );
        assert!(!sess.is_open());
        assert_eq!(sess.unacked_bytes(), 0);

        let prod_err = tokio::time::timeout(Duration::from_secs(2), prod.close())
            .await
            .expect("Producer::close() must not hang after spawning runtime drops")
            .expect_err("aborted task drop must surface AbortedError");
        assert!(
            matches!(prod_err, AppendSessionError::Aborted(_)),
            "{prod_err:?}"
        );
        assert!(!prod.is_open());
        assert_eq!(prod.unacked_bytes(), 0);
    });
}

// spec: r1 A7, A9
#[tokio::test]
async fn spec_a7_a9_custom_waker_reading_session_state_does_not_deadlock() {
    use std::task::{Context, Wake, Waker};

    struct InspectWake<F: Fn() + Send + Sync> {
        inspect: F,
        woken: AtomicBool,
        notify: tokio::sync::Notify,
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

    let gate = Arc::new(tokio::sync::Notify::new());
    let server = gated_ack_s2s_server(gate.clone(), None).await;
    let stream = server.stream(no_retry_config());

    // 1. AppendSession: custom waker reads A9 accessors synchronously on wake.
    {
        let sess = Arc::new(stream.append_session(AppendSessionConfig::new()).unwrap());
        let mut ticket = Box::pin(sess.submit(sample_append_input()).await.unwrap());
        let observed_acked = Arc::new(AtomicU64::new(0));
        let wake = Arc::new(InspectWake {
            inspect: {
                let sess = sess.clone();
                let observed_acked = observed_acked.clone();
                move || {
                    let acked = sess.acked_batches();
                    let _ = (
                        sess.unacked_batches(),
                        sess.unacked_bytes(),
                        sess.last_ack(),
                    );
                    observed_acked.store(acked, Ordering::SeqCst);
                }
            },
            woken: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        });
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(ticket.as_mut().poll(&mut cx).is_pending());
        gate.notify_one();
        tokio::time::timeout(Duration::from_secs(2), wake.notify.notified())
            .await
            .expect("ticket waker must fire without deadlocking on accounting mutex");
        assert!(wake.woken.load(Ordering::SeqCst));
        assert_eq!(observed_acked.load(Ordering::SeqCst), 1);
        assert_eq!(ticket.await.unwrap().end.seq_num, 1);
        sess.close().await.unwrap();
    }

    // 2. Producer: custom waker reads A9 accessors synchronously on wake.
    {
        let prod = Arc::new(
            stream
                .producer(ProducerConfig::new().with_linger(Duration::ZERO))
                .unwrap(),
        );
        let mut ticket = Box::pin(prod.submit(AppendRecord::new("r0").unwrap()).await.unwrap());
        let observed_acked = Arc::new(AtomicU64::new(0));
        let wake = Arc::new(InspectWake {
            inspect: {
                let prod = prod.clone();
                let observed_acked = observed_acked.clone();
                move || {
                    let acked = prod.acked_records();
                    let _ = (
                        prod.unacked_records(),
                        prod.unacked_bytes(),
                        prod.last_ack(),
                    );
                    observed_acked.store(acked, Ordering::SeqCst);
                }
            },
            woken: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        });
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(ticket.as_mut().poll(&mut cx).is_pending());
        gate.notify_one();
        tokio::time::timeout(Duration::from_secs(2), wake.notify.notified())
            .await
            .expect("producer ticket waker must fire without deadlocking on accounting mutex");
        assert!(wake.woken.load(Ordering::SeqCst));
        assert_eq!(observed_acked.load(Ordering::SeqCst), 1);
        assert_eq!(ticket.await.unwrap().seq_num, 0);
        prod.close().await.unwrap();
    }

    // 3. Backpressured `reserve()` custom wakers woken by `close()`, `abort()`, and `S2::close()`
    //    must NEVER deadlock when synchronously re-entering A9 accessors or `client.close()`.
    {
        let client = server.client(no_retry_config());
        let (basin, stream_name) = test_basin_and_stream();
        let stream = client.basin(basin).stream(stream_name);

        // 3a. `session.close()` waking a `reserve()` waker reading A9 accessors.
        let sess = Arc::new(
            stream
                .append_session(AppendSessionConfig::new().with_max_unacked_batches(1))
                .unwrap(),
        );
        let _held = sess.reserve(64).await.unwrap();
        let mut waiting = Box::pin(sess.reserve(64));
        let wake = Arc::new(InspectWake {
            inspect: {
                let sess = sess.clone();
                move || {
                    assert!(!sess.is_open());
                    let _ = (sess.acked_batches(), sess.unacked_bytes());
                }
            },
            woken: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        });
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        let close_fut = sess.close();
        tokio::pin!(close_fut);
        let _ = futures_util::poll!(close_fut.as_mut());
        assert!(wake.woken.load(Ordering::SeqCst));
        assert!(matches!(
            waiting.await,
            Err(AppendSessionError::SessionClosed(_))
        ));
        close_fut.await.unwrap();

        // 3b. `session.abort()` waking a `reserve()` waker reading A9 accessors.
        let sess = Arc::new(
            stream
                .append_session(AppendSessionConfig::new().with_max_unacked_batches(1))
                .unwrap(),
        );
        let _held = sess.reserve(64).await.unwrap();
        let mut waiting = Box::pin(sess.reserve(64));
        let wake = Arc::new(InspectWake {
            inspect: {
                let sess = sess.clone();
                move || {
                    assert!(!sess.is_open());
                    assert_eq!(sess.unacked_bytes(), 0);
                    let _ = sess.acked_batches();
                }
            },
            woken: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        });
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        sess.abort();
        assert!(wake.woken.load(Ordering::SeqCst));
        assert!(matches!(
            waiting.await,
            Err(AppendSessionError::SessionClosed(_))
        ));

        // 3c. `S2::close()` waking a `reserve()` waker that re-enters `client.close()` + A9.
        let sess = Arc::new(
            stream
                .append_session(AppendSessionConfig::new().with_max_unacked_batches(1))
                .unwrap(),
        );
        let _held = sess.reserve(64).await.unwrap();
        let mut waiting = Box::pin(sess.reserve(64));
        let wake = Arc::new(InspectWake {
            inspect: {
                let client = client.clone();
                let sess = sess.clone();
                move || {
                    client.close();
                    assert!(!sess.is_open());
                    assert_eq!(sess.unacked_bytes(), 0);
                }
            },
            woken: AtomicBool::new(false),
            notify: tokio::sync::Notify::new(),
        });
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        client.close();
        assert!(wake.woken.load(Ordering::SeqCst));
        assert!(matches!(
            waiting.await,
            Err(AppendSessionError::SessionClosed(_))
        ));
    }
}

// spec: r1 A8a, T10
#[tokio::test]
async fn spec_a8a_producer_close_before_final_ack_with_trailing_unsolicited_ack_succeeds() {
    // 1. `Producer::close()` started BEFORE final ack + trailing unsolicited ack in same frame.
    let first_seen = Arc::new(tokio::sync::Notify::new());
    let release_frames = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let first_seen = first_seen.clone();
        let release_frames = release_frames.clone();
        move |_conn_id, req, respond| {
            let first_seen = first_seen.clone();
            let release_frames = release_frames.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if read_append_input(&mut body, &mut buf).await.is_some() {
                    first_seen.notify_one();
                    release_frames.notified().await;
                    let mut combined = BytesMut::new();
                    combined.extend_from_slice(&encode_s2s_regular_frame(
                        &proto_append_ack(0, 1),
                        false,
                    ));
                    combined.extend_from_slice(&encode_s2s_regular_frame(
                        &proto_append_ack(1, 2),
                        false,
                    ));
                    s2s.send_raw(combined.freeze(), false);
                    let _ = s2s.wait_reset().await;
                }
            }
        }
    })
    .await;

    let prod = server
        .stream(no_retry_config())
        .producer(ProducerConfig::new().with_linger(Duration::ZERO))
        .unwrap();
    let ticket = prod.submit(AppendRecord::new("r0").unwrap()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), first_seen.notified())
        .await
        .expect("batch 0 must reach server");

    let mut close_fut = Box::pin(prod.close());
    assert!(futures_util::poll!(close_fut.as_mut()).is_pending());

    release_frames.notify_one();
    tokio::time::timeout(Duration::from_secs(2), close_fut)
        .await
        .expect("producer close must settle")
        .expect("A8a: close() started before final ack must close cleanly without reading trailing unsolicited ack");
    assert_eq!(ticket.await.unwrap().seq_num, 0);
    assert_eq!(prod.acked_records(), 1);

    // 2. Reverse ordering (`A8a`, `T10`): final ack already settled (session idle on open HTTP/2
    //    stream), caller calls `close()`, AND server sends an unsolicited trailing ack before the
    //    worker task next runs — `close()` must still succeed cleanly for both AppendSession and
    //    Producer.
    let release_unsolicited = Arc::new(tokio::sync::Notify::new());
    let unsolicited_sent = Arc::new(tokio::sync::Notify::new());
    let idle_server = MockH2Server::start({
        let release_unsolicited = release_unsolicited.clone();
        let unsolicited_sent = unsolicited_sent.clone();
        move |_conn_id, req, respond| {
            let release_unsolicited = release_unsolicited.clone();
            let unsolicited_sent = unsolicited_sent.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if read_append_input(&mut body, &mut buf).await.is_some() {
                    s2s.send_ack(0, 1, false, false);
                    release_unsolicited.notified().await;
                    s2s.send_ack(1, 2, false, false);
                    unsolicited_sent.notify_one();
                    let _ = s2s.wait_reset().await;
                }
            }
        }
    })
    .await;

    // 2a. AppendSession idle close vs trailing unsolicited ack.
    {
        let sess = idle_server
            .stream(no_retry_config())
            .append_session(AppendSessionConfig::new())
            .unwrap();
        assert_eq!(
            sess.submit(sample_append_input())
                .await
                .unwrap()
                .await
                .unwrap()
                .end
                .seq_num,
            1
        );
        let mut close_fut = Box::pin(sess.close());
        assert!(futures_util::poll!(close_fut.as_mut()).is_pending());
        release_unsolicited.notify_one();
        tokio::time::timeout(Duration::from_secs(2), unsolicited_sent.notified())
            .await
            .expect("server must send unsolicited ack");
        tokio::time::timeout(Duration::from_secs(2), close_fut)
            .await
            .expect("idle AppendSession::close must settle")
            .expect("A8a: idle close() must ignore trailing unsolicited ack");
    }

    // 2b. Producer idle close vs trailing unsolicited ack.
    {
        let prod = idle_server
            .stream(no_retry_config())
            .producer(ProducerConfig::new().with_linger(Duration::ZERO))
            .unwrap();
        assert_eq!(
            prod.submit(AppendRecord::new("r0").unwrap())
                .await
                .unwrap()
                .await
                .unwrap()
                .seq_num,
            0
        );
        let mut close_fut = Box::pin(prod.close());
        assert!(futures_util::poll!(close_fut.as_mut()).is_pending());
        release_unsolicited.notify_one();
        tokio::time::timeout(Duration::from_secs(2), unsolicited_sent.notified())
            .await
            .expect("server must send unsolicited ack");
        tokio::time::timeout(Duration::from_secs(2), close_fut)
            .await
            .expect("idle Producer::close must settle")
            .expect("A8a: idle Producer::close() must ignore trailing unsolicited ack");
    }
}

// spec: r1 C12, A4c, A8c, A9
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spec_c12_a4c_client_close_wakes_reserve_waiter_and_linearizes_ack() {
    // 1. `S2::close()` wakes a backpressured `reserve()` waiter immediately.
    {
        let server = auto_ack_s2s_server().await;
        let client = server.client(no_retry_config());
        let (basin, stream_name) = test_basin_and_stream();
        let stream = client.basin(basin).stream(stream_name);

        let sess = stream
            .append_session(AppendSessionConfig::new().with_max_unacked_batches(1))
            .unwrap();
        let _held = sess.reserve(64).await.unwrap();
        let mut waiting = Box::pin(sess.reserve(64));
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());

        client.close();
        let err = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .expect("S2::close() must wake backpressured reserve() immediately")
            .expect_err("waiting reserve() must fail after S2::close()");
        assert!(
            matches!(err, AppendSessionError::SessionClosed(ref c) if c.failure().is_none()),
            "idle session close on S2::close() must yield clean SessionClosed(None), got {err:?}"
        );
    }

    // 2. Racing `S2::close()` against ack delivery never leaves `is_open() == false` with
    //    `ticket.try_ack() == None` that later flips to `Some(Ok)`.
    let batch_received = Arc::new(tokio::sync::Notify::new());
    let release_ack = Arc::new(tokio::sync::Notify::new());
    let server = MockH2Server::start({
        let batch_received = batch_received.clone();
        let release_ack = release_ack.clone();
        move |_conn_id, req, respond| {
            let batch_received = batch_received.clone();
            let release_ack = release_ack.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                if read_append_input(&mut body, &mut buf).await.is_some() {
                    batch_received.notify_one();
                    release_ack.notified().await;
                    s2s.send_ack(0, 1, false, false);
                    let _ = s2s.wait_reset().await;
                }
            }
        }
    })
    .await;

    for iter in 0..20 {
        let client = server.client(no_retry_config());
        let (basin, stream_name) = test_basin_and_stream();
        let stream = client.basin(basin).stream(stream_name);
        let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
        let mut ticket = sess.submit(sample_append_input()).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), batch_received.notified())
            .await
            .expect("batch must reach server");

        release_ack.notify_one();
        if iter % 2 == 1 {
            tokio::task::yield_now().await;
        }
        client.close();
        assert!(!sess.is_open());
        let immediate = ticket.try_ack();
        let close_res = sess.close().await;
        match close_res {
            Ok(()) => {
                assert!(
                    matches!(immediate, Some(Ok(_))),
                    "iter {iter}: if ack won before S2::close() returned, ticket.try_ack() must already be Some(Ok), got {immediate:?}"
                );
                assert_eq!(sess.acked_batches(), 1);
            }
            Err(AppendSessionError::Aborted(_)) => {
                assert!(
                    !matches!(immediate, Some(Ok(_))),
                    "iter {iter}: aborted session cannot have Ok ticket"
                );
                assert!(matches!(ticket.await, Err(AppendSessionError::Aborted(_))));
                assert_eq!(sess.acked_batches(), 0);
            }
            other => panic!("iter {iter}: unexpected close result: {other:?}"),
        }
    }
}
