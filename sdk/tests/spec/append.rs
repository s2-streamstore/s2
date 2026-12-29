use std::{
    error::Error as StdError,
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use bytes::BytesMut;
use futures_core::FusedFuture as _;
use futures_util::FutureExt as _;
use s2_sdk::{
    error::AppendError,
    producer::ProducerConfig,
    session::{AppendSessionConfig, AppendSessionStatus},
    types::{AppendInput, AppendRecord, AppendRetryPolicy, Header, Http2Config, RetryConfig},
};

use crate::support::*;

const ONE_MIB: usize = 1024 * 1024;

// spec: r1 A2, A2a, A2b, A2c, A2d, A2e, A3a, A4, A5, E7
#[tokio::test]
async fn spec_a2_split_reserve_submit_shrink_and_overflow() {
    let mut srv = ScriptedServer::start().await;
    let stream = srv.stream(no_retry_config());

    // 1. AppendSession: reserve() validates before waiting for capacity (with E7 context),
    //    oversized permit.submit() rejects and releases reservation, and smaller permit.submit()
    //    shrinks the reservation immediately to wake a blocked waiter.
    {
        let sess = stream
            .append_session(AppendSessionConfig::new().with_max_unacked_bytes(ONE_MIB))
            .unwrap();

        for bad in [0usize, 7, ONE_MIB + 1] {
            let err = sess.reserve(bad).await.unwrap_err();
            assert_eq!(err_kind(&err), "Validation");
            assert!(err.has_no_side_effects());
            let msg = err.to_string();
            assert!(
                msg.contains("append_session")
                    && msg.contains("test-basin")
                    && msg.contains("test-stream"),
                "E7 context missing: {msg}"
            );
        }

        // Oversized permit.submit() rejects with E7 context and releases the permit.
        let small_permit = sess.reserve(10).await.unwrap();
        assert_eq!(small_permit.reserved_bytes(), 10);
        let err = small_permit.submit(sized_append_input(100)).unwrap_err();
        assert_eq!(err_kind(&err), "Validation");
        let msg = err.to_string();
        assert!(
            msg.contains("append_session")
                && msg.contains("test-basin")
                && msg.contains("test-stream"),
            "E7 context missing: {msg}"
        );
        assert_eq!(sess.state().unacked_bytes, 0);

        // A2e overflow via BatchPermit::submit() rejects with ValidationError, releases the
        // reservation immediately to wake a blocked FIFO waiter, and leaves the session open.
        let ovf_permit = sess.reserve(700 * 1024).await.unwrap();
        let mut ovf_waiter = Box::pin(sess.reserve(700 * 1024));
        assert!(futures_util::poll!(ovf_waiter.as_mut()).is_pending());
        let err = ovf_permit
            .submit(sample_append_input().with_match_seq_num(u64::MAX))
            .unwrap_err();
        assert_eq!(err_kind(&err), "Validation");
        assert!(err.has_no_side_effects());
        let p_after_ovf = tokio::time::timeout(Duration::from_secs(1), ovf_waiter)
            .await
            .expect("A2e permit.submit() rejection must release reservation to wake FIFO waiter")
            .unwrap();
        drop(p_after_ovf);
        let st = sess.state();
        assert!(st.is_open());
        assert_eq!(st.unacked_bytes, 0);

        // Empty batch, invalid 37-byte fence record (52 metered bytes, fitting within the 128-byte
        // permit to isolate record validation from reservation-size checks), and > 1 MiB record
        // via BatchPermit::submit() reject with ValidationError (E7), release the
        // reservation, and leave the session open.
        for (bad_input, expected_detail) in [
            (
                AppendInput::new(std::iter::empty::<AppendRecord>()),
                "batch is empty",
            ),
            (
                AppendInput::from(
                    AppendRecord::new(vec![b'x'; 37]).with_headers([Header::new("", "fence")]),
                ),
                "fencing token exceeds 36 bytes",
            ),
            (
                AppendInput::from(AppendRecord::new(vec![b'x'; ONE_MIB])),
                "record size in metered bytes",
            ),
        ] {
            let permit = sess.reserve(128).await.unwrap();
            let err = permit.submit(bad_input).unwrap_err();
            assert_eq!(err_kind(&err), "Validation");
            assert!(err.has_no_side_effects());
            let msg = err.to_string();
            assert!(
                msg.contains("append_session")
                    && msg.contains("test-basin")
                    && msg.contains("test-stream")
                    && msg.contains(expected_detail),
                "unexpected ValidationError: {msg}"
            );
            let st = sess.state();
            assert!(st.is_open());
            assert_eq!(st.unacked_bytes, 0);
        }

        // Over-reserved permit (700 KiB) blocks a second 700 KiB waiter on a 1 MiB budget;
        // submitting a tiny batch shrinks the reservation immediately and wakes the waiter BEFORE
        // the server acks the first batch!
        let big_permit = sess.reserve(700 * 1024).await.unwrap();
        let mut waiting = Box::pin(sess.reserve(700 * 1024));
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());

        // Invalid reserve() still fails immediately while capacity is full.
        let err = tokio::time::timeout(Duration::from_millis(200), sess.reserve(ONE_MIB + 1))
            .await
            .expect("validation must not wait for capacity")
            .unwrap_err();
        assert_eq!(err_kind(&err), "Validation");

        let t0 = big_permit.submit(sample_append_input()).unwrap();
        let p_woken = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("shrinking reservation on permit.submit() must wake blocked waiter immediately")
            .unwrap();
        drop(p_woken);

        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;
        attempt.ack(0, 1);
        assert_eq!(t0.await.unwrap().end.seq_num, 1);
        sess.close().await.unwrap();
    }

    // 2. Producer: record > max_batch_bytes (E7), oversized permit.submit(), reservation shrink on
    //    smaller permit.submit(), and A5 sequence-number overflow releasing the full oversized
    //    reservation to unblock a waiting reserve().
    {
        let prod = stream
            .producer(
                ProducerConfig::new()
                    .with_max_unacked_bytes(ONE_MIB)
                    .with_max_batch_bytes(64)
                    .with_linger(Duration::from_secs(60)),
            )
            .unwrap();

        let err = prod
            .submit(AppendRecord::new(vec![b'a'; 100]))
            .await
            .unwrap_err();
        assert_eq!(err_kind(&err), "Validation");
        assert!(err.has_no_side_effects());
        let msg = err.to_string();
        assert!(
            msg.contains("producer") && msg.contains("test-basin") && msg.contains("test-stream"),
            "E7 context missing: {msg}"
        );

        let r_permit = prod.reserve(16).await.unwrap();
        let err = r_permit
            .submit(AppendRecord::new(vec![b'b'; 20]))
            .unwrap_err();
        assert_eq!(err_kind(&err), "Validation");
        assert_eq!(prod.state().unacked_bytes, 0);

        // Record validation on RecordPermit::submit():
        // - 37-byte fence record (52 metered bytes <= 64 reserved) isolates A2c record validation
        //   from reservation-size checks;
        // - > 1 MiB record reports A2a record size validation before reservation-size checks.
        for (bad_record, expected_detail) in [
            (
                AppendRecord::new(vec![b'x'; 37]).with_headers([Header::new("", "fence")]),
                "fencing token exceeds 36 bytes",
            ),
            (
                AppendRecord::new(vec![b'b'; ONE_MIB]),
                "record size in metered bytes",
            ),
        ] {
            let permit = prod.reserve(64).await.unwrap();
            let err = permit.submit(bad_record).unwrap_err();
            assert_eq!(err_kind(&err), "Validation");
            assert!(err.has_no_side_effects());
            let msg = err.to_string();
            assert!(
                msg.contains("producer")
                    && msg.contains("test-basin")
                    && msg.contains("test-stream")
                    && msg.contains(expected_detail),
                "unexpected ValidationError: {msg}"
            );
            let st = prod.state();
            assert!(st.is_open());
            assert_eq!(st.unacked_bytes, 0);
        }

        // Reservation shrink on Producer::permit.submit().
        let prod_shrink = stream
            .producer(
                ProducerConfig::new()
                    .with_max_unacked_bytes(ONE_MIB)
                    .with_max_batch_bytes(512 * 1024)
                    .with_linger(Duration::from_secs(60)),
            )
            .unwrap();
        let hold = prod_shrink.reserve(512 * 1024).await.unwrap();
        let big = prod_shrink.reserve(512 * 1024).await.unwrap();
        let mut waiting = Box::pin(prod_shrink.reserve(256 * 1024));
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());
        let t = big.submit(AppendRecord::new("tiny")).unwrap();
        let p2 = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("Producer permit.submit() shrink must wake blocked waiter immediately")
            .unwrap();
        drop(p2);
        drop(hold);
        let close_fut = prod_shrink.close();
        let server_task = tokio::spawn(async move {
            let mut attempt = srv.accept().await;
            let _ = attempt.recv().await;
            attempt.ack(0, 1);
            attempt.eof();
            (srv, attempt)
        });
        close_fut.await.unwrap();
        assert_eq!(t.await.unwrap().seq_num, 0);
        let (mut srv, _attempt) = server_task.await.unwrap();

        // A5 overflow via split reserve(512 KiB) + permit.submit() releases full 512 KiB and
        // immediately wakes a blocked waiter without closing the producer.
        let prod_ovf = srv
            .stream(no_retry_config())
            .producer(
                ProducerConfig::new()
                    .with_max_unacked_bytes(ONE_MIB)
                    .with_max_batch_bytes(512 * 1024)
                    .with_max_batch_records(1)
                    .with_linger(Duration::from_secs(60))
                    .with_match_seq_num(u64::MAX - 1),
            )
            .unwrap();
        let t0 = prod_ovf.submit(AppendRecord::new("last")).await.unwrap();
        let mut attempt = srv.accept().await;
        let f0 = attempt.recv().await;
        assert_eq!(f0.match_seq_num, Some(u64::MAX - 1));
        attempt.ack(u64::MAX - 1, u64::MAX);
        assert_eq!(t0.await.unwrap().seq_num, u64::MAX - 1);

        let hold = prod_ovf.reserve(512 * 1024).await.unwrap();
        let p_ovf = prod_ovf.reserve(512 * 1024).await.unwrap();
        let mut waiter = Box::pin(prod_ovf.reserve(256 * 1024));
        assert!(futures_util::poll!(waiter.as_mut()).is_pending());
        let err = p_ovf.submit(AppendRecord::new("overflow")).unwrap_err();
        assert_eq!(err_kind(&err), "Validation");
        assert!(err.has_no_side_effects());
        let p_woken = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("A5 overflow must release the full oversized permit reservation")
            .unwrap();
        drop(p_woken);
        drop(hold);
        let st = prod_ovf.state();
        assert!(st.is_open());
        assert_eq!(st.unacked_bytes, 0);
        prod_ovf.close().await.unwrap();
        prod.close().await.unwrap();
    }

    // 3. Invalid session/producer configs fail at open time with E7 context (including Producer's
    //    C2 static bound `max_unacked_bytes >= 2 * max_batch_bytes`).
    let err = stream
        .append_session(AppendSessionConfig::new().with_max_unacked_bytes(0))
        .unwrap_err();
    assert_eq!(err_kind(&err), "Validation");
    assert!(err.has_no_side_effects() && !err.is_retryable());
    let msg = err.to_string();
    assert!(
        msg.contains("append_session") && msg.contains("test-basin") && msg.contains("test-stream"),
        "{msg}"
    );

    for bad_cfg in [
        ProducerConfig::new().with_max_batch_records(0),
        ProducerConfig::new().with_max_unacked_bytes(ONE_MIB),
        ProducerConfig::new()
            .with_max_batch_bytes(600 * 1024)
            .with_max_unacked_bytes(1_200 * 1024 - 1),
    ] {
        let err = stream.producer(bad_cfg).unwrap_err();
        assert_eq!(err_kind(&err), "Validation");
        assert!(err.has_no_side_effects() && !err.is_retryable());
        let msg = err.to_string();
        assert!(
            msg.contains("producer") && msg.contains("test-basin") && msg.contains("test-stream"),
            "{msg}"
        );
    }
}

// spec: r1 A5, A5a, C2
#[tokio::test]
async fn spec_a5a_producer_immediate_submit_and_coalescing() {
    let cfg = || {
        ProducerConfig::new()
            .with_max_unacked_bytes(ONE_MIB)
            .with_max_batch_bytes(512 * 1024)
            .with_linger(Duration::MAX)
    };

    // 1. A5 / A5a: with `max_unacked_bytes >= 2 * max_batch_bytes`, an arriving record that cannot
    //    fit completes and immediately submits the preceding batch even with `linger =
    //    Duration::MAX`, while the overflow record stays lingering until flushed/closed.
    {
        let mut srv = ScriptedServer::start().await;
        let prod = srv.stream(no_retry_config()).producer(cfg()).unwrap();
        let rec = AppendRecord::new(vec![b'x'; 300 * 1024]);
        let t0 = prod.submit(rec.clone()).await.unwrap();
        let t1 = prod.submit(rec).await.unwrap();

        let mut attempt = srv.accept().await;
        let f0 = tokio::time::timeout(Duration::from_secs(2), attempt.recv())
            .await
            .expect("A5a: completed batch must submit immediately without waiting for linger");
        assert_eq!(f0.records.len(), 1);
        attempt.ack(0, 1);
        assert_eq!(t0.await.unwrap().seq_num, 0);

        // Record 1 stays lingering until close() flushes it.
        assert!(
            tokio::time::timeout(
                Duration::from_millis(80),
                read_append_input(&mut attempt.body, &mut attempt.buf),
            )
            .await
            .is_err(),
            "overflow record must stay lingering while partial"
        );
        let close_task = tokio::spawn(async move { prod.close().await });
        let f1 = attempt.recv().await;
        assert_eq!(f1.records.len(), 1);
        attempt.ack(1, 2);
        close_task.await.unwrap().unwrap();
        assert_eq!(t1.await.unwrap().seq_num, 1);
    }

    // 2. While Batch 1 is in flight, partial batch MUST NOT cut prematurely; once Batch 1 acks, a
    //    waiter whose record fits coalesces with the partial batch into a single 2-record batch.
    {
        let mut srv = ScriptedServer::start().await;
        let prod = Arc::new(
            srv.stream(no_retry_config())
                .producer(cfg().with_linger(Duration::from_secs(3600)))
                .unwrap(),
        );
        let t1 = prod
            .submit(AppendRecord::new(vec![b'a'; 500 * 1024]))
            .await
            .unwrap();
        let flush1 = tokio::spawn({
            let prod = prod.clone();
            async move { prod.flush().await }
        });
        let mut attempt = srv.accept().await;
        assert_eq!(attempt.recv().await.records.len(), 1);

        let t2 = prod
            .submit(AppendRecord::new(vec![b'b'; 200 * 1024]))
            .await
            .unwrap();
        let mut ry = Box::pin(prod.reserve(400 * 1024));
        assert!(futures_util::poll!(ry.as_mut()).is_pending());

        assert!(
            tokio::time::timeout(
                Duration::from_millis(80),
                read_append_input(&mut attempt.body, &mut attempt.buf),
            )
            .await
            .is_err(),
            "A5: must not cut partial batch while Batch 1 is still in flight"
        );

        attempt.ack(0, 1);
        flush1.await.unwrap().unwrap();
        assert_eq!(t1.await.unwrap().seq_num, 0);

        let py = tokio::time::timeout(Duration::from_secs(2), ry)
            .await
            .expect("reserve must unblock after Batch 1 acks")
            .unwrap();
        let t3 = py
            .submit(AppendRecord::new(vec![b'c'; 200 * 1024]))
            .unwrap();
        let flush2 = tokio::spawn({
            let prod = prod.clone();
            async move { prod.flush().await }
        });
        assert_eq!(
            attempt.recv().await.records.len(),
            2,
            "A5: Record 2 and Record 3 must coalesce into a single 2-record batch"
        );
        attempt.ack(1, 3);
        flush2.await.unwrap().unwrap();
        assert_eq!(t2.await.unwrap().seq_num, 1);
        assert_eq!(t3.await.unwrap().seq_num, 2);
        prod.close().await.unwrap();
    }
}

// spec: r1 A5, A5a
#[tokio::test]
async fn spec_a5_a5a_producer_positive_linger_expiry_and_coalescing() {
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

    // Waiting for record 1's ack proves its linger expired before submitting record 2, so the two
    // records are emitted as separate 1-record batches (`A5`, `A5a`) without wall-clock sleeps.
    {
        let prod = server
            .stream(no_retry_config())
            .producer(ProducerConfig::new().with_linger(Duration::from_millis(20)))
            .unwrap();
        let t1 = prod.submit(AppendRecord::new("a")).await.unwrap();
        assert_eq!(t1.await.unwrap().seq_num, 0);
        let t2 = prod.submit(AppendRecord::new("b")).await.unwrap();
        assert_eq!(t2.await.unwrap().seq_num, 1);
        prod.close().await.unwrap();
        assert_eq!(
            *batch_sizes.lock().unwrap(),
            vec![1, 1],
            "record submitted after previous record's linger expires must start a new batch"
        );
    }

    // Two records submitted within the same linger window coalesce into a single 2-record batch.
    batch_sizes.lock().unwrap().clear();
    {
        let prod = server
            .stream(no_retry_config())
            .producer(ProducerConfig::new().with_linger(Duration::from_millis(200)))
            .unwrap();
        let t1 = prod.submit(AppendRecord::new("e")).await.unwrap();
        let t2 = prod.submit(AppendRecord::new("f")).await.unwrap();
        assert_eq!(t1.await.unwrap().seq_num, 0);
        assert_eq!(t2.await.unwrap().seq_num, 1);
        prod.close().await.unwrap();
        assert_eq!(
            *batch_sizes.lock().unwrap(),
            vec![2],
            "records submitted within the same linger window must coalesce"
        );
    }
}

// spec: r1 A6, A6a, A8b, E5, E5a, E5c, T10
#[tokio::test]
async fn spec_a6_e5_backoff_abort_coalesced_ack_412_and_wrapper_methods() {
    // 1. Row 8 (`A6a`): Attempt 1 fails with `server_draining` (definite); aborted during retry
    //    backoff before Attempt 2 -> all pending tickets receive SessionClosed(Aborted), close()
    //    receives Aborted.
    {
        let mut srv = ScriptedServer::start().await;
        let retry = RetryConfig::new()
            .with_max_attempts(3)
            .with_min_base_delay(Duration::from_secs(10))
            .with_max_base_delay(Duration::from_secs(10));
        let sess = srv
            .stream(retry)
            .append_session(AppendSessionConfig::new())
            .unwrap();
        let ta = sess.submit(sample_append_input()).await.unwrap();
        let tb = sess.submit(sample_append_input()).await.unwrap();

        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;
        attempt.terminal(503, br#"{"code":"server_draining","message":"draining"}"#);
        let _ = drain_until_cancel(
            &mut attempt.body,
            "Attempt 1 must end after terminal 503 before aborting during retry backoff",
        )
        .await;
        sess.abort();

        assert_eq!(err_kind(&ta.await.unwrap_err()), "SessionClosed(Aborted)");
        assert_eq!(err_kind(&tb.await.unwrap_err()), "SessionClosed(Aborted)");
        assert_eq!(err_kind(&sess.close().await.unwrap_err()), "Aborted");
    }

    // 2. T10 + A6: Ack + terminal 412 delivered in one coalesced write -> Producer settles r0 Ok
    //    and preserves exact SeqNumMismatch on r1 and close().
    {
        let mut srv = ScriptedServer::start().await;
        let prod = srv
            .stream(no_retry_config())
            .producer(
                ProducerConfig::new()
                    .with_max_batch_records(1)
                    .with_linger(Duration::from_secs(60)),
            )
            .unwrap();
        let r0 = prod.submit(AppendRecord::new("r0")).await.unwrap();
        let r1 = prod.submit(AppendRecord::new("r1")).await.unwrap();

        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;
        let _ = attempt.recv().await;
        let mut combined = BytesMut::new();
        combined.extend_from_slice(&encode_s2s_regular_frame(&proto_append_ack(0, 1), false));
        combined.extend_from_slice(&encode_s2s_terminal_frame(
            412,
            br#"{"seq_num_mismatch":1}"#,
        ));
        attempt.raw(combined.freeze(), true);

        assert_eq!(r0.await.unwrap().seq_num, 0);
        assert_eq!(err_kind(&r1.await.unwrap_err()), "SeqNumMismatch");
        assert_eq!(err_kind(&prod.close().await.unwrap_err()), "SeqNumMismatch");
    }

    // 3. E5 / E5a / E5c Rust wrapper methods on 1-layer and 2-layer outcomes (Attempt 1 EOF ->
    //    retry Attempt 2 terminal 412 while A & B are sent and C is unsent behind the 64 KiB H2
    //    window).
    {
        let mut srv = ScriptedServer::start().await;
        let sess = srv
            .stream(fast_retry_config(2).with_append_retry_policy(AppendRetryPolicy::All))
            .append_session(AppendSessionConfig::new())
            .unwrap();
        let ta = sess.submit(sized_append_input(40 * 1024)).await.unwrap();
        let tb = sess.submit(sized_append_input(40 * 1024)).await.unwrap();
        let tc = sess.submit(sized_append_input(1024)).await.unwrap();

        let mut a1 = srv.accept().await;
        let _ = read_exact_h2_bytes(&mut a1.body, 50 * 1024).await;
        a1.eof();
        drop(a1);

        let mut a2 = srv.accept().await;
        let _ = read_exact_h2_bytes(&mut a2.body, 50 * 1024).await;
        a2.terminal(412, br#"{"seq_num_mismatch":99}"#);

        let ea = ta.await.unwrap_err();
        let eb = tb.await.unwrap_err();
        let ec = tc.await.unwrap_err();
        let eclose = sess.close().await.unwrap_err();

        assert_eq!(err_kind(&ea), "Indefinite(SeqNumMismatch)");
        assert_eq!(err_kind(&eb), "Indefinite(SeqNumMismatch)");
        assert_eq!(err_kind(&ec), "SessionClosed(Indefinite(SeqNumMismatch))");
        assert_eq!(err_kind(&eclose), "Indefinite(SeqNumMismatch)");
        assert!(!ea.has_no_side_effects());
        assert!(
            ea.source()
                .and_then(|s| s.downcast_ref::<AppendError>())
                .is_some(),
            "IndefiniteAppend::source() must expose inner AppendError"
        );
        for (label, err) in [("A", &ea), ("B", &eb), ("C", &ec), ("close", &eclose)] {
            assert!(err.server_error().is_none(), "E5a {label}: {err:?}");
            assert!(
                matches!(err.root_cause(), AppendError::SeqNumMismatch(_)),
                "E5c {label}: {err:?}"
            );
            let s2_err: s2_sdk::S2Error = err.clone().into();
            assert!(s2_err.server_error().is_none(), "E5a S2Error {label}");
            assert!(
                matches!(s2_err.root_cause(), s2_sdk::S2Error::SeqNumMismatch(_)),
                "E5c S2Error {label}"
            );
        }
    }
}

// spec: r1 A8a, A8c, T8
#[tokio::test]
async fn spec_a8_t8_close_idempotent_cancel_wait_and_drop_aborts() {
    let mut srv = ScriptedServer::start().await;
    let stream = srv.stream(no_retry_config());

    // 1. Dropping close() cancels only the wait (T8); concurrent/repeated close() all return Ok.
    let sess = Arc::new(stream.append_session(AppendSessionConfig::new()).unwrap());
    let ticket = sess.submit(sample_append_input()).await.unwrap();
    let mut attempt = srv.accept().await;
    let _ = attempt.recv().await;

    {
        let mut close_fut = Box::pin(sess.close());
        assert!(futures_util::poll!(close_fut.as_mut()).is_pending());
        drop(close_fut);
    }
    assert_eq!(
        err_kind(&sess.submit(sample_append_input()).await.unwrap_err()),
        "SessionClosed(None)"
    );

    let c1 = tokio::spawn({
        let sess = sess.clone();
        async move { sess.close().await }
    });
    let c2 = tokio::spawn({
        let sess = sess.clone();
        async move { sess.close().await }
    });
    attempt.ack(0, 1);
    assert_eq!(ticket.await.unwrap().end.seq_num, 1);
    c1.await.unwrap().unwrap();
    c2.await.unwrap().unwrap();
    sess.close().await.unwrap();

    // 2. Dropping AppendSession with an in-flight batch aborts with indefinite AbortedError.
    let drop_sess = stream.append_session(AppendSessionConfig::new()).unwrap();
    let drop_ticket = drop_sess.submit(sample_append_input()).await.unwrap();
    let mut attempt = srv.accept().await;
    let _ = attempt.recv().await;
    drop(drop_sess);
    let err = drop_ticket.await.unwrap_err();
    assert_eq!(err_kind(&err), "Aborted");
    assert!(!err.has_no_side_effects());

    // 3. Dropping Producer with buffered records fails all tickets with SessionClosed(Aborted)
    //    without sending any HTTP request.
    let reqs_before = srv.server.request_count();
    let drop_prod = stream
        .producer(ProducerConfig::new().with_linger(Duration::from_secs(60)))
        .unwrap();
    let p1 = drop_prod.submit(AppendRecord::new("buf-1")).await.unwrap();
    let p2 = drop_prod.submit(AppendRecord::new("buf-2")).await.unwrap();
    drop(drop_prod);
    for t in [p1, p2] {
        assert_eq!(err_kind(&t.await.unwrap_err()), "SessionClosed(Aborted)");
    }
    assert_eq!(srv.server.request_count(), reqs_before);
}

// spec: r1 A4, A8a, A8c, A9, A9a, A9e
#[tokio::test]
async fn spec_a8_a9_held_permits_zero_unacked_bytes_on_close_and_do_not_keep_session_open() {
    let mut srv = ScriptedServer::start().await;
    let stream = srv.stream(no_retry_config());

    for mode in HandleMode::ALL {
        // close() never waits for unsubmitted permits, zeroes unacked_bytes immediately, rejects
        // permit.submit() with clean SessionClosed(None), and makes drop(permit) a no-op.
        let handle = AppendHandle::open(mode, &stream);
        let p1 = handle.reserve(1024).await.unwrap();
        let p2 = handle.reserve(2048).await.unwrap();
        assert!(handle.is_open());
        assert_eq!(handle.unacked_bytes(), 3072);
        assert_eq!(handle.unacked_count(), 0);

        let mut close_fut = Box::pin(handle.close());
        // First poll starts clean close synchronously on an empty session and immediately zeroes
        // held-permit bytes before yielding (`A8a`, `A9`).
        let first_poll = futures_util::poll!(close_fut.as_mut());
        assert!(matches!(handle.status(), AppendSessionStatus::Closed));
        assert_eq!(handle.unacked_bytes(), 0);
        assert_eq!(handle.unacked_count(), 0);
        match first_poll {
            Poll::Ready(res) => res.unwrap(),
            Poll::Pending => tokio::time::timeout(Duration::from_secs(1), close_fut)
                .await
                .expect("close must not wait on held permits")
                .unwrap(),
        }
        assert_eq!(
            err_kind(&p1.submit_sample().unwrap_err()),
            "SessionClosed(None)"
        );
        drop(p2);
        assert_eq!(handle.unacked_bytes(), 0);

        // Held permit + pending batch: final ack during `Closing` zeroes held-permit bytes
        // atomically before `close()` completes.
        let handle = AppendHandle::open(mode, &stream);
        let held = handle.reserve(1024).await.unwrap();
        let ticket = handle.submit_sample().await.unwrap();
        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;
        let mut close_fut = Box::pin(handle.close());
        assert!(futures_util::poll!(close_fut.as_mut()).is_pending());
        assert!(matches!(handle.status(), AppendSessionStatus::Closing));
        assert!(handle.unacked_bytes() > 1024);
        attempt.ack(0, 1);
        tokio::time::timeout(Duration::from_secs(1), close_fut)
            .await
            .expect("close must finish once final ack commits")
            .unwrap();
        assert!(matches!(handle.status(), AppendSessionStatus::Closed));
        assert_eq!(handle.unacked_bytes(), 0);
        assert_eq!(ticket.await.unwrap(), 0);
        assert_eq!(
            err_kind(&held.submit_sample().unwrap_err()),
            "SessionClosed(None)"
        );

        // Permits and tickets do NOT keep the handle open when dropped.
        let handle = AppendHandle::open_with_linger(mode, &stream, Duration::from_secs(60));
        let held = handle.reserve(64).await.unwrap();
        let ticket = handle.submit_sample().await.unwrap();
        let _attempt = if mode == HandleMode::Session {
            let mut a = srv.accept().await;
            let _ = a.recv().await;
            Some(a)
        } else {
            None
        };
        drop(handle);

        let err = tokio::time::timeout(Duration::from_secs(2), ticket)
            .await
            .expect("dropping handle must abort even while permit and ticket are alive")
            .unwrap_err();
        let expected_ticket = match mode {
            HandleMode::Session => "Aborted",
            HandleMode::Producer => "SessionClosed(Aborted)",
        };
        assert_eq!(err_kind(&err), expected_ticket, "{mode:?}");
        assert_eq!(
            err_kind(&held.submit_sample().unwrap_err()),
            "SessionClosed(Aborted)",
            "{mode:?}"
        );
    }
}

// spec: r1 A7, T8
#[tokio::test]
async fn spec_a7_append_session_flush_cancel_safe_and_excludes_held_permits() {
    let mut srv = ScriptedServer::start().await;
    let sess = srv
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
    let mut attempt = srv.accept().await;
    let _ = attempt.recv().await;

    // Repeated canceled flush() waits stay bounded without disturbing the session (`T8`).
    for _ in 0..64 {
        let mut canceled = Box::pin(sess.flush());
        assert!(futures_util::poll!(canceled.as_mut()).is_pending());
        drop(canceled);
    }
    assert!(sess.state().is_open());

    let mut second = Box::pin(sess.flush());
    assert!(futures_util::poll!(second.as_mut()).is_pending());
    attempt.ack(0, 1);
    second.await.unwrap();
    assert_eq!(t1.await.unwrap().end.seq_num, 1);
    assert_eq!(sess.state().acked_batches, 1);

    drop(held);
    sess.close().await.unwrap();

    // Producer: canceling flush() after polling preserves the cut command so the lingering batch
    // still sends immediately without waiting for the 60 s linger (`A7`, `T8`).
    let prod = srv
        .stream(no_retry_config())
        .producer(ProducerConfig::new().with_linger(Duration::from_secs(60)))
        .unwrap();
    let rec_ticket = prod.submit(AppendRecord::new("cut")).await.unwrap();
    {
        let mut canceled_flush = std::pin::pin!(prod.flush());
        assert!(futures_util::poll!(canceled_flush.as_mut()).is_pending());
    }
    let mut prod_attempt = srv.accept().await;
    let batch = prod_attempt.recv().await;
    assert_eq!(batch.records.len(), 1);
    prod_attempt.ack(0, 1);
    assert_eq!(rec_ticket.await.unwrap().seq_num, 0);
    prod.close().await.unwrap();
}

// spec: r1 A4c, A6a, A8c, E6
#[tokio::test]
async fn spec_a8c_ticket_fused_and_h2_window_abort() {
    let mut srv = ScriptedServer::start().await;
    let stream = srv.stream(no_retry_config());

    // 1. now_or_never() + FusedFuture + cached re-await on both AppendSession (sent -> Aborted) and
    //    lingering Producer (unsent -> SessionClosed(Aborted)).
    {
        let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
        let mut ticket = sess.submit(sample_append_input()).await.unwrap();
        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;
        assert!(!ticket.is_terminated() && (&mut ticket).now_or_never().is_none());

        sess.abort();
        assert_eq!(err_kind(&sess.close().await.unwrap_err()), "Aborted");
        assert_eq!(
            err_kind(&(&mut ticket).now_or_never().expect("settled").unwrap_err()),
            "Aborted"
        );
        assert!(ticket.is_terminated());
        assert_eq!(err_kind(&ticket.await.unwrap_err()), "Aborted");
    }
    {
        let prod = stream
            .producer(ProducerConfig::new().with_linger(Duration::from_secs(60)))
            .unwrap();
        let mut ticket = prod.submit(AppendRecord::new("hi")).await.unwrap();
        assert!(!ticket.is_terminated() && (&mut ticket).now_or_never().is_none());

        prod.abort();
        assert_eq!(err_kind(&prod.close().await.unwrap_err()), "Aborted");
        assert_eq!(
            err_kind(&(&mut ticket).now_or_never().expect("settled").unwrap_err()),
            "SessionClosed(Aborted)"
        );
        assert!(ticket.is_terminated());
        assert_eq!(
            err_kind(&ticket.await.unwrap_err()),
            "SessionClosed(Aborted)"
        );
    }

    // 2. Real 65 KiB HTTP/2 initial window partial-send abort: A & B sent -> Aborted, C unsent ->
    //    SessionClosed(Aborted), waiting reserve() -> SessionClosed(Aborted), close() -> Aborted,
    //    repeated abort() is a no-op.
    {
        let sess = stream
            .append_session(AppendSessionConfig::new().with_max_unacked_bytes(ONE_MIB))
            .unwrap();
        let ta = sess.submit(sized_append_input(40 * 1024)).await.unwrap();
        let tb = sess.submit(sized_append_input(40 * 1024)).await.unwrap();
        let tc = sess.submit(sized_append_input(1024)).await.unwrap();
        let mut attempt = srv.accept().await;
        let _ = read_exact_h2_bytes(&mut attempt.body, 50 * 1024).await;

        let mut waiting = Box::pin(sess.reserve(ONE_MIB));
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());

        sess.abort();

        let reserve_err = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("A4c/A8c: waiting reserve must wake immediately on abort")
            .unwrap_err();
        assert_eq!(err_kind(&reserve_err), "SessionClosed(Aborted)");
        assert!(reserve_err.has_no_side_effects());

        let ea = ta.await.unwrap_err();
        let eb = tb.await.unwrap_err();
        let ec = tc.await.unwrap_err();
        assert_eq!(err_kind(&ea), "Aborted");
        assert_eq!(err_kind(&eb), "Aborted");
        assert!(!ea.is_retryable() && !ea.has_no_side_effects());
        assert_eq!(err_kind(&ec), "SessionClosed(Aborted)");
        assert!(ec.has_no_side_effects());
        assert_eq!(err_kind(&sess.close().await.unwrap_err()), "Aborted");
        assert_eq!(
            err_kind(&sess.submit(sample_append_input()).await.unwrap_err()),
            "SessionClosed(Aborted)"
        );
        sess.abort();
        assert_eq!(err_kind(&sess.close().await.unwrap_err()), "Aborted");
    }

    // 3. Producer::abort() with an in-flight batch + lingering partial batch + waiting reserve().
    {
        let prod = Arc::new(
            stream
                .producer(
                    ProducerConfig::new()
                        .with_max_unacked_bytes(ONE_MIB)
                        .with_max_batch_bytes(512 * 1024)
                        .with_linger(Duration::from_secs(60)),
                )
                .unwrap(),
        );
        let t_inflight = prod
            .submit(AppendRecord::new(vec![b'a'; 400 * 1024]))
            .await
            .unwrap();
        let flush_task = tokio::spawn({
            let prod = prod.clone();
            async move { prod.flush().await }
        });
        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;

        let t_partial = prod
            .submit(AppendRecord::new(vec![b'b'; 400 * 1024]))
            .await
            .unwrap();
        let mut waiting = Box::pin(prod.reserve(400 * 1024));
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());

        prod.abort();

        let wait_err = tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .expect("waiting producer reserve must wake immediately on abort")
            .unwrap_err();
        assert_eq!(err_kind(&wait_err), "SessionClosed(Aborted)");
        assert_eq!(err_kind(&t_inflight.await.unwrap_err()), "Aborted");
        assert_eq!(
            err_kind(&t_partial.await.unwrap_err()),
            "SessionClosed(Aborted)"
        );
        assert_eq!(err_kind(&flush_task.await.unwrap().unwrap_err()), "Aborted");
        assert_eq!(err_kind(&prod.close().await.unwrap_err()), "Aborted");
    }
}

// spec: r1 A3b, A4c, A8b, A9
#[tokio::test]
async fn spec_a3b_a4c_a8b_producer_rejects_submit_after_failure() {
    let mut srv = ScriptedServer::start().await;
    let prod = srv
        .stream(no_retry_config())
        .producer(ProducerConfig::new().with_linger(Duration::ZERO))
        .unwrap();
    let held = prod.reserve(64).await.unwrap();
    let t0 = prod.submit(AppendRecord::new("r0")).await.unwrap();

    let mut attempt = srv.accept().await;
    let _ = attempt.recv().await;
    attempt.terminal(412, br#"{"seq_num_mismatch":42}"#);

    let err0 = t0.await.unwrap_err();
    assert!(
        matches!(err0, AppendError::SeqNumMismatch(ref e) if e.assignable_seq_num == 42),
        "{err0:?}"
    );

    let permit_err = held.submit(AppendRecord::new("r1")).unwrap_err();
    assert!(
        matches!(
            permit_err,
            AppendError::SessionClosed(ref c)
                if matches!(c.failure(), Some(AppendError::SeqNumMismatch(e)) if e.assignable_seq_num == 42)
        ),
        "{permit_err:?}"
    );
    let st = prod.state();
    assert!(matches!(
        st.status,
        AppendSessionStatus::Failed(AppendError::SeqNumMismatch(ref e)) if e.assignable_seq_num == 42
    ));
    assert_eq!(st.unacked_bytes, 0);
    assert_eq!(st.unacked_records, 0);

    let submit_err = prod.submit(AppendRecord::new("r2")).await.unwrap_err();
    assert_eq!(err_kind(&submit_err), "SessionClosed(SeqNumMismatch)");
    assert!(matches!(
        prod.close().await,
        Err(AppendError::SeqNumMismatch(ref e)) if e.assignable_seq_num == 42
    ));
}

// spec: r1 A4c, A8c, E6
#[tokio::test]
async fn spec_a4c_e6_close_then_abort_reserve_surfaces_aborted_cause() {
    let mut srv = ScriptedServer::start().await;
    let sess = srv
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let ticket = sess.submit(sample_append_input()).await.unwrap();
    let mut attempt = srv.accept().await;
    let _ = attempt.recv().await;

    let mut close_fut = Box::pin(sess.close());
    assert!(futures_util::poll!(close_fut.as_mut()).is_pending());
    sess.abort();

    assert_eq!(
        err_kind(&sess.reserve(64).await.unwrap_err()),
        "SessionClosed(Aborted)"
    );
    assert_eq!(err_kind(&close_fut.await.unwrap_err()), "Aborted");
    assert_eq!(err_kind(&ticket.await.unwrap_err()), "Aborted");

    // E6 immutability invariant: a SessionClosedError produced while closing cleanly reports
    // `failure == None` and never mutates if a subsequent server 412 fails the session.
    {
        let sess = srv
            .stream(no_retry_config())
            .append_session(AppendSessionConfig::new().with_max_unacked_bytes(ONE_MIB))
            .unwrap();
        let t1 = sess.submit(sample_append_input()).await.unwrap();
        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;

        let mut waiting = Box::pin(sess.reserve(ONE_MIB));
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());

        // `close()` transitions `Open -> Closing` and wakes `waiting` to fail with clean
        // `SessionClosed(None)`.
        let mut close_fut = Box::pin(sess.close());
        assert!(futures_util::poll!(close_fut.as_mut()).is_pending());
        let closed_err = waiting.await.unwrap_err();
        assert_eq!(err_kind(&closed_err), "SessionClosed(None)");

        // Subsequent server 412 fails `close()` and `t1`, while the already-returned error stays
        // `SessionClosed(None)` and new calls observe `SessionClosed(SeqNumMismatch)`.
        attempt.terminal(412, br#"{"seq_num_mismatch":5}"#);
        assert_eq!(err_kind(&close_fut.await.unwrap_err()), "SeqNumMismatch");
        assert_eq!(err_kind(&t1.await.unwrap_err()), "SeqNumMismatch");
        assert_eq!(err_kind(&closed_err), "SessionClosed(None)");
        assert_eq!(
            err_kind(&sess.reserve(64).await.unwrap_err()),
            "SessionClosed(SeqNumMismatch)"
        );
    }
}

// spec: r1 E7, A8c
#[tokio::test]
async fn spec_e7_append_retry_failure_includes_attempt_count_and_abort_includes_context() {
    let mut srv = ScriptedServer::start().await;

    // 1. Attempt failure on attempt 2 includes operation, basin, stream, and attempt count (`E7`).
    {
        let sess = srv
            .stream(fast_retry_config(3))
            .append_session(AppendSessionConfig::new())
            .unwrap();
        let held = sess.reserve(64).await.unwrap();
        let ticket = sess.submit(sample_append_input()).await.unwrap();

        let mut a1 = srv.accept().await;
        let _ = a1.recv().await;
        a1.reset(h2::Reason::INTERNAL_ERROR);

        let mut a2 = srv.accept().await;
        let _ = a2.recv().await;
        a2.terminal(412, br#"{"seq_num_mismatch":9}"#);

        let close_err = sess.close().await.unwrap_err();
        let permit_err = held.submit(sample_append_input()).unwrap_err();
        let ticket_err = ticket.await.unwrap_err();
        assert_eq!(err_kind(&close_err), "Indefinite(SeqNumMismatch)");
        assert_eq!(
            err_kind(&permit_err),
            "SessionClosed(Indefinite(SeqNumMismatch))"
        );
        assert_eq!(err_kind(&ticket_err), "Indefinite(SeqNumMismatch)");
        for msg in [
            close_err.to_string(),
            permit_err.to_string(),
            ticket_err.to_string(),
        ] {
            assert!(
                msg.contains("append_session")
                    && msg.contains("test-basin")
                    && msg.contains("test-stream")
                    && msg.contains("after 2 attempts"),
                "E7 context/attempt count missing: {msg}"
            );
        }
    }

    // 2. Out-of-band abort includes operation/basin/stream context and stays attempt-agnostic (`E7`
    //    scopes attempt counts strictly to attempt failures).
    {
        let sess = srv
            .stream(fast_retry_config(3))
            .append_session(AppendSessionConfig::new())
            .unwrap();
        let held = sess.reserve(64).await.unwrap();
        let ticket = sess.submit(sample_append_input()).await.unwrap();

        let mut a1 = srv.accept().await;
        let _ = a1.recv().await;
        a1.reset(h2::Reason::INTERNAL_ERROR);

        let mut a2 = srv.accept().await;
        let _ = a2.recv().await;

        sess.abort();
        let permit_err = held.submit(sample_append_input()).unwrap_err();
        assert_eq!(err_kind(&permit_err), "SessionClosed(Aborted)");
        let close_err = sess.close().await.unwrap_err();
        assert_eq!(err_kind(&close_err), "Aborted");
        for msg in [permit_err.to_string(), close_err.to_string()] {
            assert!(
                msg.contains("append_session")
                    && msg.contains("test-basin")
                    && msg.contains("test-stream"),
                "E7 context missing: {msg}"
            );
            assert!(
                !msg.contains("attempts"),
                "out-of-band abort error should stay attempt-agnostic: {msg}"
            );
        }
        let _ = ticket.await;
    }
}

// spec: r1 A6a, A8
#[test]
fn spec_a8_dropped_unpolled_runtime_still_settles_close_and_queued_tickets() {
    let client = s2_sdk::S2::new(s2_sdk::types::S2Config::new("test-token")).unwrap();
    let (basin, stream_name) = test_basin_and_stream();
    let stream = client.basin(basin).stream(stream_name);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (sess, sess_ticket, prod, prod_ticket) = {
        let _guard = rt.enter();
        let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
        let sess_ticket = sess
            .submit(sample_append_input())
            .now_or_never()
            .expect("submit completes synchronously when capacity is free")
            .unwrap();
        let prod = stream.producer(ProducerConfig::new()).unwrap();
        let prod_ticket = prod
            .submit(AppendRecord::new("queued"))
            .now_or_never()
            .expect("submit completes synchronously when capacity is free")
            .unwrap();
        (sess, sess_ticket, prod, prod_ticket)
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
            .unwrap_err();
        assert_eq!(err_kind(&sess_err), "Aborted");
        let st = sess.state();
        assert!(
            matches!(
                st.status,
                AppendSessionStatus::Failed(AppendError::Aborted(_))
            ) && st.unacked_bytes == 0
        );
        // Queued commands were never sent, so FinishOnDrop must settle them with
        // SessionClosed(Aborted) rather than bare Aborted (`A6a`).
        let sess_t_err = sess_ticket.await.unwrap_err();
        assert_eq!(err_kind(&sess_t_err), "SessionClosed(Aborted)");
        assert!(sess_t_err.has_no_side_effects());

        let prod_err = tokio::time::timeout(Duration::from_secs(2), prod.close())
            .await
            .expect("Producer::close() must not hang after spawning runtime drops")
            .unwrap_err();
        assert_eq!(err_kind(&prod_err), "Aborted");
        let st = prod.state();
        assert!(
            matches!(
                st.status,
                AppendSessionStatus::Failed(AppendError::Aborted(_))
            ) && st.unacked_bytes == 0
        );
        let prod_t_err = prod_ticket.await.unwrap_err();
        assert_eq!(err_kind(&prod_t_err), "SessionClosed(Aborted)");
        assert!(prod_t_err.has_no_side_effects());

        // Part 2: drop a runtime AFTER session tasks have been polled — covering idle session
        // (clean Ok), lingering Producer (definite SessionClosed(Aborted)), and an active HTTP/2
        // Attempt with sent vs unsent batches (indefinite Aborted vs definite
        // SessionClosed(Aborted), all settled before close() wakes).
        let mut srv = ScriptedServer::start().await;
        let stream = srv.stream(no_retry_config());
        let worker_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (idle_sess, linger_prod, mut linger_ticket, active_sess, mut t_sent, mut t_unsent) = {
            let _guard = worker_rt.enter();
            let idle_sess = stream.append_session(AppendSessionConfig::new()).unwrap();
            let linger_prod = stream
                .producer(ProducerConfig::new().with_linger(Duration::from_secs(60)))
                .unwrap();
            let linger_ticket = linger_prod
                .submit(AppendRecord::new("lingering"))
                .now_or_never()
                .unwrap()
                .unwrap();
            let active_sess = stream.append_session(AppendSessionConfig::new()).unwrap();
            let t_sent = active_sess
                .submit(sized_append_input(40 * 1024))
                .now_or_never()
                .unwrap()
                .unwrap();
            let _t_partial = active_sess
                .submit(sized_append_input(40 * 1024))
                .now_or_never()
                .unwrap()
                .unwrap();
            let t_unsent = active_sess
                .submit(sized_append_input(1024))
                .now_or_never()
                .unwrap()
                .unwrap();
            (
                idle_sess,
                linger_prod,
                linger_ticket,
                active_sess,
                t_sent,
                t_unsent,
            )
        };
        // Drive `worker_rt` on a background thread until the active session opens its HTTP/2
        // attempt and fills the 64 KiB initial window (leaving `t_sent` Sent and `t_unsent`
        // unsent), then shut down `worker_rt` abruptly while the tasks are actively suspended.
        let (stop_tx, stop_rx) = std::sync::mpsc::channel::<()>();
        let worker_thread = std::thread::spawn(move || {
            worker_rt.block_on(async move {
                // Poll all tasks and keep the runtime spinning briefly until signaled to drop.
                while stop_rx.try_recv().is_err() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            });
            drop(worker_rt);
        });
        let mut attempt = srv.accept().await;
        let _ = read_exact_h2_bytes(&mut attempt.body, 50 * 1024).await;
        let _ = stop_tx.send(());
        worker_thread.join().unwrap();

        // Idle polled session closes cleanly (`Ok(())`), never `Aborted`.
        idle_sess.close().await.unwrap();
        let st = idle_sess.state();
        assert!(matches!(st.status, AppendSessionStatus::Closed) && st.unacked_bytes == 0);

        // Lingering Producer settles with Aborted on close() and definite SessionClosed(Aborted)
        // on the record ticket BEFORE close() wakes.
        assert_eq!(err_kind(&linger_prod.close().await.unwrap_err()), "Aborted");
        let lt_err = (&mut linger_ticket)
            .now_or_never()
            .expect("lingering ticket must be settled before close() wakes")
            .unwrap_err();
        assert_eq!(err_kind(&lt_err), "SessionClosed(Aborted)");
        assert!(lt_err.has_no_side_effects());

        // Active Attempt settles sent batch as indefinite Aborted and unsent batch as definite
        // SessionClosed(Aborted), both BEFORE close() wakes.
        assert_eq!(err_kind(&active_sess.close().await.unwrap_err()), "Aborted");
        let st = active_sess.state();
        assert!(
            matches!(
                st.status,
                AppendSessionStatus::Failed(AppendError::Aborted(_))
            ) && st.unacked_bytes == 0
        );
        let sent_err = (&mut t_sent)
            .now_or_never()
            .expect("sent batch must be settled before close() wakes")
            .unwrap_err();
        assert_eq!(err_kind(&sent_err), "Aborted");
        assert!(!sent_err.has_no_side_effects());
        let unsent_err = (&mut t_unsent)
            .now_or_never()
            .expect("unsent batch must be settled before close() wakes")
            .unwrap_err();
        assert_eq!(err_kind(&unsent_err), "SessionClosed(Aborted)");
        assert!(unsent_err.has_no_side_effects());
    });
}

// spec: r1 T6a
#[tokio::test]
async fn spec_t6a_append_reconnect_advice_cooldown() {
    let mut srv = ScriptedServer::start().await;
    let sess = srv
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();

    // Batch 0: reconnect advised -> handover to a different connection.
    let t0 = sess.submit(sample_append_input()).await.unwrap();
    let mut a1 = srv.accept().await;
    let _ = a1.recv().await;
    a1.ack_advised(0, 1);
    assert_eq!(t0.await.unwrap().end.seq_num, 1);
    let _ = drain_body(&mut a1.body).await;
    a1.eof();

    // Batch 1 on Attempt 2 (new connection): second reconnect advice within 60 s must be ignored,
    // so Batch 2 is sent on the SAME attempt!
    let t1 = sess.submit(sample_append_input()).await.unwrap();
    let mut a2 = srv.accept().await;
    assert_ne!(
        a1.conn_id, a2.conn_id,
        "T6a: first reconnect advice must move to a different connection"
    );
    let _ = a2.recv().await;
    a2.ack_advised(1, 2);
    assert_eq!(t1.await.unwrap().end.seq_num, 2);

    let t2 = sess.submit(sample_append_input()).await.unwrap();
    let _ = a2.recv().await;
    a2.ack(2, 3);
    assert_eq!(t2.await.unwrap().end.seq_num, 3);
    sess.close().await.unwrap();
    assert_eq!(srv.server.request_count(), 2);
}

// spec: r1 A3, C13c, T10
#[tokio::test]
async fn spec_a3_c13c_idle_append_request_closes_after_90s_and_reopens_lazily() {
    let mut srv = ScriptedServer::start().await;
    let sess = srv
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();

    let t1 = sess.submit(sample_append_input()).await.unwrap();
    let mut a1 = srv.accept().await;
    assert_eq!(a1.attempt_header.as_deref(), Some("1"));
    let _ = a1.recv().await;
    a1.ack(0, 1);
    let ack1 = t1.await.unwrap();
    assert_eq!(ack1.start.seq_num, 0);
    assert!(sess.state().is_open());

    // Advance virtual time to the 90 s idle append request timeout (`A3`, `C13c`).
    advance_virtual_time(Duration::from_secs(90)).await;
    let _ = a1.wait_reset().await;
    let st = sess.state();
    assert!(st.is_open());
    assert_eq!(st.acked_batches, 1);
    assert_eq!(st.last_ack, Some(ack1));

    // Next batch lazily reopens a new request with `s2-attempt: 1`.
    let t2 = sess.submit(sample_append_input()).await.unwrap();
    let mut a2 = srv.accept().await;
    assert_eq!(a2.attempt_header.as_deref(), Some("1"));
    let _ = a2.recv().await;
    a2.ack(1, 2);
    assert_eq!(t2.await.unwrap().start.seq_num, 1);
    assert_eq!(sess.state().acked_batches, 2);
    sess.close().await.unwrap();
}

// spec: r1 T7c
#[tokio::test]
async fn spec_t7c_oldest_batch_and_idle_rebase_ack_timeout() {
    // 1. Only the oldest unacked batch is timed (`request_timeout = 10s`): Batch 0 & 1 pipelined at
    //    t=0, ack Batch 0 at t=6s, ack Batch 1 at t=12s (only 6s as oldest) -> both succeed;
    //    unacked Batch 2 times out after 11s with retryable indefinite TimeoutError.
    {
        let mut srv = ScriptedServer::start().await;
        let sess = srv
            .stream_with(|cfg| {
                cfg.with_request_timeout(Duration::from_secs(10))
                    .with_retry(no_retry_config())
            })
            .append_session(AppendSessionConfig::new())
            .unwrap();

        let t0 = sess.submit(sample_append_input()).await.unwrap();
        let t1 = sess.submit(sample_append_input()).await.unwrap();
        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;
        let _ = attempt.recv().await;

        advance_virtual_time(Duration::from_secs(6)).await;
        attempt.ack(0, 1);
        assert_eq!(t0.await.unwrap().end.seq_num, 1);

        advance_virtual_time(Duration::from_secs(6)).await;
        attempt.ack(1, 2);
        assert_eq!(
            t1.await
                .expect("T7c: Batch 1 timer starts when it becomes oldest")
                .end
                .seq_num,
            2
        );

        let t2 = sess.submit(sample_append_input()).await.unwrap();
        let _ = attempt.recv().await;
        advance_virtual_time(Duration::from_secs(11)).await;
        let err = t2.await.unwrap_err();
        assert_eq!(err_kind(&err), "Timeout");
        assert!(err.is_retryable() && !err.has_no_side_effects());
    }

    // 2. Idle-then-submit fresh watchdog (`T7c`): with `request_timeout = 5s`, after ack 0 sit idle
    //    7s (> 5s request_timeout) on the SAME open attempt, then submit -> must get a fresh 5s
    //    watchdog (succeeds at +3s, times out at +6s). Keeping each idle+wait window under 20s
    //    avoids tripping the SDK's 20s HTTP/2 keep-alive PING under virtual-time jumps. Covers
    //    AppendSession, Producer(linger=0), AND Producer(linger=1s) linger-cut rebase.
    for (mode, linger) in [
        (HandleMode::Session, Duration::ZERO),
        (HandleMode::Producer, Duration::ZERO),
        (HandleMode::Producer, Duration::from_secs(1)),
    ] {
        let mut srv = ScriptedServer::start().await;
        let stream = srv.stream_with(|cfg| {
            cfg.with_request_timeout(Duration::from_secs(5))
                .with_retry(no_retry_config())
        });
        let handle = AppendHandle::open_with_linger(mode, &stream, linger);

        let t0 = handle.submit_sample().await.unwrap();
        if !linger.is_zero() {
            advance_virtual_time(linger).await;
        }
        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;
        attempt.ack(0, 1);
        assert_eq!(t0.await.unwrap(), 0);

        // Sit idle 7s (> 5s request_timeout) on the open attempt; total to ack 1 is <= 11s < 20s.
        advance_virtual_time(Duration::from_secs(7)).await;
        let t1 = handle.submit_sample().await.unwrap();
        if !linger.is_zero() {
            advance_virtual_time(linger).await;
        }
        let _ = attempt.recv().await;
        advance_virtual_time(Duration::from_secs(3)).await;
        attempt.ack(1, 2);
        assert_eq!(
            t1.await
                .expect("T7c: idle-then-submit must start a fresh request_timeout watchdog"),
            1,
            "{mode:?} linger={linger:?}"
        );

        // Second idle 7s gap -> submit unacked batch -> times out after +6s (total <= 14s < 20s).
        advance_virtual_time(Duration::from_secs(7)).await;
        let t2 = handle.submit_sample().await.unwrap();
        if !linger.is_zero() {
            advance_virtual_time(linger).await;
        }
        let _ = attempt.recv().await;
        advance_virtual_time(Duration::from_secs(6)).await;
        let err = t2.await.unwrap_err();
        assert_eq!(err_kind(&err), "Timeout", "{mode:?} linger={linger:?}");
        assert_eq!(
            srv.server.request_count(),
            1,
            "all 3 batches must share one open attempt"
        );
    }
}

// spec: r1 T7c
#[tokio::test]
async fn spec_t7c_ack_watchdog_stall_and_retry() {
    // 1. Stalled upload mid-batch times out, retires the wedged HTTP/2 connection, and recovers on
    //    a fresh connection.
    {
        let mut srv = ScriptedServer::start().await;
        let sess = srv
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
        let ticket = sess.submit(sized_append_input(256 * 1024)).await.unwrap();

        // Hold Attempt 1 open without releasing H2 flow-control credit so the 256 KiB upload
        // stalls behind the 64 KiB initial window.
        let a1 = srv.accept().await;
        let mut a2 = srv.accept().await;
        assert_ne!(
            a1.conn_id, a2.conn_id,
            "stalled write timeout must retire the wedged HTTP/2 connection"
        );
        let _ = a2.recv().await;
        a2.ack(0, 1);
        a2.eof();

        let ack = tokio::time::timeout(Duration::from_secs(3), ticket)
            .await
            .expect("stalled append write must time out and recover")
            .unwrap();
        assert_eq!(ack.end.seq_num, 1);
        sess.close().await.unwrap();
        drop(a1);
    }

    // 2. With max_attempts = 1, stalling after the first 1024-byte chunk fails ticket & close()
    //    with indefinite TimeoutError instead of hanging.
    {
        let mut srv = ScriptedServer::with_initial_window(1024).await;
        let sess = srv
            .stream_with(|cfg| {
                cfg.with_request_timeout(Duration::from_millis(150))
                    .with_retry(no_retry_config())
            })
            .append_session(AppendSessionConfig::new())
            .unwrap();
        let ticket = sess.submit(sized_append_input(5 * 1024)).await.unwrap();

        let mut attempt = srv.accept().await;
        let _ = attempt.body.data().await; // consume 1st chunk, never release capacity

        let err = tokio::time::timeout(Duration::from_secs(3), ticket)
            .await
            .expect("stalled upload must time out")
            .unwrap_err();
        assert_eq!(err_kind(&err), "Timeout");
        assert!(!err.has_no_side_effects());
        let close_err = tokio::time::timeout(Duration::from_secs(1), sess.close())
            .await
            .expect("close must not hang")
            .unwrap_err();
        assert_eq!(err_kind(&close_err), "Timeout");
    }
}

// spec: r1 A1, A6a, T2c, T7c
#[tokio::test]
async fn spec_a1_t2c_zero_initial_window_rejects_premature_ack_and_retries_no_side_effects() {
    // 1. Peer advertises initial window = 0 and sends an ack with 0 DATA bytes sent -> rejected
    //    with ProtocolError (SessionClosed(Protocol) on unsent ticket, Protocol on close).
    {
        let mut srv = ScriptedServer::with_initial_window(0).await;
        let sess = srv
            .stream(no_retry_config())
            .append_session(AppendSessionConfig::new())
            .unwrap();
        let ticket = sess.submit(sample_append_input()).await.unwrap();

        let mut attempt = srv.accept().await;
        assert!(
            tokio::time::timeout(Duration::from_millis(40), attempt.body.data())
                .await
                .is_err(),
            "zero window must not transmit DATA bytes"
        );
        attempt.ack(0, 1);

        let err = tokio::time::timeout(Duration::from_secs(3), ticket)
            .await
            .expect("premature ack must fail promptly")
            .unwrap_err();
        assert_eq!(err_kind(&err), "SessionClosed(Protocol)");
        let st = sess.state();
        assert!(
            matches!(
                st.status,
                AppendSessionStatus::Failed(AppendError::Protocol(_))
            ) && st.acked_batches == 0
                && st.last_ack.is_none()
        );
        assert_eq!(err_kind(&sess.close().await.unwrap_err()), "Protocol");
    }

    // 2. Timing out on zero initial window preserves no_side_effects == true, retries under
    //    AppendRetryPolicy::NoSideEffects, and resets both attempts.
    {
        let mut srv = ScriptedServer::with_initial_window(0).await;
        let retry = RetryConfig::new()
            .with_max_attempts(2)
            .with_min_base_delay(Duration::from_millis(5))
            .with_max_base_delay(Duration::from_millis(10))
            .with_append_retry_policy(AppendRetryPolicy::NoSideEffects);
        let stream = srv.stream_with(|cfg| {
            cfg.with_retry(retry)
                .with_request_timeout(Duration::from_millis(120))
        });
        let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
        let ticket = sess.submit(sample_append_input()).await.unwrap();

        let mut a1 = srv.accept().await;
        assert!(a1.wait_reset().await.is_some());
        drop(a1);
        let mut a2 = srv.accept().await;
        assert!(a2.wait_reset().await.is_some());

        let err = tokio::time::timeout(Duration::from_secs(5), ticket)
            .await
            .expect("zero-window timeout must settle")
            .unwrap_err();
        assert_eq!(err_kind(&err), "SessionClosed(Timeout)");
        assert!(err.has_no_side_effects());
        assert_eq!(srv.server.request_count(), 2);
        assert_eq!(err_kind(&sess.close().await.unwrap_err()), "Timeout");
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
                                assert_eq!(res.expect("RST_STREAM"), h2::Reason::CANCEL);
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
                    if tail_counter.fetch_add(1, Ordering::SeqCst) == 0 {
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

    let stream = server.stream_with(|cfg| {
        cfg.with_retry(no_retry_config())
            .with_http2(Http2Config::new().with_max_concurrent_requests(2))
    });

    let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
    let ticket = sess.submit(sample_append_input()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(2), append_opened.notified())
        .await
        .expect("append stream must open");

    let tail1_task = tokio::spawn({
        let stream = stream.clone();
        async move { stream.check_tail().await }
    });
    tokio::time::timeout(Duration::from_secs(2), tail1_seen.notified())
        .await
        .expect("sibling check_tail must reach server");

    sess.abort();
    tokio::time::timeout(Duration::from_secs(2), append_reset_seen.notified())
        .await
        .expect("abort must send RST_STREAM(CANCEL) without send credit");
    assert_eq!(append_data_bytes.load(Ordering::SeqCst), 0);
    assert_eq!(
        err_kind(&ticket.await.unwrap_err()),
        "SessionClosed(Aborted)"
    );
    assert_eq!(err_kind(&sess.close().await.unwrap_err()), "Aborted");

    // Second check_tail succeeds while tail1 is still open -> pool permit released & H2 conn
    // healthy.
    let tail2 = tokio::time::timeout(Duration::from_secs(2), stream.check_tail())
        .await
        .expect("aborted append must release pool permit")
        .unwrap();
    assert_eq!(tail2.seq_num, 42);

    allow_tail1.notify_one();
    assert_eq!(tail1_task.await.unwrap().unwrap().seq_num, 41);
    let a_conn = append_conn_id.lock().unwrap().unwrap();
    assert_eq!(*tail_conns.lock().unwrap(), vec![a_conn, a_conn]);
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
                    let first = body.data().await.unwrap().unwrap();
                    assert!(!first.is_empty() && !body.is_end_stream());

                    let resp = http::Response::builder()
                        .status(412)
                        .header("content-type", "application/json")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(resp, false).unwrap();
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    send.send_data(
                        bytes::Bytes::from_static(br#"{"seq_num_mismatch":12345}"#),
                        true,
                    )
                    .expect("early 412 body must not be killed by PROTOCOL_ERROR reset");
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
        .unwrap_err();
    assert!(
        matches!(err, AppendError::SeqNumMismatch(ref e) if e.assignable_seq_num == 12345),
        "{err:?}"
    );
    assert_eq!(stream.check_tail().await.unwrap().seq_num, 99);
    assert_eq!(*post_conn_id.lock().unwrap(), *get_conn_id.lock().unwrap());
    assert_eq!(server.connection_count(), 1);
}

// spec: r1 A1, E2, E4e, T10
#[tokio::test]
async fn spec_t10_early_complete_unary_resets_unfinished_upload() {
    for is_error in [true, false] {
        let mut srv = ScriptedServer::with_initial_window(0).await;
        let stream = srv.stream(no_retry_config());
        // Warm up the H2 connection so SETTINGS_INITIAL_WINDOW_SIZE = 0 applies before POST.
        stream.check_tail().await.unwrap();

        let post_task = tokio::spawn({
            let stream = stream.clone();
            async move { stream.append(sized_append_input(1024)).await }
        });
        let mut req = srv.next_request().await;
        if is_error {
            send_json(req.respond, 412, br#"{"seq_num_mismatch":77}"#.as_slice());
            let err = post_task.await.unwrap().unwrap_err();
            assert!(
                matches!(err, AppendError::SeqNumMismatch(ref e) if e.assignable_seq_num == 77),
                "{err:?}"
            );
        } else {
            // A1: an early 200 before any body DATA was handed off fails with ProtocolError, and
            // T10 must still reset the unfinished upload stream so no DATA leaks.
            send_proto(req.respond, proto_append_ack(0, 1));
            let err = post_task.await.unwrap().unwrap_err();
            assert!(matches!(err, AppendError::Protocol(_)), "{err:?}");
        }

        let leaked = drain_until_cancel(
            &mut req.body,
            "T10: early complete unary response must actively reset unfinished request stream",
        )
        .await;
        assert_eq!(
            leaked, 0,
            "is_error={is_error}: no DATA may leak after return"
        );
    }

    // Partial-upload early 200 (first chunk handed off, rest still flow-controlled): succeeds
    // under A1 while T10 still resets the unfinished remainder.
    let mut srv = ScriptedServer::with_initial_window(128).await;
    let stream = srv.stream(no_retry_config());
    stream.check_tail().await.unwrap();

    let post_task = tokio::spawn({
        let stream = stream.clone();
        async move { stream.append(sized_append_input(1024)).await }
    });
    let mut req = srv.next_request().await;
    let first = req
        .body
        .data()
        .await
        .expect("initial flow-controlled chunk")
        .expect("valid data frame");
    assert!(!first.is_empty() && first.len() <= 128);
    send_proto(req.respond, proto_append_ack(0, 1));
    let ack = post_task.await.unwrap().unwrap();
    assert_eq!((ack.start.seq_num, ack.end.seq_num), (0, 1));
    let leaked = drain_until_cancel(
        &mut req.body,
        "T10: partial-upload early 200 must reset unfinished remainder",
    )
    .await;
    assert_eq!(leaked, 0, "no further DATA may leak after early 200 return");
}

// spec: r1 T6a, T10
#[tokio::test]
async fn spec_t6a_t10_half_closed_append_stream_resets_on_early_response_end() {
    let mut srv = ScriptedServer::with_initial_window(256).await;
    let stream = srv.stream(no_retry_config());
    stream.check_tail().await.unwrap();

    let sess = stream.append_session(AppendSessionConfig::new()).unwrap();
    let t0 = sess.submit(sample_append_input()).await.unwrap();
    let t1 = sess.submit(sized_append_input(1024)).await.unwrap();

    let mut attempt = srv.accept().await;
    // Read batch 0 without releasing capacity so batch 1 blocks mid-frame on the 256-byte window.
    let _ = attempt.recv_no_release().await;
    let first_chunk_b1 = attempt.body.data().await.unwrap().unwrap();
    assert!(!first_chunk_b1.is_empty());

    // Ack batch 0 with reconnect_advised=true (`T6a`), then terminate with 412 while batch 1 is
    // still blocked on window credit (`T10`).
    attempt.ack_advised(0, 1);
    attempt.terminal(412, br#"{"seq_num_mismatch":99}"#);

    assert_eq!(t0.await.unwrap().end.seq_num, 1);
    assert_eq!(err_kind(&t1.await.unwrap_err()), "SeqNumMismatch");
    assert_eq!(err_kind(&sess.close().await.unwrap_err()), "SeqNumMismatch");

    attempt
        .body
        .flow_control()
        .release_capacity(first_chunk_b1.len())
        .unwrap();
    let leaked = drain_until_cancel(
        &mut attempt.body,
        "T10: ended append attempt must actively reset unfinished request stream with CANCEL",
    )
    .await;
    assert_eq!(leaked, 0);
}

// spec: r1 A8a, T10
#[tokio::test]
async fn spec_a8a_close_with_trailing_unsolicited_ack_succeeds() {
    let mut srv = ScriptedServer::start().await;
    let stream = srv.stream(no_retry_config());

    // 1. Producer::close() started BEFORE final ack + trailing unsolicited ack in same write.
    {
        let prod = stream
            .producer(ProducerConfig::new().with_linger(Duration::ZERO))
            .unwrap();
        let ticket = prod.submit(AppendRecord::new("r0")).await.unwrap();
        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;

        let mut close_fut = Box::pin(prod.close());
        assert!(futures_util::poll!(close_fut.as_mut()).is_pending());

        let mut combined = BytesMut::new();
        combined.extend_from_slice(&encode_s2s_regular_frame(&proto_append_ack(0, 1), false));
        combined.extend_from_slice(&encode_s2s_regular_frame(&proto_append_ack(1, 2), false));
        attempt.raw(combined.freeze(), false);

        tokio::time::timeout(Duration::from_secs(2), close_fut)
            .await
            .expect("producer close must settle")
            .expect("A8a: close() started before final ack must ignore trailing unsolicited ack");
        assert_eq!(ticket.await.unwrap().seq_num, 0);
        assert_eq!(prod.state().acked_records, 1);
    }

    // 2. Idle close() vs trailing unsolicited ack on both AppendSession and Producer (`A8a`).
    for mode in HandleMode::ALL {
        let handle = AppendHandle::open(mode, &stream);
        let ticket = handle.submit_sample().await.unwrap();
        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;
        attempt.ack(0, 1);
        assert_eq!(ticket.await.unwrap(), 0);

        let mut close_fut = Box::pin(handle.close());
        match futures_util::poll!(close_fut.as_mut()) {
            Poll::Ready(res) => {
                res.expect("A8a: idle close() must succeed immediately");
                attempt.ack(1, 2);
                handle.close().await.unwrap();
            }
            Poll::Pending => {
                attempt.ack(1, 2);
                tokio::time::timeout(Duration::from_secs(2), close_fut)
                    .await
                    .expect("idle close must settle")
                    .expect("A8a: idle close() must ignore trailing unsolicited ack");
            }
        }
    }
}

// spec: r1 A7, A9
#[tokio::test]
async fn spec_a7_a9_custom_waker_reading_session_state_does_not_deadlock() {
    let mut srv = ScriptedServer::start().await;
    let stream = srv.stream(no_retry_config());

    // 1. Ticket custom wakers reading A9 accessors synchronously on wake.
    for mode in HandleMode::ALL {
        let handle = Arc::new(AppendHandle::open(mode, &stream));
        let mut ticket = Box::pin(handle.submit_sample().await.unwrap());
        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;

        let observed = Arc::new(AtomicU64::new(0));
        let (waker, woken, notify) = inspect_waker({
            let handle = handle.clone();
            let observed = observed.clone();
            move || {
                let st = handle.state();
                observed.store(st.acked_count, Ordering::SeqCst);
                assert_eq!(st.unacked_count, 0);
                assert_eq!(st.unacked_bytes, 0);
                assert!(st.last_ack.is_some());
            }
        });
        let mut cx = Context::from_waker(&waker);
        assert!(ticket.as_mut().poll(&mut cx).is_pending());

        attempt.ack(0, 1);
        tokio::time::timeout(Duration::from_secs(2), notify.notified())
            .await
            .expect("ticket waker must fire without deadlocking on session mutex");
        assert!(woken.load(Ordering::SeqCst));
        assert_eq!(observed.load(Ordering::SeqCst), 1);
        assert_eq!(ticket.await.unwrap(), 0);
        handle.close().await.unwrap();
    }

    // 2. Backpressured reserve() custom wakers woken by close(), abort(), and S2::close().
    let client = srv.client(no_retry_config());
    let (basin, stream_name) = test_basin_and_stream();
    let stream = client.basin(basin).stream(stream_name);

    #[derive(Clone, Copy)]
    enum WakeTrigger {
        Close,
        Abort,
        ClientClose,
    }
    for trigger in [
        WakeTrigger::Close,
        WakeTrigger::Abort,
        WakeTrigger::ClientClose,
    ] {
        let sess = Arc::new(
            stream
                .append_session(AppendSessionConfig::new().with_max_unacked_bytes(ONE_MIB))
                .unwrap(),
        );
        let _held = sess.reserve(ONE_MIB).await.unwrap();
        let mut waiting = Box::pin(sess.reserve(64));
        let (waker, woken, _) = inspect_waker({
            let sess = sess.clone();
            let client = client.clone();
            move || {
                if matches!(trigger, WakeTrigger::ClientClose) {
                    client.close();
                }
                let st = sess.state();
                assert!(matches!(st.status, AppendSessionStatus::Closed));
                assert_eq!(st.unacked_bytes, 0);
            }
        });
        let mut cx = Context::from_waker(&waker);
        assert!(waiting.as_mut().poll(&mut cx).is_pending());

        match trigger {
            WakeTrigger::Close => {
                let mut close_fut = Box::pin(sess.close());
                let first_poll = futures_util::poll!(close_fut.as_mut());
                assert!(woken.load(Ordering::SeqCst));
                assert_eq!(err_kind(&waiting.await.unwrap_err()), "SessionClosed(None)");
                match first_poll {
                    Poll::Ready(res) => res.unwrap(),
                    Poll::Pending => close_fut.await.unwrap(),
                }
            }
            WakeTrigger::Abort => {
                sess.abort();
                assert!(woken.load(Ordering::SeqCst));
                assert_eq!(err_kind(&waiting.await.unwrap_err()), "SessionClosed(None)");
            }
            WakeTrigger::ClientClose => {
                client.close();
                assert!(
                    woken.load(Ordering::SeqCst),
                    "S2::close() must wake parked reserve() synchronously"
                );
                assert_eq!(err_kind(&waiting.await.unwrap_err()), "SessionClosed(None)");
                sess.close().await.unwrap();
            }
        }
    }

    // 3. Dropping a canceled reserve() whose custom Waker destructor inspects session state must
    //    never deadlock (displaced wakers are dropped strictly outside `SessionShared::state`).
    {
        struct DropCheckWake {
            sess: Arc<s2_sdk::session::AppendSession>,
            dropped: Arc<std::sync::atomic::AtomicBool>,
        }
        impl std::task::Wake for DropCheckWake {
            fn wake(self: Arc<Self>) {
                let _ = self.sess.state();
            }
            fn wake_by_ref(self: &Arc<Self>) {
                let _ = self.sess.state();
            }
        }
        impl Drop for DropCheckWake {
            fn drop(&mut self) {
                let st = self.sess.state();
                assert!(st.is_open());
                assert_eq!(st.unacked_bytes, ONE_MIB);
                self.dropped.store(true, Ordering::SeqCst);
            }
        }

        let sess = Arc::new(
            srv.stream(no_retry_config())
                .append_session(AppendSessionConfig::new().with_max_unacked_bytes(ONE_MIB))
                .unwrap(),
        );
        let held = sess.reserve(ONE_MIB).await.unwrap();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let mut waiting = Box::pin(sess.reserve(64));
            let waker = std::task::Waker::from(Arc::new(DropCheckWake {
                sess: sess.clone(),
                dropped: dropped.clone(),
            }));
            assert!(
                waiting
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(waker);
            drop(waiting);
        }
        assert!(dropped.load(Ordering::SeqCst));
        drop(held);
        sess.close().await.unwrap();
    }
}

// spec: r1 A8a, A8b, A9
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a8a_a9_multithreaded_close_returns_only_after_all_tickets_ready() {
    let ack_server = auto_ack_s2s_server().await;
    let err_gate = Arc::new(tokio::sync::Notify::new());
    let err_server = MockH2Server::start({
        let err_gate = err_gate.clone();
        move |_conn_id, req, respond| {
            let err_gate = err_gate.clone();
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
                    err_gate.notified().await;
                    s2s.send_terminal(412, br#"{"seq_num_mismatch":99}"#);
                }
            }
        }
    })
    .await;

    for iter in 0..20 {
        for mode in HandleMode::ALL {
            // Clean final-ack close: every ticket must be immediately ready with Some(Ok) on
            // return.
            let handle = Arc::new(AppendHandle::open(
                mode,
                &ack_server.stream(no_retry_config()),
            ));
            let mut tickets = Vec::new();
            for _ in 0..3 {
                tickets.push(handle.submit_sample().await.unwrap());
            }
            tokio::spawn({
                let handle = handle.clone();
                async move { handle.close().await }
            })
            .await
            .unwrap()
            .unwrap();
            for (idx, t) in tickets.iter_mut().enumerate() {
                assert!(
                    matches!(t.poll_now(), Some(Ok(_))),
                    "iter {iter} {mode:?} ticket {idx}: clean close returned before ticket ready"
                );
            }

            // Failed close: every ticket must be immediately ready with Some(Err) on return.
            let handle = Arc::new(AppendHandle::open(
                mode,
                &err_server.stream(no_retry_config()),
            ));
            let mut tickets = Vec::new();
            for _ in 0..3 {
                tickets.push(handle.submit_sample().await.unwrap());
            }
            // Release the terminal error only after all 3 tickets are accepted so a fast
            // worker thread cannot fail the session before submissions 2..3 run.
            err_gate.notify_one();
            assert!(
                tokio::spawn({
                    let handle = handle.clone();
                    async move { handle.close().await }
                })
                .await
                .unwrap()
                .is_err()
            );
            for (idx, t) in tickets.iter_mut().enumerate() {
                assert!(
                    matches!(t.poll_now(), Some(Err(_))),
                    "iter {iter} {mode:?} ticket {idx}: failed close returned before ticket ready"
                );
            }
        }
    }
}

// spec: r1 A7, A9
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a7_a9_multithreaded_flush_exposes_ready_ticket_and_last_ack() {
    let server = auto_ack_s2s_server().await;
    let stream = server.stream(no_retry_config());

    for mode in HandleMode::ALL {
        let handle = Arc::new(AppendHandle::open(mode, &stream));
        for i in 0..30u64 {
            let mut ticket = handle.submit_sample().await.unwrap();
            let st = tokio::spawn({
                let handle = handle.clone();
                async move {
                    handle.flush().await.unwrap();
                    handle.state()
                }
            })
            .await
            .unwrap();

            let seq = ticket
                .poll_now()
                .unwrap_or_else(|| {
                    panic!("{mode:?} iter {i}: ticket must be immediately ready after flush()")
                })
                .unwrap();
            assert_eq!(seq, i);
            assert!(st.status.is_open());
            assert_eq!(st.acked_count, i + 1);
            assert_eq!(
                st.last_ack
                    .expect("last_ack must be visible after flush()")
                    .end
                    .seq_num,
                i + 1
            );
            assert_eq!(st.unacked_count, 0);
            assert_eq!(st.unacked_bytes, 0);
        }
        handle.close().await.unwrap();
    }
}

// spec: r1 A4c, A9
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a4c_a9_multithreaded_terminal_rejection_observes_zero_unacked() {
    let mut srv = ScriptedServer::start().await;

    for iter in 0..10 {
        for mode in HandleMode::ALL {
            let handle = Arc::new(AppendHandle::open_with_max_unacked_bytes(
                mode,
                &srv.stream(no_retry_config()),
                ONE_MIB,
            ));
            let _hold = handle.reserve(500 * 1024).await.unwrap();
            let _t1 = handle.submit_sized(300 * 1024).await.unwrap();
            let mut attempt = srv.accept().await;
            let _ = attempt.recv().await;

            let waiter = tokio::spawn({
                let handle = handle.clone();
                async move {
                    let res = handle.submit_sized(400 * 1024).await;
                    (res, handle.state())
                }
            });
            tokio::time::sleep(Duration::from_millis(5)).await;
            attempt.terminal(412, br#"{"seq_num_mismatch":7}"#);

            let (res, st) = waiter.await.unwrap();
            assert_eq!(
                err_kind(&res.unwrap_err()),
                "SessionClosed(SeqNumMismatch)",
                "iter {iter} {mode:?}"
            );
            assert!(
                matches!(
                    st.status,
                    AppendSessionStatus::Failed(AppendError::SeqNumMismatch(ref e))
                        if e.assignable_seq_num == 7
                ) && st.unacked_bytes == 0
                    && st.unacked_count == 0,
                "iter {iter} {mode:?}: unexpected snapshot status={:?} bytes={} count={}",
                st.status,
                st.unacked_bytes,
                st.unacked_count
            );
            let _ = handle.close().await;
        }
    }
}

// spec: r1 A4c, A6, A8, A8c, A9, C12, E6, T10
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spec_a8c_c12_t10_abort_and_client_close_race_matrix() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Trigger {
        Abort,
        ClientClose,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ServerEvent {
        Ack,
        Terminal412,
    }

    let mut srv = ScriptedServer::start().await;

    // 1. S2::close() wakes an idle backpressured reserve() waiter with SessionClosed(None), even
    //    when the session's spawning runtime is parked and cannot poll `AppendSessionTask`.
    {
        let client = srv.client(no_retry_config());
        let (basin, stream_name) = test_basin_and_stream();
        let (sess, _held, rt_a) = tokio::task::spawn_blocking({
            let client = client.clone();
            move || {
                let rt_a = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let (sess, held) = rt_a.block_on(async {
                    let sess = client
                        .basin(basin)
                        .stream(stream_name)
                        .append_session(AppendSessionConfig::new().with_max_unacked_bytes(ONE_MIB))
                        .unwrap();
                    let held = sess.reserve(ONE_MIB).await.unwrap();
                    (sess, held)
                });
                (sess, held, rt_a)
            }
        })
        .await
        .unwrap();

        let mut waiting = Box::pin(sess.reserve(64));
        assert!(futures_util::poll!(waiting.as_mut()).is_pending());

        client.close();
        let err = tokio::time::timeout(Duration::from_secs(2), waiting)
            .await
            .expect("S2::close() must wake backpressured reserve() without polling session task")
            .unwrap_err();
        assert_eq!(err_kind(&err), "SessionClosed(None)");
        drop(sess);
        tokio::task::spawn_blocking(move || drop(rt_a))
            .await
            .unwrap();
    }

    // 2. Deterministic post-ack immediate Producer::abort() stays cleanly settled.
    {
        let prod = srv
            .stream(no_retry_config())
            .producer(ProducerConfig::new().with_linger(Duration::ZERO))
            .unwrap();
        let held = prod.reserve(64).await.unwrap();
        let mut ticket = prod.submit(AppendRecord::new("r0")).await.unwrap();
        let mut attempt = srv.accept().await;
        let _ = attempt.recv().await;
        attempt.ack(0, 1);

        tokio::time::timeout(Duration::from_secs(2), async {
            while prod.state().acked_records == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("ack 0 must commit");

        prod.abort();
        assert_eq!(
            err_kind(&held.submit(AppendRecord::new("after")).unwrap_err()),
            "SessionClosed(None)"
        );
        let st = prod.state();
        assert!(matches!(st.status, AppendSessionStatus::Closed));
        assert_eq!(st.acked_records, 1);
        assert!(st.last_ack.is_some());
        assert_eq!(st.unacked_records, 0);
        assert_eq!(st.unacked_bytes, 0);
        assert_eq!(
            (&mut ticket)
                .now_or_never()
                .expect("committed ack must be ready before abort returned")
                .unwrap()
                .seq_num,
            0
        );
        prod.close().await.unwrap();
    }

    // 3. Deterministic trigger-before-event matrix: abort() / S2::close() immediately zeroes A9
    //    counters without yielding, and a late server Ack or 412 cannot override Aborted.
    for mode in HandleMode::ALL {
        for trigger in [Trigger::Abort, Trigger::ClientClose] {
            for event in [ServerEvent::Ack, ServerEvent::Terminal412] {
                let client = srv.client(no_retry_config());
                let (basin, stream_name) = test_basin_and_stream();
                let stream = client.basin(basin).stream(stream_name);
                let handle = AppendHandle::open(mode, &stream);
                let held = handle.reserve(64).await.unwrap();
                let ticket = handle.submit_sample().await.unwrap();
                let mut attempt = srv.accept().await;
                let _ = attempt.recv().await;

                match trigger {
                    Trigger::Abort => handle.abort(),
                    Trigger::ClientClose => client.close(),
                }
                assert!(!handle.is_open(), "{mode:?} {trigger:?} {event:?}");
                assert_eq!(handle.unacked_count(), 0);
                assert_eq!(handle.unacked_bytes(), 0);

                match event {
                    ServerEvent::Ack => attempt.ack(0, 1),
                    ServerEvent::Terminal412 => {
                        attempt.terminal(412, br#"{"seq_num_mismatch":99}"#)
                    }
                }

                let held_err = held.submit_sample().unwrap_err();
                let close_err = handle.close().await.unwrap_err();
                let ticket_err = ticket.await.unwrap_err();
                assert_eq!(err_kind(&held_err), "SessionClosed(Aborted)");
                assert_eq!(err_kind(&close_err), "Aborted");
                assert_eq!(err_kind(&ticket_err), "Aborted");
                if trigger == Trigger::ClientClose {
                    assert!(
                        close_err.to_string().contains("client closed"),
                        "{close_err}"
                    );
                }
                assert_eq!(handle.acked_count(), 0);
                assert!(handle.last_ack().is_none());
            }
        }
    }

    // 4. Concurrent multithreaded race matrix: immediate ticket poll, held permit, close(), and A9
    //    counters must always agree atomically on one outcome.
    for mode in HandleMode::ALL {
        for trigger in [Trigger::Abort, Trigger::ClientClose] {
            for event in [ServerEvent::Ack, ServerEvent::Terminal412] {
                for iter in 0..12 {
                    let client = srv.client(no_retry_config());
                    let (basin, stream_name) = test_basin_and_stream();
                    let stream = client.basin(basin).stream(stream_name);
                    let handle = AppendHandle::open(mode, &stream);
                    let held = handle.reserve(64).await.unwrap();
                    let mut ticket = handle.submit_sample().await.unwrap();
                    let mut attempt = srv.accept().await;
                    let _ = attempt.recv().await;

                    match event {
                        ServerEvent::Ack => attempt.ack(0, 1),
                        ServerEvent::Terminal412 => {
                            attempt.terminal(412, br#"{"seq_num_mismatch":99}"#);
                        }
                    }
                    if iter % 2 == 1 {
                        tokio::task::yield_now().await;
                    }
                    match trigger {
                        Trigger::Abort => handle.abort(),
                        Trigger::ClientClose => client.close(),
                    }
                    assert!(!handle.is_open());
                    let immediate = ticket.poll_now();
                    let immediate_ok = matches!(immediate, Some(Ok(0)));
                    let immediate_any_ok = matches!(immediate, Some(Ok(_)));
                    let held_err = held.submit_sample().unwrap_err();
                    let close_res = handle.close().await;
                    let ticket_res = match immediate {
                        Some(res) => res,
                        None => ticket.await,
                    };
                    assert_eq!(handle.unacked_count(), 0);
                    assert_eq!(handle.unacked_bytes(), 0);

                    let ctx = format!("{mode:?} {trigger:?} {event:?} iter {iter}");
                    match close_res {
                        Ok(()) => {
                            assert_eq!(event, ServerEvent::Ack, "{ctx}");
                            assert_eq!(
                                ticket_res.unwrap(),
                                0,
                                "{ctx}: ack won before close/abort, so ticket must resolve Ok(0)"
                            );
                            if trigger == Trigger::Abort {
                                assert!(
                                    immediate_ok,
                                    "{ctx}: ack won before abort(), so ticket must be immediately ready"
                                );
                            }
                            assert_eq!(err_kind(&held_err), "SessionClosed(None)", "{ctx}");
                            assert_eq!(handle.acked_count(), 1, "{ctx}");
                            assert!(handle.last_ack().is_some(), "{ctx}");
                        }
                        Err(ref e) if err_kind(e) == "Aborted" => {
                            assert!(
                                !immediate_any_ok,
                                "{ctx}: aborted session cannot have Ok ticket"
                            );
                            let ticket_kind = err_kind(&ticket_res.unwrap_err());
                            if event == ServerEvent::Terminal412 {
                                // If the definite 412 ended the attempt just before abort() won
                                // sealing, batch 0 was confirmed not appended so it settles with
                                // SessionClosed(Aborted) rather than indefinite Aborted (`A6a`).
                                assert!(
                                    matches!(
                                        ticket_kind.as_str(),
                                        "Aborted" | "SessionClosed(Aborted)"
                                    ),
                                    "{ctx}: unexpected ticket error {ticket_kind}"
                                );
                            } else {
                                assert_eq!(ticket_kind, "Aborted", "{ctx}");
                            }
                            assert_eq!(err_kind(&held_err), "SessionClosed(Aborted)", "{ctx}");
                            assert_eq!(handle.acked_count(), 0, "{ctx}");
                            assert!(handle.last_ack().is_none(), "{ctx}");
                        }
                        Err(ref e) if err_kind(e) == "SeqNumMismatch" => {
                            assert_eq!(event, ServerEvent::Terminal412, "{ctx}");
                            assert_eq!(
                                err_kind(&ticket_res.unwrap_err()),
                                "SeqNumMismatch",
                                "{ctx}"
                            );
                            assert_eq!(
                                err_kind(&held_err),
                                "SessionClosed(SeqNumMismatch)",
                                "{ctx}"
                            );
                            assert_eq!(handle.acked_count(), 0, "{ctx}");
                        }
                        other => panic!("{ctx}: unexpected close result: {other:?}"),
                    }
                }
            }
        }
    }
}

// spec: r1 C11, A9
#[tokio::test]
async fn spec_c11_a9_bytes_from_owner_drop_reentrancy_does_not_deadlock() {
    use std::sync::atomic::AtomicBool;

    use bytes::Bytes;

    struct InspectOnDrop<F: Fn() + Send + Sync + 'static> {
        buf: &'static [u8],
        dropped: Arc<AtomicBool>,
        on_drop: F,
    }

    impl<F: Fn() + Send + Sync + 'static> AsRef<[u8]> for InspectOnDrop<F> {
        fn as_ref(&self) -> &[u8] {
            self.buf
        }
    }

    impl<F: Fn() + Send + Sync + 'static> Drop for InspectOnDrop<F> {
        fn drop(&mut self) {
            (self.on_drop)();
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    let srv = auto_ack_s2s_server().await;
    let stream = srv.stream(no_retry_config());

    // 1. AppendSession: caller-owned `Bytes::from_owner` is encoded and dropped strictly outside
    //    `SessionShared::state`, on both open submit and closed-session rejection.
    {
        let sess = Arc::new(stream.append_session(AppendSessionConfig::new()).unwrap());
        let dropped_ok = Arc::new(AtomicBool::new(false));
        let body = Bytes::from_owner(InspectOnDrop {
            buf: b"session-ok",
            dropped: dropped_ok.clone(),
            on_drop: {
                let sess = sess.clone();
                move || {
                    let _ = sess.state();
                }
            },
        });
        let ticket = sess.submit(AppendRecord::new(body)).await.unwrap();
        assert_eq!(ticket.await.unwrap().end.seq_num, 1);
        assert!(dropped_ok.load(Ordering::SeqCst));

        let permit = sess.reserve(64).await.unwrap();
        sess.close().await.unwrap();

        let dropped_err = Arc::new(AtomicBool::new(false));
        let body = Bytes::from_owner(InspectOnDrop {
            buf: b"session-closed",
            dropped: dropped_err.clone(),
            on_drop: {
                let sess = sess.clone();
                move || {
                    let st = sess.state();
                    assert!(!st.is_open());
                    assert_eq!(st.unacked_bytes, 0);
                }
            },
        });
        let err = permit.submit(AppendRecord::new(body)).unwrap_err();
        assert_eq!(err_kind(&err), "SessionClosed(None)");
        assert!(dropped_err.load(Ordering::SeqCst));
    }

    // 2. Producer: `Bytes::from_owner` drops strictly outside `SessionShared::state` on open
    //    submit, `match_seq_num` overflow rejection, and closed-session rejection.
    {
        let prod = Arc::new(
            stream
                .producer(
                    ProducerConfig::new()
                        .with_linger(Duration::ZERO)
                        .with_match_seq_num(u64::MAX),
                )
                .unwrap(),
        );
        let permit = prod.reserve(64).await.unwrap();
        let dropped_ovf = Arc::new(AtomicBool::new(false));
        let body = Bytes::from_owner(InspectOnDrop {
            buf: b"prod-overflow",
            dropped: dropped_ovf.clone(),
            on_drop: {
                let prod = prod.clone();
                move || {
                    let st = prod.state();
                    assert!(st.is_open());
                    assert_eq!(st.unacked_bytes, 0);
                }
            },
        });
        let err = permit.submit(AppendRecord::new(body)).unwrap_err();
        assert_eq!(err_kind(&err), "Validation");
        assert!(dropped_ovf.load(Ordering::SeqCst));

        let permit = prod.reserve(64).await.unwrap();
        prod.close().await.unwrap();
        let dropped_closed = Arc::new(AtomicBool::new(false));
        let body = Bytes::from_owner(InspectOnDrop {
            buf: b"prod-closed",
            dropped: dropped_closed.clone(),
            on_drop: {
                let prod = prod.clone();
                move || {
                    let st = prod.state();
                    assert!(!st.is_open());
                    assert_eq!(st.unacked_bytes, 0);
                }
            },
        });
        let err = permit.submit(AppendRecord::new(body)).unwrap_err();
        assert_eq!(err_kind(&err), "SessionClosed(None)");
        assert!(dropped_closed.load(Ordering::SeqCst));
    }
}

// spec: r1 A1, T9
// Regression: an AppendSession must reject a premature ack received while the batch's s2s frame
// is only partially uploaded (flow-control blocked mid-frame) with an indefinite ProtocolError.
#[tokio::test]
async fn regression_premature_ack_for_partially_uploaded_frame_fails_with_protocol_error() {
    let server =
        MockH2Server::start_with_initial_window(1024, |_conn_id, req, respond| async move {
            let Some(mut s2s) = S2sResponder::open(respond) else {
                return;
            };
            let mut body = req.into_body();
            // Wait until at least one partial chunk of the 8 KiB batch frame has arrived, WITHOUT
            // releasing flow-control capacity so the rest of the frame remains blocked on the
            // client.
            let chunk = body
                .data()
                .await
                .expect("partial frame chunk")
                .expect("partial frame ok");
            assert!(
                !chunk.is_empty() && chunk.len() <= 1024 && !body.is_end_stream(),
                "expected partial flow-controlled chunk, got {} bytes",
                chunk.len()
            );
            // Send a premature AppendAck before the client has finished transmitting the batch
            // frame.
            s2s.send_ack(0, 1, false, false);
            // Keep the stream open until the client resets it after classifying ProtocolError.
            let _ = body.data().await;
        })
        .await;

    let session = server
        .stream(no_retry_config())
        .append_session(AppendSessionConfig::new())
        .unwrap();
    let ticket = session.submit(sized_append_input(8 * 1024)).await.unwrap();
    let err = tokio::time::timeout(Duration::from_secs(5), ticket)
        .await
        .expect("premature ack must settle immediately")
        .unwrap_err();
    assert!(
        matches!(err, AppendError::Protocol(_)),
        "expected ProtocolError for premature ack on partially uploaded frame, got {err:?}"
    );
    assert!(
        !err.has_no_side_effects(),
        "partially uploaded batch must remain indefinite when failing with ProtocolError"
    );
    let close_err = session.close().await.unwrap_err();
    assert!(matches!(close_err, AppendError::Protocol(_)));
    assert!(matches!(
        session.state().status,
        AppendSessionStatus::Failed(AppendError::Protocol(_))
    ));
}

// spec: r1 A8a, A8b, A8c, A9, A9a, A9b, A9c, A9d, A9e, C12, E6
#[tokio::test]
async fn spec_a9_session_and_producer_state_snapshot_lifecycle() {
    // 1. Open -> Closed lifecycle, convenience helpers, Debug single snapshot, and idle abort ->
    //    Closed (no failure).
    let srv_ok = auto_ack_s2s_server().await;
    let stream_ok = srv_ok.stream(no_retry_config());
    {
        let sess = stream_ok
            .append_session(AppendSessionConfig::new())
            .unwrap();
        let st = sess.state();
        assert!(matches!(st.status, AppendSessionStatus::Open));
        assert!(st.is_open());
        assert!(st.failure().is_none());
        assert!(st.clone().into_failure().is_none());
        assert_eq!(st.unacked_bytes, 0);
        assert_eq!(st.unacked_batches, 0);
        assert_eq!(st.acked_batches, 0);
        assert!(st.last_ack.is_none());
        assert!(format!("{sess:?}").contains("status: Open"));

        let t = sess.submit(AppendRecord::new("ok")).await.unwrap();
        t.await.unwrap();
        let st = sess.state();
        assert!(matches!(st.status, AppendSessionStatus::Open));
        assert_eq!(st.acked_batches, 1);
        assert!(st.last_ack.is_some());

        sess.close().await.unwrap();
        let st = sess.state();
        assert!(matches!(st.status, AppendSessionStatus::Closed));
        assert!(!st.is_open());
        assert!(st.failure().is_none());
        assert!(st.into_failure().is_none());
        assert!(format!("{sess:?}").contains("status: Closed"));

        let prod_idle = stream_ok.producer(ProducerConfig::new()).unwrap();
        prod_idle.abort();
        let st = prod_idle.state();
        assert!(matches!(st.status, AppendSessionStatus::Closed));
        assert!(!st.is_open());
        assert!(st.failure().is_none());
        prod_idle.close().await.unwrap();
        assert!(matches!(
            prod_idle.state().status,
            AppendSessionStatus::Closed
        ));
    }

    // 2. Idle background ProtocolError after ack: flush() succeeds (covered records were acked)
    //    while state() atomically reports Failed(ProtocolError), unacked_* == 0, acked_* == 1, and
    //    retained last_ack without needing async close().
    let idle_fail_srv = MockH2Server::start(|_conn_id, req, respond| async move {
        let Some(mut s2s) = S2sResponder::open(respond) else {
            return;
        };
        let mut body = req.into_body();
        let mut buf = bytes::BytesMut::new();
        let Some(_batch) = read_append_input(&mut body, &mut buf).await else {
            return;
        };
        s2s.send_ack(0, 1, false, false);
        // Unsolicited second ack while idle fails the session with ProtocolError.
        s2s.send_ack(1, 2, false, false);
        std::future::pending::<()>().await;
    })
    .await;
    for mode in HandleMode::ALL {
        let stream = idle_fail_srv.stream(no_retry_config());
        let handle = AppendHandle::open(mode, &stream);
        let t = handle.submit_sample().await.unwrap();
        t.await.unwrap();
        // Wait for the background unsolicited ack to seal the session.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while handle.is_open() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "session stayed open"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Atomic snapshot exposes Failed(ProtocolError), zero unacked, and retained last_ack
        // synchronously without calling flush() or close().
        match &handle {
            AppendHandle::Session(s) => {
                let st = s.state();
                assert!(matches!(
                    st.status,
                    AppendSessionStatus::Failed(AppendError::Protocol(_))
                ));
                assert!(matches!(st.failure(), Some(AppendError::Protocol(_))));
                assert_eq!(st.unacked_bytes, 0);
                assert_eq!(st.unacked_batches, 0);
                assert_eq!(st.acked_batches, 1);
                assert!(st.last_ack.is_some());
                assert!(matches!(st.into_failure(), Some(AppendError::Protocol(_))));
                assert!(format!("{s:?}").contains("status: Failed(Protocol"));
            }
            AppendHandle::Producer(p) => {
                let st = p.state();
                assert!(matches!(
                    st.status,
                    AppendSessionStatus::Failed(AppendError::Protocol(_))
                ));
                assert!(matches!(st.failure(), Some(AppendError::Protocol(_))));
                assert_eq!(st.unacked_bytes, 0);
                assert_eq!(st.unacked_records, 0);
                assert_eq!(st.acked_records, 1);
                assert!(st.last_ack.is_some());
                assert!(matches!(st.into_failure(), Some(AppendError::Protocol(_))));
                assert!(format!("{p:?}").contains("status: Failed(Protocol"));
            }
        }
        // flush() still returns Ok(()) because all accepted work was already acked.
        handle.flush().await.unwrap();
        let close_err = handle.close().await.unwrap_err();
        assert!(matches!(close_err, AppendError::Protocol(_)));
        assert!(matches!(
            handle.status(),
            AppendSessionStatus::Failed(AppendError::Protocol(_))
        ));
    }

    // 3. Closing (while draining), abort(), and synchronous S2::close() folding.
    let stall_srv = MockH2Server::start(|_conn_id, _req, respond| async move {
        let Some(_s2s) = S2sResponder::open(respond) else {
            return;
        };
        std::future::pending::<()>().await;
    })
    .await;
    for mode in HandleMode::ALL {
        let (basin_name, stream_name) = test_basin_and_stream();
        let client = stall_srv.client(no_retry_config());
        let stream = client.basin(basin_name).stream(stream_name);
        let closing_handle = AppendHandle::open(mode, &stream);
        let abort_handle = AppendHandle::open(mode, &stream);
        let pending_handle = AppendHandle::open(mode, &stream);
        let idle_handle = AppendHandle::open(mode, &stream);

        // Entering close() with pending work exposes Closing with non-zero unacked count & no
        // failure.
        let _t_closing = closing_handle.submit_sample().await.unwrap();
        let close_fut = closing_handle.close();
        tokio::pin!(close_fut);
        assert!(futures_util::poll!(&mut close_fut).is_pending());
        let st = closing_handle.state();
        assert!(matches!(st.status, AppendSessionStatus::Closing));
        assert_eq!(st.unacked_count, 1);
        assert!(st.status.failure().is_none());

        let _t_abort = abort_handle.submit_sample().await.unwrap();
        assert!(matches!(abort_handle.status(), AppendSessionStatus::Open));
        abort_handle.abort();
        let st = abort_handle.state();
        assert!(matches!(
            st.status,
            AppendSessionStatus::Failed(AppendError::Aborted(_))
        ));
        assert_eq!(st.unacked_count, 0);
        assert_eq!(st.unacked_bytes, 0);
        assert!(matches!(
            abort_handle.close().await,
            Err(AppendError::Aborted(_))
        ));

        let _t = pending_handle.submit_sample().await.unwrap();
        assert!(matches!(pending_handle.status(), AppendSessionStatus::Open));

        // Synchronous S2::close() immediately folds into state() atomically on the next call:
        // pending & closing handles become Failed(Aborted) with unacked == 0, while idle becomes
        // Closed with no failure.
        client.close();
        let st = closing_handle.state();
        assert!(matches!(
            st.status,
            AppendSessionStatus::Failed(AppendError::Aborted(_))
        ));
        assert_eq!(st.unacked_count, 0);
        assert_eq!(st.unacked_bytes, 0);
        let st = pending_handle.state();
        assert!(matches!(
            st.status,
            AppendSessionStatus::Failed(AppendError::Aborted(_))
        ));
        assert_eq!(st.unacked_count, 0);
        assert_eq!(st.unacked_bytes, 0);
        let st = idle_handle.state();
        assert!(matches!(st.status, AppendSessionStatus::Closed));
        assert!(st.status.failure().is_none());

        assert!(matches!(close_fut.await, Err(AppendError::Aborted(_))));
        assert!(matches!(
            pending_handle.close().await,
            Err(AppendError::Aborted(_))
        ));
        assert!(idle_handle.close().await.is_ok());
    }
}

// spec: r1 A9, C11
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a9_multithreaded_state_snapshot_never_observes_torn_state() {
    let mut srv = ScriptedServer::start().await;
    let stream = srv.stream(no_retry_config());

    for mode in HandleMode::ALL {
        for fail_on_second in [false, true] {
            let handle = Arc::new(AppendHandle::open(mode, &stream));
            let started = Arc::new(AtomicBool::new(false));
            let t1_accepted = Arc::new(AtomicBool::new(false));
            let stop = Arc::new(AtomicBool::new(false));
            let reader = std::thread::spawn({
                let handle = handle.clone();
                let started = started.clone();
                let t1_accepted = t1_accepted.clone();
                let stop = stop.clone();
                move || {
                    let mut saw_terminal = false;
                    let mut prev_acked = 0u64;
                    let mut prev_tail_end = 0u64;
                    started.store(true, Ordering::Release);
                    loop {
                        let stopping = stop.load(Ordering::Acquire);
                        let accepted_t1 = t1_accepted.load(Ordering::Acquire);
                        let st = handle.state();
                        assert!(st.acked_count >= prev_acked);
                        prev_acked = st.acked_count;
                        assert_eq!(st.acked_count > 0, st.last_ack.is_some());
                        if let Some(ref ack) = st.last_ack {
                            assert!(ack.end.seq_num >= prev_tail_end);
                            prev_tail_end = ack.end.seq_num;
                        }
                        match st.status {
                            AppendSessionStatus::Open | AppendSessionStatus::Closing => {
                                assert!(
                                    !saw_terminal,
                                    "{mode:?}: status reverted after terminal state"
                                );
                                if st.unacked_count > 0 {
                                    assert!(st.unacked_bytes > 0);
                                }
                                // On the failure path `t1` is never acked: once accepted, a
                                // snapshot can never show `Open`/`Closing` with zero unacked work
                                // (the classic flat-getter TOCTOU hazard).
                                if fail_on_second && accepted_t1 {
                                    assert!(
                                        st.unacked_count > 0 && st.unacked_bytes > 0,
                                        "{mode:?}: torn snapshot saw {:?} with zero unacked after t1 accepted",
                                        st.status
                                    );
                                }
                            }
                            AppendSessionStatus::Closed | AppendSessionStatus::Failed(_) => {
                                saw_terminal = true;
                                assert_eq!(
                                    st.unacked_bytes, 0,
                                    "{mode:?}: torn snapshot with terminal status and non-zero unacked_bytes"
                                );
                                assert_eq!(
                                    st.unacked_count, 0,
                                    "{mode:?}: torn snapshot with terminal status and non-zero unacked_count"
                                );
                            }
                        }
                        if stopping {
                            break;
                        }
                        std::thread::yield_now();
                    }
                    assert!(
                        saw_terminal,
                        "{mode:?}: reader never observed terminal state"
                    );
                }
            });

            while !started.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }

            let t0 = handle.submit_sample().await.unwrap();
            let mut attempt = srv.accept().await;
            let _ = attempt.recv().await;
            attempt.ack(0, 1);
            assert_eq!(t0.await.unwrap(), 0);

            let t1 = handle.submit_sample().await.unwrap();
            t1_accepted.store(true, Ordering::Release);
            let _ = attempt.recv().await;
            if fail_on_second {
                attempt.terminal(412, br#"{"seq_num_mismatch":99}"#);
                assert!(t1.await.is_err());
                assert!(matches!(
                    handle.close().await,
                    Err(AppendError::SeqNumMismatch(_))
                ));
            } else {
                let close_fut = handle.close();
                tokio::pin!(close_fut);
                assert!(futures_util::poll!(&mut close_fut).is_pending());
                attempt.ack(1, 2);
                close_fut.await.unwrap();
                assert_eq!(t1.await.unwrap(), 1);
            }

            stop.store(true, Ordering::Release);
            reader.join().unwrap();
        }
    }
}

// spec: r1 A5, A6, A7, A9
#[tokio::test]
async fn spec_a5_a7_producer_dropped_tickets_burst_and_sparse_live_tickets() {
    let srv = auto_ack_s2s_server().await;
    let stream = srv.stream(no_retry_config());
    let prod = stream
        .producer(
            ProducerConfig::new()
                .with_linger(Duration::from_secs(60))
                .with_max_batch_records(1000)
                .with_max_unacked_bytes(4 * ONE_MIB),
        )
        .unwrap();

    // 1. Burst 2,500 records while dropping every ticket immediately, exercising full-batch
    //    packing, reused batcher sender capacity, and abandoned-ticket pruning/ack skipping.
    for i in 0..2500u64 {
        drop(
            prod.submit(AppendRecord::new(format!("r{i}")))
                .await
                .unwrap(),
        );
    }
    prod.flush().await.unwrap();
    let st = prod.state();
    assert!(st.is_open());
    assert_eq!(st.acked_records, 2500);
    assert_eq!(st.unacked_records, 0);
    assert_eq!(st.unacked_bytes, 0);
    assert_eq!(st.last_ack.unwrap().end.seq_num, 2500);

    // 2. Mixed batch: retain only sparse tickets (0, 500, 999) and drop the rest. Retained tickets
    //    must still receive their exact sequence numbers while dropped siblings skip settlement
    //    cleanly.
    let mut kept = Vec::new();
    for i in 0..1000u64 {
        let ticket = prod
            .submit(AppendRecord::new(format!("m{i}")))
            .await
            .unwrap();
        if matches!(i, 0 | 500 | 999) {
            kept.push((2500 + i, ticket));
        }
    }
    prod.flush().await.unwrap();
    for (expected_seq, ticket) in kept {
        let ack = ticket.await.unwrap();
        assert_eq!(ack.seq_num, expected_seq);
        assert_eq!(ack.batch.start.seq_num, 2500);
        assert_eq!(ack.batch.end.seq_num, 3500);
    }

    prod.close().await.unwrap();
    let st = prod.state();
    assert!(matches!(st.status, AppendSessionStatus::Closed));
    assert_eq!(st.acked_records, 3500);
    assert_eq!(st.unacked_records, 0);
    assert_eq!(st.unacked_bytes, 0);
}

// spec: r1 A4a, A7, C11
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a4a_a7_reentrant_permit_waiter_waker_does_not_strand_worker_wake() {
    // Gate the post-warmup ack (`seq > 0`) so `on_ack` on the session worker cannot race ahead
    // of `p1.submit(...)`'s `PostLock::finish` and invoke the waiter's waker on a Tokio worker
    // thread.
    let allow_ack = Arc::new(tokio::sync::Notify::new());
    let srv = MockH2Server::start({
        let allow_ack = allow_ack.clone();
        move |_conn_id, req, respond| {
            let allow_ack = allow_ack.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                let mut seq = 0u64;
                while let Some(batch) = read_append_input(&mut body, &mut buf).await {
                    if seq > 0 {
                        allow_ack.notified().await;
                    }
                    let n = batch.records.len() as u64;
                    s2s.send_ack(seq, seq + n, false, false);
                    seq += n;
                }
            }
        }
    })
    .await;
    let stream = srv.stream(no_retry_config());
    let rt = tokio::runtime::Handle::current();

    // 1. Re-entrant waiter waker that synchronously blocks on `AppendSession::flush()` when a
    //    `BatchPermit::submit` shrinks capacity and queues a batch while the worker is parked.
    //    Because `AppendSession::flush()` enqueues nothing, `PostLock::finish` must dispatch
    //    `task_notify` BEFORE waking capacity waiters or `flush()` will deadlock.
    let session = Arc::new(
        stream
            .append_session(AppendSessionConfig::new().with_max_unacked_bytes(2 * ONE_MIB))
            .unwrap(),
    );
    // Warm up the session worker deterministically so it is already live and parked idle.
    drop(session.submit(AppendRecord::new("warmup")).await.unwrap());
    session.flush().await.unwrap();
    let p1 = session.reserve(ONE_MIB).await.unwrap();
    let p2 = session.reserve(ONE_MIB).await.unwrap();

    let mut waiter = Box::pin(session.reserve(64));
    let flush_ran = Arc::new(AtomicBool::new(false));
    let (waker, woken, _) = inspect_waker({
        let session = session.clone();
        let rt = rt.clone();
        let allow_ack = allow_ack.clone();
        let flush_ran = flush_ran.clone();
        move || {
            allow_ack.notify_one();
            rt.block_on(async {
                tokio::time::timeout(Duration::from_secs(2), session.flush()).await
            })
            .expect("re-entrant flush inside waiter waker must not strand worker wake")
            .unwrap();
            flush_ran.store(true, Ordering::SeqCst);
        }
    });
    let mut cx = Context::from_waker(&waker);
    assert!(waiter.as_mut().poll(&mut cx).is_pending());

    // Run synchronous `p1.submit(...)` on a plain OS thread so `rt.block_on` inside the custom
    // waker runs cleanly without nesting `block_on` inside a Tokio worker.
    let ticket = std::thread::spawn(move || p1.submit(AppendRecord::new("small")).unwrap())
        .join()
        .unwrap();
    assert!(woken.load(Ordering::SeqCst));
    assert!(flush_ran.load(Ordering::SeqCst));
    assert_eq!(ticket.await.unwrap().start.seq_num, 1);
    drop(waiter);
    drop(p2);
    session.close().await.unwrap();

    // 2. Panicking waiter waker also cannot drop the worker wake.
    let session = Arc::new(
        stream
            .append_session(AppendSessionConfig::new().with_max_unacked_bytes(2 * ONE_MIB))
            .unwrap(),
    );
    drop(session.submit(AppendRecord::new("warmup")).await.unwrap());
    session.flush().await.unwrap();
    let p1 = session.reserve(ONE_MIB).await.unwrap();
    let p2 = session.reserve(ONE_MIB).await.unwrap();

    let mut waiter = Box::pin(session.reserve(64));
    let (panic_waker, _, _) = inspect_waker(|| {
        panic!("intentional waiter waker panic");
    });
    let mut cx = Context::from_waker(&panic_waker);
    assert!(waiter.as_mut().poll(&mut cx).is_pending());

    let submit_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        p1.submit(AppendRecord::new("after-panic")).unwrap()
    }));
    assert!(submit_res.is_err());
    drop(waiter);
    allow_ack.notify_one();

    tokio::time::timeout(Duration::from_secs(2), session.flush())
        .await
        .expect("worker must still drain and flush batch even if waiter waker panicked")
        .unwrap();
    assert_eq!(session.state().acked_batches, 2);
    drop(p2);
    session.close().await.unwrap();
}

// spec: r1 A6, A7, C11
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a6_a7_polled_then_dropped_ticket_waker_flushing_does_not_deadlock() {
    let allow_ack = Arc::new(tokio::sync::Notify::new());
    let srv = MockH2Server::start({
        let allow_ack = allow_ack.clone();
        move |_conn_id, req, respond| {
            let allow_ack = allow_ack.clone();
            async move {
                let Some(mut s2s) = S2sResponder::open(respond) else {
                    return;
                };
                let mut body = req.into_body();
                let mut buf = BytesMut::new();
                let mut seq = 0u64;
                while let Some(batch) = read_append_input(&mut body, &mut buf).await {
                    allow_ack.notified().await;
                    let n = batch.records.len() as u64;
                    s2s.send_ack(seq, seq + n, false, false);
                    seq += n;
                }
            }
        }
    })
    .await;
    let stream = srv.stream(no_retry_config());
    let rt = tokio::runtime::Handle::current();

    for mode in HandleMode::ALL {
        let handle = Arc::new(AppendHandle::open_with_linger(
            mode,
            &stream,
            Duration::from_secs(60),
        ));
        let mut ticket = Box::pin(handle.submit_sample().await.unwrap());

        struct FlushOnDropWake {
            handle: Arc<AppendHandle>,
            rt: tokio::runtime::Handle,
            allow_ack: Arc<tokio::sync::Notify>,
            drop_tid: Arc<Mutex<Option<std::thread::ThreadId>>>,
        }
        impl std::task::Wake for FlushOnDropWake {
            fn wake(self: Arc<Self>) {
                panic!("dropped ticket waker must not be woken");
            }
        }
        impl Drop for FlushOnDropWake {
            fn drop(&mut self) {
                *self.drop_tid.lock().unwrap() = Some(std::thread::current().id());
                self.allow_ack.notify_one();
                self.rt
                    .block_on(async {
                        tokio::time::timeout(Duration::from_secs(2), self.handle.flush()).await
                    })
                    .expect("dropping a polled ticket must unregister its waker on the caller thread, not deadlock the worker")
                    .unwrap();
            }
        }

        let drop_tid = Arc::new(Mutex::new(None));
        let waker = std::task::Waker::from(Arc::new(FlushOnDropWake {
            handle: handle.clone(),
            rt: rt.clone(),
            allow_ack: allow_ack.clone(),
            drop_tid: drop_tid.clone(),
        }));
        let mut cx = Context::from_waker(&waker);
        assert!(ticket.as_mut().poll(&mut cx).is_pending(), "{mode:?}");
        drop(waker);

        // Drop the polled ticket on a plain OS thread: `SubmitTicket::drop` must unregister and
        // drop the waker immediately on that caller thread so `FlushOnDropWake::drop` runs
        // off-worker and its synchronous `flush()` succeeds cleanly.
        let caller_tid = std::thread::spawn(move || {
            let tid = std::thread::current().id();
            drop(ticket);
            tid
        })
        .join()
        .unwrap();

        assert_eq!(
            *drop_tid.lock().unwrap(),
            Some(caller_tid),
            "{mode:?}: registered waker must drop on caller thread during SubmitTicket::drop"
        );
        assert_eq!(handle.acked_count(), 1, "{mode:?}");
        handle.close().await.unwrap();
    }
}

// spec: r1 A4a, A5, A7, A9
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spec_a4a_a7_multithreaded_burst_and_dropped_batch_tickets() {
    let srv = auto_ack_s2s_server().await;
    let stream = srv.stream(no_retry_config());

    // 1. Concurrent multi-task producer burst with dropped tickets.
    let prod = Arc::new(
        stream
            .producer(
                ProducerConfig::new()
                    .with_linger(Duration::from_secs(60))
                    .with_max_batch_records(128)
                    .with_max_unacked_bytes(2 * ONE_MIB),
            )
            .unwrap(),
    );
    let mut tasks = Vec::new();
    for task_id in 0..8usize {
        let prod = prod.clone();
        tasks.push(tokio::spawn(async move {
            for i in 0..250usize {
                drop(
                    prod.submit(AppendRecord::new(format!("t{task_id}-r{i}")))
                        .await
                        .unwrap(),
                );
            }
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    tokio::time::timeout(Duration::from_secs(5), prod.flush())
        .await
        .expect("multithreaded producer flush must not miss any wake")
        .unwrap();
    let st = prod.state();
    assert!(st.is_open());
    assert_eq!(st.acked_records, 2000);
    assert_eq!(st.unacked_records, 0);
    assert_eq!(st.unacked_bytes, 0);
    prod.close().await.unwrap();

    // 2. AppendSession with immediately dropped `BatchTicket`s reaching `on_ack` cleanly (exercises
    //    `BatchSettlement::Session(None)` success settlement).
    let sess = stream
        .append_session(AppendSessionConfig::new().with_max_unacked_bytes(2 * ONE_MIB))
        .unwrap();
    for i in 0..64u64 {
        drop(
            sess.submit(AppendInput::new([AppendRecord::new(format!("b{i}"))]))
                .await
                .unwrap(),
        );
    }
    tokio::time::timeout(Duration::from_secs(5), sess.flush())
        .await
        .expect("append session flush with dropped BatchTickets must settle")
        .unwrap();
    let st = sess.state();
    assert!(st.is_open());
    assert_eq!(st.acked_batches, 64);
    assert_eq!(st.unacked_batches, 0);
    assert_eq!(st.unacked_bytes, 0);
    assert_eq!(st.last_ack.unwrap().end.seq_num, 64);
    sess.close().await.unwrap();
}
