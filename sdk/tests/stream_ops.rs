mod common;

use std::time::Duration;

use assert_matches::assert_matches;
use common::{S2Stream, SharedS2Basin, s2, s2_config, unique_basin_name, unique_stream_name};
use s2_sdk::{error::*, producer::ProducerConfig, session::AppendSessionConfig, types::*};
use test_context::test_context;

fn now_millis() -> u64 {
    Timestamp::now().as_millisecond() as u64
}

fn past_millis(offset_ms: u64) -> u64 {
    now_millis().saturating_sub(offset_ms)
}

/// Assert that an at-tail unary `wait = 0` read returns `200` with empty records and `tail`
/// (newer servers) or `416` with `tail` (older servers during rollout).
fn assert_empty_at_tail(
    result: Result<ReadBatch, ReadError>,
    expected_seq_num: u64,
    expected_timestamp: Option<u64>,
) {
    let tail = match result {
        Ok(batch) => {
            assert!(
                batch.records.is_empty(),
                "expected empty batch, got {batch:?}"
            );
            batch.tail.expect("at-tail empty batch must include tail")
        }
        Err(ReadError::ReadUnwritten(ReadUnwrittenError { tail, .. })) => tail,
        Err(other) => panic!("expected empty batch or ReadUnwritten, got {other:?}"),
    };
    assert_eq!(tail.seq_num, expected_seq_num);
    if let Some(ts) = expected_timestamp {
        assert_eq!(tail.timestamp, ts);
    }
}

/// Assert that a zero-limit unary read returns `422 invalid` (newer servers) or `200` with
/// empty records (older servers during rollout).
fn assert_empty_or_zero_limit_invalid(result: Result<ReadBatch, ReadError>) {
    match result {
        Ok(batch) => assert!(
            batch.records.is_empty(),
            "expected empty batch, got {batch:?}"
        ),
        Err(ReadError::Server(ServerError { status, code, .. })) => {
            assert_eq!(status, 422);
            assert_eq!(code.as_deref(), Some("invalid"));
        }
        Err(other) => panic!("expected empty batch or 422 invalid, got {other:?}"),
    }
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn append_and_check_tail(stream: &S2Stream) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(stream.check_tail().await?.seq_num, 0);

    let ack1 = stream.append(AppendRecord::new("lorem")).await?;
    assert_eq!(ack1.start.seq_num, 0);
    assert_eq!(ack1.end.seq_num, 1);
    assert_eq!(ack1.tail.seq_num, 1);
    assert_eq!(stream.check_tail().await?.seq_num, 1);

    let ack2 = stream.append(AppendRecord::new("ipsum")).await?;
    assert_eq!(ack2.start.seq_num, 1);
    assert_eq!(ack2.end.seq_num, 2);

    let ack3 = stream
        .append([AppendRecord::new("dolor"), AppendRecord::new("sit")])
        .await?;
    assert_eq!(ack3.start.seq_num, 2);
    assert_eq!(ack3.end.seq_num, 4);
    assert_eq!(stream.check_tail().await?.seq_num, 4);

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn append_record_shapes(stream: &S2Stream) -> Result<(), Box<dyn std::error::Error>> {
    let input = AppendInput::new([
        AppendRecord::new(""),
        AppendRecord::new("lorem").with_headers([Header::new("key1", "value1")]),
        AppendRecord::new("ipsum")
            .with_headers([Header::new("key2", ""), Header::new("key3", "value3")]),
        AppendRecord::new("dolor"),
    ]);

    let ack = stream.append(input).await?;
    assert_eq!(ack.start.seq_num, 0);
    assert_eq!(ack.end.seq_num, 4);

    let batch = stream.read(ReadInput::new(ReadStart::SeqNum(0))).await?;
    assert_eq!(batch.records.len(), 4);
    assert!(batch.records[0].body.is_empty());
    assert!(batch.records[0].headers.is_empty());
    assert_eq!(
        batch.records[1].headers,
        vec![Header::new("key1", "value1")]
    );
    assert_eq!(
        batch.records[2].headers,
        vec![Header::new("key2", ""), Header::new("key3", "value3")]
    );
    assert!(batch.records[3].headers.is_empty());

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn append_match_seq_num(stream: &S2Stream) -> Result<(), Box<dyn std::error::Error>> {
    let ack1 = stream
        .append(
            AppendInput::new([AppendRecord::new("lorem"), AppendRecord::new("ipsum")])
                .with_match_seq_num(0),
        )
        .await?;
    assert_eq!(ack1.start.seq_num, 0);
    assert_eq!(ack1.end.seq_num, 2);

    let ack2 = stream
        .append(AppendInput::from(AppendRecord::new("dolor")).with_match_seq_num(2))
        .await?;
    assert_eq!(ack2.start.seq_num, 2);
    assert_eq!(ack2.end.seq_num, 3);

    // Unary mismatch -> SeqNumMismatchError(3).
    let unary_err = stream
        .append(AppendInput::from(AppendRecord::new("stale")).with_match_seq_num(0))
        .await;
    assert_matches!(
        unary_err,
        Err(AppendError::SeqNumMismatch(SeqNumMismatchError {
            assignable_seq_num: 3,
            ..
        }))
    );

    // S2S session mismatch -> AppendError::SeqNumMismatch(3).
    let session = stream.append_session(AppendSessionConfig::new())?;
    let session_err = session
        .submit(AppendInput::from(AppendRecord::new("stale-s2s")).with_match_seq_num(0))
        .await?
        .await;
    assert_matches!(
        session_err,
        Err(AppendError::SeqNumMismatch(SeqNumMismatchError {
            assignable_seq_num: 3,
            ..
        }))
    );

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn append_fencing_token(stream: &S2Stream) -> Result<(), Box<dyn std::error::Error>> {
    let token_1 = FencingToken::generate(30).expect("valid fencing token");
    let ack = stream.append(CommandRecord::fence(token_1.clone())).await?;
    assert_eq!(ack.start.seq_num, 0);
    assert_eq!(ack.end.seq_num, 1);

    // Matching token succeeds.
    let ack = stream
        .append(AppendInput::from(AppendRecord::new("fenced")).with_fencing_token(token_1.clone()))
        .await?;
    assert_eq!(ack.start.seq_num, 1);
    assert_eq!(ack.end.seq_num, 2);

    // Unary mismatched token fails with FencingTokenMismatchError.
    let token_2 = FencingToken::generate(30).expect("valid fencing token");
    let unary_err = stream
        .append(AppendInput::from(AppendRecord::new("wrong")).with_fencing_token(token_2.clone()))
        .await;
    assert_matches!(
        unary_err,
        Err(AppendError::FencingTokenMismatch(FencingTokenMismatchError {
            current_fencing_token,
            ..
        })) => {
            assert_eq!(current_fencing_token, token_1);
        }
    );

    // S2S session mismatched token fails with AppendError::FencingTokenMismatch.
    let session = stream.append_session(AppendSessionConfig::new())?;
    let session_err = session
        .submit(AppendInput::from(AppendRecord::new("wrong-s2s")).with_fencing_token(token_2))
        .await?
        .await;
    assert_matches!(
        session_err,
        Err(AppendError::FencingTokenMismatch(FencingTokenMismatchError {
            current_fencing_token,
            ..
        })) => {
            assert_eq!(current_fencing_token, token_1);
        }
    );

    // Clearing the fencing token allows subsequent unfenced appends.
    let clear_token: FencingToken = "".parse().expect("valid empty fencing token");
    let ack = stream.append(CommandRecord::fence(clear_token)).await?;
    assert_eq!(ack.start.seq_num, 2);
    let ack = stream.append(AppendRecord::new("unfenced")).await?;
    assert_eq!(ack.start.seq_num, 3);

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn append_invalid_command_headers_error(
    stream: &S2Stream,
) -> Result<(), Box<dyn std::error::Error>> {
    for headers in [
        vec![Header::new("", "not-a-command")],
        vec![Header::new("", "fence"), Header::new("extra", "value")],
    ] {
        let record = AppendRecord::new("lorem").with_headers(headers);
        let result = stream.append(record).await;
        assert_matches!(
            result,
            Err(AppendError::Server(ServerError { code, .. })) => {
                assert_eq!(code.as_deref(), Some("invalid"));
            }
        );
    }

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn append_trim_commands(stream: &S2Stream) -> Result<(), Box<dyn std::error::Error>> {
    let _ = stream
        .append([
            AppendRecord::new("record-1"),
            AppendRecord::new("record-2"),
            AppendRecord::new("record-3"),
        ])
        .await?;

    let ack1 = stream.append(CommandRecord::trim(2)).await?;
    assert!(ack1.end.seq_num > 0);

    let ack2 = stream.append(CommandRecord::trim(999_999)).await?;
    assert!(ack2.end.seq_num > ack1.end.seq_num);

    Ok(())
}

#[test_context(SharedS2Basin)]
#[tokio_shared_rt::test(shared)]
async fn append_timestamping_policies(
    basin: &SharedS2Basin,
) -> Result<(), Box<dyn std::error::Error>> {
    // 1. ClientRequire rejects missing timestamps.
    let req_name = unique_stream_name();
    basin
        .create_stream(CreateStreamInput::new(req_name.clone()).with_config(
            StreamConfig::new().with_timestamping(
                TimestampingConfig::new().with_mode(TimestampingMode::ClientRequire),
            ),
        ))
        .await?;
    let err = basin
        .stream(req_name.clone())
        .append(AppendRecord::new("lorem"))
        .await;
    assert_matches!(
        err,
        Err(AppendError::Server(ServerError { code, .. })) => {
            assert_eq!(code.as_deref(), Some("invalid"));
        }
    );
    basin.delete_stream(req_name).await?;

    // 2. uncapped=false caps future timestamps, and past timestamps adjust monotonically.
    let capped_name = unique_stream_name();
    basin
        .create_stream(CreateStreamInput::new(capped_name.clone()).with_config(
            StreamConfig::new().with_timestamping(TimestampingConfig::new().with_uncapped(false)),
        ))
        .await?;
    let capped = basin.stream(capped_name.clone());
    let future = now_millis() + 3_600_000;
    let ack_future = capped
        .append(AppendRecord::new("future").with_timestamp(future))
        .await?;
    assert!(ack_future.start.timestamp < future);

    let ack_past = capped
        .append(AppendRecord::new("past").with_timestamp(past_millis(10_000)))
        .await?;
    assert!(ack_past.start.timestamp >= ack_future.end.timestamp);
    basin.delete_stream(capped_name).await?;

    // 3. uncapped=true preserves future timestamps verbatim.
    let uncapped_name = unique_stream_name();
    basin
        .create_stream(CreateStreamInput::new(uncapped_name.clone()).with_config(
            StreamConfig::new().with_timestamping(TimestampingConfig::new().with_uncapped(true)),
        ))
        .await?;
    let future = now_millis() + 3_600_000;
    let ack = basin
        .stream(uncapped_name.clone())
        .append(AppendRecord::new("future").with_timestamp(future))
        .await?;
    assert_eq!(ack.start.timestamp, future);
    basin.delete_stream(uncapped_name).await?;

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn read_limits(stream: &S2Stream) -> Result<(), Box<dyn std::error::Error>> {
    let input = AppendInput::new([
        AppendRecord::new("lorem"),
        AppendRecord::new("ipsum"),
        AppendRecord::new("dolor"),
        AppendRecord::new("sit"),
    ]);
    let r0_bytes = input.records()[0].metered_bytes() as u64;
    let r12_bytes =
        (input.records()[1].metered_bytes() + input.records()[2].metered_bytes()) as u64;
    let total_bytes = input.metered_bytes() as u64;

    let ack = stream.append(input).await?;
    assert_eq!(ack.start.seq_num, 0);
    assert_eq!(ack.end.seq_num, 4);

    // Unbounded read returns all 4 records.
    let all = stream.read(ReadInput::new(ReadStart::SeqNum(0))).await?;
    assert_eq!(all.records.len(), 4);

    // Count limits: zero (422 invalid on newer servers, empty 200 on older servers during rollout),
    // partial from offset, exact, and exceeds.
    assert_empty_or_zero_limit_invalid(
        stream
            .read(ReadInput::new(ReadStart::SeqNum(0)).with_count(0))
            .await,
    );

    let partial_count = stream
        .read(ReadInput::new(ReadStart::SeqNum(1)).with_count(2))
        .await?;
    assert_eq!(partial_count.records.len(), 2);
    assert_eq!(partial_count.records[0].seq_num, 1);
    assert_eq!(partial_count.records[0].body, "ipsum");
    assert_eq!(partial_count.records[1].seq_num, 2);
    assert_eq!(partial_count.records[1].body, "dolor");

    let exact_count = stream
        .read(ReadInput::new(ReadStart::SeqNum(0)).with_count(4))
        .await?;
    assert_eq!(exact_count.records.len(), 4);

    let exceeds_count = stream
        .read(ReadInput::new(ReadStart::SeqNum(0)).with_count(10))
        .await?;
    assert_eq!(exceeds_count.records.len(), 4);

    // Bytes limits: zero (422 invalid on newer servers, empty 200 on older servers during rollout),
    // exact single record, partial from offset, partial from start, exceeds.
    assert_empty_or_zero_limit_invalid(
        stream
            .read(ReadInput::new(ReadStart::SeqNum(0)).with_bytes(0))
            .await,
    );

    let exact_bytes = stream
        .read(ReadInput::new(ReadStart::SeqNum(0)).with_bytes(r0_bytes))
        .await?;
    assert_eq!(exact_bytes.records.len(), 1);
    assert_eq!(exact_bytes.records[0].body, "lorem");

    let offset_bytes = stream
        .read(ReadInput::new(ReadStart::SeqNum(1)).with_bytes(r12_bytes))
        .await?;
    assert_eq!(offset_bytes.records.len(), 2);
    assert_eq!(offset_bytes.records[0].seq_num, 1);
    assert_eq!(offset_bytes.records[1].seq_num, 2);

    let partial_bytes = stream
        .read(ReadInput::new(ReadStart::SeqNum(0)).with_bytes(total_bytes - 5))
        .await?;
    assert_eq!(partial_bytes.records.len(), 3);

    let exceeds_bytes = stream
        .read(ReadInput::new(ReadStart::SeqNum(0)).with_bytes(1000))
        .await?;
    assert_eq!(exceeds_bytes.records.len(), 4);

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn read_with_count_over_max_clamps(
    stream: &S2Stream,
) -> Result<(), Box<dyn std::error::Error>> {
    let ack = stream
        .append(AppendInput::new(
            (0..1000).map(|i| AppendRecord::new(format!("record-{i}"))),
        ))
        .await?;
    assert_eq!(ack.start.seq_num, 0);
    assert_eq!(ack.end.seq_num, 1000);

    stream
        .append(AppendInput::new(
            (0..5).map(|i| AppendRecord::new(format!("tail-{i}"))),
        ))
        .await?;

    let batch = stream
        .read(ReadInput::new(ReadStart::SeqNum(0)).with_count(2000))
        .await?;
    assert_eq!(batch.records.len(), 1000);

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn read_with_bytes_over_max_clamps(
    stream: &S2Stream,
) -> Result<(), Box<dyn std::error::Error>> {
    let body = "a".repeat(700_000);
    stream.append(AppendRecord::new(body.clone())).await?;
    stream.append(AppendRecord::new(body)).await?;

    let batch = stream
        .read(ReadInput::new(ReadStart::SeqNum(0)).with_bytes(2 * 1024 * 1024))
        .await?;
    let read_bytes: usize = batch.records.iter().map(|r| r.metered_bytes()).sum();
    assert!(read_bytes <= 1024 * 1024);
    assert_eq!(batch.records.len(), 1);

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn read_from_tail_offset_variants(
    stream: &S2Stream,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = stream
        .append([
            AppendRecord::new("record-0"),
            AppendRecord::new("record-1"),
            AppendRecord::new("record-2"),
            AppendRecord::new("record-3"),
            AppendRecord::new("record-4"),
        ])
        .await?;

    assert_empty_at_tail(
        stream.read(ReadInput::new(ReadStart::TailOffset(0))).await,
        5,
        None,
    );

    let batch = stream
        .read(ReadInput::new(ReadStart::TailOffset(3)))
        .await?;
    assert_eq!(batch.records.len(), 3);
    assert_eq!(batch.records[0].seq_num, 2);

    let batch = stream
        .read(ReadInput::new(ReadStart::TailOffset(999)))
        .await?;
    assert_eq!(batch.records[0].seq_num, 0);

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn read_timestamp_bounds(stream: &S2Stream) -> Result<(), Box<dyn std::error::Error>> {
    let base = past_millis(10_000);
    let input = AppendInput::new([
        AppendRecord::new("lorem").with_timestamp(base),
        AppendRecord::new("ipsum").with_timestamp(base + 1),
        AppendRecord::new("dolor").with_timestamp(base + 2),
        AppendRecord::new("sit").with_timestamp(base + 3),
    ]);
    let bytes_for_one = (input.records()[1].metered_bytes() + 5) as u64;

    let ack = stream.append(input).await?;
    assert_eq!(ack.start.seq_num, 0);
    assert_eq!(ack.start.timestamp, base);
    assert_eq!(ack.end.seq_num, 4);
    assert_eq!(ack.end.timestamp, base + 3);

    // Start from timestamp.
    let batch = stream
        .read(ReadInput::new(ReadStart::Timestamp(base + 1)))
        .await?;
    assert_eq!(batch.records.len(), 3);
    assert_eq!(batch.records[0].seq_num, 1);
    assert_eq!(batch.records[0].timestamp, base + 1);
    assert_eq!(batch.records[2].seq_num, 3);
    assert_eq!(batch.records[2].timestamp, base + 3);

    // Timestamp + count limit.
    let by_count = stream
        .read(ReadInput::new(ReadStart::Timestamp(base + 2)).with_count(1))
        .await?;
    assert_eq!(by_count.records.len(), 1);
    assert_eq!(by_count.records[0].seq_num, 2);

    // Timestamp + bytes limit.
    let by_bytes = stream
        .read(ReadInput::new(ReadStart::Timestamp(base + 1)).with_bytes(bytes_for_one))
        .await?;
    assert_eq!(by_bytes.records.len(), 1);
    assert_eq!(by_bytes.records[0].seq_num, 1);

    // Exclusive `until` upper bound.
    let until = stream
        .read(ReadInput::new(ReadStart::SeqNum(0)).with_until(base + 2))
        .await?;
    assert_eq!(until.records.len(), 2);
    assert_eq!(until.records[0].timestamp, base);
    assert_eq!(until.records[1].timestamp, base + 1);

    // Future start timestamp returns ReadUnwritten.
    let future = stream
        .read(ReadInput::new(ReadStart::Timestamp(base + 100)))
        .await;
    assert_matches!(future, Err(ReadError::ReadUnwritten(ReadUnwrittenError { tail, .. })) => {
        assert_eq!(tail.seq_num, 4);
        assert_eq!(tail.timestamp, base + 3);
    });

    // start timestamp >= until returns server invalid error.
    let bad_bounds = stream
        .read(ReadInput::new(ReadStart::Timestamp(base + 2)).with_until(base + 2))
        .await;
    assert_matches!(
        bad_bounds,
        Err(ReadError::Server(ServerError { code, .. })) => {
            assert_eq!(code.as_deref(), Some("invalid"));
        }
    );

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn read_empty_and_beyond_tail_unary(
    stream: &S2Stream,
) -> Result<(), Box<dyn std::error::Error>> {
    // Empty stream: without wait -> empty batch with tail (0, 0) (or 416 on older servers);
    // with wait -> empty batch.
    assert_empty_at_tail(
        stream.read(ReadInput::new(ReadStart::TAIL)).await,
        0,
        Some(0),
    );
    let waited_empty = stream
        .read(ReadInput::new(ReadStart::TAIL).with_wait_secs(1))
        .await?;
    assert!(waited_empty.records.is_empty());
    assert_eq!(waited_empty.tail, Some(StreamPosition::new(0, 0)));

    // Beyond tail: without clamp -> ReadUnwritten(1); with clamp -> empty batch with tail(1)
    // (or 416 without wait on older servers).
    let ack = stream.append(AppendRecord::new("lorem")).await?;
    assert_eq!(ack.end.seq_num, 1);

    let unclamped = stream.read(ReadInput::new(ReadStart::SeqNum(10))).await;
    assert_matches!(
        unclamped,
        Err(ReadError::ReadUnwritten(ReadUnwrittenError {
            tail: StreamPosition { seq_num: 1, .. },
            ..
        }))
    );

    assert_empty_at_tail(
        stream
            .read(ReadInput::new(ReadStart::SeqNum(10)).with_clamp(true))
            .await,
        1,
        Some(ack.tail.timestamp),
    );

    let clamped_wait = stream
        .read(
            ReadInput::new(ReadStart::SeqNum(10))
                .with_clamp(true)
                .with_wait_secs(1),
        )
        .await?;
    assert!(clamped_wait.records.is_empty());
    assert_eq!(clamped_wait.tail, Some(ack.tail));

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn read_session_beyond_tail_and_clamp(
    stream: &S2Stream,
) -> Result<(), Box<dyn std::error::Error>> {
    let ack = stream.append(AppendRecord::new("lorem")).await?;
    assert_eq!(ack.end.seq_num, 1);

    // Without clamp -> ReadUnwritten(1).
    let mut unclamped = stream.read_session(ReadStart::SeqNum(10))?;
    let err = unclamped
        .next()
        .await
        .expect("should yield error")
        .expect_err("should be err");
    assert_matches!(
        err,
        ReadError::ReadUnwritten(ReadUnwrittenError {
            tail: StreamPosition { seq_num: 1, .. },
            ..
        })
    );

    // With clamp -> clamps to tail and stays open waiting for new records.
    let mut clamped =
        stream.read_session(ReadInput::new(ReadStart::SeqNum(10)).with_clamp(true))?;
    assert_eq!(clamped.next_seq_num(), None);
    let result = tokio::time::timeout(Duration::from_secs(1), clamped.next()).await;
    assert_matches!(result, Err(tokio::time::error::Elapsed { .. }));
    assert_eq!(clamped.next_seq_num(), Some(ack.tail.seq_num));

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn read_session_reports_caught_up_after_tail_delivery(
    stream: &S2Stream,
) -> Result<(), Box<dyn std::error::Error>> {
    let ack = stream
        .append([AppendRecord::new("first"), AppendRecord::new("second")])
        .await?;
    let mut session = stream.read_session(ReadStart::TailOffset(2))?;
    let mut seq_nums = Vec::new();

    assert!(!session.is_caught_up());
    assert_eq!(session.next_seq_num(), None);
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut catching_up = session.until_caught_up();
        while let Some(record) = catching_up.next().await {
            seq_nums.push(record?.seq_num);
        }
        Ok::<_, ReadError>(())
    })
    .await
    .expect("session should reach the tail within 30 seconds")?;

    assert!(session.is_caught_up());
    assert_eq!(seq_nums, [ack.tail.seq_num - 2, ack.tail.seq_num - 1]);
    assert_eq!(session.last_observed_tail(), Some(ack.tail));
    assert_eq!(session.next_seq_num(), Some(ack.tail.seq_num));

    let next_ack = stream.append(AppendRecord::new("third")).await?;
    let next_record = tokio::time::timeout(Duration::from_secs(30), session.next())
        .await
        .expect("session should keep reading after catching up")
        .expect("session should remain open")?;

    assert_eq!(next_record.seq_num, ack.tail.seq_num);
    assert!(session.is_caught_up());
    assert_eq!(session.last_observed_tail(), Some(next_ack.tail));

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn read_session_bounded_at_tail_ends_caught_up_and_rejects_zero_limits(
    stream: &S2Stream,
) -> Result<(), Box<dyn std::error::Error>> {
    // R2: ReadSession and ReadBatchSession reject count = 0 and bytes = 0 at open.
    for bad_input in [
        ReadInput::new(ReadStart::SeqNum(0)).with_count(0),
        ReadInput::new(ReadStart::SeqNum(0)).with_bytes(0),
    ] {
        assert_matches!(
            stream.read_session(bad_input),
            Err(ReadError::Validation(_))
        );
        assert_matches!(
            stream.read_batch_session(bad_input),
            Err(ReadError::Validation(_))
        );
    }

    // Empty stream: bounded read session starting at seq_num = 0 ends cleanly caught up at tail 0.
    let mut empty_sess =
        stream.read_session(ReadInput::new(ReadStart::SeqNum(0)).with_count(10))?;
    assert!(empty_sess.next().await.is_none());
    assert!(empty_sess.is_caught_up());
    assert_eq!(empty_sess.next_seq_num(), Some(0));
    assert_eq!(empty_sess.last_observed_tail().map(|t| t.seq_num), Some(0));
    assert!(empty_sess.until_caught_up().next().await.is_none());

    // Non-empty stream: wait = 0 starting at tail ends cleanly caught up at current tail.
    let ack = stream.append(AppendRecord::new("only")).await?;
    let mut tail_sess = stream
        .read_session(ReadInput::new(ReadStart::SeqNum(ack.tail.seq_num)).with_wait_secs(0))?;
    assert!(tail_sess.next().await.is_none());
    assert!(tail_sess.is_caught_up());
    assert_eq!(tail_sess.next_seq_num(), Some(ack.tail.seq_num));
    assert_eq!(tail_sess.last_observed_tail(), Some(ack.tail));
    assert!(tail_sess.until_caught_up().next().await.is_none());

    Ok(())
}

#[test_context(SharedS2Basin)]
#[tokio_shared_rt::test(shared)]
async fn nonexistent_stream_errors(
    basin: &SharedS2Basin,
) -> Result<(), Box<dyn std::error::Error>> {
    let stream = basin.stream(unique_stream_name());

    assert_matches!(
        stream.check_tail().await,
        Err(ReadError::Server(ServerError { code, .. })) => {
            assert_eq!(code.as_deref(), Some("stream_not_found"));
        }
    );
    assert_matches!(
        stream.append(AppendRecord::new("lorem")).await,
        Err(AppendError::Server(ServerError { code, .. })) => {
            assert_eq!(code.as_deref(), Some("stream_not_found"));
        }
    );
    assert_matches!(
        stream.read(ReadInput::new(ReadStart::TAIL)).await,
        Err(ReadError::Server(ServerError { code, .. })) => {
            assert_eq!(code.as_deref(), Some("stream_not_found"));
        }
    );

    let session = stream.append_session(AppendSessionConfig::new())?;
    let session_res = match session.submit(AppendRecord::new("lorem")).await {
        Ok(ticket) => ticket.await,
        Err(e) => Err(e),
    };
    match session_res {
        Err(AppendError::Server(err)) => {
            assert_eq!(err.code.as_deref(), Some("stream_not_found"));
        }
        Err(AppendError::SessionClosed(closed)) => {
            assert_matches!(
                closed.failure(),
                Some(AppendError::Server(err)) => {
                    assert_eq!(err.code.as_deref(), Some("stream_not_found"));
                }
            );
        }
        other => panic!("unexpected result: {other:?}"),
    }

    Ok(())
}

#[test_context(S2Stream)]
#[tokio_shared_rt::test(shared)]
async fn append_session_and_producer_roundtrip(
    stream: &S2Stream,
) -> Result<(), Box<dyn std::error::Error>> {
    // Pipelined AppendSession batches + close().
    let session = stream.append_session(AppendSessionConfig::default())?;
    let t1 = session
        .submit([AppendRecord::new("lorem"), AppendRecord::new("ipsum")])
        .await?;
    let t2 = session.submit(AppendRecord::new("dolor")).await?;
    let t3 = session.submit(AppendRecord::new("sit")).await?;
    session.close().await?;

    let ack1 = t1.await?;
    let ack2 = t2.await?;
    let ack3 = t3.await?;
    assert_eq!((ack1.start.seq_num, ack1.end.seq_num), (0, 2));
    assert_eq!((ack2.start.seq_num, ack2.end.seq_num), (2, 3));
    assert_eq!((ack3.start.seq_num, ack3.end.seq_num), (3, 4));

    // Producer co-batching + flush() + close().
    let producer = stream.producer(
        ProducerConfig::new()
            .with_match_seq_num(4)
            .with_linger(Duration::from_secs(60)),
    )?;
    let p1 = producer.submit(AppendRecord::new("a")).await?;
    let p2 = producer.submit(AppendRecord::new("b")).await?;
    let p3 = producer.submit(AppendRecord::new("c")).await?;
    producer.flush().await?;

    let pa1 = p1.await?;
    let pa2 = p2.await?;
    let pa3 = p3.await?;
    assert_eq!((pa1.seq_num, pa2.seq_num, pa3.seq_num), (4, 5, 6));
    assert_eq!(pa1.batch, pa2.batch);
    assert_eq!(pa2.batch, pa3.batch);

    let p4 = producer.submit(AppendRecord::new("d")).await?;
    producer.close().await?;
    assert_eq!(p4.await?.seq_num, 7);

    Ok(())
}

#[test_context(SharedS2Basin)]
#[tokio_shared_rt::test(shared)]
async fn compression_roundtrip(basin: &SharedS2Basin) -> Result<(), Box<dyn std::error::Error>> {
    for compression in [Compression::Gzip, Compression::Zstd] {
        let client = s2_sdk::S2::new(s2_config(compression).expect("valid S2 config"))?;
        let compressed_basin = client.basin(basin.basin_name().clone());

        let stream_name = unique_stream_name();
        basin
            .create_stream(CreateStreamInput::new(stream_name.clone()))
            .await?;
        let stream = compressed_basin.stream(stream_name.clone());

        // Unary roundtrip with payloads above 1 KiB.
        let ack = stream
            .append([
                AppendRecord::new("s".repeat(2048)),
                AppendRecord::new("2".repeat(2048)),
            ])
            .await?;
        assert_eq!((ack.start.seq_num, ack.end.seq_num), (0, 2));

        let batch = stream.read(ReadInput::new(ReadStart::SeqNum(0))).await?;
        assert_eq!(batch.records.len(), 2);

        // S2S session roundtrip with payload >= 1 KiB compression threshold.
        let session = stream.append_session(AppendSessionConfig::default())?;
        let ticket = session
            .submit(AppendRecord::new("s2".repeat(10240)))
            .await?;
        session.close().await?;
        let ack = ticket.await?;
        assert_eq!((ack.start.seq_num, ack.end.seq_num), (2, 3));

        let mut records = stream.read_session(ReadStart::SeqNum(2))?;
        let record = records.next().await.expect("should have record")?;
        assert_eq!(record.body.len(), 20480);

        basin.delete_stream(stream_name).await?;
    }

    Ok(())
}

#[tokio::test]
async fn basin_default_and_auto_create_stream_config() -> Result<(), Box<dyn std::error::Error>> {
    let s2 = s2();
    let basin_name = unique_basin_name();
    let default_stream_config = StreamConfig::new()
        .with_storage_class("standard")
        .with_retention_policy(RetentionPolicy::AgeSecs(7200))
        .with_delete_on_empty(DeleteOnEmptyConfig::new().with_min_age_secs(600));
    s2.create_basin(
        CreateBasinInput::new(basin_name.clone()).with_config(
            BasinConfig::new()
                .with_default_stream_config(default_stream_config)
                .with_create_stream_on_append(true)
                .with_create_stream_on_read(true),
        ),
    )
    .await?;
    let basin = s2.basin(basin_name.clone());

    // 1. Explicit create_stream inherits basin default_stream_config.
    let existing_stream = unique_stream_name();
    basin
        .create_stream(CreateStreamInput::new(existing_stream.clone()))
        .await?;
    let inherited = basin.get_stream_config(existing_stream.clone()).await?;
    assert_eq!(inherited.storage_class(), Some("standard"));
    assert_eq!(
        inherited.retention_policy(),
        Some(&RetentionPolicy::AgeSecs(7200))
    );
    assert_eq!(
        inherited.delete_on_empty().map(|d| d.min_age_secs()),
        Some(600)
    );

    let override_config = StreamConfig::new()
        .with_retention_policy(RetentionPolicy::AgeSecs(3600))
        .with_delete_on_empty(DeleteOnEmptyConfig::new().with_min_age_secs(300));

    // 2. Unary append on a stream configured via with_stream_config applies override when
    //    auto-creating.
    let unary_stream = unique_stream_name();
    basin
        .stream(unary_stream.clone())
        .with_stream_config(override_config.clone())?
        .append(AppendRecord::new("hello"))
        .await?;
    let config = basin.get_stream_config(unary_stream).await?;
    assert_eq!(config.storage_class(), Some("standard"));
    assert_eq!(
        config.retention_policy(),
        Some(&RetentionPolicy::AgeSecs(3600))
    );
    assert_eq!(
        config.delete_on_empty().map(|d| d.min_age_secs()),
        Some(300)
    );

    // 3. Producer opened on a with_stream_config stream applies override when auto-creating.
    let session_stream = unique_stream_name();
    let producer = basin
        .stream(session_stream.clone())
        .with_stream_config(override_config.clone())?
        .producer(ProducerConfig::new())?;
    producer.submit(AppendRecord::new("hello")).await?.await?;
    producer.close().await?;
    let config = basin.get_stream_config(session_stream).await?;
    assert_eq!(
        config.retention_policy(),
        Some(&RetentionPolicy::AgeSecs(3600))
    );
    assert_eq!(
        config.delete_on_empty().map(|d| d.min_age_secs()),
        Some(300)
    );

    // 4. with_stream_config on an existing stream leaves its config unchanged.
    basin
        .stream(existing_stream.clone())
        .with_stream_config(override_config.clone())?
        .append(AppendRecord::new("hello"))
        .await?;
    let after = basin.get_stream_config(existing_stream).await?;
    assert_eq!(after, inherited);
    assert_ne!(
        after.retention_policy(),
        Some(&RetentionPolicy::AgeSecs(3600))
    );

    // 5. read_session opened on a with_stream_config stream applies override when auto-creating.
    let read_stream = unique_stream_name();
    let mut session = basin
        .stream(read_stream.clone())
        .with_stream_config(override_config.clone())?
        .read_session(ReadStart::TAIL)?;
    tokio::time::timeout(Duration::from_secs(10), async {
        let mut catching_up = session.until_caught_up();
        while let Some(item) = catching_up.next().await {
            item?;
        }
        Ok::<_, ReadError>(())
    })
    .await
    .expect("read session should connect and create stream")?;
    let config = basin.get_stream_config(read_stream).await?;
    assert_eq!(
        config.retention_policy(),
        Some(&RetentionPolicy::AgeSecs(3600))
    );

    // 6. check_tail on a with_stream_config stream applies override when auto-creating.
    let tail_stream = unique_stream_name();
    let tail = basin
        .stream(tail_stream.clone())
        .with_stream_config(override_config)?
        .check_tail()
        .await?;
    assert_eq!(tail.seq_num, 0);
    assert_eq!(tail.timestamp, 0);
    let config = basin.get_stream_config(tail_stream).await?;
    assert_eq!(config.storage_class(), Some("standard"));
    assert_eq!(
        config.retention_policy(),
        Some(&RetentionPolicy::AgeSecs(3600))
    );
    assert_eq!(
        config.delete_on_empty().map(|d| d.min_age_secs()),
        Some(300)
    );

    s2.delete_basin(basin_name).await?;
    Ok(())
}
