use std::time::Duration;

use futures::{Stream, StreamExt as _};
use s2_common::{
    basin::BasinName,
    caps,
    config::OptionalStreamConfig,
    encryption::{EncryptionKey, EncryptionSpec},
    read_extent::{EvaluatedReadLimit, ReadLimit, ReadUntil},
    record::{Metered, MeteredSize as _, SeqNum, StreamPosition, Timestamp},
    stream::{ReadEnd, ReadPosition, ReadSessionOutput, ReadStart, StreamName},
};
use s2_storage::record::{
    StoredReadBatch, StoredReadSessionOutput, StoredSequencedRecord, decrypt_read_session_output,
};
use slatedb::config::{DurabilityLevel, ScanOptions};
use tokio::{sync::broadcast, time::Instant};

use super::{Backend, StreamHandle, core::AutoCreateOn};
use crate::{
    backend::{
        error::{
            CheckTailError, ReadError, StorageError, StreamerMissingInActionError, UnwrittenError,
        },
        kv,
        streamer::GuardedStreamerClient,
    },
    stream_id::StreamId,
};

impl Backend {
    /// Open a stream for a check tail.
    ///
    /// `stream_config` is applied if the stream is created on read. Unset fields inherit the
    /// basin's default stream configuration. Ignored if the stream already exists.
    pub async fn open_for_check_tail(
        &self,
        basin: &BasinName,
        stream: &StreamName,
        stream_config: OptionalStreamConfig,
    ) -> Result<StreamHandle, CheckTailError> {
        self.stream_handle_with_auto_create::<CheckTailError>(
            basin,
            stream,
            AutoCreateOn::Read,
            stream_config,
            |_| Ok(EncryptionSpec::Plain),
        )
        .await
    }

    /// Open a stream for a read or read session.
    ///
    /// `stream_config` is applied if the stream is created on read. Unset fields inherit the
    /// basin's default stream configuration. Ignored if the stream already exists.
    pub async fn open_for_read(
        &self,
        basin: &BasinName,
        stream: &StreamName,
        encryption_key: Option<EncryptionKey>,
        stream_config: OptionalStreamConfig,
    ) -> Result<StreamHandle, ReadError> {
        self.stream_handle_with_auto_create::<ReadError>(
            basin,
            stream,
            AutoCreateOn::Read,
            stream_config,
            |cipher| Ok(EncryptionSpec::resolve(cipher, encryption_key)?),
        )
        .await
    }
}

impl StreamHandle {
    pub async fn check_tail(self) -> Result<StreamPosition, CheckTailError> {
        let tail = self.client.check_tail().await?;
        Ok(tail)
    }

    pub async fn read(
        self,
        start: ReadStart,
        end: ReadEnd,
    ) -> Result<impl Stream<Item = Result<ReadSessionOutput, ReadError>> + 'static, ReadError> {
        self.read_with_timeout(start, end, None).await
    }

    pub async fn read_with_timeout(
        self,
        start: ReadStart,
        end: ReadEnd,
        batch_timeout: Option<Duration>,
    ) -> Result<impl Stream<Item = Result<ReadSessionOutput, ReadError>> + 'static, ReadError> {
        let session = read_session(self.db, self.client, start, end, batch_timeout).await?;
        Ok(async_stream::stream! {
            tokio::pin!(session);
            while let Some(output) = session.next().await {
                let output = match output {
                    Ok(output) => {
                        decrypt_read_session_output(output, &self.encryption, &self.encryption_aad)
                            .map_err(ReadError::from)
                    }
                    Err(err) => Err(err),
                };
                let should_stop = output.is_err();
                yield output;
                if should_stop {
                    break;
                }
            }
        })
    }
}

type FollowResult = Result<
    Result<broadcast::Receiver<Vec<Metered<StoredSequencedRecord>>>, StreamPosition>,
    StreamerMissingInActionError,
>;

trait ReadStreamerClient: Send + Sync + 'static {
    fn stream_id(&self) -> StreamId;

    fn check_tail(
        &self,
    ) -> impl Future<Output = Result<StreamPosition, StreamerMissingInActionError>> + Send;

    fn follow(&self, start_seq_num: SeqNum) -> impl Future<Output = FollowResult> + Send;
}

impl ReadStreamerClient for GuardedStreamerClient {
    fn stream_id(&self) -> StreamId {
        GuardedStreamerClient::stream_id(self)
    }

    async fn check_tail(&self) -> Result<StreamPosition, StreamerMissingInActionError> {
        GuardedStreamerClient::check_tail(self).await
    }

    async fn follow(&self, start_seq_num: SeqNum) -> FollowResult {
        GuardedStreamerClient::follow(self, start_seq_num).await
    }
}

async fn with_read_timeout<T, E>(
    timeout: Option<Duration>,
    fut: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, ReadError>
where
    ReadError: From<E>,
{
    match timeout {
        Some(duration) => match tokio::time::timeout(duration, fut).await {
            Ok(res) => res.map_err(ReadError::from),
            Err(_) => Err(ReadError::Timeout),
        },
        None => fut.await.map_err(ReadError::from),
    }
}

async fn read_session<C: ReadStreamerClient>(
    db: slatedb::Db,
    client: C,
    start: ReadStart,
    end: ReadEnd,
    batch_timeout: Option<Duration>,
) -> Result<impl Stream<Item = Result<StoredReadSessionOutput, ReadError>> + 'static, ReadError> {
    // An exhausted limit completes even when the requested start is unwritten.
    if end.limit.remaining(0, 0) == EvaluatedReadLimit::Exhausted {
        return Ok(futures::stream::empty().left_stream());
    }
    let stream_id = client.stream_id();
    let tail = client.check_tail().await?;
    let start_seq_num = with_read_timeout(
        batch_timeout,
        read_start_seq_num(&db, stream_id, start, tail),
    )
    .await?;
    let mut state = ReadSessionState::new(start_seq_num, tail, end);

    let session = async_stream::try_stream! {
        'session: loop {
            // 1. Catch up from DB through `state.tail`.
            let empty_scan = if state.start_seq_num < state.tail.seq_num {
                let mut delivered = false;
                let mut scan = with_read_timeout(
                    batch_timeout,
                    DbScan::open(&db, stream_id, state.start_seq_num, state.tail.seq_num),
                )
                .await?;
                loop {
                    let EvaluatedReadLimit::Remaining(limit) = state.limit else {
                        break 'session;
                    };
                    let (records, scan_end) = with_read_timeout(
                        batch_timeout,
                        scan.next_batch(limit, state.until),
                    )
                    .await?;
                    if !records.is_empty() {
                        delivered = true;
                        yield state.on_batch(StoredReadBatch { records, tail: None });
                    }
                    match scan_end {
                        ScanEnd::More => {}
                        ScanEnd::ReachedTail => break,
                        ScanEnd::Stopped => break 'session,
                    }
                }
                state.start_seq_num = state.tail.seq_num;
                !delivered
            } else {
                false
            };

            // 2. Hand off to live follow, or stop cleanly with a tail heartbeat.
            let follow_rx = if empty_scan && state.wait.is_expired() {
                None
            } else {
                match state.try_follow(&client).await? {
                    FollowTransition::CatchUp => continue 'session,
                    FollowTransition::Live(rx) => Some(rx),
                    FollowTransition::Stop => None,
                }
            };
            yield StoredReadSessionOutput::Heartbeat(state.tail);
            let Some(mut follow_rx) = follow_rx else {
                break 'session;
            };

            // 3. Follow live broadcasts until done or lagged.
            while let EvaluatedReadLimit::Remaining(limit) = state.limit {
                let msg = tokio::select! {
                    biased;
                    msg = follow_rx.recv() => msg,
                    _ = new_heartbeat_sleep() => {
                        yield StoredReadSessionOutput::Heartbeat(state.tail);
                        continue;
                    }
                    _ = state.wait.expired() => break 'session,
                };
                match msg {
                    Ok(records) => {
                        let tail = super::streamer::next_pos(&records);
                        let allowed = count_allowed_records(limit, state.until, &records);
                        let truncated = allowed < records.len();
                        if allowed > 0 {
                            yield state.on_batch(StoredReadBatch {
                                records: records.into_iter().take(allowed).collect(),
                                tail: Some(tail),
                            });
                        }
                        if truncated {
                            break 'session;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        state.advance_tail(client.check_tail().await?);
                        continue 'session;
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        Err(StreamerMissingInActionError)?
                    }
                }
            }
            break 'session;
        }
    };
    Ok(session.right_stream())
}

async fn read_start_seq_num(
    db: &slatedb::Db,
    stream_id: StreamId,
    start: ReadStart,
    tail: StreamPosition,
) -> Result<SeqNum, ReadError> {
    let mut read_pos = match start.from {
        s2_common::stream::ReadFrom::SeqNum(seq_num) => ReadPosition::SeqNum(seq_num),
        s2_common::stream::ReadFrom::Timestamp(timestamp) => ReadPosition::Timestamp(timestamp),
        s2_common::stream::ReadFrom::TailOffset(tail_offset) => {
            ReadPosition::SeqNum(tail.seq_num.saturating_sub(tail_offset))
        }
    };
    if match read_pos {
        ReadPosition::SeqNum(start_seq_num) => start_seq_num > tail.seq_num,
        ReadPosition::Timestamp(start_timestamp) => start_timestamp > tail.timestamp,
    } {
        if start.clamp {
            read_pos = ReadPosition::SeqNum(tail.seq_num);
        } else {
            return Err(UnwrittenError(tail).into());
        }
    }
    let start_seq_num = match read_pos {
        ReadPosition::SeqNum(start_seq_num) => start_seq_num,
        ReadPosition::Timestamp(start_timestamp) => {
            resolve_timestamp(db, stream_id, start_timestamp)
                .await?
                .map_or(tail.seq_num, |pos| pos.seq_num.min(tail.seq_num))
        }
    };
    Ok(start_seq_num)
}

async fn resolve_timestamp(
    db: &slatedb::Db,
    stream_id: StreamId,
    timestamp: Timestamp,
) -> Result<Option<StreamPosition>, StorageError> {
    let prefix = kv::stream_record_timestamp::ser_key_prefix(stream_id);
    let start_suffix = kv::stream_record_timestamp::ser_key_suffix(StreamPosition {
        seq_num: SeqNum::MIN,
        timestamp,
    });
    let scan_opts = ScanOptions {
        durability_filter: DurabilityLevel::Remote,
        ..Default::default()
    };
    let mut it = db
        .scan_prefix_with_options(prefix, start_suffix.., &scan_opts)
        .await?;
    Ok(match it.next().await? {
        Some(kv) => {
            let (deser_stream_id, pos) = kv::stream_record_timestamp::deser_key(kv.key)?;
            assert_eq!(deser_stream_id, stream_id);
            assert!(pos.timestamp >= timestamp);
            kv::stream_record_timestamp::deser_value(kv.value)?;
            Some(StreamPosition {
                seq_num: pos.seq_num,
                timestamp: pos.timestamp,
            })
        }
        None => None,
    })
}

enum ScanEnd {
    More,
    ReachedTail,
    Stopped,
}

struct DbScan {
    stream_id: StreamId,
    it: slatedb::DbIterator,
    pending: Option<Metered<StoredSequencedRecord>>,
}

impl DbScan {
    async fn open(
        db: &slatedb::Db,
        stream_id: StreamId,
        start_seq_num: SeqNum,
        end_seq_num: SeqNum,
    ) -> Result<Self, StorageError> {
        let prefix = kv::stream_record_data::ser_key_prefix(stream_id);
        let start_suffix = kv::stream_record_data::ser_key_suffix(StreamPosition {
            seq_num: start_seq_num,
            timestamp: 0,
        });
        let end_suffix = kv::stream_record_data::ser_key_suffix(StreamPosition {
            seq_num: end_seq_num,
            timestamp: 0,
        });
        let scan_opts = ScanOptions {
            durability_filter: DurabilityLevel::Remote,
            read_ahead_bytes: 1024 * 1024,
            cache_blocks: true,
            max_fetch_tasks: 8,
            ..Default::default()
        };
        let it = db
            .scan_prefix_with_options(prefix, start_suffix..end_suffix, &scan_opts)
            .await?;
        Ok(Self {
            stream_id,
            it,
            pending: None,
        })
    }

    async fn next_record(
        &mut self,
    ) -> Result<Option<Metered<StoredSequencedRecord>>, StorageError> {
        if let Some(record) = self.pending.take() {
            return Ok(Some(record));
        }
        let Some(kv) = self.it.next().await? else {
            return Ok(None);
        };
        let (deser_stream_id, pos) = kv::stream_record_data::deser_key(kv.key)?;
        assert_eq!(deser_stream_id, self.stream_id);
        Ok(Some(
            kv::stream_record_data::deser_value(kv.value)?.sequenced(pos),
        ))
    }

    async fn next_batch(
        &mut self,
        limit: ReadLimit,
        until: ReadUntil,
    ) -> Result<(Metered<Vec<StoredSequencedRecord>>, ScanEnd), StorageError> {
        let mut records = Metered::default();

        loop {
            let Some(record) = self.next_record().await? else {
                return Ok((records, ScanEnd::ReachedTail));
            };

            let next_count = records.len() as u64 + 1;
            let next_bytes = records.metered_size() as u64 + record.metered_size() as u64;
            if until.deny(record.position().timestamp) || limit.deny(next_count, next_bytes) {
                return Ok((records, ScanEnd::Stopped));
            }

            if !records.is_empty()
                && (next_count > caps::RECORD_BATCH_MAX.count as u64
                    || next_bytes > caps::RECORD_BATCH_MAX.bytes as u64)
            {
                self.pending = Some(record);
                return Ok((records, ScanEnd::More));
            }

            if records.is_empty() {
                records = Metered::with_capacity(
                    limit.into_allowance(caps::RECORD_BATCH_MAX).count as usize,
                );
            }
            records.push(record);

            if limit.remaining(records.len() as u64, records.metered_size() as u64)
                == EvaluatedReadLimit::Exhausted
            {
                return Ok((records, ScanEnd::Stopped));
            }
        }
    }
}

struct WaitBudget {
    duration: Option<Duration>,
    deadline: Option<Instant>,
}

impl WaitBudget {
    fn new(duration: Option<Duration>) -> Self {
        Self {
            duration,
            deadline: None,
        }
    }

    fn arm_if_unset(&mut self) {
        if self.deadline.is_none() {
            self.reset();
        }
    }

    fn reset(&mut self) {
        self.deadline = self.duration.map(|d| Instant::now() + d);
    }

    fn is_expired(&self) -> bool {
        self.deadline.is_some_and(|d| d <= Instant::now())
    }

    async fn expired(&self) {
        match self.deadline {
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending().await,
        }
    }
}

enum FollowTransition {
    CatchUp,
    Live(broadcast::Receiver<Vec<Metered<StoredSequencedRecord>>>),
    Stop,
}

struct ReadSessionState {
    start_seq_num: SeqNum,
    tail: StreamPosition,
    limit: EvaluatedReadLimit,
    until: ReadUntil,
    may_follow: bool,
    wait: WaitBudget,
}

impl ReadSessionState {
    fn new(start_seq_num: SeqNum, tail: StreamPosition, end: ReadEnd) -> Self {
        Self {
            start_seq_num,
            tail,
            limit: EvaluatedReadLimit::Remaining(end.limit),
            until: end.until,
            may_follow: end.may_follow(),
            wait: WaitBudget::new(end.wait),
        }
    }

    fn advance_tail(&mut self, tail: StreamPosition) {
        assert!(self.tail.seq_num < tail.seq_num, "tail cannot regress");
        self.tail = tail;
    }

    async fn try_follow(
        &mut self,
        client: &impl ReadStreamerClient,
    ) -> Result<FollowTransition, StreamerMissingInActionError> {
        assert_eq!(self.start_seq_num, self.tail.seq_num);
        if !self.may_follow || self.until.deny(self.tail.timestamp) {
            return Ok(FollowTransition::Stop);
        }

        let follow_res = client.follow(self.start_seq_num).await?;
        // Only a delivered batch resets the wait budget.
        self.wait.arm_if_unset();

        match follow_res {
            Ok(rx) if !self.wait.is_expired() => Ok(FollowTransition::Live(rx)),
            Ok(_) => Ok(FollowTransition::Stop),
            Err(tail) => {
                self.advance_tail(tail);
                Ok(FollowTransition::CatchUp)
            }
        }
    }

    fn on_batch(&mut self, batch: StoredReadBatch) -> StoredReadSessionOutput {
        if let Some(tail) = batch.tail {
            self.tail = tail;
        }
        let last_record = batch.records.last().expect("non-empty");
        let EvaluatedReadLimit::Remaining(limit) = self.limit else {
            panic!("batch after exhausted limit");
        };
        let count = batch.records.len() as u64;
        let bytes = batch.records.metered_size() as u64;
        let last_position = last_record.position();
        assert!(limit.allow(count, bytes));
        assert!(self.until.allow(last_position.timestamp));
        self.start_seq_num = last_position.seq_num + 1;
        self.limit = limit.remaining(count, bytes);
        self.wait.reset();
        StoredReadSessionOutput::Batch(batch)
    }
}

fn count_allowed_records(
    limit: ReadLimit,
    until: ReadUntil,
    records: &[Metered<StoredSequencedRecord>],
) -> usize {
    let mut acc_size = 0u64;
    let mut acc_count = 0usize;
    for record in records {
        if limit.deny(
            acc_count as u64 + 1,
            acc_size + record.metered_size() as u64,
        ) || until.deny(record.position().timestamp)
        {
            break;
        }
        acc_count += 1;
        acc_size += record.metered_size() as u64;
    }
    acc_count
}

#[cfg(not(test))]
fn new_heartbeat_sleep() -> tokio::time::Sleep {
    tokio::time::sleep(Duration::from_millis(rand::random_range(5_000..15_000)))
}

#[cfg(test)]
fn new_heartbeat_sleep() -> tokio::time::Sleep {
    tokio::time::sleep(Duration::from_millis(rand::random_range(5..15)))
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, pin::pin, sync::Arc, task::Poll};

    use bytesize::ByteSize;
    use futures::{StreamExt, TryStreamExt as _};
    use rstest::rstest;
    use s2_common::{
        basin::BasinName,
        config::{BasinConfig, OptionalStreamConfig},
        read_extent::{ReadLimit, ReadUntil},
        record::{Metered, Record},
        resources::ProvisionMode,
        stream::{
            AppendInput, AppendRecord, AppendRecordBatch, AppendRecordParts, ReadEnd, ReadFrom,
            ReadSessionOutput, ReadStart, StreamName,
        },
    };
    use slatedb::{Db, WriteBatch, object_store::memory::InMemory};
    use tokio::time::Instant;

    use super::*;
    use crate::{
        backend::{
            FOLLOWER_MAX_LAG, kv, streamer::DORMANT_TIMEOUT, test_util::DbWriteTestExt as _,
        },
        stream_id::StreamId,
    };

    async fn setup_stream() -> (Backend, BasinName, StreamName) {
        let object_store = Arc::new(InMemory::new());
        let db = Db::builder("/test", object_store).build().await.unwrap();
        let backend = Backend::new(db, ByteSize::mib(10));

        let basin: BasinName = "test-basin".parse().unwrap();
        backend
            .provision_basin(
                basin.clone(),
                BasinConfig::default(),
                ProvisionMode::CreateOnly {
                    request_token: None,
                },
            )
            .await
            .unwrap();
        let stream: StreamName = "test-stream".parse().unwrap();
        backend
            .provision_stream(
                basin.clone(),
                stream.clone(),
                OptionalStreamConfig::default(),
                ProvisionMode::CreateOnly {
                    request_token: None,
                },
            )
            .await
            .unwrap();
        (backend, basin, stream)
    }

    fn append_input_with_timestamp(record: Record, timestamp: Option<Timestamp>) -> AppendInput {
        let record: AppendRecord = AppendRecordParts {
            timestamp,
            record: Metered::from(record),
        }
        .try_into()
        .unwrap();
        let records: AppendRecordBatch = vec![record].try_into().unwrap();
        AppendInput {
            records,
            match_seq_num: None,
            fencing_token: None,
        }
    }

    fn append_input(record: Record) -> AppendInput {
        append_input_with_timestamp(record, None)
    }

    fn map_test_output(
        output: Option<Result<ReadSessionOutput, ReadError>>,
    ) -> Option<ReadSessionOutput> {
        match output {
            Some(Ok(output)) => Some(output),
            Some(Err(e)) => panic!("Read error: {e:?}"),
            None => None,
        }
    }

    async fn poll_next_after_advance<S>(
        session: &mut std::pin::Pin<Box<S>>,
        advance_by: Duration,
    ) -> Poll<Option<ReadSessionOutput>>
    where
        S: futures::Stream<Item = Result<ReadSessionOutput, ReadError>>,
    {
        let mut pinned_session = session.as_mut();
        let next = pinned_session.next();
        tokio::pin!(next);

        assert!(
            matches!(futures::poll!(&mut next), Poll::Pending),
            "session unexpectedly yielded before time advanced"
        );

        tokio::time::advance(advance_by).await;
        tokio::task::yield_now().await;

        match futures::poll!(&mut next) {
            Poll::Ready(output) => Poll::Ready(map_test_output(output)),
            Poll::Pending => Poll::Pending,
        }
    }

    #[tokio::test]
    async fn resolve_timestamp_bounded_to_stream() {
        let object_store = Arc::new(InMemory::new());
        let db = Db::builder("/test", object_store).build().await.unwrap();
        let backend = Backend::new(db, ByteSize::mib(10));

        let stream_a: StreamId = [0u8; 32].into();
        let stream_b: StreamId = [1u8; 32].into();

        backend
            .db
            .put(
                kv::stream_record_timestamp::ser_key(
                    stream_a,
                    StreamPosition {
                        seq_num: 0,
                        timestamp: 1000,
                    },
                ),
                kv::stream_record_timestamp::ser_value(),
            )
            .assert_durable()
            .await;
        backend
            .db
            .put(
                kv::stream_record_timestamp::ser_key(
                    stream_b,
                    StreamPosition {
                        seq_num: 0,
                        timestamp: 2000,
                    },
                ),
                kv::stream_record_timestamp::ser_value(),
            )
            .assert_durable()
            .await;

        // Should find record in stream_a
        let result = resolve_timestamp(&backend.db, stream_a, 500).await.unwrap();
        assert_eq!(
            result,
            Some(StreamPosition {
                seq_num: 0,
                timestamp: 1000
            })
        );

        // Should return None, not find stream_b's record
        let result = resolve_timestamp(&backend.db, stream_a, 1500)
            .await
            .unwrap();
        assert_eq!(result, None);
    }

    #[rstest]
    #[case::all_deleted(1, 0)]
    #[case::trailing_gap(3, 1)]
    #[tokio::test]
    async fn read_emits_tail_heartbeat_across_deleted_gap(
        #[case] total_records: usize,
        #[case] keep_prefix: usize,
    ) {
        let (backend, basin, stream) = setup_stream().await;

        let mut acks = Vec::new();
        for i in 0..total_records {
            let input = append_input(
                Record::try_from_parts(vec![], bytes::Bytes::from(format!("r{i}"))).unwrap(),
            );
            let ack = backend
                .open_for_append(&basin, &stream, None, OptionalStreamConfig::default())
                .await
                .unwrap()
                .append(input)
                .await
                .unwrap();
            acks.push(ack);
        }

        let stream_id = StreamId::new(&basin, &stream);
        let mut batch = WriteBatch::new();
        for ack in &acks[keep_prefix..] {
            batch.delete(kv::stream_record_data::ser_key(stream_id, ack.start));
        }
        backend.db.write(batch).assert_durable().await;

        let expected_tail = acks.last().unwrap().end;
        let session = backend
            .open_for_read(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .read(
                ReadStart {
                    from: ReadFrom::SeqNum(0),
                    clamp: false,
                },
                ReadEnd {
                    limit: ReadLimit::Count(10),
                    until: ReadUntil::Unbounded,
                    wait: None,
                },
            )
            .await
            .unwrap();
        let outputs: Vec<_> = tokio::time::timeout(
            Duration::from_secs(2),
            futures::StreamExt::collect::<Vec<_>>(session),
        )
        .await
        .expect("read should not spin forever")
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();

        let (last, prefix) = outputs
            .split_last()
            .expect("expected trailing tail heartbeat");
        assert!(
            matches!(last, ReadSessionOutput::Heartbeat(tail) if *tail == expected_tail),
            "expected trailing Heartbeat({expected_tail:?}), got {outputs:?}"
        );
        let delivered: Vec<u64> = prefix
            .iter()
            .flat_map(|output| match output {
                ReadSessionOutput::Batch(batch) => batch
                    .records
                    .iter()
                    .map(|r| r.position().seq_num)
                    .collect::<Vec<_>>(),
                other => panic!("unexpected non-batch output before trailing heartbeat: {other:?}"),
            })
            .collect();
        assert_eq!(delivered, (0..keep_prefix as u64).collect::<Vec<_>>());
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn read_wait_is_not_extended_by_heartbeats() {
        let (backend, basin, stream) = setup_stream().await;

        let wait = Duration::from_millis(30);
        let start = ReadStart {
            from: ReadFrom::SeqNum(0),
            clamp: false,
        };
        let end = ReadEnd {
            limit: ReadLimit::Unbounded,
            until: ReadUntil::Unbounded,
            wait: Some(wait),
        };

        let session = backend
            .open_for_read(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .read(start, end)
            .await
            .unwrap();
        let mut session = Box::pin(session);
        let probe_step = Duration::from_millis(1);
        let first = session
            .as_mut()
            .next()
            .await
            .expect("session should enter follow mode")
            .expect("session should not error");
        assert!(matches!(first, ReadSessionOutput::Heartbeat(_)));

        let started = Instant::now();
        let second = match poll_next_after_advance(&mut session, wait).await {
            Poll::Ready(Some(output)) => output,
            Poll::Ready(None) => panic!("session closed before emitting a follow heartbeat"),
            Poll::Pending => panic!("expected a follow heartbeat before the wait budget expired"),
        };
        assert!(matches!(second, ReadSessionOutput::Heartbeat(_)));

        tokio::task::yield_now().await;
        let closed_at = loop {
            match futures::poll!(session.as_mut().next()) {
                Poll::Ready(Some(Ok(ReadSessionOutput::Heartbeat(_)))) => {}
                Poll::Ready(Some(Ok(output))) => {
                    panic!("unexpected output after wait deadline: {output:?}");
                }
                Poll::Ready(Some(Err(e))) => panic!("Read error: {e:?}"),
                Poll::Ready(None) => break Instant::now(),
                Poll::Pending => panic!("session should close once the wait budget expires"),
            }
        };

        assert!(closed_at >= started + wait);
        assert!(closed_at <= started + wait + probe_step);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn read_wait_is_reset_by_delivered_follow_batch() {
        let (backend, basin, stream) = setup_stream().await;

        let initial_input =
            append_input(Record::try_from_parts(vec![], bytes::Bytes::from("initial")).unwrap());
        backend
            .open_for_append(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .append(initial_input)
            .await
            .unwrap();

        let wait = Duration::from_millis(30);
        let probe_step = Duration::from_millis(1);
        let start = ReadStart {
            from: ReadFrom::SeqNum(0),
            clamp: false,
        };
        let end = ReadEnd {
            limit: ReadLimit::Unbounded,
            until: ReadUntil::Unbounded,
            wait: Some(wait),
        };

        let session = backend
            .open_for_read(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .read(start, end)
            .await
            .unwrap();
        let mut session = pin!(session);

        let first = session
            .as_mut()
            .next()
            .await
            .expect("session should yield the initial batch")
            .expect("session should not error");
        let ReadSessionOutput::Batch(batch) = first else {
            panic!("expected initial batch");
        };
        let initial_record = batch
            .records
            .first()
            .expect("batch should contain one record");
        let Record::Envelope(initial_envelope) = initial_record.inner() else {
            panic!("expected plaintext envelope record");
        };
        assert_eq!(initial_envelope.body().as_ref(), b"initial");

        let second = session
            .as_mut()
            .next()
            .await
            .expect("session should enter follow mode")
            .expect("session should not error");
        assert!(matches!(second, ReadSessionOutput::Heartbeat(_)));

        tokio::time::advance(Duration::from_millis(20)).await;
        tokio::task::yield_now().await;

        let follow_input =
            append_input(Record::try_from_parts(vec![], bytes::Bytes::from("follow-1")).unwrap());
        backend
            .open_for_append(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .append(follow_input)
            .await
            .unwrap();

        let follow = session
            .as_mut()
            .next()
            .await
            .expect("session should deliver the live batch")
            .expect("session should not error");
        let reset_at = Instant::now();
        let ReadSessionOutput::Batch(batch) = follow else {
            panic!("expected live batch after append");
        };
        let follow_record = batch
            .records
            .first()
            .expect("batch should contain one record");
        let Record::Envelope(follow_envelope) = follow_record.inner() else {
            panic!("expected plaintext envelope record");
        };
        assert_eq!(follow_envelope.body().as_ref(), b"follow-1");

        tokio::time::advance(wait - probe_step).await;
        tokio::task::yield_now().await;

        loop {
            match futures::poll!(session.as_mut().next()) {
                Poll::Ready(Some(Ok(ReadSessionOutput::Heartbeat(_)))) => {}
                Poll::Ready(Some(Ok(output))) => {
                    panic!("unexpected output before the reset wait deadline: {output:?}");
                }
                Poll::Ready(Some(Err(e))) => panic!("Read error: {e:?}"),
                Poll::Ready(None) => {
                    panic!("session closed before the reset wait budget expired");
                }
                Poll::Pending => break,
            }
        }

        tokio::time::advance(probe_step).await;
        tokio::task::yield_now().await;

        let closed_at = loop {
            match futures::poll!(session.as_mut().next()) {
                Poll::Ready(Some(Ok(ReadSessionOutput::Heartbeat(_)))) => {}
                Poll::Ready(Some(Ok(output))) => {
                    panic!("unexpected output after the reset wait deadline: {output:?}");
                }
                Poll::Ready(Some(Err(e))) => panic!("Read error: {e:?}"),
                Poll::Ready(None) => break Instant::now(),
                Poll::Pending => {
                    panic!("session should close once the reset wait budget expires");
                }
            }
        };

        assert!(closed_at >= reset_at + wait);
        assert!(closed_at <= reset_at + wait + probe_step);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn read_wait_is_not_reset_after_follow_lag_without_catchup_records() {
        let (backend, basin, stream) = setup_stream().await;

        let wait = Duration::from_secs(30);
        let start = ReadStart {
            from: ReadFrom::SeqNum(0),
            clamp: false,
        };
        let end = ReadEnd {
            limit: ReadLimit::Unbounded,
            until: ReadUntil::Unbounded,
            wait: Some(wait),
        };
        let session = backend
            .open_for_read(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .read(start, end)
            .await
            .unwrap();
        let mut session = pin!(session);

        let first = session
            .as_mut()
            .next()
            .await
            .expect("session should enter follow mode")
            .expect("session should not error");
        assert!(matches!(first, ReadSessionOutput::Heartbeat(_)));

        let stream_id = StreamId::new(&basin, &stream);
        let mut delete_batch = WriteBatch::new();
        let lagged_appends = FOLLOWER_MAX_LAG + 25;

        for i in 0..lagged_appends {
            let input = append_input(
                Record::try_from_parts(vec![], bytes::Bytes::from(format!("lagged-{i}"))).unwrap(),
            );
            let ack = backend
                .open_for_append(&basin, &stream, None, OptionalStreamConfig::default())
                .await
                .unwrap()
                .append(input)
                .await
                .unwrap();
            delete_batch.delete(kv::stream_record_data::ser_key(stream_id, ack.start));
        }

        backend.db.write(delete_batch).assert_durable().await;

        tokio::time::advance(wait + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;

        let expired_at = Instant::now();
        let next = session
            .as_mut()
            .next()
            .await
            .expect("session should emit trailing tail heartbeat across deleted lag gap")
            .expect("session should not error");
        assert!(
            matches!(next, ReadSessionOutput::Heartbeat(tail) if tail.seq_num == lagged_appends as u64),
            "expected trailing heartbeat at seq_num={lagged_appends}, got {next:?}"
        );
        let closed = session.as_mut().next().await;
        assert!(
            closed.is_none(),
            "session should close immediately once the original wait budget has elapsed"
        );
        assert_eq!(
            Instant::now(),
            expired_at,
            "trailing heartbeat and close must not reset the wait budget"
        );
    }

    #[tokio::test]
    async fn read_start_seq_num_caps_timestamp_resolution_at_snapshot_tail() {
        let object_store = Arc::new(InMemory::new());
        let db = Db::builder("/test", object_store).build().await.unwrap();
        let backend = Backend::new(db, ByteSize::mib(10));
        let stream_id: StreamId = [9u8; 32].into();

        // Simulate a concurrent append at seq_num=5 becoming durable after check_tail() observed
        // tail=(2, 1500) while earlier records < 2 were trimmed/deleted.
        let concurrent_pos = StreamPosition {
            seq_num: 5,
            timestamp: 2000,
        };
        backend
            .db
            .put(
                kv::stream_record_timestamp::ser_key(stream_id, concurrent_pos),
                kv::stream_record_timestamp::ser_value(),
            )
            .assert_durable()
            .await;

        let snapshot_tail = StreamPosition {
            seq_num: 2,
            timestamp: 1500,
        };
        let resolved = read_start_seq_num(
            &backend.db,
            stream_id,
            ReadStart {
                from: ReadFrom::Timestamp(1000),
                clamp: false,
            },
            snapshot_tail,
        )
        .await
        .expect("timestamp within snapshot tail must resolve without error");
        assert_eq!(resolved, snapshot_tail.seq_num);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn read_wait_elapsed_after_db_catchup_emits_tail_heartbeat() {
        let (backend, basin, stream) = setup_stream().await;

        let ack = backend
            .open_for_append(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .append(append_input(
                Record::try_from_parts(vec![], bytes::Bytes::from("initial")).unwrap(),
            ))
            .await
            .unwrap();

        let wait = Duration::from_millis(30);
        let session = backend
            .open_for_read(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .read(
                ReadStart {
                    from: ReadFrom::SeqNum(0),
                    clamp: false,
                },
                ReadEnd {
                    limit: ReadLimit::Unbounded,
                    until: ReadUntil::Unbounded,
                    wait: Some(wait),
                },
            )
            .await
            .unwrap();
        let mut session = pin!(session);

        // First pull delivers the non-tailing DB catch-up batch and arms the wait deadline.
        let first = session
            .as_mut()
            .next()
            .await
            .expect("session should yield DB catch-up batch")
            .expect("session should not error");
        assert!(matches!(first, ReadSessionOutput::Batch(ref b) if b.tail.is_none()));

        // Reader stays parked past `wait` before polling again.
        tokio::time::advance(wait + Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        let resumed_at = Instant::now();

        let second = session
            .as_mut()
            .next()
            .await
            .expect("parked reader whose wait elapsed must observe trailing tail heartbeat")
            .expect("session should not error");
        assert!(
            matches!(second, ReadSessionOutput::Heartbeat(tail) if tail == ack.end),
            "expected Heartbeat({:?}), got {second:?}",
            ack.end
        );

        let third = session.as_mut().next().await;
        assert!(
            third.is_none(),
            "session should end cleanly after heartbeat"
        );
        assert_eq!(Instant::now(), resumed_at);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn read_wait_elapsed_after_live_tailing_batch_emits_no_redundant_heartbeat() {
        let (backend, basin, stream) = setup_stream().await;

        // Shorter than test heartbeat sleep (5..15ms) so `wait` expires before any periodic
        // heartbeat fires.
        let wait = Duration::from_millis(2);
        let session = backend
            .open_for_read(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .read(
                ReadStart {
                    from: ReadFrom::SeqNum(0),
                    clamp: false,
                },
                ReadEnd {
                    limit: ReadLimit::Unbounded,
                    until: ReadUntil::Unbounded,
                    wait: Some(wait),
                },
            )
            .await
            .unwrap();
        let mut session = Box::pin(session);

        let first = session
            .as_mut()
            .next()
            .await
            .expect("session should enter follow mode")
            .expect("session should not error");
        assert!(matches!(first, ReadSessionOutput::Heartbeat(tail) if tail == StreamPosition::MIN));

        let ack = backend
            .open_for_append(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .append(append_input(
                Record::try_from_parts(vec![], bytes::Bytes::from("live")).unwrap(),
            ))
            .await
            .unwrap();

        let second = session
            .as_mut()
            .next()
            .await
            .expect("session should yield live batch")
            .expect("session should not error");
        assert!(
            matches!(second, ReadSessionOutput::Batch(ref b) if b.tail == Some(ack.end)),
            "live batch should already carry catching-up tail {:?}, got {second:?}",
            ack.end
        );

        let next = poll_next_after_advance(&mut session, wait + Duration::from_millis(1)).await;
        assert!(
            matches!(next, Poll::Ready(None)),
            "expected clean EOF without redundant trailing heartbeat, got {next:?}"
        );
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn unbounded_follow_survives_streamer_dormancy() {
        let (backend, basin, stream) = setup_stream().await;

        let initial_input =
            append_input(Record::try_from_parts(vec![], bytes::Bytes::from("initial")).unwrap());
        backend
            .open_for_append(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .append(initial_input)
            .await
            .unwrap();

        let start = ReadStart {
            from: ReadFrom::SeqNum(0),
            clamp: false,
        };
        let end = ReadEnd {
            limit: ReadLimit::Unbounded,
            until: ReadUntil::Unbounded,
            wait: None,
        };
        let session = backend
            .open_for_read(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .read(start, end)
            .await
            .unwrap();
        let mut session = pin!(session);

        let first = session
            .as_mut()
            .next()
            .await
            .expect("session should yield initial batch")
            .expect("session should not error");
        assert!(matches!(first, ReadSessionOutput::Batch(_)));

        let second = session
            .as_mut()
            .next()
            .await
            .expect("session should enter follow mode")
            .expect("session should not error");
        assert!(matches!(second, ReadSessionOutput::Heartbeat(_)));

        tokio::time::advance(DORMANT_TIMEOUT + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;

        let follow_input =
            append_input(Record::try_from_parts(vec![], bytes::Bytes::from("follow-1")).unwrap());
        backend
            .open_for_append(&basin, &stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .append(follow_input)
            .await
            .unwrap();

        let next = session
            .as_mut()
            .next()
            .await
            .expect("session should stay open after dormancy")
            .expect("session should not error after dormancy");
        let ReadSessionOutput::Batch(batch) = next else {
            panic!("expected new batch after append");
        };
        assert_eq!(batch.records.len(), 1);
        let record = batch.records.first().expect("batch should have one record");
        let Record::Envelope(envelope) = record.inner() else {
            panic!("expected envelope record");
        };
        assert_eq!(envelope.body().as_ref(), b"follow-1");
    }

    fn append_input_at(record: Record, timestamp: Timestamp) -> AppendInput {
        append_input_with_timestamp(record, Some(timestamp))
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn read_at_tail_with_denied_until_emits_tail_heartbeat_without_wait() {
        let seq = |n| ReadStart {
            from: ReadFrom::SeqNum(n),
            clamp: false,
        };
        let clamped = |n| ReadStart {
            from: ReadFrom::SeqNum(n),
            clamp: true,
        };
        let tail_offset = |n| ReadStart {
            from: ReadFrom::TailOffset(n),
            clamp: false,
        };
        let until_end = |ts, wait| ReadEnd {
            limit: ReadLimit::Unbounded,
            until: ReadUntil::Timestamp(ts),
            wait,
        };
        async fn read_outputs(
            backend: &Backend,
            basin: &BasinName,
            stream: &StreamName,
            start: ReadStart,
            end: ReadEnd,
        ) -> Result<Vec<ReadSessionOutput>, ReadError> {
            let session = backend
                .open_for_read(basin, stream, None, OptionalStreamConfig::default())
                .await?
                .read(start, end)
                .await?;
            session.collect::<Vec<_>>().await.into_iter().collect()
        }

        let (backend, basin, stream) = setup_stream().await;
        let wait_30s = Some(Duration::from_secs(30));

        // 1. Empty stream (tail = (0, 0)): until = 0 emits tail heartbeat and stops without wait.
        for (start, wait) in [
            (seq(0), None),
            (tail_offset(0), wait_30s),
            (clamped(5), wait_30s),
        ] {
            let started = Instant::now();
            let outputs = read_outputs(&backend, &basin, &stream, start, until_end(0, wait))
                .await
                .unwrap();
            assert!(
                matches!(
                    outputs.as_slice(),
                    [ReadSessionOutput::Heartbeat(tail)] if *tail == StreamPosition::MIN
                ),
                "expected tail heartbeat, got {outputs:?}"
            );
            assert_eq!(Instant::now(), started, "must not sleep on wait");
        }

        // Empty stream with future-reachable until = 1 still emits tail heartbeat.
        let outputs = read_outputs(&backend, &basin, &stream, seq(0), until_end(1, None))
            .await
            .unwrap();
        assert!(matches!(
            outputs.as_slice(),
            [ReadSessionOutput::Heartbeat(tail)] if *tail == StreamPosition::MIN
        ));

        // Empty stream strictly beyond tail without clamp still returns UnwrittenError first.
        let err = read_outputs(&backend, &basin, &stream, seq(5), until_end(0, None))
            .await
            .unwrap_err();
        assert!(
            matches!(err, ReadError::Unwritten(UnwrittenError(tail)) if tail == StreamPosition::MIN)
        );

        // 2. Active non-empty stream (tail = (2, 2000)).
        for (body, ts) in [(&b"a"[..], 1000u64), (&b"b"[..], 2000u64)] {
            backend
                .open_for_append(&basin, &stream, None, OptionalStreamConfig::default())
                .await
                .unwrap()
                .append(append_input_at(
                    Record::try_from_parts(vec![], bytes::Bytes::from_static(body)).unwrap(),
                    ts,
                ))
                .await
                .unwrap();
        }
        let expected_tail = StreamPosition {
            seq_num: 2,
            timestamp: 2000,
        };

        for (start, until, wait) in [
            (seq(2), 2000, None),
            (seq(2), 1500, wait_30s),
            (tail_offset(0), 2000, wait_30s),
            (clamped(10), 2000, wait_30s),
        ] {
            let started = Instant::now();
            let outputs = read_outputs(&backend, &basin, &stream, start, until_end(until, wait))
                .await
                .unwrap();
            assert!(
                matches!(
                    outputs.as_slice(),
                    [ReadSessionOutput::Heartbeat(tail)] if *tail == expected_tail
                ),
                "expected tail heartbeat for until={until}, got {outputs:?}"
            );
            assert_eq!(Instant::now(), started, "must not sleep on wait");
        }

        // Mid-stream `until` stopping before a record with `timestamp >= until` emits no heartbeat.
        let started = Instant::now();
        let outputs = read_outputs(&backend, &basin, &stream, seq(0), until_end(2000, wait_30s))
            .await
            .unwrap();
        assert_eq!(outputs.len(), 1);
        assert!(matches!(
            &outputs[0],
            ReadSessionOutput::Batch(batch) if batch.records.len() == 1
                && batch.records[0].position().seq_num == 0
                && batch.tail.is_none()
        ));
        assert_eq!(Instant::now(), started, "must not sleep on wait");

        // Future-reachable until = 2001 still emits tail heartbeat at tail.
        let outputs = read_outputs(&backend, &basin, &stream, seq(2), until_end(2001, None))
            .await
            .unwrap();
        assert!(matches!(
            outputs.as_slice(),
            [ReadSessionOutput::Heartbeat(tail)] if *tail == expected_tail
        ));

        // Unclamped beyond-tail still returns UnwrittenError even when until <= tail.timestamp.
        let err = read_outputs(&backend, &basin, &stream, seq(10), until_end(1500, None))
            .await
            .unwrap_err();
        assert!(matches!(err, ReadError::Unwritten(UnwrittenError(tail)) if tail == expected_tail));

        // 3. Deleted trailing record whose timestamp was >= until: surviving earlier record is
        //    yielded, then at-tail until emits the catching-up tail heartbeat without waiting.
        let stream_id = StreamId::new(&basin, &stream);
        let mut del = WriteBatch::new();
        del.delete(kv::stream_record_data::ser_key(
            stream_id,
            StreamPosition {
                seq_num: 1,
                timestamp: 2000,
            },
        ));
        backend.db.write(del).assert_durable().await;

        let started = Instant::now();
        let outputs = read_outputs(&backend, &basin, &stream, seq(0), until_end(1500, wait_30s))
            .await
            .unwrap();
        assert_eq!(outputs.len(), 2);
        assert!(matches!(
            &outputs[0],
            ReadSessionOutput::Batch(batch) if batch.records.len() == 1
                && batch.records[0].position().seq_num == 0
                && batch.tail.is_none()
        ));
        assert!(matches!(
            &outputs[1],
            ReadSessionOutput::Heartbeat(tail) if *tail == expected_tail
        ));
        assert_eq!(Instant::now(), started, "must not sleep on wait");
    }

    // `tokio::sync::broadcast` rounds channel capacity up to the next power of two, so exceed
    // `FOLLOWER_MAX_LAG.next_power_of_two()` to guarantee `RecvError::Lagged`.
    const LAG_BURST: usize = FOLLOWER_MAX_LAG.next_power_of_two() + 5;

    fn read_from_seq(seq_num: SeqNum) -> ReadStart {
        ReadStart {
            from: ReadFrom::SeqNum(seq_num),
            clamp: false,
        }
    }

    fn unbounded_wait_end(wait: Duration) -> ReadEnd {
        ReadEnd {
            limit: ReadLimit::Unbounded,
            until: ReadUntil::Unbounded,
            wait: Some(wait),
        }
    }

    async fn append_body(
        backend: &Backend,
        basin: &BasinName,
        stream: &StreamName,
        body: impl Into<bytes::Bytes>,
    ) -> s2_common::stream::AppendAck {
        backend
            .open_for_append(basin, stream, None, OptionalStreamConfig::default())
            .await
            .unwrap()
            .append(append_input(
                Record::try_from_parts(vec![], body.into()).unwrap(),
            ))
            .await
            .unwrap()
    }

    async fn put_plaintext_record(
        db: &slatedb::Db,
        stream_id: StreamId,
        pos: StreamPosition,
        body: impl Into<bytes::Bytes>,
    ) {
        let stored: Metered<s2_storage::record::StoredRecord> =
            s2_storage::record::StoredRecord::Plaintext(
                Record::try_from_parts(vec![], body.into()).unwrap(),
            )
            .into();
        db.put(
            kv::stream_record_data::ser_key(stream_id, pos),
            kv::stream_record_data::ser_value(stored.as_ref()),
        )
        .assert_durable()
        .await;
    }

    #[derive(Clone, Copy)]
    enum FollowStep {
        Ok,
        ErrGap,
        ErrRecord,
    }

    #[derive(Clone)]
    struct ScriptedFollowClient {
        stream_id: StreamId,
        db: slatedb::Db,
        state: Arc<parking_lot::Mutex<ScriptedFollowState>>,
    }

    struct ScriptedFollowState {
        tail: StreamPosition,
        follow_tx: broadcast::Sender<Vec<Metered<StoredSequencedRecord>>>,
        follow_calls: usize,
        steps: VecDeque<FollowStep>,
        default_step: FollowStep,
        follow_delay: Duration,
    }

    impl ScriptedFollowClient {
        fn new(
            stream_id: StreamId,
            db: slatedb::Db,
            initial_tail: StreamPosition,
            follow_delay: Duration,
            steps: impl IntoIterator<Item = FollowStep>,
            default_step: FollowStep,
        ) -> Self {
            Self {
                stream_id,
                db,
                state: Arc::new(parking_lot::Mutex::new(ScriptedFollowState {
                    tail: initial_tail,
                    follow_tx: broadcast::Sender::new(FOLLOWER_MAX_LAG),
                    follow_calls: 0,
                    steps: steps.into_iter().collect(),
                    default_step,
                    follow_delay,
                })),
            }
        }
    }

    impl ReadStreamerClient for ScriptedFollowClient {
        fn stream_id(&self) -> StreamId {
            self.stream_id
        }

        async fn check_tail(&self) -> Result<StreamPosition, StreamerMissingInActionError> {
            Ok(self.state.lock().tail)
        }

        async fn follow(&self, start_seq_num: SeqNum) -> FollowResult {
            let (step, outcome, delay) = {
                let mut st = self.state.lock();
                st.follow_calls += 1;
                assert!(
                    st.follow_calls <= 100,
                    "follow loop exceeded safety bound ({} calls) — wait budget not enforced",
                    st.follow_calls
                );
                assert_eq!(start_seq_num, st.tail.seq_num);
                let step = st.steps.pop_front().unwrap_or(st.default_step);
                let outcome = match step {
                    FollowStep::Ok => Ok(st.follow_tx.subscribe()),
                    FollowStep::ErrGap | FollowStep::ErrRecord => {
                        let ts_delta = if matches!(step, FollowStep::ErrRecord) {
                            1000
                        } else {
                            100
                        };
                        st.tail = StreamPosition {
                            seq_num: st.tail.seq_num + 1,
                            timestamp: st.tail.timestamp + ts_delta,
                        };
                        Err(st.tail)
                    }
                };
                (step, outcome, st.follow_delay)
            };

            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if let (FollowStep::ErrRecord, Err(new_tail)) = (step, &outcome) {
                let pos = StreamPosition {
                    seq_num: new_tail.seq_num - 1,
                    timestamp: new_tail.timestamp,
                };
                put_plaintext_record(&self.db, self.stream_id, pos, format!("r{}", pos.seq_num))
                    .await;
            }
            Ok(outcome)
        }
    }

    async fn create_empty_test_db() -> slatedb::Db {
        let object_store = Arc::new(InMemory::new());
        Db::builder("/test", object_store)
            .with_settings(slatedb::config::Settings {
                flush_interval: Some(Duration::from_millis(1)),
                ..Default::default()
            })
            .build()
            .await
            .unwrap()
    }

    #[rstest]
    #[case::empty_chase_unset_deadline(false, 10, FollowStep::ErrGap, 6, StreamPosition { seq_num: 7, timestamp: 1600 })]
    #[case::empty_chase_armed_by_db_batch(true, 20, FollowStep::ErrGap, 3, StreamPosition { seq_num: 4, timestamp: 1300 })]
    #[case::ok_expires_during_follow(true, 60, FollowStep::Ok, 1, StreamPosition { seq_num: 1, timestamp: 1000 })]
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn read_follow_respects_wait_budget(
        #[case] seed_record: bool,
        #[case] follow_delay_ms: u64,
        #[case] default_step: FollowStep,
        #[case] expected_follow_calls: usize,
        #[case] expected_tail: StreamPosition,
    ) {
        let db = create_empty_test_db().await;
        let stream_id: StreamId = [7u8; 32].into();
        if seed_record {
            put_plaintext_record(
                &db,
                stream_id,
                StreamPosition {
                    seq_num: 0,
                    timestamp: 1000,
                },
                b"seed".as_slice(),
            )
            .await;
        }
        let client = ScriptedFollowClient::new(
            stream_id,
            db.clone(),
            StreamPosition {
                seq_num: 1,
                timestamp: 1000,
            },
            Duration::from_millis(follow_delay_ms),
            [],
            default_step,
        );

        let mut session = Box::pin(
            read_session(
                db,
                client.clone(),
                read_from_seq(0),
                unbounded_wait_end(Duration::from_millis(50)),
                None,
            )
            .await
            .unwrap(),
        );

        if seed_record {
            let batch = session.next().await.unwrap().unwrap();
            assert!(matches!(
                batch,
                StoredReadSessionOutput::Batch(ref b) if b.records.len() == 1 && b.tail.is_none()
            ));
        }
        let started = Instant::now();

        let hb = session.next().await.unwrap().unwrap();
        assert!(
            matches!(hb, StoredReadSessionOutput::Heartbeat(tail) if tail == expected_tail),
            "expected trailing heartbeat at {expected_tail:?}, got {hb:?}"
        );
        // Must have dropped any follow receiver before yielding the terminal heartbeat.
        assert_eq!(client.state.lock().follow_tx.receiver_count(), 0);
        assert!(session.next().await.is_none());
        assert_eq!(client.state.lock().follow_calls, expected_follow_calls);
        assert_eq!(Instant::now(), started + Duration::from_millis(60));
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn read_err_tail_catchup_with_records_resets_wait_budget() {
        let db = create_empty_test_db().await;
        let stream_id: StreamId = [10u8; 32].into();
        let wait = Duration::from_millis(30);
        let client = ScriptedFollowClient::new(
            stream_id,
            db.clone(),
            StreamPosition::MIN,
            Duration::from_millis(20),
            [FollowStep::ErrRecord; 3],
            FollowStep::Ok,
        );

        // Each of the 3 `Err(tail)` catch-ups sleeps 20ms (< 30ms wait) and yields a real record,
        // resetting the wait budget each time so total catch-up time (60ms+) exceeds `wait` (30ms)
        // and the session still enters live follow with a fresh budget after the last batch.
        let mut session = Box::pin(
            read_session(db, client, read_from_seq(0), unbounded_wait_end(wait), None)
                .await
                .unwrap(),
        );

        let mut delivered = Vec::new();
        let mut last_batch_at = None;
        for _ in 0..3 {
            let StoredReadSessionOutput::Batch(batch) = session.next().await.unwrap().unwrap()
            else {
                panic!("expected catch-up batch");
            };
            delivered.extend(batch.records.iter().map(|r| r.position().seq_num));
            last_batch_at = Some(Instant::now());
        }
        assert_eq!(delivered, vec![0, 1, 2]);
        let last_batch_at = last_batch_at.unwrap();

        let expected_tail = StreamPosition {
            seq_num: 3,
            timestamp: 3000,
        };
        assert!(matches!(
            session.next().await.unwrap().unwrap(),
            StoredReadSessionOutput::Heartbeat(tail) if tail == expected_tail
        ));
        let handoff_at = Instant::now();
        assert!(
            handoff_at < last_batch_at + wait,
            "handoff heartbeat should arrive before the reset wait budget expires"
        );

        // Drain live follow until expiry; if `on_batch` had not reset the budget, the session
        // would have stopped immediately at `handoff_at`.
        while let Some(output) = session.next().await {
            assert!(matches!(
                output.unwrap(),
                StoredReadSessionOutput::Heartbeat(tail) if tail == expected_tail
            ));
        }
        assert!(
            Instant::now() >= last_batch_at + wait && Instant::now() > handoff_at,
            "session should stay live until the reset wait budget expires"
        );
    }

    #[rstest]
    #[case::durable_record(false)]
    #[case::deleted_gap(true)]
    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn read_wait_elapsed_at_scan_end_handles_new_tail(#[case] delete_new_record: bool) {
        let (backend, basin, stream) = setup_stream().await;
        append_body(&backend, &basin, &stream, b"first".as_slice()).await;

        let wait = Duration::from_millis(30);
        let mut session = Box::pin(
            backend
                .open_for_read(&basin, &stream, None, OptionalStreamConfig::default())
                .await
                .unwrap()
                .read(read_from_seq(0), unbounded_wait_end(wait))
                .await
                .unwrap(),
        );

        // First pull delivers record 0 and arms the wait budget.
        let first = session.next().await.unwrap().unwrap();
        assert!(matches!(first, ReadSessionOutput::Batch(ref b) if b.records.len() == 1));

        // Append record 1 (optionally deleting it) and park past `wait` before pulling again.
        let ack1 = append_body(&backend, &basin, &stream, b"second".as_slice()).await;
        if delete_new_record {
            let stream_id = StreamId::new(&basin, &stream);
            let mut del = WriteBatch::new();
            del.delete(kv::stream_record_data::ser_key(stream_id, ack1.start));
            backend.db.write(del).assert_durable().await;
        }
        tokio::time::advance(wait + Duration::from_millis(10)).await;
        tokio::task::yield_now().await;
        let resumed_at = Instant::now();

        if delete_new_record {
            // Empty catch-up scan with an expired wait budget emits the scanned tail heartbeat
            // and closes cleanly without sleeping.
            let ReadSessionOutput::Heartbeat(hb_tail) = session.next().await.unwrap().unwrap()
            else {
                panic!("expected trailing heartbeat");
            };
            assert_eq!(hb_tail, ack1.end);
            assert!(session.next().await.is_none());
            assert_eq!(Instant::now(), resumed_at);
        } else {
            // Durable record appended while parked is still delivered (resetting the wait budget),
            // followed by live follow at `ack1.end`.
            let ReadSessionOutput::Batch(batch) = session.next().await.unwrap().unwrap() else {
                panic!("expected catch-up batch for record 1");
            };
            let batch_at = Instant::now();
            let seq_nums: Vec<u64> = batch.records.iter().map(|r| r.position().seq_num).collect();
            assert_eq!(seq_nums, vec![1]);
            assert!(batch.tail.is_none());
            assert!(matches!(
                session.next().await.unwrap().unwrap(),
                ReadSessionOutput::Heartbeat(tail) if tail == ack1.end
            ));
            // Must remain live (not close immediately) because delivering record 1 reset `wait`.
            assert!(matches!(
                session.next().await.unwrap().unwrap(),
                ReadSessionOutput::Heartbeat(tail) if tail == ack1.end
            ));
            while let Some(output) = session.next().await {
                assert!(matches!(
                    output.unwrap(),
                    ReadSessionOutput::Heartbeat(tail) if tail == ack1.end
                ));
            }
            assert!(Instant::now() >= batch_at + wait);
        }
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn read_wait_elapsed_after_follow_lag_with_existing_records_delivers_them() {
        let (backend, basin, stream) = setup_stream().await;

        let wait = Duration::from_secs(30);
        let mut session = Box::pin(
            backend
                .open_for_read(&basin, &stream, None, OptionalStreamConfig::default())
                .await
                .unwrap()
                .read(read_from_seq(0), unbounded_wait_end(wait))
                .await
                .unwrap(),
        );
        assert!(matches!(
            session.next().await.unwrap().unwrap(),
            ReadSessionOutput::Heartbeat(_)
        ));

        let mut last_ack = None;
        for i in 0..LAG_BURST {
            last_ack = Some(append_body(&backend, &basin, &stream, format!("r{i}")).await);
        }
        let expected_tail = last_ack.unwrap().end;

        tokio::time::advance(wait + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;

        // Even though `wait` elapsed while the reader lagged, the durable lagged records must be
        // delivered rather than skipped by a heartbeat.
        let ReadSessionOutput::Batch(batch) = session.next().await.unwrap().unwrap() else {
            panic!("expected catch-up batch");
        };
        let seq_nums: Vec<u64> = batch.records.iter().map(|r| r.position().seq_num).collect();
        assert_eq!(seq_nums, (0..LAG_BURST as u64).collect::<Vec<_>>());
        assert!(batch.tail.is_none());

        // Delivering the batch resets the wait budget, transitioning back to live follow
        // (handoff heartbeat followed by a periodic live heartbeat rather than immediate EOF).
        assert!(matches!(
            session.next().await.unwrap().unwrap(),
            ReadSessionOutput::Heartbeat(tail) if tail == expected_tail
        ));
        assert!(matches!(
            session.next().await.unwrap().unwrap(),
            ReadSessionOutput::Heartbeat(tail) if tail == expected_tail
        ));
    }

    #[derive(Clone, Copy)]
    enum SplitLimit {
        Count(u64),
        ExactTotalBytes,
    }

    #[rstest]
    #[case::count_split_exact_count_omits_heartbeat(
        caps::RECORD_BATCH_MAX.count as u64 + 1,
        1,
        SplitLimit::Count(caps::RECORD_BATCH_MAX.count as u64 + 1),
        vec![caps::RECORD_BATCH_MAX.count, 1],
        false,
    )]
    #[case::count_split_higher_count_reaches_tail(
        caps::RECORD_BATCH_MAX.count as u64 + 1,
        1,
        SplitLimit::Count(caps::RECORD_BATCH_MAX.count as u64 + 2),
        vec![caps::RECORD_BATCH_MAX.count, 1],
        true,
    )]
    #[case::bytes_split_exact_count_omits_heartbeat(
        3,
        400 * 1024,
        SplitLimit::Count(3),
        vec![2, 1],
        false,
    )]
    #[case::bytes_split_higher_count_reaches_tail(
        3,
        400 * 1024,
        SplitLimit::Count(4),
        vec![2, 1],
        true,
    )]
    #[case::bytes_split_exact_bytes_omits_heartbeat(
        3,
        400 * 1024,
        SplitLimit::ExactTotalBytes,
        vec![2, 1],
        false,
    )]
    #[tokio::test]
    async fn read_db_scan_splits_across_batch_max(
        #[case] total: u64,
        #[case] body_len: usize,
        #[case] split_limit: SplitLimit,
        #[case] expected_batch_lens: Vec<usize>,
        #[case] expect_heartbeat: bool,
    ) {
        let db = create_empty_test_db().await;
        let stream_id: StreamId = [11u8; 32].into();
        let stored: Metered<s2_storage::record::StoredRecord> =
            s2_storage::record::StoredRecord::Plaintext(
                Record::try_from_parts(vec![], bytes::Bytes::from(vec![b'x'; body_len])).unwrap(),
            )
            .into();
        let limit = match split_limit {
            SplitLimit::Count(n) => ReadLimit::Count(n),
            SplitLimit::ExactTotalBytes => ReadLimit::Bytes(stored.metered_size() as u64 * total),
        };
        let val = kv::stream_record_data::ser_value(stored.as_ref());
        let mut batch = WriteBatch::new();
        for seq_num in 0..total {
            batch.put(
                kv::stream_record_data::ser_key(
                    stream_id,
                    StreamPosition {
                        seq_num,
                        timestamp: 1000 + seq_num,
                    },
                ),
                val.as_ref(),
            );
        }
        db.write(batch).assert_durable().await;

        let tail = StreamPosition {
            seq_num: total,
            timestamp: 1000 + total - 1,
        };
        let client = ScriptedFollowClient::new(
            stream_id,
            db.clone(),
            tail,
            Duration::ZERO,
            [],
            FollowStep::Ok,
        );
        let outputs: Vec<_> = read_session(
            db,
            client,
            read_from_seq(0),
            ReadEnd {
                limit,
                until: ReadUntil::Unbounded,
                wait: None,
            },
            None,
        )
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap();

        let batch_lens: Vec<usize> = outputs
            .iter()
            .filter_map(|o| match o {
                StoredReadSessionOutput::Batch(b) => Some(b.records.len()),
                StoredReadSessionOutput::Heartbeat(_) => None,
            })
            .collect();
        assert_eq!(batch_lens, expected_batch_lens);
        let heartbeats: Vec<StreamPosition> = outputs
            .iter()
            .filter_map(|o| match o {
                StoredReadSessionOutput::Heartbeat(pos) => Some(*pos),
                StoredReadSessionOutput::Batch(_) => None,
            })
            .collect();
        assert_eq!(
            heartbeats,
            if expect_heartbeat { vec![tail] } else { vec![] }
        );
    }
}
