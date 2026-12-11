use futures::{StreamExt, stream};
use s2_common::{
    basin::BasinName,
    resources::{ListLimit, Page},
    stream::{ListStreamsRequest, StreamNamePrefix, StreamNameStartAfter},
};
use slatedb::{
    WriteBatch,
    config::{DurabilityLevel, ScanOptions},
};
use tracing::instrument;

use super::{ItemProgress, PageProgress};
use crate::backend::{
    Backend,
    error::{BasinDeletionError, DeleteStreamError, StorageError},
    kv,
    streamer::TerminalTrimCondition,
};

const PENDING_LIST_LIMIT: usize = 32;
const CONCURRENCY: usize = 4;

impl Backend {
    pub(super) async fn tick_basin_deletion(self) -> Result<bool, BasinDeletionError> {
        let page = self.list_basin_deletion_pending().await?;
        if page.values.is_empty() {
            return Ok(page.has_more);
        }
        let mut progress = PageProgress::new(page.has_more);
        let mut processed = stream::iter(page.values)
            .map(|(basin, cursor)| {
                let backend = self.clone();
                async move { backend.process_basin_deletion(basin, cursor).await }
            })
            .buffer_unordered(CONCURRENCY);
        while let Some(result) = processed.next().await {
            progress.record_item_result(result, BasinDeletionError::is_transaction_conflict)?;
        }
        Ok(progress.should_continue())
    }

    async fn list_basin_deletion_pending(
        &self,
    ) -> Result<Page<(BasinName, StreamNameStartAfter)>, StorageError> {
        let scan_opts = ScanOptions {
            durability_filter: DurabilityLevel::Remote,
            ..Default::default()
        };
        let mut it = self
            .db
            .scan_with_options(
                kv::key_type_range(kv::KeyType::BasinDeletionPending),
                &scan_opts,
            )
            .await?;
        let mut pending = Vec::new();
        while let Some(kv) = it.next().await? {
            let basin = kv::basin_deletion_pending::deser_key(kv.key)?;
            let cursor = kv::basin_deletion_pending::deser_value(kv.value)?;
            pending.push((basin, cursor));
            if pending.len() >= PENDING_LIST_LIMIT {
                return Ok(Page::new(pending, true));
            }
        }
        Ok(Page::new(pending, false))
    }

    async fn process_basin_deletion(
        &self,
        basin: BasinName,
        cursor: StreamNameStartAfter,
    ) -> Result<ItemProgress, BasinDeletionError> {
        let request = ListStreamsRequest {
            prefix: StreamNamePrefix::default(),
            start_after: cursor.clone(),
            limit: ListLimit::MAX,
        };
        let page = self.scan_streams(basin.clone(), request).await?;

        let mut last_stream = None;
        for info in page.values {
            let stream = info.name;
            last_stream = Some(StreamNameStartAfter::from(stream.clone()));
            if info.deleted_at.is_some() {
                continue;
            }
            match self
                .delete_stream_with_condition(
                    basin.clone(),
                    stream.clone(),
                    TerminalTrimCondition::Always,
                )
                .await
            {
                Ok(_) | Err(DeleteStreamError::StreamNotFound(_)) => {}
                Err(err) => return Err(err.into()),
            }
        }

        if page.has_more {
            self.set_basin_deletion_cursor(&basin, &last_stream.expect("non-empty stream page"))
                .await?;
            Ok(ItemProgress::Advanced)
        } else if last_stream.is_some() || !cursor.as_ref().is_empty() {
            // Streams still pending deletion or cursor was advanced past
            // earlier entries. Reset cursor so the next tick re-scans from
            // the beginning. A reset is not progress: counting it would
            // rescan a multi-page basin in a tight loop.
            if !cursor.as_ref().is_empty() {
                self.set_basin_deletion_cursor(&basin, &StreamNameStartAfter::default())
                    .await?;
            }
            Ok(ItemProgress::Blocked)
        } else {
            // No streams from the very beginning — safe to complete.
            self.complete_basin_deletion(&basin).await?;
            Ok(ItemProgress::Completed)
        }
    }

    #[instrument(ret, err, skip(self))]
    async fn set_basin_deletion_cursor(
        &self,
        basin: &BasinName,
        cursor: &StreamNameStartAfter,
    ) -> Result<(), StorageError> {
        let mut batch = WriteBatch::new();
        batch.put_bytes(
            kv::basin_deletion_pending::ser_key(basin),
            kv::basin_deletion_pending::ser_value(cursor),
        );
        self.db.write(batch).await?.await_durable().await?;
        Ok(())
    }

    #[instrument(ret, err, skip(self))]
    async fn complete_basin_deletion(&self, basin: &BasinName) -> Result<(), StorageError> {
        let mut batch = WriteBatch::new();
        batch.delete(kv::basin_meta::ser_key(basin));
        batch.delete(kv::basin_deletion_pending::ser_key(basin));
        self.db.write(batch).await?.await_durable().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{str::FromStr, sync::Arc, time::Duration};

    use bytesize::ByteSize;
    use jiff::Timestamp;
    use s2_common::{
        basin::BasinName,
        config::{BasinConfig, StreamConfig},
        resources::ListLimit,
        stream::{StreamName, StreamNameStartAfter},
    };
    use slatedb::{config::Settings, object_store::memory::InMemory};

    use super::super::tests::test_backend;
    use crate::{
        backend::{
            Backend,
            error::{
                BasinDeletionError, DeleteStreamError, StorageError, TransactionConflictError,
            },
            kv,
            test_util::DbWriteTestExt as _,
        },
        stream_id::StreamId,
    };

    fn basin_meta(deleted_at: Option<Timestamp>) -> kv::basin_meta::BasinMeta {
        kv::basin_meta::BasinMeta {
            config: BasinConfig::default(),
            created_at: Timestamp::now(),
            deleted_at,
            creation_idempotency_key: None,
        }
    }

    fn stream_meta(deleted_at: Option<Timestamp>) -> kv::stream_meta::StreamMeta {
        kv::stream_meta::StreamMeta {
            config: StreamConfig::default(),
            cipher: None,
            created_at: Timestamp::now(),
            deleted_at,
            creation_idempotency_key: None,
        }
    }

    fn stream_name_for_index(index: usize) -> StreamName {
        StreamName::from_str(&format!("stream-{index:04}")).unwrap()
    }

    fn expected_page_cursor(limit: usize) -> StreamNameStartAfter {
        StreamNameStartAfter::from(stream_name_for_index(limit.saturating_sub(1)))
    }

    async fn seed_basin_for_deletion(backend: &Backend, basin: &BasinName) {
        backend
            .db
            .put(
                kv::basin_meta::ser_key(basin),
                kv::basin_meta::ser_value(&basin_meta(Some(Timestamp::now()))),
            )
            .assert_durable()
            .await;
        backend
            .db
            .put(
                kv::basin_deletion_pending::ser_key(basin),
                kv::basin_deletion_pending::ser_value(&StreamNameStartAfter::default()),
            )
            .assert_durable()
            .await;
    }

    async fn seed_tombstoned_streams(backend: &Backend, basin: &BasinName, count: usize) {
        let deleted_at = Timestamp::from_second(1234567890).unwrap();
        let mut batch = slatedb::WriteBatch::new();
        for i in 0..count {
            let stream = stream_name_for_index(i);
            batch.put(
                kv::stream_meta::ser_key(basin, &stream),
                kv::stream_meta::ser_value(&stream_meta(Some(deleted_at))),
            );
        }
        backend.db.write(batch).assert_durable().await;
    }

    #[tokio::test]
    async fn transaction_conflicts_are_classified() {
        let backend = test_backend().await;
        let txn = backend
            .db
            .begin(slatedb::IsolationLevel::SerializableSnapshot)
            .unwrap();
        txn.get(b"key").await.unwrap();
        txn.put(b"key", b"txn").unwrap();
        backend.db.put(b"key", b"concurrent").assert_durable().await;
        let conflict = StorageError::from(txn.commit().await.unwrap_err());

        assert!(BasinDeletionError::Storage(conflict.clone()).is_transaction_conflict());
        assert!(
            BasinDeletionError::DeleteStream(DeleteStreamError::Storage(conflict))
                .is_transaction_conflict()
        );
        assert!(
            BasinDeletionError::DeleteStream(TransactionConflictError.into())
                .is_transaction_conflict()
        );
        assert!(
            !BasinDeletionError::Storage(StorageError::InvariantViolation("test".into()))
                .is_transaction_conflict()
        );
    }

    #[tokio::test]
    async fn basin_deletion_completes_empty_basin() {
        let backend = test_backend().await;
        let basin = BasinName::from_str("test-basin").unwrap();

        backend
            .db
            .put(
                kv::basin_meta::ser_key(&basin),
                kv::basin_meta::ser_value(&basin_meta(Some(Timestamp::now()))),
            )
            .assert_durable()
            .await;
        backend
            .db
            .put(
                kv::basin_deletion_pending::ser_key(&basin),
                kv::basin_deletion_pending::ser_value(&StreamNameStartAfter::default()),
            )
            .assert_durable()
            .await;

        let has_more = backend.clone().tick_basin_deletion().await.unwrap();
        assert!(!has_more);

        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(&basin))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .db
                .get(kv::basin_deletion_pending::ser_key(&basin))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn basin_deletion_tombstones_active_stream() {
        let backend = test_backend().await;
        let basin = BasinName::from_str("test-basin").unwrap();
        let stream = StreamName::from_str("live-stream").unwrap();

        seed_basin_for_deletion(&backend, &basin).await;
        backend
            .db
            .put(
                kv::stream_meta::ser_key(&basin, &stream),
                kv::stream_meta::ser_value(&stream_meta(None)),
            )
            .assert_durable()
            .await;

        backend
            .db
            .put(
                kv::stream_id_mapping::ser_key(crate::stream_id::StreamId::new(&basin, &stream)),
                kv::stream_id_mapping::ser_value(&basin, &stream),
            )
            .assert_durable()
            .await;

        let has_more = backend.clone().tick_basin_deletion().await.unwrap();
        assert!(!has_more);

        let meta = backend
            .db
            .get(kv::stream_meta::ser_key(&basin, &stream))
            .await
            .unwrap()
            .expect("stream meta present");
        let meta = kv::stream_meta::deser_value(meta).unwrap();
        assert!(meta.deleted_at.is_some());
        // Basin deletion is blocked until tombstoned stream metadata is cleaned
        // up by stream_trim.
        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(&basin))
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            backend
                .db
                .get(kv::basin_deletion_pending::ser_key(&basin))
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn basin_deletion_advances_cursor_when_page_has_more() {
        let backend = test_backend().await;
        let basin = BasinName::from_str("test-basin").unwrap();
        let limit = ListLimit::MAX.as_usize();

        seed_basin_for_deletion(&backend, &basin).await;
        seed_tombstoned_streams(&backend, &basin, limit + 1).await;

        let has_more = backend.clone().tick_basin_deletion().await.unwrap();
        assert!(has_more);

        let pending = backend
            .db
            .get(kv::basin_deletion_pending::ser_key(&basin))
            .await
            .unwrap()
            .expect("pending cursor still exists");
        let cursor = kv::basin_deletion_pending::deser_value(pending).unwrap();
        let expected_cursor = expected_page_cursor(limit);
        assert_eq!(cursor.as_ref(), expected_cursor.as_ref());
        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(&basin))
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn basin_deletion_aggregates_has_more_across_basins() {
        let backend = test_backend().await;
        let paged_basin = BasinName::from_str("paged-basin").unwrap();
        let empty_basin = BasinName::from_str("empty-basin").unwrap();
        let limit = ListLimit::MAX.as_usize();

        seed_basin_for_deletion(&backend, &paged_basin).await;
        seed_basin_for_deletion(&backend, &empty_basin).await;
        seed_tombstoned_streams(&backend, &paged_basin, limit + 1).await;

        let has_more = backend.clone().tick_basin_deletion().await.unwrap();
        assert!(has_more);

        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(&empty_basin))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .db
                .get(kv::basin_deletion_pending::ser_key(&empty_basin))
                .await
                .unwrap()
                .is_none()
        );
        let pending = backend
            .db
            .get(kv::basin_deletion_pending::ser_key(&paged_basin))
            .await
            .unwrap()
            .expect("paged basin still pending");
        let cursor = kv::basin_deletion_pending::deser_value(pending).unwrap();
        let expected_cursor = expected_page_cursor(limit);
        assert_eq!(cursor.as_ref(), expected_cursor.as_ref());
    }

    #[tokio::test]
    async fn basin_deletion_completes_when_cursor_past_end() {
        let backend = test_backend().await;
        let basin = BasinName::from_str("test-basin").unwrap();
        let cursor = StreamNameStartAfter::from_str("zzz-stream").unwrap();

        backend
            .db
            .put(
                kv::basin_meta::ser_key(&basin),
                kv::basin_meta::ser_value(&basin_meta(Some(Timestamp::now()))),
            )
            .assert_durable()
            .await;
        backend
            .db
            .put(
                kv::basin_deletion_pending::ser_key(&basin),
                kv::basin_deletion_pending::ser_value(&cursor),
            )
            .assert_durable()
            .await;

        // First tick resets cursor from past-end back to the beginning.
        let has_more = backend.clone().tick_basin_deletion().await.unwrap();
        assert!(!has_more);

        // Second tick scans from the beginning, finds no streams, completes.
        let has_more = backend.clone().tick_basin_deletion().await.unwrap();
        assert!(!has_more);

        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(&basin))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .db
                .get(kv::basin_deletion_pending::ser_key(&basin))
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn basin_deletion_blocked_when_only_tombstones_remain() {
        let backend = test_backend().await;
        let basin = BasinName::from_str("test-basin").unwrap();
        let stream = StreamName::from_str("tombstoned-stream").unwrap();
        let deleted_at = Timestamp::from_second(1234567890).unwrap();

        seed_basin_for_deletion(&backend, &basin).await;
        backend
            .db
            .put(
                kv::stream_meta::ser_key(&basin, &stream),
                kv::stream_meta::ser_value(&stream_meta(Some(deleted_at))),
            )
            .assert_durable()
            .await;

        let has_more = backend.clone().tick_basin_deletion().await.unwrap();
        assert!(!has_more);

        // Basin deletion is blocked while tombstoned stream metadata exists.
        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(&basin))
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            backend
                .db
                .get(kv::basin_deletion_pending::ser_key(&basin))
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn basin_deletion_completes_after_tombstones_cleaned() {
        let backend = test_backend().await;
        let basin = BasinName::from_str("test-basin").unwrap();
        let stream = StreamName::from_str("tombstoned-stream").unwrap();
        let deleted_at = Timestamp::from_second(1234567890).unwrap();

        seed_basin_for_deletion(&backend, &basin).await;
        backend
            .db
            .put(
                kv::stream_meta::ser_key(&basin, &stream),
                kv::stream_meta::ser_value(&stream_meta(Some(deleted_at))),
            )
            .assert_durable()
            .await;

        // First tick: blocked by tombstoned stream.
        let has_more = backend.clone().tick_basin_deletion().await.unwrap();
        assert!(!has_more);
        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(&basin))
                .await
                .unwrap()
                .is_some()
        );

        // Simulate stream_trim cleaning up the tombstoned stream metadata.
        backend
            .db
            .delete(kv::stream_meta::ser_key(&basin, &stream))
            .assert_durable()
            .await;

        // Second tick: no streams remain, completes.
        let has_more = backend.clone().tick_basin_deletion().await.unwrap();
        assert!(!has_more);
        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(&basin))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .db
                .get(kv::basin_deletion_pending::ser_key(&basin))
                .await
                .unwrap()
                .is_none()
        );
    }

    async fn flush_until_finished<T>(backend: &Backend, task: tokio::task::JoinHandle<T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !task.is_finished() {
                backend.db.flush().await.unwrap();
                // Advance the paused clock so a stuck task trips the timeout
                // instead of spinning forever on yield_now.
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            task.await.unwrap()
        })
        .await
        .expect("task should finish once writes are flushed")
    }

    #[tokio::test(start_paused = true)]
    async fn basin_deletion_tolerates_concurrently_finalized_stream() {
        let db = slatedb::Db::builder("/test", Arc::new(InMemory::new()))
            .with_settings(Settings {
                flush_interval: None,
                ..Default::default()
            })
            .build()
            .await
            .unwrap();
        let backend = Backend::new(db, ByteSize::mib(10));

        // Fill all CONCURRENCY slots with basins whose first stream vanishes
        // mid-tick so `queued_empty_basin` cannot start until a racing basin
        // finishes without aborting the tick.
        let racing_basins: Vec<BasinName> = (0..super::CONCURRENCY)
            .map(|i| BasinName::from_str(&format!("basin-{i:02}")).unwrap())
            .collect();
        let queued_empty_basin = BasinName::from_str("zzz-empty-basin").unwrap();
        let vanished_stream = StreamName::from_str("stream-a").unwrap();
        let remaining_stream = StreamName::from_str("stream-b").unwrap();

        let mut batch = slatedb::WriteBatch::new();
        for basin in racing_basins
            .iter()
            .chain(std::iter::once(&queued_empty_basin))
        {
            batch.put(
                kv::basin_meta::ser_key(basin),
                kv::basin_meta::ser_value(&basin_meta(Some(Timestamp::now()))),
            );
            batch.put(
                kv::basin_deletion_pending::ser_key(basin),
                kv::basin_deletion_pending::ser_value(&StreamNameStartAfter::default()),
            );
        }
        for basin in &racing_basins {
            batch.put(
                kv::stream_meta::ser_key(basin, &vanished_stream),
                kv::stream_meta::ser_value(&stream_meta(None)),
            );
            batch.put(
                kv::stream_id_mapping::ser_key(StreamId::new(basin, &vanished_stream)),
                kv::stream_id_mapping::ser_value(basin, &vanished_stream),
            );
        }
        batch.put(
            kv::stream_meta::ser_key(&racing_basins[0], &remaining_stream),
            kv::stream_meta::ser_value(&stream_meta(None)),
        );
        batch.put(
            kv::stream_id_mapping::ser_key(StreamId::new(&racing_basins[0], &remaining_stream)),
            kv::stream_id_mapping::ser_value(&racing_basins[0], &remaining_stream),
        );
        backend.db.write(batch).await.unwrap();
        backend.db.flush().await.unwrap();

        // Finalize stream-a in memory without flushing yet: scan_streams
        // (Remote) still observes it as live, while start_streamer's snapshot
        // sees it removed once flushed and returns StreamNotFound.
        let mut delete_batch = slatedb::WriteBatch::new();
        for basin in &racing_basins {
            delete_batch.delete(kv::stream_meta::ser_key(basin, &vanished_stream));
            delete_batch.delete(kv::stream_id_mapping::ser_key(StreamId::new(
                basin,
                &vanished_stream,
            )));
        }
        backend.db.write(delete_batch).await.unwrap();
        let delete_seq = backend.db.snapshot().unwrap().seq();

        let tick = tokio::spawn(backend.clone().tick_basin_deletion());
        // With start_paused = true, advancing the clock waits until all
        // CONCURRENCY racing basins have scanned durable state and parked
        // awaiting durability in start_streamer.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!tick.is_finished());
        assert!(
            backend.db.status().durable_seq < delete_seq,
            "stream deletions must still be unflushed while scan_streams runs"
        );
        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(&queued_empty_basin))
                .await
                .unwrap()
                .is_some(),
            "queued sibling basin must not have started before racing basins unblock"
        );

        let has_more = flush_until_finished(&backend, tick).await.unwrap();
        assert!(!has_more);

        // Remaining live stream in basin-00 was still tombstoned after stream-a vanished.
        let remaining_meta = backend
            .db
            .get(kv::stream_meta::ser_key(
                &racing_basins[0],
                &remaining_stream,
            ))
            .await
            .unwrap()
            .expect("remaining stream meta present");
        let remaining_meta = kv::stream_meta::deser_value(remaining_meta).unwrap();
        assert!(remaining_meta.deleted_at.is_some());

        // Queued sibling basin past CONCURRENCY still ran and completed in the same tick.
        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(&queued_empty_basin))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .db
                .get(kv::basin_deletion_pending::ser_key(&queued_empty_basin))
                .await
                .unwrap()
                .is_none()
        );

        // A basin whose only scanned stream vanished did not prematurely
        // complete on tick 1, and completes on the next empty scan.
        let only_stream_basin = &racing_basins[1];
        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(only_stream_basin))
                .await
                .unwrap()
                .is_some()
        );
        let tick2 = tokio::spawn(backend.clone().tick_basin_deletion());
        let has_more = flush_until_finished(&backend, tick2).await.unwrap();
        assert!(!has_more);
        assert!(
            backend
                .db
                .get(kv::basin_meta::ser_key(only_stream_basin))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .db
                .get(kv::basin_deletion_pending::ser_key(only_stream_basin))
                .await
                .unwrap()
                .is_none()
        );

        backend.close().await.unwrap();
    }
}
