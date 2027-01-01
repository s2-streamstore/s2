//! End-to-end integration tests exercising `s2-slatedb-wal` with SlateDB against an in-process
//! `s2-lite` server.

use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    sync::{Arc, OnceLock},
    time::Duration,
};

use bytes::Bytes;
use clap::Parser as _;
use s2_sdk::{
    S2, S2Basin, S2Config, S2Endpoints,
    producer::ProducerConfig,
    types::{AppendRecord, BasinName, Header, StreamName},
};
use s2_slatedb_wal::{S2Wal, S2WalAdmin, S2WalConfig, WalCipher, WalEncryption};
use slatedb::{
    CloseReason, Db, DbReader, DbReaderMode, ErrorKind, GarbageCollectorBuilder, WriteBatch,
    admin::{Admin, CloneSourceSpec},
    config::{
        CheckpointOptions, CheckpointScope, CloseOptions, DbReaderOptions, FlushOptions, FlushType,
        GarbageCollectorDirectoryOptions, GarbageCollectorOptions, PutOptions, Settings, Ttl,
        WriteOptions,
    },
    object_store::{ObjectStore, memory::InMemory, path::Path},
    wal::{WalAdmin, WalError, WalReader},
};

#[derive(clap::Parser)]
struct InProcessLiteCli {
    #[command(flatten)]
    args: s2_lite::server::LiteArgs,
}

fn shared_lite_endpoint() -> &'static str {
    static ENDPOINT: OnceLock<String> = OnceLock::new();
    ENDPOINT.get_or_init(|| {
        let mut last_error: Option<String> = None;
        for _ in 0..5 {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind free port");
            let addr = listener.local_addr().expect("local addr");
            drop(listener);

            let parsed = InProcessLiteCli::try_parse_from([
                "lite",
                "--bind-address",
                "127.0.0.1",
                "--port",
                &addr.port().to_string(),
                "--no-dashboard",
            ])
            .expect("parse in-process s2-lite args");

            let (failed_tx, failed_rx) = std::sync::mpsc::channel::<String>();
            std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("in-process s2-lite runtime");
                rt.block_on(async move {
                    let msg = match s2_lite::server::run(parsed.args).await {
                        Ok(_) => "server exited unexpectedly".to_owned(),
                        Err(err) => format!("{err:#}"),
                    };
                    let _ = failed_tx.send(msg);
                });
            });

            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            while std::time::Instant::now() < deadline {
                if let Ok(err) = failed_rx.try_recv() {
                    last_error = Some(err);
                    break;
                }
                if let Ok(mut stream) =
                    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(100))
                {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                    let mut buf = [0u8; 64];
                    if stream
                        .write_all(
                            b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                        )
                        .is_ok()
                        && let Ok(n) = stream.read(&mut buf)
                        && buf[..n].starts_with(b"HTTP/1.1 200")
                    {
                        return format!("http://{addr}");
                    }
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
        panic!(
            "in-process s2-lite server did not become healthy (last error: {})",
            last_error.as_deref().unwrap_or("timed out")
        );
    })
}

async fn test_basin(prefix: &str) -> (S2, S2Basin) {
    let endpoint = shared_lite_endpoint();
    let endpoints = S2Endpoints::new(endpoint, endpoint).expect("valid lite endpoints");
    let s2 = S2::new(S2Config::new("test-token").with_endpoints(endpoints)).expect("S2 client");

    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..12];
    let basin_name: BasinName = format!("{prefix}-{suffix}").parse().expect("basin name");
    s2.create_basin(basin_name.clone())
        .await
        .expect("create basin");
    let basin = s2.basin(basin_name);
    (s2, basin)
}

fn fast_config() -> S2WalConfig {
    S2WalConfig::new().with_producer_config(ProducerConfig::new().with_linger(Duration::ZERO))
}

fn test_db_settings() -> Settings {
    Settings {
        flush_interval: None,
        compactor_options: None,
        garbage_collector_options: None,
        ..Settings::default()
    }
}

async fn open_db(path: Path, object_store: Arc<dyn ObjectStore>, wal: S2Wal) -> Db {
    Db::builder(path, object_store)
        .with_settings(test_db_settings())
        .with_wal_writer(Box::new(wal))
        .build()
        .await
        .expect("open db with S2 WAL")
}

async fn close_without_memtable_flush(db: &Db) {
    db.close_with_options(CloseOptions::default().with_flush_type(None))
        .await
        .expect("close db without memtable flush");
}

#[tokio::test]
async fn write_recovery_deletes_ttl_and_writer_epochs() {
    let (_s2, basin) = test_basin("wal-rec").await;
    let stream_name: StreamName = "db-recovery".parse().unwrap();
    let wal = S2Wal::new(basin, stream_name, fast_config()).unwrap();

    let object_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let path = Path::from("/s2-wal/recovery");

    let db = open_db(path.clone(), Arc::clone(&object_store), wal.clone()).await;
    db.put(b"k1", b"v1")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    db.put_with_options(
        b"k2",
        b"v2-ttl",
        &PutOptions {
            ttl: Ttl::ExpireAfterMillis(60_000),
        },
        &WriteOptions::default(),
    )
    .await
    .unwrap()
    .await_durable()
    .await
    .unwrap();
    db.put(b"k3", b"v3")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    db.delete(b"k3")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    close_without_memtable_flush(&db).await;

    // Reopen (epoch 2) and recover solely from the S2 WAL.
    let recovered = open_db(path, object_store, wal.clone()).await;
    assert_eq!(
        recovered.get(b"k1").await.unwrap().as_deref(),
        Some(&b"v1"[..])
    );
    assert_eq!(
        recovered.get(b"k2").await.unwrap().as_deref(),
        Some(&b"v2-ttl"[..])
    );
    assert_eq!(recovered.get(b"k3").await.unwrap(), None);

    recovered
        .put(b"k4", b"v4")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    close_without_memtable_flush(&recovered).await;

    let last_id = wal.last_wal_file_id(0).await.unwrap();
    let mut iter = wal.iterator((1..last_id + 1).into()).await.unwrap();
    let mut epochs = Vec::new();
    while let Some(batch) = iter.next().await.unwrap() {
        epochs.push(batch.writer_epoch);
    }
    // Fence(1), 4 writes(epoch 1), Fence(2), 1 write(epoch 2).
    assert_eq!(
        epochs,
        vec![None, Some(1), Some(1), Some(1), Some(1), None, Some(2)]
    );
}

#[tokio::test]
async fn fencing_blocks_stale_writer_and_preserves_monotonic_epoch() {
    let (_s2, basin) = test_basin("wal-fence").await;
    let stream_name: StreamName = "db-fence".parse().unwrap();
    let wal = S2Wal::new(basin, stream_name, fast_config()).unwrap();

    let object_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let path = Path::from("/s2-wal/fence");

    // Disable background manifest polling on db1 so the S2 fencing token itself rejects db1's
    // next append immediately.
    let mut db1_settings = test_db_settings();
    db1_settings.manifest_poll_interval = Duration::from_secs(3600);
    let db1 = Db::builder(path.clone(), Arc::clone(&object_store))
        .with_settings(db1_settings)
        .with_wal_writer(Box::new(wal.clone()))
        .build()
        .await
        .unwrap();
    db1.put(b"k1", b"from-db1")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();

    // db2 claims epoch 2 and atomically advances S2's fencing token.
    let db2 = open_db(path.clone(), Arc::clone(&object_store), wal.clone()).await;

    // db1's durable write must fail with Fenced.
    let err = match db1.put(b"stale", b"should-fail").await {
        Ok(handle) => handle.await_durable().await.unwrap_err(),
        Err(err) => err,
    };
    assert_eq!(err.kind(), ErrorKind::Closed(CloseReason::Fenced));

    // db2 remains healthy and writes cleanly.
    db2.put(b"k2", b"from-db2")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    close_without_memtable_flush(&db2).await;

    // db3 recovers both durable writes and never observes the fenced write.
    let db3 = open_db(path, object_store, wal).await;
    assert_eq!(
        db3.get(b"k1").await.unwrap().as_deref(),
        Some(&b"from-db1"[..])
    );
    assert_eq!(
        db3.get(b"k2").await.unwrap().as_deref(),
        Some(&b"from-db2"[..])
    );
    assert_eq!(db3.get(b"stale").await.unwrap(), None);
    close_without_memtable_flush(&db3).await;
}

#[tokio::test]
async fn large_split_write_batch_exceeding_one_mib_recovers_intact() {
    let (_s2, basin) = test_basin("wal-big").await;
    let stream_name: StreamName = "db-large-batch".parse().unwrap();
    // Default max_part_bytes (~1 MiB - 64 B) forces a genuine >1.5 MiB write batch across
    // multiple S2 records.
    let wal = S2Wal::new(basin, stream_name, fast_config()).unwrap();

    let object_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let path = Path::from("/s2-wal/large");

    let big_value = Bytes::from(
        (0..1_600_000usize)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>(),
    );
    let db = open_db(path.clone(), Arc::clone(&object_store), wal.clone()).await;
    let mut batch = WriteBatch::new();
    batch.put(b"big-key", &big_value);
    batch.put(b"companion-key", b"companion-val");
    db.write(batch)
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    close_without_memtable_flush(&db).await;

    // Confirm multiple physical S2 records were written (1 fence + >= 2 split parts).
    let tail_id = wal.last_wal_file_id(0).await.unwrap();
    assert!(
        tail_id >= 3,
        "expected split records, got tail_id={tail_id}"
    );

    let recovered = open_db(path, object_store, wal).await;
    assert_eq!(
        recovered.get(b"big-key").await.unwrap().as_ref(),
        Some(&big_value)
    );
    assert_eq!(
        recovered.get(b"companion-key").await.unwrap().as_deref(),
        Some(&b"companion-val"[..])
    );
    close_without_memtable_flush(&recovered).await;
}

#[tokio::test]
async fn incomplete_split_batch_from_crashed_writer_is_discarded_atomically() {
    let (_s2, basin) = test_basin("wal-crash").await;
    let stream_name: StreamName = "db-crashed-split".parse().unwrap();
    let wal = S2Wal::new(
        basin,
        stream_name,
        fast_config().with_max_part_bytes(4 * 1024),
    )
    .unwrap();

    let object_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let path = Path::from("/s2-wal/crashed-split");

    let db1 = open_db(path.clone(), Arc::clone(&object_store), wal.clone()).await;
    db1.put(b"good-1", b"val-1")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    close_without_memtable_flush(&db1).await;

    // Inject an orphaned part 0 (non-final, index 0 => raw 0x0000_0000) under epoch 1, writer_seq
    // 1, simulating a crash after part 0 became durable and before part 1 landed.
    let mut writer_hdr = [0u8; 16];
    writer_hdr[..8].copy_from_slice(&1u64.to_be_bytes());
    writer_hdr[8..].copy_from_slice(&1u64.to_be_bytes());
    let orphan_part = AppendRecord::new(Bytes::from_static(b"incomplete-payload-bytes"))
        .with_headers([
            Header::new(
                Bytes::from_static(b"w"),
                Bytes::copy_from_slice(&writer_hdr),
            ),
            Header::new(
                Bytes::from_static(b"p"),
                Bytes::copy_from_slice(&0u32.to_be_bytes()),
            ),
        ]);
    wal.stream().append(orphan_part).await.unwrap();

    // Recovery under epoch 2 fences the stream, recovers good-1, and cleanly discards the partial.
    let db2 = open_db(path, object_store, wal).await;
    assert_eq!(
        db2.get(b"good-1").await.unwrap().as_deref(),
        Some(&b"val-1"[..])
    );
    db2.put(b"good-2", b"val-2").await.unwrap();
    assert_eq!(
        db2.get(b"good-2").await.unwrap().as_deref(),
        Some(&b"val-2"[..])
    );
    close_without_memtable_flush(&db2).await;
}

#[tokio::test]
async fn db_reader_and_unbounded_live_cdc_iterator_stream_updates() {
    let (_s2, basin) = test_basin("wal-read").await;
    let stream_name: StreamName = "db-reader-cdc".parse().unwrap();
    let wal = S2Wal::new(basin, stream_name, fast_config()).unwrap();

    let object_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let path = Path::from("/s2-wal/reader");

    let db = open_db(path.clone(), Arc::clone(&object_store), wal.clone()).await;
    db.put(b"k1", b"v1")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();

    let reader = DbReader::builder(path, object_store)
        .with_reader_mode(DbReaderMode::FollowLatest)
        .with_options(DbReaderOptions {
            manifest_poll_interval: Duration::from_secs(60),
            ..DbReaderOptions::default()
        })
        .with_wal_reader(Arc::new(wal.clone()))
        .build()
        .await
        .unwrap();
    assert_eq!(
        reader.get(b"k1").await.unwrap().as_deref(),
        Some(&b"v1"[..])
    );

    // Start an unbounded CDC iterator from the beginning of the stream.
    let mut cdc = wal.iterator((1..).into()).await.unwrap();
    // Drain fence + k1.
    let first = cdc.next().await.unwrap().unwrap();
    assert!(first.rows.is_empty()); // epoch 1 fence
    let second = cdc.next().await.unwrap().unwrap();
    assert_eq!(second.rows.len(), 1);
    assert_eq!(second.rows[0].key.as_ref(), b"k1");

    // Append k2 concurrently while the unbounded iterator blocks waiting for live writes.
    let cdc_next = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), cdc.next())
            .await
            .expect("unbounded CDC iterator timed out waiting for live write")
            .expect("CDC next error")
            .expect("unbounded iterator must not return None")
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    db.put(b"k2", b"v2-live")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();

    let live_batch = cdc_next.await.unwrap();
    assert_eq!(live_batch.rows.len(), 1);
    assert_eq!(live_batch.rows[0].key.as_ref(), b"k2");
    assert_eq!(live_batch.writer_epoch, Some(1));

    reader.close().await.unwrap();
    close_without_memtable_flush(&db).await;
}

#[tokio::test]
async fn gc_trims_unreferenced_wal_and_iterator_reports_truncation() {
    let (_s2, basin) = test_basin("wal-gc").await;
    let stream_name: StreamName = "db-gc".parse().unwrap();
    let wal = S2Wal::new(basin, stream_name, fast_config()).unwrap();

    let object_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let path = Path::from("/s2-wal/gc");

    let db = open_db(path.clone(), Arc::clone(&object_store), wal.clone()).await;
    for i in 1..=3 {
        db.put(format!("k{i}").as_bytes(), format!("v{i}").as_bytes())
            .await
            .unwrap()
            .await_durable()
            .await
            .unwrap();
    }
    db.flush_with_options(FlushOptions {
        flush_type: FlushType::MemTable,
    })
    .await
    .unwrap();
    db.put(b"k4", b"v4")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    close_without_memtable_flush(&db).await;

    let gc = GarbageCollectorBuilder::new(path.clone(), Arc::clone(&object_store))
        .with_wal_gc(Arc::new(wal.clone()))
        .with_options(GarbageCollectorOptions {
            manifest_options: None,
            wal_options: Some(GarbageCollectorDirectoryOptions {
                interval: None,
                min_age: Duration::ZERO,
                dry_run: false,
            }),
            wal_fence_options: None,
            compacted_options: None,
            compactions_options: None,
            detach_options: None,
            ..GarbageCollectorOptions::default()
        })
        .build();
    gc.run_gc_once().await;

    let tail_after_first_gc = wal.stream().check_tail().await.unwrap().seq_num;
    // Running GC again with no manifest progress must not append a duplicate trim record.
    gc.run_gc_once().await;
    let tail_after_second_gc = wal.stream().check_tail().await.unwrap().seq_num;
    assert_eq!(tail_after_first_gc, tail_after_second_gc);

    // S2 trims asynchronously; wait until record 0 (wal_file_id 1) is physically trimmed.
    let mut saw_truncated = false;
    for _ in 0..40 {
        let mut iter = wal.iterator((1..2).into()).await.unwrap();
        match iter.next().await {
            Err(WalError::WalTruncated(1)) => {
                saw_truncated = true;
                break;
            }
            Ok(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            Err(other) => panic!("unexpected iterator error while waiting for trim: {other}"),
        }
    }
    assert!(saw_truncated, "expected WalError::WalTruncated(1) after GC");

    // An unbounded CDC iterator starting at the trimmed prefix must also surface WalTruncated
    // promptly instead of blocking forever.
    let mut unbounded = wal.iterator((1..).into()).await.unwrap();
    let unbounded_res = tokio::time::timeout(Duration::from_secs(5), unbounded.next())
        .await
        .expect("unbounded iterator timed out on trimmed stream");
    assert!(matches!(unbounded_res, Err(WalError::WalTruncated(1))));

    // Reopening the database must still recover k1..=k3 (from L0) and k4 (from kept WAL).
    let recovered = open_db(path, object_store, wal).await;
    for i in 1..=4 {
        assert_eq!(
            recovered
                .get(format!("k{i}").as_bytes())
                .await
                .unwrap()
                .as_deref(),
            Some(format!("v{i}").as_bytes())
        );
    }
    close_without_memtable_flush(&recovered).await;
}

#[tokio::test]
async fn admin_clone_is_empty_and_delete_wal() {
    let (_s2, basin) = test_basin("wal-admin").await;
    let wal_admin = S2WalAdmin::new(basin, fast_config())
        .unwrap()
        .with_stream_prefix("db");

    let object_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let source_path = Path::from("/clone/source");
    let clone_path = Path::from("/clone/dest");
    let source_wal = wal_admin.wal(&source_path).unwrap();

    // Open source DB, write two keys, and take a Durable checkpoint (leaves rows in the WAL
    // without flushing the memtable to L0, forcing `clone_wal` to copy the S2 WAL records).
    let source_db = open_db(
        source_path.clone(),
        Arc::clone(&object_store),
        source_wal.clone(),
    )
    .await;
    source_db
        .put(b"cp-k1", b"cp-v1")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    source_db
        .put(b"cp-k2", b"cp-v2")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    let cp = source_db
        .create_checkpoint(CheckpointScope::Durable, &CheckpointOptions::default())
        .await
        .unwrap();

    // Write another key *after* the checkpoint to ensure cloning from cp.id does not leak it.
    source_db
        .put(b"post-cp", b"must-not-appear")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();

    let source_tail = source_wal.last_wal_file_id(0).await.unwrap();
    assert!(
        !wal_admin
            .is_empty(&source_path, 0, source_tail)
            .await
            .unwrap()
    );
    // Fence-only range (wal_file_id 1) is empty.
    assert!(wal_admin.is_empty(&source_path, 0, 1).await.unwrap());
    assert!(wal_admin.is_empty(&source_path, 5, 5).await.unwrap());

    close_without_memtable_flush(&source_db).await;

    Admin::builder(clone_path.clone(), Arc::clone(&object_store))
        .with_wal_admin(Arc::new(wal_admin.clone()))
        .build()
        .create_clone_builder_from_source(CloneSourceSpec::with_checkpoint(
            source_path.clone(),
            cp.id,
        ))
        .build()
        .await
        .expect("create clone with S2 WAL");

    // Open the cloned DB, verify the S2 WAL records were actually copied (2 data records),
    // verify checkpoint data, write new data (epoch 1 after cloned records), and verify reopen.
    let clone_wal = wal_admin.wal(&clone_path).unwrap();
    assert_eq!(clone_wal.last_wal_file_id(0).await.unwrap(), 2);
    let clone_db = open_db(
        clone_path.clone(),
        Arc::clone(&object_store),
        clone_wal.clone(),
    )
    .await;
    assert_eq!(
        clone_db.get(b"cp-k1").await.unwrap().as_deref(),
        Some(&b"cp-v1"[..])
    );
    assert_eq!(
        clone_db.get(b"cp-k2").await.unwrap().as_deref(),
        Some(&b"cp-v2"[..])
    );
    assert_eq!(clone_db.get(b"post-cp").await.unwrap(), None);

    clone_db
        .put(b"clone-only", b"hello")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    let clone_cp = clone_db
        .create_checkpoint(CheckpointScope::Durable, &CheckpointOptions::default())
        .await
        .unwrap();
    close_without_memtable_flush(&clone_db).await;

    // Clone the clone (multi-hop) to verify normalized epoch=0 copying across generations.
    let grandchild_path = Path::from("/clone/grandchild");
    Admin::builder(grandchild_path.clone(), Arc::clone(&object_store))
        .with_wal_admin(Arc::new(wal_admin.clone()))
        .build()
        .create_clone_builder_from_source(CloneSourceSpec::with_checkpoint(
            clone_path.clone(),
            clone_cp.id,
        ))
        .build()
        .await
        .expect("create second-generation clone with S2 WAL");

    let grandchild_wal = wal_admin.wal(&grandchild_path).unwrap();
    let grandchild_db = open_db(
        grandchild_path.clone(),
        Arc::clone(&object_store),
        grandchild_wal,
    )
    .await;
    assert_eq!(
        grandchild_db.get(b"cp-k1").await.unwrap().as_deref(),
        Some(&b"cp-v1"[..])
    );
    assert_eq!(
        grandchild_db.get(b"clone-only").await.unwrap().as_deref(),
        Some(&b"hello"[..])
    );
    close_without_memtable_flush(&grandchild_db).await;

    let clone_reopened = open_db(clone_path.clone(), object_store, clone_wal).await;
    assert_eq!(
        clone_reopened.get(b"clone-only").await.unwrap().as_deref(),
        Some(&b"hello"[..])
    );
    close_without_memtable_flush(&clone_reopened).await;

    // Dry-run delete reports the stream without deleting; real delete removes it idempotently.
    let dry = wal_admin.delete_wal(&clone_path, true).await.unwrap();
    assert_eq!(dry.len(), 1);
    let deleted = wal_admin.delete_wal(&clone_path, false).await.unwrap();
    assert_eq!(deleted, dry);
    let deleted_again = wal_admin.delete_wal(&clone_path, false).await.unwrap();
    assert!(deleted_again.is_empty());
}

#[tokio::test]
async fn request_flush_cuts_long_linger_and_advances_durable_seq() {
    let (_s2, basin) = test_basin("wal-flush").await;
    let stream_name: StreamName = "db-long-linger".parse().unwrap();
    let wal = S2Wal::new(
        basin,
        stream_name,
        S2WalConfig::new()
            .with_producer_config(ProducerConfig::new().with_linger(Duration::from_secs(60))),
    )
    .unwrap();

    let object_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let path = Path::from("/s2-wal/linger-flush");
    let db = open_db(path.clone(), Arc::clone(&object_store), wal.clone()).await;

    // Issue writes without awaiting durability; the 60s linger holds them in the producer buffer.
    let h1 = db.put(b"k1", b"v1").await.unwrap();
    let h2 = db.put(b"k2", b"v2").await.unwrap();

    // Explicit WAL flush must cut the linger immediately and publish durable_seq before returning.
    tokio::time::timeout(
        Duration::from_secs(5),
        db.flush_with_options(FlushOptions {
            flush_type: FlushType::Wal,
        }),
    )
    .await
    .expect("Db::flush timed out waiting on long linger")
    .expect("Db::flush failed");

    assert!(db.status().durable_seq >= h2.seqnum());
    h1.await_durable().await.unwrap();
    h2.await_durable().await.unwrap();

    // Also exercise `WalWriter::flush()` via `CheckpointScope::All` with an unawaited buffered put.
    let _h3 = db.put(b"k3", b"v3").await.unwrap();
    tokio::time::timeout(
        Duration::from_secs(5),
        db.create_checkpoint(CheckpointScope::All, &CheckpointOptions::default()),
    )
    .await
    .expect("create_checkpoint timed out waiting on long linger")
    .expect("create_checkpoint failed");
    close_without_memtable_flush(&db).await;

    let recovered = open_db(path, object_store, wal).await;
    assert_eq!(
        recovered.get(b"k1").await.unwrap().as_deref(),
        Some(&b"v1"[..])
    );
    assert_eq!(
        recovered.get(b"k2").await.unwrap().as_deref(),
        Some(&b"v2"[..])
    );
    assert_eq!(
        recovered.get(b"k3").await.unwrap().as_deref(),
        Some(&b"v3"[..])
    );
    close_without_memtable_flush(&recovered).await;
}

#[tokio::test]
async fn clone_wal_is_idempotent_across_partial_and_full_retries() {
    let (_s2, basin) = test_basin("wal-clone-idem").await;
    let wal_admin = S2WalAdmin::new(basin, fast_config())
        .unwrap()
        .with_stream_prefix("idem");

    let object_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
    let source_path = Path::from("/idem/source");
    let dest_path = Path::from("/idem/dest");
    let source_wal = wal_admin.wal(&source_path).unwrap();

    let source_db = open_db(source_path.clone(), Arc::clone(&object_store), source_wal).await;
    source_db
        .put(b"a", b"1")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    source_db
        .put(b"b", b"2")
        .await
        .unwrap()
        .await_durable()
        .await
        .unwrap();
    let cp = source_db
        .create_checkpoint(CheckpointScope::Durable, &CheckpointOptions::default())
        .await
        .unwrap();
    close_without_memtable_flush(&source_db).await;

    let admin = Admin::builder(source_path.clone(), Arc::clone(&object_store))
        .with_wal_admin(Arc::new(wal_admin.clone()))
        .build();
    let manifest = admin
        .read_manifest(Some(cp.manifest_id))
        .await
        .unwrap()
        .expect("checkpoint manifest");

    // First call copies both data records (0..2) -> returns (0, 2).
    let range1 = wal_admin
        .clone_wal(&source_path, manifest.clone(), &dest_path)
        .await
        .unwrap();
    assert_eq!(range1, (0, 2));

    // Re-running clone_wal on the already-populated destination is a no-op returning (0, 2).
    let range2 = wal_admin
        .clone_wal(&source_path, manifest.clone(), &dest_path)
        .await
        .unwrap();
    assert_eq!(range2, (0, 2));
    assert_eq!(
        wal_admin
            .wal(&dest_path)
            .unwrap()
            .last_wal_file_id(0)
            .await
            .unwrap(),
        2
    );

    // Simulate a partial copy by seeding a second destination with only the first copied record,
    // then running clone_wal and verifying it resumes from seq_num 1 without duplicating record 0.
    let partial_dest = Path::from("/idem/partial");
    let dest_wal = wal_admin.wal(&dest_path).unwrap();
    let first_rec = dest_wal
        .stream()
        .read(s2_sdk::types::ReadInput::new(s2_sdk::types::ReadStart::SeqNum(0)).with_count(1))
        .await
        .unwrap()
        .records
        .into_iter()
        .next()
        .unwrap();
    let partial_wal = wal_admin.wal(&partial_dest).unwrap();
    partial_wal
        .basin()
        .create_stream(partial_wal.stream_name().clone())
        .await
        .unwrap();
    partial_wal
        .stream()
        .append(AppendRecord::new(first_rec.body).with_headers(first_rec.headers))
        .await
        .unwrap();

    let range3 = wal_admin
        .clone_wal(&source_path, manifest, &partial_dest)
        .await
        .unwrap();
    assert_eq!(range3, (0, 2));
    assert_eq!(partial_wal.last_wal_file_id(0).await.unwrap(), 2);
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn client_encryption_e2e_hides_plaintext_and_protects_splits_clones_and_reads() {
    let (_s2, basin) = test_basin("wal-e2ee").await;

    for (cipher, other_cipher, expected_format_id) in [
        (WalCipher::Aegis256, WalCipher::Aes256Gcm, 0x01u8),
        (WalCipher::Aes256Gcm, WalCipher::Aegis256, 0x02u8),
    ] {
        let key = [0x5a; 32];
        let wrong_key = [0xa5; 32];
        let enc_cfg = fast_config().with_encryption(WalEncryption::new(cipher, key));
        let prefix = format!("e2ee-{}", cipher.as_str());
        let wal_admin = S2WalAdmin::new(basin.clone(), enc_cfg.clone())
            .unwrap()
            .with_stream_prefix(&prefix);

        let object_store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let source_path = Path::from("/src");
        let clone_path = Path::from("/clone");
        let source_wal = wal_admin.wal(&source_path).unwrap();

        let secret_key = b"ultra-secret-customer-key";
        let secret_val = b"super-confidential-plaintext-value-must-never-reach-s2";
        // Distinct 1.5 MiB payload to force multi-part splitting with default max_part_bytes.
        let marker = b"SPLIT-PLAINTEXT-SENTINEL-0123456789";
        let mut big_val = Vec::with_capacity(1_550_000);
        while big_val.len() < 1_550_000 {
            big_val.extend_from_slice(marker);
        }
        big_val.truncate(1_550_000);
        let big_val = Bytes::from(big_val);

        let db = open_db(
            source_path.clone(),
            Arc::clone(&object_store),
            source_wal.clone(),
        )
        .await;
        db.put(secret_key, secret_val)
            .await
            .unwrap()
            .await_durable()
            .await
            .unwrap();
        db.put(b"big-encrypted-key", &big_val)
            .await
            .unwrap()
            .await_durable()
            .await
            .unwrap();
        let cp = db
            .create_checkpoint(CheckpointScope::Durable, &CheckpointOptions::default())
            .await
            .unwrap();
        close_without_memtable_flush(&db).await;

        // Inspect raw S2 stream records directly: S2 must never see any plaintext key/value bytes,
        // and every data record must carry the `"e"` header matching this cipher.
        let tail = source_wal.last_wal_file_id(0).await.unwrap();
        assert!(tail >= 4, "expected fence + small + >=2 split parts");
        let mut raw_data_records = Vec::new();
        for seq in 0..tail {
            let batch = source_wal
                .stream()
                .read(
                    s2_sdk::types::ReadInput::new(s2_sdk::types::ReadStart::SeqNum(seq))
                        .with_count(1),
                )
                .await
                .unwrap();
            let rec = batch.records.into_iter().next().unwrap();
            if rec.is_command() {
                continue;
            }
            assert!(
                rec.headers
                    .iter()
                    .any(|h| h.name.as_ref() == b"e" && h.value.as_ref() == [expected_format_id]),
                "missing or wrong encryption header for {cipher}"
            );
            for needle in [&secret_key[..], &secret_val[..], &marker[..]] {
                assert!(
                    !contains_subslice(rec.body.as_ref(), needle),
                    "plaintext leaked into S2 record body for {cipher}"
                );
                for h in &rec.headers {
                    assert!(
                        !contains_subslice(h.value.as_ref(), needle),
                        "plaintext leaked into S2 header for {cipher}"
                    );
                }
            }
            raw_data_records.push(rec);
        }
        assert!(raw_data_records.len() >= 3);

        // Recovery and DbReader with the right key decrypt both small and split batches.
        let recovered = open_db(
            source_path.clone(),
            Arc::clone(&object_store),
            source_wal.clone(),
        )
        .await;
        assert_eq!(
            recovered.get(secret_key).await.unwrap().as_deref(),
            Some(&secret_val[..])
        );
        assert_eq!(
            recovered.get(b"big-encrypted-key").await.unwrap().as_ref(),
            Some(&big_val)
        );
        let reader = DbReader::builder(source_path.clone(), Arc::clone(&object_store))
            .with_reader_mode(DbReaderMode::FollowLatest)
            .with_wal_reader(Arc::new(source_wal.clone()))
            .build()
            .await
            .unwrap();
        assert_eq!(
            reader.get(secret_key).await.unwrap().as_deref(),
            Some(&secret_val[..])
        );
        reader.close().await.unwrap();
        close_without_memtable_flush(&recovered).await;

        assert!(!wal_admin.is_empty(&source_path, 0, tail).await.unwrap());

        // Clone re-encrypts complete batches under the destination stream's subkey/AAD.
        Admin::builder(clone_path.clone(), Arc::clone(&object_store))
            .with_wal_admin(Arc::new(wal_admin.clone()))
            .build()
            .create_clone_builder_from_source(CloneSourceSpec::with_checkpoint(
                source_path.clone(),
                cp.id,
            ))
            .build()
            .await
            .expect("clone encrypted DB");

        let clone_wal = wal_admin.wal(&clone_path).unwrap();
        let clone_db = open_db(
            clone_path.clone(),
            Arc::clone(&object_store),
            clone_wal.clone(),
        )
        .await;
        assert_eq!(
            clone_db.get(secret_key).await.unwrap().as_deref(),
            Some(&secret_val[..])
        );
        assert_eq!(
            clone_db.get(b"big-encrypted-key").await.unwrap().as_ref(),
            Some(&big_val)
        );
        clone_db
            .put(b"post-clone", b"encrypted-post-clone")
            .await
            .unwrap()
            .await_durable()
            .await
            .unwrap();
        close_without_memtable_flush(&clone_db).await;

        // Mid-split partial retry of clone_wal: clone into `partial_path`, save its first 2
        // encrypted records (small batch + part 0 of the split batch, bound to `partial_path`'s
        // stream AAD), recreate `partial_path` with only those 2 records, and resume `clone_wal`.
        let src_admin = Admin::builder(source_path.clone(), Arc::clone(&object_store))
            .with_wal_admin(Arc::new(wal_admin.clone()))
            .build();
        let cp_manifest = src_admin
            .read_manifest(Some(cp.manifest_id))
            .await
            .unwrap()
            .expect("cp manifest");
        let partial_path = Path::from("/clone-partial");
        let partial_wal = wal_admin.wal(&partial_path).unwrap();
        let (r_start, r_end) = wal_admin
            .clone_wal(&source_path, cp_manifest.clone(), &partial_path)
            .await
            .unwrap();
        assert_eq!(r_start, 0);
        assert!(r_end >= 3);
        let seeded_count = 2u64;
        let mut first_two = Vec::new();
        for seq in 0..seeded_count {
            let rec = partial_wal
                .stream()
                .read(
                    s2_sdk::types::ReadInput::new(s2_sdk::types::ReadStart::SeqNum(seq))
                        .with_count(1),
                )
                .await
                .unwrap()
                .records
                .into_iter()
                .next()
                .unwrap();
            first_two.push(rec);
        }
        wal_admin.delete_wal(&partial_path, false).await.unwrap();
        for _ in 0..40 {
            if partial_wal
                .basin()
                .create_stream(partial_wal.stream_name().clone())
                .await
                .is_ok()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        for rec in first_two {
            partial_wal
                .stream()
                .append(AppendRecord::new(rec.body).with_headers(rec.headers))
                .await
                .unwrap();
        }
        let resumed = wal_admin
            .clone_wal(&source_path, cp_manifest, &partial_path)
            .await
            .unwrap();
        assert_eq!(resumed, (0, r_end));
        // Read all logical batches from `partial_wal` to prove part 0 (attempt 1) + remaining
        // parts (attempt 2, fresh nonces) decrypt and reassemble cleanly.
        let mut partial_iter = partial_wal.iterator((1..r_end + 1).into()).await.unwrap();
        let b1 = partial_iter.next().await.unwrap().unwrap();
        assert_eq!(b1.rows[0].key.as_ref(), secret_key);
        let b2 = partial_iter.next().await.unwrap().unwrap();
        assert_eq!(b2.rows[0].key.as_ref(), b"big-encrypted-key");
        assert_eq!(b2.rows[0].value.as_bytes().as_ref(), Some(&big_val));
        assert!(partial_iter.next().await.unwrap().is_none());

        // Security failure checks: wrong key, wrong cipher, plaintext reader, encrypted reader on
        // plaintext stream, and cross-stream ciphertext transplant must all fail with DataError.
        let wrong_key_wal = S2Wal::new(
            basin.clone(),
            source_wal.stream_name().clone(),
            fast_config().with_encryption(WalEncryption::new(cipher, wrong_key)),
        )
        .unwrap();
        let mut it = wrong_key_wal.iterator((1..tail + 1).into()).await.unwrap();
        let _fence = it.next().await.unwrap().unwrap();
        assert!(matches!(it.next().await, Err(WalError::DataError(_))));

        let wrong_cipher_wal = S2Wal::new(
            basin.clone(),
            source_wal.stream_name().clone(),
            fast_config().with_encryption(WalEncryption::new(other_cipher, key)),
        )
        .unwrap();
        let mut it = wrong_cipher_wal
            .iterator((1..tail + 1).into())
            .await
            .unwrap();
        let _fence = it.next().await.unwrap().unwrap();
        assert!(matches!(it.next().await, Err(WalError::DataError(_))));

        let plain_wal = S2Wal::new(
            basin.clone(),
            source_wal.stream_name().clone(),
            fast_config(),
        )
        .unwrap();
        let mut it = plain_wal.iterator((1..tail + 1).into()).await.unwrap();
        let _fence = it.next().await.unwrap().unwrap();
        assert!(matches!(it.next().await, Err(WalError::DataError(_))));

        // Cross-stream transplant: copying raw ciphertext from `source_wal` into a different
        // stream sharing the exact same master key must fail authentication.
        let transplant_stream: StreamName =
            format!("transplant-{}", cipher.as_str()).parse().unwrap();
        let transplant_wal = S2Wal::new(basin.clone(), transplant_stream, enc_cfg.clone()).unwrap();
        transplant_wal
            .basin()
            .create_stream(transplant_wal.stream_name().clone())
            .await
            .unwrap();
        let stolen = &raw_data_records[0];
        transplant_wal
            .stream()
            .append(AppendRecord::new(stolen.body.clone()).with_headers(stolen.headers.clone()))
            .await
            .unwrap();
        let mut it = transplant_wal.iterator((1..2).into()).await.unwrap();
        assert!(matches!(it.next().await, Err(WalError::DataError(_))));

        // Encrypted reader against a plaintext stream must fail with DataError.
        let plain_stream: StreamName = format!("plain-src-{}", cipher.as_str()).parse().unwrap();
        let plain_writer_wal =
            S2Wal::new(basin.clone(), plain_stream.clone(), fast_config()).unwrap();
        let plain_db = open_db(
            Path::from(format!("/plain-{}", cipher.as_str())),
            Arc::new(InMemory::new()),
            plain_writer_wal.clone(),
        )
        .await;
        plain_db
            .put(b"k", b"v")
            .await
            .unwrap()
            .await_durable()
            .await
            .unwrap();
        close_without_memtable_flush(&plain_db).await;

        let enc_reader_on_plain = S2Wal::new(basin.clone(), plain_stream, enc_cfg).unwrap();
        let mut it = enc_reader_on_plain.iterator((1..3).into()).await.unwrap();
        let _fence = it.next().await.unwrap().unwrap();
        assert!(matches!(it.next().await, Err(WalError::DataError(_))));
    }
}
