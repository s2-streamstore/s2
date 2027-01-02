use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use http::header::{CONNECTION, TE, TRANSFER_ENCODING, UPGRADE};
use tokio::{
    io::DuplexStream,
    sync::{Notify, watch},
    time::timeout,
};

use super::{pool::*, *};
use crate::{
    cancel::CancellationToken,
    types::{Http2Config, TlsConfig},
};

const TEST_ORIGIN: &str = "http://localhost:8080";

#[derive(Clone)]
struct DuplexH2Connector {
    dials: Arc<AtomicUsize>,
    active_connections: Arc<AtomicUsize>,
    conn_closed: Arc<Notify>,
    server_handles: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
    dial_delay: Duration,
    stall_error_body: bool,
    max_concurrent_streams: Option<u32>,
}

impl DuplexH2Connector {
    fn new() -> Self {
        Self {
            dials: Arc::new(AtomicUsize::new(0)),
            active_connections: Arc::new(AtomicUsize::new(0)),
            conn_closed: Arc::new(Notify::new()),
            server_handles: Arc::new(Mutex::new(Vec::new())),
            dial_delay: Duration::ZERO,
            stall_error_body: false,
            max_concurrent_streams: None,
        }
    }

    fn abort_servers(&self) {
        for handle in self.server_handles.lock().unwrap().drain(..) {
            handle.abort();
        }
    }

    async fn wait_active_connections(&self, expected: usize) {
        while self.active_connections.load(Ordering::SeqCst) != expected {
            let notified = self.conn_closed.notified();
            if self.active_connections.load(Ordering::SeqCst) == expected {
                break;
            }
            notified.await;
        }
    }
}

struct ActiveConnGuard {
    active: Arc<AtomicUsize>,
    closed: Arc<Notify>,
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
        self.closed.notify_waiters();
    }
}

impl DuplexH2Connector {
    fn connect(&self) -> impl Future<Output = Result<DuplexStream, std::io::Error>> + Send + use<> {
        let dials = self.dials.clone();
        let active_connections = self.active_connections.clone();
        let conn_closed = self.conn_closed.clone();
        let server_handles = self.server_handles.clone();
        let dial_delay = self.dial_delay;
        let stall_error_body = self.stall_error_body;
        let max_concurrent_streams = self.max_concurrent_streams;
        async move {
            dials.fetch_add(1, Ordering::SeqCst);
            if !dial_delay.is_zero() {
                tokio::time::sleep(dial_delay).await;
            }
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move {
                let mut builder = h2::server::Builder::new();
                if let Some(limit) = max_concurrent_streams {
                    builder.max_concurrent_streams(limit);
                }
                let Ok(mut conn) = builder.handshake(server_io).await else {
                    return;
                };
                active_connections.fetch_add(1, Ordering::SeqCst);
                conn_closed.notify_waiters();
                let _guard = ActiveConnGuard {
                    active: active_connections,
                    closed: conn_closed,
                };
                while let Some(Ok((req, mut respond))) = conn.accept().await {
                    let path = req.uri().path();
                    if stall_error_body {
                        let resp = http::Response::builder()
                            .status(StatusCode::PRECONDITION_FAILED)
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            tokio::spawn(async move {
                                let _ = std::future::poll_fn(|cx| send.poll_reset(cx)).await;
                            });
                        }
                    } else if path == "/stall-headers" {
                        // Never send response headers (simulates silent blackhole).
                        tokio::spawn(async move {
                            let _keep_open = respond;
                            std::future::pending::<()>().await;
                        });
                    } else if path == "/stall-ok-body" {
                        let resp = http::Response::builder()
                            .status(StatusCode::OK)
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            tokio::spawn(async move {
                                let _ = std::future::poll_fn(|cx| send.poll_reset(cx)).await;
                            });
                        }
                    } else {
                        let resp = http::Response::builder()
                            .status(StatusCode::OK)
                            .body(())
                            .unwrap();
                        if let Ok(mut send) = respond.send_response(resp, false) {
                            let _ = send.send_data(Bytes::from_static(b"ok"), true);
                        }
                    }
                }
            });
            server_handles.lock().unwrap().push(task.abort_handle());
            Ok(client_io)
        }
    }
}

fn test_pool_with(connector: DuplexH2Connector, http2: Http2Config) -> Pool {
    Pool::new(
        move |_| connector.connect(),
        Duration::from_secs(3),
        http2,
        Compression::None,
        CancellationToken::new(),
    )
}

fn test_pool() -> Pool {
    test_pool_with(DuplexH2Connector::new(), Http2Config::new())
}

fn host_connection_count(pool: &Pool, origin: &str) -> usize {
    pool.inner
        .hosts
        .read()
        .unwrap()
        .get(origin)
        .map_or(0, Vec::len)
}

async fn checkout_permit(pool: &Pool, origin: &str) -> (ConnectionId, RequestPermit) {
    let uri: Uri = origin.parse().unwrap();
    let (_origin, mut checkout) = pool.inner.checkout(&uri).unwrap();
    wait_for_dial(&mut checkout.rx, &pool.inner.shutdown)
        .await
        .unwrap();
    (checkout.id, checkout.permit)
}

#[test]
fn default_headers_preserve_multiple_values_and_sensitive_flags_on_wire_request() {
    let mut headers = HeaderMap::new();
    headers.append("x-tag", HeaderValue::from_static("first"));
    let mut second = HeaderValue::from_static("second");
    second.set_sensitive(true);
    headers.append("x-tag", second);
    headers.insert(CONTENT_ENCODING, HeaderValue::from_static("gzip"));

    let request = RequestBuilder::get("http://example.test".parse().unwrap())
        .header("x-tag", "replaced")
        .headers(&headers)
        .build()
        .unwrap();
    let cloned = request.clone();
    let http = build_http_request(cloned.method, &cloned.uri, cloned.headers, None).unwrap();
    let values = http.headers().get_all("x-tag").iter().collect::<Vec<_>>();
    assert_eq!(values.len(), 2);
    assert_eq!(values[0], "first");
    assert_eq!(values[1], "second");
    assert!(values[1].is_sensitive());
    assert_eq!(http.headers()[CONTENT_ENCODING], "gzip");
}

// spec: r1 C13, C13a
#[tokio::test]
async fn pool_capacity_spillover_release_and_host_isolation() {
    assert_eq!(DEFAULT_MAX_CONCURRENT_REQUESTS_PER_CONNECTION, 50);
    let pool = test_pool();
    let mut permits = Vec::new();
    for _ in 0..DEFAULT_MAX_CONCURRENT_REQUESTS_PER_CONNECTION {
        permits.push(checkout_permit(&pool, TEST_ORIGIN).await.1);
    }
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);

    // Releasing one permit frees capacity on the existing connection without dialing.
    permits.pop();
    permits.push(checkout_permit(&pool, TEST_ORIGIN).await.1);
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);

    // Exceeding capacity spills over onto a second connection.
    permits.push(checkout_permit(&pool, TEST_ORIGIN).await.1);
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 2);

    // Separate origins maintain independent pools.
    let other_origin = "https://other-host";
    let _other = checkout_permit(&pool, other_origin).await.1;
    assert_eq!(host_connection_count(&pool, other_origin), 1);
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 2);
}

// spec: r1 C13
#[tokio::test]
async fn retire_evicts_only_targeted_connection_preserving_siblings() {
    let http2 = Http2Config::new().with_max_concurrent_requests(1);
    let connector = DuplexH2Connector::new();
    let pool = test_pool_with(connector.clone(), http2);
    let (id1, p1) = checkout_permit(&pool, TEST_ORIGIN).await;
    let (id2, p2) = checkout_permit(&pool, TEST_ORIGIN).await;
    assert_ne!(id1, id2);
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 2);
    assert_eq!(connector.active_connections.load(Ordering::SeqCst), 2);

    pool.inner.retire(TEST_ORIGIN, id1);
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);

    // Dropping the retired connection's last permit/sender closes its underlying socket.
    drop(p1);
    connector.wait_active_connections(1).await;

    // Freeing the healthy sibling's permit allows reusing it rather than dialing a new one.
    drop(p2);
    let (id3, p3) = checkout_permit(&pool, TEST_ORIGIN).await;
    assert_eq!(id3, id2);
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);
    drop(p3);
}

// spec: r1 C13c
#[tokio::test(start_paused = true)]
async fn reaper_removes_idle_connections_at_90s() {
    let connector = DuplexH2Connector::new();
    let pool = test_pool_with(connector.clone(), Http2Config::new());
    let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
        .build()
        .unwrap();
    let resp = pool.execute_unary(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);
    assert_eq!(connector.active_connections.load(Ordering::SeqCst), 1);

    // Just before 90s: still pooled and open.
    tokio::time::advance(IDLE_TIMEOUT - Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);
    assert_eq!(connector.active_connections.load(Ordering::SeqCst), 1);

    // At 90s: reaped promptly and the underlying connection closes.
    tokio::time::advance(Duration::from_secs(2)).await;
    connector.wait_active_connections(0).await;
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 0);
    assert!(!pool.inner.hosts.read().unwrap().contains_key(TEST_ORIGIN));
}

// spec: r1 C13c
#[test]
fn idle_expiry_works_across_overlapping_and_sequential_runtimes() {
    let connector = DuplexH2Connector::new();
    let pool = test_pool_with(connector.clone(), Http2Config::new());

    let rt_a = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let rt_b = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();

    // Open origin A on runtime A, then origin B on runtime B while A is still alive, then
    // drop runtime A. Origin B's connection must still expire at 90s on runtime B's driver.
    rt_a.block_on(async {
        let req = RequestBuilder::get("http://localhost:8080/a".parse().unwrap())
            .build()
            .unwrap();
        assert_eq!(
            pool.execute_unary(req).await.unwrap().status(),
            StatusCode::OK
        );
    });
    rt_b.block_on(async {
        let req = RequestBuilder::get("http://localhost:8081/b".parse().unwrap())
            .build()
            .unwrap();
        assert_eq!(
            pool.execute_unary(req).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(host_connection_count(&pool, "http://localhost:8081"), 1);
    });
    drop(rt_a);

    rt_b.block_on(async {
        tokio::time::advance(IDLE_TIMEOUT + Duration::from_secs(1)).await;
        connector.wait_active_connections(0).await;
        assert_eq!(host_connection_count(&pool, "http://localhost:8081"), 0);
        assert!(
            !pool
                .inner
                .hosts
                .read()
                .unwrap()
                .contains_key("http://localhost:8081")
        );
    });
}

// spec: r1 T7a, T7b
#[tokio::test(start_paused = true)]
async fn connection_timeout_is_separate_from_request_timeout() {
    let mut connector = DuplexH2Connector::new();
    connector.dial_delay = Duration::from_millis(300);
    // connection_timeout (1s) > dial_delay (300ms) > request_timeout (100ms):
    // Phase 1 dial must NOT trigger request_timeout.
    let pool = Pool::new(
        move |_| connector.connect(),
        Duration::from_secs(1),
        Http2Config::new(),
        Compression::None,
        CancellationToken::new(),
    );
    let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
        .timeout(Duration::from_millis(100))
        .build()
        .unwrap();
    let resp = pool.execute_unary(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Now dial_delay (500ms) > connection_timeout (100ms) with huge request_timeout (10s):
    // must fail with HttpError::Connect (not HttpError::Timeout).
    let mut slow_connector = DuplexH2Connector::new();
    slow_connector.dial_delay = Duration::from_millis(500);
    let pool = Pool::new(
        move |_| slow_connector.connect(),
        Duration::from_millis(100),
        Http2Config::new(),
        Compression::None,
        CancellationToken::new(),
    );
    let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let err = pool.execute_unary(req).await.err().unwrap();
    assert!(
        matches!(err, HttpError::Connect(ref m) if m.contains("timed out")),
        "expected Connect timeout, got {err:?}"
    );
}

// spec: r1 E2
#[tokio::test(start_paused = true)]
async fn stalled_non_2xx_error_body_preserves_status_for_unary_and_streaming() {
    let mut connector = DuplexH2Connector::new();
    connector.stall_error_body = true;
    let pool = test_pool_with(connector, Http2Config::new());

    // Unary: 412 headers arrive, body stalls past request_timeout -> preserves 412 with empty
    // body.
    let unary_req = RequestBuilder::post("http://localhost:8080/append".parse().unwrap())
        .timeout(Duration::from_millis(50))
        .build()
        .unwrap();
    let unary_resp = pool.execute_unary(unary_req).await.unwrap();
    assert_eq!(unary_resp.status(), StatusCode::PRECONDITION_FAILED);
    assert!(unary_resp.into_bytes().is_empty());

    // Streaming: 412 headers arrive, error-body collection stalls -> preserves 412 with empty
    // body.
    let stream_req = RequestBuilder::post("http://localhost:8080/append".parse().unwrap())
        .timeout(Duration::from_millis(50))
        .build()
        .unwrap();
    let stream_resp = pool.init_streaming(stream_req, false).await.unwrap();
    assert_eq!(stream_resp.status(), StatusCode::PRECONDITION_FAILED);
    let (bytes, _retire) = stream_resp.into_bytes_with_retire_handle().await;
    assert!(bytes.is_empty());
}

// spec: r1 T7b
#[tokio::test(start_paused = true)]
async fn request_timeout_retires_stalled_connection_so_next_request_redials() {
    for stall_path in ["/stall-headers", "/stall-ok-body"] {
        let connector = DuplexH2Connector::new();
        let pool = test_pool_with(connector.clone(), Http2Config::new());

        // Warm connection #1.
        let ok_req = RequestBuilder::get("http://localhost:8080/ok".parse().unwrap())
            .timeout(Duration::from_millis(50))
            .build()
            .unwrap();
        assert_eq!(
            pool.execute_unary(ok_req).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(connector.dials.load(Ordering::SeqCst), 1);
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);

        // Timed-out request on connection #1 must retire it from the pool.
        let stalled_req = RequestBuilder::get(
            format!("http://localhost:8080{stall_path}")
                .parse()
                .unwrap(),
        )
        .timeout(Duration::from_millis(50))
        .build()
        .unwrap();
        let err = pool.execute_unary(stalled_req).await.err().unwrap();
        assert!(matches!(err, HttpError::Timeout), "{stall_path}: {err:?}");
        assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 0);

        // Subsequent request must dial a fresh connection (#2) instead of reusing #1.
        let retry_req = RequestBuilder::get("http://localhost:8080/ok".parse().unwrap())
            .timeout(Duration::from_millis(50))
            .build()
            .unwrap();
        assert_eq!(
            pool.execute_unary(retry_req).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(connector.dials.load(Ordering::SeqCst), 2);
        pool.close();
    }
}

#[tokio::test]
async fn dropping_pool_cancels_in_flight_dial() {
    struct DropSignal(Arc<Notify>);
    impl Drop for DropSignal {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    let started = Arc::new(Notify::new());
    let dropped = Arc::new(Notify::new());
    let pool = Pool::new(
        {
            let started = started.clone();
            let dropped = dropped.clone();
            move |_| {
                let started = started.clone();
                let dropped = dropped.clone();
                async move {
                    let _guard = DropSignal(dropped);
                    started.notify_one();
                    std::future::pending::<Result<DuplexStream, std::io::Error>>().await
                }
            }
        },
        Duration::from_secs(30),
        Http2Config::new(),
        Compression::None,
        CancellationToken::new(),
    );
    let req = RequestBuilder::get("http://localhost:8080/ok".parse().unwrap())
        .build()
        .unwrap();
    {
        let req_fut = pool.execute_unary(req);
        tokio::pin!(req_fut);

        tokio::select! {
            _ = &mut req_fut => unreachable!("hanging dial should not finish"),
            _ = started.notified() => {}
        }
    }

    // Drop the pool without calling `close()`.
    let dropped_fut = dropped.notified();
    tokio::pin!(dropped_fut);
    dropped_fut.as_mut().enable();
    drop(pool);

    timeout(Duration::from_secs(1), dropped_fut)
        .await
        .expect("in-flight dial should be cancelled immediately when Pool drops");
}

// spec: r1 C6
#[test]
fn compress_body_skips_empty_small_and_incompressible_and_roundtrips_large() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let incompressible: Vec<u8> = (0..compression::THRESHOLD_BYTES * 2)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 56) as u8
        })
        .collect();
    let compressible = b"hello world ".repeat(128);
    assert!(compressible.len() >= compression::THRESHOLD_BYTES);

    // Compression::None leaves body uncompressed and accepts identity only.
    let (body, enc) = compress_body(Bytes::from(compressible.clone()), Compression::None).unwrap();
    assert!(enc.is_none());
    assert_eq!(body.as_ref(), compressible.as_slice());
    let mut identity_headers = HeaderMap::new();
    identity_headers.insert(CONTENT_ENCODING, HeaderValue::from_static("identity"));
    assert_eq!(
        decompress_body(
            &identity_headers,
            Bytes::from(compressible.clone()),
            MAX_RESPONSE_BYTES,
            Compression::None
        )
        .unwrap()
        .as_ref(),
        compressible.as_slice()
    );
    for unexpected in ["gzip", "zstd", "br"] {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, HeaderValue::from_static(unexpected));
        let err = decompress_body(
            &headers,
            Bytes::from_static(b"payload"),
            MAX_RESPONSE_BYTES,
            Compression::None,
        )
        .unwrap_err();
        assert!(
            matches!(err, HttpError::ResponseCompression(_)),
            "expected ResponseCompression for {unexpected} under None, got {err:?}"
        );
    }

    let enabled: Vec<(Compression, &str)> = vec![
        #[cfg(feature = "gzip")]
        (Compression::Gzip, "zstd"),
        #[cfg(feature = "zstd")]
        (Compression::Zstd, "gzip"),
    ];

    for (compression, other_encoding) in enabled {
        let (body, enc) = compress_body(Bytes::new(), compression).unwrap();
        assert!(enc.is_none());
        assert!(body.is_empty());

        // Below 1 KiB threshold stays uncompressed.
        let small = b"hello world hello world hello world".to_vec();
        let (body, enc) = compress_body(Bytes::from(small.clone()), compression).unwrap();
        assert!(
            enc.is_none(),
            "C6: small unary body should stay uncompressed"
        );
        assert_eq!(body.as_ref(), small.as_slice());

        // >= 1 KiB but incompressible falls back to uncompressed.
        let (body, enc) = compress_body(Bytes::from(incompressible.clone()), compression).unwrap();
        assert!(
            enc.is_none(),
            "C6: incompressible unary body should fall back to uncompressed"
        );
        assert_eq!(body.as_ref(), incompressible.as_slice());

        // >= 1 KiB compressible body compresses and round-trips when matching algorithm is
        // allowed.
        let (compressed, enc) =
            compress_body(Bytes::from(compressible.clone()), compression).unwrap();
        let enc = enc.expect("encoding header");
        assert!(compressed.len() < compressible.len());
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, enc);
        let decoded = decompress_body(
            &headers,
            compressed.clone(),
            MAX_RESPONSE_BYTES,
            compression,
        )
        .unwrap();
        assert_eq!(decoded.as_ref(), compressible.as_slice());

        let err = decompress_body(
            &headers,
            compressed.clone(),
            compressible.len() - 1,
            compression,
        )
        .unwrap_err();
        assert!(matches!(err, HttpError::ResponseTooLarge(n) if n == compressible.len() - 1));

        // Strict C6: rejecting the other codec and rejecting under None.
        let err = decompress_body(&headers, compressed, MAX_RESPONSE_BYTES, Compression::None)
            .unwrap_err();
        assert!(matches!(err, HttpError::ResponseCompression(_)));

        let mut other_headers = HeaderMap::new();
        other_headers.insert(CONTENT_ENCODING, HeaderValue::from_static(other_encoding));
        let err = decompress_body(
            &other_headers,
            Bytes::from_static(b"payload"),
            MAX_RESPONSE_BYTES,
            compression,
        )
        .unwrap_err();
        assert!(matches!(err, HttpError::ResponseCompression(_)));
    }
}

#[cfg(feature = "zstd")]
#[test]
fn decompress_zstd_enforces_window_log_max() {
    assert_eq!(compression::ZSTD_MAX_WINDOW_LOG, 23);
    let encode_with_window_log = |window_log: u32, payload: &[u8]| -> Bytes {
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        encoder.window_log(window_log).unwrap();
        encoder.write_all(payload).unwrap();
        Bytes::from(encoder.finish().unwrap())
    };

    let payload = b"bounded zstd window test payload";
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_ENCODING, HeaderValue::from_static("zstd"));

    let within_limit = encode_with_window_log(compression::ZSTD_MAX_WINDOW_LOG, payload);
    let decoded = decompress_body(
        &headers,
        within_limit,
        MAX_RESPONSE_BYTES,
        Compression::Zstd,
    )
    .unwrap();
    assert_eq!(decoded.as_ref(), payload);

    let exceeds_limit = encode_with_window_log(compression::ZSTD_MAX_WINDOW_LOG + 1, payload);
    let err = decompress_body(
        &headers,
        exceeds_limit,
        MAX_RESPONSE_BYTES,
        Compression::Zstd,
    )
    .unwrap_err();
    assert!(
        matches!(err, HttpError::ResponseCompression(_)),
        "expected ResponseCompression error for window_log={}, got {err:?}",
        compression::ZSTD_MAX_WINDOW_LOG + 1
    );

    let mut legacy = vec![0x27, 0xB5, 0x2F, 0xFD, 0x00, 0x88, 0x40, 0x00, 0x02];
    legacy.extend_from_slice(b"{}");
    legacy.extend_from_slice(&[0xC0, 0x00, 0x00]);
    let err = decompress_body(
        &headers,
        Bytes::from(legacy.clone()),
        MAX_RESPONSE_BYTES,
        Compression::Zstd,
    )
    .unwrap_err();
    assert!(
        matches!(err, HttpError::ResponseCompression(_)),
        "expected ResponseCompression error for legacy zstd frame, got {err:?}"
    );

    let mut legacy_after_modern = zstd::bulk::compress(b"", 1).unwrap();
    legacy_after_modern.extend_from_slice(&legacy);
    let err = decompress_body(
        &headers,
        Bytes::from(legacy_after_modern),
        MAX_RESPONSE_BYTES,
        Compression::Zstd,
    )
    .unwrap_err();
    assert!(
        matches!(err, HttpError::ResponseCompression(_)),
        "expected ResponseCompression error for concatenated legacy zstd frame, got {err:?}"
    );
}

// spec: r1 C13d
#[test]
fn effective_receive_windows_auto_scale_unset_connection_window() {
    const MIB: u32 = 1024 * 1024;

    // Defaults stay 4 MiB stream / 256 MiB connection.
    assert_eq!(
        effective_receive_windows(Http2Config::new()),
        (4 * MIB, 256 * MIB)
    );

    // Raising max_concurrent_requests without setting connection_receive_window scales up.
    let cfg = Http2Config::new().with_max_concurrent_requests(100);
    assert_eq!(effective_receive_windows(cfg), (4 * MIB, 400 * MIB));

    // Raising stream_receive_window without setting connection_receive_window scales up.
    let cfg = Http2Config::new().with_stream_receive_window(16 * MIB);
    assert_eq!(effective_receive_windows(cfg), (16 * MIB, 800 * MIB));

    // Scaling clamps to HTTP/2's 2^31 - 1 ceiling without overflowing; when
    // max_concurrent_requests is unset, default per-connection concurrency auto-fits to keep
    // windows isolated (`C13d`).
    let cfg = Http2Config::new().with_stream_receive_window(64 * MIB);
    assert_eq!(
        effective_receive_windows(cfg),
        (64 * MIB, Http2Config::MAX_RECEIVE_WINDOW)
    );
    assert_eq!(effective_max_concurrent_requests(cfg), 31);

    // Explicit connection_receive_window validated per C13d is honored verbatim.
    let cfg = Http2Config::new()
        .with_max_concurrent_requests(16)
        .with_connection_receive_window(64 * MIB);
    assert_eq!(effective_receive_windows(cfg), (4 * MIB, 64 * MIB));
    assert_eq!(effective_max_concurrent_requests(cfg), 16);
}

// spec: r1 C13a
#[tokio::test]
async fn pool_spills_over_when_peer_advertises_lower_max_concurrent_streams() {
    let mut connector = DuplexH2Connector::new();
    connector.max_concurrent_streams = Some(1);
    let pool = Arc::new(test_pool_with(
        connector.clone(),
        Http2Config::new().with_max_concurrent_requests(50),
    ));

    // Complete one fast request so the first connection processes the server's initial
    // SETTINGS(MAX_CONCURRENT_STREAMS = 1) frame.
    let warmup = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(
        pool.execute_unary(warmup).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(connector.dials.load(Ordering::SeqCst), 1);

    // Wait until the connection driver publishes peer_max_streams == 1.
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let observed = {
                let hosts = pool.inner.hosts.read().unwrap();
                hosts
                    .get(TEST_ORIGIN)
                    .and_then(|conns| conns.first().and_then(PooledConnection::peer_max_streams))
            };
            if observed == Some(1) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("connection driver should observe peer SETTINGS_MAX_CONCURRENT_STREAMS=1");

    // Occupy the single stream on connection 1 with a stalled request.
    let stalled_pool = pool.clone();
    let stalled_task = tokio::spawn(async move {
        let req = RequestBuilder::get("http://localhost:8080/stall-headers".parse().unwrap())
            .build()
            .unwrap();
        let _ = stalled_pool.execute_unary(req).await;
    });
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let active = {
                let hosts = pool.inner.hosts.read().unwrap();
                hosts.get(TEST_ORIGIN).and_then(|conns| {
                    conns
                        .first()
                        .map(|c| c.shared.permits.lock().unwrap().active_requests)
                })
            };
            if active == Some(1) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stalled request should occupy connection 1");

    // A second concurrent request must spill over to a 2nd connection and succeed immediately.
    let req2 = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let resp2 = pool.execute_unary(req2).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(connector.dials.load(Ordering::SeqCst), 2);

    stalled_task.abort();
    pool.close();
}

#[tokio::test]
async fn connection_specific_headers_are_stripped_and_do_not_retire_pool() {
    let mut raw_headers = HeaderMap::new();
    raw_headers.insert(
        CONNECTION,
        HeaderValue::from_static("keep-alive, x-hop-only"),
    );
    raw_headers.insert("x-hop-only", HeaderValue::from_static("drop-me"));
    raw_headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
    raw_headers.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
    raw_headers.insert(TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    raw_headers.insert(UPGRADE, HeaderValue::from_static("h2c"));
    raw_headers.insert(TE, HeaderValue::from_static("gzip"));
    raw_headers.insert("x-keep", HeaderValue::from_static("yes"));

    let built = build_http_request(
        Method::GET,
        &"http://localhost:8080/test".parse().unwrap(),
        raw_headers,
        None,
    )
    .unwrap();
    assert!(!built.headers().contains_key(CONNECTION));
    assert!(!built.headers().contains_key("x-hop-only"));
    assert!(!built.headers().contains_key("keep-alive"));
    assert!(!built.headers().contains_key("proxy-connection"));
    assert!(!built.headers().contains_key(TRANSFER_ENCODING));
    assert!(!built.headers().contains_key(UPGRADE));
    assert!(!built.headers().contains_key(TE));
    assert_eq!(built.headers()["x-keep"], "yes");

    // `TE: trailers` is permitted by RFC 9113 §8.2.2 and preserved.
    let mut te_trailers = HeaderMap::new();
    te_trailers.insert(TE, HeaderValue::from_static("trailers"));
    let built_te = build_http_request(
        Method::GET,
        &"http://localhost:8080/test".parse().unwrap(),
        te_trailers,
        None,
    )
    .unwrap();
    assert_eq!(built_te.headers()[TE], "trailers");

    // Executing a request carrying `Connection: keep-alive` succeeds over HTTP/2 and reuses
    // the pooled connection on subsequent requests.
    let connector = DuplexH2Connector::new();
    let pool = test_pool_with(connector.clone(), Http2Config::new());
    for _ in 0..2 {
        let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
            .header(CONNECTION, "keep-alive")
            .build()
            .unwrap();
        assert_eq!(
            pool.execute_unary(req).await.unwrap().status(),
            StatusCode::OK
        );
    }
    assert_eq!(connector.dials.load(Ordering::SeqCst), 1);
    pool.close();
}

#[test]
fn connecting_entry_is_not_live_after_dial_sender_dropped() {
    let (tx, rx) = watch::channel(DialOutcome::Pending);
    let (pooled, _permit) = PooledConnection::new_connecting(ConnectionId::next(), 10, rx);
    assert!(pooled.is_live());
    drop(tx);
    assert!(!pooled.is_live());
}

#[tokio::test]
async fn large_request_timeout_does_not_panic_and_evicts_multiple_stale_connections() {
    // 1. `Duration::MAX` request_timeout must not panic on `Instant::now() + d`.
    let connector = DuplexH2Connector::new();
    let pool = test_pool_with(connector.clone(), Http2Config::new());
    let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
        .timeout(Duration::MAX)
        .build()
        .unwrap();
    let resp = pool.execute_unary(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    pool.close();

    // 2. When multiple idle pooled connections die on the server side, the pool evicts all of them
    //    and dials a fresh healthy connection for the next request.
    let connector = DuplexH2Connector::new();
    let pool = test_pool_with(
        connector.clone(),
        Http2Config::new().with_max_concurrent_requests(1),
    );

    let (id1, p1) = checkout_permit(&pool, TEST_ORIGIN).await;
    let (id2, p2) = checkout_permit(&pool, TEST_ORIGIN).await;
    assert_ne!(id1, id2);
    drop(p1);
    drop(p2);
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 2);
    connector.wait_active_connections(2).await;

    connector.abort_servers();
    connector.wait_active_connections(0).await;
    while host_connection_count(&pool, TEST_ORIGIN) > 0 {
        tokio::task::yield_now().await;
    }

    let req = RequestBuilder::get("http://localhost:8080/test".parse().unwrap())
        .build()
        .unwrap();
    let resp = pool.execute_unary(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(connector.dials.load(Ordering::SeqCst), 3);
    pool.close();
}

#[test]
fn with_origin_key_and_uri_helpers_preserve_normalization() {
    let cases = [
        ("https://Example.COM:443/v1/x", "https://example.com"),
        ("HTTP://Example.COM:80/v1/x", "http://example.com"),
        ("https://Example.COM:8443/v1/x", "https://example.com:8443"),
        ("http://[::1]:8080/v1/x", "http://[::1]:8080"),
        ("https://[::1]:443/v1/x", "https://[::1]"),
    ];
    for (raw, expected) in cases {
        let uri: Uri = raw.parse().unwrap();
        let got = with_origin_key(&uri, str::to_owned);
        assert_eq!(got, expected);
    }

    // Long hostnames exceeding the 256-byte stack fast path fall back cleanly to String.
    let long_host = "a".repeat(260);
    let long_uri: Uri = format!("https://{long_host}:9000/v1/x").parse().unwrap();
    assert_eq!(
        with_origin_key(&long_uri, str::to_owned),
        format!("https://{long_host}:9000")
    );

    let base: Uri = "https://example.com:8443".parse().unwrap();
    assert_eq!(
        uri_with_path(&base, "/v1/streams"),
        "https://example.com:8443/v1/streams"
    );
    assert_eq!(
        uri_with_path(&base, "v1/streams"),
        "https://example.com:8443/v1/streams"
    );
    assert_eq!(
        uri_with_path(&base, "//v1/streams"),
        "https://example.com:8443/v1/streams"
    );
    let with_q1 = uri_with_query(&uri_with_path(&base, "/v1/streams"), "a=1").unwrap();
    assert_eq!(with_q1, "https://example.com:8443/v1/streams?a=1");
    let with_q2 = uri_with_query(&with_q1, "b=2").unwrap();
    assert_eq!(with_q2, "https://example.com:8443/v1/streams?a=1&b=2");
    assert_eq!(
        uri_with_path(
            &"https://example.com".parse().unwrap(),
            crate::api::token_path(&"a/b?c d".parse().unwrap()),
        ),
        "https://example.com/v1/access-tokens/a%2Fb%3Fc%20d"
    );
    #[derive(serde::Serialize)]
    struct Params<'a> {
        prefix: &'a str,
    }
    let req = RequestBuilder::get("https://example.com/v1/streams?limit=1".parse().unwrap())
        .query(&Params { prefix: "a/b c" })
        .build()
        .unwrap();
    assert_eq!(
        req.uri,
        "https://example.com/v1/streams?limit=1&prefix=a%2Fb+c"
    );
}

// spec: r1 C12
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pool_close_fails_inflight_unary_with_closed_and_tears_down_connection() {
    let connector = DuplexH2Connector::new();
    let pool = Arc::new(test_pool_with(connector.clone(), Http2Config::new()));

    let req = RequestBuilder::post("http://localhost:8080/stall-headers".parse().unwrap())
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap();
    let call = tokio::spawn({
        let pool = pool.clone();
        async move { pool.execute_unary(req).await }
    });
    connector.wait_active_connections(1).await;

    pool.close();

    let res = tokio::time::timeout(Duration::from_secs(2), call)
        .await
        .expect("in-flight unary call must settle on Pool::close")
        .unwrap();
    assert!(
        matches!(res, Err(HttpError::Closed)),
        "expected HttpError::Closed, got {:?}",
        res.err()
    );
    tokio::time::timeout(Duration::from_secs(2), connector.wait_active_connections(0))
        .await
        .expect("Pool::close must tear down pooled connection");
}

// spec: r1 C13c
#[tokio::test(start_paused = true)]
async fn checkout_does_not_revive_connection_past_idle_timeout() {
    let (_tx, rx) = watch::channel(DialOutcome::Pending);
    let (pooled, permit) = PooledConnection::new_connecting(ConnectionId::next(), 10, rx);
    drop(permit); // becomes idle at t = 0

    tokio::time::advance(IDLE_TIMEOUT + Duration::from_secs(1)).await;

    assert!(
        pooled.try_acquire_permit().is_none(),
        "expired idle connection must not be revived before drive_connection ticks"
    );
    assert!(pooled.shared.permits.lock().unwrap().retired);
}

// spec: r1 T7b
#[tokio::test]
async fn zero_peer_stream_cap_times_out_within_request_timeout() {
    let mut connector = DuplexH2Connector::new();
    connector.max_concurrent_streams = Some(0);
    let pool = test_pool_with(
        connector,
        Http2Config::new().with_max_concurrent_requests(1),
    );
    // Dial the connection and wait until `Connection` observes the peer's
    // `SETTINGS_MAX_CONCURRENT_STREAMS = 0` frame before issuing the request.
    let (_id, permit) = checkout_permit(&pool, TEST_ORIGIN).await;
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let observed = {
                let hosts = pool.inner.hosts.read().unwrap();
                hosts
                    .get(TEST_ORIGIN)
                    .and_then(|conns| conns.first().and_then(PooledConnection::peer_max_streams))
            };
            if observed == Some(0) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("peer SETTINGS_MAX_CONCURRENT_STREAMS = 0 must propagate");
    drop(permit);

    let req = RequestBuilder::get(
        format!("{TEST_ORIGIN}/v1/streams/s/records/tail")
            .parse()
            .unwrap(),
    )
    .timeout(Duration::from_millis(80))
    .build()
    .unwrap();

    let err = tokio::time::timeout(Duration::from_secs(2), pool.execute_unary(req))
        .await
        .expect("T7b: stalled zero-stream-cap send must be bounded by request_timeout")
        .err()
        .expect("T7b: expected timeout error");
    assert!(
        matches!(err, HttpError::Timeout),
        "T7b: expected HttpError::Timeout when peer advertises 0 streams, got {err:?}"
    );
    assert_eq!(
        host_connection_count(&pool, TEST_ORIGIN),
        0,
        "T7b: timed-out connection must be retired from the pool"
    );
}

// spec: r1 C13b
#[tokio::test(start_paused = true)]
async fn keep_alive_window_starts_after_slow_dial() {
    let dial_delay = KEEP_ALIVE_INTERVAL + Duration::from_secs(5);
    let dial_started = Arc::new(Notify::new());
    let dial_finished = Arc::new(Notify::new());
    let held_server_ios = Arc::new(Mutex::new(Vec::<DuplexStream>::new()));
    let pool = Pool::new(
        {
            let dial_started = dial_started.clone();
            let dial_finished = dial_finished.clone();
            move |_| {
                let dial_started = dial_started.clone();
                let dial_finished = dial_finished.clone();
                let held = held_server_ios.clone();
                async move {
                    dial_started.notify_one();
                    tokio::time::sleep(dial_delay).await;
                    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                    // Hold `server_io` open without sending any bytes (silent blackhole peer).
                    held.lock().unwrap().push(server_io);
                    dial_finished.notify_one();
                    Ok::<_, std::io::Error>(client_io)
                }
            }
        },
        dial_delay + Duration::from_secs(5),
        Http2Config::new(),
        Compression::None,
        CancellationToken::new(),
    );
    let req = RequestBuilder::get(format!("{TEST_ORIGIN}/stall").parse().unwrap())
        .build()
        .unwrap();
    let req_task = tokio::spawn(async move { pool.execute_unary(req).await });

    // Synchronize on dial start BEFORE advancing paused time so the 25 s sleep starts at t=0.
    dial_started.notified().await;
    tokio::time::advance(dial_delay).await;
    dial_finished.notified().await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    // 15 s after handshake (40 s after dial start), the connection must still be alive.
    // Without anchoring keep-alive at handshake completion, the 25 s dial already exhausted the
    // 20 s interval so PING fires at t=25 s and PONG times out at t=35 s.
    tokio::time::advance(Duration::from_secs(15)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !req_task.is_finished(),
        "C13b: dial time must not be charged against the first keep-alive PING window"
    );

    // At 20 s after handshake, the PING fires and arms the 10 s PONG timeout; at 29 s it must
    // still be waiting for PONG.
    tokio::time::advance(Duration::from_secs(5)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(9)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !req_task.is_finished(),
        "C13b: keep-alive PONG timeout must not fire before 10 s after PING"
    );

    // Advancing 2 s more crosses the 10 s PONG deadline -> silent peer times out immediately
    // without requiring any further virtual-time auto-advance.
    tokio::time::advance(Duration::from_secs(2)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        req_task.is_finished(),
        "C13b: silent peer must time out within 30 s after handshake completion"
    );
    let err = req_task
        .await
        .unwrap()
        .err()
        .expect("C13b: silent peer must fail after post-handshake keep-alive timeout");
    assert!(
        matches!(err, HttpError::Transport(_)),
        "expected Transport error after keep-alive timeout, got {err:?}"
    );
}

// spec: r1 C13b
#[tokio::test(start_paused = true)]
async fn idle_to_active_reuse_does_not_postpone_keep_alive_ping() {
    // Test idle-connection keep-alive cases:
    // 1. Reused after 15 s idle (< 20 s): reuses the warm connection; PING fires 5 s later (20 s
    //    after last read) and times out 10 s after that (15 s after reuse).
    // 2. Idle for 30 s (> 20 s + 10 s): keep-alive probes while idle and evicts the dead connection
    //    by 30 s, so the next request dials a fresh connection instead of stalling.
    // 3. Reuse between the PING (20 s) and PONG timeout (30 s) deadlines while a frozen peer is
    //    unacknowledged: checkout skips the probing connection and dials a fresh one instead of
    //    handing a new request to a connection about to time out.
    // 4. Healthy peer ACKs the idle PING with PONG: connection remains live and is reused once the
    //    probe completes.
    let make_pool = |dials: Arc<AtomicUsize>,
                     freeze: Arc<Notify>,
                     frozen: Arc<Notify>,
                     shutdown: CancellationToken| {
        Arc::new(Pool::new(
            move |_| {
                let dial_num = dials.fetch_add(1, Ordering::SeqCst) + 1;
                let freeze = freeze.clone();
                let frozen = frozen.clone();
                let shutdown = shutdown.clone();
                async move {
                    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        let Ok(mut conn) = h2::server::handshake(server_io).await else {
                            return;
                        };
                        let freeze_notified = freeze.notified();
                        tokio::pin!(freeze_notified);
                        loop {
                            tokio::select! {
                                biased;
                                _ = shutdown.cancelled() => break,
                                _ = &mut freeze_notified, if dial_num == 1 => {
                                    // Hold `conn` (and its `DuplexStream`) open without
                                    // polling so connection #1 acts as a silent blackhole.
                                    frozen.notify_one();
                                    shutdown.cancelled().await;
                                    break;
                                }
                                next = conn.accept() => {
                                    let Some(Ok((_req, mut respond))) = next else {
                                        break;
                                    };
                                    let _ = respond.send_response(
                                        http::Response::builder()
                                            .status(200)
                                            .body(())
                                            .unwrap(),
                                        true,
                                    );
                                }
                            }
                        }
                    });
                    Ok::<_, std::io::Error>(client_io)
                }
            },
            Duration::from_secs(5),
            Http2Config::new(),
            Compression::None,
            CancellationToken::new(),
        ))
    };

    // Case 1: reused after 15 s idle (< 20 s).
    let dials = Arc::new(AtomicUsize::new(0));
    let freeze = Arc::new(Notify::new());
    let frozen = Arc::new(Notify::new());
    let server_shutdown = CancellationToken::new();
    let pool = make_pool(
        dials.clone(),
        freeze.clone(),
        frozen.clone(),
        server_shutdown.clone(),
    );

    let req1 = RequestBuilder::get(format!("{TEST_ORIGIN}/ok").parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(
        pool.execute_unary(req1).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    freeze.notify_one();
    frozen.notified().await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    tokio::time::advance(Duration::from_secs(15)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    let req2 = RequestBuilder::get(format!("{TEST_ORIGIN}/stall").parse().unwrap())
        .build()
        .unwrap();
    let req2_task = tokio::spawn({
        let pool = pool.clone();
        async move { pool.execute_unary(req2).await }
    });
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        dials.load(Ordering::SeqCst),
        1,
        "C13b: second request must reuse the warm pooled connection"
    );

    tokio::time::advance(Duration::from_secs(5)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(9)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        !req2_task.is_finished(),
        "C13b: PONG timeout must not fire before 10 s after PING"
    );

    tokio::time::advance(Duration::from_secs(2)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert!(
        req2_task.is_finished(),
        "C13b: idle-to-active reuse must not postpone keep-alive PING"
    );
    let err = req2_task
        .await
        .unwrap()
        .err()
        .expect("C13b: blackholed reused connection must fail after PING timeout");
    assert!(
        matches!(err, HttpError::Transport(_)),
        "expected Transport error after keep-alive timeout, got {err:?}"
    );
    pool.close();
    server_shutdown.cancel();

    // Case 2: blackholed idle connection is detected and evicted within 30 s while idle.
    let dials = Arc::new(AtomicUsize::new(0));
    let freeze = Arc::new(Notify::new());
    let frozen = Arc::new(Notify::new());
    let server_shutdown = CancellationToken::new();
    let pool = make_pool(
        dials.clone(),
        freeze.clone(),
        frozen.clone(),
        server_shutdown.clone(),
    );

    let req1 = RequestBuilder::get(format!("{TEST_ORIGIN}/ok").parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(
        pool.execute_unary(req1).await.unwrap().status(),
        StatusCode::OK
    );
    freeze.notify_one();
    frozen.notified().await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    // Advance past the 20 s PING interval so the probe fires, then past the 10 s PONG timeout.
    tokio::time::advance(KEEP_ALIVE_INTERVAL).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(KEEP_ALIVE_TIMEOUT + Duration::from_secs(1)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        host_connection_count(&pool, TEST_ORIGIN),
        0,
        "C13b: dead idle connection must be evicted after keep-alive timeout"
    );

    let req2 = RequestBuilder::get(format!("{TEST_ORIGIN}/ok").parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(
        pool.execute_unary(req2).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    pool.close();
    server_shutdown.cancel();

    // Case 3: request arriving between the 20 s PING and 30 s PONG timeout skips the probing
    // connection and succeeds on a fresh connection, while the dead connection is still evicted at
    // 30 s.
    let dials = Arc::new(AtomicUsize::new(0));
    let freeze = Arc::new(Notify::new());
    let frozen = Arc::new(Notify::new());
    let server_shutdown = CancellationToken::new();
    let pool = make_pool(
        dials.clone(),
        freeze.clone(),
        frozen.clone(),
        server_shutdown.clone(),
    );

    let req1 = RequestBuilder::get(format!("{TEST_ORIGIN}/ok").parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(
        pool.execute_unary(req1).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    freeze.notify_one();
    frozen.notified().await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }

    // Advance past the 20 s PING trigger, then 5 s into the 10 s PONG timeout window.
    tokio::time::advance(KEEP_ALIVE_INTERVAL).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(KEEP_ALIVE_TIMEOUT / 2).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        host_connection_count(&pool, TEST_ORIGIN),
        1,
        "probing connection should remain in pool until PONG timeout expires"
    );

    let req2 = RequestBuilder::get(format!("{TEST_ORIGIN}/ok").parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(
        pool.execute_unary(req2).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        dials.load(Ordering::SeqCst),
        2,
        "checkout must skip a connection with an in-flight keep-alive PING"
    );
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 2);

    // Once the remaining PONG timeout elapses, the frozen connection is evicted while the healthy
    // replacement stays pooled.
    tokio::time::advance(KEEP_ALIVE_TIMEOUT / 2 + Duration::from_secs(1)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);
    pool.close();
    server_shutdown.cancel();

    // Case 4: healthy peer ACKs the idle PING; once PONG clears the probe flag, checkout reuses
    // the warm connection without redialing.
    let dials = Arc::new(AtomicUsize::new(0));
    let freeze = Arc::new(Notify::new());
    let frozen = Arc::new(Notify::new());
    let server_shutdown = CancellationToken::new();
    let pool = make_pool(
        dials.clone(),
        freeze.clone(),
        frozen.clone(),
        server_shutdown.clone(),
    );

    let req1 = RequestBuilder::get(format!("{TEST_ORIGIN}/ok").parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(
        pool.execute_unary(req1).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    tokio::time::advance(KEEP_ALIVE_INTERVAL + Duration::from_secs(1)).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
    assert_eq!(host_connection_count(&pool, TEST_ORIGIN), 1);

    let req2 = RequestBuilder::get(format!("{TEST_ORIGIN}/ok").parse().unwrap())
        .build()
        .unwrap();
    assert_eq!(
        pool.execute_unary(req2).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(
        dials.load(Ordering::SeqCst),
        1,
        "healthy connection must remain reusable after idle PING receives PONG"
    );
    pool.close();
    server_shutdown.cancel();
}

#[cfg(feature = "rustls-aws-lc-rs")]
fn test_rustls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

#[cfg(feature = "rustls-aws-lc-rs")]
#[test]
fn tls_config_validation_and_connector_initialization() {
    let explicit = test_rustls_crypto_provider();
    let process = test_rustls_crypto_provider();
    let feature = test_rustls_crypto_provider();

    // Provider resolution precedence: explicit > process-global default > feature fallback.
    let chosen = resolve_sdk_crypto_provider_with(
        Some(Arc::clone(&explicit)),
        Some(Arc::clone(&process)),
        Some(Arc::clone(&feature)),
    )
    .unwrap();
    assert!(Arc::ptr_eq(&chosen, &explicit));
    let chosen = resolve_sdk_crypto_provider_with(
        None,
        Some(Arc::clone(&process)),
        Some(Arc::clone(&feature)),
    )
    .unwrap();
    assert!(Arc::ptr_eq(&chosen, &process));
    let chosen = resolve_sdk_crypto_provider_with(None, None, Some(Arc::clone(&feature))).unwrap();
    assert!(Arc::ptr_eq(&chosen, &feature));
    assert!(
        resolve_sdk_crypto_provider_with(None, None, None)
            .unwrap_err()
            .to_string()
            .contains("TlsConfig::with_crypto_provider")
    );

    let empty_tls = TlsConfig::new()
        .with_crypto_provider(explicit.clone())
        .with_root_cert_store(rustls::RootCertStore::empty());
    assert!(empty_tls.validate().is_err());
    let err = tls_connector(&empty_tls).err().unwrap();
    assert!(err.to_string().contains("must not be empty"));

    let insecure_tls = TlsConfig::new()
        .with_insecure_skip_cert_verification(true)
        .with_crypto_provider(explicit);
    assert!(tls_connector(&insecure_tls).is_ok());

    let timeout = Duration::from_millis(1234);
    assert_eq!(dial_config(timeout).pacing_budget(), timeout);
}

#[cfg(not(feature = "rustls-aws-lc-rs"))]
#[test]
fn tls_connector_errors_when_sdk_has_no_crypto_provider_feature() {
    let err = tls_connector(&TlsConfig::new()).err().unwrap();
    assert!(
        err.to_string().contains("TlsConfig::with_crypto_provider"),
        "unexpected error: {err}"
    );
}

#[cfg(all(
    feature = "rustls-aws-lc-rs",
    not(feature = "rustls-native-roots"),
    not(feature = "rustls-webpki-roots"),
))]
#[test]
fn tls_connector_errors_when_sdk_has_no_root_cert_features() {
    let err = tls_connector(&TlsConfig::new()).err().unwrap();
    assert!(
        err.to_string().contains("no TLS root certificates"),
        "unexpected error: {err}"
    );
}

#[cfg(feature = "rustls-aws-lc-rs")]
#[tokio::test]
async fn s2_new_executes_https_h2_request_end_to_end() {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let mut leaf_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_issuer).unwrap();

    let provider = test_rustls_crypto_provider();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        leaf_key.serialize_der(),
    ));
    let mut server_config = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf_cert.der().clone()], key)
        .unwrap();
    server_config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            let mut h2 = s2_h2::h2::server::handshake(tls).await.unwrap();
            let (req, mut respond) = h2.accept().await.unwrap().unwrap();
            assert_eq!(req.method(), http::Method::GET);
            assert_eq!(req.uri().path(), "/v1/basins");
            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(())
                .unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            send.send_data(
                bytes::Bytes::from_static(br#"{"basins":[],"has_more":false}"#),
                true,
            )
            .unwrap();
            while let Some(Ok(_)) = h2.accept().await {}
        }
    });

    // 1. Verified HTTPS with custom root CA store.
    let mut store = rustls::RootCertStore::empty();
    store.add(ca_cert.der().clone()).unwrap();
    let config = crate::S2Config::new("test-token")
        .with_endpoints(crate::S2Endpoints::single(format!("https://{addr}")).unwrap())
        .with_tls(
            TlsConfig::new()
                .with_crypto_provider(provider.clone())
                .with_root_cert_store(store),
        );
    let s2 = crate::S2::new(config).unwrap();
    let page = s2
        .list_basins(crate::types::ListBasinsInput::new())
        .await
        .unwrap();
    assert!(page.values.is_empty());
    assert!(!page.has_more);
    s2.close();

    // 2. `insecure_skip_cert_verification(true)` connects without installing the test CA.
    let insecure_config = crate::S2Config::new("test-token")
        .with_endpoints(crate::S2Endpoints::single(format!("https://{addr}")).unwrap())
        .with_tls(
            TlsConfig::new()
                .with_crypto_provider(provider)
                .with_insecure_skip_cert_verification(true),
        );
    let insecure_s2 = crate::S2::new(insecure_config).unwrap();
    let page = insecure_s2
        .list_basins(crate::types::ListBasinsInput::new())
        .await
        .unwrap();
    assert!(page.values.is_empty());
    insecure_s2.close();

    server.await.unwrap();
}

// spec: r1 E3, T2c
#[tokio::test]
async fn unary_append_no_side_effects_retries_unprocessed_goaway_only_above_last_stream_id() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn run_case(last_stream_id: u32) -> (Result<u64, crate::error::AppendError>, usize) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn({
            let connections = Arc::clone(&connections);
            async move {
                // Connection 1: read stream 1 HEADERS + DATA(END_STREAM), then send
                // GOAWAY(last_stream_id, NO_ERROR) and close socket.
                let (mut sock1, _) = listener.accept().await.unwrap();
                connections.fetch_add(1, Ordering::SeqCst);
                sock1
                    .write_all(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0])
                    .await
                    .unwrap();
                let mut preface = [0u8; 24];
                sock1.read_exact(&mut preface).await.unwrap();

                let mut hdr = [0u8; 9];
                loop {
                    sock1.read_exact(&mut hdr).await.unwrap();
                    let len = u32::from_be_bytes([0, hdr[0], hdr[1], hdr[2]]) as usize;
                    let frame_type = hdr[3];
                    let flags = hdr[4];
                    let mut payload = vec![0u8; len];
                    if len > 0 {
                        sock1.read_exact(&mut payload).await.unwrap();
                    }
                    if frame_type == 0x04 && flags & 0x01 == 0 {
                        sock1
                            .write_all(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0])
                            .await
                            .unwrap();
                    } else if frame_type == 0x00 && flags & 0x01 != 0 {
                        break;
                    }
                }
                let mut goaway = vec![0, 0, 8, 0x07, 0x00, 0, 0, 0, 0];
                goaway.extend_from_slice(&last_stream_id.to_be_bytes());
                goaway.extend_from_slice(&0u32.to_be_bytes()); // NO_ERROR
                sock1.write_all(&goaway).await.unwrap();
                sock1.flush().await.unwrap();
                drop(sock1);

                // Connection 2 (only expected when `last_stream_id == 0` triggers a retry).
                if let Ok(Ok((sock2, _))) =
                    tokio::time::timeout(Duration::from_millis(250), listener.accept()).await
                {
                    connections.fetch_add(1, Ordering::SeqCst);
                    let mut h2 = s2_h2::h2::server::handshake(sock2).await.unwrap();
                    let mut tasks = Vec::new();
                    while let Some(Ok((req, mut respond))) = h2.accept().await {
                        tasks.push(tokio::spawn(async move {
                            let _ =
                                s2_h2::stream::collect_bounded(req.into_body(), 1024 * 1024).await;
                            let ack = s2_api::v1::stream::proto::AppendAck {
                                start: Some(s2_api::v1::stream::proto::StreamPosition {
                                    seq_num: 0,
                                    timestamp: 1,
                                }),
                                end: Some(s2_api::v1::stream::proto::StreamPosition {
                                    seq_num: 1,
                                    timestamp: 1,
                                }),
                                tail: Some(s2_api::v1::stream::proto::StreamPosition {
                                    seq_num: 1,
                                    timestamp: 1,
                                }),
                            };
                            let resp = http::Response::builder()
                                .status(StatusCode::OK)
                                .header(http::header::CONTENT_TYPE, "application/protobuf")
                                .body(())
                                .unwrap();
                            let mut send = respond.send_response(resp, false).unwrap();
                            send.send_data(Bytes::from(prost::Message::encode_to_vec(&ack)), true)
                                .unwrap();
                        }));
                    }
                    for task in tasks {
                        task.await.unwrap();
                    }
                }
            }
        });

        let config = crate::S2Config::new("test-token")
            .with_endpoints(crate::S2Endpoints::single(format!("http://{addr}")).unwrap())
            .with_retry(
                crate::types::RetryConfig::new()
                    .with_max_attempts(2)
                    .with_min_base_delay(Duration::from_millis(1))
                    .with_max_base_delay(Duration::from_millis(1))
                    .with_append_retry_policy(crate::types::AppendRetryPolicy::NoSideEffects),
            );
        let s2 = crate::S2::new(config).unwrap();
        let stream = s2
            .basin("test-basin".parse().unwrap())
            .stream("test-stream".parse().unwrap());
        let res = stream
            .append(crate::types::AppendRecord::new("hello"))
            .await
            .map(|ack| ack.end.seq_num);
        s2.close();
        server.await.unwrap();
        (res, connections.load(Ordering::SeqCst))
    }

    // Stream 1 > last_stream_id (0): server guaranteed stream 1 was unprocessed -> retried and
    // succeeds on attempt 2 under `NoSideEffects`.
    let (res_unprocessed, conns_unprocessed) = run_case(0).await;
    assert_eq!(res_unprocessed.unwrap(), 1);
    assert_eq!(conns_unprocessed, 2);

    // Stream 1 <= last_stream_id (1): server may have processed stream 1 -> fails as indefinite
    // on attempt 1 with no retry under `NoSideEffects`.
    let (res_processed, conns_processed) = run_case(1).await;
    let err = res_processed.unwrap_err();
    assert!(!err.has_no_side_effects(), "got: {err:?}");
    assert_eq!(conns_processed, 1);
}
