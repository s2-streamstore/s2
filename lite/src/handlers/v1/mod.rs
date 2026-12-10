use axum::{
    http::{StatusCode, Uri},
    response::{IntoResponse, Response},
};

use crate::backend::Backend;

pub mod access_tokens;
pub mod basins;
mod error;
pub mod locations;
pub mod metrics;
pub mod network_policies;
pub mod paths;
pub mod records;
pub mod streams;

const MAX_UNARY_READ_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

pub fn router() -> axum::Router<Backend> {
    axum::Router::new()
        .merge(basins::router())
        .merge(streams::router())
        .merge(records::router())
        .merge(locations::router())
        .merge(access_tokens::router())
        .merge(network_policies::router())
        .merge(metrics::router())
        .route_layer((
            s2_api::compression::response_compression_layer(),
            s2_api::compression::request_decompression_layer(),
        ))
        .fallback(unmatched_route)
}

async fn unmatched_route(uri: Uri) -> Response {
    if uri
        .path()
        .strip_prefix("/streams/")
        .is_some_and(|path| path.contains('/'))
    {
        (
            StatusCode::NOT_FOUND,
            "No matching stream route. If the stream name contains '/', percent-encode it as '%2F'.",
        )
            .into_response()
    } else {
        StatusCode::NOT_FOUND.into_response()
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use bytesize::ByteSize;
    use rstest::rstest;
    use s2_api::compression::{ZSTD_MAX_WINDOW_LOG, gzip_if_smaller, zstd_if_smaller};
    use slatedb::{Db, config::Settings, object_store::memory::InMemory};
    use tower::ServiceExt as _;
    use uuid::Uuid;

    use crate::{backend::Backend, handlers};

    async fn setup_app() -> axum::Router {
        let object_store = Arc::new(InMemory::new());
        let db_path = format!("/tmp/v1-decompression-test-{}", Uuid::new_v4());
        let db = Db::builder(db_path, object_store)
            .with_settings(Settings {
                flush_interval: Some(Duration::from_millis(5)),
                ..Default::default()
            })
            .build()
            .await
            .expect("create in-memory db");
        handlers::router().with_state(Backend::new(db, ByteSize::mib(10)))
    }

    /// Build a minimal valid RFC 8878 zstd frame with unknown content size, explicit `window_log`,
    /// and a single raw block carrying `payload`.
    fn raw_zstd_frame(window_log: u32, payload: &[u8]) -> Vec<u8> {
        assert!((10..=30).contains(&window_log));
        assert!(payload.len() <= 0x1FFFF);
        let window_desc = ((window_log - 10) as u8) << 3;
        let block_header = ((payload.len() as u32) << 3) | 1; // last=1, type=Raw(0)
        let mut frame = Vec::with_capacity(9 + payload.len());
        frame.extend_from_slice(&[0x28, 0xB5, 0x2F, 0xFD]);
        frame.push(0x00); // FHD: single_segment=0, unknown content size
        frame.push(window_desc);
        frame.extend_from_slice(&block_header.to_le_bytes()[..3]);
        frame.extend_from_slice(payload);
        frame
    }

    async fn post_basin(
        app: &axum::Router,
        encoding: &str,
        body: impl Into<Body>,
    ) -> axum::response::Response {
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/basins")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CONTENT_ENCODING, encoding)
                    .body(body.into())
                    .unwrap(),
            )
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn v1_router_decompresses_gzip_and_zstd_requests() {
        let app = setup_app().await;

        // Pad JSON with whitespace so gzip_if_smaller / zstd_if_smaller shrink it.
        let gzip_json = format!(r#"{{"basin":"gzip-basin"{}}}"#, " ".repeat(128));
        let gzip_body = gzip_if_smaller(gzip_json.as_bytes(), &[])
            .unwrap()
            .expect("compressible json should gzip");
        assert_eq!(
            post_basin(&app, "gzip", gzip_body).await.status(),
            StatusCode::CREATED
        );

        let zstd_json = format!(r#"{{"basin":"zstd-basin"{}}}"#, " ".repeat(128));
        let zstd_body = zstd_if_smaller(zstd_json.as_bytes(), &[])
            .unwrap()
            .expect("compressible json should zstd-compress");
        assert_eq!(
            post_basin(&app, "zstd", zstd_body).await.status(),
            StatusCode::CREATED
        );
    }

    /// Build a minimal valid pre-1.0 (v0.7) zstd frame with unknown content size, explicit
    /// `window_log`, and a single raw block carrying `payload`.
    fn legacy_v07_zstd_frame(window_log: u32, payload: &[u8]) -> Vec<u8> {
        assert!((10..=30).contains(&window_log));
        assert!(payload.len() <= u16::MAX as usize);
        let len = payload.len() as u16;
        let mut frame = Vec::with_capacity(12 + payload.len());
        frame.extend_from_slice(&[0x27, 0xB5, 0x2F, 0xFD]);
        frame.push(0x00);
        frame.push(((window_log - 10) as u8) << 3);
        frame.extend_from_slice(&[0x40, (len >> 8) as u8, (len & 0xFF) as u8]);
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&[0xC0, 0x00, 0x00]);
        frame
    }

    #[tokio::test]
    async fn v1_router_enforces_zstd_window_log_limit() {
        let app = setup_app().await;

        let ok_frame = raw_zstd_frame(ZSTD_MAX_WINDOW_LOG, br#"{"basin":"window-ok"}"#);
        assert_eq!(
            post_basin(&app, "zstd", ok_frame).await.status(),
            StatusCode::CREATED
        );

        for window_log in [ZSTD_MAX_WINDOW_LOG + 1, 27] {
            let over_frame = raw_zstd_frame(window_log, br#"{"basin":"window-over"}"#);
            assert_eq!(
                post_basin(&app, "zstd", over_frame).await.status(),
                StatusCode::BAD_REQUEST,
                "window_log={window_log} should be rejected"
            );
        }

        // Legacy pre-1.0 zstd frames must also be rejected even when zstd-sys legacy support is
        // enabled transitively in the binary.
        let legacy_frame = legacy_v07_zstd_frame(27, br#"{"basin":"legacy-v07"}"#);
        let mut legacy_after_modern = raw_zstd_frame(16, b"");
        legacy_after_modern.extend_from_slice(&legacy_frame);
        for (label, body) in [
            ("standalone v0.7", legacy_frame),
            ("concatenated v0.7", legacy_after_modern),
        ] {
            assert_eq!(
                post_basin(&app, "zstd", body).await.status(),
                StatusCode::BAD_REQUEST,
                "{label} legacy frame should be rejected"
            );
        }
    }

    #[tokio::test]
    async fn v1_router_enforces_body_limit_and_allows_empty_encoded_bodies() {
        let app = setup_app().await;

        // Bodyless GET requests ignore the body and still succeed when Content-Encoding is set.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/v1/basins")
                    .header(header::CONTENT_ENCODING, "zstd")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Optional-body routes (JsonOpt) still succeed with Content-Encoding and an empty body.
        for (basin, encoding) in [("empty-gzip", "gzip"), ("empty-zstd", "zstd")] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(format!("/v1/basins/{basin}"))
                        .header(header::CONTENT_ENCODING, encoding)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::CREATED,
                "empty {encoding} body on ensure route should succeed"
            );
        }

        // A small compressed payload expanding past Axum's 2 MiB default body limit is rejected.
        let big_json = format!(r#"{{"basin":"too-big"{}}}"#, " ".repeat(3 * 1024 * 1024));
        for (encoding, body) in [
            (
                "gzip",
                gzip_if_smaller(big_json.as_bytes(), &[]).unwrap().unwrap(),
            ),
            (
                "zstd",
                zstd_if_smaller(big_json.as_bytes(), &[]).unwrap().unwrap(),
            ),
        ] {
            assert_eq!(
                post_basin(&app, encoding, body).await.status(),
                StatusCode::BAD_REQUEST,
                "oversized {encoding} body should be rejected"
            );
        }
    }

    #[tokio::test]
    async fn v1_router_rejects_unsupported_and_s2s_content_encoding() {
        let app = setup_app().await;

        let resp = post_basin(&app, "br", "{}").await;
        assert_eq!(resp.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(resp.headers()[header::ACCEPT_ENCODING], "zstd,gzip");

        for encoding in ["zstd", "gzip"] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/streams/test/records")
                        .header("s2-basin", "test-basin")
                        .header(header::CONTENT_TYPE, "s2s/proto")
                        .header(header::CONTENT_ENCODING, encoding)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "s2s/proto with Content-Encoding: {encoding} should return 415"
            );
            assert_eq!(resp.headers()[header::ACCEPT_ENCODING], "identity");
        }
    }

    async fn send(app: &axum::Router, req: Request<Body>) -> axum::response::Response {
        app.clone().oneshot(req).await.unwrap()
    }

    async fn body_bytes(resp: axum::response::Response) -> bytes::Bytes {
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap()
    }

    #[rstest]
    #[case::config("GET", "/v1/streams/cdc/products")]
    #[case::read("GET", "/v1/streams/cdc/products/records?seq_num=0&wait=0")]
    #[case::append("POST", "/v1/streams/cdc/products/records")]
    #[case::tail("GET", "/v1/streams/cdc/products/records/tail")]
    #[tokio::test]
    async fn unmatched_stream_path_hints_at_encoding(#[case] method: &str, #[case] uri: &str) {
        let app = setup_app().await;
        let response = send(
            &app,
            Request::builder()
                .method(method)
                .uri(uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let body = body_bytes(response).await;
        let message = std::str::from_utf8(&body).unwrap();
        assert!(
            message.contains("%2F"),
            "response missing encoding hint: {message:?}"
        );
    }

    #[tokio::test]
    async fn encoded_stream_paths_keep_normal_routing() {
        let app = setup_app().await;
        let basin = "test-basin";
        create_basin_and_stream_with_record(
            &app,
            basin,
            "cdc%2Fproducts",
            bytes::Bytes::from_static(b"record"),
        )
        .await;

        for (method, path, status, code) in [
            (
                "GET",
                "/v1/streams/cdc%2Fproducts/records?seq_num=0&wait=0",
                StatusCode::OK,
                None,
            ),
            (
                "GET",
                "/v1/streams/cdc%2Fmissing/records?seq_num=0&wait=0",
                StatusCode::NOT_FOUND,
                Some("stream_not_found"),
            ),
            (
                "DELETE",
                "/v1/streams/cdc%2Fproducts/records",
                StatusCode::METHOD_NOT_ALLOWED,
                None,
            ),
            ("GET", "/v1/unknown/path", StatusCode::NOT_FOUND, None),
        ] {
            let response = send(
                &app,
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("s2-basin", basin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), status, "{method} {path}");
            let body = body_bytes(response).await;
            if let Some(code) = code {
                let error: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(error["code"], code);
            } else if !status.is_success() {
                assert!(body.is_empty(), "{method} {path}: {body:?}");
            }
        }
    }

    async fn decode_http_response_body(encoding: &str, compressed: bytes::Bytes) -> bytes::Bytes {
        let req = Request::builder()
            .method("POST")
            .uri("/decode")
            .header(header::CONTENT_ENCODING, encoding)
            .body(Body::from(compressed))
            .unwrap();
        let decoded_req = s2_api::compression::decompress_request(req).unwrap();
        axum::body::to_bytes(decoded_req.into_body(), usize::MAX)
            .await
            .unwrap()
    }

    async fn create_basin_and_stream_with_record(
        app: &axum::Router,
        basin: &str,
        stream: &str,
        record_body: bytes::Bytes,
    ) {
        use prost::Message as _;

        let resp = send(
            app,
            Request::builder()
                .method("PUT")
                .uri(format!("/v1/basins/{basin}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);

        let resp = send(
            app,
            Request::builder()
                .method("PUT")
                .uri(format!("/v1/streams/{stream}"))
                .header("s2-basin", basin)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::CREATED);

        let append_proto = s2_api::v1::stream::proto::AppendInput {
            records: vec![s2_api::v1::stream::proto::AppendRecord {
                timestamp: None,
                headers: vec![],
                body: record_body,
            }],
            match_seq_num: None,
            fencing_token: None,
        };
        let resp = send(
            app,
            Request::builder()
                .method("POST")
                .uri(format!("/v1/streams/{stream}/records"))
                .header("s2-basin", basin)
                .header(header::CONTENT_TYPE, "application/protobuf")
                .body(Body::from(append_proto.encode_to_vec()))
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
    }

    fn incompressible_bytes(len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for byte in &mut out {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = (state >> 56) as u8;
        }
        out
    }

    fn read_req(
        basin: &str,
        stream: &str,
        accept: &str,
        accept_encoding: Option<&str>,
    ) -> Request<Body> {
        let mut builder = Request::builder()
            .method("GET")
            .uri(format!("/v1/streams/{stream}/records?seq_num=0"))
            .header("s2-basin", basin)
            .header(header::ACCEPT, accept);
        if let Some(ae) = accept_encoding {
            builder = builder.header(header::ACCEPT_ENCODING, ae);
        }
        builder.body(Body::empty()).unwrap()
    }

    #[rstest]
    #[case("zstd", "zstd")]
    #[case("gzip", "gzip")]
    #[case("gzip, zstd", "zstd")]
    #[case("gzip;q=0.9, zstd;q=0.5", "zstd")]
    #[case("zstd;q=0, gzip", "gzip")]
    #[case("x-gzip", "gzip")]
    #[tokio::test]
    async fn v1_router_compresses_unary_responses(
        #[case] accept_encoding: &str,
        #[case] expected_ce: &str,
    ) {
        let app = setup_app().await;
        let compressible = bytes::Bytes::from(vec![b'a'; 4096]);
        create_basin_and_stream_with_record(&app, "resp-comp", "compressible", compressible).await;

        let identity_body = body_bytes(
            send(
                &app,
                read_req("resp-comp", "compressible", "application/json", None),
            )
            .await,
        )
        .await;
        assert!(identity_body.len() >= s2_api::compression::THRESHOLD_BYTES);

        let resp = send(
            &app,
            read_req(
                "resp-comp",
                "compressible",
                "application/json",
                Some(accept_encoding),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[header::CONTENT_ENCODING], expected_ce);
        assert_eq!(resp.headers()[header::VARY], "accept-encoding");
        let content_length: usize = resp.headers()[header::CONTENT_LENGTH]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        let body = body_bytes(resp).await;
        assert_eq!(content_length, body.len());
        assert!(body.len() < identity_body.len());
        assert_eq!(
            decode_http_response_body(expected_ce, body).await,
            identity_body
        );
    }

    #[tokio::test]
    async fn v1_router_response_compression_identity_head_cors_and_below_threshold() {
        let app = setup_app().await;
        let compressible = bytes::Bytes::from(vec![b'a'; 4096]);
        create_basin_and_stream_with_record(&app, "resp-comp", "compressible", compressible).await;

        // Baseline uncompressed JSON read sets `Vary: accept-encoding` without `Content-Encoding`.
        let identity_resp = send(
            &app,
            read_req("resp-comp", "compressible", "application/json", None),
        )
        .await;
        assert_eq!(identity_resp.status(), StatusCode::OK);
        assert!(
            !identity_resp
                .headers()
                .contains_key(header::CONTENT_ENCODING)
        );
        assert_eq!(identity_resp.headers()[header::VARY], "accept-encoding");
        let identity_body = body_bytes(identity_resp).await;
        assert!(identity_body.len() >= s2_api::compression::THRESHOLD_BYTES);

        // HEAD skips compression and returns empty body with uncompressed Content-Length and Vary.
        let head_resp = send(
            &app,
            Request::builder()
                .method("HEAD")
                .uri("/v1/streams/compressible/records?seq_num=0")
                .header("s2-basin", "resp-comp")
                .header(header::ACCEPT, "application/json")
                .header(header::ACCEPT_ENCODING, "zstd")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(head_resp.status(), StatusCode::OK);
        assert!(!head_resp.headers().contains_key(header::CONTENT_ENCODING));
        assert_eq!(head_resp.headers()[header::VARY], "accept-encoding");
        assert_eq!(
            head_resp.headers()[header::CONTENT_LENGTH],
            identity_body.len().to_string().as_str()
        );
        assert!(body_bytes(head_resp).await.is_empty());

        // Outer CorsLayer (as wired in `server.rs`) preserves `Vary: accept-encoding`.
        let cors_app = app
            .clone()
            .layer(tower_http::cors::CorsLayer::very_permissive());
        let cors_resp = send(
            &cors_app,
            Request::builder()
                .method("GET")
                .uri("/v1/streams/compressible/records?seq_num=0")
                .header("s2-basin", "resp-comp")
                .header(header::ORIGIN, "https://example.com")
                .header(header::ACCEPT, "application/json")
                .header(header::ACCEPT_ENCODING, "zstd")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(cors_resp.status(), StatusCode::OK);
        assert_eq!(cors_resp.headers()[header::CONTENT_ENCODING], "zstd");
        assert!(
            cors_resp
                .headers()
                .get_all(header::VARY)
                .iter()
                .any(|v| v == "accept-encoding"),
            "CorsLayer must preserve Vary: accept-encoding"
        );

        // Small response (< THRESHOLD_BYTES) skips compression and omits `Vary`.
        let small_resp = send(
            &app,
            Request::builder()
                .method("GET")
                .uri("/v1/streams/compressible/records/tail")
                .header("s2-basin", "resp-comp")
                .header(header::ACCEPT_ENCODING, "zstd")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(small_resp.status(), StatusCode::OK);
        assert!(!small_resp.headers().contains_key(header::CONTENT_ENCODING));
        assert!(!small_resp.headers().contains_key(header::VARY));
    }

    #[rstest]
    #[case("zstd")]
    #[case("gzip")]
    #[tokio::test]
    async fn v1_router_incompressible_protobuf_falls_back_with_vary(#[case] accept_encoding: &str) {
        use prost::Message as _;

        let app = setup_app().await;
        let incompressible = bytes::Bytes::from(incompressible_bytes(4096));
        create_basin_and_stream_with_record(
            &app,
            "resp-incomp",
            "incompressible",
            incompressible.clone(),
        )
        .await;

        let resp = send(
            &app,
            read_req(
                "resp-incomp",
                "incompressible",
                "application/protobuf",
                Some(accept_encoding),
            ),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key(header::CONTENT_ENCODING));
        assert_eq!(resp.headers()[header::VARY], "accept-encoding");
        let body = body_bytes(resp).await;
        let batch = s2_api::v1::stream::proto::ReadBatch::decode(body.as_ref()).unwrap();
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].body, incompressible);
    }

    #[rstest]
    #[case("zstd")]
    #[case("identity;q=0")]
    #[tokio::test]
    async fn v1_router_skips_http_compression_for_sse(#[case] accept_encoding: &str) {
        let app = setup_app().await;
        let payload = bytes::Bytes::from(vec![b'z'; 4096]);
        create_basin_and_stream_with_record(&app, "stream-comp", "s", payload).await;

        let resp = send(
            &app,
            Request::builder()
                .method("GET")
                .uri("/v1/streams/s/records?seq_num=0&wait=0")
                .header("s2-basin", "stream-comp")
                .header(header::ACCEPT, "text/event-stream")
                .header(header::ACCEPT_ENCODING, accept_encoding)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(!resp.headers().contains_key(header::CONTENT_ENCODING));
        assert!(!resp.headers().contains_key(header::VARY));
        let body = body_bytes(resp).await;
        let text = std::str::from_utf8(&body).unwrap();
        assert!(text.contains("event: batch"));
        assert!(text.contains("[DONE]"));
    }

    #[tokio::test]
    async fn v1_router_skips_http_compression_for_s2s() {
        use tokio_util::codec::Decoder as _;

        let app = setup_app().await;
        let payload = bytes::Bytes::from(vec![b'z'; 4096]);
        create_basin_and_stream_with_record(&app, "stream-comp", "s", payload.clone()).await;

        // `s2s/proto` passes through without HTTP `Content-Encoding` or `Vary`, while still using
        // `Accept-Encoding` for message-level S2S frame compression, and `*;q=0` is not rejected
        // with HTTP 406.
        let s2s_req = |ae: &str| {
            Request::builder()
                .method("GET")
                .uri("/v1/streams/s/records?seq_num=0&wait=0")
                .header("s2-basin", "stream-comp")
                .header(header::CONTENT_TYPE, "s2s/proto")
                .header(header::ACCEPT_ENCODING, ae)
                .body(Body::empty())
                .unwrap()
        };
        let s2s_resp = send(&app, s2s_req("zstd")).await;
        assert_eq!(s2s_resp.status(), StatusCode::OK);
        assert_eq!(s2s_resp.headers()[header::CONTENT_TYPE], "s2s/proto");
        assert!(!s2s_resp.headers().contains_key(header::CONTENT_ENCODING));
        assert!(!s2s_resp.headers().contains_key(header::VARY));
        let s2s_body = body_bytes(s2s_resp).await;
        assert_eq!(
            (s2s_body[3] & 0b0110_0000) >> 5,
            s2_api::v1::stream::s2s::CompressionAlgorithm::Zstd as u8,
            "s2s frame should be zstd-compressed"
        );
        let mut buf = bytes::BytesMut::from(s2s_body.as_ref());
        let msg = s2_api::v1::stream::s2s::FrameDecoder
            .decode(&mut buf)
            .unwrap()
            .expect("expected s2s frame");
        let s2_api::v1::stream::s2s::SessionMessage::Regular(frame) = msg else {
            panic!("expected regular s2s frame");
        };
        let batch = frame
            .try_into_proto::<s2_api::v1::stream::proto::ReadBatch>()
            .unwrap();
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].body, payload);

        assert_eq!(send(&app, s2s_req("*;q=0")).await.status(), StatusCode::OK);
    }

    #[rstest]
    #[case::identity_zero("never-created-identity", "identity;q=0")]
    #[case::star_zero("never-created-star", "*;q=0")]
    #[tokio::test]
    async fn v1_router_rejects_unsatisfiable_accept_encoding_before_handler(
        #[case] basin: &str,
        #[case] accept_encoding: &str,
    ) {
        let app = setup_app().await;

        let resp = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/v1/basins")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT_ENCODING, accept_encoding)
                .body(Body::from(format!(r#"{{"basin":"{basin}"}}"#)))
                .unwrap(),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_ACCEPTABLE);
        assert_eq!(resp.headers()[header::VARY], "accept-encoding");
        assert!(body_bytes(resp).await.is_empty());

        let check = send(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!("/v1/basins/{basin}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(
            check.status(),
            StatusCode::NOT_FOUND,
            "406 must short-circuit before creating basin {basin}"
        );
    }

    #[tokio::test]
    async fn v1_router_rejects_406_before_415() {
        let app = setup_app().await;

        // Layer ordering: outer response compression rejects 406 before inner request
        // decompression returns 415 when both headers are invalid.
        let both_bad = send(
            &app,
            Request::builder()
                .method("POST")
                .uri("/v1/basins")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::CONTENT_ENCODING, "br")
                .header(header::ACCEPT_ENCODING, "identity;q=0")
                .body(Body::from(r#"{"basin":"never-created-both"}"#))
                .unwrap(),
        )
        .await;
        assert_eq!(both_bad.status(), StatusCode::NOT_ACCEPTABLE);
        assert_eq!(both_bad.headers()[header::VARY], "accept-encoding");
    }
}
