use tower_http::compression::CompressionLayer;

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
    let compress_when = {
        use tower_http::compression::predicate::{NotForContentType, Predicate, SizeAbove};
        SizeAbove::new(1024)
            .and(NotForContentType::SSE)
            .and(NotForContentType::const_new("s2s/proto"))
    };

    axum::Router::new()
        .merge(basins::router())
        .merge(streams::router())
        .merge(records::router())
        .merge(locations::router())
        .merge(access_tokens::router())
        .merge(network_policies::router())
        .merge(metrics::router())
        .route_layer((
            CompressionLayer::new().compress_when(compress_when),
            s2_api::compression::request_decompression_layer(),
        ))
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use bytesize::ByteSize;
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

    #[tokio::test]
    async fn v1_router_decompresses_gzip_and_zstd_requests() {
        let app = setup_app().await;

        // Pad JSON with whitespace so gzip_if_smaller / zstd_if_smaller shrink it.
        let gzip_json = format!(r#"{{"basin":"gzip-basin"{}}}"#, " ".repeat(128));
        let gzip_body = gzip_if_smaller(gzip_json.as_bytes(), &[])
            .unwrap()
            .expect("compressible json should gzip");
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/basins")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CONTENT_ENCODING, "gzip")
                    .body(Body::from(gzip_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        let zstd_json = format!(r#"{{"basin":"zstd-basin"{}}}"#, " ".repeat(128));
        let zstd_body = zstd_if_smaller(zstd_json.as_bytes(), &[])
            .unwrap()
            .expect("compressible json should zstd-compress");
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/basins")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CONTENT_ENCODING, "zstd")
                    .body(Body::from(zstd_body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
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
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/basins")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CONTENT_ENCODING, "zstd")
                    .body(Body::from(ok_frame))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        for window_log in [ZSTD_MAX_WINDOW_LOG + 1, 27] {
            let over_frame = raw_zstd_frame(window_log, br#"{"basin":"window-over"}"#);
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/basins")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CONTENT_ENCODING, "zstd")
                        .body(Body::from(over_frame))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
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
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/basins")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CONTENT_ENCODING, "zstd")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "{label} legacy frame should be rejected"
            );
        }
    }

    #[tokio::test]
    async fn v1_router_enforces_body_limit_and_allows_bodyless_get_with_content_encoding() {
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
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/v1/basins")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::CONTENT_ENCODING, encoding)
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::BAD_REQUEST,
                "oversized {encoding} body should be rejected"
            );
        }
    }

    #[tokio::test]
    async fn v1_router_rejects_unsupported_and_s2s_content_encoding() {
        let app = setup_app().await;

        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/basins")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CONTENT_ENCODING, "br")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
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
}
