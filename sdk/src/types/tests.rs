use std::time::Duration;

use http::uri::Scheme;
#[cfg(feature = "_hidden")]
use http::{HeaderMap, HeaderValue};
use s2_api::v1 as api;
use s2_common::record::MAX_FENCING_TOKEN_LENGTH;

use super::*;

#[test]
fn network_policy_kinds_from_newer_service_are_kept_by_name() {
    let info: api::network_policy::NetworkPolicyInfo = serde_json::from_value(serde_json::json!({
        "id": "office.a1b2c3d4",
        "slug": "office",
        "created_at": "2026-01-01T00:00:00Z",
        "policy": {
            "public_net": { "cidr-and-asn": { "cidrs": ["10.0.0.0/8"], "asns": [64512] } },
            "private_net": { "gcp": { "psc_ids": ["1"] } },
            "geo": { "countries": ["DE"] },
        },
    }))
    .expect("decodes");

    // A kind added later is kept by name, and never read as part of a known kind.
    let policy = NetworkPolicyInfo::from_api(info).policy;
    assert_eq!(
        policy.public_net(),
        Some(&PublicNetPolicy::Unknown("cidr-and-asn".to_owned()))
    );
    assert_eq!(
        policy.private_net(),
        Some(&PrivateNetPolicy::Unknown("gcp".to_owned()))
    );

    // F2: sending an unrecognized tagged-union variant back as input fails validation.
    for policy in [
        NetworkPolicy::new().with_public_net(policy.public_net().unwrap().clone()),
        NetworkPolicy::new().with_private_net(policy.private_net().unwrap().clone()),
    ] {
        assert!(policy.try_into_api().is_err());
    }
}

// spec: r1 F2
#[test]
fn open_enums_from_newer_service_preserve_unknown_wire_names() {
    let basin_cfg: api::config::BasinConfig = serde_json::from_value(serde_json::json!({
        "stream_cipher": "chacha20-poly1305",
        "default_stream_config": {
            "retention_policy": { "future_policy": 1 },
            "timestamping": { "mode": "hybrid" }
        }
    }))
    .unwrap();
    let cfg = BasinConfig::from_api(basin_cfg);
    assert_eq!(
        cfg.stream_cipher(),
        Some(&EncryptionAlgorithm::Unknown(
            "chacha20-poly1305".to_owned()
        ))
    );
    assert_eq!(cfg.stream_cipher().unwrap().as_str(), "chacha20-poly1305");
    let stream_cfg = cfg.default_stream_config().unwrap();
    assert_eq!(
        stream_cfg.retention_policy(),
        Some(&RetentionPolicy::Unknown("future_policy".to_owned()))
    );
    assert_eq!(
        stream_cfg.timestamping().unwrap().mode(),
        Some(&TimestampingMode::Unknown("hybrid".to_owned()))
    );
    assert_eq!(
        stream_cfg.timestamping().unwrap().mode().unwrap().as_str(),
        "hybrid"
    );

    let token_info: api::access::AccessTokenInfo = serde_json::from_value(serde_json::json!({
        "id": "tok-1",
        "auto_prefix_streams": false,
        "scope": {
            "ops": ["read", "future-op"]
        }
    }))
    .unwrap();
    let token = AccessTokenInfo::from_api(token_info);
    assert!(token.scope.ops().contains(&Operation::Read));
    assert!(
        token
            .scope
            .ops()
            .contains(&Operation::Unknown("future-op".to_owned()))
    );

    // Wire empty exact resource matchers decode to `None` ("match no resources").
    let empty_matchers: api::access::AccessTokenScope = serde_json::from_value(serde_json::json!({
        "basins": { "exact": "" },
        "streams": { "exact": "" },
        "access_tokens": { "exact": "" },
    }))
    .unwrap();
    let scope = AccessTokenScope::from_api(empty_matchers);
    assert_eq!(scope.basins(), &ResourceSet::None);
    assert_eq!(scope.streams(), &ResourceSet::None);
    assert_eq!(scope.access_tokens(), &ResourceSet::None);
}

#[test]
fn endpoint_validation_edge_cases() {
    // Unbracketed IPv6 hints brackets; unrelated invalid authorities do not.
    for unbracketed in ["http://::1:8080", "2001:db8::1"] {
        assert!(
            S2Endpoints::new(unbracketed, "https://{basin}.b.s2.dev")
                .unwrap_err()
                .message
                .contains("must be enclosed in brackets")
        );
        assert!(
            S2Endpoints::new("https://a.s2.dev", unbracketed)
                .unwrap_err()
                .message
                .contains("must be enclosed in brackets")
        );
    }
    for other in ["http://bad host", "http://{basin}.[::1]:8080"] {
        assert!(
            !S2Endpoints::new(other, "http://localhost:8080")
                .unwrap_err()
                .message
                .contains("brackets")
        );
    }

    // Rust parser edge cases beyond endpoints.json vectors.
    for bad in [
        "https://[::1::1]",
        "https://[1234]",
        "https://[fe80::1%25eth0]",
        "https://example%20.com",
        "https://a!b",
        "https://..",
        "https://.example.com",
        "https://-example.com",
        "https://example-.com",
        "https://example.com:0",
        "https://example.com:99999",
        "https://example.com:abc",
        "https://[::1]:0",
        "https://[::1]:99999",
    ] {
        assert!(
            S2Endpoints::new(bad, "https://{basin}.b.s2.dev").is_err(),
            "{bad:?}"
        );
        assert!(
            S2Endpoints::new("https://a.s2.dev", bad).is_err(),
            "{bad:?}"
        );
    }
    assert!(S2Endpoints::new("https://a.s2.dev", "https://{basin}.[::1::1]").is_err());
    assert!(S2Endpoints::new("https://a.s2.dev", "https://{basin}..example.com").is_err());

    // Valid Rust-specific cases (omitted scheme, portless IPv6, underscore DNS, trailing dot, max
    // port).
    let ipv6_default = S2Endpoints::new("[2001:db8::1]", "{basin}.b.s2.dev").unwrap();
    assert_eq!(ipv6_default.scheme, Scheme::HTTPS);
    assert!(matches!(
        ipv6_default.basin_authority,
        BasinAuthority::ParentZone(_)
    ));
    assert_eq!(ipv6_default.account_endpoint(), "https://[2001:db8::1]");
    assert_eq!(ipv6_default.basin_endpoint(), "https://{basin}.b.s2.dev");
    assert!(S2Endpoints::new("http://s2_lite:8080", "http://s2_lite:8080").is_ok());
    assert!(
        S2Endpoints::new(
            "https://example.com:65535",
            "https://{basin}.b.example.com."
        )
        .is_ok()
    );

    // S2Endpoints::single convenience constructor.
    let ep = S2Endpoints::single("localhost:8080").unwrap();
    assert_eq!(ep.scheme, Scheme::HTTPS);
    assert_eq!(ep.account_authority, "localhost:8080");
    assert_eq!(
        ep.basin_authority,
        BasinAuthority::Direct("localhost:8080".to_owned())
    );
    assert_eq!(ep.account_endpoint(), "https://localhost:8080");
    assert_eq!(ep.basin_endpoint(), "https://localhost:8080");
    assert_eq!(
        S2Endpoints::single("http://localhost:8080").unwrap().scheme,
        Scheme::HTTP
    );
    let err = S2Endpoints::single("not a valid endpoint").unwrap_err();
    assert!(
        err.message.starts_with("invalid endpoint host"),
        "expected generic endpoint error, got: {}",
        err.message
    );
    assert!(!err.message.contains("account"));

    let scheme_err = S2Endpoints::single("ftp://localhost:8080").unwrap_err();
    assert!(
        scheme_err.message.starts_with("invalid endpoint scheme"),
        "expected generic endpoint scheme error, got: {}",
        scheme_err.message
    );
    assert!(!scheme_err.message.contains("account"));

    let path_err = S2Endpoints::single("http://localhost:8080/v1").unwrap_err();
    assert!(
        path_err.message.starts_with("invalid endpoint authority"),
        "expected generic endpoint authority error, got: {}",
        path_err.message
    );
    assert!(!path_err.message.contains("account"));

    // S2Endpoints::new retains distinct account/basin labels.
    let acct_err = S2Endpoints::new("not a valid endpoint", "localhost:8080").unwrap_err();
    assert!(acct_err.message.starts_with("invalid account endpoint"));
    let basin_err = S2Endpoints::new("localhost:8080", "not a valid endpoint").unwrap_err();
    assert!(basin_err.message.starts_with("invalid basin endpoint"));
}

#[cfg(feature = "_hidden")]
#[test]
fn default_headers_and_user_agent_validate_at_client_construction() {
    let http_endpoints = S2Endpoints::single("http://localhost:8080").unwrap();
    let base = || S2Config::new("token").with_endpoints(http_endpoints.clone());

    let err = crate::S2::new(base().with_default_headers(HeaderMap::from_iter([(
        http::header::CONTENT_ENCODING,
        HeaderValue::from_static("gzip"),
    )])))
    .unwrap_err();
    assert!(err.message.contains("Content-Encoding") && err.message.contains("with_compression"));

    for name in [
        http::header::CONTENT_TYPE,
        http::header::CONTENT_LENGTH,
        http::header::TRANSFER_ENCODING,
    ] {
        let err = crate::S2::new(base().with_default_headers(HeaderMap::from_iter([(
            name.clone(),
            HeaderValue::from_static("val"),
        )])))
        .unwrap_err();
        assert!(err.message.contains(name.as_str()) && err.message.contains("framing"));
    }

    for (name, hint) in [
        (
            s2_common::encryption::S2_ENCRYPTION_KEY_HEADER.clone(),
            "with_encryption_key",
        ),
        (
            s2_api::v1::config::STREAM_CONFIG_HEADER.clone(),
            "with_stream_config",
        ),
    ] {
        let cfg = base().with_default_headers(HeaderMap::from_iter([(
            name.clone(),
            HeaderValue::from_static("val"),
        )]));
        let err = cfg.validate().unwrap_err();
        assert!(
            err.message.contains(name.as_str()) && err.message.contains(hint),
            "{err}"
        );
        let err = crate::S2::new(cfg).unwrap_err();
        assert!(
            err.message.contains(name.as_str()) && err.message.contains(hint),
            "{err}"
        );
    }

    // Replacing invalid default headers with valid ones before S2::new succeeds.
    assert!(
        crate::S2::new(
            base()
                .with_default_headers(HeaderMap::from_iter([(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )]))
                .with_default_headers(HeaderMap::new()),
        )
        .is_ok()
    );

    // Invalid user agent fails at S2::new; valid custom user agent succeeds.
    let err = crate::S2::new(base().with_user_agent("bad\r\nagent")).unwrap_err();
    assert!(err.message.contains("invalid user agent"), "{err}");
    assert!(crate::S2::new(base().with_user_agent("custom-agent/1.0")).is_ok());
}

// spec: r1 C2, C6
#[test]
fn compression_feature_gating() {
    let http_endpoints = S2Endpoints::single("http://localhost:8080").unwrap();
    let cfg = |compression| {
        S2Config::new("token")
            .with_endpoints(http_endpoints.clone())
            .with_compression(compression)
    };

    assert_eq!("none".parse::<Compression>().unwrap(), Compression::None);
    assert!(cfg(Compression::None).validate().is_ok());
    assert!(crate::S2::new(cfg(Compression::None)).is_ok());

    #[cfg(feature = "gzip")]
    {
        assert_eq!("gzip".parse::<Compression>().unwrap(), Compression::Gzip);
        assert!(cfg(Compression::Gzip).validate().is_ok());
        assert!(crate::S2::new(cfg(Compression::Gzip)).is_ok());
    }
    #[cfg(not(feature = "gzip"))]
    {
        let err = "gzip".parse::<Compression>().unwrap_err();
        assert!(err.message.contains("gzip"), "{err}");
    }

    #[cfg(feature = "zstd")]
    {
        assert_eq!("zstd".parse::<Compression>().unwrap(), Compression::Zstd);
        assert!(cfg(Compression::Zstd).validate().is_ok());
        assert!(crate::S2::new(cfg(Compression::Zstd)).is_ok());
    }
    #[cfg(not(feature = "zstd"))]
    {
        let err = "zstd".parse::<Compression>().unwrap_err();
        assert!(err.message.contains("zstd"), "{err}");
    }

    let err = "br".parse::<Compression>().unwrap_err();
    assert!(err.message.contains("invalid compression"), "{err}");
}

// spec: r1 R1
#[test]
fn read_input_to_api_sets_only_selected_position_field() {
    assert_eq!(ReadStart::TAIL, ReadStart::TailOffset(0));
    for (start, expected) in [
        (ReadStart::SeqNum(7), (Some(7), None, None)),
        (ReadStart::Timestamp(42), (None, Some(42), None)),
        (ReadStart::TailOffset(0), (None, None, None)),
        (ReadStart::TAIL, (None, None, None)),
        (ReadStart::TailOffset(3), (None, None, Some(3))),
    ] {
        for clamp in [false, true] {
            let input = ReadInput::new(start).with_clamp(clamp);
            assert_eq!(input.start(), start);
            let (api, _) = input.into_api_parts();
            assert_eq!((api.seq_num, api.timestamp, api.tail_offset), expected);
            assert_eq!(api.clamp, clamp.then_some(true));
        }
    }
}

#[test]
fn append_ack_from_proto_requires_all_positions() {
    let pos = |seq_num| {
        Some(api::stream::proto::StreamPosition {
            seq_num,
            timestamp: 100,
        })
    };
    let ack = AppendAck::try_from_proto(
        api::stream::proto::AppendAck {
            start: pos(5),
            end: pos(8),
            tail: pos(10),
        },
        3,
        Some(5),
    )
    .unwrap();
    assert_eq!(
        (ack.start.seq_num, ack.end.seq_num, ack.tail.seq_num),
        (5, 8, 10)
    );
    assert!(
        AppendAck::try_from_proto(
            api::stream::proto::AppendAck {
                start: pos(5),
                end: pos(8),
                tail: pos(10),
            },
            3,
            Some(6),
        )
        .is_err()
    );

    for (raw, count) in [
        (
            api::stream::proto::AppendAck {
                start: None,
                end: pos(1),
                tail: pos(1),
            },
            1,
        ),
        (
            api::stream::proto::AppendAck {
                start: pos(0),
                end: None,
                tail: pos(1),
            },
            1,
        ),
        (
            api::stream::proto::AppendAck {
                start: pos(0),
                end: pos(1),
                tail: None,
            },
            1,
        ),
        (
            api::stream::proto::AppendAck {
                start: pos(5),
                end: pos(4),
                tail: pos(5),
            },
            1,
        ),
        (
            api::stream::proto::AppendAck {
                start: pos(5),
                end: pos(8),
                tail: pos(10),
            },
            2,
        ),
    ] {
        assert!(AppendAck::try_from_proto(raw, count, None).is_err());
    }
}

#[test]
fn http2_config_bounds() {
    let http_endpoints = S2Endpoints::single("http://localhost:8080").unwrap();
    let new_client = |http2| {
        crate::S2::new(
            S2Config::new("token")
                .with_endpoints(http_endpoints.clone())
                .with_http2(http2),
        )
    };

    let max_window_cfg = Http2Config::new()
        .with_max_concurrent_requests(1)
        .with_stream_receive_window(Http2Config::MAX_RECEIVE_WINDOW)
        .with_connection_receive_window(Http2Config::MAX_RECEIVE_WINDOW);
    assert_eq!(max_window_cfg.max_concurrent_requests(), Some(1));
    assert_eq!(
        max_window_cfg.stream_receive_window(),
        Some(Http2Config::MAX_RECEIVE_WINDOW)
    );
    assert_eq!(
        max_window_cfg.connection_receive_window(),
        Some(Http2Config::MAX_RECEIVE_WINDOW)
    );
    assert!(new_client(max_window_cfg).is_ok());

    let max_concurrent_cfg = Http2Config::new()
        .with_max_concurrent_requests(Http2Config::MAX_CONCURRENT_REQUESTS)
        .with_stream_receive_window(
            Http2Config::MAX_RECEIVE_WINDOW / Http2Config::MAX_CONCURRENT_REQUESTS as u32,
        )
        .with_connection_receive_window(Http2Config::MAX_RECEIVE_WINDOW);
    assert_eq!(
        max_concurrent_cfg.max_concurrent_requests(),
        Some(Http2Config::MAX_CONCURRENT_REQUESTS)
    );
    assert!(new_client(max_concurrent_cfg).is_ok());

    let min_cfg = Http2Config::new()
        .with_max_concurrent_requests(1)
        .with_stream_receive_window(1)
        .with_connection_receive_window(Http2Config::MIN_CONNECTION_RECEIVE_WINDOW);
    assert_eq!(
        min_cfg.connection_receive_window(),
        Some(Http2Config::MIN_CONNECTION_RECEIVE_WINDOW)
    );
    assert!(new_client(min_cfg).is_ok());
    assert_eq!(Http2Config::new().max_concurrent_requests(), None);

    assert!(new_client(Http2Config::new().with_max_concurrent_requests(0)).is_err());
    assert!(
        new_client(
            Http2Config::new()
                .with_max_concurrent_requests(Http2Config::MAX_CONCURRENT_REQUESTS + 1)
        )
        .is_err()
    );
    assert!(new_client(Http2Config::new().with_stream_receive_window(0)).is_err());
    assert!(
        new_client(
            Http2Config::new().with_stream_receive_window(Http2Config::MAX_RECEIVE_WINDOW + 1)
        )
        .is_err()
    );
    assert!(
        new_client(
            Http2Config::new()
                .with_connection_receive_window(Http2Config::MIN_CONNECTION_RECEIVE_WINDOW - 1)
        )
        .is_err()
    );
    assert!(new_client(Http2Config::new().with_connection_receive_window(u32::MAX)).is_err());

    // Cross-field C13d validation rejects explicit connection_receive_window smaller than
    // max_concurrent_requests * stream_receive_window.
    let smaller_conn = Http2Config::new()
        .with_connection_receive_window(Http2Config::MIN_CONNECTION_RECEIVE_WINDOW);
    assert!(new_client(smaller_conn).is_err());
    let undersized_for_default_concurrency = Http2Config::new()
        .with_stream_receive_window(Http2Config::MIN_CONNECTION_RECEIVE_WINDOW)
        .with_connection_receive_window(Http2Config::MIN_CONNECTION_RECEIVE_WINDOW);
    assert!(new_client(undersized_for_default_concurrency).is_err());
    let undersized_for_two_streams = Http2Config::new()
        .with_max_concurrent_requests(2)
        .with_stream_receive_window(4 * 1024 * 1024)
        .with_connection_receive_window(4 * 1024 * 1024);
    assert!(new_client(undersized_for_two_streams).is_err());

    let isolated_single = Http2Config::new()
        .with_max_concurrent_requests(1)
        .with_stream_receive_window(Http2Config::MIN_CONNECTION_RECEIVE_WINDOW)
        .with_connection_receive_window(Http2Config::MIN_CONNECTION_RECEIVE_WINDOW);
    assert!(new_client(isolated_single).is_ok());

    let isolated_small_streams = Http2Config::new()
        .with_stream_receive_window(64 * 1024)
        .with_connection_receive_window(4 * 1024 * 1024);
    assert!(new_client(isolated_small_streams).is_ok());

    // Explicit max_concurrent_requests paired with a stream_receive_window whose product exceeds
    // HTTP/2's 2^31 - 1 ceiling fails validation rather than silently clamping concurrency (`C2`).
    let exceeds_max_conn_window = Http2Config::new()
        .with_max_concurrent_requests(100)
        .with_stream_receive_window(64 * 1024 * 1024);
    assert!(new_client(exceeds_max_conn_window).is_err());

    // Leaving max_concurrent_requests unset with a large stream_receive_window remains valid and
    // auto-fits default concurrency to the capped connection window.
    let auto_fit_default_concurrency =
        Http2Config::new().with_stream_receive_window(64 * 1024 * 1024);
    assert!(new_client(auto_fit_default_concurrency).is_ok());
}

// spec: r1 C2
#[test]
fn s2_config_validates_timeouts_and_retry_at_client_construction() {
    let http_endpoints = S2Endpoints::single("http://localhost:8080").unwrap();
    let base = || S2Config::new("token").with_endpoints(http_endpoints.clone());

    assert!(crate::S2::new(base().with_connection_timeout(Duration::ZERO)).is_err());
    assert!(crate::S2::new(base().with_request_timeout(Duration::ZERO)).is_err());
    assert!(crate::S2::new(base().with_retry(RetryConfig::new().with_max_attempts(0))).is_err());
    assert!(
        crate::S2::new(
            base()
                .with_connection_timeout(Duration::from_millis(1))
                .with_request_timeout(Duration::from_millis(1))
                .with_retry(RetryConfig::new().with_max_attempts(1)),
        )
        .is_ok()
    );
}

#[test]
fn fencing_token_generate_validates_before_allocating() {
    assert!(FencingToken::generate(usize::MAX).is_err());
    assert!(FencingToken::generate(MAX_FENCING_TOKEN_LENGTH + 1).is_err());
    assert_eq!(
        FencingToken::generate(MAX_FENCING_TOKEN_LENGTH)
            .unwrap()
            .len(),
        MAX_FENCING_TOKEN_LENGTH
    );
}

#[test]
fn account_metrics_query_repeats_token_id() {
    let request = api::metrics::AccountMetricSetRequest {
        set: api::metrics::AccountMetricSet::TokenActivity,
        start: None,
        end: None,
        interval: None,
        token_ids: vec!["a,b".parse().unwrap(), "c&d".parse().unwrap()],
    };

    let query = serde_urlencoded::to_string(&request).unwrap();
    assert_eq!(query, "set=token-activity&token_id=a%2Cb&token_id=c%26d");

    let parsed: api::metrics::AccountMetricSetRequest = serde_urlencoded::from_str(&query).unwrap();
    assert_eq!(parsed.token_ids, request.token_ids);
    assert!(
        serde_urlencoded::from_str::<api::metrics::AccountMetricSetRequest>(
            "set=token-activity&set=account-ops"
        )
        .is_err()
    );
}

#[test]
fn export_status_query_repeats_basin() {
    let request = api::export::ExportStatusRequest {
        basins: vec![
            "alpha-basin".parse().unwrap(),
            "beta-basin".parse().unwrap(),
        ],
    };

    let query = serde_urlencoded::to_string(&request).unwrap();
    assert_eq!(query, "basin=alpha-basin&basin=beta-basin");

    let parsed: api::export::ExportStatusRequest = serde_urlencoded::from_str(&query).unwrap();
    assert_eq!(parsed, request);
}

#[test]
fn basin_metric_set_deserializer_hides_pre_ga_variants_in_errors() {
    let throughput: api::metrics::BasinMetricSet =
        serde_json::from_str("\"export-throughput\"").unwrap();
    assert_eq!(throughput, api::metrics::BasinMetricSet::ExportThroughput);

    let lag: api::metrics::BasinMetricSet = serde_json::from_str("\"export-lag\"").unwrap();
    assert_eq!(lag, api::metrics::BasinMetricSet::ExportLag);

    let json_err = serde_json::from_str::<api::metrics::BasinMetricSet>("\"bogus\"")
        .unwrap_err()
        .to_string();
    assert!(
        !json_err.contains("export-throughput"),
        "leaked hidden set in JSON error: {json_err}"
    );
    assert!(
        !json_err.contains("export-lag"),
        "leaked hidden set in JSON error: {json_err}"
    );
    assert!(
        json_err.contains("storage"),
        "expected public sets in JSON error: {json_err}"
    );

    let parsed_query: api::metrics::BasinMetricSetRequest =
        serde_urlencoded::from_str("set=export-lag&start=100&end=200").unwrap();
    assert_eq!(parsed_query.set, api::metrics::BasinMetricSet::ExportLag);

    let query_err = serde_urlencoded::from_str::<api::metrics::BasinMetricSetRequest>("set=bogus")
        .unwrap_err()
        .to_string();
    assert!(
        !query_err.contains("export-throughput"),
        "leaked hidden set in query error: {query_err}"
    );
    assert!(
        !query_err.contains("export-lag"),
        "leaked hidden set in query error: {query_err}"
    );
    assert!(
        query_err.contains("storage"),
        "expected public sets in query error: {query_err}"
    );
}

#[test]
fn config_and_encryption_key_debug_redact_secrets() {
    let config = S2Config::new("super-secret-token");
    let debug = format!("{config:?}");
    assert!(!debug.contains("super-secret-token"));
    assert!(!debug.contains("cipher_suites"));

    let key: EncryptionKey = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        .parse()
        .unwrap();
    assert_eq!(format!("{key:?}"), "EncryptionKey(<redacted>)");
    assert!(key.to_header_value().is_sensitive());

    let raw = [0x42u8; 32];
    let from_bytes = EncryptionKey::from_bytes(&raw).unwrap();
    let from_b64 =
        EncryptionKey::from_base64("QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=").unwrap();
    assert_eq!(from_bytes.to_header_value(), from_b64.to_header_value());
    assert!(EncryptionKey::from_bytes(&[]).is_err());
    assert!(EncryptionKey::from_base64("").is_err());
    assert!(EncryptionKey::from_base64("not!base64").is_err());
}

#[test]
fn sequenced_record_command_roundtrip_and_metered_bytes() {
    let fence_cmd = CommandRecord::fence("token-1".parse().unwrap()).with_timestamp(99);
    let rec = AppendRecord::from(fence_cmd.clone());
    assert_eq!(fence_cmd.metered_bytes(), rec.metered_bytes());

    let input = AppendInput::new([rec.clone()]);
    assert_eq!(input.metered_bytes(), rec.metered_bytes());
    assert_eq!(AppendInput::from(rec.clone()), input);
    assert_eq!(AppendInput::from([rec.clone()]), input);
    assert_eq!(AppendInput::from(vec![rec.clone()]), input);
    assert_eq!([rec.clone()].into_iter().collect::<AppendInput>(), input);

    let seq = SequencedRecord::new(7, rec.body().clone(), rec.headers().to_vec(), 99);
    assert_eq!(seq.metered_bytes(), rec.metered_bytes());
    assert_eq!(
        seq.command(),
        Some(Command::Fence {
            fencing_token: "token-1".parse().unwrap(),
        })
    );

    let trim_rec = AppendRecord::from(CommandRecord::trim(42));
    let trim_seq =
        SequencedRecord::new(8, trim_rec.body().clone(), trim_rec.headers().to_vec(), 100);
    assert_eq!(trim_seq.command(), Some(Command::Trim { trim_point: 42 }));

    let normal_seq = SequencedRecord::new(9, bytes::Bytes::from_static(b"hello"), vec![], 101);
    assert_eq!(normal_seq.command(), None);

    let read_batch = ReadBatch::new(vec![seq.clone(), normal_seq.clone()], None);
    assert_eq!(
        read_batch.metered_bytes(),
        seq.metered_bytes() + normal_seq.metered_bytes()
    );
}

#[test]
fn error_helpers_debug_and_conversions() {
    use http::StatusCode;

    use crate::error::{
        AppendError, ErrorCode, ErrorContext, IndefiniteAppendError, ProtocolError, RequestError,
        S2Error, ServerError, SessionClosedError,
    };

    let server =
        ServerError::new(StatusCode::NOT_FOUND, "missing").with_code(ErrorCode::StreamNotFound);
    assert_eq!(server.error_code(), Some(ErrorCode::StreamNotFound));
    assert!(server.has_error_code(ErrorCode::StreamNotFound));
    assert!(!server.has_error_code(ErrorCode::BasinNotFound));
    let req_err = RequestError::Server(server);
    assert!(req_err.has_error_code(ErrorCode::StreamNotFound));
    let s2_err: S2Error = req_err.into();
    assert_eq!(s2_err.error_code(), Some(ErrorCode::StreamNotFound));
    assert!(s2_err.has_error_code(ErrorCode::StreamNotFound));

    // Clean Debug does not dump internal ErrorContext internals.
    let proto = ProtocolError::new_with_context(
        "bad frame",
        ErrorContext::for_stream(
            "append_session",
            &"my-basin".parse().unwrap(),
            &"my-stream".parse().unwrap(),
        ),
    );
    assert!(!proto.has_no_side_effects());
    let proto_dbg = format!("{proto:?}");
    assert!(!proto_dbg.contains("ErrorContext"));
    assert!(proto_dbg.contains("has_no_side_effects: false"));

    // Wrapper From conversions and into_* owned accessors.
    let indef = IndefiniteAppendError::new(AppendError::Server(ServerError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "boom",
    )));
    let s2_from_indef: S2Error = indef.clone().into();
    assert!(matches!(s2_from_indef, S2Error::IndefiniteAppend(_)));
    let append_from_indef: AppendError = indef.clone().into();
    assert!(matches!(
        append_from_indef,
        AppendError::IndefiniteAppend(_)
    ));
    assert!(matches!(
        indef.into_final_attempt_error(),
        AppendError::Server(_)
    ));

    let closed = SessionClosedError::<AppendError>::new(Some(AppendError::Protocol(proto)));
    let s2_from_closed: S2Error = closed.clone().into();
    assert!(matches!(s2_from_closed, S2Error::SessionClosed(_)));
    assert!(matches!(
        closed.into_failure(),
        Some(AppendError::Protocol(_))
    ));
}

#[test]
fn page_next_start_after_cursors_and_deleted_items() {
    let ts = Timestamp::from_second(1_700_000_000).unwrap();

    // Page<BasinInfo>: advances past deleting last item when has_more = true.
    let basin_a: BasinName = "basin-aaaa".parse().unwrap();
    let basin_b: BasinName = "basin-bbbb".parse().unwrap();
    let basin_page = Page::new(
        vec![
            BasinInfo::new(basin_a.clone(), ts),
            BasinInfo::new(basin_b.clone(), ts).with_deleted_at(ts),
        ],
        true,
    );
    assert_eq!(basin_page.next_start_after(), Some(basin_b.to_string()));
    assert_eq!(
        Page::new(vec![BasinInfo::new(basin_a, ts)], false).next_start_after(),
        None
    );
    assert_eq!(
        Page::<BasinInfo>::new(vec![], true).next_start_after(),
        None
    );

    // Page<StreamInfo>: advances past deleting last item when has_more = true.
    let stream_a: StreamName = "stream-a".parse().unwrap();
    let stream_b: StreamName = "stream-b".parse().unwrap();
    let stream_page = Page::new(
        vec![
            StreamInfo::new(stream_a.clone(), ts),
            StreamInfo::new(stream_b.clone(), ts).with_deleted_at(ts),
        ],
        true,
    );
    assert_eq!(stream_page.next_start_after(), Some(stream_b.to_string()));
    assert_eq!(
        Page::new(vec![StreamInfo::new(stream_a, ts)], false).next_start_after(),
        None
    );
    assert_eq!(
        Page::<StreamInfo>::new(vec![], true).next_start_after(),
        None
    );

    // Page<AccessTokenInfo>
    let tok_a: AccessTokenId = "tok-a".parse().unwrap();
    let tok_b: AccessTokenId = "tok-b".parse().unwrap();
    let tok_page = Page::new(
        vec![
            AccessTokenInfo::new(tok_a.clone(), AccessTokenScope::default()),
            AccessTokenInfo::new(tok_b.clone(), AccessTokenScope::default()),
        ],
        true,
    );
    assert_eq!(tok_page.next_start_after(), Some(tok_b.to_string()));
    assert_eq!(
        Page::new(
            vec![AccessTokenInfo::new(tok_a, AccessTokenScope::default())],
            false
        )
        .next_start_after(),
        None
    );
    assert_eq!(
        Page::<AccessTokenInfo>::new(vec![], true).next_start_after(),
        None
    );

    // Page<NetworkPolicyInfo>: uses the policy slug (not full `<slug>.<nonce>` ref).
    let ref_a: NetworkPolicyRef = "policy-a.aaaaaaaa".parse().unwrap();
    let ref_b: NetworkPolicyRef = "policy-b.bbbbbbbb".parse().unwrap();
    let np_page = Page::new(
        vec![
            NetworkPolicyInfo::new(ref_a.clone(), ts, NetworkPolicy::new()),
            NetworkPolicyInfo::new(ref_b.clone(), ts, NetworkPolicy::new()),
        ],
        true,
    );
    assert_eq!(np_page.next_start_after(), Some(ref_b.slug().to_string()));
    assert_eq!(
        Page::new(
            vec![NetworkPolicyInfo::new(ref_a, ts, NetworkPolicy::new())],
            false
        )
        .next_start_after(),
        None
    );
    assert_eq!(
        Page::<NetworkPolicyInfo>::new(vec![], true).next_start_after(),
        None
    );
}

#[test]
fn endpoint_host_rejects_invalid_ipv4_and_trailing_dot_ipv4_placeholder() {
    assert!(S2Endpoints::new("127.0.0.999", "{basin}.b.s2.dev").is_err());
    assert!(S2Endpoints::new("a.s2.dev", "127.0.0.999").is_err());
    assert!(S2Endpoints::new("https://a.s2.dev", "https://{basin}.127.0.0.1.").is_err());
    assert!(S2Endpoints::new("127.0.0.1.", "{basin}.b.s2.dev").is_err());
    // Valid DNS names with trailing dot or numeric non-TLD labels remain accepted.
    assert!(S2Endpoints::new("a.s2.dev.", "https://{basin}.123.example.com").is_ok());
}

#[test]
fn list_inputs_omit_empty_prefix_and_start_after_on_wire_and_validate_invalid() {
    assert!(ListBasinsInput::new().validate().is_ok());
    assert!(ListAllBasinsInput::new().validate().is_ok());
    assert!(
        ListBasinsInput::new()
            .with_prefix("my-basin")
            .with_start_after("my-basin-0")
            .validate()
            .is_ok()
    );
    assert!(
        ListAllBasinsInput::new()
            .with_prefix("INVALID")
            .validate()
            .is_err()
    );
    assert!(
        ListAllBasinsInput::new()
            .with_start_after("-bad")
            .validate()
            .is_err()
    );

    let b = ListBasinsInput::new().try_into_api().unwrap();
    assert!(b.prefix.is_none() && b.start_after.is_none());
    assert!(
        ListBasinsInput::new()
            .with_prefix("INVALID")
            .validate()
            .is_err()
    );
    assert!(
        ListBasinsInput::new()
            .with_prefix("INVALID")
            .try_into_api()
            .is_err()
    );
    assert!(
        ListBasinsInput::new()
            .with_start_after("-bad")
            .validate()
            .is_err()
    );
    assert!(
        ListBasinsInput::new()
            .with_start_after("-bad")
            .try_into_api()
            .is_err()
    );

    assert!(ListStreamsInput::new().validate().is_ok());
    assert!(ListAllStreamsInput::new().validate().is_ok());
    assert!(
        ListStreamsInput::new()
            .with_prefix("events/")
            .with_start_after("events/0")
            .validate()
            .is_ok()
    );
    assert!(
        ListAllStreamsInput::new()
            .with_prefix("bad\0name")
            .validate()
            .is_err()
    );
    assert!(
        ListAllStreamsInput::new()
            .with_start_after("bad\0")
            .validate()
            .is_err()
    );

    let s = ListStreamsInput::new().try_into_api().unwrap();
    assert!(s.prefix.is_none() && s.start_after.is_none());
    assert!(
        ListStreamsInput::new()
            .with_prefix("bad\0name")
            .validate()
            .is_err()
    );
    assert!(
        ListStreamsInput::new()
            .with_prefix("bad\0name")
            .try_into_api()
            .is_err()
    );
    assert!(
        ListStreamsInput::new()
            .with_start_after("bad\0")
            .validate()
            .is_err()
    );
    assert!(
        ListStreamsInput::new()
            .with_start_after("bad\0")
            .try_into_api()
            .is_err()
    );

    assert!(ListAccessTokensInput::new().validate().is_ok());
    assert!(ListAllAccessTokensInput::new().validate().is_ok());
    assert!(
        ListAccessTokensInput::new()
            .with_prefix("bad\0id")
            .validate()
            .is_err()
    );
    assert!(
        ListAllAccessTokensInput::new()
            .with_prefix("bad\0id")
            .validate()
            .is_err()
    );

    let t = ListAccessTokensInput::new().try_into_api().unwrap();
    assert!(t.prefix.is_none() && t.start_after.is_none());
    assert!(
        ListAccessTokensInput::new()
            .with_prefix("bad\0id")
            .try_into_api()
            .is_err()
    );

    assert!(ListNetworkPoliciesInput::new().validate().is_ok());
    assert!(ListAllNetworkPoliciesInput::new().validate().is_ok());
    assert!(
        ListNetworkPoliciesInput::new()
            .with_prefix("bad slug!")
            .validate()
            .is_err()
    );
    assert!(
        ListAllNetworkPoliciesInput::new()
            .with_prefix("bad slug!")
            .validate()
            .is_err()
    );

    let n = ListNetworkPoliciesInput::new().try_into_api().unwrap();
    assert!(n.prefix.is_none() && n.start_after.is_none());
    assert!(
        ListNetworkPoliciesInput::new()
            .with_prefix("bad slug!")
            .try_into_api()
            .is_err()
    );

    // ResourceSet::Prefix validates on AccessTokenScope::try_into_api.
    assert!(
        AccessTokenScope::new()
            .with_basins(ResourceSet::prefix("INVALID"))
            .try_into_api()
            .is_err()
    );
    assert!(
        AccessTokenScope::new()
            .with_streams(ResourceSet::prefix("bad\0stream"))
            .try_into_api()
            .is_err()
    );
    assert!(
        AccessTokenScope::new()
            .with_access_tokens(ResourceSet::prefix("bad\0tok"))
            .try_into_api()
            .is_err()
    );
    assert!(
        AccessTokenScope::new()
            .with_basins(ResourceSet::all())
            .with_streams(ResourceSet::all())
            .with_access_tokens(ResourceSet::all())
            .try_into_api()
            .is_ok()
    );
}

// spec: r1 A2c
#[test]
fn server_oversized_fencing_token_rejected_when_reused_for_writes() {
    let oversized = FencingToken::from_server("x".repeat(40));
    assert!(oversized.validate().is_err());

    // Batcher and Producer options reject oversized server tokens when opened (`A2c`).
    let rec = AppendRecord::new("payload");
    let cfg = crate::batching::BatchingConfig::new().with_fencing_token(oversized.clone());
    assert!(crate::batching::BatchIter::new([rec], cfg.clone()).is_err());
    assert!(
        crate::batching::TryBatchIter::new(
            std::iter::empty::<Result<AppendRecord, ()>>(),
            cfg.clone(),
        )
        .is_err()
    );
    assert!(
        crate::batching::Batcher::new(futures_util::stream::empty::<AppendRecord>(), cfg.clone())
            .is_err()
    );
    assert!(
        crate::batching::TryBatcher::new(
            futures_util::stream::empty::<Result<AppendRecord, ()>>(),
            cfg,
        )
        .is_err()
    );

    let s2 = crate::S2::new(
        S2Config::new("token")
            .with_endpoints(S2Endpoints::single("http://localhost:8080").unwrap()),
    )
    .unwrap();
    let stream = s2
        .basin("test-basin".parse().unwrap())
        .stream("test-stream".parse().unwrap());
    let err = stream
        .producer(crate::producer::ProducerConfig::new().with_fencing_token(oversized.clone()))
        .expect_err("oversized fencing token must fail when opening producer");
    assert!(
        matches!(err, crate::error::AppendError::Validation(_)),
        "{err:?}"
    );
    assert!(err.to_string().contains("producer"), "{err}");
    assert!(err.to_string().contains("test-basin"), "{err}");
    assert!(err.to_string().contains("test-stream"), "{err}");

    // BatchAccumulator::from_config rejects oversized server tokens eagerly, and a batch stamped
    // with one via AppendInput::with_fencing_token is still rejected by AppendInput::validate().
    assert!(
        crate::batching::BatchAccumulator::from_config(
            crate::batching::BatchingConfig::new().with_fencing_token(oversized.clone()),
        )
        .is_err()
    );
    let mut acc = crate::batching::BatchAccumulator::new();
    assert_eq!(
        acc.try_push(AppendRecord::new("ok")).unwrap(),
        crate::batching::BatchPush::Pushed
    );
    assert!(
        acc.finish()
            .unwrap()
            .with_fencing_token(oversized.clone())
            .validate()
            .is_err()
    );

    // CommandRecord::fence carrying an oversized server token is rejected on write validation.
    let fence_cmd = AppendRecord::from(CommandRecord::fence(oversized));
    assert!(fence_cmd.validate().is_err());
    assert!(AppendInput::from(fence_cmd.clone()).validate().is_err());
    assert!(
        crate::batching::BatchIter::new([fence_cmd], crate::batching::BatchingConfig::new())
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .is_err()
    );
}

// spec: r1 A2a, A2b, A2c, A2e
#[test]
fn append_record_and_input_validate_enforces_limits_and_equality() {
    use std::hash::{DefaultHasher, Hash, Hasher};

    let empty_rec = AppendRecord::new("");
    assert!(empty_rec.validate().is_ok());

    let max_rec = AppendRecord::new(vec![0u8; BatchLimits::MAX.bytes - 8]);
    assert!(max_rec.validate().is_ok());

    let oversized_record = AppendRecord::new(vec![0u8; BatchLimits::MAX.bytes]);
    let oversized_err = oversized_record.validate().unwrap_err();
    assert!(
        oversized_err
            .message
            .contains("record size in metered bytes"),
        "{oversized_err}"
    );

    let invalid_fence = AppendRecord::new(vec![b'x'; 37]).with_headers([Header::new("", "fence")]);
    assert!(invalid_fence.validate().is_err());

    assert!(
        AppendInput::new(std::iter::empty::<AppendRecord>())
            .validate()
            .is_err()
    );

    let too_many = AppendInput::new((0..=BatchLimits::MAX.records).map(|_| AppendRecord::new("")));
    assert!(too_many.validate().is_err());

    let single_oversized_err = AppendInput::from(oversized_record).validate().unwrap_err();
    assert!(
        single_oversized_err
            .message
            .contains("record size in metered bytes"),
        "{single_oversized_err}"
    );

    let half_plus = AppendRecord::new(vec![0u8; BatchLimits::MAX.bytes / 2]);
    assert!(half_plus.validate().is_ok());
    let batch_oversized_err = AppendInput::new([half_plus.clone(), half_plus])
        .validate()
        .unwrap_err();
    assert!(
        batch_oversized_err
            .message
            .contains("batch size in metered bytes"),
        "{batch_oversized_err}"
    );

    // Invalid fence command inside an otherwise <= 1 MiB batch is rejected.
    assert!(AppendInput::from(invalid_fence).validate().is_err());

    // match_seq_num + len overflow is rejected on both direct and accumulated inputs.
    assert!(
        AppendInput::from(empty_rec.clone())
            .with_match_seq_num(u64::MAX)
            .validate()
            .is_err()
    );

    // AppendInput from BatchAccumulator equals & hashes identically to a directly constructed
    // AppendInput, and still enforces match_seq_num overflow.
    let direct = AppendInput::new([AppendRecord::new("a"), AppendRecord::new("b")]);
    let mut acc = crate::batching::BatchAccumulator::new();
    assert_eq!(
        acc.try_push(AppendRecord::new("a")).unwrap(),
        crate::batching::BatchPush::Pushed
    );
    assert_eq!(
        acc.try_push(AppendRecord::new("b")).unwrap(),
        crate::batching::BatchPush::Pushed
    );
    let accumulated = acc.finish().unwrap();
    assert!(accumulated.validate().is_ok());
    assert_eq!(direct, accumulated);
    let hash_of = |v: &AppendInput| {
        let mut h = DefaultHasher::new();
        v.hash(&mut h);
        h.finish()
    };
    assert_eq!(hash_of(&direct), hash_of(&accumulated));
    assert!(
        accumulated
            .with_match_seq_num(u64::MAX - 1)
            .validate()
            .is_err()
    );
}

// spec: r1 T5b
#[test]
fn read_retry_policy_roundtrip_and_read_input_default() {
    assert_eq!(ReadRetryPolicy::default(), ReadRetryPolicy::Budgeted);
    assert_eq!(ReadRetryPolicy::Budgeted.as_str(), "budgeted");
    assert_eq!(ReadRetryPolicy::Unbounded.as_str(), "unbounded");
    assert_eq!(
        "budgeted".parse::<ReadRetryPolicy>().unwrap(),
        ReadRetryPolicy::Budgeted
    );
    assert_eq!(
        "unbounded".parse::<ReadRetryPolicy>().unwrap(),
        ReadRetryPolicy::Unbounded
    );
    assert_eq!(ReadRetryPolicy::Unbounded.to_string(), "unbounded");
    assert_eq!(ReadRetryPolicy::Budgeted.as_ref(), "budgeted");
    assert!("invalid".parse::<ReadRetryPolicy>().is_err());

    let input = ReadInput::new(ReadStart::SeqNum(0));
    assert_eq!(input.retry_policy(), ReadRetryPolicy::Budgeted);
    assert_eq!(
        input
            .with_retry_policy(ReadRetryPolicy::Unbounded)
            .retry_policy(),
        ReadRetryPolicy::Unbounded
    );
}

fn hash_of<T: std::hash::Hash>(value: &T) -> u64 {
    use std::hash::Hasher as _;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

#[test]
fn open_string_enums_wire_identity_eq_hash_ord_and_canonical_parsing() {
    fn assert_open_enum<T>(
        known: T,
        unknown_same: T,
        wire: &str,
        unknown_other: T,
        other_wire: &str,
    ) where
        T: Clone
            + Eq
            + Ord
            + std::hash::Hash
            + std::fmt::Debug
            + std::fmt::Display
            + AsRef<str>
            + for<'a> From<&'a str>
            + From<String>
            + std::str::FromStr<Err = std::convert::Infallible>,
    {
        assert_eq!(known, unknown_same);
        assert_eq!(hash_of(&known), hash_of(&unknown_same));
        assert_eq!(known.cmp(&unknown_same), std::cmp::Ordering::Equal);
        assert_ne!(known, unknown_other);
        assert_eq!(known.cmp(&unknown_other), wire.cmp(other_wire));

        // Canonical parsing turns known wire strings into the typed variant, not Unknown.
        let parsed_ref = T::from(wire);
        let parsed_owned = T::from(wire.to_owned());
        let parsed_str: T = wire.parse().unwrap();
        assert_eq!(format!("{parsed_ref:?}"), format!("{known:?}"));
        assert_eq!(format!("{parsed_owned:?}"), format!("{known:?}"));
        assert_eq!(format!("{parsed_str:?}"), format!("{known:?}"));

        // Unrecognized wire names round-trip cleanly via Unknown.
        assert_eq!(T::from(other_wire), unknown_other);
        assert_eq!(T::from(other_wire.to_owned()), unknown_other);
        assert_eq!(other_wire.parse::<T>().unwrap(), unknown_other);
        assert_eq!(unknown_other.as_ref(), other_wire);
        assert_eq!(unknown_other.to_string(), other_wire);
    }

    assert_open_enum(
        EncryptionAlgorithm::Aegis256,
        EncryptionAlgorithm::Unknown("aegis-256".to_owned()),
        "aegis-256",
        EncryptionAlgorithm::Unknown("xchacha20".to_owned()),
        "xchacha20",
    );
    assert_open_enum(
        TimestampingMode::ClientRequire,
        TimestampingMode::Unknown("client-require".to_owned()),
        "client-require",
        TimestampingMode::Unknown("server-strict".to_owned()),
        "server-strict",
    );
    assert_open_enum(
        Operation::Read,
        Operation::Unknown("read".to_owned()),
        "read",
        Operation::Unknown("future-op".to_owned()),
        "future-op",
    );
    assert_open_enum(
        TimeseriesInterval::Hour,
        TimeseriesInterval::Unknown("hour".to_owned()),
        "hour",
        TimeseriesInterval::Unknown("week".to_owned()),
        "week",
    );
    assert_open_enum(
        MetricUnit::Seconds,
        MetricUnit::Unknown("seconds".to_owned()),
        "seconds",
        MetricUnit::Unknown("milliseconds".to_owned()),
        "milliseconds",
    );
    assert_open_enum(
        MetricUnit::Usd,
        MetricUnit::Unknown("usd".to_owned()),
        "usd",
        MetricUnit::Unknown("milliseconds".to_owned()),
        "milliseconds",
    );
}

#[test]
fn access_token_scope_ops_are_deduped_sorted_and_hashable() {
    let scope = AccessTokenScope::from_op_groups(OperationGroupPermissions::all_read_only())
        .with_ops([
            Operation::Read,
            Operation::Unknown("read".to_owned()),
            Operation::Append,
            Operation::Unknown("zzz-future".to_owned()),
        ]);
    assert_eq!(
        scope.op_groups(),
        Some(OperationGroupPermissions::all_read_only())
    );
    let ordered: Vec<&str> = scope.ops().iter().map(Operation::as_str).collect();
    assert_eq!(ordered, vec!["append", "read", "zzz-future"]);

    let info = AccessTokenInfo::new("tok-1".parse().unwrap(), scope.clone());
    let issue = IssueAccessTokenInput::new("tok-1".parse().unwrap(), scope.clone());
    assert_eq!(hash_of(&scope), hash_of(&scope.clone()));
    assert_eq!(hash_of(&info), hash_of(&info.clone()));
    assert_eq!(hash_of(&issue), hash_of(&issue.clone()));

    let api_scope = scope.try_into_api().unwrap();
    let api_ops_raw = api_scope.ops.unwrap();
    let api_ops: Vec<&str> = api_ops_raw
        .iter()
        .map(|op| match op {
            api::MaybeKnown::Known(k) => match k {
                api::access::Operation::Append => "append",
                api::access::Operation::Read => "read",
                _ => "other",
            },
            api::MaybeKnown::Unknown(s) => s.as_str(),
        })
        .collect();
    assert_eq!(api_ops, vec!["append", "read", "zzz-future"]);
}

// spec: r1 F3
#[test]
fn non_exhaustive_request_enums_are_closed_internally() {
    fn assert_closed(
        c: Compression,
        am: AccountMetricSet,
        bm: BasinMetricSet,
        sm: StreamMetricSet,
    ) {
        match c {
            Compression::None => {}
            #[cfg(feature = "gzip")]
            Compression::Gzip => {}
            #[cfg(feature = "zstd")]
            Compression::Zstd => {}
        }
        match am {
            AccountMetricSet::ActiveBasins(_)
            | AccountMetricSet::AccountOps(_, _)
            | AccountMetricSet::EstimatedBillableUsage(_, _)
            | AccountMetricSet::TokenActivity(_) => {}
        }
        match bm {
            BasinMetricSet::Storage(_)
            | BasinMetricSet::AppendOps(_, _)
            | BasinMetricSet::ReadOps(_, _)
            | BasinMetricSet::ReadThroughput(_, _)
            | BasinMetricSet::AppendThroughput(_, _)
            | BasinMetricSet::BasinOps(_, _)
            | BasinMetricSet::ExportThroughput(_, _)
            | BasinMetricSet::ExportLag(_, _) => {}
        }
        match sm {
            StreamMetricSet::Storage(_) => {}
        }
    }
    let range = Timestamp::from_second(0).unwrap()..Timestamp::from_second(60).unwrap();
    assert_closed(
        Compression::None,
        AccountMetricSet::ActiveBasins(range.clone()),
        BasinMetricSet::Storage(range.clone()),
        StreamMetricSet::Storage(range),
    );
}

#[test]
fn validation_error_shape_and_certificate_der_reexport() {
    let err = ValidationError::new("bad config");
    assert_eq!(err.message, "bad config");
    assert_eq!(err.to_string(), "bad config");
    assert_eq!(ValidationError::from("bad config"), err);
    assert_eq!(ValidationError::from(String::from("bad config")), err);

    // CertificateDer is re-exported alongside RootCertStore so callers need no extra dependency.
    let cert = CertificateDer::from(vec![0x30, 0x00]);
    let mut store = RootCertStore::empty();
    let _ = store.add(cert);
}

#[test]
fn identifier_debug_is_quoted() {
    // Quoted Debug protects arbitrary UTF-8 names from corrupting struct Debug output.
    let tricky_stream: StreamName = "foo, bar\n\"baz\"".parse().unwrap();
    assert_eq!(format!("{tricky_stream:?}"), "\"foo, bar\\n\\\"baz\\\"\"");
    let basin: BasinName = "my-basin-01".parse().unwrap();
    assert_eq!(format!("{basin:?}"), "\"my-basin-01\"");
    let tok: AccessTokenId = "tok, 1".parse().unwrap();
    assert_eq!(format!("{tok:?}"), "\"tok, 1\"");
    let loc: LocationName = "aws:us-east-1".parse().unwrap();
    assert_eq!(format!("{loc:?}"), "\"aws:us-east-1\"");
    let slug: NetworkPolicySlug = "corp_net".parse().unwrap();
    assert_eq!(format!("{slug:?}"), "\"corp_net\"");
    let pref: NetworkPolicyRef = "corp_net.a1b2c3d4".parse().unwrap();
    assert_eq!(format!("{pref:?}"), "\"corp_net.a1b2c3d4\"");
    assert_eq!(format!("{:?}", pref.nonce()), "\"a1b2c3d4\"");
    let cidr: Cidr = "203.0.113.0/24".parse().unwrap();
    assert_eq!(format!("{cidr:?}"), "\"203.0.113.0/24\"");
    let vpce: VpcEndpointId = "vpce-0a1b2c3d".parse().unwrap();
    assert_eq!(format!("{vpce:?}"), "\"vpce-0a1b2c3d\"");
}

#[test]
fn listing_and_tickets_are_send_sync_unpin_and_read_input_is_copy() {
    fn assert_send_sync_unpin<T: Send + Sync + Unpin>() {}
    fn assert_copy<T: Copy>() {}
    assert_send_sync_unpin::<Listing<BasinInfo>>();
    assert_send_sync_unpin::<Listing<StreamInfo>>();
    assert_send_sync_unpin::<crate::session::AppendSessionStatus>();
    assert_send_sync_unpin::<crate::session::AppendSessionState>();
    assert_send_sync_unpin::<crate::producer::ProducerState>();
    assert_send_sync_unpin::<crate::session::BatchTicket>();
    assert_send_sync_unpin::<crate::producer::RecordTicket>();
    assert_send_sync_unpin::<crate::session::ReadEvent>();
    assert_send_sync_unpin::<crate::session::ReadBatchEvent>();
    assert_send_sync_unpin::<RetryConfig>();
    assert_send_sync_unpin::<RetryEvent>();
    assert_copy::<ReadInput>();
}

#[test]
fn resource_set_exact_matches_variant() {
    let basin: BasinName = "my-basin-01".parse().unwrap();
    assert_eq!(ResourceSet::exact(basin.clone()), ResourceSet::Exact(basin));
}

#[test]
fn server_error_with_no_side_effects_preserves_definite_guarantees() {
    use http::StatusCode;

    use crate::error::{ErrorCode, ServerError};

    let err_500 = ServerError::new(StatusCode::INTERNAL_SERVER_ERROR, "boom");
    assert!(!err_500.has_no_side_effects());
    let err_500_ro = err_500.with_no_side_effects(true);
    assert!(err_500_ro.has_no_side_effects());
    assert!(!err_500_ro.with_no_side_effects(false).has_no_side_effects());

    // HTTP 412 and definite known ErrorCodes stay definite even when the flag is cleared.
    let err_412 =
        ServerError::new(StatusCode::PRECONDITION_FAILED, "mismatch").with_no_side_effects(false);
    assert!(err_412.has_no_side_effects());

    let err_404_definite = ServerError::new(StatusCode::NOT_FOUND, "missing")
        .with_code(ErrorCode::StreamNotFound)
        .with_no_side_effects(false);
    assert!(err_404_definite.has_no_side_effects());
}

#[test]
fn command_record_fence_preserves_zero_copy_tight_strings_and_drops_spare_capacity() {
    // Tightly sized token moves into Bytes without copying.
    let tight: FencingToken = "tight-token".parse().unwrap();
    let tight_ptr = tight.as_bytes().as_ptr();
    let tight_rec = AppendRecord::from(CommandRecord::fence(tight));
    assert_eq!(tight_rec.body().as_ref(), b"tight-token");
    assert_eq!(tight_rec.body().as_ptr(), tight_ptr);

    // Over-allocated caller String copies only the token bytes instead of pinning spare capacity.
    let mut oversized = String::with_capacity(4096);
    oversized.push_str("small");
    let oversized_ptr = oversized.as_ptr();
    let tok = FencingToken::try_from(oversized).unwrap();
    let rec = AppendRecord::from(CommandRecord::fence(tok));
    assert_eq!(rec.body().as_ref(), b"small");
    assert_ne!(rec.body().as_ptr(), oversized_ptr);

    // Empty token with large spare capacity produces an empty Bytes without pinning the buffer.
    let empty_oversized = String::with_capacity(4096);
    let empty_tok = FencingToken::try_from(empty_oversized).unwrap();
    let empty_rec = AppendRecord::from(CommandRecord::fence(empty_tok));
    assert!(empty_rec.body().is_empty());
}

// spec: r1 C3
#[test]
fn endpoint_authority_rejects_trailing_characters_after_bracketed_ipv6() {
    for bad in [
        "https://[::1]extra:443",
        "http://[::1]extra:8080",
        "https://[::1]extra",
        "https://[::1]:+443",
        "https://[::1]:0",
        "https://[::1]:99999",
    ] {
        assert!(
            S2Endpoints::single(bad).is_err(),
            "C3: malformed IPv6 endpoint `{bad}` must fail validation"
        );
    }
    assert!(S2Endpoints::new("https://a.example.com", "https://{basin}.[::1]extra:443").is_err());

    for good in ["https://[::1]:443", "https://[::1]", "[::1]:8080"] {
        assert!(
            S2Endpoints::single(good).is_ok(),
            "C3: valid IPv6 endpoint `{good}` must pass validation"
        );
    }

    // Arbitrarily zero-padded decimal ports are canonicalized rather than overflowing `http::Uri`.
    let zero_padded = format!("https://example.com:{}443", "0".repeat(70_000));
    let ep = S2Endpoints::single(&zero_padded).unwrap();
    assert_eq!(ep.account_endpoint(), "https://example.com:443");
    assert!(crate::S2::new(S2Config::new("tok").with_endpoints(ep)).is_ok());

    // A 253-byte `{basin}.` parent zone leaves no room for any valid 8-byte basin name.
    let long_zone = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(long_zone.len(), 253);
    assert!(
        S2Endpoints::new(
            "https://a.example.com",
            format!("https://{{basin}}.{long_zone}")
        )
        .is_err()
    );

    // Host casing is normalized to ASCII lowercase so `S2Endpoints` `Eq`/`Hash` match
    // RFC 3986 / `http::uri::Authority` semantics.
    let hash_of = |ep: &S2Endpoints| {
        use std::hash::{Hash as _, Hasher as _};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        ep.hash(&mut h);
        h.finish()
    };
    let upper_single = S2Endpoints::single("HTTPS://EXAMPLE.COM:8443/").unwrap();
    let lower_single = S2Endpoints::single("https://example.com:8443").unwrap();
    assert_eq!(upper_single, lower_single);
    assert_eq!(hash_of(&upper_single), hash_of(&lower_single));
    assert_eq!(upper_single.account_endpoint(), "https://example.com:8443");

    let upper_ipv6 = S2Endpoints::single("https://[2001:DB8::1]:8443").unwrap();
    let lower_ipv6 = S2Endpoints::single("https://[2001:db8::1]:8443").unwrap();
    assert_eq!(upper_ipv6, lower_ipv6);
    assert_eq!(hash_of(&upper_ipv6), hash_of(&lower_ipv6));

    let upper_cloud = S2Endpoints::new("A.S2.DEV", "{basin}.B.S2.DEV").unwrap();
    assert_eq!(upper_cloud, S2Endpoints::cloud());
    assert_eq!(hash_of(&upper_cloud), hash_of(&S2Endpoints::cloud()));

    // Paths, queries, and fragments after a port report a clean authority error rather than a
    // port-range error.
    for with_suffix in [
        "https://example.com:80/path",
        "https://example.com:80?q=1",
        "https://example.com:80#frag",
    ] {
        let err = S2Endpoints::single(with_suffix).unwrap_err();
        assert!(
            err.message
                .contains("path, query, and fragment are not allowed"),
            "unexpected error for `{with_suffix}`: {err}"
        );
    }
}

#[test]
fn retry_event_fixture_constructors_populate_fields_and_debug() {
    use crate::error::{ConnectError, ErrorCode, S2Error, ServerError};

    let base = RetryEvent::new(
        "read_session",
        2,
        Duration::from_millis(250),
        ConnectError::new("connection refused"),
    );
    assert_eq!(base.operation(), "read_session");
    assert_eq!(base.basin(), None);
    assert_eq!(base.stream(), None);
    assert_eq!(base.attempt(), 2);
    assert_eq!(base.max_attempts(), None);
    assert_eq!(base.delay(), Duration::from_millis(250));
    assert!(matches!(base.error(), S2Error::Connect(_)));
    let base_dbg = format!("{base:?}");
    assert!(base_dbg.contains("read_session"));
    assert!(!base_dbg.contains("basin"));
    assert!(!base_dbg.contains("stream"));

    let basin: BasinName = "my-basin".parse().unwrap();
    let stream: StreamName = "my-stream".parse().unwrap();
    let full = RetryEvent::new(
        "producer",
        1,
        Duration::from_millis(100),
        ServerError::from_error_code(ErrorCode::Unavailable, "try again"),
    )
    .with_basin(basin.clone())
    .with_stream(stream.clone())
    .with_max_attempts(5);
    assert_eq!(full.operation(), "producer");
    assert_eq!(full.basin(), Some(&basin));
    assert_eq!(full.stream(), Some(&stream));
    assert_eq!(full.attempt(), 1);
    assert_eq!(full.max_attempts(), Some(5));
    assert_eq!(full.delay(), Duration::from_millis(100));
    assert!(full.error().has_error_code(ErrorCode::Unavailable));
    let full_dbg = format!("{full:?}");
    assert!(full_dbg.contains("my-basin"));
    assert!(full_dbg.contains("my-stream"));
}

#[tokio::test]
async fn listing_drops_inner_stream_on_eof() {
    use std::sync::Arc;

    use futures_core::FusedStream;

    let guard = Arc::new(());
    let held = Arc::clone(&guard);
    let mut yielded = false;
    let mut listing = Listing::new(futures_util::stream::poll_fn(move |_cx| {
        let _keep = &held;
        if !yielded {
            yielded = true;
            std::task::Poll::Ready(Some(Ok(1u32)))
        } else {
            std::task::Poll::Ready(None)
        }
    }));

    assert!(!listing.is_terminated());
    assert_eq!(Arc::strong_count(&guard), 2);
    assert_eq!(listing.next().await.unwrap().unwrap(), 1);
    assert!(!listing.is_terminated());
    assert_eq!(Arc::strong_count(&guard), 2);
    assert!(listing.next().await.is_none());
    assert!(listing.is_terminated());
    assert_eq!(Arc::strong_count(&guard), 1);
    assert!(listing.next().await.is_none());
}
