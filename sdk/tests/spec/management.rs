use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::StreamExt as _;
use s2_sdk::{
    error::{AppendError, RequestError},
    types::{
        AccessTokenId, AccessTokenScope, AppendRetryPolicy, BasinReconfiguration,
        CreateNetworkPolicyInput, DeleteOnEmptyReconfiguration, EnsureBasinInput, EnsureOutput,
        EnsureStreamInput, IssueAccessTokenInput, ListAccessTokensInput, ListAllAccessTokensInput,
        ListAllBasinsInput, ListAllNetworkPoliciesInput, ListAllStreamsInput, ListBasinsInput,
        ListNetworkPoliciesInput, ListStreamsInput, NetworkPolicy, Operation,
        OperationGroupPermissions, PublicNetPolicy, Reconfigure, RetentionPolicy,
        StreamReconfiguration, TimestampingMode, TimestampingReconfiguration,
    },
};

use crate::support::*;

// spec: r1 M2
#[tokio::test]
async fn spec_m2_ensure_output_variants() {
    let (basin_name, stream_name) = test_basin_and_stream();
    let basin_json = r#"{"name":"test-basin","scope":"aws:us-east-1","state":"active","created_at":"2026-01-01T00:00:00Z"}"#;
    let stream_json = r#"{"name":"test-stream","created_at":"2026-01-01T00:00:00Z"}"#;

    // Verify `s2-provision-result` header handling AND status-code fallback (201 -> Created,
    // 200 -> Updated) over HTTP for both ensure_basin and ensure_stream.
    let server = MockH2Server::from_responses([
        CannedResponse::new(201, basin_json).with_header("s2-provision-result", "created"),
        CannedResponse::new(200, basin_json).with_header("s2-provision-result", "updated"),
        CannedResponse::new(200, basin_json).with_header("s2-provision-result", "noop"),
        CannedResponse::new(201, basin_json),
        CannedResponse::new(200, basin_json),
        CannedResponse::new(201, stream_json).with_header("s2-provision-result", "created"),
        CannedResponse::new(200, stream_json).with_header("s2-provision-result", "noop"),
        CannedResponse::new(200, stream_json),
    ])
    .await;
    let s2 = server.client(no_retry_config());

    assert!(matches!(
        s2.ensure_basin(EnsureBasinInput::new(basin_name.clone()))
            .await
            .unwrap(),
        EnsureOutput::Created(_)
    ));
    assert!(matches!(
        s2.ensure_basin(EnsureBasinInput::new(basin_name.clone()))
            .await
            .unwrap(),
        EnsureOutput::Updated(_)
    ));
    assert!(matches!(
        s2.ensure_basin(EnsureBasinInput::new(basin_name.clone()))
            .await
            .unwrap(),
        EnsureOutput::Noop(_)
    ));
    assert!(matches!(
        s2.ensure_basin(EnsureBasinInput::new(basin_name.clone()))
            .await
            .unwrap(),
        EnsureOutput::Created(_)
    ));
    assert!(matches!(
        s2.ensure_basin(EnsureBasinInput::new(basin_name.clone()))
            .await
            .unwrap(),
        EnsureOutput::Updated(_)
    ));

    let basin = s2.basin(basin_name);
    assert!(matches!(
        basin
            .ensure_stream(EnsureStreamInput::new(stream_name.clone()))
            .await
            .unwrap(),
        EnsureOutput::Created(_)
    ));
    assert!(matches!(
        basin
            .ensure_stream(EnsureStreamInput::new(stream_name.clone()))
            .await
            .unwrap(),
        EnsureOutput::Noop(_)
    ));
    assert!(matches!(
        basin
            .ensure_stream(EnsureStreamInput::new(stream_name))
            .await
            .unwrap(),
        EnsureOutput::Updated(_)
    ));
}

// spec: r1 M3
#[tokio::test]
async fn spec_m3_reconfiguration_three_states() {
    let bodies = Arc::new(Mutex::new(Vec::<serde_json::Value>::new()));
    let server = MockH2Server::start({
        let bodies = bodies.clone();
        move |_conn_id, req, respond| {
            let bodies = bodies.clone();
            async move {
                let raw = drain_body(&mut req.into_body()).await;
                let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
                bodies.lock().unwrap().push(parsed);
                send_json(respond, 200, "{}");
            }
        }
    })
    .await;

    let (basin_name, stream_name) = test_basin_and_stream();
    let s2 = server.client(no_retry_config());
    let basin = s2.basin(basin_name.clone());

    // Unchanged (default): fields omitted in serialized JSON.
    basin
        .reconfigure_stream(stream_name.clone(), StreamReconfiguration::new())
        .await
        .unwrap();

    // Set to a new value.
    basin
        .reconfigure_stream(
            stream_name.clone(),
            StreamReconfiguration::new()
                .with_storage_class("express")
                .with_retention_policy(RetentionPolicy::Infinite)
                .with_timestamping(
                    TimestampingReconfiguration::new()
                        .with_mode(TimestampingMode::Arrival)
                        .with_uncapped(true),
                )
                .with_delete_on_empty(DeleteOnEmptyReconfiguration::new().with_min_age_secs(60)),
        )
        .await
        .unwrap();

    // Reset to server default: serialized as explicit JSON null.
    basin
        .reconfigure_stream(
            stream_name.clone(),
            StreamReconfiguration::new()
                .reset_storage_class()
                .reset_retention_policy()
                .reset_timestamping()
                .reset_delete_on_empty(),
        )
        .await
        .unwrap();

    // Nested reset helpers.
    basin
        .reconfigure_stream(
            stream_name,
            StreamReconfiguration::new()
                .with_timestamping(
                    TimestampingReconfiguration::new()
                        .reset_mode()
                        .reset_uncapped(),
                )
                .with_delete_on_empty(DeleteOnEmptyReconfiguration::new().reset_min_age_secs()),
        )
        .await
        .unwrap();

    let basin_reset = BasinReconfiguration::new()
        .reset_default_stream_config()
        .reset_stream_cipher()
        .reset_create_stream_on_append()
        .reset_create_stream_on_read();
    assert_eq!(basin_reset.default_stream_config(), Reconfigure::Reset);
    assert_eq!(basin_reset.stream_cipher(), Reconfigure::Reset);
    assert_eq!(basin_reset.create_stream_on_append(), Reconfigure::Reset);
    assert_eq!(basin_reset.create_stream_on_read(), Reconfigure::Reset);
    s2.reconfigure_basin(basin_name, basin_reset).await.unwrap();

    let captured = bodies.lock().unwrap();
    assert_eq!(captured.len(), 5);
    assert_eq!(captured[0], serde_json::json!({}));
    assert_eq!(captured[1]["storage_class"], "express");
    assert_eq!(captured[1]["timestamping"]["mode"], "arrival");
    assert_eq!(captured[1]["timestamping"]["uncapped"], true);
    assert_eq!(captured[1]["delete_on_empty"]["min_age_secs"], 60);
    assert_eq!(
        captured[2],
        serde_json::json!({
            "storage_class": null,
            "retention_policy": null,
            "timestamping": null,
            "delete_on_empty": null,
        })
    );
    assert_eq!(
        captured[3],
        serde_json::json!({
            "timestamping": { "mode": null, "uncapped": null },
            "delete_on_empty": { "min_age_secs": null },
        })
    );
    assert_eq!(
        captured[4],
        serde_json::json!({
            "default_stream_config": null,
            "stream_cipher": null,
            "create_stream_on_append": null,
            "create_stream_on_read": null,
        })
    );
}

// spec: r1 T2d
#[tokio::test]
async fn spec_t2d_definite_only_retries_for_token_and_network_policy() {
    let fast_retry_3 = fast_retry_config(3);

    let token_input = || {
        IssueAccessTokenInput::new(
            "tok-1".parse::<AccessTokenId>().unwrap(),
            AccessTokenScope::from_op_groups(OperationGroupPermissions::all_read_write()),
        )
    };
    let policy_input = || {
        CreateNetworkPolicyInput::new(
            "pol-1".parse().unwrap(),
            NetworkPolicy::new().with_public_net(PublicNetPolicy::Cidrs(vec![
                "192.0.2.0/24".parse().unwrap(),
            ])),
        )
    };

    // 1. issue_access_token does NOT retry indefinite 503 unavailable
    let server = MockH2Server::from_responses([CannedResponse::new(
        503,
        r#"{"code":"unavailable","message":"busy"}"#,
    )])
    .await;
    let err = server
        .client(fast_retry_3)
        .issue_access_token(token_input())
        .await
        .expect_err("must not retry indefinite error");
    assert!(matches!(err, RequestError::Server(_)));
    assert_eq!(server.request_count(), 1);

    // 2. issue_access_token DOES retry definite 503 server_draining
    let server = MockH2Server::from_responses([
        CannedResponse::new(503, r#"{"code":"server_draining","message":"draining"}"#),
        CannedResponse::new(201, r#"{"access_token":"secret-tok"}"#),
    ])
    .await;
    let tok = server
        .client(fast_retry_3)
        .issue_access_token(token_input())
        .await
        .expect("must retry definite server_draining");
    assert_eq!(tok, "secret-tok");
    assert_eq!(server.request_count(), 2);

    // 3. create_network_policy does NOT retry indefinite 503 unavailable
    let server = MockH2Server::from_responses([CannedResponse::new(
        503,
        r#"{"code":"unavailable","message":"busy"}"#,
    )])
    .await;
    let err = server
        .client(fast_retry_3)
        .create_network_policy(policy_input())
        .await
        .expect_err("must not retry indefinite error");
    assert!(matches!(err, RequestError::Server(_)));
    assert_eq!(server.request_count(), 1);

    // 4. create_network_policy DOES retry definite 429 rate_limited
    let server = MockH2Server::from_responses([
        CannedResponse::new(429, r#"{"code":"rate_limited","message":"slow down"}"#),
        CannedResponse::new(
            201,
            r#"{"id":"pol-1.abcd1234","slug":"pol-1","created_at":"2026-01-01T00:00:00Z","policy":{"public_net":{"cidrs":["192.0.2.0/24"]}}}"#,
        ),
    ])
    .await;
    let info = server
        .client(fast_retry_3)
        .create_network_policy(policy_input())
        .await
        .expect("must retry definite rate_limited");
    assert_eq!(info.id.slug().as_ref(), "pol-1");
    assert_eq!(server.request_count(), 2);

    // 5. AppendRetryPolicy::NoSideEffects must NOT retry indefinite 503 unavailable even if the
    //    server replies immediately before consuming request body frames (T2c/T2d).
    let early_503 = MockH2Server::start(|_conn_id, _req, respond| async move {
        send_json(respond, 503, r#"{"code":"unavailable","message":"busy"}"#);
    })
    .await;
    let err = early_503
        .stream(fast_retry_3.with_append_retry_policy(AppendRetryPolicy::NoSideEffects))
        .append(sample_append_input())
        .await
        .expect_err("NoSideEffects must not retry indefinite 503");
    assert!(matches!(err, AppendError::Server(_)), "{err:?}");
    assert_eq!(early_503.request_count(), 1);
}

// spec: r1 M5, M6, M7, M8
#[tokio::test]
async fn spec_m5_m6_m7_m8_issue_token_and_list_pagination() {
    let seen_start_after = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let server = MockH2Server::start({
        let seen_start_after = seen_start_after.clone();
        move |_conn_id, req, respond| {
            let seen_start_after = seen_start_after.clone();
            async move {
                let method = req.method().clone();
                let path = req.uri().path().to_owned();
                let params = query_pairs(req.uri());
                let _ = drain_body(&mut req.into_body()).await;

                let payload: &[u8] = if method == http::Method::POST && path == "/v1/access-tokens" {
                    br#"{"access_token":"s2_issued_secret_val"}"#
                } else if method == http::Method::GET && path == "/v1/basins" {
                    let sa = params.get("start_after").cloned().filter(|s| !s.is_empty());
                    seen_start_after.lock().unwrap().push(sa.clone());
                    match sa.as_deref() {
                        None => br#"{
                            "basins": [
                                {"name":"basin-0001","created_at":"2026-01-01T00:00:00Z","deleted_at":"2026-01-02T00:00:00Z"},
                                {"name":"basin-0002","created_at":"2026-01-01T00:00:00Z","deleted_at":"2026-01-02T00:00:00Z"}
                            ],
                            "has_more": true
                        }"#,
                        Some("basin-0002") => br#"{
                            "basins": [
                                {"name":"basin-0003","created_at":"2026-01-01T00:00:00Z"}
                            ],
                            "has_more": false
                        }"#,
                        _ => br#"{"basins":[],"has_more":false}"#,
                    }
                } else {
                    br#"{"streams":[],"has_more":false}"#
                };

                send_json(respond, 200, payload);
            }
        }
    })
    .await;

    let s2 = server.client(no_retry_config());

    // M5: issue_access_token returns secret.
    let token_id: AccessTokenId = "m5-test-token".parse().unwrap();
    let scope = AccessTokenScope::from_ops([Operation::ListBasins]);
    let secret = s2
        .issue_access_token(IssueAccessTokenInput::new(token_id, scope))
        .await
        .unwrap();
    assert_eq!(secret, "s2_issued_secret_val");

    // M6 + M8: list_basins returns exact server page including deleting basins.
    let page = s2.list_basins(ListBasinsInput::new()).await.unwrap();
    assert_eq!(page.values.len(), 2);
    assert!(page.has_more);
    assert!(page.values.iter().all(|b| b.deleted_at.is_some()));

    // M7 + M8: list_all_basins excludes deleting by default and advances start_after from the
    // unfiltered last item (`basin-0002`).
    seen_start_after.lock().unwrap().clear();
    let active: Vec<String> = s2
        .list_all_basins(ListAllBasinsInput::new())
        .map(|r| r.unwrap().name.to_string())
        .collect()
        .await;
    assert_eq!(active, vec!["basin-0003"]);
    assert_eq!(
        *seen_start_after.lock().unwrap(),
        vec![None, Some("basin-0002".to_owned())]
    );

    // M8: with include_deleted = true, yields deleting basins too.
    let all: Vec<String> = s2
        .list_all_basins(ListAllBasinsInput::new().with_include_deleted(true))
        .map(|r| r.unwrap().name.to_string())
        .collect()
        .await;
    assert_eq!(all, vec!["basin-0001", "basin-0002", "basin-0003"]);

    // Verify list_streams / list_all_streams work as well.
    let basin = s2.basin("test-basin-1".parse().unwrap());
    let spage = basin.list_streams(ListStreamsInput::new()).await.unwrap();
    assert!(spage.values.is_empty());
    let sall: Vec<_> = basin
        .list_all_streams(ListAllStreamsInput::new())
        .collect()
        .await;
    assert!(sall.is_empty());
}

// spec: r1 M4
#[tokio::test]
async fn spec_m4_delete_idempotency_and_error_discrimination() {
    let (basin_name, stream_name) = test_basin_and_stream();
    let token_id: AccessTokenId = "m4-token".parse().unwrap();
    let policy_sel = s2_sdk::types::NetworkPolicySelector::Slug("m4-policy".parse().unwrap());

    // 1. Each delete succeeds on its own resource's not-found code.
    let ok_server = MockH2Server::from_responses([
        CannedResponse::new(404, r#"{"code":"basin_not_found","message":"gone"}"#),
        CannedResponse::new(404, r#"{"code":"stream_not_found","message":"gone"}"#),
        CannedResponse::new(404, r#"{"code":"access_token_not_found","message":"gone"}"#),
        CannedResponse::new(
            404,
            r#"{"code":"network_policy_not_found","message":"gone"}"#,
        ),
    ])
    .await;
    let s2 = ok_server.client(no_retry_config());
    s2.delete_basin(basin_name.clone()).await.unwrap();
    s2.basin(basin_name.clone())
        .delete_stream(stream_name.clone())
        .await
        .unwrap();
    s2.revoke_access_token(token_id.clone()).await.unwrap();
    s2.delete_network_policy(policy_sel.clone()).await.unwrap();

    // 2. Other 404 codes, plain 404 without code, and 409 network_policy_in_use MUST fail.
    let err_server = MockH2Server::from_responses([
        CannedResponse::new(404, r#"{"code":"stream_not_found","message":"wrong code"}"#),
        CannedResponse::new(404, r#"{"code":"basin_not_found","message":"wrong code"}"#),
        CannedResponse::new(404, "plain not found"),
        CannedResponse::new(409, r#"{"code":"network_policy_in_use","message":"bound"}"#),
    ])
    .await;
    let s2 = err_server.client(no_retry_config());
    assert!(matches!(
        s2.delete_basin(basin_name.clone()).await,
        Err(RequestError::Server(ref e)) if e.code.as_deref() == Some("stream_not_found")
    ));
    assert!(matches!(
        s2.basin(basin_name).delete_stream(stream_name).await,
        Err(RequestError::Server(ref e)) if e.code.as_deref() == Some("basin_not_found")
    ));
    assert!(matches!(
        s2.revoke_access_token(token_id).await,
        Err(RequestError::Server(ref e)) if e.status == http::StatusCode::NOT_FOUND && e.code.is_none()
    ));
    assert!(matches!(
        s2.delete_network_policy(policy_sel).await,
        Err(RequestError::Server(ref e)) if e.code.as_deref() == Some("network_policy_in_use")
    ));
}

// spec: r1 C12, E7, M7
#[tokio::test]
async fn spec_c12_m7_list_all_after_client_close() {
    // 1. Lazy iterators created before or after `S2::close()` fail with `ClientClosedError` on
    //    first iteration without issuing any HTTP request, then terminate cleanly.
    let unused_server = MockH2Server::from_responses([]).await;
    let s2 = unused_server.client(no_retry_config());
    let (basin_name, _) = test_basin_and_stream();

    let mut basins_before = s2.list_all_basins(ListAllBasinsInput::new());
    let mut streams_before = s2
        .basin(basin_name)
        .list_all_streams(ListAllStreamsInput::new());

    s2.close();

    let err = basins_before
        .next()
        .await
        .expect("must yield ClientClosedError")
        .unwrap_err();
    assert!(matches!(err, RequestError::ClientClosed(_)), "{err:?}");
    assert!(err.to_string().contains("list_all_basins"), "{err}");
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());
    assert!(
        basins_before.next().await.is_none(),
        "M7: stream terminates after failed page"
    );

    let err = streams_before
        .next()
        .await
        .expect("must yield ClientClosedError")
        .unwrap_err();
    assert!(matches!(err, RequestError::ClientClosed(_)), "{err:?}");
    assert!(err.to_string().contains("list_all_streams"), "{err}");
    assert!(streams_before.next().await.is_none());

    let mut basins_after = s2.list_all_basins(ListAllBasinsInput::new());
    let err = basins_after
        .next()
        .await
        .expect("must yield ClientClosedError")
        .unwrap_err();
    assert!(matches!(err, RequestError::ClientClosed(_)), "{err:?}");
    assert!(basins_after.next().await.is_none());
    assert_eq!(
        unused_server.request_count(),
        0,
        "C12/M7: closed client must send zero page requests"
    );

    // 2. Closing `S2` between pages yields all items from page 1, then fails page 2 with
    //    `ClientClosedError` without sending a second HTTP request.
    let page2_entered = Arc::new(tokio::sync::Notify::new());
    let paged_server = MockH2Server::start({
        let page2_entered = page2_entered.clone();
        move |_conn_id, req, respond| {
            let page2_entered = page2_entered.clone();
            async move {
                let params = query_pairs(req.uri());
                let _ = drain_body(&mut req.into_body()).await;
                let sa = params.get("start_after").cloned().filter(|s| !s.is_empty());
                match sa.as_deref() {
                    None => send_json(
                        respond,
                        200,
                        r#"{
                            "basins": [
                                {"name":"basin-0001","created_at":"2026-01-01T00:00:00Z"},
                                {"name":"basin-0002","created_at":"2026-01-01T00:00:00Z"}
                            ],
                            "has_more": true
                        }"#,
                    ),
                    Some(_) => {
                        page2_entered.notify_one();
                        let _keep = respond;
                        std::future::pending::<()>().await;
                    }
                }
            }
        }
    })
    .await;

    let s2_between = paged_server.client(no_retry_config());
    let mut between = s2_between.list_all_basins(ListAllBasinsInput::new());
    assert_eq!(
        between.next().await.unwrap().unwrap().name.as_ref(),
        "basin-0001"
    );
    assert_eq!(
        between.next().await.unwrap().unwrap().name.as_ref(),
        "basin-0002"
    );
    assert_eq!(paged_server.request_count(), 1);

    s2_between.close();

    let err = between
        .next()
        .await
        .expect("page 2 after close must yield ClientClosedError")
        .unwrap_err();
    assert!(matches!(err, RequestError::ClientClosed(_)), "{err:?}");
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());
    assert!(between.next().await.is_none());
    assert_eq!(
        paged_server.request_count(),
        1,
        "C12/M7: page 2 must not be sent after client close"
    );

    // 3. Closing `S2` while page 2 is already in flight fails that fetch with `AbortedError`.
    let s2_inflight = paged_server.client(no_retry_config());
    let mut inflight = s2_inflight.list_all_basins(ListAllBasinsInput::new());
    assert_eq!(
        inflight.next().await.unwrap().unwrap().name.as_ref(),
        "basin-0001"
    );
    assert_eq!(
        inflight.next().await.unwrap().unwrap().name.as_ref(),
        "basin-0002"
    );

    let next_fut = tokio::spawn(async move {
        let first = inflight.next().await;
        let second = inflight.next().await;
        (first, second)
    });
    tokio::time::timeout(Duration::from_secs(2), page2_entered.notified())
        .await
        .expect("page 2 request must reach server");
    s2_inflight.close();

    let (first, second) = tokio::time::timeout(Duration::from_secs(2), next_fut)
        .await
        .expect("in-flight page 2 must abort promptly")
        .unwrap();
    let err = first
        .expect("in-flight page 2 must yield AbortedError")
        .unwrap_err();
    assert!(matches!(err, RequestError::Aborted(_)), "{err:?}");
    assert!(!err.is_retryable());
    assert!(second.is_none(), "M7: stream terminates after aborted page");
}

// spec: r1 M7, M8
#[tokio::test]
async fn spec_m7_list_all_cursor_monotonicity_and_utf8_order() {
    let (basin_name, _) = test_basin_and_stream();

    // 1. Stuck page on page 2 (`last_key == sent_start_after`) with `has_more = true` fails with
    //    `ProtocolError` before yielding any items from page 2, then terminates.
    let basin_stuck = MockH2Server::from_responses([
        CannedResponse::new(
            200,
            r#"{
                "basins": [
                    {"name":"basin-0001","created_at":"2026-01-01T00:00:00Z"},
                    {"name":"basin-0002","created_at":"2026-01-01T00:00:00Z"}
                ],
                "has_more": true
            }"#,
        ),
        CannedResponse::new(
            200,
            r#"{
                "basins": [
                    {"name":"basin-0001","created_at":"2026-01-01T00:00:00Z"},
                    {"name":"basin-0002","created_at":"2026-01-01T00:00:00Z"}
                ],
                "has_more": true
            }"#,
        ),
    ])
    .await;
    let s2 = basin_stuck.client(no_retry_config());
    let mut iter = s2.list_all_basins(ListAllBasinsInput::new());
    assert_eq!(
        iter.next().await.unwrap().unwrap().name.as_ref(),
        "basin-0001"
    );
    assert_eq!(
        iter.next().await.unwrap().unwrap().name.as_ref(),
        "basin-0002"
    );
    let err = iter
        .next()
        .await
        .expect("stuck page 2 must yield ProtocolError before yielding duplicates")
        .unwrap_err();
    assert!(
        matches!(err, RequestError::Protocol(ref e) if e.to_string().contains("list_all_basins")),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());
    assert!(iter.next().await.is_none());
    assert_eq!(basin_stuck.request_count(), 2);

    // 2. Stuck final page (`has_more = false`) on `list_all_streams` fails before yielding, with
    //    basin E7 context, and `has_no_side_effects() == true`.
    let stream_stuck_final = MockH2Server::from_responses([
        CannedResponse::new(
            200,
            r#"{
                "streams": [
                    {"name":"s-a","created_at":"2026-01-01T00:00:00Z"},
                    {"name":"s-b","created_at":"2026-01-01T00:00:00Z"}
                ],
                "has_more": true
            }"#,
        ),
        CannedResponse::new(
            200,
            r#"{
                "streams": [
                    {"name":"s-a","created_at":"2026-01-01T00:00:00Z"},
                    {"name":"s-b","created_at":"2026-01-01T00:00:00Z"}
                ],
                "has_more": false
            }"#,
        ),
    ])
    .await;
    let s2 = stream_stuck_final.client(no_retry_config());
    let mut iter = s2
        .basin(basin_name.clone())
        .list_all_streams(ListAllStreamsInput::new());
    assert_eq!(iter.next().await.unwrap().unwrap().name.as_ref(), "s-a");
    assert_eq!(iter.next().await.unwrap().unwrap().name.as_ref(), "s-b");
    let err = iter.next().await.unwrap().unwrap_err();
    assert!(
        matches!(
            err,
            RequestError::Protocol(ref e)
                if e.to_string().contains("list_all_streams")
                    && e.to_string().contains(basin_name.as_ref())
        ),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());
    assert!(iter.next().await.is_none());

    // 3. Regressing page (`last_key < sent_start_after`) on `list_all_access_tokens` and
    //    `list_all_network_policies` fails before yielding any item from the regressing page.
    let token_regress = MockH2Server::from_responses([
        CannedResponse::new(
            200,
            r#"{
                "access_tokens": [
                    {"id":"tok-b","auto_prefix_streams":false,"scope":{}}
                ],
                "has_more": true
            }"#,
        ),
        CannedResponse::new(
            200,
            r#"{
                "access_tokens": [
                    {"id":"tok-a","auto_prefix_streams":false,"scope":{}}
                ],
                "has_more": false
            }"#,
        ),
    ])
    .await;
    let s2 = token_regress.client(no_retry_config());
    let mut iter = s2.list_all_access_tokens(ListAllAccessTokensInput::new());
    assert_eq!(iter.next().await.unwrap().unwrap().id.as_ref(), "tok-b");
    let err = iter.next().await.unwrap().unwrap_err();
    assert!(
        matches!(err, RequestError::Protocol(ref e) if e.to_string().contains("list_all_access_tokens")),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(iter.next().await.is_none());

    let policy_regress = MockH2Server::from_responses([
        CannedResponse::new(
            200,
            r#"{
                "network_policies": [
                    {"id":"pol-b.11111111","slug":"pol-b","created_at":"2026-01-01T00:00:00Z","policy":{}}
                ],
                "has_more": true
            }"#,
        ),
        CannedResponse::new(
            200,
            r#"{
                "network_policies": [
                    {"id":"pol-a.22222222","slug":"pol-a","created_at":"2026-01-01T00:00:00Z","policy":{}}
                ],
                "has_more": false
            }"#,
        ),
    ])
    .await;
    let s2 = policy_regress.client(no_retry_config());
    let mut iter = s2.list_all_network_policies(ListAllNetworkPoliciesInput::new());
    assert_eq!(
        iter.next().await.unwrap().unwrap().id.slug().as_ref(),
        "pol-b"
    );
    let err = iter.next().await.unwrap().unwrap_err();
    assert!(
        matches!(err, RequestError::Protocol(ref e) if e.to_string().contains("list_all_network_policies")),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(iter.next().await.is_none());

    // 4. Caller-supplied non-empty initial `start_after` is checked on page 1 (even with `has_more
    //    = false`), and an empty page with `has_more = true` fails with `ProtocolError` (M6/M7).
    let initial_cursor_server = MockH2Server::from_responses([
        CannedResponse::new(
            200,
            r#"{
                "basins": [
                    {"name":"basin-0001","created_at":"2026-01-01T00:00:00Z"},
                    {"name":"basin-0002","created_at":"2026-01-01T00:00:00Z"}
                ],
                "has_more": false
            }"#,
        ),
        CannedResponse::new(200, r#"{"streams":[],"has_more":true}"#),
    ])
    .await;
    let s2 = initial_cursor_server.client(no_retry_config());
    let mut iter = s2.list_all_basins(ListAllBasinsInput::new().with_start_after("basin-0002"));
    let err = iter
        .next()
        .await
        .expect("page 1 violating non-empty initial start_after must fail before yielding")
        .unwrap_err();
    assert!(matches!(err, RequestError::Protocol(_)), "{err:?}");
    assert!(iter.next().await.is_none());

    let mut empty_iter = s2
        .basin(basin_name.clone())
        .list_all_streams(ListAllStreamsInput::new().with_start_after("s-b"));
    let err = empty_iter
        .next()
        .await
        .expect("empty page with has_more=true must fail with ProtocolError")
        .unwrap_err();
    assert!(
        matches!(
            err,
            RequestError::Protocol(ref e)
                if e.to_string().contains("list_all_streams")
                    && e.to_string().contains(basin_name.as_ref())
        ),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());
    assert!(empty_iter.next().await.is_none());

    // 5. M8 interaction: the check uses the unfiltered server page's last key, so a non-advancing
    //    page whose last item is deleting still fails before yielding earlier active items (and an
    //    all-deleting stuck page fails rather than looping).
    let m8_server = MockH2Server::from_responses([
        CannedResponse::new(
            200,
            r#"{
                "streams": [
                    {"name":"s-a","created_at":"2026-01-01T00:00:00Z"},
                    {"name":"s-b","created_at":"2026-01-01T00:00:00Z","deleted_at":"2026-01-02T00:00:00Z"}
                ],
                "has_more": false
            }"#,
        ),
        CannedResponse::new(
            200,
            r#"{
                "streams": [
                    {"name":"s-b","created_at":"2026-01-01T00:00:00Z","deleted_at":"2026-01-02T00:00:00Z"}
                ],
                "has_more": true
            }"#,
        ),
    ])
    .await;
    let basin = m8_server
        .client(no_retry_config())
        .basin(basin_name.clone());
    let mut iter = basin.list_all_streams(ListAllStreamsInput::new().with_start_after("s-b"));
    let err = iter.next().await.unwrap().unwrap_err();
    assert!(matches!(err, RequestError::Protocol(_)), "{err:?}");
    assert!(iter.next().await.is_none());

    let mut iter = basin.list_all_streams(ListAllStreamsInput::new().with_start_after("s-b"));
    let err = iter.next().await.unwrap().unwrap_err();
    assert!(matches!(err, RequestError::Protocol(_)), "{err:?}");
    assert!(iter.next().await.is_none());

    // 6. UTF-8 byte (Unicode code-point) order: U+10000 > U+E000 (the reverse of UTF-16 code-unit
    //    order). Advancing from U+E000 to U+10000 succeeds; regressing from U+10000 to U+E000
    //    fails.
    let utf8_server = MockH2Server::from_responses([
        CannedResponse::new(
            200,
            serde_json::json!({
                "streams": [
                    {"name": "\u{10000}", "created_at": "2026-01-01T00:00:00Z"}
                ],
                "has_more": false
            })
            .to_string(),
        ),
        CannedResponse::new(
            200,
            serde_json::json!({
                "streams": [
                    {"name": "\u{E000}", "created_at": "2026-01-01T00:00:00Z"}
                ],
                "has_more": false
            })
            .to_string(),
        ),
    ])
    .await;
    let basin = utf8_server.client(no_retry_config()).basin(basin_name);

    let forward: Vec<String> = basin
        .list_all_streams(ListAllStreamsInput::new().with_start_after("\u{E000}"))
        .map(|r| r.unwrap().name.to_string())
        .collect()
        .await;
    assert_eq!(forward, vec!["\u{10000}"]);

    let mut backward =
        basin.list_all_streams(ListAllStreamsInput::new().with_start_after("\u{10000}"));
    let err = backward.next().await.unwrap().unwrap_err();
    assert!(matches!(err, RequestError::Protocol(_)), "{err:?}");
    assert!(backward.next().await.is_none());

    // 7. E7: If a page fetch retries (e.g., after 503) and then receives a non-advancing 200, the
    //    surfaced ProtocolError includes the actual attempt count (`after 2 attempts`).
    let retry_then_stuck = MockH2Server::from_responses([
        CannedResponse::new(
            200,
            r#"{
                "basins": [{"name":"basin-0001","created_at":"2026-01-01T00:00:00Z"}],
                "has_more": true
            }"#,
        ),
        CannedResponse::new(503, r#"{"code":"unavailable","message":"retry me"}"#),
        CannedResponse::new(
            200,
            r#"{
                "basins": [{"name":"basin-0001","created_at":"2026-01-01T00:00:00Z"}],
                "has_more": false
            }"#,
        ),
    ])
    .await;
    let retry_cfg = s2_sdk::types::RetryConfig::new()
        .with_max_attempts(3)
        .with_min_base_delay(Duration::ZERO)
        .with_max_base_delay(Duration::ZERO);
    let s2 = retry_then_stuck.client(retry_cfg);
    let mut iter = s2.list_all_basins(ListAllBasinsInput::new());
    assert_eq!(
        iter.next().await.unwrap().unwrap().name.as_ref(),
        "basin-0001"
    );
    let err = iter.next().await.unwrap().unwrap_err();
    assert!(
        matches!(
            err,
            RequestError::Protocol(ref e)
                if e.to_string().contains("list_all_basins")
                    && e.to_string().contains("after 2 attempts")
        ),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());
    assert!(iter.next().await.is_none());
    assert_eq!(retry_then_stuck.request_count(), 3);
}

// spec: r1 E7, M6, M7
#[tokio::test]
async fn spec_m6_m7_empty_page_with_has_more_fails_with_protocol_error() {
    let (basin_name, _) = test_basin_and_stream();
    let retry_cfg = s2_sdk::types::RetryConfig::new()
        .with_max_attempts(3)
        .with_min_base_delay(Duration::ZERO)
        .with_max_base_delay(Duration::ZERO);

    // 1. M6: all four single-page list operations fail with non-retryable, definite ProtocolError
    //    on an empty page with `has_more = true` (and do not retry).
    let m6_server = MockH2Server::from_responses([
        CannedResponse::new(200, r#"{"basins":[],"has_more":true}"#),
        CannedResponse::new(200, r#"{"streams":[],"has_more":true}"#),
        CannedResponse::new(200, r#"{"access_tokens":[],"has_more":true}"#),
        CannedResponse::new(200, r#"{"network_policies":[],"has_more":true}"#),
        // Retryable 503 followed by empty `has_more = true` surfaces `after 2 attempts` without
        // attempting a 3rd request.
        CannedResponse::new(503, r#"{"code":"unavailable","message":"retry me"}"#),
        CannedResponse::new(200, r#"{"basins":[],"has_more":true}"#),
        // Valid empty page with `has_more = false` still succeeds.
        CannedResponse::new(200, r#"{"basins":[],"has_more":false}"#),
    ])
    .await;
    let s2 = m6_server.client(retry_cfg);

    let err = s2.list_basins(ListBasinsInput::new()).await.unwrap_err();
    assert!(
        matches!(err, RequestError::Protocol(ref e) if e.to_string().contains("list_basins")),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());

    let err = s2
        .basin(basin_name.clone())
        .list_streams(ListStreamsInput::new())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            RequestError::Protocol(ref e)
                if e.to_string().contains("list_streams")
                    && e.to_string().contains(basin_name.as_ref())
        ),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());

    let err = s2
        .list_access_tokens(ListAccessTokensInput::new())
        .await
        .unwrap_err();
    assert!(
        matches!(err, RequestError::Protocol(ref e) if e.to_string().contains("list_access_tokens")),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());

    let err = s2
        .list_network_policies(ListNetworkPoliciesInput::new())
        .await
        .unwrap_err();
    assert!(
        matches!(err, RequestError::Protocol(ref e) if e.to_string().contains("list_network_policies")),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());

    let err = s2.list_basins(ListBasinsInput::new()).await.unwrap_err();
    assert!(
        matches!(
            err,
            RequestError::Protocol(ref e)
                if e.to_string().contains("list_basins")
                    && e.to_string().contains("after 2 attempts")
        ),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());

    let empty_ok = s2.list_basins(ListBasinsInput::new()).await.unwrap();
    assert!(empty_ok.values.is_empty());
    assert!(!empty_ok.has_more);
    assert_eq!(m6_server.request_count(), 7);

    // 2. M7: all four `list_all_*` iterators fail with ProtocolError on an empty page with
    //    `has_more = true` (including on page 2 after yielding page 1), then terminate.
    let m7_server = MockH2Server::from_responses([
        CannedResponse::new(
            200,
            r#"{
                "basins": [{"name":"basin-0001","created_at":"2026-01-01T00:00:00Z"}],
                "has_more": true
            }"#,
        ),
        CannedResponse::new(200, r#"{"basins":[],"has_more":true}"#),
        CannedResponse::new(200, r#"{"streams":[],"has_more":true}"#),
        CannedResponse::new(200, r#"{"access_tokens":[],"has_more":true}"#),
        CannedResponse::new(200, r#"{"network_policies":[],"has_more":true}"#),
    ])
    .await;
    let s2 = m7_server.client(retry_cfg);

    let mut basins = s2.list_all_basins(ListAllBasinsInput::new());
    assert_eq!(
        basins.next().await.unwrap().unwrap().name.as_ref(),
        "basin-0001"
    );
    let err = basins.next().await.unwrap().unwrap_err();
    assert!(
        matches!(err, RequestError::Protocol(ref e) if e.to_string().contains("list_all_basins")),
        "{err:?}"
    );
    assert!(err.has_no_side_effects());
    assert!(!err.is_retryable());
    assert!(basins.next().await.is_none());

    let mut streams = s2
        .basin(basin_name.clone())
        .list_all_streams(ListAllStreamsInput::new());
    let err = streams.next().await.unwrap().unwrap_err();
    assert!(
        matches!(
            err,
            RequestError::Protocol(ref e)
                if e.to_string().contains("list_all_streams")
                    && e.to_string().contains(basin_name.as_ref())
        ),
        "{err:?}"
    );
    assert!(streams.next().await.is_none());

    let mut tokens = s2.list_all_access_tokens(ListAllAccessTokensInput::new());
    let err = tokens.next().await.unwrap().unwrap_err();
    assert!(
        matches!(err, RequestError::Protocol(ref e) if e.to_string().contains("list_all_access_tokens")),
        "{err:?}"
    );
    assert!(tokens.next().await.is_none());

    let mut policies = s2.list_all_network_policies(ListAllNetworkPoliciesInput::new());
    let err = policies.next().await.unwrap().unwrap_err();
    assert!(
        matches!(err, RequestError::Protocol(ref e) if e.to_string().contains("list_all_network_policies")),
        "{err:?}"
    );
    assert!(policies.next().await.is_none());

    assert_eq!(m7_server.request_count(), 5);
}

// spec: r1 C4, C12, E7, F2
#[tokio::test]
async fn basin_and_stream_get_metrics_route_to_account_origin_and_honor_retry() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use s2_sdk::{
        S2,
        types::{
            BasinMetricSet, EncryptionKey, RetentionPolicy, S2Config, S2Endpoints, StreamConfig,
            StreamMetricSet, Timestamp,
        },
    };

    let account_reqs = Arc::new(Mutex::new(Vec::<(
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    )>::new()));
    let account_attempt = Arc::new(AtomicUsize::new(0));
    let account_server = MockH2Server::start({
        let account_reqs = account_reqs.clone();
        let account_attempt = account_attempt.clone();
        move |_conn_id, req, respond| {
            let account_reqs = account_reqs.clone();
            let account_attempt = account_attempt.clone();
            async move {
                let path = req.uri().path().to_owned();
                let basin_hdr = header_str(&req, "s2-basin").map(str::to_owned);
                let enc_hdr = header_str(&req, "s2-encryption-key").map(str::to_owned);
                let cfg_hdr = header_str(&req, "s2-stream-config").map(str::to_owned);
                account_reqs
                    .lock()
                    .unwrap()
                    .push((path, basin_hdr, enc_hdr, cfg_hdr));
                let _ = drain_body(&mut req.into_body()).await;
                let n = account_attempt.fetch_add(1, Ordering::SeqCst);
                // Fail requests 0 and 2 with retryable 503 to verify handle `with_retry`.
                if n == 0 || n == 2 {
                    send_json(respond, 503, r#"{"code":"unavailable","message":"busy"}"#);
                } else {
                    send_json(respond, 200, r#"{"values":[]}"#);
                }
            }
        }
    })
    .await;

    let basin_server = MockH2Server::from_responses([]).await;
    let endpoints =
        S2Endpoints::new(account_server.endpoint_url(), basin_server.endpoint_url()).unwrap();
    let s2 = S2::new(
        S2Config::new("test-token")
            .with_endpoints(endpoints)
            .with_retry(no_retry_config()),
    )
    .unwrap();
    let (basin_name, stream_name) = test_basin_and_stream();

    let start = Timestamp::from_second(1_700_000_000).unwrap();
    let end = Timestamp::from_second(1_700_003_600).unwrap();
    let basin_set = BasinMetricSet::AppendOps(start..end, None);
    let stream_set = StreamMetricSet::Storage(start..end);

    // 1. With handle-level `with_retry`, transient 503 is retried on both basin and stream handles.
    let retry_basin = s2
        .basin(basin_name.clone())
        .with_retry(fast_retry_config(2))
        .unwrap();
    assert!(
        retry_basin
            .get_metrics(basin_set.clone())
            .await
            .unwrap()
            .is_empty()
    );

    let retry_stream = retry_basin
        .stream(stream_name.clone())
        .with_encryption_key(EncryptionKey::from_bytes(&[3u8; 32]).unwrap())
        .with_stream_config(
            StreamConfig::new().with_retention_policy(RetentionPolicy::AgeSecs(3600)),
        )
        .unwrap();
    assert!(
        retry_stream
            .get_metrics(stream_set.clone())
            .await
            .unwrap()
            .is_empty()
    );

    assert_eq!(
        basin_server.request_count(),
        0,
        "metrics must hit the account origin, never the basin origin"
    );
    let seen = account_reqs.lock().unwrap().clone();
    assert_eq!(seen.len(), 4, "expected 2 attempts each: {seen:?}");
    assert_eq!(seen[0].0, "/v1/metrics/test-basin");
    assert_eq!(seen[1].0, "/v1/metrics/test-basin");
    assert_eq!(seen[2].0, "/v1/metrics/test-basin/test-stream");
    assert_eq!(seen[3].0, "/v1/metrics/test-basin/test-stream");
    for (idx, (path, basin_hdr, enc_hdr, cfg_hdr)) in seen.iter().enumerate() {
        assert_eq!(basin_hdr, &None, "req {idx} ({path}) must omit s2-basin");
        assert_eq!(
            enc_hdr, &None,
            "req {idx} ({path}) must omit s2-encryption-key"
        );
        assert_eq!(
            cfg_hdr, &None,
            "req {idx} ({path}) must omit s2-stream-config"
        );
    }

    // 2. C12: validation precedes ClientClosedError, and closed client fails with E7 context.
    s2.close();
    let bad_ts = Timestamp::from_second(-1).unwrap();
    let invalid_basin = retry_basin
        .get_metrics(BasinMetricSet::Storage(bad_ts..end))
        .await
        .unwrap_err();
    assert!(
        matches!(invalid_basin, RequestError::Validation(ref e) if e.message.contains("get_basin_metrics")),
        "{invalid_basin:?}"
    );
    let invalid_stream = retry_stream
        .get_metrics(StreamMetricSet::Storage(bad_ts..end))
        .await
        .unwrap_err();
    assert!(
        matches!(invalid_stream, RequestError::Validation(ref e) if e.message.contains("get_stream_metrics")),
        "{invalid_stream:?}"
    );
    let closed_basin = retry_basin.get_metrics(basin_set).await.unwrap_err();
    assert!(
        matches!(closed_basin, RequestError::ClientClosed(ref e) if e.to_string().contains("get_basin_metrics")),
        "{closed_basin:?}"
    );
    let closed_stream = retry_stream.get_metrics(stream_set).await.unwrap_err();
    assert!(
        matches!(closed_stream, RequestError::ClientClosed(ref e) if e.to_string().contains("get_stream_metrics")),
        "{closed_stream:?}"
    );
}
