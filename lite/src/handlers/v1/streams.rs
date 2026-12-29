use axum::extract::{FromRequest, Path, Query, State};
use http::StatusCode;
use s2_api::{
    data::{Json, extract::JsonOpt},
    v1 as v1t,
};
use s2_common::{
    basin::BasinName,
    config::{OptionalStreamConfig, StreamReconfiguration},
    http::extract::{Header, HeaderOpt},
    resources::{PROVISION_RESULT_HEADER, Page, ProvisionMode, ProvisionResult, RequestToken},
    stream::{ListStreamsRequest, StreamName},
};

use crate::{
    backend::Backend,
    handlers::v1::{error::ServiceError, timeout::RequestBody},
};

pub fn router() -> axum::Router<Backend> {
    use axum::routing::{delete, get, patch, post, put};
    axum::Router::new()
        .route(super::paths::streams::LIST, get(list_streams))
        .route(super::paths::streams::CREATE, post(create_stream))
        .route(super::paths::streams::GET_CONFIG, get(get_stream_config))
        .route(super::paths::streams::ENSURE, put(ensure_stream))
        .route(super::paths::streams::DELETE, delete(delete_stream))
        .route(
            super::paths::streams::RECONFIGURE,
            patch(reconfigure_stream),
        )
}

#[derive(FromRequest)]
#[from_request(rejection(ServiceError))]
pub struct ListArgs {
    #[from_request(via(Header))]
    basin: BasinName,
    #[from_request(via(Query))]
    request: v1t::stream::ListStreamsRequest,
}

/// List streams.
#[cfg_attr(feature = "utoipa", utoipa::path(
    get,
    path = super::paths::streams::LIST,
    tag = super::paths::streams::TAG,
    responses(
        (status = StatusCode::OK, body = v1t::stream::ListStreamsResponse),
        (status = StatusCode::NOT_FOUND, body = v1t::error::ErrorInfo),
        (status = StatusCode::BAD_REQUEST, body = v1t::error::ErrorInfo),
        (status = StatusCode::FORBIDDEN, body = v1t::error::ErrorInfo),
        (status = StatusCode::CONFLICT, body = v1t::error::ErrorInfo),
        (status = StatusCode::REQUEST_TIMEOUT, body = v1t::error::ErrorInfo),
    ),
    params(v1t::stream::ListStreamsRequest),
    servers(
        (url = super::paths::cloud_endpoints::BASIN, variables(
            ("basin" = (
                description = "Basin name",
            ))
        ), description = "Endpoint for the basin"),
    )
))]
pub async fn list_streams(
    State(backend): State<Backend>,
    ListArgs { basin, request }: ListArgs,
) -> Result<Json<v1t::stream::ListStreamsResponse>, ServiceError> {
    let request: ListStreamsRequest = request.try_into()?;
    let Page { values, has_more } = backend.list_streams(basin, request).await?;
    Ok(Json(v1t::stream::ListStreamsResponse {
        streams: values.into_iter().map(Into::into).collect(),
        has_more,
    }))
}

#[derive(FromRequest)]
#[from_request(rejection(ServiceError))]
pub struct CreateArgs {
    request_token: HeaderOpt<RequestToken>,
    #[from_request(via(Header))]
    basin: BasinName,
    request: RequestBody<Json<v1t::stream::CreateStreamRequest>>,
}

/// Create a stream.
#[cfg_attr(feature = "utoipa", utoipa::path(
    post,
    path = super::paths::streams::CREATE,
    tag = super::paths::streams::TAG,
    params(v1t::S2RequestTokenHeader),
    request_body = v1t::stream::CreateStreamRequest,
    responses(
        (
            status = StatusCode::CREATED,
            description = "The stream was created, or matched an earlier creation with the same `s2-request-token` and configuration.",
            body = v1t::stream::StreamInfo,
            headers(("s2-provision-result" = v1t::ProvisionResult, description = "`created` if newly created, or `noop` on an idempotent retry with the same `s2-request-token`.")),
        ),
        (status = StatusCode::CONFLICT, body = v1t::error::ErrorInfo),
        (status = StatusCode::NOT_FOUND, body = v1t::error::ErrorInfo),
        (status = StatusCode::BAD_REQUEST, body = v1t::error::ErrorInfo),
        (status = StatusCode::FORBIDDEN, body = v1t::error::ErrorInfo),
        (status = StatusCode::REQUEST_TIMEOUT, body = v1t::error::ErrorInfo),
    ),
    servers(
        (url = super::paths::cloud_endpoints::BASIN, variables(
            ("basin" = (
                description = "Basin name",
            ))
        ), description = "Endpoint for the basin"),
    )
))]
pub async fn create_stream(
    State(backend): State<Backend>,
    CreateArgs {
        request_token: HeaderOpt(request_token),
        basin,
        request: RequestBody(Json(request)),
    }: CreateArgs,
) -> Result<
    (
        StatusCode,
        [(http::HeaderName, &'static str); 1],
        Json<v1t::stream::StreamInfo>,
    ),
    ServiceError,
> {
    let config: OptionalStreamConfig = request
        .config
        .map(TryInto::try_into)
        .transpose()?
        .unwrap_or_default();
    let info = backend
        .provision_stream(
            basin,
            request.stream,
            config,
            ProvisionMode::CreateOnly { request_token },
        )
        .await?
        .map(Into::into);
    let (outcome, info) = match info {
        ProvisionResult::Created(info) => (v1t::ProvisionResult::Created, info),
        ProvisionResult::Noop(info) => (v1t::ProvisionResult::Noop, info),
        ProvisionResult::Updated(_) => unreachable!("CreateOnly mode never produces Updated"),
    };
    Ok((
        StatusCode::CREATED,
        [(PROVISION_RESULT_HEADER.clone(), outcome.into())],
        Json(info),
    ))
}

#[derive(FromRequest)]
#[from_request(rejection(ServiceError))]
pub struct GetConfigArgs {
    #[from_request(via(Header))]
    basin: BasinName,
    #[from_request(via(Path))]
    stream: StreamName,
}

/// Get stream configuration.
#[cfg_attr(feature = "utoipa", utoipa::path(
    get,
    path = super::paths::streams::GET_CONFIG,
    tag = super::paths::streams::TAG,
    responses(
        (status = StatusCode::OK, body = v1t::config::StreamConfig),
        (status = StatusCode::NOT_FOUND, body = v1t::error::ErrorInfo),
        (status = StatusCode::BAD_REQUEST, body = v1t::error::ErrorInfo),
        (status = StatusCode::FORBIDDEN, body = v1t::error::ErrorInfo),
        (status = StatusCode::CONFLICT, body = v1t::error::ErrorInfo),
        (status = StatusCode::REQUEST_TIMEOUT, body = v1t::error::ErrorInfo),
    ),
    params(v1t::StreamNamePathSegment),
    servers(
        (url = super::paths::cloud_endpoints::BASIN, variables(
            ("basin" = (
                description = "Basin name",
            ))
        ), description = "Endpoint for the basin"),
    )
))]
pub async fn get_stream_config(
    State(backend): State<Backend>,
    GetConfigArgs { basin, stream }: GetConfigArgs,
) -> Result<Json<v1t::config::StreamConfig>, ServiceError> {
    Ok(Json(backend.get_stream_config(basin, stream).await?.into()))
}

#[derive(FromRequest)]
#[from_request(rejection(ServiceError))]
pub struct EnsureArgs {
    #[from_request(via(Header))]
    basin: BasinName,
    #[from_request(via(Path))]
    stream: StreamName,
    config: RequestBody<JsonOpt<v1t::config::StreamConfig>>,
}

/// Ensure a stream.
#[cfg_attr(feature = "utoipa", utoipa::path(
    put,
    path = super::paths::streams::ENSURE,
    tag = super::paths::streams::TAG,
    description = "Creates the stream if it does not exist. If it already exists, sets its configuration to match the request, with omitted fields inheriting the basin's default stream configuration (unlike reconfigure, which leaves omitted fields unchanged).",
    request_body = Option<v1t::config::StreamConfig>,
    params(v1t::StreamNamePathSegment),
    responses(
        (
            status = StatusCode::OK,
            description = "The stream already existed and now matches the requested configuration.",
            body = v1t::stream::StreamInfo,
            headers(("s2-provision-result" = v1t::ProvisionResult, description = "`updated` if the configuration changed, or `noop` if it already matched.")),
        ),
        (
            status = StatusCode::CREATED,
            description = "The stream was created.",
            body = v1t::stream::StreamInfo,
            headers(("s2-provision-result" = v1t::ProvisionResult, description = "Always `created`.")),
        ),
        (status = StatusCode::NOT_FOUND, body = v1t::error::ErrorInfo),
        (status = StatusCode::BAD_REQUEST, body = v1t::error::ErrorInfo),
        (status = StatusCode::FORBIDDEN, body = v1t::error::ErrorInfo),
        (status = StatusCode::CONFLICT, body = v1t::error::ErrorInfo),
        (status = StatusCode::REQUEST_TIMEOUT, body = v1t::error::ErrorInfo),
    ),
    servers(
        (url = super::paths::cloud_endpoints::BASIN, variables(
            ("basin" = (
                description = "Basin name",
            ))
        ), description = "Endpoint for the basin"),
    )
))]
pub async fn ensure_stream(
    State(backend): State<Backend>,
    EnsureArgs {
        basin,
        stream,
        config: RequestBody(JsonOpt(config)),
    }: EnsureArgs,
) -> Result<
    (
        StatusCode,
        [(http::HeaderName, &'static str); 1],
        Json<v1t::stream::StreamInfo>,
    ),
    ServiceError,
> {
    let config: OptionalStreamConfig = config
        .map(TryInto::try_into)
        .transpose()?
        .unwrap_or_default();
    let info = backend
        .provision_stream(basin, stream, config, ProvisionMode::Ensure)
        .await?
        .map(Into::into);
    let (status, outcome, info) = match info {
        ProvisionResult::Created(info) => {
            (StatusCode::CREATED, v1t::ProvisionResult::Created, info)
        }
        ProvisionResult::Updated(info) => (StatusCode::OK, v1t::ProvisionResult::Updated, info),
        ProvisionResult::Noop(info) => (StatusCode::OK, v1t::ProvisionResult::Noop, info),
    };
    Ok((
        status,
        [(PROVISION_RESULT_HEADER.clone(), outcome.into())],
        Json(info),
    ))
}

#[derive(FromRequest)]
#[from_request(rejection(ServiceError))]
pub struct DeleteArgs {
    #[from_request(via(Header))]
    basin: BasinName,
    #[from_request(via(Path))]
    stream: StreamName,
}

/// Delete a stream.
#[cfg_attr(feature = "utoipa", utoipa::path(
    delete,
    path = super::paths::streams::DELETE,
    tag = super::paths::streams::TAG,
    responses(
        (status = StatusCode::ACCEPTED, description = "Stream deletion has been initiated, or was already in progress."),
        (status = StatusCode::CONFLICT, body = v1t::error::ErrorInfo),
        (status = StatusCode::NOT_FOUND, body = v1t::error::ErrorInfo),
        (status = StatusCode::BAD_REQUEST, body = v1t::error::ErrorInfo),
        (status = StatusCode::FORBIDDEN, body = v1t::error::ErrorInfo),
        (status = StatusCode::REQUEST_TIMEOUT, body = v1t::error::ErrorInfo),
    ),
    params(v1t::StreamNamePathSegment),
    servers(
        (url = super::paths::cloud_endpoints::BASIN, variables(
            ("basin" = (
                description = "Basin name",
            ))
        ), description = "Endpoint for the basin"),
    )
))]
pub async fn delete_stream(
    State(backend): State<Backend>,
    DeleteArgs { basin, stream }: DeleteArgs,
) -> Result<StatusCode, ServiceError> {
    backend.delete_stream(basin, stream).await?;
    Ok(StatusCode::ACCEPTED)
}

#[derive(FromRequest)]
#[from_request(rejection(ServiceError))]
pub struct ReconfigureArgs {
    #[from_request(via(Header))]
    basin: BasinName,
    #[from_request(via(Path))]
    stream: StreamName,
    reconfiguration: RequestBody<Json<v1t::config::StreamReconfiguration>>,
}

/// Reconfigure a stream.
#[cfg_attr(feature = "utoipa", utoipa::path(
    patch,
    path = super::paths::streams::RECONFIGURE,
    tag = super::paths::streams::TAG,
    request_body = v1t::config::StreamReconfiguration,
    responses(
        (status = StatusCode::OK, body = v1t::config::StreamConfig),
        (status = StatusCode::NOT_FOUND, body = v1t::error::ErrorInfo),
        (status = StatusCode::BAD_REQUEST, body = v1t::error::ErrorInfo),
        (status = StatusCode::FORBIDDEN, body = v1t::error::ErrorInfo),
        (status = StatusCode::CONFLICT, body = v1t::error::ErrorInfo),
        (status = StatusCode::REQUEST_TIMEOUT, body = v1t::error::ErrorInfo),
    ),
    params(v1t::StreamNamePathSegment),
    servers(
        (url = super::paths::cloud_endpoints::BASIN, variables(
            ("basin" = (
                description = "Basin name",
            ))
        ), description = "Endpoint for the basin"),
    )
))]
pub async fn reconfigure_stream(
    State(backend): State<Backend>,
    ReconfigureArgs {
        basin,
        stream,
        reconfiguration: RequestBody(Json(reconfiguration)),
    }: ReconfigureArgs,
) -> Result<Json<v1t::config::StreamConfig>, ServiceError> {
    let reconfiguration: StreamReconfiguration = reconfiguration.try_into()?;
    let config = backend
        .reconfigure_stream(basin, stream, reconfiguration)
        .await?;
    Ok(Json(config.into()))
}

#[cfg(test)]
mod test {
    use std::{sync::Arc, time::Duration};

    use axum::{
        body::{self, Body},
        http::{Request, StatusCode, header},
        response::Response,
    };
    use bytesize::ByteSize;
    use rstest::rstest;
    use s2_common::{
        basin::{BASIN_HEADER, BasinName},
        config::BasinConfig,
        resources::ProvisionMode,
    };
    use slatedb::{Db, config::Settings, object_store::memory::InMemory};
    use tower::ServiceExt as _;
    use uuid::Uuid;

    use crate::{backend::Backend, handlers};

    async fn setup_app(test_suffix: &str) -> (axum::Router, Backend, BasinName) {
        let object_store = Arc::new(InMemory::new());
        let db_path = format!("/tmp/streams-handler-test-{}", Uuid::new_v4());
        let db = Db::builder(db_path, object_store)
            .with_settings(Settings {
                flush_interval: Some(Duration::from_millis(5)),
                ..Default::default()
            })
            .build()
            .await
            .expect("create in-memory db");
        let backend = Backend::new(db, ByteSize::mib(10));
        let basin: BasinName = format!("test-basin-{test_suffix}").parse().unwrap();
        backend
            .provision_basin(
                basin.clone(),
                BasinConfig::default(),
                ProvisionMode::CreateOnly {
                    request_token: None,
                },
            )
            .await
            .expect("create basin");
        let app =
            handlers::router(handlers::HandlerTimeouts::default()).with_state(backend.clone());
        (app, backend, basin)
    }

    async fn send(app: &axum::Router, request: Request<Body>) -> Response {
        app.clone()
            .oneshot(request)
            .await
            .expect("request should complete")
    }

    async fn response_json(response: Response) -> serde_json::Value {
        let body = body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("response body");
        serde_json::from_slice(&body).expect("json body")
    }

    async fn create_stream(app: &axum::Router, basin: &BasinName, name: &str) -> Response {
        let payload = serde_json::json!({ "stream": name }).to_string();
        send(
            app,
            Request::builder()
                .method("POST")
                .uri("/v1/streams")
                .header(BASIN_HEADER.as_str(), basin.as_ref())
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
    }

    async fn list_streams(app: &axum::Router, basin: &BasinName, query: &str) -> Response {
        send(
            app,
            Request::builder()
                .method("GET")
                .uri(format!("/v1/streams?{query}"))
                .header(BASIN_HEADER.as_str(), basin.as_ref())
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    #[tokio::test]
    async fn create_stream_with_nul_byte_is_bad_json() {
        let (app, backend, basin) = setup_app("create-nul").await;

        let response = create_stream(&app, &basin, "a\0b").await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = response_json(response).await;
        assert_eq!(error["code"], "bad_json");
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains("stream name must not contain NUL bytes"),
            "unexpected message: {error}"
        );

        backend.close().await.expect("close backend");
    }

    #[tokio::test]
    async fn create_stream_over_name_limit_is_invalid() {
        let (app, backend, basin) = setup_app("create-long").await;

        let name = "a".repeat(s2_common::caps::MAX_STREAM_NAME_LEN + 1);
        let response = create_stream(&app, &basin, &name).await;

        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(response_json(response).await["code"], "invalid");

        backend.close().await.expect("close backend");
    }

    #[rstest]
    #[case::control_chars("a\tb\nc\rd\x01e")]
    #[case::unicode("stream/名前 😀?#%20")]
    #[tokio::test]
    async fn create_stream_with_other_chars_is_created(#[case] name: &str) {
        let (app, backend, basin) = setup_app("create-ok").await;

        let response = create_stream(&app, &basin, name).await;

        assert_eq!(response.status(), StatusCode::CREATED);
        let info = response_json(response).await;
        assert_eq!(info["name"], name);

        backend.close().await.expect("close backend");
    }

    async fn ensure_stream(
        app: &axum::Router,
        basin: &BasinName,
        name: &str,
        content_type: Option<&str>,
        body: Body,
    ) -> Response {
        let mut request = Request::builder()
            .method("PUT")
            .uri(format!("/v1/streams/{name}"))
            .header(BASIN_HEADER.as_str(), basin.as_ref());
        if let Some(content_type) = content_type {
            request = request.header(header::CONTENT_TYPE, content_type);
        }
        send(app, request.body(body).unwrap()).await
    }

    #[tokio::test]
    async fn ensure_stream_rejects_json_body_without_content_type() {
        let (app, backend, basin) = setup_app("ensure-no-ctype").await;
        let config = serde_json::json!({ "retention_policy": { "age": 3600 } }).to_string();

        let response = ensure_stream(
            &app,
            &basin,
            "s",
            Some("application/json"),
            Body::from(config),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);

        let reconfig = serde_json::json!({ "retention_policy": { "age": 60 } }).to_string();
        let response = ensure_stream(&app, &basin, "s", None, Body::from(reconfig)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response_json(response).await["code"], "bad_json");

        let response = send(
            &app,
            Request::builder()
                .method("GET")
                .uri("/v1/streams/s")
                .header(BASIN_HEADER.as_str(), basin.as_ref())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response_json(response).await["retention_policy"]["age"],
            3600
        );

        let response = ensure_stream(&app, &basin, "t", None, Body::empty()).await;
        assert_eq!(response.status(), StatusCode::CREATED);

        backend.close().await.expect("close backend");
    }

    #[rstest]
    #[case::prefix("prefix=a%00b", "stream prefix must not contain NUL bytes")]
    #[case::start_after("start_after=a%00b", "stream start-after must not contain NUL bytes")]
    #[tokio::test]
    async fn list_streams_with_nul_byte_is_bad_query(
        #[case] query: &str,
        #[case] expected_message: &str,
    ) {
        let (app, backend, basin) = setup_app("list-nul").await;

        let response = list_streams(&app, &basin, query).await;

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let error = response_json(response).await;
        assert_eq!(error["code"], "bad_query");
        assert!(
            error["message"]
                .as_str()
                .unwrap()
                .contains(expected_message),
            "unexpected message: {error}"
        );

        backend.close().await.expect("close backend");
    }

    #[tokio::test]
    async fn control_plane_returns_basin_not_found_and_deletion_pending() {
        let (app, backend, basin) = setup_app("basin-errors").await;
        let missing_basin = "missing-basin-name";

        for (method, uri) in [
            ("GET", "/v1/streams"),
            ("GET", "/v1/streams/s"),
            ("DELETE", "/v1/streams/s"),
        ] {
            let response = send(
                &app,
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(BASIN_HEADER.as_str(), missing_basin)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            assert_eq!(response_json(response).await["code"], "basin_not_found");
        }

        let response = create_stream(&app, &basin, "s").await;
        assert_eq!(response.status(), StatusCode::CREATED);

        backend
            .delete_basin(basin.clone())
            .await
            .expect("delete basin");

        let response = send(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!("/v1/basins/{basin}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
        assert_eq!(
            response_json(response).await["code"],
            "basin_deletion_pending"
        );

        for (method, uri) in [
            ("GET", "/v1/streams"),
            ("GET", "/v1/streams/s"),
            ("DELETE", "/v1/streams/s"),
        ] {
            let response = send(
                &app,
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(BASIN_HEADER.as_str(), basin.as_ref())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::CONFLICT);
            assert_eq!(
                response_json(response).await["code"],
                "basin_deletion_pending"
            );
        }

        backend.close().await.expect("close backend");
    }
}
