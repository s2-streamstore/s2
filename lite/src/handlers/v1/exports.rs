use axum::extract::{FromRequest, Path, State};
use http::StatusCode;
use s2_api::{data::Json, v1 as v1t};
use s2_common::{basin::BasinName, export::ExportName};

use crate::{
    backend::Backend,
    handlers::v1::{error::ServiceError, timeout::RequestBody},
};

pub fn router() -> axum::Router<Backend> {
    use axum::routing::{delete, get, put};
    axum::Router::new()
        .route(super::paths::exports::SETUP, get(get_export_setup))
        .route(super::paths::exports::LIST, get(list_exports))
        .route(super::paths::exports::GET, get(get_export))
        .route(super::paths::exports::CONFIGURE, put(configure_export))
        .route(super::paths::exports::DISABLE, delete(disable_export))
}

#[derive(FromRequest)]
#[from_request(rejection(ServiceError))]
pub struct BasinArgs {
    #[from_request(via(Path))]
    _basin: BasinName,
}

#[derive(FromRequest)]
#[from_request(rejection(ServiceError))]
pub struct BasinExportArgs {
    #[from_request(via(Path))]
    _path: (BasinName, ExportName),
}

/// Get what is needed to set up an export of the basin.
#[cfg_attr(feature = "utoipa", utoipa::path(
    get,
    path = super::paths::exports::SETUP,
    tag = super::paths::exports::TAG,
    responses(
        (status = StatusCode::OK, body = v1t::export::ExportSetupInfo),
        (status = StatusCode::BAD_REQUEST, body = v1t::error::ErrorInfo),
        (status = StatusCode::FORBIDDEN, body = v1t::error::ErrorInfo),
        (status = StatusCode::NOT_FOUND, body = v1t::error::ErrorInfo),
        (status = StatusCode::REQUEST_TIMEOUT, body = v1t::error::ErrorInfo),
        (
            status = StatusCode::TOO_MANY_REQUESTS,
            description = "Rate limit exceeded (`rate_limited`).",
            body = v1t::error::ErrorInfo,
            headers(("retry-after-ms" = u64, description = "Milliseconds to wait before retrying.")),
        ),
    ),
    params(v1t::BasinNamePathSegment),
))]
pub async fn get_export_setup(
    State(_backend): State<Backend>,
    BasinArgs { .. }: BasinArgs,
) -> Result<Json<v1t::export::ExportSetupInfo>, ServiceError> {
    Err(ServiceError::NotImplemented)
}

/// List the basin's named exports and their generations.
#[cfg_attr(feature = "utoipa", utoipa::path(
    get,
    path = super::paths::exports::LIST,
    tag = super::paths::exports::TAG,
    responses(
        (status = StatusCode::OK, body = v1t::export::ListExportsResponse),
        (status = StatusCode::BAD_REQUEST, body = v1t::error::ErrorInfo),
        (status = StatusCode::FORBIDDEN, body = v1t::error::ErrorInfo),
        (status = StatusCode::NOT_FOUND, body = v1t::error::ErrorInfo),
        (status = StatusCode::REQUEST_TIMEOUT, body = v1t::error::ErrorInfo),
        (
            status = StatusCode::TOO_MANY_REQUESTS,
            description = "Rate limit exceeded (`rate_limited`).",
            body = v1t::error::ErrorInfo,
            headers(("retry-after-ms" = u64, description = "Milliseconds to wait before retrying.")),
        ),
    ),
    params(v1t::BasinNamePathSegment),
))]
pub async fn list_exports(
    State(_backend): State<Backend>,
    BasinArgs { .. }: BasinArgs,
) -> Result<Json<v1t::export::ListExportsResponse>, ServiceError> {
    Err(ServiceError::NotImplemented)
}

/// Get a named export on the basin.
#[cfg_attr(feature = "utoipa", utoipa::path(
    get,
    path = super::paths::exports::GET,
    tag = super::paths::exports::TAG,
    responses(
        (status = StatusCode::OK, body = v1t::export::ExportInfo),
        (status = StatusCode::BAD_REQUEST, body = v1t::error::ErrorInfo),
        (status = StatusCode::FORBIDDEN, body = v1t::error::ErrorInfo),
        (status = StatusCode::NOT_FOUND, body = v1t::error::ErrorInfo),
        (status = StatusCode::REQUEST_TIMEOUT, body = v1t::error::ErrorInfo),
        (
            status = StatusCode::TOO_MANY_REQUESTS,
            description = "Rate limit exceeded (`rate_limited`).",
            body = v1t::error::ErrorInfo,
            headers(("retry-after-ms" = u64, description = "Milliseconds to wait before retrying.")),
        ),
    ),
    params(v1t::BasinNamePathSegment, v1t::export::ExportNamePathSegment),
))]
pub async fn get_export(
    State(_backend): State<Backend>,
    BasinExportArgs { .. }: BasinExportArgs,
) -> Result<Json<v1t::export::ExportInfo>, ServiceError> {
    Err(ServiceError::NotImplemented)
}

#[derive(FromRequest)]
#[from_request(rejection(ServiceError))]
pub struct ConfigureArgs {
    #[from_request(via(Path))]
    _path: (BasinName, ExportName),
    _request: RequestBody<Json<v1t::export::ConfigureExportRequest>>,
}

/// Export the basin to a destination, change the destination, or replace its role.
///
/// The request waits for S2 to write a test object to the destination, which stays there.
/// If the destination refuses, the request fails and nothing changes.
#[cfg_attr(feature = "utoipa", utoipa::path(
    put,
    path = super::paths::exports::CONFIGURE,
    tag = super::paths::exports::TAG,
    request_body = v1t::export::ConfigureExportRequest,
    responses(
        (
            status = StatusCode::OK,
            description = "The destination was validated.",
            body = v1t::export::ExportGenerationInfo,
        ),
        (
            status = StatusCode::ACCEPTED,
            description = "The destination is still being checked. Get the export for the result.",
            body = v1t::export::ExportGenerationInfo,
        ),
        (status = StatusCode::BAD_REQUEST, body = v1t::error::ErrorInfo),
        (status = StatusCode::FORBIDDEN, body = v1t::error::ErrorInfo),
        (status = StatusCode::NOT_FOUND, body = v1t::error::ErrorInfo),
        (status = StatusCode::REQUEST_TIMEOUT, body = v1t::error::ErrorInfo),
        (
            status = StatusCode::TOO_MANY_REQUESTS,
            description = "Rate limit exceeded (`rate_limited`).",
            body = v1t::error::ErrorInfo,
            headers(("retry-after-ms" = u64, description = "Milliseconds to wait before retrying.")),
        ),
        (
            status = StatusCode::CONFLICT,
            description = "A previous change to the export has not taken effect yet, or too many generations are still unfinished.",
            body = v1t::error::ErrorInfo,
        ),
        (
            status = StatusCode::UNPROCESSABLE_ENTITY,
            description = "The destination is invalid, or refused S2.",
            body = v1t::error::ErrorInfo,
        ),
    ),
    params(v1t::BasinNamePathSegment, v1t::export::ExportNamePathSegment),
))]
pub async fn configure_export(
    State(_backend): State<Backend>,
    ConfigureArgs { .. }: ConfigureArgs,
) -> Result<(StatusCode, Json<v1t::export::ExportGenerationInfo>), ServiceError> {
    Err(ServiceError::NotImplemented)
}

/// Stop exporting the basin. What was already captured is still delivered.
#[cfg_attr(feature = "utoipa", utoipa::path(
    delete,
    path = super::paths::exports::DISABLE,
    tag = super::paths::exports::TAG,
    responses(
        (status = StatusCode::ACCEPTED),
        (status = StatusCode::BAD_REQUEST, body = v1t::error::ErrorInfo),
        (status = StatusCode::FORBIDDEN, body = v1t::error::ErrorInfo),
        (status = StatusCode::NOT_FOUND, body = v1t::error::ErrorInfo),
        (status = StatusCode::REQUEST_TIMEOUT, body = v1t::error::ErrorInfo),
        (
            status = StatusCode::TOO_MANY_REQUESTS,
            description = "Rate limit exceeded (`rate_limited`).",
            body = v1t::error::ErrorInfo,
            headers(("retry-after-ms" = u64, description = "Milliseconds to wait before retrying.")),
        ),
        (
            status = StatusCode::CONFLICT,
            description = "A previous change to the export has not taken effect yet.",
            body = v1t::error::ErrorInfo,
        ),
    ),
    params(v1t::BasinNamePathSegment, v1t::export::ExportNamePathSegment),
))]
pub async fn disable_export(
    State(_backend): State<Backend>,
    BasinExportArgs { .. }: BasinExportArgs,
) -> Result<StatusCode, ServiceError> {
    Err(ServiceError::NotImplemented)
}
