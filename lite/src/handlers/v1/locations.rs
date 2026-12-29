use axum::extract::{FromRequest, State};
use s2_api::{data::Json, v1 as v1t};

use crate::{
    backend::Backend,
    handlers::v1::{error::ServiceError, timeout::RequestBody},
};

pub fn router() -> axum::Router<Backend> {
    use axum::routing::{get, put};
    axum::Router::new()
        .route(super::paths::locations::LIST, get(list_locations))
        .route(super::paths::locations::DEFAULT, get(get_default_location))
        .route(super::paths::locations::DEFAULT, put(set_default_location))
}

/// List locations.
#[cfg_attr(feature = "utoipa", utoipa::path(
    get,
    path = super::paths::locations::LIST,
    tag = super::paths::locations::TAG,
    responses(
        (status = 200, body = Vec<v1t::location::LocationInfo>),
        (status = 400, body = v1t::error::ErrorInfo),
        (status = 403, body = v1t::error::ErrorInfo),
        (status = 408, body = v1t::error::ErrorInfo),
        (
            status = 429,
            description = "Rate limit exceeded (`rate_limited`).",
            body = v1t::error::ErrorInfo,
            headers(("retry-after-ms" = u64, description = "Milliseconds to wait before retrying.")),
        ),
    ),
))]
pub async fn list_locations(
    State(_backend): State<Backend>,
) -> Result<Json<Vec<v1t::location::LocationInfo>>, ServiceError> {
    Err(ServiceError::NotImplemented)
}

/// Get the default location.
#[cfg_attr(feature = "utoipa", utoipa::path(
    get,
    path = super::paths::locations::DEFAULT,
    tag = super::paths::locations::TAG,
    responses(
        (status = 200, body = v1t::location::GetDefaultLocationResponse),
        (status = 403, body = v1t::error::ErrorInfo),
        (status = 408, body = v1t::error::ErrorInfo),
        (
            status = 429,
            description = "Rate limit exceeded (`rate_limited`).",
            body = v1t::error::ErrorInfo,
            headers(("retry-after-ms" = u64, description = "Milliseconds to wait before retrying.")),
        ),
    ),
))]
pub async fn get_default_location(
    State(_backend): State<Backend>,
) -> Result<Json<v1t::location::GetDefaultLocationResponse>, ServiceError> {
    Err(ServiceError::NotImplemented)
}

#[derive(FromRequest)]
#[from_request(rejection(ServiceError))]
pub struct SetDefaultArgs {
    _request: RequestBody<Json<v1t::location::SetDefaultLocationRequest>>,
}

/// Set the default location.
#[cfg_attr(feature = "utoipa", utoipa::path(
    put,
    path = super::paths::locations::DEFAULT,
    tag = super::paths::locations::TAG,
    request_body = v1t::location::SetDefaultLocationRequest,
    responses(
        (status = 200, body = v1t::location::GetDefaultLocationResponse),
        (status = 400, body = v1t::error::ErrorInfo),
        (status = 403, body = v1t::error::ErrorInfo),
        (status = 408, body = v1t::error::ErrorInfo),
        (
            status = 429,
            description = "Rate limit exceeded (`rate_limited`).",
            body = v1t::error::ErrorInfo,
            headers(("retry-after-ms" = u64, description = "Milliseconds to wait before retrying.")),
        ),
    ),
))]
pub async fn set_default_location(
    State(_backend): State<Backend>,
    SetDefaultArgs { .. }: SetDefaultArgs,
) -> Result<Json<v1t::location::GetDefaultLocationResponse>, ServiceError> {
    Err(ServiceError::NotImplemented)
}
