use serde::{Deserialize, Serialize};

/// Structured error codes returned by S2 servers in standard error responses.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
    strum::Display,
    strum::IntoStaticStr,
    strum::VariantArray,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
#[strum(serialize_all = "snake_case")]
#[non_exhaustive]
// Keep this alphabetized. Assign each new variant the next unused discriminant so existing
// discriminants stay stable.
pub enum ErrorCode {
    /// The referenced access token does not exist (HTTP 404).
    AccessTokenNotFound = 0,
    /// Authentication failed: access token is missing, invalid, expired, or revoked (HTTP 401).
    Authn = 1,
    /// An S2S session frame was malformed or exceeded wire limits (HTTP 400).
    BadFrame = 2,
    /// A request HTTP header was missing, malformed, or invalid for the request (HTTP 400).
    BadHeader = 3,
    /// A JSON request body could not be parsed (HTTP 400).
    BadJson = 4,
    /// The request URL path was malformed (HTTP 400).
    BadPath = 5,
    /// A Protobuf request body could not be decoded (HTTP 400).
    BadProto = 6,
    /// A query string parameter was malformed (HTTP 400).
    BadQuery = 7,
    /// The basin is currently being deleted (HTTP 409).
    BasinDeletionPending = 8,
    /// The basin export's current state does not allow the request (HTTP 409).
    BasinExportConflict = 32,
    /// The basin has an incomplete import that must be finished or cleaned up first (HTTP 409).
    BasinImportPending = 33,
    /// The referenced basin does not exist or is not accessible to the caller's account (HTTP 404).
    BasinNotFound = 9,
    /// The client disconnected or aborted the request before handling completed (HTTP 499).
    ClientHangup = 10,
    /// The server could not decrypt records with the supplied encryption key (HTTP 400).
    DecryptionFailed = 11,
    /// The referenced basin export does not exist (HTTP 404).
    ExportNotFound = 34,
    /// The server instance is overloaded and shedding load; retry on a new connection (HTTP 502).
    HotServer = 12,
    /// The request had invalid arguments, configuration, or violated a constraint (HTTP 422).
    Invalid = 13,
    /// The request was blocked by the access token's network policy (HTTP 403).
    NetworkPolicyDenied = 14,
    /// The network policy cannot be deleted while still bound to access tokens (HTTP 409).
    NetworkPolicyInUse = 15,
    /// The referenced network policy does not exist (HTTP 404).
    NetworkPolicyNotFound = 16,
    /// The requested endpoint or capability is not implemented (HTTP 501).
    NotImplemented = 17,
    /// An unspecified internal server error occurred (HTTP 500).
    Other = 18,
    /// Not authorized for this operation or resource, or the account is restricted (HTTP 403).
    PermissionDenied = 19,
    /// An account or resource quota has been exhausted (HTTP 403).
    QuotaExhausted = 20,
    /// The request was throttled due to rate limiting (HTTP 429).
    RateLimited = 21,
    /// The server timed out while receiving the request body from the client (HTTP 408).
    RequestTimeout = 22,
    /// A resource with the same identifier already exists (HTTP 409).
    ResourceAlreadyExists = 23,
    /// The server instance is draining for shutdown; reconnect on a new connection (HTTP 503).
    ServerDraining = 24,
    /// An error occurred in the underlying storage backend (HTTP 500).
    Storage = 25,
    /// The stream is currently being deleted (HTTP 409).
    StreamDeletionPending = 26,
    /// The referenced stream does not exist (HTTP 404).
    StreamNotFound = 27,
    /// A concurrent operation conflicted with this request; retrying may succeed (HTTP 409).
    TransactionConflict = 28,
    /// The service is temporarily unavailable or busy (HTTP 503).
    Unavailable = 29,
    /// The request was not processed due to a temporary server condition and had no side effects
    /// (HTTP 503).
    Unprocessed = 31,
    /// The server timed out waiting for internal or upstream processing to complete (HTTP 504).
    UpstreamTimeout = 30,
}

impl ErrorCode {
    #[doc(hidden)]
    pub const ALL: &'static [Self] = <Self as strum::VariantArray>::VARIANTS;

    /// Return the snake_case wire name of this error code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    /// HTTP status associated with this error code.
    #[must_use]
    pub fn status(self) -> http::StatusCode {
        match self {
            Self::Authn => http::StatusCode::UNAUTHORIZED,
            Self::DecryptionFailed
            | Self::BadFrame
            | Self::BadHeader
            | Self::BadJson
            | Self::BadPath
            | Self::BadProto
            | Self::BadQuery => http::StatusCode::BAD_REQUEST,
            Self::PermissionDenied | Self::QuotaExhausted | Self::NetworkPolicyDenied => {
                http::StatusCode::FORBIDDEN
            }
            Self::AccessTokenNotFound
            | Self::BasinNotFound
            | Self::ExportNotFound
            | Self::NetworkPolicyNotFound
            | Self::StreamNotFound => http::StatusCode::NOT_FOUND,
            Self::RequestTimeout => http::StatusCode::REQUEST_TIMEOUT,
            Self::BasinDeletionPending
            | Self::BasinExportConflict
            | Self::BasinImportPending
            | Self::NetworkPolicyInUse
            | Self::ResourceAlreadyExists
            | Self::StreamDeletionPending
            | Self::TransactionConflict => http::StatusCode::CONFLICT,
            Self::Invalid => http::StatusCode::UNPROCESSABLE_ENTITY,
            Self::NotImplemented => http::StatusCode::NOT_IMPLEMENTED,
            Self::RateLimited => http::StatusCode::TOO_MANY_REQUESTS,
            Self::ClientHangup => http::StatusCode::from_u16(499).expect("valid status code"),
            Self::Other | Self::Storage => http::StatusCode::INTERNAL_SERVER_ERROR,
            Self::HotServer => http::StatusCode::BAD_GATEWAY,
            Self::ServerDraining | Self::Unavailable | Self::Unprocessed => {
                http::StatusCode::SERVICE_UNAVAILABLE
            }
            Self::UpstreamTimeout => http::StatusCode::GATEWAY_TIMEOUT,
        }
    }

    /// Whether retrying an operation that returned this code is sensible.
    #[must_use]
    pub fn is_retryable(self) -> bool {
        match self {
            Self::RequestTimeout
            | Self::TransactionConflict
            | Self::RateLimited
            | Self::Other
            | Self::ServerDraining
            | Self::Storage
            | Self::HotServer
            | Self::Unavailable
            | Self::Unprocessed
            | Self::UpstreamTimeout => true,
            Self::AccessTokenNotFound
            | Self::Authn
            | Self::BadFrame
            | Self::BadHeader
            | Self::BadJson
            | Self::BadPath
            | Self::BadProto
            | Self::BadQuery
            | Self::BasinDeletionPending
            | Self::BasinExportConflict
            | Self::BasinImportPending
            | Self::BasinNotFound
            | Self::ClientHangup
            | Self::DecryptionFailed
            | Self::ExportNotFound
            | Self::Invalid
            | Self::NetworkPolicyDenied
            | Self::NetworkPolicyInUse
            | Self::NetworkPolicyNotFound
            | Self::NotImplemented
            | Self::PermissionDenied
            | Self::QuotaExhausted
            | Self::ResourceAlreadyExists
            | Self::StreamDeletionPending
            | Self::StreamNotFound => false,
        }
    }

    /// Whether the server guarantees that an operation returning this code had no side effects.
    #[must_use]
    pub fn has_no_side_effects(self) -> bool {
        match self {
            Self::AccessTokenNotFound
            | Self::Authn
            | Self::BadFrame
            | Self::BadHeader
            | Self::BadJson
            | Self::BadPath
            | Self::BadProto
            | Self::BadQuery
            | Self::BasinDeletionPending
            | Self::BasinExportConflict
            | Self::BasinImportPending
            | Self::BasinNotFound
            | Self::DecryptionFailed
            | Self::ExportNotFound
            | Self::HotServer
            | Self::Invalid
            | Self::NetworkPolicyDenied
            | Self::NetworkPolicyInUse
            | Self::NetworkPolicyNotFound
            | Self::NotImplemented
            | Self::PermissionDenied
            | Self::QuotaExhausted
            | Self::RateLimited
            | Self::ResourceAlreadyExists
            | Self::ServerDraining
            | Self::StreamDeletionPending
            | Self::StreamNotFound
            | Self::TransactionConflict
            | Self::Unprocessed => true,
            Self::ClientHangup
            | Self::Other
            | Self::RequestTimeout
            | Self::Storage
            | Self::Unavailable
            | Self::UpstreamTimeout => false,
        }
    }
}

impl std::str::FromStr for ErrorCode {
    type Err = s2_common::ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|code| code.as_str() == s)
            .ok_or_else(|| s2_common::ValidationError::new(format!("unknown error code: {s}")))
    }
}

impl AsRef<str> for ErrorCode {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl From<ErrorCode> for String {
    fn from(code: ErrorCode) -> Self {
        code.as_str().to_owned()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ErrorInfo {
    #[cfg_attr(feature = "utoipa", schema(value_type = String))]
    pub code: ErrorCode,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct StandardError {
    pub status: http::StatusCode,
    pub info: ErrorInfo,
}

#[derive(Debug, Clone)]
pub enum ErrorResponse {
    AppendConditionFailed(super::stream::AppendConditionFailed),
    Unwritten(super::stream::TailResponse),
    Standard(StandardError),
}

impl ErrorResponse {
    pub fn status(&self) -> http::StatusCode {
        match self {
            ErrorResponse::AppendConditionFailed(_) => http::StatusCode::PRECONDITION_FAILED,
            ErrorResponse::Unwritten(_) => http::StatusCode::RANGE_NOT_SATISFIABLE,
            ErrorResponse::Standard(err) => err.status,
        }
    }

    pub fn to_parts(&self) -> (http::StatusCode, String) {
        (
            self.status(),
            serde_json::to_string(self).expect("basic json ser"),
        )
    }
}

/// Serializes as the response body.
impl Serialize for ErrorResponse {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            ErrorResponse::AppendConditionFailed(payload) => payload.serialize(serializer),
            ErrorResponse::Unwritten(payload) => payload.serialize(serializer),
            ErrorResponse::Standard(err) => err.info.serialize(serializer),
        }
    }
}

#[cfg(feature = "axum")]
impl axum::response::IntoResponse for ErrorResponse {
    fn into_response(self) -> axum::response::Response {
        let (status, json_str) = self.to_parts();
        let mut response = (
            [(
                http::header::CONTENT_TYPE,
                http::header::HeaderValue::from_static(mime::APPLICATION_JSON.as_ref()),
            )],
            json_str,
        )
            .into_response();
        *response.status_mut() = status;
        response
    }
}

impl From<ErrorResponse> for super::stream::s2s::TerminalMessage {
    fn from(resp: ErrorResponse) -> Self {
        let (status, mut body) = resp.to_parts();
        if body.len() > super::stream::s2s::MAX_TERMINAL_BODY_BYTES {
            body = serde_json::to_string(&ErrorInfo {
                code: match &resp {
                    ErrorResponse::Standard(s) => s.info.code,
                    _ => ErrorCode::Other,
                },
                message: "error message exceeded frame limit".to_owned(),
            })
            .expect("compact fallback ErrorInfo serializes");
        }
        super::stream::s2s::TerminalMessage {
            status: status.as_u16(),
            body: body.into(),
        }
    }
}
