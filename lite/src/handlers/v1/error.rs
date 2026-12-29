use axum::{
    extract::rejection::{PathRejection, QueryRejection},
    response::{IntoResponse, Response},
};
use s2_api::{
    data::extract::{JsonExtractionRejection, ProtoRejection},
    v1::{
        self as v1t,
        error::{ErrorCode, ErrorInfo, ErrorResponse, StandardError},
        stream::{AppendInputStreamError, extract::AppendRequestRejection, s2s},
    },
};
use s2_common::{ValidationError, http::extract::HeaderRejection};
use s2_storage::record::RecordDecryptionError;

use crate::{
    backend::error::{
        AppendConditionFailedError, AppendError, CheckTailError, DeleteBasinError,
        DeleteStreamError, GetBasinConfigError, GetStreamConfigError, ListBasinsError,
        ListStreamsError, ProvisionBasinError, ProvisionStreamError, ReadError,
        ReconfigureBasinError, ReconfigureStreamError,
    },
    http_trace::ResponseError,
};

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error(transparent)]
    HeaderRejection(#[from] HeaderRejection),
    #[error(transparent)]
    PathRejection(#[from] PathRejection),
    #[error(transparent)]
    QueryRejection(#[from] QueryRejection),
    #[error(transparent)]
    JsonRejection(#[from] JsonExtractionRejection),
    #[error(transparent)]
    ProtoRejection(#[from] ProtoRejection),
    #[error(transparent)]
    AppendInputStream(#[from] AppendInputStreamError),
    #[error(transparent)]
    Validation(#[from] ValidationError),
    #[error(transparent)]
    ListBasins(#[from] ListBasinsError),
    #[error(transparent)]
    ProvisionBasin(#[from] ProvisionBasinError),
    #[error(transparent)]
    GetBasinConfig(#[from] GetBasinConfigError),
    #[error(transparent)]
    DeleteBasin(#[from] DeleteBasinError),
    #[error(transparent)]
    ReconfigureBasin(#[from] ReconfigureBasinError),
    #[error(transparent)]
    ListStreams(#[from] ListStreamsError),
    #[error(transparent)]
    ProvisionStream(#[from] ProvisionStreamError),
    #[error(transparent)]
    GetStreamConfig(#[from] GetStreamConfigError),
    #[error(transparent)]
    DeleteStream(#[from] DeleteStreamError),
    #[error(transparent)]
    ReconfigureStream(#[from] ReconfigureStreamError),
    #[error(transparent)]
    CheckTail(#[from] CheckTailError),
    #[error(transparent)]
    Append(#[from] AppendError),
    #[error(transparent)]
    Read(#[from] ReadError),
    #[error("Not implemented")]
    NotImplemented,
}

impl From<std::convert::Infallible> for ServiceError {
    fn from(value: std::convert::Infallible) -> Self {
        match value {}
    }
}

impl From<AppendRequestRejection> for ServiceError {
    fn from(value: AppendRequestRejection) -> Self {
        match value {
            AppendRequestRejection::HeaderRejection(e) => ServiceError::from(e),
            AppendRequestRejection::JsonRejection(e) => ServiceError::from(e),
            AppendRequestRejection::ProtoRejection(e) => ServiceError::from(e),
            AppendRequestRejection::Validation(e) => ServiceError::Validation(e),
        }
    }
}

impl ServiceError {
    pub fn to_response(&self) -> ErrorResponse {
        match self {
            ServiceError::HeaderRejection(e) => standard(ErrorCode::BadHeader, e.to_string()),
            ServiceError::PathRejection(e) => standard(ErrorCode::BadPath, e.body_text()),
            ServiceError::QueryRejection(e) => standard(ErrorCode::BadQuery, e.body_text()),
            ServiceError::JsonRejection(e) => standard(ErrorCode::BadJson, e.body_text()),
            ServiceError::ProtoRejection(e) => standard(ErrorCode::BadProto, e.to_string()),
            ServiceError::AppendInputStream(e) => match e {
                AppendInputStreamError::FrameDecode(e) => {
                    standard(ErrorCode::BadFrame, e.to_string())
                }
                AppendInputStreamError::FrameTimeout { .. }
                | AppendInputStreamError::IdleTimeout => {
                    standard(ErrorCode::RequestTimeout, e.to_string())
                }
                AppendInputStreamError::Validation(e) => {
                    standard(ErrorCode::Invalid, e.to_string())
                }
            },
            ServiceError::Validation(e) => standard(ErrorCode::Invalid, e.to_string()),
            ServiceError::ListBasins(e) => match e {
                ListBasinsError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
            },
            ServiceError::ProvisionBasin(e) => match e {
                ProvisionBasinError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                ProvisionBasinError::TransactionConflict(e) => {
                    standard(ErrorCode::TransactionConflict, e.to_string())
                }
                ProvisionBasinError::BasinAlreadyExists(e) => {
                    standard(ErrorCode::ResourceAlreadyExists, e.to_string())
                }
                ProvisionBasinError::BasinDeletionPending(e) => {
                    standard(ErrorCode::BasinDeletionPending, e.to_string())
                }
                ProvisionBasinError::BasinImportPending(e) => {
                    standard(ErrorCode::BasinImportPending, e.to_string())
                }
            },
            ServiceError::GetBasinConfig(e) => match e {
                GetBasinConfigError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                GetBasinConfigError::BasinNotFound(e) => {
                    standard(ErrorCode::BasinNotFound, e.to_string())
                }
                GetBasinConfigError::BasinDeletionPending(e) => {
                    standard(ErrorCode::BasinDeletionPending, e.to_string())
                }
            },
            ServiceError::DeleteBasin(e) => match e {
                DeleteBasinError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                DeleteBasinError::TransactionConflict(e) => {
                    standard(ErrorCode::TransactionConflict, e.to_string())
                }
                DeleteBasinError::BasinNotFound(e) => {
                    standard(ErrorCode::BasinNotFound, e.to_string())
                }
            },
            ServiceError::ReconfigureBasin(e) => match e {
                ReconfigureBasinError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                ReconfigureBasinError::TransactionConflict(e) => {
                    standard(ErrorCode::TransactionConflict, e.to_string())
                }
                ReconfigureBasinError::BasinNotFound(e) => {
                    standard(ErrorCode::BasinNotFound, e.to_string())
                }
                ReconfigureBasinError::BasinDeletionPending(e) => {
                    standard(ErrorCode::BasinDeletionPending, e.to_string())
                }
            },
            ServiceError::ListStreams(e) => match e {
                ListStreamsError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                ListStreamsError::BasinNotFound(e) => {
                    standard(ErrorCode::BasinNotFound, e.to_string())
                }
                ListStreamsError::BasinDeletionPending(e) => {
                    standard(ErrorCode::BasinDeletionPending, e.to_string())
                }
            },
            ServiceError::ProvisionStream(e) => match e {
                ProvisionStreamError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                ProvisionStreamError::TransactionConflict(e) => {
                    standard(ErrorCode::TransactionConflict, e.to_string())
                }
                ProvisionStreamError::BasinNotFound(e) => {
                    standard(ErrorCode::BasinNotFound, e.to_string())
                }
                ProvisionStreamError::BasinDeletionPending(e) => {
                    standard(ErrorCode::BasinDeletionPending, e.to_string())
                }
                ProvisionStreamError::StreamAlreadyExists(e) => {
                    standard(ErrorCode::ResourceAlreadyExists, e.to_string())
                }
                ProvisionStreamError::StreamDeletionPending(e) => {
                    standard(ErrorCode::StreamDeletionPending, e.to_string())
                }
                ProvisionStreamError::Validation(e) => standard(ErrorCode::Invalid, e.to_string()),
            },
            ServiceError::GetStreamConfig(e) => match e {
                GetStreamConfigError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                GetStreamConfigError::BasinNotFound(e) => {
                    standard(ErrorCode::BasinNotFound, e.to_string())
                }
                GetStreamConfigError::BasinDeletionPending(e) => {
                    standard(ErrorCode::BasinDeletionPending, e.to_string())
                }
                GetStreamConfigError::StreamNotFound(e) => {
                    standard(ErrorCode::StreamNotFound, e.to_string())
                }
                GetStreamConfigError::StreamDeletionPending(e) => {
                    standard(ErrorCode::StreamDeletionPending, e.to_string())
                }
            },
            ServiceError::DeleteStream(e) => match e {
                DeleteStreamError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                DeleteStreamError::TransactionConflict(e) => {
                    standard(ErrorCode::TransactionConflict, e.to_string())
                }
                DeleteStreamError::StreamerMissingInActionError(_)
                | DeleteStreamError::RequestDroppedError(_) => {
                    standard(ErrorCode::Unavailable, e.to_string())
                }
                DeleteStreamError::BasinNotFound(e) => {
                    standard(ErrorCode::BasinNotFound, e.to_string())
                }
                DeleteStreamError::BasinDeletionPending(e) => {
                    standard(ErrorCode::BasinDeletionPending, e.to_string())
                }
                DeleteStreamError::StreamNotFound(e) => {
                    standard(ErrorCode::StreamNotFound, e.to_string())
                }
            },
            ServiceError::ReconfigureStream(e) => match e {
                ReconfigureStreamError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                ReconfigureStreamError::TransactionConflict(e) => {
                    standard(ErrorCode::TransactionConflict, e.to_string())
                }
                ReconfigureStreamError::BasinNotFound(e) => {
                    standard(ErrorCode::BasinNotFound, e.to_string())
                }
                ReconfigureStreamError::BasinDeletionPending(e) => {
                    standard(ErrorCode::BasinDeletionPending, e.to_string())
                }
                ReconfigureStreamError::StreamNotFound(e) => {
                    standard(ErrorCode::StreamNotFound, e.to_string())
                }
                ReconfigureStreamError::StreamDeletionPending(e) => {
                    standard(ErrorCode::StreamDeletionPending, e.to_string())
                }
                ReconfigureStreamError::Validation(e) => {
                    standard(ErrorCode::Invalid, e.to_string())
                }
            },
            ServiceError::CheckTail(e) => match e {
                CheckTailError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                CheckTailError::TransactionConflict(e) => {
                    standard(ErrorCode::TransactionConflict, e.to_string())
                }
                CheckTailError::StreamerMissingInActionError(_) => {
                    standard(ErrorCode::Unavailable, e.to_string())
                }
                CheckTailError::BasinNotFound(e) => {
                    standard(ErrorCode::BasinNotFound, e.to_string())
                }
                CheckTailError::StreamNotFound(e) => {
                    standard(ErrorCode::StreamNotFound, e.to_string())
                }
                CheckTailError::BasinDeletionPending(e) => {
                    standard(ErrorCode::BasinDeletionPending, e.to_string())
                }
                CheckTailError::StreamDeletionPending(e) => {
                    standard(ErrorCode::StreamDeletionPending, e.to_string())
                }
                CheckTailError::Validation(e) => standard(ErrorCode::Invalid, e.to_string()),
            },
            ServiceError::Append(e) => match e {
                AppendError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                AppendError::EncryptionSpecResolution(e) => {
                    standard(ErrorCode::BadHeader, e.to_string())
                }
                AppendError::TransactionConflict(e) => {
                    standard(ErrorCode::TransactionConflict, e.to_string())
                }
                AppendError::StreamerMissingInActionError(_)
                | AppendError::RequestDroppedError(_) => {
                    standard(ErrorCode::Unavailable, e.to_string())
                }
                AppendError::BasinNotFound(e) => standard(ErrorCode::BasinNotFound, e.to_string()),
                AppendError::StreamNotFound(e) => {
                    standard(ErrorCode::StreamNotFound, e.to_string())
                }
                AppendError::BasinDeletionPending(e) => {
                    standard(ErrorCode::BasinDeletionPending, e.to_string())
                }
                AppendError::StreamDeletionPending(e) => {
                    standard(ErrorCode::StreamDeletionPending, e.to_string())
                }
                AppendError::Validation(e) => standard(ErrorCode::Invalid, e.to_string()),
                AppendError::ConditionFailed(e) => ErrorResponse::AppendConditionFailed(match e {
                    AppendConditionFailedError::FencingTokenMismatch { actual, .. } => {
                        v1t::stream::AppendConditionFailed::FencingTokenMismatch(actual.clone())
                    }
                    AppendConditionFailedError::SeqNumMismatch {
                        assigned_seq_num, ..
                    } => v1t::stream::AppendConditionFailed::SeqNumMismatch(*assigned_seq_num),
                }),
                AppendError::TimestampMissing(e) => standard(ErrorCode::Invalid, e.to_string()),
                AppendError::MaxSeqNum(e) => standard(ErrorCode::Invalid, e.to_string()),
                AppendError::Timeout => standard(ErrorCode::UpstreamTimeout, e.to_string()),
            },
            ServiceError::Read(e) => match e {
                ReadError::Storage(e) => standard(ErrorCode::Storage, e.to_string()),
                ReadError::EncryptionSpecResolution(e) => {
                    standard(ErrorCode::BadHeader, e.to_string())
                }
                ReadError::RecordDecryption(e) => match e {
                    RecordDecryptionError::AuthenticationFailed => {
                        standard(ErrorCode::DecryptionFailed, e.to_string())
                    }
                    RecordDecryptionError::AlgorithmMismatch { .. }
                    | RecordDecryptionError::MalformedEncryptedRecord
                    | RecordDecryptionError::MeteredSizeMismatch { .. }
                    | RecordDecryptionError::MalformedDecryptedRecord(_) => {
                        standard(ErrorCode::Storage, e.to_string())
                    }
                },
                ReadError::TransactionConflict(e) => {
                    standard(ErrorCode::TransactionConflict, e.to_string())
                }
                ReadError::StreamerMissingInActionError(_) => {
                    standard(ErrorCode::Unavailable, e.to_string())
                }
                ReadError::BasinNotFound(e) => standard(ErrorCode::BasinNotFound, e.to_string()),
                ReadError::StreamNotFound(e) => standard(ErrorCode::StreamNotFound, e.to_string()),
                ReadError::BasinDeletionPending(e) => {
                    standard(ErrorCode::BasinDeletionPending, e.to_string())
                }
                ReadError::StreamDeletionPending(e) => {
                    standard(ErrorCode::StreamDeletionPending, e.to_string())
                }
                ReadError::Validation(e) => standard(ErrorCode::Invalid, e.to_string()),
                ReadError::Unwritten(tail) => ErrorResponse::Unwritten(v1t::stream::TailResponse {
                    tail: tail.0.into(),
                }),
                ReadError::Timeout => standard(ErrorCode::UpstreamTimeout, e.to_string()),
            },
            ServiceError::NotImplemented => {
                standard(ErrorCode::NotImplemented, "Not implemented".to_string())
            }
        }
    }

    pub(crate) fn log_info(&self) -> (http::StatusCode, ResponseError) {
        let error_response = self.to_response();
        let status = error_response.status();
        let info = self.response_error(&error_response);
        (status, info)
    }

    fn response_error(&self, error_response: &ErrorResponse) -> ResponseError {
        match self {
            ServiceError::HeaderRejection(e) => ResponseError {
                code: ErrorCode::BadHeader.as_str(),
                message: match e {
                    HeaderRejection::MissingHeader(name) => format!("missing header `{name}`"),
                    HeaderRejection::NotVisibleAscii(name) => {
                        format!("invalid header `{name}`: not visible ASCII")
                    }
                    HeaderRejection::InvalidHeaderValue(name, _) => {
                        format!("invalid header `{name}`")
                    }
                },
            },
            ServiceError::JsonRejection(e) => ResponseError {
                code: ErrorCode::BadJson.as_str(),
                message: match e {
                    JsonExtractionRejection::MissingContentType => {
                        "missing or invalid Content-Type header (expected application/json)"
                    }
                    JsonExtractionRejection::SyntaxError { .. } => "invalid JSON syntax",
                    JsonExtractionRejection::DataError { .. } => "invalid JSON payload",
                    JsonExtractionRejection::Other { .. } => "failed to read JSON request body",
                    _ => "invalid JSON request",
                }
                .to_owned(),
            },
            ServiceError::Append(AppendError::ConditionFailed(cond)) => match cond {
                AppendConditionFailedError::FencingTokenMismatch { .. } => ResponseError {
                    code: "fencing_token_mismatch",
                    message: "fencing token mismatch".to_owned(),
                },
                AppendConditionFailedError::SeqNumMismatch { .. } => ResponseError {
                    code: "seq_num_mismatch",
                    message: cond.to_string(),
                },
            },
            _ => match error_response {
                ErrorResponse::Standard(err) => ResponseError {
                    code: err.info.code.as_str(),
                    message: err.info.message.clone(),
                },
                ErrorResponse::Unwritten(tail) => ResponseError {
                    code: "unwritten",
                    message: format!(
                        "requested position is beyond tail (seq_num={}, timestamp={})",
                        tail.tail.seq_num, tail.tail.timestamp
                    ),
                },
                ErrorResponse::AppendConditionFailed(_) => {
                    unreachable!("AppendConditionFailed handled above")
                }
            },
        }
    }
}

impl IntoResponse for ServiceError {
    fn into_response(self) -> Response {
        let error_response = self.to_response();
        let log_info = self.response_error(&error_response);
        let mut response = error_response.into_response();
        response.extensions_mut().insert(log_info);
        response
    }
}

impl From<ServiceError> for s2s::TerminalMessage {
    fn from(value: ServiceError) -> Self {
        value.to_response().into()
    }
}

fn standard(code: ErrorCode, message: impl Into<String>) -> ErrorResponse {
    ErrorResponse::Standard(StandardError {
        status: code.status(),
        info: ErrorInfo {
            code,
            message: message.into(),
        },
    })
}
