//! Error mapping between `s2-sdk` and `slatedb::wal::WalError`.

use std::sync::Arc;

use s2_sdk::error::{AppendError, ReadError, RequestError};
use slatedb::wal::WalError;

pub(crate) fn map_append_error(err: &AppendError) -> WalError {
    match err {
        AppendError::FencingTokenMismatch(_) => WalError::Fenced,
        AppendError::SessionClosed(closed) => match closed.failure() {
            Some(failure) => map_append_error(failure),
            None => WalError::Closed,
        },
        AppendError::IndefiniteAppend(indefinite) => {
            if matches!(
                indefinite.final_attempt_error(),
                AppendError::FencingTokenMismatch(_)
            ) {
                WalError::Fenced
            } else {
                WalError::Unavailable(Arc::new(err.clone()))
            }
        }
        AppendError::Connect(_)
        | AppendError::ConnectionLost(_)
        | AppendError::Timeout(_)
        | AppendError::ClientClosed(_)
        | AppendError::Aborted(_) => WalError::Unavailable(Arc::new(err.clone())),
        AppendError::Server(server) if server.is_retryable() => {
            WalError::Unavailable(Arc::new(err.clone()))
        }
        AppendError::Server(_)
        | AppendError::SeqNumMismatch(_)
        | AppendError::Validation(_)
        | AppendError::Protocol(_) => WalError::InternalError(Arc::new(err.clone())),
        _ => WalError::Unavailable(Arc::new(err.clone())),
    }
}

pub(crate) fn map_read_error(err: ReadError) -> WalError {
    match &err {
        ReadError::Connect(_)
        | ReadError::ConnectionLost(_)
        | ReadError::Timeout(_)
        | ReadError::ClientClosed(_)
        | ReadError::Aborted(_) => WalError::Unavailable(Arc::new(err)),
        ReadError::Server(server) if server.is_retryable() => WalError::Unavailable(Arc::new(err)),
        ReadError::ReadUnwritten(_) => WalError::Unavailable(Arc::new(err)),
        ReadError::Server(_) | ReadError::Validation(_) | ReadError::Protocol(_) => {
            WalError::InternalError(Arc::new(err))
        }
        _ => WalError::Unavailable(Arc::new(err)),
    }
}

pub(crate) fn map_request_error(err: RequestError) -> WalError {
    match &err {
        RequestError::Connect(_)
        | RequestError::ConnectionLost(_)
        | RequestError::Timeout(_)
        | RequestError::ClientClosed(_)
        | RequestError::Aborted(_) => WalError::Unavailable(Arc::new(err)),
        RequestError::Server(server) if server.is_retryable() => {
            WalError::Unavailable(Arc::new(err))
        }
        RequestError::Server(_) | RequestError::Validation(_) | RequestError::Protocol(_) => {
            WalError::InternalError(Arc::new(err))
        }
        _ => WalError::Unavailable(Arc::new(err)),
    }
}

pub(crate) fn data_error(err: impl std::error::Error + Send + Sync + 'static) -> WalError {
    WalError::DataError(Arc::new(err))
}

pub(crate) fn internal_error(err: impl std::error::Error + Send + Sync + 'static) -> WalError {
    WalError::InternalError(Arc::new(err))
}
