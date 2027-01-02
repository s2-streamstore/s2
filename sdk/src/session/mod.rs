//! Streaming append and read sessions with automatic reconnect and backpressure control.
//!
//! - [`AppendSession`] — pipelined batch appending with backpressure ([`BatchPermit`],
//!   [`BatchTicket`]) and atomic state snapshots ([`AppendSessionState`], [`AppendSessionStatus`]).
//! - [`ReadSession`] and [`ReadBatchSession`] — pull-driven continuous reads with [`UntilCaughtUp`]
//!   catch-up views and opt-in heartbeat events ([`ReadEvent`], [`ReadBatchEvent`]).

mod append;
mod read;

pub(crate) use append::{AppendPermit, SessionKind, SessionShared};
pub use append::{
    AppendSession, AppendSessionConfig, AppendSessionState, AppendSessionStatus, BatchPermit,
    BatchTicket, SubmitTicket,
};
pub use read::{ReadBatchEvent, ReadBatchSession, ReadEvent, ReadSession, UntilCaughtUp};

/// Pre-encoded per-stream options sent as request headers (`s2-encryption-key` on appends and
/// reads; `s2-stream-config` on appends, reads, and `check_tail`, including every session
/// (re)connect).
#[derive(Debug, Clone, Default)]
pub(crate) struct StreamHeaders {
    /// `s2-encryption-key`
    pub encryption: Option<http::HeaderValue>,
    /// `s2-stream-config`
    pub stream_config: Option<http::HeaderValue>,
}

impl StreamHeaders {
    fn apply_encryption(&self, request: &mut crate::transport::Request) {
        if let Some(ref value) = self.encryption {
            request.headers_mut().insert(
                s2_common::encryption::S2_ENCRYPTION_KEY_HEADER.clone(),
                value.clone(),
            );
        }
    }

    pub(crate) fn apply_stream_config(&self, request: &mut crate::transport::Request) {
        if let Some(ref value) = self.stream_config {
            request.headers_mut().insert(
                s2_api::v1::config::STREAM_CONFIG_HEADER.clone(),
                value.clone(),
            );
        }
    }

    pub(crate) fn apply(&self, request: &mut crate::transport::Request) {
        self.apply_encryption(request);
        self.apply_stream_config(request);
    }
}
