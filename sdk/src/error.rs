//! Errors returned by the SDK.
//!
//! Client construction, retry/token overrides, standalone batchers, and validated value types
//! (`S2::new`, `S2::from_env`, `with_retry`, `with_access_token`,
//! `BatchAccumulator::from_config`, `BatchIter::new`, `TryBatchIter::new`, `Batcher::new`,
//! `TryBatcher::new`)
//! return [`ValidationError`]. Every client, basin, stream, and session operation (including
//! synchronous session/producer openers `append_session`, `producer`, `read_session`, and
//! `read_batch_session`) returns the narrowest error enum for its surface ([`RequestError`],
//! [`ReadError`], or [`AppendError`]), and every error converts into the catch-all [`S2Error`].
//!
//! [`S2Error`], the three operation error enums, and leaf error types whose classification varies
//! per instance ([`ServerError`], [`ConnectionLostError`], [`TimeoutError`], [`ProtocolError`],
//! [`AbortedError`], and [`IndefiniteAppendError`]) expose
//! [`is_retryable`](S2Error::is_retryable) (whether repeating the operation may succeed) and
//! [`has_no_side_effects`](S2Error::has_no_side_effects) (whether the failed attempt certainly had
//! no side effects).

use std::{fmt, marker::PhantomData, sync::Arc};

pub use http::StatusCode;
pub use s2_api::v1::error::ErrorCode;
use s2_api::v1::stream::{self as api_stream, s2s::TerminalMessage};
/// Input or configuration validation error.
pub use s2_common::ValidationError;
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor, value::MapAccessDeserializer};

use crate::{
    transport,
    types::{BasinName, FencingToken, StreamName, StreamPosition},
};

/// Borrowed operation metadata kept on the stack during calls so the success path allocates
/// nothing; converted into an [`ErrorContext`] only when an error actually occurs (`E7`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct OpScope<'a> {
    pub operation: &'static str,
    pub basin: Option<&'a BasinName>,
    pub stream: Option<&'a StreamName>,
    pub read_only: bool,
}

impl<'a> OpScope<'a> {
    pub(crate) const fn account(operation: &'static str, read_only: bool) -> Self {
        Self {
            operation,
            basin: None,
            stream: None,
            read_only,
        }
    }

    pub(crate) const fn basin(
        operation: &'static str,
        basin: &'a BasinName,
        read_only: bool,
    ) -> Self {
        Self {
            operation,
            basin: Some(basin),
            stream: None,
            read_only,
        }
    }

    pub(crate) const fn stream(
        operation: &'static str,
        basin: &'a BasinName,
        stream: &'a StreamName,
        read_only: bool,
    ) -> Self {
        Self {
            operation,
            basin: Some(basin),
            stream: Some(stream),
            read_only,
        }
    }

    pub(crate) fn context(self, attempts: u32) -> ErrorContext {
        ErrorContext(Some(Arc::new(ErrorContextInner {
            operation: self.operation,
            basin: self.basin.cloned(),
            stream: self.stream.cloned(),
            attempts,
        })))
    }

    pub(crate) fn validation(self, detail: impl fmt::Display) -> ValidationError {
        self.context(1).format_validation(detail)
    }
}

/// Context attached to SDK errors for diagnostic display (`E7`).
///
/// Stored behind an `Option<Arc<...>>` so error values stay compact on the stack and `Clone` is
/// O(1) without heap allocation on the default path.
#[derive(Debug, Clone, Default)]
pub(crate) struct ErrorContext(Option<Arc<ErrorContextInner>>);

#[derive(Debug, Clone)]
struct ErrorContextInner {
    operation: &'static str,
    basin: Option<BasinName>,
    stream: Option<StreamName>,
    attempts: u32,
}

impl ErrorContext {
    pub(crate) fn for_stream(
        operation: &'static str,
        basin: &BasinName,
        stream: &StreamName,
    ) -> Self {
        OpScope::stream(operation, basin, stream, false).context(1)
    }

    pub(crate) fn from_parts(
        operation: &'static str,
        basin: Option<BasinName>,
        stream: Option<StreamName>,
        attempts: u32,
    ) -> Self {
        Self(Some(Arc::new(ErrorContextInner {
            operation,
            basin,
            stream,
            attempts,
        })))
    }

    pub(crate) fn with_basin(mut self, basin: BasinName) -> Self {
        match self.0.as_mut() {
            Some(inner) => Arc::make_mut(inner).basin = Some(basin),
            None => self = Self::from_parts("", Some(basin), None, 1),
        }
        self
    }

    pub(crate) fn with_stream(mut self, stream: StreamName) -> Self {
        match self.0.as_mut() {
            Some(inner) => Arc::make_mut(inner).stream = Some(stream),
            None => self = Self::from_parts("", None, Some(stream), 1),
        }
        self
    }

    pub(crate) fn operation(&self) -> &'static str {
        self.0.as_deref().map_or("", |inner| inner.operation)
    }

    pub(crate) fn basin(&self) -> Option<&BasinName> {
        self.0.as_deref().and_then(|inner| inner.basin.as_ref())
    }

    pub(crate) fn stream(&self) -> Option<&StreamName> {
        self.0.as_deref().and_then(|inner| inner.stream.as_ref())
    }

    pub(crate) fn with_attempts(mut self, attempts: u32) -> Self {
        if let Some(inner) = self.0.as_mut()
            && inner.attempts != attempts
        {
            Arc::make_mut(inner).attempts = attempts;
        }
        self
    }

    fn fmt_prefix(&self, f: &mut impl fmt::Write) -> fmt::Result {
        let Some(inner) = self.0.as_deref() else {
            return Ok(());
        };
        write!(f, "{}", inner.operation)?;
        match (&inner.basin, &inner.stream) {
            (Some(basin), Some(stream)) => write!(f, " (basin={basin}, stream={stream})")?,
            (Some(basin), None) => write!(f, " (basin={basin})")?,
            (None, Some(stream)) => write!(f, " (stream={stream})")?,
            (None, None) => {}
        }
        if inner.attempts > 1 {
            write!(f, " after {} attempts", inner.attempts)?;
        }
        f.write_str(": ")
    }

    pub(crate) fn format_validation(&self, detail: impl fmt::Display) -> ValidationError {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = self.fmt_prefix(&mut out);
        let _ = write!(out, "{detail}");
        ValidationError::new(out)
    }

    fn debug_fields(&self, ds: &mut fmt::DebugStruct<'_, '_>) {
        if let Some(inner) = self.0.as_deref() {
            ds.field("operation", &inner.operation);
            if let Some(basin) = inner.basin.as_deref() {
                ds.field("basin", &basin);
            }
            if let Some(stream) = inner.stream.as_deref() {
                ds.field("stream", &stream);
            }
            if inner.attempts > 1 {
                ds.field("attempts", &inner.attempts);
            }
        }
    }
}

/// Deserialization adapter requiring a JSON object (`visit_map`), rejecting positional JSON
/// arrays that derived Serde struct deserializers accept by default (`E2`).
struct ObjectOnly<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ObjectOnly<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserialize_object_only(deserializer).map(Self)
    }
}

fn deserialize_object_only<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    struct MapOnlyVisitor<T>(PhantomData<fn() -> T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for MapOnlyVisitor<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(MapOnlyVisitor(PhantomData))
}

#[derive(serde::Deserialize)]
struct ServerErrorBody {
    code: String,
    message: String,
}

#[derive(serde::Deserialize)]
struct AppendConditionFailedBody {
    seq_num_mismatch: Option<u64>,
    fencing_token_mismatch: Option<String>,
}

#[derive(serde::Deserialize)]
struct TailResponseBody {
    #[serde(deserialize_with = "deserialize_object_only")]
    tail: api_stream::StreamPosition,
}

/// An error returned by an S2 server (or any non-2xx HTTP response).
#[derive(Clone)]
#[non_exhaustive]
pub struct ServerError {
    /// HTTP status returned by the server.
    pub status: StatusCode,
    /// Structured server error code, when present in the JSON error response.
    pub code: Option<String>,
    /// Verbatim error message from the response body, or the decimal HTTP status if empty or
    /// unreadable.
    pub message: String,
    pub(crate) no_side_effects: bool,
    pub(crate) context: ErrorContext,
}

impl fmt::Debug for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("ServerError");
        ds.field("status", &self.status)
            .field("code", &self.code)
            .field("message", &self.message)
            .field("has_no_side_effects", &self.has_no_side_effects());
        self.context.debug_fields(&mut ds);
        ds.finish()
    }
}

impl ServerError {
    /// Construct a [`ServerError`] with the given HTTP status and message.
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            code: None,
            message: message.into(),
            no_side_effects: false,
            context: ErrorContext::default(),
        }
    }

    /// Construct a [`ServerError`] for a recognized [`ErrorCode`] using its defined HTTP status.
    ///
    /// This is intended for building fixtures in downstream tests without having to pair the
    /// matching HTTP status manually.
    #[must_use]
    pub fn from_error_code(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::new(code.status(), message).with_code(code)
    }

    /// Attach a structured server error code to this error.
    ///
    /// [`error_code`](Self::error_code) only recognizes a known [`ErrorCode`] when paired with its
    /// defined HTTP status; prefer [`from_error_code`](Self::from_error_code) for known codes, and
    /// use `new(...).with_code(...)` when testing unrecognized codes or mismatched status/code
    /// pairs.
    #[must_use]
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    /// Mark whether the failure occurred on a read-only operation with no side effects.
    ///
    /// HTTP `412` responses and known definite [`ErrorCode`]s always report
    /// [`has_no_side_effects`](Self::has_no_side_effects) as `true` regardless of this flag.
    /// Intended for building fixtures in downstream tests.
    #[must_use]
    pub fn with_no_side_effects(mut self, no_side_effects: bool) -> Self {
        self.no_side_effects = no_side_effects;
        self
    }

    pub(crate) fn from_response(status: StatusCode, body: &[u8], context: ErrorContext) -> Self {
        let Ok(text) = std::str::from_utf8(body) else {
            return Self {
                status,
                code: None,
                message: status.as_str().to_owned(),
                no_side_effects: false,
                context,
            };
        };
        if let Ok(ObjectOnly(parsed)) = serde_json::from_str::<ObjectOnly<ServerErrorBody>>(text) {
            return Self {
                status,
                code: Some(parsed.code),
                message: parsed.message,
                no_side_effects: false,
                context,
            };
        }
        let message = if text.is_empty() {
            status.as_str().to_owned()
        } else {
            text.to_owned()
        };
        Self {
            status,
            code: None,
            message,
            no_side_effects: false,
            context,
        }
    }

    pub(crate) fn with_context(mut self, context: &ErrorContext) -> Self {
        self.context = context.clone();
        self
    }

    pub(crate) fn into_read_only(mut self) -> Self {
        self.no_side_effects = true;
        self
    }

    /// Return the server error code when it is recognized by this SDK version **and** paired with
    /// the HTTP status defined for it.
    ///
    /// The raw [`code`](Self::code) remains available so callers can preserve and report codes
    /// introduced by newer servers or returned with unexpected statuses.
    #[must_use]
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.code
            .as_deref()
            .and_then(|c| c.parse::<ErrorCode>().ok())
            .filter(|known| known.status() == self.status)
    }

    /// Whether this server error has the given recognized [`ErrorCode`] (paired with its defined
    /// HTTP status).
    #[must_use]
    pub fn has_error_code(&self, code: ErrorCode) -> bool {
        self.error_code() == Some(code)
    }

    /// Whether retrying the request may succeed.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        if let Some(known) = self.error_code() {
            return known.is_retryable();
        }
        matches!(
            self.status,
            StatusCode::REQUEST_TIMEOUT
                | StatusCode::TOO_MANY_REQUESTS
                | StatusCode::INTERNAL_SERVER_ERROR
                | StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT
        )
    }

    /// Whether the failed attempt certainly had no side effects.
    #[must_use]
    pub fn has_no_side_effects(&self) -> bool {
        self.no_side_effects
            || self.status == StatusCode::PRECONDITION_FAILED
            || self
                .error_code()
                .is_some_and(ErrorCode::has_no_side_effects)
    }

    fn is_authentication_error(&self) -> bool {
        self.has_error_code(ErrorCode::Authn)
    }

    fn is_server_draining(&self) -> bool {
        self.has_error_code(ErrorCode::ServerDraining)
    }

    fn is_hot_server(&self) -> bool {
        self.has_error_code(ErrorCode::HotServer)
    }

    fn should_retire_connection(&self) -> bool {
        self.is_server_draining() || self.is_hot_server()
    }
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.context.fmt_prefix(f)?;
        match self.code.as_deref() {
            Some(code) => write!(
                f,
                "{code} (HTTP {}): {}",
                self.status.as_u16(),
                self.message
            ),
            None if self.message == self.status.as_str() => {
                write!(f, "HTTP {}", self.status.as_u16())
            }
            None => write!(f, "HTTP {}: {}", self.status.as_u16(), self.message),
        }
    }
}

impl std::error::Error for ServerError {}

/// A `412` append error indicating that `match_seq_num` did not match the stream's next sequence
/// number.
#[derive(Clone)]
#[non_exhaustive]
pub struct SeqNumMismatchError {
    /// The sequence number the stream will assign next.
    pub assignable_seq_num: u64,
    server: Box<ServerError>,
}

impl fmt::Debug for SeqNumMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("SeqNumMismatchError");
        ds.field("assignable_seq_num", &self.assignable_seq_num)
            .field("status", &self.server.status);
        self.server.context.debug_fields(&mut ds);
        ds.finish()
    }
}

impl SeqNumMismatchError {
    /// Construct a [`SeqNumMismatchError`] for the given next assignable sequence number.
    ///
    /// Attaches a default HTTP `412` [`ServerError`]. Intended for building fixtures in
    /// downstream tests.
    #[must_use]
    pub fn new(assignable_seq_num: u64) -> Self {
        Self::from_server(
            assignable_seq_num,
            ServerError::new(
                StatusCode::PRECONDITION_FAILED,
                format!("sequence number mismatch (assignable_seq_num={assignable_seq_num})"),
            ),
        )
    }

    pub(crate) fn from_server(assignable_seq_num: u64, server: ServerError) -> Self {
        Self {
            assignable_seq_num,
            server: Box::new(server),
        }
    }

    pub(crate) fn with_context(mut self, context: &ErrorContext) -> Self {
        self.server.context = context.clone();
        self
    }

    /// Return the underlying HTTP `412` [`ServerError`].
    #[must_use]
    pub fn server_error(&self) -> &ServerError {
        &self.server
    }
}

impl fmt::Display for SeqNumMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.server.context.fmt_prefix(f)?;
        write!(
            f,
            "sequence number mismatch (assignable_seq_num={})",
            self.assignable_seq_num
        )
    }
}

impl std::error::Error for SeqNumMismatchError {}

/// A `412` append error indicating that `fencing_token` did not match the stream's current fencing
/// token.
#[derive(Clone)]
#[non_exhaustive]
pub struct FencingTokenMismatchError {
    /// The stream's current fencing token.
    pub current_fencing_token: FencingToken,
    server: Box<ServerError>,
}

impl fmt::Debug for FencingTokenMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("FencingTokenMismatchError");
        ds.field("current_fencing_token", &self.current_fencing_token)
            .field("status", &self.server.status);
        self.server.context.debug_fields(&mut ds);
        ds.finish()
    }
}

impl FencingTokenMismatchError {
    /// Construct a [`FencingTokenMismatchError`] for the given current fencing token.
    ///
    /// Attaches a default HTTP `412` [`ServerError`]. Intended for building fixtures in
    /// downstream tests.
    #[must_use]
    pub fn new(current_fencing_token: FencingToken) -> Self {
        let server = ServerError::new(
            StatusCode::PRECONDITION_FAILED,
            format!(
                "fencing token mismatch (current_fencing_token={:?})",
                &*current_fencing_token
            ),
        );
        Self::from_server(current_fencing_token, server)
    }

    pub(crate) fn from_server(current_fencing_token: FencingToken, server: ServerError) -> Self {
        Self {
            current_fencing_token,
            server: Box::new(server),
        }
    }

    pub(crate) fn with_context(mut self, context: &ErrorContext) -> Self {
        self.server.context = context.clone();
        self
    }

    /// Return the underlying HTTP `412` [`ServerError`].
    #[must_use]
    pub fn server_error(&self) -> &ServerError {
        &self.server
    }
}

impl fmt::Display for FencingTokenMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.server.context.fmt_prefix(f)?;
        write!(
            f,
            "fencing token mismatch (current_fencing_token={:?})",
            &*self.current_fencing_token
        )
    }
}

impl std::error::Error for FencingTokenMismatchError {}

/// A `416` read error indicating that the requested position has not been written.
#[derive(Clone)]
#[non_exhaustive]
pub struct ReadUnwrittenError {
    /// The stream's current tail position.
    pub tail: StreamPosition,
    server: Box<ServerError>,
}

impl fmt::Debug for ReadUnwrittenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("ReadUnwrittenError");
        ds.field("tail", &self.tail)
            .field("status", &self.server.status);
        self.server.context.debug_fields(&mut ds);
        ds.finish()
    }
}

impl ReadUnwrittenError {
    /// Construct a [`ReadUnwrittenError`] for the given stream tail position.
    ///
    /// Attaches a default HTTP `416` [`ServerError`]. Intended for building fixtures in
    /// downstream tests.
    #[must_use]
    pub fn new(tail: StreamPosition) -> Self {
        Self::from_server(
            tail,
            ServerError::new(
                StatusCode::RANGE_NOT_SATISFIABLE,
                format!("read from unwritten position (tail={tail})"),
            ),
        )
    }

    pub(crate) fn from_server(tail: StreamPosition, server: ServerError) -> Self {
        Self {
            tail,
            server: Box::new(server.into_read_only()),
        }
    }

    pub(crate) fn with_context(mut self, context: &ErrorContext) -> Self {
        self.server.context = context.clone();
        self
    }

    /// Return the underlying HTTP `416` [`ServerError`].
    #[must_use]
    pub fn server_error(&self) -> &ServerError {
        &self.server
    }
}

impl fmt::Display for ReadUnwrittenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.server.context.fmt_prefix(f)?;
        write!(f, "read from unwritten position (tail={})", self.tail)
    }
}

impl std::error::Error for ReadUnwrittenError {}

macro_rules! define_message_error {
    (
        $(#[$meta:meta])*
        pub struct $name:ident {
            field_doc: $field_doc:literal,
            prefix: $prefix:literal,
            $(
                retryable: $retryable:expr,
                retryable_doc: $retryable_doc:literal,
            )?
        }
    ) => {
        define_message_error!(@struct
            $(#[$meta])*
            pub struct $name {
                field_doc: $field_doc,
                $(retryable: $retryable,)?
            }
        );

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut ds = f.debug_struct(stringify!($name));
                ds.field("message", &self.message);
                $(
                    let _: bool = $retryable;
                    ds.field("has_no_side_effects", &self.has_no_side_effects());
                )?
                self.context.debug_fields(&mut ds);
                ds.finish()
            }
        }

        impl $name {
            /// Construct this error with the given diagnostic message.
            ///
            /// Intended for building fixtures in downstream tests.
            #[must_use]
            pub fn new(message: impl Into<String>) -> Self {
                Self::new_with_context(message, ErrorContext::default())
            }

            pub(crate) fn with_context(mut self, context: &ErrorContext) -> Self {
                self.context = context.clone();
                self
            }

            $(
                /// Mark whether the failed attempt certainly had no side effects (for example, on
                /// a read-only operation, an unsent request, or a stream refused before
                /// processing).
                ///
                /// Intended for building fixtures in downstream tests.
                #[must_use]
                pub fn with_no_side_effects(mut self, no_side_effects: bool) -> Self {
                    self.no_side_effects = no_side_effects;
                    self
                }

                pub(crate) fn into_read_only(mut self) -> Self {
                    self.no_side_effects = true;
                    self
                }

                #[doc = $retryable_doc]
                #[must_use]
                pub fn is_retryable(&self) -> bool {
                    $retryable
                }

                /// Whether the failed attempt certainly had no side effects.
                #[must_use]
                pub fn has_no_side_effects(&self) -> bool {
                    self.no_side_effects
                }
            )?
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.context.fmt_prefix(f)?;
                write!(f, "{}: {}", $prefix, self.message)
            }
        }

        impl std::error::Error for $name {}
    };
    (@struct
        $(#[$meta:meta])*
        pub struct $name:ident {
            field_doc: $field_doc:literal,
            retryable: $_retryable:expr,
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone)]
        #[non_exhaustive]
        pub struct $name {
            #[doc = $field_doc]
            pub message: String,
            pub(crate) no_side_effects: bool,
            pub(crate) context: ErrorContext,
        }

        impl $name {
            pub(crate) fn new_with_context(
                message: impl Into<String>,
                context: ErrorContext,
            ) -> Self {
                Self {
                    message: message.into(),
                    no_side_effects: false,
                    context,
                }
            }
        }
    };
    (@struct
        $(#[$meta:meta])*
        pub struct $name:ident {
            field_doc: $field_doc:literal,
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone)]
        #[non_exhaustive]
        pub struct $name {
            #[doc = $field_doc]
            pub message: String,
            pub(crate) context: ErrorContext,
        }

        impl $name {
            pub(crate) fn new_with_context(
                message: impl Into<String>,
                context: ErrorContext,
            ) -> Self {
                Self {
                    message: message.into(),
                    context,
                }
            }
        }
    };
}

define_message_error! {
    /// Failed to establish a connection, or `connection_timeout` elapsed.
    pub struct ConnectError {
        field_doc: "Diagnostic detail describing the connection failure.",
        prefix: "connect",
    }
}

define_message_error! {
    /// A request or connection broke, or a response ended prematurely.
    pub struct ConnectionLostError {
        field_doc: "Diagnostic detail describing the transport failure.",
        prefix: "connection lost",
        retryable: true,
        retryable_doc: "Whether retrying the request may succeed (always `true`).",
    }
}

define_message_error! {
    /// A request, acknowledgement, or read-session heartbeat timed out.
    pub struct TimeoutError {
        field_doc: "Diagnostic detail identifying which timer expired.",
        prefix: "timeout",
        retryable: true,
        retryable_doc: "Whether retrying the request may succeed (always `true`).",
    }
}

define_message_error! {
    /// A successful response or session message could not be decoded or violated an SDK check.
    pub struct ProtocolError {
        field_doc: "Diagnostic detail describing the protocol failure.",
        prefix: "protocol",
        retryable: false,
        retryable_doc: "Whether retrying the request may succeed (always `false`).",
    }
}

/// A call was made on a client after `close()`.
#[derive(Clone)]
#[non_exhaustive]
pub struct ClientClosedError {
    pub(crate) context: ErrorContext,
}

impl fmt::Debug for ClientClosedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("ClientClosedError");
        self.context.debug_fields(&mut ds);
        ds.finish()
    }
}

impl Default for ClientClosedError {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientClosedError {
    /// Construct a [`ClientClosedError`].
    ///
    /// Intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new() -> Self {
        Self::new_with_context(ErrorContext::default())
    }

    pub(crate) fn new_with_context(context: ErrorContext) -> Self {
        Self { context }
    }

    pub(crate) fn with_context(mut self, context: &ErrorContext) -> Self {
        self.context = context.clone();
        self
    }
}

impl fmt::Display for ClientClosedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.context.fmt_prefix(f)?;
        f.write_str("client is closed")
    }
}

impl std::error::Error for ClientClosedError {}

define_message_error! {
    /// A session was aborted, a call was canceled, or a unary call was in flight when the client
    /// closed.
    pub struct AbortedError {
        field_doc: "Diagnostic detail describing why the operation was aborted.",
        prefix: "aborted",
        retryable: false,
        retryable_doc: "Whether retrying the request may succeed (always `false`).",
    }
}

/// A definite final error on an append followed an earlier attempt that may have taken effect,
/// making the overall append indeterminate.
#[derive(Debug, Clone)]
pub struct IndefiniteAppendError<E> {
    final_attempt_error: Box<E>,
}

impl<E> IndefiniteAppendError<E> {
    /// Construct an [`IndefiniteAppendError`] wrapping the final attempt's definite error.
    ///
    /// Intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(final_attempt_error: E) -> Self {
        Self {
            final_attempt_error: Box::new(final_attempt_error),
        }
    }

    /// Return the definite error returned by the final attempt.
    #[must_use]
    pub fn final_attempt_error(&self) -> &E {
        &self.final_attempt_error
    }

    /// Consume this wrapper and return the definite error returned by the final attempt.
    #[must_use]
    pub fn into_final_attempt_error(self) -> E {
        *self.final_attempt_error
    }

    /// Whether the append certainly had no side effects (always `false`).
    #[must_use]
    pub fn has_no_side_effects(&self) -> bool {
        false
    }

    pub(crate) fn map<U>(self, f: impl FnOnce(E) -> U) -> IndefiniteAppendError<U> {
        IndefiniteAppendError {
            final_attempt_error: Box::new(f(*self.final_attempt_error)),
        }
    }
}

impl IndefiniteAppendError<AppendError> {
    /// Whether retrying the underlying error may succeed.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        self.final_attempt_error.is_retryable()
    }
}

impl IndefiniteAppendError<S2Error> {
    /// Whether retrying the underlying error may succeed.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        self.final_attempt_error.is_retryable()
    }
}

impl From<IndefiniteAppendError<AppendError>> for S2Error {
    fn from(error: IndefiniteAppendError<AppendError>) -> Self {
        Self::IndefiniteAppend(error.map(S2Error::from))
    }
}

impl<E: fmt::Display> fmt::Display for IndefiniteAppendError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "append may have taken effect in an earlier attempt; final attempt failed: {}",
            self.final_attempt_error
        )
    }
}

impl<E: std::error::Error + 'static> std::error::Error for IndefiniteAppendError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.final_attempt_error.as_ref())
    }
}

/// A session closed or began closing before handling the requested operation.
#[derive(Clone)]
pub struct SessionClosedError<E> {
    failure: Option<Box<E>>,
    pub(crate) context: ErrorContext,
}

impl<E: fmt::Debug> fmt::Debug for SessionClosedError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("SessionClosedError");
        ds.field("failure", &self.failure);
        if self.failure.is_none() {
            self.context.debug_fields(&mut ds);
        }
        ds.finish()
    }
}

impl<E> SessionClosedError<E> {
    /// Construct a [`SessionClosedError`] with an optional underlying session failure.
    ///
    /// Pass `None` for a clean close or `Some(failure)` when the session closed due to an error.
    /// Intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(failure: Option<E>) -> Self {
        Self::new_with_context(failure, ErrorContext::default())
    }

    pub(crate) fn new_with_context(failure: Option<E>, context: ErrorContext) -> Self {
        Self {
            failure: failure.map(Box::new),
            context,
        }
    }

    /// Return the session's failure, if it closed due to an error.
    #[must_use]
    pub fn failure(&self) -> Option<&E> {
        self.failure.as_deref()
    }

    /// Consume this wrapper and return the session's failure, if any.
    #[must_use]
    pub fn into_failure(self) -> Option<E> {
        self.failure.map(|e| *e)
    }

    pub(crate) fn map<U>(self, f: impl FnOnce(E) -> U) -> SessionClosedError<U> {
        SessionClosedError {
            failure: self.failure.map(|e| Box::new(f(*e))),
            context: self.context,
        }
    }
}

impl From<SessionClosedError<AppendError>> for S2Error {
    fn from(error: SessionClosedError<AppendError>) -> Self {
        Self::SessionClosed(error.map(S2Error::from))
    }
}

impl<E: fmt::Display> fmt::Display for SessionClosedError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.failure {
            Some(failure) => write!(f, "session closed: {failure}"),
            None => {
                self.context.fmt_prefix(f)?;
                f.write_str("session closed")
            }
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for SessionClosedError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.failure
            .as_deref()
            .map(|e| e as &(dyn std::error::Error + 'static))
    }
}

// Both `From<Leaf> for ReadError` and the `read_only` arms below mark read-origin leaf errors as
// definite: `From<Leaf>` covers SDK/builder conversions, while `read_only` covers values
// constructed directly via public tuple variants (e.g.
// `ReadError::Timeout(TimeoutError::new(..))`).
macro_rules! impl_error_upcast {
    (
        $src:ident => $dst:ident {
            direct: [$($direct:ident),* $(,)?],
            $(read_only: [$($ro:ident),* $(,)?],)?
            mapped: [$($mapped:ident),* $(,)?],
        }
    ) => {
        impl From<$src> for $dst {
            fn from(error: $src) -> Self {
                match error {
                    $($src::$direct(e) => Self::$direct(e),)*
                    $($($src::$ro(e) => Self::$ro(e.into_read_only()),)*)?
                    $($src::$mapped(e) => Self::$mapped(e.map($dst::from)),)*
                    #[cfg(feature = "_hidden")]
                    $src::AccessTokenProvider(e) => Self::AccessTokenProvider(e),
                }
            }
        }
    };
}

/// Base error type that every SDK operation error converts into.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum S2Error {
    /// A non-2xx HTTP response from the server.
    #[error(transparent)]
    Server(#[from] ServerError),
    /// Append `match_seq_num` did not match the stream's next sequence number.
    #[error(transparent)]
    SeqNumMismatch(#[from] SeqNumMismatchError),
    /// Append `fencing_token` did not match the stream's current fencing token.
    #[error(transparent)]
    FencingTokenMismatch(#[from] FencingTokenMismatchError),
    /// The requested read position has not been written.
    #[error(transparent)]
    ReadUnwritten(#[from] ReadUnwrittenError),
    /// A definite final error on an append followed an earlier attempt that may have taken effect.
    #[error(transparent)]
    IndefiniteAppend(#[from] IndefiniteAppendError<Self>),
    /// The session closed or began closing before handling the call.
    #[error(transparent)]
    SessionClosed(#[from] SessionClosedError<Self>),
    /// Input or configuration validation failed.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// Failed to establish a connection or `connection_timeout` elapsed.
    #[error(transparent)]
    Connect(#[from] ConnectError),
    /// A request or connection broke, or a response ended prematurely.
    #[error(transparent)]
    ConnectionLost(#[from] ConnectionLostError),
    /// A request, acknowledgement, or heartbeat timed out.
    #[error(transparent)]
    Timeout(#[from] TimeoutError),
    /// A successful response or session message violated protocol checks.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// A call was made on a closed client.
    #[error(transparent)]
    ClientClosed(#[from] ClientClosedError),
    /// A session or in-flight call was aborted.
    #[error(transparent)]
    Aborted(#[from] AbortedError),
    #[cfg(feature = "_hidden")]
    #[doc(hidden)]
    #[error("access token provider failed: {0}")]
    AccessTokenProvider(#[source] crate::types::AccessTokenProviderError),
}

impl S2Error {
    /// Whether retrying the operation may succeed.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Server(e) => e.is_retryable(),
            Self::IndefiniteAppend(e) => e.is_retryable(),
            Self::Connect(_) | Self::ConnectionLost(_) | Self::Timeout(_) => true,
            Self::SeqNumMismatch(_)
            | Self::FencingTokenMismatch(_)
            | Self::ReadUnwritten(_)
            | Self::SessionClosed(_)
            | Self::Validation(_)
            | Self::Protocol(_)
            | Self::ClientClosed(_)
            | Self::Aborted(_) => false,
            #[cfg(feature = "_hidden")]
            Self::AccessTokenProvider(e) => e.is_retryable(),
        }
    }

    /// Whether the failed attempt certainly had no side effects.
    #[must_use]
    pub fn has_no_side_effects(&self) -> bool {
        match self {
            Self::Server(e) => e.has_no_side_effects(),
            Self::ConnectionLost(e) => e.has_no_side_effects(),
            Self::Timeout(e) => e.has_no_side_effects(),
            Self::Protocol(e) => e.has_no_side_effects(),
            Self::Aborted(e) => e.has_no_side_effects(),
            Self::IndefiniteAppend(_) => false,
            Self::SeqNumMismatch(_)
            | Self::FencingTokenMismatch(_)
            | Self::ReadUnwritten(_)
            | Self::SessionClosed(_)
            | Self::Validation(_)
            | Self::Connect(_)
            | Self::ClientClosed(_) => true,
            #[cfg(feature = "_hidden")]
            Self::AccessTokenProvider(_) => true,
        }
    }

    /// Return the underlying [`ServerError`] when this error is a direct server error
    /// (including typed `412` and `416` responses).
    ///
    /// Wrapper errors ([`IndefiniteAppend`](Self::IndefiniteAppend) and
    /// [`SessionClosed`](Self::SessionClosed)) return `None`; inspect
    /// [`final_attempt_error`](Self::final_attempt_error),
    /// [`session_failure`](Self::session_failure), or
    /// [`root_cause`](Self::root_cause) instead.
    #[must_use]
    pub fn server_error(&self) -> Option<&ServerError> {
        match self {
            Self::Server(e) => Some(e),
            Self::SeqNumMismatch(e) => Some(&e.server),
            Self::FencingTokenMismatch(e) => Some(&e.server),
            Self::ReadUnwritten(e) => Some(&e.server),
            _ => None,
        }
    }

    /// Return the recognized server [`ErrorCode`] if this is a direct server error with a known
    /// code paired with its defined HTTP status.
    #[must_use]
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.server_error().and_then(ServerError::error_code)
    }

    /// Whether this is a direct server error matching `code` (paired with its defined HTTP status).
    #[must_use]
    pub fn has_error_code(&self, code: ErrorCode) -> bool {
        self.error_code() == Some(code)
    }

    /// Return the final attempt's error if this is [`IndefiniteAppend`](Self::IndefiniteAppend).
    #[must_use]
    pub fn final_attempt_error(&self) -> Option<&Self> {
        match self {
            Self::IndefiniteAppend(e) => Some(e.final_attempt_error()),
            _ => None,
        }
    }

    /// Return the session failure if this is [`SessionClosed`](Self::SessionClosed).
    #[must_use]
    pub fn session_failure(&self) -> Option<&Self> {
        match self {
            Self::SessionClosed(e) => e.failure(),
            _ => None,
        }
    }

    /// Recursively unwrap [`IndefiniteAppend`](Self::IndefiniteAppend) and
    /// [`SessionClosed`](Self::SessionClosed) wrappers to return the underlying root error.
    ///
    /// Stops at a clean [`SessionClosed`](Self::SessionClosed) (`session_failure() == None`) or
    /// any non-wrapper error.
    ///
    /// Check [`has_no_side_effects`](Self::has_no_side_effects) and
    /// [`is_retryable`](Self::is_retryable) on the **outer** error rather than the returned root
    /// cause: wrapper errors carry side-effect and retry semantics that the unwrapped error does
    /// not.
    #[must_use]
    pub fn root_cause(&self) -> &Self {
        let mut err = self;
        loop {
            match err {
                Self::IndefiniteAppend(e) => err = e.final_attempt_error(),
                Self::SessionClosed(e) => match e.failure() {
                    Some(failure) => err = failure,
                    None => return err,
                },
                _ => return err,
            }
        }
    }
}

/// Errors returned by account, basin, stream-management, and metrics operations.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum RequestError {
    /// A non-2xx HTTP response from the server.
    #[error(transparent)]
    Server(#[from] ServerError),
    /// Input or configuration validation failed.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// Failed to establish a connection or `connection_timeout` elapsed.
    #[error(transparent)]
    Connect(#[from] ConnectError),
    /// A request or connection broke, or a response ended prematurely.
    #[error(transparent)]
    ConnectionLost(#[from] ConnectionLostError),
    /// The request timed out.
    #[error(transparent)]
    Timeout(#[from] TimeoutError),
    /// A successful response violated protocol checks.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// A call was made on a closed client.
    #[error(transparent)]
    ClientClosed(#[from] ClientClosedError),
    /// The in-flight request was aborted (for example by client `close()`).
    #[error(transparent)]
    Aborted(#[from] AbortedError),
    #[cfg(feature = "_hidden")]
    #[doc(hidden)]
    #[error("access token provider failed: {0}")]
    AccessTokenProvider(#[source] crate::types::AccessTokenProviderError),
}

impl RequestError {
    /// Whether retrying the operation may succeed.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Server(e) => e.is_retryable(),
            Self::Connect(_) | Self::ConnectionLost(_) | Self::Timeout(_) => true,
            Self::Validation(_) | Self::Protocol(_) | Self::ClientClosed(_) | Self::Aborted(_) => {
                false
            }
            #[cfg(feature = "_hidden")]
            Self::AccessTokenProvider(e) => e.is_retryable(),
        }
    }

    /// Whether the failed attempt certainly had no side effects.
    #[must_use]
    pub fn has_no_side_effects(&self) -> bool {
        match self {
            Self::Server(e) => e.has_no_side_effects(),
            Self::ConnectionLost(e) => e.has_no_side_effects(),
            Self::Timeout(e) => e.has_no_side_effects(),
            Self::Protocol(e) => e.has_no_side_effects(),
            Self::Aborted(e) => e.has_no_side_effects(),
            Self::Validation(_) | Self::Connect(_) | Self::ClientClosed(_) => true,
            #[cfg(feature = "_hidden")]
            Self::AccessTokenProvider(_) => true,
        }
    }

    /// Return the server error, if present.
    #[must_use]
    pub fn server_error(&self) -> Option<&ServerError> {
        match self {
            Self::Server(e) => Some(e),
            _ => None,
        }
    }

    /// Return the recognized server [`ErrorCode`] if this is a server error with a known code
    /// paired with its defined HTTP status.
    #[must_use]
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.server_error().and_then(ServerError::error_code)
    }

    /// Whether this is a server error matching `code` (paired with its defined HTTP status).
    #[must_use]
    pub fn has_error_code(&self, code: ErrorCode) -> bool {
        self.error_code() == Some(code)
    }

    pub(crate) fn into_read_only(self) -> Self {
        match self {
            Self::Server(e) => Self::Server(e.into_read_only()),
            Self::ConnectionLost(e) => Self::ConnectionLost(e.into_read_only()),
            Self::Timeout(e) => Self::Timeout(e.into_read_only()),
            Self::Protocol(e) => Self::Protocol(e.into_read_only()),
            Self::Aborted(e) => Self::Aborted(e.into_read_only()),
            other => other,
        }
    }
}

impl_error_upcast!(RequestError => S2Error {
    direct: [Server, Validation, Connect, ConnectionLost, Timeout, Protocol, ClientClosed, Aborted],
    mapped: [],
});

/// Errors returned by unary reads, tail checks, and continuous read sessions
/// ([`ReadSession`](crate::session::ReadSession),
/// [`ReadBatchSession`](crate::session::ReadBatchSession)).
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum ReadError {
    /// A non-2xx HTTP response from the server (including session terminal frames).
    #[error(transparent)]
    Server(ServerError),
    /// The requested read position has not been written.
    #[error(transparent)]
    ReadUnwritten(#[from] ReadUnwrittenError),
    /// Input validation failed.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// Failed to establish a connection or `connection_timeout` elapsed.
    #[error(transparent)]
    Connect(#[from] ConnectError),
    /// A request, session stream, or connection broke, or ended prematurely.
    #[error(transparent)]
    ConnectionLost(ConnectionLostError),
    /// Request or heartbeat timeout elapsed.
    #[error(transparent)]
    Timeout(TimeoutError),
    /// A response or session frame violated protocol checks.
    #[error(transparent)]
    Protocol(ProtocolError),
    /// A call was made on a closed client.
    #[error(transparent)]
    ClientClosed(#[from] ClientClosedError),
    /// The in-flight read or session was aborted (for example by client `close()`).
    #[error(transparent)]
    Aborted(AbortedError),
    #[cfg(feature = "_hidden")]
    #[doc(hidden)]
    #[error("access token provider failed: {0}")]
    AccessTokenProvider(#[source] crate::types::AccessTokenProviderError),
}

impl From<ServerError> for ReadError {
    fn from(error: ServerError) -> Self {
        Self::Server(error.into_read_only())
    }
}

impl From<ConnectionLostError> for ReadError {
    fn from(error: ConnectionLostError) -> Self {
        Self::ConnectionLost(error.into_read_only())
    }
}

impl From<TimeoutError> for ReadError {
    fn from(error: TimeoutError) -> Self {
        Self::Timeout(error.into_read_only())
    }
}

impl From<ProtocolError> for ReadError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error.into_read_only())
    }
}

impl From<AbortedError> for ReadError {
    fn from(error: AbortedError) -> Self {
        Self::Aborted(error.into_read_only())
    }
}

impl ReadError {
    /// Whether retrying the operation may succeed.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Server(e) => e.is_retryable(),
            Self::Connect(_) | Self::ConnectionLost(_) | Self::Timeout(_) => true,
            Self::ReadUnwritten(_)
            | Self::Validation(_)
            | Self::Protocol(_)
            | Self::ClientClosed(_)
            | Self::Aborted(_) => false,
            #[cfg(feature = "_hidden")]
            Self::AccessTokenProvider(e) => e.is_retryable(),
        }
    }

    /// Whether the failed attempt certainly had no side effects (always `true` for reads).
    #[must_use]
    pub fn has_no_side_effects(&self) -> bool {
        true
    }

    /// Return the underlying [`ServerError`], including for [`ReadUnwritten`](Self::ReadUnwritten).
    #[must_use]
    pub fn server_error(&self) -> Option<&ServerError> {
        match self {
            Self::Server(e) => Some(e),
            Self::ReadUnwritten(e) => Some(&e.server),
            _ => None,
        }
    }

    /// Return the recognized server [`ErrorCode`] if this is a server error with a known code
    /// paired with its defined HTTP status.
    #[must_use]
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.server_error().and_then(ServerError::error_code)
    }

    /// Whether this is a server error matching `code` (paired with its defined HTTP status).
    #[must_use]
    pub fn has_error_code(&self, code: ErrorCode) -> bool {
        self.error_code() == Some(code)
    }

    pub(crate) fn with_context(self, context: &ErrorContext) -> Self {
        match self {
            Self::Server(e) => Self::Server(e.with_context(context)),
            Self::ReadUnwritten(e) => Self::ReadUnwritten(e.with_context(context)),
            Self::Validation(e) => Self::Validation(e),
            Self::Connect(e) => Self::Connect(e.with_context(context)),
            Self::ConnectionLost(e) => Self::ConnectionLost(e.with_context(context)),
            Self::Timeout(e) => Self::Timeout(e.with_context(context)),
            Self::Protocol(e) => Self::Protocol(e.with_context(context)),
            Self::ClientClosed(e) => Self::ClientClosed(e.with_context(context)),
            Self::Aborted(e) => Self::Aborted(e.with_context(context)),
            #[cfg(feature = "_hidden")]
            Self::AccessTokenProvider(e) => Self::AccessTokenProvider(e),
        }
    }
}

impl_error_upcast!(ReadError => S2Error {
    direct: [ReadUnwritten, Validation, Connect, ClientClosed],
    read_only: [Server, ConnectionLost, Timeout, Protocol, Aborted],
    mapped: [],
});

/// Errors returned by append operations, [`AppendSession`](crate::session::AppendSession),
/// and [`Producer`](crate::producer::Producer).
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum AppendError {
    /// A non-2xx HTTP response from the server (including session terminal frames).
    #[error(transparent)]
    Server(#[from] ServerError),
    /// `match_seq_num` did not match the stream's next sequence number.
    #[error(transparent)]
    SeqNumMismatch(#[from] SeqNumMismatchError),
    /// `fencing_token` did not match the stream's current fencing token.
    #[error(transparent)]
    FencingTokenMismatch(#[from] FencingTokenMismatchError),
    /// The final attempt failed definitively, but an earlier attempt may have taken effect.
    #[error(transparent)]
    IndefiniteAppend(#[from] IndefiniteAppendError<Self>),
    /// The session closed or began closing before handling the call, or closed without sending
    /// this batch (including batches queued behind a definite rejection).
    ///
    /// Only produced by append sessions and producers; never returned by one-shot
    /// [`S2Stream::append`](crate::S2Stream::append).
    #[error(transparent)]
    SessionClosed(#[from] SessionClosedError<Self>),
    /// Input validation failed.
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// Failed to establish a connection or `connection_timeout` elapsed.
    #[error(transparent)]
    Connect(#[from] ConnectError),
    /// A request, session stream, or connection broke, or ended prematurely.
    #[error(transparent)]
    ConnectionLost(#[from] ConnectionLostError),
    /// Request or acknowledgement timeout elapsed.
    #[error(transparent)]
    Timeout(#[from] TimeoutError),
    /// A response or session frame violated protocol checks.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// A call was made on a closed client.
    #[error(transparent)]
    ClientClosed(#[from] ClientClosedError),
    /// The in-flight append or session was aborted (dropped, explicitly aborted, or client closed).
    #[error(transparent)]
    Aborted(#[from] AbortedError),
    #[cfg(feature = "_hidden")]
    #[doc(hidden)]
    #[error("access token provider failed: {0}")]
    AccessTokenProvider(#[source] crate::types::AccessTokenProviderError),
}

impl AppendError {
    /// Whether retrying the operation may succeed.
    #[must_use]
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Server(e) => e.is_retryable(),
            Self::IndefiniteAppend(e) => e.is_retryable(),
            Self::Connect(_) | Self::ConnectionLost(_) | Self::Timeout(_) => true,
            Self::SeqNumMismatch(_)
            | Self::FencingTokenMismatch(_)
            | Self::SessionClosed(_)
            | Self::Validation(_)
            | Self::Protocol(_)
            | Self::ClientClosed(_)
            | Self::Aborted(_) => false,
            #[cfg(feature = "_hidden")]
            Self::AccessTokenProvider(e) => e.is_retryable(),
        }
    }

    /// Whether the failed attempt certainly had no side effects.
    #[must_use]
    pub fn has_no_side_effects(&self) -> bool {
        match self {
            Self::Server(e) => e.has_no_side_effects(),
            Self::ConnectionLost(e) => e.has_no_side_effects(),
            Self::Timeout(e) => e.has_no_side_effects(),
            Self::Protocol(e) => e.has_no_side_effects(),
            Self::Aborted(e) => e.has_no_side_effects(),
            Self::IndefiniteAppend(_) => false,
            Self::SeqNumMismatch(_)
            | Self::FencingTokenMismatch(_)
            | Self::SessionClosed(_)
            | Self::Validation(_)
            | Self::Connect(_)
            | Self::ClientClosed(_) => true,
            #[cfg(feature = "_hidden")]
            Self::AccessTokenProvider(_) => true,
        }
    }

    /// Return the underlying [`ServerError`] for direct server errors (including `412` mismatches).
    ///
    /// Wrapper errors ([`IndefiniteAppend`](Self::IndefiniteAppend) and
    /// [`SessionClosed`](Self::SessionClosed)) return `None`; inspect
    /// [`final_attempt_error`](Self::final_attempt_error),
    /// [`session_failure`](Self::session_failure), or
    /// [`root_cause`](Self::root_cause) instead.
    #[must_use]
    pub fn server_error(&self) -> Option<&ServerError> {
        match self {
            Self::Server(e) => Some(e),
            Self::SeqNumMismatch(e) => Some(&e.server),
            Self::FencingTokenMismatch(e) => Some(&e.server),
            _ => None,
        }
    }

    /// Return the recognized server [`ErrorCode`] if this is a direct server error with a known
    /// code paired with its defined HTTP status.
    #[must_use]
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.server_error().and_then(ServerError::error_code)
    }

    /// Whether this is a direct server error matching `code` (paired with its defined HTTP status).
    #[must_use]
    pub fn has_error_code(&self, code: ErrorCode) -> bool {
        self.error_code() == Some(code)
    }

    /// Return the final attempt's error if this is [`IndefiniteAppend`](Self::IndefiniteAppend).
    #[must_use]
    pub fn final_attempt_error(&self) -> Option<&Self> {
        match self {
            Self::IndefiniteAppend(e) => Some(e.final_attempt_error()),
            _ => None,
        }
    }

    /// Return the session failure if this is [`SessionClosed`](Self::SessionClosed).
    #[must_use]
    pub fn session_failure(&self) -> Option<&Self> {
        match self {
            Self::SessionClosed(e) => e.failure(),
            _ => None,
        }
    }

    /// Recursively unwrap [`IndefiniteAppend`](Self::IndefiniteAppend) and
    /// [`SessionClosed`](Self::SessionClosed) wrappers to return the underlying root error.
    ///
    /// Stops at a clean [`SessionClosed`](Self::SessionClosed) (`session_failure() == None`) or
    /// any non-wrapper error.
    ///
    /// Check [`has_no_side_effects`](Self::has_no_side_effects) and
    /// [`is_retryable`](Self::is_retryable) on the **outer** error rather than the returned root
    /// cause: wrapper errors carry side-effect and retry semantics that the unwrapped error does
    /// not.
    #[must_use]
    pub fn root_cause(&self) -> &Self {
        let mut err = self;
        loop {
            match err {
                Self::IndefiniteAppend(e) => err = e.final_attempt_error(),
                Self::SessionClosed(e) => match e.failure() {
                    Some(failure) => err = failure,
                    None => return err,
                },
                _ => return err,
            }
        }
    }

    pub(crate) fn with_context(self, context: &ErrorContext) -> Self {
        match self {
            Self::Server(e) => Self::Server(e.with_context(context)),
            Self::SeqNumMismatch(e) => Self::SeqNumMismatch(e.with_context(context)),
            Self::FencingTokenMismatch(e) => Self::FencingTokenMismatch(e.with_context(context)),
            Self::Connect(e) => Self::Connect(e.with_context(context)),
            Self::ConnectionLost(e) => Self::ConnectionLost(e.with_context(context)),
            Self::Timeout(e) => Self::Timeout(e.with_context(context)),
            Self::Protocol(e) => Self::Protocol(e.with_context(context)),
            Self::ClientClosed(e) => Self::ClientClosed(e.with_context(context)),
            Self::Aborted(e) => Self::Aborted(e.with_context(context)),
            other @ (Self::IndefiniteAppend(_) | Self::SessionClosed(_) | Self::Validation(_)) => {
                other
            }
            #[cfg(feature = "_hidden")]
            Self::AccessTokenProvider(e) => Self::AccessTokenProvider(e),
        }
    }

    pub(crate) fn mark_unsent_connection_lost(mut self, unsent: bool) -> Self {
        if unsent && let Self::ConnectionLost(ref mut conn_lost) = self {
            conn_lost.no_side_effects = true;
        }
        self
    }
}

impl_error_upcast!(AppendError => S2Error {
    direct: [Server, SeqNumMismatch, FencingTokenMismatch, Validation, Connect, ConnectionLost, Timeout, Protocol, ClientClosed, Aborted],
    mapped: [IndefiniteAppend, SessionClosed],
});

/// Internal transport-layer error abstraction implemented directly by the three public operation
/// error enums, allowing `api.rs` unary and streaming paths to construct the exact return type
/// without an intermediate `ApiError` wrapper.
pub(crate) trait TransportError:
    Sized
    + fmt::Display
    + From<ServerError>
    + From<ValidationError>
    + From<ConnectError>
    + From<ConnectionLostError>
    + From<TimeoutError>
    + From<ProtocolError>
    + From<ClientClosedError>
    + From<AbortedError>
{
    fn from_http(err: transport::HttpError, context: ErrorContext) -> Self {
        classify_http_error(err, context)
    }

    fn into_s2_error(self) -> S2Error;

    fn from_http_response(status: StatusCode, body: &[u8], context: ErrorContext) -> Self;

    fn from_terminal_message(msg: TerminalMessage, context: ErrorContext) -> Self {
        let status = match StatusCode::from_u16(msg.status) {
            Ok(status) if (300..600).contains(&status.as_u16()) => status,
            Ok(status) => {
                return ProtocolError::new_with_context(
                    format!("unexpected non-error status code in terminal frame: {status}"),
                    context,
                )
                .into();
            }
            Err(err) => {
                return ProtocolError::new_with_context(
                    format!("invalid status code in terminal frame: {err}"),
                    context,
                )
                .into();
            }
        };
        Self::from_http_response(status, &msg.body, context)
    }

    #[cfg(feature = "_hidden")]
    fn from_access_token_provider(err: crate::types::AccessTokenProviderError) -> Self;

    fn is_retryable(&self) -> bool;

    fn has_no_side_effects(&self) -> bool;

    fn server_error(&self) -> Option<&ServerError>;

    /// Format this error for SDK debug logs without leaking untrusted server/proxy bodies (`L3`).
    fn log_redacted(&self) -> RedactedLogError<'_, Self> {
        RedactedLogError(self)
    }

    fn is_authentication_error(&self) -> bool {
        self.server_error()
            .is_some_and(ServerError::is_authentication_error)
    }

    fn is_server_draining(&self) -> bool {
        self.server_error()
            .is_some_and(ServerError::is_server_draining)
    }

    fn is_retryable_or_auth_refresh(&self, refreshes_tokens: bool) -> bool {
        self.is_retryable() || (refreshes_tokens && self.is_authentication_error())
    }

    fn should_retire_connection(&self) -> bool {
        self.server_error()
            .is_some_and(ServerError::should_retire_connection)
    }

    fn into_read_only(self) -> Self {
        self
    }

    fn with_read_only(self, read_only: bool) -> Self {
        if read_only {
            self.into_read_only()
        } else {
            self
        }
    }

    fn wrap_if_may_have_been_appended(self, _may_have_been_appended: bool) -> Self {
        self
    }
}

/// Display adapter for SDK `tracing::debug!` events that redacts server/proxy response bodies and
/// unrecognized error codes so echoed headers or record bodies never appear in logs (`L3`).
pub(crate) struct RedactedLogError<'a, E: ?Sized>(&'a E);

impl<E: TransportError> fmt::Display for RedactedLogError<'_, E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(server) = self.0.server_error() {
            match server.error_code() {
                Some(code) => write!(f, "HTTP {} ({code})", server.status.as_u16()),
                None => write!(f, "HTTP {}", server.status.as_u16()),
            }
        } else {
            fmt::Display::fmt(self.0, f)
        }
    }
}

fn parse_append_response<E>(status: StatusCode, body: &[u8], context: ErrorContext) -> E
where
    E: From<ServerError> + From<SeqNumMismatchError> + From<FencingTokenMismatchError>,
{
    if status == StatusCode::PRECONDITION_FAILED
        && let Ok(text) = std::str::from_utf8(body)
        && let Ok(ObjectOnly(parsed)) =
            serde_json::from_str::<ObjectOnly<AppendConditionFailedBody>>(text)
    {
        match (parsed.seq_num_mismatch, parsed.fencing_token_mismatch) {
            (Some(assignable_seq_num), None) => {
                let server = ServerError::from_response(status, body, context);
                return SeqNumMismatchError::from_server(assignable_seq_num, server).into();
            }
            (None, Some(token)) => {
                let server = ServerError::from_response(status, body, context);
                return FencingTokenMismatchError::from_server(
                    FencingToken::from_server(token),
                    server,
                )
                .into();
            }
            _ => {}
        }
    }
    ServerError::from_response(status, body, context).into()
}

fn parse_read_response<E>(status: StatusCode, body: &[u8], context: ErrorContext) -> E
where
    E: From<ServerError> + From<ReadUnwrittenError>,
{
    if status == StatusCode::RANGE_NOT_SATISFIABLE
        && let Ok(text) = std::str::from_utf8(body)
        && let Ok(ObjectOnly(parsed)) = serde_json::from_str::<ObjectOnly<TailResponseBody>>(text)
    {
        let server = ServerError::from_response(status, body, context);
        return ReadUnwrittenError::from_server(StreamPosition::from_api(parsed.tail), server)
            .into();
    }
    ServerError::from_response(status, body, context).into()
}

impl TransportError for RequestError {
    fn into_s2_error(self) -> S2Error {
        self.into()
    }
    fn from_http_response(status: StatusCode, body: &[u8], context: ErrorContext) -> Self {
        Self::Server(ServerError::from_response(status, body, context))
    }

    #[cfg(feature = "_hidden")]
    fn from_access_token_provider(err: crate::types::AccessTokenProviderError) -> Self {
        Self::AccessTokenProvider(err)
    }

    fn is_retryable(&self) -> bool {
        Self::is_retryable(self)
    }

    fn has_no_side_effects(&self) -> bool {
        Self::has_no_side_effects(self)
    }

    fn server_error(&self) -> Option<&ServerError> {
        Self::server_error(self)
    }

    fn into_read_only(self) -> Self {
        Self::into_read_only(self)
    }
}

impl TransportError for ReadError {
    fn into_s2_error(self) -> S2Error {
        self.into()
    }
    fn from_http_response(status: StatusCode, body: &[u8], context: ErrorContext) -> Self {
        parse_read_response(status, body, context)
    }

    #[cfg(feature = "_hidden")]
    fn from_access_token_provider(err: crate::types::AccessTokenProviderError) -> Self {
        Self::AccessTokenProvider(err)
    }

    fn is_retryable(&self) -> bool {
        Self::is_retryable(self)
    }

    fn has_no_side_effects(&self) -> bool {
        Self::has_no_side_effects(self)
    }

    fn server_error(&self) -> Option<&ServerError> {
        Self::server_error(self)
    }
}

impl TransportError for AppendError {
    fn into_s2_error(self) -> S2Error {
        self.into()
    }
    fn from_http_response(status: StatusCode, body: &[u8], context: ErrorContext) -> Self {
        parse_append_response(status, body, context)
    }

    #[cfg(feature = "_hidden")]
    fn from_access_token_provider(err: crate::types::AccessTokenProviderError) -> Self {
        Self::AccessTokenProvider(err)
    }

    fn is_retryable(&self) -> bool {
        Self::is_retryable(self)
    }

    fn has_no_side_effects(&self) -> bool {
        Self::has_no_side_effects(self)
    }

    fn server_error(&self) -> Option<&ServerError> {
        Self::server_error(self)
    }

    fn wrap_if_may_have_been_appended(self, may_have_been_appended: bool) -> Self {
        if may_have_been_appended && self.has_no_side_effects() {
            Self::IndefiniteAppend(IndefiniteAppendError::new(self))
        } else {
            self
        }
    }
}

pub(crate) fn classify_http_error<E: TransportError>(
    err: transport::HttpError,
    context: ErrorContext,
) -> E {
    match err {
        transport::HttpError::Connect(message) => {
            ConnectError::new_with_context(message, context).into()
        }
        transport::HttpError::Timeout => {
            TimeoutError::new_with_context("request timed out", context).into()
        }
        transport::HttpError::Closed => {
            AbortedError::new_with_context("client closed", context).into()
        }
        transport::HttpError::Transport(h2_err) => {
            let detail = h2_err.to_string();
            let inner = h2_err.as_inner();
            let refused = inner.is_reset()
                && inner.is_remote()
                && inner.reason() == Some(s2_h2::h2::Reason::REFUSED_STREAM);
            ConnectionLostError::new_with_context(detail, context)
                .with_no_side_effects(refused)
                .into()
        }
        transport::HttpError::Unsent(h2_err) => {
            ConnectionLostError::new_with_context(h2_err.to_string(), context)
                .with_no_side_effects(true)
                .into()
        }
        transport::HttpError::RequestBuild(message) => {
            ProtocolError::new_with_context(format!("request build: {message}"), context).into()
        }
        transport::HttpError::RequestCompression(message) => {
            ProtocolError::new_with_context(format!("request compression: {message}"), context)
                .into()
        }
        transport::HttpError::ResponseCompression(message) => {
            ProtocolError::new_with_context(format!("response compression: {message}"), context)
                .into()
        }
        transport::HttpError::ResponseTooLarge(limit) => ProtocolError::new_with_context(
            format!("response exceeded {limit} byte limit"),
            context,
        )
        .into(),
        transport::HttpError::Protocol(message) => {
            ProtocolError::new_with_context(message, context).into()
        }
        transport::HttpError::ResponseDecode(error) => ProtocolError::new_with_context(
            format!(
                "response decode: invalid JSON payload ({:?} at line {} column {})",
                error.classify(),
                error.line(),
                error.column()
            ),
            context,
        )
        .into(),
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    fn response(status: StatusCode, code: Option<&str>) -> ServerError {
        let err = ServerError::new(status, "test");
        match code {
            Some(code) => err.with_code(code),
            None => err,
        }
    }

    // spec: r1 E3
    #[test]
    fn http_error_protocol_variants_classify_as_protocol() {
        let json_error = serde_json::from_slice::<serde_json::Value>(b"{")
            .expect_err("invalid JSON should fail");
        for (err, substr) in [
            (
                transport::HttpError::RequestBuild("bad request".to_owned()),
                "bad request",
            ),
            (
                transport::HttpError::ResponseCompression("corrupt".to_owned()),
                "corrupt",
            ),
            (transport::HttpError::ResponseTooLarge(1024), "1024"),
            (transport::HttpError::ResponseDecode(json_error), ""),
        ] {
            assert!(matches!(
                classify_http_error::<RequestError>(err, ErrorContext::default()),
                RequestError::Protocol(ProtocolError { message, .. }) if message.contains(substr)
            ));
        }
    }

    fn test_stream_ctx(operation: &'static str) -> ErrorContext {
        ErrorContext::for_stream(
            operation,
            &"my-basin".parse().unwrap(),
            &"my-stream".parse().unwrap(),
        )
    }

    // spec: r1 E1, E5, E5a, E5b, E6
    #[test]
    fn wrapper_upcast_clean_close_and_retryable_indefinite_append() {
        let ctx = test_stream_ctx("append");

        // Retryable definite error (`429 rate_limited`) wrapped in IndefiniteAppend preserves
        // `is_retryable() == true` while turning `has_no_side_effects()` to `false`, and preserves
        // `final_attempt_error()` / `source()` across `AppendError -> S2Error` upcast.
        let wrapped = AppendError::Server(response(
            StatusCode::TOO_MANY_REQUESTS,
            Some("rate_limited"),
        ))
        .wrap_if_may_have_been_appended(true);
        assert!(matches!(wrapped, AppendError::IndefiniteAppend(_)));
        assert!(wrapped.is_retryable());
        assert!(!wrapped.has_no_side_effects());
        assert!(wrapped.server_error().is_none());

        let s2_err: S2Error = wrapped.into();
        assert!(s2_err.is_retryable());
        assert!(!s2_err.has_no_side_effects());
        assert!(s2_err.server_error().is_none());
        assert!(matches!(
            s2_err.final_attempt_error(),
            Some(S2Error::Server(e)) if e.error_code() == Some(ErrorCode::RateLimited)
        ));
        assert!(
            s2_err
                .source()
                .expect("S2Error source set")
                .downcast_ref::<S2Error>()
                .is_some()
        );

        // Clean SessionClosed(None) has no source and formats with context.
        let closed_clean =
            AppendError::SessionClosed(SessionClosedError::new_with_context(None, ctx));
        assert!(closed_clean.has_no_side_effects());
        assert!(!closed_clean.is_retryable());
        assert!(closed_clean.session_failure().is_none());
        assert!(closed_clean.source().is_none());
        assert!(closed_clean.to_string().contains("my-basin"));
        assert!(matches!(
            closed_clean.root_cause(),
            AppendError::SessionClosed(c) if c.failure().is_none()
        ));
    }

    // spec: r1 E5a, E5c
    #[test]
    fn root_cause_unwraps_nested_wrappers_and_stops_at_leaves_and_clean_close() {
        let not_found = response(StatusCode::NOT_FOUND, Some("stream_not_found"));

        // 1. Direct leaf returns itself.
        let direct = AppendError::Server(not_found.clone());
        assert!(
            direct
                .root_cause()
                .has_error_code(ErrorCode::StreamNotFound)
        );
        let aborted = AppendError::Aborted(AbortedError::new("client closed"));
        assert!(matches!(aborted.root_cause(), AppendError::Aborted(_)));

        // 2. AppendError 1-layer IndefiniteAppend.
        let append_indef = AppendError::IndefiniteAppend(IndefiniteAppendError::new(
            AppendError::Server(not_found.clone()),
        ));
        assert!(!append_indef.has_no_side_effects());
        assert!(append_indef.server_error().is_none());
        assert!(
            append_indef
                .root_cause()
                .has_error_code(ErrorCode::StreamNotFound)
        );
        assert!(append_indef.root_cause().has_no_side_effects());

        // 3. AppendError 2-layer SessionClosed(IndefiniteAppend(StreamNotFound)).
        let sess_indef = AppendError::IndefiniteAppend(IndefiniteAppendError::new(
            AppendError::Server(not_found),
        ));
        let two_layer = AppendError::SessionClosed(SessionClosedError::new(Some(sess_indef)));
        assert!(two_layer.has_no_side_effects());
        assert!(!two_layer.has_error_code(ErrorCode::StreamNotFound));
        assert!(
            two_layer
                .root_cause()
                .has_error_code(ErrorCode::StreamNotFound)
        );
        let two_layer_s2: S2Error = two_layer.into();
        assert!(!two_layer_s2.has_error_code(ErrorCode::StreamNotFound));
        assert!(
            two_layer_s2
                .root_cause()
                .has_error_code(ErrorCode::StreamNotFound)
        );

        // 4. AppendError 2-layer SessionClosed(IndefiniteAppend(412)) (`E5`: SDK produces at most
        // 2 layers and never wraps SessionClosedError) plus synthetic deep unwrap check.
        let inner_indef = AppendError::IndefiniteAppend(IndefiniteAppendError::new(
            AppendError::SeqNumMismatch(SeqNumMismatchError::new(42)),
        ));
        let mid_closed = AppendError::SessionClosed(SessionClosedError::new(Some(inner_indef)));
        assert!(mid_closed.has_no_side_effects());
        assert!(!mid_closed.is_retryable());
        assert!(matches!(
            mid_closed.root_cause(),
            AppendError::SeqNumMismatch(e) if e.assignable_seq_num == 42
        ));
        let three_layer = AppendError::IndefiniteAppend(IndefiniteAppendError::new(mid_closed));
        assert!(!three_layer.has_no_side_effects());
        assert!(three_layer.server_error().is_none());
        assert!(matches!(
            three_layer.root_cause(),
            AppendError::SeqNumMismatch(e) if e.assignable_seq_num == 42
        ));
        assert_eq!(
            three_layer.root_cause().server_error().unwrap().status,
            StatusCode::PRECONDITION_FAILED
        );
        let three_layer_s2: S2Error = three_layer.into();
        assert!(!three_layer_s2.has_no_side_effects());
        assert!(three_layer_s2.server_error().is_none());
        assert!(matches!(
            three_layer_s2.root_cause(),
            S2Error::SeqNumMismatch(e) if e.assignable_seq_num == 42
        ));
    }

    // spec: r1 E1, E3
    #[test]
    fn read_errors_stay_definite_when_converted_to_s2_error() {
        let timeout = ReadError::Timeout(TimeoutError::new("timed out"));
        assert!(timeout.is_retryable());
        assert!(timeout.has_no_side_effects());
        let s2_err: S2Error = timeout.into();
        assert!(s2_err.is_retryable());
        assert!(s2_err.has_no_side_effects());
    }

    // spec: r1 E3, E4, T9
    #[tokio::test]
    async fn h2_transport_errors_map_to_connection_lost_with_refused_side_effects() {
        let (client_io, server_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server_io).await.unwrap();
            if let Some(Ok((_, mut respond))) = conn.accept().await {
                respond.send_reset(h2::Reason::REFUSED_STREAM);
            }
            // Keep connection alive briefly so client observes the stream reset.
            let _ = conn.accept().await;
        });
        let (sender, conn) = h2::client::handshake(client_io).await.unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut sender = sender.ready().await.unwrap();
        let req = http::Request::builder()
            .uri("http://localhost/test")
            .version(http::Version::HTTP_2)
            .body(())
            .unwrap();
        let (resp_fut, _send) = sender.send_request(req, true).unwrap();
        let h2_err = tokio::time::timeout(std::time::Duration::from_secs(2), resp_fut)
            .await
            .expect("h2 refused stream test timed out")
            .unwrap_err();
        let classified = classify_http_error::<RequestError>(
            transport::HttpError::Transport(s2_h2::conn::H2Error::from(h2_err)),
            ErrorContext::default(),
        );
        assert!(
            matches!(classified, RequestError::ConnectionLost(_)),
            "expected ConnectionLostError, got {classified:?}"
        );
        assert!(classified.is_retryable());
        assert!(classified.has_no_side_effects());
        server_task.abort();
        conn_task.abort();
    }

    #[test]
    fn request_build_and_compression_errors_map_to_protocol_error() {
        let write_ctx = test_stream_ctx("append");
        let read_ctx = test_stream_ctx("read");
        for err in [
            transport::HttpError::RequestBuild("bad header".into()),
            transport::HttpError::RequestCompression("zstd failed".into()),
        ] {
            let classified = classify_http_error::<AppendError>(err, write_ctx.clone());
            assert!(matches!(classified, AppendError::Protocol(_)));
            assert!(!classified.has_no_side_effects());
            assert!(!classified.is_retryable());
        }
        let classified = classify_http_error::<RequestError>(
            transport::HttpError::RequestBuild("bad header".into()),
            read_ctx,
        )
        .into_read_only();
        assert!(matches!(classified, RequestError::Protocol(_)));
        assert!(classified.has_no_side_effects());
        assert!(!classified.is_retryable());
    }

    // spec: r1 E3, T2c
    #[test]
    fn h2_unsent_maps_to_definite_connection_lost_even_for_writes() {
        let write_ctx = test_stream_ctx("append");
        let unsent = classify_http_error::<AppendError>(
            transport::HttpError::Unsent(s2_h2::conn::H2Error::from(s2_h2::h2::Error::from(
                s2_h2::h2::Reason::INTERNAL_ERROR,
            ))),
            write_ctx.clone(),
        );
        assert!(matches!(unsent, AppendError::ConnectionLost(_)));
        assert!(unsent.is_retryable());
        assert!(unsent.has_no_side_effects());

        let sent = classify_http_error::<AppendError>(
            transport::HttpError::Transport(s2_h2::conn::H2Error::from(s2_h2::h2::Error::from(
                s2_h2::h2::Reason::INTERNAL_ERROR,
            ))),
            write_ctx,
        );
        assert!(matches!(sent, AppendError::ConnectionLost(_)));
        assert!(sent.is_retryable());
        assert!(!sent.has_no_side_effects());
    }

    // spec: r1 E2, E4, E4a, T2c
    #[test]
    fn json_array_error_bodies_fall_back_to_plain_server_errors() {
        let append_ctx = test_stream_ctx("append");
        let read_ctx = test_stream_ctx("read");

        // 503 with positional JSON array must NOT be parsed as definite `server_draining` (would
        // cause unsafe replay under `AppendRetryPolicy::NoSideEffects`).
        let array_503 = br#"["server_draining","maintenance"]"#;
        let err = AppendError::from_http_response(
            StatusCode::SERVICE_UNAVAILABLE,
            array_503,
            append_ctx.clone(),
        );
        let AppendError::Server(server) = err else {
            panic!("expected plain ServerError, got {err:?}");
        };
        assert_eq!(server.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(server.code, None);
        assert_eq!(server.error_code(), None);
        assert_eq!(server.message, r#"["server_draining","maintenance"]"#);
        assert!(server.is_retryable());
        assert!(!server.has_no_side_effects());

        // Same via s2s terminal frame.
        let term_err = AppendError::from_terminal_message(
            TerminalMessage {
                status: 503,
                body: array_503.to_vec().into(),
            },
            append_ctx.clone(),
        );
        assert!(matches!(
            term_err,
            AppendError::Server(ref s) if s.code.is_none() && !s.has_no_side_effects()
        ));

        // 412 positional arrays fall back to plain 412 ServerError (still definite per E4e).
        for body in [
            br#"["seq_num_mismatch",42]"#.as_slice(),
            br#"[42,null]"#.as_slice(),
            br#"[null,"tok"]"#.as_slice(),
        ] {
            let err = AppendError::from_http_response(
                StatusCode::PRECONDITION_FAILED,
                body,
                append_ctx.clone(),
            );
            let AppendError::Server(server) = err else {
                panic!("expected plain 412 ServerError for {body:?}, got {err:?}");
            };
            assert_eq!(server.status, StatusCode::PRECONDITION_FAILED);
            assert_eq!(server.code, None);
            assert!(server.has_no_side_effects());
            assert!(!server.is_retryable());
        }

        // 416 top-level array AND nested `tail` array fall back to plain 416 ServerError.
        for body in [
            br#"[{"seq_num":42,"timestamp":1767996832000}]"#.as_slice(),
            br#"{"tail":[42,1767996832000]}"#.as_slice(),
        ] {
            let err = ReadError::from_http_response(
                StatusCode::RANGE_NOT_SATISFIABLE,
                body,
                read_ctx.clone(),
            );
            let ReadError::Server(server) = err else {
                panic!("expected plain 416 ServerError for {body:?}, got {err:?}");
            };
            assert_eq!(server.status, StatusCode::RANGE_NOT_SATISFIABLE);
            assert_eq!(server.code, None);
        }

        // Valid JSON objects with extra unknown fields still parse cleanly (`F1`, `E2`).
        let ok_503 = br#"{"code":"server_draining","message":"bye","extra":{"nested":[1,2]}}"#;
        let err = AppendError::from_http_response(
            StatusCode::SERVICE_UNAVAILABLE,
            ok_503,
            append_ctx.clone(),
        );
        assert!(err.has_error_code(ErrorCode::ServerDraining));
        assert!(err.has_no_side_effects());

        let ok_412 = br#"{"seq_num_mismatch":7,"extra":true}"#;
        assert!(matches!(
            AppendError::from_http_response(StatusCode::PRECONDITION_FAILED, ok_412, append_ctx),
            AppendError::SeqNumMismatch(e) if e.assignable_seq_num == 7
        ));

        let ok_416 = br#"{"tail":{"seq_num":9,"timestamp":123,"extra":1},"extra":2}"#;
        assert!(matches!(
            ReadError::from_http_response(StatusCode::RANGE_NOT_SATISFIABLE, ok_416, read_ctx),
            ReadError::ReadUnwritten(e) if e.tail == StreamPosition { seq_num: 9, timestamp: 123 }
        ));
    }

    // spec: r1 L3
    #[test]
    fn redacted_log_error_omits_server_messages_unknown_codes_and_fencing_tokens() {
        let leaked_proxy = AppendError::Server(
            ServerError::new(
                StatusCode::BAD_GATEWAY,
                "echoed Authorization: Bearer SECRET_TOKEN_123 body=SECRET_REC",
            )
            .with_code("UNTRUSTED_CODE_SECRET"),
        );
        let logged = leaked_proxy.log_redacted().to_string();
        assert_eq!(logged, "HTTP 502");
        assert!(!logged.contains("SECRET_TOKEN_123"));
        assert!(!logged.contains("SECRET_REC"));
        assert!(!logged.contains("UNTRUSTED_CODE_SECRET"));

        let known_code = RequestError::Server(
            ServerError::new(StatusCode::SERVICE_UNAVAILABLE, "proxy body SECRET_BODY")
                .with_code("server_draining"),
        );
        let logged = known_code.log_redacted().to_string();
        assert_eq!(logged, "HTTP 503 (server_draining)");
        assert!(!logged.contains("SECRET_BODY"));

        let fencing_mismatch = AppendError::FencingTokenMismatch(FencingTokenMismatchError::new(
            "SECRET_FENCE_TOKEN".parse().unwrap(),
        ));
        let logged = fencing_mismatch.log_redacted().to_string();
        assert_eq!(logged, "HTTP 412");
        assert!(!logged.contains("SECRET_FENCE_TOKEN"));
    }

    // spec: r1 E2, E4, T2c
    #[test]
    fn invalid_utf8_in_ignored_fields_falls_back_to_plain_server_error() {
        let append_ctx = test_stream_ctx("append");
        let read_ctx = test_stream_ctx("read");

        // 503 with valid `server_draining` code plus invalid UTF-8 inside an unknown field must
        // fall back to a plain, indefinite 503 so `NoSideEffects` does not replay it.
        let bad_503 = b"{\"code\":\"server_draining\",\"message\":\"ok\",\"x\":\"\xff\"}";
        let err = AppendError::from_http_response(
            StatusCode::SERVICE_UNAVAILABLE,
            bad_503,
            append_ctx.clone(),
        );
        let AppendError::Server(server) = err else {
            panic!("expected plain 503 ServerError, got {err:?}");
        };
        assert_eq!(server.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(server.code, None);
        assert_eq!(server.error_code(), None);
        assert_eq!(server.message, "503");
        assert!(!server.has_no_side_effects());

        let term_err = AppendError::from_terminal_message(
            TerminalMessage {
                status: 503,
                body: bad_503.to_vec().into(),
            },
            append_ctx.clone(),
        );
        assert!(matches!(
            term_err,
            AppendError::Server(ref s)
                if s.code.is_none()
                    && s.message == "503"
                    && !s.has_no_side_effects()
        ));

        // Same for typed 412 and 416 responses carrying invalid UTF-8 in extra fields.
        let bad_412 = b"{\"seq_num_mismatch\":7,\"x\":\"\xff\"}";
        assert!(matches!(
            AppendError::from_http_response(StatusCode::PRECONDITION_FAILED, bad_412, append_ctx),
            AppendError::Server(ref s)
                if s.status == StatusCode::PRECONDITION_FAILED && s.code.is_none()
        ));

        let bad_416 = b"{\"tail\":{\"seq_num\":9,\"timestamp\":123},\"x\":\"\xff\"}";
        assert!(matches!(
            ReadError::from_http_response(StatusCode::RANGE_NOT_SATISFIABLE, bad_416, read_ctx),
            ReadError::Server(ref s)
                if s.status == StatusCode::RANGE_NOT_SATISFIABLE && s.code.is_none()
        ));
    }

    // spec: r1 E3, L3
    #[tokio::test]
    async fn response_decode_and_h2_goaway_errors_omit_peer_payloads() {
        use tokio::io::AsyncWriteExt;

        // ResponseDecode sanitizes peer JSON snippets across all endpoints (`L3`).
        let decode_err =
            serde_json::from_str::<serde_json::Value>(r#"{"access_token":"SECRET_TOKEN_ABC""#)
                .unwrap_err();
        let classified = classify_http_error::<RequestError>(
            transport::HttpError::ResponseDecode(decode_err),
            ErrorContext::default(),
        );
        let msg = classified.to_string();
        assert!(matches!(classified, RequestError::Protocol(_)));
        assert!(!msg.contains("SECRET_TOKEN_ABC"));

        // Raw HTTP/2 GOAWAY with peer `debug_data` must omit `debug_data` from `format_h2_error`
        // and classified `ConnectionLostError` (`L3`).
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let debug_secret = b"SECRET_GOAWAY_TOKEN_XYZ";
        let server_task = tokio::spawn(async move {
            // Empty server SETTINGS frame (9 bytes).
            server_io
                .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            // GOAWAY frame: length = 8 + debug_secret.len(), type = 0x07, flags = 0, stream = 0,
            // last_stream_id = 0, error_code = INTERNAL_ERROR (2), followed by debug_secret.
            let payload_len = 8 + debug_secret.len();
            let mut frame = Vec::with_capacity(9 + payload_len);
            frame.extend_from_slice(&[
                ((payload_len >> 16) & 0xff) as u8,
                ((payload_len >> 8) & 0xff) as u8,
                (payload_len & 0xff) as u8,
                0x07,
                0x00,
                0,
                0,
                0,
                0,
            ]);
            frame.extend_from_slice(&0u32.to_be_bytes());
            frame.extend_from_slice(&2u32.to_be_bytes());
            frame.extend_from_slice(debug_secret);
            server_io.write_all(&frame).await.unwrap();
            server_io.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        });

        let (_sender, conn) = h2::client::handshake(client_io).await.unwrap();
        let h2_err = tokio::time::timeout(std::time::Duration::from_secs(2), conn)
            .await
            .expect("h2 goaway test timed out")
            .unwrap_err();
        assert!(
            h2_err.to_string().contains("SECRET_GOAWAY_TOKEN_XYZ"),
            "expected raw h2::Error to include GOAWAY debug_data, got {h2_err}"
        );
        let h2_err = s2_h2::conn::H2Error::from(h2_err);
        let formatted = h2_err.to_string();
        assert!(
            !formatted.contains("SECRET_GOAWAY_TOKEN_XYZ"),
            "H2Error Display leaked GOAWAY debug_data: {formatted}"
        );
        let classified = classify_http_error::<RequestError>(
            transport::HttpError::Transport(h2_err),
            ErrorContext::default(),
        );
        assert!(matches!(classified, RequestError::ConnectionLost(_)));
        assert!(!classified.to_string().contains("SECRET_GOAWAY_TOKEN_XYZ"));
        server_task.abort();
    }

    // spec: r1 E4
    #[test]
    fn no_side_effects_is_stored_on_leaf_errors_independently_of_context() {
        let ctx = test_stream_ctx("get_stream_config");

        // Attaching diagnostic `ErrorContext` never flips `has_no_side_effects()`.
        let server = ServerError::new(StatusCode::INTERNAL_SERVER_ERROR, "boom").with_context(&ctx);
        assert!(!server.has_no_side_effects());
        assert!(
            server
                .clone()
                .with_no_side_effects(true)
                .has_no_side_effects()
        );
        assert!(
            !server
                .with_no_side_effects(true)
                .with_no_side_effects(false)
                .has_no_side_effects()
        );

        let conn_lost = ConnectionLostError::new("eof").with_context(&ctx);
        assert!(!conn_lost.has_no_side_effects());
        let conn_lost_def = conn_lost.with_no_side_effects(true);
        assert!(conn_lost_def.has_no_side_effects());
        assert!(
            !conn_lost_def
                .with_no_side_effects(false)
                .has_no_side_effects()
        );

        let timeout = TimeoutError::new("timed out").with_context(&ctx);
        assert!(!timeout.has_no_side_effects());
        assert!(
            timeout
                .clone()
                .with_no_side_effects(true)
                .has_no_side_effects()
        );
        assert!(
            !timeout
                .with_no_side_effects(true)
                .with_no_side_effects(false)
                .has_no_side_effects()
        );

        let proto = ProtocolError::new("bad frame").with_context(&ctx);
        assert!(!proto.has_no_side_effects());
        assert!(
            proto
                .clone()
                .with_no_side_effects(true)
                .has_no_side_effects()
        );
        assert!(
            !proto
                .with_no_side_effects(true)
                .with_no_side_effects(false)
                .has_no_side_effects()
        );

        let aborted = AbortedError::new("closed").with_context(&ctx);
        assert!(!aborted.has_no_side_effects());
        assert!(
            aborted
                .clone()
                .with_no_side_effects(true)
                .has_no_side_effects()
        );
        assert!(
            !aborted
                .with_no_side_effects(true)
                .with_no_side_effects(false)
                .has_no_side_effects()
        );

        // `ReadError::from` and `RequestError::into_read_only` mark the inner leaf directly.
        let ReadError::Timeout(inner_timeout) = ReadError::from(TimeoutError::new("hb")) else {
            panic!("expected ReadError::Timeout");
        };
        assert!(inner_timeout.has_no_side_effects());

        let RequestError::Server(inner_server) =
            RequestError::Server(ServerError::new(StatusCode::BAD_GATEWAY, "502")).into_read_only()
        else {
            panic!("expected RequestError::Server");
        };
        assert!(inner_server.has_no_side_effects());
    }

    #[test]
    fn server_error_from_error_code_pairs_defined_status_and_classification() {
        for &code in ErrorCode::ALL {
            let err = ServerError::from_error_code(code, "synthetic");
            assert_eq!(err.status, code.status(), "{code:?}");
            assert_eq!(err.code.as_deref(), Some(code.as_str()), "{code:?}");
            assert_eq!(err.message, "synthetic", "{code:?}");
            assert_eq!(err.error_code(), Some(code), "{code:?}");
            assert!(err.has_error_code(code), "{code:?}");
            assert_eq!(err.is_retryable(), code.is_retryable(), "{code:?}");
            assert_eq!(
                err.has_no_side_effects(),
                code.has_no_side_effects(),
                "{code:?}"
            );
        }

        // Composes with `with_no_side_effects(true)` for read-only fixtures on indefinite codes.
        let ro_unavailable =
            ServerError::from_error_code(ErrorCode::Unavailable, "busy").with_no_side_effects(true);
        assert_eq!(ro_unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(ro_unavailable.has_error_code(ErrorCode::Unavailable));
        assert!(ro_unavailable.is_retryable());
        assert!(ro_unavailable.has_no_side_effects());

        // Guard against the manual status/code mismatch footgun (`ErrorCode::Invalid` is HTTP 422).
        let invalid = ServerError::from_error_code(ErrorCode::Invalid, "bad input");
        assert_eq!(invalid.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(invalid.error_code(), Some(ErrorCode::Invalid));
        assert!(invalid.has_no_side_effects());
        let mismatched =
            ServerError::new(StatusCode::BAD_REQUEST, "bad input").with_code(ErrorCode::Invalid);
        assert_eq!(mismatched.error_code(), None);
    }
}
