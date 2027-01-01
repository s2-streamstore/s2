use std::{
    borrow::Cow,
    env::VarError,
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
    str::FromStr,
    sync::Arc,
    time::Duration,
};

#[cfg(feature = "_hidden")]
use async_trait::async_trait;
use base64ct::{Base64, Encoding};
use http::{HeaderMap, header::HeaderValue, uri::Scheme};
use rustls::{RootCertStore, crypto::CryptoProvider};
use s2_api::v1::stream::s2s::CompressionAlgorithm;
use s2_common::{basin::BasinName, stream::StreamName};
use secrecy::{ExposeSecret, SecretBox, SecretString};

use crate::{
    error::{ErrorContext, S2Error, ValidationError},
    types::TimingConfig,
};

#[cfg(feature = "_hidden")]
#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
#[doc(hidden)]
pub struct AccessTokenProviderError {
    message: String,
    retryable: bool,
}

#[cfg(feature = "_hidden")]
impl AccessTokenProviderError {
    /// Create a provider error that should be retried with normal SDK backoff.
    pub fn transient(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: true,
        }
    }

    /// Create a provider error that should be returned immediately.
    pub fn permanent(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retryable: false,
        }
    }

    pub(crate) fn is_retryable(&self) -> bool {
        self.retryable
    }
}

#[cfg(feature = "_hidden")]
#[async_trait]
#[doc(hidden)]
pub trait AccessTokenProvider: fmt::Debug + Send + Sync {
    /// Return an access token for the next request attempt.
    async fn access_token(&self) -> Result<String, AccessTokenProviderError>;

    /// Notify the provider that S2 rejected an access token.
    fn invalidate_access_token(&self, _rejected_access_token: &str) {}
}

#[derive(Clone)]
pub(crate) enum AccessToken {
    Static(SecretString),
    #[cfg(feature = "_hidden")]
    Provider(Arc<dyn AccessTokenProvider>),
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(_) => formatter.write_str("Static(<redacted>)"),
            #[cfg(feature = "_hidden")]
            Self::Provider(_) => formatter.write_str("Provider(<redacted>)"),
        }
    }
}

/// Client-supplied encryption key for server-side encryption.
///
/// Represents non-empty raw key bytes encoded as standard padded base64 for the
/// `s2-encryption-key` header. Construct from raw key bytes with [`from_bytes`](Self::from_bytes)
/// or from base64 text with [`from_base64`](Self::from_base64) / [`FromStr`]. Key length
/// validation is left to the server, since the required length depends on the stream's cipher.
#[derive(Clone)]
#[must_use]
pub struct EncryptionKey(SecretString);

impl EncryptionKey {
    /// Construct an [`EncryptionKey`] from raw key bytes.
    ///
    /// Takes a byte slice rather than `impl AsRef<[u8]>` so a base64 `&str` cannot be
    /// accidentally double-encoded; use [`from_base64`](Self::from_base64) or [`str::parse`] for
    /// base64-encoded keys.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `bytes` is empty.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ValidationError> {
        if bytes.is_empty() {
            return Err(ValidationError::new("encryption key must not be empty"));
        }
        Ok(Self(SecretString::from(Base64::encode_string(bytes))))
    }

    /// Construct an [`EncryptionKey`] from standard padded base64 text (ignoring surrounding
    /// whitespace).
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `encoded` is empty or not valid standard padded base64.
    pub fn from_base64(encoded: impl AsRef<str>) -> Result<Self, ValidationError> {
        let trimmed = encoded.as_ref().trim();
        if trimmed.is_empty() {
            return Err(ValidationError::new("encryption key must not be empty"));
        }
        let _decoded = SecretBox::from(Base64::decode_vec(trimmed).map_err(|_| {
            ValidationError::new("encryption key must be valid standard padded base64")
        })?);
        Ok(Self(SecretString::from(trimmed.to_owned())))
    }

    /// Encode this key as a sensitive HTTP header value for `s2-encryption-key`.
    pub(crate) fn to_header_value(&self) -> HeaderValue {
        let mut value = HeaderValue::from_str(self.0.expose_secret())
            .expect("base64-encoded encryption key is a valid HTTP header value");
        value.set_sensitive(true);
        value
    }
}

impl FromStr for EncryptionKey {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_base64(s)
    }
}

impl TryFrom<&str> for EncryptionKey {
    type Error = ValidationError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::from_base64(s)
    }
}

impl TryFrom<String> for EncryptionKey {
    type Error = ValidationError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::from_base64(s)
    }
}

impl fmt::Debug for EncryptionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EncryptionKey(<redacted>)")
    }
}

/// Authority for connecting to an S2 basin.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum BasinAuthority {
    /// Parent zone for basins. DNS is used to route to the correct cell for the basin.
    ParentZone(String),
    /// Direct cell authority. Basin is expected to be hosted by this cell.
    Direct(String),
}

fn parse_endpoint_scheme_and_rest<'a>(
    s: &'a str,
    label: &str,
) -> Result<(Scheme, &'a str), ValidationError> {
    let (scheme, rest) = match s.find("://") {
        Some(idx) => {
            let raw_scheme = &s[..idx];
            let scheme = if raw_scheme.eq_ignore_ascii_case("http") {
                Scheme::HTTP
            } else if raw_scheme.eq_ignore_ascii_case("https") {
                Scheme::HTTPS
            } else {
                return Err(
                    format!("invalid {label} scheme: only http and https are supported").into(),
                );
            };
            (scheme, &s[idx + 3..])
        }
        None => (Scheme::HTTPS, s),
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    Ok((scheme, rest))
}

/// Parse and validate an endpoint authority (`host` or `host:port`), returning `(canonical,
/// is_dns)`.
fn parse_endpoint_authority(
    authority: &str,
    label: &str,
) -> Result<(String, bool), ValidationError> {
    if authority.is_empty() {
        return Err(format!("invalid {label} authority: empty").into());
    }
    if authority.contains('@') {
        return Err(format!("invalid {label} authority: user info is not allowed").into());
    }
    if authority.contains(['/', '?', '#']) {
        return Err(format!(
            "invalid {label} authority: path, query, and fragment are not allowed"
        )
        .into());
    }

    let (host, port_str) = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(format!(
                "invalid {label} host `{authority}`: malformed bracketed IPv6 literal"
            )
            .into());
        };
        let host = &authority[..=end];
        let rest = &authority[end + 1..];
        let port = if rest.is_empty() {
            None
        } else if let Some(p) = rest.strip_prefix(':') {
            Some(p)
        } else {
            return Err(format!(
                "invalid {label} authority `{authority}`: unexpected characters after host"
            )
            .into());
        };
        (host, port)
    } else {
        if !authority.contains('[') && authority.matches(':').count() > 1 {
            return Err(format!(
                "invalid {label} authority: IPv6 addresses must be enclosed in brackets, \
                 e.g. [::1]:8080"
            )
            .into());
        }
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };

    if host.is_empty() {
        return Err(format!("invalid {label} authority: empty host").into());
    }

    let is_dns = if let Some(inner) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner.parse::<Ipv6Addr>().map_err(|_| {
            ValidationError::new(format!(
                "invalid {label} host `{host}`: invalid IPv6 address"
            ))
        })?;
        false
    } else if host.parse::<Ipv4Addr>().is_ok() {
        false
    } else if is_valid_dns_name(host) {
        true
    } else {
        return Err(
            format!("invalid {label} host `{host}`: must be a DNS name or IP address").into(),
        );
    };

    let host = host.to_ascii_lowercase();
    let canonical = match port_str {
        None => host,
        Some("") => {
            return Err(format!("invalid {label} authority: port cannot be empty").into());
        }
        Some(port_str) => {
            if !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(
                    format!("invalid {label} authority: port must be between 1 and 65535").into(),
                );
            }
            let port = port_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or_else(|| {
                    ValidationError::new(format!(
                        "invalid {label} authority: port must be between 1 and 65535"
                    ))
                })?;
            format!("{host}:{port}")
        }
    };

    Ok((canonical, is_dns))
}

fn is_valid_dns_name(host: &str) -> bool {
    let dns = host.strip_suffix('.').unwrap_or(host);
    if dns.is_empty() || dns.len() > 253 {
        return false;
    }
    // RFC 1123 / WHATWG URL: a DNS name cannot end with an all-numeric label (which rejects
    // invalid IPv4 literals like `127.0.0.999` and trailing-dot IPv4s like `127.0.0.1.`).
    if dns
        .rsplit('.')
        .next()
        .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    dns.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 63
            && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
            && (bytes[bytes.len() - 1].is_ascii_alphanumeric() || bytes[bytes.len() - 1] == b'_')
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    })
}

fn parse_direct_endpoint(s: &str, label: &str) -> Result<(Scheme, String), ValidationError> {
    let (scheme, authority) = parse_endpoint_scheme_and_rest(s, label)?;
    let (canonical, _) = parse_endpoint_authority(authority, label)?;
    Ok((scheme, canonical))
}

fn parse_account_endpoint(s: &str) -> Result<(Scheme, String), ValidationError> {
    parse_direct_endpoint(s, "account endpoint")
}

fn parse_basin_endpoint(s: &str) -> Result<(Scheme, BasinAuthority), ValidationError> {
    let (scheme, authority) = parse_endpoint_scheme_and_rest(s, "basin endpoint")?;
    let authority = if let Some(rest) = authority.strip_prefix("{basin}.") {
        let (zone, is_dns) = parse_endpoint_authority(rest, "basin endpoint")?;
        if !is_dns {
            return Err(format!(
                "invalid basin endpoint: the {{basin}}. placeholder requires a DNS name, but \
                 {zone} is an IP address; remove the placeholder to connect to the address \
                 directly",
            )
            .into());
        }
        let host = zone.split_once(':').map_or(zone.as_str(), |(h, _)| h);
        let zone_dns = host.strip_suffix('.').unwrap_or(host);
        if s2_common::caps::MIN_BASIN_NAME_LEN + 1 + zone_dns.len() > 253 {
            return Err(format!(
                "invalid basin endpoint: parent zone `{host}` leaves no room for a basin subdomain \
                 within the 253-byte DNS name limit",
            )
            .into());
        }
        BasinAuthority::ParentZone(zone)
    } else {
        let (direct, _) = parse_endpoint_authority(authority, "basin endpoint")?;
        BasinAuthority::Direct(direct)
    };
    Ok((scheme, authority))
}

/// Endpoints for the S2 environment.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[must_use]
pub struct S2Endpoints {
    pub(crate) scheme: Scheme,
    pub(crate) account_authority: String,
    pub(crate) basin_authority: BasinAuthority,
}

impl Default for S2Endpoints {
    fn default() -> Self {
        Self::cloud()
    }
}

impl fmt::Display for S2Endpoints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "account={}, basin={}",
            self.account_endpoint(),
            self.basin_endpoint()
        )
    }
}

impl S2Endpoints {
    /// Create a new [`S2Endpoints`] with the given account and basin endpoints.
    ///
    /// Both endpoints accept `http://` or `https://` (defaulting to `https://` when omitted).
    /// `basin` may begin with `{basin}.` before a DNS zone (for example,
    /// `https://{basin}.b.s2.dev`) to route via per-basin subdomains, or point directly to an
    /// authority (sending the `s2-basin` header).
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if either endpoint has an invalid scheme, host, or port, if
    /// `{basin}.` is combined with an IP literal, or if the two endpoints do not use the same
    /// scheme.
    pub fn new(account: impl AsRef<str>, basin: impl AsRef<str>) -> Result<Self, ValidationError> {
        let (account_scheme, account_authority) = parse_account_endpoint(account.as_ref())?;
        let (basin_scheme, basin_authority) = parse_basin_endpoint(basin.as_ref())?;
        if account_scheme != basin_scheme {
            return Err("account and basin endpoints must have the same scheme".into());
        }
        Ok(Self {
            scheme: account_scheme,
            account_authority,
            basin_authority,
        })
    }

    /// Create endpoints for a single account and basin endpoint.
    ///
    /// This is useful for S2-compatible services (such as `s2-lite`) that expose both APIs at one
    /// endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `endpoint` is not a valid endpoint.
    pub fn single(endpoint: impl AsRef<str>) -> Result<Self, ValidationError> {
        let (scheme, authority) = parse_direct_endpoint(endpoint.as_ref(), "endpoint")?;
        Ok(Self {
            scheme,
            account_authority: authority.clone(),
            basin_authority: BasinAuthority::Direct(authority),
        })
    }

    /// Create a new [`S2Endpoints`] from environment variables.
    ///
    /// Reads `S2_ACCOUNT_ENDPOINT` and `S2_BASIN_ENDPOINT`. Empty values are treated as unset.
    /// If neither variable is set, returns the default S2 Cloud endpoints ([`Self::cloud`]).
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if only one endpoint variable is set, or if either endpoint is
    /// invalid or mismatched.
    pub fn from_env() -> Result<Self, ValidationError> {
        Self::from_env_inner(|key| std::env::var(key))
    }

    /// Create a new [`S2Endpoints`] from a custom environment variable lookup function.
    #[cfg(feature = "_hidden")]
    #[doc(hidden)]
    pub fn from_env_with<F>(var: F) -> Result<Self, ValidationError>
    where
        F: FnMut(&str) -> Result<String, VarError>,
    {
        Self::from_env_inner(var)
    }

    pub(crate) fn from_env_inner<F>(mut var: F) -> Result<Self, ValidationError>
    where
        F: FnMut(&str) -> Result<String, VarError>,
    {
        let read_opt = |name: &str, var: &mut F| -> Result<Option<String>, ValidationError> {
            match var(name) {
                Ok(value) if value.is_empty() => Ok(None),
                Ok(value) => Ok(Some(value)),
                Err(VarError::NotPresent) => Ok(None),
                Err(VarError::NotUnicode(_)) => Err(format!("{name} is not valid unicode").into()),
            }
        };

        let account = read_opt("S2_ACCOUNT_ENDPOINT", &mut var)?;
        let basin = read_opt("S2_BASIN_ENDPOINT", &mut var)?;

        match (account, basin) {
            (None, None) => Ok(Self::cloud()),
            (Some(_), None) => Err("S2_ACCOUNT_ENDPOINT is set without S2_BASIN_ENDPOINT".into()),
            (None, Some(_)) => Err("S2_BASIN_ENDPOINT is set without S2_ACCOUNT_ENDPOINT".into()),
            (Some(account), Some(basin)) => Self::new(account, basin),
        }
    }

    /// Return the default S2 Cloud endpoints.
    pub fn cloud() -> Self {
        Self {
            scheme: Scheme::HTTPS,
            account_authority: "a.s2.dev".to_owned(),
            basin_authority: BasinAuthority::ParentZone("b.s2.dev".to_owned()),
        }
    }

    /// Return the configured account endpoint (e.g. `https://a.s2.dev`).
    ///
    /// Symmetric with [`basin_endpoint`](Self::basin_endpoint). Account endpoints have no
    /// `{basin}` placeholder, so this is also the origin used for account requests.
    #[must_use]
    pub fn account_endpoint(&self) -> String {
        format!("{}://{}", self.scheme, self.account_authority)
    }

    /// Return the configured basin endpoint (e.g. `https://{basin}.b.s2.dev` or
    /// `http://localhost:8080`).
    ///
    /// Unlike [`basin_origin`](Self::basin_origin), this preserves any `{basin}` template
    /// placeholder.
    #[must_use]
    pub fn basin_endpoint(&self) -> String {
        match &self.basin_authority {
            BasinAuthority::ParentZone(zone) => format!("{}://{{basin}}.{zone}", self.scheme),
            BasinAuthority::Direct(authority) => format!("{}://{authority}", self.scheme),
        }
    }

    /// Return the resolved origin for requests targeting `basin`.
    #[must_use]
    pub fn basin_origin(&self, basin: &BasinName) -> String {
        match &self.basin_authority {
            BasinAuthority::ParentZone(zone) => format!("{}://{basin}.{zone}", self.scheme),
            BasinAuthority::Direct(authority) => format!("{}://{authority}", self.scheme),
        }
    }

    /// Whether basin requests must send the `s2-basin` header.
    #[must_use]
    pub fn uses_basin_header(&self) -> bool {
        matches!(self.basin_authority, BasinAuthority::Direct(_))
    }
}

/// Compression algorithm for request and response bodies.
///
/// Requests advertise only the configured encoding in `Accept-Encoding`
/// (`identity`, `gzip`, or `zstd`), and responses and session frames accept
/// only uncompressed (`identity`) payloads plus the configured algorithm.
///
/// `Gzip` and `Zstd` are gated behind the `gzip` (optional) and `zstd`
/// (default) Cargo features on `s2-sdk`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Compression {
    /// No compression (`Accept-Encoding: identity`; only uncompressed responses
    /// and session frames are accepted).
    #[default]
    None,
    /// Gzip compression (requires the optional `gzip` Cargo feature).
    #[cfg(feature = "gzip")]
    Gzip,
    /// Zstd compression (requires the default `zstd` Cargo feature).
    #[cfg(feature = "zstd")]
    Zstd,
}

impl Compression {
    /// Return the wire/setting name of this compression algorithm.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            #[cfg(feature = "gzip")]
            Self::Gzip => "gzip",
            #[cfg(feature = "zstd")]
            Self::Zstd => "zstd",
        }
    }

    pub(crate) fn accept_encoding(self) -> HeaderValue {
        HeaderValue::from_static(if self == Self::None {
            "identity"
        } else {
            self.as_str()
        })
    }

    pub(crate) fn into_api(self) -> CompressionAlgorithm {
        match self {
            Self::None => CompressionAlgorithm::None,
            #[cfg(feature = "gzip")]
            Self::Gzip => CompressionAlgorithm::Gzip,
            #[cfg(feature = "zstd")]
            Self::Zstd => CompressionAlgorithm::Zstd,
        }
    }
}

impl AsRef<str> for Compression {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl FromStr for Compression {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            #[cfg(feature = "gzip")]
            "gzip" => Ok(Self::Gzip),
            #[cfg(not(feature = "gzip"))]
            "gzip" => Err(ValidationError::new(
                "gzip compression requires the `gzip` feature on `s2-sdk`",
            )),
            #[cfg(feature = "zstd")]
            "zstd" => Ok(Self::Zstd),
            #[cfg(not(feature = "zstd"))]
            "zstd" => Err(ValidationError::new(
                "zstd compression requires the `zstd` feature on `s2-sdk`",
            )),
            _ => Err(ValidationError::new(format!(
                "invalid compression `{s}`: expected `none`, `gzip`, or `zstd`"
            ))),
        }
    }
}

impl fmt::Display for Compression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Retry policy for [`append`](crate::S2Stream::append),
/// [`append_session`](crate::S2Stream::append_session), and
/// [`producer`](crate::S2Stream::producer) operations.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppendRetryPolicy {
    /// Retry all appends. Use when duplicate records on the stream are acceptable.
    #[default]
    All,
    /// Retry only when the failed attempt certainly had no side effects.
    ///
    /// Retries only after a definite error (where
    /// [`has_no_side_effects()`](crate::error::AppendError::has_no_side_effects) is `true`) or
    /// when no unacked request/batch bytes were sent on the failed attempt.
    NoSideEffects,
}

impl AppendRetryPolicy {
    /// Return the setting name of this retry policy.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::NoSideEffects => "no_side_effects",
        }
    }
}

impl AsRef<str> for AppendRetryPolicy {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl FromStr for AppendRetryPolicy {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "all" => Ok(Self::All),
            "no_side_effects" => Ok(Self::NoSideEffects),
            _ => Err(ValidationError::new(format!(
                "invalid append retry policy `{s}`: expected `all` or `no_side_effects`"
            ))),
        }
    }
}

impl fmt::Display for AppendRetryPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Retry policy for unary reads and continuous read sessions.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Hash)]
pub enum ReadRetryPolicy {
    /// Stop after the retry budget configured by [`RetryConfig`] is exhausted.
    #[default]
    Budgeted,
    /// Ignore [`RetryConfig::max_attempts`] and keep retrying retryable failures indefinitely using
    /// the client's backoff settings (`min_base_delay`, `max_base_delay`, and `retry-after-ms`).
    ///
    /// Non-retryable failures and [`S2::close`](crate::S2::close) stop retries immediately. For
    /// unary [`S2Stream::read`](crate::S2Stream::read), dropping the future cancels the call; for
    /// continuous sessions, dropping a pending `next()` future cancels only that wait (resuming on
    /// the next pull), while closing or dropping the session stops it.
    ///
    /// Retries are logged only at `debug` level. To observe transient failures, report
    /// degraded health, or emit retry metrics while keeping `Unbounded` active, register a
    /// callback via [`RetryConfig::with_on_retry`] (on the client or a derived handle via
    /// [`S2Stream::with_retry`](crate::S2Stream::with_retry)).
    Unbounded,
}

impl ReadRetryPolicy {
    /// Return the setting name of this retry policy.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Budgeted => "budgeted",
            Self::Unbounded => "unbounded",
        }
    }
}

impl AsRef<str> for ReadRetryPolicy {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl FromStr for ReadRetryPolicy {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "budgeted" => Ok(Self::Budgeted),
            "unbounded" => Ok(Self::Unbounded),
            _ => Err(ValidationError::new(format!(
                "invalid read retry policy `{s}`: expected `budgeted` or `unbounded`"
            ))),
        }
    }
}

impl fmt::Display for ReadRetryPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Details about a failed attempt that is about to back off and retry.
///
/// Passed to callbacks registered via [`RetryConfig::with_on_retry`].
#[derive(Clone)]
pub struct RetryEvent {
    context: ErrorContext,
    attempt: u32,
    max_attempts: Option<u32>,
    delay: Duration,
    error: S2Error,
}

impl RetryEvent {
    /// Construct a [`RetryEvent`] with the given operation, 1-based attempt number, backoff delay,
    /// and failed attempt error.
    ///
    /// Defaults to no basin, no stream, and no maximum attempt cap (`max_attempts() == None`);
    /// chain [`with_basin`](Self::with_basin), [`with_stream`](Self::with_stream), and
    /// [`with_max_attempts`](Self::with_max_attempts) as needed.
    ///
    /// This is intended for building fixtures in downstream tests.
    #[must_use]
    pub fn new(
        operation: &'static str,
        attempt: u32,
        delay: Duration,
        error: impl Into<S2Error>,
    ) -> Self {
        Self {
            context: ErrorContext::from_parts(operation, None, None, attempt),
            attempt,
            max_attempts: None,
            delay,
            error: error.into(),
        }
    }

    pub(crate) fn from_context(
        context: ErrorContext,
        attempt: u32,
        max_attempts: Option<u32>,
        delay: Duration,
        error: S2Error,
    ) -> Self {
        Self {
            context,
            attempt,
            max_attempts,
            delay,
            error,
        }
    }

    /// Attach a basin name to this retry event fixture.
    #[must_use]
    pub fn with_basin(mut self, basin: BasinName) -> Self {
        self.context = self.context.with_basin(basin);
        self
    }

    /// Attach a stream name to this retry event fixture.
    #[must_use]
    pub fn with_stream(mut self, stream: StreamName) -> Self {
        self.context = self.context.with_stream(stream);
        self
    }

    /// Set the configured maximum attempt budget on this retry event fixture.
    #[must_use]
    pub fn with_max_attempts(mut self, max_attempts: u32) -> Self {
        self.max_attempts = Some(max_attempts);
        self
    }

    /// Operation name that failed and is being retried (for example, `"read_session"`,
    /// `"read_batch_session"`, `"append_session"`, `"producer"`, `"append"`, or `"read"`).
    #[must_use]
    pub fn operation(&self) -> &'static str {
        self.context.operation()
    }

    /// Basin name for basin- and stream-scoped operations, if applicable.
    #[must_use]
    pub fn basin(&self) -> Option<&BasinName> {
        self.context.basin()
    }

    /// Stream name for stream-scoped operations, if applicable.
    #[must_use]
    pub fn stream(&self) -> Option<&StreamName> {
        self.context.stream()
    }

    /// 1-based attempt number that failed in the current retry budget.
    #[must_use]
    pub fn attempt(&self) -> u32 {
        self.attempt
    }

    /// Maximum attempts configured in the current retry budget, or `None` under
    /// [`ReadRetryPolicy::Unbounded`].
    #[must_use]
    pub fn max_attempts(&self) -> Option<u32> {
        self.max_attempts
    }

    /// Backoff delay about to be waited before the next attempt.
    #[must_use]
    pub fn delay(&self) -> Duration {
        self.delay
    }

    /// Failed attempt error that triggered this retry.
    #[must_use]
    pub fn error(&self) -> &S2Error {
        &self.error
    }
}

impl fmt::Debug for RetryEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut ds = f.debug_struct("RetryEvent");
        ds.field("operation", &self.operation());
        if let Some(basin) = self.basin() {
            ds.field("basin", &basin.as_ref());
        }
        if let Some(stream) = self.stream() {
            ds.field("stream", &stream.as_ref());
        }
        ds.field("attempt", &self.attempt)
            .field("max_attempts", &self.max_attempts)
            .field("delay", &self.delay)
            .field("error", &self.error)
            .finish()
    }
}

type OnRetryCallback = Arc<dyn Fn(&RetryEvent) + Send + Sync>;

/// Configuration for retrying requests in case of transient failures.
///
/// Exponential backoff with jitter is the retry strategy. Below is the pseudocode for the strategy:
/// ```text
/// base_delay = min(min_base_delay · 2ⁿ, max_base_delay)    (n = retry attempt, starting from 0)
///     jitter = rand[0, base_delay]
///     delay  = base_delay + jitter
/// ```
#[derive(Default, Clone)]
#[must_use]
pub struct RetryConfig {
    max_attempts: Option<u32>,
    min_base_delay: Option<Duration>,
    max_base_delay: Option<Duration>,
    append_retry_policy: Option<AppendRetryPolicy>,
    on_retry: Option<OnRetryCallback>,
}

impl fmt::Debug for RetryConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetryConfig")
            .field("max_attempts", &self.max_attempts)
            .field("min_base_delay", &self.min_base_delay)
            .field("max_base_delay", &self.max_base_delay)
            .field("append_retry_policy", &self.append_retry_policy)
            .field("on_retry", &self.on_retry.as_ref().map(|_| ".."))
            .finish()
    }
}

impl RetryConfig {
    /// Create a new [`RetryConfig`] with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Fill settings left unset here from `parent` (`C13`).
    pub(crate) fn inherit(self, parent: &Self) -> Self {
        Self {
            max_attempts: self.max_attempts.or(parent.max_attempts),
            min_base_delay: self.min_base_delay.or(parent.min_base_delay),
            max_base_delay: self.max_base_delay.or(parent.max_base_delay),
            append_retry_policy: self.append_retry_policy.or(parent.append_retry_policy),
            on_retry: self.on_retry.or_else(|| parent.on_retry.clone()),
        }
    }

    pub(crate) fn notify_retry(&self, make_event: impl FnOnce() -> RetryEvent) {
        let Some(callback) = self.on_retry.as_ref() else {
            return;
        };
        let event = make_event();
        if super::run_callback_isolated(|| callback(&event)) {
            tracing::debug!(
                op = event.operation(),
                attempt = event.attempt(),
                "on_retry callback panicked; ignoring"
            );
        }
    }

    pub(crate) fn max_retries(&self) -> u32 {
        self.max_attempts().saturating_sub(1)
    }

    /// Return the total number of attempts including the initial try.
    #[must_use]
    pub fn max_attempts(&self) -> u32 {
        self.max_attempts.unwrap_or(3)
    }

    /// Return the minimum base delay for retries.
    #[must_use]
    pub fn min_base_delay(&self) -> Duration {
        self.min_base_delay.unwrap_or(Duration::from_millis(100))
    }

    /// Return the maximum base delay for retries.
    #[must_use]
    pub fn max_base_delay(&self) -> Duration {
        self.max_base_delay.unwrap_or(Duration::from_secs(1))
    }

    /// Return the retry policy for append operations.
    #[must_use]
    pub fn append_retry_policy(&self) -> AppendRetryPolicy {
        self.append_retry_policy.unwrap_or_default()
    }

    /// Set the total number of attempts including the initial try.
    ///
    /// Must be at least `1`; passing `0` fails with [`ValidationError`] in
    /// [`S2::new`](crate::S2::new), [`S2::with_retry`](crate::S2::with_retry),
    /// [`S2Basin::with_retry`](crate::S2Basin::with_retry), or
    /// [`S2Stream::with_retry`](crate::S2Stream::with_retry).
    ///
    /// Defaults to `3`.
    pub fn with_max_attempts(self, max_attempts: u32) -> Self {
        Self {
            max_attempts: Some(max_attempts),
            ..self
        }
    }

    /// Set the minimum base delay for retries.
    ///
    /// Defaults to `100ms`.
    pub fn with_min_base_delay(self, min_base_delay: Duration) -> Self {
        Self {
            min_base_delay: Some(min_base_delay),
            ..self
        }
    }

    /// Set the maximum base delay for retries.
    ///
    /// Defaults to `1s`.
    pub fn with_max_base_delay(self, max_base_delay: Duration) -> Self {
        Self {
            max_base_delay: Some(max_base_delay),
            ..self
        }
    }

    /// Set the retry policy for [`append`](crate::S2Stream::append),
    /// [`append_session`](crate::S2Stream::append_session), and
    /// [`producer`](crate::S2Stream::producer) operations.
    ///
    /// Defaults to [`AppendRetryPolicy::All`].
    pub fn with_append_retry_policy(self, append_retry_policy: AppendRetryPolicy) -> Self {
        Self {
            append_retry_policy: Some(append_retry_policy),
            ..self
        }
    }

    /// Register a synchronous callback invoked whenever a failed attempt is about to back off and
    /// retry.
    ///
    /// Applies to unary calls, [`ReadSession`](crate::session::ReadSession),
    /// [`ReadBatchSession`](crate::session::ReadBatchSession),
    /// [`AppendSession`](crate::session::AppendSession), and
    /// [`Producer`](crate::producer::Producer). Inherited by derived handles when left unset, and
    /// replaces (rather than chains) any parent callback when set on a derived handle; pass a
    /// no-op closure (`|_| {}`) to silence an inherited callback.
    ///
    /// Invoked inline on the polling or session worker task (including inside
    /// `ReadSession::poll_next`) before sleeping for the backoff delay, with no internal SDK locks
    /// held. Callbacks should remain fast and non-blocking, and may be invoked concurrently across
    /// calls or sessions sharing the same configuration:
    /// - From any callback, [`S2::close`](crate::S2::close) may be called without deadlocking.
    /// - On [`AppendSession`](crate::session::AppendSession) and
    ///   [`Producer`](crate::producer::Producer), synchronous inspection (`state()`) and `abort()`
    ///   are safe, whereas blocking on `close()`, `flush()`, or a ticket would deadlock the session
    ///   worker.
    /// - Prefer capturing a [`std::sync::Weak`] handle or signaling via a channel /
    ///   `CancellationToken` rather than a strong `Arc<Producer>` / `Arc<AppendSession>` to avoid
    ///   reference cycles that prevent dropping the handle from aborting the session.
    /// - [`ReadSession`](crate::session::ReadSession) and
    ///   [`ReadBatchSession`](crate::session::ReadBatchSession) are borrowed `&mut` while polling
    ///   and closed on drop, so use [`S2::close`](crate::S2::close) or a signal to stop them.
    ///
    /// Never called for final errors, budget-free planned handovers (server-advised reconnects or
    /// `server_draining` on a session after progress), dropped idle append endings, transparent
    /// pooled-connection replacement, or `wait` continuations; `hot_server` errors, unary
    /// `server_draining` errors, and session handovers without prior progress count as retries and
    /// do invoke `on_retry`. Unwinding panics inside the callback are caught and ignored (logged
    /// at `debug` level; the process panic hook still runs before unwinding is caught, and panics
    /// cannot be caught under `panic = "abort"`).
    pub fn with_on_retry(self, callback: impl Fn(&RetryEvent) + Send + Sync + 'static) -> Self {
        Self {
            on_retry: Some(Arc::new(callback)),
            ..self
        }
    }

    /// Validate this retry configuration.
    ///
    /// [`S2::new`](crate::S2::new) and `with_retry` methods call this automatically. Calling
    /// `validate()` directly lets callers check parsed configuration eagerly at startup.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `max_attempts` is zero or `min_base_delay` exceeds
    /// `max_base_delay`.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.max_attempts() == 0 {
            return Err("max_attempts must be at least 1".into());
        }
        if self.min_base_delay() > self.max_base_delay() {
            return Err("min_base_delay must not exceed max_base_delay".into());
        }
        Ok(())
    }
}

/// Overrides for the HTTP/2 transport used by pooled connections.
///
/// Unset knobs keep the SDK defaults: 50 concurrent requests per connection,
/// 4 MiB per-stream receive window, and a connection receive window of at least
/// 256 MiB (automatically scaled up to `max_concurrent_requests × stream_receive_window`,
/// capped at [`Self::MAX_RECEIVE_WINDOW`], when left unset so paused read sessions on a
/// shared connection cannot exhaust the connection window and stall sibling appends or
/// unary calls). Receive windows bound unconsumed server-to-client DATA only; they do not
/// affect append throughput, which is governed by the server's receive windows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[must_use]
pub struct Http2Config {
    pub(crate) max_concurrent_requests: Option<usize>,
    pub(crate) stream_receive_window: Option<u32>,
    pub(crate) connection_receive_window: Option<u32>,
}

impl Http2Config {
    /// Stream limit advertised by S2 servers per HTTP/2 connection.
    pub const MAX_CONCURRENT_REQUESTS: usize = 100;

    /// Maximum HTTP/2 flow-control window in bytes (`2^31 - 1`).
    pub const MAX_RECEIVE_WINDOW: u32 = i32::MAX as u32;

    /// Minimum HTTP/2 connection receive window in bytes.
    ///
    /// The connection window cannot be shrunk below the protocol default.
    pub const MIN_CONNECTION_RECEIVE_WINDOW: u32 = 65_535;

    /// Start from the SDK defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the configured per-connection concurrent request cap, if overridden.
    #[must_use]
    pub fn max_concurrent_requests(&self) -> Option<usize> {
        self.max_concurrent_requests
    }

    /// Return the configured initial per-stream receive window in bytes, if overridden.
    #[must_use]
    pub fn stream_receive_window(&self) -> Option<u32> {
        self.stream_receive_window
    }

    /// Return the configured connection-level receive window in bytes, if overridden.
    #[must_use]
    pub fn connection_receive_window(&self) -> Option<u32> {
        self.connection_receive_window
    }

    /// Cap concurrent requests per pooled connection.
    ///
    /// The cap includes unary requests and streaming sessions until their
    /// bodies finish or are dropped. Additional requests use another pooled
    /// connection.
    ///
    /// Must be between 1 and [`Self::MAX_CONCURRENT_REQUESTS`], and when set, its product with
    /// the effective per-stream receive window must not exceed [`Self::MAX_RECEIVE_WINDOW`];
    /// out-of-range values fail with [`ValidationError`] in [`S2::new`](crate::S2::new).
    /// Requests beyond the server's stream limit would queue on the connection
    /// instead of spilling over to another one.
    pub fn with_max_concurrent_requests(self, max_concurrent_requests: usize) -> Self {
        Self {
            max_concurrent_requests: Some(max_concurrent_requests),
            ..self
        }
    }

    /// Set the initial per-stream receive window in bytes.
    ///
    /// Must be between 1 and [`Self::MAX_RECEIVE_WINDOW`]; out-of-range values
    /// fail with [`ValidationError`] in [`S2::new`](crate::S2::new).
    pub fn with_stream_receive_window(self, stream_receive_window: u32) -> Self {
        Self {
            stream_receive_window: Some(stream_receive_window),
            ..self
        }
    }

    /// Set the connection-level receive window in bytes, shared by all streams
    /// on the connection.
    ///
    /// Must be between [`Self::MIN_CONNECTION_RECEIVE_WINDOW`] and
    /// [`Self::MAX_RECEIVE_WINDOW`], and at least the per-connection concurrent
    /// request limit multiplied by the per-stream receive window (preserving
    /// HTTP/2 flow-control isolation across concurrent streams); out-of-range
    /// values fail with [`ValidationError`] in [`S2::new`](crate::S2::new).
    pub fn with_connection_receive_window(self, connection_receive_window: u32) -> Self {
        Self {
            connection_receive_window: Some(connection_receive_window),
            ..self
        }
    }

    /// Validate this HTTP/2 transport configuration.
    ///
    /// [`S2::new`](crate::S2::new) calls this automatically. Calling `validate()` directly lets
    /// callers check parsed configuration eagerly at startup.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if any limit or receive window is outside its valid range, or
    /// if the connection receive window is smaller than `max_concurrent_requests ×
    /// stream_receive_window`.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if let Some(max_concurrent_requests) = self.max_concurrent_requests
            && !(1..=Self::MAX_CONCURRENT_REQUESTS).contains(&max_concurrent_requests)
        {
            return Err(format!(
                "HTTP/2 concurrent request limit must be between 1 and {}",
                Self::MAX_CONCURRENT_REQUESTS
            )
            .into());
        }
        if let Some(stream_receive_window) = self.stream_receive_window
            && !(1..=Self::MAX_RECEIVE_WINDOW).contains(&stream_receive_window)
        {
            return Err("HTTP/2 stream receive window must be between 1 and 2^31 - 1 bytes".into());
        }
        if let Some(connection_receive_window) = self.connection_receive_window
            && !(Self::MIN_CONNECTION_RECEIVE_WINDOW..=Self::MAX_RECEIVE_WINDOW)
                .contains(&connection_receive_window)
        {
            return Err(
                "HTTP/2 connection receive window must be between 65,535 and 2^31 - 1 bytes".into(),
            );
        }
        let stream_window = self
            .stream_receive_window
            .unwrap_or(crate::client::DEFAULT_STREAM_RECEIVE_WINDOW);
        let max_concurrent = self
            .max_concurrent_requests
            .unwrap_or(crate::client::DEFAULT_MAX_CONCURRENT_REQUESTS_PER_CONNECTION);
        let required_conn_window = (max_concurrent as u64).saturating_mul(u64::from(stream_window));
        if let Some(conn_window) = self.connection_receive_window {
            if u64::from(conn_window) < required_conn_window {
                return Err(format!(
                    "HTTP/2 connection receive window ({conn_window} bytes) must be at least \
                     max_concurrent_requests ({max_concurrent}) * stream_receive_window \
                     ({stream_window} bytes) = {required_conn_window} bytes"
                )
                .into());
            }
        } else if self.max_concurrent_requests.is_some()
            && required_conn_window > u64::from(Self::MAX_RECEIVE_WINDOW)
        {
            return Err(format!(
                "HTTP/2 max_concurrent_requests ({max_concurrent}) * stream_receive_window \
                 ({stream_window} bytes) = {required_conn_window} bytes exceeds maximum \
                 connection receive window ({} bytes)",
                Self::MAX_RECEIVE_WINDOW
            )
            .into());
        }
        Ok(())
    }
}

const DEFAULT_USER_AGENT: &str = concat!("s2-sdk-rust/", env!("CARGO_PKG_VERSION"));

#[derive(Clone, Default)]
pub(crate) enum RootCerts {
    #[default]
    Default,
    #[cfg(feature = "rustls-native-roots")]
    Native,
    #[cfg(feature = "rustls-webpki-roots")]
    Webpki,
    Custom(Arc<RootCertStore>),
}

impl fmt::Debug for RootCerts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("Default"),
            #[cfg(feature = "rustls-native-roots")]
            Self::Native => f.write_str("Native"),
            #[cfg(feature = "rustls-webpki-roots")]
            Self::Webpki => f.write_str("Webpki"),
            Self::Custom(store) => f.debug_tuple("Custom").field(&store.len()).finish(),
        }
    }
}

/// TLS settings for HTTPS connections made by [`S2`](crate::S2).
///
/// Defaults to verified TLS using the crate's enabled root-store and crypto-provider features
/// (`rustls-native-roots` and `rustls-aws-lc-rs` by default). Plaintext `http://` endpoints do not
/// initialize TLS.
#[derive(Clone, Default)]
#[must_use]
pub struct TlsConfig {
    pub(crate) insecure_skip_cert_verification: bool,
    pub(crate) crypto_provider: Option<Arc<CryptoProvider>>,
    pub(crate) root_certs: RootCerts,
}

impl fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field(
                "insecure_skip_cert_verification",
                &self.insecure_skip_cert_verification,
            )
            .field(
                "crypto_provider",
                &self.crypto_provider.as_ref().map(|_| ".."),
            )
            .field("root_certs", &self.root_certs)
            .finish_non_exhaustive()
    }
}

impl TlsConfig {
    /// Start from the SDK TLS defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return whether TLS certificate verification is disabled.
    #[must_use]
    pub fn insecure_skip_cert_verification(&self) -> bool {
        self.insecure_skip_cert_verification
    }

    /// Return the explicitly configured rustls crypto provider, if set.
    #[must_use]
    pub fn crypto_provider(&self) -> Option<&Arc<CryptoProvider>> {
        self.crypto_provider.as_ref()
    }

    /// Return the explicitly configured custom rustls root certificate store, if set.
    #[must_use]
    pub fn root_cert_store(&self) -> Option<&Arc<RootCertStore>> {
        match &self.root_certs {
            RootCerts::Custom(store) => Some(store),
            _ => None,
        }
    }

    /// Skip TLS server certificate chain, hostname, and validity checks while still verifying
    /// TLS handshake signatures (insecure).
    ///
    /// Useful for connecting to endpoints with self-signed X.509 v3 certificates or certificates
    /// that do not match the hostname.
    ///
    /// # Warning
    ///
    /// This disables certificate trust verification and should only be used for testing or
    /// development purposes. **Never use this in production.**
    ///
    /// Defaults to `false`.
    pub fn with_insecure_skip_cert_verification(self, skip: bool) -> Self {
        Self {
            insecure_skip_cert_verification: skip,
            ..self
        }
    }

    /// Use a specific rustls crypto provider for SDK TLS connections.
    ///
    /// When not set explicitly on [`TlsConfig`], HTTPS connections resolve a provider in this
    /// order:
    ///
    /// 1. Rustls's process-global default provider ([`CryptoProvider::get_default`], installed via
    ///    [`CryptoProvider::install_default`]), if one has been installed.
    /// 2. Compile-time crate feature fallback: `rustls-aws-lc-rs` (enabled by default), then
    ///    `rustls-ring`.
    /// 3. Otherwise, client initialization returns a [`ValidationError`] for HTTPS endpoints.
    ///
    /// Use this method to override the process-global or feature-default provider for a single
    /// client (for example, to select a custom [`CryptoProvider`] or pick between `aws-lc-rs` and
    /// `ring`).
    pub fn with_crypto_provider(self, provider: impl Into<Arc<CryptoProvider>>) -> Self {
        Self {
            crypto_provider: Some(provider.into()),
            ..self
        }
    }

    /// Use rustls's `aws-lc-rs` crypto provider.
    ///
    /// Requires the `rustls-aws-lc-rs` crate feature.
    #[cfg(feature = "rustls-aws-lc-rs")]
    pub fn with_aws_lc_rs_crypto_provider(self) -> Self {
        self.with_crypto_provider(rustls::crypto::aws_lc_rs::default_provider())
    }

    /// Use rustls's `ring` crypto provider.
    ///
    /// Requires the `rustls-ring` crate feature.
    #[cfg(feature = "rustls-ring")]
    pub fn with_ring_crypto_provider(self) -> Self {
        self.with_crypto_provider(rustls::crypto::ring::default_provider())
    }

    /// Use an explicit rustls [`RootCertStore`] for verifying server certificates.
    ///
    /// Populate the store using the re-exported [`CertificateDer`](crate::types::CertificateDer)
    /// type (`store.add(CertificateDer::from(der_bytes))`).
    ///
    /// Replaces the default OS / `webpki-roots` trust store for this client, allowing verified TLS
    /// against private CAs (or custom combined root stores) without enabling
    /// [`with_insecure_skip_cert_verification`](Self::with_insecure_skip_cert_verification). Works
    /// even when `default-features = false` (neither `rustls-native-roots` nor
    /// `rustls-webpki-roots` is required).
    ///
    /// An empty store fails with [`ValidationError`] in [`Self::validate`] and
    /// [`S2::new`](crate::S2::new).
    pub fn with_root_cert_store(self, store: impl Into<Arc<RootCertStore>>) -> Self {
        Self {
            root_certs: RootCerts::Custom(store.into()),
            ..self
        }
    }

    /// Explicitly use the host operating system's native root certificates.
    ///
    /// Requires the `rustls-native-roots` crate feature.
    #[cfg(feature = "rustls-native-roots")]
    pub fn with_native_roots(self) -> Self {
        Self {
            root_certs: RootCerts::Native,
            ..self
        }
    }

    /// Explicitly use the bundled Mozilla (`webpki-roots`) root certificates.
    ///
    /// Useful when workspace feature unification enables both `rustls-native-roots` and
    /// `rustls-webpki-roots` and you want deterministic bundled roots rather than probing the host
    /// trust store.
    ///
    /// Requires the `rustls-webpki-roots` crate feature.
    #[cfg(feature = "rustls-webpki-roots")]
    pub fn with_webpki_roots(self) -> Self {
        Self {
            root_certs: RootCerts::Webpki,
            ..self
        }
    }

    /// Validate this TLS configuration.
    ///
    /// [`S2::new`](crate::S2::new) calls this automatically before initializing the transport.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if a custom [`RootCertStore`] was configured via
    /// [`with_root_cert_store`](Self::with_root_cert_store) and is empty.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if let RootCerts::Custom(store) = &self.root_certs
            && store.is_empty()
        {
            return Err("TLS root certificate store must not be empty".into());
        }
        Ok(())
    }
}

/// Configuration for [`S2`](crate::S2).
#[derive(Clone)]
#[must_use]
pub struct S2Config {
    pub(crate) access_token: AccessToken,
    pub(crate) endpoints: S2Endpoints,
    pub(crate) http2: Http2Config,
    pub(crate) connection_timeout: Duration,
    pub(crate) request_timeout: Duration,
    pub(crate) retry: RetryConfig,
    pub(crate) timing: TimingConfig,
    pub(crate) compression: Compression,
    pub(crate) user_agent: Cow<'static, str>,
    pub(crate) default_headers: HeaderMap,
    pub(crate) tls: TlsConfig,
}

impl fmt::Debug for S2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S2Config")
            .field("access_token", &self.access_token)
            .field("endpoints", &self.endpoints)
            .field("http2", &self.http2)
            .field("connection_timeout", &self.connection_timeout)
            .field("request_timeout", &self.request_timeout)
            .field("retry", &self.retry)
            .field("timing", &self.timing)
            .field("compression", &self.compression)
            .field("user_agent", &self.user_agent)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

impl S2Config {
    /// Create a new [`S2Config`] with the given access token and default settings.
    pub fn new(access_token: impl Into<String>) -> Self {
        Self {
            access_token: AccessToken::Static(access_token.into().into()),
            endpoints: S2Endpoints::cloud(),
            http2: Http2Config::new(),
            connection_timeout: Duration::from_secs(3),
            request_timeout: Duration::from_secs(5),
            retry: RetryConfig::new(),
            timing: TimingConfig::new(),
            compression: Compression::None,
            user_agent: Cow::Borrowed(DEFAULT_USER_AGENT),
            default_headers: HeaderMap::new(),
            tls: TlsConfig::new(),
        }
    }

    /// Create a new [`S2Config`] from environment variables.
    ///
    /// Reads `S2_ACCESS_TOKEN`, and optionally `S2_ACCOUNT_ENDPOINT` and `S2_BASIN_ENDPOINT`
    /// (empty endpoint variables are treated as unset; if one is set, both must be set).
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `S2_ACCESS_TOKEN` is missing, empty, or invalid, or if the
    /// endpoint variables are incomplete or invalid.
    pub fn from_env() -> Result<Self, ValidationError> {
        Self::from_env_inner(|key| std::env::var(key))
    }

    /// Create a new [`S2Config`] from a custom environment variable lookup function.
    #[cfg(feature = "_hidden")]
    #[doc(hidden)]
    pub fn from_env_with<F>(var: F) -> Result<Self, ValidationError>
    where
        F: FnMut(&str) -> Result<String, VarError>,
    {
        Self::from_env_inner(var)
    }

    fn from_env_inner<F>(mut var: F) -> Result<Self, ValidationError>
    where
        F: FnMut(&str) -> Result<String, VarError>,
    {
        let access_token = match var("S2_ACCESS_TOKEN") {
            Ok(token) => token,
            Err(VarError::NotPresent) => return Err("S2_ACCESS_TOKEN env var not set".into()),
            Err(VarError::NotUnicode(_)) => {
                return Err("S2_ACCESS_TOKEN is not valid unicode".into());
            }
        };
        crate::api::authorization_header(&access_token)?;
        let endpoints = S2Endpoints::from_env_inner(var)?;
        Ok(Self::new(access_token).with_endpoints(endpoints))
    }

    /// Return the configured endpoints.
    #[must_use]
    pub fn endpoints(&self) -> &S2Endpoints {
        &self.endpoints
    }

    /// Return the configured HTTP/2 transport settings.
    pub fn http2(&self) -> Http2Config {
        self.http2
    }

    /// Return the timeout for establishing a connection to the server.
    #[must_use]
    pub fn connection_timeout(&self) -> Duration {
        self.connection_timeout
    }

    /// Return the timeout for requests.
    #[must_use]
    pub fn request_timeout(&self) -> Duration {
        self.request_timeout
    }

    /// Return the retry configuration.
    #[must_use]
    pub fn retry(&self) -> &RetryConfig {
        &self.retry
    }

    /// Return the timing observer configuration.
    #[must_use]
    pub fn timing(&self) -> &TimingConfig {
        &self.timing
    }

    /// Return the compression algorithm for requests and responses.
    #[must_use]
    pub fn compression(&self) -> Compression {
        self.compression
    }

    /// Return the TLS configuration for HTTPS connections.
    #[must_use]
    pub fn tls(&self) -> &TlsConfig {
        &self.tls
    }

    /// Validate this client configuration.
    ///
    /// [`S2::new`](crate::S2::new) calls this automatically before initializing the transport (and
    /// additionally initializes TLS for `https://` endpoints). Calling `validate()` directly lets
    /// callers check parsed configuration eagerly at startup before constructing a client.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError`] if `connection_timeout` or `request_timeout` is zero, the
    /// static access token is empty or contains invalid HTTP header characters, or
    /// [`retry`](Self::retry), [`http2`](Self::http2), or [`tls`](Self::tls) is invalid.
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.validate_and_parse_user_agent()?;
        match &self.access_token {
            AccessToken::Static(access_token) => {
                crate::api::authorization_header(access_token.expose_secret())?;
            }
            #[cfg(feature = "_hidden")]
            AccessToken::Provider(_) => {}
        }
        Ok(())
    }

    pub(crate) fn validate_and_parse_user_agent(&self) -> Result<HeaderValue, ValidationError> {
        if self.connection_timeout.is_zero() {
            return Err("connection_timeout must be greater than zero".into());
        }
        if self.request_timeout.is_zero() {
            return Err("request_timeout must be greater than zero".into());
        }
        for (name, label, replacement) in [
            (
                http::header::CONTENT_ENCODING,
                "Content-Encoding",
                "S2Config::with_compression",
            ),
            (
                s2_common::encryption::S2_ENCRYPTION_KEY_HEADER.clone(),
                "s2-encryption-key",
                "S2Stream::with_encryption_key",
            ),
            (
                s2_api::v1::config::STREAM_CONFIG_HEADER.clone(),
                "s2-stream-config",
                "S2Stream::with_stream_config",
            ),
        ] {
            if self.default_headers.contains_key(&name) {
                return Err(ValidationError::new(format!(
                    "{label} cannot be set in default headers; use {replacement} instead"
                )));
            }
        }
        for name in [
            http::header::CONTENT_TYPE,
            http::header::CONTENT_LENGTH,
            http::header::TRANSFER_ENCODING,
        ] {
            if self.default_headers.contains_key(&name) {
                return Err(ValidationError::new(format!(
                    "{name} cannot be set in default headers; the SDK controls request format and body framing"
                )));
            }
        }
        let user_agent = match &self.user_agent {
            Cow::Borrowed(s) => HeaderValue::from_static(s),
            Cow::Owned(s) => HeaderValue::from_str(s)
                .map_err(|e| ValidationError::new(format!("invalid user agent: {e}")))?,
        };
        self.retry.validate()?;
        self.http2.validate()?;
        self.tls.validate()?;
        Ok(user_agent)
    }

    #[cfg(feature = "_hidden")]
    #[doc(hidden)]
    pub fn with_access_token_provider(self, provider: impl AccessTokenProvider + 'static) -> Self {
        Self {
            access_token: AccessToken::Provider(Arc::new(provider)),
            ..self
        }
    }

    /// Set the S2 endpoints to connect to.
    pub fn with_endpoints(self, endpoints: S2Endpoints) -> Self {
        Self { endpoints, ..self }
    }

    /// Set additional HTTP headers to send with every request.
    ///
    /// These headers apply to account, basin, and stream operations, including
    /// retries and streaming requests. SDK-generated headers, such as
    /// authorization, `Accept-Encoding`, and basin routing, take precedence
    /// over these defaults. Calling this method again replaces the previous
    /// set of default headers.
    ///
    /// Headers are sent to all configured S2 endpoints. Use
    /// [`HeaderValue::set_sensitive`] for values that should be redacted in debug
    /// output. Do not use these defaults for per-request identifiers, since the
    /// same values are reused across requests.
    ///
    /// `default_headers` must not contain `Content-Type`, `Content-Encoding`,
    /// `Content-Length`, `Transfer-Encoding`, `s2-encryption-key`, or
    /// `s2-stream-config`; forbidden headers fail with [`ValidationError`] in
    /// [`S2::new`](crate::S2::new). The SDK controls request format, body
    /// framing, and per-stream data-plane headers. Use [`Self::with_compression`],
    /// [`S2Stream::with_encryption_key`](crate::S2Stream::with_encryption_key),
    /// and [`S2Stream::with_stream_config`](crate::S2Stream::with_stream_config)
    /// instead.
    #[cfg(feature = "_hidden")]
    #[doc(hidden)]
    pub fn with_default_headers(self, default_headers: HeaderMap) -> Self {
        Self {
            default_headers,
            ..self
        }
    }

    /// Override HTTP/2 transport settings for pooled connections.
    ///
    /// Defaults to [`Http2Config::new()`].
    pub fn with_http2(self, http2: Http2Config) -> Self {
        Self { http2, ..self }
    }

    /// Set the timeout for establishing a connection to the server.
    ///
    /// Must be greater than zero; a zero duration fails with [`ValidationError`]
    /// in [`S2::new`](crate::S2::new).
    ///
    /// Defaults to `3s`.
    pub fn with_connection_timeout(self, connection_timeout: Duration) -> Self {
        Self {
            connection_timeout,
            ..self
        }
    }

    /// Set the timeout for requests.
    ///
    /// Must be greater than zero; a zero duration fails with [`ValidationError`]
    /// in [`S2::new`](crate::S2::new).
    ///
    /// Defaults to `5s`.
    pub fn with_request_timeout(self, request_timeout: Duration) -> Self {
        Self {
            request_timeout,
            ..self
        }
    }

    /// Set the retry configuration for requests.
    ///
    /// See [`RetryConfig`] for defaults.
    pub fn with_retry(self, retry: RetryConfig) -> Self {
        Self { retry, ..self }
    }

    /// Set the opt-in timing observer configuration for append and read operations.
    ///
    /// See [`TimingConfig`] for defaults and handle-inheritance behavior.
    pub fn with_timing(self, timing: TimingConfig) -> Self {
        Self { timing, ..self }
    }

    /// Set the compression algorithm for requests and responses.
    ///
    /// `Compression::Gzip` and `Compression::Zstd` are gated behind the `gzip`
    /// (optional) and `zstd` (default) Cargo features on `s2-sdk`.
    ///
    /// Defaults to [`Compression::None`].
    pub fn with_compression(self, compression: Compression) -> Self {
        Self {
            compression,
            ..self
        }
    }

    /// Override TLS settings for HTTPS connections.
    ///
    /// See [`TlsConfig`] for defaults and root-certificate / crypto-provider options.
    pub fn with_tls(self, tls: TlsConfig) -> Self {
        Self { tls, ..self }
    }

    /// Set a custom `User-Agent` header value.
    ///
    /// Invalid HTTP header values fail with [`ValidationError`] in [`S2::new`](crate::S2::new).
    #[doc(hidden)]
    #[cfg(feature = "_hidden")]
    pub fn with_user_agent(self, user_agent: impl Into<String>) -> Self {
        Self {
            user_agent: Cow::Owned(user_agent.into()),
            ..self
        }
    }
}
