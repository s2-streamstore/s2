//! Direct TCP and TLS (`h2` ALPN) dialer with RFC 8305 Happy Eyeballs staggered racing.

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
};

use http::{
    Uri,
    uri::{Authority, Scheme},
};
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::Instant,
};
pub use tokio_rustls::{TlsConnector, client::TlsStream};

use crate::{deadline_after, format_error_chain, tls::H2_ALPN};

/// RFC 8305 §5 default Connection Attempt Delay between staggered address attempts.
pub const DEFAULT_HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
/// RFC 8305 §5 absolute minimum Connection Attempt Delay floor (the RFC recommends 100 ms as a
/// conservative default minimum and forbids values below 10 ms).
pub const DEFAULT_MIN_ATTEMPT_DELAY: Duration = Duration::from_millis(10);
/// Default maximum concurrent in-flight connection attempts; remaining candidates stay queued so
/// reachable addresses beyond the concurrency cap are never dropped.
pub const DEFAULT_MAX_CONCURRENT_CONNECTS: usize = 32;

/// TCP keep-alive socket options applied via `socket2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct TcpKeepalive {
    time: Duration,
    interval: Option<Duration>,
    retries: Option<u32>,
}

impl TcpKeepalive {
    /// Create a TCP keep-alive configuration with idle `time`.
    pub fn new(time: Duration) -> Self {
        Self {
            time,
            interval: None,
            retries: None,
        }
    }

    /// Set the interval between keep-alive probes.
    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = Some(interval);
        self
    }

    /// Set the number of unacknowledged probes before dropping the connection.
    pub fn with_retries(mut self, retries: u32) -> Self {
        self.retries = Some(retries);
        self
    }
}

/// Socket options applied to established TCP streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct TcpConfig {
    nodelay: bool,
    keepalive: Option<TcpKeepalive>,
    user_timeout: Option<Duration>,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            nodelay: true,
            keepalive: None,
            user_timeout: None,
        }
    }
}

impl TcpConfig {
    /// Start from the default TCP configuration (`TCP_NODELAY = true`, no keep-alive).
    pub fn new() -> Self {
        Self::default()
    }

    /// Set `TCP_NODELAY`.
    pub fn with_nodelay(mut self, nodelay: bool) -> Self {
        self.nodelay = nodelay;
        self
    }

    /// Configure TCP keep-alive options.
    pub fn with_keepalive(mut self, keepalive: TcpKeepalive) -> Self {
        self.keepalive = Some(keepalive);
        self
    }

    /// Configure Linux `TCP_USER_TIMEOUT` (no-op on non-Linux targets).
    pub fn with_user_timeout(mut self, timeout: Duration) -> Self {
        self.user_timeout = Some(timeout);
        self
    }

    /// Apply configured options to `stream`, logging any socket-option error at `debug` level.
    pub fn apply(&self, stream: &TcpStream) {
        if let Err(err) = stream.set_nodelay(self.nodelay) {
            tracing::debug!(%err, nodelay = self.nodelay, "failed to set TCP_NODELAY");
        }
        #[cfg(target_os = "linux")]
        let needs_sock_ref = self.keepalive.is_some() || self.user_timeout.is_some();
        #[cfg(not(target_os = "linux"))]
        let needs_sock_ref = self.keepalive.is_some();
        if needs_sock_ref {
            let sock = socket2::SockRef::from(stream);
            if let Some(ka) = self.keepalive {
                let mut keepalive = socket2::TcpKeepalive::new().with_time(ka.time);
                #[cfg(any(
                    target_os = "android",
                    target_os = "dragonfly",
                    target_os = "freebsd",
                    target_os = "fuchsia",
                    target_os = "illumos",
                    target_os = "ios",
                    target_os = "visionos",
                    target_os = "linux",
                    target_os = "macos",
                    target_os = "netbsd",
                    target_os = "tvos",
                    target_os = "watchos",
                    target_os = "windows",
                    target_os = "cygwin",
                    all(target_os = "wasi", not(target_env = "p1")),
                ))]
                {
                    if let Some(interval) = ka.interval {
                        keepalive = keepalive.with_interval(interval);
                    }
                    if let Some(retries) = ka.retries {
                        keepalive = keepalive.with_retries(retries);
                    }
                }
                if let Err(err) = sock.set_tcp_keepalive(&keepalive) {
                    tracing::debug!(%err, "failed to set TCP keepalive");
                }
            }
            #[cfg(target_os = "linux")]
            if let Some(user_timeout) = self.user_timeout
                && let Err(err) = sock.set_tcp_user_timeout(Some(user_timeout))
            {
                tracing::debug!(%err, "failed to set TCP_USER_TIMEOUT");
            }
        }
    }
}

/// Configuration for TCP and TLS dialing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct DialConfig {
    tcp: TcpConfig,
    pacing_budget: Duration,
    happy_eyeballs_delay: Duration,
    min_attempt_delay: Duration,
    max_concurrent_connects: usize,
    dns_timeout: Option<Duration>,
    attempt_tcp_timeout: Option<Duration>,
    attempt_tls_timeout: Option<Duration>,
}

impl Default for DialConfig {
    fn default() -> Self {
        Self {
            tcp: TcpConfig::default(),
            pacing_budget: Duration::from_secs(5),
            happy_eyeballs_delay: DEFAULT_HAPPY_EYEBALLS_DELAY,
            min_attempt_delay: DEFAULT_MIN_ATTEMPT_DELAY,
            max_concurrent_connects: DEFAULT_MAX_CONCURRENT_CONNECTS,
            dns_timeout: None,
            attempt_tcp_timeout: None,
            attempt_tls_timeout: None,
        }
    }
}

impl DialConfig {
    /// Start from the default dialer configuration.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set TCP socket options.
    pub fn with_tcp(mut self, tcp: TcpConfig) -> Self {
        self.tcp = tcp;
        self
    }

    /// Set the budget used to pace Happy Eyeballs stagger delays across resolved addresses
    /// (default: `5 s`).
    ///
    /// Elapsed DNS resolution time is subtracted from this budget before computing per-address
    /// stagger spacing. This value is **not** an overall dial timeout; callers remain responsible
    /// for enforcing any outer connection-setup deadline (or combining with
    /// [`with_dns_timeout`](Self::with_dns_timeout),
    /// [`with_attempt_tcp_timeout`](Self::with_attempt_tcp_timeout), and
    /// [`with_attempt_tls_timeout`](Self::with_attempt_tls_timeout)).
    pub fn with_pacing_budget(mut self, budget: Duration) -> Self {
        self.pacing_budget = budget;
        self
    }

    /// Return the configured Happy Eyeballs pacing budget.
    pub fn pacing_budget(&self) -> Duration {
        self.pacing_budget
    }

    /// Set the maximum stagger delay between address candidates (default: `250 ms`).
    pub fn with_happy_eyeballs_delay(mut self, delay: Duration) -> Self {
        self.happy_eyeballs_delay = delay;
        self
    }

    /// Set the minimum spacing floor between attempts while another attempt is still in flight
    /// (default: `10 ms`). When all in-flight attempts have already failed, the next candidate
    /// launches immediately without waiting for this floor.
    pub fn with_min_attempt_delay(mut self, delay: Duration) -> Self {
        self.min_attempt_delay = delay;
        self
    }

    /// Set the maximum concurrent in-flight connection attempts (default: `32`; clamped to at
    /// least `1`; use `1` for sequential per-address dialing).
    pub fn with_max_concurrent_connects(mut self, max: usize) -> Self {
        self.max_concurrent_connects = max.max(1);
        self
    }

    /// Bound DNS resolution performed by [`tcp`], [`tls`], [`http_uri`], and [`https_uri`].
    pub fn with_dns_timeout(mut self, timeout: Duration) -> Self {
        self.dns_timeout = Some(timeout);
        self
    }

    /// Bound each per-address TCP connect attempt.
    pub fn with_attempt_tcp_timeout(mut self, timeout: Duration) -> Self {
        self.attempt_tcp_timeout = Some(timeout);
        self
    }

    /// Bound each per-address TLS handshake attempt.
    pub fn with_attempt_tls_timeout(mut self, timeout: Duration) -> Self {
        self.attempt_tls_timeout = Some(timeout);
        self
    }

    fn effective_min_delay(&self) -> Duration {
        self.min_attempt_delay.min(self.happy_eyeballs_delay)
    }

    fn attempt_delay(&self, remaining_budget: Duration, addr_count: usize) -> Duration {
        let min_delay = self.effective_min_delay();
        (remaining_budget / addr_count.clamp(1, u32::MAX as usize) as u32)
            .clamp(min_delay, self.happy_eyeballs_delay)
    }
}

/// Error returned while parsing a dial target, resolving DNS, connecting TCP, or negotiating TLS
/// and `h2` ALPN.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DialError {
    /// Target URI was missing a required component (such as scheme or host).
    #[error("invalid URI: {0}")]
    InvalidUri(&'static str),
    /// Target URI used a scheme other than the expected one.
    #[error("unsupported scheme {0}")]
    UnsupportedScheme(String),
    /// Host could not be converted into a TLS [`ServerName`].
    #[error("invalid TLS server name")]
    InvalidServerName(#[source] rustls::pki_types::InvalidDnsNameError),
    /// DNS resolution failed or returned no addresses.
    #[error("dns error")]
    Dns(#[source] io::Error),
    /// TCP connection establishment failed.
    #[error("tcp connect error")]
    TcpConnect(#[source] io::Error),
    /// TLS handshake failed.
    #[error("tls handshake error")]
    TlsHandshake(#[source] io::Error),
    /// Peer completed TLS handshake without negotiating HTTP/2 (`h2`) via ALPN.
    #[error("{}", format_alpn_mismatch(.negotiated.as_deref()))]
    AlpnMismatch {
        /// Lossy UTF-8 rendering of the negotiated ALPN protocol, if any.
        negotiated: Option<String>,
    },
}

fn format_alpn_mismatch(negotiated: Option<&str>) -> String {
    match negotiated {
        Some(proto) => format!("server negotiated ALPN `{proto}` instead of `h2`"),
        None => "server did not negotiate HTTP/2 (h2) via ALPN".to_owned(),
    }
}

impl DialError {
    /// Unwrap the underlying [`io::Error`] for DNS, TCP connect, or TLS handshake failures,
    /// returning `Err(self)` for all other variants so callers can fall back without losing the
    /// error.
    pub fn into_io_error(self) -> Result<io::Error, Self> {
        match self {
            Self::Dns(err) | Self::TcpConnect(err) | Self::TlsHandshake(err) => Ok(err),
            other => Err(other),
        }
    }

    /// Returns `true` when `self` represents a deeper dial-stage failure than `other` (e.g. a TLS
    /// handshake or ALPN error on a reachable IP should supersede an earlier TCP refusal on
    /// another family).
    fn supersedes(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (
                Self::TlsHandshake(_) | Self::AlpnMismatch { .. },
                Self::TcpConnect(_)
            )
        )
    }
}

/// Dial a plaintext TCP connection for an `http://` URI.
pub async fn http_uri(uri: &Uri, config: &DialConfig) -> Result<TcpStream, DialError> {
    let (host, port) = parse_uri_host_port(uri, &Scheme::HTTP, 80)?;
    tcp(host, port, config).await
}

/// Dial a TLS + `h2` ALPN connection for an `https://` URI.
///
/// TLS protocol version policy follows `tls`; connectors built with [`crate::tls::TlsConfig`]
/// enforce TLS 1.3 only.
pub async fn https_uri(
    uri: &Uri,
    tls: &TlsConnector,
    config: &DialConfig,
) -> Result<TlsStream<TcpStream>, DialError> {
    let (host, port) = parse_uri_host_port(uri, &Scheme::HTTPS, 443)?;
    self::tls(host, port, tls, config).await
}

/// Resolve `host:port` and dial a TCP connection using RFC 8305 Happy Eyeballs racing.
pub async fn tcp(host: &str, port: u16, config: &DialConfig) -> Result<TcpStream, DialError> {
    let host = strip_ipv6_brackets(host);
    let started = Instant::now();
    let addrs = resolve_host(host, port, config.dns_timeout).await?;
    dial_tcp_addrs(addrs, started, config).await
}

/// Resolve `host:port` and dial a TCP + TLS + `h2` ALPN connection, racing the full TCP + TLS
/// handshake per candidate so a peer that accepts TCP and stalls in TLS cannot starve a healthy
/// candidate.
pub async fn tls(
    host: &str,
    port: u16,
    tls: &TlsConnector,
    config: &DialConfig,
) -> Result<TlsStream<TcpStream>, DialError> {
    let host = strip_ipv6_brackets(host);
    let server_name = ServerName::try_from(host)
        .map_err(DialError::InvalidServerName)?
        .to_owned();
    let started = Instant::now();
    let addrs = resolve_host(host, port, config.dns_timeout).await?;
    dial_tls_addrs(addrs, server_name, tls, started, config).await
}

/// Dial a single pre-resolved TCP [`SocketAddr`] without allocating an address list.
pub async fn tcp_addr(addr: SocketAddr, config: &DialConfig) -> Result<TcpStream, DialError> {
    connect_tcp_addr(addr, config.tcp, config.attempt_tcp_timeout).await
}

/// Dial a single pre-resolved TCP + TLS + `h2` ALPN [`SocketAddr`] without allocating an address
/// list.
pub async fn tls_addr(
    addr: SocketAddr,
    server_name: ServerName<'static>,
    tls: &TlsConnector,
    config: &DialConfig,
) -> Result<TlsStream<TcpStream>, DialError> {
    connect_https_addr(
        tls.clone(),
        server_name,
        addr,
        config.tcp,
        config.attempt_tcp_timeout,
        config.attempt_tls_timeout,
    )
    .await
}

/// Dial a TCP connection across pre-resolved `addrs` using RFC 8305 Happy Eyeballs racing.
pub async fn tcp_addrs(
    addrs: Vec<SocketAddr>,
    config: &DialConfig,
) -> Result<TcpStream, DialError> {
    if addrs.is_empty() {
        return Err(DialError::Dns(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no addresses resolved",
        )));
    }
    dial_tcp_addrs(addrs, Instant::now(), config).await
}

/// Dial a TCP + TLS + `h2` ALPN connection across pre-resolved `addrs` using RFC 8305 Happy
/// Eyeballs racing.
pub async fn tls_addrs(
    addrs: Vec<SocketAddr>,
    server_name: ServerName<'static>,
    tls: &TlsConnector,
    config: &DialConfig,
) -> Result<TlsStream<TcpStream>, DialError> {
    if addrs.is_empty() {
        return Err(DialError::Dns(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no addresses resolved",
        )));
    }
    dial_tls_addrs(addrs, server_name, tls, Instant::now(), config).await
}

async fn dial_tcp_addrs(
    addrs: Vec<SocketAddr>,
    started: Instant,
    config: &DialConfig,
) -> Result<TcpStream, DialError> {
    let tcp_cfg = config.tcp;
    let attempt_tcp_timeout = config.attempt_tcp_timeout;
    dial_addrs(addrs, started, config, move |addr| {
        connect_tcp_addr(addr, tcp_cfg, attempt_tcp_timeout)
    })
    .await
}

async fn dial_tls_addrs(
    addrs: Vec<SocketAddr>,
    server_name: ServerName<'static>,
    tls: &TlsConnector,
    started: Instant,
    config: &DialConfig,
) -> Result<TlsStream<TcpStream>, DialError> {
    let tcp_cfg = config.tcp;
    let attempt_tcp_timeout = config.attempt_tcp_timeout;
    let attempt_tls_timeout = config.attempt_tls_timeout;
    let tls = tls.clone();
    dial_addrs(addrs, started, config, move |addr| {
        connect_https_addr(
            tls.clone(),
            server_name.clone(),
            addr,
            tcp_cfg,
            attempt_tcp_timeout,
            attempt_tls_timeout,
        )
    })
    .await
}

/// Perform a client TLS handshake over an arbitrary stream and verify that ALPN negotiated `h2`
/// (RFC 9113 §3.2).
///
/// Useful for layering TLS + `h2` ALPN over custom stream connectors (such as simulated networks
/// or L4 tunnels). Protocol version enforcement follows `tls` (connectors constructed via
/// [`crate::tls::TlsConfig`] enforce TLS 1.3 only).
pub async fn tls_handshake<IO>(
    io: IO,
    server_name: ServerName<'static>,
    tls: &TlsConnector,
) -> Result<TlsStream<IO>, DialError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let stream = tls
        .connect(server_name, io)
        .await
        .map_err(DialError::TlsHandshake)?;
    verify_h2_alpn(&stream)?;
    Ok(stream)
}

fn verify_h2_alpn<IO>(stream: &TlsStream<IO>) -> Result<(), DialError> {
    let negotiated = stream.get_ref().1.alpn_protocol();
    if negotiated == Some(H2_ALPN) {
        return Ok(());
    }
    Err(DialError::AlpnMismatch {
        negotiated: negotiated.map(|proto| String::from_utf8_lossy(proto).into_owned()),
    })
}

async fn with_attempt_timeout<T>(
    limit: Option<Duration>,
    fut: impl Future<Output = Result<T, DialError>>,
    on_timeout: impl FnOnce() -> DialError,
) -> Result<T, DialError> {
    match limit {
        Some(limit) => tokio::time::timeout(limit, fut)
            .await
            .unwrap_or_else(|_| Err(on_timeout())),
        None => fut.await,
    }
}

async fn connect_tcp_addr(
    addr: SocketAddr,
    tcp_cfg: TcpConfig,
    attempt_timeout: Option<Duration>,
) -> Result<TcpStream, DialError> {
    let connect = async {
        TcpStream::connect(addr)
            .await
            .map_err(DialError::TcpConnect)
    };
    let stream = with_attempt_timeout(attempt_timeout, connect, || {
        DialError::TcpConnect(io::Error::new(
            io::ErrorKind::TimedOut,
            "TCP connect timed out",
        ))
    })
    .await
    .inspect_err(|err| {
        tracing::debug!(%addr, err = %format_error_chain(err), "tcp connect attempt failed");
    })?;
    tcp_cfg.apply(&stream);
    Ok(stream)
}

async fn connect_https_addr(
    tls: TlsConnector,
    server_name: ServerName<'static>,
    addr: SocketAddr,
    tcp_cfg: TcpConfig,
    attempt_tcp_timeout: Option<Duration>,
    attempt_tls_timeout: Option<Duration>,
) -> Result<TlsStream<TcpStream>, DialError> {
    let tcp = connect_tcp_addr(addr, tcp_cfg, attempt_tcp_timeout).await?;
    with_attempt_timeout(
        attempt_tls_timeout,
        tls_handshake(tcp, server_name, &tls),
        || {
            DialError::TlsHandshake(io::Error::new(
                io::ErrorKind::TimedOut,
                "TLS handshake timed out",
            ))
        },
    )
    .await
    .inspect_err(|err| {
        tracing::debug!(%addr, err = %format_error_chain(err), "tls handshake attempt failed");
    })
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// Extract `(host, port)` from an HTTP [`Authority`], stripping IPv6 brackets and falling back to
/// `default_port` when no port is present. Rejects a present but invalid port (such as
/// `example.com:65536`, `example.com:0`, or `example.com:`).
pub fn parse_authority(authority: &Authority, default_port: u16) -> Result<(&str, u16), DialError> {
    let raw_host = authority.host();
    let host = strip_ipv6_brackets(raw_host);
    if host.is_empty() {
        return Err(DialError::InvalidUri("host is missing"));
    }
    let host_port = authority
        .as_str()
        .rsplit_once('@')
        .map_or(authority.as_str(), |(_, hp)| hp);
    let port_suffix = host_port
        .strip_prefix(raw_host)
        .ok_or(DialError::InvalidUri("authority is invalid"))?;
    let port = match port_suffix {
        "" => default_port,
        rest => rest
            .strip_prefix(':')
            .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|&p| p != 0)
            .ok_or(DialError::InvalidUri("port is invalid"))?,
    };
    Ok((host, port))
}

/// Extract `(host, port)` from `uri`, stripping IPv6 brackets and falling back to `default_port`.
fn parse_uri_host_port<'a>(
    uri: &'a Uri,
    expected_scheme: &Scheme,
    default_port: u16,
) -> Result<(&'a str, u16), DialError> {
    let scheme = uri
        .scheme()
        .ok_or(DialError::InvalidUri("scheme is missing"))?;
    if scheme != expected_scheme {
        return Err(DialError::UnsupportedScheme(scheme.as_str().to_owned()));
    }
    let authority = uri
        .authority()
        .ok_or(DialError::InvalidUri("host is missing"))?;
    parse_authority(authority, default_port)
}

async fn resolve_host(
    host: &str,
    port: u16,
    dns_timeout: Option<Duration>,
) -> Result<Vec<SocketAddr>, DialError> {
    let host = strip_ipv6_brackets(host);
    // Avoid spawning onto Tokio's blocking pool for IP literals.
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    let host = host.to_owned();
    resolve_blocking_with(dns_timeout, move || {
        std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
            .map(Iterator::collect::<Vec<_>>)
    })
    .await
}

async fn resolve_blocking_with(
    dns_timeout: Option<Duration>,
    lookup_fn: impl FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
) -> Result<Vec<SocketAddr>, DialError> {
    let lookup = async {
        struct AbortOnDrop(tokio::task::AbortHandle);
        impl Drop for AbortOnDrop {
            fn drop(&mut self) {
                self.0.abort();
            }
        }

        // Use `spawn_blocking` + `AbortOnDrop` instead of `tokio::net::lookup_host` so a timed-out
        // or dropped dial cancels still-queued lookups instead of starving the blocking pool
        // during resolver outages. (An OS `getaddrinfo` call already executing on a worker thread
        // cannot be interrupted.)
        let handle = tokio::task::spawn_blocking(lookup_fn);
        let _abort = AbortOnDrop(handle.abort_handle());
        let addrs = handle
            .await
            .map_err(|err| DialError::Dns(io::Error::other(err)))?
            .map_err(DialError::Dns)?;
        if addrs.is_empty() {
            return Err(DialError::Dns(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "no addresses resolved",
            )));
        }
        Ok(addrs)
    };
    with_attempt_timeout(dns_timeout, lookup, || {
        DialError::Dns(io::Error::new(
            io::ErrorKind::TimedOut,
            "DNS lookup timed out",
        ))
    })
    .await
}

/// Interleave addresses by address family (RFC 8305 §4), starting with the OS-preferred family
/// (`addrs[0]`) and alternating families so dual-stack hosts never exhaust one broken family before
/// trying the other.
fn interleave_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if addrs.len() <= 1 {
        return addrs;
    }
    let first_is_v6 = addrs[0].is_ipv6();
    let (primary, secondary): (Vec<_>, Vec<_>) =
        addrs.into_iter().partition(|a| a.is_ipv6() == first_is_v6);
    if secondary.is_empty() {
        return primary;
    }
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    let mut secondary = secondary.into_iter();
    for addr in primary {
        out.push(addr);
        out.extend(secondary.next());
    }
    out.extend(secondary);
    out
}

async fn next_ready<Fut: Future>(
    in_flight: &mut Vec<(usize, Pin<Box<Fut>>)>,
) -> (usize, Fut::Output) {
    std::future::poll_fn(|cx| {
        for i in 0..in_flight.len() {
            if let Poll::Ready(res) = in_flight[i].1.as_mut().poll(cx) {
                let (id, _) = in_flight.swap_remove(i);
                return Poll::Ready((id, res));
            }
        }
        Poll::Pending
    })
    .await
}

/// Race connection attempts using RFC 8305 Happy Eyeballs staggering.
async fn race_connect<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    stagger_delay: Duration,
    min_attempt_delay: Duration,
    max_concurrent: usize,
    mut dial: F,
) -> Result<T, DialError>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, DialError>>,
{
    let mut addrs = interleave_addrs(addrs).into_iter();
    let first_addr = addrs
        .next()
        .expect("race_connect requires at least one address");

    if addrs.len() == 0 {
        return dial(first_addr).await;
    }

    let min_gap = stagger_delay.min(min_attempt_delay);
    let max_concurrent = max_concurrent.max(1);
    let mut in_flight: Vec<(usize, Pin<Box<Fut>>)> = Vec::with_capacity(2);
    let mut next_id = 1usize;
    let mut latest_id = 0usize;
    let mut last_started = Instant::now();
    in_flight.push((0, Box::pin(dial(first_addr))));

    let mut best_err: Option<DialError> = None;
    let mut stagger = pin!(tokio::time::sleep_until(deadline_after(
        last_started,
        stagger_delay,
    )));

    loop {
        let can_launch = addrs.len() > 0 && in_flight.len() < max_concurrent;
        let launch_now = tokio::select! {
            biased;
            (id, res) = next_ready(&mut in_flight) => match res {
                Ok(conn) => return Ok(conn),
                Err(err) => {
                    match &mut best_err {
                        None => best_err = Some(err),
                        Some(prev) if err.supersedes(prev) => *prev = err,
                        Some(_) => {}
                    }
                    if addrs.len() == 0 {
                        if in_flight.is_empty() {
                            return Err(best_err.expect("at least one connect attempt failed"));
                        }
                        false
                    } else if in_flight.is_empty() {
                        true
                    } else if id == latest_id {
                        let earliest = deadline_after(last_started, min_gap);
                        stagger.as_mut().reset(earliest);
                        Instant::now() >= earliest
                    } else {
                        false
                    }
                }
            },
            () = &mut stagger, if can_launch => true,
        };

        if launch_now && let Some(next_addr) = addrs.next() {
            let id = next_id;
            next_id += 1;
            latest_id = id;
            last_started = Instant::now();
            in_flight.push((id, Box::pin(dial(next_addr))));
            if addrs.len() > 0 {
                stagger
                    .as_mut()
                    .reset(deadline_after(last_started, stagger_delay));
            }
        }
    }
}

async fn dial_addrs<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    started: Instant,
    config: &DialConfig,
    dial: F,
) -> Result<T, DialError>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, DialError>>,
{
    let remaining = config.pacing_budget.saturating_sub(started.elapsed());
    let delay = config.attempt_delay(remaining, addrs.len());
    race_connect(
        addrs,
        delay,
        config.effective_min_delay(),
        config.max_concurrent_connects,
        dial,
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, Ipv6Addr, SocketAddr},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        time::Duration,
    };

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    #[cfg(feature = "rustls-aws-lc-rs")]
    use crate::{
        format_error_chain, test_certs,
        tls::{RootCerts, TlsConfig},
    };

    const TEST_TIMEOUT: Duration = Duration::from_secs(3);

    fn test_config() -> DialConfig {
        DialConfig::new().with_pacing_budget(TEST_TIMEOUT)
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    fn test_provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    struct TestTlsPeer {
        alpn: Option<Vec<u8>>,
        server_name: Option<String>,
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    fn test_tls_server_config(
        provider: Arc<rustls::crypto::CryptoProvider>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Arc<rustls::ServerConfig> {
        let certs = test_certs::get();
        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certs.server_cert()], certs.server_key())
            .unwrap();
        server_config.alpn_protocols = alpn_protocols;
        Arc::new(server_config)
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    fn spawn_test_tls_server_on(
        listener: std::net::TcpListener,
        provider: Arc<rustls::crypto::CryptoProvider>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> (SocketAddr, std::thread::JoinHandle<Option<TestTlsPeer>>) {
        let server_config = test_tls_server_config(provider, alpn_protocols);
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let Ok((mut tcp, _)) = listener.accept() else {
                return None;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
            let mut conn = rustls::ServerConnection::new(server_config).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut tcp).is_err() {
                    return None;
                }
            }
            Some(TestTlsPeer {
                alpn: conn.alpn_protocol().map(ToOwned::to_owned),
                server_name: conn.server_name().map(str::to_owned),
            })
        });
        (addr, handle)
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    fn spawn_test_tls_server(
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> (SocketAddr, std::thread::JoinHandle<Option<TestTlsPeer>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        spawn_test_tls_server_on(listener, provider, vec![b"h2".to_vec()])
    }

    #[test]
    fn parse_uri_host_port_handles_schemes_ports_and_ipv6_literals() {
        assert_eq!(
            parse_uri_host_port(
                &"http://127.0.0.1:8080/v1".parse().unwrap(),
                &Scheme::HTTP,
                80,
            )
            .unwrap(),
            ("127.0.0.1", 8080)
        );
        assert_eq!(
            parse_uri_host_port(&"http://example.com/v1".parse().unwrap(), &Scheme::HTTP, 80)
                .unwrap(),
            ("example.com", 80)
        );
        assert_eq!(
            parse_uri_host_port(
                &"https://example.com/v1".parse().unwrap(),
                &Scheme::HTTPS,
                443,
            )
            .unwrap(),
            ("example.com", 443)
        );
        assert_eq!(
            parse_uri_host_port(&"http://[::1]:8080/v1".parse().unwrap(), &Scheme::HTTP, 80)
                .unwrap(),
            ("::1", 8080)
        );
        assert_eq!(
            parse_uri_host_port(&"https://[::1]/v1".parse().unwrap(), &Scheme::HTTPS, 443).unwrap(),
            ("::1", 443)
        );
        assert_eq!(
            parse_uri_host_port(
                &"https://[2001:db8::1]:8443/v1".parse().unwrap(),
                &Scheme::HTTPS,
                443,
            )
            .unwrap(),
            ("2001:db8::1", 8443)
        );

        assert!(matches!(
            parse_uri_host_port(&"https://example.com".parse().unwrap(), &Scheme::HTTP, 80),
            Err(DialError::UnsupportedScheme(ref s)) if s == "https"
        ));
        assert!(matches!(
            parse_uri_host_port(&"http://example.com".parse().unwrap(), &Scheme::HTTPS, 443),
            Err(DialError::UnsupportedScheme(ref s)) if s == "http"
        ));
        assert!(matches!(
            parse_uri_host_port(&"/relative/path".parse().unwrap(), &Scheme::HTTPS, 443),
            Err(DialError::InvalidUri(_))
        ));
        assert_eq!(
            parse_authority(&"[::1]:8443".parse().unwrap(), 443).unwrap(),
            ("::1", 8443)
        );
        assert_eq!(
            parse_authority(&"example.com".parse().unwrap(), 443).unwrap(),
            ("example.com", 443)
        );
        for bad in [
            "example.com:65536",
            "[::1]:65536",
            "example.com:0",
            "example.com:",
        ] {
            assert!(
                matches!(
                    parse_authority(&bad.parse().unwrap(), 443),
                    Err(DialError::InvalidUri("port is invalid"))
                ),
                "expected invalid port error for {bad:?}"
            );
        }
        assert!(matches!(
            parse_uri_host_port(
                &"https://example.com:65536/v1".parse().unwrap(),
                &Scheme::HTTPS,
                443,
            ),
            Err(DialError::InvalidUri("port is invalid"))
        ));
    }

    #[test]
    fn interleave_addrs_alternates_families_starting_with_preferred() {
        let v4_1 = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 443));
        let v4_2 = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 443));
        let v6_1 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443));
        let v6_2 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 443));
        let v6_3 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3), 443));

        assert!(interleave_addrs(vec![]).is_empty());
        assert_eq!(interleave_addrs(vec![v6_1]), vec![v6_1]);
        assert_eq!(interleave_addrs(vec![v4_1, v4_2]), vec![v4_1, v4_2]);
        assert_eq!(
            interleave_addrs(vec![v6_1, v6_2, v4_1, v4_2]),
            vec![v6_1, v4_1, v6_2, v4_2]
        );
        assert_eq!(
            interleave_addrs(vec![v6_1, v6_2, v6_3, v4_1]),
            vec![v6_1, v4_1, v6_2, v6_3]
        );
        assert_eq!(
            interleave_addrs(vec![v4_1, v4_2, v6_1]),
            vec![v4_1, v6_1, v4_2]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_connect_stagger_failover_interleaving_and_cancellation() {
        let v6_1 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 443));
        let v6_2 = SocketAddr::from((Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 443));
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));

        let started = Arc::new(Mutex::new(Vec::<(SocketAddr, Instant)>::new()));
        let v6_dropped = Arc::new(AtomicBool::new(false));
        let t0 = Instant::now();

        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let tcp_err = |kind, msg: &str| DialError::TcpConnect(io::Error::new(kind, msg));

        let winner = race_connect(
            vec![v6_1, v6_2, v4],
            DEFAULT_HAPPY_EYEBALLS_DELAY,
            DEFAULT_MIN_ATTEMPT_DELAY,
            DEFAULT_MAX_CONCURRENT_CONNECTS,
            {
                let started = started.clone();
                let v6_dropped = v6_dropped.clone();
                move |addr| {
                    started.lock().unwrap().push((addr, Instant::now()));
                    let v6_dropped = v6_dropped.clone();
                    async move {
                        if addr.is_ipv6() {
                            let _drop_guard = DropFlag(v6_dropped);
                            std::future::pending::<()>().await;
                            unreachable!()
                        } else {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            Ok(addr)
                        }
                    }
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(winner, v4);
        assert!(v6_dropped.load(Ordering::SeqCst));
        assert_eq!(
            *started.lock().unwrap(),
            vec![(v6_1, t0), (v4, t0 + DEFAULT_HAPPY_EYEBALLS_DELAY)]
        );

        // Immediate refusal fails over immediately without waiting for the 250ms stagger.
        let t0 = Instant::now();
        let winner = race_connect(
            vec![v6_1, v4],
            DEFAULT_HAPPY_EYEBALLS_DELAY,
            DEFAULT_MIN_ATTEMPT_DELAY,
            DEFAULT_MAX_CONCURRENT_CONNECTS,
            |addr| async move {
                if addr.is_ipv6() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    Err(tcp_err(io::ErrorKind::ConnectionRefused, "ipv6 refused"))
                } else {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    Ok(addr)
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, v4);
        assert_eq!(t0.elapsed(), Duration::from_millis(3));

        // Slow primary stays alive and wins when fallback fails.
        let t0 = Instant::now();
        let winner = race_connect(
            vec![v6_1, v4],
            DEFAULT_HAPPY_EYEBALLS_DELAY,
            DEFAULT_MIN_ATTEMPT_DELAY,
            DEFAULT_MAX_CONCURRENT_CONNECTS,
            |addr| async move {
                if addr.is_ipv6() {
                    tokio::time::sleep(Duration::from_millis(350)).await;
                    Ok(addr)
                } else {
                    Err(tcp_err(io::ErrorKind::ConnectionRefused, "ipv4 refused"))
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, v6_1);
        assert_eq!(t0.elapsed(), Duration::from_millis(350));
    }

    #[tokio::test(start_paused = true)]
    async fn race_connect_returns_first_error_and_caps_concurrency_without_dropping_addrs() {
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));

        let err = race_connect::<SocketAddr, _, _>(
            vec![v6, v4],
            DEFAULT_HAPPY_EYEBALLS_DELAY,
            DEFAULT_MIN_ATTEMPT_DELAY,
            DEFAULT_MAX_CONCURRENT_CONNECTS,
            |addr| async move {
                if addr.is_ipv6() {
                    Err(DialError::TcpConnect(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "first failure",
                    )))
                } else {
                    Err(DialError::TcpConnect(io::Error::new(
                        io::ErrorKind::HostUnreachable,
                        "second failure",
                    )))
                }
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DialError::TcpConnect(ref io_err) if io_err.kind() == io::ErrorKind::ConnectionRefused && io_err.to_string().contains("first failure")),
            "got: {err:?}"
        );

        let addrs: Vec<SocketAddr> = (0..DEFAULT_MAX_CONCURRENT_CONNECTS + 8)
            .map(|i| SocketAddr::from((Ipv4Addr::new(10, 0, 0, i as u8), 443)))
            .collect();
        let last_addr = *addrs.last().unwrap();
        let attempted = Arc::new(AtomicUsize::new(0));
        let winner = race_connect(
            addrs.clone(),
            DEFAULT_HAPPY_EYEBALLS_DELAY,
            DEFAULT_MIN_ATTEMPT_DELAY,
            DEFAULT_MAX_CONCURRENT_CONNECTS,
            {
                let attempted = attempted.clone();
                move |addr| {
                    attempted.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if addr == last_addr {
                            Ok(addr)
                        } else {
                            Err(DialError::TcpConnect(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "refused",
                            )))
                        }
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, last_addr);
        assert_eq!(
            attempted.load(Ordering::SeqCst),
            DEFAULT_MAX_CONCURRENT_CONNECTS + 8
        );

        let active = Arc::new(AtomicUsize::new(0));
        let max_active = Arc::new(AtomicUsize::new(0));
        struct ActiveGuard(Arc<AtomicUsize>);
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let first_addr = addrs[0];
        let queued_addr = addrs[DEFAULT_MAX_CONCURRENT_CONNECTS];
        let winner = race_connect(
            addrs,
            DEFAULT_HAPPY_EYEBALLS_DELAY,
            DEFAULT_MIN_ATTEMPT_DELAY,
            DEFAULT_MAX_CONCURRENT_CONNECTS,
            {
                let active = active.clone();
                let max_active = max_active.clone();
                move |addr| {
                    let active = active.clone();
                    let max_active = max_active.clone();
                    async move {
                        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                        max_active.fetch_max(cur, Ordering::SeqCst);
                        let _guard = ActiveGuard(active);
                        if addr == first_addr {
                            tokio::time::sleep(
                                DEFAULT_HAPPY_EYEBALLS_DELAY
                                    * (DEFAULT_MAX_CONCURRENT_CONNECTS as u32 + 2),
                            )
                            .await;
                            Err(DialError::TcpConnect(io::Error::new(
                                io::ErrorKind::TimedOut,
                                "slot freed",
                            )))
                        } else if addr == queued_addr {
                            Ok(addr)
                        } else {
                            std::future::pending::<()>().await;
                            unreachable!()
                        }
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, queued_addr);
        assert_eq!(
            max_active.load(Ordering::SeqCst),
            DEFAULT_MAX_CONCURRENT_CONNECTS
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_connect_preserves_stagger_on_older_failure_and_min_delay_on_latest_failure() {
        let a = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 443));
        let b = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 443));
        let c = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 3), 443));

        let started = Arc::new(Mutex::new(Vec::<(SocketAddr, Instant)>::new()));
        let t0 = Instant::now();
        let winner = race_connect(
            vec![a, b, c],
            DEFAULT_HAPPY_EYEBALLS_DELAY,
            DEFAULT_MIN_ATTEMPT_DELAY,
            DEFAULT_MAX_CONCURRENT_CONNECTS,
            {
                let started = started.clone();
                move |addr| {
                    started.lock().unwrap().push((addr, Instant::now()));
                    async move {
                        if addr == a {
                            tokio::time::sleep(Duration::from_millis(251)).await;
                            Err(DialError::TcpConnect(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "late A",
                            )))
                        } else if addr == b {
                            std::future::pending::<()>().await;
                            unreachable!()
                        } else {
                            Ok(addr)
                        }
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, c);
        assert_eq!(
            *started.lock().unwrap(),
            vec![
                (a, t0),
                (b, t0 + DEFAULT_HAPPY_EYEBALLS_DELAY),
                (c, t0 + DEFAULT_HAPPY_EYEBALLS_DELAY * 2),
            ]
        );

        let started = Arc::new(Mutex::new(Vec::<(SocketAddr, Instant)>::new()));
        let t0 = Instant::now();
        let winner = race_connect(
            vec![a, b, c],
            DEFAULT_HAPPY_EYEBALLS_DELAY,
            DEFAULT_MIN_ATTEMPT_DELAY,
            DEFAULT_MAX_CONCURRENT_CONNECTS,
            {
                let started = started.clone();
                move |addr| {
                    started.lock().unwrap().push((addr, Instant::now()));
                    async move {
                        if addr == a {
                            std::future::pending::<()>().await;
                            unreachable!()
                        } else if addr == b {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                            Err(DialError::TcpConnect(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "fast B",
                            )))
                        } else {
                            Ok(addr)
                        }
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, c);
        assert_eq!(
            *started.lock().unwrap(),
            vec![
                (a, t0),
                (b, t0 + DEFAULT_HAPPY_EYEBALLS_DELAY),
                (
                    c,
                    t0 + DEFAULT_HAPPY_EYEBALLS_DELAY + DEFAULT_MIN_ATTEMPT_DELAY
                ),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn last_address_is_tried_within_short_connection_timeouts() {
        for (timeout_ms, n) in [
            (200, 2u8),
            (250, 2),
            (700, 4),
            (3000, 4),
            (3000, 13),
            (3000, 32),
        ] {
            let started = Instant::now();
            let timeout = Duration::from_millis(timeout_ms);
            let cfg = DialConfig::new().with_pacing_budget(timeout);
            let addrs: Vec<_> = (1..=n)
                .map(|i| SocketAddr::from((Ipv4Addr::new(10, 0, 0, i), 443)))
                .collect();
            let live = *addrs.last().unwrap();
            let winner = tokio::time::timeout_at(
                started + timeout,
                dial_addrs(addrs, started, &cfg, move |addr| async move {
                    if addr != live {
                        std::future::pending::<()>().await;
                    }
                    Ok(addr)
                }),
            )
            .await
            .expect("last candidate must start within connection timeout")
            .unwrap();
            assert_eq!(winner, live);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_dns_paces_stagger_from_remaining_timeout() {
        for (timeout_ms, dns_ms, n) in [(500, 200, 3u8), (100, 60, 2), (3000, 1800, 6)] {
            let started = Instant::now();
            let timeout = Duration::from_millis(timeout_ms);
            let cfg = DialConfig::new().with_pacing_budget(timeout);
            tokio::time::sleep(Duration::from_millis(dns_ms)).await;

            let addrs: Vec<_> = (1..=n)
                .map(|i| SocketAddr::from((Ipv4Addr::new(10, 0, 0, i), 443)))
                .collect();
            let live = *addrs.last().unwrap();
            let winner = tokio::time::timeout_at(
                started + timeout,
                dial_addrs(addrs, started, &cfg, move |addr| async move {
                    if addr != live {
                        std::future::pending::<()>().await;
                    }
                    Ok(addr)
                }),
            )
            .await
            .expect("last candidate must start before overall budget expires")
            .unwrap();
            assert_eq!(winner, live);
        }

        // `Duration::MAX` pacing budget and stagger delay must not overflow `Instant` arithmetic
        // even when racing multiple addresses.
        let cfg = DialConfig::new()
            .with_pacing_budget(Duration::MAX)
            .with_happy_eyeballs_delay(Duration::MAX)
            .with_min_attempt_delay(Duration::MAX);
        let a = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 443));
        let b = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 443));
        let addr = dial_addrs(vec![a, b], Instant::now(), &cfg, move |addr| async move {
            if addr == a {
                Err(DialError::TcpConnect(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "refused",
                )))
            } else {
                Ok(addr)
            }
        })
        .await
        .unwrap();
        assert_eq!(addr, b);
    }

    #[tokio::test]
    async fn dial_http_connects_ipv4_and_ipv6_literals_with_tcp_options() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            sock.write_all(b"pong").await.unwrap();
        });

        let cfg = DialConfig::new().with_pacing_budget(TEST_TIMEOUT).with_tcp(
            TcpConfig::new()
                .with_nodelay(true)
                .with_keepalive(
                    TcpKeepalive::new(Duration::from_secs(15))
                        .with_interval(Duration::from_secs(15))
                        .with_retries(3),
                )
                .with_user_timeout(Duration::from_secs(30)),
        );
        let uri: Uri = format!("http://{addr}/v1/streams").parse().unwrap();
        let mut stream = http_uri(&uri, &cfg).await.unwrap();
        assert!(stream.nodelay().unwrap(), "TCP_NODELAY must be enabled");
        assert!(
            socket2::SockRef::from(&stream).keepalive().unwrap(),
            "TCP keepalive must be enabled"
        );
        TcpConfig::new().with_nodelay(false).apply(&stream);
        assert!(
            !stream.nodelay().unwrap(),
            "TcpConfig::apply with nodelay=false must disable TCP_NODELAY"
        );

        stream.write_all(b"ping").await.unwrap();
        let mut resp = [0u8; 4];
        stream.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong");
        server.await.unwrap();

        if let Ok(v6_listener) = tokio::net::TcpListener::bind("[::1]:0").await {
            let v6_addr = v6_listener.local_addr().unwrap();
            let v6_server = tokio::spawn(async move {
                let (_sock, _) = v6_listener.accept().await.unwrap();
            });
            let uri: Uri = format!("http://[::1]:{}/v1/streams", v6_addr.port())
                .parse()
                .unwrap();
            let stream = http_uri(&uri, &test_config()).await.unwrap();
            assert!(stream.peer_addr().unwrap().is_ipv6());
            assert!(stream.nodelay().unwrap(), "TCP_NODELAY must be enabled");
            drop(stream);
            v6_server.await.unwrap();
        }
    }

    #[test]
    fn dns_timeout_bounds_blocked_lookup_and_cancels_queued_tasks() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // Occupy the single blocking thread so DNS lookups queue behind it.
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = started_tx.send(());
                let _ = release_rx.recv();
            });
            started_rx.await.unwrap();

            // IP literals bypass the blocking pool even while it is saturated.
            let ip_addrs = resolve_host("127.0.0.1", 8080, Some(Duration::from_millis(20)))
                .await
                .unwrap();
            assert_eq!(ip_addrs, vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 8080))]);

            // Queued lookup closure must time out and be cancelled before ever running once the
            // blocking thread frees up.
            let queued_ran = Arc::new(AtomicBool::new(false));
            let queued_ran_clone = Arc::clone(&queued_ran);
            let err = resolve_blocking_with(Some(Duration::from_millis(20)), move || {
                queued_ran_clone.store(true, Ordering::SeqCst);
                Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 80))])
            })
            .await
            .unwrap_err();
            assert!(
                matches!(err, DialError::Dns(ref io_err) if io_err.kind() == io::ErrorKind::TimedOut),
                "expected DNS timeout, got: {err:?}"
            );

            // End-to-end `tcp` with a hostname also honors `dns_timeout`.
            let cfg = DialConfig::new().with_dns_timeout(Duration::from_millis(20));
            let err = tcp("localhost", 80, &cfg).await.unwrap_err();
            assert!(
                matches!(err, DialError::Dns(ref io_err) if io_err.kind() == io::ErrorKind::TimedOut),
                "expected DNS timeout, got: {err:?}"
            );

            // Release the blocker and run a fresh blocking task so any uncancelled queued task
            // would have executed ahead of it.
            let _ = release_tx.send(());
            blocker.await.unwrap();
            tokio::time::timeout(
                Duration::from_secs(1),
                tokio::task::spawn_blocking(|| 42usize),
            )
            .await
            .expect("blocking pool should be unblocked promptly after timed-out DNS aborts")
            .unwrap();
            assert!(
                !queued_ran.load(Ordering::SeqCst),
                "timed-out queued DNS blocking task must be cancelled before executing"
            );
        });
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn attempt_tcp_timeout_bounds_stalled_connect() {
        // Fill a `listen(1)` socket's accept queue without calling `accept()` so subsequent
        // connects stall in TCP handshake until `attempt_tcp_timeout` fires.
        let listener = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .unwrap();
        listener
            .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
            .unwrap();
        listener.listen(1).unwrap();
        let addr = listener.local_addr().unwrap().as_socket().unwrap();

        let mut fillers = Vec::new();
        for _ in 0..8 {
            match tokio::time::timeout(Duration::from_millis(20), TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => fillers.push(stream),
                _ => break,
            }
        }

        let cfg = DialConfig::new().with_attempt_tcp_timeout(Duration::from_millis(30));
        let err = tcp_addr(addr, &cfg)
            .await
            .expect_err("stalled TCP connect must hit attempt_tcp_timeout");
        assert!(
            matches!(err, DialError::TcpConnect(ref io_err) if io_err.kind() == io::ErrorKind::TimedOut),
            "expected TCP connect timeout, got: {err:?}"
        );
        drop(fillers);
        drop(listener);
    }

    #[tokio::test]
    async fn tcp_addrs_fails_over_from_closed_port_to_live_listener() {
        let closed_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));

        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { live_listener.accept().await });

        let stream = tcp_addrs(vec![closed_addr, live_addr], &test_config())
            .await
            .expect("should fail over to live listener");
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        accept_task.await.unwrap().unwrap();

        // Single-address `tcp_addr` connects without allocating a Vec and `into_io_error` unwraps.
        let err = tcp_addr(closed_addr, &test_config()).await.unwrap_err();
        assert_eq!(
            err.into_io_error().map(|e| e.kind()).ok(),
            Some(io::ErrorKind::ConnectionRefused)
        );
        let non_io = DialError::InvalidUri("missing host");
        assert!(matches!(
            non_io.into_io_error(),
            Err(DialError::InvalidUri("missing host"))
        ));
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[tokio::test]
    async fn dial_https_verifies_custom_root_cert_store_and_rejects_empty() {
        let provider = test_provider();

        let empty_tls = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_certs(RootCerts::Custom(Arc::new(rustls::RootCertStore::empty())));
        let err = empty_tls.build_connector().err().unwrap();
        assert!(err.to_string().contains("must not be empty"));

        let mut matching_store = rustls::RootCertStore::empty();
        matching_store.add(test_certs::get().ca_a_cert()).unwrap();
        let connector = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_certs(RootCerts::Custom(Arc::new(matching_store)))
            .build_connector()
            .unwrap();

        let (addr, server) = spawn_test_tls_server(provider.clone());
        let uri: Uri = format!("https://{addr}").parse().unwrap();
        let io = https_uri(&uri, &connector, &test_config())
            .await
            .expect("matching custom root CA should verify server certificate");
        assert_eq!(io.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        assert!(io.get_ref().0.nodelay().unwrap());
        drop(io);
        assert_eq!(server.join().unwrap().unwrap().alpn, Some(b"h2".to_vec()));

        let mut wrong_store = rustls::RootCertStore::empty();
        wrong_store.add(test_certs::get().ca_b_cert()).unwrap();
        let wrong_connector = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_certs(RootCerts::Custom(Arc::new(wrong_store)))
            .build_connector()
            .unwrap();

        let (addr, server) = spawn_test_tls_server(provider);
        let uri: Uri = format!("https://{addr}").parse().unwrap();
        let err = https_uri(&uri, &wrong_connector, &test_config())
            .await
            .expect_err("unrelated custom root CA must reject server certificate");
        let chain = format_error_chain(&err);
        assert!(chain.contains("UnknownIssuer"), "got: {chain}");
        let _ = server.join().unwrap();
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[tokio::test]
    async fn dial_https_rejects_non_h2_and_missing_alpn() {
        let provider = test_provider();
        let mut store = rustls::RootCertStore::empty();
        store.add(test_certs::get().ca_a_cert()).unwrap();
        let connector = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_certs(RootCerts::Custom(Arc::new(store)))
            .build_connector()
            .unwrap();

        // Server offering only `http/1.1` ALPN fails TLS ALPN negotiation.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (addr, server) =
            spawn_test_tls_server_on(listener, provider.clone(), vec![b"http/1.1".to_vec()]);
        let err = https_uri(
            &format!("https://{addr}").parse().unwrap(),
            &connector,
            &test_config(),
        )
        .await
        .expect_err("server advertising only http/1.1 must fail h2 ALPN negotiation");
        assert!(matches!(err, DialError::TlsHandshake(_)), "got: {err}");
        let chain = format_error_chain(&err);
        assert!(chain.contains("NoApplicationProtocol"), "got: {chain}");
        let _ = server.join().unwrap();

        // Server omitting ALPN altogether returns `DialError::AlpnMismatch`.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (addr, server) = spawn_test_tls_server_on(listener, provider, vec![]);
        let err = https_uri(
            &format!("https://{addr}").parse().unwrap(),
            &connector,
            &test_config(),
        )
        .await
        .expect_err("server omitting ALPN must be rejected");
        assert!(
            matches!(err, DialError::AlpnMismatch { negotiated: None }),
            "got: {err}"
        );
        assert_eq!(
            err.to_string(),
            "server did not negotiate HTTP/2 (h2) via ALPN"
        );
        assert_eq!(server.join().unwrap().unwrap().alpn, None);
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[tokio::test]
    async fn tls_handshake_negotiates_tls13_h2_over_custom_stream() {
        let provider = test_provider();
        let mut store = rustls::RootCertStore::empty();
        store.add(test_certs::get().ca_a_cert()).unwrap();
        let connector = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_certs(RootCerts::Custom(Arc::new(store)))
            .build_connector()
            .unwrap();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor =
            tokio_rustls::TlsAcceptor::from(test_tls_server_config(provider, vec![b"h2".to_vec()]));
        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await.unwrap() });
        let server_name = ServerName::try_from("127.0.0.1").unwrap().to_owned();
        let tls_stream = tls_handshake(client_io, server_name, &connector)
            .await
            .unwrap();
        assert_eq!(
            tls_stream.get_ref().1.alpn_protocol(),
            Some(b"h2".as_slice())
        );
        assert_eq!(
            tls_stream.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        let server_tls = server_task.await.unwrap();
        assert_eq!(
            server_tls.get_ref().1.alpn_protocol(),
            Some(b"h2".as_slice())
        );
        drop((tls_stream, server_tls));
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[tokio::test]
    async fn dial_https_connects_ipv6_literal() {
        let provider = test_provider();
        if let Ok(v6_listener) = std::net::TcpListener::bind("[::1]:0") {
            let (v6_addr, v6_server) =
                spawn_test_tls_server_on(v6_listener, provider.clone(), vec![b"h2".to_vec()]);
            let insecure_connector = TlsConfig::new()
                .with_crypto_provider(provider)
                .with_insecure_skip_cert_verification(true)
                .build_connector()
                .unwrap();
            let uri: Uri = format!("https://[::1]:{}", v6_addr.port()).parse().unwrap();
            let stream = https_uri(&uri, &insecure_connector, &test_config())
                .await
                .expect("bracketed IPv6 HTTPS dial should succeed");
            assert!(stream.get_ref().0.peer_addr().unwrap().is_ipv6());
            assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            drop(stream);
            assert_eq!(
                v6_server.join().unwrap().unwrap().alpn,
                Some(b"h2".to_vec())
            );
        }
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[tokio::test]
    async fn dial_https_sends_dns_name_as_sni_and_verifies_hostname() {
        let provider = test_provider();
        let mut store = rustls::RootCertStore::empty();
        store.add(test_certs::get().ca_a_cert()).unwrap();
        let insecure = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_insecure_skip_cert_verification(true)
            .build_connector()
            .unwrap();
        let verified = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_certs(RootCerts::Custom(Arc::new(store)))
            .build_connector()
            .unwrap();

        let (addr, server) = spawn_test_tls_server(provider.clone());
        let uri: Uri = format!("https://localhost:{}", addr.port())
            .parse()
            .unwrap();
        let stream = https_uri(&uri, &insecure, &test_config()).await.unwrap();
        drop(stream);
        let peer = server.join().unwrap().unwrap();
        assert_eq!(peer.alpn, Some(b"h2".to_vec()));
        assert_eq!(peer.server_name.as_deref(), Some("localhost"));

        let (addr, server) = spawn_test_tls_server(provider);
        let uri: Uri = format!("https://localhost:{}", addr.port())
            .parse()
            .unwrap();
        let err = https_uri(&uri, &verified, &test_config())
            .await
            .unwrap_err();
        let chain = format_error_chain(&err);
        assert!(chain.contains("not valid for name"), "got: {chain}");
        let _ = server.join().unwrap();
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[tokio::test]
    async fn dial_https_races_tls_and_enforces_attempt_tls_timeout() {
        let provider = test_provider();
        let server_config = test_tls_server_config(provider.clone(), vec![b"h2".to_vec()]);
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        let mut store = rustls::RootCertStore::empty();
        store.add(test_certs::get().ca_a_cert()).unwrap();
        let connector = TlsConfig::new()
            .with_crypto_provider(provider)
            .with_root_certs(RootCerts::Custom(Arc::new(store)))
            .build_connector()
            .unwrap();
        let server_name = ServerName::try_from("127.0.0.1").unwrap().to_owned();

        // 1. Primary accepts TCP then hangs in TLS; staggered healthy secondary wins.
        let hung_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hung_addr = hung_listener.local_addr().unwrap();
        let hung_task = tokio::spawn(async move {
            let (_tcp, _) = hung_listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        let healthy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy_addr = healthy_listener.local_addr().unwrap();
        let healthy_task = tokio::spawn({
            let acceptor = acceptor.clone();
            async move {
                let (tcp, _) = healthy_listener.accept().await.unwrap();
                let _tls = acceptor.accept(tcp).await.unwrap();
            }
        });

        let cfg = DialConfig::new()
            .with_pacing_budget(TEST_TIMEOUT)
            .with_happy_eyeballs_delay(Duration::from_millis(20));
        let stream = tls_addrs(
            vec![hung_addr, healthy_addr],
            server_name.clone(),
            &connector,
            &cfg,
        )
        .await
        .expect("healthy secondary must win when primary stalls in TLS");
        assert_eq!(stream.get_ref().0.peer_addr().unwrap(), healthy_addr);
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        drop(stream);
        healthy_task.await.unwrap();
        hung_task.abort();

        // 2. Per-attempt TLS timeout bounds a stalled single peer.
        let stalled_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled_addr = stalled_listener.local_addr().unwrap();
        let stalled_task = tokio::spawn(async move {
            let (mut tcp, _) = stalled_listener.accept().await.unwrap();
            let _ = tcp.read_to_end(&mut Vec::new()).await;
        });
        let timeout_cfg = DialConfig::new()
            .with_pacing_budget(TEST_TIMEOUT)
            .with_attempt_tls_timeout(Duration::from_millis(50));
        let err = tls_addrs(vec![stalled_addr], server_name, &connector, &timeout_cfg)
            .await
            .expect_err("stalled TLS handshake must hit attempt_tls_timeout");
        assert!(
            matches!(err, DialError::TlsHandshake(ref io_err) if io_err.kind() == io::ErrorKind::TimedOut),
            "got: {err:?}"
        );
        tokio::time::timeout(Duration::from_secs(1), stalled_task)
            .await
            .expect("timed-out TLS handshake must close its socket")
            .unwrap();
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[tokio::test]
    async fn tls_addrs_prefers_deeper_tls_and_alpn_errors_over_tcp_refusal() {
        let provider = test_provider();
        let mut wrong_store = rustls::RootCertStore::empty();
        wrong_store.add(test_certs::get().ca_b_cert()).unwrap();
        let wrong_ca_connector = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_certs(RootCerts::Custom(Arc::new(wrong_store)))
            .build_connector()
            .unwrap();

        let mut matching_store = rustls::RootCertStore::empty();
        matching_store.add(test_certs::get().ca_a_cert()).unwrap();
        let matching_connector = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_certs(RootCerts::Custom(Arc::new(matching_store)))
            .build_connector()
            .unwrap();

        let server_name = ServerName::try_from("127.0.0.1").unwrap().to_owned();
        let closed_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));

        // Candidate 1: immediate TCP refusal; candidate 2: TLS cert verification fails -> returns
        // the deeper `TlsHandshake` error instead of `TcpConnect`.
        let (tls_addr, server) = spawn_test_tls_server(provider.clone());
        let err = tls_addrs(
            vec![closed_addr, tls_addr],
            server_name.clone(),
            &wrong_ca_connector,
            &test_config(),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DialError::TlsHandshake(_)), "got: {err:?}");
        let _ = server.join().unwrap();

        // Candidate 1: immediate TCP refusal; candidate 2: omits ALPN -> returns `AlpnMismatch`.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (no_alpn_addr, server) = spawn_test_tls_server_on(listener, provider, vec![]);
        let err = tls_addrs(
            vec![closed_addr, no_alpn_addr],
            server_name,
            &matching_connector,
            &test_config(),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, DialError::AlpnMismatch { negotiated: None }),
            "got: {err:?}"
        );
        let _ = server.join().unwrap();
    }
}
