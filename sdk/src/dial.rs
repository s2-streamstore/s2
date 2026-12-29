use std::{
    future::Future,
    io,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    pin::{Pin, pin},
    sync::Arc,
    task::Poll,
    time::Duration,
};

use http::{Uri, uri::Scheme};
use tokio::{net::TcpStream, time::Instant};

use crate::{
    AbortOnDropHandle,
    types::{RootCerts, TlsConfig},
};

/// RFC 8305 §5 recommended Connection Attempt Delay between staggered address attempts.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
/// RFC 8305 §5 minimum Connection Attempt Delay floor.
const MIN_ATTEMPT_DELAY: Duration = Duration::from_millis(10);
/// Maximum concurrent in-flight connection attempts; remaining candidates stay queued until a slot
/// frees up so reachable addresses beyond the concurrency cap are never dropped.
const MAX_CONCURRENT_CONNECTS: usize = 32;

#[derive(Debug, thiserror::Error)]
pub(crate) enum DialError {
    #[error("invalid URL: {0}")]
    InvalidUri(&'static str),
    #[error("unsupported scheme {0}")]
    UnsupportedScheme(String),
    #[error("invalid TLS server name")]
    InvalidServerName(#[source] rustls::pki_types::InvalidDnsNameError),
    #[error("dns error")]
    Dns(#[source] io::Error),
    #[error("tcp connect error")]
    TcpConnect(#[source] io::Error),
    #[error("tls handshake error")]
    TlsHandshake(#[source] io::Error),
}

pub(crate) async fn http(uri: Uri, connection_timeout: Duration) -> Result<TcpStream, DialError> {
    let (host, port) = parse_uri_host_port(&uri, &Scheme::HTTP)?;
    dial_host(host, port, connection_timeout, connect_tcp_addr).await
}

pub(crate) fn tls_connector(tls: &TlsConfig) -> io::Result<tokio_rustls::TlsConnector> {
    let client_config = build_tls_client_config(tls)?;
    Ok(tokio_rustls::TlsConnector::from(Arc::new(client_config)))
}

pub(crate) async fn https(
    tls: tokio_rustls::TlsConnector,
    uri: Uri,
    connection_timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, DialError> {
    let (host, port) = parse_uri_host_port(&uri, &Scheme::HTTPS)?;
    let server_name = rustls::pki_types::ServerName::try_from(host)
        .map_err(DialError::InvalidServerName)?
        .to_owned();
    // Race TCP + TLS together so a fast-TCP-accepting peer that stalls in TLS cannot discard a
    // slower healthy HTTPS candidate.
    dial_host(host, port, connection_timeout, move |addr| {
        connect_https_addr(tls.clone(), server_name.clone(), addr)
    })
    .await
}

async fn connect_tcp_addr(addr: SocketAddr) -> Result<TcpStream, DialError> {
    let stream = TcpStream::connect(addr)
        .await
        .inspect_err(|err| tracing::debug!(%addr, %err, "tcp connect attempt failed"))
        .map_err(DialError::TcpConnect)?;
    if let Err(err) = stream.set_nodelay(true) {
        tracing::debug!(%err, "failed to set TCP_NODELAY");
    }
    Ok(stream)
}

async fn connect_https_addr(
    tls: tokio_rustls::TlsConnector,
    server_name: rustls::pki_types::ServerName<'static>,
    addr: SocketAddr,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, DialError> {
    let tcp = connect_tcp_addr(addr).await?;
    let stream = tls
        .connect(server_name, tcp)
        .await
        .inspect_err(|err| tracing::debug!(%addr, %err, "tls handshake attempt failed"))
        .map_err(DialError::TlsHandshake)?;
    // RFC 9113 §3.3 requires HTTP/2 over TLS to be negotiated via ALPN (`h2`). Checking here
    // rejects non-ALPN peers as a definite pre-send connect error instead of letting `h2` send
    // frames onto an incompatible connection.
    if stream.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) {
        return Err(DialError::TlsHandshake(io::Error::other(
            "server did not negotiate HTTP/2 (h2) via ALPN",
        )));
    }
    Ok(stream)
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

fn parse_uri_host_port<'a>(
    uri: &'a Uri,
    expected_scheme: &Scheme,
) -> Result<(&'a str, u16), DialError> {
    let scheme = uri
        .scheme()
        .ok_or(DialError::InvalidUri("scheme is missing"))?;
    if scheme != expected_scheme {
        return Err(DialError::UnsupportedScheme(scheme.as_str().to_owned()));
    }
    let host = uri
        .host()
        .map(strip_ipv6_brackets)
        .filter(|h| !h.is_empty())
        .ok_or(DialError::InvalidUri("host is missing"))?;
    let default_port = if *expected_scheme == Scheme::HTTPS {
        443
    } else {
        80
    };
    let port = uri.port_u16().unwrap_or(default_port);
    Ok((host, port))
}

async fn resolve_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, DialError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let target = (host.to_owned(), port);
    // Abort the blocking resolver task on drop so timed-out or cancelled dials do not leave
    // queued lookups competing on Tokio's blocking pool (already-running OS lookups remain
    // uninterruptible).
    let addrs: Vec<SocketAddr> = AbortOnDropHandle(tokio::task::spawn_blocking(move || {
        target.to_socket_addrs().map(Iterator::collect)
    }))
    .await
    .map_err(io::Error::from)
    .and_then(|res| res)
    .map_err(DialError::Dns)?;
    if addrs.is_empty() {
        return Err(DialError::Dns(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no addresses resolved",
        )));
    }
    Ok(addrs)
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

trait ConnectError: Sized {
    /// Returns `true` when `self` represents a deeper dial-stage failure than `other` (e.g. a TLS
    /// handshake error on a reachable IP should supersede an earlier TCP refusal on another
    /// family).
    fn supersedes(&self, _other: &Self) -> bool {
        false
    }
}

impl ConnectError for DialError {
    fn supersedes(&self, other: &Self) -> bool {
        matches!((self, other), (Self::TlsHandshake(_), Self::TcpConnect(_)))
    }
}

#[cfg(test)]
impl ConnectError for io::Error {}

/// Race connection attempts using RFC 8305 Happy Eyeballs staggering.
///
/// Launches the first interleaved address immediately, caps concurrent in-flight attempts at
/// [`MAX_CONCURRENT_CONNECTS`], advances after `stagger_delay` (or earlier when `in_flight` empties
/// or the most recently launched attempt fails, honoring [`MIN_ATTEMPT_DELAY`] while older attempts
/// remain pending), returns the first established stream, and drops all remaining in-flight
/// attempts.
async fn race_connect<T, E, F, Fut>(
    addrs: Vec<SocketAddr>,
    stagger_delay: Duration,
    mut dial: F,
) -> Result<T, E>
where
    E: ConnectError,
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let mut addrs = interleave_addrs(addrs).into_iter();
    let first_addr = addrs
        .next()
        .expect("race_connect requires at least one address");

    if addrs.len() == 0 {
        return dial(first_addr).await;
    }

    let min_gap = stagger_delay.min(MIN_ATTEMPT_DELAY);
    let mut in_flight: Vec<(usize, Pin<Box<Fut>>)> = Vec::with_capacity(2);
    let mut next_id = 1usize;
    let mut latest_id = 0usize;
    let mut last_started = Instant::now();
    in_flight.push((0, Box::pin(dial(first_addr))));

    let mut best_err: Option<E> = None;
    let mut stagger = pin!(tokio::time::sleep_until(last_started + stagger_delay));

    loop {
        let can_launch = addrs.len() > 0 && in_flight.len() < MAX_CONCURRENT_CONNECTS;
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
                        let earliest = last_started + min_gap;
                        if Instant::now() >= earliest {
                            true
                        } else {
                            stagger.as_mut().reset(earliest);
                            false
                        }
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
                stagger.as_mut().reset(last_started + stagger_delay);
            }
        }
    }
}

/// Pace staggered attempts from the remaining connection timeout budget after DNS resolution.
fn attempt_delay(remaining_timeout: Duration, addr_count: usize) -> Duration {
    (remaining_timeout / addr_count.clamp(1, u32::MAX as usize) as u32)
        .clamp(MIN_ATTEMPT_DELAY, HAPPY_EYEBALLS_DELAY)
}

async fn dial_addrs<T, F, Fut>(
    addrs: Vec<SocketAddr>,
    started: Instant,
    connection_timeout: Duration,
    dial: F,
) -> Result<T, DialError>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, DialError>>,
{
    let remaining = connection_timeout.saturating_sub(started.elapsed());
    let delay = attempt_delay(remaining, addrs.len());
    race_connect(addrs, delay, dial).await
}

async fn dial_host<T, F, Fut>(
    host: &str,
    port: u16,
    connection_timeout: Duration,
    dial: F,
) -> Result<T, DialError>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T, DialError>>,
{
    let started = Instant::now();
    let addrs = resolve_host(host, port).await?;
    dial_addrs(addrs, started, connection_timeout, dial).await
}

fn build_tls_client_config(tls: &TlsConfig) -> io::Result<rustls::ClientConfig> {
    let rustls_crypto_provider = resolve_rustls_crypto_provider(tls.crypto_provider.clone())?;
    let builder = rustls::ClientConfig::builder_with_provider(rustls_crypto_provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?;

    let mut client_config = if tls.insecure_skip_cert_verification {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier {
                rustls_crypto_provider,
            }))
            .with_no_client_auth()
    } else {
        let roots = resolve_root_cert_store(&tls.root_certs)?;
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    client_config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(client_config)
}

fn resolve_root_cert_store(root_certs: &RootCerts) -> io::Result<Arc<rustls::RootCertStore>> {
    match root_certs {
        RootCerts::Custom(store) => {
            if store.is_empty() {
                return Err(io::Error::other(
                    "TLS root certificate store must not be empty",
                ));
            }
            Ok(Arc::clone(store))
        }
        #[cfg(feature = "rustls-native-roots")]
        RootCerts::Native => load_native_root_cert_store(),
        #[cfg(feature = "rustls-webpki-roots")]
        RootCerts::Webpki => Ok(load_webpki_root_cert_store()),
        RootCerts::Default => {
            #[cfg(all(feature = "rustls-native-roots", feature = "rustls-webpki-roots"))]
            {
                match load_native_root_cert_store() {
                    Ok(roots) => Ok(roots),
                    Err(native_err) => {
                        tracing::debug!(
                            err = %native_err,
                            "native root certificates unavailable; falling back to webpki-roots"
                        );
                        Ok(load_webpki_root_cert_store())
                    }
                }
            }
            #[cfg(all(feature = "rustls-native-roots", not(feature = "rustls-webpki-roots")))]
            {
                load_native_root_cert_store()
            }
            #[cfg(all(not(feature = "rustls-native-roots"), feature = "rustls-webpki-roots"))]
            {
                Ok(load_webpki_root_cert_store())
            }
            #[cfg(all(
                not(feature = "rustls-native-roots"),
                not(feature = "rustls-webpki-roots")
            ))]
            {
                Err(io::Error::other(
                    "no TLS root certificates configured; enable the `rustls-native-roots` or \
                     `rustls-webpki-roots` feature on `s2-sdk`, or configure \
                     `TlsConfig::with_root_cert_store(...)`",
                ))
            }
        }
    }
}

#[cfg(feature = "rustls-native-roots")]
fn load_native_root_cert_store() -> io::Result<Arc<rustls::RootCertStore>> {
    let rustls_native_certs::CertificateResult { certs, errors, .. } =
        rustls_native_certs::load_native_certs();
    if !errors.is_empty() {
        tracing::debug!("native root CA certificate loading errors: {errors:?}");
    }

    let mut roots = rustls::RootCertStore::empty();
    let (valid_count, invalid_count) = roots.add_parsable_certificates(certs);
    tracing::debug!(
        "loaded {valid_count} valid and {invalid_count} invalid native root CA certificates"
    );
    if roots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no valid native root CA certificates found ({invalid_count} invalid, errors: \
                 {errors:?})"
            ),
        ));
    }

    Ok(Arc::new(roots))
}

#[cfg(feature = "rustls-webpki-roots")]
fn load_webpki_root_cert_store() -> Arc<rustls::RootCertStore> {
    static ROOTS: std::sync::OnceLock<Arc<rustls::RootCertStore>> = std::sync::OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(roots)
    }))
}

#[cfg(feature = "rustls-aws-lc-rs")]
fn feature_default_rustls_crypto_provider() -> Option<Arc<rustls::crypto::CryptoProvider>> {
    Some(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

#[cfg(all(not(feature = "rustls-aws-lc-rs"), feature = "rustls-ring"))]
fn feature_default_rustls_crypto_provider() -> Option<Arc<rustls::crypto::CryptoProvider>> {
    Some(Arc::new(rustls::crypto::ring::default_provider()))
}

#[cfg(all(not(feature = "rustls-aws-lc-rs"), not(feature = "rustls-ring")))]
fn feature_default_rustls_crypto_provider() -> Option<Arc<rustls::crypto::CryptoProvider>> {
    None
}

fn resolve_rustls_crypto_provider_with(
    explicit: Option<Arc<rustls::crypto::CryptoProvider>>,
    process_default: Option<Arc<rustls::crypto::CryptoProvider>>,
    feature_default: Option<Arc<rustls::crypto::CryptoProvider>>,
) -> io::Result<Arc<rustls::crypto::CryptoProvider>> {
    explicit
        .or(process_default)
        .or(feature_default)
        .ok_or_else(|| {
            io::Error::other(
                "no rustls crypto provider configured; configure \
                 TlsConfig::with_crypto_provider(...) or install a \
                 process-global provider with \
                 s2_sdk::types::CryptoProvider::install_default",
            )
        })
}

fn resolve_rustls_crypto_provider(
    provider: Option<Arc<rustls::crypto::CryptoProvider>>,
) -> io::Result<Arc<rustls::crypto::CryptoProvider>> {
    resolve_rustls_crypto_provider_with(
        provider,
        rustls::crypto::CryptoProvider::get_default().cloned(),
        feature_default_rustls_crypto_provider(),
    )
}

#[derive(Debug)]
struct NoVerifier {
    rustls_crypto_provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.rustls_crypto_provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{Ipv4Addr, Ipv6Addr, SocketAddr},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    use rustls::client::danger::ServerCertVerifier;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    use crate::client::format_error_chain;

    const TEST_TIMEOUT: Duration = Duration::from_secs(3);

    #[cfg(feature = "rustls-aws-lc-rs")]
    fn test_rustls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    #[cfg(all(not(feature = "rustls-aws-lc-rs"), feature = "rustls-ring"))]
    fn test_rustls_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    // Self-signed test root CAs (valid 2020-01-01..2099-01-01) and a server leaf certificate
    // (SAN: IP:127.0.0.1, EKU: serverAuth) signed by TEST_CA_A_CERT_DER.
    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    const TEST_CA_A_CERT_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x3c, 0x30, 0x81, 0xe3, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x10,
        0x00, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x14,
        0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x74, 0x65, 0x73, 0x74,
        0x2d, 0x63, 0x61, 0x5f, 0x61, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31,
        0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30, 0x31,
        0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10,
        0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61, 0x5f,
        0x61, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x5e, 0xf8,
        0x85, 0x30, 0xca, 0xf4, 0x10, 0x9b, 0x0e, 0xb7, 0xd5, 0xf1, 0x44, 0x58, 0x0a, 0xbc, 0xa5,
        0x6b, 0x37, 0xd9, 0x83, 0xed, 0xb0, 0xae, 0xdf, 0xc5, 0xee, 0xcd, 0x29, 0x7c, 0x9b, 0x20,
        0x0c, 0x0d, 0xb3, 0x2a, 0x97, 0x7a, 0xe4, 0x86, 0xb6, 0x37, 0x8b, 0xaf, 0x95, 0xff, 0x7a,
        0xae, 0x6e, 0x1e, 0x02, 0x6a, 0x92, 0x00, 0xd5, 0xf6, 0x33, 0x9e, 0xcf, 0xff, 0xc1, 0xf0,
        0xb9, 0x8d, 0xa3, 0x23, 0x30, 0x21, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01,
        0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f,
        0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x58, 0x4a,
        0x11, 0x6e, 0xf2, 0x6e, 0x92, 0xd8, 0xf7, 0x7c, 0x45, 0x75, 0xcd, 0x2f, 0xde, 0xad, 0x6a,
        0x7f, 0x4b, 0x33, 0xaf, 0x63, 0x02, 0x68, 0x3d, 0x24, 0x41, 0xab, 0xf8, 0x43, 0xe3, 0x84,
        0x02, 0x21, 0x00, 0xe7, 0xf0, 0x02, 0x6e, 0x53, 0x73, 0x42, 0xbd, 0x20, 0x48, 0xf5, 0xb0,
        0x75, 0x12, 0x68, 0xcc, 0x61, 0x07, 0x4c, 0x74, 0x71, 0x33, 0x1e, 0xf4, 0xe8, 0x34, 0x5e,
        0xab, 0x4b, 0x42, 0xff, 0xc1,
    ];

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    const TEST_CA_B_CERT_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x3c, 0x30, 0x81, 0xe3, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x10,
        0x00, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x14,
        0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x74, 0x65, 0x73, 0x74,
        0x2d, 0x63, 0x61, 0x5f, 0x62, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30, 0x31,
        0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30, 0x31,
        0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30, 0x10,
        0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x74, 0x65, 0x73, 0x74, 0x2d, 0x63, 0x61, 0x5f,
        0x62, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
        0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xce, 0x14,
        0x22, 0xd3, 0xc7, 0xc8, 0x91, 0x32, 0xde, 0x8c, 0x8a, 0xfb, 0xa3, 0xce, 0x2a, 0x3e, 0x56,
        0x51, 0xf6, 0x8d, 0x5d, 0x86, 0xd8, 0x79, 0x78, 0x9d, 0x71, 0xd9, 0x7c, 0x8c, 0x3a, 0x6a,
        0x76, 0x6a, 0xe5, 0xd6, 0x0f, 0x7c, 0x1e, 0x16, 0xff, 0x06, 0x95, 0x8f, 0xf0, 0x03, 0xb5,
        0xbd, 0xd3, 0x19, 0xbb, 0xa4, 0x7a, 0xa4, 0xcb, 0x71, 0xe8, 0xa0, 0x2a, 0x94, 0x43, 0x2a,
        0xb2, 0xc6, 0xa3, 0x23, 0x30, 0x21, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01,
        0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f,
        0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x48, 0x00, 0x30, 0x45, 0x02, 0x20, 0x1d, 0xdc,
        0x9d, 0x82, 0xf0, 0x64, 0xd3, 0xa3, 0x27, 0x5a, 0x17, 0x75, 0x46, 0xa6, 0x35, 0xdc, 0xbb,
        0x2b, 0x40, 0xdd, 0x95, 0x95, 0x1d, 0x66, 0xb2, 0xa1, 0x61, 0xaf, 0x86, 0x95, 0x63, 0xf3,
        0x02, 0x21, 0x00, 0xfd, 0xbe, 0xcd, 0xe9, 0x55, 0xe2, 0x94, 0xbd, 0x57, 0x8f, 0x8e, 0x82,
        0x3b, 0xcd, 0x38, 0x2b, 0x29, 0xe8, 0x74, 0x1d, 0x92, 0x6f, 0x7b, 0x36, 0x62, 0x14, 0xbd,
        0x35, 0x84, 0x62, 0xe7, 0x96,
    ];

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    const TEST_SERVER_CERT_DER: &[u8] = &[
        0x30, 0x82, 0x01, 0x5f, 0x30, 0x82, 0x01, 0x06, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02,
        0x10, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30,
        0x14, 0x31, 0x12, 0x30, 0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x74, 0x65, 0x73,
        0x74, 0x2d, 0x63, 0x61, 0x5f, 0x61, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x30, 0x30, 0x31, 0x30,
        0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x18, 0x0f, 0x32, 0x30, 0x39, 0x39, 0x30,
        0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a, 0x30, 0x14, 0x31, 0x12, 0x30,
        0x10, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x09, 0x31, 0x32, 0x37, 0x2e, 0x30, 0x2e, 0x30,
        0x2e, 0x31, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
        0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0xb5,
        0x0b, 0x31, 0xcf, 0xe6, 0x0c, 0x38, 0xf5, 0x88, 0xcd, 0x37, 0x2b, 0xf2, 0x80, 0x6b, 0x4a,
        0xa1, 0x36, 0xe1, 0x58, 0x59, 0x9b, 0xc3, 0xd7, 0xcf, 0x03, 0x24, 0xe7, 0x3b, 0x3e, 0xe8,
        0x15, 0x4f, 0xf6, 0xe1, 0xa9, 0x6a, 0x4d, 0x6a, 0x48, 0xe2, 0xc9, 0x66, 0x75, 0x71, 0xa9,
        0x79, 0x43, 0xc8, 0x06, 0x7d, 0x6c, 0xbe, 0xfe, 0x18, 0xb8, 0x19, 0x6c, 0x8e, 0x65, 0xd3,
        0xa2, 0xd7, 0x27, 0xa3, 0x46, 0x30, 0x44, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01,
        0x01, 0xff, 0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01,
        0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80, 0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04,
        0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01, 0x30, 0x0f,
        0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x08, 0x30, 0x06, 0x87, 0x04, 0x7f, 0x00, 0x00, 0x01,
        0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x03, 0x47, 0x00,
        0x30, 0x44, 0x02, 0x20, 0x60, 0x48, 0x2d, 0x77, 0x9f, 0x3a, 0xf2, 0x32, 0xe9, 0x28, 0xcf,
        0x31, 0xc8, 0x0e, 0x68, 0x13, 0x08, 0xe6, 0xae, 0xf4, 0x46, 0x81, 0x55, 0xa3, 0x32, 0xa3,
        0x1b, 0x8c, 0x6b, 0xde, 0x4d, 0x8a, 0x02, 0x20, 0x3b, 0x8e, 0x57, 0xc8, 0xc9, 0x7e, 0x42,
        0x2d, 0xeb, 0x16, 0x05, 0x2f, 0xcd, 0x74, 0x95, 0x71, 0x2f, 0xff, 0x49, 0x36, 0xb9, 0xd0,
        0x67, 0xb2, 0xf5, 0x7d, 0x39, 0x86, 0x6f, 0x24, 0xfc, 0x49,
    ];

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    const TEST_SERVER_KEY_PKCS8_DER: &[u8] = &[
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20, 0xe7, 0x42, 0xd1, 0x46, 0x2e, 0x6c, 0xea, 0x80, 0xe1,
        0x04, 0x3e, 0x66, 0xf0, 0xd0, 0xea, 0x23, 0x4d, 0x20, 0x0a, 0x38, 0x25, 0x15, 0x4a, 0x46,
        0xba, 0x73, 0x66, 0x6b, 0x8c, 0x7e, 0xc8, 0x89, 0xa1, 0x44, 0x03, 0x42, 0x00, 0x04, 0xb5,
        0x0b, 0x31, 0xcf, 0xe6, 0x0c, 0x38, 0xf5, 0x88, 0xcd, 0x37, 0x2b, 0xf2, 0x80, 0x6b, 0x4a,
        0xa1, 0x36, 0xe1, 0x58, 0x59, 0x9b, 0xc3, 0xd7, 0xcf, 0x03, 0x24, 0xe7, 0x3b, 0x3e, 0xe8,
        0x15, 0x4f, 0xf6, 0xe1, 0xa9, 0x6a, 0x4d, 0x6a, 0x48, 0xe2, 0xc9, 0x66, 0x75, 0x71, 0xa9,
        0x79, 0x43, 0xc8, 0x06, 0x7d, 0x6c, 0xbe, 0xfe, 0x18, 0xb8, 0x19, 0x6c, 0x8e, 0x65, 0xd3,
        0xa2, 0xd7, 0x27,
    ];

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    struct TestTlsPeer {
        alpn: Option<Vec<u8>>,
        server_name: Option<String>,
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    fn test_tls_server_config(
        provider: Arc<rustls::crypto::CryptoProvider>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Arc<rustls::ServerConfig> {
        let cert = rustls::pki_types::CertificateDer::from(TEST_SERVER_CERT_DER.to_vec());
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(TEST_SERVER_KEY_PKCS8_DER.to_vec()),
        );
        let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        server_config.alpn_protocols = alpn_protocols;
        Arc::new(server_config)
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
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

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    fn spawn_test_tls_server(
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> (SocketAddr, std::thread::JoinHandle<Option<TestTlsPeer>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        spawn_test_tls_server_on(listener, provider, vec![b"h2".to_vec()])
    }

    #[test]
    fn parse_uri_host_port_handles_schemes_ports_and_ipv6_literals() {
        assert_eq!(
            parse_uri_host_port(&"http://127.0.0.1:8080/v1".parse().unwrap(), &Scheme::HTTP)
                .unwrap(),
            ("127.0.0.1", 8080)
        );
        assert_eq!(
            parse_uri_host_port(&"http://example.com/v1".parse().unwrap(), &Scheme::HTTP).unwrap(),
            ("example.com", 80)
        );
        assert_eq!(
            parse_uri_host_port(&"https://example.com/v1".parse().unwrap(), &Scheme::HTTPS)
                .unwrap(),
            ("example.com", 443)
        );
        assert_eq!(
            parse_uri_host_port(&"http://[::1]:8080/v1".parse().unwrap(), &Scheme::HTTP).unwrap(),
            ("::1", 8080)
        );
        assert_eq!(
            parse_uri_host_port(&"https://[::1]/v1".parse().unwrap(), &Scheme::HTTPS).unwrap(),
            ("::1", 443)
        );
        assert_eq!(
            parse_uri_host_port(
                &"https://[2001:db8::1]:8443/v1".parse().unwrap(),
                &Scheme::HTTPS
            )
            .unwrap(),
            ("2001:db8::1", 8443)
        );

        assert!(matches!(
            parse_uri_host_port(&"https://example.com".parse().unwrap(), &Scheme::HTTP),
            Err(DialError::UnsupportedScheme(ref s)) if s == "https"
        ));
        assert!(matches!(
            parse_uri_host_port(&"http://example.com".parse().unwrap(), &Scheme::HTTPS),
            Err(DialError::UnsupportedScheme(ref s)) if s == "http"
        ));
        assert!(matches!(
            parse_uri_host_port(&"/relative/path".parse().unwrap(), &Scheme::HTTPS),
            Err(DialError::InvalidUri(_))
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

        // 1. Stalled primary triggers interleaved fallback at HAPPY_EYEBALLS_DELAY (ahead of v6_2)
        //    and synchronously drops the losing attempt once the fallback wins.
        let started = Arc::new(Mutex::new(Vec::<(SocketAddr, Instant)>::new()));
        let v6_dropped = Arc::new(AtomicBool::new(false));
        let t0 = Instant::now();

        struct DropFlag(Arc<AtomicBool>);
        impl Drop for DropFlag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let winner =
            race_connect::<_, io::Error, _, _>(vec![v6_1, v6_2, v4], HAPPY_EYEBALLS_DELAY, {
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
            })
            .await
            .unwrap();

        assert_eq!(winner, v4);
        assert!(
            v6_dropped.load(Ordering::SeqCst),
            "losing IPv6 attempt must be dropped once IPv4 wins"
        );
        assert_eq!(
            *started.lock().unwrap(),
            vec![(v6_1, t0), (v4, t0 + HAPPY_EYEBALLS_DELAY)]
        );

        // 2. Immediate refusal fails over immediately without waiting for the 250ms stagger.
        let t0 = Instant::now();
        let winner = race_connect(vec![v6_1, v4], HAPPY_EYEBALLS_DELAY, |addr| async move {
            if addr.is_ipv6() {
                tokio::time::sleep(Duration::from_millis(1)).await;
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "ipv6 refused",
                ))
            } else {
                tokio::time::sleep(Duration::from_millis(2)).await;
                Ok(addr)
            }
        })
        .await
        .unwrap();
        assert_eq!(winner, v4);
        assert!(t0.elapsed() < Duration::from_millis(20));

        // 3. Slow primary stays alive and wins when fallback fails.
        let winner = race_connect(vec![v6_1, v4], HAPPY_EYEBALLS_DELAY, |addr| async move {
            if addr.is_ipv6() {
                tokio::time::sleep(Duration::from_millis(350)).await;
                Ok(addr)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "ipv4 refused",
                ))
            }
        })
        .await
        .unwrap();
        assert_eq!(winner, v6_1);
    }

    #[tokio::test(start_paused = true)]
    async fn race_connect_returns_first_error_and_caps_concurrency_without_dropping_addrs() {
        let v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, 443));
        let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));

        let err = race_connect::<SocketAddr, io::Error, _, _>(
            vec![v6, v4],
            HAPPY_EYEBALLS_DELAY,
            |addr| async move {
                if addr.is_ipv6() {
                    Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "first failure",
                    ))
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::HostUnreachable,
                        "second failure",
                    ))
                }
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(err.to_string().contains("first failure"));

        // 1. Reachable address beyond MAX_CONCURRENT_CONNECTS is still reached when earlier
        //    addresses fail.
        let addrs: Vec<SocketAddr> = (0..MAX_CONCURRENT_CONNECTS + 8)
            .map(|i| SocketAddr::from((Ipv4Addr::new(10, 0, 0, i as u8), 443)))
            .collect();
        let last_addr = *addrs.last().unwrap();
        let attempted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let winner =
            race_connect::<SocketAddr, io::Error, _, _>(addrs.clone(), HAPPY_EYEBALLS_DELAY, {
                let attempted = attempted.clone();
                move |addr| {
                    attempted.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if addr == last_addr {
                            Ok(addr)
                        } else {
                            Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused"))
                        }
                    }
                }
            })
            .await
            .unwrap();
        assert_eq!(winner, last_addr);
        assert_eq!(
            attempted.load(Ordering::SeqCst),
            MAX_CONCURRENT_CONNECTS + 8
        );

        // 2. Concurrent in-flight attempts never exceed MAX_CONCURRENT_CONNECTS, and freeing a slot
        //    admits the queued 33rd candidate.
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let max_active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        struct ActiveGuard(Arc<std::sync::atomic::AtomicUsize>);
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let first_addr = addrs[0];
        let queued_addr = addrs[MAX_CONCURRENT_CONNECTS];
        let winner = race_connect::<SocketAddr, io::Error, _, _>(addrs, HAPPY_EYEBALLS_DELAY, {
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
                            HAPPY_EYEBALLS_DELAY * (MAX_CONCURRENT_CONNECTS as u32 + 2),
                        )
                        .await;
                        Err(io::Error::new(io::ErrorKind::TimedOut, "slot freed"))
                    } else if addr == queued_addr {
                        Ok(addr)
                    } else {
                        std::future::pending::<()>().await;
                        unreachable!()
                    }
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(winner, queued_addr);
        assert_eq!(max_active.load(Ordering::SeqCst), MAX_CONCURRENT_CONNECTS);
    }

    #[tokio::test(start_paused = true)]
    async fn race_connect_preserves_stagger_on_older_failure_and_min_delay_on_latest_failure() {
        let a = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 1), 443));
        let b = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 443));
        let c = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 3), 443));

        // 1. Older attempt A (0 ms) fails at 251 ms right after B started at 250 ms; C must wait
        //    for B's 250 ms stagger window (500 ms) rather than launching 1 ms after B.
        let started = Arc::new(Mutex::new(Vec::<(SocketAddr, Instant)>::new()));
        let t0 = Instant::now();
        let winner =
            race_connect::<SocketAddr, io::Error, _, _>(vec![a, b, c], HAPPY_EYEBALLS_DELAY, {
                let started = started.clone();
                move |addr| {
                    started.lock().unwrap().push((addr, Instant::now()));
                    async move {
                        if addr == a {
                            tokio::time::sleep(Duration::from_millis(251)).await;
                            Err(io::Error::new(io::ErrorKind::ConnectionRefused, "late A"))
                        } else if addr == b {
                            std::future::pending::<()>().await;
                            unreachable!()
                        } else {
                            Ok(addr)
                        }
                    }
                }
            })
            .await
            .unwrap();
        assert_eq!(winner, c);
        assert_eq!(
            *started.lock().unwrap(),
            vec![
                (a, t0),
                (b, t0 + HAPPY_EYEBALLS_DELAY),
                (c, t0 + HAPPY_EYEBALLS_DELAY * 2),
            ]
        );

        // 2. Latest attempt B (250 ms) fails at 251 ms while older A is stalled; C launches after
        //    MIN_ATTEMPT_DELAY (260 ms), respecting RFC 8305's 10 ms floor without waiting 250 ms.
        let started = Arc::new(Mutex::new(Vec::<(SocketAddr, Instant)>::new()));
        let t0 = Instant::now();
        let winner =
            race_connect::<SocketAddr, io::Error, _, _>(vec![a, b, c], HAPPY_EYEBALLS_DELAY, {
                let started = started.clone();
                move |addr| {
                    started.lock().unwrap().push((addr, Instant::now()));
                    async move {
                        if addr == a {
                            std::future::pending::<()>().await;
                            unreachable!()
                        } else if addr == b {
                            tokio::time::sleep(Duration::from_millis(1)).await;
                            Err(io::Error::new(io::ErrorKind::ConnectionRefused, "fast B"))
                        } else {
                            Ok(addr)
                        }
                    }
                }
            })
            .await
            .unwrap();
        assert_eq!(winner, c);
        assert_eq!(
            *started.lock().unwrap(),
            vec![
                (a, t0),
                (b, t0 + HAPPY_EYEBALLS_DELAY),
                (c, t0 + HAPPY_EYEBALLS_DELAY + MIN_ATTEMPT_DELAY),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn delayed_dns_paces_stagger_from_remaining_timeout() {
        for (timeout_ms, dns_ms, n) in [(500, 200, 3u8), (100, 60, 2), (3000, 1800, 6)] {
            let started = Instant::now();
            let timeout = Duration::from_millis(timeout_ms);
            // Simulate DNS lookup consuming part of `connection_timeout`.
            tokio::time::sleep(Duration::from_millis(dns_ms)).await;

            let addrs: Vec<_> = (1..=n)
                .map(|i| SocketAddr::from((Ipv4Addr::new(10, 0, 0, i), 443)))
                .collect();
            let live = *addrs.last().unwrap();
            let winner = tokio::time::timeout_at(
                started + timeout,
                dial_addrs(addrs, started, timeout, move |addr| async move {
                    if addr != live {
                        std::future::pending::<()>().await;
                    }
                    Ok(addr)
                }),
            )
            .await
            .expect("last candidate must start before overall connection_timeout deadline")
            .unwrap();
            assert_eq!(winner, live);
        }

        // `Duration::MAX` passes `S2Config` validation and must not overflow `Instant` arithmetic.
        let addr = dial_host(
            "127.0.0.1",
            443,
            Duration::MAX,
            |addr| async move { Ok(addr) },
        )
        .await
        .unwrap();
        assert_eq!(addr, SocketAddr::from((Ipv4Addr::LOCALHOST, 443)));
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
            let timeout = Duration::from_millis(timeout_ms);
            let addrs: Vec<_> = (1..=n)
                .map(|i| SocketAddr::from((Ipv4Addr::new(10, 0, 0, i), 443)))
                .collect();
            let live = *addrs.last().unwrap();
            let delay = attempt_delay(timeout, addrs.len());
            let dial = race_connect::<_, io::Error, _, _>(addrs, delay, move |addr| async move {
                if addr != live {
                    std::future::pending::<()>().await;
                }
                Ok(addr)
            });
            assert_eq!(
                tokio::time::timeout(timeout, dial).await.unwrap().unwrap(),
                live
            );
        }
    }

    #[tokio::test]
    async fn race_connect_real_tcp_fails_over_from_closed_port_to_live_listener() {
        // Hold a bound, non-listening socket open so the OS cannot reassign its ephemeral port to
        // `live_listener` or another concurrent test while guaranteeing ECONNREFUSED.
        let closed_socket = tokio::net::TcpSocket::new_v4().unwrap();
        closed_socket
            .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let closed_addr = closed_socket.local_addr().unwrap();

        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { live_listener.accept().await });

        let stream = race_connect(
            vec![closed_addr, live_addr],
            HAPPY_EYEBALLS_DELAY,
            TcpStream::connect,
        )
        .await
        .expect("should fail over to live listener");
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        accept_task.await.unwrap().unwrap();
        drop(closed_socket);
    }

    #[tokio::test]
    async fn dial_http_connects_ipv4_and_ipv6_literals_with_nodelay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            sock.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            sock.write_all(b"pong").await.unwrap();
        });

        let uri: Uri = format!("http://{addr}/v1/streams").parse().unwrap();
        let mut stream = http(uri, TEST_TIMEOUT).await.unwrap();
        assert!(stream.nodelay().unwrap(), "TCP_NODELAY must be enabled");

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
            let stream = http(uri, TEST_TIMEOUT).await.unwrap();
            assert!(stream.peer_addr().unwrap().is_ipv6());
            assert!(stream.nodelay().unwrap(), "TCP_NODELAY must be enabled");
            drop(stream);
            v6_server.await.unwrap();
        }
    }

    #[test]
    fn resolve_rustls_crypto_provider_errors_when_all_sources_missing() {
        let err = resolve_rustls_crypto_provider_with(None, None, None).unwrap_err();
        assert!(
            err.to_string()
                .contains("no rustls crypto provider configured"),
            "unexpected error: {err}"
        );
        assert!(
            crate::types::S2Config::new("test-token")
                .tls()
                .crypto_provider()
                .is_none()
        );
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[test]
    fn resolve_rustls_crypto_provider_precedence_order() {
        let explicit = test_rustls_crypto_provider();
        let process = test_rustls_crypto_provider();
        let feature = test_rustls_crypto_provider();

        // 1. Explicit S2Config provider wins over process default and feature fallback.
        let chosen = resolve_rustls_crypto_provider_with(
            Some(explicit.clone()),
            Some(process.clone()),
            Some(feature.clone()),
        )
        .unwrap();
        assert!(Arc::ptr_eq(&chosen, &explicit));

        // 2. Process-global default wins over compile-time feature fallback.
        let chosen =
            resolve_rustls_crypto_provider_with(None, Some(process.clone()), Some(feature.clone()))
                .unwrap();
        assert!(Arc::ptr_eq(&chosen, &process));

        // 3. Compile-time feature fallback is used when neither explicit nor process default is
        //    set.
        let chosen =
            resolve_rustls_crypto_provider_with(None, None, Some(feature.clone())).unwrap();
        assert!(Arc::ptr_eq(&chosen, &feature));

        // S2Config::new leaves the explicit provider unset so process defaults are honored, while
        // still resolving cleanly via the compile-time feature fallback.
        let config = crate::types::S2Config::new("test-token");
        assert!(config.tls().crypto_provider().is_none());
        assert!(resolve_rustls_crypto_provider(config.tls().crypto_provider().cloned()).is_ok());
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[test]
    fn tls_connector_accepts_explicit_crypto_provider_for_insecure_tls() {
        let tls = TlsConfig::new()
            .with_insecure_skip_cert_verification(true)
            .with_crypto_provider(test_rustls_crypto_provider());
        let cfg = build_tls_client_config(&tls).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec()]);
        assert!(tls_connector(&tls).is_ok());
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[tokio::test]
    async fn dial_https_verifies_custom_root_cert_store_and_rejects_empty() {
        let provider = test_rustls_crypto_provider();

        let empty_tls = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_cert_store(rustls::RootCertStore::empty());
        assert!(empty_tls.validate().is_err());
        let err = tls_connector(&empty_tls).err().unwrap();
        assert!(
            err.to_string().contains("must not be empty"),
            "unexpected error: {err}"
        );

        let mut matching_store = rustls::RootCertStore::empty();
        matching_store
            .add(rustls::pki_types::CertificateDer::from(
                TEST_CA_A_CERT_DER.to_vec(),
            ))
            .unwrap();
        let matching_tls = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_cert_store(matching_store);
        assert!(matching_tls.validate().is_ok());
        assert_eq!(matching_tls.root_cert_store().unwrap().len(), 1);

        let cfg = build_tls_client_config(&matching_tls).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec()]);

        let (addr, server) = spawn_test_tls_server(provider.clone());
        let uri: Uri = format!("https://{addr}").parse().unwrap();
        let connector = tls_connector(&matching_tls).unwrap();
        let io = https(connector, uri, TEST_TIMEOUT)
            .await
            .expect("matching custom root CA should verify server certificate");
        assert_eq!(io.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        assert!(io.get_ref().0.nodelay().unwrap());
        drop(io);
        assert_eq!(server.join().unwrap().unwrap().alpn, Some(b"h2".to_vec()));

        let mut wrong_store = rustls::RootCertStore::empty();
        wrong_store
            .add(rustls::pki_types::CertificateDer::from(
                TEST_CA_B_CERT_DER.to_vec(),
            ))
            .unwrap();
        let wrong_tls = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_cert_store(wrong_store);
        assert!(wrong_tls.validate().is_ok());

        let (addr, server) = spawn_test_tls_server(provider);
        let uri: Uri = format!("https://{addr}").parse().unwrap();
        let connector = tls_connector(&wrong_tls).unwrap();
        let Err(err) = https(connector, uri, TEST_TIMEOUT).await else {
            panic!("unrelated custom root CA must reject server certificate");
        };
        let chain = format_error_chain(&err);
        assert!(
            chain.contains("UnknownIssuer"),
            "expected certificate verification failure, got: {chain}"
        );
        let _ = server.join().unwrap();
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[tokio::test]
    async fn dial_https_alpn_h2_rejects_non_h2_servers_and_supports_ipv6_literal() {
        let provider = test_rustls_crypto_provider();
        let mut store = rustls::RootCertStore::empty();
        store
            .add(rustls::pki_types::CertificateDer::from(
                TEST_CA_A_CERT_DER.to_vec(),
            ))
            .unwrap();
        let tls = TlsConfig::new()
            .with_crypto_provider(provider.clone())
            .with_root_cert_store(store);
        let connector = tls_connector(&tls).unwrap();

        // 1. Server offering only `http/1.1` ALPN fails TLS ALPN negotiation.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (addr, server) =
            spawn_test_tls_server_on(listener, provider.clone(), vec![b"http/1.1".to_vec()]);
        let err = https(
            connector.clone(),
            format!("https://{addr}").parse().unwrap(),
            TEST_TIMEOUT,
        )
        .await
        .expect_err("server advertising only http/1.1 must fail h2 ALPN negotiation");
        assert!(matches!(err, DialError::TlsHandshake(_)), "got: {err}");
        let chain = format_error_chain(&err);
        assert!(chain.contains("NoApplicationProtocol"), "got: {chain}");
        let _ = server.join().unwrap();

        // 2. Server omitting ALPN altogether is rejected rather than sending HTTP/2 frames blindly.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (addr, server) = spawn_test_tls_server_on(listener, provider.clone(), vec![]);
        let err = https(
            connector,
            format!("https://{addr}").parse().unwrap(),
            TEST_TIMEOUT,
        )
        .await
        .expect_err("server omitting ALPN must be rejected");
        assert!(matches!(err, DialError::TlsHandshake(_)), "got: {err}");
        let chain = format_error_chain(&err);
        assert!(chain.contains("ALPN"), "got: {chain}");
        assert_eq!(server.join().unwrap().unwrap().alpn, None);

        // 3. Bracketed IPv6 literal URI negotiates TLS + ALPN h2 over IPv6 loopback.
        if let Ok(v6_listener) = std::net::TcpListener::bind("[::1]:0") {
            let (v6_addr, v6_server) =
                spawn_test_tls_server_on(v6_listener, provider.clone(), vec![b"h2".to_vec()]);
            let insecure_tls = TlsConfig::new()
                .with_crypto_provider(provider)
                .with_insecure_skip_cert_verification(true);
            let connector = tls_connector(&insecure_tls).unwrap();
            let uri: Uri = format!("https://[::1]:{}", v6_addr.port()).parse().unwrap();
            let stream = https(connector, uri, TEST_TIMEOUT)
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

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[tokio::test]
    async fn dial_https_sends_dns_name_as_sni_and_verifies_hostname() {
        let provider = test_rustls_crypto_provider();
        let mut store = rustls::RootCertStore::empty();
        store
            .add(rustls::pki_types::CertificateDer::from(
                TEST_CA_A_CERT_DER.to_vec(),
            ))
            .unwrap();
        let base = TlsConfig::new().with_crypto_provider(provider.clone());
        let insecure = base.clone().with_insecure_skip_cert_verification(true);
        let verified = base.with_root_cert_store(store);

        let (addr, server) = spawn_test_tls_server(provider.clone());
        let uri: Uri = format!("https://localhost:{}", addr.port())
            .parse()
            .unwrap();
        let stream = https(tls_connector(&insecure).unwrap(), uri, TEST_TIMEOUT)
            .await
            .unwrap();
        drop(stream);
        let peer = server.join().unwrap().unwrap();
        assert_eq!(peer.alpn, Some(b"h2".to_vec()));
        assert_eq!(peer.server_name.as_deref(), Some("localhost"));

        let (addr, server) = spawn_test_tls_server(provider);
        let uri: Uri = format!("https://localhost:{}", addr.port())
            .parse()
            .unwrap();
        let err = https(tls_connector(&verified).unwrap(), uri, TEST_TIMEOUT)
            .await
            .unwrap_err();
        let chain = format_error_chain(&err);
        assert!(chain.contains("not valid for name"), "got: {chain}");
        let _ = server.join().unwrap();
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[tokio::test]
    async fn s2_new_executes_https_h2_request_end_to_end() {
        let provider = test_rustls_crypto_provider();
        let server_config = test_tls_server_config(provider.clone(), vec![b"h2".to_vec()]);
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
            let mut h2 = h2::server::handshake(tls).await.unwrap();
            let (req, mut respond) = h2.accept().await.unwrap().unwrap();
            assert_eq!(req.method(), http::Method::GET);
            assert_eq!(req.uri().path(), "/v1/basins");
            let resp = http::Response::builder()
                .status(http::StatusCode::OK)
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(())
                .unwrap();
            let mut send = respond.send_response(resp, false).unwrap();
            send.send_data(
                bytes::Bytes::from_static(br#"{"basins":[],"has_more":false}"#),
                true,
            )
            .unwrap();
            while let Some(Ok(_)) = h2.accept().await {}
        });

        let mut store = rustls::RootCertStore::empty();
        store
            .add(rustls::pki_types::CertificateDer::from(
                TEST_CA_A_CERT_DER.to_vec(),
            ))
            .unwrap();
        let config = crate::S2Config::new("test-token")
            .with_endpoints(crate::S2Endpoints::single(format!("https://{addr}")).unwrap())
            .with_tls(
                TlsConfig::new()
                    .with_crypto_provider(provider)
                    .with_root_cert_store(store),
            );
        let s2 = crate::S2::new(config).unwrap();
        let page = s2
            .list_basins(crate::types::ListBasinsInput::new())
            .await
            .unwrap();
        assert!(page.values.is_empty());
        assert!(!page.has_more);
        s2.close();
        server.await.unwrap();
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[tokio::test]
    async fn dial_https_races_tls_so_hung_tls_peer_cannot_starve_healthy_peer() {
        let provider = test_rustls_crypto_provider();
        let server_config = test_tls_server_config(provider.clone(), vec![b"h2".to_vec()]);
        let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
        let mut store = rustls::RootCertStore::empty();
        store
            .add(rustls::pki_types::CertificateDer::from(
                TEST_CA_A_CERT_DER.to_vec(),
            ))
            .unwrap();
        let tls = tls_connector(
            &TlsConfig::new()
                .with_crypto_provider(provider)
                .with_root_cert_store(store),
        )
        .unwrap();
        let server_name = rustls::pki_types::ServerName::try_from("127.0.0.1")
            .unwrap()
            .to_owned();

        // 1. Primary accepts TCP immediately then hangs in TLS; staggered healthy secondary wins.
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

        let stream = race_connect(vec![hung_addr, healthy_addr], Duration::from_millis(20), {
            let tls = tls.clone();
            let server_name = server_name.clone();
            move |addr| connect_https_addr(tls.clone(), server_name.clone(), addr)
        })
        .await
        .expect("healthy secondary must win when primary stalls in TLS");
        assert_eq!(stream.get_ref().0.peer_addr().unwrap(), healthy_addr);
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        drop(stream);
        healthy_task.await.unwrap();
        hung_task.abort();

        // 2. Slower healthy primary (completes TLS after stagger) is NOT discarded when a secondary
        //    accepts TCP faster at 20 ms and then stalls in TLS.
        let slow_healthy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let slow_healthy_addr = slow_healthy_listener.local_addr().unwrap();
        let slow_healthy_task = tokio::spawn(async move {
            let (tcp, _) = slow_healthy_listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(60)).await;
            let _tls = acceptor.accept(tcp).await.unwrap();
        });

        let hung_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hung_addr = hung_listener.local_addr().unwrap();
        let hung_task = tokio::spawn(async move {
            let (_tcp, _) = hung_listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });

        let stream = race_connect(
            vec![slow_healthy_addr, hung_addr],
            Duration::from_millis(20),
            move |addr| connect_https_addr(tls.clone(), server_name.clone(), addr),
        )
        .await
        .expect("slow healthy primary must survive a fast-TCP / hung-TLS secondary");
        assert_eq!(stream.get_ref().0.peer_addr().unwrap(), slow_healthy_addr);
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        drop(stream);
        slow_healthy_task.await.unwrap();
        hung_task.abort();
    }

    #[cfg(all(
        any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"),
        feature = "rustls-webpki-roots",
    ))]
    #[test]
    fn tls_connector_builds_with_cached_webpki_roots() {
        let tls = TlsConfig::new().with_crypto_provider(test_rustls_crypto_provider());
        assert!(tls_connector(&tls).is_ok());
        assert!(tls_connector(&tls.with_webpki_roots()).is_ok());
        let first = load_webpki_root_cert_store();
        let second = load_webpki_root_cert_store();
        assert!(!first.is_empty());
        assert!(
            Arc::ptr_eq(&first, &second),
            "webpki root store should be cached across calls"
        );
    }

    #[cfg(all(
        any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"),
        feature = "rustls-native-roots",
    ))]
    #[test]
    fn tls_connector_builds_with_native_roots() {
        let tls = TlsConfig::new().with_crypto_provider(test_rustls_crypto_provider());
        match tls_connector(&tls.clone().with_native_roots()) {
            Ok(_) => {
                assert!(tls_connector(&tls).is_ok());
            }
            Err(err) => {
                assert_eq!(
                    err.kind(),
                    io::ErrorKind::NotFound,
                    "unexpected native-roots error: {err}"
                );
                #[cfg(not(feature = "rustls-webpki-roots"))]
                {
                    let default_err = tls_connector(&tls).err().unwrap();
                    assert_eq!(
                        default_err.kind(),
                        io::ErrorKind::NotFound,
                        "unexpected default native-roots error: {default_err}"
                    );
                }
            }
        }
    }

    #[cfg(all(
        any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"),
        not(feature = "rustls-native-roots"),
        not(feature = "rustls-webpki-roots"),
    ))]
    #[test]
    fn tls_connector_errors_without_any_root_store_feature() {
        let tls = TlsConfig::new().with_crypto_provider(test_rustls_crypto_provider());
        let err = tls_connector(&tls).err().unwrap();
        assert!(
            err.to_string()
                .contains("no TLS root certificates configured"),
            "unexpected error: {err}"
        );
    }

    #[cfg(any(feature = "rustls-aws-lc-rs", feature = "rustls-ring"))]
    #[test]
    fn no_verifier_uses_configured_provider_signature_schemes() {
        let provider = test_rustls_crypto_provider();
        let verifier = NoVerifier {
            rustls_crypto_provider: provider.clone(),
        };

        assert_eq!(
            verifier.supported_verify_schemes(),
            provider
                .signature_verification_algorithms
                .supported_schemes()
        );
    }
}
