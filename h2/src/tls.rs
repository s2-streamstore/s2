//! TLS 1.3 configuration helpers for HTTP/2 (`h2` ALPN) clients.

use std::{fmt, io, sync::Arc};

use rustls::{
    DigitallySignedStruct, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, ServerName, UnixTime},
};

/// ALPN protocol identifier for HTTP/2 over TLS (RFC 9113 §3.2).
pub const H2_ALPN: &[u8] = b"h2";

/// Trust store selection for [`TlsConfig`].
#[derive(Clone, Default)]
#[non_exhaustive]
pub enum RootCerts {
    /// Use enabled crate features: try OS native roots first when `rustls-native-roots` is
    /// enabled, falling back to `webpki-roots` if both root features are enabled.
    #[default]
    Default,
    /// Load root certificates from the host OS trust store on each call.
    #[cfg(feature = "rustls-native-roots")]
    Native,
    /// Use the bundled Mozilla (`webpki-roots`) root certificates (cached process-wide).
    #[cfg(feature = "rustls-webpki-roots")]
    Webpki,
    /// Use a caller-supplied [`RootCertStore`]. Must be non-empty.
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

/// Error returned when constructing a TLS client configuration or connector.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TlsError {
    /// No explicit, process-global, or feature-default rustls [`CryptoProvider`] is available.
    #[error(
        "no rustls crypto provider configured; pass a CryptoProvider via \
         TlsConfig::with_crypto_provider, install a process-global default with \
         rustls::crypto::CryptoProvider::install_default, or enable the `rustls-aws-lc-rs` feature"
    )]
    NoCryptoProvider,
    /// No root-store feature is enabled and no custom [`RootCertStore`] was supplied.
    #[error(
        "no TLS root certificates configured; enable `rustls-native-roots` or \
         `rustls-webpki-roots`, or supply a custom RootCertStore"
    )]
    NoRootCerts,
    /// Caller supplied an empty [`RootCertStore`].
    #[error("TLS root certificate store must not be empty")]
    EmptyRootCertStore,
    /// Loading root certificates from the host OS trust store failed or yielded no valid CAs.
    #[error("failed to load native root certificates")]
    NativeRootCerts(#[source] io::Error),
    /// Rustls rejected the TLS configuration.
    #[error("rustls configuration error")]
    Rustls(#[from] rustls::Error),
}

/// Builder for a TLS 1.3 `rustls::ClientConfig` configured for HTTP/2 (`alpn_protocols = ["h2"]`).
#[derive(Clone, Default)]
#[must_use]
pub struct TlsConfig {
    crypto_provider: Option<Arc<CryptoProvider>>,
    root_certs: RootCerts,
    insecure_skip_cert_verification: bool,
}

impl fmt::Debug for TlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsConfig")
            .field(
                "crypto_provider",
                &self.crypto_provider.as_ref().map(|_| ".."),
            )
            .field("root_certs", &self.root_certs)
            .field(
                "insecure_skip_cert_verification",
                &self.insecure_skip_cert_verification,
            )
            .finish()
    }
}

impl TlsConfig {
    /// Create a default configuration using verified TLS 1.3.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set an explicit rustls [`CryptoProvider`].
    ///
    /// When omitted, `build_client_config` falls back to rustls's process-global default
    /// ([`CryptoProvider::get_default`]) and then the `rustls-aws-lc-rs` crate feature when
    /// enabled.
    pub fn with_crypto_provider(mut self, provider: impl Into<Arc<CryptoProvider>>) -> Self {
        self.crypto_provider = Some(provider.into());
        self
    }

    /// Select the root certificate trust store (default: [`RootCerts::Default`]).
    pub fn with_root_certs(mut self, root_certs: RootCerts) -> Self {
        self.root_certs = root_certs;
        self
    }

    /// Disable server certificate chain, hostname, and validity checks while still verifying TLS
    /// handshake signatures (default: `false`).
    ///
    /// Intended only for testing and development; do not use in production. Handshake signature
    /// verification still requires a certificate supported by rustls's signature verifier (modern
    /// X.509 v3 keys).
    pub fn with_insecure_skip_cert_verification(mut self, skip: bool) -> Self {
        self.insecure_skip_cert_verification = skip;
        self
    }

    /// Build a TLS 1.3 [`rustls::ClientConfig`] with `alpn_protocols = [b"h2"]`.
    pub fn build_client_config(&self) -> Result<rustls::ClientConfig, TlsError> {
        let provider = resolve_crypto_provider(self.crypto_provider.clone())?;

        let builder = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?;

        let client_config = if self.insecure_skip_cert_verification {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier::new(&provider)))
                .with_no_client_auth()
        } else {
            let roots = resolve_root_cert_store(&self.root_certs)?;
            builder.with_root_certificates(roots).with_no_client_auth()
        };

        Ok(with_h2_alpn(client_config))
    }

    /// Build a TLS 1.3 [`tokio_rustls::TlsConnector`] configured for HTTP/2 (`h2` ALPN).
    pub fn build_connector(&self) -> Result<tokio_rustls::TlsConnector, TlsError> {
        Ok(tokio_rustls::TlsConnector::from(Arc::new(
            self.build_client_config()?,
        )))
    }
}

/// Return whether `config` advertises the HTTP/2 (`h2`) ALPN protocol.
pub fn has_h2_alpn(config: &rustls::ClientConfig) -> bool {
    config.alpn_protocols.iter().any(|proto| proto == H2_ALPN)
}

/// Return `config` with `alpn_protocols` set strictly to `[b"h2"]`.
pub fn with_h2_alpn(mut config: rustls::ClientConfig) -> rustls::ClientConfig {
    config.alpn_protocols = vec![H2_ALPN.to_vec()];
    config
}

#[derive(Debug)]
struct InsecureCertVerifier {
    supported_algs: WebPkiSupportedAlgorithms,
}

impl InsecureCertVerifier {
    fn new(provider: &CryptoProvider) -> Self {
        Self {
            supported_algs: provider.signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported_algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported_algs.supported_schemes()
    }
}

fn resolve_crypto_provider(
    explicit: Option<Arc<CryptoProvider>>,
) -> Result<Arc<CryptoProvider>, TlsError> {
    resolve_crypto_provider_with(
        explicit,
        CryptoProvider::get_default().cloned(),
        feature_default_crypto_provider(),
    )
}

fn resolve_crypto_provider_with(
    explicit: Option<Arc<CryptoProvider>>,
    process_default: Option<Arc<CryptoProvider>>,
    feature_default: Option<Arc<CryptoProvider>>,
) -> Result<Arc<CryptoProvider>, TlsError> {
    explicit
        .or(process_default)
        .or(feature_default)
        .ok_or(TlsError::NoCryptoProvider)
}

#[cfg(feature = "rustls-aws-lc-rs")]
fn feature_default_crypto_provider() -> Option<Arc<CryptoProvider>> {
    Some(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

#[cfg(not(feature = "rustls-aws-lc-rs"))]
fn feature_default_crypto_provider() -> Option<Arc<CryptoProvider>> {
    None
}

fn resolve_root_cert_store(root_certs: &RootCerts) -> Result<Arc<RootCertStore>, TlsError> {
    match root_certs {
        RootCerts::Custom(store) => {
            if store.is_empty() {
                return Err(TlsError::EmptyRootCertStore);
            }
            Ok(Arc::clone(store))
        }
        #[cfg(feature = "rustls-native-roots")]
        RootCerts::Native => load_native_root_certs(),
        #[cfg(feature = "rustls-webpki-roots")]
        RootCerts::Webpki => Ok(webpki_root_certs()),
        RootCerts::Default => {
            #[cfg(all(feature = "rustls-native-roots", feature = "rustls-webpki-roots"))]
            {
                match load_native_root_certs() {
                    Ok(roots) => Ok(roots),
                    Err(native_err) => {
                        tracing::debug!(
                            err = %native_err,
                            "native root certificates unavailable; falling back to webpki-roots"
                        );
                        Ok(webpki_root_certs())
                    }
                }
            }
            #[cfg(all(feature = "rustls-native-roots", not(feature = "rustls-webpki-roots")))]
            {
                load_native_root_certs()
            }
            #[cfg(all(not(feature = "rustls-native-roots"), feature = "rustls-webpki-roots"))]
            {
                Ok(webpki_root_certs())
            }
            #[cfg(all(
                not(feature = "rustls-native-roots"),
                not(feature = "rustls-webpki-roots")
            ))]
            {
                Err(TlsError::NoRootCerts)
            }
        }
    }
}

#[cfg(feature = "rustls-native-roots")]
fn load_native_root_certs() -> Result<Arc<RootCertStore>, TlsError> {
    let rustls_native_certs::CertificateResult { certs, errors, .. } =
        rustls_native_certs::load_native_certs();
    if !errors.is_empty() {
        tracing::debug!("native root CA certificate loading errors: {errors:?}");
    }

    let mut roots = RootCertStore::empty();
    let (valid_count, invalid_count) = roots.add_parsable_certificates(certs);
    tracing::debug!(
        "loaded {valid_count} valid and {invalid_count} invalid native root CA certificates"
    );
    if roots.is_empty() {
        return Err(TlsError::NativeRootCerts(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "no valid native root CA certificates found ({invalid_count} invalid, errors: \
                 {errors:?})"
            ),
        )));
    }

    Ok(Arc::new(roots))
}

#[cfg(feature = "rustls-webpki-roots")]
fn webpki_root_certs() -> Arc<RootCertStore> {
    static ROOTS: std::sync::OnceLock<Arc<RootCertStore>> = std::sync::OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Arc::new(roots)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "rustls-aws-lc-rs")]
    fn test_provider() -> Arc<CryptoProvider> {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }

    #[cfg(not(feature = "rustls-aws-lc-rs"))]
    #[test]
    fn build_connector_errors_when_no_crypto_provider_is_configured() {
        assert!(matches!(
            TlsConfig::new().build_connector(),
            Err(TlsError::NoCryptoProvider)
        ));
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[test]
    fn crypto_provider_resolution_precedence() {
        let explicit = test_provider();
        let process = test_provider();
        let feature = test_provider();

        let chosen = resolve_crypto_provider_with(
            Some(Arc::clone(&explicit)),
            Some(Arc::clone(&process)),
            Some(Arc::clone(&feature)),
        )
        .unwrap();
        assert!(Arc::ptr_eq(&chosen, &explicit));

        let chosen = resolve_crypto_provider_with(
            None,
            Some(Arc::clone(&process)),
            Some(Arc::clone(&feature)),
        )
        .unwrap();
        assert!(Arc::ptr_eq(&chosen, &process));

        let chosen = resolve_crypto_provider_with(None, None, Some(Arc::clone(&feature))).unwrap();
        assert!(Arc::ptr_eq(&chosen, &feature));

        assert!(matches!(
            resolve_crypto_provider_with(None, None, None),
            Err(TlsError::NoCryptoProvider)
        ));
    }

    #[test]
    fn tls_error_chain_does_not_duplicate_source() {
        let err =
            TlsError::NativeRootCerts(io::Error::new(io::ErrorKind::NotFound, "missing ca bundle"));
        let chain = crate::format_error_chain(&err);
        assert_eq!(
            chain,
            "failed to load native root certificates: missing ca bundle"
        );
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[tokio::test]
    async fn tls_config_rejects_tls12_server_hello() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Synthesize a minimal TLS 1.2 ServerHello (without TLS 1.3 supported_versions extension)
        // and verify that a `TlsConfig`-built connector rejects the downgrade.
        let connector = TlsConfig::new()
            .with_crypto_provider(test_provider())
            .with_insecure_skip_cert_verification(true)
            .build_connector()
            .unwrap();
        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut client_hello = [0u8; 512];
            let _ = server_io.read(&mut client_hello).await;
            let mut body = Vec::with_capacity(38);
            body.extend_from_slice(&[0x03, 0x03]);
            body.extend_from_slice(&[0x11; 32]);
            body.push(0x00); // session_id len
            body.extend_from_slice(&[0xc0, 0x2f]); // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            body.push(0x00); // compression
            let mut hs = vec![0x02, 0x00, 0x00, body.len() as u8];
            hs.extend_from_slice(&body);
            let mut record = vec![0x16, 0x03, 0x03, 0x00, hs.len() as u8];
            record.extend_from_slice(&hs);
            let _ = server_io.write_all(&record).await;
            let _ = server_io.flush().await;
            let _ = server_io.read(&mut client_hello).await;
        });

        let server_name = ServerName::try_from("127.0.0.1").unwrap().to_owned();
        let err = crate::dial::tls_handshake(client_io, server_name, &connector)
            .await
            .expect_err("TLS 1.3-only TlsConfig must reject a TLS 1.2 ServerHello");
        assert!(
            matches!(err, crate::dial::DialError::TlsHandshake(_)),
            "got: {err:?}"
        );
        let _ = server_task.await;
    }

    #[cfg(all(feature = "rustls-aws-lc-rs", feature = "rustls-native-roots"))]
    #[test]
    fn native_root_certs_matches_default_when_only_native_or_falls_back_to_webpki() {
        let provider = test_provider();
        let native_res = TlsConfig::new()
            .with_crypto_provider(Arc::clone(&provider))
            .with_root_certs(RootCerts::Native)
            .build_connector();
        let default_res = TlsConfig::new()
            .with_crypto_provider(provider)
            .build_connector();
        match native_res {
            Ok(_) => assert!(default_res.is_ok()),
            Err(TlsError::NativeRootCerts(io_err)) => {
                assert_eq!(io_err.kind(), io::ErrorKind::NotFound);
                #[cfg(feature = "rustls-webpki-roots")]
                assert!(
                    default_res.is_ok(),
                    "Default must fall back to webpki-roots when native roots are unavailable"
                );
                #[cfg(not(feature = "rustls-webpki-roots"))]
                assert!(matches!(
                    default_res,
                    Err(TlsError::NativeRootCerts(ref e)) if e.kind() == io::ErrorKind::NotFound
                ));
            }
            Err(other) => panic!("unexpected native roots error: {other:?}"),
        }
    }

    #[cfg(feature = "rustls-aws-lc-rs")]
    #[tokio::test]
    async fn insecure_verifier_rejects_mismatched_handshake_signature() {
        let provider = test_provider();
        // Pair CA_B's certificate with SERVER's unrelated private key so the server's TLS
        // `CertificateVerify` signature does not verify under the presented certificate.
        let certs = crate::test_certs::get();
        let wrong_cert = certs.ca_b_cert();
        let key = certs.server_key();
        let signing_key = provider.key_provider.load_private_key(key).unwrap();
        let mismatched = Arc::new(rustls::sign::CertifiedKey::new(
            vec![wrong_cert],
            signing_key,
        ));

        #[derive(Debug)]
        struct FixedCert(Arc<rustls::sign::CertifiedKey>);
        impl rustls::server::ResolvesServerCert for FixedCert {
            fn resolve(
                &self,
                _client_hello: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }
        }

        let mut server_config = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(FixedCert(mismatched)));
        server_config.alpn_protocols = vec![H2_ALPN.to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        let connector = TlsConfig::new()
            .with_crypto_provider(provider)
            .with_insecure_skip_cert_verification(true)
            .build_connector()
            .unwrap();
        let server_name = ServerName::try_from("127.0.0.1").unwrap().to_owned();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move { acceptor.accept(server_io).await });
        let err = crate::dial::tls_handshake(client_io, server_name, &connector)
            .await
            .expect_err("insecure verifier must still reject invalid handshake signatures");
        assert!(matches!(err, crate::dial::DialError::TlsHandshake(_)));
        let chain = crate::format_error_chain(&err);
        assert!(
            chain.contains("BadSignature"),
            "expected signature verification failure, got: {chain}"
        );
        let _ = server_task.await;
    }

    #[cfg(all(feature = "rustls-aws-lc-rs", feature = "rustls-webpki-roots"))]
    #[test]
    fn webpki_root_certs_builds_connector() {
        let tls = TlsConfig::new()
            .with_crypto_provider(test_provider())
            .with_root_certs(RootCerts::Webpki);
        let cfg = tls.build_client_config().unwrap();
        assert!(has_h2_alpn(&cfg));
        assert!(tls.build_connector().is_ok());
    }

    #[cfg(all(
        feature = "rustls-aws-lc-rs",
        not(feature = "rustls-native-roots"),
        not(feature = "rustls-webpki-roots"),
    ))]
    #[test]
    fn missing_root_features_return_no_root_certs_error() {
        let tls = TlsConfig::new().with_crypto_provider(test_provider());
        assert!(matches!(
            tls.build_connector().err().unwrap(),
            TlsError::NoRootCerts
        ));
    }
}
