use std::sync::OnceLock;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

/// Test PKI generated once per test binary: two independent self-signed root CAs (`ca_a` and
/// `ca_b`) and a server leaf certificate (`SAN: IP:127.0.0.1`, `EKU: serverAuth`) signed by `ca_a`.
pub(crate) struct TestCerts {
    ca_a_der: Vec<u8>,
    ca_b_der: Vec<u8>,
    server_cert_der: Vec<u8>,
    server_key_pkcs8_der: Vec<u8>,
}

impl TestCerts {
    pub(crate) fn ca_a_cert(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.ca_a_der.clone())
    }

    pub(crate) fn ca_b_cert(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.ca_b_der.clone())
    }

    pub(crate) fn server_cert(&self) -> CertificateDer<'static> {
        CertificateDer::from(self.server_cert_der.clone())
    }

    pub(crate) fn server_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.server_key_pkcs8_der.clone()))
    }
}

pub(crate) fn get() -> &'static TestCerts {
    static CERTS: OnceLock<TestCerts> = OnceLock::new();
    CERTS.get_or_init(|| {
        let mut ca_a_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_a_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_a_params.distinguished_name = DistinguishedName::new();
        ca_a_params
            .distinguished_name
            .push(DnType::CommonName, "test-ca-a");
        let ca_a_key = KeyPair::generate().unwrap();
        let ca_a = ca_a_params.self_signed(&ca_a_key).unwrap();
        let ca_a_issuer = Issuer::from_params(&ca_a_params, &ca_a_key);

        let mut ca_b_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_b_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_b_params.distinguished_name = DistinguishedName::new();
        ca_b_params
            .distinguished_name
            .push(DnType::CommonName, "test-ca-b");
        let ca_b_key = KeyPair::generate().unwrap();
        let ca_b = ca_b_params.self_signed(&ca_b_key).unwrap();

        let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &ca_a_issuer).unwrap();

        TestCerts {
            ca_a_der: ca_a.der().to_vec(),
            ca_b_der: ca_b.der().to_vec(),
            server_cert_der: leaf.der().to_vec(),
            server_key_pkcs8_der: leaf_key.serialize_der(),
        }
    })
}
