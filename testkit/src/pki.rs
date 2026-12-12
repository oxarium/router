//! A throwaway fleet CA and the certificates the router meets in production:
//! its service certificate, the control plane's client certificate, node
//! certificates (clientAuth EKU only, as the control plane issues them) and
//! the agent listener's server certificate.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

pub struct TestPki {
    ca: CertifiedIssuer<'static, KeyPair>,
}

/// A certificate with its key.
#[derive(Clone)]
pub struct Leaf {
    pub cert_pem: String,
    pub key_pem: String,
    pub cert_der: CertificateDer<'static>,
    key_der: Vec<u8>,
}

impl Leaf {
    pub fn chain(&self) -> Vec<CertificateDer<'static>> {
        vec![self.cert_der.clone()]
    }

    pub fn key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_der.clone()))
    }
}

pub enum Eku {
    Client,
    Server,
}

pub const ROUTER_DNS: &str = "router.oxarium.test";

impl Default for TestPki {
    fn default() -> Self {
        Self::new()
    }
}

impl TestPki {
    pub fn new() -> Self {
        Self::with_name("Oxarium Test Fleet CA")
    }

    /// A CA with another name (for "wrong CA" tests).
    pub fn with_name(name: &str) -> Self {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        params.distinguished_name = dn;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages =
            vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        let ca = CertifiedIssuer::self_signed(params, key).unwrap();
        Self { ca }
    }

    pub fn ca_pem(&self) -> String {
        self.ca.pem()
    }

    pub fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.der().clone()).unwrap();
        Arc::new(roots)
    }

    pub fn leaf(&self, cn: &str, uris: &[&str], dns: &[&str], ips: &[IpAddr], ekus: &[Eku]) -> Leaf {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, cn);
        params.distinguished_name = dn;
        let mut sans = Vec::new();
        for u in uris {
            sans.push(SanType::URI((*u).try_into().unwrap()));
        }
        for d in dns {
            sans.push(SanType::DnsName((*d).try_into().unwrap()));
        }
        for ip in ips {
            sans.push(SanType::IpAddress(*ip));
        }
        params.subject_alt_names = sans;
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = ekus
            .iter()
            .map(|e| match e {
                Eku::Client => ExtendedKeyUsagePurpose::ClientAuth,
                Eku::Server => ExtendedKeyUsagePurpose::ServerAuth,
            })
            .collect();
        params.use_authority_key_identifier_extension = true;
        let cert = params.signed_by(&key, &self.ca).unwrap();
        Leaf {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            cert_der: cert.der().clone(),
            key_der: key.serialize_der(),
        }
    }

    /// The router's service certificate. It is the client certificate
    /// towards the agent listener and the server certificate of the
    /// `control` listener, so it carries both EKUs (plus a DNS name so tests
    /// can verify it with a stock WebPKI verifier).
    pub fn service(&self, instance_id: &str) -> Leaf {
        self.leaf(
            instance_id,
            &[&format!("urn:oxarium:service:db-router:{instance_id}")],
            &[ROUTER_DNS],
            &[],
            &[Eku::Client, Eku::Server],
        )
    }

    /// The control plane's client certificate for `control` listeners.
    pub fn control_plane(&self) -> Leaf {
        self.leaf("oxarium-control-plane", &["urn:oxarium:control-plane"], &[], &[], &[Eku::Client])
    }

    /// A node certificate as the control plane issues it (clientAuth only).
    pub fn node(&self, node_id: &str) -> Leaf {
        self.leaf(node_id, &[&format!("urn:oxarium:node:{node_id}")], &[], &[], &[Eku::Client])
    }

    /// The agent listener's server certificate (the fake control plane).
    pub fn agent_listener(&self) -> Leaf {
        self.leaf("127.0.0.1", &[], &["localhost"], &["127.0.0.1".parse().unwrap()], &[Eku::Server])
    }

    /// Writes `key.pem`, `cert.pem` and `ca.pem` the way the agent does.
    pub fn write_identity(&self, dir: &Path, leaf: &Leaf) {
        std::fs::create_dir_all(dir).unwrap();
        let write = |name: &str, data: &str| {
            let tmp = dir.join(format!(".{name}.tmp"));
            std::fs::write(&tmp, data).unwrap();
            std::fs::rename(&tmp, dir.join(name)).unwrap();
        };
        write("key.pem", &leaf.key_pem);
        write("cert.pem", &leaf.cert_pem);
        write("ca.pem", &self.ca_pem());
    }
}
