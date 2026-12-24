//! TLS configurations and certificate verifiers (rustls, ring, TLS 1.3 only).
//!
//! * Control-plane client (routes, report): standard WebPKI verification of
//!   the agent listener against the fleet CA, presenting the router's
//!   service certificate.
//! * `control` listener: the router's service certificate as server
//!   certificate; client certificates must chain to the fleet CA **and**
//!   carry the SAN URI `urn:oxarium:control-plane`.
//! * `data` listener: likewise, with the SAN URI
//!   `urn:oxarium:service:data:<instance_id>` of an `oxa-data` instance.
//! * Wake client: the agent's node certificate has no DNS/IP name, so the
//!   chain is verified against the fleet CA and the SAN URI must be exactly
//!   `urn:oxarium:node:<node_id>` of the node the routes point at.

use std::fmt;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error, RootCertStore, ServerConfig,
    SignatureScheme,
};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

/// SAN URI the control plane's client certificate must carry.
pub const CONTROL_PLANE_URI: &str = "urn:oxarium:control-plane";
/// SAN URI prefix of an `oxa-data` instance's certificate (then its instance id).
pub const DATA_SERVICE_PREFIX: &str = "urn:oxarium:service:data:";

/// Which SAN URI a listener's client certificate must carry.
#[derive(Debug, Clone, Copy)]
pub enum SanRule {
    /// Exactly this URI.
    Exact(&'static str),
    /// This prefix and then an instance id (1 to 64 of `[0-9A-Za-z-]`).
    Instance(&'static str),
}

impl SanRule {
    pub fn accepts(self, uri: &str) -> bool {
        match self {
            Self::Exact(want) => uri == want,
            Self::Instance(prefix) => uri.strip_prefix(prefix).is_some_and(|id| {
                !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }),
        }
    }
}

/// The *ring* provider (static musl builds without cmake). See SECURITY.md.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// SAN URIs of a DER certificate (empty if it does not parse).
pub fn san_uris(der: &[u8]) -> Vec<String> {
    let Ok((_, cert)) = X509Certificate::from_der(der) else {
        return Vec::new();
    };
    match cert.subject_alternative_name() {
        Ok(Some(ext)) => ext
            .value
            .general_names
            .iter()
            .filter_map(|n| match n {
                GeneralName::URI(u) => Some((*u).to_owned()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Client configuration for the control plane (agent listener).
pub fn control_plane_client(
    roots: Arc<RootCertStore>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, Error> {
    ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(chain, key)
}

/// Server configuration for the `control` listener.
pub fn control_listener(
    roots: Arc<RootCertStore>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, Error> {
    mtls_listener(roots, chain, key, SanRule::Exact(CONTROL_PLANE_URI))
}

/// Server configuration for the `data` listener: `oxa-data` instances only.
pub fn data_listener(
    roots: Arc<RootCertStore>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, Error> {
    mtls_listener(roots, chain, key, SanRule::Instance(DATA_SERVICE_PREFIX))
}

fn mtls_listener(
    roots: Arc<RootCertStore>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    rule: SanRule,
) -> Result<ServerConfig, Error> {
    let provider = provider();
    let inner = WebPkiClientVerifier::builder_with_provider(roots, provider.clone())
        .build()
        .map_err(|e| Error::General(format!("client verifier: {e}")))?;
    let verifier = Arc::new(RequireSanUri { inner, rule });
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
}

/// Client configuration for one node's wake endpoint.
pub fn wake_client(
    anchors: Arc<Vec<rustls::pki_types::TrustAnchor<'static>>>,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    node_id: &str,
) -> Result<ClientConfig, Error> {
    let provider = provider();
    let verifier = Arc::new(NodeCertVerifier {
        anchors,
        expected_uri: format!("urn:oxarium:node:{node_id}"),
        provider: provider.clone(),
    });
    ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(chain, key)
}

/// Client-certificate verifier: WebPKI chain verification, then an exact
/// SAN URI match.
#[derive(Debug)]
pub struct RequireSanUri {
    inner: Arc<dyn ClientCertVerifier>,
    rule: SanRule,
}

impl ClientCertVerifier for RequireSanUri {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        let verified = self.inner.verify_client_cert(end_entity, intermediates, now)?;
        if san_uris(end_entity.as_ref()).iter().any(|u| self.rule.accepts(u)) {
            Ok(verified)
        } else {
            Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Server-certificate verifier for agent wake endpoints.
pub struct NodeCertVerifier {
    anchors: Arc<Vec<rustls::pki_types::TrustAnchor<'static>>>,
    expected_uri: String,
    provider: Arc<CryptoProvider>,
}

impl fmt::Debug for NodeCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeCertVerifier").field("expected_uri", &self.expected_uri).finish()
    }
}

fn pki_error(e: webpki::Error) -> Error {
    match e {
        webpki::Error::CertExpired { .. } => Error::InvalidCertificate(CertificateError::Expired),
        webpki::Error::CertNotValidYet { .. } => Error::InvalidCertificate(CertificateError::NotValidYet),
        webpki::Error::UnknownIssuer => Error::InvalidCertificate(CertificateError::UnknownIssuer),
        webpki::Error::InvalidSignatureForPublicKey => Error::InvalidCertificate(CertificateError::BadSignature),
        other => Error::InvalidCertificate(CertificateError::Other(rustls::OtherError(Arc::new(other)))),
    }
}

impl NodeCertVerifier {
    fn verify_chain(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<(), Error> {
        let cert = webpki::EndEntityCert::try_from(end_entity).map_err(pki_error)?;
        let algs = self.provider.signature_verification_algorithms.all;
        let verify =
            |usage| cert.verify_for_usage(algs, &self.anchors, intermediates, now, usage, None, None).map(|_| ());
        // The contract makes the node certificate the wake endpoint's server
        // certificate; node certificates issued for iteration 2 carry only
        // the clientAuth EKU. Accept either EKU: the identity check that
        // matters is the exact node URI below, under the fleet CA.
        match verify(webpki::KeyUsage::server_auth()) {
            Ok(()) => Ok(()),
            Err(webpki::Error::RequiredEkuNotFoundContext(_)) => {
                verify(webpki::KeyUsage::client_auth()).map_err(pki_error)
            }
            Err(e) => Err(pki_error(e)),
        }
    }
}

impl ServerCertVerifier for NodeCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        self.verify_chain(end_entity, intermediates, now)?;
        if san_uris(end_entity.as_ref()).contains(&self.expected_uri) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(Error::PeerIncompatible(rustls::PeerIncompatible::Tls13RequiredForQuic))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn san_rules() {
        let control = SanRule::Exact(CONTROL_PLANE_URI);
        assert!(control.accepts("urn:oxarium:control-plane"));
        assert!(!control.accepts("urn:oxarium:service:data:0193a1b2-c3d4"));
        let data = SanRule::Instance(DATA_SERVICE_PREFIX);
        assert!(data.accepts("urn:oxarium:service:data:0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"));
        for other in [
            "urn:oxarium:control-plane",
            "urn:oxarium:service:data:",
            "urn:oxarium:service:data",
            "urn:oxarium:service:db-router:0193a1b2",
            "urn:oxarium:service:analytics:0193a1b2",
            "urn:oxarium:node:0193a1b2",
            "urn:oxarium:service:data:0193/../x",
            "urn:oxarium:service:data:0193 a",
            "URN:OXARIUM:SERVICE:DATA:0193",
        ] {
            assert!(!data.accepts(other), "{other}");
        }
        assert!(!data.accepts(&format!("{DATA_SERVICE_PREFIX}{}", "a".repeat(65))));
    }
}
