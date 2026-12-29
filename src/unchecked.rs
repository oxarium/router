//! The certificate of the `pg-tls` listener: made by the router itself at its start, and for clients that
//! encrypt because their code says so, not because they know whom they talk to (`sslmode=require`,
//! `rejectUnauthorized: false`). The way between an app and the router is the server's own network, or
//! WireGuard between two servers. One that checks certificates refuses this one, and rightly.

use std::sync::Arc;

use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{Error, ServerConfig};

use crate::tls;

/// The name under which apps reach the router.
const NAME: &[u8] = b"db.oxarium.internal";
/// What libpq and others say that they speak (ALPN).
pub const POSTGRES_ALPN: &[u8] = b"postgresql";

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const OID: u8 = 0x06;
const UTF8_STRING: u8 = 0x0c;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
/// `[0]` and `[3]` of a certificate, `[2]` of its names.
const VERSION: u8 = 0xa0;
const EXTENSIONS: u8 = 0xa3;
const DNS_NAME: u8 = 0x82;

const ECDSA_WITH_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const PRIME256V1: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// One value of DER: its tag, its length, its content. Nothing here comes near 64 KiB.
fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = vec![tag];
    match u8::try_from(length) {
        Ok(short @ 0..=0x7f) => out.push(short),
        Ok(one) => out.extend([0x81, one]),
        Err(_) => out.extend([0x82, (length >> 8) as u8, length as u8]),
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// A certificate for `NAME` that signs itself, version 3, for as long as it can be said.
fn certificate(key: &EcdsaKeyPair, serial: &[u8], random: &SystemRandom) -> Result<Vec<u8>, ring::error::Unspecified> {
    let algorithm = der(SEQUENCE, &[&der(OID, &[ECDSA_WITH_SHA256])]);
    let name = der(SEQUENCE, &[&der(OID, &[COMMON_NAME]), &der(UTF8_STRING, &[NAME])]);
    let name = der(SEQUENCE, &[&der(SET, &[&name])]);
    let valid = der(SEQUENCE, &[&der(UTC_TIME, &[b"250101000000Z"]), &der(GENERALIZED_TIME, &[b"99991231235959Z"])]);
    let curve = der(SEQUENCE, &[&der(OID, &[EC_PUBLIC_KEY]), &der(OID, &[PRIME256V1])]);
    let public = der(SEQUENCE, &[&curve, &der(BIT_STRING, &[&[0], key.public_key().as_ref()])]);
    let names = der(OCTET_STRING, &[&der(SEQUENCE, &[&der(DNS_NAME, &[NAME])])]);
    let names = der(SEQUENCE, &[&der(OID, &[SUBJECT_ALT_NAME]), &names]);
    let said = der(
        SEQUENCE,
        &[
            &der(VERSION, &[&der(INTEGER, &[&[2]])]),
            &der(INTEGER, &[serial]),
            &algorithm,
            &name,
            &valid,
            &name,
            &public,
            &der(EXTENSIONS, &[&der(SEQUENCE, &[&names])]),
        ],
    );
    let signature = key.sign(random, &said)?;
    Ok(der(SEQUENCE, &[&said, &algorithm, &der(BIT_STRING, &[&[0], signature.as_ref()])]))
}

/// TLS 1.3 with a key and a certificate that live as long as this process.
pub fn listener() -> Result<Arc<ServerConfig>, Error> {
    let failed = |_| Error::General("no key could be made".to_owned());
    let random = SystemRandom::new();
    let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).map_err(failed)?;
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, document.as_ref(), &random)
        .map_err(|e| Error::General(format!("the key that was made cannot be read: {e}")))?;
    // Positive, and without a zero in front.
    let mut serial = [0u8; 16];
    random.fill(&mut serial).map_err(failed)?;
    serial[0] = (serial[0] & 0x7f) | 0x40;
    let chain = vec![CertificateDer::from(certificate(&key, &serial, &random).map_err(failed)?)];
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(document.as_ref().to_vec()));
    let mut config = ServerConfig::builder_with_provider(tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![POSTGRES_ALPN.to_vec()];
    // As Postgres itself does: its clients do not come back with one.
    config.send_tls13_tickets = 0;
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::{FromDer, GeneralName, X509Certificate, X509Version};

    #[test]
    fn a_certificate_that_others_can_read() {
        let random = SystemRandom::new();
        let document = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, document.as_ref(), &random).unwrap();
        let bytes = certificate(&key, &[0x41; 16], &random).unwrap();
        let (rest, read) = X509Certificate::from_der(&bytes).unwrap();
        assert!(rest.is_empty());
        assert_eq!(read.version(), X509Version::V3);
        assert_eq!(read.subject().to_string(), "CN=db.oxarium.internal");
        assert_eq!(read.issuer(), read.subject());
        let names = &read.subject_alternative_name().unwrap().unwrap().value.general_names;
        assert_eq!(names, &[GeneralName::DNSName("db.oxarium.internal")]);
        assert!(read.validity().not_after.to_datetime().year() == 9999 && read.validity().is_valid());
        // rustls takes it with its key: the public key in it is that of the private one.
        assert_eq!(listener().unwrap().alpn_protocols, [POSTGRES_ALPN]);
    }

    #[test]
    fn a_length_is_written_as_short_as_it_can_be() {
        assert_eq!(der(OCTET_STRING, &[&[7; 0x7f]])[..3], [0x04, 0x7f, 7]);
        assert_eq!(der(OCTET_STRING, &[&[7; 0x80]])[..4], [0x04, 0x81, 0x80, 7]);
        assert_eq!(der(OCTET_STRING, &[&[7; 0x123]])[..5], [0x04, 0x82, 0x01, 0x23, 7]);
    }
}
