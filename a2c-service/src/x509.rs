//! Reading what the flows need out of CSRs and certificates.

use std::net::IpAddr;

use a2c_proto::{Base64Url, CertId, Identifier, Jwk, Timestamp};
use base64::{Engine, engine::general_purpose::STANDARD};
use x509_parser::{
    certification_request::X509CertificationRequest,
    extensions::{GeneralName, ParsedExtension},
    prelude::{FromDer, X509Certificate},
    public_key::PublicKey,
};

use crate::crypto::{sec1_point, sha256, strip_zeros};

/// Dotted form of `id-Ed25519` (RFC 8410 Section 3).
const OID_ED25519: &str = "1.3.101.112";

/// What is recorded about an issued certificate.
pub(crate) struct CertificateInfo {
    pub fingerprint: [u8; 32],
    pub cert_id: Option<CertId>,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
}

fn parse_certificate(der: &[u8]) -> Result<X509Certificate<'_>, &'static str> {
    match X509Certificate::from_der(der) {
        Ok(([], certificate)) => Ok(certificate),
        Ok(_) => Err("trailing data after the certificate"),
        Err(_) => Err("not a DER-encoded X.509 certificate"),
    }
}

/// The SHA-256 fingerprint a certificate is looked up by.
pub(crate) fn fingerprint(der: &[u8]) -> [u8; 32] {
    sha256(der)
}

pub(crate) fn inspect_certificate(der: &[u8]) -> Result<CertificateInfo, &'static str> {
    let certificate = parse_certificate(der)?;
    let key_identifier =
        certificate
            .extensions()
            .iter()
            .find_map(|extension| match extension.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(aki) => aki.key_identifier.as_ref(),
                _ => None,
            });
    let timestamp = |seconds| {
        Timestamp::from_second(seconds).map_err(|_| "certificate validity is out of range")
    };
    let validity = certificate.validity();
    Ok(CertificateInfo {
        fingerprint: fingerprint(der),
        cert_id: key_identifier.map(|key_identifier| CertId {
            key_identifier: Base64Url(key_identifier.0.to_vec()),
            serial: Base64Url(certificate.raw_serial().to_vec()),
        }),
        not_before: timestamp(validity.not_before.timestamp())?,
        not_after: timestamp(validity.not_after.timestamp())?,
    })
}

/// Whether `key` is the public key the certificate certifies.
pub(crate) fn certificate_has_key(der: &[u8], key: &Jwk) -> bool {
    let Ok(certificate) = parse_certificate(der) else {
        return false;
    };
    let spki = certificate.public_key();
    match (key, spki.parsed()) {
        (Jwk::Ec { x, y, .. }, Ok(PublicKey::EC(point))) => {
            // The point's length tells the supported curves apart.
            point.data() == sec1_point(&x.0, &y.0)
        }
        (Jwk::Rsa { n, e }, Ok(PublicKey::RSA(rsa))) => {
            strip_zeros(rsa.modulus) == strip_zeros(&n.0)
                && strip_zeros(rsa.exponent) == strip_zeros(&e.0)
        }
        (Jwk::Okp { crv, x }, Ok(PublicKey::Unknown(raw))) => {
            crv == "Ed25519" && spki.algorithm.algorithm.to_id_string() == OID_ED25519 && raw == x.0
        }
        _ => false,
    }
}

/// Parses a CSR, checks its signature and returns the identifiers it asks
/// for: every subject alternative name, plus the subject's common name.
///
/// DNS names are lowercased; the result is sorted and free of duplicates.
pub(crate) fn csr_identifiers(der: &[u8]) -> Result<Vec<Identifier>, String> {
    let csr = match X509CertificationRequest::from_der(der) {
        Ok(([], csr)) => csr,
        Ok(_) => return Err("trailing data after the CSR".into()),
        Err(_) => return Err("not a DER-encoded PKCS#10 request".into()),
    };
    csr.verify_signature()
        .map_err(|_| "the CSR is not signed by its own key, or with an unsupported algorithm")?;

    let mut identifiers = Vec::new();
    for common_name in csr.certification_request_info.subject.iter_common_name() {
        let name = common_name
            .as_str()
            .map_err(|_| "the subject common name is not a string")?;
        identifiers.push(match name.parse::<IpAddr>() {
            Ok(addr) => Identifier::ip(addr),
            Err(_) => Identifier::dns(name.to_ascii_lowercase()),
        });
    }
    for extension in csr.requested_extensions().into_iter().flatten() {
        let ParsedExtension::SubjectAlternativeName(san) = extension else {
            continue;
        };
        for name in &san.general_names {
            identifiers.push(match name {
                GeneralName::DNSName(name) => Identifier::dns(name.to_ascii_lowercase()),
                GeneralName::IPAddress(bytes) => Identifier::ip(ip_from_bytes(bytes)?),
                other => return Err(format!("unsupported subject alternative name: {other}")),
            });
        }
    }
    identifiers.sort_by(|a, b| (a.kind.as_str(), &a.value).cmp(&(b.kind.as_str(), &b.value)));
    identifiers.dedup();
    Ok(identifiers)
}

fn ip_from_bytes(bytes: &[u8]) -> Result<IpAddr, String> {
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        Ok(IpAddr::from(v4))
    } else if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
        Ok(IpAddr::from(v6))
    } else {
        Err("IP subject alternative name is neither 4 nor 16 bytes".into())
    }
}

/// Encodes DER certificates as the `application/pem-certificate-chain` body
/// (RFC 8555 Section 9.1).
pub(crate) fn pem_chain(chain: &[Vec<u8>]) -> String {
    let mut pem = String::new();
    for der in chain {
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        let encoded = STANDARD.encode(der);
        // Base64 is ASCII, so any byte offset is a character boundary.
        for line in encoded.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    pem
}
