//! A [`CaHandler`] that signs certificates itself, with a CA certificate and
//! private key it holds in memory.
//!
//! Signing runs on aws-lc, through rcgen's `aws_lc_rs` backend.
//!
//! The certificate is built from the order, not copied from the CSR: the
//! CSR contributes its public key and nothing else. Every certificate has
//! - an empty subject, the order's identifiers as subject alternative names
//!   (marked critical, as RFC 5280 Section 4.2.1.6 requires for an empty
//!   subject);
//! - a random 128-bit serial number;
//! - key usage `digitalSignature`, plus `keyEncipherment` for an RSA key;
//! - extended key usage `serverAuth`;
//! - an authority key identifier naming the CA's key.
//!
//! The local CA keeps no list of revoked certificates and publishes no CRL
//! or OCSP responses: [`revoke`](CaHandler::revoke) accepts every request,
//! and the revocation is recorded by the server core alone.
//!
//! The CA's certificates and key are given as [`pki_types`] DER types. To
//! read them from PEM, use [`PemObject`](pki_types::pem::PemObject).

use std::time::Duration;

use a2c_api::{CaError, CaHandler, Issuance, IssuanceRequest};
use a2c_proto::{ErrorType, IdentifierType, Problem, RevocationReason, Timestamp};
use rcgen::{
    Certificate, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_RSA_SHA256, PKCS_RSA_SHA384, PKCS_RSA_SHA512, PublicKeyData, SanType,
    SerialNumber, SubjectPublicKeyInfo,
};
pub use rustls_pki_types as pki_types;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use time::OffsetDateTime;
use x509_parser::{
    certification_request::X509CertificationRequest,
    prelude::{FromDer, X509Certificate},
    public_key::PublicKey,
};

/// The default validity of an issued certificate: 90 days.
const DEFAULT_CERT_VALIDITY: Duration = Duration::from_hours(90 * 24);
/// The default allowance for clocks that run behind: one hour.
const DEFAULT_BACKDATE: Duration = Duration::from_hours(1);
/// RSA keys shorter than this are refused.
const MIN_RSA_BITS: usize = 2048;
/// RSA keys longer than this are refused, as too slow to be worth it.
const MAX_RSA_BITS: usize = 8192;
/// Length of the random serial number.
const SERIAL_BYTES: usize = 16;

/// A certificate authority whose key is held by this process.
///
/// A certificate is valid for 90 days by default, from an hour before it
/// was asked for, so that clients whose clocks run behind accept it at
/// once. The client may ask for a different window in its order; the CA
/// issues the part of it that it can: no earlier than the backdated start,
/// no longer than the certificate validity, and within the CA certificate's
/// own validity. Only a window that contradicts itself or has already ended
/// is refused.
///
/// While the CA certificate is not valid, issuance fails as a server error,
/// leaving orders for the client to retry once the operator has replaced it.
#[derive(Debug)]
pub struct LocalCa {
    issuer: Issuer<'static, KeyPair>,
    /// The CA certificate, then the certificates above it.
    chain: Vec<CertificateDer<'static>>,
    /// The CA certificate's validity.
    ca_not_before: Timestamp,
    ca_not_after: Timestamp,
    cert_validity: Duration,
    backdate: Duration,
}

/// Configures a [`LocalCa`].
pub struct LocalCaBuilder {
    chain: Vec<CertificateDer<'static>>,
    private_key: PrivateKeyDer<'static>,
    cert_validity: Duration,
    backdate: Duration,
}

/// The local CA could not be set up.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    #[error("the certificate chain is empty")]
    EmptyChain,
    #[error("the CA certificate is malformed")]
    MalformedCaCertificate,
    #[error("the CA certificate is not a CA certificate")]
    NotCa,
    #[error("the CA certificate's key may not sign certificates")]
    CannotSignCertificates,
    #[error("the private key is unusable")]
    PrivateKey(#[source] rcgen::Error),
    #[error("the private key does not belong to the CA certificate")]
    KeyMismatch,
    #[error("the CA certificate is unusable")]
    CaCertificate(#[source] rcgen::Error),
}

impl LocalCa {
    /// Configures a CA from its certificate chain, the CA certificate first
    /// and each following one certifying the one before it, and the CA
    /// certificate's private key.
    ///
    /// The chain is appended to every certificate issued. It may be just the
    /// CA certificate.
    pub fn builder(
        chain: Vec<CertificateDer<'static>>,
        private_key: PrivateKeyDer<'static>,
    ) -> LocalCaBuilder {
        LocalCaBuilder {
            chain,
            private_key,
            cert_validity: DEFAULT_CERT_VALIDITY,
            backdate: DEFAULT_BACKDATE,
        }
    }

    /// Builds the certificate for `request`.
    fn sign(&self, request: &IssuanceRequest) -> Result<Certificate, CaError> {
        let public_key = csr_public_key(&request.csr)?;
        let (not_before, not_after) = self.validity_window(request)?;

        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.serial_number = Some(random_serial()?);
        params.not_before = to_offset_date_time(not_before);
        params.not_after = to_offset_date_time(not_after);
        params.subject_alt_names = request
            .identifiers
            .iter()
            .map(|identifier| match identifier.kind {
                IdentifierType::Dns => identifier
                    .value
                    .clone()
                    .try_into()
                    .map(SanType::DnsName)
                    .map_err(|_| rejected_identifier(&identifier.value)),
                IdentifierType::Ip => identifier
                    .value
                    .parse()
                    .map(SanType::IpAddress)
                    .map_err(|_| rejected_identifier(&identifier.value)),
                IdentifierType::Email | IdentifierType::Other(_) => {
                    Err(CaError::Rejected(Box::new(Problem::new(
                        ErrorType::UnsupportedIdentifier,
                        format!(
                            "this CA does not issue for {} identifiers",
                            identifier.kind.as_str()
                        ),
                    ))))
                }
            })
            .collect::<Result<_, _>>()?;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        if [&PKCS_RSA_SHA256, &PKCS_RSA_SHA384, &PKCS_RSA_SHA512].contains(&public_key.algorithm())
        {
            params.key_usages.push(KeyUsagePurpose::KeyEncipherment);
        }
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;

        params
            .signed_by(&public_key, &self.issuer)
            .map_err(|e| CaError::Failed(e.into()))
    }

    /// The validity window for `request`.
    fn validity_window(
        &self,
        request: &IssuanceRequest,
    ) -> Result<(Timestamp, Timestamp), CaError> {
        let now = request.now;
        if now < self.ca_not_before || now >= self.ca_not_after {
            return Err(CaError::Failed(
                format!("the CA certificate is not valid at {now}").into(),
            ));
        }
        if let (Some(not_before), Some(not_after)) = (request.not_before, request.not_after)
            && not_after <= not_before
        {
            return Err(CaError::Rejected(Box::new(Problem::new(
                ErrorType::Malformed,
                "notAfter is not later than notBefore",
            ))));
        }

        let earliest = now
            .saturating_sub(self.backdate)
            .map_err(|e| CaError::Failed(e.into()))?
            .max(self.ca_not_before);
        let not_before = request
            .not_before
            .map_or(earliest, |requested| requested.max(earliest));
        let latest = not_before
            .saturating_add(self.cert_validity)
            .map_err(|e| CaError::Failed(e.into()))?
            .min(self.ca_not_after);
        let not_after = request
            .not_after
            .map_or(latest, |requested| requested.min(latest));

        if request
            .not_after
            .is_some_and(|requested| requested <= not_before)
        {
            return Err(CaError::Rejected(Box::new(Problem::new(
                ErrorType::Malformed,
                "the requested validity has already ended",
            ))));
        }
        if not_after <= not_before {
            return Err(CaError::Failed(
                "the CA certificate expires before the requested notBefore".into(),
            ));
        }
        Ok((not_before, not_after))
    }
}

impl LocalCaBuilder {
    /// The longest a certificate may be valid. Without a requested end, a
    /// certificate is valid for this long. 90 days by default.
    #[must_use]
    pub fn cert_validity(mut self, validity: Duration) -> Self {
        self.cert_validity = validity;
        self
    }

    /// How long before the request a certificate's validity starts, for
    /// clients whose clocks run behind. It counts towards the certificate
    /// validity. One hour by default.
    #[must_use]
    pub fn backdate(mut self, backdate: Duration) -> Self {
        self.backdate = backdate;
        self
    }

    /// Checks that the first certificate of the chain is a CA certificate
    /// for the private key.
    pub fn build(self) -> Result<LocalCa, BuildError> {
        let ca_der = self.chain.first().ok_or(BuildError::EmptyChain)?;
        let ca = match X509Certificate::from_der(ca_der) {
            Ok(([], ca)) => ca,
            _ => return Err(BuildError::MalformedCaCertificate),
        };
        let is_ca = ca
            .basic_constraints()
            .map_err(|_| BuildError::MalformedCaCertificate)?
            .is_some_and(|constraints| constraints.value.ca);
        if !is_ca {
            return Err(BuildError::NotCa);
        }
        let may_sign = ca
            .key_usage()
            .map_err(|_| BuildError::MalformedCaCertificate)?
            .is_none_or(|usage| usage.value.key_cert_sign());
        if !may_sign {
            return Err(BuildError::CannotSignCertificates);
        }

        let key = KeyPair::try_from(&self.private_key).map_err(BuildError::PrivateKey)?;
        if key.der_bytes() != &*ca.public_key().subject_public_key.data {
            return Err(BuildError::KeyMismatch);
        }
        let timestamp = |time: x509_parser::time::ASN1Time| {
            Timestamp::from_second(time.timestamp()).map_err(|_| BuildError::MalformedCaCertificate)
        };
        let ca_not_before = timestamp(ca.validity().not_before)?;
        let ca_not_after = timestamp(ca.validity().not_after)?;

        let issuer = Issuer::from_ca_cert_der(ca_der, key).map_err(BuildError::CaCertificate)?;
        Ok(LocalCa {
            issuer,
            chain: self.chain,
            ca_not_before,
            ca_not_after,
            cert_validity: self.cert_validity,
            backdate: self.backdate,
        })
    }
}

impl std::fmt::Debug for LocalCaBuilder {
    /// Leaves out the private key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCaBuilder")
            .field("chain", &self.chain)
            .field("cert_validity", &self.cert_validity)
            .field("backdate", &self.backdate)
            .finish_non_exhaustive()
    }
}

impl CaHandler for LocalCa {
    async fn issue(&self, request: &IssuanceRequest) -> Result<Issuance, CaError> {
        let certificate = self.sign(request)?;
        let mut chain = Vec::with_capacity(self.chain.len() + 1);
        chain.push(certificate.der().to_vec());
        chain.extend(self.chain.iter().map(|certificate| certificate.to_vec()));
        Ok(Issuance::Issued(chain))
    }

    async fn revoke(
        &self,
        certificate: &[u8],
        reason: Option<RevocationReason>,
    ) -> Result<(), CaError> {
        let _ = (certificate, reason);
        Ok(())
    }
}

/// The public key of a CSR.
///
/// The core has checked the CSR's signature; what is left is the policy on
/// the key itself.
fn csr_public_key(csr: &[u8]) -> Result<SubjectPublicKeyInfo, CaError> {
    let csr = match X509CertificationRequest::from_der(csr) {
        Ok(([], csr)) => csr,
        _ => {
            return Err(CaError::Rejected(Box::new(Problem::new(
                ErrorType::BadCsr,
                "not a DER-encoded PKCS#10 request",
            ))));
        }
    };
    let spki = &csr.certification_request_info.subject_pki;
    if let Ok(PublicKey::RSA(rsa)) = spki.parsed() {
        let bits = rsa.key_size();
        if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
            return Err(CaError::Rejected(Box::new(Problem::new(
                ErrorType::BadPublicKey,
                format!("RSA keys must have {MIN_RSA_BITS} to {MAX_RSA_BITS} bits, not {bits}"),
            ))));
        }
    }
    SubjectPublicKeyInfo::from_der(spki.raw).map_err(|_| {
        CaError::Rejected(Box::new(Problem::new(
            ErrorType::BadPublicKey,
            "unsupported public key type",
        )))
    })
}

/// A positive serial number of [`SERIAL_BYTES`] bytes, the first of which
/// is non-zero, so its DER encoding has exactly that length.
fn random_serial() -> Result<SerialNumber, CaError> {
    let mut serial = [0; SERIAL_BYTES];
    aws_lc_rs::rand::fill(&mut serial)
        .map_err(|_| CaError::Failed("no random serial number".into()))?;
    serial[0] = (serial[0] & 0x7f) | 0x40;
    Ok(SerialNumber::from_slice(&serial))
}

/// Converts to the `time` crate's type, which rcgen takes. rcgen drops the
/// fraction of a second, as certificates have none.
fn to_offset_date_time(timestamp: Timestamp) -> OffsetDateTime {
    // jiff's range, about -9999-01-02 to 9999-12-30 UTC, lies within
    // time's, -9999-01-01 to 9999-12-31 UTC.
    OffsetDateTime::from_unix_timestamp_nanos(timestamp.as_nanosecond())
        .expect("every jiff timestamp fits an OffsetDateTime")
}

fn rejected_identifier(value: &str) -> CaError {
    CaError::Rejected(Box::new(Problem::new(
        ErrorType::RejectedIdentifier,
        format!("{value} cannot be put in a certificate"),
    )))
}

#[cfg(test)]
mod tests;
