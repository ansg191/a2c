//! Certificate download and revocation (RFC 8555 Sections 7.4.2 and 7.6).

use a2c_api::{CaHandler, CertificateId, ChallengeValidator, Revocation, Store};
use a2c_proto::{Base64Url, ErrorType, FlattenedJws, RevocationReason, RevokeCertificate};
use serde::Deserialize;

use crate::{
    Error, Response, Service,
    jws::{Signer, payload, post_as_get},
    x509,
};

/// A revokeCert payload whose reason code is not checked yet, to tell a bad
/// reason from a bad request.
#[derive(Deserialize)]
struct LenientRevocation {
    #[allow(dead_code, reason = "only parsed to check the shape of the payload")]
    certificate: Base64Url,
    #[allow(dead_code, reason = "only parsed to check the shape of the payload")]
    reason: Option<i64>,
}

impl<S: Store, C: CaHandler, V: ChallengeValidator> Service<S, C, V> {
    /// A certificate resource, fetched with POST-as-GET: the chain as PEM,
    /// to be served as `application/pem-certificate-chain`.
    pub async fn certificate(
        &self,
        id: &CertificateId,
        jws: &FlattenedJws,
    ) -> Result<Response<String>, Error> {
        let account = self.authenticate(jws, &self.urls.certificate(id)).await?;
        post_as_get(jws)?;
        let certificate = self
            .store
            .certificate(id)
            .await?
            .ok_or_else(|| Error::not_found("certificate"))?;
        if certificate.account_id != account.id {
            return Err(Error::unauthorized(
                "the certificate belongs to a different account",
            ));
        }
        Ok(self.respond(200, x509::pem_chain(&certificate.chain)))
    }

    /// The revokeCert resource (RFC 8555 Section 7.6).
    ///
    /// The request is signed either by the account the certificate was
    /// issued to, or with the certificate's own key.
    pub async fn revoke_certificate(&self, jws: &FlattenedJws) -> Result<Response<()>, Error> {
        let signer = self.authenticate_any(jws, &self.urls.revoke_cert()).await?;
        let request: RevokeCertificate = match payload(jws) {
            Ok(request) => request,
            Err(error) => {
                return Err(match payload::<LenientRevocation>(jws) {
                    Ok(_) => Error::new(
                        ErrorType::BadRevocationReason,
                        "the reason is not a CRL reason code",
                    ),
                    Err(_) => error,
                });
            }
        };
        if request.reason == Some(RevocationReason::RemoveFromCrl) {
            return Err(Error::new(
                ErrorType::BadRevocationReason,
                "removeFromCRL is not a reason to revoke a certificate",
            ));
        }

        let der = &request.certificate.0;
        let mut certificate = self
            .store
            .certificate_by_fingerprint(&x509::fingerprint(der))
            .await?
            .ok_or_else(|| Error::not_found("certificate"))?;
        let authorized = match &signer {
            Signer::Account(account) => certificate.account_id == account.id,
            Signer::Key(key) => x509::certificate_has_key(der, key),
        };
        if !authorized {
            return Err(Error::unauthorized(
                "the request is signed neither by the certificate's account nor with its key",
            ));
        }
        if certificate.revocation.is_some() {
            return Err(Error::new(
                ErrorType::AlreadyRevoked,
                "the certificate is already revoked",
            ));
        }

        self.ca.revoke(der, request.reason).await?;
        certificate.revocation = Some(Revocation {
            revoked_at: self.now(),
            reason: request.reason,
        });
        self.store.update_certificate(&certificate).await?;
        Ok(self.respond(200, ()))
    }
}
