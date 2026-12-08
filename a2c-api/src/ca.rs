use std::future::Future;

use a2c_proto::{Identifier, Problem, RevocationReason, Timestamp};

use crate::{AccountId, BoxError, OrderId};

/// The certificate authority behind the ACME server.
///
/// The server core has already established that the account controls every
/// identifier of the order, that the CSR asks for exactly those identifiers
/// and that the CSR is signed by the key it contains. Everything else about
/// the CSR is the handler's to judge: the core applies no policy to the key
/// or to the requested extensions.
pub trait CaHandler: Send + Sync {
    /// Asks for a certificate.
    ///
    /// A CA that cannot answer promptly returns [`Issuance::Pending`] and is
    /// asked again through [`poll`](Self::poll).
    fn issue(
        &self,
        request: &IssuanceRequest,
    ) -> impl Future<Output = Result<Issuance, CaError>> + Send;

    /// Asks again for a certificate that was [`Issuance::Pending`], passing
    /// back the token that came with it.
    ///
    /// Called whenever the client fetches the order and on every
    /// housekeeping run, until it returns anything but
    /// [`Issuance::Pending`]. A new token replaces the old one. The default
    /// implementation is for CAs that never return a pending issuance, and
    /// fails.
    fn poll(&self, token: &str) -> impl Future<Output = Result<Issuance, CaError>> + Send {
        let _ = token;

        std::future::ready(Err(CaError::Failed(
            "this CA does not issue asynchronously".into(),
        )))
    }

    /// Revokes a certificate this CA issued, given as DER.
    ///
    /// The core has checked that the requester may revoke the certificate and
    /// that it is not recorded as revoked.
    fn revoke(
        &self,
        certificate: &[u8],
        reason: Option<RevocationReason>,
    ) -> impl Future<Output = Result<(), CaError>> + Send;
}

/// What a [`CaHandler`] is asked to issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuanceRequest {
    pub order_id: OrderId,
    pub account_id: AccountId,
    /// The identifiers of the order, wildcards included. The CSR names
    /// exactly these.
    pub identifiers: Vec<Identifier>,
    /// The DER-encoded PKCS#10 certificate signing request.
    pub csr: Vec<u8>,
    /// Validity the client asked for, if any.
    pub not_before: Option<Timestamp>,
    pub not_after: Option<Timestamp>,
    /// The time of the request, for a CA that dates the certificate itself.
    pub now: Timestamp,
}

/// Outcome of [`CaHandler::issue`] and [`CaHandler::poll`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Issuance {
    /// DER-encoded certificates: the end-entity certificate first, each
    /// following one certifying the one before it.
    Issued(Vec<Vec<u8>>),
    /// The CA accepted the request but has not issued yet. The token is
    /// opaque to the core and handed back to [`CaHandler::poll`].
    Pending(String),
}

/// Failure of a [`CaHandler`] operation.
#[derive(Debug, thiserror::Error)]
pub enum CaError {
    /// The CA refuses the request for good. The problem is shown to the
    /// client; for an issuance, the order becomes invalid.
    #[error("CA rejected the request: {0}")]
    Rejected(#[source] Box<Problem>),
    /// The CA could not be asked, or failed. The client sees an internal
    /// server error without detail and may retry.
    #[error("CA failed")]
    Failed(#[source] BoxError),
}
