use a2c_proto::{
    AccountStatus, AuthorizationStatus, CertId, ChallengeStatus, ChallengeType, Identifier, Jwk,
    OrderStatus, Problem, RevocationReason, Timestamp,
};

use crate::{AccountId, AuthorizationId, CertificateId, ChallengeId, OrderId};

/// An ACME account: a public key and its contact details.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub id: AccountId,
    /// The key that signs the account's requests.
    pub key: Jwk,
    /// The RFC 7638 SHA-256 thumbprint of `key`, base64url-encoded. Unique
    /// among all accounts, whatever their status.
    pub thumbprint: String,
    pub status: AccountStatus,
    /// Contact URLs, e.g. `mailto:admin@example.org`.
    pub contact: Vec<String>,
    pub terms_of_service_agreed: bool,
    pub created_at: Timestamp,
}

/// A request for a certificate, from creation to issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Order {
    pub id: OrderId,
    pub account_id: AccountId,
    pub status: OrderStatus,
    /// When a pending or ready order stops being usable.
    pub expires: Timestamp,
    /// As requested by the client, wildcards included.
    pub identifiers: Vec<Identifier>,
    pub not_before: Option<Timestamp>,
    pub not_after: Option<Timestamp>,
    /// Why the order became invalid.
    pub error: Option<Problem>,
    /// One per identifier, in the order of `identifiers`.
    pub authorization_ids: Vec<AuthorizationId>,
    /// Set once the order is valid.
    pub certificate_id: Option<CertificateId>,
    /// The certificate this order renews (RFC 9773 Section 5).
    pub replaces: Option<CertId>,
    /// The token [`Issuance::Pending`](crate::Issuance::Pending) returned,
    /// while the order is processing and the CA has not issued yet.
    pub issuance_token: Option<String>,
    pub created_at: Timestamp,
}

/// The account's permission to obtain certificates for one identifier of one
/// order.
///
/// An authorization belongs to exactly one order, the one in `order_id`, and
/// is never reused for another: each new order gets fresh authorizations,
/// even for identifiers the account validated recently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    pub id: AuthorizationId,
    pub account_id: AccountId,
    pub order_id: OrderId,
    /// For a wildcard order identifier this is the base domain, without the
    /// `*.` prefix.
    pub identifier: Identifier,
    pub wildcard: bool,
    pub status: AuthorizationStatus,
    pub expires: Timestamp,
}

/// One way of proving control over the identifier of an [`Authorization`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Challenge {
    pub id: ChallengeId,
    pub authorization_id: AuthorizationId,
    pub kind: ChallengeType,
    pub token: String,
    pub status: ChallengeStatus,
    /// When validation succeeded.
    pub validated: Option<Timestamp>,
    /// Why validation failed.
    pub error: Option<Problem>,
}

/// An issued certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub id: CertificateId,
    pub order_id: OrderId,
    pub account_id: AccountId,
    /// DER-encoded certificates: the end-entity certificate first, each
    /// following one certifying the one before it.
    pub chain: Vec<Vec<u8>>,
    /// SHA-256 digest of the DER-encoded end-entity certificate.
    pub fingerprint: [u8; 32],
    /// The RFC 9773 identifier of the end-entity certificate. `None` if it
    /// has no Authority Key Identifier extension, in which case no renewal
    /// information is served for it.
    pub cert_id: Option<CertId>,
    pub not_before: Timestamp,
    pub not_after: Timestamp,
    pub issued_at: Timestamp,
    pub revocation: Option<Revocation>,
    /// The order that named this certificate in its `replaces` field.
    pub replaced_by: Option<OrderId>,
}

/// The revocation of a [`Certificate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Revocation {
    pub revoked_at: Timestamp,
    pub reason: Option<RevocationReason>,
}
