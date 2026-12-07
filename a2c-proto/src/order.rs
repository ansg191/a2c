use serde::{Deserialize, Serialize};

use crate::{Base64Url, CertId, Identifier, Problem, Timestamp};

/// Status of an [`Order`] (RFC 8555 Section 7.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrderStatus {
    /// Authorizations are still outstanding.
    Pending,
    /// All authorizations are valid; waiting for finalization.
    Ready,
    /// Finalized; the certificate is being issued.
    Processing,
    /// The certificate has been issued.
    Valid,
    Invalid,
}

/// The order object (RFC 8555 Section 7.1.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Order {
    pub status: OrderStatus,
    /// Required when the status is pending or valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<Timestamp>,
    pub identifiers: Vec<Identifier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<Timestamp>,
    /// Why the order became invalid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Problem>,
    /// Authorization URLs.
    pub authorizations: Vec<String>,
    /// URL to POST the CSR to once the order is ready.
    pub finalize: String,
    /// URL of the issued certificate, present once the order is valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<String>,
    /// The certificate this order replaces, echoed from the newOrder request
    /// (RFC 9773 Section 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<CertId>,
}

/// Payload of a newOrder request (RFC 8555 Section 7.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewOrder {
    pub identifiers: Vec<Identifier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<Timestamp>,
    /// The certificate this order is a renewal of (RFC 9773 Section 5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaces: Option<CertId>,
}

/// Payload of a POST to an order's finalize URL (RFC 8555 Section 7.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finalize {
    /// DER-encoded PKCS#10 certificate signing request.
    pub csr: Base64Url,
}
