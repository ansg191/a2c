use serde::{Deserialize, Serialize};

use crate::{FlattenedJws, Jwk};

/// Status of an [`Account`] (RFC 8555 Section 7.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccountStatus {
    Valid,
    /// Deactivated by the client.
    Deactivated,
    /// Deactivated by the server.
    Revoked,
}

/// The account object (RFC 8555 Section 7.1.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub status: AccountStatus,
    /// Contact URLs, e.g. `mailto:admin@example.org`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contact: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_of_service_agreed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_account_binding: Option<FlattenedJws>,
    /// URL of the account's [`OrderList`]. Required by the RFC, but optional
    /// here because widely deployed servers omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orders: Option<String>,
}

/// Payload of a newAccount request (RFC 8555 Section 7.3).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NewAccount {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contact: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_of_service_agreed: Option<bool>,
    /// If set, only look up an existing account for the key; never create
    /// one (Section 7.3.1).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub only_return_existing: bool,
    /// A JWS over the account key, MACed with a key issued out of band
    /// (Section 7.3.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_account_binding: Option<FlattenedJws>,
}

/// Payload of a POST to an account URL: update (RFC 8555 Section 7.3.2) or
/// deactivation (Section 7.3.6).
///
/// Absent fields are left unchanged; `contact: Some(vec![])` clears the
/// contacts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountUpdate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact: Option<Vec<String>>,
    /// Only [`AccountStatus::Deactivated`] is a valid request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AccountStatus>,
}

/// Payload of the inner JWS of a keyChange request (RFC 8555 Section 7.3.5).
///
/// The inner JWS is signed by the new key and is itself the payload of an
/// outer JWS signed by the old key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyChange {
    /// URL of the account being modified.
    pub account: String,
    pub old_key: Jwk,
}

/// The list of an account's orders (RFC 8555 Section 7.1.2.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderList {
    /// Order URLs. Further pages are linked with a `Link: rel="next"` header.
    pub orders: Vec<String>,
}
