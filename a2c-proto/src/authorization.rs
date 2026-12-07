use serde::{Deserialize, Serialize};

use crate::{Identifier, Problem, Timestamp};

/// ALPN protocol identifier negotiated during `tls-alpn-01` validation
/// (RFC 8737 Section 6.2).
pub const ACME_TLS_ALPN_PROTOCOL: &str = "acme-tls/1";
/// `id-pe-acmeIdentifier`, the certificate extension carrying the key
/// authorization digest in `tls-alpn-01` (RFC 8737 Section 6.1).
pub const ACME_IDENTIFIER_OID: &str = "1.3.6.1.5.5.7.1.31";

/// Status of an [`Authorization`] (RFC 8555 Section 7.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthorizationStatus {
    Pending,
    Valid,
    Invalid,
    /// Deactivated by the client.
    Deactivated,
    Expired,
    /// Revoked by the server.
    Revoked,
}

/// The authorization object (RFC 8555 Section 7.1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authorization {
    /// Never a wildcard name; see `wildcard`.
    pub identifier: Identifier,
    pub status: AuthorizationStatus,
    /// Required when the status is valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<Timestamp>,
    pub challenges: Vec<Challenge>,
    /// Set when the authorization was created for a wildcard order, in which
    /// case `identifier` holds the base domain. Must be absent otherwise.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wildcard: bool,
}

/// Payload of a newAuthz (pre-authorization) request (RFC 8555 Section 7.4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAuthorization {
    pub identifier: Identifier,
}

/// Payload of a POST to an authorization URL (RFC 8555 Section 7.5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationUpdate {
    /// Only [`AuthorizationStatus::Deactivated`] is a valid request.
    pub status: AuthorizationStatus,
}

string_enum! {
    /// ACME validation method (RFC 8555 Section 9.7.8).
    pub enum ChallengeType {
        /// RFC 8555 Section 8.3.
        Http01 => "http-01",
        /// RFC 8555 Section 8.4.
        Dns01 => "dns-01",
        /// RFC 8737.
        TlsAlpn01 => "tls-alpn-01",
        /// RFC 8823.
        EmailReply00 => "email-reply-00",
    }
}

/// Status of a [`Challenge`] (RFC 8555 Section 7.1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChallengeStatus {
    Pending,
    /// The client has responded and the server is validating.
    Processing,
    Valid,
    Invalid,
}

/// The challenge object (RFC 8555 Section 8).
///
/// The fields after `error` are specific to the challenge type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    #[serde(rename = "type")]
    pub kind: ChallengeType,
    /// URL the client POSTs a [`ChallengeResponse`] to.
    pub url: String,
    pub status: ChallengeStatus,
    /// When the server validated the challenge. Required when the status is
    /// valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validated: Option<Timestamp>,
    /// Why validation failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Problem>,
    /// Random value the key authorization is built from. Present for every
    /// challenge type this crate knows; for `email-reply-00` it is only the
    /// second half of the token (RFC 8823 Section 3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// `email-reply-00`: the address the challenge email is sent from
    /// (RFC 8823 Section 5.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

/// Payload of a POST to a challenge URL, telling the server the challenge is
/// ready to be validated: the empty object `{}` (RFC 8555 Section 7.5.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeResponse {}
