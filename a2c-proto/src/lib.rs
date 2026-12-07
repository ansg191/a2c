//! Core crate representing the ACME protocol
//!
//! This crate only contains the wire types: the JSON objects exchanged
//! between an ACME client and server, with no I/O and no cryptography.
//!
//! RFCs:
//! - RFC 8555
//! - RFC 8737
//! - RFC 8738
//! - RFC 8823
//! - RFC 9773
//!
//! Conventions:
//! - URLs are plain [`String`]s. ACME compares URLs byte-for-byte (e.g. the
//!   `url` JWS header against the request URL), so they are never normalized.
//! - Timestamps are [`Timestamp`]s, (de)serialized as RFC 3339.
//! - Registries that the RFCs leave open (identifier types, challenge types,
//!   error types, JWS algorithms) are enums with an `Other(String)` variant, so
//!   unknown values survive a round trip. Closed sets (object statuses) are
//!   plain enums.

#[macro_use]
mod macros;

mod account;
mod authorization;
mod base64url;
mod directory;
mod identifier;
mod jose;
mod order;
mod problem;
mod renewal;
mod revocation;

pub use jiff::Timestamp;

pub use self::{
    account::{Account, AccountStatus, AccountUpdate, KeyChange, NewAccount, OrderList},
    authorization::{
        ACME_IDENTIFIER_OID, ACME_TLS_ALPN_PROTOCOL, Authorization, AuthorizationStatus,
        AuthorizationUpdate, Challenge, ChallengeResponse, ChallengeStatus, ChallengeType,
        NewAuthorization,
    },
    base64url::Base64Url,
    directory::{Directory, DirectoryMeta},
    identifier::{Identifier, IdentifierType},
    jose::{FlattenedJws, Jwk, JwsDecodeError, JwsKey, ProtectedHeader, SignatureAlgorithm},
    order::{Finalize, NewOrder, Order, OrderStatus},
    problem::{ErrorType, Problem},
    renewal::{CertId, ParseCertIdError, RenewalInfo, SuggestedWindow},
    revocation::{InvalidRevocationReason, RevocationReason, RevokeCertificate},
};

/// Media type of every ACME request body (RFC 8555 Section 6.2).
pub const CONTENT_TYPE_JOSE_JSON: &str = "application/jose+json";
/// Media type of error responses (RFC 8555 Section 6.7).
pub const CONTENT_TYPE_PROBLEM_JSON: &str = "application/problem+json";
/// Default media type of a certificate download (RFC 8555 Section 7.4.2).
pub const CONTENT_TYPE_PEM_CERTIFICATE_CHAIN: &str = "application/pem-certificate-chain";
/// Header carrying a fresh anti-replay nonce (RFC 8555 Section 6.5.1).
pub const HEADER_REPLAY_NONCE: &str = "Replay-Nonce";
