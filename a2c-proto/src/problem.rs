use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Identifier, SignatureAlgorithm};

string_enum! {
    /// Problem document type URI.
    ///
    /// Covers the `urn:ietf:params:acme:error:` namespace of RFC 8555 Section 6.7
    /// plus `alreadyReplaced` from RFC 9773 Section 7.4.
    pub enum ErrorType {
        AccountDoesNotExist => "urn:ietf:params:acme:error:accountDoesNotExist",
        AlreadyReplaced => "urn:ietf:params:acme:error:alreadyReplaced",
        AlreadyRevoked => "urn:ietf:params:acme:error:alreadyRevoked",
        BadCsr => "urn:ietf:params:acme:error:badCSR",
        BadNonce => "urn:ietf:params:acme:error:badNonce",
        BadPublicKey => "urn:ietf:params:acme:error:badPublicKey",
        BadRevocationReason => "urn:ietf:params:acme:error:badRevocationReason",
        BadSignatureAlgorithm => "urn:ietf:params:acme:error:badSignatureAlgorithm",
        Caa => "urn:ietf:params:acme:error:caa",
        Compound => "urn:ietf:params:acme:error:compound",
        Connection => "urn:ietf:params:acme:error:connection",
        Dns => "urn:ietf:params:acme:error:dns",
        ExternalAccountRequired => "urn:ietf:params:acme:error:externalAccountRequired",
        IncorrectResponse => "urn:ietf:params:acme:error:incorrectResponse",
        InvalidContact => "urn:ietf:params:acme:error:invalidContact",
        Malformed => "urn:ietf:params:acme:error:malformed",
        OrderNotReady => "urn:ietf:params:acme:error:orderNotReady",
        RateLimited => "urn:ietf:params:acme:error:rateLimited",
        RejectedIdentifier => "urn:ietf:params:acme:error:rejectedIdentifier",
        ServerInternal => "urn:ietf:params:acme:error:serverInternal",
        Tls => "urn:ietf:params:acme:error:tls",
        Unauthorized => "urn:ietf:params:acme:error:unauthorized",
        UnsupportedContact => "urn:ietf:params:acme:error:unsupportedContact",
        UnsupportedIdentifier => "urn:ietf:params:acme:error:unsupportedIdentifier",
        UserActionRequired => "urn:ietf:params:acme:error:userActionRequired",
        /// The RFC 7807 default when a problem document has no `type`.
        AboutBlank => "about:blank",
    }
}

/// An RFC 7807 problem document as used by ACME (RFC 8555 Section 6.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub struct Problem {
    #[serde(rename = "type", default = "about_blank")]
    pub kind: ErrorType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// HTTP status code of the response carrying this problem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// Finer-grained errors, e.g. one per rejected identifier (Section 6.7.1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subproblems: Vec<Problem>,
    /// The identifier a subproblem is about. Must not be set on a top-level
    /// problem (Section 6.7.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<Identifier>,
    /// Algorithms the server accepts. Required when `kind` is
    /// [`ErrorType::BadSignatureAlgorithm`] (Section 6.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub algorithms: Vec<SignatureAlgorithm>,
}

fn about_blank() -> ErrorType {
    ErrorType::AboutBlank
}

impl Problem {
    /// A problem with only a type and a human-readable detail.
    pub fn new(kind: ErrorType, detail: impl Into<String>) -> Self {
        Self {
            kind,
            title: None,
            detail: Some(detail.into()),
            status: None,
            instance: None,
            subproblems: Vec::new(),
            identifier: None,
            algorithms: Vec::new(),
        }
    }
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.as_str())?;
        if let Some(detail) = self.detail.as_ref().or(self.title.as_ref()) {
            write!(f, ": {detail}")?;
        }
        Ok(())
    }
}
