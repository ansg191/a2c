use std::future::Future;

use a2c_proto::{ChallengeType, Identifier, Problem};

/// Proves that a client controls an identifier.
pub trait ChallengeValidator: Send + Sync {
    /// The challenge types to offer for an identifier, most preferred first.
    ///
    /// `wildcard` is set when the order asked for `*.` + the identifier; RFC
    /// 8555 leaves it to the server which methods may prove control of a
    /// whole subtree, and the usual answer is `dns-01` only.
    ///
    /// An empty list means the identifier cannot be validated, and the order
    /// containing it is refused.
    fn challenge_types(&self, identifier: &Identifier, wildcard: bool) -> Vec<ChallengeType>;

    /// Checks that the client has provisioned its response to a challenge.
    ///
    /// The error is recorded on the challenge and shown to the client. It
    /// should use the error type that says what went wrong: `connection`,
    /// `dns`, `tls`, `caa`, or `incorrectResponse` when the response was
    /// reachable but wrong.
    ///
    /// A failure is final: the challenge and its authorization become
    /// invalid. Retries, if wanted, are the validator's business.
    fn validate(
        &self,
        request: &ValidationRequest,
    ) -> impl Future<Output = Result<(), Problem>> + Send;
}

/// What a [`ChallengeValidator`] is asked to check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationRequest {
    /// Never a wildcard name; see `wildcard`.
    pub identifier: Identifier,
    /// Whether the authorization is for `*.` + `identifier`.
    pub wildcard: bool,
    pub kind: ChallengeType,
    pub token: String,
    /// `token "." base64url(account key thumbprint)` (RFC 8555 Section 8.1):
    /// the exact body `http-01` expects.
    pub key_authorization: String,
    /// SHA-256 of `key_authorization`. `dns-01` expects its base64url
    /// encoding in the TXT record, `tls-alpn-01` the raw digest in the
    /// `acmeIdentifier` extension.
    pub key_authorization_digest: [u8; 32],
}
