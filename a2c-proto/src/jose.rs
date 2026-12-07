//! The subset of JOSE that ACME uses (RFC 8555 Section 6.2).

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::Base64Url;

string_enum! {
    /// JWS `alg` header value (RFC 7518 Section 3.1, RFC 8037 Section 3.1).
    ///
    /// The HMAC algorithms only appear in external account bindings
    /// (RFC 8555 Section 7.3.4); request signatures must not use a MAC.
    pub enum SignatureAlgorithm {
        Es256 => "ES256",
        Es384 => "ES384",
        Es512 => "ES512",
        Rs256 => "RS256",
        Rs384 => "RS384",
        Rs512 => "RS512",
        Ps256 => "PS256",
        Ps384 => "PS384",
        Ps512 => "PS512",
        EdDsa => "EdDSA",
        Hs256 => "HS256",
        Hs384 => "HS384",
        Hs512 => "HS512",
    }
}

/// A public key in JWK form (RFC 7517).
///
/// Only the members required for each key type are kept; optional members
/// such as `alg`, `use` or `kid` are dropped on deserialization. Unknown key
/// types fail to deserialize.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kty")]
pub enum Jwk {
    /// Elliptic curve key (RFC 7518 Section 6.2.1).
    #[serde(rename = "EC")]
    Ec {
        crv: String,
        x: Base64Url,
        y: Base64Url,
    },
    /// RSA key (RFC 7518 Section 6.3.1).
    #[serde(rename = "RSA")]
    Rsa { n: Base64Url, e: Base64Url },
    /// Octet key pair, e.g. Ed25519 (RFC 8037 Section 2).
    #[serde(rename = "OKP")]
    Okp { crv: String, x: Base64Url },
}

impl Jwk {
    /// The canonical JSON form whose SHA-256 digest is the JWK thumbprint
    /// (RFC 7638 Section 3): required members only, sorted, no whitespace.
    #[must_use]
    pub fn thumbprint_input(&self) -> String {
        // `crv` is the only free-form member, so it is the only one that
        // needs JSON string escaping.
        let quote = |s: &str| serde_json::Value::from(s).to_string();
        match self {
            Self::Ec { crv, x, y } => {
                format!(r#"{{"crv":{},"kty":"EC","x":"{x}","y":"{y}"}}"#, quote(crv))
            }
            Self::Rsa { n, e } => format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#),
            Self::Okp { crv, x } => {
                format!(r#"{{"crv":{},"kty":"OKP","x":"{x}"}}"#, quote(crv))
            }
        }
    }
}

/// The JWS protected header of an ACME request (RFC 8555 Section 6.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedHeader {
    pub alg: SignatureAlgorithm,
    /// Anti-replay nonce. Required on every request to the server, absent on
    /// the inner JWS of a key change (Section 7.3.5) and on an external account
    /// binding (Section 7.3.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// The URL the request is sent to (Section 6.4).
    pub url: String,
    /// The signing key itself. Mutually exclusive with `kid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwk: Option<Jwk>,
    /// The account URL, or the MAC key identifier in an external account
    /// binding. Mutually exclusive with `jwk`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

impl ProtectedHeader {
    /// How the signer identifies its key, or `None` if the header violates
    /// Section 6.2 by carrying both `jwk` and `kid`, or neither.
    #[must_use]
    pub fn key(&self) -> Option<JwsKey<'_>> {
        match (&self.jwk, &self.kid) {
            (Some(jwk), None) => Some(JwsKey::Jwk(jwk)),
            (None, Some(kid)) => Some(JwsKey::Kid(kid)),
            _ => None,
        }
    }
}

/// The key identification of a [`ProtectedHeader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwsKey<'a> {
    /// Embedded public key: newAccount, revokeCert by certificate key, and the
    /// inner JWS of a key change.
    Jwk(&'a Jwk),
    /// Key identifier: everything else.
    Kid(&'a str),
}

/// A JWS in flattened JSON serialization (RFC 7515 Section 7.2.2), the body of every
/// ACME POST.
///
/// `protected` and `payload` stay base64url-encoded because the signature is
/// computed over exactly those characters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlattenedJws {
    pub protected: String,
    pub payload: String,
    pub signature: Base64Url,
}

impl FlattenedJws {
    /// The bytes the signature covers (RFC 7515 Section 5.1).
    #[must_use]
    pub fn signing_input(&self) -> String {
        format!("{}.{}", self.protected, self.payload)
    }

    /// Whether this is a POST-as-GET request, i.e. the payload is the empty
    /// string (RFC 8555 Section 6.3).
    #[must_use]
    pub fn is_post_as_get(&self) -> bool {
        self.payload.is_empty()
    }

    /// Decodes the protected header. This does not verify the signature.
    pub fn header(&self) -> Result<ProtectedHeader, JwsDecodeError> {
        decode_json(&self.protected)
    }

    /// Decodes the payload. This does not verify the signature.
    ///
    /// Fails on a POST-as-GET request, whose payload is not JSON; check
    /// [`is_post_as_get`](Self::is_post_as_get) first.
    pub fn payload<T: DeserializeOwned>(&self) -> Result<T, JwsDecodeError> {
        decode_json(&self.payload)
    }
}

fn decode_json<T: DeserializeOwned>(encoded: &str) -> Result<T, JwsDecodeError> {
    let bytes = Base64Url::decode(encoded)?;
    Ok(serde_json::from_slice(&bytes.0)?)
}

/// Failure to decode a part of a [`FlattenedJws`].
#[derive(Debug, thiserror::Error)]
pub enum JwsDecodeError {
    /// The part is not valid unpadded base64url.
    #[error("JWS part is not valid base64url")]
    Base64(#[from] base64::DecodeError),
    /// The decoded part is not the expected JSON.
    #[error("JWS part is not the expected JSON")]
    Json(#[from] serde_json::Error),
}
