//! ACME Renewal Information (RFC 9773).

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::{Base64Url, Timestamp};

/// The renewal information object (RFC 9773 Section 4.2).
///
/// Fetched with a plain unauthenticated GET of
/// `{directory.renewalInfo}/{CertId}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewalInfo {
    #[serde(rename = "suggestedWindow")]
    pub suggested_window: SuggestedWindow,
    /// A page explaining why the window is what it is.
    #[serde(
        rename = "explanationURL",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub explanation_url: Option<String>,
}

/// The period in which the server suggests renewing (RFC 9773 Section 4.2).
///
/// A window whose `end` is not after its `start` is invalid; deserialization
/// does not check this.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestedWindow {
    pub start: Timestamp,
    pub end: Timestamp,
}

/// Unique identifier of a certificate (RFC 9773 Section 4.1).
///
/// On the wire: `base64url(key_identifier) "." base64url(serial)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CertId {
    /// The `keyIdentifier` of the certificate's Authority Key Identifier
    /// extension.
    pub key_identifier: Base64Url,
    /// The DER content octets of the certificate's serial number, i.e.
    /// big-endian two's complement including any leading zero byte.
    pub serial: Base64Url,
}

impl fmt::Display for CertId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.key_identifier, self.serial)
    }
}

impl FromStr for CertId {
    type Err = ParseCertIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (key_identifier, serial) = s.split_once('.').ok_or(ParseCertIdError)?;
        if key_identifier.is_empty() || serial.is_empty() {
            return Err(ParseCertIdError);
        }
        Ok(Self {
            key_identifier: key_identifier.parse().map_err(|_| ParseCertIdError)?,
            serial: serial.parse().map_err(|_| ParseCertIdError)?,
        })
    }
}

impl Serialize for CertId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CertId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

/// A string that is not a valid [`CertId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("certificate identifier is not two base64url strings joined by '.'")]
pub struct ParseCertIdError;
