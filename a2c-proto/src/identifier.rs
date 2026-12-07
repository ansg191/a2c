use std::net::IpAddr;

use serde::{Deserialize, Serialize};

string_enum! {
    /// ACME identifier type (RFC 8555 Section 9.7.7).
    pub enum IdentifierType {
        /// A fully qualified domain name (RFC 8555 Section 7.1.4).
        Dns => "dns",
        /// An IPv4 or IPv6 address (RFC 8738).
        Ip => "ip",
        /// An email address (RFC 8823).
        Email => "email",
    }
}

/// An identifier a certificate can be issued for (RFC 8555 Section 7.1.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Identifier {
    #[serde(rename = "type")]
    pub kind: IdentifierType,
    pub value: String,
}

impl Identifier {
    /// A `dns` identifier. Wildcards (`*.example.org`) are only valid in a
    /// newOrder request, never in an authorization.
    pub fn dns(name: impl Into<String>) -> Self {
        Self {
            kind: IdentifierType::Dns,
            value: name.into(),
        }
    }

    /// An `ip` identifier, in the textual form RFC 8738 Section 3 requires.
    #[must_use]
    pub fn ip(addr: IpAddr) -> Self {
        Self {
            kind: IdentifierType::Ip,
            value: addr.to_string(),
        }
    }

    /// An `email` identifier (RFC 8823 Section 3).
    pub fn email(address: impl Into<String>) -> Self {
        Self {
            kind: IdentifierType::Email,
            value: address.into(),
        }
    }
}
