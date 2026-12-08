//! Syntax checks on the identifiers of a new order.

use std::net::IpAddr;

use a2c_proto::{ErrorType, Identifier, IdentifierType, Problem};

/// An order identifier that passed the syntax checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Checked {
    /// The identifier in canonical form, as stored on the order.
    pub identifier: Identifier,
    /// What the authorization is for: `identifier` without any `*.` prefix.
    pub base: Identifier,
    pub wildcard: bool,
}

/// Checks and canonicalizes an identifier. The error is a subproblem naming
/// the identifier.
#[expect(
    clippy::result_large_err,
    reason = "the problem is the product here, not an exceptional path"
)]
pub(crate) fn check(identifier: &Identifier) -> Result<Checked, Problem> {
    let reject = |kind, detail: &str| {
        let mut problem = Problem::new(kind, detail);
        problem.identifier = Some(identifier.clone());
        problem
    };
    match identifier.kind {
        IdentifierType::Dns => {
            let name = identifier.value.to_ascii_lowercase();
            let (base, wildcard) = match name.strip_prefix("*.") {
                Some(base) => (base, true),
                None => (name.as_str(), false),
            };
            check_dns_name(base).map_err(|detail| reject(ErrorType::Malformed, detail))?;
            Ok(Checked {
                base: Identifier::dns(base),
                identifier: Identifier::dns(name.clone()),
                wildcard,
            })
        }
        IdentifierType::Ip => {
            // RFC 8738 Section 3: the textual form of RFC 1123 / RFC 5952,
            // which is what `IpAddr` prints.
            let addr: IpAddr = identifier
                .value
                .parse()
                .map_err(|_| reject(ErrorType::Malformed, "not an IP address"))?;
            let identifier = Identifier::ip(addr);
            Ok(Checked {
                base: identifier.clone(),
                identifier,
                wildcard: false,
            })
        }
        _ => Err(reject(
            ErrorType::UnsupportedIdentifier,
            "only dns and ip identifiers are supported",
        )),
    }
}

/// Checks a lowercased host name, without wildcard: LDH labels of 1 to 63
/// characters, 253 characters in all.
fn check_dns_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 253 {
        return Err("DNS name must be between 1 and 253 characters");
    }
    if name.parse::<IpAddr>().is_ok() {
        return Err("an IP address is not a DNS name");
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("DNS labels must be between 1 and 63 characters");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("DNS labels must not start or end with a hyphen");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("DNS names may only contain letters, digits and hyphens; \
                 internationalized names must be in A-label form");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_names() {
        let checked = check(&Identifier::dns("*.Example.ORG")).unwrap();
        assert_eq!(checked.identifier, Identifier::dns("*.example.org"));
        assert_eq!(checked.base, Identifier::dns("example.org"));
        assert!(checked.wildcard);

        assert!(
            !check(&Identifier::dns("xn--bcher-kva.example"))
                .unwrap()
                .wildcard
        );
        for bad in [
            "",
            "example..org",
            "*.*.example.org",
            "foo.*.example.org",
            "-a.example.org",
            "a_b.example.org",
            "bücher.example",
            "example.org.",
            "192.0.2.1",
        ] {
            let problem = check(&Identifier::dns(bad)).unwrap_err();
            assert_eq!(problem.kind, ErrorType::Malformed, "{bad}");
            assert_eq!(problem.identifier, Some(Identifier::dns(bad)));
        }
    }

    #[test]
    fn ip_addresses() {
        let v6 = Identifier {
            kind: IdentifierType::Ip,
            value: "2001:DB8:0:0::1".into(),
        };
        assert_eq!(check(&v6).unwrap().identifier.value, "2001:db8::1");
        let bad = Identifier {
            kind: IdentifierType::Ip,
            value: "example.org".into(),
        };
        assert!(check(&bad).is_err());
    }

    #[test]
    fn other_types() {
        let problem = check(&Identifier::email("a@example.org")).unwrap_err();
        assert_eq!(problem.kind, ErrorType::UnsupportedIdentifier);
    }
}
