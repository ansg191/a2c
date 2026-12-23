//! The chain of an issued certificate.

use x509_parser::{
    asn1_rs::{Any, Class, FromBer, Tag, oid},
    extensions::ParsedExtension,
    prelude::{FromDer, X509Certificate},
};

/// The DER-encoded certificates in a CMS `SignedData` (RFC 5652 Section
/// 5.1), in no particular order. `None` if it is not one.
///
/// Its signature is not checked: the response came over a connection whose
/// messages are.
pub fn certificates(cms: &[u8]) -> Option<Vec<Vec<u8>>> {
    // ContentInfo ::= SEQUENCE { contentType, content [0] EXPLICIT }
    let (_, content_info) = Any::from_ber(cms).ok()?;
    content_info.tag().assert_eq(Tag::Sequence).ok()?;
    let (rest, content_type) = Any::from_ber(content_info.data).ok()?;
    if content_type.oid().ok()? != oid!(1.2.840.113549.1.7.2) {
        return None;
    }
    let (_, content) = Any::from_ber(rest).ok()?;
    let (_, signed_data) = Any::from_ber(content.data).ok()?;
    signed_data.tag().assert_eq(Tag::Sequence).ok()?;

    // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo,
    //     certificates [0] IMPLICIT SET OF CertificateChoices OPTIONAL, … }
    let mut rest = signed_data.data;
    while !rest.is_empty() {
        let (after, field) = Any::from_ber(rest).ok()?;
        rest = after;
        if field.class() != Class::ContextSpecific || field.tag() != Tag(0) {
            continue;
        }
        let mut certificates = Vec::new();
        let mut set = field.data;
        while !set.is_empty() {
            let (after, choice) = Any::from_ber(set).ok()?;
            // The other choices are obsolete or not X.509.
            if choice.class() == Class::Universal && choice.tag() == Tag::Sequence {
                certificates.push(set[..set.len() - after.len()].to_vec());
            }
            set = after;
        }
        return Some(certificates);
    }
    Some(Vec::new())
}

/// `leaf` followed by those of `candidates` that lead up from it, each one
/// certifying the one before, as far as they go.
pub fn build(leaf: Vec<u8>, mut candidates: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let mut chain = vec![leaf];
    loop {
        let last = chain.last().expect("the chain has the leaf");
        let Some(next) = parse(last)
            .filter(|last| last.subject().as_raw() != last.issuer().as_raw())
            .and_then(|last| {
                candidates.iter().position(|candidate| {
                    parse(candidate).is_some_and(|candidate| certifies(&candidate, &last))
                })
            })
        else {
            return chain;
        };
        // Taking it out of the candidates also makes this end.
        chain.push(candidates.swap_remove(next));
    }
}

fn parse(der: &[u8]) -> Option<X509Certificate<'_>> {
    match X509Certificate::from_der(der) {
        Ok(([], certificate)) => Some(certificate),
        _ => None,
    }
}

/// Whether `issuer` is named as the issuer of `certificate`. A CA renewed
/// with a new key keeps its name, so the key identifiers count too.
fn certifies(issuer: &X509Certificate<'_>, certificate: &X509Certificate<'_>) -> bool {
    if issuer.subject().as_raw() != certificate.issuer().as_raw() {
        return false;
    }
    let authority =
        certificate
            .extensions()
            .iter()
            .find_map(|extension| match extension.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(id) => id.key_identifier.as_ref(),
                _ => None,
            });
    let subject =
        issuer
            .extensions()
            .iter()
            .find_map(|extension| match extension.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) => Some(id),
                _ => None,
            });
    authority
        .zip(subject)
        .is_none_or(|(authority, subject)| authority == subject)
}
