//! Which CSRs are passed on to the CA.
//!
//! AD CS takes the CSR for more than a public key and names: Microsoft's
//! own extensions and attributes in it can choose the certificate template,
//! add subject alternative names, map the certificate to a domain account
//! or, on unpatched CAs, override the template's extended key usages
//! (CVE-2024-49019). The CSR comes from an ACME client, but the request is
//! made with the rights of this server's account. As the CSR is signed, it
//! cannot be cleaned up, so any that has more in it than an ACME client
//! needs is refused.

use a2c_proto::{ErrorType, Problem};
use x509_parser::{
    certification_request::X509CertificationRequest,
    cri_attributes::ParsedCriAttribute,
    extensions::{GeneralName, ParsedExtension, X509Extension},
    oid_registry::{OID_X509_COMMON_NAME, Oid, asn1_rs::oid},
    prelude::FromDer,
};

/// `id-pe-tlsfeature` (RFC 7633), for OCSP Must-Staple.
const OID_TLS_FEATURE: Oid<'static> = oid!(1.3.6.1.5.5.7.1.24);

/// Checks that `csr` asks for nothing but the names the server core has
/// checked, for a TLS certificate.
pub fn check(csr: &[u8]) -> Result<(), Box<Problem>> {
    let Ok(([], csr)) = X509CertificationRequest::from_der(csr) else {
        return Err(refused("not a DER-encoded PKCS#10 request"));
    };
    let info = &csr.certification_request_info;

    if let Some(attribute) = info
        .subject
        .iter_attributes()
        .find(|attribute| *attribute.attr_type() != OID_X509_COMMON_NAME)
    {
        return Err(refused(format!(
            "the subject may have a common name only, not {}",
            attribute.attr_type()
        )));
    }

    let mut extensions: Option<&[X509Extension<'_>]> = None;
    for attribute in info.attributes() {
        match attribute.parsed_attribute() {
            ParsedCriAttribute::ExtensionRequest(request) if extensions.is_none() => {
                extensions = Some(&request.extensions);
            }
            ParsedCriAttribute::ExtensionRequest(_) => {
                return Err(refused("more than one extension request"));
            }
            _ => {
                return Err(refused(format!(
                    "the attribute {} is not allowed",
                    attribute.oid
                )));
            }
        }
    }
    let extensions = extensions.unwrap_or_default();
    for (index, extension) in extensions.iter().enumerate() {
        if extensions[..index]
            .iter()
            .any(|earlier| earlier.oid == extension.oid)
        {
            return Err(refused(format!("duplicate extension {}", extension.oid)));
        }
        check_extension(extension)?;
    }
    Ok(())
}

fn check_extension(extension: &X509Extension<'_>) -> Result<(), Box<Problem>> {
    match extension.parsed_extension() {
        // The core has compared these with the order.
        ParsedExtension::SubjectAlternativeName(san)
            if san.general_names.iter().all(|name| {
                matches!(name, GeneralName::DNSName(_) | GeneralName::IPAddress(_))
            }) =>
        {
            Ok(())
        }
        ParsedExtension::SubjectAlternativeName(_) => Err(refused(
            "only DNS names and IP addresses are allowed as subject alternative names",
        )),
        ParsedExtension::KeyUsage(usage) if !usage.key_cert_sign() && !usage.crl_sign() => Ok(()),
        ParsedExtension::KeyUsage(_) => Err(refused(
            "a key usage of certificate authorities is not allowed",
        )),
        ParsedExtension::BasicConstraints(constraints) if !constraints.ca => Ok(()),
        ParsedExtension::BasicConstraints(_) => Err(refused(
            "certificates of certificate authorities are not allowed",
        )),
        ParsedExtension::ExtendedKeyUsage(usage)
            if !usage.any
                && !usage.code_signing
                && !usage.email_protection
                && !usage.time_stamping
                && !usage.ocsp_signing
                && usage.other.is_empty() =>
        {
            Ok(())
        }
        ParsedExtension::ExtendedKeyUsage(_) => Err(refused(
            "only the extended key usages serverAuth and clientAuth are allowed",
        )),
        ParsedExtension::SubjectKeyIdentifier(_) => Ok(()),
        _ if extension.oid == OID_TLS_FEATURE => Ok(()),
        // Among them known ones that failed to parse.
        _ => Err(refused(format!(
            "the extension {} is not allowed",
            extension.oid
        ))),
    }
}

fn refused(detail: impl Into<String>) -> Box<Problem> {
    Box::new(Problem::new(ErrorType::BadCsr, detail))
}
