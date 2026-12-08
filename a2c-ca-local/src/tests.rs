use std::net::{IpAddr, Ipv4Addr};

use a2c_proto::{Identifier, Timestamp};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, PKCS_RSA_SHA256, RsaKeySize,
};
use rustls_pki_types::{PrivatePkcs8KeyDer, pem::PemObject};
use x509_parser::{
    extensions::{GeneralName, ParsedExtension},
    oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME,
};

use super::*;

const HOUR: Duration = Duration::from_hours(1);
const DAY: Duration = Duration::from_hours(24);
/// 2026-12-08T00:00:00Z.
const NOW: Timestamp = Timestamp::constant(1_796_688_000, 0);

struct Ca {
    certificate: CertificateDer<'static>,
    key: KeyPair,
}

fn key_der(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivatePkcs8KeyDer::from(key.serialize_der()).into()
}

/// A self-signed CA certificate, valid from `not_before` until `not_after`.
fn ca_between(not_before: Timestamp, not_after: Timestamp) -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    params.not_before = to_offset_date_time(not_before);
    params.not_after = to_offset_date_time(not_after);
    let certificate = params.self_signed(&key).unwrap().der().clone();
    Ca { certificate, key }
}

fn ca() -> Ca {
    ca_between(NOW - 365 * DAY, NOW + 10 * 365 * DAY)
}

fn local_ca(ca: &Ca) -> LocalCa {
    LocalCa::builder(vec![ca.certificate.clone()], key_der(&ca.key))
        .build()
        .unwrap()
}

fn csr(key: &KeyPair, names: &[&str]) -> Vec<u8> {
    let params = CertificateParams::new(
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    params.serialize_request(key).unwrap().der().to_vec()
}

fn request(identifiers: Vec<Identifier>, csr: Vec<u8>) -> IssuanceRequest {
    IssuanceRequest {
        order_id: "order".into(),
        account_id: "account".into(),
        identifiers,
        csr,
        not_before: None,
        not_after: None,
        now: NOW,
    }
}

fn simple_request() -> IssuanceRequest {
    let key = KeyPair::generate().unwrap();
    request(
        vec![Identifier::dns("example.org")],
        csr(&key, &["example.org"]),
    )
}

async fn issue(ca: &LocalCa, request: &IssuanceRequest) -> Result<Vec<Vec<u8>>, CaError> {
    match ca.issue(request).await? {
        Issuance::Issued(chain) => Ok(chain),
        Issuance::Pending(_) => panic!("the local CA never defers"),
    }
}

fn parse(der: &[u8]) -> X509Certificate<'_> {
    let (rest, certificate) = X509Certificate::from_der(der).unwrap();
    assert!(rest.is_empty());
    certificate
}

fn validity(der: &[u8]) -> (Timestamp, Timestamp) {
    let validity = parse(der).validity().clone();
    (
        Timestamp::from_second(validity.not_before.timestamp()).unwrap(),
        Timestamp::from_second(validity.not_after.timestamp()).unwrap(),
    )
}

fn rejection(result: Result<Vec<Vec<u8>>, CaError>) -> Problem {
    match result {
        Err(CaError::Rejected(problem)) => *problem,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

#[tokio::test]
async fn issues_for_the_order_identifiers() {
    let ca_material = ca();
    let ca = local_ca(&ca_material);
    let key = KeyPair::generate().unwrap();
    let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let request = request(
        vec![
            Identifier::dns("example.org"),
            Identifier::dns("*.example.org"),
            Identifier::ip(ip),
        ],
        csr(&key, &["example.org", "*.example.org", "192.0.2.1"]),
    );

    let chain = issue(&ca, &request).await.unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1], ca_material.certificate.as_ref());

    let certificate = parse(&chain[0]);
    let issuer = parse(&chain[1]);
    certificate
        .verify_signature(Some(issuer.public_key()))
        .unwrap();
    assert_eq!(certificate.issuer(), issuer.subject());
    assert_eq!(certificate.subject().iter().count(), 0);
    assert_eq!(
        certificate.public_key().subject_public_key.data.as_ref(),
        key.der_bytes()
    );
    assert_eq!(certificate.raw_serial().len(), SERIAL_BYTES);

    let san = certificate
        .get_extension_unique(&OID_X509_EXT_SUBJECT_ALT_NAME)
        .unwrap()
        .unwrap();
    assert!(san.critical, "SAN must be critical with an empty subject");
    let ParsedExtension::SubjectAlternativeName(san) = san.parsed_extension() else {
        panic!("SAN did not parse");
    };
    assert_eq!(
        san.general_names,
        [
            GeneralName::DNSName("example.org"),
            GeneralName::DNSName("*.example.org"),
            GeneralName::IPAddress(&[192, 0, 2, 1]),
        ]
    );

    let key_usage = certificate.key_usage().unwrap().unwrap().value;
    assert!(key_usage.digital_signature());
    assert!(!key_usage.key_encipherment());
    assert!(!key_usage.key_cert_sign());
    let eku = certificate.extended_key_usage().unwrap().unwrap().value;
    assert!(eku.server_auth);
    assert!(!eku.client_auth);
    let basic_constraints = certificate.basic_constraints().unwrap();
    assert!(basic_constraints.is_none_or(|bc| !bc.value.ca));

    let aki =
        certificate
            .extensions()
            .iter()
            .find_map(|extension| match extension.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(aki) => aki.key_identifier.clone(),
                _ => None,
            });
    let ski = issuer
        .extensions()
        .iter()
        .find_map(|extension| match extension.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(ski) => Some(ski.clone()),
            _ => None,
        });
    assert!(aki.is_some());
    assert_eq!(aki, ski);
}

#[tokio::test]
async fn serials_differ() {
    let ca = local_ca(&ca());
    let request = simple_request();
    let first = issue(&ca, &request).await.unwrap();
    let second = issue(&ca, &request).await.unwrap();
    assert_ne!(
        parse(&first[0]).raw_serial(),
        parse(&second[0]).raw_serial()
    );
}

#[tokio::test]
async fn rsa_keys_may_encipher() {
    let ca = local_ca(&ca());
    let key = KeyPair::generate_rsa_for(&PKCS_RSA_SHA256, RsaKeySize::_2048).unwrap();
    let request = request(
        vec![Identifier::dns("example.org")],
        csr(&key, &["example.org"]),
    );
    let chain = issue(&ca, &request).await.unwrap();
    let certificate = parse(&chain[0]);
    let key_usage = certificate.key_usage().unwrap().unwrap().value;
    assert!(key_usage.digital_signature());
    assert!(key_usage.key_encipherment());
}

#[tokio::test]
async fn default_validity_is_backdated() {
    let ca = local_ca(&ca());
    let chain = issue(&ca, &simple_request()).await.unwrap();
    let start = NOW - HOUR;
    assert_eq!(validity(&chain[0]), (start, start + 90 * DAY));
}

#[tokio::test]
async fn configured_validity_and_backdate() {
    let material = ca();
    let ca = LocalCa::builder(vec![material.certificate.clone()], key_der(&material.key))
        .cert_validity(7 * DAY)
        .backdate(Duration::ZERO)
        .build()
        .unwrap();
    let chain = issue(&ca, &simple_request()).await.unwrap();
    assert_eq!(validity(&chain[0]), (NOW, NOW + 7 * DAY));
}

#[tokio::test]
async fn requested_validity_is_honoured() {
    let ca = local_ca(&ca());
    let mut request = simple_request();
    request.not_before = Some(NOW + DAY);
    request.not_after = Some(NOW + 31 * DAY);
    let chain = issue(&ca, &request).await.unwrap();
    assert_eq!(validity(&chain[0]), (NOW + DAY, NOW + 31 * DAY));

    request.not_after = None;
    let chain = issue(&ca, &request).await.unwrap();
    assert_eq!(validity(&chain[0]), (NOW + DAY, NOW + 91 * DAY));
}

#[tokio::test]
async fn requested_validity_is_cut_to_what_the_ca_issues() {
    let ca = local_ca(&ca());
    let cases = [
        // Earlier than the backdate allows, as when finalized long after
        // the order: starts at the backdated start instead.
        (
            (Some(NOW - 2 * HOUR), Some(NOW + DAY)),
            (NOW - HOUR, NOW + DAY),
        ),
        // Longer than the certificate validity: ends early.
        (
            (None, Some(NOW + 100 * DAY)),
            (NOW - HOUR, NOW + 89 * DAY + 23 * HOUR),
        ),
        ((Some(NOW), Some(NOW + 100 * DAY)), (NOW, NOW + 90 * DAY)),
    ];
    for ((not_before, not_after), expected) in cases {
        let mut request = simple_request();
        request.not_before = not_before;
        request.not_after = not_after;
        let chain = issue(&ca, &request).await.unwrap();
        assert_eq!(
            validity(&chain[0]),
            expected,
            "{not_before:?}..{not_after:?}"
        );
    }
}

#[tokio::test]
async fn impossible_requested_validity_is_rejected() {
    let ca = local_ca(&ca());
    let cases = [
        // Ends before it starts.
        (Some(NOW + 2 * DAY), Some(NOW + DAY)),
        // Already over.
        (None, Some(NOW - 2 * HOUR)),
        (Some(NOW - 3 * HOUR), Some(NOW - 2 * HOUR)),
    ];
    for (not_before, not_after) in cases {
        let mut request = simple_request();
        request.not_before = not_before;
        request.not_after = not_after;
        let problem = rejection(issue(&ca, &request).await);
        assert_eq!(
            problem.kind,
            ErrorType::Malformed,
            "{not_before:?}..{not_after:?}"
        );
    }
}

#[tokio::test]
async fn validity_lies_within_the_ca_certificate() {
    // Started within the backdate.
    let ca_start = NOW - Duration::from_mins(30);
    let ca_end = NOW + 30 * DAY;
    let ca = local_ca(&ca_between(ca_start, ca_end));

    let chain = issue(&ca, &simple_request()).await.unwrap();
    assert_eq!(validity(&chain[0]), (ca_start, ca_end));

    let mut request = simple_request();
    request.not_after = Some(ca_end + DAY);
    let chain = issue(&ca, &request).await.unwrap();
    assert_eq!(validity(&chain[0]), (ca_start, ca_end));
}

#[tokio::test]
async fn invalid_ca_certificate_fails_without_blaming_the_client() {
    let expired = local_ca(&ca_between(NOW - 365 * DAY, NOW - DAY));
    let not_yet_valid = local_ca(&ca_between(NOW + DAY, NOW + 365 * DAY));
    let short_lived = local_ca(&ca_between(NOW - DAY, NOW + DAY));
    let mut starts_too_late = simple_request();
    starts_too_late.not_before = Some(NOW + 2 * DAY);

    for (ca, request) in [
        (&expired, simple_request()),
        (&not_yet_valid, simple_request()),
        (&short_lived, starts_too_late),
    ] {
        let result = issue(ca, &request).await;
        assert!(matches!(result, Err(CaError::Failed(_))), "{result:?}");
    }
}

#[tokio::test]
async fn email_identifiers_are_unsupported() {
    let ca = local_ca(&ca());
    let mut request = simple_request();
    request
        .identifiers
        .push(Identifier::email("someone@example.org"));
    let problem = rejection(issue(&ca, &request).await);
    assert_eq!(problem.kind, ErrorType::UnsupportedIdentifier);
}

#[tokio::test]
async fn garbage_csr_is_rejected() {
    let ca = local_ca(&ca());
    let mut request = simple_request();
    request.csr = b"not a csr".to_vec();
    let problem = rejection(issue(&ca, &request).await);
    assert_eq!(problem.kind, ErrorType::BadCsr);
}

#[tokio::test]
async fn revocation_is_accepted() {
    let ca = local_ca(&ca());
    let chain = issue(&ca, &simple_request()).await.unwrap();
    ca.revoke(&chain[0], Some(RevocationReason::KeyCompromise))
        .await
        .unwrap();
}

#[test]
fn builds_from_pem() {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let certificate = params.self_signed(&key).unwrap();
    let root = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    let chain_pem = format!("{}{}", certificate.pem(), root.pem());

    let chain = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let private_key = PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap();
    let ca = LocalCa::builder(chain, private_key).build().unwrap();
    assert_eq!(ca.chain.len(), 2);
    assert_eq!(&ca.chain[0], certificate.der());
}

#[test]
fn refuses_a_key_of_another_certificate() {
    let material = ca();
    let other = KeyPair::generate().unwrap();
    let result = LocalCa::builder(vec![material.certificate], key_der(&other)).build();
    assert!(matches!(result, Err(BuildError::KeyMismatch)), "{result:?}");
}

#[test]
fn refuses_an_end_entity_certificate() {
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec!["example.org".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let result = LocalCa::builder(vec![certificate.der().clone()], key_der(&key)).build();
    assert!(matches!(result, Err(BuildError::NotCa)), "{result:?}");
}

#[test]
fn refuses_an_empty_chain() {
    let key = KeyPair::generate().unwrap();
    let result = LocalCa::builder(Vec::new(), key_der(&key)).build();
    assert!(matches!(result, Err(BuildError::EmptyChain)), "{result:?}");
}

#[test]
fn refuses_a_ca_that_may_not_sign_certificates() {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let certificate = params.self_signed(&key).unwrap();
    let result = LocalCa::builder(vec![certificate.der().clone()], key_der(&key)).build();
    assert!(
        matches!(result, Err(BuildError::CannotSignCertificates)),
        "{result:?}"
    );
}

#[test]
fn refuses_garbage() {
    let material = ca();
    let result = LocalCa::builder(
        vec![CertificateDer::from(b"garbage".to_vec())],
        key_der(&material.key),
    )
    .build();
    assert!(
        matches!(result, Err(BuildError::MalformedCaCertificate)),
        "{result:?}"
    );
    let result = LocalCa::builder(
        vec![material.certificate],
        PrivatePkcs8KeyDer::from(b"garbage".to_vec()).into(),
    )
    .build();
    assert!(
        matches!(result, Err(BuildError::PrivateKey(_))),
        "{result:?}"
    );
}

#[test]
fn every_timestamp_converts() {
    for timestamp in [Timestamp::MIN, Timestamp::UNIX_EPOCH, Timestamp::MAX] {
        assert_eq!(
            to_offset_date_time(timestamp).unix_timestamp_nanos(),
            timestamp.as_nanosecond()
        );
    }
}
