//! Drives the ACME flows end to end through the public API, with in-memory
//! doubles for the store, the CA and the validator.

mod support;

use a2c_api::{AuthorizationId, CertificateId, ChallengeId, OrderId};
use a2c_proto::{
    self as proto, AccountStatus, AuthorizationStatus, Base64Url, ChallengeStatus, ChallengeType,
    ErrorType, Identifier, Jwk, OrderStatus, Problem, RevocationReason, SignatureAlgorithm,
};
use rcgen::KeyPair;
use serde_json::{Value, json};
use support::*;

/// The last path segment of a resource URL: the resource's ID.
fn id(url: &str) -> &str {
    url.rsplit('/').next().unwrap()
}

/// A client with a registered account.
fn register(service: &TestService) -> Client {
    let mut client = Client::new();
    let url = service.urls().new_account();
    let payload = json!({ "contact": ["mailto:admin@example.org"], "termsOfServiceAgreed": true });
    let response =
        block_on(service.new_account(&client.request(service, &url, Some(&payload)))).unwrap();
    assert_eq!(response.status, 201);
    client.kid = response.location;
    client
}

fn new_order(service: &TestService, client: &Client, payload: &Value) -> (OrderId, proto::Order) {
    let url = service.urls().new_order();
    let response =
        block_on(service.new_order(&client.request(service, &url, Some(payload)))).unwrap();
    assert_eq!(response.status, 201);
    let order_id = OrderId::new(id(response.location.as_deref().unwrap()));
    (order_id, response.body)
}

fn order_for(service: &TestService, client: &Client, names: &[&str]) -> (OrderId, proto::Order) {
    let identifiers: Vec<Identifier> = names.iter().map(|&name| Identifier::dns(name)).collect();
    new_order(service, client, &json!({ "identifiers": identifiers }))
}

fn fetch_order(service: &TestService, client: &Client, order_id: &OrderId) -> proto::Order {
    let url = service.urls().order(order_id);
    block_on(service.order(order_id, &client.get(service, &url)))
        .unwrap()
        .body
}

fn fetch_authorization(service: &TestService, client: &Client, url: &str) -> proto::Authorization {
    let authorization_id = AuthorizationId::new(id(url));
    block_on(service.authorization(&authorization_id, &client.get(service, url)))
        .unwrap()
        .body
}

/// Responds to a challenge, without validating it.
fn post_challenge(
    service: &TestService,
    client: &Client,
    challenge_url: &str,
) -> a2c_service::ChallengeReply {
    let challenge_id = ChallengeId::new(id(challenge_url));
    let request = client.request(service, challenge_url, Some(&json!({})));
    block_on(service.challenge(&challenge_id, &request)).unwrap()
}

/// Responds to a challenge and runs its validation, as the reply says.
fn respond(service: &TestService, client: &Client, challenge_url: &str) -> proto::Challenge {
    let reply = post_challenge(service, client, challenge_url);
    if reply.validate {
        block_on(service.validate_challenge(&ChallengeId::new(id(challenge_url)))).unwrap();
    }
    reply.response.body
}

/// Completes the first challenge of every authorization of an order.
fn authorize(service: &TestService, client: &Client, order: &proto::Order) {
    for url in &order.authorizations {
        let authorization = fetch_authorization(service, client, url);
        respond(service, client, &authorization.challenges[0].url);
    }
}

fn finalize(
    service: &TestService,
    client: &Client,
    order_id: &OrderId,
    csr: &[u8],
) -> Result<a2c_service::Response<proto::Order>, a2c_service::Error> {
    let url = service.urls().finalize(order_id);
    let payload = json!({ "csr": Base64Url(csr.to_vec()) });
    block_on(service.finalize(order_id, &client.request(service, &url, Some(&payload))))
}

/// What [`issue`] leaves behind.
struct Issued {
    order_id: OrderId,
    certificate_id: CertificateId,
    /// The end-entity certificate, DER.
    leaf: Vec<u8>,
    /// The key the certificate certifies.
    key: KeyPair,
}

/// Takes an order for `names` all the way to a certificate.
fn issue(service: &TestService, client: &Client, payload: &Value, names: &[&str]) -> Issued {
    let (order_id, order) = new_order(service, client, payload);
    authorize(service, client, &order);
    let (csr, key) = csr(names);
    let order = finalize(service, client, &order_id, &csr).unwrap().body;
    assert_eq!(order.status, OrderStatus::Valid);
    let certificate_id = CertificateId::new(id(order.certificate.as_deref().unwrap()));
    let leaf = download(service, client, &certificate_id).remove(0);
    Issued {
        order_id,
        certificate_id,
        leaf,
        key,
    }
}

/// Downloads a certificate chain and decodes its PEM into DER.
fn download(
    service: &TestService,
    client: &Client,
    certificate_id: &CertificateId,
) -> Vec<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};

    let url = service.urls().certificate(certificate_id);
    let pem = block_on(service.certificate(certificate_id, &client.get(service, &url)))
        .unwrap()
        .body;
    pem.split("-----END CERTIFICATE-----\n")
        .filter(|block| !block.is_empty())
        .map(|block| {
            let body = block.strip_prefix("-----BEGIN CERTIFICATE-----\n").unwrap();
            assert!(body.lines().all(|line| line.len() <= 64));
            STANDARD.decode(body.replace('\n', "")).unwrap()
        })
        .collect()
}

fn revoke(
    service: &TestService,
    client: &Client,
    certificate: &[u8],
    reason: Option<i64>,
) -> Result<a2c_service::Response<()>, a2c_service::Error> {
    let url = service.urls().revoke_cert();
    let mut payload = json!({ "certificate": Base64Url(certificate.to_vec()) });
    if let Some(reason) = reason {
        payload["reason"] = reason.into();
    }
    block_on(service.revoke_certificate(&client.request(service, &url, Some(&payload))))
}

/// The RFC 9773 identifier of a certificate: the last path segment of its
/// renewal information URL.
fn cert_id(service: &TestService, issued: &Issued) -> String {
    let certificate = block_on(a2c_api::Store::certificate(
        service.store(),
        &issued.certificate_id,
    ))
    .unwrap()
    .unwrap();
    certificate.cert_id.unwrap().to_string()
}

#[test]
fn directory() {
    let service = service();
    let directory = service.directory().body;
    assert_eq!(directory.new_nonce, "https://acme.test/acme/new-nonce");
    assert_eq!(
        directory.renewal_info.as_deref(),
        Some("https://acme.test/acme/renewal-info")
    );
    assert_eq!(directory.new_authz, None);
    assert_eq!(directory.meta, None);
}

#[test]
fn issuance() {
    let service = service();
    let client = register(&service);
    let names = ["example.org", "*.example.org"];
    let (order_id, order) = order_for(&service, &client, &["Example.ORG", "*.example.org"]);

    assert_eq!(order.status, OrderStatus::Pending);
    assert_eq!(order.identifiers, names.map(Identifier::dns));
    assert_eq!(order.authorizations.len(), 2);
    assert_eq!(order.finalize, service.urls().finalize(&order_id));

    // The plain name can be validated either way, the wildcard only by DNS.
    let plain = fetch_authorization(&service, &client, &order.authorizations[0]);
    assert_eq!(plain.status, AuthorizationStatus::Pending);
    assert!(!plain.wildcard);
    assert_eq!(plain.challenges.len(), 2);
    let wildcard = fetch_authorization(&service, &client, &order.authorizations[1]);
    assert_eq!(wildcard.identifier, Identifier::dns("example.org"));
    assert!(wildcard.wildcard);
    let kinds: Vec<_> = wildcard.challenges.iter().map(|c| c.kind.clone()).collect();
    assert_eq!(kinds, [ChallengeType::Dns01]);

    // Responding moves the challenge to processing and validation settles it.
    let challenge = &plain.challenges[0];
    let response = respond(&service, &client, &challenge.url);
    assert_eq!(response.status, ChallengeStatus::Processing);
    {
        let requests = service.validator().requests.lock().unwrap();
        let token = challenge.token.as_deref().unwrap();
        assert_eq!(
            requests[0].key_authorization,
            format!("{token}.{}", client.thumbprint())
        );
        assert_eq!(requests[0].identifier, Identifier::dns("example.org"));
    }
    let plain = fetch_authorization(&service, &client, &order.authorizations[0]);
    assert_eq!(plain.status, AuthorizationStatus::Valid);
    assert_eq!(plain.challenges.len(), 1, "only the validated challenge");
    assert_eq!(plain.challenges[0].status, ChallengeStatus::Valid);
    assert!(plain.challenges[0].validated.is_some());

    // One authorization is not enough.
    assert_eq!(
        fetch_order(&service, &client, &order_id).status,
        OrderStatus::Pending
    );
    let (csr, _) = csr(&names);
    expect_error(
        finalize(&service, &client, &order_id, &csr),
        ErrorType::OrderNotReady,
        403,
    );

    respond(&service, &client, &wildcard.challenges[0].url);
    assert_eq!(
        fetch_order(&service, &client, &order_id).status,
        OrderStatus::Ready
    );

    let response = finalize(&service, &client, &order_id, &csr).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.location, Some(service.urls().order(&order_id)));
    assert_eq!(response.body.status, OrderStatus::Valid);
    let certificate_id = CertificateId::new(id(response.body.certificate.as_deref().unwrap()));
    assert_eq!(download(&service, &client, &certificate_id).len(), 2);

    // Finalizing twice is refused.
    expect_error(
        finalize(&service, &client, &order_id, &csr),
        ErrorType::OrderNotReady,
        403,
    );

    let url = service.urls().account_orders(&client.account_id());
    let orders =
        block_on(service.account_orders(&client.account_id(), &client.get(&service, &url)))
            .unwrap()
            .body;
    assert_eq!(orders.orders, [service.urls().order(&order_id)]);
}

#[test]
fn accounts() {
    let service = service();
    let mut client = register(&service);
    let url = service.urls().new_account();
    let account_id = client.account_id();
    let account_url = client.kid.clone().unwrap();

    // The same key again finds the account.
    client.kid = None;
    let request = client.request(&service, &url, Some(&json!({ "onlyReturnExisting": true })));
    let response = block_on(service.new_account(&request)).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(response.location.as_deref(), Some(account_url.as_str()));
    assert_eq!(response.body.contact, ["mailto:admin@example.org"]);
    client.kid = Some(account_url.clone());

    // An unknown key does not, and is not registered on the side.
    let stranger = Client::new();
    let request = stranger.request(&service, &url, Some(&json!({ "onlyReturnExisting": true })));
    expect_error(
        block_on(service.new_account(&request)),
        ErrorType::AccountDoesNotExist,
        400,
    );
    let request = stranger.request(&service, &url, Some(&json!({ "contact": ["tel:+123"] })));
    expect_error(
        block_on(service.new_account(&request)),
        ErrorType::UnsupportedContact,
        400,
    );

    // Update the contacts.
    let request = client.request(&service, &account_url, Some(&json!({ "contact": [] })));
    let response = block_on(service.account(&account_id, &request)).unwrap();
    assert!(response.body.contact.is_empty());

    // Nobody else can look at the account.
    let other = register(&service);
    expect_error(
        block_on(service.account(&account_id, &other.get(&service, &account_url))),
        ErrorType::Unauthorized,
        403,
    );

    // Deactivate; after that the account can do nothing.
    let request = client.request(
        &service,
        &account_url,
        Some(&json!({ "status": "deactivated" })),
    );
    let response = block_on(service.account(&account_id, &request)).unwrap();
    assert_eq!(response.body.status, AccountStatus::Deactivated);
    expect_error(
        block_on(service.account(&account_id, &client.get(&service, &account_url))),
        ErrorType::Unauthorized,
        403,
    );
}

#[test]
fn terms_of_service() {
    let mut config = a2c_service::Config::new(BASE);
    config.terms_of_service = Some("https://acme.test/terms".into());
    let service = service_with(config);
    let meta = service.directory().body.meta.unwrap();
    assert_eq!(
        meta.terms_of_service.as_deref(),
        Some("https://acme.test/terms")
    );

    let client = Client::new();
    let url = service.urls().new_account();
    expect_error(
        block_on(service.new_account(&client.request(&service, &url, Some(&json!({}))))),
        ErrorType::Malformed,
        400,
    );
    let request = client.request(
        &service,
        &url,
        Some(&json!({ "termsOfServiceAgreed": true })),
    );
    let response = block_on(service.new_account(&request)).unwrap();
    assert_eq!(response.body.terms_of_service_agreed, Some(true));
}

#[test]
fn key_change() {
    let service = service();
    let client = register(&service);
    let account_url = client.kid.clone().unwrap();
    let url = service.urls().key_change();

    let change = |new: &Client| {
        let mut header = new.header(&url, None);
        header.jwk = Some(new.jwk());
        header.kid = None;
        let payload = json!({ "account": account_url, "oldKey": client.jwk() });
        let inner = new.sign_raw(&header, Some(&payload));
        block_on(service.key_change(&client.request(&service, &url, Some(&inner))))
    };

    // A key that already has an account is refused, pointing at it.
    let taken = register(&service);
    let error = expect_error(change(&taken), ErrorType::Malformed, 409);
    assert_eq!(error.location, taken.kid);

    let mut new = Client::new();
    change(&new).unwrap();

    // The old key no longer works, the new one does.
    let account_id = client.account_id();
    expect_error(
        block_on(service.account(&account_id, &client.get(&service, &account_url))),
        ErrorType::Malformed,
        400,
    );
    new.kid = Some(account_url.clone());
    block_on(service.account(&account_id, &new.get(&service, &account_url))).unwrap();
}

#[test]
fn request_authentication() {
    let service = service();
    let client = register(&service);
    let account_id = client.account_id();
    let url = client.kid.clone().unwrap();
    let fetch = |jws: &proto::FlattenedJws| block_on(service.account(&account_id, jws));

    // A nonce works once.
    let request = client.get(&service, &url);
    fetch(&request).unwrap();
    expect_error(fetch(&request), ErrorType::BadNonce, 400);
    let request = client.sign_raw(&client.header(&url, None), None::<&()>);
    expect_error(fetch(&request), ErrorType::BadNonce, 400);
    let request = client.sign_raw(&client.header(&url, Some("made-up".into())), None::<&()>);
    expect_error(fetch(&request), ErrorType::BadNonce, 400);

    // A nonce expires.
    let request = client.get(&service, &url);
    advance(60 * 60);
    expect_error(fetch(&request), ErrorType::BadNonce, 400);

    // Signed for another URL.
    let request = client.get(&service, &service.urls().new_order());
    expect_error(fetch(&request), ErrorType::Unauthorized, 403);

    // A signature that does not verify does not use up the nonce.
    let good = client.get(&service, &url);
    let mut bad = good.clone();
    bad.signature.0[0] ^= 1;
    expect_error(fetch(&bad), ErrorType::Malformed, 400);
    fetch(&good).unwrap();

    // MAC algorithms cannot sign requests; the error lists what can.
    let nonce = block_on(service.new_nonce()).unwrap();
    let mut header = client.header(&url, Some(nonce));
    header.alg = SignatureAlgorithm::Hs256;
    let error = expect_error(
        fetch(&client.sign_raw(&header, None::<&()>)),
        ErrorType::BadSignatureAlgorithm,
        400,
    );
    assert!(
        error
            .problem
            .algorithms
            .contains(&SignatureAlgorithm::Es256)
    );

    // An algorithm that does not fit the key.
    header.alg = SignatureAlgorithm::Es384;
    expect_error(
        fetch(&client.sign_raw(&header, None::<&()>)),
        ErrorType::BadSignatureAlgorithm,
        400,
    );

    // Both or neither of jwk and kid.
    let mut header = client.header(&url, None);
    header.jwk = Some(client.jwk());
    expect_error(
        fetch(&client.sign_raw(&header, None::<&()>)),
        ErrorType::Malformed,
        400,
    );

    // An account that does not exist.
    let mut header = client.header(&url, None);
    header.kid = Some(format!("{BASE}/acme/account/nobody"));
    expect_error(
        fetch(&client.sign_raw(&header, None::<&()>)),
        ErrorType::AccountDoesNotExist,
        400,
    );

    // A resource fetched with a payload.
    let request = client.request(
        &service,
        &service.urls().account_orders(&account_id),
        Some(&json!({})),
    );
    expect_error(
        block_on(service.account_orders(&account_id, &request)),
        ErrorType::Malformed,
        400,
    );
}

#[test]
fn weak_keys_are_refused() {
    let service = service();
    let client = Client::new();
    let url = service.urls().new_account();
    let nonce = block_on(service.new_nonce()).unwrap();
    let mut header = client.header(&url, Some(nonce));
    header.alg = SignatureAlgorithm::Rs256;
    // A 1024-bit modulus: below the 2048-bit minimum.
    header.jwk = Some(Jwk::Rsa {
        n: Base64Url(vec![0xff; 128]),
        e: Base64Url(vec![1, 0, 1]),
    });
    expect_error(
        block_on(service.new_account(&client.sign_raw(&header, Some(&json!({}))))),
        ErrorType::BadPublicKey,
        400,
    );
}

#[test]
fn order_isolation() {
    let service = service();
    let owner = register(&service);
    let intruder = register(&service);
    let (order_id, order) = order_for(&service, &owner, &["example.org"]);

    let url = service.urls().order(&order_id);
    expect_error(
        block_on(service.order(&order_id, &intruder.get(&service, &url))),
        ErrorType::Unauthorized,
        403,
    );
    let url = &order.authorizations[0];
    let authorization_id = AuthorizationId::new(id(url));
    expect_error(
        block_on(service.authorization(&authorization_id, &intruder.get(&service, url))),
        ErrorType::Unauthorized,
        403,
    );
    let challenge_url = &fetch_authorization(&service, &owner, url).challenges[0].url;
    let challenge_id = ChallengeId::new(id(challenge_url));
    let request = intruder.request(&service, challenge_url, Some(&json!({})));
    expect_error(
        block_on(service.challenge(&challenge_id, &request)),
        ErrorType::Unauthorized,
        403,
    );

    let missing = OrderId::new("missing");
    let url = service.urls().order(&missing);
    expect_error(
        block_on(service.order(&missing, &owner.get(&service, &url))),
        ErrorType::Malformed,
        404,
    );
}

#[test]
fn refused_identifiers() {
    let service = service();
    let client = register(&service);
    let url = service.urls().new_order();
    let order = |payload: Value| {
        block_on(service.new_order(&client.request(&service, &url, Some(&payload))))
    };

    expect_error(
        order(json!({ "identifiers": [] })),
        ErrorType::Malformed,
        400,
    );

    let error = expect_error(
        order(json!({ "identifiers": [
            { "type": "dns", "value": "ok.example.org" },
            { "type": "email", "value": "a@example.org" },
            { "type": "dns", "value": "bad_name.example.org" },
            { "type": "dns", "value": "host.unvalidatable.test" },
        ] })),
        ErrorType::UnsupportedIdentifier,
        400,
    );
    let refused: Vec<_> = error
        .problem
        .subproblems
        .iter()
        .map(|p| (p.kind.clone(), p.identifier.clone().unwrap().value))
        .collect();
    assert_eq!(
        refused,
        [
            (ErrorType::UnsupportedIdentifier, "a@example.org".to_owned()),
            (ErrorType::Malformed, "bad_name.example.org".to_owned()),
            (
                ErrorType::RejectedIdentifier,
                "host.unvalidatable.test".to_owned()
            ),
        ]
    );

    // IP identifiers are accepted, in canonical form, and deduplicated.
    let (_, order) = new_order(
        &service,
        &client,
        &json!({ "identifiers": [
            { "type": "ip", "value": "2001:DB8::1" },
            { "type": "ip", "value": "2001:db8:0::1" },
        ] }),
    );
    assert_eq!(order.identifiers.len(), 1);
    assert_eq!(order.identifiers[0].value, "2001:db8::1");
}

#[test]
fn failed_validation() {
    let service = service();
    let client = register(&service);
    let (order_id, order) = order_for(&service, &client, &["example.org"]);
    let authorization = fetch_authorization(&service, &client, &order.authorizations[0]);

    *service.validator().fail_with.lock().unwrap() =
        Some(Problem::new(ErrorType::Connection, "connection refused"));
    respond(&service, &client, &authorization.challenges[0].url);

    let authorization = fetch_authorization(&service, &client, &order.authorizations[0]);
    assert_eq!(authorization.status, AuthorizationStatus::Invalid);
    let challenge = &authorization.challenges[0];
    assert_eq!(challenge.status, ChallengeStatus::Invalid);
    assert_eq!(
        challenge.error.as_ref().unwrap().kind,
        ErrorType::Connection
    );

    // The other challenge can no longer be attempted.
    let other = &authorization.challenges[1];
    let request = client.request(&service, &other.url, Some(&json!({})));
    expect_error(
        block_on(service.challenge(&ChallengeId::new(id(&other.url)), &request)),
        ErrorType::Malformed,
        400,
    );

    // The order is dead, and says why.
    let order = fetch_order(&service, &client, &order_id);
    assert_eq!(order.status, OrderStatus::Invalid);
    let cause = &order.error.unwrap().subproblems[0];
    assert_eq!(cause.kind, ErrorType::Connection);
    assert_eq!(cause.identifier, Some(Identifier::dns("example.org")));
}

#[test]
fn one_request_starts_validation() {
    let service = service();
    let client = register(&service);
    let (_, order) = order_for(&service, &client, &["example.org"]);
    let authorization = fetch_authorization(&service, &client, &order.authorizations[0]);
    let url = &authorization.challenges[0].url;
    let challenge_id = ChallengeId::new(id(url));

    let first = post_challenge(&service, &client, url);
    assert!(first.validate);
    assert_eq!(first.response.body.status, ChallengeStatus::Processing);

    // Neither a repeated response nor a fetch starts another validation.
    let again = post_challenge(&service, &client, url);
    assert!(!again.validate);
    assert_eq!(again.response.body.status, ChallengeStatus::Processing);
    let fetched = block_on(service.challenge(&challenge_id, &client.get(&service, url))).unwrap();
    assert!(!fetched.validate);

    block_on(service.validate_challenge(&challenge_id)).unwrap();
    block_on(service.validate_challenge(&challenge_id)).unwrap();
    assert_eq!(service.validator().requests.lock().unwrap().len(), 1);
    let authorization = fetch_authorization(&service, &client, &order.authorizations[0]);
    assert_eq!(authorization.status, AuthorizationStatus::Valid);
}

#[test]
fn deactivation_during_validation_stands() {
    let service = service();
    let client = register(&service);
    let (order_id, order) = order_for(&service, &client, &["example.org"]);
    let url = &order.authorizations[0];
    let authorization = fetch_authorization(&service, &client, url);
    let challenge_url = &authorization.challenges[0].url;
    assert!(post_challenge(&service, &client, challenge_url).validate);

    // The client deactivates the authorization while it is being validated.
    let authorization_id = AuthorizationId::new(id(url));
    let request = client.request(&service, url, Some(&json!({ "status": "deactivated" })));
    let deactivated = block_on(service.authorization(&authorization_id, &request)).unwrap();
    assert_eq!(deactivated.body.status, AuthorizationStatus::Deactivated);

    block_on(service.validate_challenge(&ChallengeId::new(id(challenge_url)))).unwrap();
    let authorization = fetch_authorization(&service, &client, url);
    assert_eq!(authorization.status, AuthorizationStatus::Deactivated);
    assert_eq!(
        fetch_order(&service, &client, &order_id).status,
        OrderStatus::Invalid
    );
}

#[test]
fn first_challenge_result_stands() {
    let service = service();
    let client = register(&service);
    let (order_id, order) = order_for(&service, &client, &["example.org"]);
    let url = &order.authorizations[0];
    let authorization = fetch_authorization(&service, &client, url);
    let [passing, failing] = [0, 1].map(|i| authorization.challenges[i].url.clone());
    assert!(post_challenge(&service, &client, &passing).validate);
    assert!(post_challenge(&service, &client, &failing).validate);

    block_on(service.validate_challenge(&ChallengeId::new(id(&passing)))).unwrap();
    *service.validator().fail_with.lock().unwrap() =
        Some(Problem::new(ErrorType::Connection, "connection refused"));
    block_on(service.validate_challenge(&ChallengeId::new(id(&failing)))).unwrap();

    let authorization = fetch_authorization(&service, &client, url);
    assert_eq!(authorization.status, AuthorizationStatus::Valid);
    assert_eq!(
        fetch_order(&service, &client, &order_id).status,
        OrderStatus::Ready
    );
}

#[test]
fn deactivated_authorization() {
    let service = service();
    let client = register(&service);
    let (order_id, order) = order_for(&service, &client, &["example.org"]);
    let url = &order.authorizations[0];
    let authorization_id = AuthorizationId::new(id(url));

    let request = client.request(&service, url, Some(&json!({ "status": "valid" })));
    expect_error(
        block_on(service.authorization(&authorization_id, &request)),
        ErrorType::Malformed,
        400,
    );
    let request = client.request(&service, url, Some(&json!({ "status": "deactivated" })));
    let response = block_on(service.authorization(&authorization_id, &request)).unwrap();
    assert_eq!(response.body.status, AuthorizationStatus::Deactivated);
    assert_eq!(
        fetch_order(&service, &client, &order_id).status,
        OrderStatus::Invalid
    );
}

#[test]
fn finalize_errors() {
    let service = service();
    let client = register(&service);
    let (order_id, order) = order_for(&service, &client, &["example.org", "www.example.org"]);
    authorize(&service, &client, &order);
    let status = || fetch_order(&service, &client, &order_id).status;

    // Not a CSR, a CSR for other names, and a CSR with a broken signature.
    expect_error(
        finalize(&service, &client, &order_id, b"not a csr"),
        ErrorType::BadCsr,
        400,
    );
    for names in [
        &["example.org"][..],
        &["example.org", "www.example.org", "extra.example.org"],
    ] {
        let (csr, _) = csr(names);
        expect_error(
            finalize(&service, &client, &order_id, &csr),
            ErrorType::BadCsr,
            400,
        );
    }
    let (mut csr, _) = csr(&["example.org", "www.example.org"]);
    let last = csr.len() - 1;
    csr[last] ^= 1;
    expect_error(
        finalize(&service, &client, &order_id, &csr),
        ErrorType::BadCsr,
        400,
    );
    csr[last] ^= 1;
    assert_eq!(status(), OrderStatus::Ready, "a bad CSR can be corrected");

    // A CA that is down leaves the order ready.
    service.ca().set_mode(CaMode::Fail);
    let error = expect_error(
        finalize(&service, &client, &order_id, &csr),
        ErrorType::ServerInternal,
        500,
    );
    assert!(error.source.is_some());
    assert_eq!(
        error.problem.detail.as_deref(),
        Some("internal server error")
    );
    assert_eq!(status(), OrderStatus::Ready);

    // A CA that refuses kills the order.
    service.ca().set_mode(CaMode::Reject);
    expect_error(
        finalize(&service, &client, &order_id, &csr),
        ErrorType::BadCsr,
        400,
    );
    let order = fetch_order(&service, &client, &order_id);
    assert_eq!(order.status, OrderStatus::Invalid);
    assert_eq!(order.error.unwrap().kind, ErrorType::BadCsr);
}

#[test]
fn asynchronous_issuance() {
    let service = service();
    let client = register(&service);
    let (order_id, order) = order_for(&service, &client, &["example.org"]);
    authorize(&service, &client, &order);
    let (csr, _) = csr(&["example.org"]);

    service.ca().set_mode(CaMode::Defer);
    let response = finalize(&service, &client, &order_id, &csr).unwrap();
    assert_eq!(response.body.status, OrderStatus::Processing);
    assert!(response.retry_after.is_some());

    // Still nothing when the client or housekeeping asks.
    assert_eq!(
        fetch_order(&service, &client, &order_id).status,
        OrderStatus::Processing
    );
    let report = block_on(service.housekeeping()).unwrap();
    assert_eq!(report.certificates_issued, 0);

    // A CA that is down is noted and tried again.
    service.ca().set_mode(CaMode::Fail);
    let report = block_on(service.housekeeping()).unwrap();
    assert_eq!(report.ca_failures.len(), 1);
    assert_eq!(
        fetch_order(&service, &client, &order_id).status,
        OrderStatus::Processing
    );

    service.ca().set_mode(CaMode::Issue);
    let report = block_on(service.housekeeping()).unwrap();
    assert_eq!(report.certificates_issued, 1);
    let order = fetch_order(&service, &client, &order_id);
    assert_eq!(order.status, OrderStatus::Valid);
    assert!(order.certificate.is_some());
}

#[test]
fn asynchronous_issuance_polled_by_client() {
    let service = service();
    let client = register(&service);
    let (order_id, order) = order_for(&service, &client, &["example.org"]);
    authorize(&service, &client, &order);
    let (csr, _) = csr(&["example.org"]);

    service.ca().set_mode(CaMode::Defer);
    finalize(&service, &client, &order_id, &csr).unwrap();
    service.ca().set_mode(CaMode::Reject);
    let order = fetch_order(&service, &client, &order_id);
    assert_eq!(order.status, OrderStatus::Invalid);
    assert_eq!(order.error.unwrap().kind, ErrorType::BadCsr);
}

#[test]
fn expiry() {
    let service = service();
    let client = register(&service);
    let (pending_id, _) = order_for(&service, &client, &["pending.example.org"]);
    let (ready_id, ready) = order_for(&service, &client, &["ready.example.org"]);
    authorize(&service, &client, &ready);
    let issued = issue(
        &service,
        &client,
        &json!({ "identifiers": [Identifier::dns("valid.example.org")] }),
        &["valid.example.org"],
    );
    // A nonce nobody will ever use.
    block_on(service.new_nonce()).unwrap();
    assert_eq!(service.store().nonce_count(), 1);

    let report = block_on(service.housekeeping()).unwrap();
    assert_eq!(
        (
            report.nonces_deleted,
            report.authorizations_expired,
            report.orders_expired
        ),
        (0, 0, 0)
    );

    advance(8 * 24 * 60 * 60);
    let report = block_on(service.housekeeping()).unwrap();
    assert_eq!(report.nonces_deleted, 1);
    assert_eq!(service.store().nonce_count(), 0);
    // The pending order goes down with its authorization; the ready one on
    // its own.
    assert_eq!(report.authorizations_expired, 1);
    assert_eq!(report.orders_expired, 1);

    for order_id in [&pending_id, &ready_id] {
        let order = fetch_order(&service, &client, order_id);
        assert_eq!(order.status, OrderStatus::Invalid);
        assert!(order.error.is_some());
    }
    assert_eq!(
        fetch_order(&service, &client, &issued.order_id).status,
        OrderStatus::Valid,
        "a valid order does not expire"
    );
}

#[test]
fn lazy_expiry() {
    let service = service();
    let client = register(&service);
    let (order_id, order) = order_for(&service, &client, &["example.org"]);
    advance(8 * 24 * 60 * 60);

    // Without housekeeping, looking is enough.
    let authorization = fetch_authorization(&service, &client, &order.authorizations[0]);
    assert_eq!(authorization.status, AuthorizationStatus::Expired);
    assert_eq!(
        fetch_order(&service, &client, &order_id).status,
        OrderStatus::Invalid
    );
}

#[test]
fn revocation_by_account() {
    let service = service();
    let client = register(&service);
    let payload = json!({ "identifiers": [Identifier::dns("example.org")] });
    let issued = issue(&service, &client, &payload, &["example.org"]);

    // Not by another account, and not for a made-up reason.
    let other = register(&service);
    expect_error(
        revoke(&service, &other, &issued.leaf, None),
        ErrorType::Unauthorized,
        403,
    );
    for reason in [7, 8, 99] {
        expect_error(
            revoke(&service, &client, &issued.leaf, Some(reason)),
            ErrorType::BadRevocationReason,
            400,
        );
    }
    let (unknown, _) = csr(&["example.org"]);
    expect_error(
        revoke(&service, &client, &unknown, None),
        ErrorType::Malformed,
        404,
    );

    let response = revoke(&service, &client, &issued.leaf, Some(1)).unwrap();
    assert_eq!(response.status, 200);
    assert_eq!(
        *service.ca().revoked.lock().unwrap(),
        [(issued.leaf.clone(), Some(RevocationReason::KeyCompromise))]
    );
    expect_error(
        revoke(&service, &client, &issued.leaf, None),
        ErrorType::AlreadyRevoked,
        400,
    );
}

#[test]
fn revocation_by_certificate_key() {
    let service = service();
    let client = register(&service);
    let payload = json!({ "identifiers": [Identifier::dns("example.org")] });
    let issued = issue(&service, &client, &payload, &["example.org"]);

    // Some other key proves nothing.
    expect_error(
        revoke(&service, &Client::new(), &issued.leaf, None),
        ErrorType::Unauthorized,
        403,
    );
    revoke(
        &service,
        &Client::from_rcgen(&issued.key),
        &issued.leaf,
        None,
    )
    .unwrap();
    assert_eq!(service.ca().revoked.lock().unwrap().len(), 1);
}

#[test]
fn renewal_information() {
    let service = service();
    let client = register(&service);
    let payload = json!({ "identifiers": [Identifier::dns("example.org")] });
    let issued = issue(&service, &client, &payload, &["example.org"]);
    let cert_id = cert_id(&service, &issued);

    let response = block_on(service.renewal_info(&cert_id)).unwrap();
    assert!(response.retry_after.is_some());
    let window = response.body.suggested_window;
    assert!(now() < window.start && window.start < window.end);

    expect_error(
        block_on(service.renewal_info("not-a-cert-id")),
        ErrorType::Malformed,
        400,
    );
    expect_error(
        block_on(service.renewal_info("AAAA.AAAA")),
        ErrorType::Malformed,
        404,
    );

    // A revoked certificate should be renewed right away.
    revoke(&service, &client, &issued.leaf, None).unwrap();
    let window = block_on(service.renewal_info(&cert_id))
        .unwrap()
        .body
        .suggested_window;
    assert!(window.start < window.end && window.end <= now());
}

#[test]
fn replacement_orders() {
    let service = service();
    let client = register(&service);
    let payload = json!({ "identifiers": [Identifier::dns("example.org")] });
    let issued = issue(&service, &client, &payload, &["example.org"]);
    let cert_id = cert_id(&service, &issued);
    let url = service.urls().new_order();
    let order = |client: &Client, name: &str, replaces: &str| {
        let payload = json!({ "identifiers": [Identifier::dns(name)], "replaces": replaces });
        block_on(service.new_order(&client.request(&service, &url, Some(&payload))))
    };

    expect_error(
        order(&client, "example.org", "AAAA.AAAA"),
        ErrorType::Malformed,
        400,
    );
    expect_error(
        order(&client, "other.example.org", &cert_id),
        ErrorType::Malformed,
        400,
    );
    let other = register(&service);
    expect_error(
        order(&other, "example.org", &cert_id),
        ErrorType::Unauthorized,
        403,
    );

    let response = order(&client, "example.org", &cert_id).unwrap();
    assert_eq!(response.body.replaces.unwrap().to_string(), cert_id);
    let replacement = OrderId::new(id(response.location.as_deref().unwrap()));
    expect_error(
        order(&client, "example.org", &cert_id),
        ErrorType::AlreadyReplaced,
        409,
    );

    // Once the replacement order has failed, another may take its place.
    let url = &response.body.authorizations[0];
    let request = client.request(&service, url, Some(&json!({ "status": "deactivated" })));
    block_on(service.authorization(&AuthorizationId::new(id(url)), &request)).unwrap();
    assert_eq!(
        fetch_order(&service, &client, &replacement).status,
        OrderStatus::Invalid
    );
    order(&client, "example.org", &cert_id).unwrap();
}
