//! Drives the router over HTTP, as an ACME client would, with a real store
//! (in-memory SQLite), a local CA and a validator that accepts everything.

use std::{sync::Arc, time::Duration};

use a2c_api::{ChallengeValidator, ValidationRequest};
use a2c_ca_local::LocalCa;
use a2c_proto::{
    Base64Url, ChallengeType, ErrorType, Identifier, Jwk, Problem, ProtectedHeader,
    SignatureAlgorithm,
};
use a2c_service::{Config, Service};
use a2c_store_toasty::ToastyStore;
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use http_body_util::BodyExt as _;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, IsCa, KeyPair, KeyUsagePurpose,
};
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject as _};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const BASE: &str = "http://acme.test";

// --- Server ---

struct AcceptAll;

impl ChallengeValidator for AcceptAll {
    fn challenge_types(&self, _: &Identifier, _: bool) -> Vec<ChallengeType> {
        vec![ChallengeType::Http01]
    }

    async fn validate(&self, _: &ValidationRequest) -> Result<(), Problem> {
        Ok(())
    }
}

fn local_ca() -> LocalCa {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key).unwrap().der().clone();
    LocalCa::builder(
        vec![certificate],
        PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .build()
    .unwrap()
}

async fn server() -> Router {
    let store = ToastyStore::connect("sqlite::memory:").await.unwrap();
    store.push_schema().await.unwrap();
    let service = Service::new(store, local_ca(), AcceptAll, Config::new(BASE));
    a2c_axum::router(Arc::new(service))
}

// --- HTTP ---

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: impl header::AsHeaderName) -> &str {
        self.headers
            .get(name)
            .expect("the header should be set")
            .to_str()
            .unwrap()
    }

    fn json(&self) -> Value {
        assert_eq!(self.header(header::CONTENT_TYPE), "application/json");
        serde_json::from_slice(&self.body).unwrap()
    }

    #[track_caller]
    fn problem(&self, kind: ErrorType, status: StatusCode) -> Problem {
        assert_eq!(self.status, status);
        assert_eq!(
            self.header(header::CONTENT_TYPE),
            "application/problem+json"
        );
        let problem: Problem = serde_json::from_slice(&self.body).unwrap();
        assert_eq!(problem.kind, kind, "{problem}");
        assert_eq!(problem.status, Some(status.as_u16()));
        problem
    }
}

async fn send(router: &Router, request: Request<Body>) -> Reply {
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    Reply {
        status,
        headers,
        body: body.to_vec(),
    }
}

fn path(url: &str) -> &str {
    url.strip_prefix(BASE).expect("a URL of the server")
}

async fn get(router: &Router, url: &str) -> Reply {
    let request = Request::get(path(url)).body(Body::empty()).unwrap();
    send(router, request).await
}

async fn post_raw(router: &Router, url: &str, content_type: &str, body: Vec<u8>) -> Reply {
    let request = Request::post(path(url))
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body))
        .unwrap();
    send(router, request).await
}

// --- Client ---

/// An ACME client: an ES256 key, its account URL once registered, and the
/// nonce the server last handed out.
struct Client {
    key: EcdsaKeyPair,
    kid: Option<String>,
    nonce: String,
}

impl Client {
    async fn new(router: &Router) -> Self {
        let request = Request::head("/acme/new-nonce")
            .body(Body::empty())
            .unwrap();
        let reply = send(router, request).await;
        Self {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            kid: None,
            nonce: reply.header("replay-nonce").to_owned(),
        }
    }

    fn jwk(&self) -> Jwk {
        let point = self.key.public_key().as_ref();
        let (x, y) = point[1..].split_at(point.len() / 2);
        Jwk::Ec {
            crv: "P-256".into(),
            x: Base64Url(x.to_vec()),
            y: Base64Url(y.to_vec()),
        }
    }

    fn sign(&self, url: &str, nonce: &str, payload: Option<&Value>) -> Vec<u8> {
        let header = ProtectedHeader {
            alg: SignatureAlgorithm::Es256,
            nonce: Some(nonce.to_owned()),
            url: url.to_owned(),
            jwk: self.kid.is_none().then(|| self.jwk()),
            kid: self.kid.clone(),
        };
        let encode = |value: &[u8]| Base64Url(value.to_vec()).encode();
        let protected = encode(&serde_json::to_vec(&header).unwrap());
        let payload = payload.map_or_else(String::new, |p| encode(&serde_json::to_vec(p).unwrap()));
        let signature = self
            .key
            .sign(
                &SystemRandom::new(),
                format!("{protected}.{payload}").as_bytes(),
            )
            .unwrap();
        serde_json::to_vec(&json!({
            "protected": protected,
            "payload": payload,
            "signature": encode(signature.as_ref()),
        }))
        .unwrap()
    }

    /// POSTs a signed request; `None` is a POST-as-GET. Every response must
    /// carry the next nonce.
    async fn post(&mut self, router: &Router, url: &str, payload: Option<&Value>) -> Reply {
        let body = self.sign(url, &self.nonce, payload);
        let reply = post_raw(router, url, "application/jose+json", body).await;
        reply.header("replay-nonce").clone_into(&mut self.nonce);
        reply
    }

    async fn register(&mut self, router: &Router) {
        let url = format!("{BASE}/acme/new-account");
        let reply = self
            .post(router, &url, Some(&json!({ "termsOfServiceAgreed": true })))
            .await;
        assert_eq!(reply.status, StatusCode::CREATED);
        assert_eq!(reply.json()["status"], "valid");
        self.kid = Some(reply.header(header::LOCATION).to_owned());
    }
}

fn str_of(value: &Value) -> &str {
    value.as_str().unwrap()
}

// --- Tests ---

#[tokio::test(flavor = "multi_thread")]
async fn directory() {
    let router = server().await;
    let reply = get(&router, &format!("{BASE}/directory")).await;
    assert_eq!(reply.status, StatusCode::OK);
    let directory = reply.json();
    assert_eq!(directory["newNonce"], format!("{BASE}/acme/new-nonce"));
    assert_eq!(directory["newAccount"], format!("{BASE}/acme/new-account"));
    assert_eq!(
        directory["renewalInfo"],
        format!("{BASE}/acme/renewal-info")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn new_nonce() {
    let router = server().await;
    for (method, status) in [
        (Method::HEAD, StatusCode::OK),
        (Method::GET, StatusCode::NO_CONTENT),
    ] {
        let request = Request::builder()
            .method(method)
            .uri("/acme/new-nonce")
            .body(Body::empty())
            .unwrap();
        let reply = send(&router, request).await;
        assert_eq!(reply.status, status);
        assert!(!reply.header("replay-nonce").is_empty());
        assert_eq!(reply.header(header::CACHE_CONTROL), "no-store");
        assert_eq!(
            reply.header(header::LINK),
            format!("<{BASE}/directory>;rel=\"index\"")
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_other_media_types() {
    let router = server().await;
    let client = Client::new(&router).await;
    let url = format!("{BASE}/acme/new-account");
    let body = client.sign(&url, &client.nonce, Some(&json!({})));
    let reply = post_raw(&router, &url, "application/json", body).await;
    reply.problem(ErrorType::Malformed, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert!(!reply.header("replay-nonce").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn refuses_a_body_that_is_not_a_jws() {
    let router = server().await;
    let url = format!("{BASE}/acme/new-account");
    let reply = post_raw(&router, &url, "application/jose+json", b"{}".to_vec()).await;
    reply.problem(ErrorType::Malformed, StatusCode::BAD_REQUEST);
    assert!(!reply.header("replay-nonce").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_nonce_comes_with_a_fresh_one() {
    let router = server().await;
    let mut client = Client::new(&router).await;
    client.nonce = "not-a-nonce".to_owned();
    let url = format!("{BASE}/acme/new-account");
    let reply = client.post(&router, &url, Some(&json!({}))).await;
    reply.problem(ErrorType::BadNonce, StatusCode::BAD_REQUEST);
    assert_ne!(client.nonce, "not-a-nonce");
}

#[tokio::test(flavor = "multi_thread")]
async fn unknown_order_is_not_found() {
    let router = server().await;
    let mut client = Client::new(&router).await;
    client.register(&router).await;
    let reply = client
        .post(&router, &format!("{BASE}/acme/order/nope"), None)
        .await;
    reply.problem(ErrorType::Malformed, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_renewal_info_id() {
    let router = server().await;
    let reply = get(&router, &format!("{BASE}/acme/renewal-info/nope")).await;
    reply.problem(ErrorType::Malformed, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn issues_and_revokes_a_certificate() {
    let router = server().await;
    let mut client = Client::new(&router).await;
    client.register(&router).await;

    // Order.
    let reply = client
        .post(
            &router,
            &format!("{BASE}/acme/new-order"),
            Some(&json!({ "identifiers": [{ "type": "dns", "value": "example.org" }] })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let order_url = reply.header(header::LOCATION).to_owned();
    let order = reply.json();
    assert_eq!(order["status"], "pending");

    // Authorization and challenge.
    let authorization_url = str_of(&order["authorizations"][0]).to_owned();
    let reply = client.post(&router, &authorization_url, None).await;
    assert_eq!(reply.status, StatusCode::OK);
    let challenge_url = str_of(&reply.json()["challenges"][0]["url"]).to_owned();

    let reply = client.post(&router, &challenge_url, Some(&json!({}))).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.json()["status"], "processing");
    assert!(reply.header(header::RETRY_AFTER).parse::<u64>().is_ok());
    let links: Vec<_> = reply.headers.get_all(header::LINK).iter().collect();
    assert!(links.contains(&&format!("<{authorization_url}>;rel=\"up\"").parse().unwrap()));

    // The validation runs in the background; poll until the order is ready.
    let mut order = Value::Null;
    for _ in 0..100 {
        order = client.post(&router, &order_url, None).await.json();
        if order["status"] != "pending" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(order["status"], "ready");

    // Finalize.
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["example.org".to_owned()]).unwrap();
    params.distinguished_name = DistinguishedName::new();
    let csr = params.serialize_request(&key).unwrap().der().to_vec();
    let reply = client
        .post(
            &router,
            str_of(&order["finalize"]),
            Some(&json!({ "csr": Base64Url(csr).encode() })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    let order = reply.json();
    assert_eq!(order["status"], "valid");

    // Download.
    let reply = client
        .post(&router, str_of(&order["certificate"]), None)
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.header(header::CONTENT_TYPE),
        "application/pem-certificate-chain"
    );
    let leaf = CertificateDer::pem_slice_iter(&reply.body)
        .next()
        .unwrap()
        .unwrap()
        .to_vec();

    // Revoke.
    let url = format!("{BASE}/acme/revoke-cert");
    let payload = json!({ "certificate": Base64Url(leaf).encode() });
    let reply = client.post(&router, &url, Some(&payload)).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.body.is_empty());
    assert!(reply.headers.get(header::CONTENT_TYPE).is_none());

    let reply = client.post(&router, &url, Some(&payload)).await;
    reply.problem(ErrorType::AlreadyRevoked, StatusCode::BAD_REQUEST);
}
