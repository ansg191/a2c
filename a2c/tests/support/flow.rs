//! The whole ACME flow, from account to certificate, with the real http-01
//! validator fetching the key authorization from a server of the test's.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr},
    sync::{Arc, Mutex},
    time::Duration,
};

use a2c_ca_local::pki_types::{CertificateDer, pem::PemObject as _};
use a2c_proto::Base64Url;
use aws_lc_rs::digest::{SHA256, digest};
use axum::{
    Router,
    extract::{Path, State},
    http::StatusCode as AxumStatus,
    routing::get,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair, SanType};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use x509_parser::prelude::{FromDer as _, X509Certificate};

use super::client::Client;

type Responses = Arc<Mutex<HashMap<String, String>>>;

/// Serves `/.well-known/acme-challenge/{token}` on a loopback port, as the
/// holder of 127.0.0.1 would for http-01.
pub struct ChallengeServer {
    port: u16,
    responses: Responses,
}

impl ChallengeServer {
    pub async fn start() -> Self {
        let responses = Responses::default();
        let router = Router::new()
            .route("/.well-known/acme-challenge/{token}", get(respond))
            .with_state(Arc::clone(&responses));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        Self { port, responses }
    }

    /// The port the server should validate http-01 on.
    pub fn port(&self) -> u16 {
        self.port
    }

    fn provision(&self, token: &str, key_authorization: String) {
        self.responses
            .lock()
            .unwrap()
            .insert(token.to_owned(), key_authorization);
    }
}

async fn respond(
    State(responses): State<Responses>,
    Path(token): Path<String>,
) -> Result<String, AxumStatus> {
    responses
        .lock()
        .unwrap()
        .get(&token)
        .cloned()
        .ok_or(AxumStatus::NOT_FOUND)
}

fn str_of(value: &Value) -> &str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("{value} is not a string"))
}

/// POST-as-GETs `url` until its status is no longer `waiting_on`.
async fn poll(client: &mut Client, url: &str, waiting_on: &[&str]) -> Value {
    for _ in 0..200 {
        let reply = client.post(url, None).await;
        assert_eq!(reply.status, StatusCode::OK);
        let object = reply.json();
        if !waiting_on.contains(&str_of(&object["status"])) {
            return object;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{url} stayed {waiting_on:?}");
}

/// Gets a certificate for 127.0.0.1 and checks that `ca_der` issued it.
pub async fn full_flow(client: &mut Client, challenges: &ChallengeServer, ca_der: &[u8]) {
    client.register().await;

    // Order.
    let new_order = client.url("/acme/new-order");
    let reply = client
        .post(
            &new_order,
            Some(&json!({ "identifiers": [{ "type": "ip", "value": "127.0.0.1" }] })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.json());
    let order_url = reply.header("location").to_owned();
    let order = reply.json();
    assert_eq!(order["status"], "pending");

    // Authorization: http-01 is the only type offered for an IP address.
    let authorization_url = str_of(&order["authorizations"][0]).to_owned();
    let reply = client.post(&authorization_url, None).await;
    assert_eq!(reply.status, StatusCode::OK);
    let authorization = reply.json();
    let challenge = authorization["challenges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|challenge| challenge["type"] == "http-01")
        .expect("an http-01 challenge")
        .clone();
    let token = str_of(&challenge["token"]);
    let thumbprint = digest(&SHA256, client.jwk().thumbprint_input().as_bytes());
    let key_authorization = format!(
        "{token}.{}",
        Base64Url(thumbprint.as_ref().to_vec()).encode()
    );
    challenges.provision(token, key_authorization);

    // Respond, and wait for the validation.
    let reply = client
        .post(str_of(&challenge["url"]), Some(&json!({})))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    let order = poll(client, &order_url, &["pending"]).await;
    assert_eq!(order["status"], "ready", "{order}");

    // Finalize.
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    let csr = params.serialize_request(&key).unwrap().der().to_vec();
    let reply = client
        .post(
            str_of(&order["finalize"]),
            Some(&json!({ "csr": Base64Url(csr).encode() })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json());
    let order = poll(client, &order_url, &["processing"]).await;
    assert_eq!(order["status"], "valid", "{order}");

    // Download, and check the chain.
    let reply = client.post(str_of(&order["certificate"]), None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.header("content-type"),
        "application/pem-certificate-chain"
    );
    let chain = CertificateDer::pem_slice_iter(&reply.body)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[1].as_ref(), ca_der);

    let (_, leaf) = X509Certificate::from_der(&chain[0]).unwrap();
    let (_, ca) = X509Certificate::from_der(ca_der).unwrap();
    leaf.verify_signature(Some(ca.public_key()))
        .expect("the leaf should be signed by the CA");
    let san = leaf
        .subject_alternative_name()
        .unwrap()
        .expect("a subjectAltName");
    assert_eq!(
        san.value.general_names,
        [x509_parser::extensions::GeneralName::IPAddress(&[
            127, 0, 0, 1
        ])]
    );
}
