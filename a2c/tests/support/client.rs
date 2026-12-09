//! A minimal ACME client over plain HTTP.
//!
//! It signs the URLs the server hands out, which start with the server's
//! `base_url`, and sends each request to the address the server actually
//! listens on: the server checks the signed URL, never the `Host` header.

use std::net::SocketAddr;

use a2c_proto::{Base64Url, Jwk, ProtectedHeader, SignatureAlgorithm};
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _},
};
use reqwest::{Method, StatusCode, header::HeaderMap};
use serde_json::{Value, json};

/// A response, read in full.
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    #[track_caller]
    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .unwrap_or_else(|| panic!("the {name} header should be set"))
            .to_str()
            .unwrap()
    }

    #[track_caller]
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|error| {
            panic!(
                "{error}: {} {}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

/// An ACME client: an ES256 key, its account URL once registered, and the
/// nonce the server last handed out.
pub struct Client {
    http: reqwest::Client,
    base_url: String,
    addr: SocketAddr,
    key: EcdsaKeyPair,
    kid: Option<String>,
    nonce: String,
}

impl Client {
    /// A client of the server at `addr` whose `base_url` is `base_url`.
    pub async fn new(base_url: &str, addr: SocketAddr) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            // No connection outlives a request, so none holds up a graceful
            // shutdown of the server.
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        let mut client = Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
            addr,
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            kid: None,
            nonce: String::new(),
        };
        let reply = client
            .send(Method::HEAD, &client.url("/acme/new-nonce"), None)
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        client.nonce = reply.header("replay-nonce").to_owned();
        client
    }

    /// `base_url` + `path`.
    pub fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    /// Where a URL of the server is reached: its path, at `addr`.
    fn target(&self, url: &str) -> String {
        let origin_end = self
            .base_url
            .find("://")
            .map(|scheme| {
                self.base_url[scheme + 3..]
                    .find('/')
                    .map_or(self.base_url.len(), |path| scheme + 3 + path)
            })
            .expect("base_url should have a scheme");
        let origin = &self.base_url[..origin_end];
        let path = url
            .strip_prefix(origin)
            .unwrap_or_else(|| panic!("{url} is not a URL of the server at {origin}"));
        format!("http://{}{path}", self.addr)
    }

    async fn send(&self, method: Method, url: &str, jws: Option<Vec<u8>>) -> Reply {
        let mut request = self.http.request(method, self.target(url));
        if let Some(body) = jws {
            request = request
                .header("content-type", "application/jose+json")
                .body(body);
        }
        let response = request.send().await.unwrap();
        Reply {
            status: response.status(),
            headers: response.headers().clone(),
            body: response.bytes().await.unwrap().to_vec(),
        }
    }

    /// An unsigned GET.
    pub async fn get(&self, url: &str) -> Reply {
        self.send(Method::GET, url, None).await
    }

    /// An unsigned HEAD.
    pub async fn head(&self, url: &str) -> Reply {
        self.send(Method::HEAD, url, None).await
    }

    pub fn jwk(&self) -> Jwk {
        let point = self.key.public_key().as_ref();
        let (x, y) = point[1..].split_at(point.len() / 2);
        Jwk::Ec {
            crv: "P-256".into(),
            x: Base64Url(x.to_vec()),
            y: Base64Url(y.to_vec()),
        }
    }

    fn sign(&self, url: &str, payload: Option<&Value>) -> Vec<u8> {
        let header = ProtectedHeader {
            alg: SignatureAlgorithm::Es256,
            nonce: Some(self.nonce.clone()),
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

    /// POSTs a signed request; `None` is a POST-as-GET. Every response
    /// carries the next nonce.
    pub async fn post(&mut self, url: &str, payload: Option<&Value>) -> Reply {
        let jws = self.sign(url, payload);
        let reply = self.send(Method::POST, url, Some(jws)).await;
        reply.header("replay-nonce").clone_into(&mut self.nonce);
        reply
    }

    /// Creates the account, and signs with its URL from then on.
    pub async fn register(&mut self) {
        let url = self.url("/acme/new-account");
        let reply = self
            .post(&url, Some(&json!({ "termsOfServiceAgreed": true })))
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.json());
        assert_eq!(reply.json()["status"], "valid");
        self.kid = Some(reply.header("location").to_owned());
    }
}
