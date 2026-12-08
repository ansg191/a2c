//! Test doubles for the three extension traits, and an ACME client that
//! signs requests.

use std::{
    cell::Cell,
    collections::HashMap,
    future::Future,
    pin::pin,
    sync::Mutex,
    task::{Context, Poll, Waker},
};

use a2c_api::{
    Account, AccountId, Authorization, AuthorizationId, CaError, CaHandler, Certificate,
    CertificateId, Challenge, ChallengeId, ChallengeValidator, Issuance, IssuanceRequest, Order,
    OrderId, Store, StoreError, ValidationRequest,
};
use a2c_proto::{
    AuthorizationStatus, Base64Url, CertId, ChallengeStatus, ChallengeType, ErrorType,
    FlattenedJws, Identifier, Jwk, OrderStatus, Problem, ProtectedHeader, RevocationReason,
    SignatureAlgorithm, Timestamp,
};
use a2c_service::{Config, Error, Service};
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        KeyPair as _,
    },
};
use rcgen::{
    CertificateParams, CertificateSigningRequestParams, DistinguishedName, Issuer, KeyPair,
};
use serde::Serialize;

pub const BASE: &str = "https://acme.test";

// --- Running futures ---

/// Runs a future that never actually waits, as is the case with the doubles
/// below.
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the test doubles never return a pending future"),
    }
}

// --- Clock ---

thread_local! {
    /// Seconds since the epoch. Each test runs on its own thread.
    static NOW: Cell<i64> = const { Cell::new(1_800_000_000) };
}

pub fn now() -> Timestamp {
    Timestamp::from_second(NOW.get()).unwrap()
}

pub fn advance(seconds: i64) {
    NOW.set(NOW.get() + seconds);
}

// --- Store ---

#[derive(Default)]
struct State {
    nonces: HashMap<String, Timestamp>,
    accounts: Vec<Account>,
    orders: Vec<Order>,
    authorizations: Vec<Authorization>,
    challenges: Vec<Challenge>,
    certificates: Vec<Certificate>,
}

/// A [`Store`] that keeps everything in memory.
#[derive(Default)]
pub struct MemoryStore(Mutex<State>);

/// Replaces the element with the same ID as `new`.
fn replace<T: Clone, K: PartialEq>(
    items: &mut [T],
    new: &T,
    key: impl Fn(&T) -> &K,
) -> Result<(), StoreError> {
    let slot = items
        .iter_mut()
        .find(|item| key(item) == key(new))
        .ok_or(StoreError::NotFound)?;
    *slot = new.clone();
    Ok(())
}

/// Replaces the element with the same ID as `new` if it passes `check`, and
/// says whether it did.
fn replace_if<T: Clone, K: PartialEq>(
    items: &mut [T],
    new: &T,
    key: impl Fn(&T) -> &K,
    check: impl Fn(&T) -> bool,
) -> Result<bool, StoreError> {
    let slot = items
        .iter_mut()
        .find(|item| key(item) == key(new))
        .ok_or(StoreError::NotFound)?;
    if !check(slot) {
        return Ok(false);
    }
    *slot = new.clone();
    Ok(true)
}

impl MemoryStore {
    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }

    pub fn nonce_count(&self) -> usize {
        self.with(|s| s.nonces.len())
    }
}

impl Store for MemoryStore {
    async fn insert_nonce(&self, nonce: &str, expires: Timestamp) -> Result<(), StoreError> {
        self.with(|s| s.nonces.insert(nonce.to_owned(), expires));
        Ok(())
    }

    async fn consume_nonce(&self, nonce: &str, now: Timestamp) -> Result<bool, StoreError> {
        Ok(self.with(|s| s.nonces.remove(nonce).is_some_and(|expires| expires > now)))
    }

    async fn delete_expired_nonces(&self, now: Timestamp) -> Result<u64, StoreError> {
        Ok(self.with(|s| {
            let before = s.nonces.len();
            s.nonces.retain(|_, expires| *expires > now);
            (before - s.nonces.len()) as u64
        }))
    }

    async fn insert_account(&self, account: &Account) -> Result<(), StoreError> {
        self.with(|s| {
            if s.accounts
                .iter()
                .any(|a| a.thumbprint == account.thumbprint)
            {
                return Err(StoreError::Conflict);
            }
            s.accounts.push(account.clone());
            Ok(())
        })
    }

    async fn account(&self, id: &AccountId) -> Result<Option<Account>, StoreError> {
        Ok(self.with(|s| s.accounts.iter().find(|a| a.id == *id).cloned()))
    }

    async fn account_by_thumbprint(&self, thumbprint: &str) -> Result<Option<Account>, StoreError> {
        Ok(self.with(|s| {
            s.accounts
                .iter()
                .find(|a| a.thumbprint == thumbprint)
                .cloned()
        }))
    }

    async fn update_account(&self, account: &Account) -> Result<(), StoreError> {
        self.with(|s| {
            if s.accounts
                .iter()
                .any(|a| a.thumbprint == account.thumbprint && a.id != account.id)
            {
                return Err(StoreError::Conflict);
            }
            replace(&mut s.accounts, account, |a| &a.id)
        })
    }

    async fn insert_order(
        &self,
        order: &Order,
        authorizations: &[Authorization],
        challenges: &[Challenge],
    ) -> Result<(), StoreError> {
        self.with(|s| {
            s.orders.push(order.clone());
            s.authorizations.extend_from_slice(authorizations);
            s.challenges.extend_from_slice(challenges);
        });
        Ok(())
    }

    async fn order(&self, id: &OrderId) -> Result<Option<Order>, StoreError> {
        Ok(self.with(|s| s.orders.iter().find(|o| o.id == *id).cloned()))
    }

    async fn update_order(&self, order: &Order) -> Result<(), StoreError> {
        self.with(|s| replace(&mut s.orders, order, |o| &o.id))
    }

    async fn orders_by_account(&self, account_id: &AccountId) -> Result<Vec<OrderId>, StoreError> {
        Ok(self.with(|s| {
            s.orders
                .iter()
                .filter(|o| o.account_id == *account_id)
                .map(|o| o.id.clone())
                .collect()
        }))
    }

    async fn expired_orders(&self, now: Timestamp) -> Result<Vec<Order>, StoreError> {
        Ok(self.with(|s| {
            s.orders
                .iter()
                .filter(|o| {
                    matches!(o.status, OrderStatus::Pending | OrderStatus::Ready)
                        && o.expires <= now
                })
                .cloned()
                .collect()
        }))
    }

    async fn orders_awaiting_issuance(&self) -> Result<Vec<Order>, StoreError> {
        Ok(self.with(|s| {
            s.orders
                .iter()
                .filter(|o| o.status == OrderStatus::Processing && o.issuance_token.is_some())
                .cloned()
                .collect()
        }))
    }

    async fn authorization(
        &self,
        id: &AuthorizationId,
    ) -> Result<Option<Authorization>, StoreError> {
        Ok(self.with(|s| s.authorizations.iter().find(|a| a.id == *id).cloned()))
    }

    async fn update_authorization(
        &self,
        authorization: &Authorization,
        expected: AuthorizationStatus,
    ) -> Result<bool, StoreError> {
        self.with(|s| {
            replace_if(
                &mut s.authorizations,
                authorization,
                |a| &a.id,
                |a| a.status == expected,
            )
        })
    }

    async fn authorizations_by_order(
        &self,
        order_id: &OrderId,
    ) -> Result<Vec<Authorization>, StoreError> {
        Ok(self.with(|s| {
            s.authorizations
                .iter()
                .filter(|a| a.order_id == *order_id)
                .cloned()
                .collect()
        }))
    }

    async fn expired_authorizations(
        &self,
        now: Timestamp,
    ) -> Result<Vec<Authorization>, StoreError> {
        Ok(self.with(|s| {
            s.authorizations
                .iter()
                .filter(|a| a.status == AuthorizationStatus::Pending && a.expires <= now)
                .cloned()
                .collect()
        }))
    }

    async fn challenge(&self, id: &ChallengeId) -> Result<Option<Challenge>, StoreError> {
        Ok(self.with(|s| s.challenges.iter().find(|c| c.id == *id).cloned()))
    }

    async fn update_challenge(
        &self,
        challenge: &Challenge,
        expected: ChallengeStatus,
    ) -> Result<bool, StoreError> {
        self.with(|s| {
            replace_if(
                &mut s.challenges,
                challenge,
                |c| &c.id,
                |c| c.status == expected,
            )
        })
    }

    async fn challenges_by_authorization(
        &self,
        authorization_id: &AuthorizationId,
    ) -> Result<Vec<Challenge>, StoreError> {
        Ok(self.with(|s| {
            s.challenges
                .iter()
                .filter(|c| c.authorization_id == *authorization_id)
                .cloned()
                .collect()
        }))
    }

    async fn insert_certificate(&self, certificate: &Certificate) -> Result<(), StoreError> {
        self.with(|s| s.certificates.push(certificate.clone()));
        Ok(())
    }

    async fn certificate(&self, id: &CertificateId) -> Result<Option<Certificate>, StoreError> {
        Ok(self.with(|s| s.certificates.iter().find(|c| c.id == *id).cloned()))
    }

    async fn certificate_by_fingerprint(
        &self,
        fingerprint: &[u8; 32],
    ) -> Result<Option<Certificate>, StoreError> {
        Ok(self.with(|s| {
            s.certificates
                .iter()
                .find(|c| c.fingerprint == *fingerprint)
                .cloned()
        }))
    }

    async fn certificate_by_cert_id(
        &self,
        cert_id: &CertId,
    ) -> Result<Option<Certificate>, StoreError> {
        Ok(self.with(|s| {
            s.certificates
                .iter()
                .find(|c| c.cert_id.as_ref() == Some(cert_id))
                .cloned()
        }))
    }

    async fn update_certificate(&self, certificate: &Certificate) -> Result<(), StoreError> {
        self.with(|s| replace(&mut s.certificates, certificate, |c| &c.id))
    }
}

// --- CA ---

/// How the [`TestCa`] answers the next requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaMode {
    /// Issue right away.
    Issue,
    /// Accept the request and issue when polled in [`CaMode::Issue`].
    Defer,
    /// Refuse the request.
    Reject,
    /// Fail as if the CA were unreachable.
    Fail,
}

/// A [`CaHandler`] signing with a throwaway root.
pub struct TestCa {
    issuer: Issuer<'static, KeyPair>,
    root: Vec<u8>,
    pub mode: Mutex<CaMode>,
    /// CSRs waiting to be issued, by poll token.
    deferred: Mutex<HashMap<String, Vec<u8>>>,
    pub revoked: Mutex<Vec<(Vec<u8>, Option<RevocationReason>)>>,
}

impl TestCa {
    pub fn new() -> Self {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let root = params.self_signed(&key).unwrap().der().to_vec();
        Self {
            issuer: Issuer::new(params, key),
            root,
            mode: Mutex::new(CaMode::Issue),
            deferred: Mutex::default(),
            revoked: Mutex::default(),
        }
    }

    pub fn set_mode(&self, mode: CaMode) {
        *self.mode.lock().unwrap() = mode;
    }

    fn sign(&self, csr: &[u8]) -> Result<Issuance, CaError> {
        let mut csr = CertificateSigningRequestParams::from_der(&csr.into())
            .map_err(|error| CaError::Failed(error.into()))?;
        csr.params.use_authority_key_identifier_extension = true;
        let leaf = csr
            .signed_by(&self.issuer)
            .map_err(|error| CaError::Failed(error.into()))?;
        Ok(Issuance::Issued(vec![
            leaf.der().to_vec(),
            self.root.clone(),
        ]))
    }

    fn answer(&self, csr: &[u8]) -> Result<Issuance, CaError> {
        // Copied out, so the lock is not held while answering.
        let mode = *self.mode.lock().unwrap();
        match mode {
            CaMode::Issue => self.sign(csr),
            CaMode::Defer => {
                let mut deferred = self.deferred.lock().unwrap();
                let token = format!("poll-{}", deferred.len());
                deferred.insert(token.clone(), csr.to_vec());
                Ok(Issuance::Pending(token))
            }
            CaMode::Reject => Err(CaError::Rejected(Box::new(Problem::new(
                ErrorType::BadCsr,
                "the CA does not like this CSR",
            )))),
            CaMode::Fail => Err(CaError::Failed("CA unreachable".into())),
        }
    }
}

impl CaHandler for TestCa {
    async fn issue(&self, request: &IssuanceRequest) -> Result<Issuance, CaError> {
        self.answer(&request.csr)
    }

    async fn poll(&self, token: &str) -> Result<Issuance, CaError> {
        let csr = self.deferred.lock().unwrap()[token].clone();
        // Copied out, so the lock is not held while answering.
        let mode = *self.mode.lock().unwrap();
        match mode {
            CaMode::Defer => Ok(Issuance::Pending(token.to_owned())),
            _ => self.answer(&csr),
        }
    }

    async fn revoke(
        &self,
        certificate: &[u8],
        reason: Option<RevocationReason>,
    ) -> Result<(), CaError> {
        self.revoked
            .lock()
            .unwrap()
            .push((certificate.to_vec(), reason));
        Ok(())
    }
}

// --- Validator ---

/// A [`ChallengeValidator`] that accepts everything, or fails with a set
/// problem.
#[derive(Default)]
pub struct TestValidator {
    pub fail_with: Mutex<Option<Problem>>,
    pub requests: Mutex<Vec<ValidationRequest>>,
}

impl ChallengeValidator for TestValidator {
    fn challenge_types(&self, identifier: &Identifier, wildcard: bool) -> Vec<ChallengeType> {
        if identifier.value.ends_with(".unvalidatable.test") {
            Vec::new()
        } else if wildcard {
            vec![ChallengeType::Dns01]
        } else {
            vec![ChallengeType::Http01, ChallengeType::Dns01]
        }
    }

    async fn validate(&self, request: &ValidationRequest) -> Result<(), Problem> {
        self.requests.lock().unwrap().push(request.clone());
        match self.fail_with.lock().unwrap().clone() {
            Some(problem) => Err(problem),
            None => Ok(()),
        }
    }
}

// --- Client ---

pub type TestService = Service<MemoryStore, TestCa, TestValidator>;

pub fn service() -> TestService {
    service_with(Config::new(BASE))
}

pub fn service_with(config: Config) -> TestService {
    Service::new(
        MemoryStore::default(),
        TestCa::new(),
        TestValidator::default(),
        config,
    )
    .with_clock(now)
}

/// An ACME client: an ECDSA key and, once registered, its account URL.
pub struct Client {
    key: EcdsaKeyPair,
    alg: SignatureAlgorithm,
    crv: &'static str,
    pub kid: Option<String>,
}

impl Client {
    pub fn new() -> Self {
        Self {
            key: EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap(),
            alg: SignatureAlgorithm::Es256,
            crv: "P-256",
            kid: None,
        }
    }

    /// A client signing with the key of a certificate or CSR. rcgen
    /// generates P-384 keys, so this client signs with ES384.
    pub fn from_rcgen(key: &KeyPair) -> Self {
        Self {
            key: EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &key.serialize_der())
                .unwrap(),
            alg: SignatureAlgorithm::Es384,
            crv: "P-384",
            kid: None,
        }
    }

    pub fn jwk(&self) -> Jwk {
        // Uncompressed SEC1: 0x04, then X and Y of equal length.
        let point = self.key.public_key().as_ref();
        let (x, y) = point[1..].split_at(point.len() / 2);
        Jwk::Ec {
            crv: self.crv.into(),
            x: Base64Url(x.to_vec()),
            y: Base64Url(y.to_vec()),
        }
    }

    pub fn thumbprint(&self) -> String {
        let digest = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            self.jwk().thumbprint_input().as_bytes(),
        );
        Base64Url(digest.as_ref().to_vec()).encode()
    }

    /// The account ID, taken from the account URL.
    pub fn account_id(&self) -> AccountId {
        AccountId::new(self.kid.as_ref().unwrap().rsplit('/').next().unwrap())
    }

    /// Signs a JWS with an arbitrary protected header.
    pub fn sign_raw(
        &self,
        header: &ProtectedHeader,
        payload: Option<&impl Serialize>,
    ) -> FlattenedJws {
        let encode = |value: &[u8]| Base64Url(value.to_vec()).encode();
        let protected = encode(&serde_json::to_vec(header).unwrap());
        let payload = payload.map_or_else(String::new, |p| encode(&serde_json::to_vec(p).unwrap()));
        let signature = self
            .key
            .sign(
                &SystemRandom::new(),
                format!("{protected}.{payload}").as_bytes(),
            )
            .unwrap();
        FlattenedJws {
            protected,
            payload,
            signature: Base64Url(signature.as_ref().to_vec()),
        }
    }

    /// The protected header of a request to `url`: `kid` once registered,
    /// `jwk` before.
    pub fn header(&self, url: &str, nonce: Option<String>) -> ProtectedHeader {
        ProtectedHeader {
            alg: self.alg.clone(),
            nonce,
            url: url.to_owned(),
            jwk: self.kid.is_none().then(|| self.jwk()),
            kid: self.kid.clone(),
        }
    }

    /// Signs a request to `url` with a fresh nonce. `None` is a POST-as-GET.
    pub fn request(
        &self,
        service: &TestService,
        url: &str,
        payload: Option<&impl Serialize>,
    ) -> FlattenedJws {
        let nonce = block_on(service.new_nonce()).unwrap();
        self.sign_raw(&self.header(url, Some(nonce)), payload)
    }

    /// A POST-as-GET request to `url`.
    pub fn get(&self, service: &TestService, url: &str) -> FlattenedJws {
        self.request(service, url, None::<&()>)
    }
}

/// A CSR for the given DNS names, and its key.
pub fn csr(names: &[&str]) -> (Vec<u8>, KeyPair) {
    let key = KeyPair::generate().unwrap();
    let names: Vec<String> = names.iter().map(|&name| name.to_owned()).collect();
    let mut params = CertificateParams::new(names).unwrap();
    // rcgen's default subject has a placeholder common name.
    params.distinguished_name = DistinguishedName::new();
    let der = params.serialize_request(&key).unwrap().der().to_vec();
    (der, key)
}

/// Unwraps the error of a flow and checks its type and status.
#[track_caller]
pub fn expect_error<T: std::fmt::Debug>(
    result: Result<T, Error>,
    kind: ErrorType,
    status: u16,
) -> Error {
    let error = result.expect_err("the request should have been refused");
    assert_eq!(error.problem.kind, kind, "{error}");
    assert_eq!(error.status(), status, "{error}");
    error
}
