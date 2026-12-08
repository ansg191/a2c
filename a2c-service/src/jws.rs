//! Request authentication (RFC 8555 Section 6).

use a2c_api::{Account, CaHandler, ChallengeValidator, Store};
use a2c_proto::{AccountStatus, ErrorType, FlattenedJws, Jwk, JwsKey, Problem, ProtectedHeader};
use serde::de::DeserializeOwned;

use crate::{
    Error, Service,
    crypto::{self, SUPPORTED_ALGORITHMS, VerifyError},
};

/// Who signed a request.
pub(crate) enum Signer {
    /// A registered account in good standing, named by `kid`.
    Account(Account),
    /// The holder of a key embedded as `jwk`, which may or may not belong to
    /// an account.
    Key(Jwk),
}

/// Decodes the payload of a request that must have one.
pub(crate) fn payload<T: DeserializeOwned>(jws: &FlattenedJws) -> Result<T, Error> {
    if jws.is_post_as_get() {
        return Err(Error::malformed("request has no payload"));
    }
    jws.payload()
        .map_err(|error| Error::malformed(format!("invalid request payload: {error}")))
}

/// Checks that a request is a POST-as-GET (RFC 8555 Section 6.3).
pub(crate) fn post_as_get(jws: &FlattenedJws) -> Result<(), Error> {
    if jws.is_post_as_get() {
        Ok(())
    } else {
        Err(Error::malformed(
            "this resource is fetched with POST-as-GET: the payload must be empty",
        ))
    }
}

fn bad_algorithm(detail: &str) -> Error {
    let mut problem = Problem::new(ErrorType::BadSignatureAlgorithm, detail);
    problem.algorithms = SUPPORTED_ALGORITHMS.to_vec();
    problem.into()
}

/// Decodes a protected header and checks its `alg` and `url`.
fn check_header(jws: &FlattenedJws, url: &str) -> Result<ProtectedHeader, Error> {
    let header = jws
        .header()
        .map_err(|error| Error::malformed(format!("invalid JWS protected header: {error}")))?;
    if !SUPPORTED_ALGORITHMS.contains(&header.alg) {
        return Err(bad_algorithm("unsupported JWS signature algorithm"));
    }
    if header.url != url {
        // RFC 8555 Section 6.4.
        return Err(Error::unauthorized(format!(
            "JWS url {:?} is not the request URL {url:?}",
            header.url
        )));
    }
    Ok(header)
}

/// Verifies the signature of a JWS with the given key.
fn verify(jws: &FlattenedJws, header: &ProtectedHeader, key: &Jwk) -> Result<(), Error> {
    crypto::verify(
        &header.alg,
        key,
        jws.signing_input().as_bytes(),
        &jws.signature.0,
    )
    .map_err(|error| match error {
        VerifyError::Mismatch => {
            bad_algorithm("the JWS signature algorithm does not fit the signing key")
        }
        VerifyError::BadSignature => Error::malformed("JWS signature verification failed"),
    })
}

fn check_key(key: &Jwk) -> Result<(), Error> {
    crypto::check_key(key).map_err(|detail| Error::new(ErrorType::BadPublicKey, detail))
}

/// Verifies the inner JWS of a key change (RFC 8555 Section 7.3.5): signed
/// by the embedded key, for the same URL, without a nonce. Returns that key.
pub(crate) fn verify_inner(jws: &FlattenedJws, url: &str) -> Result<Jwk, Error> {
    let header = check_header(jws, url)?;
    let Some(JwsKey::Jwk(key)) = header.key() else {
        return Err(Error::malformed(
            "the inner JWS must carry the new key in a jwk header and no kid",
        ));
    };
    check_key(key)?;
    verify(jws, &header, key)?;
    Ok(key.clone())
}

impl<S: Store, C: CaHandler, V: ChallengeValidator> Service<S, C, V> {
    /// Authenticates a request sent to `url`, whichever way its signer
    /// identifies itself.
    ///
    /// On success the request's nonce has been consumed.
    pub(crate) async fn authenticate_any(
        &self,
        jws: &FlattenedJws,
        url: &str,
    ) -> Result<Signer, Error> {
        let header = check_header(jws, url)?;
        let signer = match header.key() {
            Some(JwsKey::Jwk(key)) => {
                check_key(key)?;
                verify(jws, &header, key)?;
                Signer::Key(key.clone())
            }
            Some(JwsKey::Kid(kid)) => {
                let account = match self.urls.parse_account(kid) {
                    Some(id) => self.store.account(&id).await?,
                    None => None,
                };
                let account = account.ok_or_else(|| {
                    Error::new(
                        ErrorType::AccountDoesNotExist,
                        format!("no account with the URL {kid:?}"),
                    )
                })?;
                verify(jws, &header, &account.key)?;
                if account.status != AccountStatus::Valid {
                    return Err(Error::unauthorized("the account is not valid"));
                }
                Signer::Account(account)
            }
            None => {
                return Err(Error::malformed(
                    "the JWS protected header must have exactly one of jwk and kid",
                ));
            }
        };

        // Last, so that only a correctly signed request uses up a nonce.
        let nonce = header
            .nonce
            .as_deref()
            .ok_or_else(|| Error::new(ErrorType::BadNonce, "the JWS has no nonce"))?;
        if !self.store.consume_nonce(nonce, self.now()).await? {
            return Err(Error::new(
                ErrorType::BadNonce,
                "the nonce is unknown, expired or already used",
            ));
        }
        Ok(signer)
    }

    /// Authenticates a request that must be signed by an existing account.
    pub(crate) async fn authenticate(
        &self,
        jws: &FlattenedJws,
        url: &str,
    ) -> Result<Account, Error> {
        match self.authenticate_any(jws, url).await? {
            Signer::Account(account) => Ok(account),
            Signer::Key(_) => Err(Error::malformed(
                "this request must identify its account with a kid header, not a jwk",
            )),
        }
    }

    /// Authenticates a request that must carry its signing key.
    pub(crate) async fn authenticate_key(
        &self,
        jws: &FlattenedJws,
        url: &str,
    ) -> Result<Jwk, Error> {
        match self.authenticate_any(jws, url).await? {
            Signer::Key(key) => Ok(key),
            Signer::Account(_) => Err(Error::malformed(
                "this request must carry its key in a jwk header, not a kid",
            )),
        }
    }
}
