//! Anti-replay nonces (RFC 8555 Section 6.5).

use a2c_api::{CaHandler, ChallengeValidator, Store};

use crate::{Error, Service, crypto, expiry};

/// Random bytes in a nonce.
const NONCE_BYTES: usize = 16;

impl<S: Store, C: CaHandler, V: ChallengeValidator> Service<S, C, V> {
    /// Issues a fresh nonce: the value of a `Replay-Nonce` header.
    ///
    /// Serves the newNonce resource, and every response to a POST needs one
    /// as well, error responses included.
    pub async fn new_nonce(&self) -> Result<String, Error> {
        let nonce = crypto::random_token(NONCE_BYTES)?;
        let expires = expiry(self.now(), self.config.nonce_lifetime);
        self.store.insert_nonce(&nonce, expires).await?;
        Ok(nonce)
    }
}
