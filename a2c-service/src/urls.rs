use a2c_api::{AccountId, AuthorizationId, CertificateId, ChallengeId, OrderId};

/// The URLs of the server's resources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Urls {
    base: String,
}

impl Urls {
    pub(crate) fn new(base_url: &str) -> Self {
        Self {
            base: base_url.trim_end_matches('/').to_owned(),
        }
    }

    #[must_use]
    pub fn directory(&self) -> String {
        format!("{}/directory", self.base)
    }

    #[must_use]
    pub fn new_nonce(&self) -> String {
        format!("{}/acme/new-nonce", self.base)
    }

    #[must_use]
    pub fn new_account(&self) -> String {
        format!("{}/acme/new-account", self.base)
    }

    #[must_use]
    pub fn new_order(&self) -> String {
        format!("{}/acme/new-order", self.base)
    }

    #[must_use]
    pub fn revoke_cert(&self) -> String {
        format!("{}/acme/revoke-cert", self.base)
    }

    #[must_use]
    pub fn key_change(&self) -> String {
        format!("{}/acme/key-change", self.base)
    }

    #[must_use]
    pub fn account(&self, id: &AccountId) -> String {
        format!("{}/acme/account/{id}", self.base)
    }

    #[must_use]
    pub fn account_orders(&self, id: &AccountId) -> String {
        format!("{}/acme/account/{id}/orders", self.base)
    }

    #[must_use]
    pub fn order(&self, id: &OrderId) -> String {
        format!("{}/acme/order/{id}", self.base)
    }

    #[must_use]
    pub fn finalize(&self, id: &OrderId) -> String {
        format!("{}/acme/order/{id}/finalize", self.base)
    }

    #[must_use]
    pub fn authorization(&self, id: &AuthorizationId) -> String {
        format!("{}/acme/authz/{id}", self.base)
    }

    #[must_use]
    pub fn challenge(&self, id: &ChallengeId) -> String {
        format!("{}/acme/challenge/{id}", self.base)
    }

    #[must_use]
    pub fn certificate(&self, id: &CertificateId) -> String {
        format!("{}/acme/cert/{id}", self.base)
    }

    /// The directory's `renewalInfo` URL; the renewal information of a
    /// certificate is at this URL + `/` + its `CertId`.
    #[must_use]
    pub fn renewal_info_base(&self) -> String {
        format!("{}/acme/renewal-info", self.base)
    }

    /// The account an account URL (a JWS `kid`) names, if it is one of ours.
    pub(crate) fn parse_account(&self, url: &str) -> Option<AccountId> {
        let id = url
            .strip_prefix(&self.base)?
            .strip_prefix("/acme/account/")?;
        (!id.is_empty() && !id.contains('/')).then(|| AccountId::new(id))
    }
}
