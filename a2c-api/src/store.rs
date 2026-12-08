use std::future::Future;

use a2c_proto::{AuthorizationStatus, CertId, ChallengeStatus, Timestamp};

use crate::{
    Account, AccountId, Authorization, AuthorizationId, BoxError, Certificate, CertificateId,
    Challenge, ChallengeId, Order, OrderId,
};

/// Persistence of the server's state.
///
/// A store is a dumb keyed container: it never interprets or changes the
/// objects it holds, and the ACME state machines live entirely in the server
/// core. The few places where it must enforce something itself, because the
/// core cannot do so without a race, are spelled out on the method.
///
/// Lookups return `Ok(None)` for an unknown key; errors are reserved for
/// backend failures. Every `update_*` method replaces the whole object stored
/// under the given object's ID and fails with [`StoreError::NotFound`] if
/// there is none.
///
/// Challenges and authorizations are updated by compare-and-set: the write
/// only happens if the stored object still has the status the core last saw,
/// so that of two concurrent changes from the same status only one applies.
pub trait Store: Send + Sync {
    // --- Nonces ---

    /// Remembers an anti-replay nonce until `expires`.
    fn insert_nonce(
        &self,
        nonce: &str,
        expires: Timestamp,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Removes `nonce`, returning whether it was present and expires after
    /// `now`.
    ///
    /// This must be atomic: of any number of concurrent calls for one nonce,
    /// at most one returns `true`.
    fn consume_nonce(
        &self,
        nonce: &str,
        now: Timestamp,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Removes every nonce that expires at or before `now`, returning how
    /// many there were.
    fn delete_expired_nonces(
        &self,
        now: Timestamp,
    ) -> impl Future<Output = Result<u64, StoreError>> + Send;

    // --- Accounts ---

    /// Stores a new account.
    ///
    /// Fails with [`StoreError::Conflict`] if an account with the same
    /// [`thumbprint`](Account::thumbprint) exists. This check must be atomic
    /// with the insert.
    fn insert_account(
        &self,
        account: &Account,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn account(
        &self,
        id: &AccountId,
    ) -> impl Future<Output = Result<Option<Account>, StoreError>> + Send;

    fn account_by_thumbprint(
        &self,
        thumbprint: &str,
    ) -> impl Future<Output = Result<Option<Account>, StoreError>> + Send;

    /// Replaces an account.
    ///
    /// Fails with [`StoreError::Conflict`] if a *different* account has the
    /// same [`thumbprint`](Account::thumbprint). This check must be atomic
    /// with the update.
    fn update_account(
        &self,
        account: &Account,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    // --- Orders ---

    /// Stores a new order together with its authorizations and their
    /// challenges, all or nothing.
    fn insert_order(
        &self,
        order: &Order,
        authorizations: &[Authorization],
        challenges: &[Challenge],
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn order(&self, id: &OrderId)
    -> impl Future<Output = Result<Option<Order>, StoreError>> + Send;

    fn update_order(&self, order: &Order) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// The IDs of an account's orders, oldest first.
    fn orders_by_account(
        &self,
        account_id: &AccountId,
    ) -> impl Future<Output = Result<Vec<OrderId>, StoreError>> + Send;

    /// Orders whose status is pending or ready and that expire at or before
    /// `now`.
    fn expired_orders(
        &self,
        now: Timestamp,
    ) -> impl Future<Output = Result<Vec<Order>, StoreError>> + Send;

    /// Orders whose status is processing and that have an
    /// [`issuance_token`](Order::issuance_token).
    fn orders_awaiting_issuance(
        &self,
    ) -> impl Future<Output = Result<Vec<Order>, StoreError>> + Send;

    // --- Authorizations ---

    fn authorization(
        &self,
        id: &AuthorizationId,
    ) -> impl Future<Output = Result<Option<Authorization>, StoreError>> + Send;

    /// Replaces the stored authorization if its status is still `expected`,
    /// as one atomic step, and returns whether it did. Returns `Ok(false)`,
    /// changing nothing, if the status is another.
    fn update_authorization(
        &self,
        authorization: &Authorization,
        expected: AuthorizationStatus,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// The authorizations of an order, in the order of
    /// [`Order::authorization_ids`].
    ///
    /// These are the authorizations whose
    /// [`order_id`](Authorization::order_id) is the order's: an authorization
    /// belongs to exactly one order, so they are the ones the order lists.
    fn authorizations_by_order(
        &self,
        order_id: &OrderId,
    ) -> impl Future<Output = Result<Vec<Authorization>, StoreError>> + Send;

    /// Authorizations whose status is pending and that expire at or before
    /// `now`.
    fn expired_authorizations(
        &self,
        now: Timestamp,
    ) -> impl Future<Output = Result<Vec<Authorization>, StoreError>> + Send;

    // --- Challenges ---

    fn challenge(
        &self,
        id: &ChallengeId,
    ) -> impl Future<Output = Result<Option<Challenge>, StoreError>> + Send;

    /// Replaces the stored challenge if its status is still `expected`, as
    /// one atomic step, and returns whether it did. Returns `Ok(false)`,
    /// changing nothing, if the status is another.
    fn update_challenge(
        &self,
        challenge: &Challenge,
        expected: ChallengeStatus,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// The challenges of an authorization, in the order they were inserted.
    fn challenges_by_authorization(
        &self,
        authorization_id: &AuthorizationId,
    ) -> impl Future<Output = Result<Vec<Challenge>, StoreError>> + Send;

    // --- Certificates ---

    fn insert_certificate(
        &self,
        certificate: &Certificate,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn certificate(
        &self,
        id: &CertificateId,
    ) -> impl Future<Output = Result<Option<Certificate>, StoreError>> + Send;

    /// Looks a certificate up by its [`fingerprint`](Certificate::fingerprint).
    fn certificate_by_fingerprint(
        &self,
        fingerprint: &[u8; 32],
    ) -> impl Future<Output = Result<Option<Certificate>, StoreError>> + Send;

    /// Looks a certificate up by its [`cert_id`](Certificate::cert_id).
    fn certificate_by_cert_id(
        &self,
        cert_id: &CertId,
    ) -> impl Future<Output = Result<Option<Certificate>, StoreError>> + Send;

    fn update_certificate(
        &self,
        certificate: &Certificate,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// Failure of a [`Store`] operation.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The write would break a uniqueness rule documented on the method.
    #[error("object conflicts with an existing one")]
    Conflict,
    /// The object to update does not exist.
    #[error("object does not exist")]
    NotFound,
    /// The backend failed.
    #[error("store backend failed")]
    Backend(#[source] BoxError),
}
