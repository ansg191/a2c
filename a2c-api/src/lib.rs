//! Extension points of the ACME server.
//!
//! The server core (`a2c-service`) implements the ACME flows against three
//! traits defined here, and never against a concrete backend:
//!
//! - [`Store`] persists server state.
//! - [`CaHandler`] turns a certificate signing request into a certificate.
//! - [`ChallengeValidator`] checks that a client controls an identifier.
//!
//! The rest of the crate is the plain data those traits exchange. Unlike the
//! wire types of `a2c-proto`, the domain types refer to each other by ID
//! rather than by URL and carry what the server has to remember but never
//! sends, such as the owning account.
//!
//! Conventions:
//! - Trait methods return `impl Future + Send`, so implementations can be
//!   written as plain `async fn` and need no particular async runtime.
//! - Implementations are shared between concurrent requests: every method takes
//!   `&self`.
//! - Every "now" is passed in by the caller. Implementations never read the
//!   clock themselves.

mod ca;
mod id;
mod model;
mod store;
mod validator;

pub use self::{
    ca::{CaError, CaHandler, Issuance, IssuanceRequest},
    id::{AccountId, AuthorizationId, CertificateId, ChallengeId, OrderId},
    model::{Account, Authorization, Certificate, Challenge, Order, Revocation},
    store::{Store, StoreError},
    validator::{ChallengeValidator, ValidationRequest},
};

/// A boxed error from a backend, kept for logging.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
