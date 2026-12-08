//! An [axum] front end for [`a2c_service`].
//!
//! [`router`] serves every resource of a [`Service`] at the paths its
//! [`Urls`](a2c_service::Urls) name, and does the HTTP part of RFC 8555 the
//! service leaves to its embedder:
//! - a POST must be `application/jose+json` and carry a flattened JWS;
//! - every response to a POST, error or not, carries a `Replay-Nonce`;
//! - bodies are served with their media type: JSON, problem documents as
//!   `application/problem+json`, certificates as
//!   `application/pem-certificate-chain`;
//! - once a client has responded to a challenge, its validation runs on a
//!   spawned task, started by the one request that moved the challenge to
//!   processing.
//!
//! The paths are relative to the root of the router. If the service's
//! [`base_url`](a2c_service::Config::base_url) has a path, nest the router
//! under it:
//!
//! ```ignore
//! let app = axum::Router::new().nest("/acme2", a2c_axum::router(service));
//! ```
//!
//! Handlers spawn onto the ambient Tokio runtime, so serve the router from
//! one.
//!
//! [`Service::housekeeping`] is not request-driven: run it periodically
//! yourself.
//!
//! Errors are logged through [`tracing`]: internal ones, with the backend
//! failure behind them, at error level.

mod handlers;
mod jws;
mod reply;

use std::sync::Arc;

use a2c_api::{CaHandler, ChallengeValidator, Store};
use a2c_service::Service;
use axum::{
    Router, middleware,
    routing::{get, post},
};

pub use self::jws::{Jws, JwsRejection};

/// The routes of an ACME server backed by `service`.
pub fn router<S, C, V>(service: Arc<Service<S, C, V>>) -> Router
where
    S: Store + 'static,
    C: CaHandler + 'static,
    V: ChallengeValidator + 'static,
{
    use handlers::*;

    Router::new()
        .route("/directory", get(directory))
        .route("/acme/new-nonce", get(new_nonce_get).head(new_nonce_head))
        .route("/acme/new-account", post(new_account))
        .route("/acme/account/{id}", post(account))
        .route("/acme/account/{id}/orders", post(account_orders))
        .route("/acme/key-change", post(key_change))
        .route("/acme/new-order", post(new_order))
        .route("/acme/order/{id}", post(order))
        .route("/acme/order/{id}/finalize", post(finalize))
        .route("/acme/authz/{id}", post(authorization))
        .route("/acme/challenge/{id}", post(challenge))
        .route("/acme/cert/{id}", post(certificate))
        .route("/acme/revoke-cert", post(revoke_certificate))
        .route("/acme/renewal-info/{cert_id}", get(renewal_info))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&service),
            replay_nonce,
        ))
        .with_state(service)
}
