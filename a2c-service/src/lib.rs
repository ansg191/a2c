//! The ACME server flows.
//!
//! [`Service`] implements the server side of RFC 8555 (plus RFC 8738 IP
//! identifiers and RFC 9773 renewal information) on top of the three
//! extension traits of `a2c-api`: a [`Store`], a [`CaHandler`] and a
//! [`ChallengeValidator`]. It knows nothing about HTTP, databases or any
//! particular CA.
//!
//! # Embedding
//!
//! An HTTP front end routes each request to the method named after its
//! resource and turns the [`Response`] or [`Error`] into an HTTP response.
//! The resource layout is fixed and described by [`Urls`]:
//!
//! | Method and path                      | Service method                  |
//! |--------------------------------------|---------------------------------|
//! | `GET /directory`                     | [`Service::directory`]          |
//! | `HEAD`/`GET /acme/new-nonce`         | [`Service::new_nonce`]          |
//! | `POST /acme/new-account`             | [`Service::new_account`]        |
//! | `POST /acme/account/{id}`            | [`Service::account`]            |
//! | `POST /acme/account/{id}/orders`     | [`Service::account_orders`]     |
//! | `POST /acme/key-change`              | [`Service::key_change`]         |
//! | `POST /acme/new-order`               | [`Service::new_order`]          |
//! | `POST /acme/order/{id}`              | [`Service::order`]              |
//! | `POST /acme/order/{id}/finalize`     | [`Service::finalize`]           |
//! | `POST /acme/authz/{id}`              | [`Service::authorization`]      |
//! | `POST /acme/challenge/{id}`          | [`Service::challenge`]          |
//! | `POST /acme/cert/{id}`               | [`Service::certificate`]        |
//! | `POST /acme/revoke-cert`             | [`Service::revoke_certificate`] |
//! | `GET /acme/renewal-info/{certid}`    | [`Service::renewal_info`]       |
//!
//! The front end is responsible for what is purely HTTP:
//! - parsing the body of a POST into a
//!   [`FlattenedJws`](a2c_proto::FlattenedJws) and checking its `Content-Type`;
//! - adding a `Replay-Nonce` header, taken from [`Service::new_nonce`], to
//!   every response to a POST, successful or not;
//! - serializing bodies with the right media type.
//!
//! Two things happen outside the request/response cycle and must be driven
//! by the embedder:
//! - after answering a POST to a challenge whose [`ChallengeReply`] says so,
//!   call [`Service::validate_challenge`], typically on a spawned task;
//! - call [`Service::housekeeping`] periodically.
//!
//! # Not implemented
//!
//! External account binding, pre-authorization (`newAuthz`) and `email`
//! identifiers.

mod account;
mod authorization;
mod certificate;
mod challenge;
mod config;
mod crypto;
mod error;
mod housekeeping;
mod identifier;
mod jws;
mod nonce;
mod order;
mod renewal_info;
mod response;
mod urls;
mod x509;

use std::time::Duration;

use a2c_api::{CaHandler, ChallengeValidator, Store};
use a2c_proto::{Directory, DirectoryMeta, Timestamp};

pub use self::{
    challenge::ChallengeReply,
    config::Config,
    error::Error,
    housekeeping::HousekeepingReport,
    response::{Link, Response},
    urls::Urls,
};

/// An ACME server, minus the transport.
///
/// All methods take `&self` and may run concurrently.
pub struct Service<S, C, V> {
    store: S,
    ca: C,
    validator: V,
    config: Config,
    urls: Urls,
    clock: fn() -> Timestamp,
}

impl<S: Store, C: CaHandler, V: ChallengeValidator> Service<S, C, V> {
    pub fn new(store: S, ca: C, validator: V, config: Config) -> Self {
        let urls = Urls::new(&config.base_url);
        Self {
            store,
            ca,
            validator,
            config,
            urls,
            clock: Timestamp::now,
        }
    }

    /// Replaces the source of the current time, for tests.
    #[must_use]
    pub fn with_clock(mut self, clock: fn() -> Timestamp) -> Self {
        self.clock = clock;
        self
    }

    /// The URLs of the server's resources.
    pub fn urls(&self) -> &Urls {
        &self.urls
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn ca(&self) -> &C {
        &self.ca
    }

    pub fn validator(&self) -> &V {
        &self.validator
    }

    /// The directory object (RFC 8555 Section 7.1.1).
    pub fn directory(&self) -> Response<Directory> {
        let config = &self.config;
        let meta = DirectoryMeta {
            terms_of_service: config.terms_of_service.clone(),
            website: config.website.clone(),
            caa_identities: config.caa_identities.clone(),
            external_account_required: false,
        };
        Response::new(
            200,
            Directory {
                new_nonce: self.urls.new_nonce(),
                new_account: self.urls.new_account(),
                new_order: self.urls.new_order(),
                new_authz: None,
                revoke_cert: self.urls.revoke_cert(),
                key_change: self.urls.key_change(),
                renewal_info: Some(self.urls.renewal_info_base()),
                meta: (meta != DirectoryMeta::default()).then_some(meta),
            },
        )
    }

    fn now(&self) -> Timestamp {
        (self.clock)()
    }

    /// A successful response carrying the `index` link every resource
    /// should have (RFC 8555 Section 7.1).
    fn respond<T>(&self, status: u16, body: T) -> Response<T> {
        Response::new(status, body).link(self.urls.directory(), "index")
    }
}

/// `from` + `lifetime`, in whole seconds and clamped to the representable
/// range.
fn expiry(from: Timestamp, lifetime: Duration) -> Timestamp {
    let lifetime = i64::try_from(lifetime.as_secs()).unwrap_or(i64::MAX);
    Timestamp::from_second(from.as_second().saturating_add(lifetime)).unwrap_or(Timestamp::MAX)
}
