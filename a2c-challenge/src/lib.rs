//! First-party [`ChallengeValidator`](a2c_api::ChallengeValidator)s, one per
//! ACME challenge type.
//!
//! Each validator sits behind a cargo feature named after its challenge
//! type. All of them are enabled by default:
//!
//! | Feature   | Validator           | Challenge                         |
//! |-----------|---------------------|-----------------------------------|
//! | `http-01` | [`Http01Validator`] | `http-01` (RFC 8555 Section 8.3)  |
//! | `dns-01`  | [`Dns01Validator`]  | `dns-01` (RFC 8555 Section 8.4)   |
//!
//! A server that offers more than one challenge type puts its validators
//! together in a [`CombinedValidator`], which offers `http-01` before
//! `dns-01` and hands each validation to the validator for its type.

#[cfg(any(feature = "http-01", feature = "dns-01"))]
mod combined;
#[cfg(feature = "dns-01")]
mod dns01;
#[cfg(feature = "http-01")]
mod http01;

#[cfg(any(feature = "http-01", feature = "dns-01"))]
pub use self::combined::CombinedValidator;
#[cfg(feature = "dns-01")]
pub use self::dns01::{Dns01Validator, Dns01ValidatorBuilder};
#[cfg(feature = "http-01")]
pub use self::http01::{Http01Validator, Http01ValidatorBuilder};

/// A validator could not be set up.
#[cfg(feature = "__validator")]
#[derive(Debug, thiserror::Error)]
#[error("could not set up the challenge validator")]
pub struct BuildError(#[source] a2c_api::BoxError);
