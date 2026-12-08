//! First-party [`ChallengeValidator`](a2c_api::ChallengeValidator)s, one per
//! ACME challenge type.
//!
//! Each validator sits behind a cargo feature named after its challenge
//! type. All of them are enabled by default:
//!
//! | Feature   | Validator           | Challenge                         |
//! |-----------|---------------------|-----------------------------------|
//! | `http-01` | [`Http01Validator`] | `http-01` (RFC 8555 Section 8.3)  |

#[cfg(feature = "http-01")]
mod http01;

#[cfg(feature = "http-01")]
pub use self::http01::{BuildError, Http01Validator, Http01ValidatorBuilder};
