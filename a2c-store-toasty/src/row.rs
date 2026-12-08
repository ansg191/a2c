//! The tables, and the conversions between their rows and the domain types
//! of `a2c-api`.
//!
//! Each table has a row type, and next to it the types of the columns that
//! are more than a plain scalar: an embedded enum for a status, an embedded
//! struct for a group of columns. What the store never looks into, such as a
//! key or a problem document, is one column of JSON in its wire format.
//!
//! The type of such a column is fixed when the crate is compiled, and a
//! database rejects a model with a type it does not have. So it is `json`
//! only if no enabled feature brings in a database without it.

mod account;
mod authorization;
mod certificate;
mod challenge;
mod codec;
mod nonce;
mod order;

use a2c_api::BoxError;

pub use self::{
    account::AccountRow,
    authorization::{AuthorizationRow, AuthorizationStatus},
    certificate::CertificateRow,
    challenge::ChallengeRow,
    codec::{Instant, fingerprint_to_hex},
    nonce::NonceRow,
    order::{OrderRow, OrderStatus},
};

/// A value that could not be written to or read from a column.
#[derive(Debug, thiserror::Error)]
pub enum RowError {
    #[error("value for column `{column}` cannot be encoded")]
    Encode {
        column: &'static str,
        #[source]
        source: BoxError,
    },
    #[error("column `{column}` holds a value that cannot be decoded")]
    Decode {
        column: &'static str,
        #[source]
        source: BoxError,
    },
}

fn decode_error(column: &'static str, source: impl Into<BoxError>) -> RowError {
    RowError::Decode {
        column,
        source: source.into(),
    }
}
