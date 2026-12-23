//! Why the server failed to start.

use std::{io, path::PathBuf};

use a2c_ca_local::pki_types::pem;
use a2c_store_toasty::toasty;

use super::Redacted;
use crate::config::ConfigError;

/// The server failed to start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error("failed to connect to the database")]
    Connect(#[source] Redacted<toasty::Error>),
    #[error("failed to migrate the database")]
    Migrate(#[source] Redacted<toasty::Error>),
    #[error("failed to read {}", path.display())]
    ReadFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{}: not a usable PEM file", path.display())]
    ParsePem {
        path: PathBuf,
        #[source]
        source: pem::Error,
    },
    #[error("failed to set up the local CA")]
    LocalCa(#[source] a2c_ca_local::BuildError),
    #[error("failed to set up the MS-ICPR CA")]
    MsicprCa(#[source] a2c_ca_msicpr::BuildError),
    #[error("failed to set up the challenge validators")]
    Validator(#[source] a2c_challenge::BuildError),
}
