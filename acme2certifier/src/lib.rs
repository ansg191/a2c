//! The acme2certifier server: an RFC 8555 ACME server that issues
//! certificates from a configured CA.

#[cfg(not(any(feature = "sqlite", feature = "postgresql")))]
compile_error!("acme2certifier needs a database: enable the `sqlite` or `postgresql` feature");

mod config;
mod env;
mod housekeeping;
mod server;

pub use self::{
    config::{
        CaConfig, ChallengesConfig, ConfigError, DatabaseConfig, Dns01Config, Http01Config,
        LocalCaConfig, ServerConfig, ServiceConfig,
    },
    housekeeping::DONE as HOUSEKEEPING_DONE,
    server::{Redacted, Server, StartError},
};
