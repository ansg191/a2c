//! The configuration file, and how it becomes the settings of each part of
//! the server.

mod defs;
mod error;

use std::{
    ffi::OsString,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    time::Duration,
};

use axum::http::Uri;
use serde::{Deserialize, Serialize};
use tracing::warn;

pub use self::{
    defs::{
        CaConfig, ChallengesConfig, DatabaseConfig, Dns01Config, Http01Config, LocalCaConfig,
        MsicprAuth, MsicprCaConfig, ServiceConfig,
    },
    error::ConfigError,
};
use crate::env;

/// Where the server listens unless told otherwise: loopback only, as plain
/// HTTP belongs behind a proxy that terminates TLS.
const DEFAULT_LISTEN: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
const DEFAULT_HOUSEKEEPING_INTERVAL: Duration = Duration::from_hours(1);

/// The configuration of the server, as read from its TOML file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// The address of the plain-HTTP listener.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// How often housekeeping runs.
    #[serde(default = "default_housekeeping_interval", with = "humantime_serde")]
    pub housekeeping_interval: Duration,
    pub service: ServiceConfig,
    pub database: DatabaseConfig,
    pub ca: CaConfig,
    #[serde(default)]
    pub challenges: ChallengesConfig,
}

fn default_listen() -> SocketAddr {
    DEFAULT_LISTEN
}

fn default_housekeeping_interval() -> Duration {
    DEFAULT_HOUSEKEEPING_INTERVAL
}

impl ServerConfig {
    /// Reads the configuration file at `path`, with the `A2C_` variables
    /// among `vars` overriding its keys, and checks it.
    ///
    /// The `A2C_` variables that match no key are logged and ignored.
    pub fn load(
        path: impl AsRef<Path>,
        vars: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        let (config, ignored) = Self::parse_at(path, &text, vars)?;
        for var in ignored {
            warn!(
                var,
                "ignoring environment variable that matches no configuration key"
            );
        }
        Ok(config)
    }

    /// [`load`](Self::load) for a configuration given as text. Returns the
    /// `A2C_` variables it ignored.
    pub fn parse(
        text: &str,
        vars: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Result<(Self, Vec<String>), ConfigError> {
        Self::parse_at("<configuration>", text, vars)
    }

    fn parse_at(
        path: impl AsRef<Path>,
        text: &str,
        vars: impl IntoIterator<Item = (OsString, OsString)>,
    ) -> Result<(Self, Vec<String>), ConfigError> {
        let parse_error = |source| ConfigError::Parse {
            path: path.as_ref().to_owned(),
            source,
        };

        let mut table = text.parse::<toml::Table>().map_err(parse_error)?;
        let ignored = env::overlay(&mut table, vars)?;
        let config: Self = toml::Value::Table(table).try_into().map_err(parse_error)?;
        config.validate()?;
        Ok((config, ignored))
    }

    fn validate(&self) -> Result<(), ConfigError> {
        self.base_path()?;
        check_database_url(&self.database.url)?;
        if let CaConfig::Msicpr(ca) = &self.ca {
            check_msicpr_login(ca)?;
        }
        if !self.challenges.http01.enabled && !self.challenges.dns01.enabled {
            return Err(ConfigError::Invalid {
                key: "challenges",
                reason: "at least one challenge type must be enabled, or no order can be \
                         validated"
                    .to_owned(),
            });
        }
        if self.housekeeping_interval.is_zero() {
            return Err(ConfigError::Invalid {
                key: "housekeeping_interval",
                reason: "must be longer than zero".to_owned(),
            });
        }
        Ok(())
    }

    /// The path of `service.base_url` without its trailing `/`: where the
    /// API is served. Empty for the root.
    pub fn base_path(&self) -> Result<String, ConfigError> {
        let invalid = |reason: String| ConfigError::Invalid {
            key: "service.base_url",
            reason,
        };
        let base_url = &self.service.base_url;
        let uri = base_url
            .parse::<Uri>()
            .map_err(|error| invalid(format!("{base_url:?} is not a URL: {error}")))?;
        if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.authority().is_none() {
            return Err(invalid(format!(
                "{base_url:?} must be an absolute http:// or https:// URL"
            )));
        }
        // `Uri` drops a fragment without complaint.
        if uri.query().is_some() || base_url.contains('#') {
            return Err(invalid(format!(
                "{base_url:?} must not have a query or fragment"
            )));
        }
        let path = uri.path();
        if let Some(c) = path.chars().find(|c| matches!(c, '{' | '}' | '*' | '%')) {
            return Err(invalid(format!(
                "{base_url:?}: the path must not contain {c:?}"
            )));
        }
        Ok(path.trim_end_matches('/').to_owned())
    }

    /// The settings of the ACME service.
    pub fn service_config(&self) -> a2c_service::Config {
        let service = &self.service;
        let mut config = a2c_service::Config::new(service.base_url.trim_end_matches('/'));
        if let Some(lifetime) = service.nonce_lifetime {
            config.nonce_lifetime = lifetime;
        }
        if let Some(lifetime) = service.order_lifetime {
            config.order_lifetime = lifetime;
        }
        if let Some(lifetime) = service.authorization_lifetime {
            config.authorization_lifetime = lifetime;
        }
        if let Some(retry_after) = service.retry_after {
            config.retry_after = retry_after;
        }
        if let Some(retry_after) = service.renewal_info_retry_after {
            config.renewal_info_retry_after = retry_after;
        }
        config
            .terms_of_service
            .clone_from(&service.terms_of_service);
        config.website.clone_from(&service.website);
        config.caa_identities.clone_from(&service.caa_identities);
        config
    }
}

/// The URL schemes of the databases this build supports.
const DATABASE_SCHEMES: &[&str] = &[
    #[cfg(feature = "sqlite")]
    "sqlite:",
    #[cfg(feature = "postgresql")]
    "postgres://",
    #[cfg(feature = "postgresql")]
    "postgresql://",
];

fn check_database_url(url: &str) -> Result<(), ConfigError> {
    if DATABASE_SCHEMES
        .iter()
        .any(|scheme| url.starts_with(scheme))
    {
        return Ok(());
    }
    Err(ConfigError::Invalid {
        key: "database.url",
        reason: format!(
            "unsupported database URL; it must start with one of: {}",
            DATABASE_SCHEMES.join(", ")
        ),
    })
}

/// Checks that the login has what its kind takes, and no more.
fn check_msicpr_login(ca: &MsicprCaConfig) -> Result<(), ConfigError> {
    let invalid = |key, reason: &str| {
        Err(ConfigError::Invalid {
            key,
            reason: reason.to_owned(),
        })
    };
    match ca.auth {
        MsicprAuth::Kerberos => match (&ca.password, &ca.keytab) {
            (None, None) => invalid("ca.password", "either this or `ca.keytab` must be set"),
            (Some(_), Some(_)) => invalid("ca.keytab", "must not be set along with `ca.password`"),
            _ => Ok(()),
        },
        MsicprAuth::Ntlm if ca.password.is_none() => {
            invalid("ca.password", "must be set for `ca.auth = \"ntlm\"`")
        }
        MsicprAuth::Ntlm if ca.keytab.is_some() => {
            invalid("ca.keytab", "is only for `ca.auth = \"kerberos\"`")
        }
        MsicprAuth::Ntlm if ca.kdc.is_some() => {
            invalid("ca.kdc", "is only for `ca.auth = \"kerberos\"`")
        }
        MsicprAuth::Ntlm => Ok(()),
    }
}

#[cfg(test)]
mod tests;
