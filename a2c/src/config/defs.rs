//! The tables of the configuration file below the top level.

use std::{fmt, net::SocketAddr, path::PathBuf, time::Duration};

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

/// `[service]`: the settings of [`a2c_service::Config`]. Left out, a setting
/// keeps the default of [`a2c_service::Config::new`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceConfig {
    pub base_url: String,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    pub nonce_lifetime: Option<Duration>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    pub order_lifetime: Option<Duration>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    pub authorization_lifetime: Option<Duration>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    pub retry_after: Option<Duration>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    pub renewal_info_retry_after: Option<Duration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_of_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub website: Option<String>,
    #[serde(default)]
    pub caa_identities: Vec<String>,
}

/// `[database]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DatabaseConfig {
    /// `sqlite:<path>`, `postgres://…` or `postgresql://…`.
    pub url: String,
}

/// `[ca]`: which CA signs certificates, chosen by its `type`, and its
/// settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum CaConfig {
    /// `type = "local"`: a CA whose key is on disk (a2c-ca-local).
    Local(LocalCaConfig),
    /// `type = "msicpr"`: Active Directory Certificate Services, over RPC
    /// (a2c-ca-msicpr).
    Msicpr(MsicprCaConfig),
}

/// The CA types, as `type` names them.
const CA_TYPES: &[&str] = &["local", "msicpr"];

// Written by hand: serde's internally tagged enums buffer their input, and
// the errors of the buffered content lose the key they were about.
impl<'de> Deserialize<'de> for CaConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut table = toml::Table::deserialize(deserializer)?;
        let kind = match table.remove("type") {
            Some(toml::Value::String(kind)) => kind,
            Some(other) => {
                return Err(D::Error::custom(format!(
                    "`type` must be a string, found {}",
                    other.type_str()
                )));
            }
            None => return Err(D::Error::missing_field("type")),
        };
        let settings = toml::Value::Table(table);
        match kind.as_str() {
            "local" => settings.try_into().map(CaConfig::Local),
            "msicpr" => settings.try_into().map(CaConfig::Msicpr),
            other => {
                return Err(D::Error::custom(format!(
                    "unknown CA type {other:?}, expected one of: {}",
                    CA_TYPES.join(", ")
                )));
            }
        }
        .map_err(|error: toml::de::Error| D::Error::custom(nested_error(&error)))
    }
}

/// The message of an error from a table nested in another one, led by the
/// key it is about. The outer table adds its own key when it reports it.
fn nested_error(error: &toml::de::Error) -> String {
    // `toml::de::Error` keeps its key path private; its `Display` ends with
    // it, as "in `key`".
    let display = error.to_string();
    let key = display
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("in `")?.strip_suffix('`'));
    match key {
        Some(key) => format!("`{key}`: {}", error.message()),
        None => error.message().to_owned(),
    }
}

/// `[ca]` with `type = "local"`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCaConfig {
    /// PEM file with the CA certificate first, then its intermediates.
    pub certificate: PathBuf,
    /// PEM file with the CA's private key.
    pub key: PathBuf,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    pub validity: Option<Duration>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    pub backdate: Option<Duration>,
}

/// `[ca]` with `type = "msicpr"`.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MsicprCaConfig {
    /// The DNS name of the CA's host.
    pub host: String,
    /// The CA's name: the common name of its certificate.
    pub ca_name: String,
    /// The name of the certificate template to request.
    pub template: String,
    #[serde(default)]
    pub auth: MsicprAuth,
    pub username: String,
    /// The Active Directory domain of the user.
    pub domain: String,
    /// The user's password. Kerberos takes a keytab instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Keytab file with an AES key of the user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keytab: Option<PathBuf>,
    /// The Kerberos KDC, with an optional port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdc: Option<String>,
    /// PEM file with the certificates of the CA and its issuers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<PathBuf>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    pub timeout: Option<Duration>,
}

/// How to authenticate to an `msicpr` CA.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MsicprAuth {
    #[default]
    Kerberos,
    Ntlm,
}

impl fmt::Debug for MsicprCaConfig {
    /// Leaves out the password.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MsicprCaConfig")
            .field("host", &self.host)
            .field("ca_name", &self.ca_name)
            .field("template", &self.template)
            .field("auth", &self.auth)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("password", &self.password.as_ref().map(|_| "***"))
            .field("keytab", &self.keytab)
            .field("kdc", &self.kdc)
            .field("chain", &self.chain)
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// `[challenges]`: the challenge types offered, and their settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengesConfig {
    #[serde(default)]
    pub http01: Http01Config,
    #[serde(default)]
    pub dns01: Dns01Config,
}

/// `[challenges.http01]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Http01Config {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The port to connect to instead of 80; for test setups only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    pub timeout: Option<Duration>,
}

/// `[challenges.dns01]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Dns01Config {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Recursive resolvers to ask instead of the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name_servers: Option<Vec<SocketAddr>>,
    #[serde(
        default,
        with = "humantime_serde",
        skip_serializing_if = "Option::is_none"
    )]
    pub timeout: Option<Duration>,
}

impl Default for Http01Config {
    fn default() -> Self {
        Self {
            enabled: true,
            port: None,
            timeout: None,
        }
    }
}

impl Default for Dns01Config {
    fn default() -> Self {
        Self {
            enabled: true,
            name_servers: None,
            timeout: None,
        }
    }
}

fn yes() -> bool {
    true
}
