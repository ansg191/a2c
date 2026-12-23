//! Overrides configuration keys from `A2C_`-prefixed environment variables.
//!
//! A variable names a key by its path, upper-cased, with `__` between the
//! parts: `A2C_DATABASE__URL` sets `database.url`. Only the keys in
//! [`KEYS`] can be set, and each one's [`Kind`] decides how the value is
//! read, so a string key keeps `123` or `2026-01-01` as written.
//!
//! Variables that start with `A2C_` but name no key are left alone: the
//! repository's own test settings (`A2C_TEST_POSTGRESQL_URL`) and the
//! variables Kubernetes sets for a service named `a2c` (`A2C_SERVICE_HOST`,
//! `A2C_PORT`) share the prefix.

use std::ffi::OsString;

use crate::config::ConfigError;

pub const PREFIX: &str = "A2C_";
const SEPARATOR: &str = "__";

/// How the value of a variable is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Taken as written. Durations and addresses are strings too.
    String,
    Integer,
    /// `true` or `false`.
    Bool,
    /// A TOML array, e.g. `["192.0.2.53:53"]`.
    Array,
}

/// Every key a variable can set, by its path in the configuration file.
pub const KEYS: &[(&str, Kind)] = &[
    ("listen", Kind::String),
    ("housekeeping_interval", Kind::String),
    ("service.base_url", Kind::String),
    ("service.nonce_lifetime", Kind::String),
    ("service.order_lifetime", Kind::String),
    ("service.authorization_lifetime", Kind::String),
    ("service.retry_after", Kind::String),
    ("service.renewal_info_retry_after", Kind::String),
    ("service.terms_of_service", Kind::String),
    ("service.website", Kind::String),
    ("service.caa_identities", Kind::Array),
    ("database.url", Kind::String),
    ("ca.type", Kind::String),
    ("ca.certificate", Kind::String),
    ("ca.key", Kind::String),
    ("ca.validity", Kind::String),
    ("ca.backdate", Kind::String),
    ("ca.host", Kind::String),
    ("ca.ca_name", Kind::String),
    ("ca.template", Kind::String),
    ("ca.auth", Kind::String),
    ("ca.username", Kind::String),
    ("ca.domain", Kind::String),
    ("ca.password", Kind::String),
    ("ca.keytab", Kind::String),
    ("ca.kdc", Kind::String),
    ("ca.chain", Kind::String),
    ("ca.timeout", Kind::String),
    ("challenges.http01.enabled", Kind::Bool),
    ("challenges.http01.port", Kind::Integer),
    ("challenges.http01.timeout", Kind::String),
    ("challenges.dns01.enabled", Kind::Bool),
    ("challenges.dns01.name_servers", Kind::Array),
    ("challenges.dns01.timeout", Kind::String),
];

/// Sets the keys `vars` name in `table`, over what the file says.
///
/// Returns the names of the `A2C_` variables that match no key, for the
/// caller to warn about.
pub fn overlay(
    table: &mut toml::Table,
    vars: impl IntoIterator<Item = (OsString, OsString)>,
) -> Result<Vec<String>, ConfigError> {
    let mut ignored = Vec::new();
    for (name, value) in vars {
        let Ok(name) = name.into_string() else {
            continue;
        };
        let Some(path) = name.strip_prefix(PREFIX) else {
            continue;
        };
        let path = path.split(SEPARATOR).collect::<Vec<_>>().join(".");
        let path = path.to_ascii_lowercase();
        let Some(&(key, kind)) = KEYS.iter().find(|(key, _)| *key == path) else {
            ignored.push(name);
            continue;
        };
        let value = value.into_string().map_err(|_| ConfigError::Env {
            var: name.clone(),
            reason: "the value is not valid UTF-8".to_owned(),
        })?;
        let value = convert(value, kind).map_err(|reason| ConfigError::Env {
            var: name.clone(),
            reason,
        })?;
        set(table, key, value).map_err(|reason| ConfigError::Env { var: name, reason })?;
    }
    Ok(ignored)
}

fn convert(raw: String, kind: Kind) -> Result<toml::Value, String> {
    match kind {
        Kind::String => Ok(toml::Value::String(raw)),
        Kind::Integer => raw
            .trim()
            .parse()
            .map(toml::Value::Integer)
            .map_err(|_| format!("expected an integer, found {raw:?}")),
        Kind::Bool => match raw.trim() {
            "true" => Ok(toml::Value::Boolean(true)),
            "false" => Ok(toml::Value::Boolean(false)),
            _ => Err(format!("expected true or false, found {raw:?}")),
        },
        Kind::Array => match raw.trim().parse() {
            Ok(value @ toml::Value::Array(_)) => Ok(value),
            _ => Err(format!(
                "expected a TOML array such as [\"a\", \"b\"], found {raw:?}"
            )),
        },
    }
}

/// Sets `key`, a dotted path, creating the tables on the way.
fn set(table: &mut toml::Table, key: &str, value: toml::Value) -> Result<(), String> {
    let mut parts = key.split('.').peekable();
    let mut table = table;
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            table.insert(part.to_owned(), value);
            return Ok(());
        }
        let entry = table
            .entry(part.to_owned())
            .or_insert_with(|| toml::Value::Table(toml::Table::new()));
        table = entry
            .as_table_mut()
            .ok_or_else(|| format!("the configuration file sets `{part}` to a non-table value"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Vec<(OsString, OsString)> {
        pairs
            .into_iter()
            .map(|(name, value)| (name.into(), value.into()))
            .collect()
    }

    #[test]
    fn sets_nested_keys_by_kind() {
        let mut table = toml::Table::new();
        let ignored = overlay(
            &mut table,
            vars([
                ("A2C_DATABASE__URL", "sqlite:x.db"),
                ("A2C_CHALLENGES__HTTP01__PORT", "5002"),
                ("A2C_CHALLENGES__DNS01__ENABLED", "false"),
                ("A2C_CHALLENGES__DNS01__NAME_SERVERS", r#"["127.0.0.1:53"]"#),
            ]),
        )
        .unwrap();
        assert!(ignored.is_empty());
        let expected: toml::Table = r#"
            database.url = "sqlite:x.db"
            challenges.http01.port = 5002
            challenges.dns01.enabled = false
            challenges.dns01.name_servers = ["127.0.0.1:53"]
        "#
        .parse()
        .unwrap();
        assert_eq!(table, expected);
    }

    #[test]
    fn strings_stay_strings() {
        for raw in ["2026-01-01", "123", "nan", "inf", "true", "[1]"] {
            let mut table = toml::Table::new();
            overlay(&mut table, vars([("A2C_SERVICE__WEBSITE", raw)])).unwrap();
            assert_eq!(
                table["service"]["website"],
                toml::Value::String(raw.to_owned())
            );
        }
    }

    #[test]
    fn names_are_case_insensitive() {
        let mut table = toml::Table::new();
        overlay(&mut table, vars([("A2C_Database__Url", "sqlite:x.db")])).unwrap();
        assert_eq!(table["database"]["url"].as_str(), Some("sqlite:x.db"));
    }

    #[test]
    fn unknown_env_is_ignored() {
        let mut table = toml::Table::new();
        let ignored = overlay(
            &mut table,
            vars([
                ("A2C_TEST_POSTGRESQL_URL", "postgresql://localhost/test"),
                ("A2C_SERVICE_HOST", "10.0.0.1"),
                ("A2C_PORT", "tcp://10.0.0.1:80"),
                ("A2C_SERVICE", "x"),
                ("DATABASE__URL", "sqlite:unprefixed.db"),
                ("PATH", "/bin"),
            ]),
        )
        .unwrap();
        assert!(table.is_empty());
        assert_eq!(
            ignored,
            [
                "A2C_TEST_POSTGRESQL_URL",
                "A2C_SERVICE_HOST",
                "A2C_PORT",
                "A2C_SERVICE"
            ]
        );
    }

    #[test]
    fn arrays_are_one_toml_value() {
        const VAR: &str = "A2C_SERVICE__CAA_IDENTITIES";
        let mut table = toml::Table::new();
        overlay(&mut table, vars([(VAR, r#"  ["a", "b"]  "#)])).unwrap();
        assert_eq!(
            table["service"]["caa_identities"],
            toml::Value::Array(vec!["a".into(), "b".into()])
        );

        for raw in [r#"["a"] x"#, r#"["a"]]"#, r#""a""#, "1", ""] {
            let error = overlay(&mut toml::Table::new(), vars([(VAR, raw)])).unwrap_err();
            assert!(error.to_string().contains("TOML array"), "{raw:?}: {error}");
        }
    }

    #[test]
    fn bad_value_names_the_variable() {
        for (name, raw) in [
            ("A2C_CHALLENGES__HTTP01__PORT", "abc"),
            ("A2C_CHALLENGES__DNS01__ENABLED", "yes"),
            ("A2C_SERVICE__CAA_IDENTITIES", "example.com"),
        ] {
            let error = overlay(&mut toml::Table::new(), vars([(name, raw)])).unwrap_err();
            let ConfigError::Env { var, .. } = &error else {
                panic!("expected an Env error, got {error:?}");
            };
            assert_eq!(var, name);
            assert!(error.to_string().contains(name), "{error}");
        }
    }

    #[test]
    fn refuses_to_replace_a_value_with_a_table() {
        let mut table: toml::Table = "service = 1".parse().unwrap();
        let error = overlay(&mut table, vars([("A2C_SERVICE__BASE_URL", "http://x")])).unwrap_err();
        assert!(matches!(error, ConfigError::Env { .. }));
    }
}
