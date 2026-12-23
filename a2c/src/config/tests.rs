use std::{collections::BTreeSet, error::Error as _};

use super::*;
use crate::env::{KEYS, Kind};

const MINIMAL: &str = r#"
[service]
base_url = "https://acme.example.com"

[database]
url = "sqlite:acme.db"

[ca]
type = "local"
certificate = "ca.pem"
key = "ca-key.pem"
"#;

fn parse(text: &str) -> Result<ServerConfig, ConfigError> {
    ServerConfig::parse(text, []).map(|(config, _)| config)
}

fn parse_with(text: &str, vars: &[(&str, &str)]) -> Result<ServerConfig, ConfigError> {
    let vars = vars
        .iter()
        .map(|(name, value)| ((*name).into(), (*value).into()));
    ServerConfig::parse(text, vars).map(|(config, _)| config)
}

/// The error and its sources, as `main` prints them.
fn chain(error: &ConfigError) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// `MINIMAL` with `line` added to `[section]` (or at the top for `""`).
fn with(section: &str, line: &str) -> String {
    if section.is_empty() {
        return format!("{line}\n{MINIMAL}");
    }
    MINIMAL.replace(&format!("[{section}]\n"), &format!("[{section}]\n{line}\n"))
}

const HOUR: Duration = Duration::from_hours(1);

#[test]
fn example_config_parses() {
    let config = parse(include_str!("../../config.example.toml")).unwrap();
    let mut expected = a2c_service::Config::new("https://acme.example.com");
    expected.nonce_lifetime = HOUR;
    expected.order_lifetime = 7 * 24 * HOUR;
    expected.authorization_lifetime = 7 * 24 * HOUR;
    expected.retry_after = Duration::from_secs(5);
    expected.renewal_info_retry_after = 6 * HOUR;
    assert_eq!(config.service_config(), expected);
    assert_eq!(config.listen, "127.0.0.1:8080".parse().unwrap());
    assert_eq!(config.housekeeping_interval, HOUR);
    assert_eq!(config.database.url, "sqlite:/var/lib/a2c/acme.db");
    let CaConfig::Local(ca) = &config.ca else {
        panic!("not the local CA: {:?}", config.ca);
    };
    assert_eq!(ca.certificate, Path::new("/etc/a2c/ca-chain.pem"));
    assert_eq!(ca.validity, Some(90 * 24 * HOUR));
    assert_eq!(ca.backdate, Some(HOUR));
    assert_eq!(config.challenges.http01.port, Some(80));
    assert_eq!(config.challenges.dns01.name_servers, None);
}

#[test]
fn minimal_config_defaults() {
    let config = parse(MINIMAL).unwrap();
    assert_eq!(
        config.service_config(),
        a2c_service::Config::new("https://acme.example.com")
    );
    assert_eq!(config.listen, "127.0.0.1:8080".parse().unwrap());
    assert_eq!(config.housekeeping_interval, HOUR);
    assert_eq!(config.challenges, ChallengesConfig::default());
    assert!(config.challenges.http01.enabled && config.challenges.dns01.enabled);
    assert_eq!(
        config.ca,
        CaConfig::Local(LocalCaConfig {
            certificate: "ca.pem".into(),
            key: "ca-key.pem".into(),
            validity: None,
            backdate: None,
        })
    );
    assert_eq!(config.base_path().unwrap(), "");
}

#[test]
fn env_overrides_file() {
    let text = format!("{MINIMAL}\n[challenges.http01]\nport = 80\n");
    let config = parse_with(
        &text,
        &[
            ("A2C_DATABASE__URL", "sqlite:other.db"),
            ("A2C_SERVICE__BASE_URL", "http://acme.test/acme"),
            ("A2C_CHALLENGES__HTTP01__PORT", "5002"),
            ("A2C_CHALLENGES__DNS01__ENABLED", "false"),
            ("A2C_LISTEN", "0.0.0.0:9000"),
            ("A2C_CHALLENGES__DNS01__NAME_SERVERS", r#"["127.0.0.1:53"]"#),
            ("A2C_CA__VALIDITY", "30d"),
        ],
    )
    .unwrap();
    assert_eq!(config.database.url, "sqlite:other.db");
    assert_eq!(config.service.base_url, "http://acme.test/acme");
    assert_eq!(config.challenges.http01.port, Some(5002));
    assert!(!config.challenges.dns01.enabled);
    assert_eq!(config.listen, "0.0.0.0:9000".parse().unwrap());
    assert_eq!(
        config.challenges.dns01.name_servers,
        Some(vec!["127.0.0.1:53".parse().unwrap()])
    );
    let CaConfig::Local(ca) = &config.ca else {
        panic!("not the local CA: {:?}", config.ca);
    };
    assert_eq!(ca.validity, Some(30 * 24 * HOUR));
}

#[test]
fn env_strings_stay_strings() {
    for raw in ["2026-01-01", "123"] {
        let config = parse_with(MINIMAL, &[("A2C_SERVICE__WEBSITE", raw)]).unwrap();
        assert_eq!(config.service.website.as_deref(), Some(raw));
    }
}

#[test]
fn unknown_env_is_ignored() {
    let vars = [
        ("A2C_TEST_POSTGRESQL_URL", "postgresql://localhost/test"),
        ("A2C_SERVICE_HOST", "10.0.0.1"),
        ("A2C_PORT", "tcp://10.0.0.1:80"),
        ("A2C_SERVICE", "x"),
    ];
    let (config, ignored) = ServerConfig::parse(
        MINIMAL,
        vars.iter()
            .map(|(name, value)| ((*name).into(), (*value).into())),
    )
    .unwrap();
    assert_eq!(config, parse(MINIMAL).unwrap());
    assert_eq!(ignored, vars.map(|(name, _)| name));
}

#[test]
fn bad_env_value_names_var() {
    let error = parse_with(MINIMAL, &[("A2C_CHALLENGES__HTTP01__PORT", "abc")]).unwrap_err();
    assert!(matches!(error, ConfigError::Env { .. }), "{error:?}");
    assert!(chain(&error).contains("A2C_CHALLENGES__HTTP01__PORT"));

    // In range for the overlay, out of range for the field.
    let error = parse_with(MINIMAL, &[("A2C_CHALLENGES__HTTP01__PORT", "70000")]).unwrap_err();
    assert!(chain(&error).contains("port"), "{}", chain(&error));
}

#[test]
fn durations_parse() {
    let config = parse(&with(
        "service",
        "order_lifetime = \"7d\"\nretry_after = \"5s\"",
    ))
    .unwrap();
    assert_eq!(
        config.service.order_lifetime,
        Some(Duration::from_hours(7 * 24))
    );
    assert_eq!(config.service.retry_after, Some(Duration::from_secs(5)));
}

#[test]
fn bad_duration_names_key() {
    let error = parse(&with("service", "order_lifetime = \"7x\"")).unwrap_err();
    assert!(matches!(error, ConfigError::Parse { .. }), "{error:?}");
    let text = chain(&error);
    assert!(text.contains("order_lifetime"), "{text}");
    assert!(text.contains("7x"), "{text}");
}

#[test]
fn ca_validity_error_names_key() {
    let error = parse(&with("ca", "validity = \"forever\"")).unwrap_err();
    let text = chain(&error);
    assert!(text.contains("`validity`: invalid value"), "{text}");
    assert!(text.contains("forever"), "{text}");
    assert!(text.contains("in `ca`"), "{text}");
}

#[test]
fn zero_interval_rejected() {
    let error = parse(&with("", "housekeeping_interval = \"0s\"")).unwrap_err();
    assert!(
        matches!(
            error,
            ConfigError::Invalid {
                key: "housekeeping_interval",
                ..
            }
        ),
        "{error:?}"
    );
}

#[test]
fn malformed_toml_has_position() {
    let error = parse("[service\nbase_url = 1").unwrap_err();
    assert!(matches!(error, ConfigError::Parse { .. }), "{error:?}");
    let text = chain(&error);
    assert!(text.contains("line 1"), "{text}");
    assert!(text.contains("column"), "{text}");
}

#[test]
fn unknown_key_fails() {
    for (section, line) in [
        ("", "lisen = \"127.0.0.1:1\""),
        ("service", "base_uri = \"x\""),
        ("ca", "foo = 1"),
    ] {
        let error = parse(&with(section, line)).unwrap_err();
        let key = line.split(' ').next().unwrap();
        assert!(chain(&error).contains(key), "{}", chain(&error));
    }
}

#[test]
fn ca_type_required() {
    let error = parse(&MINIMAL.replace("type = \"local\"\n", "")).unwrap_err();
    let text = chain(&error);
    assert!(text.contains("type"), "{text}");
    assert!(text.contains("ca"), "{text}");
}

#[test]
fn ca_type_unknown_lists_supported() {
    let error = parse(&MINIMAL.replace("type = \"local\"", "type = \"vault\"")).unwrap_err();
    let text = chain(&error);
    assert!(text.contains("\"vault\""), "{text}");
    assert!(text.contains("expected one of: local, msicpr"), "{text}");
}

#[test]
fn base_url_rules() {
    for (base_url, path) in [
        ("https://acme.example.com", ""),
        ("https://acme.example.com/", ""),
        ("http://acme.test/acme2", "/acme2"),
        ("http://acme.test/a/b/", "/a/b"),
    ] {
        let config = parse_with(MINIMAL, &[("A2C_SERVICE__BASE_URL", base_url)]).unwrap();
        assert_eq!(config.base_path().unwrap(), path, "{base_url}");
    }
    for base_url in [
        "acme.example.com",
        "/acme",
        "ftp://acme.example.com",
        "https://acme.example.com/?x=1",
        "https://acme.example.com/a#b",
        "https://acme.example.com/{id}",
        "https://acme.example.com/*rest",
        "https://acme.example.com/a%20b",
    ] {
        let error = parse_with(MINIMAL, &[("A2C_SERVICE__BASE_URL", base_url)]).unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Invalid {
                    key: "service.base_url",
                    ..
                }
            ),
            "{base_url}: {error:?}"
        );
    }
}

#[test]
fn database_scheme_rules() {
    for url in [
        "sqlite:acme.db",
        "sqlite::memory:",
        "postgres://acme@db/acme",
        "postgresql://acme@db/acme",
    ] {
        parse_with(MINIMAL, &[("A2C_DATABASE__URL", url)]).unwrap();
    }
    for url in [
        "mysql://db/acme",
        "mariadb://db/acme",
        "turso:acme.db",
        "acme.db",
    ] {
        let error = parse_with(MINIMAL, &[("A2C_DATABASE__URL", url)]).unwrap_err();
        assert!(
            matches!(
                error,
                ConfigError::Invalid {
                    key: "database.url",
                    ..
                }
            ),
            "{url}: {error:?}"
        );
        // The URL may hold a password; it is not repeated.
        assert!(!error.to_string().contains(url));
    }
}

#[test]
fn no_challenge_enabled_rejected() {
    let error = parse_with(
        MINIMAL,
        &[
            ("A2C_CHALLENGES__HTTP01__ENABLED", "false"),
            ("A2C_CHALLENGES__DNS01__ENABLED", "false"),
        ],
    )
    .unwrap_err();
    assert!(
        matches!(
            error,
            ConfigError::Invalid {
                key: "challenges",
                ..
            }
        ),
        "{error:?}"
    );
}

/// The `[ca]` table of the `msicpr` type that `config.example.toml` has
/// commented out.
#[test]
fn msicpr_example_parses() {
    let example = include_str!("../../config.example.toml");
    let (_, table) = example.split_once("# [ca]\n").unwrap();
    let (table, _) = table.split_once("\n\n").unwrap();
    let table: String = table
        .lines()
        .map(|line| format!("{}\n", line.strip_prefix("# ").unwrap()))
        .collect();
    let (rest, _) = MINIMAL.split_once("[ca]").unwrap();
    let config = parse(&format!("{rest}[ca]\n{table}")).unwrap();
    assert_eq!(
        config.ca,
        CaConfig::Msicpr(MsicprCaConfig {
            host: "ca1.corp.example.com".to_owned(),
            ca_name: "Corp Issuing CA".to_owned(),
            template: "AcmeWebServer".to_owned(),
            auth: MsicprAuth::Kerberos,
            username: "svc-a2c".to_owned(),
            domain: "corp.example.com".to_owned(),
            password: None,
            keytab: Some("/etc/a2c/svc-a2c.keytab".into()),
            kdc: None,
            chain: None,
            timeout: None,
        })
    );
}

/// `MINIMAL` with an `msicpr` CA and `lines` added to it.
fn msicpr(lines: &str) -> String {
    let (rest, _) = MINIMAL.split_once("[ca]").unwrap();
    format!(
        r#"{rest}[ca]
type = "msicpr"
host = "ca1.corp.test"
ca_name = "Corp Issuing CA"
template = "AcmeWebServer"
username = "svc-a2c"
domain = "corp.test"
{lines}
"#
    )
}

#[test]
fn msicpr_login_rules() {
    for lines in [
        r#"password = "x""#,
        r#"keytab = "x""#,
        "keytab = \"x\"\nkdc = \"dc1\"",
        "auth = \"kerberos\"\npassword = \"x\"",
        "auth = \"ntlm\"\npassword = \"x\"",
    ] {
        parse(&msicpr(lines)).unwrap_or_else(|error| panic!("{lines}: {error:?}"));
    }
    for (lines, expected) in [
        ("", "ca.password"),
        ("password = \"x\"\nkeytab = \"x\"", "ca.keytab"),
        ("auth = \"ntlm\"", "ca.password"),
        ("auth = \"ntlm\"\nkeytab = \"x\"", "ca.password"),
        (
            "auth = \"ntlm\"\npassword = \"x\"\nkeytab = \"x\"",
            "ca.keytab",
        ),
        ("auth = \"ntlm\"\npassword = \"x\"\nkdc = \"dc1\"", "ca.kdc"),
    ] {
        let error = parse(&msicpr(lines)).unwrap_err();
        assert!(
            matches!(error, ConfigError::Invalid { key, .. } if key == expected),
            "{lines}: {error:?}"
        );
    }
    let error = parse(&msicpr("auth = \"basic\"")).unwrap_err();
    assert!(chain(&error).contains("`auth`"), "{}", chain(&error));
}

#[test]
fn msicpr_password_stays_out_of_debug() {
    let config = parse_with(&msicpr(""), &[("A2C_CA__PASSWORD", "hunter2")]).unwrap();
    let CaConfig::Msicpr(ca) = &config.ca else {
        panic!("not the msicpr CA: {:?}", config.ca);
    };
    assert_eq!(ca.password.as_deref(), Some("hunter2"));
    assert!(!format!("{config:?}").contains("hunter2"));
}

/// The settings of each CA type, with every optional key set.
fn full_cas() -> [CaConfig; 2] {
    [
        CaConfig::Local(LocalCaConfig {
            certificate: "/ca/chain.pem".into(),
            key: "/ca/key.pem".into(),
            validity: Some(30 * 24 * HOUR),
            backdate: Some(Duration::from_secs(90)),
        }),
        // Not a valid login: no kind of them takes all keys.
        CaConfig::Msicpr(MsicprCaConfig {
            host: "ca1.corp.test".to_owned(),
            ca_name: "Corp Issuing CA".to_owned(),
            template: "AcmeWebServer".to_owned(),
            auth: MsicprAuth::Ntlm,
            username: "svc-a2c".to_owned(),
            domain: "corp.test".to_owned(),
            password: Some("123".to_owned()),
            keytab: Some("/ca/svc.keytab".into()),
            kdc: Some("dc1.corp.test:88".to_owned()),
            chain: Some("/ca/chain.pem".into()),
            timeout: Some(Duration::from_secs(20)),
        }),
    ]
}

/// A configuration with every optional key set.
fn full(ca: CaConfig) -> ServerConfig {
    ServerConfig {
        listen: "0.0.0.0:9000".parse().unwrap(),
        housekeeping_interval: 2 * HOUR,
        service: ServiceConfig {
            base_url: "https://acme.test/acme".to_owned(),
            nonce_lifetime: Some(2 * HOUR),
            order_lifetime: Some(3 * HOUR),
            authorization_lifetime: Some(4 * HOUR),
            retry_after: Some(Duration::from_secs(7)),
            renewal_info_retry_after: Some(5 * HOUR),
            terms_of_service: Some("https://acme.test/terms".to_owned()),
            website: Some("https://acme.test".to_owned()),
            caa_identities: vec!["acme.test".to_owned(), "example.org".to_owned()],
        },
        database: DatabaseConfig {
            url: "postgres://acme@db/acme".to_owned(),
        },
        ca,
        challenges: ChallengesConfig {
            http01: Http01Config {
                enabled: false,
                port: Some(5002),
                timeout: Some(Duration::from_secs(3)),
            },
            dns01: Dns01Config {
                enabled: true,
                name_servers: Some(vec![
                    "192.0.2.53:53".parse().unwrap(),
                    "[2001:db8::53]:5353".parse().unwrap(),
                ]),
                timeout: Some(Duration::from_secs(4)),
            },
        },
    }
}

/// The leaf keys of `table`, dotted, with arrays as leaves.
fn leaves(table: &toml::Table, prefix: &str, out: &mut Vec<(String, toml::Value)>) {
    for (key, value) in table {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        match value {
            toml::Value::Table(table) => leaves(table, &path, out),
            value => out.push((path, value.clone())),
        }
    }
}

/// What an operator would put in the variable to get `value`.
fn env_text(value: &toml::Value) -> String {
    match value {
        toml::Value::String(text) => text.clone(),
        value => value.to_string(),
    }
}

/// `KEYS` and the configuration types name the same keys, and each key's
/// kind reads back the value it was given.
#[test]
fn keys_match_the_dto() {
    let mut found = Vec::new();
    for ca in full_cas() {
        let full = full(ca);
        let table = toml::Table::try_from(&full).unwrap();
        leaves(&table, "", &mut found);

        // The serialized form reads back as the same configuration.
        let reread: ServerConfig = toml::Value::Table(table).try_into().unwrap();
        assert_eq!(reread, full);
    }

    let dto: BTreeSet<_> = found.iter().map(|(path, _)| path.as_str()).collect();
    let keys: BTreeSet<_> = KEYS.iter().map(|(key, _)| *key).collect();
    assert_eq!(dto, keys, "env::KEYS and the configuration types differ");

    // Each key, set from the environment alone, gives the value it had.
    for (path, value) in &found {
        let (_, kind) = KEYS.iter().find(|(key, _)| key == path).unwrap();
        let expected = match value {
            toml::Value::String(_) => Kind::String,
            toml::Value::Integer(_) => Kind::Integer,
            toml::Value::Boolean(_) => Kind::Bool,
            toml::Value::Array(_) => Kind::Array,
            other => panic!("{path}: unexpected {other:?}"),
        };
        assert_eq!(*kind, expected, "{path}");

        let var = format!("A2C_{}", path.replace('.', "__").to_ascii_uppercase());
        let mut table: toml::Table = MINIMAL.parse().unwrap();
        crate::env::overlay(&mut table, [(var.clone().into(), env_text(value).into())]).unwrap();
        let mut found = Vec::new();
        leaves(&table, "", &mut found);
        let (_, set) = found.iter().find(|(key, _)| key == path).unwrap();
        assert_eq!(set, value, "{var}");
    }
}
