//! The server, in this process, over real TCP: its directory, its base
//! path, its database migrations, its CA files and its shutdown.

#[allow(dead_code, reason = "each test crate uses part of the support code")]
mod support;

use std::time::Duration;

use a2c::{Server, ServerConfig, StartError};
use a2c_ca_local::BuildError;
use rcgen::{CertificateParams, KeyPair};
use reqwest::StatusCode;
use support::client::Client;

const BASE: &str = "http://acme.test";

#[tokio::test(flavor = "multi_thread")]
async fn directory_and_nonce() {
    let dir = support::temp_dir();
    let ca = support::generate_ca(&dir);
    let server = support::start(&support::config_toml(&dir, &ca, BASE, "")).await;
    let client = Client::new(BASE, server.addr).await;

    let reply = client.get(&client.url("/directory")).await;
    assert_eq!(reply.status, StatusCode::OK);
    let directory = reply.json();
    let urls = directory.as_object().unwrap();
    assert!(urls.contains_key("newNonce"));
    for (name, url) in urls {
        if let Some(url) = url.as_str() {
            assert!(url.starts_with(BASE), "{name}: {url}");
        }
    }

    let reply = client.head(&client.url("/acme/new-nonce")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(!reply.header("replay-nonce").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn nested_under_base_path() {
    let dir = support::temp_dir();
    let ca = support::generate_ca(&dir);
    let base = "http://acme.test/acme2";
    let server = support::start(&support::config_toml(&dir, &ca, base, "")).await;

    let client = Client::new(base, server.addr).await;
    let reply = client.get(&client.url("/directory")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.json()["newNonce"],
        "http://acme.test/acme2/acme/new-nonce"
    );

    // Nothing outside the base path.
    let root = Client::new(base, server.addr).await;
    let reply = root.get("http://acme.test/directory").await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn migrates_once() {
    support::install_crypto_provider();
    let dir = support::temp_dir();
    let ca = support::generate_ca(&dir);
    let (config, _) = ServerConfig::parse(&support::config_toml(&dir, &ca, BASE, ""), []).unwrap();

    let first = Server::start(&config).await.unwrap();
    assert!(first.migrations_applied() > 0);
    drop(first);

    let second = Server::start(&config).await.unwrap();
    assert_eq!(second.migrations_applied(), 0);
    // And it serves on the migrated database.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = tokio_util::sync::CancellationToken::new();
    let task = tokio::spawn(second.serve(listener, shutdown.clone()));
    let client = Client::new(BASE, addr).await;
    assert_eq!(
        client.get(&client.url("/directory")).await.status,
        StatusCode::OK
    );
    shutdown.cancel();
    task.await.unwrap().unwrap();
}

/// An `msicpr` CA is set up without connecting to it.
#[tokio::test(flavor = "multi_thread")]
async fn msicpr_ca() {
    support::install_crypto_provider();
    let dir = support::temp_dir();
    let start = async |login: &str| {
        // A database of its own for each attempt.
        let database = support::temp_dir().join("acme.db");
        let toml = format!(
            r#"
[service]
base_url = "{BASE}"

[database]
url = "sqlite:{}"

[ca]
type = "msicpr"
host = "ca1.corp.test"
ca_name = "Corp Issuing CA"
template = "AcmeWebServer"
username = "svc-a2c"
domain = "corp.test"
{login}
"#,
            database.display()
        );
        let (config, _) = ServerConfig::parse(&toml, []).unwrap();
        Server::start(&config).await.map(|_| ())
    };

    start("password = \"x\"").await.unwrap();
    start("auth = \"ntlm\"\npassword = \"x\"").await.unwrap();

    let ca = support::generate_ca(&dir);
    let chain = ca.certificate.display();
    start(&format!("password = \"x\"\nchain = \"{chain}\""))
        .await
        .unwrap();

    let keytab = dir.join("svc.keytab");
    let login = format!("keytab = \"{}\"", keytab.display());
    let error = start(&login).await.unwrap_err();
    assert!(
        matches!(&error, StartError::ReadFile { path, .. } if *path == keytab),
        "{error:?}"
    );
    std::fs::write(&keytab, "not a keytab").unwrap();
    let error = start(&login).await.unwrap_err();
    assert!(
        matches!(
            error,
            StartError::MsicprCa(a2c_ca_msicpr::BuildError::Keytab(_))
        ),
        "{error:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_ca_files() {
    support::install_crypto_provider();
    let dir = support::temp_dir();
    let ca = support::generate_ca(&dir);
    let start = async |certificate: &std::path::Path, key: &std::path::Path| {
        let ca = support::Ca {
            der: Vec::new(),
            certificate: certificate.to_owned(),
            key: key.to_owned(),
        };
        // A database of its own for each attempt.
        let attempt = support::temp_dir();
        let toml = support::config_toml(&attempt, &ca, BASE, "");
        let (config, _) = ServerConfig::parse(&toml, []).unwrap();
        match Server::start(&config).await {
            Ok(_) => panic!(
                "{} / {} should be refused",
                certificate.display(),
                key.display()
            ),
            Err(error) => error,
        }
    };

    let missing = dir.join("missing.pem");
    let error = start(&missing, &ca.key).await;
    assert!(
        matches!(&error, StartError::ReadFile { path, .. } if *path == missing),
        "{error:?}"
    );
    assert!(error.to_string().contains("missing.pem"));

    let not_a_key = dir.join("not-a-key.pem");
    std::fs::write(&not_a_key, "nothing to see here\n").unwrap();
    let error = start(&ca.certificate, &not_a_key).await;
    assert!(
        matches!(&error, StartError::ParsePem { path, .. } if *path == not_a_key),
        "{error:?}"
    );

    let empty = dir.join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let error = start(&empty, &ca.key).await;
    assert!(
        matches!(error, StartError::LocalCa(BuildError::EmptyChain)),
        "{error:?}"
    );

    // A certificate that is not a CA's, with its own key.
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = CertificateParams::new(vec!["leaf.test".to_owned()])
        .unwrap()
        .self_signed(&leaf_key)
        .unwrap();
    let leaf_pem = dir.join("leaf.pem");
    let leaf_key_pem = dir.join("leaf-key.pem");
    std::fs::write(&leaf_pem, leaf.pem()).unwrap();
    std::fs::write(&leaf_key_pem, leaf_key.serialize_pem()).unwrap();
    let error = start(&leaf_pem, &leaf_key_pem).await;
    assert!(
        matches!(error, StartError::LocalCa(BuildError::NotCa)),
        "{error:?}"
    );

    // The CA certificate with another key.
    let error = start(&ca.certificate, &leaf_key_pem).await;
    assert!(
        matches!(error, StartError::LocalCa(BuildError::KeyMismatch)),
        "{error:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn shuts_down_on_cancel() {
    let dir = support::temp_dir();
    let ca = support::generate_ca(&dir);
    let server = support::start(&support::config_toml(&dir, &ca, BASE, "")).await;
    server.shutdown.cancel();
    tokio::time::timeout(Duration::from_secs(10), server.task)
        .await
        .expect("serve should return")
        .unwrap()
        .unwrap();
}
