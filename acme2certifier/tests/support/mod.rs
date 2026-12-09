//! Helpers shared by the integration tests: a CA on disk, configuration
//! text, an in-process server, an ACME client and the whole ACME flow.

pub mod client;
pub mod flow;

use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use acme2certifier::{Server, ServerConfig};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair, KeyUsagePurpose,
};
use tokio::{net::TcpListener, task::JoinHandle};
use tokio_util::sync::CancellationToken;

/// A new, empty directory of its own under the system's temporary one.
pub fn temp_dir() -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let dir = std::env::temp_dir().join(format!(
        "acme2certifier-test-{}-{nanos}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed),
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A CA certificate and its key, written to PEM files.
pub struct Ca {
    pub der: Vec<u8>,
    pub certificate: PathBuf,
    pub key: PathBuf,
}

/// Makes a self-signed CA in `dir`.
pub fn generate_ca(dir: &Path) -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, "acme2certifier test CA");
    params.distinguished_name = name;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key).unwrap();

    let ca = Ca {
        der: certificate.der().to_vec(),
        certificate: dir.join("ca.pem"),
        key: dir.join("ca-key.pem"),
    };
    std::fs::write(&ca.certificate, certificate.pem()).unwrap();
    std::fs::write(&ca.key, key.serialize_pem()).unwrap();
    ca
}

/// A configuration for a server in `dir`, with `extra` appended, which
/// may add to `[challenges.*]` but not to the tables written here.
///
/// It uses a SQLite file in `dir` and offers only http-01, so that no test
/// needs a resolver.
pub fn config_toml(dir: &Path, ca: &Ca, base_url: &str, extra: &str) -> String {
    let database = dir.join("acme.db");
    format!(
        r#"
listen = "127.0.0.1:0"

[service]
base_url = "{base_url}"

[database]
url = "sqlite:{database}"

[ca]
type = "local"
certificate = "{certificate}"
key = "{key}"

[challenges.dns01]
enabled = false

{extra}
"#,
        database = database.display(),
        certificate = ca.certificate.display(),
        key = ca.key.display(),
    )
}

/// A server running in this process.
pub struct Running {
    pub addr: SocketAddr,
    pub shutdown: CancellationToken,
    pub task: JoinHandle<io::Result<()>>,
}

/// Starts a server with the configuration `toml` on a free loopback port.
pub async fn start(toml: &str) -> Running {
    install_crypto_provider();
    let (config, _) = ServerConfig::parse(toml, []).unwrap();
    let server = Server::start(&config).await.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = CancellationToken::new();
    let task = tokio::spawn(server.serve(listener, shutdown.clone()));
    Running {
        addr,
        shutdown,
        task,
    }
}

/// As `main` does: the Postgres driver would otherwise pick ring.
pub fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}
