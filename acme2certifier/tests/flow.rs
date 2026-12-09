//! The whole ACME flow against a server running in this process.

#[allow(dead_code, reason = "each test crate uses part of the support code")]
mod support;

use support::{client::Client, flow::ChallengeServer};

#[tokio::test(flavor = "multi_thread")]
async fn full_acme_flow() {
    let dir = support::temp_dir();
    let ca = support::generate_ca(&dir);
    let challenges = ChallengeServer::start().await;
    let base_url = "http://acme.test";
    let toml = support::config_toml(
        &dir,
        &ca,
        base_url,
        &format!("[challenges.http01]\nport = {}\n", challenges.port()),
    );
    let server = support::start(&toml).await;

    let mut client = Client::new(base_url, server.addr).await;
    support::flow::full_flow(&mut client, &challenges, &ca.der).await;

    server.shutdown.cancel();
    server.task.await.unwrap().unwrap();
}
