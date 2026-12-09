//! The binary itself: its errors, its signals, its housekeeping schedule,
//! and the whole ACME flow against it.
#![cfg(unix)]

#[allow(dead_code, reason = "each test crate uses part of the support code")]
mod support;

use std::{
    io::{BufRead as _, BufReader},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Output, Stdio},
    sync::mpsc::{self, Receiver, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

use acme2certifier::HOUSEKEEPING_DONE;
use support::{client::Client, flow::ChallengeServer};

const BINARY: &str = env!("CARGO_BIN_EXE_acme2certifier");
const DEADLINE: Duration = Duration::from_secs(10);
const BASE: &str = "http://acme.test";

/// The binary with `--config config`, in an environment without `A2C_`
/// variables (the test's own may set some) and logging at `info`.
fn command(config: &Path) -> Command {
    let mut command = Command::new(BINARY);
    command
        .arg("--config")
        .arg(config)
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(|name| name.starts_with("A2C_")) {
            command.env_remove(name);
        }
    }
    command
}

/// Runs the binary to completion.
fn run(config: &Path) -> (Output, String) {
    let output = command(config).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (output, stderr)
}

/// A running binary. It is killed if a test leaves it running.
struct Spawned {
    child: Child,
    addr: SocketAddr,
    /// Its log lines after `listening`, read off its stderr as they come so
    /// that it never blocks on a full pipe.
    lines: Receiver<String>,
}

impl Spawned {
    /// Starts the binary and waits until it listens.
    fn start(config: &Path) -> Self {
        let mut child = command(config).spawn().unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let (sender, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in stderr.lines() {
                let Ok(line) = line else { break };
                // Keep draining even when nobody listens any more.
                let _ = sender.send(line);
            }
        });

        let deadline = Instant::now() + DEADLINE;
        let mut seen = Vec::new();
        let addr = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match lines.recv_timeout(remaining) {
                Ok(line) => {
                    if message(&line).is_some_and(|message| message.starts_with("listening ")) {
                        let addr = line
                            .split_whitespace()
                            .find_map(|field| field.strip_prefix("address="))
                            .expect("the listening line should give the address");
                        break addr.parse().unwrap();
                    }
                    seen.push(line);
                }
                Err(error) => {
                    let _ = child.kill();
                    panic!(
                        "no listening line ({error:?}); stderr so far:\n{}",
                        seen.join("\n")
                    );
                }
            }
        };
        Self { child, addr, lines }
    }

    fn signal(&self, signal: &str) {
        let status = Command::new("kill")
            .arg(format!("-{signal}"))
            .arg(self.child.id().to_string())
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// Waits for the binary to exit.
    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + DEADLINE;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "the binary did not exit in time");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// The message of a log line: what follows `LEVEL target: `.
fn message(line: &str) -> Option<&str> {
    line.split_once(": ").map(|(_, message)| message)
}

/// A server directory with a CA and a configuration file.
fn setup(extra: &str) -> (PathBuf, support::Ca) {
    let dir = support::temp_dir();
    let ca = support::generate_ca(&dir);
    let config = dir.join("config.toml");
    std::fs::write(&config, support::config_toml(&dir, &ca, BASE, extra)).unwrap();
    (config, ca)
}

#[test]
fn missing_config_fails() {
    let missing = support::temp_dir().join("missing.toml");
    let (output, stderr) = run(&missing);
    assert!(!output.status.success());
    assert!(stderr.contains("error: failed to read"), "{stderr}");
    assert!(stderr.contains(&*missing.to_string_lossy()), "{stderr}");
}

#[test]
fn malformed_toml_fails() {
    let config = support::temp_dir().join("config.toml");
    std::fs::write(&config, "[service\nbase_url = 1\n").unwrap();
    let (output, stderr) = run(&config);
    assert!(!output.status.success());
    assert!(stderr.contains("error:"), "{stderr}");
    assert!(stderr.contains("line 1"), "{stderr}");
    assert!(stderr.contains("column"), "{stderr}");
}

#[test]
fn unknown_key_fails() {
    let (config, _) = setup("");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, format!("lisen = \"127.0.0.1:1\"\n{text}")).unwrap();
    let (output, stderr) = run(&config);
    assert!(!output.status.success());
    assert!(stderr.contains("lisen"), "{stderr}");
}

fn exits_zero_on(signal: &str) {
    let (config, _) = setup("");
    let mut server = Spawned::start(&config);
    server.signal(signal);
    let status = server.wait();
    assert!(status.success(), "{status}");
}

#[test]
fn sigterm_exits_zero() {
    exits_zero_on("TERM");
}

#[test]
fn sigint_exits_zero() {
    exits_zero_on("INT");
}

#[test]
fn housekeeping_runs_on_interval() {
    let (config, _) = setup("");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        format!("housekeeping_interval = \"200ms\"\n{text}"),
    )
    .unwrap();
    let mut server = Spawned::start(&config);

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut runs = 0;
    while runs < 2 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match server.lines.recv_timeout(remaining) {
            Ok(line) => {
                let done = message(&line).is_some_and(|message| {
                    message == HOUSEKEEPING_DONE
                        || message.starts_with(&format!("{HOUSEKEEPING_DONE} "))
                });
                runs += usize::from(done);
            }
            Err(RecvTimeoutError::Timeout) => panic!("only {runs} housekeeping runs in 3s"),
            Err(RecvTimeoutError::Disconnected) => panic!("the binary exited"),
        }
    }

    server.signal("TERM");
    assert!(server.wait().success());
}

#[tokio::test(flavor = "multi_thread")]
async fn binary_full_flow() {
    let challenges = ChallengeServer::start().await;
    let (config, ca) = setup(&format!(
        "[challenges.http01]\nport = {}\n",
        challenges.port()
    ));
    let mut server = Spawned::start(&config);

    let mut client = Client::new(BASE, server.addr).await;
    support::flow::full_flow(&mut client, &challenges, &ca.der).await;
    // No connection left open to hold up the shutdown.
    drop(client);

    server.signal("TERM");
    let status = tokio::task::spawn_blocking(move || server.wait())
        .await
        .unwrap();
    assert!(status.success(), "{status}");
}
