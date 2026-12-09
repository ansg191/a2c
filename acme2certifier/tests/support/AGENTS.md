# support

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Helpers shared by the integration test crates (`smoke.rs`, `flow.rs`, `process.rs`): a temporary CA on disk, config text, an in-process server, a minimal ACME client over plain HTTP, and the whole ACME flow with a real http-01 validation.

## Key Files
| File | Description |
|------|-------------|
| `mod.rs` | `temp_dir()` (unique dir from pid + nanos + counter; not cleaned up). `Ca { der, certificate, key }` and `generate_ca(dir)` (rcgen self-signed CA, PEM files `ca.pem`/`ca-key.pem`). `config_toml(dir, ca, base_url, extra)` writes `listen = "127.0.0.1:0"`, SQLite at `dir/acme.db`, local CA, `[challenges.dns01] enabled = false`, then `extra`. `Running { addr, shutdown, task }` and `start(toml)`. `install_crypto_provider()` |
| `client.rs` | `Client`: ES256 key (aws-lc-rs), `kid`, current nonce. `new(base_url, addr)` fetches a nonce; `url(path)`; `get`/`head` (unsigned); `post(url, payload)` (signed JWS, `None` = POST-as-GET, stores the next nonce); `register()`; `jwk()`. `Reply { status, headers, body }` with `header()`/`json()` |
| `flow.rs` | `ChallengeServer` (axum server on a loopback port serving `/.well-known/acme-challenge/{token}`; `start()`, `port()`). `full_flow(client, challenges, ca_der)`: register, order for IP `127.0.0.1`, provision the key authorization, respond, poll until `ready`, finalize with an rcgen CSR, poll until `valid`, download, and check a 2-cert chain whose issuer is `ca_der` |

## For AI Agents

### Working In This Directory
- `config_toml`'s `extra` may only add `[challenges.*]` tables (or other tables not already written). It is appended after `[challenges.dns01]`, so a bare key there lands in that table (and fails `deny_unknown_fields`), and re-opening `[service]`/`[database]`/`[ca]`/`[challenges.dns01]` is a TOML duplicate-table error. `process.rs` prepends top-level keys (e.g. `housekeeping_interval`) to the file text instead.
- The client signs URLs that start with the server's `base_url` (e.g. `http://acme.test`) but sends each request to the real `addr`: `target()` swaps the origin. This works because the server checks the signed URL, never `Host`. `url()` builds `base_url + path`, so paths are `/directory`, `/acme/new-nonce`, `/acme/new-account`, `/acme/new-order` (the `a2c-axum` routes).
- The reqwest client uses `no_proxy()` and `pool_max_idle_per_host(0)`. Keep both: proxies would break loopback tests, and pooled idle connections would hold up graceful shutdown.
- `poll` tries 200 times with a 50 ms sleep (about 10 s) before panicking.
- Everything here is compiled into each test crate. Helpers unused by a crate are fine (the `dead_code` allow is on the `mod support;` line in each crate root).

### Testing Requirements
- No tests of its own; it runs as part of `//acme2certifier:smoke_test`, `:flow_test`, `:process_test` (Bazel `SUPPORT = glob(["tests/support/**/*.rs"])`, so new files here are picked up automatically).

### Common Patterns
- Panicking helpers use `#[track_caller]` (`Reply::header`, `Reply::json`) and include the response body in their panic message.

## Dependencies

### Internal
- `acme2certifier` (`Server`, `ServerConfig`), `a2c-proto` (`Base64Url`, `Jwk`, `ProtectedHeader`, `SignatureAlgorithm`), `a2c-ca-local::pki_types`.

### External
- `reqwest`, `aws-lc-rs`, `rcgen`, `x509-parser`, `serde_json`, `axum`, `tokio`, `tokio-util`, `rustls`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
