# src

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Source of `a2c-challenge`: one module per challenge type, each compiled only with its cargo feature, plus `CombinedValidator` and the shared `BuildError`.

## Key Files
| File | Description |
|------|-------------|
| `lib.rs` | Crate docs (feature table), feature-gated `mod`/`pub use` declarations, and `BuildError` (`cfg(feature = "__validator")`) |
| `http01.rs` | `Http01Validator`, `Http01ValidatorBuilder` (`port`, `timeout`). Helpers `challenge_url`, `check_redirect`, `fetch_problem`, and the `Resolver`/`DnsError` reqwest DNS resolver. Unit tests with a local HTTP server (`serve`) |
| `dns01.rs` | `Dns01Validator`, `Dns01ValidatorBuilder` (`name_servers`, `timeout`). Helpers `configure_name_server`, `build_record_name`. Unit tests with a local UDP DNS responder (`serve`) |
| `combined.rs` | `CombinedValidator` (`new`, `http01`, `dns01`) and its `ChallengeValidator` impl. Tests are gated on both features |

## For AI Agents

### Working In This Directory
- `http01.rs` invariants (each has a test): fetches `http://{host}:{port}/.well-known/acme-challenge/{token}` (IPv6 hosts bracketed); only status 200 passes; body capped at `MAX_BODY` (1024 bytes); only trailing ASCII whitespace is trimmed before comparing with `key_authorization`; at most `MAX_REDIRECTS` (10) redirects, only to `http`/`https` on ports 80, 443 or the configured port; mismatch details quote at most `EXCERPT` (64) bytes.
- The reqwest client deliberately sets `.no_proxy()`, `.pool_max_idle_per_host(0)` (fresh connection per validation), `.referer(false)`, and `.tls_danger_accept_invalid_certs(true)` (TLS is only reached via redirect; see the `SAFETY` comment). Don't remove these without revisiting that reasoning.
- `fetch_problem` classifies an error as `dns` only if a `DnsError` appears in the source chain, which is why name resolution goes through the custom `Resolver` (`tokio::net::lookup_host`) rather than reqwest's default.
- `dns01.rs` invariants: queries `_acme-challenge.{name}.` as a fully qualified name (trailing dot stripped from the identifier first), compares the concatenated strings of each TXT record against base64url of `key_authorization_digest`, sets resolver `cache_size = 0` and `use_hosts_file = ResolveHosts::Never` so each validation sees the live zone. NXDOMAIN or no TXT records → `incorrectResponse`; other resolver errors and the `tokio::time::timeout` → `dns`.
- Custom `name_servers` are queried over both UDP and TCP on each address's port.
- `combined.rs` uses `#[allow(unused_mut, ...)]` for the single-feature case; keep it when editing `challenge_types`.

### Testing Requirements
- `cargo test -p a2c-challenge` / `bazel test //a2c-challenge:unit_test`. Run a single module with e.g. `cargo test -p a2c-challenge http01::`.
- New tests should use the existing local `serve` helpers and `127.0.0.1:0` sockets rather than the real network; mark anything that needs the real network `#[ignore = "..."]`.

### Common Patterns
- Tests build validators with short timeouts (5 s, or 200 ms for timeout tests) and assert on `Problem.kind` plus a substring of `detail`.

## Dependencies

### Internal
- `a2c_api::{ChallengeValidator, ValidationRequest, BoxError}`, `a2c_proto` types.

### External
- `reqwest` (`Client`, `redirect::Policy::custom`, `dns::Resolve`), `hickory_resolver` (`TokioResolver`, `ResolverConfig`, `NameServerConfig`, `ConnectionConfig`), `tokio`, `thiserror`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
