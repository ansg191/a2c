# tests

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Integration tests of the server over real TCP. Each file is a separate test crate. Each one includes `support/` with `mod support;` under `#[allow(dead_code, …)]`, because each crate uses only part of it.

## Key Files
| File | Description |
|------|-------------|
| `smoke.rs` | In-process `Server`: `directory_and_nonce`, `nested_under_base_path` (API only under `/acme2`, 404 at root), `migrates_once` (`migrations_applied() > 0`, then `0`), `bad_ca_files` (`StartError` variants for missing / non-PEM / empty chain / non-CA / key mismatch), `shuts_down_on_cancel` |
| `flow.rs` | `full_acme_flow`: in-process server, full account → order → http-01 → finalize → download flow via `support::flow::full_flow` |
| `process.rs` | `#![cfg(unix)]`. Runs the built binary (`env!("CARGO_BIN_EXE_acme2certifier")`) as a child process: `missing_config_fails`, `malformed_toml_fails`, `unknown_key_fails`, `sigterm_exits_zero`, `sigint_exits_zero`, `housekeeping_runs_on_interval` (200ms interval, waits for 2 `HOUSEKEEPING_DONE` lines), `binary_full_flow` |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `support/` | Temp dirs, CA generation, config text, in-process server, ACME client, full flow (see `support/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- A new test file needs a matching `rust_test` in `../BUILD.bazel` (`srcs = ["tests/<name>.rs"] + SUPPORT`, `crate_root`, `crate_features = FEATURES`, `deps = [":lib"] + all_crate_deps(normal = True, normal_dev = True)`). Cargo finds it automatically.
- `process.rs` depends on the binary's log format. `Spawned::start` waits for a stderr line whose message (after the first `": "`) starts with `listening ` and reads the `address=` field. Housekeeping detection matches the `HOUSEKEEPING_DONE` message. `command()` removes every inherited `A2C_*` variable and sets `RUST_LOG=info`, so the developer's environment cannot change the config.
- `process.rs` sends signals with the `kill` command, and its stderr reader thread keeps draining so the child never blocks on a full pipe. `Spawned` kills the child on drop.
- Configs listen on `127.0.0.1:0`. In-process tests bind their own listener; process tests read the bound address from the log.
- `migrates_once` and `bad_ca_files` call `Server::start` directly, so they must call `support::install_crypto_provider()` first (`support::start` does it for the others).
- The client `drop`s before SIGTERM in `binary_full_flow`, and `support::client` disables connection pooling, so no idle keep-alive connection delays graceful shutdown.

### Testing Requirements
- Cargo: `cargo test -p acme2certifier --test smoke` / `--test flow` / `--test process`.
- Bazel: `bazel test //acme2certifier:smoke_test`, `:flow_test`, `:process_test`. `process_test` is size `medium` and depends on `:acme2certifier` through `data` plus `rustc_env` `CARGO_BIN_EXE_acme2certifier = $(rootpath :acme2certifier)`.
- No external services: SQLite in a temp dir, dns-01 disabled, http-01 validated against a loopback `ChallengeServer` on a random port (`[challenges.http01] port = …`), identifier `127.0.0.1` (IP, so http-01 is the only challenge offered).

### Common Patterns
- `#[tokio::test(flavor = "multi_thread")]` for anything that runs a server. Deadlines are explicit (`DEADLINE = 10s` in `process.rs`) rather than relying on test timeouts.

## Dependencies

### Internal
- `acme2certifier` (lib API and `HOUSEKEEPING_DONE`), `a2c-ca-local::BuildError`, `a2c-proto` (via support).

### External
- `tokio`, `tokio-util`, `reqwest`, `rcgen`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
