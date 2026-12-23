# a2c

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
The server binary, plus a library crate of the same name that the binary and the integration tests share. It reads a TOML config file (with `A2C_` environment overrides), connects to and migrates the database through `a2c-store-toasty`, loads the CA chosen by `[ca] type`, builds the enabled challenge validators, and serves `a2c-axum`'s router over plain HTTP. On the same schedule it runs `Service::housekeeping`. TLS is not served here: `listen` is a plain-HTTP socket meant to sit behind a TLS-terminating reverse proxy. `rustls` is a dependency only so that `main` can install the aws-lc-rs crypto provider before the Postgres driver picks ring.

## Key Files
| File | Description |
|------|-------------|
| `Cargo.toml` | Package with a lib and a `[[bin]] a2c` (`src/main.rs`). Features `sqlite` and `postgresql` (both default) forward to `a2c-store-toasty`, which is pulled in with `default-features = false` |
| `BUILD.bazel` | Targets `:lib` (crate name `a2c`, every `src/**/*.rs` except `main.rs`), binary `:a2c`, tests `:unit_test`, `:smoke_test`, `:flow_test`, `:process_test`. `FEATURES = ["postgresql", "sqlite"]` is hard-coded and applied to every target |
| `config.example.toml` | The documented config file. It is also a test fixture: `src/config/tests.rs` reads it with `include_str!` and asserts its values. Bazel's `:unit_test` lists it in `compile_data` |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `src/` | Library and binary sources: config, env overrides, housekeeping loop, server wiring (see `src/AGENTS.md`) |
| `tests/` | Integration tests: in-process server, full ACME flow, and the real binary as a child process (see `tests/AGENTS.md`) |

## For AI Agents

### Working In This Directory

**Public API** (`src/lib.rs`): `ServerConfig` and its tables (`ServiceConfig`, `DatabaseConfig`, `CaConfig`, `LocalCaConfig`, `MsicprCaConfig`, `MsicprAuth`, `ChallengesConfig`, `Http01Config`, `Dns01Config`), `ConfigError`, `Server`, `StartError`, `Redacted`, and `HOUSEKEEPING_DONE` (the log message of a successful housekeeping run; `tests/process.rs` greps stderr for it).

**Config file format** (`config.example.toml` is the reference):
- Top level: `listen` (default `127.0.0.1:8080`), `housekeeping_interval` (humantime, default `1h`, must be > 0).
- `[service]`: `base_url` (required, absolute `http`/`https`, no query/fragment, path must not contain `{ } * %`; a path means the API is nested under it), optional humantime durations `nonce_lifetime`, `order_lifetime`, `authorization_lifetime`, `retry_after`, `renewal_info_retry_after`, plus `terms_of_service`, `website`, `caa_identities`. Unset durations keep `a2c_service::Config::new`'s defaults.
- `[database] url`: must start with `sqlite:` (feature `sqlite`) or `postgres://` / `postgresql://` (feature `postgresql`). Other schemes that `a2c-store-toasty` supports (MySQL, MariaDB, Turso) are rejected here because this crate does not enable those features.
- `[ca]`: tagged by `type`. `type = "local"`: `certificate`, `key` (PEM paths), optional `validity`, `backdate`. `type = "msicpr"`: `host`, `ca_name`, `template`, `username`, `domain`, optional `auth` (`kerberos` by default, or `ntlm`), `password` or (Kerberos only) `keytab`, `kdc` (Kerberos only), `chain`, `timeout`; `validate` checks the login's combinations.
- `[challenges.http01]` / `[challenges.dns01]`: `enabled` (default true), `timeout`, plus `port` (http01) or `name_servers` (dns01, `["ip:port", ...]`). At least one must be enabled.
- Every struct is `#[serde(deny_unknown_fields)]`: a typo is a startup error.

**Env overrides** (`src/env.rs`): `A2C_` + key path upper-cased with `__` between parts (`A2C_CHALLENGES__HTTP01__PORT`), case-insensitive. Only keys listed in `env::KEYS` are accepted. Each key's `Kind` decides parsing: `String` is verbatim (durations and addresses too), `Integer`/`Bool` are parsed, `Array` must be a TOML array literal. Other `A2C_*` variables are logged as ignored, not rejected: Kubernetes sets `A2C_SERVICE_HOST`/`A2C_PORT` for a service named `a2c`, and the repo's tests use `A2C_TEST_POSTGRESQL_URL`.

**Adding or changing a config key**, all in one change:
1. Field on the struct in `src/config/defs.rs` (or `ServerConfig` in `src/config/mod.rs`). Use `Option<Duration>` with `with = "humantime_serde"` and `skip_serializing_if = "Option::is_none"` for durations.
2. Entry in `env::KEYS` with the right `Kind`.
3. Set it in `full()` in `src/config/tests.rs`, or for a `[ca]` key in `full_cas()`. `keys_match_the_dto` serializes them and fails if `KEYS` and the structs name different keys or if a `Kind` does not round-trip.
4. Document it in `config.example.toml`. If you add or change a value there, update `example_config_parses`.
5. Wire it in (`ServerConfig::service_config`, `server/validator.rs`, `server/ca.rs`).

**Adding a new CA backend type** (more are planned; `[ca]` is deliberately tagged by `type`):
1. `src/config/defs.rs`: a `FooCaConfig` struct with `deny_unknown_fields`, a `CaConfig::Foo(FooCaConfig)` variant (serde `rename_all = "kebab-case"` names it for serialization), its name in `CA_TYPES`, and an arm in the hand-written `impl Deserialize for CaConfig`. Do not switch to `#[serde(tag = "type")]` deserialization: it buffers content and loses the key path in errors (`ca_validity_error_names_key` guards this).
2. Re-export the struct from `src/config/mod.rs` and `src/lib.rs`.
3. `src/server/ca.rs`: an async constructor returning the `CaHandler`; `src/server/error.rs`: `StartError` variants for its failures.
4. `Server::start` in `src/server/mod.rs`: a match arm that builds the `Service` and calls the generic `router(&service)` / `housekeep(service)`. `Server` stores only the type-erased router and housekeeping closure, so nothing else needs to know the CA type.
5. Add the new keys to `env::KEYS` as `ca.<key>`. Add the type to `full_cas()` in `src/config/tests.rs`, which `keys_match_the_dto` derives the expected keys from. A key that several types share has one entry and so one `Kind`.
6. Add the dependency to `Cargo.toml`; Bazel picks it up through `all_crate_deps()` after `Cargo.lock` updates. Update the `[ca]` comment in `config.example.toml`, with the new type's table commented out (`msicpr_example_parses` shows how to test it).

**Startup** (`src/main.rs`, `Server::start`): parse CLI (`--config <file>`) → install the aws-lc-rs rustls provider → init `tracing_subscriber` to stderr (`RUST_LOG`, default `info`) → `ServerConfig::load` before building the tokio runtime (it reads the file with blocking I/O) → `Server::start`: connect, `migrate()` (logs `applied`), build validators, load CA, nest the router under the `base_url` path if one is set → bind `listen` → register SIGTERM/SIGINT handlers → log `listening` with `address=`. Signal handlers are registered before that log line so that a signal sent after it is never lost. `tests/process.rs` parses the `listening` line and its `address=` field, so changing that message or field name breaks the tests.

**Shutdown** (`Server::serve`): the `CancellationToken` triggers axum's graceful shutdown (in-flight requests finish). `serve` then cancels the token itself (so housekeeping stops even if serving failed), awaits the housekeeping task, and re-raises its panic if it had one. Challenge validations still running are dropped; their challenges stay `processing` until the authorization expires. Exit code is 0 on a clean signal shutdown. `main::fail` prints `error: …` and then `caused by:` lines, skipping causes whose text the previous line already contains.

**Housekeeping** (`src/housekeeping.rs`): `run` waits on a `Ticker` (a `tokio::time::Interval` with `MissedTickBehavior::Delay`), with `biased` select so shutdown wins. The interval's first tick is immediate, so a run happens at startup. A started run always finishes before shutdown. Failures are logged and the schedule continues; `report.ca_failures` are logged one `warn!` each.

**Secrets**: database errors are wrapped in `Redacted`, which removes the URL's password from `Display`/`Debug`. `ConfigError` for a bad `database.url` deliberately does not echo the URL. `MsicprCaConfig`'s `Debug` hides its password. Keep these properties when adding errors or settings.

### Testing Requirements
- Cargo: `cargo test -p a2c` (all targets), or one: `--lib`, `--test smoke`, `--test flow`, `--test process`.
- Bazel: `bazel test //a2c:all`, or `//a2c:unit_test`, `:smoke_test`, `:flow_test`, `:process_test` (size `medium`; it runs the `:a2c` binary through `data` and gets the binary path via `rustc_env` `CARGO_BIN_EXE_a2c`).
- Tests use SQLite in a temp dir, loopback sockets and http-01 only. They need no database server and no external network, which matters because the Bazel preset disallows network by default.
- `config.example.toml` must always parse. Editing it can break `example_config_parses` under both Cargo and Bazel.
- Adding a test file under `tests/`: also add a `rust_test` in `BUILD.bazel` with `srcs = ["tests/<name>.rs"] + SUPPORT` and `crate_root`.
- Adding a cargo feature: add it to `FEATURES` in `BUILD.bazel` too. `src/lib.rs` has a `compile_error!` if neither `sqlite` nor `postgresql` is enabled.

### Common Patterns
- Module visibility follows the root convention: modules in `lib.rs` are private and items are `pub`, re-exported from `lib.rs`.
- Optional settings are `Option<T>` in config and are applied onto library defaults only when `Some` (see `service_config`, `validator::build`, `ca::local`), so library defaults stay in one place.
- Config validation that serde cannot express goes in `ServerConfig::validate` and returns `ConfigError::Invalid { key, reason }` with the dotted key path.

## Dependencies

### Internal
- `a2c-api` (`CaHandler` bound), `a2c-service` (`Service`, `Config`, `HousekeepingReport`), `a2c-axum` (`router`), `a2c-store-toasty` (`ToastyStore`), `a2c-ca-local` (`LocalCa`, re-exported `pki_types`), `a2c-ca-msicpr` (`MsicprCa`), `a2c-challenge` (`CombinedValidator`, `Http01Validator`, `Dns01Validator`). Dev: `a2c-proto` (JWS types for the test client).

### External
- `clap` (CLI), `toml` + `serde` + `humantime-serde` (config), `tokio` + `tokio-util` (`CancellationToken`), `axum` (serving, `Uri` parsing), `tracing` + `tracing-subscriber`, `thiserror`, `rustls` (crypto provider only).
- Dev: `reqwest`, `aws-lc-rs`, `rcgen`, `x509-parser`, `serde_json`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
