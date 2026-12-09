# src

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Sources of the `acme2certifier` library (everything except `main.rs`, Bazel target `:lib`) and of the binary (`main.rs`, target `:acme2certifier`). The binary is a thin shell: it parses CLI args, sets up logging and signals, and calls the library's `ServerConfig::load`, `Server::start` and `Server::serve`.

## Key Files
| File | Description |
|------|-------------|
| `lib.rs` | Declares the private modules `config`, `env`, `housekeeping`, `server` and re-exports the public API. `compile_error!` unless feature `sqlite` or `postgresql` is enabled |
| `main.rs` | `Args { config: PathBuf }` (clap, `--config`). Installs the aws-lc-rs rustls provider, logs to stderr via `EnvFilter` (`RUST_LOG`, default `info`, ANSI only on a terminal), loads config before creating the tokio runtime, then `run`: start, bind, register signals, log `listening address=…`, serve. `shutdown_signals` handles SIGTERM+SIGINT on unix and Ctrl-C elsewhere. `fail` prints the error chain and returns `ExitCode::FAILURE` |
| `env.rs` | `A2C_` env overlay: `PREFIX`, `KEYS` (every overridable dotted key with its `Kind`), `overlay(&mut toml::Table, vars)` that returns the ignored `A2C_*` names. It runs on the raw `toml::Table` before deserialization, so overrides go through the same serde checks as file values |
| `housekeeping.rs` | `DONE` log message, `Ticker` trait (impl for `tokio::time::Interval`; tests add one for `mpsc::Receiver<()>`), and `run(ticker, shutdown, housekeep)` |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `config/` | `ServerConfig`, its tables, validation, and `ConfigError` (see `config/AGENTS.md`) |
| `server/` | `Server` (start/serve), CA and validator construction, `StartError`, `Redacted` (see `server/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- Everything public must be re-exported from `lib.rs`. The integration tests can only see what `lib.rs` exports (`Server`, `ServerConfig`, `StartError`, `HOUSEKEEPING_DONE`, …).
- `env::KEYS` must name exactly the leaf keys of the config structs. `config/tests.rs::keys_match_the_dto` enforces this, so a new config field without a `KEYS` entry (or the reverse) fails `:unit_test`.
- A `Kind::String` key keeps values such as `123` or `2026-01-01` as strings. Do not "improve" the overlay into type-guessing; `strings_stay_strings` tests this.
- `overlay` errors (`ConfigError::Env`) name the variable. Errors from deserializing an overridden value come back as `ConfigError::Parse` naming the key (e.g. port `70000`).
- `env.rs` paths are lower-cased before lookup, so `KEYS` entries must be lower-case.
- `housekeeping::run` takes `F: Fn() -> Fut` rather than a `Service`, so it is testable without a store and does not depend on the CA type. Keep the `biased;` select order (shutdown first) and the "finish a started run" behaviour; `finishes_a_run_before_stopping` and `stops_while_waiting` test them.
- In `main.rs`, `ServerConfig::load` must run before the runtime exists (blocking `std::fs`), and the rustls provider must be installed before anything touches TLS.

### Testing Requirements
- Unit tests live in `env.rs`, `housekeeping.rs`, `config/tests.rs` and `server/redacted.rs`. Run them with `cargo test -p acme2certifier --lib` or `bazel test //acme2certifier:unit_test`.
- `main.rs` is covered only by `tests/process.rs` (unix only).

### Common Patterns
- Log messages are short lower-case phrases with structured fields (`info!(applied, "database schema up to date")`). Tests match on some of them (`listening`, `housekeeping done`).

## Dependencies

### Internal
- `a2c-service` (`HousekeepingReport`, `Error`) in `housekeeping.rs`; `a2c-proto` in its tests only.

### External
- `clap`, `tracing-subscriber`, `rustls`, `tokio` (signals, runtime) in `main.rs`; `toml` in `env.rs`; `tokio-util` `CancellationToken`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
