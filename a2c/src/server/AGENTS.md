# server

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Puts the configured parts together. `Server::start` connects to and migrates the store, builds the validators and the CA, and creates the `a2c_service::Service`. `Server::serve` runs the axum router and the housekeeping loop until a `CancellationToken` is cancelled.

## Key Files
| File | Description |
|------|-------------|
| `mod.rs` | `Server { router, housekeep, housekeeping_interval, migrations_applied }`. `start(&ServerConfig)` binds nothing; `migrations_applied()`; `router()` (clone); `serve(listener, shutdown)`. `Housekeep` is a boxed `Fn` returning a boxed future, and the generic helpers `router<C>` / `housekeep<C>` over `AcmeService<C> = Service<ToastyStore, C, CombinedValidator>` erase the CA type |
| `ca.rs` | `local(&LocalCaConfig) -> Result<LocalCa, StartError>`: reads the PEM chain and key with `tokio::fs`, then applies optional `validity`/`backdate` to `LocalCa::builder`. `msicpr(&MsicprCaConfig) -> Result<MsicprCa, StartError>`: reads the keytab and PEM chain if set; connects to nothing |
| `validator.rs` | `build(&ChallengesConfig) -> Result<CombinedValidator, a2c_challenge::BuildError>`: adds `Http01Validator` / `Dns01Validator` for each enabled type, applying `port`, `name_servers`, `timeout` when set |
| `error.rs` | `StartError`: `Config`, `Connect`/`Migrate` (`Redacted<toasty::Error>`), `ReadFile { path, source }`, `ParsePem { path, source }`, `LocalCa(a2c_ca_local::BuildError)`, `MsicprCa(a2c_ca_msicpr::BuildError)`, `Validator(a2c_challenge::BuildError)` |
| `redacted.rs` | `Redacted<E>`: wraps an error and replaces the connection URL's password with `***` in `Display` and `Debug` (`{:?}` and `{:#?}`). `source()` passes through unredacted. Has unit tests for `password()` parsing |

## For AI Agents

### Working In This Directory
- The CA type is a run-time choice, so `Server` must not be generic over it. A new CA type gets a match arm in `start` that builds its `Service` in an `Arc` and returns `(router(&service), housekeep(service))`. Put its constructor in `ca.rs` and its errors in `StartError`.
- Order in `start`: `base_path()` → `ToastyStore::connect` → `migrate()` (log `"database schema up to date"`) → `validator::build` → CA → `Service::new` → nest under `base_path` with `Router::nest` when it is non-empty. Validators are built before the CA, so a validator error is reported first.
- Wrap every error that might quote the database URL in `Redacted::new(error, &config.database.url)`.
- `serve`: uses `MissedTickBehavior::Delay` for the housekeeping interval and axum `with_graceful_shutdown(shutdown.cancelled_owned())`. After axum returns, it calls `shutdown.cancel()` itself so housekeeping also stops when serving failed, then awaits the housekeeping task and `resume_unwind`s its panic. Running challenge validations are not awaited.
- Error messages follow "failed to …". `ParsePem` reads "`<path>: not a usable PEM file`".

### Testing Requirements
- `redacted.rs` tests run in `:unit_test` (`cargo test -p a2c --lib server::`).
- `start`/`serve` are exercised by `tests/smoke.rs` (`migrates_once`, `bad_ca_files` matching `StartError::{ReadFile, ParsePem, LocalCa(BuildError::{EmptyChain, NotCa, KeyMismatch})}`, `msicpr_ca`, `shuts_down_on_cancel`, `nested_under_base_path`) and by `tests/flow.rs` / `tests/process.rs`.

### Common Patterns
- Builders from the backend crates receive only the settings that are `Some`, so their defaults remain authoritative.

## Dependencies

### Internal
- `a2c-store-toasty` (`ToastyStore`, re-exported `toasty`), `a2c-ca-local` (`LocalCa`, `BuildError`, `pki_types`), `a2c-ca-msicpr` (`MsicprCa`, `Credentials`, `BuildError`), `a2c-challenge`, `a2c-service`, `a2c-axum::router`, `a2c-api::CaHandler`; `crate::config`, `crate::housekeeping`.

### External
- `axum`, `tokio` (`fs`, `net`, `time`), `tokio-util`, `tracing`, `thiserror`.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
