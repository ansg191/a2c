# a2c-store-toasty

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
The `a2c_api::Store` implementation on the Toasty ORM (`toasty` 0.12). One type, `ToastyStore`, keeps nonces, accounts, orders, authorizations, challenges and certificates in six tables, on SQLite, Turso, PostgreSQL, MySQL or MariaDB; each database is a cargo feature and the URL scheme picks it at runtime. The crate ships its own SQL migrations, one history per database, embedded at compile time with `toasty::embed_migrations!`, and applies them through `ToastyStore::migrate`. It needs a Tokio runtime (Toasty runs on Tokio), unlike the `Store` trait itself.

## Key Files
| File | Description |
|------|-------------|
| `Cargo.toml` | Features `sqlite` (default; also enables optional `rusqlite`), `turso`, `postgresql`, `mysql`, `mariadb`, each forwarding to the same `toasty` feature. `toasty` is built with `migration` and `serde`. `backon` drives retries |
| `BUILD.bazel` | `rust_library` `a2c-store-toasty` with `compile_data = glob(["migrations/**"])` (needed by `embed_migrations!`); tests `unit_test` and `store_test`. Bazel builds only `FEATURES = ["postgresql", "sqlite"]` |
| `generate-migrations.sh` | Writes a new migration for each of the five databases from the diff between the models and each database's latest snapshot (see `migrations/AGENTS.md`) |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `src/` | `ToastyStore`, the `Store` impl, retry/CAS macros, migration registry (see `src/AGENTS.md`) |
| `src/row/` | One Toasty model per table plus column codecs (see `src/row/AGENTS.md`) |
| `tests/` | The `Store` contract run against every enabled database (see `tests/AGENTS.md`) |
| `migrations/` | Generated per-database migration histories (see `migrations/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- Public API (all in `src/lib.rs`): `ToastyStore::{connect, new, models, migrate, push_schema, db}`, `impl Store for ToastyStore`, and `pub use toasty` so callers can build a `Db` themselves (pool size, table name prefix) and pass it to `ToastyStore::new`. Anything built for `new` must use `ToastyStore::models()`.
- Two ways to create tables, and they do not mix:
  - `migrate()` applies the shipped migrations (recorded in `__toasty_migrations`) and returns how many it applied. It refuses with `unsupported_feature` a `Db` with a table name prefix (detected by table names not in `migrations::TABLES`) or a driver with no migration set.
  - `push_schema()` creates the current tables, honors a prefix, but records nothing, so those tables can never be migrated later; `migrate()` on them fails because the first migration finds the tables there.
  The server binary (`acme2certifier/src/server/mod.rs`) calls `migrate()`.
- **Any change to a `#[derive(toasty::Model)]` or `toasty::Embed` type in `src/row/` changes the schema** and needs a new migration for all five databases: run `./generate-migrations.sh <name>` and commit what it writes. Never edit or delete an existing migration. Full procedure in `migrations/AGENTS.md`.
- One table layout for every feature combination: JSON payloads (`Json<T>`) are always declared `#[column(type = text)]`, so builds with different features can share a database. Keep it that way for new JSON columns.
- Timestamps are stored as `Instant { seconds, nanos }` (two integer columns, `<field>_seconds`/`<field>_nanos`) because native timestamp columns round to microseconds on PostgreSQL/MySQL. Compare them with the `at_or_before!` macro, never as one value.
- `src/row.rs` + `src/row/` is the legacy layout the root doc mentions; leave it as is, do not convert to `row/mod.rs`.
- `src/store.rs` uses `pub(crate)` for `is_collision` and `backoff`; existing code, don't rewrite unasked.

### Testing Requirements
- Cargo, default (`sqlite`): `cargo test -p a2c-store-toasty` runs the codec and migration unit tests plus `tests/store.rs` against in-memory SQLite (via `migrate`) and a temp-file SQLite (via `push_schema`).
- Turso needs only the feature: `cargo test -p a2c-store-toasty --features turso`.
- Servers need the feature and a URL, else the test prints "… is not set: skipping" and passes: `A2C_TEST_POSTGRESQL_URL=postgresql://… cargo test -p a2c-store-toasty --features postgresql` (likewise `mysql`/`A2C_TEST_MYSQL_URL`, `mariadb`/`A2C_TEST_MARIADB_URL`). Server tests use `push_schema` under a fresh prefix and leave the tables behind; use a throwaway database. They do not exercise the migrations.
- Bazel: `bazel test //a2c-store-toasty:unit_test //a2c-store-toasty:store_test` (or `//a2c-store-toasty/...`). Only `sqlite` and `postgresql` are compiled in, so Turso/MySQL/MariaDB code is not built by CI. The PostgreSQL test skips unless you pass `--test_env=A2C_TEST_POSTGRESQL_URL=…`; the preset denies sandbox network by default, so a real server may also need `--sandbox_default_allow_network`.
- When adding a feature-gated path, check it compiles with each backend feature alone, e.g. `cargo check -p a2c-store-toasty --no-default-features --features mysql` (`is_sqlite_busy` has a `cfg(not(feature = "sqlite"))` stub for this reason).

### Common Patterns
- Every `Store` method body is wrapped in `retrying!{ … }` and clones `self.db` inside the closure; collisions (serialization failure, or SQLite `DatabaseBusy`) are retried with jittered backoff 1–64 ms, 16 times.
- Status-guarded updates (`update_authorization`, `update_challenge`) use `compare_and_set!` on a `#[version]` column; plain updates (`update_account`/`update_order`/`update_certificate`) check `exists!` then call the row's `replace`.
- Driver errors become `StoreError::Backend`; decode failures are `RowError` → `StoreError::Backend`. Unique-thumbprint violations are classified after the fact by `thumbprint_conflict` into `StoreError::Conflict`.

## Dependencies

### Internal
- `a2c-api` (`Store`, `StoreError`, domain types, `BoxError`), `a2c-proto` (status enums, `Jwk`, `Problem`, `Identifier`, `CertId`, `Timestamp`, `Base64Url`)

### External
- `toasty` (ORM, migrations), `rusqlite` (only to recognise `DatabaseBusy`; `sqlite` feature), `backon` (retry), `thiserror`
- Dev: `tokio` (`macros`, `rt-multi-thread`)
- Tool (not a dependency): `toasty` CLI (`cargo install toasty-cli`, same version as the `toasty` dependency) for `generate-migrations.sh`
- Bazel: `third_party/libsqlite3-sys` patch links the BCR `sqlite3` module

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
