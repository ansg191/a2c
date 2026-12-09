# src

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
The crate's code: `ToastyStore` and its constructors, the `Store` impl, the macros its method bodies are built from, and the registry that maps a database driver to its embedded migrations. The table models live in `row/`.

## Key Files
| File | Description |
|------|-------------|
| `lib.rs` | Crate docs (URL schemes per feature, schema, JSON columns), `ToastyStore` (`Clone`, wraps a `toasty::Db`), `connect`, `new`, `models()` (the six row models), `migrate`, `push_schema`, `db`; `pub use toasty` |
| `store.rs` | `impl Store for ToastyStore`; `decode`/`decode_one` (rows → domain objects), `is_collision`/`is_sqlite_busy`, `backoff()`, `thumbprint_conflict`, `From<RowError> for StoreError` |
| `macros.rs` | `at_or_before!` (compare an `Instant` column), `exists!`, `compare_and_set!` (status-guarded overwrite on `#[version]`, loops on condition-failed), `retrying!` (re-run a method body on collision). Loaded with `#[macro_use]` before the other modules |
| `migrations.rs` | `TABLES` (unprefixed table names), `for_database(&Capability)`, and `ALL`: `(driver_name, embed_migrations!("migrations/<flavor>"))` for `"SQLite"`, `"Turso"`, `"PostgreSQL"`, `"MySQL"`, `"MariaDB"`. Test `tables_are_the_models` (sqlite feature) checks `TABLES` against the models |
| `row.rs` | Module root of `row/` (legacy `foo.rs` + `foo/` layout; leave it): re-exports the row types and defines `RowError` |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `row/` | Toasty models, embedded column types, conversions to/from `a2c-api` types (see `row/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- Adding a `Store` method (after it is added to the trait in `a2c-api`): wrap the body in `retrying!({ … })`, take `let mut db = self.db.clone();` inside the block (the closure runs once per attempt), map driver errors with `.map_err(|e| StoreError::Backend(e.into()))`, and decode rows with `decode`/`decode_one`. Anything that writes more than one row goes in one `db.transaction()` (see `insert_order`); a collision rolls back the whole unit, which is what makes the retry safe.
- A method that updates "if the status is still X" uses `compare_and_set!` and needs a `#[version]` field on the row plus an `overwrite` method (only `AuthorizationRow` and `ChallengeRow` have them). A plain full-row update uses `exists!` then `replace`, which is only sound because nothing but nonces is ever deleted.
- Any new instant comparison in a filter must go through `at_or_before!` (or compare `seconds` then `nanos` the same way); "expires exactly now" counts as expired.
- Adding a table: add the model to `ToastyStore::models()` in `lib.rs` and its name to `migrations::TABLES` (sorted; `tables_are_the_models` fails otherwise, and `migrate` would reject the `Db` as prefixed), then generate migrations.
- Adding a database: a cargo feature forwarding to `toasty/<db>`, an entry in `migrations::ALL` keyed by Toasty's `capability.driver_name`, the flavor in the `generate-migrations.sh` loop, the URL scheme in the `lib.rs` docs table, and a test in `tests/store.rs`.
- Collision detection is per driver: PostgreSQL/MySQL/Turso report `is_serialization_failure()`; Toasty's SQLite driver reports a plain driver error, so `is_sqlite_busy` walks the error sources for `rusqlite::ErrorCode::DatabaseBusy`. Keep its `cfg(not(feature = "sqlite"))` stub in step.

### Testing Requirements
- Unit tests here: `migrations::tests::tables_are_the_models` (needs `sqlite`). Run with `cargo test -p a2c-store-toasty --lib` or `bazel test //a2c-store-toasty:unit_test`. Behaviour of `store.rs` is covered by `tests/store.rs`.

### Common Patterns
- Rustdoc explains *why* (driver quirks, atomicity) in full sentences; keep that style for new code.
- `insert_account` and `update_account` classify a failed write via `thumbprint_conflict` rather than parsing driver errors, because drivers report constraint violations differently.

## Dependencies

### Internal
- `a2c-api`, `a2c-proto`; `crate::row`

### External
- `toasty`, `backon` (`ExponentialBuilder`, `Retryable`), `rusqlite` (feature `sqlite`)

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
