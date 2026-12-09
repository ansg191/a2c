# tests

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Integration tests for `ToastyStore`: one set of checks of the `Store` contract, run against every database whose cargo feature is enabled. SQLite and Turso run locally; PostgreSQL, MySQL and MariaDB run only when a server URL is given in the environment.

## Key Files
| File | Description |
|------|-------------|
| `store.rs` | Fixtures (`at`, `account`, `order`, `authorization`, `challenge`, `cert_id`, `certificate`); checks `nonces`, `nonce_race`, `accounts`, `orders`, `order_insert_is_atomic`, `compare_and_set`, `housekeeping`, `certificates`, `large_values`, all run by `check(store)`; helpers `unique` and `server`; one `#[tokio::test(flavor = "multi_thread")]` per database |

## For AI Agents

### Working In This Directory
- Test entry points and how each gets its tables:
  - `sqlite_in_memory`, `turso_in_memory`: `ToastyStore::connect("…::memory:")` + `migrate()` (asserts it applied > 0).
  - `sqlite_migrate_twice`: second `migrate()` returns 0.
  - `sqlite_migrate_prefixed`: `migrate()` on a prefixed `Db` fails with `is_unsupported_feature()`.
  - `sqlite_file`: temp-file database with `push_schema()`, several connections, reopened to check persistence.
  - `postgresql`, `mysql`, `mariadb`: `server(VAR)` builds a `Db` with a `unique("a2c")` table prefix and calls `push_schema()`; returns `None` (test passes, prints "… is not set: skipping") when `A2C_TEST_POSTGRESQL_URL` / `A2C_TEST_MYSQL_URL` / `A2C_TEST_MARIADB_URL` is unset. Tables are left behind.
- So only SQLite and Turso exercise the shipped migrations; server databases are tested with `push_schema`.
- A new contract check is an `async fn name(store: &ToastyStore)` added to `check()`, so it runs on every database. Use IDs/thumbprints that don't clash with the other checks, since all checks share one store.
- Use `at(second)` for timestamps: it carries a sub-microsecond part (`123_456_789` ns) that would expose rounding by native timestamp columns.
- When a row gains a column, set it to a non-default value in the fixture so the round-trip assertions cover it.

### Testing Requirements
- `cargo test -p a2c-store-toasty --test store` (SQLite); add `--features turso`, or `--features postgresql` with `A2C_TEST_POSTGRESQL_URL=postgresql://postgres:pw@localhost/postgres`, etc.
- Bazel: `bazel test //a2c-store-toasty:store_test` (built with `sqlite` + `postgresql` only; pass the URL with `--test_env=…` and allow network with `--sandbox_default_allow_network` to hit a real PostgreSQL).

## Dependencies

### Internal
- `a2c-store-toasty` (`ToastyStore`, re-exported `toasty::Db`), `a2c-api`, `a2c-proto`

### External
- `tokio` (test runtime)

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
