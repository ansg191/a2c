# migrations

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
The SQL migrations `ToastyStore::migrate` applies, one independent history per database. Everything below this directory is **generated** by `../generate-migrations.sh` (the `toasty` CLI) from the models in `../src/row/`, then committed. `../src/migrations.rs` embeds each history at compile time with `toasty::embed_migrations!("migrations/<flavor>")` and picks one by the driver's `capability.driver_name`. Toasty records the applied migrations in the table `__toasty_migrations`.

## Key Files
None at this level; each flavor directory has the same three parts:

| Path (per flavor) | Description |
|------|-------------|
| `<flavor>/history.toml` | `version = 1` plus one `[[migrations]]` entry per migration: `id` (random 64-bit, differs per flavor), `name` (the SQL file), `snapshot_name` |
| `<flavor>/migrations/NNNN_<name>.sql` | The migration's DDL in that database's dialect. Today only `0000_initial.sql`, which creates the six tables and their indexes |
| `<flavor>/snapshots/NNNN_snapshot.toml` | Toasty's serialized schema after that migration; the next run of the generator diffs the models against the latest one |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `sqlite/` | SQLite (`driver_name` `"SQLite"`); statements separated by `-- #[toasty::breakpoint]`; enums as `TEXT … CHECK (… IN (…))` |
| `turso/` | Turso (`"Turso"`); same dialect as SQLite |
| `postgresql/` | PostgreSQL (`"PostgreSQL"`); enums as `CREATE TYPE … AS ENUM`, `Vec<String>` as `TEXT[]`, no breakpoints |
| `mysql/` | MySQL (`"MySQL"`); backtick-quoted, breakpoint-separated |
| `mariadb/` | MariaDB (`"MariaDB"`); same as MySQL |

Do not create AGENTS.md files inside the flavor directories; the generator owns them.

## For AI Agents

### Working In This Directory
- **Never hand-write or hand-edit an existing migration, snapshot or `history.toml` entry**, and never delete, rename or renumber one. Deployed databases have them recorded in `__toasty_migrations`; history is append-only. To change the schema, add a new migration.
- All five flavors move together: every schema change adds exactly one new migration to each of them, in one commit.

### How to add a schema change
1. Change the models in `../src/row/` (and, for a new table, `ToastyStore::models()` in `../src/lib.rs` and the sorted `TABLES` list in `../src/migrations.rs`). Update conversions, `insert()`, `replace()`/`overwrite()` as described in `../src/row/AGENTS.md`.
2. Install the CLI at the same version as the `toasty` dependency (0.12.0 in `Cargo.lock`): `cargo install toasty-cli --version 0.12.0`; check with `toasty --version`.
3. Make sure `a2c-store-toasty/Toasty.toml` does not exist (it is not gitignored; the script refuses to run and exits with "Toasty.toml exists; remove it first").
4. Run `a2c-store-toasty/generate-migrations.sh <name>` (it `cd`s to the crate itself; `<name>` is optional and becomes `--name <name>`; use a short snake_case description such as `add_order_profile`). For each flavor, in order `sqlite turso postgresql mysql mariadb`, it writes a temporary `Toasty.toml` (`path = "migrations/<flavor>"`, `flavor = "<flavor>"`, `prefix_style = "Sequential"`), runs `toasty -p a2c-store-toasty migrate generate`, and deletes `Toasty.toml` on exit. The CLI extracts the schema from the package with its default features, which is fine because the layout does not depend on features.
5. Check the result: each of the five flavors should have a new `migrations/NNNN_<name>.sql`, a new `snapshots/NNNN_snapshot.toml`, and a new `[[migrations]]` entry in `history.toml`. If a flavor got nothing, or the run produced output with no model change, stop and investigate (a run with unchanged models should find them matching the snapshots).
6. Read each new `.sql`. Look for statements that fail on tables that already hold rows, e.g. a new `NOT NULL` column without a default, and for MySQL/MariaDB, a `VARCHAR(191)` where long values need `#[column(type = text)]`. If the model is at fault, delete the newly generated files and history entries for all five flavors, fix the model, and regenerate.
7. Test: `cargo test -p a2c-store-toasty` (the `sqlite_in_memory` and `sqlite_migrate_twice` tests apply the full history and then run every contract check against the models) and `cargo test -p a2c-store-toasty --features turso`. PostgreSQL/MySQL/MariaDB tests use `push_schema`, not migrations, so the server-flavor SQL is not exercised by tests; apply it to a scratch database (`ToastyStore::connect(url).await?.migrate()`) if the change is risky. Bazel picks new files up automatically through `compile_data = glob(["migrations/**"])`.
8. Commit the model change and all generated files together.

### Testing Requirements
- `cargo test -p a2c-store-toasty` / `bazel test //a2c-store-toasty:store_test` cover the SQLite history; `--features turso` covers Turso.

### Common Patterns
- Column naming in the SQL follows the models: an embedded struct field `expires: Instant` becomes `expires_seconds`/`expires_nanos`; an `Option<Instant>` adds a nullable `BOOLEAN` presence column of the field's own name; `Identifier` becomes `identifier_kind`/`identifier_value`; indexes are named `index_<table>_by_<column>`.
- `Json<T>` columns are `TEXT` in every flavor (forced by `#[column(type = text)]`), so the history does not depend on cargo features.

## Dependencies

### External
- `toasty` CLI (`toasty-cli` crate) for generation; `toasty`'s `migration` feature for `embed_migrations!` and `MigrationSet::apply`

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
