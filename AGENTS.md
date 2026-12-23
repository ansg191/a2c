# a2c

**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
An RFC 8555 ACME server written in Rust (plus RFC 8737, 8738 IP identifiers, 8823, and 9773 renewal information). It is a Cargo workspace of small `a2c-*` library crates and one server binary, `a2c`. The design separates the protocol flows from every backend: `a2c-service` implements ACME against three traits defined in `a2c-api` (`Store`, `CaHandler`, `ChallengeValidator`), and the other crates provide implementations, an HTTP front end, and the binary that wires them together from a TOML config. The repo builds with both Cargo and Bazel (`rules_rs`).

## Key Files
| File | Description |
|------|-------------|
| `Cargo.toml` | Workspace manifest (resolver 3) listing the nine member crates |
| `Cargo.lock` | Locked dependency graph; Bazel reads it too (`crate.from_cargo`), so keep it committed and current |
| `MODULE.bazel` | Bazel module: Rust 1.100.1 toolchain (edition 2024), LLVM toolchain, aws-lc and sqlite3 modules, crate annotations for `aws-lc-sys`/`aws-lc-rs`/`libsqlite3-sys`, Debian packages (`rules_distroless` apt, snapshot-pinned) for the container image |
| `MODULE.bazel.lock` | Bazel module lockfile |
| `.bazelrc` | Imports `tools/preset.bazelrc`, then optional per-user `user.bazelrc` (gitignored) |
| `.bazelversion` | Bazel 9.3.3 |
| `.rustfmt.toml` | Nightly rustfmt settings: style edition 2024, crate-granular imports grouped std/external/crate, wrapped comments, reordered impl items |
| `.github/workflows/ci.yml` | CI: `bazel test //...` (with `--config=ci`), `cargo fmt --all --check` on nightly, `cargo clippy --workspace --all-targets --locked -- -D warnings` on 1.100.1 |
| `.github/workflows/verify-lockfile.yml`, `actions.lock` | Pins and verifies GitHub Actions dependencies (gh-actions-lock) |

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `a2c-proto/` | ACME wire types (JSON objects), no I/O or crypto (see `a2c-proto/AGENTS.md`) |
| `a2c-api/` | Extension traits `Store`, `CaHandler`, `ChallengeValidator` and the domain model (see `a2c-api/AGENTS.md`) |
| `a2c-service/` | The ACME server flows on top of `a2c-api`; no HTTP, no DB (see `a2c-service/AGENTS.md`) |
| `a2c-axum/` | axum HTTP front end for `a2c-service` (see `a2c-axum/AGENTS.md`) |
| `a2c-challenge/` | `http-01` and `dns-01` `ChallengeValidator`s behind cargo features (see `a2c-challenge/AGENTS.md`) |
| `a2c-ca-local/` | `CaHandler` that signs in-process with a CA certificate and key it is given (the binary loads them from PEM files) (see `a2c-ca-local/AGENTS.md`) |
| `a2c-ca-msicpr/` | `CaHandler` that asks Active Directory Certificate Services over RPC (MS-ICPR), with Kerberos or NTLM (see `a2c-ca-msicpr/AGENTS.md`) |
| `a2c-store-toasty/` | `Store` on the Toasty ORM: SQLite, PostgreSQL, MySQL, MariaDB, Turso (see `a2c-store-toasty/AGENTS.md`) |
| `a2c/` | The server binary: config + `A2C_` env overrides, wiring, housekeeping, graceful shutdown. Serves plain HTTP (TLS ends at a reverse proxy) and supports only SQLite and PostgreSQL databases (see `a2c/AGENTS.md`) |
| `docker/` | The `a2c` container image, built from scratch with `rules_img` base-image rules, plus `rules_distroless` for apt packages and the `cacerts` bundle (no pulled base): `//docker:image_index` (linux amd64 + arm64), `//docker:image_load`, `//docker:push_main` and `//docker:push_release` (to `ghcr.io/ansg191/a2c`; tagged `manual`, and they fail to build from a dirty tree via `//docker:clean_tree`; run with `--config=release`, which adds `-c opt` and `--stamp` so the image gets an optimized binary and its created/revision/version annotations). `docker/platforms/` holds the target platforms |
| `third_party/` | Bazel-only patches for external crates and modules, and Debian archive keys (see `third_party/AGENTS.md`) |
| `tools/` | Bazel flag presets and the workspace status script (see `tools/AGENTS.md`) |

Normal-dependency order (dev-dependencies differ: `a2c-axum`'s tests use `a2c-ca-local` and `a2c-store-toasty`):
```
a2c-proto
  └─ a2c-api
       ├─ a2c-service ── a2c-axum
       ├─ a2c-challenge
       ├─ a2c-ca-local
       ├─ a2c-ca-msicpr
       └─ a2c-store-toasty
                 └─ a2c (uses all of the above)
```

## For AI Agents

### Working In This Directory
- Every crate has both a `Cargo.toml` and a `BUILD.bazel`. When you add a crate, a test file, a cargo feature, or a dependency, update both: Bazel test targets list their `srcs`/`crate_root` and `crate_features` explicitly, and `all_crate_deps()` comes from `Cargo.lock`.
- New workspace members must be added to `[workspace].members` in `Cargo.toml`.
- Format with the **nightly** rustfmt after every Rust edit (`cargo +nightly fmt --all`); the config uses unstable options.
- Clippy must be clean with `-D warnings` on all targets.
- Do not edit `tools/preset.bazelrc` by hand; it is generated.
- Ignore `.omc/` (tool state) and the `bazel-*` / `target/` output directories.

### Testing Requirements
- Cargo: `cargo test --workspace` (default features). Other store backends need their cargo feature (`-p a2c-store-toasty --features …`); PostgreSQL, MySQL and MariaDB also need a running database, Turso runs in memory. Bazel builds only the `sqlite` and `postgresql` features, so check other backends with cargo.
- Bazel (what CI runs): `bazel test //...`.
- Lint: `cargo clippy --workspace --all-targets --locked -- -D warnings`; format check: `cargo +nightly fmt --all --check`.

### Common Patterns
- Async trait methods in `a2c-api` return `impl Future + Send` (`ChallengeValidator::challenge_types` is the one sync method), take `&self`, and never read the clock: "now" is passed in by the caller (`a2c-service` takes an injectable clock via `Service::with_clock`).
- `a2c-api` does not re-export `a2c-proto`; crates that use wire types depend on `a2c-proto` directly.
- Open registries (identifier, challenge, error types, JWS algorithms) are enums with an `Other(String)` variant; URLs are plain `String`s compared byte-for-byte.
- Error types use `thiserror`. Error and log messages say "failed to …", never "could not …".
- In new code, declare items `pub` inside private modules instead of `pub(crate)` (older code in `a2c-service` and `a2c-store-toasty` still uses `pub(crate)`; don't rewrite them unasked). Put trait bounds in `where` clauses.
- A module with submodules lives in `foo/mod.rs`, not `foo.rs` + `foo/` (`a2c-store-toasty/src/row.rs` predates this; leave it).
- Pluggable backends in config are tagged by a `type` key (`[ca] type = "local"` or `"msicpr"`), because more CA providers are planned.
- Commit subjects are imperative sentences ("Add …", "Keep …", "Start …").

## Dependencies

### External
- `serde`/`serde_json`, `jiff` - wire types and timestamps
- `aws-lc-rs`, `x509-parser`, `rcgen` - JWS verification, CSR/certificate parsing, certificate signing
- `axum`, `tokio` - HTTP serving; `rustls` only to install the aws-lc-rs crypto provider in the binary
- `sspi` - Kerberos, NTLM and message protection for the `msicpr` CA
- `toasty` - ORM for the store; `rusqlite` for SQLite specifics
- `reqwest`, `hickory-resolver` - HTTP-01 and DNS-01 validation
- `clap`, `toml`, `humantime-serde`, `tracing` - binary CLI, config, logging
- Bazel: `rules_rs`, `llvm` toolchain, `aws-lc` and `sqlite3` BCR modules, `rules_distroless` and `rules_img` for the container image

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
