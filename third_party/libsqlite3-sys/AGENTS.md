# libsqlite3-sys

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Makes the `libsqlite3-sys` crate (pulled in by `rusqlite`/`toasty` for `a2c-store-toasty`'s SQLite backend) build under Bazel. Bazel turns the crate's build script off and links the BCR `sqlite3` module instead of compiling the bundled SQLite; this patch points the crate at the bindings it ships rather than at `OUT_DIR`, which no build script fills.

## Key Files
| File | Description |
|------|-------------|
| `bundled_bindings.patch` | `-p1` patch to `src/lib.rs`: `include!("../sqlite3/bindgen_bundled_version.rs")` instead of `$OUT_DIR/bindgen.rs` |
| `BUILD.bazel` | Exports the patch for `MODULE.bazel` |

## For AI Agents

### Working In This Directory
- The `sqlite3` module version in `MODULE.bazel` must equal the SQLite version the crate bundles (`SQLITE_VERSION` in its `sqlite3/sqlite3.h`). When `Cargo.lock` bumps `libsqlite3-sys`, check that version and bump the `sqlite3` `bazel_dep` to match, then confirm the patch still applies.
- The BCR module is compiled without the build script's options (column metadata, FTS5, RTREE, ...). Code that calls a function those options enable will build under Cargo but fail to link under Bazel. See the comment above the annotation in `MODULE.bazel`.

### Testing Requirements
- `bazel test //a2c-store-toasty/... //acme2certifier/...` exercises the SQLite link.

## Dependencies

### External
- `libsqlite3-sys` crate, BCR `sqlite3` module

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
