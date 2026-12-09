# third_party

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Bazel-only adjustments to external crates. Cargo builds never use this directory; `MODULE.bazel` refers to these files through `crate.annotation(...)`.

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `libsqlite3-sys/` | Patch that makes `libsqlite3-sys` use its shipped bindings under Bazel (see `libsqlite3-sys/AGENTS.md`) |

## For AI Agents

### Working In This Directory
- One subdirectory per crate, named after the crate, with a `BUILD.bazel` that exports the patch files `MODULE.bazel` references as `//third_party/<crate>:<file>`.
- Prefer a `crate.annotation` in `MODULE.bazel` (build script off, `link_deps`, `rustc_flags`) over a patch; add a patch only when the crate's source must change.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
