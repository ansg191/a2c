# third_party

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Bazel-only inputs for external dependencies: patches to crates and Bazel modules, and the Debian archive keys the container image's apt packages are verified with. Cargo builds never use this directory; `MODULE.bazel` refers to these files through `crate.annotation(...)`, `git_override(patches = ...)` and `apt.sources_list(gpg_keys = ...)`.

## Subdirectories
| Directory | Purpose |
|-----------|---------|
| `libsqlite3-sys/` | Patch that makes `libsqlite3-sys` use its shipped bindings under Bazel (see `libsqlite3-sys/AGENTS.md`) |
| `mimalloc/` | `nooverride.patch` for the mimalloc BCR module (`single_version_override`): adds `:mimalloc-nooverride`, `src/static.c` built without `MI_MALLOC_OVERRIDE` like `libmimalloc-sys`'s build script does. `libmimalloc-sys` links it (crate annotation in `MODULE.bazel`), because the module's own targets override malloc/free, which clashes with musl's `libc.a` in the static image build |
| `rules_distroless/` | `include_transitive.patch`: bazel-contrib/rules_distroless#259 rebased onto v0.11.2, so `apt.install(include_transitive = False)` takes effect. Drop it once a release includes the fix. `riscv64.patch`: adds `riscv64` to the Debian-to-`@platforms//cpu` map in `apt/private/translate_dependency_set.bzl`, without which the generated apt repos fail to load once `riscv64` is in `architectures` |
| `debian/` | ASCII-armored Debian archive signing keys: bookworm/trixie automatic and trixie stable for `trixie` and `trixie-updates`, bookworm/trixie security for `trixie-security`. gpgv fails if any signer of an `InRelease` is missing, so add the next release's keys before its suites. Fingerprints are in its `BUILD.bazel` |

## For AI Agents

### Working In This Directory
- One subdirectory per crate or module, named after it, with a `BUILD.bazel` that exports the files `MODULE.bazel` references as `//third_party/<name>:<file>`.
- Prefer a `crate.annotation` in `MODULE.bazel` (build script off, `link_deps`, `rustc_flags`) over a patch; add a patch only when the crate's source must change.

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
