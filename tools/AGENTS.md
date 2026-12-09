# tools

**Parent context:** `../AGENTS.md`
**Generated:** 2026-12-08 · **Updated:** 2026-12-08

## Purpose
Bazel build tooling. Today it holds only the vendored flag presets from `bazelrc-preset.bzl`, which the root `.bazelrc` imports.

## Key Files
| File | Description |
|------|-------------|
| `BUILD.bazel` | Declares the `bazelrc_preset` target `preset` (strict mode) |
| `preset.bazelrc` | **Generated** flag presets, each with a comment and docs link. Defines the `ci` and `debug` configs used by CI (`--config=ci`) and for local debugging |

## For AI Agents

### Working In This Directory
- Never edit `preset.bazelrc` by hand. Regenerate it with `bazel run //tools:preset.update` (e.g. after bumping `.bazelversion` or the `bazelrc-preset.bzl` dev dependency in `MODULE.bazel`).
- Project-specific flags and overrides go in the root `.bazelrc` under "Project-specific flags"; personal ones go in the gitignored `user.bazelrc`.
- Notable presets: `common:ci --lockfile_mode=error` (CI fails if `MODULE.bazel.lock` is stale, so commit lockfile updates), `--nosandbox_default_allow_network` (tests get no external network by default), `--test_output=errors`. `--config=debug` streams test output, runs tests exclusively and disables cached results.

### Testing Requirements
- After regenerating, run `bazel test //...` to check the new flags don't break the build.

## Dependencies

### External
- `bazelrc-preset.bzl` (dev dependency in `MODULE.bazel`)

## Manual Notes

Notes under this heading are written by humans and preserved on regeneration.
