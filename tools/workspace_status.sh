#!/usr/bin/env bash
# Bazel workspace status (--workspace_status_command in .bazelrc): the stamp
# values for the container image's OCI labels and annotations (under --stamp)
# and the push targets' tags (always; they set stamp = "force"). STABLE_ keys
# are part of the cache key, so their users are rebuilt whenever they change.
set -euo pipefail

# Dirty: tracked changes (staged or not) or untracked files that aren't
# gitignored, since either can change what gets built.
dirty=""
if [[ -n "$(git status --porcelain --untracked-files=normal 2>/dev/null)" ]]; then
    dirty="-dirty"
fi
echo "STABLE_GIT_COMMIT $(git rev-parse HEAD 2>/dev/null || true)${dirty}"
echo "STABLE_GIT_SHORT $(git rev-parse --short HEAD 2>/dev/null || true)${dirty}"

# a2c/Cargo.toml's version, e.g. 0.1.2 -> 0.1.2, 0.1, 0.
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' a2c/Cargo.toml | head -n 1)"
echo "STABLE_VERSION ${version}"
echo "STABLE_VERSION_MINOR $(cut -d. -f1-2 <<<"${version}")"
echo "STABLE_VERSION_MAJOR $(cut -d. -f1 <<<"${version}")"
