#!/usr/bin/env bash
# Generates a migration for every database and column layout the crate
# supports, from the difference between the models and each layout's latest
# snapshot. Run it after changing a model, then commit what it writes.
#
#   ./generate-migrations.sh [name]
#
# Needs the `toasty` CLI at the version of the `toasty` dependency
# (`cargo install toasty-cli`).
#
# The migrations live in migrations/<layout>/<flavor>, where the layout is
# `text` for builds with the `sqlite` or `turso` feature, whose JSON columns
# are plain text, and `json` for builds with neither. The CLI reads the
# directory and flavor from Toasty.toml, so this writes one per run and
# removes it afterwards.
set -euo pipefail

cd "$(dirname "$0")"

name=${1:-}

if [[ -e Toasty.toml ]]; then
    echo "error: Toasty.toml exists; remove it first" >&2
    exit 1
fi
trap 'rm -f Toasty.toml' EXIT

# layout flavor cargo-feature-flags...
runs=(
    "text sqlite"
    "text turso"
    "text postgresql"
    "text mysql"
    "text mariadb"
    "json postgresql --no-default-features --features postgresql"
    "json mysql --no-default-features --features mysql"
    "json mariadb --no-default-features --features mariadb"
)

for run in "${runs[@]}"; do
    read -r layout flavor features <<<"$run"
    dir="migrations/$layout/$flavor"
    echo "==> $dir" >&2
    mkdir -p "$dir"
    cat >Toasty.toml <<EOF
[migration]
path = "$dir"
flavor = "$flavor"
prefix_style = "Sequential"
EOF
    # shellcheck disable=SC2086 # the feature flags are meant to split
    toasty -p a2c-store-toasty $features migrate generate ${name:+--name "$name"}
done
