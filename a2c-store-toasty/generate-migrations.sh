#!/usr/bin/env bash
# Generates a migration for every database the crate supports, from the
# difference between the models and each database's latest snapshot. Run it
# after changing a model, then commit what it writes.
#
#   ./generate-migrations.sh [name]
#
# Needs the `toasty` CLI at the version of the `toasty` dependency
# (`cargo install toasty-cli`).
#
# The migrations live in migrations/<flavor>. The CLI reads the directory and
# flavor from Toasty.toml, so this writes one per run and removes it
# afterwards.
set -euo pipefail

cd "$(dirname "$0")"

name=${1:-}

if [[ -e Toasty.toml ]]; then
    echo "error: Toasty.toml exists; remove it first" >&2
    exit 1
fi
trap 'rm -f Toasty.toml' EXIT

for flavor in sqlite turso postgresql mysql mariadb; do
    dir="migrations/$flavor"
    echo "==> $dir" >&2
    mkdir -p "$dir"
    cat >Toasty.toml <<EOF
[migration]
path = "$dir"
flavor = "$flavor"
prefix_style = "Sequential"
EOF
    toasty -p a2c-store-toasty migrate generate ${name:+--name "$name"}
done
