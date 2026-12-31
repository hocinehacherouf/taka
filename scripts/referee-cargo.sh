#!/usr/bin/env bash
# Real cargo referees taka's Cargo.lock edits: it must accept the file and leave its bytes alone.
# Usage: scripts/referee-cargo.sh <taka binary>
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
taka="$(cd "$(dirname "${1:?usage: $0 <taka binary>}")" && pwd)/$(basename "$1")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cp -R "$root/crates/taka-core/tests/fixtures/referee/cargo" "$work/project"
cp "$root/rust-toolchain.toml" "$work/project/"
cd "$work/project"
# Every update is allowed, whatever its age, and so is every package an update brings in.
printf 'extends: []\nrules:\n  - { name: allow-all, action: allow }\n  - { name: allow-all-current, on: current, action: allow }\n' >.taka.yaml

"$taka" plan --out "$work/plan.json" .
cp Cargo.lock "$work/before.lock"
"$taka" apply "$work/plan.json" .
cp Cargo.lock "$work/applied.lock"
# tokio-util 0.7.11 no longer needs tracing: the update has to take it out.
if grep -q '^name = "tracing"' Cargo.lock; then
  echo "referee: Cargo.lock still has tracing" >&2
  exit 1
fi
# serde 1.0.228 brings in serde_core, and serde_derive with it.
for name in serde_core serde_derive; do
  if ! grep -A1 "^name = \"$name\"\$" Cargo.lock | grep -q '^version = "1.0.228"$'; then
    echo "referee: Cargo.lock does not have $name 1.0.228" >&2
    exit 1
  fi
done
# A run that writes nothing proves nothing.
if cmp -s "$work/before.lock" "$work/applied.lock"; then
  echo "referee: taka did not change Cargo.lock" >&2
  exit 1
fi

cargo metadata --locked --format-version 1 >/dev/null
cargo update --workspace --locked
cmp Cargo.lock "$work/applied.lock"

jq -r '"referee: \(.plan.edits | length) lock edits applied, \(.plan.skipped | length) skipped"' "$work/plan.json"
