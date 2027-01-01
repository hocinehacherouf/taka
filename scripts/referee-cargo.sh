#!/usr/bin/env bash
# Real cargo referees taka's Cargo.lock edits: it must accept the file and leave its bytes alone.
# Usage: scripts/referee-cargo.sh <taka binary>
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
taka="$(cd "$(dirname "${1:?usage: $0 <taka binary>}")" && pwd)/$(basename "$1")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Plans and applies in a copy of the fixture $1, then asks cargo. Leaves the shell in the copy.
referee() {
  cp -R "$root/crates/taka-core/tests/fixtures/referee/$1" "$work/$1"
  cp "$root/rust-toolchain.toml" "$work/$1/"
  cd "$work/$1"
  # Every update is allowed, whatever its age, and so is every package an update brings in.
  printf 'extends: []\nrules:\n  - { name: allow-all, action: allow }\n  - { name: allow-all-current, on: current, action: allow }\n' >.taka.yaml

  "$taka" plan --out "$work/$1.json" .
  cp Cargo.lock "$work/$1.before.lock"
  "$taka" apply "$work/$1.json" .
  cp Cargo.lock "$work/$1.applied.lock"
  # A run that writes nothing proves nothing.
  if cmp -s "$work/$1.before.lock" "$work/$1.applied.lock"; then
    echo "referee: taka did not change Cargo.lock of $1" >&2
    exit 1
  fi

  cargo metadata --locked --format-version 1 >/dev/null
  cargo update --workspace --locked
  cmp Cargo.lock "$work/$1.applied.lock"

  jq -r --arg of "$1" '"referee: \($of): \(.plan.edits | length) lock edits applied, \(.plan.skipped | length) skipped"' "$work/$1.json"
}

# A new major beside the old one: cargo must accept the requirement and the lock file together.
referee cargo-major
if grep -A1 '^name = "itoa"$' Cargo.lock | grep -q '^version = "0.4.8"$'; then
  echo "referee: itoa is still 0.4.8" >&2
  exit 1
fi
# redox_syscall, held by its `=`, still needs bitflags 1, which stays beside the new one.
if [ "$(grep -c '^name = "bitflags"$' Cargo.lock)" != 2 ] ||
  ! grep -A1 '^name = "bitflags"$' Cargo.lock | grep -q '^version = "1.3.2"$'; then
  echo "referee: Cargo.lock does not have bitflags 1.3.2 and a newer one" >&2
  exit 1
fi
if grep -q '"0\.4"' Cargo.toml || ! grep -q 'default-features = false' Cargo.toml ||
  ! grep -qx 'redox_syscall = "=0.2.16"' Cargo.toml; then
  echo "referee: Cargo.toml is not as it should be" >&2
  exit 1
fi
# roff 1.1 and later need a newer Rust than the fixture declares: 1.0 is the newest that fits.
if ! grep -A1 '^name = "roff"$' Cargo.lock | grep -q '^version = "1\.0\.' ||
  ! grep -qx 'roff = "1.0"' Cargo.toml; then
  echo "referee: roff is not at 1.0" >&2
  exit 1
fi
# crossbeam-utils, which only crossbeam-queue needs, has an advisory at 0.8.6. cfg-if has none.
if grep -A1 '^name = "crossbeam-utils"$' Cargo.lock | grep -q '^version = "0.8.6"$'; then
  echo "referee: crossbeam-utils is still 0.8.6" >&2
  exit 1
fi
if ! grep -A1 '^name = "cfg-if"$' Cargo.lock | grep -q '^version = "1.0.0"$'; then
  echo "referee: cfg-if is not at 1.0.0 any more" >&2
  exit 1
fi

referee cargo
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

# A git package and a [patch]: the rest of the lock file is still updated, and they stay.
referee cargo-patched
if grep -A1 '^name = "quote"$' Cargo.lock | grep -q '^version = "1.0.33"$'; then
  echo "referee: quote is still 1.0.33" >&2
  exit 1
fi
if [ "$(grep '^source = "git+' Cargo.lock)" != "$(grep '^source = "git+' "$work/cargo-patched.before.lock")" ]; then
  echo "referee: the packages from git are not those of before" >&2
  exit 1
fi
