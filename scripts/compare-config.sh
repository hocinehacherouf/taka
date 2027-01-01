#!/bin/sh
# Compares `taka config` with the Rust version, on every configuration fixture.
# usage: scripts/compare-config.sh <blood taka> <rust taka>
set -eu
cd "$(dirname "$0")/.."
fixtures="$PWD/crates/taka-core/tests/fixtures/config"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
bad=0
for dir in "$fixtures"/*/; do
  for who in new old; do
    if [ $who = new ]; then bin=$1; else bin=$2; fi
    code=0
    "$bin" config show "$dir" > "$work/$who" 2> "$work/$who.err" || code=$?
    echo "exit $code" >> "$work/$who"
    # The place and the subject, not the wording of a library.
    sed -e 's/^error: //' -e 's/, expected one of.*//' -e 's/ at line .*//' "$work/$who.err" >> "$work/$who"
  done
  if diff -u "$work/old" "$work/new" > "$work/diff"; then
    echo "same  $(basename "$dir")"
  else
    bad=1
    echo "DIFF  $(basename "$dir")"
    cat "$work/diff"
  fi
done
"$1" config schema > "$work/new"
"$2" config schema > "$work/old"
if cmp "$work/old" "$work/new" && cmp docs/config.schema.json "$work/new"; then echo "same  schema"; else bad=1; echo "DIFF  schema"; fi
exit $bad
