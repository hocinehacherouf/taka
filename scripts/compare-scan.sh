#!/usr/bin/env bash
# Compares `taka scan` with the Rust version, on recorded answers: same report, same exit code.
# Usage: compare-scan.sh <taka.recorded.main of Blood> <debug build of the Rust taka> [<name of a case>...]
set -euo pipefail
blood=$(realpath "$1") rust=$(realpath "$2"); shift 2
only=" $* "
root=$(cd "$(dirname "$0")/.." && pwd)
fixtures=$root/crates/taka-core/tests/fixtures
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export TAKA_TEST_NOW=2026-12-31T00:00:00Z
count=0

# scan <recorded answers> <repository>, in each format, four at a time
scan() {
  if [[ $only != "  " && $only != *" $(basename "$2") "* ]]; then return; fi
  for format in json terminal; do
    count=$((count + 1))
    compare_one "$count" "$1" "$2" --format "$format" --exit-code >"$work/result-$count" 2>&1 &
    if ((count % 4 == 0)); then wait; fi
  done
}

compare_one() {
  local at="$work/case-$1" answers=$2 project=$3; shift 3
  for one in blood rust; do
    local code=0
    # The Rust version takes the format before the command.
    HOME="$at-$one" TAKA_TEST_FIXTURES="$fixtures/http/$answers" "${!one}" "${@:1:2}" scan "${@:3}" "$project" \
      >"$at.$one.out" 2>"$at.$one.err" || code=$?
    echo "exit $code" >>"$at.$one.err"
    if [[ $2 == json && -s "$at.$one.out" ]]; then
      python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin, parse_int=float), sort_keys=True, indent=1))' \
        <"$at.$one.out" >"$at.json" && mv "$at.json" "$at.$one.out"
    fi
    # What each library says of a broken text, and of a system error, is its own.
    sed -i.bak -E 's/invalid (JSON|YAML|TOML): .*/invalid \1/; s/ \(os error [0-9]+\)//
      s/invalid type: .* at line [0-9]+ column [0-9]+/unreadable/; s/ at line [0-9]+ column [0-9]+/ at line 0/
      s/`(registries|catalogs)` is not a map/unreadable/
      s/(: "?)[^"]* at line [0-9]+(, column [0-9]+\)?)?/\1unreadable/
      s/line [0-9]+: expected a (map|list|text)/unreadable/
      s/((: |"message": ")line [0-9]+): .*/\1: unreadable/
      s/aliases expand to too much/unreadable/
      s/(line [0-9]+: )?unreadable"?,?$/unreadable/' "$at.$one.out" "$at.$one.err"
  done
  # Packages are judged at once: their warnings come in any order.
  for one in blood rust; do sort -o "$at.$one.err" "$at.$one.err"; done
  if diff -u "$at.rust.out" "$at.blood.out" && diff -u "$at.rust.err" "$at.blood.err"; then
    echo identical
  else
    echo "DIFFERENT: $answers $(basename "$project") $*"
  fi
}

for repo in "$fixtures"/repos/*; do scan mixed "$repo"; done

# A case is a directory of files, written by `cases.py`.
python3 "$root/scripts/scan-cases.py" "$work/cases"
for repo in "$work"/cases/*; do
  case $repo in
    */actions-api-*) scan compare-actions "$repo" ;;
    */cargo-*) scan cargo "$repo" ;;
    *) scan mixed "$repo" ;;
  esac
done

wait
# Where the Blood version says more than the Rust one, on purpose: a name that one declaration takes from
# elsewhere is not sent for another (npm-hardened, npm-specs), pip's shortened options for an index are seen
# (pypi-abbreviated-index), and so are a path outside the project (pypi-outside) and an included file that is not
# read (pypi-unread). In npm-lock-forms, npm-lock-two and npm-lock-two-for-one the Rust version takes the
# lock files in the order of the disk, so it depends on the system, and this one by path.
intended=" npm-hardened npm-lock-forms npm-lock-two npm-lock-two-for-one npm-specs pypi-abbreviated-index pypi-outside pypi-unread "
same=0 meant=0 wrong=0
for result in "$work"/result-*; do
  last=$(tail -n 1 "$result")
  name=$(cut -d ' ' -f 3 <<<"$last")
  if [[ $last == identical ]]; then same=$((same + 1))
  elif [[ $last == DIFFERENT* && $intended == *" $name "* ]]; then meant=$((meant + 1)); echo "different on purpose: $last"
  else wrong=$((wrong + 1)); cat "$result"; fi
done
echo "$same of $count identical, $meant different on purpose, $wrong wrong"
((wrong == 0))
