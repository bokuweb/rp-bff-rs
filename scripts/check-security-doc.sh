#!/usr/bin/env bash
# Checks that the tests docs/security.md cites as evidence exist and run.
#
# - A test cited as `src/<path>.rs::<name>` or `tests/<file>.rs::<name>` must
#   appear in `cargo test --features internals -- --list` (for a both_modes test, either
#   `<name>::store` or `<name>::cookie` is enough).
# - A test cited in a `Gap:` row must be #[ignore]. A test cited in any other
#   row must not be #[ignore].
# - Every #[ignore] test must be cited in a `Gap:` row.
# - Every table row must cite a test, or give a reason with `N/A:` or
#   `Not supported:`.
# - Anything in backticks that looks like a citation (`src/...::...` or
#   `tests/...::...`) must be one in the exact form above. A misspelled
#   citation fails rather than being skipped as ordinary text.
#
# SECURITY_DOC names another file to check (scripts/test-check-security-doc.sh
# uses it to feed broken copies).
set -euo pipefail
cd "$(dirname "$0")/.."

doc=${SECURITY_DOC:-docs/security.md}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Prints `<target>\t<test name>`, one per line. <target> is `src` or `tests/<file>.rs`.
# `--color never`: with CARGO_TERM_COLOR=always (CI sets it), escape codes sit
# inside the `Running` lines and nothing below would match. `--features
# internals` builds the test targets that need it (tests/properties.rs and
# others), so they can be cited and their #[ignore]s are seen.
list_tests() {
  cargo test --color never --features internals -- --list "$@" 2>&1 | awk '
    /Running unittests src\/lib.rs/ { target = "src"; next }
    /Running tests\// { match($0, /tests\/[a-z_]+\.rs/); target = substr($0, RSTART, RLENGTH); next }
    /Running|Doc-tests/ { target = ""; next }
    target != "" && / test$/ { sub(/: test$/, ""); print target "\t" $0 }
  '
}
list_tests >"$tmp/all"
list_tests --ignored >"$tmp/ignored"
[ -s "$tmp/all" ] || { echo "cargo test -- --list listed no tests" >&2; exit 1; }

# Turns a cited test into a regex over the names --list prints.
pattern() {
  local path=$1 name=$2
  case $path in
    src/*)
      local module=${path#src/}
      module=${module%.rs}
      module=${module%/mod}
      module=${module//\//::}
      if [ "$module" = lib ]; then
        printf '^src\ttests::%s$' "$name"
      else
        printf '^src\t%s::tests::%s$' "$module" "$name"
      fi
      ;;
    tests/*) printf '^%s\t%s(::store|::cookie)?$' "$path" "$name" ;;
  esac
}

errors=0
fail() { echo "$doc: $*" >&2; errors=$((errors + 1)); }

grep -n '^|' "$doc" | grep -v '^[0-9]*:| *Requirement *|' | grep -v '^[0-9]*:|[- |]*$' >"$tmp/rows" || true
[ -s "$tmp/rows" ] || fail "no table rows"

: >"$tmp/gap-cited"
while IFS= read -r row; do
  line=${row%%:*}
  spans=$(grep -oE '`(src|tests)/[^`]*::[^`]*`' <<<"$row" | tr -d '`' || true)
  cites=""
  while IFS= read -r span; do
    [ -n "$span" ] || continue
    if [[ $span =~ ^(src|tests)/[a-z_/]+\.rs::[a-z0-9_]+$ ]]; then
      cites+="$span"$'\n'
    else
      fail "line $line: malformed test citation \`$span\` (want src/<path>.rs::<name> or tests/<file>.rs::<name>, lowercase)"
    fi
  done <<<"$spans"
  if [ -z "$cites" ]; then
    grep -qE 'N/A:|Not supported:' <<<"$row" || fail "line $line: no test, no N/A:, and no Not supported:"
    continue
  fi
  gap=false
  grep -q 'Gap:' <<<"$row" && gap=true
  for cite in $cites; do
    path=${cite%%::*}
    name=${cite#*::}
    re=$(pattern "$path" "$name")
    if ! grep -qE "$re" "$tmp/all"; then
      fail "line $line: no test named $cite"
    elif $gap; then
      grep -qE "$re" "$tmp/ignored" || fail "line $line: $cite is in a Gap: row but is not #[ignore] (if it is fixed, rewrite the row)"
      grep -E "$re" "$tmp/ignored" >>"$tmp/gap-cited"
    elif grep -qE "$re" "$tmp/ignored"; then
      fail "line $line: $cite is #[ignore], so it is not evidence"
    fi
  done
done <"$tmp/rows"

while IFS= read -r ignored; do
  grep -qxF "$ignored" "$tmp/gap-cited" || fail "no Gap: row cites the #[ignore] test ${ignored/$'\t'/::}"
done <"$tmp/ignored"

rows=$(wc -l <"$tmp/rows" | tr -d ' ')
if [ "$errors" -gt 0 ]; then
  echo "problems found: $errors ($rows table rows)" >&2
  exit 1
fi
echo "ok: $rows rows, every cited test exists"
