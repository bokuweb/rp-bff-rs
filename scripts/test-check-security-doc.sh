#!/usr/bin/env bash
# Shows that scripts/check-security-doc.sh fails on a broken docs/security.md:
# it runs the checker on the real doc (must pass) and on copies with one
# citation broken in each way below (each must fail, naming the problem).
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
check() { SECURITY_DOC="$1" scripts/check-security-doc.sh >"$tmp/out" 2>&1; }

check docs/security.md || { cat "$tmp/out"; echo "FAIL: the real doc does not pass" >&2; exit 1; }
echo "ok   the real doc passes"
CARGO_TERM_COLOR=always check docs/security.md ||
  { cat "$tmp/out"; echo "FAIL: the real doc does not pass with CARGO_TERM_COLOR=always (as in CI)" >&2; exit 1; }
echo "ok   the real doc passes with CARGO_TERM_COLOR=always"

# <description>#<perl substitution, applied to the first citation in a table row>#<text the failure must contain>
broken=(
  'an unknown test name#s/^(\|[^\n]*?`tests\/[a-z_]+\.rs::[a-z0-9_]+)`/$1_missing`/m#no test named'
  'an uppercase letter#s/^(\|[^\n]*?`tests\/[a-z_]+\.rs::[a-z0-9_]+)`/$1X`/m#malformed test citation'
  'a hyphen in the name#s/^(\|[^\n]*?`tests\/[a-z_]+\.rs::[a-z0-9_]+)`/$1-x`/m#malformed test citation'
  'a nested module path#s/^(\|[^\n]*?`tests\/[a-z_]+\.rs::)([a-z0-9_]+)`/$1m::$2`/m#malformed test citation'
)
for case in "${broken[@]}"; do
  IFS='#' read -r what expr want <<<"$case"
  perl -0pe "$expr" docs/security.md >"$tmp/doc.md"
  if cmp -s docs/security.md "$tmp/doc.md"; then
    echo "FAIL: could not break a citation with $what" >&2; exit 1
  fi
  if check "$tmp/doc.md"; then
    cat "$tmp/out"; echo "FAIL: the checker passed a doc with $what" >&2; exit 1
  fi
  grep -q "$want" "$tmp/out" || { cat "$tmp/out"; echo "FAIL: $what did not report '$want'" >&2; exit 1; }
  echo "ok   fails on $what"
done
