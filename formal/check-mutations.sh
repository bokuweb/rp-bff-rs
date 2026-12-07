#!/usr/bin/env bash
# Breaks the Rust code in four small ways, one at a time, and expects the differential
# test (tests/lean_model.rs) to fail on each. The sources are restored afterwards.
#
#   RP_BFF_LEAN_MODEL=formal/.lake/build/bin/rpbff-model formal/check-mutations.sh
set -euo pipefail

cd "$(dirname "$0")/.."
export RP_BFF_LEAN_MODEL="${RP_BFF_LEAN_MODEL:-$PWD/formal/.lake/build/bin/rpbff-model}"
export RP_BFF_LEAN_CASES="${RP_BFF_LEAN_CASES:-3000}"
[ -x "$RP_BFF_LEAN_MODEL" ] || { echo "build the model first: cd formal && lake build rpbff-model" >&2; exit 2; }

backup=$(mktemp -d)
cp src/session.rs src/axum.rs src/cookie.rs "$backup"
restore() { cp "$backup"/session.rs "$backup"/axum.rs "$backup"/cookie.rs src/; rm -rf "$backup"; }
trap restore EXIT

# mutate <file> <exact text> <replacement>: the text must occur exactly once.
mutate() {
  python3 - "$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1:4]
src = open(path).read()
assert src.count(old) == 1, f"{old!r} occurs {src.count(old)} times in {path}"
open(path, "w").write(src.replace(old, new))
PY
}

failed=0

# The control: with the code unchanged the test passes, so a failure below is the mutation.
if cargo test --features internals --test lean_model >/dev/null 2>&1; then
  echo "control:    the unchanged code agrees with the model"
else
  echo "CONTROL FAILED: the unchanged code does not pass the differential test" >&2
  exit 1
fi

expect_failure() {
  local name=$1 test=$2 out
  if out=$(cargo test --features internals --test lean_model "$test" 2>&1); then
    echo "NOT CAUGHT: $name"
    failed=1
  elif grep -q 'could not compile' <<<"$out"; then
    echo "BROKEN:     $name does not compile"
    failed=1
  else
    echo "caught:     $name"
    grep -m1 -E 'disagree|did not read back|survived|refused a session|wrote a session' <<<"$out" | cut -c1-150 | sed 's/^/            /' || true
  fi
  cp "$backup"/session.rs "$backup"/axum.rs "$backup"/cookie.rs src/
}

# 1. M1: a return_to of the form /\host is no longer refused.
mutate src/session.rs '            && !s.starts_with("/\\")
' ''
expect_failure 'ReturnTo::parse accepts /\host' return_to_parse

# 2. M2: names are trimmed of every ASCII whitespace, not just SP and HTAB.
mutate src/axum.rs "let wsp = |c: &u8| *c == b' ' || *c == b'\\t';" 'let wsp = |c: &u8| c.is_ascii_whitespace();'
expect_failure 'strip_wsp trims all ASCII whitespace' the_cookie_header_reader

# 3. M3: a chunk is recognised in any spelling that parses (.01, .+1).
mutate src/cookie.rs '(chunk_name(i) == name).then_some(i)' 'Some(i)'
expect_failure 'chunk_index accepts non-canonical spellings' clear_session

# 4. M3: set_session leaves the first stale chunk in the browser.
mutate src/cookie.rs '.filter(|&i| i >= chunks.len())' '.filter(|&i| i > chunks.len())'
expect_failure 'set_session keeps one stale chunk' set_session

exit $failed
