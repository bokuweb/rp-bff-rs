#!/usr/bin/env bash
# Breaks the Lean models in six small ways, one at a time, and expects `lake build` to
# fail on each: a theorem that cannot fail would prove nothing. A control first builds
# the copy unchanged and expects it to pass, so a failure below is the break and not the
# copy. It works on a copy of this directory, so the sources are never touched.
#
#   formal/check-proofs-fail.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failed=0

fresh_copy() {
  rm -rf "$work/formal"
  mkdir "$work/formal"
  (cd "$here" && tar --exclude=.lake -cf - .) | (cd "$work/formal" && tar xf -)
}

fresh_copy
if (cd "$work/formal" && lake build RpBff >/dev/null 2>&1); then
  echo "control:    the unchanged copy builds"
else
  echo "CONTROL FAILED: the unchanged copy does not build"
  exit 1
fi

# case <name> <module> <file> <exact text> <replacement>
case_() {
  local name=$1 module=$2 file=$3 old=$4 new=$5
  fresh_copy
  python3 - "$work/formal/$file" "$old" "$new" <<'PY'
import sys
path, old, new = sys.argv[1:4]
src = open(path).read()
assert src.count(old) == 1, f"{old!r} occurs {src.count(old)} times in {path}"
open(path, "w").write(src.replace(old, new))
PY
  if out=$(cd "$work/formal" && lake build "$module" 2>&1); then
    echo "NOT CAUGHT: $name"
    failed=1
  else
    echo "caught:     $name"
    echo "$out" | grep -m1 'error' | cut -c1-150 | sed 's/^/            /'
  fi
}

case_ 'M1: a return_to of the form /\host is accepted' RpBff.ReturnTo RpBff/ReturnTo.lean \
  'c != 0x2F && c != 0x5C' 'c != 0x2F'
case_ 'M1: the 512 byte cap is 1024' RpBff.ReturnTo RpBff/ReturnTo.lean \
  '(encode s).length ≤ maxLen then' '(encode s).length ≤ 2 * maxLen then'
case_ 'M2: names are also trimmed of VT' RpBff.CookiePair RpBff/CookiePair.lean \
  'b == 0x20 || b == 0x09' 'b == 0x20 || b == 0x09 || b == 0x0B'
case_ 'M3: set_session leaves the first stale chunk' RpBff.SessionChunks RpBff/SessionChunks.lean \
  '(· ≥ chunks.length)' '(· > chunks.length)'
case_ 'M3: the count is separated from the value by a comma' RpBff.SessionChunks RpBff/SessionChunks.lean \
  'decimal count ++ 0x2E :: sealed' 'decimal count ++ 0x2C :: sealed'
case_ 'M4: take_login does not remove the login' RpBff.LoginRedemption RpBff/LoginRedemption.lean \
  'Step s { s with store := s.store.filter (· ≠ j), minted' 'Step s { s with store := s.store, minted'

exit $failed
