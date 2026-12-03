#!/usr/bin/env bash
# docs/security.md が証拠として引くテストが、実在して回っているかを確かめる。
#
# - `src/<path>.rs::<name>` と `tests/<file>.rs::<name>` の形で引いたテストは、
#   `cargo test -- --list` に出なければならない（both_modes のテストは
#   `<name>::store` と `<name>::cookie` のどちらでもよい）
# - 「未達」の行で引いたテストは #[ignore] でなければならず、それ以外の行で
#   引いたテストは #[ignore] であってはならない
# - #[ignore] のテストは、どれも「未達」の行で引かれていなければならない
# - 表の行は、テストを引くか、`N/A:` か `未対応:` で理由を書かなければならない
set -euo pipefail
cd "$(dirname "$0")/.."

doc=docs/security.md
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# `<target>\t<test name>` を 1 行ずつ。<target> は `src` か `tests/<file>.rs`。
list_tests() {
  cargo test -- --list "$@" 2>&1 | awk '
    /Running unittests src\/lib.rs/ { target = "src"; next }
    /Running tests\// { match($0, /tests\/[a-z_]+\.rs/); target = substr($0, RSTART, RLENGTH); next }
    /Running|Doc-tests/ { target = ""; next }
    target != "" && / test$/ { sub(/: test$/, ""); print target "\t" $0 }
  '
}
list_tests >"$tmp/all"
list_tests --ignored >"$tmp/ignored"
[ -s "$tmp/all" ] || { echo "cargo test -- --list がテストを 1 つも出さなかった" >&2; exit 1; }

# 引いたテストを、--list の名前の正規表現に直す。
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

grep -n '^|' "$doc" | grep -v '^[0-9]*:| *要件 *|' | grep -v '^[0-9]*:|[- |]*$' >"$tmp/rows" || true
[ -s "$tmp/rows" ] || fail "表の行が無い"

: >"$tmp/gap-cited"
while IFS= read -r row; do
  line=${row%%:*}
  cites=$(grep -oE '`(src|tests)/[a-z_/]+\.rs::[a-z0-9_]+`' <<<"$row" | tr -d '`' || true)
  if [ -z "$cites" ]; then
    grep -qE 'N/A:|未対応:' <<<"$row" || fail "$line 行目: テストも N/A: も 未対応: も無い"
    continue
  fi
  gap=false
  grep -q '未達' <<<"$row" && gap=true
  for cite in $cites; do
    path=${cite%%::*}
    name=${cite#*::}
    re=$(pattern "$path" "$name")
    if ! grep -qE "$re" "$tmp/all"; then
      fail "$line 行目: $cite というテストが無い"
    elif $gap; then
      grep -qE "$re" "$tmp/ignored" || fail "$line 行目: 未達の行の $cite が #[ignore] でない（直ったなら行を書き直す）"
      grep -E "$re" "$tmp/ignored" >>"$tmp/gap-cited"
    elif grep -qE "$re" "$tmp/ignored"; then
      fail "$line 行目: $cite は #[ignore] なので証拠にならない"
    fi
  done
done <"$tmp/rows"

while IFS= read -r ignored; do
  grep -qxF "$ignored" "$tmp/gap-cited" || fail "#[ignore] の ${ignored/$'\t'/::} を引く未達の行が無い"
done <"$tmp/ignored"

rows=$(wc -l <"$tmp/rows" | tr -d ' ')
if [ "$errors" -gt 0 ]; then
  echo "$errors 件の問題（表は $rows 行）" >&2
  exit 1
fi
echo "ok: $rows 行、引いたテストはすべて実在する"
