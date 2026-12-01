#!/usr/bin/env bash
# examples/basic を node oidc-provider につなぎ、ログインからログアウトまでを通す。
# 使い方: e2e/run.sh [basic|post]
set -euo pipefail
cd "$(dirname "$0")"
mode="${1:-basic}"
[ -d node_modules ] || npm install --silent
cargo build -q --example basic
AUTH_METHOD="client_secret_$mode" node op.mjs > op.log 2>&1 & op=$!
CLIENT_AUTH="$mode" ISSUER=http://localhost:4000 CLIENT_ID=bff \
  CLIENT_SECRET=bff-secret-for-local-test-only-0123456789 \
  REDIRECT_URI=http://localhost:3000/auth/callback \
  POST_LOGOUT_REDIRECT_URI=http://localhost:3000/ PORT=3000 \
  ../target/debug/examples/basic > rp.log 2>&1 & rp=$!
trap 'kill $op $rp 2>/dev/null' EXIT
sleep 2
node drive.mjs
