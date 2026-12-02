#!/usr/bin/env bash
# examples/app を node oidc-provider につなぎ、ログインからログアウトまでを通す。
#   e2e/run.sh [basic|post] [memory|dynamodb|postgres|cookie]
# dynamodb は DynamoDB Local（http://localhost:8000）、postgres は DATABASE_URL
# （既定 postgres://postgres:pw@localhost:5433/postgres）を使う。memory 以外では
# 2 台目を :3001 に立て、同じセッションが見えることも確かめる。
set -euo pipefail
cd "$(dirname "$0")"
auth="${1:-basic}"
store="${2:-memory}"
[ -d node_modules ] || npm install --silent
cargo build -q --example app --all-features

export ISSUER=http://localhost:4000 CLIENT_ID=bff CLIENT_AUTH="$auth" \
  CLIENT_SECRET=bff-secret-for-local-test-only-0123456789 STORE="$store"
revocation=revoked
case "$store" in
  dynamodb)
    export AWS_ENDPOINT_URL=http://localhost:8000 AWS_REGION=us-east-1 \
      AWS_ACCESS_KEY_ID=dummy AWS_SECRET_ACCESS_KEY=dummy \
      DYNAMODB_CREATE_TABLE=1 DYNAMODB_TABLE="rp-bff-e2e-$$" ;;
  postgres)
    export DATABASE_URL="${DATABASE_URL:-postgres://postgres:pw@localhost:5433/postgres}" \
      POSTGRES_TABLE="rp_bff_e2e_$$" ;;
  cookie)
    COOKIE_KEY="$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')"
    export COOKIE_KEY
    revocation=alive ;;
esac

AUTH_METHOD="client_secret_$auth" node op.mjs > op.log 2>&1 & pids=$!
trap 'kill $pids 2>/dev/null' EXIT
sleep 1
start_rp() {
  PORT="$1" REDIRECT_URI="http://localhost:$1/auth/callback" \
    POST_LOGOUT_REDIRECT_URI="http://localhost:$1/" \
    ../target/debug/examples/app > "rp-$1.log" 2>&1 & pids="$pids $!"
}
start_rp 3000
rp_b=
if [ "$store" != memory ]; then start_rp 3001; rp_b=http://localhost:3001; fi
trap 'kill $pids 2>/dev/null' EXIT
for port in 3000 ${rp_b:+3001}; do
  for _ in $(seq 100); do curl -sf -o /dev/null "http://localhost:$port/" && break; sleep 0.2; done
done
RP_B="$rp_b" REVOCATION="$revocation" node drive.mjs
