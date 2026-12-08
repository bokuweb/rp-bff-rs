#!/usr/bin/env bash
# Connects examples/app to node oidc-provider and runs a login through to a logout.
#   e2e/run.sh [basic|post] [memory|dynamodb|postgres|cookie]
# Every store mode but cookie also runs Back-Channel Logout: the session ends at
# the OP's own end-session page, and the RP (and the second instance) lose it.
# dynamodb uses DynamoDB Local (http://localhost:8000, or $AWS_ENDPOINT_URL). postgres uses DATABASE_URL
# (default postgres://postgres:pw@localhost:5433/postgres). For every store except
# memory, a second instance starts on :3001 and the script checks that it sees the
# same session.
set -euo pipefail
cd "$(dirname "$0")"
auth="${1:-basic}"
store="${2:-memory}"
[ -d node_modules ] || npm install --silent
cargo build -q --example app --all-features

export ISSUER=http://localhost:4000 CLIENT_ID=bff CLIENT_AUTH="$auth" \
  CLIENT_SECRET=bff-secret-for-local-test-only-0123456789 STORE="$store"
revocation=revoked
# Back-Channel Logout needs a store; the cookie mode serves no such route.
backchannel=1
case "$store" in
  dynamodb)
    export AWS_ENDPOINT_URL="${AWS_ENDPOINT_URL:-http://localhost:8000}" AWS_REGION=us-east-1 \
      AWS_ACCESS_KEY_ID=dummy AWS_SECRET_ACCESS_KEY=dummy \
      DYNAMODB_CREATE_TABLE=1 DYNAMODB_TABLE="rp-bff-e2e-$$" ;;
  postgres)
    export DATABASE_URL="${DATABASE_URL:-postgres://postgres:pw@localhost:5433/postgres}" \
      POSTGRES_TABLE="rp_bff_e2e_$$" ;;
  cookie)
    COOKIE_KEY="$(head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=')"
    export COOKIE_KEY
    revocation=alive
    backchannel=0 ;;
esac

AUTH_METHOD="client_secret_$auth" node op.mjs > op.log 2>&1 & pids=$!
trap 'kill $pids 2>/dev/null' EXIT
# oidc-provider can take several seconds to start; wait for its discovery.
for _ in $(seq 150); do curl -sf -o /dev/null http://localhost:4000/.well-known/openid-configuration && break; sleep 0.2; done
start_rp() {
  BACKCHANNEL_LOGOUT="$backchannel" PORT="$1" REDIRECT_URI="http://localhost:$1/auth/callback" \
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
RP_B="$rp_b" REVOCATION="$revocation" BACKCHANNEL="$backchannel" node drive.mjs
if [ "$backchannel" = 1 ]; then grep -E 'backchannel\.(success|error)' op.log || { echo "FAIL: the OP sent no back-channel logout" >&2; exit 1; }; fi
