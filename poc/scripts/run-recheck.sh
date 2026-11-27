#!/usr/bin/env bash
set -euo pipefail

PORTAL_URL="${PORTAL_URL:-http://127.0.0.1:8080}"
REASON="${1:-scheduled-cli-recheck}"

TOKEN="$(curl -fsS -X POST "${PORTAL_URL}/oidc/token" \
  -H "Content-Type: application/json" \
  -d '{"username":"analyst1"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"

curl -fsS -X POST "${PORTAL_URL}/recheck/run" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"reason\":\"${REASON}\"}" | python3 -m json.tool
