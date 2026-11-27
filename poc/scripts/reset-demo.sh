#!/usr/bin/env bash
set -euo pipefail

PORTAL_URL="${PORTAL_URL:-http://127.0.0.1:8080}"
DOMAIN="${1:-all}"

TOKEN="$(curl -fsS -X POST "${PORTAL_URL}/oidc/token" \
  -H "Content-Type: application/json" \
  -d '{"username":"admin1"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"

curl -fsS -X POST "${PORTAL_URL}/admin/demo/reset" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d "{\"confirm\":\"RESET-DEMO\",\"domain\":\"${DOMAIN}\"}" | python3 -m json.tool
