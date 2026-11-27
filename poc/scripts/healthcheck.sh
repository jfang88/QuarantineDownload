#!/usr/bin/env bash
set -euo pipefail

PORTAL_URL="${PORTAL_URL:-http://127.0.0.1:8080}"

echo "[*] Checking portal & scanner health at ${PORTAL_URL}/health ..."
resp="$(curl -fsS "${PORTAL_URL}/health")"
echo "${resp}" | python3 -m json.tool

echo "[*] Checking RS256 OIDC discovery & JWKS ..."
curl -fsS "${PORTAL_URL}/oidc/.well-known/openid-configuration" >/dev/null
curl -fsS "${PORTAL_URL}/oidc/jwks" >/dev/null
echo "[+] Healthcheck PASSED."
