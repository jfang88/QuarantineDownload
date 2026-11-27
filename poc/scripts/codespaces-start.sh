#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${POC_DIR}"

# Start server in background if not already listening on 8080
if ! curl -fsS http://127.0.0.1:8080/health >/dev/null 2>&1; then
  nohup ./scripts/run-local.sh > /tmp/quarantine-poc.log 2>&1 &
  for _ in {1..30}; do
    if curl -fsS http://127.0.0.1:8080/health >/dev/null 2>&1; then
      break
    fi
    sleep 0.5
  done
fi

# Seed initial demonstration records if queue is empty
python3 - <<'PY'
import httpx

base = "http://127.0.0.1:8080"
def tok(u):
    return {"Authorization": f"Bearer {httpx.post(f'{base}/oidc/token', json={'username': u}).json()['access_token']}"}

existing = httpx.get(f"{base}/requests", headers=tok("auditor1")).json()
if not existing:
    tpls = httpx.get(f"{base}/api/templates").json()

    # 1. Domain 1 Happy Path (with a recorded DENIED self-approval attempt first)
    good = next(t for t in tpls["domain1"] if t["id"] == "good-oss")
    r1 = httpx.post(f"{base}/requests", json=good, headers=tok("requester1")).json()
    httpx.post(f"{base}/requests/{r1['id']}/approve-fetch", json={"reason": "Attempt self-approval"}, headers=tok("requester1"))
    httpx.post(f"{base}/requests/{r1['id']}/approve-fetch", json={"reason": "Approved OSS intake"}, headers=tok("approver1"))
    httpx.post(f"{base}/requests/{r1['id']}/advance-cooling", json={"reason": "Demo cooling complete"}, headers=tok("analyst1"))
    httpx.post(f"{base}/requests/{r1['id']}/promote", json={"reason": "Promoted after ClamAV/YARA/SBOM pass"}, headers=tok("approver1"))

    # 2. Domain 1 EICAR Malware Detection
    eicar = next(t for t in tpls["domain1"] if t["id"] == "eicar-malware")
    r2 = httpx.post(f"{base}/requests", json=eicar, headers=tok("requester1")).json()
    httpx.post(f"{base}/requests/{r2['id']}/approve-fetch", json={"reason": "Inspect incoming binary"}, headers=tok("approver1"))

    # 3. Domain 2 Sensitive Log Release staged in REDACTION_REQUIRED
    sens = next(t for t in tpls["domain2"] if t["id"] == "dr-sensitive-vendor")
    d2 = httpx.post(f"{base}/release/requests", json=sens, headers=tok("requester1")).json()
    httpx.post(f"{base}/release/requests/{d2['id']}/approve-collect", json={"reason": "Authorized log collection"}, headers=tok("sourceowner1"))
    print("[+] Seeded QuarantineDownload Codespaces demo state.")
else:
    print("[*] Existing demo state detected; skipping seed.")
PY

echo "[+] QuarantineDownload Control Workbench is live on port 8080 (logs: /tmp/quarantine-poc.log)"
