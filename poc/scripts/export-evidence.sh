#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <REQUEST_ID> <OUTPUT_DIR>" >&2
  exit 1
fi

REQ_ID="$1"
OUT_DIR="$2"
PORTAL_URL="${PORTAL_URL:-http://127.0.0.1:8080}"

mkdir -p "${OUT_DIR}"

TOKEN="$(curl -fsS -X POST "${PORTAL_URL}/oidc/token" \
  -H "Content-Type: application/json" \
  -d '{"username":"auditor1"}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"

EXPORT_JSON="$(curl -fsS "${PORTAL_URL}/requests/${REQ_ID}/export" -H "Authorization: Bearer ${TOKEN}")"

python3 - "${EXPORT_JSON}" "${OUT_DIR}" <<'PY'
import hashlib, json, pathlib, sys

data = json.loads(sys.argv[1])
out = pathlib.Path(sys.argv[2])

(out / "request.json").write_text(json.dumps(data["request"], indent=2), encoding="utf-8")
(out / "approvals.json").write_text(json.dumps(data["approvals"], indent=2), encoding="utf-8")
(out / "acquisition.json").write_text(json.dumps(data["acquisition"], indent=2), encoding="utf-8")
(out / "scan-summary.json").write_text(json.dumps(data["scan_summary"], indent=2), encoding="utf-8")
(out / "audit-events.json").write_text(json.dumps(data["audit_events"], indent=2), encoding="utf-8")

bundle = data["evidence_bundle"]
if bundle:
    (out / "evidence-bundle.json").write_text(json.dumps(bundle, indent=2, sort_keys=True), encoding="utf-8")
    core = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    recomputed = hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert recomputed == data["evidence_bundle_sha256"], f"Hash mismatch: {recomputed} != {data['evidence_bundle_sha256']}"
    print(f"[+] Exported to {out} — Verified canonical bundle_sha256: {recomputed}")
else:
    print(f"[+] Exported partial record to {out} (no completed evidence bundle)")
PY
