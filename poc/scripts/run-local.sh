#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${POC_DIR}"

export POC_MODE="${POC_MODE:-lite}"
export POC_PORT="${POC_PORT:-8080}"
export DEMO_COOLING_SECONDS="${DEMO_COOLING_SECONDS:-15}"

echo "[*] Bootstrapping deterministic fixtures and starting QuarantineDownload POC on http://127.0.0.1:${POC_PORT}"
exec python3 -m uvicorn app.main:app --host 0.0.0.0 --port "${POC_PORT}"
