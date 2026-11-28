# QuarantineDownload — Open-Source Dual-Plane POC / MVP

[![POC Acceptance & Live Demo](https://github.com/jfang88/QuarantineDownload/actions/workflows/poc-demo.yml/badge.svg)](https://github.com/jfang88/QuarantineDownload/actions/workflows/poc-demo.yml)
[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/jfang88/QuarantineDownload?quickstart=1)

This directory contains a runnable, open-source Proof of Concept (MVP) implementing **both** sibling control planes defined in the repository's reference architecture ([ADR-0013](../adr/0013-separate-ingress-and-data-release-control-planes.md) & [ADR-0015](../adr/0015-data-release-evidence-store-boundary.md)):

## Run Directly in GitHub ($0 Infrastructure)

1. **Interactive Browser Workbench (GitHub Codespaces):**
   - Click **Open in GitHub Codespaces** above (or **Code → Codespaces → Create codespace on main**).
   - [`.devcontainer/devcontainer.json`](../.devcontainer/devcontainer.json) installs ClamAV + YARA + Python dependencies, runs [`scripts/codespaces-start.sh`](scripts/codespaces-start.sh) to seed realistic Domain 1 & Domain 2 demo records, and opens the live **Control Workbench** preview on port `8080`.
2. **Automated CI & Live Demo Summary (GitHub Actions):**
   - Open [**Actions → POC Acceptance & Live Demo**](https://github.com/jfang88/QuarantineDownload/actions/workflows/poc-demo.yml) and click **Run workflow** (or inspect the latest push run).
   - Executes all 32 acceptance checks (`POC-01`..`POC-14` and `AC-DR-01`..`AC-DR-18`), runs [`scripts/run-github-demo-report.py`](scripts/run-github-demo-report.py) to publish a live control-verdict report on the GitHub Run Summary page, and uploads verifiable canonical `evidence-bundles-export` JSON files.

---

## Control Planes Covered

1. **Domain 1 — Controlled Software & Artifact Ingress (`pkg_*` bounded schema):**
   - RS256 OIDC authentication & server-side Segregation of Duties (`requester1` ≠ `approver1`; `platform_admin` cannot approve business requests).
   - Hardened `ControlledFetcher` with scheme/host allowlists, DNS checks, and SSRF CIDR blocking (`127.0.0.0/8`, RFC1918, `169.254.0.0/16` metadata) re-validated on **every redirect hop**.
   - Real **ClamAV** (`clamscan`), **YARA**, **`libmagic` (`file`)**, and **Archive Safety Guard** (enforcing decompression caps, encrypted-archive fail-closed `INCONCLUSIVE`, symlink rejection, and **Zip-Slip `../` path-traversal blocking**).
   - Divergent path evidence: **Path A** CycloneDX 1.5 SBOM, **Path B** Proprietary Vendor Manifest (`completeness` & `sbom_coverage`), and **Path C** AI/ML Model Guard (`safetensors` binary header + immutable SHA pin + CycloneDX ML-BOM; default-denies Python `.pkl` pickle streams with static `pickletools` opcode inspection).
   - Cooling-off gate, canonical JSON **Immutable Evidence Bundle** (`bundle_sha256`), verified promotion to `approved` bucket, **live byte-hash re-verification** on consumer download, and **Stage 11b Recheck** (synthetic IOC feed + YARA update → auto-`SUSPENDED` → analyst `RECALLED`).

2. **Domain 2 — Controlled Operational-Data Release (`rel_*` bounded schema):**
   - Two-stage distinct approvals (`APPROVED_TO_COLLECT` ≠ `APPROVED_FOR_RELEASE`).
   - Scoped read-only collection (`svc-collector`) into `release-quarantine` (or direct browser file upload).
   - **Multi-Engine No-Egress DLP & Secrets Inspection (`svc-inspector`):** Combines **Gitleaks** (160+ real secret rules: GitHub PATs, PEM private keys, cloud/API tokens), **Microsoft Presidio NLP** (`presidio-analyzer` + `en_core_web_sm`: Person names, SSNs, phone numbers, credit cards, IBANs, emails, IP addresses), and deterministic organization policy rules — **masking all matches** (`***[MASKED]`) + SHA-256 value fingerprints so audit logs never leak raw credentials or PII.
   - **Automated Non-Destructive Redaction (`svc-redactor`):** Uses **Microsoft Presidio Anonymizer** + Gitleaks + policy replacements to create a **new derivative object & SHA-256** while preserving `parent_object_id` lineage.
   - Cryptographic binding of final release approval to **exact SHA-256 + fixed destination profile** (`oa-support`, `test-lab`, `vendor-a-support`) — blocking both destination substitution and post-approval byte tampering.
   - **Managed File Transfer (`SFTPGo` MFT Broker — `Transfer ≠ Change Execution`):** Delivers approved files to isolated destination virtual folders (`drakkan/sftpgo:v2.6`) with interactive SSH shell execution disabled, mode `0444` (`executable_bit_set: false`, `auto_executed: false`), and read-back SHA-256 receipt verification.
   - **Forensic Preservation / WORM Legal Hold (`SeaweedFS` S3 Object Lock):** Enforces S3 `ObjectLock` `LegalHold=ON` (`chrislusf/seaweedfs:latest` v4.x) so `svc-purge` cannot delete held originals while allowing redacted derivatives to be transferred and purged independently.
   - **Vendor Return Routing:** Blocks direct trust of vendor attachments; routes ordinary support files (`.txt`) to `inbound-return` quarantine with ClamAV inspection, and routes binaries/utilities (`.bin`) to spawn a new **Domain 1 Package Intake** request linked by `correlation_id`.

---

## Quickstart (Zero-Cost Local / Single-Process Mode — `< 350 MB RAM`)

Prerequisites on Ubuntu/Debian: `python3` (3.11+), `clamav`, `yara`, `gitleaks`, `file` (installed automatically via `./scripts/install-scanners.sh`).

```bash
cd poc
./scripts/install-scanners.sh
pip install -r requirements.txt
python3 -m spacy download en_core_web_sm

# 1. Run the automated acceptance test suite (Domain 1 + Domain 2 + Gitleaks + Presidio NLP)
PYTHONPATH=. python3 -m pytest -v tests/test_poc_acceptance.py

# 2. Start the interactive Control Workbench on http://127.0.0.1:8080
./scripts/run-local.sh
```

In a second terminal, test the operational CLI scripts:

```bash
./scripts/healthcheck.sh
./scripts/run-recheck.sh "manual-demo-recheck"
./scripts/export-evidence.sh REQ-0001-XXXX ./exports/REQ-0001
./scripts/reset-demo.sh all
```

---

## Multi-Container Docker Compose Profiles

| Profile | Command | Components Included |
|---|---|---|
| **`core`** | `docker compose --profile core up --build -d` | PostgreSQL 17 + Garage S3 + Portal (ClamAV, YARA, Gitleaks, Presidio) + Mock Endpoints (`~650 MB RAM`) |
| **`dlp-mft`** | `docker compose --profile dlp-mft up --build -d` | Adds **SeaweedFS** (S3 + WORM Object Lock `LegalHold`) + **SFTPGo v2.6** MFT Broker (WebClient/Admin on `:8090`, SFTP on `:2022`) + isolated `internal: true` **Presidio** containers |
| **`enterprise-idp`** | `docker compose --profile enterprise-idp up --build -d` | Adds **Keycloak 26** on `:8082` with pre-imported `quarantine-poc` realm & 7 test users |

```bash
cd poc
cp .env.example .env
# Start full MFT + WORM Object Lock + isolated DLP stack:
STORAGE_BACKEND=s3 S3_ENDPOINT_URL=http://seaweedfs:8333 S3_OBJECT_LOCK_ENABLED=true SFTPGO_URL=http://sftpgo:8080 \
  docker compose --profile dlp-mft up --build -d

# Or run the automated SeaweedFS WORM + SFTPGo MFT container integration test directly:
python3 scripts/test-mft-objectlock.py
```

---

## Acceptance Criteria Traceability

| Control Plane | Criteria Covered | Automated Test |
|---|---|---|
| **Domain 1: Artifact Ingress** | `POC-01`..`POC-14` + Direct Browser File Upload + Zip-Slip + Live Storage Hash Integrity | `tests/test_poc_acceptance.py::test_domain1_*`, `test_browser_file_upload_*` |
| **Domain 2: Data Release** | `AC-DR-01`..`AC-DR-18` + Gitleaks Secrets + Microsoft Presidio NLP PII + Browser Upload & Preview | `tests/test_poc_acceptance.py::test_domain2_*`, `test_real_gitleaks_and_presidio_nlp_redaction` |
| **MFT & WORM Object Lock** | SeaweedFS S3 `LegalHold=ON/OFF` WORM enforcement + SFTPGo v2 isolated MFT transfer & SHA-256 read-back | `scripts/test-mft-objectlock.py` |

---

## Pre-Configured Test Users & Keycloak Support

All 7 human test personas (plus 7 least-privilege non-human service accounts) are pre-configured in **both**:
1. **Default `lite` / Codespaces mode (`OIDC_MODE=builtin` in `app/oidc.py`):** Zero-JVM RS256 OIDC JWT issuer with instant 1-click persona switching in the top-right Workbench header.
2. **Full Keycloak 26 container (`docker compose --profile enterprise-idp up -d`):** Automatically imports [`config/keycloak/realm-export.json`](config/keycloak/realm-export.json) (`package-intake-poc` realm on port `8082`, demo password `demo-poc-only-change-me`).

| Username | Role | What This User Can Do |
|---|---|---|
| `requester1` | `requestor` | Submit URL or browser-uploaded requests; download `APPROVED` artifacts; cannot self-approve |
| `requester2` | `requestor` | Second requester persona for multi-user intake/release testing |
| `sourceowner1` | `source_owner` | Approve Stage 1 collection of operational files in Domain 2 |
| `approver1` | `approver` | Approve Domain 1 fetch & promotion; approve Domain 2 final hash + destination release |
| `analyst1` | `security_analyst` | Review findings, create redacted derivatives, dispose `INCONCLUSIVE` scans, suspend/recall |
| `admin1` | `platform_admin` | Reset demo state & toggle failure simulators (**cannot** approve business requests) |
| `auditor1` | `auditor` | Read-only access to requests, scan verdicts, evidence bundles, and shared audit ledger |
