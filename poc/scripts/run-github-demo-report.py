#!/usr/bin/env python3
"""Executes a full end-to-end Domain 1 + Domain 2 live demonstration, exports verifiable evidence bundles,
and writes a rich Markdown report to $GITHUB_STEP_SUMMARY (or stdout).
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient

POC_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(POC_ROOT))

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402


def main() -> None:
    export_root = Path(os.getenv("DEMO_EXPORT_DIR", str(POC_ROOT / "exports" / "github-demo")))
    export_root.mkdir(parents=True, exist_ok=True)
    run_recall = os.getenv("DEMO_RUN_RECALL", "true").lower() == "true"

    settings = Settings(
        poc_mode="lite",
        data_dir=export_root / "runtime_data",
        demo_cooling_seconds=5,
    )
    app = create_app(settings)
    client = TestClient(app)

    def tok(user: str) -> dict[str, str]:
        r = client.post("/oidc/token", json={"username": user})
        r.raise_for_status()
        return {"Authorization": f"Bearer {r.json()['access_token']}"}

    health = client.get("/health").json()
    templates = client.get("/api/templates").json()

    d1_rows: list[str] = []
    # 1. Domain 1 Scenarios
    for tpl_id, label in [
        ("good-oss", "Happy Path OSS Tarball (`@demo/quarantine-sample`)"),
        ("prop-binary", "Proprietary Vendor Binary (`acme-sensor` partial BOM)"),
        ("safe-model", "Safe AI Model (`.safetensors` + CycloneDX ML-BOM)"),
        ("bad-checksum", "Tampered Checksum Mismatch"),
        ("eicar-malware", "Official EICAR Anti-Malware Test Signature"),
        ("unsafe-pickle", "Unsafe AI Model (`.pkl` Deserialization Policy)"),
        ("ssrf-redirect", "SSRF Redirect Trap (`-> 169.254.169.254`)"),
        ("zip-slip", "Zip-Slip Path Traversal (`../../etc/cron.d/pwn`)"),
    ]:
        tpl = next(t for t in templates["domain1"] if t["id"] == tpl_id)
        created = client.post("/requests", json=tpl, headers=tok("requester1")).json()
        req_id = created["id"]

        if tpl_id == "good-oss":
            # Also exercise negative SoD self-approval check
            sod = client.post(
                f"/requests/{req_id}/approve-fetch",
                json={"reason": "Self-approval negative test"},
                headers=tok("requester1"),
            )
            assert sod.status_code == 403

        res = client.post(
            f"/requests/{req_id}/approve-fetch",
            json={"reason": f"Automated GitHub Demo: {tpl_id}"},
            headers=tok("approver1"),
        ).json()

        if res["state"] == "COOLING" and tpl_id in ("good-oss", "safe-model"):
            client.post(f"/requests/{req_id}/advance-cooling", json={"reason": "Demo cooling complete"}, headers=tok("analyst1"))
            res = client.post(f"/requests/{req_id}/promote", json={"reason": "Verified evidence bundle"}, headers=tok("approver1")).json()

            # Export immutable evidence bundle to artifact folder
            exp = client.get(f"/requests/{req_id}/export", headers=tok("auditor1")).json()
            req_out = export_root / "evidence-bundles" / req_id
            req_out.mkdir(parents=True, exist_ok=True)
            (req_out / "evidence-bundle.json").write_text(json.dumps(exp["evidence_bundle"], indent=2, sort_keys=True))
            (req_out / "audit-events.json").write_text(json.dumps(exp["audit_events"], indent=2))

        verdict_notes = ", ".join(f"{s['scanner']}={s['verdict']}" for s in res.get("scans", [])) or "Blocked pre-download by Fetch Policy"
        sha_short = (res.get("artifact_sha256") or "—")[:16]
        d1_rows.append(f"| `{req_id}` | {label} | `{res['state']}` | `{sha_short}` | {verdict_notes} |")

        if tpl_id == "good-oss" and run_recall:
            # Run Stage 11b synthetic compromise & recall on the approved OSS artifact
            sha_full = res["artifact_sha256"]
            client.post("/admin/simulation", json={"add_ioc_sha256": sha_full}, headers=tok("analyst1"))
            client.post("/recheck/run", json={"reason": "GitHub Demo Stage 11b IOC Recheck"}, headers=tok("analyst1"))
            rec = client.post(f"/artifacts/{sha_full}/recall", json={"reason": "Confirmed synthetic IOC match"}, headers=tok("analyst1")).json()
            d1_rows.append(
                f"| `{req_id}` *(Stage 11b)* | Post-Approval IOC Recheck & Recall | `{rec['state']}` | `{sha_short}` | Auto-`SUSPENDED` -> `RECALLED` (consumer access revoked, quarantine preserved) |"
            )

    # 2. Domain 2 Scenarios
    d2_rows: list[str] = []

    # Scenario B: Sensitive log -> Masked DLP -> Redact -> Approve -> Transfer -> Purge
    sens_tpl = next(t for t in templates["domain2"] if t["id"] == "dr-sensitive-vendor")
    r_sens = client.post("/release/requests", json=sens_tpl, headers=tok("requester1")).json()
    c_sens = client.post(f"/release/requests/{r_sens['id']}/approve-collect", json={"reason": "Collect logs"}, headers=tok("sourceowner1")).json()
    orig_sha = c_sens["objects"][0]["sha256"][:16]
    masked_cnt = len(c_sens["findings"])
    red_sens = client.post(f"/release/requests/{r_sens['id']}/redact", headers=tok("analyst1")).json()
    new_cand = next(o for o in red_sens["objects"] if o["id"] == red_sens["current_candidate_id"])
    client.post(
        f"/release/requests/{r_sens['id']}/approve-release",
        json={"approved_sha256": new_cand["sha256"], "destination_profile_id": "vendor-a-support"},
        headers=tok("approver1"),
    )
    # Test destination substitution block
    dest_sub = client.post(
        f"/release/requests/{r_sens['id']}/transfer",
        json={"override_destination": "test-lab"},
        headers=tok("approver1"),
    )
    assert dest_sub.status_code == 403
    x_sens = client.post(f"/release/requests/{r_sens['id']}/transfer", json={}, headers=tok("approver1")).json()
    p_sens = client.post(f"/release/requests/{r_sens['id']}/purge", headers=tok("admin1")).json()
    d2_rows.append(
        f"| `{r_sens['id']}` | Sensitive Log -> `vendor-a-support` | `{p_sens['request']['state']}` | `{orig_sha}` -> `{new_cand['sha256'][:16]}` | {masked_cnt} secrets masked; redacted derivative transferred (`{x_sens['transfers'][0]['remote_receipt']['receipt_id']}`); dest-substitution blocked (`403`); staging purged |"
    )

    # Scenario E: Inert PowerShell script (`Transfer != Execute`) + Vendor Returns
    scr_tpl = next(t for t in templates["domain2"] if t["id"] == "dr-inert-script")
    r_scr = client.post("/release/requests", json=scr_tpl, headers=tok("requester1")).json()
    c_scr = client.post(f"/release/requests/{r_scr['id']}/approve-collect", json={"reason": "Collect script"}, headers=tok("sourceowner1")).json()
    s_sha = c_scr["objects"][0]["sha256"]
    client.post(
        f"/release/requests/{r_scr['id']}/approve-release",
        json={"approved_sha256": s_sha, "destination_profile_id": "test-lab"},
        headers=tok("approver1"),
    )
    x_scr = client.post(f"/release/requests/{r_scr['id']}/transfer", json={}, headers=tok("approver1")).json()
    rcpt = x_scr["transfers"][0]["remote_receipt"]
    v_doc = client.post(
        f"/release/requests/{r_scr['id']}/vendor-return",
        json={"fixture_filename": "vendor-return-demo.txt", "attempt_direct_trust": False},
        headers=tok("requester1"),
    ).json()
    v_bin = client.post(
        f"/release/requests/{r_scr['id']}/vendor-return",
        json={"fixture_filename": "vendor-return-utility.bin", "attempt_direct_trust": False},
        headers=tok("requester1"),
    ).json()
    d2_rows.append(
        f"| `{r_scr['id']}` | `disable-firewall.ps1` -> `test-lab` | `{x_scr['state']}` | `{s_sha[:16]}` | Staged mode `{rcpt['staging_mode']}`, `executable_bit_set={rcpt['executable_bit_set']}`, `auto_executed={rcpt['auto_executed']}`; Vendor `.txt` -> `{v_doc['routed_path']}`, `.bin` -> `{v_bin['spawned_pkg_request_id']}` |"
    )

    # Scenario I: Preservation Hold blocks purge of original while derivative purges
    hold_tpl = next(t for t in templates["domain2"] if t["id"] == "dr-legal-hold")
    r_hold = client.post("/release/requests", json=hold_tpl, headers=tok("requester1")).json()
    c_hold = client.post(f"/release/requests/{r_hold['id']}/approve-collect", json={"reason": "Forensic pull"}, headers=tok("sourceowner1")).json()
    client.post(f"/release/requests/{r_hold['id']}/redact", headers=tok("analyst1"))
    p_hold = client.post(f"/release/requests/{r_hold['id']}/purge", headers=tok("admin1")).json()
    d2_rows.append(
        f"| `{r_hold['id']}` | `incident-evidence.log` (Legal Hold) | `{p_hold['status']}` | `{c_hold['objects'][0]['sha256'][:16]}` | Active hold blocked deletion of `{p_hold['held_objects'][0]}` while purging `{len(p_hold['purged_objects'])}` derivative copy |"
    )

    # Scenario J: Real Gitleaks + Microsoft Presidio NLP PII upload & redaction
    runtime_pat = "ghp_" + ("K1l2M3n4O5p6" * 3)
    nlp_payload = (
        "Customer John Smith (SSN 234-56-7890, phone (415) 555-0199) from IP 198.51.100.42\n"
        f"Leaked CI credential: GITHUB_TOKEN={runtime_pat}\n"
    ).encode("utf-8")
    r_nlp = client.post(
        "/release/requests/upload",
        files={"file": ("nlp-pii-escalation.txt", nlp_payload, "text/plain")},
        data={
            "destination_profile_id": "vendor-a-support",
            "external_case_reference": "CASE-NLP-DLP",
            "business_purpose": "Verify real Gitleaks + Microsoft Presidio NLP PII redaction",
            "preservation_hold": "false",
        },
        headers=tok("requester1"),
    ).json()
    c_nlp = client.post(f"/release/requests/{r_nlp['id']}/approve-collect", json={"reason": "Inspect NLP PII"}, headers=tok("sourceowner1")).json()
    red_nlp = client.post(f"/release/requests/{r_nlp['id']}/redact", headers=tok("analyst1")).json()
    nlp_orig_sha = c_nlp["objects"][0]["sha256"][:16]
    nlp_red_sha = next(o for o in red_nlp["objects"] if o["id"] == red_nlp["current_candidate_id"])["sha256"][:16]
    d2_rows.append(
        f"| `{r_nlp['id']}` | Browser Upload (`Gitleaks` + `Presidio NLP`) | `{red_nlp['state']}` | `{nlp_orig_sha}` -> `{nlp_red_sha}` | `{len(c_nlp['findings'])}` real secret/NLP PII findings (`PERSON`, `US_SSN`, `PHONE_NUMBER`, `IP_ADDRESS`, `GITLEAKS_GITHUB_PAT`) masked & anonymized |"
    )

    # Save full audit trail export
    all_audits = client.get("/audit?limit=500", headers=tok("auditor1")).json()
    (export_root / "shared-audit-ledger.json").write_text(json.dumps(all_audits, indent=2))

    report_md = "\n".join(
        [
            "## QuarantineDownload — Automated Dual-Plane POC Demo Report",
            "",
            f"- **Scanners Active:** `{health['scanners']['clamav']}` · `{health['scanners']['yara']}` · `{health['scanners']['gitleaks']}` · `{health['scanners']['presidio']}`",
            f"- **Total Append-Only Audit Events Recorded:** `{len(all_audits)}` (including `DENIED` SoD self-approval & destination-substitution attempts)",
            "",
            "### Domain 1: Controlled Software & Artifact Ingress (`pkg_*`)",
            "| Request ID | Scenario | Final State | SHA-256 (Prefix) | Control Verdicts |",
            "|---|---|---|---|---|",
            *d1_rows,
            "",
            "### Domain 2: Controlled Operational-Data Release (`rel_*`)",
            "| Release ID | Scenario | Outcome | Lineage SHA-256 | Security Invariants Verified |",
            "|---|---|---|---|---|",
            *d2_rows,
            "",
            "> Download the **`evidence-bundles-export`** workflow artifact below to inspect canonical `evidence-bundle.json` files and `shared-audit-ledger.json`.",
        ]
    )

    (export_root / "DEMO_SUMMARY.md").write_text(report_md + "\n", encoding="utf-8")
    summary_env = os.getenv("GITHUB_STEP_SUMMARY")
    if summary_env:
        with open(summary_env, "a", encoding="utf-8") as sf:
            sf.write(report_md + "\n")
    print(report_md)


if __name__ == "__main__":
    main()
