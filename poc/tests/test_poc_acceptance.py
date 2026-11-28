from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


@pytest.fixture()
def env(tmp_path: Path):
    settings = Settings(
        poc_mode="lite",
        data_dir=tmp_path / "poc_data",
        demo_cooling_seconds=5,
    )
    app = create_app(settings)
    client = TestClient(app)

    def auth_headers(username: str) -> dict[str, str]:
        resp = client.post("/oidc/token", json={"username": username})
        assert resp.status_code == 200, resp.text
        tok = resp.json()["access_token"]
        return {"Authorization": f"Bearer {tok}"}

    templates = client.get("/api/templates").json()
    return client, auth_headers, templates, settings, app


# ============================================================================
# DOMAIN 1 ACCEPTANCE TESTS (POC-01 through POC-14 + Zip-Slip + Byte Tampering)
# ============================================================================
def test_domain1_oidc_sod_and_preapproval_fetch_block(env):
    """Covers POC-01, POC-02, POC-03, POC-12."""
    client, auth, templates, _, _ = env

    # Unauthenticated access rejected
    assert client.get("/requests").status_code == 401

    good_tpl = next(t for t in templates["domain1"] if t["id"] == "good-oss")
    req_resp = client.post("/requests", json=good_tpl, headers=auth("requester1"))
    assert req_resp.status_code == 201
    req_id = req_resp.json()["id"]
    assert req_resp.json()["state"] == "REQUESTED"

    # POC-03: Cannot trigger fetch before approval
    early_fetch = client.post(f"/requests/{req_id}/execute-fetch", headers=auth("requester1"))
    assert early_fetch.status_code == 409

    # POC-02: Requestor cannot approve own request (even if calling endpoint directly)
    self_approve = client.post(
        f"/requests/{req_id}/approve-fetch",
        json={"reason": "trying to self-approve"},
        headers=auth("requester1"),
    )
    assert self_approve.status_code == 403

    # Also verify platform_admin cannot approve business requests
    admin_approve = client.post(
        f"/requests/{req_id}/approve-fetch",
        json={"reason": "admin trying to approve"},
        headers=auth("admin1"),
    )
    assert admin_approve.status_code == 403

    # If an approver submits their own request (assume approver had requestor role or test actor check),
    # verify audit log recorded DENIED self-approval attempt
    audits = client.get(f"/audit?entity_id={req_id}", headers=auth("auditor1")).json()
    assert any(a["outcome"] == "DENIED" and a["action"] == "APPROVE_FETCH" for a in audits)


def test_domain1_happy_path_promotion_download_and_recall(env):
    """Covers POC-05, POC-06, POC-07 (OSS SBOM), POC-08, POC-09, POC-11, POC-12, POC-14."""
    client, auth, templates, settings, _ = env
    good_tpl = next(t for t in templates["domain1"] if t["id"] == "good-oss")

    req = client.post("/requests", json=good_tpl, headers=auth("requester1")).json()
    req_id = req["id"]

    # Distinct approver approves fetch -> runs controlled fetch + ClamAV + YARA + SBOM
    approved_fetch = client.post(
        f"/requests/{req_id}/approve-fetch",
        json={"reason": "Approved OSS tarball"},
        headers=auth("approver1"),
    )
    assert approved_fetch.status_code == 200
    detail = approved_fetch.json()
    assert detail["state"] == "COOLING"
    sha = detail["artifact_sha256"]
    assert sha == good_tpl["expected_sha256"]

    # Verify ClamAV, YARA, Archive Safety, and CycloneDX SBOM scan verdicts & versions recorded
    scanners_by_name = {s["scanner"]: s for s in detail["scans"]}
    assert scanners_by_name["clamav"]["verdict"] == "PASS"
    assert "ClamAV" in scanners_by_name["clamav"]["scanner_version"]
    assert scanners_by_name["yara"]["verdict"] == "PASS"
    assert scanners_by_name["sbom_sca"]["verdict"] == "PASS"

    # POC-09: Quarantined/cooling artifact cannot be consumed yet
    premature_dl = client.get(f"/artifacts/{sha}/download", headers=auth("requester1"))
    assert premature_dl.status_code == 403

    # POC-08: Promotion blocked while still in COOLING
    premature_promo = client.post(
        f"/requests/{req_id}/promote",
        json={"reason": "too early"},
        headers=auth("approver1"),
    )
    assert premature_promo.status_code == 409

    # Complete cooling window -> PENDING_PROMOTION -> Promote -> APPROVED
    cool_res = client.post(
        f"/requests/{req_id}/advance-cooling",
        json={"reason": "Demo cooling elapsed"},
        headers=auth("analyst1"),
    )
    assert cool_res.status_code == 200
    assert cool_res.json()["state"] == "PENDING_PROMOTION"

    promo_res = client.post(
        f"/requests/{req_id}/promote",
        json={"reason": "Promote verified package"},
        headers=auth("approver1"),
    )
    assert promo_res.status_code == 200
    assert promo_res.json()["state"] == "APPROVED"

    # POC-09: Consumer download succeeds and matches exact SHA-256
    dl_ok = client.get(f"/artifacts/{sha}/download", headers=auth("requester1"))
    assert dl_ok.status_code == 200
    assert hashlib.sha256(dl_ok.content).hexdigest() == sha

    # Evidence bundle export matches canonical SHA-256
    exported = client.get(f"/requests/{req_id}/export", headers=auth("auditor1")).json()
    bundle = exported["evidence_bundle"]
    core = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    recomputed = hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    assert recomputed == exported["evidence_bundle_sha256"]

    # POC-11: Post-approval synthetic YARA rule update -> Stage 11b Recheck -> SUSPENDED -> RECALLED
    sim_res = client.post(
        "/admin/simulation",
        json={"recheck_yara_enabled": True},
        headers=auth("analyst1"),
    )
    assert sim_res.status_code == 200

    recheck_res = client.post(
        "/recheck/run",
        json={"reason": "Stage 11b YARA feed update"},
        headers=auth("analyst1"),
    ).json()
    assert len(recheck_res["suspended"]) == 1
    assert recheck_res["suspended"][0]["request_id"] == req_id

    # Suspended artifact immediately blocks consumer downloads
    assert client.get(f"/artifacts/{sha}/download", headers=auth("requester1")).status_code == 403

    # Analyst recalls artifact -> RECALLED, forensic quarantine still preserved
    recall_res = client.post(
        f"/artifacts/{sha}/recall",
        json={"reason": "Confirmed compromise"},
        headers=auth("analyst1"),
    )
    assert recall_res.status_code == 200
    assert recall_res.json()["state"] == "RECALLED"
    assert client.get(f"/artifacts/{sha}/download", headers=auth("requester1")).status_code == 403


def test_domain1_negative_controls_eicar_checksum_models_ssrf_outage_and_zipslip(env):
    """Covers POC-04, POC-07 (Model & Proprietary), POC-10, POC-13, plus Zip-Slip."""
    client, auth, templates, _, _ = env

    def run_tpl(tpl_id: str) -> dict:
        tpl = next(t for t in templates["domain1"] if t["id"] == tpl_id)
        r = client.post("/requests", json=tpl, headers=auth("requester1")).json()
        res = client.post(
            f"/requests/{r['id']}/approve-fetch",
            json={"reason": f"Test {tpl_id}"},
            headers=auth("approver1"),
        )
        assert res.status_code == 200
        return res.json()

    # UC-2: Proprietary binary records partial vendor BOM honestly
    prop = run_tpl("prop-binary")
    assert prop["state"] == "COOLING"
    assert prop["artifact"]["path_evidence"]["sbom_coverage"] == "vendor_supplied_partial"

    # UC-3: Safe model (.safetensors) passes and builds CycloneDX ML-BOM
    safe_m = run_tpl("safe-model")
    assert safe_m["state"] == "COOLING"
    assert safe_m["artifact"]["path_evidence"]["ml_bom"]["bomFormat"] == "CycloneDX"

    # UC-4: Checksum mismatch -> ANALYSIS_FAILED
    bad_ck = run_tpl("bad-checksum")
    assert bad_ck["state"] == "ANALYSIS_FAILED"
    assert any(s["scanner"] == "checksum" and s["verdict"] == "FAIL" for s in bad_ck["scans"])

    # UC-5: EICAR test file -> detected by real ClamAV -> ANALYSIS_FAILED
    eicar = run_tpl("eicar-malware")
    assert eicar["state"] == "ANALYSIS_FAILED"
    clam_scan = next(s for s in eicar["scans"] if s["scanner"] == "clamav")
    assert clam_scan["verdict"] == "FAIL"
    assert "Eicar-Test-Signature" in clam_scan["summary"]

    # UC-6: Harmless pickle model -> rejected by Path C serialization policy -> ANALYSIS_FAILED
    bad_pkl = run_tpl("unsafe-pickle")
    assert bad_pkl["state"] == "ANALYSIS_FAILED"
    model_scan = next(s for s in bad_pkl["scans"] if s["scanner"] == "model_policy")
    assert model_scan["verdict"] == "FAIL"
    assert "pickle" in model_scan["summary"].lower()

    # UC-7a & UC-7b: Direct SSRF (169.254.169.254) and Redirect SSRF -> FETCH_FAILED
    ssrf_direct = run_tpl("ssrf-metadata")
    assert ssrf_direct["state"] == "FETCH_FAILED"
    ssrf_redir = run_tpl("ssrf-redirect")
    assert ssrf_redir["state"] == "FETCH_FAILED"

    # Bonus: Zip-Slip (`../../etc/cron.d/pwn`) -> blocked by archive_safety -> ANALYSIS_FAILED
    zip_slip = run_tpl("zip-slip")
    assert zip_slip["state"] == "ANALYSIS_FAILED"
    arch_scan = next(s for s in zip_slip["scans"] if s["scanner"] == "archive_safety")
    assert arch_scan["verdict"] == "FAIL"
    assert "Zip-Slip" in arch_scan["summary"]

    # UC-9 & POC-13: Scanner outage -> INCONCLUSIVE (fail-closed, blocks promotion until recovered or exception)
    client.post("/admin/simulation", json={"clamav_outage": True}, headers=auth("admin1"))
    outage_req = run_tpl("good-oss")
    assert outage_req["state"] == "INCONCLUSIVE"
    assert (
        client.post(f"/requests/{outage_req['id']}/promote", json={"reason": "try"}, headers=auth("approver1")).status_code
        == 409
    )
    # Restore ClamAV and rerun analysis -> recovers cleanly without losing workflow state
    client.post("/admin/simulation", json={"clamav_outage": False}, headers=auth("admin1"))
    recovered = client.post(f"/requests/{outage_req['id']}/rerun-analysis", headers=auth("analyst1")).json()
    assert recovered["state"] == "COOLING"


# ============================================================================
# DOMAIN 2 ACCEPTANCE TESTS (AC-DR-01 through AC-DR-18)
# ============================================================================
def test_domain2_clean_and_redaction_lineage_workflows(env):
    """Covers AC-DR-01..10, AC-DR-15, AC-DR-16."""
    client, auth, templates, _, _ = env

    # Scenario B: Sensitive log (`app-sensitive.log`) -> REDACTION_REQUIRED -> Redact -> Approve -> Transfer -> Purge
    sens_tpl = next(t for t in templates["domain2"] if t["id"] == "dr-sensitive-vendor")
    rel = client.post("/release/requests", json=sens_tpl, headers=auth("requester1")).json()
    rel_id = rel["id"]

    # AC-DR-02: Requester cannot self-approve collection
    assert (
        client.post(f"/release/requests/{rel_id}/approve-collect", json={"reason": "self"}, headers=auth("requester1")).status_code
        == 403
    )

    # Source owner approves collection -> collector fetches & offline DLP inspector flags secrets
    collected = client.post(
        f"/release/requests/{rel_id}/approve-collect",
        json={"reason": "Authorized log pull"},
        headers=auth("sourceowner1"),
    ).json()
    assert collected["state"] == "REDACTION_REQUIRED"
    orig_obj = collected["objects"][0]

    # AC-DR-07: Verify raw fake secret values DO NOT appear anywhere in findings or audit log!
    findings_dump = json.dumps(collected["findings"])
    assert "FAKE-DEMO-API-KEY-DO-NOT-USE-123456" not in findings_dump
    assert "FAKE-PASSWORD-9988" not in findings_dump
    assert "MASKED" in findings_dump

    # Cannot approve unredacted candidate for release
    premature_rel = client.post(
        f"/release/requests/{rel_id}/approve-release",
        json={"approved_sha256": orig_obj["sha256"], "destination_profile_id": "vendor-a-support"},
        headers=auth("approver1"),
    )
    assert premature_rel.status_code == 409

    # AC-DR-08: Redaction creates NEW object & NEW SHA-256 while preserving parent_object_id lineage
    redacted = client.post(f"/release/requests/{rel_id}/redact", headers=auth("analyst1")).json()
    assert redacted["state"] == "READY_FOR_RELEASE"
    red_obj = next(o for o in redacted["objects"] if o["id"] == redacted["current_candidate_id"])
    assert red_obj["parent_object_id"] == orig_obj["id"]
    assert red_obj["sha256"] != orig_obj["sha256"]

    # AC-DR-02: Requester cannot self-approve final release
    assert (
        client.post(
            f"/release/requests/{rel_id}/approve-release",
            json={"approved_sha256": red_obj["sha256"], "destination_profile_id": "vendor-a-support"},
            headers=auth("requester1"),
        ).status_code
        == 403
    )

    # AC-DR-09: Approver binds exact redacted SHA-256 + destination profile
    app_rel = client.post(
        f"/release/requests/{rel_id}/approve-release",
        json={"approved_sha256": red_obj["sha256"], "destination_profile_id": "vendor-a-support"},
        headers=auth("approver1"),
    )
    assert app_rel.status_code == 200
    assert app_rel.json()["state"] == "APPROVED_FOR_RELEASE"

    # AC-DR-10 (Scenario C): Destination substitution blocked!
    sub_dest = client.post(
        f"/release/requests/{rel_id}/transfer",
        json={"override_destination": "test-lab"},
        headers=auth("approver1"),
    )
    assert sub_dest.status_code == 403

    # Transfer to approved `vendor-a-support` succeeds with verified receipt
    xfer = client.post(f"/release/requests/{rel_id}/transfer", json={}, headers=auth("approver1")).json()
    assert xfer["state"] == "RECEIPT_CONFIRMED"
    assert xfer["transfers"][0]["verified_sha256"] == red_obj["sha256"]

    # AC-DR-16: Purge deletes staging bytes while retaining audit & workflow records
    purged = client.post(f"/release/requests/{rel_id}/purge", headers=auth("admin1")).json()
    assert purged["status"] == "PURGED"
    assert purged["request"]["state"] == "PURGED"


def test_domain2_hash_tampering_inert_script_encrypted_archive_vendor_return_and_hold(env):
    """Covers AC-DR-10 (Hash sub), AC-DR-13 (Transfer != Execute), AC-DR-14 (INCONCLUSIVE), AC-DR-17 (Vendor return), AC-DR-18 (Legal hold)."""
    client, auth, templates, _, _ = env

    # 1. Scenario D (AC-DR-10): Hash substitution / byte modification after approval is blocked
    clean_tpl = next(t for t in templates["domain2"] if t["id"] == "dr-clean-oa")
    r_tamper = client.post("/release/requests", json=clean_tpl, headers=auth("requester1")).json()
    c_tamper = client.post(
        f"/release/requests/{r_tamper['id']}/approve-collect", json={"reason": "ok"}, headers=auth("sourceowner1")
    ).json()
    cand_id = c_tamper["current_candidate_id"]
    cand_sha = c_tamper["objects"][0]["sha256"]
    client.post(
        f"/release/requests/{r_tamper['id']}/approve-release",
        json={"approved_sha256": cand_sha, "destination_profile_id": "oa-support"},
        headers=auth("approver1"),
    )
    # Tamper with staged bytes before transfer
    client.post("/admin/simulation", json={"tamper_release_object_id": cand_id}, headers=auth("admin1"))
    tamper_xfer = client.post(f"/release/requests/{r_tamper['id']}/transfer", json={}, headers=auth("approver1"))
    assert tamper_xfer.status_code == 409

    # 2. Scenario E (AC-DR-13): Change-capable script (.ps1) rejected on `oa-support`, staged non-executable (0444) on `test-lab`
    bad_dest = client.post(
        "/release/requests",
        json={
            "business_purpose": "try sending script to log-only OA store",
            "source_scope": "disable-firewall.ps1",
            "destination_profile_id": "oa-support",
            "external_case_reference": "CASE-BLOCK",
        },
        headers=auth("requester1"),
    )
    assert bad_dest.status_code == 400

    script_tpl = next(t for t in templates["domain2"] if t["id"] == "dr-inert-script")
    r_scr = client.post("/release/requests", json=script_tpl, headers=auth("requester1")).json()
    c_scr = client.post(
        f"/release/requests/{r_scr['id']}/approve-collect", json={"reason": "ok"}, headers=auth("sourceowner1")
    ).json()
    scr_sha = c_scr["objects"][0]["sha256"]
    client.post(
        f"/release/requests/{r_scr['id']}/approve-release",
        json={"approved_sha256": scr_sha, "destination_profile_id": "test-lab"},
        headers=auth("approver1"),
    )
    x_scr = client.post(f"/release/requests/{r_scr['id']}/transfer", json={}, headers=auth("approver1")).json()
    receipt = x_scr["transfers"][0]["remote_receipt"]
    assert receipt["executable_bit_set"] is False
    assert receipt["auto_executed"] is False
    assert receipt["staging_mode"] == "0o444"

    # 3. Scenario F (AC-DR-14): Encrypted archive fails closed as INCONCLUSIVE
    enc_tpl = next(t for t in templates["domain2"] if t["id"] == "dr-encrypted-zip")
    r_enc = client.post("/release/requests", json=enc_tpl, headers=auth("requester1")).json()
    c_enc = client.post(
        f"/release/requests/{r_enc['id']}/approve-collect", json={"reason": "ok"}, headers=auth("sourceowner1")
    ).json()
    assert c_enc["state"] == "INCONCLUSIVE"
    assert (
        client.post(
            f"/release/requests/{r_enc['id']}/approve-release",
            json={"approved_sha256": c_enc["objects"][0]["sha256"], "destination_profile_id": "vendor-a-support"},
            headers=auth("approver1"),
        ).status_code
        == 409
    )

    # 4. Scenario G (AC-DR-17): Vendor return blocks direct trust; routes .txt to inbound-return & .bin to Domain 1 Intake!
    direct_trust = client.post(
        f"/release/requests/{r_scr['id']}/vendor-return",
        json={"fixture_filename": "vendor-return-demo.txt", "attempt_direct_trust": True},
        headers=auth("requester1"),
    )
    assert direct_trust.status_code == 403

    vret_doc = client.post(
        f"/release/requests/{r_scr['id']}/vendor-return",
        json={"fixture_filename": "vendor-return-demo.txt", "attempt_direct_trust": False},
        headers=auth("requester1"),
    ).json()
    assert vret_doc["routed_path"] == "inbound_return_quarantine"

    vret_bin = client.post(
        f"/release/requests/{r_scr['id']}/vendor-return",
        json={"fixture_filename": "vendor-return-utility.bin", "attempt_direct_trust": False},
        headers=auth("requester1"),
    ).json()
    assert vret_bin["routed_path"] == "spawned_package_intake"
    spawned_pkg = client.get(f"/requests/{vret_bin['spawned_pkg_request_id']}", headers=auth("auditor1")).json()
    assert spawned_pkg["state"] == "REQUESTED"
    assert spawned_pkg["declared_type"] == "proprietary_binary"

    # 5. Scenario I (AC-DR-18): Preservation hold blocks purge of original while derivative is released & purged
    hold_tpl = next(t for t in templates["domain2"] if t["id"] == "dr-legal-hold")
    r_hold = client.post("/release/requests", json=hold_tpl, headers=auth("requester1")).json()
    c_hold = client.post(
        f"/release/requests/{r_hold['id']}/approve-collect", json={"reason": "ok"}, headers=auth("sourceowner1")
    ).json()
    orig_hold_obj = c_hold["objects"][0]
    assert orig_hold_obj["preservation_hold"] is True

    # Create releasable derivative & purge -> derivative is purged, held original is preserved!
    d_hold = client.post(f"/release/requests/{r_hold['id']}/redact", headers=auth("analyst1")).json()
    assert len(d_hold["objects"]) == 2
    partial_purge = client.post(f"/release/requests/{r_hold['id']}/purge", headers=auth("admin1")).json()
    assert partial_purge["status"] == "PARTIAL_HELD"
    assert orig_hold_obj["id"] in partial_purge["held_objects"]
    assert len(partial_purge["purged_objects"]) == 1

    # Release hold -> purge now completes cleanly!
    client.post(
        f"/release/objects/{orig_hold_obj['id']}/hold",
        json={"hold": False, "reason_reference": "LEGAL-HOLD-CLOSED"},
        headers=auth("analyst1"),
    )
    final_purge = client.post(f"/release/requests/{r_hold['id']}/purge", headers=auth("admin1")).json()
    assert final_purge["status"] == "PURGED"
    assert final_purge["request"]["state"] == "PURGED"


def test_browser_file_upload_domain1_and_domain2(env):
    """Verifies direct multipart browser file upload across both control planes + safe sanitized text preview."""
    client, auth, _, _, _ = env

    # 1. Domain 1 Browser File Upload (EICAR signature test payload uploaded directly from browser)
    eicar_payload = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    up_d1 = client.post(
        "/requests/upload",
        files={"file": ("my-uploaded-sample.com", eicar_payload, "application/octet-stream")},
        data={
            "declared_type": "proprietary_binary",
            "auto_match_sha256": "true",
            "risk_tier": "tier-1",
            "justification": "Testing browser upload of suspect binary",
        },
        headers=auth("requester1"),
    )
    assert up_d1.status_code == 201, up_d1.text
    d1_id = up_d1.json()["id"]
    assert up_d1.json()["uploaded_filename"] == "my-uploaded-sample.com"

    d1_res = client.post(
        f"/requests/{d1_id}/approve-fetch",
        json={"reason": "Run quarantine checks on browser-uploaded binary"},
        headers=auth("approver1"),
    ).json()
    assert d1_res["state"] == "ANALYSIS_FAILED"
    assert any(s["scanner"] == "clamav" and s["verdict"] == "FAIL" for s in d1_res["scans"])

    # 2. Domain 2 Browser File Upload (Custom log with AWS key, Bearer token, and @example.com email)
    custom_log = (
        "2026-11-27T10:00:00Z INFO operator=alice@example.com\n"
        "2026-11-27T10:00:01Z DEBUG aws_key=AKIA1234567890ABCDEF\n"
        "2026-11-27T10:00:02Z DEBUG auth=Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0\n"
    ).encode("utf-8")
    up_d2 = client.post(
        "/release/requests/upload",
        files={"file": ("custom-debug.log", custom_log, "text/plain")},
        data={
            "destination_profile_id": "vendor-a-support",
            "external_case_reference": "CASE-BROWSER-77",
            "business_purpose": "Test browser-uploaded log DLP & redaction preview",
            "preservation_hold": "false",
        },
        headers=auth("requester1"),
    )
    assert up_d2.status_code == 201, up_d2.text
    rel_id = up_d2.json()["id"]

    collected = client.post(
        f"/release/requests/{rel_id}/approve-collect",
        json={"reason": "Collect uploaded log"},
        headers=auth("sourceowner1"),
    ).json()
    assert collected["state"] == "REDACTION_REQUIRED"
    assert len(collected["findings"]) == 3
    orig_id = collected["objects"][0]["id"]

    # Unredacted original MUST NOT be previewable
    assert client.get(f"/release/objects/{orig_id}/preview", headers=auth("analyst1")).status_code == 403

    # Redact -> new candidate is READY_FOR_RELEASE and previewable with all secrets stripped!
    redacted = client.post(f"/release/requests/{rel_id}/redact", headers=auth("analyst1")).json()
    assert redacted["state"] == "READY_FOR_RELEASE"
    red_id = redacted["current_candidate_id"]

    prev = client.get(f"/release/objects/{red_id}/preview", headers=auth("requester1"))
    assert prev.status_code == 200
    preview_text = prev.json()["preview_text"]
    assert "AKIA1234567890ABCDEF" not in preview_text
    assert "alice@example.com" not in preview_text
    assert "[REDACTED:AWS_ACCESS_KEY]" in preview_text
    assert "[REDACTED:EMAIL]" in preview_text
    assert "[REDACTED:TOKEN]" in preview_text


def test_real_gitleaks_and_presidio_nlp_redaction(env):
    """Verifies real Gitleaks CLI secret rules + Microsoft Presidio NLP PII detection, masking, and redaction."""
    client, auth, _, _, _ = env

    health = client.get("/health").json()
    assert "gitleaks" in health["scanners"]["gitleaks"].lower()
    assert "presidio" in health["scanners"]["presidio"].lower()

    # Construct synthetic test GitHub PAT at runtime so static push-protection scanners never flag test source
    runtime_gh_pat = "ghp_" + ("A1b2C3d4E5f6" * 3)
    realistic_incident_note = (
        "Incident Escalation Summary:\n"
        "Customer John Smith (SSN 234-56-7890) reported timeout from IP 198.51.100.42.\n"
        "Callback phone: (415) 555-0199 | Contact email: john.smith@acme-corp.org\n"
        f"Leaked CI token found in env dump: GITHUB_TOKEN={runtime_gh_pat}\n"
    ).encode("utf-8")

    up = client.post(
        "/release/requests/upload",
        files={"file": ("escalation-pii-secrets.txt", realistic_incident_note, "text/plain")},
        data={
            "destination_profile_id": "vendor-a-support",
            "external_case_reference": "CASE-PRESIDIO-GITLEAKS-01",
            "business_purpose": "Verify real Gitleaks + Microsoft Presidio NLP PII inspection & redaction",
            "preservation_hold": "false",
        },
        headers=auth("requester1"),
    )
    assert up.status_code == 201, up.text
    rel_id = up.json()["id"]

    inspected = client.post(
        f"/release/requests/{rel_id}/approve-collect",
        json={"reason": "Authorize collection into release quarantine"},
        headers=auth("sourceowner1"),
    ).json()
    assert inspected["state"] == "REDACTION_REQUIRED"

    scanners_triggered = {f["scanner"] for f in inspected["findings"]}
    finding_types = {f["finding_type"] for f in inspected["findings"]}
    assert "gitleaks" in scanners_triggered
    assert "presidio_dlp" in scanners_triggered
    assert any(ft.startswith("GITLEAKS_") for ft in finding_types)
    assert {"PII_PERSON", "PII_US_SSN", "PII_PHONE_NUMBER", "PII_EMAIL_ADDRESS", "PII_IP_ADDRESS"}.issubset(
        finding_types
    )

    # NFR-SEC-DR-028: Ensure zero raw secrets or raw PII leaked into findings JSON
    raw_findings_str = json.dumps(inspected["findings"])
    for raw_sensitive in (runtime_gh_pat, "234-56-7890", "John Smith", "(415) 555-0199", "198.51.100.42"):
        assert raw_sensitive not in raw_findings_str

    # Redact via Policy + Gitleaks + Presidio Anonymizer -> re-inspection must pass as READY_FOR_RELEASE
    redacted = client.post(f"/release/requests/{rel_id}/redact", headers=auth("analyst1")).json()
    assert redacted["state"] == "READY_FOR_RELEASE", json.dumps(redacted["findings"], indent=2)

    red_id = redacted["current_candidate_id"]
    preview_text = client.get(f"/release/objects/{red_id}/preview", headers=auth("requester1")).json()["preview_text"]
    for raw_sensitive in (
        runtime_gh_pat,
        "234-56-7890",
        "John Smith",
        "(415) 555-0199",
        "john.smith@acme-corp.org",
        "198.51.100.42",
    ):
        assert raw_sensitive not in preview_text

    assert "[REDACTED:PERSON]" in preview_text
    assert "[REDACTED:US_SSN]" in preview_text
    assert "[REDACTED:PHONE_NUMBER]" in preview_text
    assert "[REDACTED:EMAIL_ADDRESS]" in preview_text
    assert "[REDACTED:IP_ADDRESS]" in preview_text
    assert "[REDACTED:GITLEAKS_" in preview_text

