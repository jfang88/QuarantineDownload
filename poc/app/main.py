from __future__ import annotations

import hashlib
import json
import re
import subprocess
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Response, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field

from .config import Settings
from .db import AuditEvent, Database, RelObject, RelRequest
from .fetcher import ControlledFetcher
from .fixtures import ensure_fixtures
from .ingress_service import ArtifactIngressService
from .mock_endpoints import create_mock_endpoints_app
from .oidc import DEMO_IDENTITIES, OIDCProvider, Principal, make_auth_dependency
from .release_service import DataReleaseService
from .storage import ObjectStore


# --- Pydantic API Schemas (note: actor identity is NEVER accepted in request bodies!) ---
class TokenRequest(BaseModel):
    username: str


class CreateIngressRequest(BaseModel):
    source_url: str
    declared_type: str = Field(..., pattern="^(open_source|proprietary_binary|model)$")
    expected_sha256: str | None = None
    justification: str
    target_use: str
    risk_tier: str = "tier-3"
    vendor_name: str | None = None
    model_card: dict[str, Any] | None = None


class DecisionBody(BaseModel):
    reason: str = "Verified per policy"


class ExceptionBody(BaseModel):
    reason: str
    ttl_hours: int = 24


class CreateReleaseRequest(BaseModel):
    business_purpose: str
    source_scope: str
    destination_profile_id: str
    external_case_reference: str
    source_system: str = "order-service-prod"
    requested_time_window: str = "last-1h"
    risk_tier: str = "tier-2"
    preservation_hold: bool = False
    hold_reason_reference: str | None = None


class ApproveReleaseBody(BaseModel):
    approved_sha256: str
    destination_profile_id: str
    reason: str = "Verified final hash and destination binding"


class TransferBody(BaseModel):
    override_destination: str | None = None


class HoldBody(BaseModel):
    hold: bool
    reason_reference: str


class VendorReturnBody(BaseModel):
    fixture_filename: str
    attempt_direct_trust: bool = False


class SimulationUpdateBody(BaseModel):
    clamav_outage: bool | None = None
    recheck_yara_enabled: bool | None = None
    add_ioc_sha256: str | None = None
    clear_ioc_feed: bool = False
    tamper_release_object_id: str | None = None


class ResetDemoBody(BaseModel):
    confirm: str
    domain: str = "all"


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    settings = custom_settings or Settings()
    manifest = ensure_fixtures(settings.data_dir)

    db = Database(settings.database_url)
    store = ObjectStore(
        backend=settings.storage_backend,
        root_dir=settings.data_dir,
        buckets=settings.all_buckets,
        s3_endpoint_url=settings.s3_endpoint_url,
        s3_region=settings.s3_region,
        s3_access_key=settings.s3_access_key,
        s3_secret_key=settings.s3_secret_key,
        s3_object_lock_enabled=settings.s3_object_lock_enabled,
    )
    oidc = OIDCProvider(
        issuer=settings.oidc_issuer,
        audience=settings.oidc_audience,
        mode=settings.oidc_mode,
        jwks_url=settings.oidc_jwks_url,
    )
    get_principal = make_auth_dependency(oidc)

    # In `lite` mode, route mock source/prod/destination calls cleanly in-process; in `compose` mode, use real HTTP across Docker networks
    in_proc_client = None
    if settings.poc_mode == "lite":
        mock_subapp = create_mock_endpoints_app(settings)
        in_proc_client = TestClient(mock_subapp)
        base_mock_url = "http://source.poc.local:8081"
    else:
        base_mock_url = settings.mock_endpoints_url

    fetcher = ControlledFetcher(
        allowlist_cfg=settings.fetch_allowlist(),
        blocklist_cfg=settings.fetch_blocklist(),
        in_process_client=in_proc_client,
    )
    ingress_svc = ArtifactIngressService(settings=settings, db=db, store=store, fetcher=fetcher)
    release_svc = DataReleaseService(
        settings=settings,
        db=db,
        store=store,
        ingress_service=ingress_svc,
        mock_client=in_proc_client,
    )

    app = FastAPI(
        title="QuarantineDownload — Dual-Plane Controlled File Movement POC",
        version="1.1.0",
        description="Open-source reference MVP for Controlled Artifact Ingress (Domain 1) & Operational-Data Release (Domain 2)",
    )
    app.state.settings = settings
    app.state.db = db
    app.state.store = store
    app.state.oidc = oidc
    app.state.ingress = ingress_svc
    app.state.release = release_svc

    def _read_sim() -> dict[str, Any]:
        if settings.simulation_state_path.exists():
            return json.loads(settings.simulation_state_path.read_text(encoding="utf-8"))
        return {"clamav_outage": False, "recheck_yara_enabled": False}

    def _write_sim(data: dict[str, Any]) -> None:
        settings.simulation_state_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # Health & Tooling Status
    # ------------------------------------------------------------------
    @app.get("/health")
    def health() -> dict[str, Any]:
        from .scanners import get_dlp_tooling_status

        clam_v = subprocess.run(["clamscan", "--version"], capture_output=True, text=True).stdout.strip()
        yara_v = subprocess.run(["yara", "--version"], capture_output=True, text=True).stdout.strip()
        dlp_tools = get_dlp_tooling_status(
            gitleaks_enabled=settings.gitleaks_enabled,
            presidio_enabled=settings.presidio_enabled,
            presidio_analyzer_url=settings.presidio_analyzer_url,
        )
        return {
            "status": "ok",
            "poc_mode": settings.poc_mode,
            "storage_backend": settings.storage_backend,
            "s3_object_lock_enabled": settings.s3_object_lock_enabled,
            "mft_broker": "sftpgo" if settings.sftpgo_url else "builtin-inert-staging",
            "database_driver": settings.database_url.split(":", 1)[0],
            "scanners": {
                "clamav": clam_v,
                "yara": f"YARA {yara_v}",
                "gitleaks": dlp_tools["gitleaks"],
                "presidio": dlp_tools["presidio"],
            },
            "simulation": _read_sim(),
        }

    # ------------------------------------------------------------------
    # OIDC Identity Provider & Session Introspection
    # ------------------------------------------------------------------
    @app.get("/oidc/.well-known/openid-configuration")
    def oidc_discovery() -> dict[str, Any]:
        return oidc.discovery()

    @app.get("/oidc/jwks")
    def oidc_jwks() -> dict[str, Any]:
        return oidc.jwks()

    @app.post("/oidc/token")
    def issue_oidc_token(body: TokenRequest) -> dict[str, Any]:
        ident = DEMO_IDENTITIES.get(body.username)
        if not ident:
            raise HTTPException(status_code=404, detail=f"Unknown demo identity: {body.username}")
        if ident["is_service"]:
            raise HTTPException(status_code=403, detail="Service accounts cannot log in interactively")
        token = oidc.issue_token(body.username)
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": 3600,
            "identity": ident,
        }

    @app.get("/api/identities")
    def list_demo_identities() -> list[dict[str, Any]]:
        return [v for v in DEMO_IDENTITIES.values() if not v["is_service"]]

    @app.get("/api/me")
    def get_me(actor: Principal = Depends(get_principal)) -> dict[str, Any]:
        return {
            "sub": actor.sub,
            "username": actor.username,
            "roles": list(actor.roles),
            "issuer": actor.issuer,
            "auth_time": actor.auth_time,
        }

    # ------------------------------------------------------------------
    # Pre-built Deterministic Templates for Demo Scenarios
    # ------------------------------------------------------------------
    @app.get("/api/templates")
    def get_demo_templates() -> dict[str, Any]:
        m = ensure_fixtures(settings.data_dir)
        d1 = m["domain1"]
        return {
            "domain1": [
                {
                    "id": "good-oss",
                    "label": "UC-1: Good OSS Package (Happy Path)",
                    "source_url": f"{base_mock_url}/mock-source/{d1['good_package']['rel_path']}",
                    "declared_type": "open_source",
                    "expected_sha256": d1["good_package"]["sha256"],
                    "justification": "Add vetted @demo/quarantine-sample 1.0.0 tarball for internal build pipeline",
                    "target_use": "Internal CI build runner",
                    "risk_tier": "tier-3",
                },
                {
                    "id": "prop-binary",
                    "label": "UC-2: Proprietary Vendor Binary (Partial BOM)",
                    "source_url": f"{base_mock_url}/mock-source/{d1['proprietary_binary']['rel_path']}",
                    "declared_type": "proprietary_binary",
                    "expected_sha256": d1["proprietary_binary"]["sha256"],
                    "vendor_name": "Acme Telemetry Corp",
                    "justification": "Ingest Acme Sensor v2.4.1 with vendor-attested manifest",
                    "target_use": "Linux telemetry collector",
                    "risk_tier": "tier-2",
                },
                {
                    "id": "safe-model",
                    "label": "UC-3: Safe AI Model (.safetensors + ML-BOM)",
                    "source_url": f"{base_mock_url}/mock-source/{d1['model_safe']['rel_path']}",
                    "declared_type": "model",
                    "expected_sha256": d1["model_safe"]["sha256"],
                    "model_card": d1["model_safe"]["model_card"],
                    "justification": "Import pinned safetensors weights for internal evaluation",
                    "target_use": "Offline inference service",
                    "risk_tier": "tier-2",
                },
                {
                    "id": "bad-checksum",
                    "label": "UC-4: Integrity Mismatch (Wrong Expected SHA-256)",
                    "source_url": f"{base_mock_url}/mock-source/{d1['good_package']['rel_path']}",
                    "declared_type": "open_source",
                    "expected_sha256": "0" * 64,
                    "justification": "Simulate tampered upstream file or wrong manifest hash",
                    "target_use": "Negative test — must fail checksum gate",
                    "risk_tier": "tier-3",
                },
                {
                    "id": "eicar-malware",
                    "label": "UC-5: Malware Detection (Official EICAR Signature)",
                    "source_url": f"{base_mock_url}/mock-source/{d1['eicar_test']['rel_path']}",
                    "declared_type": "proprietary_binary",
                    "expected_sha256": d1["eicar_test"]["sha256"],
                    "justification": "Verify ClamAV blocks standard EICAR test payload in quarantine",
                    "target_use": "Negative test — ClamAV gate",
                    "risk_tier": "tier-1",
                },
                {
                    "id": "unsafe-pickle",
                    "label": "UC-6: Unsafe AI Model (.pkl Deserialization Block)",
                    "source_url": f"{base_mock_url}/mock-source/{d1['model_unsafe_pickle']['rel_path']}",
                    "declared_type": "model",
                    "expected_sha256": d1["model_unsafe_pickle"]["sha256"],
                    "justification": "Verify Path C default-denies Python pickle weights",
                    "target_use": "Negative test — pickle policy",
                    "risk_tier": "tier-1",
                },
                {
                    "id": "ssrf-metadata",
                    "label": "UC-7a: SSRF Cloud Metadata Block (169.254.169.254)",
                    "source_url": "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
                    "declared_type": "proprietary_binary",
                    "expected_sha256": None,
                    "justification": "Verify controlled fetcher blocks link-local metadata IP",
                    "target_use": "Negative test — SSRF CIDR block",
                    "risk_tier": "tier-1",
                },
                {
                    "id": "ssrf-redirect",
                    "label": "UC-7b: SSRF Redirect Revalidation Block",
                    "source_url": f"{base_mock_url}/mock-source/redirect-ssrf-metadata",
                    "declared_type": "open_source",
                    "expected_sha256": None,
                    "justification": "Verify allowlisted host redirecting to 169.254.169.254 is blocked on hop 1",
                    "target_use": "Negative test — redirect SSRF",
                    "risk_tier": "tier-2",
                },
                {
                    "id": "zip-slip",
                    "label": "Bonus: Zip-Slip Archive Traversal Block (../)",
                    "source_url": f"{base_mock_url}/mock-source/{d1['zip_slip_archive']['rel_path']}",
                    "declared_type": "open_source",
                    "expected_sha256": d1["zip_slip_archive"]["sha256"],
                    "justification": "Verify archive guard blocks ../../etc/cron.d/pwn path traversal",
                    "target_use": "Negative test — Zip-Slip guard",
                    "risk_tier": "tier-1",
                },
            ],
            "domain2": [
                {
                    "id": "dr-clean-oa",
                    "label": "Scenario A: Clean Prod Logs -> Internal OA Support",
                    "business_purpose": "Investigate order-service retry spike with internal OA team",
                    "source_scope": "app-clean.log",
                    "destination_profile_id": "oa-support",
                    "external_case_reference": "INC-2026-1001",
                    "preservation_hold": False,
                },
                {
                    "id": "dr-sensitive-vendor",
                    "label": "Scenario B: Sensitive Logs (DLP Redaction) -> Vendor A",
                    "business_purpose": "Share sanitized debug trace with Vendor A support engineering",
                    "source_scope": "app-sensitive.log",
                    "destination_profile_id": "vendor-a-support",
                    "external_case_reference": "CASE-DEMO-001",
                    "preservation_hold": False,
                },
                {
                    "id": "dr-inert-script",
                    "label": "Scenario E: PowerShell Script -> Test Lab (Transfer != Execute)",
                    "business_purpose": "Stage diagnostic script in lower-trust test lab without execution",
                    "source_scope": "disable-firewall.ps1",
                    "destination_profile_id": "test-lab",
                    "external_case_reference": "CHG-STAGING-042",
                    "preservation_hold": False,
                },
                {
                    "id": "dr-encrypted-zip",
                    "label": "Scenario F: Encrypted Archive -> Fail-Closed INCONCLUSIVE",
                    "business_purpose": "Test uninspectable password-protected archive handling",
                    "source_scope": "encrypted-bundle.zip",
                    "destination_profile_id": "vendor-a-support",
                    "external_case_reference": "CASE-DEMO-009",
                    "preservation_hold": False,
                },
                {
                    "id": "dr-legal-hold",
                    "label": "Scenario I: Incident Evidence w/ Preservation Hold",
                    "business_purpose": "Preserve original auth anomaly log under hold while releasing copy to OA",
                    "source_scope": "incident-evidence.log",
                    "destination_profile_id": "oa-support",
                    "external_case_reference": "SEC-INC-880",
                    "preservation_hold": True,
                    "hold_reason_reference": "LEGAL-HOLD-SEC-880",
                },
            ],
            "fixtures_manifest": manifest,
        }

    # ------------------------------------------------------------------
    # Domain 1 API: Controlled Artifact Ingress
    # ------------------------------------------------------------------
    @app.get("/requests")
    def list_ingress_requests(_actor: Principal = Depends(get_principal)) -> list[dict[str, Any]]:
        return ingress_svc.list_requests()

    def _sanitize_upload_filename(raw_name: str | None) -> str:
        base = Path(raw_name or "uploaded-file.bin").name
        cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")
        return (cleaned or "uploaded-file.bin")[:120]

    async def _read_bounded_upload(upload: UploadFile) -> bytes:
        max_bytes = int(settings.fetch_allowlist().get("max_download_bytes", 52_428_800))
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = await upload.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise HTTPException(status_code=413, detail=f"Uploaded file exceeds limit ({max_bytes} bytes)")
            chunks.append(chunk)
        if total == 0:
            raise HTTPException(status_code=400, detail="Uploaded file is empty")
        return b"".join(chunks)

    @app.post("/requests", status_code=201)
    def submit_ingress_request(
        body: CreateIngressRequest,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return ingress_svc.submit_request(
            actor,
            source_url=body.source_url,
            declared_type=body.declared_type,
            expected_sha256=body.expected_sha256,
            justification=body.justification,
            target_use=body.target_use,
            risk_tier=body.risk_tier,
            vendor_name=body.vendor_name,
            model_card=body.model_card,
        )

    @app.post("/requests/upload", status_code=201)
    async def upload_and_submit_ingress_request(
        file: UploadFile = File(...),
        declared_type: str = Form("open_source"),
        expected_sha256: str | None = Form(None),
        auto_match_sha256: bool = Form(True),
        justification: str = Form("Browser-uploaded artifact for quarantine inspection"),
        target_use: str = Form("Interactive browser upload demonstration"),
        risk_tier: str = Form("tier-3"),
        vendor_name: str | None = Form(None),
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        raw_bytes = await _read_bounded_upload(file)
        safe_name = _sanitize_upload_filename(file.filename)
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        upload_id = uuid.uuid4().hex[:10]

        stage_dir = settings.data_dir / "fixtures" / "mock-source" / "browser-uploads" / upload_id
        stage_dir.mkdir(parents=True, exist_ok=True)
        (stage_dir / safe_name).write_bytes(raw_bytes)
        staged_url = f"{base_mock_url}/mock-source/browser-uploads/{upload_id}/{safe_name}"

        effective_expected = (
            expected_sha256.strip().lower()
            if (expected_sha256 and expected_sha256.strip())
            else (actual_sha if auto_match_sha256 else None)
        )

        # Auto-attach a valid model card if user uploads a .safetensors model
        model_card = None
        if declared_type == "model" and safe_name.lower().endswith(".safetensors"):
            model_card = {
                "model_name": safe_name,
                "source_namespace": "browser-upload/local",
                "requested_reference": "2222222222222222222222222222222222222222",
                "resolved_revision": "2222222222222222222222222222222222222222",
                "format": "safetensors",
                "license": "demo-uploaded",
            }

        created = ingress_svc.submit_request(
            actor,
            source_url=staged_url,
            declared_type=declared_type,
            expected_sha256=effective_expected,
            justification=justification,
            target_use=target_use,
            risk_tier=risk_tier,
            vendor_name=vendor_name,
            model_card=model_card,
        )
        with db.session() as s:
            db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=created["correlation_id"],
                entity_id=created["id"],
                action="STAGE_BROWSER_UPLOAD",
                outcome="ALLOWED",
                previous_state="REQUESTED",
                new_state="REQUESTED",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=f"Staged browser-uploaded file '{safe_name}' ({len(raw_bytes)} bytes, sha256={actual_sha[:16]}...) for controlled intake",
                details={"filename": safe_name, "size_bytes": len(raw_bytes), "uploaded_sha256": actual_sha},
            )
            s.commit()
        return {**created, "uploaded_filename": safe_name, "uploaded_size_bytes": len(raw_bytes), "uploaded_sha256": actual_sha}

    @app.get("/requests/{request_id}")
    def get_ingress_request(request_id: str, _actor: Principal = Depends(get_principal)) -> dict[str, Any]:
        return ingress_svc.get_request_detail(request_id)

    @app.post("/requests/{request_id}/approve-fetch")
    def approve_ingress_fetch(
        request_id: str,
        body: DecisionBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return ingress_svc.approve_fetch(actor, request_id, reason=body.reason)

    @app.post("/requests/{request_id}/execute-fetch")
    def manual_execute_fetch(request_id: str, _actor: Principal = Depends(get_principal)) -> dict[str, Any]:
        return ingress_svc.execute_fetch_and_analyze(request_id)

    @app.post("/requests/{request_id}/reject")
    def reject_ingress_request(
        request_id: str,
        body: DecisionBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return ingress_svc.reject_request(actor, request_id, reason=body.reason)

    @app.post("/requests/{request_id}/advance-cooling")
    def advance_ingress_cooling(
        request_id: str,
        body: DecisionBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return ingress_svc.advance_cooling(actor, request_id, reason=body.reason)

    @app.post("/requests/{request_id}/grant-exception")
    def grant_ingress_exception(
        request_id: str,
        body: ExceptionBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return ingress_svc.grant_inconclusive_exception(
            actor, request_id, reason=body.reason, ttl_hours=body.ttl_hours
        )

    @app.post("/requests/{request_id}/rerun-analysis")
    def rerun_ingress_analysis(request_id: str, actor: Principal = Depends(get_principal)) -> dict[str, Any]:
        if not actor.has_any_role("security_analyst", "platform_admin", "approver"):
            raise HTTPException(status_code=403, detail="Requires analyst, approver, or admin role")
        return ingress_svc.run_static_analysis(request_id)

    @app.post("/requests/{request_id}/promote")
    def promote_ingress_artifact(
        request_id: str,
        body: DecisionBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return ingress_svc.promote_artifact(actor, request_id, reason=body.reason)

    @app.post("/artifacts/{sha256}/suspend")
    def suspend_artifact(
        sha256: str,
        body: DecisionBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return ingress_svc.suspend_artifact(actor, sha256, reason=body.reason)

    @app.post("/artifacts/{sha256}/recall")
    def recall_artifact(
        sha256: str,
        body: DecisionBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return ingress_svc.recall_artifact(actor, sha256, reason=body.reason)

    @app.get("/artifacts/{sha256}/download")
    def download_artifact(sha256: str, actor: Principal = Depends(get_principal)) -> Response:
        payload, filename, verified_sha = ingress_svc.download_approved_artifact(actor, sha256)
        return Response(
            content=payload,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "X-Verified-SHA256": verified_sha,
            },
        )

    @app.post("/recheck/run")
    def run_recheck(
        body: DecisionBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return ingress_svc.run_inventory_recheck(actor, reason=body.reason)

    @app.get("/requests/{request_id}/export")
    def export_ingress_evidence(request_id: str, actor: Principal = Depends(get_principal)) -> dict[str, Any]:
        if not actor.has_any_role("auditor", "security_analyst", "platform_admin", "approver", "requestor"):
            raise HTTPException(status_code=403, detail="Unauthorized")
        detail = ingress_svc.get_request_detail(request_id)
        with db.session() as s:
            events = (
                s.query(AuditEvent)
                .filter(AuditEvent.entity_id == request_id)
                .order_by(AuditEvent.id.asc())
                .all()
            )
            audit_list = [
                {
                    "event_id": e.event_id,
                    "action": e.action,
                    "outcome": e.outcome,
                    "previous_state": e.previous_state,
                    "new_state": e.new_state,
                    "actor_username": e.actor_username,
                    "reason": e.reason,
                    "created_at": e.created_at,
                }
                for e in events
            ]
        return {
            "request": {k: v for k, v in detail.items() if k not in ("decisions", "scans", "evidence_bundle")},
            "approvals": detail["decisions"],
            "acquisition": detail["artifact"]["acquisition"] if detail["artifact"] else None,
            "scan_summary": detail["scans"],
            "evidence_bundle": detail["evidence_bundle"],
            "evidence_bundle_sha256": detail["evidence_bundle_sha256"],
            "audit_events": audit_list,
        }

    # ------------------------------------------------------------------
    # Domain 2 API: Controlled Operational-Data Release
    # ------------------------------------------------------------------
    @app.get("/release/profiles")
    def list_release_profiles(_actor: Principal = Depends(get_principal)) -> list[dict[str, Any]]:
        return release_svc.list_destination_profiles()

    @app.get("/release/requests")
    def list_release_requests(_actor: Principal = Depends(get_principal)) -> list[dict[str, Any]]:
        return release_svc.list_requests()

    @app.post("/release/requests", status_code=201)
    def create_release_request(
        body: CreateReleaseRequest,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return release_svc.submit_release_request(
            actor,
            business_purpose=body.business_purpose,
            source_scope=body.source_scope,
            destination_profile_id=body.destination_profile_id,
            external_case_reference=body.external_case_reference,
            source_system=body.source_system,
            requested_time_window=body.requested_time_window,
            risk_tier=body.risk_tier,
            preservation_hold=body.preservation_hold,
            hold_reason_reference=body.hold_reason_reference,
        )

    @app.post("/release/requests/upload", status_code=201)
    async def upload_and_create_release_request(
        file: UploadFile = File(...),
        destination_profile_id: str = Form("vendor-a-support"),
        external_case_reference: str = Form("CASE-UPLOAD-001"),
        business_purpose: str = Form("Inspect, redact, and release browser-uploaded operational file"),
        preservation_hold: bool = Form(False),
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        raw_bytes = await _read_bounded_upload(file)
        safe_name = _sanitize_upload_filename(file.filename)
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        upload_id = uuid.uuid4().hex[:8]
        scoped_rel = f"browser-uploads/{upload_id}-{safe_name}"

        prod_upload_dir = settings.data_dir / "fixtures" / "mock-production" / "browser-uploads"
        prod_upload_dir.mkdir(parents=True, exist_ok=True)
        (prod_upload_dir / f"{upload_id}-{safe_name}").write_bytes(raw_bytes)

        created = release_svc.submit_release_request(
            actor,
            business_purpose=business_purpose,
            source_scope=scoped_rel,
            destination_profile_id=destination_profile_id,
            external_case_reference=external_case_reference,
            source_system="browser-upload-source",
            preservation_hold=preservation_hold,
            hold_reason_reference=f"HOLD-{external_case_reference}" if preservation_hold else None,
        )
        with db.session() as s:
            db.record_audit(
                s,
                domain="data_release",
                correlation_id=created["correlation_id"],
                entity_id=created["id"],
                action="STAGE_BROWSER_RELEASE_UPLOAD",
                outcome="ALLOWED",
                previous_state="REQUESTED",
                new_state="REQUESTED",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=f"Staged browser-uploaded file '{safe_name}' ({len(raw_bytes)} bytes, sha256={actual_sha[:16]}...) in mock-production scope",
                details={"filename": safe_name, "source_scope": scoped_rel, "uploaded_sha256": actual_sha},
            )
            s.commit()
        return {**created, "uploaded_filename": safe_name, "uploaded_size_bytes": len(raw_bytes), "uploaded_sha256": actual_sha}

    @app.get("/release/objects/{object_id}/preview")
    def preview_sanitized_release_object(
        object_id: str,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """Return a safe text preview ONLY for clean/redacted release candidates (never raw unredacted secrets!)."""
        if not actor.has_any_role("auditor", "security_analyst", "approver", "requestor", "source_owner", "platform_admin"):
            raise HTTPException(status_code=403, detail="Unauthorized")
        with db.session() as s:
            obj = s.query(RelObject).filter(RelObject.id == object_id).first()
            if not obj:
                raise HTTPException(status_code=404, detail="Release object not found")
            req = s.query(RelRequest).filter(RelRequest.id == obj.request_id).first()
            if obj.purged:
                return {"object_id": obj.id, "purged": True, "preview_text": "[Staging bytes have been purged; audit metadata retained.]"}

            is_safe_to_preview = (
                obj.candidate_type == "redacted"
                or (
                    req is not None
                    and req.current_candidate_id == obj.id
                    and req.state in {"READY_FOR_RELEASE", "APPROVED_FOR_RELEASE", "RECEIPT_CONFIRMED"}
                )
            )
            if not is_safe_to_preview:
                raise HTTPException(
                    status_code=403,
                    detail="Preview blocked: unredacted originals with DLP/secret findings cannot be viewed directly; create a redacted derivative first.",
                )

            raw = store.get_bytes(obj.bucket, obj.object_store_key)
            text = raw[:8192].decode("utf-8", errors="replace")
            return {
                "object_id": obj.id,
                "candidate_type": obj.candidate_type,
                "sha256": obj.sha256,
                "size_bytes": obj.size_bytes,
                "purged": False,
                "preview_text": text,
            }

    @app.get("/release/requests/{request_id}")
    def get_release_request(request_id: str, _actor: Principal = Depends(get_principal)) -> dict[str, Any]:
        return release_svc.get_request_detail(request_id)

    @app.post("/release/requests/{request_id}/approve-collect")
    def approve_release_collection(
        request_id: str,
        body: DecisionBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return release_svc.approve_collection(actor, request_id, reason=body.reason)

    @app.post("/release/requests/{request_id}/redact")
    def redact_release_candidate(request_id: str, actor: Principal = Depends(get_principal)) -> dict[str, Any]:
        return release_svc.redact_candidate(actor, request_id)

    @app.post("/release/requests/{request_id}/approve-release")
    def approve_final_release(
        request_id: str,
        body: ApproveReleaseBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return release_svc.approve_release(
            actor,
            request_id,
            approved_sha256=body.approved_sha256,
            destination_profile_id=body.destination_profile_id,
            reason=body.reason,
        )

    @app.post("/release/requests/{request_id}/transfer")
    def transfer_approved_release(
        request_id: str,
        body: TransferBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return release_svc.execute_transfer(
            actor, request_id, override_destination=body.override_destination
        )

    @app.post("/release/objects/{object_id}/hold")
    def update_preservation_hold(
        object_id: str,
        body: HoldBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return release_svc.set_preservation_hold(
            actor, object_id, hold=body.hold, reason_reference=body.reason_reference
        )

    @app.post("/release/requests/{request_id}/purge")
    def purge_release_staging(request_id: str, actor: Principal = Depends(get_principal)) -> dict[str, Any]:
        return release_svc.purge_staging(actor, request_id)

    @app.post("/release/requests/{request_id}/vendor-return")
    def handle_vendor_return(
        request_id: str,
        body: VendorReturnBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        return release_svc.process_vendor_return(
            actor,
            outbound_request_id=request_id,
            fixture_filename=body.fixture_filename,
            attempt_direct_trust=body.attempt_direct_trust,
        )

    # ------------------------------------------------------------------
    # Shared Audit Trail & Simulation / Admin Controls
    # ------------------------------------------------------------------
    @app.get("/audit")
    def query_audit_events(
        domain: str | None = Query(default=None),
        entity_id: str | None = Query(default=None),
        limit: int = Query(default=100, le=500),
        actor: Principal = Depends(get_principal),
    ) -> list[dict[str, Any]]:
        if not actor.has_any_role("auditor", "security_analyst", "platform_admin", "approver", "requestor", "source_owner"):
            raise HTTPException(status_code=403, detail="Unauthorized")
        with db.session() as s:
            q = s.query(AuditEvent)
            if domain:
                q = q.filter(AuditEvent.domain == domain)
            if entity_id:
                q = q.filter(AuditEvent.entity_id == entity_id)
            rows = q.order_by(AuditEvent.id.desc()).limit(limit).all()
            return [
                {
                    "event_id": r.event_id,
                    "domain": r.domain,
                    "correlation_id": r.correlation_id,
                    "entity_id": r.entity_id,
                    "action": r.action,
                    "outcome": r.outcome,
                    "previous_state": r.previous_state,
                    "new_state": r.new_state,
                    "actor_sub": r.actor_sub,
                    "actor_username": r.actor_username,
                    "actor_roles": r.actor_roles,
                    "reason": r.reason,
                    "details": json.loads(r.details_json),
                    "created_at": r.created_at,
                }
                for r in rows
            ]

    @app.get("/admin/simulation")
    def get_simulation_state(_actor: Principal = Depends(get_principal)) -> dict[str, Any]:
        sim = _read_sim()
        ioc = {"feed_version": "ioc-feed-empty", "compromised_sha256": []}
        if settings.ioc_feed_path.exists():
            ioc = json.loads(settings.ioc_feed_path.read_text(encoding="utf-8"))
        return {**sim, "ioc_feed": ioc}

    @app.post("/admin/simulation")
    def update_simulation_state(
        body: SimulationUpdateBody,
        actor: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        if not actor.has_any_role("platform_admin", "security_analyst"):
            raise HTTPException(status_code=403, detail="Requires platform_admin or security_analyst role")
        sim = _read_sim()
        if body.clamav_outage is not None:
            sim["clamav_outage"] = body.clamav_outage

        if body.recheck_yara_enabled is not None:
            sim["recheck_yara_enabled"] = body.recheck_yara_enabled
            active_dir = settings.data_dir / "active-recheck-yara"
            active_dir.mkdir(parents=True, exist_ok=True)
            rule_target = active_dir / "poc-recall-simulation.yar"
            disabled_src = settings.config_dir / "yara" / "recheck" / "poc-recall-simulation.yar.disabled"
            if body.recheck_yara_enabled and disabled_src.exists():
                rule_target.write_bytes(disabled_src.read_bytes())
            elif not body.recheck_yara_enabled and rule_target.exists():
                rule_target.unlink()

        if body.clear_ioc_feed and settings.ioc_feed_path.exists():
            settings.ioc_feed_path.unlink()

        if body.add_ioc_sha256:
            feed = {"feed_version": "ioc-feed-2026-11-sim", "updated_at": datetime.now(timezone.utc).isoformat(), "compromised_sha256": []}
            if settings.ioc_feed_path.exists():
                feed = json.loads(settings.ioc_feed_path.read_text(encoding="utf-8"))
            sha = body.add_ioc_sha256.strip().lower()
            if not any(x["sha256"] == sha for x in feed["compromised_sha256"]):
                feed["compromised_sha256"].append(
                    {
                        "sha256": sha,
                        "reason": "Synthetic post-approval supply-chain compromise indicator (POC simulation)",
                        "severity": "critical",
                    }
                )
            feed["feed_version"] = f"ioc-feed-{len(feed['compromised_sha256'])}"
            settings.ioc_feed_path.write_text(json.dumps(feed, indent=2), encoding="utf-8")

        if body.tamper_release_object_id:
            # Negative test helper for Scenario D (AC-DR-10: Hash substitution blocked before transfer)
            from .db import RelObject

            with db.session() as s:
                obj = s.query(RelObject).filter(RelObject.id == body.tamper_release_object_id).first()
                if not obj:
                    raise HTTPException(status_code=404, detail="Release object not found")
                orig = store.get_bytes(obj.bucket, obj.object_store_key)
                store.put_bytes(obj.bucket, obj.object_store_key, orig + b"\n# TAMPERED-UNAPPROVED-BYTES\n")

        _write_sim(sim)
        return get_simulation_state(actor)

    @app.post("/admin/demo/reset")
    def reset_demo(body: ResetDemoBody, actor: Principal = Depends(get_principal)) -> dict[str, Any]:
        if not actor.has_any_role("platform_admin"):
            raise HTTPException(status_code=403, detail="Requires platform_admin role")
        if body.confirm != "RESET-DEMO":
            raise HTTPException(status_code=400, detail="Confirmation string must equal 'RESET-DEMO'")

        db.reset_domain(body.domain)
        if body.domain == "all":
            store.reset_buckets()
            if settings.ioc_feed_path.exists():
                settings.ioc_feed_path.unlink()
            _write_sim({"clamav_outage": False, "recheck_yara_enabled": False})
            active_yara = settings.data_dir / "active-recheck-yara" / "poc-recall-simulation.yar"
            if active_yara.exists():
                active_yara.unlink()
        elif body.domain == "data_release":
            store.reset_buckets(
                [
                    settings.release_quarantine_bucket,
                    settings.approved_release_bucket,
                    settings.inbound_return_bucket,
                ]
            )
        elif body.domain == "artifact_ingress":
            store.reset_buckets(
                [
                    settings.quarantine_bucket,
                    settings.approved_bucket,
                    settings.evidence_bucket,
                    settings.reports_bucket,
                ]
            )

        ensure_fixtures(settings.data_dir)
        return {"status": "reset_complete", "domain": body.domain}

    # ------------------------------------------------------------------
    # Serve Web Portal UI
    # ------------------------------------------------------------------
    static_dir = Path(__file__).resolve().parent / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/", include_in_schema=False)
    def serve_portal_ui() -> FileResponse:
        return FileResponse(str(static_dir / "index.html"))

    return app


app = create_app()
