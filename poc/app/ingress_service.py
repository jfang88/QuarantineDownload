from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from fastapi import HTTPException, status

from .config import Settings
from .db import (
    Database,
    PkgArtifact,
    PkgDecision,
    PkgRecheckRun,
    PkgRequest,
    PkgScanRun,
    utcnow_iso,
)
from .fetcher import ControlledFetcher
from .oidc import Principal
from .scanners import (
    ScanOutcome,
    analyze_path_specific,
    detect_mime_type,
    inspect_archive_safety,
    run_clamav_scan,
    run_yara_scan,
)
from .storage import ObjectStore


class ArtifactIngressService:
    """Domain 1 Control Plane: Controlled Software, Binary, and AI/ML Model Ingress."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        store: ObjectStore,
        fetcher: ControlledFetcher,
    ) -> None:
        self.settings = settings
        self.db = db
        self.store = store
        self.fetcher = fetcher

    def _sim_state(self) -> dict[str, Any]:
        p = self.settings.simulation_state_path
        if p.exists():
            try:
                return json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def _next_request_id(self, session) -> str:
        count = session.query(PkgRequest).count()
        return f"REQ-{count + 1:04d}-{uuid.uuid4().hex[:4].upper()}"

    def submit_request(
        self,
        actor: Principal,
        *,
        source_url: str,
        declared_type: str,
        justification: str,
        target_use: str,
        risk_tier: str = "tier-3",
        expected_sha256: str | None = None,
        vendor_name: str | None = None,
        model_card: dict[str, Any] | None = None,
        external_case_ref: str | None = None,
        correlation_id: str | None = None,
    ) -> dict[str, Any]:
        with self.db.session() as s:
            if not actor.has_any_role("requestor", "svc_transfer"):
                self.db.record_audit(
                    s,
                    domain="artifact_ingress",
                    correlation_id=correlation_id or f"CORR-{uuid.uuid4().hex[:10]}",
                    entity_id="NEW",
                    action="SUBMIT_REQUEST",
                    outcome="DENIED",
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason="Actor lacks requestor role",
                )
                s.commit()
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Requires requestor role")

            if declared_type not in {"open_source", "proprietary_binary", "model"}:
                raise HTTPException(status_code=400, detail=f"Invalid declared_type: {declared_type}")

            req_id = self._next_request_id(s)
            corr = correlation_id or f"CORR-{uuid.uuid4().hex[:10]}"
            norm_sha = expected_sha256.strip().lower() if expected_sha256 else None
            req = PkgRequest(
                id=req_id,
                correlation_id=corr,
                requester_sub=actor.sub,
                requester_username=actor.username,
                source_url=source_url.strip(),
                declared_type=declared_type,
                expected_sha256=norm_sha,
                justification=justification.strip(),
                target_use=target_use.strip(),
                risk_tier=risk_tier,
                vendor_name=vendor_name,
                model_card_json=json.dumps(model_card) if model_card else None,
                external_case_ref=external_case_ref,
                state="REQUESTED",
            )
            s.add(req)
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=corr,
                entity_id=req_id,
                action="SUBMIT_REQUEST",
                outcome="ALLOWED",
                previous_state="DRAFT",
                new_state="REQUESTED",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=justification,
                details={
                    "source_url": source_url,
                    "declared_type": declared_type,
                    "expected_sha256": norm_sha,
                    "risk_tier": risk_tier,
                    "external_case_ref": external_case_ref,
                },
            )
            s.commit()
            return self.get_request_detail(req_id)

    def execute_fetch_and_analyze(self, request_id: str) -> dict[str, Any]:
        """Hardened worker pipeline: only runs when state == APPROVED_TO_FETCH."""
        with self.db.session() as s:
            req = s.query(PkgRequest).filter(PkgRequest.id == request_id).first()
            if not req:
                raise HTTPException(status_code=404, detail=f"Request not found: {request_id}")
            if req.state != "APPROVED_TO_FETCH":
                self.db.record_audit(
                    s,
                    domain="artifact_ingress",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="EXECUTE_FETCH",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub="urn:oidc:svc:fetcher",
                    actor_username="svc-fetcher",
                    actor_roles=("svc_fetcher",),
                    reason=f"Cannot trigger fetch in state '{req.state}' — requires APPROVED_TO_FETCH",
                )
                s.commit()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Fetch blocked: request is in state '{req.state}', not 'APPROVED_TO_FETCH'",
                )

            req.state = "FETCHING"
            req.updated_at = utcnow_iso()
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="DISPATCH_FETCH",
                outcome="ALLOWED",
                previous_state="APPROVED_TO_FETCH",
                new_state="FETCHING",
                actor_sub="urn:oidc:svc:fetcher",
                actor_username="svc-fetcher",
                actor_roles=("svc_fetcher",),
                reason="Controlled fetch worker started",
            )
            s.commit()

            fetch_res = self.fetcher.fetch(req.source_url)
            if not fetch_res.ok:
                req.state = "FETCH_FAILED"
                req.updated_at = utcnow_iso()
                self.db.record_audit(
                    s,
                    domain="artifact_ingress",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="FETCH_FAILED",
                    outcome="FAILED",
                    previous_state="FETCHING",
                    new_state="FETCH_FAILED",
                    actor_sub="urn:oidc:svc:fetcher",
                    actor_username="svc-fetcher",
                    actor_roles=("svc_fetcher",),
                    reason=fetch_res.failure_reason or "Controlled fetch failed",
                    details=fetch_res.acquisition_evidence,
                )
                s.commit()
                return self.get_request_detail(request_id)

            # Store exact acquired bytes in quarantine bucket
            parsed_name = Path(urlparse(req.source_url).path).name or "artifact.bin"
            q_key = f"{req.id}/{fetch_res.sha256}/{parsed_name}"
            stored = self.store.put_bytes(
                self.settings.quarantine_bucket,
                q_key,
                fetch_res.data,
                metadata={"request_id": req.id, "declared_type": req.declared_type},
            )

            art = PkgArtifact(
                id=f"ART-{uuid.uuid4().hex[:12]}",
                request_id=req.id,
                sha256=fetch_res.sha256,
                size_bytes=fetch_res.size_bytes,
                quarantine_key=q_key,
                quarantine_version_id=stored.version_id,
                acquisition_json=json.dumps(fetch_res.acquisition_evidence),
            )
            s.add(art)
            req.artifact_sha256 = fetch_res.sha256
            req.state = "ACQUIRED"
            req.updated_at = utcnow_iso()
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="ACQUIRED_IN_QUARANTINE",
                outcome="ALLOWED",
                previous_state="FETCHING",
                new_state="ACQUIRED",
                actor_sub="urn:oidc:svc:fetcher",
                actor_username="svc-fetcher",
                actor_roles=("svc_fetcher",),
                reason=f"Stored {fetch_res.size_bytes} bytes in quarantine ({stored.version_id})",
                details={"sha256": fetch_res.sha256, "quarantine_key": q_key, "version_id": stored.version_id},
            )
            s.commit()

        return self.run_static_analysis(request_id)

    def run_static_analysis(self, request_id: str) -> dict[str, Any]:
        with self.db.session() as s:
            req = s.query(PkgRequest).filter(PkgRequest.id == request_id).first()
            art = s.query(PkgArtifact).filter(PkgArtifact.request_id == request_id).first()
            if not req or not art:
                raise HTTPException(status_code=404, detail="Request or quarantined artifact missing")

            prev_state = req.state
            req.state = "ANALYSING"
            req.updated_at = utcnow_iso()
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="START_ANALYSIS",
                outcome="ALLOWED",
                previous_state=prev_state,
                new_state="ANALYSING",
                actor_sub="urn:oidc:svc:scanner",
                actor_username="svc-scanner",
                actor_roles=("svc_scanner",),
                reason="Running read-only static scanners against quarantined bytes",
            )
            # Clear prior scan runs if re-running after scanner outage recovery
            s.query(PkgScanRun).filter(PkgScanRun.request_id == req.id).delete()
            s.commit()

            raw_bytes = self.store.get_bytes(self.settings.quarantine_bucket, art.quarantine_key)
            filename = Path(art.quarantine_key).name
            sim = self._sim_state()

            outcomes: list[ScanOutcome] = []

            # 1. File magic / MIME inspection
            mime, file_ver = detect_mime_type(raw_bytes)
            art.detected_mime = mime
            outcomes.append(
                ScanOutcome(
                    scanner="file_type",
                    scanner_version=file_ver,
                    ruleset_version="libmagic-system",
                    verdict="PASS",
                    summary=f"Detected MIME type: {mime}",
                    raw_report={"mime_type": mime, "filename": filename},
                )
            )

            # 2. Expected SHA-256 verification
            if req.expected_sha256:
                matched = req.expected_sha256.lower() == art.sha256.lower()
                outcomes.append(
                    ScanOutcome(
                        scanner="checksum",
                        scanner_version="sha256-verifier-1.0",
                        ruleset_version="strict-match",
                        verdict="PASS" if matched else "FAIL",
                        summary=(
                            f"Expected SHA-256 matched ({art.sha256[:16]}...)"
                            if matched
                            else f"Checksum mismatch: expected {req.expected_sha256[:16]}... != actual {art.sha256[:16]}..."
                        ),
                        raw_report={"expected_sha256": req.expected_sha256, "actual_sha256": art.sha256},
                    )
                )
            else:
                outcomes.append(
                    ScanOutcome(
                        scanner="checksum",
                        scanner_version="sha256-verifier-1.0",
                        ruleset_version="capture-only",
                        verdict="PASS",
                        summary=f"Captured canonical SHA-256 ({art.sha256[:16]}...); no expected hash declared",
                        raw_report={"actual_sha256": art.sha256},
                    )
                )

            # 3. Archive safety (decompression bomb, encryption, Zip-Slip traversal, symlinks)
            outcomes.append(inspect_archive_safety(raw_bytes, filename))

            # 4. Real ClamAV scan
            clam_db = self.settings.config_dir / "clamav" / "poc-eicar.ndb"
            outcomes.append(
                run_clamav_scan(raw_bytes, clam_db, simulate_outage=bool(sim.get("clamav_outage", False)))
            )

            # 5. Real YARA scan (baseline rules + any enabled recheck `.yar` rules)
            yara_dirs = [
                self.settings.config_dir / "yara" / "baseline",
                self.settings.config_dir / "yara" / "recheck",
            ]
            if sim.get("recheck_yara_enabled"):
                # Also include runtime-enabled recall rule in data_dir if toggled via API
                yara_dirs.append(self.settings.data_dir / "active-recheck-yara")
            outcomes.append(run_yara_scan(raw_bytes, yara_dirs))

            # 6. Path-specific analysis (Path A OSS SBOM, Path B Vendor Evidence, Path C Model Guard)
            model_card = json.loads(req.model_card_json) if req.model_card_json else None
            path_outcome, path_evidence = analyze_path_specific(
                req.declared_type,
                filename,
                raw_bytes,
                art.sha256,
                vendor_name=req.vendor_name,
                model_card=model_card,
            )
            outcomes.append(path_outcome)
            art.path_evidence_json = json.dumps(path_evidence)

            scan_records_for_bundle: list[dict[str, Any]] = []
            for out in outcomes:
                rep_key = f"{req.id}/{out.scanner}-{uuid.uuid4().hex[:8]}.json"
                self.store.put_bytes(
                    self.settings.reports_bucket,
                    rep_key,
                    json.dumps(out.raw_report, indent=2, sort_keys=True).encode("utf-8"),
                )
                sr = PkgScanRun(
                    id=f"SCN-{uuid.uuid4().hex[:12]}",
                    request_id=req.id,
                    artifact_sha256=art.sha256,
                    scanner=out.scanner,
                    scanner_version=out.scanner_version,
                    ruleset_version=out.ruleset_version,
                    verdict=out.verdict,
                    summary=out.summary,
                    report_key=rep_key,
                )
                s.add(sr)
                scan_records_for_bundle.append(
                    {
                        "scanner": out.scanner,
                        "scanner_version": out.scanner_version,
                        "ruleset_version": out.ruleset_version,
                        "verdict": out.verdict,
                        "summary": out.summary,
                        "report_key": rep_key,
                    }
                )

            verdicts = [o.verdict for o in outcomes]
            if "FAIL" in verdicts:
                final_state = "ANALYSIS_FAILED"
                failing = [f"{o.scanner}: {o.summary}" for o in outcomes if o.verdict == "FAIL"]
                reason = "; ".join(failing)
            elif "INCONCLUSIVE" in verdicts or "UNAVAILABLE" in verdicts:
                final_state = "INCONCLUSIVE"
                inc = [f"{o.scanner}: {o.summary}" for o in outcomes if o.verdict in ("INCONCLUSIVE", "UNAVAILABLE")]
                reason = "; ".join(inc)
            else:
                # Passes -> enters COOLING (or PENDING_PROMOTION if demo_cooling_seconds == 0)
                if self.settings.demo_cooling_seconds <= 0:
                    final_state = "PENDING_PROMOTION"
                    req.cooling_until = utcnow_iso()
                    reason = "All mandatory static & path-specific controls passed; ready for promotion review"
                else:
                    final_state = "COOLING"
                    cool_end = datetime.now(timezone.utc) + timedelta(seconds=self.settings.demo_cooling_seconds)
                    req.cooling_until = cool_end.isoformat()
                    reason = f"All controls passed; entered {self.settings.demo_cooling_seconds}s cooling-off window"

            # Build immutable canonical JSON evidence bundle
            decisions = [
                {
                    "decision_type": d.decision_type,
                    "actor_sub": d.actor_sub,
                    "actor_username": d.actor_username,
                    "result": d.result,
                    "reason": d.reason,
                    "created_at": d.created_at,
                }
                for d in s.query(PkgDecision).filter(PkgDecision.request_id == req.id).all()
            ]
            bundle_core = {
                "bundle_version": "1.0",
                "domain": "artifact_ingress",
                "request_id": req.id,
                "artifact_sha256": art.sha256,
                "object_version_id": art.quarantine_version_id,
                "declared_type": req.declared_type,
                "detected_mime_type": mime,
                "acquisition": json.loads(art.acquisition_json),
                "scans": scan_records_for_bundle,
                "path_evidence": path_evidence,
                "approvals": decisions,
                "cooling_off": {
                    "duration_seconds": self.settings.demo_cooling_seconds,
                    "cooling_until": req.cooling_until,
                },
                "lifecycle_state_at_creation": final_state,
                "created_at": utcnow_iso(),
            }
            canonical_bytes = json.dumps(bundle_core, sort_keys=True, separators=(",", ":")).encode("utf-8")
            bundle_sha256 = hashlib.sha256(canonical_bytes).hexdigest()
            full_bundle = {**bundle_core, "bundle_sha256": bundle_sha256}
            bundle_key = f"{req.id}/evidence-bundle.json"
            self.store.put_bytes(
                self.settings.evidence_bucket,
                bundle_key,
                json.dumps(full_bundle, indent=2, sort_keys=True).encode("utf-8"),
            )

            req.evidence_bundle_id = bundle_key
            req.evidence_bundle_sha256 = bundle_sha256
            req.state = final_state
            req.updated_at = utcnow_iso()

            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="COMPLETE_ANALYSIS",
                outcome="ALLOWED" if final_state in ("COOLING", "PENDING_PROMOTION") else "FAILED",
                previous_state="ANALYSING",
                new_state=final_state,
                actor_sub="urn:oidc:svc:scanner",
                actor_username="svc-scanner",
                actor_roles=("svc_scanner",),
                reason=reason,
                details={"evidence_bundle_sha256": bundle_sha256, "verdicts": verdicts},
            )
            s.commit()
            return self.get_request_detail(request_id)

    def approve_fetch(self, actor: Principal, request_id: str, reason: str = "Approved for controlled intake") -> dict[str, Any]:
        with self.db.session() as s:
            req = s.query(PkgRequest).filter(PkgRequest.id == request_id).first()
            if not req:
                raise HTTPException(status_code=404, detail="Request not found")

            # Enforce RBAC: platform_admin is NOT an approver!
            if not actor.has_any_role("approver"):
                self.db.record_audit(
                    s,
                    domain="artifact_ingress",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="APPROVE_FETCH",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason="Denied: actor does not hold 'approver' role",
                )
                s.commit()
                raise HTTPException(status_code=403, detail="Requires 'approver' role")

            # Enforce Separation of Duties (POC-02): requestor cannot approve own request
            if actor.sub == req.requester_sub or actor.username == req.requester_username:
                self.db.record_audit(
                    s,
                    domain="artifact_ingress",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="APPROVE_FETCH",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason="Segregation-of-Duties violation: requestor cannot self-approve fetch",
                )
                s.commit()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Segregation of duties violation: requestor cannot approve their own request",
                )

            if req.state != "REQUESTED":
                raise HTTPException(status_code=409, detail=f"Cannot approve fetch from state '{req.state}'")

            dec = PkgDecision(
                id=f"DEC-{uuid.uuid4().hex[:12]}",
                request_id=req.id,
                decision_type="approve_fetch",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=",".join(actor.roles),
                result="APPROVED",
                reason=reason,
            )
            s.add(dec)
            req.state = "APPROVED_TO_FETCH"
            req.updated_at = utcnow_iso()
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="APPROVE_FETCH",
                outcome="ALLOWED",
                previous_state="REQUESTED",
                new_state="APPROVED_TO_FETCH",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=reason,
            )
            s.commit()

        # Automatically run controlled fetch & static analysis
        return self.execute_fetch_and_analyze(request_id)

    def reject_request(self, actor: Principal, request_id: str, reason: str) -> dict[str, Any]:
        with self.db.session() as s:
            req = s.query(PkgRequest).filter(PkgRequest.id == request_id).first()
            if not req:
                raise HTTPException(status_code=404, detail="Request not found")
            if not actor.has_any_role("approver", "security_analyst"):
                raise HTTPException(status_code=403, detail="Requires approver or security_analyst role")
            if actor.sub == req.requester_sub:
                raise HTTPException(status_code=403, detail="Requestor cannot adjudicate own request")

            prev = req.state
            target_state = "PROMOTION_REJECTED" if prev in ("COOLING", "PENDING_PROMOTION") else "REJECTED"
            req.state = target_state
            req.updated_at = utcnow_iso()
            s.add(
                PkgDecision(
                    id=f"DEC-{uuid.uuid4().hex[:12]}",
                    request_id=req.id,
                    decision_type="reject",
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=",".join(actor.roles),
                    result="REJECTED",
                    reason=reason,
                )
            )
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="REJECT_REQUEST",
                outcome="ALLOWED",
                previous_state=prev,
                new_state=target_state,
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=reason,
            )
            s.commit()
            return self.get_request_detail(request_id)

    def advance_cooling(self, actor: Principal, request_id: str, reason: str = "Demo cooling window completed") -> dict[str, Any]:
        with self.db.session() as s:
            req = s.query(PkgRequest).filter(PkgRequest.id == request_id).first()
            if not req:
                raise HTTPException(status_code=404, detail="Request not found")
            if not actor.has_any_role("platform_admin", "security_analyst", "approver"):
                raise HTTPException(status_code=403, detail="Insufficient role to advance cooling gate")
            if req.state != "COOLING":
                raise HTTPException(status_code=409, detail=f"Request is in state '{req.state}', not COOLING")
            req.cooling_until = utcnow_iso()
            req.state = "PENDING_PROMOTION"
            req.updated_at = utcnow_iso()
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="COMPLETE_COOLING",
                outcome="ALLOWED",
                previous_state="COOLING",
                new_state="PENDING_PROMOTION",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=reason,
            )
            s.commit()
            return self.get_request_detail(request_id)

    def grant_inconclusive_exception(
        self, actor: Principal, request_id: str, reason: str, ttl_hours: int = 24
    ) -> dict[str, Any]:
        """Analyst compensating-control exception for INCONCLUSIVE state (Use Case 9)."""
        with self.db.session() as s:
            req = s.query(PkgRequest).filter(PkgRequest.id == request_id).first()
            if not req:
                raise HTTPException(status_code=404, detail="Request not found")
            if not actor.has_any_role("security_analyst"):
                raise HTTPException(status_code=403, detail="Only security_analyst may grant an inconclusive exception")
            if req.state != "INCONCLUSIVE":
                raise HTTPException(status_code=409, detail=f"Request state is '{req.state}', not INCONCLUSIVE")

            req.state = "PENDING_PROMOTION"
            req.cooling_until = utcnow_iso()
            req.expires_at = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
            req.updated_at = utcnow_iso()
            s.add(
                PkgDecision(
                    id=f"DEC-{uuid.uuid4().hex[:12]}",
                    request_id=req.id,
                    decision_type="exception",
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=",".join(actor.roles),
                    result="EXCEPTION_GRANTED",
                    reason=f"{reason} (expires {req.expires_at})",
                )
            )
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="GRANT_INCONCLUSIVE_EXCEPTION",
                outcome="ALLOWED",
                previous_state="INCONCLUSIVE",
                new_state="PENDING_PROMOTION",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=reason,
                details={"expires_at": req.expires_at},
            )
            s.commit()
            return self.get_request_detail(request_id)

    def promote_artifact(self, actor: Principal, request_id: str, reason: str = "Evidence verified; approved for internal distribution") -> dict[str, Any]:
        with self.db.session() as s:
            req = s.query(PkgRequest).filter(PkgRequest.id == request_id).first()
            art = s.query(PkgArtifact).filter(PkgArtifact.request_id == request_id).first()
            if not req or not art:
                raise HTTPException(status_code=404, detail="Request or artifact not found")

            if not actor.has_any_role("approver", "security_analyst"):
                self.db.record_audit(
                    s,
                    domain="artifact_ingress",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="PROMOTE_ARTIFACT",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason="Actor lacks approver or security_analyst role",
                )
                s.commit()
                raise HTTPException(status_code=403, detail="Requires approver or security_analyst role")

            if actor.sub == req.requester_sub:
                self.db.record_audit(
                    s,
                    domain="artifact_ingress",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="PROMOTE_ARTIFACT",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason="Segregation-of-Duties violation: requestor cannot promote own request",
                )
                s.commit()
                raise HTTPException(status_code=403, detail="Requestor cannot promote their own artifact")

            # Auto-transition COOLING -> PENDING_PROMOTION if cooling window has naturally elapsed
            if req.state == "COOLING" and req.cooling_until:
                cool_dt = datetime.fromisoformat(req.cooling_until)
                if datetime.now(timezone.utc) >= cool_dt:
                    req.state = "PENDING_PROMOTION"

            if req.state != "PENDING_PROMOTION":
                self.db.record_audit(
                    s,
                    domain="artifact_ingress",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="PROMOTE_ARTIFACT",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason=f"Promotion blocked: current state is '{req.state}' (requires PENDING_PROMOTION)",
                )
                s.commit()
                raise HTTPException(
                    status_code=409,
                    detail=f"Promotion denied: artifact is in state '{req.state}' (must complete scans and cooling first)",
                )

            if not req.evidence_bundle_sha256:
                raise HTTPException(status_code=409, detail="Promotion denied: missing mandatory evidence bundle")

            # Verify no FAIL verdicts exist
            scans = s.query(PkgScanRun).filter(PkgScanRun.request_id == req.id).all()
            if not scans or any(sc.verdict == "FAIL" for sc in scans):
                raise HTTPException(status_code=409, detail="Promotion denied: failing or missing scan verdicts")

            filename = Path(art.quarantine_key).name
            approved_key = f"{art.sha256}/{filename}"
            promoted_meta = self.store.promote_copy(
                self.settings.quarantine_bucket,
                art.quarantine_key,
                self.settings.approved_bucket,
                approved_key,
                expected_sha256=art.sha256,
            )

            art.approved_key = approved_key
            art.approved_version_id = promoted_meta.version_id
            if not req.expires_at:
                req.expires_at = (datetime.now(timezone.utc) + timedelta(days=90)).isoformat()
            prev = req.state
            req.state = "APPROVED"
            req.updated_at = utcnow_iso()

            s.add(
                PkgDecision(
                    id=f"DEC-{uuid.uuid4().hex[:12]}",
                    request_id=req.id,
                    decision_type="promote",
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=",".join(actor.roles),
                    result="APPROVED",
                    reason=reason,
                )
            )
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="PROMOTE_ARTIFACT",
                outcome="ALLOWED",
                previous_state=prev,
                new_state="APPROVED",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=reason,
                details={
                    "sha256": art.sha256,
                    "approved_key": approved_key,
                    "approved_version_id": promoted_meta.version_id,
                    "expires_at": req.expires_at,
                },
            )
            s.commit()
            return self.get_request_detail(request_id)

    def download_approved_artifact(self, actor: Principal, sha256: str) -> tuple[bytes, str, str]:
        """Serve artifact ONLY when state == APPROVED, unexpired, AND live byte SHA-256 matches ledger."""
        norm_sha = sha256.lower()
        with self.db.session() as s:
            req = (
                s.query(PkgRequest)
                .filter(PkgRequest.artifact_sha256 == norm_sha)
                .order_by(PkgRequest.created_at.desc())
                .first()
            )
            if not req:
                raise HTTPException(status_code=404, detail="Artifact not found")
            art = s.query(PkgArtifact).filter(PkgArtifact.request_id == req.id).first()

            if req.state != "APPROVED" or not art or not art.approved_key:
                self.db.record_audit(
                    s,
                    domain="artifact_ingress",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="DOWNLOAD_ARTIFACT",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason=f"Download denied: artifact state is '{req.state}' (only APPROVED is consumable)",
                )
                s.commit()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Consumption blocked: artifact state is '{req.state}'",
                )

            if req.expires_at and datetime.now(timezone.utc) >= datetime.fromisoformat(req.expires_at):
                req.state = "EXPIRED"
                req.updated_at = utcnow_iso()
                self.db.record_audit(
                    s,
                    domain="artifact_ingress",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="DOWNLOAD_ARTIFACT",
                    outcome="DENIED",
                    previous_state="APPROVED",
                    new_state="EXPIRED",
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason="Artifact approval expired",
                )
                s.commit()
                raise HTTPException(status_code=403, detail="Artifact approval has expired")

            # Live storage-integrity hash recheck (fixes H2 remnant!)
            integrity_ok, live_sha = self.store.verify_live_sha256(
                self.settings.approved_bucket, art.approved_key, art.sha256
            )
            if not integrity_ok:
                req.state = "SUSPENDED"
                req.updated_at = utcnow_iso()
                self.db.record_audit(
                    s,
                    domain="artifact_ingress",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="STORAGE_INTEGRITY_ALERT",
                    outcome="FAILED",
                    previous_state="APPROVED",
                    new_state="SUSPENDED",
                    actor_sub="urn:oidc:svc:scanner",
                    actor_username="svc-scanner",
                    actor_roles=("svc_scanner",),
                    reason=f"Storage tampering/bit-rot detected! Approved bucket hash {live_sha} != ledger {art.sha256}",
                )
                s.commit()
                raise HTTPException(status_code=409, detail="Storage integrity check failed; artifact auto-suspended")

            payload = self.store.get_bytes(self.settings.approved_bucket, art.approved_key)
            filename = Path(art.approved_key).name
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="DOWNLOAD_ARTIFACT",
                outcome="ALLOWED",
                previous_state="APPROVED",
                new_state="APPROVED",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=f"Verified SHA-256 and served approved artifact ({len(payload)} bytes)",
                details={"sha256": art.sha256, "filename": filename},
            )
            s.commit()
            return payload, filename, art.sha256

    def run_inventory_recheck(self, actor: Principal, reason: str = "scheduled-stage-11b-recheck") -> dict[str, Any]:
        """Stage 11b post-approval re-evaluation: checks live storage hash, synthetic IOC feed, and updated YARA rules."""
        if not actor.has_any_role("security_analyst", "platform_admin", "svc_scanner"):
            raise HTTPException(status_code=403, detail="Requires security_analyst or platform_admin role")

        ioc_feed: dict[str, dict[str, str]] = {}
        feed_version = "ioc-feed-empty"
        if self.settings.ioc_feed_path.exists():
            raw_feed = json.loads(self.settings.ioc_feed_path.read_text(encoding="utf-8"))
            feed_version = raw_feed.get("feed_version", "ioc-feed-v1")
            for item in raw_feed.get("compromised_sha256", []):
                ioc_feed[item["sha256"].lower()] = item

        sim = self._sim_state()
        yara_dirs = [
            self.settings.config_dir / "yara" / "baseline",
            self.settings.config_dir / "yara" / "recheck",
        ]
        if sim.get("recheck_yara_enabled"):
            yara_dirs.append(self.settings.data_dir / "active-recheck-yara")

        summary = {
            "reason": reason,
            "checked": 0,
            "clean": 0,
            "suspended": [],
            "feed_version": feed_version,
        }

        with self.db.session() as s:
            approved_reqs = s.query(PkgRequest).filter(PkgRequest.state == "APPROVED").all()
            for req in approved_reqs:
                art = s.query(PkgArtifact).filter(PkgArtifact.request_id == req.id).first()
                if not art or not art.approved_key:
                    continue
                summary["checked"] += 1
                findings: list[str] = []

                # 1. Recompute live SHA-256 of stored bytes in approved bucket
                hash_ok, actual_sha = self.store.verify_live_sha256(
                    self.settings.approved_bucket, art.approved_key, art.sha256
                )
                if not hash_ok:
                    findings.append(f"Storage integrity mismatch: {actual_sha} != {art.sha256}")

                # 2. Check Synthetic Threat-Intelligence IOC feed
                if art.sha256.lower() in ioc_feed:
                    hit = ioc_feed[art.sha256.lower()]
                    findings.append(f"IOC Feed Match ({feed_version}): {hit['reason']} [severity={hit['severity']}]")

                # 3. Re-evaluate YARA rules against stored bytes
                raw_bytes = self.store.get_bytes(self.settings.approved_bucket, art.approved_key)
                yara_out = run_yara_scan(raw_bytes, yara_dirs)
                if yara_out.verdict == "FAIL":
                    findings.append(f"{yara_out.summary} ({yara_out.ruleset_version})")

                new_state = "SUSPENDED" if findings else "APPROVED"
                s.add(
                    PkgRecheckRun(
                        id=f"RCHK-{uuid.uuid4().hex[:12]}",
                        request_id=req.id,
                        artifact_sha256=art.sha256,
                        feed_or_rule_version=f"{feed_version}+{yara_out.ruleset_version}",
                        storage_hash_verified=hash_ok,
                        prior_state="APPROVED",
                        new_state=new_state,
                        findings_json=json.dumps(findings),
                    )
                )

                if findings:
                    req.state = "SUSPENDED"
                    req.updated_at = utcnow_iso()
                    summary["suspended"].append({"request_id": req.id, "sha256": art.sha256, "findings": findings})
                    self.db.record_audit(
                        s,
                        domain="artifact_ingress",
                        correlation_id=req.correlation_id,
                        entity_id=req.id,
                        action="AUTO_SUSPEND_ON_RECHECK",
                        outcome="ALLOWED",
                        previous_state="APPROVED",
                        new_state="SUSPENDED",
                        actor_sub=actor.sub,
                        actor_username=actor.username,
                        actor_roles=actor.roles,
                        reason="; ".join(findings),
                        details={"sha256": art.sha256, "findings": findings},
                    )
                else:
                    summary["clean"] += 1
            s.commit()

        return summary

    def suspend_artifact(self, actor: Principal, sha256: str, reason: str) -> dict[str, Any]:
        if not actor.has_any_role("security_analyst"):
            raise HTTPException(status_code=403, detail="Requires security_analyst role")
        with self.db.session() as s:
            req = s.query(PkgRequest).filter(PkgRequest.artifact_sha256 == sha256.lower()).first()
            if not req:
                raise HTTPException(status_code=404, detail="Artifact not found")
            if req.state != "APPROVED":
                raise HTTPException(status_code=409, detail=f"Cannot suspend from state '{req.state}'")
            req.state = "SUSPENDED"
            req.updated_at = utcnow_iso()
            s.add(
                PkgDecision(
                    id=f"DEC-{uuid.uuid4().hex[:12]}",
                    request_id=req.id,
                    decision_type="suspend",
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=",".join(actor.roles),
                    result="SUSPENDED",
                    reason=reason,
                )
            )
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="SUSPEND_ARTIFACT",
                outcome="ALLOWED",
                previous_state="APPROVED",
                new_state="SUSPENDED",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=reason,
            )
            s.commit()
            return self.get_request_detail(req.id)

    def recall_artifact(self, actor: Principal, sha256: str, reason: str) -> dict[str, Any]:
        if not actor.has_any_role("security_analyst"):
            raise HTTPException(status_code=403, detail="Requires security_analyst role")
        with self.db.session() as s:
            req = s.query(PkgRequest).filter(PkgRequest.artifact_sha256 == sha256.lower()).first()
            art = s.query(PkgArtifact).filter(PkgArtifact.sha256 == sha256.lower()).first()
            if not req or not art:
                raise HTTPException(status_code=404, detail="Artifact not found")
            if req.state not in ("SUSPENDED", "APPROVED"):
                raise HTTPException(status_code=409, detail=f"Cannot recall from state '{req.state}'")

            # Remove from consumer approved bucket while preserving forensic bytes in quarantine + evidence!
            if art.approved_key and self.store.exists(self.settings.approved_bucket, art.approved_key):
                self.store.delete_object(self.settings.approved_bucket, art.approved_key)

            prev = req.state
            req.state = "RECALLED"
            req.updated_at = utcnow_iso()
            s.add(
                PkgDecision(
                    id=f"DEC-{uuid.uuid4().hex[:12]}",
                    request_id=req.id,
                    decision_type="recall",
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=",".join(actor.roles),
                    result="RECALLED",
                    reason=reason,
                )
            )
            self.db.record_audit(
                s,
                domain="artifact_ingress",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="RECALL_ARTIFACT",
                outcome="ALLOWED",
                previous_state=prev,
                new_state="RECALLED",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=reason,
                details={
                    "sha256": art.sha256,
                    "consumer_access_revoked": True,
                    "forensic_quarantine_preserved": True,
                    "owner_notified": req.requester_username,
                },
            )
            s.commit()
            return self.get_request_detail(req.id)

    def list_requests(self) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = s.query(PkgRequest).order_by(PkgRequest.created_at.desc()).all()
            return [self._serialize_summary(r) for r in rows]

    def get_request_detail(self, request_id: str) -> dict[str, Any]:
        with self.db.session() as s:
            req = s.query(PkgRequest).filter(PkgRequest.id == request_id).first()
            if not req:
                raise HTTPException(status_code=404, detail=f"Request not found: {request_id}")
            art = s.query(PkgArtifact).filter(PkgArtifact.request_id == req.id).first()
            decisions = (
                s.query(PkgDecision)
                .filter(PkgDecision.request_id == req.id)
                .order_by(PkgDecision.created_at.asc())
                .all()
            )
            scans = (
                s.query(PkgScanRun)
                .filter(PkgScanRun.request_id == req.id)
                .order_by(PkgScanRun.created_at.asc())
                .all()
            )
            rechecks = (
                s.query(PkgRecheckRun)
                .filter(PkgRecheckRun.request_id == req.id)
                .order_by(PkgRecheckRun.created_at.desc())
                .all()
            )
            evidence_bundle = None
            if req.evidence_bundle_id and self.store.exists(self.settings.evidence_bucket, req.evidence_bundle_id):
                evidence_bundle = json.loads(
                    self.store.get_bytes(self.settings.evidence_bucket, req.evidence_bundle_id).decode("utf-8")
                )

            return {
                **self._serialize_summary(req),
                "artifact": (
                    {
                        "id": art.id,
                        "sha256": art.sha256,
                        "size_bytes": art.size_bytes,
                        "detected_mime": art.detected_mime,
                        "quarantine_key": art.quarantine_key,
                        "quarantine_version_id": art.quarantine_version_id,
                        "approved_key": art.approved_key,
                        "approved_version_id": art.approved_version_id,
                        "acquisition": json.loads(art.acquisition_json),
                        "path_evidence": json.loads(art.path_evidence_json) if art.path_evidence_json else None,
                    }
                    if art
                    else None
                ),
                "decisions": [
                    {
                        "id": d.id,
                        "decision_type": d.decision_type,
                        "actor_username": d.actor_username,
                        "actor_roles": d.actor_roles,
                        "result": d.result,
                        "reason": d.reason,
                        "created_at": d.created_at,
                    }
                    for d in decisions
                ],
                "scans": [
                    {
                        "id": sc.id,
                        "scanner": sc.scanner,
                        "scanner_version": sc.scanner_version,
                        "ruleset_version": sc.ruleset_version,
                        "verdict": sc.verdict,
                        "summary": sc.summary,
                        "report_key": sc.report_key,
                        "created_at": sc.created_at,
                    }
                    for sc in scans
                ],
                "rechecks": [
                    {
                        "id": rc.id,
                        "feed_or_rule_version": rc.feed_or_rule_version,
                        "storage_hash_verified": rc.storage_hash_verified,
                        "prior_state": rc.prior_state,
                        "new_state": rc.new_state,
                        "findings": json.loads(rc.findings_json),
                        "created_at": rc.created_at,
                    }
                    for rc in rechecks
                ],
                "evidence_bundle": evidence_bundle,
            }

    @staticmethod
    def _serialize_summary(req: PkgRequest) -> dict[str, Any]:
        return {
            "id": req.id,
            "correlation_id": req.correlation_id,
            "requester_sub": req.requester_sub,
            "requester_username": req.requester_username,
            "source_url": req.source_url,
            "declared_type": req.declared_type,
            "expected_sha256": req.expected_sha256,
            "justification": req.justification,
            "target_use": req.target_use,
            "risk_tier": req.risk_tier,
            "vendor_name": req.vendor_name,
            "external_case_ref": req.external_case_ref,
            "state": req.state,
            "artifact_sha256": req.artifact_sha256,
            "cooling_until": req.cooling_until,
            "expires_at": req.expires_at,
            "evidence_bundle_id": req.evidence_bundle_id,
            "evidence_bundle_sha256": req.evidence_bundle_sha256,
            "created_at": req.created_at,
            "updated_at": req.updated_at,
        }
