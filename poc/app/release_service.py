from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi import HTTPException, status

from .config import Settings
from .db import (
    Database,
    RelApproval,
    RelCollectionEvent,
    RelFinding,
    RelInboundReturn,
    RelObject,
    RelPreservationEvent,
    RelRequest,
    RelTransferEvent,
    utcnow_iso,
)
from .ingress_service import ArtifactIngressService
from .mft_sftpgo import SFTPGoBroker
from .oidc import Principal
from .scanners import (
    detect_mime_type,
    redact_sensitive_bytes,
    run_clamav_scan,
    scan_dlp_and_secrets,
)
from .storage import ObjectStore

CHANGE_CAPABLE_EXTENSIONS = {".ps1", ".sh", ".bat", ".cmd", ".tf", ".sql", ".reg", ".exe", ".dll", ".bin", ".msi"}


class DataReleaseService:
    """Domain 2 Control Plane: Controlled Operational-Data Release & Cross-Domain Transfer."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        store: ObjectStore,
        ingress_service: ArtifactIngressService,
        mock_client: httpx.Client | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.store = store
        self.ingress_service = ingress_service
        self._mock_client = mock_client
        self.sftpgo_broker = (
            SFTPGoBroker(
                base_url=settings.sftpgo_url,
                admin_user=settings.sftpgo_admin_user,
                admin_password=settings.sftpgo_admin_password,
                profile_password=settings.sftpgo_profile_password,
                sftp_host=settings.sftpgo_sftp_host,
            )
            if settings.sftpgo_url
            else None
        )

    def _http_client(self) -> tuple[httpx.Client, bool]:
        if self._mock_client is not None:
            return self._mock_client, False
        return httpx.Client(base_url=self.settings.mock_endpoints_url, timeout=15.0), True

    def _next_id(self, session) -> str:
        count = session.query(RelRequest).count()
        return f"REL-{count + 1:04d}-{uuid.uuid4().hex[:4].upper()}"

    def list_destination_profiles(self) -> list[dict[str, Any]]:
        profiles = self.settings.release_policy().get("destination_profiles", {})
        return list(profiles.values())

    def submit_release_request(
        self,
        actor: Principal,
        *,
        business_purpose: str,
        source_scope: str,
        destination_profile_id: str,
        external_case_reference: str,
        source_system: str = "order-service-prod",
        requested_time_window: str = "last-1h",
        risk_tier: str = "tier-2",
        preservation_hold: bool = False,
        hold_reason_reference: str | None = None,
    ) -> dict[str, Any]:
        with self.db.session() as s:
            if not actor.has_any_role("requestor"):
                raise HTTPException(status_code=403, detail="Requires requestor role")

            policy = self.settings.release_policy()
            profiles = policy.get("destination_profiles", {})
            if destination_profile_id not in profiles:
                raise HTTPException(
                    status_code=400,
                    detail=f"Arbitrary destinations prohibited: '{destination_profile_id}' is not an approved destination profile",
                )

            profile = profiles[destination_profile_id]
            ext = Path(source_scope).suffix.lower()
            if ext in CHANGE_CAPABLE_EXTENSIONS and not profile.get("allow_change_capable_files", False):
                raise HTTPException(
                    status_code=400,
                    detail=f"Destination profile '{destination_profile_id}' rejects change-capable file '{source_scope}' by policy",
                )

            req_id = self._next_id(s)
            corr = f"CORR-DR-{uuid.uuid4().hex[:10]}"
            req = RelRequest(
                id=req_id,
                correlation_id=corr,
                requester_sub=actor.sub,
                requester_username=actor.username,
                business_purpose=business_purpose.strip(),
                source_system=source_system,
                source_scope=source_scope.strip(),
                requested_time_window=requested_time_window,
                destination_profile_id=destination_profile_id,
                external_case_reference=external_case_reference.strip(),
                risk_tier=risk_tier,
                preservation_hold_requested=preservation_hold,
                hold_reason_reference=hold_reason_reference,
                state="REQUESTED",
            )
            s.add(req)
            self.db.record_audit(
                s,
                domain="data_release",
                correlation_id=corr,
                entity_id=req_id,
                action="SUBMIT_RELEASE_REQUEST",
                outcome="ALLOWED",
                previous_state="DRAFT",
                new_state="REQUESTED",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=business_purpose,
                details={
                    "source_scope": source_scope,
                    "destination_profile_id": destination_profile_id,
                    "case_reference": external_case_reference,
                    "preservation_hold": preservation_hold,
                },
            )
            s.commit()
            return self.get_request_detail(req_id)

    def approve_collection(
        self, actor: Principal, request_id: str, reason: str = "Approved scoped read-only collection"
    ) -> dict[str, Any]:
        """Step 1 Approval: Approves collection into release quarantine (NOT external disclosure!)."""
        with self.db.session() as s:
            req = s.query(RelRequest).filter(RelRequest.id == request_id).first()
            if not req:
                raise HTTPException(status_code=404, detail="Release request not found")

            if not actor.has_any_role("source_owner", "approver"):
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="APPROVE_COLLECTION",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason="Actor lacks source_owner or approver role",
                )
                s.commit()
                raise HTTPException(status_code=403, detail="Requires source_owner or approver role")

            if actor.sub == req.requester_sub:
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="APPROVE_COLLECTION",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason="Segregation-of-Duties violation: requester cannot approve own collection",
                )
                s.commit()
                raise HTTPException(status_code=403, detail="Requester cannot approve their own collection")

            if req.state != "REQUESTED":
                raise HTTPException(status_code=409, detail=f"Cannot approve collection in state '{req.state}'")

            s.add(
                RelApproval(
                    id=f"RAPP-{uuid.uuid4().hex[:12]}",
                    request_id=req.id,
                    approval_stage="collect",
                    destination_profile_id=req.destination_profile_id,
                    approver_sub=actor.sub,
                    approver_username=actor.username,
                    decision="APPROVED",
                    reason=reason,
                )
            )
            req.state = "APPROVED_TO_COLLECT"
            req.updated_at = utcnow_iso()
            self.db.record_audit(
                s,
                domain="data_release",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="APPROVE_COLLECTION",
                outcome="ALLOWED",
                previous_state="REQUESTED",
                new_state="APPROVED_TO_COLLECT",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=reason,
            )
            s.commit()

        return self.collect_and_inspect(request_id)

    def collect_and_inspect(self, request_id: str) -> dict[str, Any]:
        """Controlled collector (`svc-collector`) pulls only scoped path -> stages in release-quarantine -> inspects."""
        started_at = utcnow_iso()
        with self.db.session() as s:
            req = s.query(RelRequest).filter(RelRequest.id == request_id).first()
            if not req:
                raise HTTPException(status_code=404, detail="Release request not found")
            if req.state != "APPROVED_TO_COLLECT":
                raise HTTPException(status_code=409, detail=f"Collection requires APPROVED_TO_COLLECT (got '{req.state}')")

            req.state = "COLLECTING"
            s.commit()

            client, should_close = self._http_client()
            try:
                resp = client.get(
                    f"/mock-production/{req.source_scope}",
                    headers={"X-Service-Identity": "urn:oidc:svc:collector"},
                )
            finally:
                if should_close:
                    client.close()

            if resp.status_code != 200:
                req.state = "COLLECTION_FAILED"
                req.updated_at = utcnow_iso()
                detail_msg = resp.text
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="COLLECTION_FAILED",
                    outcome="FAILED",
                    previous_state="COLLECTING",
                    new_state="COLLECTION_FAILED",
                    actor_sub="urn:oidc:svc:collector",
                    actor_username="svc-collector",
                    actor_roles=("svc_collector",),
                    reason=f"Collector rejected ({resp.status_code}): {detail_msg}",
                )
                s.commit()
                raise HTTPException(status_code=resp.status_code, detail=f"Controlled collection denied: {detail_msg}")

            raw_bytes = resp.content
            mime, _ = detect_mime_type(raw_bytes)
            obj_id = f"ROBJ-{uuid.uuid4().hex[:12]}"
            q_key = f"{req.id}/original/{req.source_scope}"
            stored = self.store.put_bytes(
                self.settings.release_quarantine_bucket,
                q_key,
                raw_bytes,
                metadata={"request_id": req.id, "candidate_type": "original"},
            )

            rel_obj = RelObject(
                id=obj_id,
                request_id=req.id,
                parent_object_id=None,
                bucket=self.settings.release_quarantine_bucket,
                object_store_key=q_key,
                version_id=stored.version_id,
                sha256=stored.sha256,
                size_bytes=stored.size_bytes,
                file_type=mime,
                candidate_type="original",
                preservation_hold=req.preservation_hold_requested,
                hold_reference=req.hold_reason_reference if req.preservation_hold_requested else None,
            )
            s.add(rel_obj)
            s.add(
                RelCollectionEvent(
                    id=f"COL-{uuid.uuid4().hex[:12]}",
                    request_id=req.id,
                    release_object_id=obj_id,
                    collector_identity="urn:oidc:svc:collector",
                    source_system=req.source_system,
                    collection_method=req.collection_method,
                    actual_source_scope=req.source_scope,
                    source_time_context=resp.headers.get("x-source-time-context", utcnow_iso()),
                    started_at=started_at,
                    completed_at=utcnow_iso(),
                )
            )

            hold_enforcement = None
            if req.preservation_hold_requested:
                hold_enforcement = self.store.set_object_legal_hold(
                    self.settings.release_quarantine_bucket,
                    q_key,
                    enabled=True,
                    version_id=stored.version_id,
                )
                s.add(
                    RelPreservationEvent(
                        id=f"HOLD-{uuid.uuid4().hex[:12]}",
                        request_id=req.id,
                        release_object_id=obj_id,
                        actor_sub=req.requester_sub,
                        actor_username=req.requester_username,
                        action="hold",
                        reason_reference=req.hold_reason_reference or req.external_case_reference,
                    )
                )

            req.current_candidate_id = obj_id
            req.state = "COLLECTED"
            req.updated_at = utcnow_iso()
            self.db.record_audit(
                s,
                domain="data_release",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="COLLECTED_TO_QUARANTINE",
                outcome="ALLOWED",
                previous_state="COLLECTING",
                new_state="COLLECTED",
                actor_sub="urn:oidc:svc:collector",
                actor_username="svc-collector",
                actor_roles=("svc_collector",),
                reason=f"Staged '{req.source_scope}' ({stored.size_bytes} bytes) in release-quarantine",
                details={
                    "release_object_id": obj_id,
                    "sha256": stored.sha256,
                    "preservation_hold": req.preservation_hold_requested,
                    "object_lock": hold_enforcement,
                },
            )
            s.commit()

        return self.inspect_candidate(request_id)

    def inspect_candidate(self, request_id: str) -> dict[str, Any]:
        """No-egress `svc-inspector` runs ClamAV + Gitleaks + Microsoft Presidio + policy rules, masking all findings."""
        with self.db.session() as s:
            req = s.query(RelRequest).filter(RelRequest.id == request_id).first()
            if not req or not req.current_candidate_id:
                raise HTTPException(status_code=404, detail="Release request or candidate missing")
            cand = s.query(RelObject).filter(RelObject.id == req.current_candidate_id).first()
            if not cand:
                raise HTTPException(status_code=404, detail="Candidate object record missing")

            prev = req.state
            req.state = "INSPECTING"
            s.commit()

            raw_bytes = self.store.get_bytes(cand.bucket, cand.object_store_key)
            filename = Path(cand.object_store_key).name
            policy = self.settings.release_policy()

            # 1. Malware check via ClamAV
            clam_out = run_clamav_scan(raw_bytes, self.settings.config_dir / "clamav" / "poc-eicar.ndb")
            if clam_out.verdict == "FAIL":
                s.add(
                    RelFinding(
                        id=f"FND-{uuid.uuid4().hex[:12]}",
                        request_id=req.id,
                        release_object_id=cand.id,
                        scanner="clamav",
                        scanner_version=clam_out.scanner_version,
                        policy_version=clam_out.ruleset_version,
                        finding_type="MALWARE_SIGNATURE",
                        severity="critical",
                        line_number=None,
                        masked_preview=clam_out.summary,
                        value_fingerprint=cand.sha256[:16],
                        disposition="block",
                    )
                )
                req.state = "BLOCKED"
                req.updated_at = utcnow_iso()
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="INSPECTION_BLOCKED",
                    outcome="FAILED",
                    previous_state="INSPECTING",
                    new_state="BLOCKED",
                    actor_sub="urn:oidc:svc:inspector",
                    actor_username="svc-inspector",
                    actor_roles=("svc_inspector",),
                    reason=clam_out.summary,
                )
                s.commit()
                return self.get_request_detail(request_id)

            # 2. DLP, Secrets (Gitleaks + Presidio NLP + Policy) & Archive Inspectability check
            dlp_state, findings = scan_dlp_and_secrets(
                raw_bytes,
                filename,
                policy,
                gitleaks_enabled=self.settings.gitleaks_enabled,
                presidio_enabled=self.settings.presidio_enabled,
                presidio_analyzer_url=self.settings.presidio_analyzer_url,
            )
            for f in findings:
                s.add(
                    RelFinding(
                        id=f"FND-{uuid.uuid4().hex[:12]}",
                        request_id=req.id,
                        release_object_id=cand.id,
                        scanner=f["scanner"],
                        scanner_version=f["scanner_version"],
                        policy_version=f["policy_version"],
                        finding_type=f["finding_type"],
                        severity=f["severity"],
                        line_number=f["line_number"],
                        masked_preview=f["masked_preview"],
                        value_fingerprint=f["value_fingerprint"],
                        disposition=f["disposition"],
                    )
                )

            req.state = dlp_state
            req.updated_at = utcnow_iso()
            self.db.record_audit(
                s,
                domain="data_release",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="COMPLETE_INSPECTION",
                outcome="ALLOWED" if dlp_state == "READY_FOR_RELEASE" else "INFO",
                previous_state=prev,
                new_state=dlp_state,
                actor_sub="urn:oidc:svc:inspector",
                actor_username="svc-inspector",
                actor_roles=("svc_inspector",),
                reason=f"Inspection outcome: {dlp_state} ({len(findings)} masked finding(s))",
                details={
                    "candidate_id": cand.id,
                    "candidate_sha256": cand.sha256,
                    "findings_count": len(findings),
                },
            )
            s.commit()
            return self.get_request_detail(request_id)

    def redact_candidate(self, actor: Principal, request_id: str) -> dict[str, Any]:
        """Creates a NEW derivative release object with a NEW SHA-256 and `parent_object_id` lineage."""
        if not actor.has_any_role("security_analyst", "requestor", "approver"):
            raise HTTPException(status_code=403, detail="Insufficient permissions to trigger redaction")

        with self.db.session() as s:
            req = s.query(RelRequest).filter(RelRequest.id == request_id).first()
            if not req or not req.current_candidate_id:
                raise HTTPException(status_code=404, detail="Release request not found")
            parent_obj = s.query(RelObject).filter(RelObject.id == req.current_candidate_id).first()
            if not parent_obj:
                raise HTTPException(status_code=404, detail="Original candidate object missing")

            if req.state not in ("REDACTION_REQUIRED", "READY_FOR_RELEASE"):
                raise HTTPException(status_code=409, detail=f"Cannot redact candidate in state '{req.state}'")

            orig_bytes = self.store.get_bytes(parent_obj.bucket, parent_obj.object_store_key)
            orig_name = Path(parent_obj.object_store_key).name
            redacted_bytes, applied = redact_sensitive_bytes(
                orig_bytes,
                self.settings.release_policy(),
                filename=orig_name,
                gitleaks_enabled=self.settings.gitleaks_enabled,
                presidio_enabled=self.settings.presidio_enabled,
                presidio_analyzer_url=self.settings.presidio_analyzer_url,
                presidio_anonymizer_url=self.settings.presidio_anonymizer_url,
            )
            mime, _ = detect_mime_type(redacted_bytes)

            new_obj_id = f"ROBJ-{uuid.uuid4().hex[:12]}"
            red_key = f"{req.id}/redacted/{new_obj_id}-{orig_name}"
            stored = self.store.put_bytes(
                self.settings.release_quarantine_bucket,
                red_key,
                redacted_bytes,
                metadata={"request_id": req.id, "parent_object_id": parent_obj.id, "candidate_type": "redacted"},
            )

            red_obj = RelObject(
                id=new_obj_id,
                request_id=req.id,
                parent_object_id=parent_obj.id,
                bucket=self.settings.release_quarantine_bucket,
                object_store_key=red_key,
                version_id=stored.version_id,
                sha256=stored.sha256,
                size_bytes=stored.size_bytes,
                file_type=mime,
                candidate_type="redacted",
                preservation_hold=False,  # Hold stays on original, derivative can proceed & purge independently!
            )
            s.add(red_obj)
            prev = req.state
            req.current_candidate_id = new_obj_id
            req.updated_at = utcnow_iso()
            self.db.record_audit(
                s,
                domain="data_release",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="CREATE_REDACTED_DERIVATIVE",
                outcome="ALLOWED",
                previous_state=prev,
                new_state="INSPECTING",
                actor_sub="urn:oidc:svc:redactor",
                actor_username="svc-redactor",
                actor_roles=("svc_redactor",),
                reason=f"Created redacted candidate {new_obj_id} from parent {parent_obj.id}; applied: {', '.join(applied) or 'copy-derivative'}",
                details={
                    "parent_object_id": parent_obj.id,
                    "parent_sha256": parent_obj.sha256,
                    "new_object_id": new_obj_id,
                    "new_sha256": stored.sha256,
                    "applied_rules": applied,
                },
            )
            s.commit()

        # Always re-inspect the newly created candidate before allowing approval!
        return self.inspect_candidate(request_id)

    def approve_release(
        self,
        actor: Principal,
        request_id: str,
        *,
        approved_sha256: str,
        destination_profile_id: str,
        reason: str = "Final hash and destination verified for release",
    ) -> dict[str, Any]:
        """Step 2 Approval: Strictly bound to exact candidate SHA-256 + destination profile + expiry."""
        with self.db.session() as s:
            req = s.query(RelRequest).filter(RelRequest.id == request_id).first()
            if not req or not req.current_candidate_id:
                raise HTTPException(status_code=404, detail="Release request not found")
            cand = s.query(RelObject).filter(RelObject.id == req.current_candidate_id).first()
            if not cand:
                raise HTTPException(status_code=404, detail="Candidate object not found")

            if not actor.has_any_role("approver"):
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="APPROVE_RELEASE",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason="Actor lacks approver role",
                )
                s.commit()
                raise HTTPException(status_code=403, detail="Requires 'approver' role")

            # Enforce SoD (AC-DR-02)
            if actor.sub == req.requester_sub or actor.username == req.requester_username:
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="APPROVE_RELEASE",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason="Segregation-of-Duties violation: requester cannot self-approve final release",
                )
                s.commit()
                raise HTTPException(
                    status_code=403,
                    detail="Segregation of duties violation: requester cannot approve final release",
                )

            if req.state != "READY_FOR_RELEASE":
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="APPROVE_RELEASE",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason=f"Release approval denied: state is '{req.state}' (must be READY_FOR_RELEASE)",
                )
                s.commit()
                raise HTTPException(
                    status_code=409,
                    detail=f"Cannot approve release while candidate is in state '{req.state}'",
                )

            if approved_sha256.lower() != cand.sha256.lower():
                raise HTTPException(
                    status_code=409,
                    detail=f"Hash binding mismatch: approval specifies {approved_sha256}, current candidate is {cand.sha256}",
                )

            if destination_profile_id != req.destination_profile_id:
                raise HTTPException(
                    status_code=409,
                    detail=f"Destination mismatch: request is scoped to '{req.destination_profile_id}', not '{destination_profile_id}'",
                )

            # Promote approved candidate into approved-release bucket
            rel_key = f"{req.id}/{cand.sha256}/{Path(cand.object_store_key).name}"
            promoted = self.store.promote_copy(
                cand.bucket,
                cand.object_store_key,
                self.settings.approved_release_bucket,
                rel_key,
                expected_sha256=cand.sha256,
            )
            cand.bucket = self.settings.approved_release_bucket
            cand.object_store_key = rel_key
            cand.version_id = promoted.version_id

            expires = (datetime.now(timezone.utc) + timedelta(hours=4)).isoformat()
            req.expires_at = expires
            req.state = "APPROVED_FOR_RELEASE"
            req.updated_at = utcnow_iso()

            s.add(
                RelApproval(
                    id=f"RAPP-{uuid.uuid4().hex[:12]}",
                    request_id=req.id,
                    approval_stage="release",
                    release_object_id=cand.id,
                    approved_sha256=cand.sha256,
                    destination_profile_id=destination_profile_id,
                    approver_sub=actor.sub,
                    approver_username=actor.username,
                    decision="APPROVED",
                    reason=reason,
                    expires_at=expires,
                )
            )
            self.db.record_audit(
                s,
                domain="data_release",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="APPROVE_FOR_RELEASE",
                outcome="ALLOWED",
                previous_state="READY_FOR_RELEASE",
                new_state="APPROVED_FOR_RELEASE",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=reason,
                details={
                    "release_object_id": cand.id,
                    "approved_sha256": cand.sha256,
                    "destination_profile_id": destination_profile_id,
                    "expires_at": expires,
                },
            )
            s.commit()
            return self.get_request_detail(request_id)

    def execute_transfer(
        self,
        actor: Principal,
        request_id: str,
        override_destination: str | None = None,
    ) -> dict[str, Any]:
        """Broker (`svc-transfer`) verifies exact SHA-256 + destination binding before pushing to fixed profile."""
        if not actor.has_any_role("approver", "requestor", "security_analyst", "platform_admin", "svc_transfer"):
            raise HTTPException(status_code=403, detail="Unauthorized to trigger transfer")

        started_at = utcnow_iso()
        with self.db.session() as s:
            req = s.query(RelRequest).filter(RelRequest.id == request_id).first()
            if not req or not req.current_candidate_id:
                raise HTTPException(status_code=404, detail="Release request not found")

            approval = (
                s.query(RelApproval)
                .filter(
                    RelApproval.request_id == req.id,
                    RelApproval.approval_stage == "release",
                    RelApproval.decision == "APPROVED",
                )
                .order_by(RelApproval.created_at.desc())
                .first()
            )
            cand = s.query(RelObject).filter(RelObject.id == req.current_candidate_id).first()

            if req.state != "APPROVED_FOR_RELEASE" or not approval or not cand:
                raise HTTPException(status_code=409, detail=f"Transfer requires APPROVED_FOR_RELEASE (got '{req.state}')")

            # Scenario C: Destination substitution check (AC-DR-10)
            target_dest = override_destination or req.destination_profile_id
            if target_dest != approval.destination_profile_id:
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="EXECUTE_TRANSFER",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub="urn:oidc:svc:transfer",
                    actor_username="svc-transfer",
                    actor_roles=("svc_transfer",),
                    reason=f"Destination substitution blocked! Attempted '{target_dest}' != approved '{approval.destination_profile_id}'",
                )
                s.commit()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Destination substitution blocked: approval is bound to '{approval.destination_profile_id}', cannot send to '{target_dest}'",
                )

            profiles = self.settings.release_policy().get("destination_profiles", {})
            if target_dest not in profiles or not profiles[target_dest].get("enabled", True):
                raise HTTPException(status_code=403, detail=f"Destination profile '{target_dest}' is unknown or disabled")

            # Scenario D: Live byte SHA-256 verification before transfer (AC-DR-10)
            hash_ok, live_sha = self.store.verify_live_sha256(
                cand.bucket, cand.object_store_key, approval.approved_sha256
            )
            if not hash_ok:
                req.state = "TRANSFER_FAILED"
                req.updated_at = utcnow_iso()
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="HASH_SUBSTITUTION_BLOCKED",
                    outcome="DENIED",
                    previous_state="APPROVED_FOR_RELEASE",
                    new_state="TRANSFER_FAILED",
                    actor_sub="urn:oidc:svc:transfer",
                    actor_username="svc-transfer",
                    actor_roles=("svc_transfer",),
                    reason=f"Hash substitution blocked! Candidate bytes {live_sha} != approved hash {approval.approved_sha256}",
                )
                s.commit()
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Hash substitution blocked: live SHA-256 ({live_sha}) != approved SHA-256 ({approval.approved_sha256})",
                )

            payload = self.store.get_bytes(cand.bucket, cand.object_store_key)
            cand_filename = Path(cand.object_store_key).name

            if self.sftpgo_broker is not None:
                try:
                    receipt = self.sftpgo_broker.deliver_release_object(
                        destination_profile_id=target_dest,
                        case_reference=req.external_case_reference,
                        filename=cand_filename,
                        payload=payload,
                        expected_sha256=approval.approved_sha256,
                    )
                except Exception as exc:
                    req.state = "TRANSFER_FAILED"
                    req.updated_at = utcnow_iso()
                    s.commit()
                    raise HTTPException(status_code=502, detail=f"SFTPGo MFT transfer failed: {exc}") from exc
            else:
                endpoint_path = profiles[target_dest]["endpoint_path"]
                client, should_close = self._http_client()
                try:
                    resp = client.post(
                        endpoint_path,
                        content=payload,
                        headers={
                            "X-Service-Identity": "urn:oidc:svc:transfer",
                            "X-Case-Reference": req.external_case_reference,
                            "X-Filename": cand_filename,
                            "X-Expected-Sha256": approval.approved_sha256,
                        },
                    )
                finally:
                    if should_close:
                        client.close()

                if resp.status_code != 200:
                    req.state = "TRANSFER_FAILED"
                    req.updated_at = utcnow_iso()
                    s.commit()
                    raise HTTPException(status_code=502, detail=f"Destination transfer failed: {resp.text}")

                receipt = resp.json()

            s.add(
                RelTransferEvent(
                    id=f"XFER-{uuid.uuid4().hex[:12]}",
                    request_id=req.id,
                    release_object_id=cand.id,
                    destination_profile_id=target_dest,
                    service_identity="urn:oidc:svc:transfer",
                    bytes_sent=len(payload),
                    verified_sha256=live_sha,
                    remote_receipt_json=json.dumps(receipt),
                    inert_staging_verified=not bool(receipt.get("executable_bit_set", False)),
                    started_at=started_at,
                    completed_at=utcnow_iso(),
                    outcome="RECEIPT_CONFIRMED",
                )
            )
            req.state = "RECEIPT_CONFIRMED"
            req.updated_at = utcnow_iso()
            self.db.record_audit(
                s,
                domain="data_release",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="TRANSFER_COMPLETED",
                outcome="ALLOWED",
                previous_state="APPROVED_FOR_RELEASE",
                new_state="RECEIPT_CONFIRMED",
                actor_sub="urn:oidc:svc:transfer",
                actor_username="svc-transfer",
                actor_roles=("svc_transfer",),
                reason=f"Delivered {len(payload)} bytes to '{target_dest}' (receipt={receipt['receipt_id']}, mode={receipt['staging_mode']}, auto_executed=False)",
                details=receipt,
            )
            s.commit()
            return self.get_request_detail(request_id)

    def set_preservation_hold(
        self, actor: Principal, release_object_id: str, hold: bool, reason_reference: str
    ) -> dict[str, Any]:
        if not actor.has_any_role("security_analyst", "approver", "platform_admin"):
            raise HTTPException(status_code=403, detail="Requires security_analyst or approver role to change preservation hold")

        with self.db.session() as s:
            obj = s.query(RelObject).filter(RelObject.id == release_object_id).first()
            if not obj:
                raise HTTPException(status_code=404, detail="Release object not found")
            req = s.query(RelRequest).filter(RelRequest.id == obj.request_id).first()

            lock_result = self.store.set_object_legal_hold(
                obj.bucket,
                obj.object_store_key,
                enabled=hold,
                version_id=obj.version_id,
            )
            obj.preservation_hold = hold
            obj.hold_reference = reason_reference if hold else None
            action_name = "hold" if hold else "release_hold"
            s.add(
                RelPreservationEvent(
                    id=f"HOLD-{uuid.uuid4().hex[:12]}",
                    request_id=obj.request_id,
                    release_object_id=obj.id,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    action=action_name,
                    reason_reference=reason_reference,
                )
            )
            self.db.record_audit(
                s,
                domain="data_release",
                correlation_id=req.correlation_id if req else "CORR-HOLD",
                entity_id=obj.request_id,
                action="PRESERVATION_HOLD_CHANGE",
                outcome="ALLOWED",
                previous_state=req.state if req else None,
                new_state=req.state if req else None,
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=f"{action_name} on {obj.id}: {reason_reference}",
                details={"release_object_id": obj.id, "preservation_hold": hold, "object_lock": lock_result},
            )
            s.commit()
            return self.get_request_detail(obj.request_id)

    def purge_staging(self, actor: Principal, request_id: str) -> dict[str, Any]:
        """Purge staging bytes while retaining audit/evidence AND respecting active preservation holds (AC-DR-16, AC-DR-18)."""
        if not actor.has_any_role("platform_admin", "security_analyst", "approver", "svc_purge"):
            raise HTTPException(status_code=403, detail="Unauthorized to run staging purge")

        with self.db.session() as s:
            req = s.query(RelRequest).filter(RelRequest.id == request_id).first()
            if not req:
                raise HTTPException(status_code=404, detail="Release request not found")
            objs = s.query(RelObject).filter(RelObject.request_id == req.id).all()

            purged_ids: list[str] = []
            held_ids: list[str] = []
            for obj in objs:
                if obj.purged:
                    continue
                if obj.preservation_hold:
                    held_ids.append(obj.id)
                    continue
                self.store.delete_object(obj.bucket, obj.object_store_key, version_id=obj.version_id)
                obj.purged = True
                obj.purged_at = utcnow_iso()
                purged_ids.append(obj.id)

            prev = req.state
            if held_ids:
                # Active preservation hold blocks full PURGED transition for held original!
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="PURGE_BLOCKED_BY_HOLD",
                    outcome="DENIED",
                    previous_state=prev,
                    new_state=prev,
                    actor_sub="urn:oidc:svc:purge",
                    actor_username="svc-purge",
                    actor_roles=("svc_purge",),
                    reason=f"Preservation hold prevented deletion of {held_ids}; purged eligible derivatives: {purged_ids}",
                    details={"held_objects": held_ids, "purged_objects": purged_ids},
                )
                s.commit()
                return {
                    "status": "PARTIAL_HELD",
                    "held_objects": held_ids,
                    "purged_objects": purged_ids,
                    "request": self.get_request_detail(request_id),
                }

            req.state = "PURGED"
            req.updated_at = utcnow_iso()
            self.db.record_audit(
                s,
                domain="data_release",
                correlation_id=req.correlation_id,
                entity_id=req.id,
                action="PURGE_STAGING_COMPLETED",
                outcome="ALLOWED",
                previous_state=prev,
                new_state="PURGED",
                actor_sub="urn:oidc:svc:purge",
                actor_username="svc-purge",
                actor_roles=("svc_purge",),
                reason=f"Purged {len(purged_ids)} staging object(s); audit trail retained",
                details={"purged_objects": purged_ids},
            )
            s.commit()
            return {
                "status": "PURGED",
                "held_objects": [],
                "purged_objects": purged_ids,
                "request": self.get_request_detail(request_id),
            }

    def process_vendor_return(
        self,
        actor: Principal,
        outbound_request_id: str,
        fixture_filename: str,
        attempt_direct_trust: bool = False,
    ) -> dict[str, Any]:
        """Scenario G (AC-DR-17): Outbound case NEVER grants inbound trust. Routes by content type!"""
        with self.db.session() as s:
            req = s.query(RelRequest).filter(RelRequest.id == outbound_request_id).first()
            if not req:
                raise HTTPException(status_code=404, detail="Outbound release request not found")

            if attempt_direct_trust:
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=req.correlation_id,
                    entity_id=req.id,
                    action="VENDOR_RETURN_DIRECT_TRUST_ATTEMPT",
                    outcome="DENIED",
                    previous_state=req.state,
                    new_state=req.state,
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason=f"Blocked direct placement of '{fixture_filename}' into trusted internal store; outbound case {req.external_case_reference} confers zero inbound trust",
                )
                s.commit()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Inbound trust violation: vendor return files cannot bypass inbound quarantine using an outbound support case",
                )

            client, should_close = self._http_client()
            try:
                resp = client.get(f"/mock-vendor-returns/{fixture_filename}")
            finally:
                if should_close:
                    client.close()
            if resp.status_code != 200:
                raise HTTPException(status_code=404, detail=f"Vendor return fixture not found: {fixture_filename}")

            raw_bytes = resp.content
            sha = hashlib.sha256(raw_bytes).hexdigest()
            mime, _ = detect_mime_type(raw_bytes)
            ext = Path(fixture_filename).suffix.lower()
            is_binary_or_pkg = (
                ext in {".bin", ".exe", ".msi", ".whl", ".tgz", ".tar.gz", ".rpm", ".deb"}
                or raw_bytes.startswith(b"\x7fELF")
            )

            corr_id = req.correlation_id
            case_ref = req.external_case_reference

        # Branch 1: Software/binary utility -> spawns a brand-new Domain 1 Package Intake request!
        if is_binary_or_pkg:
            # Stage vendor binary on mock-source path so Domain 1 fetcher can pull it under normal rules
            vendor_stage = self.settings.data_dir / "fixtures" / "mock-source" / "vendor-returns" / fixture_filename
            vendor_stage.parent.mkdir(parents=True, exist_ok=True)
            vendor_stage.write_bytes(raw_bytes)
            pkg_url = f"{self.settings.mock_endpoints_url}/mock-source/vendor-returns/{fixture_filename}"

            spawned = self.ingress_service.submit_request(
                actor if actor.has_any_role("requestor") else Principal("urn:oidc:svc:transfer", "svc-transfer", ("svc_transfer",), "poc", 0, True),
                source_url=pkg_url,
                declared_type="proprietary_binary",
                expected_sha256=sha,
                justification=f"Vendor-returned utility from support case {case_ref} (outbound {outbound_request_id})",
                target_use="Diagnostic utility — requires full Domain 1 intake & promotion",
                risk_tier="tier-2",
                vendor_name="Vendor A Support",
                external_case_ref=case_ref,
                correlation_id=corr_id,
            )
            with self.db.session() as s:
                ret = RelInboundReturn(
                    id=f"VRET-{uuid.uuid4().hex[:12]}",
                    outbound_request_id=outbound_request_id,
                    correlation_id=corr_id,
                    filename=fixture_filename,
                    declared_content_class="package_or_binary",
                    detected_mime=mime,
                    sha256=sha,
                    routed_path="spawned_package_intake",
                    spawned_pkg_request_id=spawned["id"],
                    inspection_verdict="ROUTED_TO_DOMAIN_1_INTAKE",
                    notes=f"Binary/utility return spawned Domain 1 intake request {spawned['id']}",
                )
                s.add(ret)
                self.db.record_audit(
                    s,
                    domain="data_release",
                    correlation_id=corr_id,
                    entity_id=outbound_request_id,
                    action="ROUTE_VENDOR_RETURN",
                    outcome="ALLOWED",
                    actor_sub=actor.sub,
                    actor_username=actor.username,
                    actor_roles=actor.roles,
                    reason=f"Routed binary vendor return '{fixture_filename}' to Domain 1 Package Intake ({spawned['id']})",
                    details={"spawned_pkg_request_id": spawned["id"], "sha256": sha},
                )
                s.commit()
                return {
                    "routed_path": "spawned_package_intake",
                    "spawned_pkg_request_id": spawned["id"],
                    "sha256": sha,
                    "detected_mime": mime,
                }

        # Branch 2: Ordinary support document/data -> held in generic `inbound-return` quarantine + ClamAV inspected
        q_key = f"{outbound_request_id}/{sha}/{fixture_filename}"
        stored = self.store.put_bytes(
            self.settings.inbound_return_bucket,
            q_key,
            raw_bytes,
            metadata={"outbound_request_id": outbound_request_id, "case_reference": case_ref},
        )
        clam_out = run_clamav_scan(raw_bytes, self.settings.config_dir / "clamav" / "poc-eicar.ndb")
        with self.db.session() as s:
            obj_id = f"ROBJ-{uuid.uuid4().hex[:12]}"
            s.add(
                RelObject(
                    id=obj_id,
                    request_id=outbound_request_id,
                    bucket=self.settings.inbound_return_bucket,
                    object_store_key=q_key,
                    version_id=stored.version_id,
                    sha256=sha,
                    size_bytes=stored.size_bytes,
                    file_type=mime,
                    candidate_type="vendor_return",
                    preservation_hold=False,
                )
            )
            ret = RelInboundReturn(
                id=f"VRET-{uuid.uuid4().hex[:12]}",
                outbound_request_id=outbound_request_id,
                correlation_id=corr_id,
                filename=fixture_filename,
                declared_content_class="ordinary_data",
                detected_mime=mime,
                sha256=sha,
                routed_path="inbound_return_quarantine",
                quarantine_object_id=obj_id,
                inspection_verdict=clam_out.verdict,
                notes=f"Staged in inbound-return quarantine; ClamAV={clam_out.verdict} ({clam_out.summary})",
            )
            s.add(ret)
            self.db.record_audit(
                s,
                domain="data_release",
                correlation_id=corr_id,
                entity_id=outbound_request_id,
                action="ROUTE_VENDOR_RETURN",
                outcome="ALLOWED",
                actor_sub=actor.sub,
                actor_username=actor.username,
                actor_roles=actor.roles,
                reason=f"Staged ordinary vendor return '{fixture_filename}' in inbound-return quarantine (ClamAV={clam_out.verdict})",
                details={"quarantine_object_id": obj_id, "sha256": sha, "clamav": clam_out.verdict},
            )
            s.commit()
            return {
                "routed_path": "inbound_return_quarantine",
                "quarantine_object_id": obj_id,
                "sha256": sha,
                "detected_mime": mime,
                "inspection_verdict": clam_out.verdict,
            }

    def list_requests(self) -> list[dict[str, Any]]:
        with self.db.session() as s:
            rows = s.query(RelRequest).order_by(RelRequest.created_at.desc()).all()
            return [self._serialize_summary(r) for r in rows]

    def get_request_detail(self, request_id: str) -> dict[str, Any]:
        with self.db.session() as s:
            req = s.query(RelRequest).filter(RelRequest.id == request_id).first()
            if not req:
                raise HTTPException(status_code=404, detail=f"Release request not found: {request_id}")
            objs = s.query(RelObject).filter(RelObject.request_id == req.id).order_by(RelObject.created_at.asc()).all()
            cols = s.query(RelCollectionEvent).filter(RelCollectionEvent.request_id == req.id).all()
            findings = s.query(RelFinding).filter(RelFinding.request_id == req.id).all()
            approvals = s.query(RelApproval).filter(RelApproval.request_id == req.id).all()
            transfers = s.query(RelTransferEvent).filter(RelTransferEvent.request_id == req.id).all()
            holds = s.query(RelPreservationEvent).filter(RelPreservationEvent.request_id == req.id).all()
            returns = s.query(RelInboundReturn).filter(RelInboundReturn.outbound_request_id == req.id).all()

            return {
                **self._serialize_summary(req),
                "objects": [
                    {
                        "id": o.id,
                        "parent_object_id": o.parent_object_id,
                        "bucket": o.bucket,
                        "object_store_key": o.object_store_key,
                        "version_id": o.version_id,
                        "sha256": o.sha256,
                        "size_bytes": o.size_bytes,
                        "file_type": o.file_type,
                        "candidate_type": o.candidate_type,
                        "preservation_hold": o.preservation_hold,
                        "hold_reference": o.hold_reference,
                        "purged": o.purged,
                        "purged_at": o.purged_at,
                        "created_at": o.created_at,
                    }
                    for o in objs
                ],
                "collections": [
                    {
                        "id": c.id,
                        "release_object_id": c.release_object_id,
                        "collector_identity": c.collector_identity,
                        "source_system": c.source_system,
                        "collection_method": c.collection_method,
                        "actual_source_scope": c.actual_source_scope,
                        "source_time_context": c.source_time_context,
                        "completed_at": c.completed_at,
                    }
                    for c in cols
                ],
                "findings": [
                    {
                        "id": f.id,
                        "release_object_id": f.release_object_id,
                        "scanner": f.scanner,
                        "policy_version": f.policy_version,
                        "finding_type": f.finding_type,
                        "severity": f.severity,
                        "line_number": f.line_number,
                        "masked_preview": f.masked_preview,
                        "value_fingerprint": f.value_fingerprint,
                        "disposition": f.disposition,
                    }
                    for f in findings
                ],
                "approvals": [
                    {
                        "id": a.id,
                        "approval_stage": a.approval_stage,
                        "release_object_id": a.release_object_id,
                        "approved_sha256": a.approved_sha256,
                        "destination_profile_id": a.destination_profile_id,
                        "approver_username": a.approver_username,
                        "decision": a.decision,
                        "reason": a.reason,
                        "expires_at": a.expires_at,
                        "created_at": a.created_at,
                    }
                    for a in approvals
                ],
                "transfers": [
                    {
                        "id": t.id,
                        "release_object_id": t.release_object_id,
                        "destination_profile_id": t.destination_profile_id,
                        "service_identity": t.service_identity,
                        "bytes_sent": t.bytes_sent,
                        "verified_sha256": t.verified_sha256,
                        "remote_receipt": json.loads(t.remote_receipt_json),
                        "inert_staging_verified": t.inert_staging_verified,
                        "outcome": t.outcome,
                        "completed_at": t.completed_at,
                    }
                    for t in transfers
                ],
                "preservation_events": [
                    {
                        "id": h.id,
                        "release_object_id": h.release_object_id,
                        "actor_username": h.actor_username,
                        "action": h.action,
                        "reason_reference": h.reason_reference,
                        "created_at": h.created_at,
                    }
                    for h in holds
                ],
                "vendor_returns": [
                    {
                        "id": r.id,
                        "filename": r.filename,
                        "declared_content_class": r.declared_content_class,
                        "detected_mime": r.detected_mime,
                        "sha256": r.sha256,
                        "routed_path": r.routed_path,
                        "quarantine_object_id": r.quarantine_object_id,
                        "spawned_pkg_request_id": r.spawned_pkg_request_id,
                        "inspection_verdict": r.inspection_verdict,
                        "notes": r.notes,
                        "created_at": r.created_at,
                    }
                    for r in returns
                ],
            }

    @staticmethod
    def _serialize_summary(req: RelRequest) -> dict[str, Any]:
        return {
            "id": req.id,
            "correlation_id": req.correlation_id,
            "requester_sub": req.requester_sub,
            "requester_username": req.requester_username,
            "business_purpose": req.business_purpose,
            "source_environment": req.source_environment,
            "source_system": req.source_system,
            "source_scope": req.source_scope,
            "collection_method": req.collection_method,
            "requested_time_window": req.requested_time_window,
            "destination_profile_id": req.destination_profile_id,
            "external_case_reference": req.external_case_reference,
            "risk_tier": req.risk_tier,
            "preservation_hold_requested": req.preservation_hold_requested,
            "hold_reason_reference": req.hold_reason_reference,
            "state": req.state,
            "current_candidate_id": req.current_candidate_id,
            "expires_at": req.expires_at,
            "created_at": req.created_at,
            "updated_at": req.updated_at,
        }
