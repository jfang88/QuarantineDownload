from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, Column, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Base(DeclarativeBase):
    pass


# ============================================================================
# SHARED AUDIT ENVELOPE (ADR-0013 Option B & ADR-0015 Option B)
# Append-only cross-domain audit log with correlation IDs, zero shared state tables
# ============================================================================
class AuditEvent(Base):
    __tablename__ = "shared_audit_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String(64), unique=True, nullable=False, index=True)
    domain = Column(String(32), nullable=False, index=True)  # artifact_ingress | data_release | admin
    correlation_id = Column(String(64), nullable=False, index=True)
    entity_id = Column(String(64), nullable=False, index=True)
    action = Column(String(64), nullable=False)
    outcome = Column(String(32), nullable=False)  # ALLOWED | DENIED | FAILED | INFO
    previous_state = Column(String(64), nullable=True)
    new_state = Column(String(64), nullable=True)
    actor_sub = Column(String(128), nullable=False)
    actor_username = Column(String(64), nullable=False)
    actor_roles = Column(String(256), nullable=False)
    reason = Column(Text, nullable=False)
    details_json = Column(Text, nullable=False, default="{}")
    created_at = Column(String(64), nullable=False, default=utcnow_iso)


# ============================================================================
# DOMAIN 1 BOUNDED NAMESPACE: CONTROLLED ARTIFACT INGRESS (pkg_*)
# ============================================================================
class PkgRequest(Base):
    __tablename__ = "pkg_requests"

    id = Column(String(32), primary_key=True)
    correlation_id = Column(String(64), nullable=False, index=True)
    requester_sub = Column(String(128), nullable=False)
    requester_username = Column(String(64), nullable=False)
    source_url = Column(Text, nullable=False)
    declared_type = Column(String(32), nullable=False)  # open_source | proprietary_binary | model
    expected_sha256 = Column(String(64), nullable=True)
    justification = Column(Text, nullable=False)
    target_use = Column(Text, nullable=False)
    risk_tier = Column(String(16), nullable=False, default="tier-3")
    vendor_name = Column(String(128), nullable=True)
    model_card_json = Column(Text, nullable=True)
    external_case_ref = Column(String(64), nullable=True)  # Set when spawned from vendor return
    state = Column(String(32), nullable=False, index=True)
    artifact_sha256 = Column(String(64), nullable=True, index=True)
    cooling_until = Column(String(64), nullable=True)
    expires_at = Column(String(64), nullable=True)
    evidence_bundle_id = Column(String(64), nullable=True)
    evidence_bundle_sha256 = Column(String(64), nullable=True)
    created_at = Column(String(64), nullable=False, default=utcnow_iso)
    updated_at = Column(String(64), nullable=False, default=utcnow_iso)


class PkgDecision(Base):
    __tablename__ = "pkg_decisions"

    id = Column(String(64), primary_key=True)
    request_id = Column(String(32), nullable=False, index=True)
    decision_type = Column(String(32), nullable=False)  # approve_fetch | reject | exception | promote | suspend | recall
    actor_sub = Column(String(128), nullable=False)
    actor_username = Column(String(64), nullable=False)
    actor_roles = Column(String(256), nullable=False)
    result = Column(String(32), nullable=False)
    reason = Column(Text, nullable=False)
    created_at = Column(String(64), nullable=False, default=utcnow_iso)


class PkgArtifact(Base):
    __tablename__ = "pkg_artifacts"

    id = Column(String(64), primary_key=True)
    request_id = Column(String(32), nullable=False, unique=True, index=True)
    sha256 = Column(String(64), nullable=False, index=True)
    size_bytes = Column(Integer, nullable=False)
    detected_mime = Column(String(128), nullable=True)
    quarantine_key = Column(String(256), nullable=False)
    quarantine_version_id = Column(String(64), nullable=False)
    approved_key = Column(String(256), nullable=True)
    approved_version_id = Column(String(64), nullable=True)
    acquisition_json = Column(Text, nullable=False)
    path_evidence_json = Column(Text, nullable=True)
    created_at = Column(String(64), nullable=False, default=utcnow_iso)


class PkgScanRun(Base):
    __tablename__ = "pkg_scan_runs"

    id = Column(String(64), primary_key=True)
    request_id = Column(String(32), nullable=False, index=True)
    artifact_sha256 = Column(String(64), nullable=False, index=True)
    scanner = Column(String(64), nullable=False)  # file_type | checksum | archive_safety | clamav | yara | sbom_sca | model_policy
    scanner_version = Column(String(128), nullable=False)
    ruleset_version = Column(String(128), nullable=False)
    verdict = Column(String(32), nullable=False)  # PASS | FAIL | INCONCLUSIVE | UNAVAILABLE
    summary = Column(Text, nullable=False)
    report_key = Column(String(256), nullable=True)
    created_at = Column(String(64), nullable=False, default=utcnow_iso)


class PkgRecheckRun(Base):
    __tablename__ = "pkg_recheck_runs"

    id = Column(String(64), primary_key=True)
    request_id = Column(String(32), nullable=False, index=True)
    artifact_sha256 = Column(String(64), nullable=False, index=True)
    feed_or_rule_version = Column(String(128), nullable=False)
    storage_hash_verified = Column(Boolean, nullable=False, default=True)
    prior_state = Column(String(32), nullable=False)
    new_state = Column(String(32), nullable=False)
    findings_json = Column(Text, nullable=False)
    created_at = Column(String(64), nullable=False, default=utcnow_iso)


# ============================================================================
# DOMAIN 2 BOUNDED NAMESPACE: CONTROLLED OPERATIONAL-DATA RELEASE (rel_*)
# ============================================================================
class RelRequest(Base):
    __tablename__ = "rel_requests"

    id = Column(String(32), primary_key=True)
    correlation_id = Column(String(64), nullable=False, index=True)
    requester_sub = Column(String(128), nullable=False)
    requester_username = Column(String(64), nullable=False)
    business_purpose = Column(Text, nullable=False)
    source_environment = Column(String(64), nullable=False, default="mock-production")
    source_system = Column(String(64), nullable=False, default="order-service-prod")
    source_scope = Column(String(256), nullable=False)  # fixture filename in mock-production
    collection_method = Column(String(64), nullable=False, default="scoped-readonly-collector")
    requested_time_window = Column(String(64), nullable=False, default="last-1h")
    destination_profile_id = Column(String(64), nullable=False)
    external_case_reference = Column(String(64), nullable=False)
    risk_tier = Column(String(16), nullable=False, default="tier-2")
    preservation_hold_requested = Column(Boolean, nullable=False, default=False)
    hold_reason_reference = Column(String(128), nullable=True)
    state = Column(String(32), nullable=False, index=True)
    current_candidate_id = Column(String(64), nullable=True)
    created_at = Column(String(64), nullable=False, default=utcnow_iso)
    updated_at = Column(String(64), nullable=False, default=utcnow_iso)
    expires_at = Column(String(64), nullable=True)


class RelObject(Base):
    __tablename__ = "rel_objects"

    id = Column(String(64), primary_key=True)
    request_id = Column(String(32), nullable=False, index=True)
    parent_object_id = Column(String(64), nullable=True)  # Lineage for redacted candidates
    bucket = Column(String(64), nullable=False)
    object_store_key = Column(String(256), nullable=False)
    version_id = Column(String(64), nullable=False)
    sha256 = Column(String(64), nullable=False, index=True)
    size_bytes = Column(Integer, nullable=False)
    file_type = Column(String(128), nullable=False)
    candidate_type = Column(String(32), nullable=False)  # original | redacted | vendor_return
    preservation_hold = Column(Boolean, nullable=False, default=False)
    hold_reference = Column(String(128), nullable=True)
    purged = Column(Boolean, nullable=False, default=False)
    purged_at = Column(String(64), nullable=True)
    created_at = Column(String(64), nullable=False, default=utcnow_iso)


class RelCollectionEvent(Base):
    __tablename__ = "rel_collection_events"

    id = Column(String(64), primary_key=True)
    request_id = Column(String(32), nullable=False, index=True)
    release_object_id = Column(String(64), nullable=False)
    collector_identity = Column(String(128), nullable=False)
    source_system = Column(String(64), nullable=False)
    collection_method = Column(String(64), nullable=False)
    actual_source_scope = Column(String(256), nullable=False)
    source_time_context = Column(String(128), nullable=False)
    started_at = Column(String(64), nullable=False)
    completed_at = Column(String(64), nullable=False)


class RelFinding(Base):
    __tablename__ = "rel_findings"

    id = Column(String(64), primary_key=True)
    request_id = Column(String(32), nullable=False, index=True)
    release_object_id = Column(String(64), nullable=False, index=True)
    scanner = Column(String(64), nullable=False)
    scanner_version = Column(String(64), nullable=False)
    policy_version = Column(String(64), nullable=False)
    finding_type = Column(String(64), nullable=False)
    severity = Column(String(32), nullable=False)
    line_number = Column(Integer, nullable=True)
    masked_preview = Column(String(256), nullable=False)  # Masked — never raw secret!
    value_fingerprint = Column(String(64), nullable=False)
    disposition = Column(String(32), nullable=False)
    created_at = Column(String(64), nullable=False, default=utcnow_iso)


class RelApproval(Base):
    __tablename__ = "rel_approvals"

    id = Column(String(64), primary_key=True)
    request_id = Column(String(32), nullable=False, index=True)
    approval_stage = Column(String(32), nullable=False)  # collect | release
    release_object_id = Column(String(64), nullable=True)
    approved_sha256 = Column(String(64), nullable=True)
    destination_profile_id = Column(String(64), nullable=False)
    approver_sub = Column(String(128), nullable=False)
    approver_username = Column(String(64), nullable=False)
    decision = Column(String(32), nullable=False)  # APPROVED | REJECTED
    reason = Column(Text, nullable=False)
    expires_at = Column(String(64), nullable=True)
    created_at = Column(String(64), nullable=False, default=utcnow_iso)


class RelTransferEvent(Base):
    __tablename__ = "rel_transfer_events"

    id = Column(String(64), primary_key=True)
    request_id = Column(String(32), nullable=False, index=True)
    release_object_id = Column(String(64), nullable=False)
    destination_profile_id = Column(String(64), nullable=False)
    service_identity = Column(String(128), nullable=False)
    bytes_sent = Column(Integer, nullable=False)
    verified_sha256 = Column(String(64), nullable=False)
    remote_receipt_json = Column(Text, nullable=False)
    inert_staging_verified = Column(Boolean, nullable=False, default=True)
    started_at = Column(String(64), nullable=False)
    completed_at = Column(String(64), nullable=False)
    outcome = Column(String(32), nullable=False)


class RelPreservationEvent(Base):
    __tablename__ = "rel_preservation_events"

    id = Column(String(64), primary_key=True)
    request_id = Column(String(32), nullable=False, index=True)
    release_object_id = Column(String(64), nullable=False, index=True)
    actor_sub = Column(String(128), nullable=False)
    actor_username = Column(String(64), nullable=False)
    action = Column(String(32), nullable=False)  # hold | release_hold
    reason_reference = Column(String(256), nullable=False)
    created_at = Column(String(64), nullable=False, default=utcnow_iso)


class RelInboundReturn(Base):
    __tablename__ = "rel_inbound_returns"

    id = Column(String(64), primary_key=True)
    outbound_request_id = Column(String(32), nullable=False, index=True)
    correlation_id = Column(String(64), nullable=False, index=True)
    filename = Column(String(256), nullable=False)
    declared_content_class = Column(String(64), nullable=False)  # ordinary_data | package_or_binary | config_change
    detected_mime = Column(String(128), nullable=False)
    sha256 = Column(String(64), nullable=False)
    routed_path = Column(String(64), nullable=False)  # inbound_return_quarantine | spawned_package_intake
    quarantine_object_id = Column(String(64), nullable=True)
    spawned_pkg_request_id = Column(String(32), nullable=True)
    inspection_verdict = Column(String(32), nullable=False)
    notes = Column(Text, nullable=False)
    created_at = Column(String(64), nullable=False, default=utcnow_iso)


class Database:
    def __init__(self, database_url: str) -> None:
        connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
        self.engine = create_engine(database_url, connect_args=connect_args, future=True)
        Base.metadata.create_all(self.engine)
        self.SessionLocal = sessionmaker(bind=self.engine, expire_on_commit=False)

    def session(self) -> Session:
        return self.SessionLocal()

    def record_audit(
        self,
        db: Session,
        *,
        domain: str,
        correlation_id: str,
        entity_id: str,
        action: str,
        outcome: str,
        actor_sub: str,
        actor_username: str,
        actor_roles: tuple[str, ...] | list[str],
        reason: str,
        previous_state: str | None = None,
        new_state: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> AuditEvent:
        evt = AuditEvent(
            event_id=f"AUD-{uuid.uuid4().hex[:12]}",
            domain=domain,
            correlation_id=correlation_id,
            entity_id=entity_id,
            action=action,
            outcome=outcome,
            previous_state=previous_state,
            new_state=new_state,
            actor_sub=actor_sub,
            actor_username=actor_username,
            actor_roles=",".join(actor_roles),
            reason=reason,
            details_json=json.dumps(details or {}, sort_keys=True),
            created_at=utcnow_iso(),
        )
        db.add(evt)
        return evt

    def reset_domain(self, domain: str = "all") -> None:
        with self.session() as s:
            if domain in ("all", "data_release"):
                s.query(RelInboundReturn).delete()
                s.query(RelPreservationEvent).delete()
                s.query(RelTransferEvent).delete()
                s.query(RelApproval).delete()
                s.query(RelFinding).delete()
                s.query(RelCollectionEvent).delete()
                s.query(RelObject).delete()
                s.query(RelRequest).delete()
                if domain == "data_release":
                    s.query(AuditEvent).filter(AuditEvent.domain == "data_release").delete()
            if domain in ("all", "artifact_ingress"):
                s.query(PkgRecheckRun).delete()
                s.query(PkgScanRun).delete()
                s.query(PkgArtifact).delete()
                s.query(PkgDecision).delete()
                s.query(PkgRequest).delete()
                if domain == "artifact_ingress":
                    s.query(AuditEvent).filter(AuditEvent.domain == "artifact_ingress").delete()
            if domain == "all":
                s.query(AuditEvent).delete()
            s.commit()
