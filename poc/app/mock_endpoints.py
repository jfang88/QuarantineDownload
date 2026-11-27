from __future__ import annotations

import hashlib
import os
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import RedirectResponse

from .config import Settings
from .fixtures import ensure_fixtures


def create_mock_endpoints_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings()
    ensure_fixtures(cfg.data_dir)
    app = FastAPI(title="QuarantineDownload Mock Ecosystem (Source, Prod Logs & Destinations)")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    # ------------------------------------------------------------------
    # 1. Mock External Package / Binary / Model Source (Domain 1)
    # ------------------------------------------------------------------
    @app.get("/mock-source/redirect-ssrf-metadata")
    def redirect_ssrf_metadata() -> RedirectResponse:
        """Simulates an allowlisted external host redirecting to cloud instance metadata (169.254.169.254)."""
        return RedirectResponse(url="http://169.254.169.254/latest/meta-data/iam/security-credentials/", status_code=302)

    @app.get("/mock-source/redirect-loopback")
    def redirect_loopback() -> RedirectResponse:
        """Simulates an allowlisted external host redirecting to 127.0.0.1 internal admin port."""
        return RedirectResponse(url="http://127.0.0.1:9000/internal-admin", status_code=302)

    @app.get("/mock-source/{subpath:path}")
    def serve_mock_source(subpath: str) -> Response:
        root = (cfg.data_dir / "fixtures" / "mock-source").resolve()
        target = (root / subpath).resolve()
        if not str(target).startswith(str(root)) or not target.is_file():
            raise HTTPException(status_code=404, detail=f"Mock source fixture not found: {subpath}")
        return Response(content=target.read_bytes(), media_type="application/octet-stream")

    # ------------------------------------------------------------------
    # 2. Mock Protected Production Log Source (Domain 2 — svc-collector only)
    # ------------------------------------------------------------------
    @app.get("/mock-production/{filename:path}")
    def collect_mock_production(
        filename: str,
        x_service_identity: str = Header(default=""),
    ) -> Response:
        if x_service_identity != "urn:oidc:svc:collector":
            raise HTTPException(
                status_code=403,
                detail="Access denied: only least-privilege svc-collector may read mock-production",
            )
        allowed_scopes = set(cfg.release_policy().get("allowed_source_scopes", []))
        is_browser_upload = (
            filename.startswith("browser-uploads/")
            and len(filename.split("/")) == 2
            and ".." not in filename.split("/")
        )
        if filename not in allowed_scopes and not is_browser_upload:
            raise HTTPException(
                status_code=403,
                detail=f"Scope denied: '{filename}' is outside approved collection scope",
            )
        root = (cfg.data_dir / "fixtures" / "mock-production").resolve()
        target = (root / filename).resolve()
        if not str(target).startswith(str(root)) or not target.is_file():
            raise HTTPException(status_code=404, detail=f"Production fixture not found: {filename}")
        return Response(
            content=target.read_bytes(),
            headers={"X-Source-Time-Context": datetime.now(timezone.utc).isoformat()},
            media_type="application/octet-stream",
        )

    # ------------------------------------------------------------------
    # 3. Mock Destinations: OA Support, Test Lab, Vendor A Portal (Domain 2)
    #    Proves: Transfer != Execution (files written 0444 inert, no shell/exec!)
    # ------------------------------------------------------------------
    @app.post("/mock-destinations/{profile_id}/upload")
    async def upload_to_destination(
        profile_id: str,
        request: Request,
        x_service_identity: str = Header(default=""),
        x_case_reference: str = Header(default=""),
        x_filename: str = Header(default="bundle.dat"),
        x_expected_sha256: str = Header(default=""),
    ) -> dict[str, Any]:
        if x_service_identity != "urn:oidc:svc:transfer":
            raise HTTPException(
                status_code=403,
                detail="Destination upload denied: only svc-transfer broker may deliver files",
            )
        profiles = cfg.release_policy().get("destination_profiles", {})
        if profile_id not in profiles:
            raise HTTPException(status_code=404, detail=f"Unknown destination profile: {profile_id}")

        body = await request.body()
        actual_sha = hashlib.sha256(body).hexdigest()
        if x_expected_sha256 and actual_sha != x_expected_sha256.lower():
            raise HTTPException(
                status_code=409,
                detail=f"Destination rejected payload: SHA-256 mismatch ({actual_sha} != {x_expected_sha256})",
            )

        safe_name = Path(x_filename).name
        dest_dir = cfg.data_dir / "destinations" / profile_id / (x_case_reference or "uncategorized")
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_file = dest_dir / safe_name
        if dest_file.exists():
            os.chmod(dest_file, stat.S_IWUSR | stat.S_IRUSR)
        dest_file.write_bytes(body)
        # Enforce non-executable read-only staging (0444: r--r--r--) — zero execute bit!
        os.chmod(dest_file, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        mode_octal = oct(stat.S_IMODE(dest_file.stat().st_mode))
        is_executable = bool(dest_file.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))

        receipt_id = f"RCPT-{profile_id.upper()}-{uuid.uuid4().hex[:10]}"
        return {
            "receipt_id": receipt_id,
            "destination_profile": profile_id,
            "case_reference": x_case_reference,
            "stored_filename": safe_name,
            "staging_mode": mode_octal,
            "executable_bit_set": is_executable,
            "auto_executed": False,
            "change_applied": False,
            "verified_sha256": actual_sha,
            "bytes_received": len(body),
            "received_at": datetime.now(timezone.utc).isoformat(),
            "notice": "TRANSFERRED != EXECUTED: File staged inert (0444) with no post-upload execution hooks.",
        }

    @app.get("/mock-vendor-returns/{filename}")
    def get_vendor_return(filename: str) -> Response:
        root = (cfg.data_dir / "fixtures" / "vendor-returns").resolve()
        target = (root / filename).resolve()
        if not str(target).startswith(str(root)) or not target.is_file():
            raise HTTPException(status_code=404, detail=f"Vendor return fixture not found: {filename}")
        return Response(content=target.read_bytes(), media_type="application/octet-stream")

    return app


mock_app = create_mock_endpoints_app()
