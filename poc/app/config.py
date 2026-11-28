from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


@dataclass
class Settings:
    poc_mode: str = field(default_factory=lambda: os.getenv("POC_MODE", "lite"))
    data_dir: Path = field(
        default_factory=lambda: Path(os.getenv("POC_DATA_DIR", str(BASE_DIR / "data")))
    )
    config_dir: Path = field(
        default_factory=lambda: Path(os.getenv("POC_CONFIG_DIR", str(BASE_DIR / "config")))
    )
    database_url: str = field(default="")
    storage_backend: str = field(default_factory=lambda: os.getenv("STORAGE_BACKEND", "local"))
    s3_endpoint_url: str = field(
        default_factory=lambda: os.getenv("S3_ENDPOINT_URL", "http://localhost:3900")
    )
    s3_region: str = field(default_factory=lambda: os.getenv("S3_REGION", "garage"))
    s3_access_key: str = field(
        default_factory=lambda: os.getenv("OBJECT_STORE_ACCESS_KEY", "poc-local-key")
    )
    s3_secret_key: str = field(
        default_factory=lambda: os.getenv("OBJECT_STORE_SECRET_KEY", "poc-local-secret")
    )
    s3_object_lock_enabled: bool = field(
        default_factory=lambda: os.getenv("S3_OBJECT_LOCK_ENABLED", "false").lower() == "true"
    )
    sftpgo_url: str = field(default_factory=lambda: os.getenv("SFTPGO_URL", ""))
    sftpgo_sftp_host: str = field(default_factory=lambda: os.getenv("SFTPGO_SFTP_HOST", "sftpgo:2022"))
    sftpgo_admin_user: str = field(
        default_factory=lambda: os.getenv("SFTPGO_ADMIN_USER", "sftpgo-admin")
    )
    sftpgo_admin_password: str = field(
        default_factory=lambda: os.getenv("SFTPGO_ADMIN_PASSWORD", "sftpgo-poc-secret")
    )
    sftpgo_profile_password: str = field(
        default_factory=lambda: os.getenv("SFTPGO_PROFILE_PASSWORD", "poc-mft-profile-secret")
    )
    presidio_enabled: bool = field(
        default_factory=lambda: os.getenv("PRESIDIO_ENABLED", "true").lower() == "true"
    )
    presidio_analyzer_url: str = field(
        default_factory=lambda: os.getenv("PRESIDIO_ANALYZER_URL", "")
    )
    presidio_anonymizer_url: str = field(
        default_factory=lambda: os.getenv("PRESIDIO_ANONYMIZER_URL", "")
    )
    gitleaks_enabled: bool = field(
        default_factory=lambda: os.getenv("GITLEAKS_ENABLED", "true").lower() == "true"
    )
    mock_endpoints_url: str = field(
        default_factory=lambda: os.getenv("MOCK_ENDPOINTS_URL", "http://127.0.0.1:8081")
    )
    oidc_mode: str = field(default_factory=lambda: os.getenv("OIDC_MODE", "builtin"))
    oidc_issuer: str = field(
        default_factory=lambda: os.getenv("OIDC_ISSUER", "http://localhost:8080/oidc")
    )
    oidc_audience: str = field(
        default_factory=lambda: os.getenv("OIDC_AUDIENCE", "package-intake-portal")
    )
    oidc_jwks_url: str = field(default_factory=lambda: os.getenv("OIDC_JWKS_URL", ""))
    demo_cooling_seconds: int = field(
        default_factory=lambda: int(os.getenv("DEMO_COOLING_SECONDS", "15"))
    )
    allow_external_fetch: bool = field(
        default_factory=lambda: os.getenv("ALLOW_EXTERNAL_FETCH", "false").lower() == "true"
    )

    # Buckets
    quarantine_bucket: str = "quarantine"
    approved_bucket: str = "approved"
    evidence_bucket: str = "evidence"
    reports_bucket: str = "raw-reports"
    release_quarantine_bucket: str = "release-quarantine"
    approved_release_bucket: str = "approved-release"
    inbound_return_bucket: str = "inbound-return"

    def __post_init__(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        if not self.database_url:
            env_db = os.getenv("DATABASE_URL")
            if env_db:
                self.database_url = env_db
            else:
                db_path = self.data_dir / "poc_evidence.db"
                self.database_url = f"sqlite:///{db_path}"

    @property
    def all_buckets(self) -> list[str]:
        return [
            self.quarantine_bucket,
            self.approved_bucket,
            self.evidence_bucket,
            self.reports_bucket,
            self.release_quarantine_bucket,
            self.approved_release_bucket,
            self.inbound_return_bucket,
        ]

    def fetch_allowlist(self) -> dict[str, Any]:
        return _load_yaml(self.config_dir / "fetch-policy" / "allowlist.yaml")

    def fetch_blocklist(self) -> dict[str, Any]:
        return _load_yaml(self.config_dir / "fetch-policy" / "blocked-networks.yaml")

    def release_policy(self) -> dict[str, Any]:
        return _load_yaml(self.config_dir / "dlp-policy" / "release-rules.yaml")

    @property
    def ioc_feed_path(self) -> Path:
        return self.data_dir / "synthetic-ioc-feed.json"

    @property
    def simulation_state_path(self) -> Path:
        return self.data_dir / "simulation-state.json"
