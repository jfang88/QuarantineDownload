from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import boto3
from botocore.config import Config as BotoConfig


@dataclass(frozen=True)
class StoredObjectMeta:
    bucket: str
    key: str
    version_id: str
    sha256: str
    size_bytes: int
    stored_at: str


class ObjectStore:
    """Isolated multi-bucket store supporting S3 (Garage/SeaweedFS) or local content-versioned buckets."""

    def __init__(
        self,
        backend: str,
        root_dir: Path,
        buckets: list[str],
        s3_endpoint_url: str = "",
        s3_region: str = "garage",
        s3_access_key: str = "",
        s3_secret_key: str = "",
    ) -> None:
        self.backend = backend
        self.root_dir = root_dir / "buckets"
        self.buckets = set(buckets)
        self._s3 = None

        if backend == "s3":
            self._s3 = boto3.client(
                "s3",
                endpoint_url=s3_endpoint_url,
                region_name=s3_region,
                aws_access_key_id=s3_access_key,
                aws_secret_access_key=s3_secret_key,
                config=BotoConfig(s3={"addressing_style": "path"}),
            )
            existing = {b["Name"] for b in self._s3.list_buckets().get("Buckets", [])}
            for b in self.buckets:
                if b not in existing:
                    self._s3.create_bucket(Bucket=b)
        else:
            for b in self.buckets:
                (self.root_dir / b / "objects").mkdir(parents=True, exist_ok=True)
                (self.root_dir / b / "meta").mkdir(parents=True, exist_ok=True)

    def _check_bucket(self, bucket: str) -> None:
        if bucket not in self.buckets:
            raise ValueError(f"Unauthorized or unknown bucket: {bucket}")

    def _safe_rel_key(self, key: str) -> str:
        cleaned = key.lstrip("/").replace("\\", "/")
        parts = [p for p in cleaned.split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            raise ValueError(f"Unsafe object key rejected: {key}")
        return "/".join(parts)

    def put_bytes(
        self,
        bucket: str,
        key: str,
        data: bytes,
        metadata: dict[str, str] | None = None,
    ) -> StoredObjectMeta:
        self._check_bucket(bucket)
        safe_key = self._safe_rel_key(key)
        sha256 = hashlib.sha256(data).hexdigest()
        now = datetime.now(timezone.utc).isoformat()
        version_id = f"v-{uuid.uuid4().hex[:12]}"

        if self.backend == "s3" and self._s3 is not None:
            resp = self._s3.put_object(
                Bucket=bucket,
                Key=safe_key,
                Body=data,
                Metadata={"sha256": sha256, **(metadata or {})},
            )
            version_id = str(resp.get("VersionId") or version_id)
        else:
            obj_path = self.root_dir / bucket / "objects" / safe_key
            meta_path = self.root_dir / bucket / "meta" / f"{safe_key}.json"
            obj_path.parent.mkdir(parents=True, exist_ok=True)
            meta_path.parent.mkdir(parents=True, exist_ok=True)
            obj_path.write_bytes(data)
            meta_payload: dict[str, Any] = {
                "bucket": bucket,
                "key": safe_key,
                "version_id": version_id,
                "sha256": sha256,
                "size_bytes": len(data),
                "stored_at": now,
                "metadata": metadata or {},
            }
            meta_path.write_text(json.dumps(meta_payload, indent=2), encoding="utf-8")

        return StoredObjectMeta(
            bucket=bucket,
            key=safe_key,
            version_id=version_id,
            sha256=sha256,
            size_bytes=len(data),
            stored_at=now,
        )

    def get_bytes(self, bucket: str, key: str) -> bytes:
        self._check_bucket(bucket)
        safe_key = self._safe_rel_key(key)
        if self.backend == "s3" and self._s3 is not None:
            resp = self._s3.get_object(Bucket=bucket, Key=safe_key)
            return resp["Body"].read()
        obj_path = self.root_dir / bucket / "objects" / safe_key
        if not obj_path.exists():
            raise FileNotFoundError(f"Object not found: {bucket}/{safe_key}")
        return obj_path.read_bytes()

    def exists(self, bucket: str, key: str) -> bool:
        self._check_bucket(bucket)
        safe_key = self._safe_rel_key(key)
        if self.backend == "s3" and self._s3 is not None:
            try:
                self._s3.head_object(Bucket=bucket, Key=safe_key)
                return True
            except Exception:
                return False
        return (self.root_dir / bucket / "objects" / safe_key).exists()

    def verify_live_sha256(self, bucket: str, key: str, expected_sha256: str) -> tuple[bool, str]:
        """Re-computes live SHA-256 of stored bytes to detect storage tampering or bit-rot."""
        data = self.get_bytes(bucket, key)
        actual = hashlib.sha256(data).hexdigest()
        return actual == expected_sha256.lower(), actual

    def promote_copy(
        self,
        src_bucket: str,
        src_key: str,
        dst_bucket: str,
        dst_key: str,
        expected_sha256: str,
    ) -> StoredObjectMeta:
        """Server-side verified byte promotion without re-downloading from external source."""
        ok, actual_hash = self.verify_live_sha256(src_bucket, src_key, expected_sha256)
        if not ok:
            raise ValueError(
                f"Promotion blocked: quarantine byte hash {actual_hash} != intake hash {expected_sha256}"
            )
        raw = self.get_bytes(src_bucket, src_key)
        return self.put_bytes(
            dst_bucket,
            dst_key,
            raw,
            metadata={"promoted_from": f"{src_bucket}/{src_key}", "verified_sha256": actual_hash},
        )

    def delete_object(self, bucket: str, key: str) -> bool:
        self._check_bucket(bucket)
        safe_key = self._safe_rel_key(key)
        if self.backend == "s3" and self._s3 is not None:
            self._s3.delete_object(Bucket=bucket, Key=safe_key)
            return True
        obj_path = self.root_dir / bucket / "objects" / safe_key
        meta_path = self.root_dir / bucket / "meta" / f"{safe_key}.json"
        existed = obj_path.exists()
        if obj_path.exists():
            obj_path.unlink()
        if meta_path.exists():
            meta_path.unlink()
        return existed

    def reset_buckets(self, buckets_to_clear: list[str] | None = None) -> None:
        import shutil

        targets = buckets_to_clear or list(self.buckets)
        for b in targets:
            self._check_bucket(b)
            if self.backend == "local":
                b_dir = self.root_dir / b
                if b_dir.exists():
                    shutil.rmtree(b_dir)
                (b_dir / "objects").mkdir(parents=True, exist_ok=True)
                (b_dir / "meta").mkdir(parents=True, exist_ok=True)
