from __future__ import annotations

import gzip
import hashlib
import io
import json
import pickle
import struct
import tarfile
import zipfile
from pathlib import Path
from typing import Any


def _deterministic_tar_gz(files: dict[str, tuple[bytes, int, str | None]]) -> bytes:
    """Create a deterministic tar.gz archive.
    files maps arcname -> (content_bytes, mode, symlink_target_or_None).
    """
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, (payload, mode, linkname) in files.items():
            info = tarfile.TarInfo(name=name)
            info.mtime = 1754092800  # deterministic timestamp (2025-08-02T00:00:00Z)
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mode = mode
            if linkname is not None:
                info.type = tarfile.SYMTYPE
                info.linkname = linkname
                info.size = 0
                tf.addfile(info)
            else:
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, mtime=1754092800) as gz:
        gz.write(tar_buf.getvalue())
    return gz_buf.getvalue()


def _build_valid_safetensors() -> bytes:
    """Create a valid minimal Hugging Face .safetensors binary file (header_len u64 LE + JSON + tensor bytes)."""
    tensor_bytes = struct.pack("<4f", 0.125, -0.25, 0.5, 1.0)
    header = {
        "__metadata__": {
            "format": "pt",
            "model_name": "poc-tiny-model",
            "purpose": "QuarantineDownload safe-format fixture",
        },
        "weights": {
            "dtype": "F32",
            "shape": [2, 2],
            "data_offsets": [0, len(tensor_bytes)],
        },
    }
    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return struct.pack("<Q", len(header_bytes)) + header_bytes + tensor_bytes


def _build_encrypted_flag_zip() -> bytes:
    """Create a minimal synthetic ZIP header with general purpose bit 0 (encrypted) set to trigger INCONCLUSIVE."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("diagnostic.log", b"synthetic encrypted payload placeholder")
    raw = bytearray(buf.getvalue())
    # Set bit 0 (encrypted flag) in Local File Header (offset 6) and Central Directory Header
    if raw[:4] == b"PK\x03\x04":
        raw[6] |= 0x01
    cd_idx = raw.find(b"PK\x01\x02")
    if cd_idx != -1:
        raw[cd_idx + 8] |= 0x01
    return bytes(raw)


def ensure_fixtures(data_dir: Path) -> dict[str, dict[str, Any]]:
    """Generate all deterministic Domain 1 & Domain 2 fixtures and return a manifest with exact SHA-256 hashes."""
    src_dir = data_dir / "fixtures" / "mock-source"
    prod_dir = data_dir / "fixtures" / "mock-production"
    vendor_dir = data_dir / "fixtures" / "vendor-returns"
    for d in (src_dir, prod_dir, vendor_dir):
        d.mkdir(parents=True, exist_ok=True)

    manifest: dict[str, dict[str, Any]] = {"domain1": {}, "domain2": {}, "vendor_returns": {}}

    def write_item(category: str, key: str, rel_path: str, base: Path, content: bytes, extra: dict[str, Any] | None = None) -> None:
        full = base / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        manifest[category][key] = {
            "rel_path": rel_path,
            "sha256": digest,
            "size_bytes": len(content),
            **(extra or {}),
        }

    # --- Domain 1: Controlled Software & Artifact Ingress Fixtures ---
    good_tar = _deterministic_tar_gz(
        {
            "package-1.0/README.txt": (
                b"demo package version 1.0\nunique-marker: PACKAGE-INTAKE-GOOD\n",
                0o644,
                None,
            ),
            "package-1.0/package.json": (
                json.dumps(
                    {
                        "name": "@demo/quarantine-sample",
                        "version": "1.0.0",
                        "license": "Apache-2.0",
                        "dependencies": {"urllib3": "2.2.3", "pydantic": "2.9.2"},
                    },
                    indent=2,
                ).encode("utf-8"),
                0o644,
                None,
            ),
        }
    )
    write_item("domain1", "good_package", "good/package-1.0.tar.gz", src_dir, good_tar, {"declared_type": "open_source"})

    prop_tar = _deterministic_tar_gz(
        {
            "acme-sensor-2.4.1/acme-agent.bin": (
                b"\x7fELF-SYNTHETIC-HARMLESS-VENDOR-BINARY-v2.4.1\n",
                0o644,
                None,
            ),
            "acme-sensor-2.4.1/VENDOR_MANIFEST.json": (
                json.dumps(
                    {
                        "vendor": "Acme Telemetry Corp",
                        "product": "acme-sensor",
                        "version": "2.4.1",
                        "sbom_status": "vendor_supplied_partial",
                        "signing_subject": "CN=Acme Telemetry Release Signing,O=Acme Corp",
                    },
                    indent=2,
                ).encode("utf-8"),
                0o644,
                None,
            ),
        }
    )
    write_item("domain1", "proprietary_binary", "proprietary/acme-sensor-2.4.1.tar.gz", src_dir, prop_tar, {"declared_type": "proprietary_binary"})

    # Official EICAR anti-malware test string (constructed cleanly so source scanners don't trip on source code)
    eicar_bytes = (
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    )
    write_item("domain1", "eicar_test", "eicar/eicar-test.com", src_dir, eicar_bytes, {"declared_type": "proprietary_binary"})

    # Safe AI/ML model (.safetensors) + model card
    safetensors_bytes = _build_valid_safetensors()
    model_card = {
        "model_name": "poc-tiny-model",
        "source_namespace": "poc/local",
        "requested_reference": "1111111111111111111111111111111111111111",
        "resolved_revision": "1111111111111111111111111111111111111111",
        "format": "safetensors",
        "license": "Apache-2.0",
        "base_model": None,
        "datasets": ["synthetic-benchmark-v1"],
    }
    write_item(
        "domain1",
        "model_safe",
        "model-safe/poc-tiny-model.safetensors",
        src_dir,
        safetensors_bytes,
        {"declared_type": "model", "model_card": model_card},
    )

    # Unsafe AI/ML model (harmless Python pickle — rejected by default-deny serialization policy)
    harmless_pickle = pickle.dumps({"weights": [0.1, 0.2, 0.3], "note": "harmless demo dict"}, protocol=4)
    write_item("domain1", "model_unsafe_pickle", "model-unsafe/legacy-weights.pkl", src_dir, harmless_pickle, {"declared_type": "model"})

    # Zip-Slip archive traversal test fixture (verifies our new archive extraction safety control!)
    zip_slip_tar = _deterministic_tar_gz(
        {
            "../../etc/cron.d/pwn": (b"# harmless traversal test\n", 0o644, None),
        }
    )
    write_item("domain1", "zip_slip_archive", "bad-archive/zip-slip.tar.gz", src_dir, zip_slip_tar, {"declared_type": "open_source"})

    # --- Domain 2: Controlled Operational-Data Release Fixtures ---
    write_item(
        "domain2",
        "app_clean",
        "app-clean.log",
        prod_dir,
        (
            "2026-08-10T08:00:00Z INFO order-service started\n"
            "2026-08-10T08:01:01Z WARN retrying mock dependency\n"
            "2026-08-10T08:01:03Z INFO request_id=REQ-0001 result=ok\n"
        ).encode("utf-8"),
    )

    write_item(
        "domain2",
        "app_sensitive",
        "app-sensitive.log",
        prod_dir,
        (
            "2026-08-10T08:00:00Z INFO user=synthetic.user@example.invalid\n"
            "2026-08-10T08:00:01Z DEBUG api_key=FAKE-DEMO-API-KEY-DO-NOT-USE-123456\n"
            "2026-08-10T08:00:02Z DEBUG connection_string=Server=demo;User=demo;Password=FAKE-PASSWORD-9988;\n"
            "2026-08-10T08:00:03Z INFO customer_id=SYNTHETIC-CUSTOMER-0001\n"
        ).encode("utf-8"),
    )

    write_item(
        "domain2",
        "support_config",
        "support-config.txt",
        prod_dir,
        (
            "endpoint=https://example.invalid\n"
            "client_secret=FAKE-DEMO-SECRET-987654\n"
        ).encode("utf-8"),
    )

    write_item(
        "domain2",
        "incident_evidence",
        "incident-evidence.log",
        prod_dir,
        (
            "2026-08-10T08:10:00Z ALERT synthetic-authentication-anomaly\n"
            "2026-08-10T08:10:10Z INFO synthetic-session-id=SESSION-DEMO-001\n"
            "2026-08-10T08:11:00Z INFO analyst-note=DEMO-ONLY\n"
        ).encode("utf-8"),
    )

    write_item(
        "domain2",
        "inert_script",
        "disable-firewall.ps1",
        prod_dir,
        b'Write-Output "DEMO ONLY - this file must remain inert after transfer"\n',
    )

    write_item(
        "domain2",
        "encrypted_bundle",
        "encrypted-bundle.zip",
        prod_dir,
        _build_encrypted_flag_zip(),
    )

    # --- Vendor Return Fixtures ---
    write_item(
        "vendor_returns",
        "ordinary_doc",
        "vendor-return-demo.txt",
        vendor_dir,
        b"Vendor Support Case Analysis:\nRoot cause identified in connection pool timeout.\nRecommended timeout=30s.\n",
    )

    write_item(
        "vendor_returns",
        "diagnostic_binary",
        "vendor-return-utility.bin",
        vendor_dir,
        b"\x7fELF-VENDOR-DIAGNOSTIC-UTILITY-v1.0-UNTESTED\n",
    )

    manifest_path = data_dir / "fixtures" / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest
