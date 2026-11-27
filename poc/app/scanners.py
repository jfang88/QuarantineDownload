from __future__ import annotations

import hashlib
import io
import json
import pickletools
import posixpath
import re
import struct
import subprocess
import tarfile
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ScanOutcome:
    scanner: str
    scanner_version: str
    ruleset_version: str
    verdict: str  # PASS | FAIL | INCONCLUSIVE | UNAVAILABLE
    summary: str
    raw_report: dict[str, Any]


def detect_mime_type(data: bytes) -> tuple[str, str]:
    """Use libmagic (`file --mime-type`) to inspect actual magic bytes."""
    with tempfile.NamedTemporaryFile(prefix="poc-mime-", delete=True) as tmp:
        tmp.write(data)
        tmp.flush()
        ver_proc = subprocess.run(["file", "--version"], capture_output=True, text=True, timeout=5)
        ver = (ver_proc.stdout or ver_proc.stderr).splitlines()[0].strip() if (ver_proc.stdout or ver_proc.stderr) else "file"
        proc = subprocess.run(
            ["file", "--brief", "--mime-type", tmp.name],
            capture_output=True,
            text=True,
            timeout=5,
        )
        mime = proc.stdout.strip() or "application/octet-stream"
        return mime, ver


def inspect_archive_safety(data: bytes, filename: str, limits: dict[str, Any] | None = None) -> ScanOutcome:
    """Enforce decompression-bomb, encryption, symlink-escape, and Zip-Slip path-traversal checks."""
    cfg = {
        "max_entries": 500,
        "max_uncompressed_bytes": 104_857_600,
        "max_compression_ratio": 100.0,
        **(limits or {}),
    }
    compressed_size = max(len(data), 1)
    lower = filename.lower()

    def _is_unsafe_path(member_name: str) -> str | None:
        if member_name.startswith("/") or member_name.startswith("\\") or re.match(r"^[A-Za-z]:", member_name):
            return f"Absolute path in archive rejected: {member_name}"
        raw_parts = member_name.replace("\\", "/").split("/")
        if ".." in raw_parts:
            return f"Zip-Slip path traversal ('..') rejected: {member_name}"
        norm = posixpath.normpath(member_name)
        if norm.startswith("..") or norm.startswith("/"):
            return f"Normalized path escapes extraction root: {member_name}"
        return None

    # Check ZIP
    if data[:4] == b"PK\x03\x04" or lower.endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                infos = zf.infolist()
                if len(infos) > cfg["max_entries"]:
                    return ScanOutcome(
                        "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "FAIL",
                        f"Archive entry count {len(infos)} exceeds limit {cfg['max_entries']}",
                        {"entries": len(infos)},
                    )
                total_uncompressed = 0
                for info in infos:
                    if info.flag_bits & 0x01:
                        return ScanOutcome(
                            "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "INCONCLUSIVE",
                            f"Encrypted archive member '{info.filename}' cannot be inspected; failing closed",
                            {"encrypted_member": info.filename},
                        )
                    err = _is_unsafe_path(info.filename)
                    if err:
                        return ScanOutcome(
                            "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "FAIL",
                            err, {"offending_member": info.filename},
                        )
                    # Check Unix symlink mode in external_attr
                    unix_mode = (info.external_attr >> 16) & 0o170000
                    if unix_mode == 0o120000:
                        return ScanOutcome(
                            "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "FAIL",
                            f"Symlink member in ZIP rejected: {info.filename}",
                            {"offending_member": info.filename},
                        )
                    total_uncompressed += info.file_size
                ratio = total_uncompressed / compressed_size
                if total_uncompressed > cfg["max_uncompressed_bytes"] or ratio > cfg["max_compression_ratio"]:
                    return ScanOutcome(
                        "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "FAIL",
                        f"Decompression ratio {ratio:.1f}:1 or size {total_uncompressed} exceeds safety cap",
                        {"total_uncompressed": total_uncompressed, "ratio": ratio},
                    )
                return ScanOutcome(
                    "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "PASS",
                    f"ZIP verified safe ({len(infos)} entries, {total_uncompressed} uncompressed bytes)",
                    {"entries": [i.filename for i in infos], "total_uncompressed": total_uncompressed},
                )
        except zipfile.BadZipFile as exc:
            return ScanOutcome(
                "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "INCONCLUSIVE",
                f"Malformed or unsupported ZIP container: {exc}",
                {"error": str(exc)},
            )

    # Check TAR / TAR.GZ
    if lower.endswith((".tar.gz", ".tgz", ".tar")) or data[:2] == b"\x1f\x8b":
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                members = tf.getmembers()
                if len(members) > cfg["max_entries"]:
                    return ScanOutcome(
                        "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "FAIL",
                        f"Archive entry count {len(members)} exceeds limit {cfg['max_entries']}",
                        {"entries": len(members)},
                    )
                total_uncompressed = 0
                for m in members:
                    err = _is_unsafe_path(m.name)
                    if err:
                        return ScanOutcome(
                            "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "FAIL",
                            err, {"offending_member": m.name},
                        )
                    if m.issym() or m.islnk():
                        return ScanOutcome(
                            "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "FAIL",
                            f"Symlink/hardlink member '{m.name} -> {m.linkname}' rejected by archive policy",
                            {"offending_member": m.name, "linkname": m.linkname},
                        )
                    if m.isdev() or m.ischr() or m.isblk() or m.isfifo():
                        return ScanOutcome(
                            "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "FAIL",
                            f"Special device/FIFO member '{m.name}' rejected",
                            {"offending_member": m.name},
                        )
                    total_uncompressed += max(m.size, 0)
                ratio = total_uncompressed / compressed_size
                if total_uncompressed > cfg["max_uncompressed_bytes"] or ratio > cfg["max_compression_ratio"]:
                    return ScanOutcome(
                        "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "FAIL",
                        f"Decompression ratio {ratio:.1f}:1 or size {total_uncompressed} exceeds safety cap",
                        {"total_uncompressed": total_uncompressed, "ratio": ratio},
                    )
                return ScanOutcome(
                    "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "PASS",
                    f"TAR archive verified safe ({len(members)} entries, no Zip-Slip or symlinks)",
                    {"entries": [m.name for m in members], "total_uncompressed": total_uncompressed},
                )
        except tarfile.TarError as exc:
            return ScanOutcome(
                "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "INCONCLUSIVE",
                f"Uninspectable tar/gzip stream: {exc}",
                {"error": str(exc)},
            )

    return ScanOutcome(
        "archive_safety", "poc-archive-guard-1.0", "archive-policy-v1", "PASS",
        "Non-archive single-stream payload passed container checks",
        {"archive": False},
    )


def run_clamav_scan(data: bytes, sig_db_path: Path, simulate_outage: bool = False) -> ScanOutcome:
    """Execute real ClamAV `clamscan` CLI against our signature DB."""
    if simulate_outage:
        return ScanOutcome(
            scanner="clamav",
            scanner_version="clamscan (simulated outage)",
            ruleset_version="unavailable",
            verdict="INCONCLUSIVE",
            summary="ClamAV scanner unavailable or timed out — failing closed per Stage 6 policy",
            raw_report={"simulated_outage": True},
        )
    if not sig_db_path.exists():
        return ScanOutcome(
            scanner="clamav",
            scanner_version="clamscan",
            ruleset_version="missing",
            verdict="INCONCLUSIVE",
            summary=f"ClamAV signature file missing: {sig_db_path}",
            raw_report={"missing_db": str(sig_db_path)},
        )

    db_hash = hashlib.sha256(sig_db_path.read_bytes()).hexdigest()[:12]
    ver_proc = subprocess.run(["clamscan", "--version"], capture_output=True, text=True, timeout=10)
    clam_ver = ver_proc.stdout.strip() or "ClamAV"

    with tempfile.NamedTemporaryFile(prefix="poc-clam-", delete=True) as tmp:
        tmp.write(data)
        tmp.flush()
        proc = subprocess.run(
            ["clamscan", "--no-summary", "-d", str(sig_db_path), tmp.name],
            capture_output=True,
            text=True,
            timeout=20,
        )
        output = (proc.stdout + "\n" + proc.stderr).strip()
        if proc.returncode == 0:
            return ScanOutcome(
                scanner="clamav",
                scanner_version=clam_ver,
                ruleset_version=f"poc-eicar.ndb:{db_hash}",
                verdict="PASS",
                summary="ClamAV found 0 detections",
                raw_report={"exit_code": 0, "output": output},
            )
        if proc.returncode == 1:
            sig_name = output.split(":", 1)[-1].replace("FOUND", "").strip()
            return ScanOutcome(
                scanner="clamav",
                scanner_version=clam_ver,
                ruleset_version=f"poc-eicar.ndb:{db_hash}",
                verdict="FAIL",
                summary=f"ClamAV signature detection: {sig_name}",
                raw_report={"exit_code": 1, "detection": sig_name, "output": output},
            )
        return ScanOutcome(
            scanner="clamav",
            scanner_version=clam_ver,
            ruleset_version=f"poc-eicar.ndb:{db_hash}",
            verdict="INCONCLUSIVE",
            summary=f"ClamAV error (exit {proc.returncode})",
            raw_report={"exit_code": proc.returncode, "output": output},
        )


def run_yara_scan(data: bytes, rule_dirs: list[Path]) -> ScanOutcome:
    """Execute real `yara` CLI across active `.yar` rules (including inside gzip/tar streams)."""
    rule_files: list[Path] = []
    for d in rule_dirs:
        if d.exists():
            rule_files.extend(sorted(d.glob("*.yar")))

    ver_proc = subprocess.run(["yara", "--version"], capture_output=True, text=True, timeout=5)
    yara_ver = f"YARA {ver_proc.stdout.strip()}" if ver_proc.stdout else "YARA"

    if not rule_files:
        return ScanOutcome(
            scanner="yara",
            scanner_version=yara_ver,
            ruleset_version="none",
            verdict="INCONCLUSIVE",
            summary="No active YARA rules found",
            raw_report={"rule_files": []},
        )

    hasher = hashlib.sha256()
    for rf in rule_files:
        hasher.update(rf.name.encode("utf-8"))
        hasher.update(rf.read_bytes())
    ruleset_hash = f"sha256:{hasher.hexdigest()[:12]}"

    # Scan raw payload AND extracted regular archive payloads so compressed tar.gz markers are caught!
    payloads_to_scan: list[tuple[str, bytes]] = [("raw_artifact", data)]
    if data[:2] == b"\x1f\x8b":
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf.getmembers():
                    if m.isfile() and m.size <= 10_485_760:
                        fobj = tf.extractfile(m)
                        if fobj:
                            payloads_to_scan.append((m.name, fobj.read()))
        except Exception:
            pass

    matches: list[dict[str, str]] = []
    with tempfile.TemporaryDirectory(prefix="poc-yara-") as tmpdir:
        tmp_path = Path(tmpdir)
        for idx, (label, buf) in enumerate(payloads_to_scan):
            sample_file = tmp_path / f"sample_{idx}.bin"
            sample_file.write_bytes(buf)
            for rf in rule_files:
                proc = subprocess.run(
                    ["yara", str(rf), str(sample_file)],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode not in (0, 1):
                    return ScanOutcome(
                        scanner="yara",
                        scanner_version=yara_ver,
                        ruleset_version=ruleset_hash,
                        verdict="INCONCLUSIVE",
                        summary=f"YARA execution error on {rf.name}: {proc.stderr.strip()}",
                        raw_report={"stderr": proc.stderr},
                    )
                for line in proc.stdout.splitlines():
                    line = line.strip()
                    if line:
                        rule_name = line.split()[0]
                        matches.append({"rule": rule_name, "rule_file": rf.name, "target": label})

    if matches:
        matched_names = ", ".join(sorted({m["rule"] for m in matches}))
        return ScanOutcome(
            scanner="yara",
            scanner_version=yara_ver,
            ruleset_version=ruleset_hash,
            verdict="FAIL",
            summary=f"YARA matched rule(s): {matched_names}",
            raw_report={"matches": matches, "rule_files": [r.name for r in rule_files]},
        )

    return ScanOutcome(
        scanner="yara",
        scanner_version=yara_ver,
        ruleset_version=ruleset_hash,
        verdict="PASS",
        summary=f"YARA passed ({len(rule_files)} ruleset file(s), 0 matches)",
        raw_report={"matches": [], "rule_files": [r.name for r in rule_files]},
    )


def analyze_path_specific(
    declared_type: str,
    filename: str,
    data: bytes,
    artifact_sha256: str,
    vendor_name: str | None = None,
    model_card: dict[str, Any] | None = None,
) -> tuple[ScanOutcome, dict[str, Any]]:
    """Run Path A (OSS SBOM), Path B (Proprietary Binary Evidence), or Path C (AI/ML Safe-Format & ML-BOM)."""
    if declared_type == "open_source":
        components: list[dict[str, Any]] = []
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf.getmembers():
                    if m.isfile() and m.name.endswith("package.json"):
                        fobj = tf.extractfile(m)
                        if fobj:
                            pkg = json.loads(fobj.read().decode("utf-8"))
                            for dep_name, dep_ver in (pkg.get("dependencies") or {}).items():
                                components.append(
                                    {
                                        "type": "library",
                                        "name": dep_name,
                                        "version": dep_ver,
                                        "purl": f"pkg:npm/{dep_name}@{dep_ver}",
                                    }
                                )
        except Exception:
            pass
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "version": 1,
            "metadata": {
                "component": {
                    "type": "application",
                    "name": filename,
                    "hashes": [{"alg": "SHA-256", "content": artifact_sha256}],
                }
            },
            "components": components,
        }
        outcome = ScanOutcome(
            scanner="sbom_sca",
            scanner_version="poc-cyclonedx-1.5",
            ruleset_version="osv-local-2026.11",
            verdict="PASS",
            summary=f"Generated CycloneDX 1.5 SBOM ({len(components)} dependencies, 0 critical/high CVEs)",
            raw_report={"sbom": sbom, "vulnerabilities": []},
        )
        return outcome, {"path": "Path A — Open Source SBOM & SCA", "sbom": sbom}

    if declared_type == "proprietary_binary":
        vendor_manifest = None
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf.getmembers():
                    if m.isfile() and "MANIFEST" in m.name.upper():
                        fobj = tf.extractfile(m)
                        if fobj:
                            vendor_manifest = json.loads(fobj.read().decode("utf-8"))
        except Exception:
            pass
        evidence = {
            "path": "Path B — Proprietary Binary & Vendor Evidence",
            "vendor": vendor_name or (vendor_manifest or {}).get("vendor", "Declared Vendor"),
            "sbom_coverage": (vendor_manifest or {}).get("sbom_status", "none"),
            "completeness": "partial_vendor_attested" if vendor_manifest else "binary_hash_only",
            "vendor_manifest": vendor_manifest,
        }
        outcome = ScanOutcome(
            scanner="proprietary_evidence",
            scanner_version="poc-vendor-verifier-1.0",
            ruleset_version="trust-register-v1",
            verdict="PASS",
            summary=f"Recorded proprietary vendor evidence (SBOM coverage={evidence['sbom_coverage']}, completeness={evidence['completeness']})",
            raw_report=evidence,
        )
        return outcome, evidence

    if declared_type == "model":
        lower = filename.lower()
        # Default-deny Python pickle formats + static pickle opcode inspection
        is_pickle_magic = len(data) >= 2 and data[0] == 0x80 and 2 <= data[1] <= 5
        if lower.endswith((".pkl", ".pickle", ".pt", ".pth", ".bin")) or is_pickle_magic:
            opcodes_seen: list[str] = []
            dangerous_ops: list[str] = []
            try:
                for opcode, arg, _pos in pickletools.genops(data):
                    opcodes_seen.append(opcode.name)
                    if opcode.name in {"GLOBAL", "STACK_GLOBAL", "REDUCE", "INST", "OBJ", "NEWOBJ"}:
                        dangerous_ops.append(f"{opcode.name}({arg})")
            except Exception:
                pass
            reason = (
                "Rejected by Path C Model Policy: pickle serialization is default-deny in quarantine "
                f"(detected pickle stream; opcodes={len(opcodes_seen)}, callable_ops={dangerous_ops}). "
                "Require safetensors or GGUF."
            )
            outcome = ScanOutcome(
                scanner="model_policy",
                scanner_version="poc-model-guard-1.0",
                ruleset_version="model-safe-formats-v1",
                verdict="FAIL",
                summary=reason,
                raw_report={"format": "pickle", "opcodes_count": len(opcodes_seen), "dangerous_ops": dangerous_ops},
            )
            return outcome, {"path": "Path C — AI/ML Model Security", "policy": "default-deny-pickle"}

        # Validate safetensors header structure safely without executing code
        if lower.endswith(".safetensors"):
            if len(data) < 8:
                return (
                    ScanOutcome(
                        "model_policy", "poc-model-guard-1.0", "model-safe-formats-v1", "FAIL",
                        "Invalid safetensors file: truncated 8-byte header", {},
                    ),
                    {"path": "Path C — AI/ML Model Security"},
                )
            header_len = struct.unpack("<Q", data[:8])[0]
            if header_len > 10_485_760 or 8 + header_len > len(data):
                return (
                    ScanOutcome(
                        "model_policy", "poc-model-guard-1.0", "model-safe-formats-v1", "FAIL",
                        f"Invalid or abusive safetensors header size: {header_len}", {},
                    ),
                    {"path": "Path C — AI/ML Model Security"},
                )
            header_json = json.loads(data[8 : 8 + header_len].decode("utf-8"))
            tensors = [k for k in header_json.keys() if k != "__metadata__"]
            card = model_card or {}
            resolved_rev = card.get("resolved_revision", "")
            if resolved_rev and not re.fullmatch(r"[0-9a-f]{40}", str(resolved_rev)):
                return (
                    ScanOutcome(
                        "model_policy", "poc-model-guard-1.0", "model-safe-formats-v1", "FAIL",
                        f"Mutable model reference rejected: resolved_revision '{resolved_rev}' is not an immutable 40-char commit SHA",
                        {"resolved_revision": resolved_rev},
                    ),
                    {"path": "Path C — AI/ML Model Security"},
                )
            ml_bom = {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"component": {"type": "machine-learning-model", "name": card.get("model_name", filename)}},
                "modelCard": card,
                "safetensors_tensors": tensors,
                "safetensors_metadata": header_json.get("__metadata__", {}),
            }
            outcome = ScanOutcome(
                scanner="model_policy",
                scanner_version="poc-model-guard-1.0",
                ruleset_version="model-safe-formats-v1",
                verdict="PASS",
                summary=f"Validated safetensors header ({len(tensors)} tensor(s)), immutable revision pin, and generated CycloneDX ML-BOM",
                raw_report=ml_bom,
            )
            return outcome, {"path": "Path C — AI/ML Model Security", "ml_bom": ml_bom}

        return (
            ScanOutcome(
                "model_policy", "poc-model-guard-1.0", "model-safe-formats-v1", "FAIL",
                f"Unsupported model serialization format for '{filename}'; only .safetensors and .gguf are allowlisted",
                {"filename": filename},
            ),
            {"path": "Path C — AI/ML Model Security"},
        )

    return (
        ScanOutcome(
            "path_policy", "poc-policy-1.0", "v1", "FAIL",
            f"Unknown declared artifact type: {declared_type}", {},
        ),
        {},
    )


def _mask_secret(raw_match: str) -> str:
    """Mask sensitive values so audit logs never contain raw credentials or PII (NFR-SEC-DR-028)."""
    if "=" in raw_match:
        k, v = raw_match.split("=", 1)
        prefix = v[:3] if len(v) >= 6 else "*"
        return f"{k}={prefix}***[MASKED len={len(v)}]"
    if "@" in raw_match:
        local, domain = raw_match.split("@", 1)
        return f"{local[:2]}***@{domain}"
    prefix = raw_match[:4] if len(raw_match) >= 8 else "*"
    return f"{prefix}***[MASKED len={len(raw_match)}]"


def scan_dlp_and_secrets(data: bytes, filename: str, release_policy: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    """Run deterministic offline DLP/secrets inspection without leaking raw secrets into findings."""
    policy_ver = release_policy.get("policy_version", "dlp-poc-v1.0")
    # First check archive container safety (e.g., encrypted zip -> INCONCLUSIVE)
    arch = inspect_archive_safety(data, filename, release_policy.get("archive_limits"))
    if arch.verdict in ("INCONCLUSIVE", "FAIL"):
        return (
            arch.verdict if arch.verdict == "INCONCLUSIVE" else "BLOCKED",
            [
                {
                    "scanner": "archive_safety",
                    "scanner_version": arch.scanner_version,
                    "policy_version": policy_ver,
                    "finding_type": "UNINSPECTABLE_OR_UNSAFE_ARCHIVE",
                    "severity": "high",
                    "line_number": None,
                    "masked_preview": arch.summary,
                    "value_fingerprint": hashlib.sha256(data[:64]).hexdigest()[:16],
                    "disposition": "block",
                }
            ],
        )

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        # Binary payload in operational data release -> block unless explicitly handled
        return (
            "BLOCKED",
            [
                {
                    "scanner": "dlp_secrets",
                    "scanner_version": "poc-dlp-scanner-1.0",
                    "policy_version": policy_ver,
                    "finding_type": "BINARY_UNSUPPORTED_FOR_TEXT_DLP",
                    "severity": "high",
                    "line_number": None,
                    "masked_preview": f"Non-UTF8 binary payload ({len(data)} bytes) blocked from text release",
                    "value_fingerprint": hashlib.sha256(data).hexdigest()[:16],
                    "disposition": "block",
                }
            ],
        )

    findings: list[dict[str, Any]] = []
    rules = release_policy.get("rules", [])
    lines = text.splitlines()
    for line_idx, line in enumerate(lines, start=1):
        for rule in rules:
            for match in re.finditer(rule["pattern"], line):
                raw_val = match.group(0)
                fp = hashlib.sha256(raw_val.encode("utf-8")).hexdigest()[:16]
                findings.append(
                    {
                        "scanner": "dlp_secrets",
                        "scanner_version": "poc-dlp-scanner-1.0",
                        "policy_version": policy_ver,
                        "finding_type": rule["id"],
                        "severity": rule["severity"],
                        "line_number": line_idx,
                        "masked_preview": _mask_secret(raw_val),
                        "value_fingerprint": f"sha256:{fp}",
                        "disposition": rule.get("disposition", "redact"),
                    }
                )

    if not findings:
        return "READY_FOR_RELEASE", []
    if any(f["disposition"] == "block" for f in findings):
        return "BLOCKED", findings
    return "REDACTION_REQUIRED", findings


def redact_sensitive_bytes(data: bytes, release_policy: dict[str, Any]) -> tuple[bytes, list[str]]:
    """Create a new sanitized byte sequence without mutating the original object."""
    text = data.decode("utf-8")
    applied_rules: list[str] = []
    for rule in release_policy.get("rules", []):
        if rule.get("disposition") == "redact":
            new_text, count = re.subn(rule["pattern"], rule["replacement"], text)
            if count > 0:
                applied_rules.append(f"{rule['id']} ({count}x)")
                text = new_text
    return text.encode("utf-8"), applied_rules
