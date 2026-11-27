from __future__ import annotations

import hashlib
import ipaddress
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx


@dataclass(frozen=True)
class FetchResult:
    ok: bool
    data: bytes
    sha256: str
    size_bytes: int
    acquisition_evidence: dict[str, Any]
    failure_reason: str | None = None


class ControlledFetcher:
    """SSRF-hardened controlled downloader that validates scheme, host allowlist, DNS, and IP ranges on every hop."""

    def __init__(
        self,
        allowlist_cfg: dict[str, Any],
        blocklist_cfg: dict[str, Any],
        in_process_client: httpx.Client | None = None,
    ) -> None:
        self.allowed_hosts = {h.lower() for h in allowlist_cfg.get("allowed_hosts", [])}
        self.allowed_schemes = {s.lower() for s in allowlist_cfg.get("allowed_schemes", ["http", "https"])}
        self.max_redirects = int(allowlist_cfg.get("max_redirects", 3))
        self.max_download_bytes = int(allowlist_cfg.get("max_download_bytes", 52_428_800))
        self.mock_exceptions = allowlist_cfg.get("mock_source_exceptions", [])

        self.blocked_networks = [
            ipaddress.ip_network(cidr, strict=False)
            for cidr in blocklist_cfg.get("blocked_cidrs", [])
        ]
        self.blocked_hostnames = {h.lower() for h in blocklist_cfg.get("blocked_hostnames", [])}
        self._client = in_process_client

    def _is_explicit_mock_exception(self, host: str, port: int, path: str) -> bool:
        for exc in self.mock_exceptions:
            if exc.get("host", "").lower() != host.lower():
                continue
            if "port" in exc and int(exc["port"]) != port:
                continue
            prefix = exc.get("path_prefix")
            if prefix and not path.startswith(prefix):
                continue
            return True
        return False

    def _validate_url_hop(self, url: str) -> tuple[bool, str, dict[str, Any]]:
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        port = parsed.port or (443 if scheme == "https" else 80)

        hop_info: dict[str, Any] = {
            "url": url,
            "scheme": scheme,
            "host": host,
            "port": port,
            "path": path,
            "resolved_ips": [],
        }

        if scheme not in self.allowed_schemes:
            return False, f"Disallowed URL scheme '{scheme}'", hop_info

        if not host:
            return False, "Missing hostname in URL", hop_info

        if host in self.blocked_hostnames:
            return False, f"Blocked hostname '{host}' (SSRF policy)", hop_info

        # Check raw IP literal BEFORE allowlist so RFC1918/loopback/metadata literals are caught clearly
        is_mock_exc = self._is_explicit_mock_exception(host, port, path)
        try:
            ip_lit = ipaddress.ip_address(host)
            hop_info["resolved_ips"] = [str(ip_lit)]
            if not is_mock_exc:
                for net in self.blocked_networks:
                    if ip_lit in net:
                        return (
                            False,
                            f"SSRF blocked: destination IP {ip_lit} matches restricted network {net}",
                            hop_info,
                        )
        except ValueError:
            pass

        if host not in self.allowed_hosts:
            return False, f"Host '{host}' is not in fetch allowlist", hop_info

        # Resolve DNS when not using an in-process test transport for synthetic `.poc.local` names
        if not hop_info["resolved_ips"]:
            try:
                infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
                ips = sorted({item[4][0] for item in infos})
                hop_info["resolved_ips"] = ips
            except socket.gaierror:
                if self._client is not None and is_mock_exc:
                    hop_info["resolved_ips"] = ["127.0.0.1 (in-process-mock)"]
                else:
                    return False, f"DNS resolution failed for '{host}'", hop_info

            if not is_mock_exc:
                for ip_str in hop_info["resolved_ips"]:
                    if " " in ip_str:
                        continue
                    ip_obj = ipaddress.ip_address(ip_str)
                    for net in self.blocked_networks:
                        if ip_obj in net:
                            return (
                                False,
                                f"SSRF blocked: resolved IP {ip_obj} for '{host}' matches restricted network {net}",
                                hop_info,
                            )

        hop_info["mock_source_exception_applied"] = is_mock_exc
        return True, "ALLOWED", hop_info

    def fetch(self, source_url: str) -> FetchResult:
        started_at = datetime.now(timezone.utc).isoformat()
        redirect_chain: list[dict[str, Any]] = []
        current_url = source_url

        own_client = self._client is None
        client = self._client or httpx.Client(follow_redirects=False, timeout=15.0)
        try:
            for hop_idx in range(self.max_redirects + 1):
                allowed, reason, hop_meta = self._validate_url_hop(current_url)
                hop_meta["hop"] = hop_idx
                hop_meta["policy_verdict"] = "ALLOWED" if allowed else "DENIED"
                hop_meta["policy_reason"] = reason
                redirect_chain.append(hop_meta)

                if not allowed:
                    return FetchResult(
                        ok=False,
                        data=b"",
                        sha256="",
                        size_bytes=0,
                        acquisition_evidence={
                            "requested_url": source_url,
                            "started_at": started_at,
                            "completed_at": datetime.now(timezone.utc).isoformat(),
                            "redirect_chain": redirect_chain,
                            "blocked_by_policy": True,
                        },
                        failure_reason=reason,
                    )

                with client.stream("GET", current_url, follow_redirects=False) as resp:
                    hop_meta["status_code"] = resp.status_code
                    if resp.status_code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location")
                        if not loc:
                            return FetchResult(
                                ok=False,
                                data=b"",
                                sha256="",
                                size_bytes=0,
                                acquisition_evidence={
                                    "requested_url": source_url,
                                    "redirect_chain": redirect_chain,
                                },
                                failure_reason="Redirect response missing Location header",
                            )
                        if hop_idx >= self.max_redirects:
                            return FetchResult(
                                ok=False,
                                data=b"",
                                sha256="",
                                size_bytes=0,
                                acquisition_evidence={
                                    "requested_url": source_url,
                                    "redirect_chain": redirect_chain,
                                },
                                failure_reason=f"Exceeded max_redirects ({self.max_redirects})",
                            )
                        current_url = urljoin(current_url, loc)
                        continue

                    if resp.status_code != 200:
                        return FetchResult(
                            ok=False,
                            data=b"",
                            sha256="",
                            size_bytes=0,
                            acquisition_evidence={
                                "requested_url": source_url,
                                "redirect_chain": redirect_chain,
                            },
                            failure_reason=f"Upstream returned HTTP {resp.status_code}",
                        )

                    hasher = hashlib.sha256()
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes(chunk_size=65536):
                        total += len(chunk)
                        if total > self.max_download_bytes:
                            return FetchResult(
                                ok=False,
                                data=b"",
                                sha256="",
                                size_bytes=total,
                                acquisition_evidence={
                                    "requested_url": source_url,
                                    "redirect_chain": redirect_chain,
                                },
                                failure_reason=f"Download exceeded max_download_bytes ({self.max_download_bytes})",
                            )
                        hasher.update(chunk)
                        chunks.append(chunk)

                    payload = b"".join(chunks)
                    digest = hasher.hexdigest()
                    return FetchResult(
                        ok=True,
                        data=payload,
                        sha256=digest,
                        size_bytes=total,
                        acquisition_evidence={
                            "requested_url": source_url,
                            "final_url": current_url,
                            "started_at": started_at,
                            "completed_at": datetime.now(timezone.utc).isoformat(),
                            "redirect_chain": redirect_chain,
                            "response_headers": {
                                k.lower(): v
                                for k, v in resp.headers.items()
                                if k.lower() in {"content-type", "content-length", "etag", "server"}
                            },
                            "byte_count": total,
                            "sha256": digest,
                        },
                    )
        except Exception as exc:
            return FetchResult(
                ok=False,
                data=b"",
                sha256="",
                size_bytes=0,
                acquisition_evidence={
                    "requested_url": source_url,
                    "started_at": started_at,
                    "redirect_chain": redirect_chain,
                },
                failure_reason=f"Network/transport failure: {exc}",
            )
        finally:
            if own_client:
                client.close()

        return FetchResult(
            ok=False,
            data=b"",
            sha256="",
            size_bytes=0,
            acquisition_evidence={"requested_url": source_url, "redirect_chain": redirect_chain},
            failure_reason="Unexpected end of fetch loop",
        )
