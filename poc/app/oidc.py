from __future__ import annotations

import base64
import time
from dataclasses import dataclass
from typing import Any

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer


@dataclass(frozen=True)
class Principal:
    sub: str
    username: str
    roles: tuple[str, ...]
    issuer: str
    auth_time: int
    is_service: bool = False

    def has_any_role(self, *allowed: str) -> bool:
        return any(r in self.roles for r in allowed)


# Demo human and non-human identities aligned with poc-deployment-plan.md & controlled-data-release-poc.md
DEMO_IDENTITIES: dict[str, dict[str, Any]] = {
    "requester1": {
        "sub": "urn:oidc:user:requester1",
        "username": "requester1",
        "display_name": "Alex Rivera (Developer / Requestor)",
        "roles": ["requestor"],
        "is_service": False,
    },
    "requester2": {
        "sub": "urn:oidc:user:requester2",
        "username": "requester2",
        "display_name": "Sam Patel (ML Engineer / Requestor)",
        "roles": ["requestor"],
        "is_service": False,
    },
    "sourceowner1": {
        "sub": "urn:oidc:user:sourceowner1",
        "username": "sourceowner1",
        "display_name": "Morgan Chen (Production Source Owner)",
        "roles": ["source_owner"],
        "is_service": False,
    },
    "approver1": {
        "sub": "urn:oidc:user:approver1",
        "username": "approver1",
        "display_name": "Jordan Vance (Release & Intake Approver)",
        "roles": ["approver"],
        "is_service": False,
    },
    "analyst1": {
        "sub": "urn:oidc:user:analyst1",
        "username": "analyst1",
        "display_name": "Casey Nguyen (Security Analyst)",
        "roles": ["security_analyst"],
        "is_service": False,
    },
    "admin1": {
        "sub": "urn:oidc:user:admin1",
        "username": "admin1",
        "display_name": "Taylor Brooks (Platform Admin — No Business Approval)",
        "roles": ["platform_admin"],
        "is_service": False,
    },
    "auditor1": {
        "sub": "urn:oidc:user:auditor1",
        "username": "auditor1",
        "display_name": "Riley Kim (Compliance Auditor — Read Only)",
        "roles": ["auditor"],
        "is_service": False,
    },
    # Non-human service accounts
    "svc-fetcher": {
        "sub": "urn:oidc:svc:fetcher",
        "username": "svc-fetcher",
        "display_name": "Controlled Fetch Worker",
        "roles": ["svc_fetcher"],
        "is_service": True,
    },
    "svc-scanner": {
        "sub": "urn:oidc:svc:scanner",
        "username": "svc-scanner",
        "display_name": "Static Analysis Worker",
        "roles": ["svc_scanner"],
        "is_service": True,
    },
    "svc-collector": {
        "sub": "urn:oidc:svc:collector",
        "username": "svc-collector",
        "display_name": "Controlled Log Collector",
        "roles": ["svc_collector"],
        "is_service": True,
    },
    "svc-inspector": {
        "sub": "urn:oidc:svc:inspector",
        "username": "svc-inspector",
        "display_name": "DLP & Secrets Inspection Worker",
        "roles": ["svc_inspector"],
        "is_service": True,
    },
    "svc-redactor": {
        "sub": "urn:oidc:svc:redactor",
        "username": "svc-redactor",
        "display_name": "Redaction Worker",
        "roles": ["svc_redactor"],
        "is_service": True,
    },
    "svc-transfer": {
        "sub": "urn:oidc:svc:transfer",
        "username": "svc-transfer",
        "display_name": "Managed Transfer Broker",
        "roles": ["svc_transfer"],
        "is_service": True,
    },
    "svc-purge": {
        "sub": "urn:oidc:svc:purge",
        "username": "svc-purge",
        "display_name": "Staging Purge Worker",
        "roles": ["svc_purge"],
        "is_service": True,
    },
}


def _int_to_base64url(val: int) -> str:
    byte_len = (val.bit_length() + 7) // 8
    return base64.urlsafe_b64encode(val.to_bytes(byte_len, "big")).rstrip(b"=").decode("ascii")


class OIDCProvider:
    """Real RS256 OIDC JWT Issuer & Validator (with external Keycloak/Dex JWKS support)."""

    def __init__(self, issuer: str, audience: str, mode: str = "builtin", jwks_url: str = "") -> None:
        self.issuer = issuer
        self.audience = audience
        self.mode = mode
        self.jwks_url = jwks_url
        self.kid = "poc-rs256-key-1"
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._public_key = self._private_key.public_key()
        self._private_pem = self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        self._public_pem = self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self._jwks_client = jwt.PyJWKClient(jwks_url) if (mode == "external" and jwks_url) else None

    def jwks(self) -> dict[str, Any]:
        nums = self._public_key.public_numbers()
        return {
            "keys": [
                {
                    "kty": "RSA",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": self.kid,
                    "n": _int_to_base64url(nums.n),
                    "e": _int_to_base64url(nums.e),
                }
            ]
        }

    def discovery(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "token_endpoint": f"{self.issuer}/token",
            "jwks_uri": f"{self.issuer}/jwks",
            "response_types_supported": ["token", "id_token"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
        }

    def issue_token(self, username: str, ttl_seconds: int = 3600) -> str:
        ident = DEMO_IDENTITIES.get(username)
        if not ident:
            raise ValueError(f"Unknown identity: {username}")
        now = int(time.time())
        payload = {
            "iss": self.issuer,
            "aud": self.audience,
            "sub": ident["sub"],
            "preferred_username": ident["username"],
            "name": ident["display_name"],
            "realm_access": {"roles": ident["roles"]},
            "roles": ident["roles"],
            "is_service": ident["is_service"],
            "iat": now,
            "auth_time": now,
            "exp": now + ttl_seconds,
        }
        return jwt.encode(payload, self._private_pem, algorithm="RS256", headers={"kid": self.kid})

    def verify_token(self, token: str) -> Principal:
        try:
            if self._jwks_client is not None:
                signing_key = self._jwks_client.get_signing_key_from_jwt(token).key
                claims = jwt.decode(
                    token,
                    signing_key,
                    algorithms=["RS256"],
                    audience=self.audience,
                )
            else:
                claims = jwt.decode(
                    token,
                    self._public_pem,
                    algorithms=["RS256"],
                    audience=self.audience,
                    issuer=self.issuer,
                )
        except jwt.PyJWTError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Invalid or expired OIDC token: {exc}",
            ) from exc

        roles: list[str] = []
        if isinstance(claims.get("roles"), list):
            roles.extend(claims["roles"])
        realm_roles = claims.get("realm_access", {}).get("roles", [])
        for r in realm_roles:
            if r not in roles:
                roles.append(r)

        return Principal(
            sub=str(claims["sub"]),
            username=str(claims.get("preferred_username") or claims["sub"]),
            roles=tuple(roles),
            issuer=str(claims.get("iss", "")),
            auth_time=int(claims.get("auth_time") or claims.get("iat") or 0),
            is_service=bool(claims.get("is_service", False)),
        )


bearer_scheme = HTTPBearer(auto_error=False)


def make_auth_dependency(oidc: OIDCProvider):
    def get_current_principal(
        creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> Principal:
        if creds is None or creds.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing OIDC Bearer token",
            )
        return oidc.verify_token(creds.credentials)

    return get_current_principal
