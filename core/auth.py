"""Zero-trust multi-tenant API key authentication and role authorization."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import json
import os
import secrets
from threading import Lock
from typing import Any
import uuid

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastapi import HTTPException, Request

from core.storage import ArchonStore


_CLEARANCE_RANK = {
    "PUBLIC": 0,
    "INTERNAL": 1,
    "CONFIDENTIAL": 2,
    "SECRET": 3,
}


@dataclass
class AuthContext:
    """Resolved tenant, agent & role context derived strictly from authenticated credentials."""

    tenant_id: str
    role: str  # "admin" | "agent"
    key_id: str
    key_name: str
    plan: str
    monthly_quota: int
    expires_at: str | None = None
    agent_id: str | None = None
    scopes: tuple[str, ...] = ()
    abac_attrs: dict[str, Any] = field(default_factory=dict)
    auth_method: str = "api_key"


def generate_api_key(role: str = "agent") -> str:
    """Generate a high-entropy prefixed API key."""
    prefix = "arch_adm_" if role == "admin" else "arch_agt_"
    return f"{prefix}{secrets.token_urlsafe(24)}"


def _is_expired(expires_at: str | None) -> bool:
    if not expires_at:
        return False
    try:
        exp_dt = datetime.fromisoformat(expires_at)
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) >= exp_dt
    except ValueError:
        return True


class AuthManager:
    """Validates tenant API keys and Ed25519 short-lived agent capability tokens."""

    def __init__(
        self,
        store: ArchonStore,
        *,
        require_auth: bool = False,
        signing_private_key: Ed25519PrivateKey | None = None,
    ) -> None:
        self.store = store
        strict_env = os.environ.get("ARCHON_STRICT_AUTH", "").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        self.require_auth = bool(require_auth or strict_env)
        self._signing_key: Ed25519PrivateKey = signing_private_key or Ed25519PrivateKey.generate()
        self._verify_key: Ed25519PublicKey = self._signing_key.public_key()
        self._revoked_lock = Lock()
        self._revoked_tokens: set[str] = set()

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._verify_key

    def issue_agent_token(
        self,
        *,
        tenant_id: str,
        agent_id: str,
        role: str = "agent",
        scopes: tuple[str, ...] | list[str] = (),
        abac_attrs: dict[str, Any] | None = None,
        ttl_seconds: int = 300,
    ) -> dict[str, Any]:
        """Issue a short-lived Ed25519-signed capability token bound to a specific agent."""
        if role not in {"agent", "admin"}:
            raise ValueError("Role must be 'agent' or 'admin'.")
        if not agent_id or not agent_id.strip():
            raise ValueError("agent_id must be a non-empty string.")
        if ttl_seconds < 1 or ttl_seconds > 86400:
            raise ValueError("ttl_seconds must be between 1 and 86400.")

        now = datetime.now(timezone.utc)
        exp = now + timedelta(seconds=ttl_seconds)
        jti = f"tok_{uuid.uuid4().hex[:16]}"
        payload = {
            "jti": jti,
            "tenant_id": tenant_id,
            "agent_id": agent_id.strip(),
            "role": role,
            "scopes": list(scopes),
            "abac_attrs": dict(abac_attrs or {}),
            "iat": now.isoformat(),
            "exp": exp.isoformat(),
        }
        payload_bytes = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        sig_bytes = self._signing_key.sign(payload_bytes)
        token_str = (
            "arch_tok_"
            + base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode("ascii")
            + "."
            + base64.urlsafe_b64encode(sig_bytes).rstrip(b"=").decode("ascii")
        )
        return {
            "token": token_str,
            "token_id": jti,
            "tenant_id": tenant_id,
            "agent_id": agent_id.strip(),
            "role": role,
            "scopes": list(scopes),
            "abac_attrs": dict(abac_attrs or {}),
            "expires_at": exp.isoformat(),
        }

    def revoke_token(self, token_id: str) -> None:
        """Revoke a short-lived agent capability token by its token_id (jti)."""
        with self._revoked_lock:
            self._revoked_tokens.add(token_id)
        if hasattr(self.store, "revoke_token_id"):
            self.store.revoke_token_id(token_id)

    def verify_agent_token(self, raw_token: str) -> AuthContext:
        """Verify Ed25519 signature, expiration, and revocation before trusting claims."""
        if not raw_token.startswith("arch_tok_") or "." not in raw_token:
            raise HTTPException(status_code=401, detail="Malformed capability token.")
        body = raw_token[len("arch_tok_") :]
        parts = body.split(".", 1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise HTTPException(status_code=401, detail="Malformed capability token.")

        def _b64d(val: str) -> bytes:
            return base64.urlsafe_b64decode(val + ("=" * ((4 - len(val) % 4) % 4)))

        try:
            payload_bytes = _b64d(parts[0])
            sig_bytes = _b64d(parts[1])
            self._verify_key.verify(sig_bytes, payload_bytes)
            claims = json.loads(payload_bytes.decode("utf-8"))
        except (ValueError, InvalidSignature, UnicodeDecodeError):
            raise HTTPException(status_code=401, detail="Invalid capability token signature.")

        if not isinstance(claims, dict):
            raise HTTPException(status_code=401, detail="Invalid capability token payload.")

        jti = str(claims.get("jti", ""))
        with self._revoked_lock:
            revoked_mem = not jti or jti in self._revoked_tokens
        revoked_db = bool(jti and hasattr(self.store, "is_token_revoked") and self.store.is_token_revoked(jti))
        if revoked_mem or revoked_db:
            raise HTTPException(status_code=401, detail="Capability token has been revoked.")

        if _is_expired(claims.get("exp")):
            raise HTTPException(status_code=401, detail="Capability token has expired.")

        tenant_id = str(claims.get("tenant_id", ""))
        agent_id = str(claims.get("agent_id", ""))
        role = str(claims.get("role", "agent"))
        if not tenant_id or not agent_id or role not in {"agent", "admin"}:
            raise HTTPException(status_code=401, detail="Invalid capability token claims.")

        tenant = self.store.get_tenant(tenant_id)
        if tenant is None:
            raise HTTPException(status_code=401, detail="Unknown tenant in capability token.")

        return AuthContext(
            tenant_id=tenant_id,
            role=role,
            key_id=jti,
            key_name=f"AgentToken:{agent_id}",
            plan=str(tenant.get("plan", "pro")),
            monthly_quota=int(tenant.get("monthly_quota", 250000)),
            expires_at=str(claims.get("exp")),
            agent_id=agent_id,
            scopes=tuple(str(s) for s in claims.get("scopes", [])),
            abac_attrs=dict(claims.get("abac_attrs", {})),
            auth_method="ed25519_token",
        )

    @staticmethod
    def authorize_action(
        ctx: AuthContext,
        *,
        tool_name: str,
        required_clearance: str | None = None,
    ) -> tuple[bool, str]:
        """Enforce least-privilege scopes and ABAC clearance on a tool invocation."""
        if ctx.scopes:
            allowed = (
                "*" in ctx.scopes
                or tool_name in ctx.scopes
                or f"tool:{tool_name}" in ctx.scopes
            )
            if not allowed:
                return False, f"Least-privilege scope denied for tool '{tool_name}'."

        if required_clearance is not None:
            req_rank = _CLEARANCE_RANK.get(required_clearance.upper(), 99)
            agent_clearance = str(ctx.abac_attrs.get("clearance", "INTERNAL")).upper()
            agent_rank = _CLEARANCE_RANK.get(agent_clearance, -1)
            if agent_rank < req_rank:
                return (
                    False,
                    f"ABAC clearance '{agent_clearance}' insufficient for '{required_clearance}'.",
                )
        return True, "Authorized."

    def bootstrap_default_keys(self, tenant_id: str = "default") -> dict[str, str]:
        """Ensure at least one admin and agent key exist for ``tenant_id``."""
        existing = self.store.list_api_keys(tenant_id)
        if existing:
            return {}
        admin_key = generate_api_key("admin")
        agent_key = generate_api_key("agent")
        self.store.create_api_key(
            key_id=f"key_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            name="Default Admin Key",
            role="admin",
            raw_key=admin_key,
        )
        self.store.create_api_key(
            key_id=f"key_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            name="Default Agent Key",
            role="agent",
            raw_key=agent_key,
        )
        return {"admin_key": admin_key, "agent_key": agent_key}

    def issue_key(
        self,
        *,
        tenant_id: str,
        name: str,
        role: str,
        expires_in_seconds: int | None = None,
    ) -> dict[str, object]:
        if role not in {"agent", "admin"}:
            raise ValueError("Role must be 'agent' or 'admin'.")
        raw_key = generate_api_key(role)
        expires_at: str | None = None
        if expires_in_seconds is not None:
            expires_at = (
                datetime.now(timezone.utc) + timedelta(seconds=expires_in_seconds)
            ).isoformat()
        meta = self.store.create_api_key(
            key_id=f"key_{uuid.uuid4().hex[:12]}",
            tenant_id=tenant_id,
            name=name,
            role=role,
            raw_key=raw_key,
            expires_at=expires_at,
        )
        return {**meta, "api_key": raw_key}

    def authenticate(self, request: Request, *, required_role: str | None = None) -> AuthContext:
        """Resolve tenant context from headers, never trusting caller-supplied tenant IDs."""
        raw_key = self._extract_token(request)
        if not raw_key:
            if self.require_auth:
                raise HTTPException(
                    status_code=401,
                    detail="Missing API key. Pass Authorization: Bearer <key> or X-API-Key.",
                )
            tenant = self.store.get_tenant("default") or {
                "tenant_id": "default",
                "plan": "pro",
                "monthly_quota": 250000,
            }
            return AuthContext(
                tenant_id="default",
                role="admin",
                key_id="dev-local",
                key_name="Local Dev Context",
                plan=str(tenant.get("plan", "pro")),
                monthly_quota=int(tenant.get("monthly_quota", 250000)),
                expires_at=None,
            )

        if raw_key.startswith("arch_tok_"):
            ctx = self.verify_agent_token(raw_key)
            if required_role == "admin" and ctx.role != "admin":
                raise HTTPException(
                    status_code=403,
                    detail="Admin capability token required for this operation.",
                )
            hdr_tenant = request.headers.get("x-tenant-id")
            if hdr_tenant and hdr_tenant.strip() != ctx.tenant_id:
                raise HTTPException(
                    status_code=403,
                    detail="Token tenant mismatch: caller header spoofing rejected.",
                )
            hdr_agent = request.headers.get("x-agent-id")
            if hdr_agent and ctx.agent_id and hdr_agent.strip() != ctx.agent_id:
                raise HTTPException(
                    status_code=403,
                    detail="Token agent mismatch: caller header spoofing rejected.",
                )
            return ctx

        record = self.store.resolve_api_key_record(raw_key)
        if record is None:
            raise HTTPException(status_code=401, detail="Invalid API key.")
        if bool(record.get("revoked")):
            raise HTTPException(status_code=401, detail="API key has been revoked.")
        if _is_expired(record.get("expires_at")):
            raise HTTPException(status_code=401, detail="API key has expired.")

        role = str(record["role"])
        if required_role == "admin" and role != "admin":
            raise HTTPException(
                status_code=403,
                detail="Admin API key required for this operation.",
            )

        return AuthContext(
            tenant_id=str(record["tenant_id"]),
            role=role,
            key_id=str(record["key_id"]),
            key_name=str(record["name"]),
            plan=str(record["plan"]),
            monthly_quota=int(record["monthly_quota"]),
            expires_at=record.get("expires_at"),
        )

    @staticmethod
    def _extract_token(request: Request) -> str | None:
        api_key = request.headers.get("x-api-key") or request.headers.get("x-archon-key")
        if api_key and api_key.strip():
            return api_key.strip()
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
            return token or None
        return None
