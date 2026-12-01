"""Zero-trust multi-tenant API key authentication and role authorization."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import secrets
import uuid

from fastapi import HTTPException, Request

from core.storage import ArchonStore


@dataclass
class AuthContext:
    """Resolved tenant & role context derived strictly from authenticated credentials."""

    tenant_id: str
    role: str  # "admin" | "agent"
    key_id: str
    key_name: str
    plan: str
    monthly_quota: int
    expires_at: str | None = None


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
    """Validates tenant API keys, enforces expiration/revocation, and issues scoped keys."""

    def __init__(self, store: ArchonStore, *, require_auth: bool = False) -> None:
        self.store = store
        self.require_auth = require_auth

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
