"""DemoniX offline Ed25519 license verification and online entitlement client."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import httpx


@dataclass(frozen=True)
class LicenseStatus:
    """Verified state of a self-hosted ArchonCoreX Ed25519 license."""

    enforced: bool
    valid: bool
    in_grace: bool = False
    expired: bool = False
    reason: str = "unconfigured"
    licence_id: str | None = None
    customer_id: str | None = None
    organization_id: str | None = None
    product_edition: str | None = None
    deployment_type: str | None = None
    expires_at: str | None = None
    grace_until: str | None = None
    permitted_features: tuple[str, ...] = ()
    usage_limits: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enforced": self.enforced,
            "valid": self.valid,
            "in_grace": self.in_grace,
            "expired": self.expired,
            "reason": self.reason,
            "licence_id": self.licence_id,
            "customer_id": self.customer_id,
            "organization_id": self.organization_id,
            "product_edition": self.product_edition,
            "deployment_type": self.deployment_type,
            "expires_at": self.expires_at,
            "grace_until": self.grace_until,
            "permitted_features": list(self.permitted_features),
            "usage_limits": dict(self.usage_limits),
        }


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    try:
        cleaned = ts.strip()
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def verify_license_file(
    license_path: str | Path,
    public_key_path: str | Path,
    *,
    now: datetime | None = None,
) -> LicenseStatus:
    """Verify a DemoniX-issued `.lic` JSON file using the bundled Ed25519 public key."""
    lic_p = Path(license_path)
    pub_p = Path(public_key_path)
    if not lic_p.exists() or not pub_p.exists():
        return LicenseStatus(
            enforced=True,
            valid=False,
            reason="License file or public key file not found.",
        )

    try:
        doc = json.loads(lic_p.read_text(encoding="utf-8"))
        payload = doc["payload"]
        sig_b64 = doc["signature_b64"]
        if not isinstance(payload, dict) or not isinstance(sig_b64, str):
            raise ValueError("Invalid license structure")
        pub_key = load_pem_public_key(pub_p.read_bytes())
        if not isinstance(pub_key, Ed25519PublicKey):
            raise ValueError("Public key is not Ed25519")

        canonical = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        signature = base64.b64decode(sig_b64, validate=True)
        pub_key.verify(signature, canonical)
    except (InvalidSignature, ValueError, KeyError, json.JSONDecodeError) as exc:
        return LicenseStatus(
            enforced=True,
            valid=False,
            reason=f"Invalid license signature or format: {exc}",
        )

    current = now or datetime.now(timezone.utc)
    exp_dt = _parse_iso(payload.get("expires_at"))
    grace_dt = _parse_iso(payload.get("grace_until")) or exp_dt

    if exp_dt is None:
        return LicenseStatus(enforced=True, valid=False, reason="License missing valid expires_at.")

    in_grace = False
    expired = False
    valid = True
    reason = "active"
    if current > exp_dt:
        if grace_dt and current <= grace_dt:
            in_grace = True
            reason = "grace_period"
        else:
            expired = True
            valid = False
            reason = "License expired past grace period."

    return LicenseStatus(
        enforced=True,
        valid=valid,
        in_grace=in_grace,
        expired=expired,
        reason=reason,
        licence_id=payload.get("licence_id"),
        customer_id=payload.get("customer_id"),
        organization_id=payload.get("organization_id"),
        product_edition=payload.get("product_edition"),
        deployment_type=payload.get("deployment_type"),
        expires_at=payload.get("expires_at"),
        grace_until=payload.get("grace_until"),
        permitted_features=tuple(payload.get("permitted_features") or ()),
        usage_limits=dict(payload.get("usage_limits") or {}),
    )


def load_license_from_env() -> LicenseStatus:
    """Load and verify self-hosted license if configured via environment variables."""
    lic_path = os.environ.get("ARCHON_LICENSE_PATH", "").strip()
    pub_path = os.environ.get("ARCHON_LICENSE_PUBLIC_KEY_PATH", "").strip()
    required = os.environ.get("ARCHON_LICENSE_REQUIRED", "false").strip().lower() in {"1", "true", "yes"}

    if not lic_path and not required:
        return LicenseStatus(enforced=False, valid=True, reason="not_configured")

    if not lic_path or not pub_path:
        return LicenseStatus(
            enforced=True,
            valid=False,
            reason="ARCHON_LICENSE_PATH and ARCHON_LICENSE_PUBLIC_KEY_PATH must both be set.",
        )
    return verify_license_file(lic_path, pub_path)


def verify_demonix_api_key(
    api_key: str,
    *,
    endpoint: str = "/v1/tool/execute",
    consume: bool = False,
    verify_url: str | None = None,
    integration_secret: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Validate an API key and subscription quota against DemoniX SaaS."""
    url = (verify_url or os.environ.get("DEMONIX_VERIFY_URL", "")).strip()
    secret = (integration_secret or os.environ.get("ARCHON_INTEGRATION_SECRET", "")).strip()
    if not url or not secret:
        return {"configured": False, "valid": True}

    with httpx.Client(timeout=5.0, transport=transport) as client:
        resp = client.post(
            url,
            headers={"x-integration-secret": secret, "Content-Type": "application/json"},
            json={"apiKey": api_key, "consume": consume, "endpoint": endpoint},
        )
        data = resp.json() if resp.content else {}
        return {"configured": True, "status_code": resp.status_code, **data}
