"""Tests for DemoniX Ed25519 offline license verification and /v1/license/status."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from core.licensing import verify_license_file
from server import create_app


def _write_signed_license(tmp_path: Path, payload: dict, tamper_sig: bool = False) -> tuple[Path, Path]:
    priv = Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    canonical = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig = priv.sign(canonical)
    if tamper_sig:
        sig = bytes([sig[0] ^ 0xFF]) + sig[1:]
    lic_path = tmp_path / "archoncorex.lic"
    pub_path = tmp_path / "public_key.pem"
    lic_path.write_text(
        json.dumps(
            {
                "payload": payload,
                "signature_b64": base64.b64encode(sig).decode("ascii"),
                "algorithm": "Ed25519",
            }
        ),
        encoding="utf-8",
    )
    pub_path.write_bytes(pub_pem)
    return lic_path, pub_path


def test_verify_valid_ed25519_license(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc)
    payload = {
        "licence_id": "LIC-TEST1234",
        "customer_id": "usr_1",
        "organization_id": "org_1",
        "deployment_type": "self_hosted",
        "product_edition": "startup-team",
        "permitted_features": ["default_deny_policy_engine", "mcp_gateway"],
        "usage_limits": {"api_limit_monthly": 500000, "max_agents": 25},
        "issued_at": now.isoformat(),
        "expires_at": (now + timedelta(days=30)).isoformat(),
        "grace_until": (now + timedelta(days=37)).isoformat(),
        "licence_version": "1.0",
    }
    lic_path, pub_path = _write_signed_license(tmp_path, payload)
    status = verify_license_file(lic_path, pub_path, now=now)
    assert status.valid is True
    assert status.enforced is True
    assert status.licence_id == "LIC-TEST1234"
    assert status.product_edition == "startup-team"


def test_reject_tampered_or_expired_license(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc)
    payload = {
        "licence_id": "LIC-EXP1",
        "expires_at": (now - timedelta(days=10)).isoformat(),
        "grace_until": (now - timedelta(days=3)).isoformat(),
    }
    lic_path, pub_path = _write_signed_license(tmp_path, payload)
    expired = verify_license_file(lic_path, pub_path, now=now)
    assert expired.valid is False
    assert expired.expired is True

    tampered_lic, tampered_pub = _write_signed_license(tmp_path, payload, tamper_sig=True)
    tampered = verify_license_file(tampered_lic, tampered_pub, now=now)
    assert tampered.valid is False


def test_license_status_endpoint_and_enforcement(tmp_path: Path, monkeypatch) -> None:
    now = datetime.now(timezone.utc)
    payload = {
        "licence_id": "LIC-FAILCLOSED",
        "expires_at": (now - timedelta(days=15)).isoformat(),
        "grace_until": (now - timedelta(days=8)).isoformat(),
    }
    lic_path, pub_path = _write_signed_license(tmp_path, payload)
    monkeypatch.setenv("ARCHON_LICENSE_PATH", str(lic_path))
    monkeypatch.setenv("ARCHON_LICENSE_PUBLIC_KEY_PATH", str(pub_path))

    app = create_app(db_path=str(tmp_path / "test.db"), require_auth=False, dashboard_enabled=False)
    client = TestClient(app)

    status_resp = client.get("/v1/license/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["valid"] is False
    assert status_resp.json()["expired"] is True

    exec_resp = client.post(
        "/v1/tool/execute",
        json={"session_id": "s1", "agent_id": "a1", "tool_name": "read_file", "arguments": {"path": "x"}},
    )
    assert exec_resp.status_code == 402
    assert exec_resp.json()["error"] == "LicenseRequired"


def test_demonix_saas_api_key_authentication(tmp_path: Path, monkeypatch) -> None:
    import httpx

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body.get("apiKey") == "arch_agt_valid_demonix":
            return httpx.Response(
                200,
                json={
                    "valid": True,
                    "status": 200,
                    "tenant_id": "tenant_usr_demo",
                    "key_id": "key_demo_1",
                    "role": "agent",
                    "plan": "developer",
                    "plan_name": "Developer",
                    "monthly_quota": 50000,
                },
            )
        return httpx.Response(401, json={"valid": False, "status": 401, "reason": "Invalid API key"})

    monkeypatch.setenv("DEMONIX_VERIFY_URL", "https://demonix.site/api/integration/archon/verify-key")
    monkeypatch.setenv("ARCHON_INTEGRATION_SECRET", "test-secret")

    app = create_app(
        db_path=str(tmp_path / "dmx.db"),
        require_auth=True,
        master_key="test-master-key-32-chars-minimum",
        dashboard_enabled=False,
        http_transport=httpx.MockTransport(handler),
    )
    client = TestClient(app)

    bad = client.get("/v1/license/status", headers={"X-API-Key": "arch_agt_bad"})
    assert bad.status_code == 401

    ok = client.get("/v1/license/status", headers={"X-API-Key": "arch_agt_valid_demonix"})
    assert ok.status_code == 200

    forbidden = client.get("/v1/keys", headers={"X-API-Key": "arch_agt_valid_demonix"})
    assert forbidden.status_code == 403
