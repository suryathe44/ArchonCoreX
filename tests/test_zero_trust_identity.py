"""Phase 2 Zero-Trust Identity & Access Control regression tests."""

from __future__ import annotations

from fastapi.testclient import TestClient

from core.auth import AuthContext, AuthManager
from core.storage import ArchonStore
from server import create_app


def test_ed25519_short_lived_token_lifecycle_and_scopes(tmp_path):
    app = create_app(
        db_path=tmp_path / "zt_identity.db",
        require_auth=True,
        master_key="zt-test-master-key-32-bytes-long!!",
    )
    client = TestClient(app)
    store: ArchonStore = app.state.store
    auth_mgr: AuthManager = app.state.auth_manager

    # Issue admin key for tenant-a
    store.ensure_tenant("tenant-a", name="Tenant A")
    admin_rec = auth_mgr.issue_key(tenant_id="tenant-a", name="A Admin", role="admin")
    admin_headers = {"Authorization": f"Bearer {admin_rec['api_key']}"}

    # Issue short-lived Ed25519 token scoped strictly to read_file
    resp_issue = client.post(
        "/v1/tokens/issue",
        headers=admin_headers,
        json={
            "agent_id": "agent-reader-01",
            "role": "agent",
            "scopes": ["read_file"],
            "abac_attrs": {"clearance": "INTERNAL", "zone": "isolated"},
            "ttl_seconds": 120,
        },
    )
    assert resp_issue.status_code == 201
    tok_data = resp_issue.json()["token_record"]
    tok = tok_data["token"]
    tok_id = tok_data["token_id"]
    assert tok.startswith("arch_tok_")

    # Allowed tool within scope
    ok_res = client.post(
        "/v1/tool/execute",
        headers={"Authorization": f"Bearer {tok}"},
        json={"session_id": "zt-sess-1", "tool_name": "read_file", "arguments": {"path": "README.md"}},
    )
    assert ok_res.status_code == 200

    # Tool outside least-privilege scope -> 403 ScopeDenied
    denied_res = client.post(
        "/v1/tool/execute",
        headers={"Authorization": f"Bearer {tok}"},
        json={"session_id": "zt-sess-1", "tool_name": "http_get", "arguments": {"url": "https://api.github.com/zen"}},
    )
    assert denied_res.status_code == 403
    assert denied_res.json()["rule_id"] == "auth.scope_denied"

    # Header spoofing (mismatched x-tenant-id or x-agent-id) -> 403
    spoof_tenant = client.post(
        "/v1/tool/execute",
        headers={"Authorization": f"Bearer {tok}", "x-tenant-id": "tenant-evil"},
        json={"session_id": "zt-sess-1", "tool_name": "read_file", "arguments": {"path": "README.md"}},
    )
    assert spoof_tenant.status_code == 403

    spoof_agent = client.post(
        "/v1/tool/execute",
        headers={"Authorization": f"Bearer {tok}", "x-agent-id": "agent-other"},
        json={"session_id": "zt-sess-1", "tool_name": "read_file", "arguments": {"path": "README.md"}},
    )
    assert spoof_agent.status_code == 403

    # Tampered signature -> 401
    tampered = tok[:-4] + ("AAAA" if not tok.endswith("AAAA") else "BBBB")
    bad_sig = client.post(
        "/v1/tool/execute",
        headers={"Authorization": f"Bearer {tampered}"},
        json={"session_id": "zt-sess-1", "tool_name": "read_file", "arguments": {"path": "README.md"}},
    )
    assert bad_sig.status_code == 401

    # Revoke token -> subsequent use rejected with 401
    rev_res = client.post(f"/v1/tokens/{tok_id}/revoke", headers=admin_headers)
    assert rev_res.status_code == 200
    after_rev = client.post(
        "/v1/tool/execute",
        headers={"Authorization": f"Bearer {tok}"},
        json={"session_id": "zt-sess-1", "tool_name": "read_file", "arguments": {"path": "README.md"}},
    )
    assert after_rev.status_code == 401


def test_abac_clearance_and_strict_auth_env(tmp_path, monkeypatch):
    monkeypatch.setenv("ARCHON_STRICT_AUTH", "1")
    app = create_app(
        db_path=tmp_path / "zt_strict.db",
        require_auth=False,  # Must still fail closed due to ARCHON_STRICT_AUTH=1
        master_key="zt-test-master-key-32-bytes-long!!",
    )
    client = TestClient(app)
    res = client.post(
        "/v1/tool/execute",
        json={"session_id": "s1", "tool_name": "read_file", "arguments": {"path": "README.md"}},
    )
    assert res.status_code == 401

    ctx_low = AuthContext(
        tenant_id="t1",
        role="agent",
        key_id="k1",
        key_name="n1",
        plan="pro",
        monthly_quota=100,
        abac_attrs={"clearance": "INTERNAL"},
    )
    ok, reason = AuthManager.authorize_action(ctx_low, tool_name="read_file", required_clearance="SECRET")
    assert ok is False
    assert "ABAC clearance" in reason


def test_persistent_token_revocation_and_production_env_fail_closed(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    db_path = tmp_path / "zt_persist_rev.db"
    shared_key = Ed25519PrivateKey.generate()
    store1 = ArchonStore(db_path)
    store1.ensure_tenant("tenant-p", name="P")
    mgr1 = AuthManager(store1, require_auth=True, signing_private_key=shared_key)
    issued = mgr1.issue_agent_token(tenant_id="tenant-p", agent_id="agent-p", ttl_seconds=300)
    mgr1.revoke_token(issued["token_id"])

    # Simulate process restart with a fresh AuthManager using the same SQLite DB & signing key
    store2 = ArchonStore(db_path)
    mgr2 = AuthManager(store2, require_auth=True, signing_private_key=shared_key)
    from fastapi import HTTPException
    import pytest

    with pytest.raises(HTTPException) as exc_info:
        mgr2.verify_agent_token(issued["token"])
    assert exc_info.value.status_code == 401

    # ARCHON_ENV=production forces auth_required=True even when require_auth is omitted
    monkeypatch.setenv("ARCHON_ENV", "production")
    monkeypatch.setenv("ARCHON_MASTER_KEY", "prod-master-key-at-least-32-bytes!!")
    app = create_app(db_path=tmp_path / "prod_env.db")
    client = TestClient(app)
    res = client.post(
        "/v1/tool/execute",
        json={"session_id": "s1", "tool_name": "read_file", "arguments": {"path": "README.md"}},
    )
    assert res.status_code == 401
