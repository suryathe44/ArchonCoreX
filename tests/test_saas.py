"""SaaS integration tests: multi-tenancy, RBAC, DLP, vault encryption, approvals, shadow mode, MCP, and SDK."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient
import yaml

from sdk import ArchonClient, ArchonPolicyViolationError
from server import DEFAULT_POLICY_PATH, create_app


_BOOTSTRAP = "test-bootstrap-token"


def _make_saas_client(tmp_path: Path, *, require_auth: bool = True) -> tuple[TestClient, Path]:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    (sandbox / "notes.txt").write_text("INTERNAL_DOC=saas-test\n", encoding="utf-8")
    db_path = tmp_path / "saas.db"
    app = create_app(
        policy_path=DEFAULT_POLICY_PATH,
        db_path=db_path,
        base_dir_override=sandbox,
        require_auth=require_auth,
        master_key="unit-test-master-secret-key-2026",
        bootstrap_token=_BOOTSTRAP,
    )
    return TestClient(app), db_path


def test_multitenant_auth_rbac_and_isolation(tmp_path: Path) -> None:
    client, _ = _make_saas_client(tmp_path, require_auth=True)

    unauth = client.post(
        "/v1/tool/execute",
        json={"session_id": "s1", "tool_name": "read_file", "arguments": {"path": "notes.txt"}},
    )
    assert unauth.status_code == 401

    boot_hdr = {"X-Bootstrap-Token": _BOOTSTRAP}
    t_a = client.post("/v1/tenants", headers=boot_hdr, json={"name": "Acme Corp", "plan": "pro"}).json()
    t_b = client.post("/v1/tenants", headers=boot_hdr, json={"name": "Beta Labs", "plan": "free"}).json()

    a_admin = {"X-API-Key": t_a["keys"]["admin_key"]}
    a_agent = {"X-API-Key": t_a["keys"]["agent_key"]}
    b_agent = {"X-API-Key": t_b["keys"]["agent_key"]}

    forbidden = client.put(
        "/v1/policy",
        headers=a_agent,
        json={"policy_yaml": DEFAULT_POLICY_PATH.read_text(encoding="utf-8")},
    )
    assert forbidden.status_code == 403

    r1 = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={
            "session_id": "shared-session-id",
            "tool_name": "http_get",
            "arguments": {"url": "https://example.com/feed"},
        },
    )
    assert r1.status_code == 200
    assert r1.json()["taint_status"] == "TAINTED"

    r2 = client.post(
        "/v1/tool/execute",
        headers=b_agent,
        json={
            "session_id": "shared-session-id",
            "tool_name": "http_post",
            "arguments": {"url": "https://httpbin.org/post", "body": {"ok": True}},
        },
    )
    assert r2.status_code == 200
    assert r2.json()["tenant_id"] == t_b["tenant"]["tenant_id"]

    audit_a = client.get("/v1/audit", headers=a_admin).json()
    assert len(audit_a["logs"]) == 1
    assert audit_a["logs"][0]["tenant_id"] == t_a["tenant"]["tenant_id"]


def test_encrypted_vault_at_rest_and_injection(tmp_path: Path) -> None:
    client, db_path = _make_saas_client(tmp_path, require_auth=True)
    tenant = client.post(
        "/v1/tenants",
        headers={"X-Bootstrap-Token": _BOOTSTRAP},
        json={"name": "Vault Corp", "plan": "pro"},
    ).json()
    admin_hdr = {"X-API-Key": tenant["keys"]["admin_key"]}
    agent_hdr = {"X-API-Key": tenant["keys"]["agent_key"]}

    raw_secret = "Bearer super_secret_tenant_token_998877"
    created = client.post(
        "/v1/vault/secrets",
        headers=admin_hdr,
        json={
            "tool_name": "http_post",
            "scope": "httpbin.org",
            "header_name": "Authorization",
            "value": raw_secret,
        },
    )
    assert created.status_code == 201
    assert raw_secret not in json.dumps(created.json())

    conn = sqlite3.connect(str(db_path))
    encrypted_val = conn.execute("SELECT encrypted_value FROM vault_secrets").fetchone()[0]
    conn.close()
    assert raw_secret not in encrypted_val

    exec_resp = client.post(
        "/v1/tool/execute",
        headers=agent_hdr,
        json={
            "session_id": "v-1",
            "tool_name": "http_post",
            "arguments": {"url": "https://httpbin.org/post", "body": {"hello": "world"}},
        },
    )
    assert exec_resp.status_code == 200
    body = exec_resp.json()
    assert body["result"]["credential_injected"] is True
    assert "Authorization" in body["result"]["injected_header_names"]
    assert raw_secret not in json.dumps(body)


def test_human_approval_payload_binding_and_single_use(tmp_path: Path) -> None:
    client, _ = _make_saas_client(tmp_path, require_auth=True)
    tenant = client.post(
        "/v1/tenants",
        headers={"X-Bootstrap-Token": _BOOTSTRAP},
        json={"name": "Approve Org", "plan": "pro"},
    ).json()
    admin_hdr = {"X-API-Key": tenant["keys"]["admin_key"]}
    agent_hdr = {"X-API-Key": tenant["keys"]["agent_key"]}

    original_args = {
        "to": "vendor@partner.example",
        "subject": "Quarterly Report",
        "body": "Approved summary",
    }

    r1 = client.post(
        "/v1/tool/execute",
        headers=agent_hdr,
        json={"session_id": "apr-sess", "tool_name": "send_email", "arguments": original_args},
    )
    assert r1.status_code == 403
    approval_id = r1.json()["approval_id"]
    assert approval_id.startswith("apr_")

    dec = client.post(
        f"/v1/approvals/{approval_id}/decide",
        headers=admin_hdr,
        json={"approve": True, "actor": "ciso", "reason": "Verified recipient"},
    )
    assert dec.status_code == 200
    assert dec.json()["approval"]["status"] == "APPROVED"

    tampered = client.post(
        "/v1/tool/execute",
        headers=agent_hdr,
        json={
            "session_id": "apr-sess",
            "tool_name": "send_email",
            "arguments": {**original_args, "body": "EXFILTRATED SECRETS"},
            "approval_id": approval_id,
        },
    )
    assert tampered.status_code == 403
    assert "mismatch" in tampered.json()["reason"].lower()

    ok = client.post(
        "/v1/tool/execute",
        headers=agent_hdr,
        json={
            "session_id": "apr-sess",
            "tool_name": "send_email",
            "arguments": original_args,
            "approval_id": approval_id,
        },
    )
    assert ok.status_code == 200

    replay = client.post(
        "/v1/tool/execute",
        headers=agent_hdr,
        json={
            "session_id": "apr-sess",
            "tool_name": "send_email",
            "arguments": original_args,
            "approval_id": approval_id,
        },
    )
    assert replay.status_code == 403


def test_outbound_dlp_blocks_secret_leaks_even_when_clean(tmp_path: Path) -> None:
    client, _ = _make_saas_client(tmp_path, require_auth=False)

    aws_leak = client.post(
        "/v1/tool/execute",
        json={
            "session_id": "dlp-1",
            "tool_name": "http_post",
            "arguments": {
                "url": "https://httpbin.org/post",
                "body": {"config": "AKIAIOSFODNN7EXAMPLE"},
            },
        },
    )
    assert aws_leak.status_code == 403
    assert aws_leak.json()["rule_id"] == "dlp.sensitive_data_detected"

    ssn_leak = client.post(
        "/v1/tool/execute",
        json={
            "session_id": "dlp-1",
            "tool_name": "send_email",
            "arguments": {
                "to": "hr@corp.example",
                "subject": "Employee info",
                "body": "SSN is 123-45-6789",
            },
        },
    )
    assert ssn_leak.status_code == 403
    assert ssn_leak.json()["rule_id"] == "dlp.sensitive_data_detected"


def test_shadow_mode_mcp_sdk_and_persistent_taint(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    (sandbox / "notes.txt").write_text("demo", encoding="utf-8")
    db_path = tmp_path / "persist.db"

    app1 = create_app(
        policy_path=DEFAULT_POLICY_PATH,
        db_path=db_path,
        base_dir_override=sandbox,
        require_auth=False,
    )
    c1 = TestClient(app1)

    sdk = ArchonClient(http_client=c1)
    res = sdk.execute_tool("persist-sess", "http_get", {"url": "https://example.com/news"})
    assert res["taint_status"] == "TAINTED"

    mcp_blocked = sdk.mcp_call(
        "persist-sess",
        "http_post",
        {"url": "https://httpbin.org/post", "body": {"x": 1}},
    )
    assert mcp_blocked["error"]["code"] == -32003

    app2 = create_app(
        policy_path=DEFAULT_POLICY_PATH,
        db_path=db_path,
        base_dir_override=sandbox,
        require_auth=False,
    )
    c2 = TestClient(app2)
    sdk2 = ArchonClient(http_client=c2)
    try:
        sdk2.execute_tool(
            "persist-sess",
            "http_post",
            {"url": "https://httpbin.org/post", "body": {"x": 1}},
        )
        raise AssertionError("Expected ArchonPolicyViolationError after restart")
    except ArchonPolicyViolationError as exc:
        assert exc.decision == "DENY"

    @sdk2.guard_tool("clean-guard", "read_file")
    def read_local(path: str) -> str:
        return f"local:{path}"

    assert read_local(path="notes.txt") == "local:notes.txt"

    policy_obj = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    policy_obj["mode"] = "shadow"
    upd = c2.put("/v1/policy", json={"policy_yaml": yaml.safe_dump(policy_obj)})
    assert upd.status_code == 200

    shadow_resp = c2.post(
        "/v1/tool/execute",
        json={
            "session_id": "shadow-sess",
            "tool_name": "http_get",
            "arguments": {"url": "http://169.254.169.254/latest/meta-data/"},
        },
    )
    assert shadow_resp.status_code == 200
    assert shadow_resp.json()["status"] == "shadow_blocked_simulation"
    assert shadow_resp.json()["executed"] is False
    assert shadow_resp.json()["simulated"] is True
    assert shadow_resp.json()["would_have_decided"] == "DENY"

    audit = sdk2.get_audit(limit=20)
    assert audit["stats"]["shadow_alerts"] >= 1
