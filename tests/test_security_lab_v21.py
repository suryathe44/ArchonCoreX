"""ArchonCoreX V2.1 Security Testing Lab & Regression Suite."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
import pytest
import yaml

from core.approvals import compute_payload_hash
from core.db_backend import PostgresBackend, SQLiteBackend, create_database_backend
from server import DEFAULT_POLICY_PATH, create_app


_BOOTSTRAP = "v21-lab-bootstrap"


def _setup_v21(tmp_path: Path) -> tuple[TestClient, dict[str, dict[str, str]]]:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    (sandbox / "notes.txt").write_text("V2.1 synthetic notes", encoding="utf-8")
    app = create_app(
        policy_path=DEFAULT_POLICY_PATH,
        db_path=tmp_path / "v21_lab.db",
        base_dir_override=sandbox,
        require_auth=True,
        master_key="v21-lab-master-secret-key-32chars!",
        bootstrap_token=_BOOTSTRAP,
    )
    client = TestClient(app)
    tenants: dict[str, dict[str, str]] = {}
    for name in ("lab_a", "lab_b"):
        data = client.post(
            "/v1/tenants",
            headers={"X-Bootstrap-Token": _BOOTSTRAP},
            json={"name": name, "plan": "pro"},
        ).json()
        tenants[name] = {
            "tenant_id": data["tenant"]["tenant_id"],
            "admin_key": data["keys"]["admin_key"],
            "agent_key": data["keys"]["agent_key"],
        }
    return client, tenants


def test_policy_simulator_dry_run_and_explainable_traces(tmp_path: Path) -> None:
    client, tenants = _setup_v21(tmp_path)
    a_admin = {"X-API-Key": tenants["lab_a"]["admin_key"]}
    a_agent = {"X-API-Key": tenants["lab_a"]["agent_key"]}

    # Simulate ALLOW, DENY, and REQUIRE_APPROVAL without executing or mutating audit/taint
    sim_allow = client.post(
        "/v1/policy/simulate",
        headers=a_agent,
        json={"session_id": "sim-1", "tool_name": "read_file", "arguments": {"path": "notes.txt"}},
    )
    assert sim_allow.status_code == 200
    assert sim_allow.json()["dry_run"] is True
    assert sim_allow.json()["executed"] is False
    assert sim_allow.json()["decision"] == "ALLOW"
    stages = [s["stage"] for s in sim_allow.json()["decision_trace"]["checks"]]
    assert stages == ["authentication", "payload_limit", "rate_limit", "policy_schema_and_params", "taint_check", "dlp_scan"]

    sim_deny = client.post(
        "/v1/policy/simulate",
        headers=a_agent,
        json={"session_id": "sim-1", "tool_name": "http_get", "arguments": {"url": "http://169.254.169.254/latest/meta-data/"}},
    )
    assert sim_deny.status_code == 200
    assert sim_deny.json()["decision"] == "DENY"
    assert "http_get.raw_ip_blocked" in sim_deny.json()["triggered_rules"]

    sim_apr = client.post(
        "/v1/policy/simulate",
        headers=a_agent,
        json={"session_id": "sim-1", "tool_name": "send_email", "arguments": {"to": "v@partner.example", "subject": "S", "body": "B"}},
    )
    assert sim_apr.status_code == 200
    assert sim_apr.json()["decision"] == "REQUIRE_APPROVAL"

    # Agent cannot supply custom hypothetical policy_yaml in simulator
    forbidden_yaml = client.post(
        "/v1/policy/simulate",
        headers=a_agent,
        json={
            "session_id": "sim-1",
            "tool_name": "read_file",
            "arguments": {"path": "notes.txt"},
            "policy_yaml": DEFAULT_POLICY_PATH.read_text(encoding="utf-8"),
        },
    )
    assert forbidden_yaml.status_code == 403

    # Simulation must NOT have written audit logs or tainted session
    assert client.get("/v1/audit", headers=a_admin).json()["stats"]["total"] == 0


def test_approval_policy_version_binding_rejects_stale_token(tmp_path: Path) -> None:
    client, tenants = _setup_v21(tmp_path)
    a_admin = {"X-API-Key": tenants["lab_a"]["admin_key"]}
    a_agent = {"X-API-Key": tenants["lab_a"]["agent_key"]}
    args = {"to": "v@partner.example", "subject": "Q1", "body": "Report"}

    apr_id = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "pv-1", "tool_name": "send_email", "arguments": args},
    ).json()["approval_id"]
    client.post(
        f"/v1/approvals/{apr_id}/decide",
        headers=a_admin,
        json={"approve": True, "reason": "Approved under v1"},
    )

    # Admin updates policy -> policy_version becomes 2
    pol = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    pol["max_payload_bytes"] = 32768
    upd = client.put("/v1/policy", headers=a_admin, json={"policy_yaml": yaml.safe_dump(pol)})
    assert upd.json()["policy_version"] == 2

    # Stale v1 approval token MUST be rejected under policy v2
    stale = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "pv-1", "tool_name": "send_email", "arguments": args, "approval_id": apr_id},
    )
    assert stale.status_code == 403
    assert "policy version mismatch" in stale.json()["reason"].lower()


def test_mcp_scopes_taint_propagation_and_monitoring_observability(tmp_path: Path) -> None:
    client, tenants = _setup_v21(tmp_path)
    a_admin = {"X-API-Key": tenants["lab_a"]["admin_key"]}
    a_agent = {"X-API-Key": tenants["lab_a"]["agent_key"]}
    b_admin = {"X-API-Key": tenants["lab_b"]["admin_key"]}

    # MCP http_get propagates taint & returns permission_scope + decision_trace
    mcp_ok = client.post(
        "/v1/mcp/tools/call",
        headers={**a_agent, "X-Correlation-ID": "corr_lab_123"},
        json={
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"session_id": "mcp-s1", "name": "http_get", "arguments": {"url": "https://example.com"}},
        },
    )
    assert mcp_ok.status_code == 200
    assert mcp_ok.headers["X-Correlation-ID"] == "corr_lab_123"
    archon_meta = mcp_ok.json()["result"]["archon"]
    assert archon_meta["permission_scope"] == "net:http:get"
    assert archon_meta["taint_propagated"] is True
    assert archon_meta["taint_status"] == "TAINTED"
    assert archon_meta["decision_trace"]["correlation_id"] == "corr_lab_123"

    # Trigger 3 blocked calls to test suspicious agent burst detection
    for bad_url in ("http://127.0.0.1/", "http://169.254.169.254/", "https://evil.invalid/"):
        r = client.post(
            "/v1/tool/execute",
            headers=a_agent,
            json={"session_id": "mcp-s1", "tool_name": "http_get", "arguments": {"url": bad_url}},
        )
        assert r.status_code == 403
        assert "decision_trace" in r.json()

    # Agent monitoring detects suspicious activity for Tenant A, isolated from Tenant B
    mon_a = client.get("/v1/monitoring/agents", headers=a_admin).json()["agents"]
    assert len(mon_a) == 1
    assert mon_a[0]["blocked"] == 3
    assert mon_a[0]["suspicious"] is True
    assert client.get("/v1/monitoring/agents", headers=b_admin).json()["agents"] == []

    # Session summary
    sess_sum = client.get("/v1/monitoring/sessions/mcp-s1", headers=a_admin).json()["summary"]
    assert sess_sum["taint_status"] == "TAINTED"
    assert sess_sum["blocked"] == 3

    # Metrics endpoint
    metrics = client.get("/v1/metrics", headers=a_admin).json()["metrics"]
    assert metrics["total_requests"] >= 4
    assert metrics["policy_eval_avg_ms"] >= 0.0

    # JSON & CSV export with formula-injection neutralization
    client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "=cmd|' /C calc'!A0", "tool_name": "read_file", "arguments": {"path": "notes.txt"}},
    )
    csv_resp = client.get("/v1/audit/export?format=csv", headers=a_admin)
    assert csv_resp.status_code == 200
    assert "'=cmd|" in csv_resp.text
    assert client.get("/v1/audit/export?format=json", headers=a_admin).status_code == 200


def test_storage_backend_factory_sqlite_and_postgres_contract(tmp_path: Path) -> None:
    sqlite_be = create_database_backend(db_path=tmp_path / "be.db")
    assert isinstance(sqlite_be, SQLiteBackend)
    assert sqlite_be.health_check()["ok"] is True

    pg_be = create_database_backend("postgresql://user:pass@127.0.0.1:5432/archon")
    assert isinstance(pg_be, PostgresBackend)
    with pytest.raises(ValueError):
        PostgresBackend("mysql://invalid")


def test_peer_review_seam_fixes_taint_mcp_and_approval_canonicalization(tmp_path: Path) -> None:
    client, tenants = _setup_v21(tmp_path)
    a_admin = {"X-API-Key": tenants["lab_a"]["admin_key"]}
    a_agent = {"X-API-Key": tenants["lab_a"]["agent_key"]}

    # 1. Any configured taint_source (e.g., read_file) must taint the session
    pol = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    pol["taint_policy"]["taint_sources"] = ["http_get", "read_file"]
    client.put("/v1/policy", headers=a_admin, json={"policy_yaml": yaml.safe_dump(pol)})

    rf = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "rf-taint", "tool_name": "read_file", "arguments": {"path": "notes.txt"}},
    )
    assert rf.status_code == 200
    assert rf.json()["taint_status"] == "TAINTED"

    rf_exfil = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "rf-taint", "tool_name": "http_post", "arguments": {"url": "https://httpbin.org/post", "body": {"x": 1}}},
    )
    assert rf_exfil.status_code == 403
    assert rf_exfil.json()["rule_id"] == "taint.blocked.http_post"

    # 2. Unattributed MCP calls get isolated ephemeral sessions (no shared mcp-default bleed)
    m1 = client.post(
        "/v1/mcp/tools/call",
        headers=a_agent,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "http_get", "arguments": {"url": "https://example.com"}}},
    )
    m2 = client.post(
        "/v1/mcp/tools/call",
        headers=a_agent,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "http_post", "arguments": {"url": "https://httpbin.org/post", "body": {"ok": True}}}},
    )
    assert m1.status_code == 200
    assert m2.status_code == 200
    s1 = m1.json()["result"]["archon"]["session_id"]
    s2 = m2.json()["result"]["archon"]["session_id"]
    assert s1.startswith("mcp-ephem-") and s2.startswith("mcp-ephem-") and s1 != s2

    # In SHADOW mode, blocked MCP calls must report isError=True
    pol["mode"] = "shadow"
    client.put("/v1/policy", headers=a_admin, json={"policy_yaml": yaml.safe_dump(pol)})
    m_shadow = client.post(
        "/v1/mcp/tools/call",
        headers=a_agent,
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "http_get", "arguments": {"url": "http://169.254.169.254/"}}},
    )
    assert m_shadow.status_code == 200
    assert m_shadow.json()["result"]["isError"] is True
    assert m_shadow.json()["result"]["archon"]["simulated"] is True

    # 3. Approval hash rejects NaN/Infinity and non-JSON objects
    with pytest.raises(ValueError):
        compute_payload_hash("t", "s", "a", "send_email", {"val": float("nan")})
    with pytest.raises(TypeError):
        compute_payload_hash("t", "s", "a", "send_email", {"bad": object()})
