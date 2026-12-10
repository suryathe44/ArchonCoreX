"""Regression tests for MCP Session Persistence & Multi-Step Workflow Hardening."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import time

from fastapi.testclient import TestClient
import pytest

from server import DEFAULT_POLICY_PATH, create_app

_BOOTSTRAP = "mcp-persist-bootstrap"


def _create_test_app(
    tmp_path: Path,
    *,
    db_name: str = "mcp_persist.db",
    session_ttl_seconds: int | None = None,
) -> tuple[TestClient, Path, Path]:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    (sandbox / "notes.txt").write_text("Synthetic workflow notes", encoding="utf-8")
    db_path = tmp_path / db_name
    app = create_app(
        policy_path=DEFAULT_POLICY_PATH,
        db_path=db_path,
        base_dir_override=sandbox,
        require_auth=True,
        master_key="mcp-persist-master-key-32-bytes!",
        bootstrap_token=_BOOTSTRAP,
        session_ttl_seconds=session_ttl_seconds,
    )
    return TestClient(app), db_path, sandbox


def _setup_tenants(client: TestClient) -> dict[str, dict[str, str]]:
    tenants: dict[str, dict[str, str]] = {}
    for name in ("tenant_alpha", "tenant_beta"):
        resp = client.post(
            "/v1/tenants",
            headers={"X-Bootstrap-Token": _BOOTSTRAP},
            json={"name": name, "plan": "pro"},
        )
        assert resp.status_code == 201
        data = resp.json()
        tenants[name] = {
            "tenant_id": data["tenant"]["tenant_id"],
            "admin_key": data["keys"]["admin_key"],
            "agent_key": data["keys"]["agent_key"],
        }
    return tenants


def _mcp_call(
    client: TestClient,
    headers: dict[str, str],
    *,
    tool_name: str,
    arguments: dict,
    session_id: str | None = None,
    rpc_id: int = 1,
):
    params: dict = {"name": tool_name, "arguments": arguments}
    if session_id is not None:
        params["session_id"] = session_id
    return client.post(
        "/v1/mcp/tools/call",
        headers=headers,
        json={"jsonrpc": "2.0", "id": rpc_id, "method": "tools/call", "params": params},
    )


def test_1_multistep_context_continuity_within_one_session(tmp_path: Path) -> None:
    client, _, _ = _create_test_app(tmp_path)
    tenants = _setup_tenants(client)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}

    r1 = _mcp_call(
        client,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-multi-1",
        rpc_id=1,
    )
    assert r1.status_code == 200
    a1 = r1.json()["result"]["archon"]
    assert a1["session_id"] == "wf-multi-1"
    assert a1["ephemeral"] is False
    assert a1["step_count"] == 1
    assert a1["trust_level"] == "TRUSTED"

    r2 = _mcp_call(
        client,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-multi-1",
        rpc_id=2,
    )
    assert r2.status_code == 200
    a2 = r2.json()["result"]["archon"]
    assert a2["step_count"] == 2
    assert a2["workflow_context"]["last_tool"] == "read_file"
    assert a2["workflow_context"]["tools_used"] == ["read_file", "read_file"]

    sess = client.get("/v1/sessions/wf-multi-1", headers=alpha_agent)
    assert sess.status_code == 200
    sdata = sess.json()["session"]
    assert sdata["step_count"] == 2
    assert sdata["trust_level"] == "TRUSTED"
    assert sdata["ephemeral"] is False


def test_2_context_isolation_between_two_sessions(tmp_path: Path) -> None:
    client, _, _ = _create_test_app(tmp_path)
    tenants = _setup_tenants(client)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}

    taint_r = _mcp_call(
        client,
        alpha_agent,
        tool_name="http_get",
        arguments={"url": "https://api.github.com/zen"},
        session_id="wf-sess-A",
        rpc_id=1,
    )
    assert taint_r.status_code == 200
    assert taint_r.json()["result"]["archon"]["taint_status"] == "TAINTED"
    assert taint_r.json()["result"]["archon"]["trust_level"] == "LOW"

    clean_r = _mcp_call(
        client,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-sess-B",
        rpc_id=2,
    )
    assert clean_r.status_code == 200
    archon_b = clean_r.json()["result"]["archon"]
    assert archon_b["taint_status"] == "CLEAN"
    assert archon_b["trust_level"] == "TRUSTED"
    assert archon_b["step_count"] == 1


def test_3_context_isolation_between_two_tenants(tmp_path: Path) -> None:
    client, _, _ = _create_test_app(tmp_path)
    tenants = _setup_tenants(client)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}
    beta_agent = {"X-API-Key": tenants["tenant_beta"]["agent_key"]}

    r1 = _mcp_call(
        client,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="shared-looking-id",
    )
    assert r1.status_code == 200

    # Tenant beta using same session_id gets its own isolated namespace and cannot read alpha's session
    r2 = _mcp_call(
        client,
        beta_agent,
        tool_name="http_get",
        arguments={"url": "https://api.github.com/zen"},
        session_id="shared-looking-id",
    )
    assert r2.status_code == 200
    assert r2.json()["result"]["archon"]["step_count"] == 1
    assert r2.json()["result"]["archon"]["taint_status"] == "TAINTED"

    # Alpha's session remains CLEAN with step_count == 1
    alpha_sess = client.get("/v1/sessions/shared-looking-id", headers=alpha_agent)
    assert alpha_sess.status_code == 200
    assert alpha_sess.json()["session"]["tenant_id"] == tenants["tenant_alpha"]["tenant_id"]
    assert alpha_sess.json()["session"]["status"] == "CLEAN"
    assert alpha_sess.json()["session"]["step_count"] == 1


def test_4_missing_session_id_creates_unique_ephemeral_sessions(tmp_path: Path) -> None:
    client, _, _ = _create_test_app(tmp_path)
    tenants = _setup_tenants(client)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}

    r1 = _mcp_call(client, alpha_agent, tool_name="read_file", arguments={"path": "notes.txt"})
    r2 = _mcp_call(client, alpha_agent, tool_name="read_file", arguments={"path": "notes.txt"})
    assert r1.status_code == 200
    assert r2.status_code == 200

    s1 = r1.json()["result"]["archon"]["session_id"]
    s2 = r2.json()["result"]["archon"]["session_id"]
    assert s1.startswith("mcp-ephem-")
    assert s2.startswith("mcp-ephem-")
    assert s1 != s2
    assert r1.json()["result"]["archon"]["ephemeral"] is True
    assert r2.json()["result"]["archon"]["ephemeral"] is True


def test_5_ephemeral_session_state_is_not_shared_or_reusable(tmp_path: Path) -> None:
    client, _, _ = _create_test_app(tmp_path)
    tenants = _setup_tenants(client)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}

    r1 = _mcp_call(
        client,
        alpha_agent,
        tool_name="http_get",
        arguments={"url": "https://api.github.com/zen"},
    )
    assert r1.status_code == 200
    ephem_id = r1.json()["result"]["archon"]["session_id"]
    assert r1.json()["result"]["archon"]["ephemeral"] is True

    # Reusing the ephemeral session ID fails closed
    reuse = _mcp_call(
        client,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id=ephem_id,
    )
    assert reuse.status_code == 403
    assert reuse.json()["error"]["data"]["rule_id"] == "session.ephemeral_exhausted"


def test_6_session_expiry_and_cleanup(tmp_path: Path) -> None:
    client, _, _ = _create_test_app(tmp_path, session_ttl_seconds=1)
    tenants = _setup_tenants(client)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}
    alpha_admin = {"X-API-Key": tenants["tenant_alpha"]["admin_key"]}

    r1 = _mcp_call(
        client,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-expiring",
    )
    assert r1.status_code == 200

    time.sleep(1.25)

    expired = _mcp_call(
        client,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-expiring",
    )
    assert expired.status_code == 403
    assert expired.json()["error"]["data"]["rule_id"] == "session.expired"

    cleanup = client.post("/v1/sessions/cleanup", headers=alpha_admin)
    assert cleanup.status_code == 200
    assert cleanup.json()["deleted_count"] >= 1

    gone = client.get("/v1/sessions/wf-expiring", headers=alpha_agent)
    assert gone.status_code == 404


def test_7_workflow_recovery_after_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "server._execute_live_http",
        lambda method, url, arguments, injected_headers, **kwargs: {
            "status_code": 200,
            "body": "Air-gapped deterministic response",
        },
    )
    client1, db_path, _ = _create_test_app(tmp_path, db_name="restart_persist.db")
    tenants = _setup_tenants(client1)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}

    r1 = _mcp_call(
        client1,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-restart",
    )
    assert r1.status_code == 200
    r2 = _mcp_call(
        client1,
        alpha_agent,
        tool_name="http_get",
        arguments={"url": "https://api.github.com/zen"},
        session_id="wf-restart",
    )
    assert r2.status_code == 200
    assert r2.json()["result"]["archon"]["step_count"] == 2
    assert r2.json()["result"]["archon"]["trust_level"] == "LOW"
    client1.close()

    # Recreate application pointing to the exact same SQLite database
    client2, _, _ = _create_test_app(tmp_path, db_name="restart_persist.db")
    r3 = _mcp_call(
        client2,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-restart",
    )
    assert r3.status_code == 200
    a3 = r3.json()["result"]["archon"]
    assert a3["step_count"] == 3
    assert a3["taint_status"] == "TAINTED"
    assert a3["trust_level"] == "LOW"
    assert set(a3["workflow_context"]["tools_used"]) == {"read_file", "http_get"}

    # Outbound exfiltration remains blocked after restart
    exfil = _mcp_call(
        client2,
        alpha_agent,
        tool_name="http_post",
        arguments={"url": "https://httpbin.org/post", "body": {"x": 1}},
        session_id="wf-restart",
    )
    assert exfil.status_code == 403
    assert exfil.json()["error"]["data"]["rule_id"] == "taint.blocked.http_post"


def test_8_concurrent_updates_preserve_step_count_and_integrity(tmp_path: Path) -> None:
    client, _, _ = _create_test_app(tmp_path)
    tenants = _setup_tenants(client)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}

    def _worker(idx: int) -> int:
        resp = _mcp_call(
            client,
            alpha_agent,
            tool_name="read_file",
            arguments={"path": "notes.txt"},
            session_id="wf-concurrent",
            rpc_id=idx,
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(_worker, range(1, 13)))

    assert all(s == 200 for s in statuses)
    sess = client.get("/v1/sessions/wf-concurrent", headers=alpha_agent)
    assert sess.status_code == 200
    assert sess.json()["session"]["step_count"] == 12


def test_9_taint_provenance_survives_persistence_and_monotonic_biba(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "server._execute_live_http",
        lambda method, url, arguments, injected_headers, **kwargs: {
            "status_code": 200,
            "body": "Air-gapped deterministic response",
        },
    )
    client1, _, _ = _create_test_app(tmp_path, db_name="taint_prov.db")
    tenants = _setup_tenants(client1)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}

    _mcp_call(
        client1,
        alpha_agent,
        tool_name="http_get",
        arguments={"url": "https://api.github.com/zen"},
        session_id="wf-biba",
    )
    _mcp_call(
        client1,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-biba",
    )
    client1.close()

    client2, _, _ = _create_test_app(tmp_path, db_name="taint_prov.db")
    sess = client2.get("/v1/sessions/wf-biba", headers=alpha_agent)
    assert sess.status_code == 200
    data = sess.json()["session"]
    assert data["status"] == "TAINTED"
    assert data["trust_level"] == "LOW"
    assert any(s.get("detail") == "https://api.github.com/zen" for s in data["taint_sources"])
    assert len(data["propagation_history"]) >= 1


def test_10_revoked_sessions_cannot_continue_workflows(tmp_path: Path) -> None:
    client, _, _ = _create_test_app(tmp_path)
    tenants = _setup_tenants(client)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}
    alpha_admin = {"X-API-Key": tenants["tenant_alpha"]["admin_key"]}

    r1 = _mcp_call(
        client,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-revokable",
    )
    assert r1.status_code == 200

    rev = client.post(
        "/v1/sessions/wf-revokable/revoke",
        headers=alpha_admin,
        json={"reason": "Compromised workflow"},
    )
    assert rev.status_code == 200
    assert rev.json()["session"]["revoked"] is True

    r2 = _mcp_call(
        client,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-revokable",
    )
    assert r2.status_code == 403
    assert r2.json()["error"]["data"]["rule_id"] == "session.revoked"


def test_11_unauthorized_session_access_by_another_agent_is_rejected(tmp_path: Path) -> None:
    client, _, _ = _create_test_app(tmp_path)
    tenants = _setup_tenants(client)
    alpha_admin = {"X-API-Key": tenants["tenant_alpha"]["admin_key"]}
    agent1_headers = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}

    key2_resp = client.post(
        "/v1/keys",
        headers=alpha_admin,
        json={"name": "second-agent", "role": "agent"},
    )
    assert key2_resp.status_code == 201
    agent2_headers = {"X-API-Key": key2_resp.json()["key"]["api_key"]}

    r1 = _mcp_call(
        client,
        agent1_headers,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-owned-by-agent1",
    )
    assert r1.status_code == 200

    # Agent 2 in same tenant cannot hijack or read Agent 1's session
    hijack = _mcp_call(
        client,
        agent2_headers,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-owned-by-agent1",
    )
    assert hijack.status_code == 403
    assert hijack.json()["error"]["data"]["rule_id"] == "session.ownership_mismatch"

    read_denied = client.get("/v1/sessions/wf-owned-by-agent1", headers=agent2_headers)
    assert read_denied.status_code == 403
    assert read_denied.json()["rule_id"] == "session.ownership_mismatch"


def test_12_existing_mcp_security_behavior_remains_intact(tmp_path: Path) -> None:
    client, _, _ = _create_test_app(tmp_path)
    tenants = _setup_tenants(client)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}

    bad_rpc = client.post(
        "/v1/mcp/tools/call",
        headers=alpha_agent,
        json={"jsonrpc": "1.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "notes.txt"}}},
    )
    assert bad_rpc.status_code == 400

    unknown_tool = _mcp_call(
        client,
        alpha_agent,
        tool_name="evil_shell",
        arguments={"cmd": "whoami"},
        session_id="wf-sec-check",
    )
    assert unknown_tool.status_code == 403
    assert unknown_tool.json()["error"]["data"]["rule_id"] == "mcp.tool_not_allowlisted"


def test_13_ephemeral_single_use_race_is_atomic(tmp_path: Path) -> None:
    import threading
    from core.session_manager import WorkflowSessionManager
    from core.storage import ArchonStore

    store = ArchonStore(tmp_path / "ephem_race.db")
    store.ensure_tenant("default", name="Default")
    mgr = WorkflowSessionManager(store)
    barrier = threading.Barrier(8)

    def _race_worker(_: int) -> tuple[bool, str]:
        barrier.wait()
        ok, rule_id, _, _ = mgr.validate_and_touch(
            tenant_id="default",
            session_id="mcp-ephem-race-001",
            agent_id="key-agent-1",
            role="agent",
            ephemeral=True,
        )
        return ok, rule_id

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_race_worker, range(8)))

    allowed = [r for r in results if r[0]]
    rejected = [r for r in results if not r[0]]
    assert len(allowed) == 1
    assert allowed[0][1] == "session.created"
    assert len(rejected) == 7
    assert all(r[1] == "session.ephemeral_exhausted" for r in rejected)


def test_14_concurrent_revocation_blocks_subsequent_calls(tmp_path: Path) -> None:
    client, _, _ = _create_test_app(tmp_path)
    tenants = _setup_tenants(client)
    alpha_agent = {"X-API-Key": tenants["tenant_alpha"]["agent_key"]}
    alpha_admin = {"X-API-Key": tenants["tenant_alpha"]["admin_key"]}

    init_resp = _mcp_call(
        client,
        alpha_agent,
        tool_name="read_file",
        arguments={"path": "notes.txt"},
        session_id="wf-revoke-race",
    )
    assert init_resp.status_code == 200

    rev_resp = client.post(
        "/v1/sessions/wf-revoke-race/revoke",
        headers=alpha_admin,
        json={"reason": "Concurrent security containment"},
    )
    assert rev_resp.status_code == 200

    def _post_revoke_worker(idx: int) -> tuple[int, str]:
        r = _mcp_call(
            client,
            alpha_agent,
            tool_name="read_file",
            arguments={"path": "notes.txt"},
            session_id="wf-revoke-race",
            rpc_id=idx,
        )
        return r.status_code, r.json()["error"]["data"]["rule_id"]

    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(_post_revoke_worker, range(1, 7)))

    assert all(status == 403 and rule == "session.revoked" for status, rule in outcomes)
