"""ArchonCoreX V2 Enterprise Security Hardening Verification Suite.

Covers all 25 required security test categories using synthetic data and
deterministic mocked DNS / HTTP transports.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import socket
import sqlite3
from unittest.mock import patch

from fastapi.testclient import TestClient
import httpx
import yaml

from core.dlp import CustomDlpPattern, DataClassification, DlpScanner
from core.policy_engine import Decision, PolicyEngine
from server import DEFAULT_POLICY_PATH, create_app


_BOOTSTRAP = "v2-bootstrap-secret"


def _setup_v2(
    tmp_path: Path,
    *,
    require_auth: bool = True,
    http_transport: httpx.BaseTransport | None = None,
) -> tuple[TestClient, Path, dict[str, dict[str, str]]]:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    (sandbox / "public.txt").write_text("Public doc", encoding="utf-8")
    (sandbox / "notes.txt").write_text("Internal notes", encoding="utf-8")
    db_path = tmp_path / "v2_security.db"
    app = create_app(
        policy_path=DEFAULT_POLICY_PATH,
        db_path=db_path,
        base_dir_override=sandbox,
        require_auth=require_auth,
        master_key="v2-unit-test-master-key-32-bytes!",
        bootstrap_token=_BOOTSTRAP,
        http_transport=http_transport,
    )
    client = TestClient(app)
    tenants: dict[str, dict[str, str]] = {}
    if require_auth:
        for alias in ("tenant_a", "tenant_b"):
            resp = client.post(
                "/v1/tenants",
                headers={"X-Bootstrap-Token": _BOOTSTRAP},
                json={"name": alias, "plan": "pro"},
            )
            assert resp.status_code == 201
            data = resp.json()
            tenants[alias] = {
                "tenant_id": data["tenant"]["tenant_id"],
                "admin_key": data["keys"]["admin_key"],
                "agent_key": data["keys"]["agent_key"],
            }
    return client, db_path, tenants


def test_1_and_2_cross_tenant_and_unauthorized_admin_access(tmp_path: Path) -> None:
    client, _, tenants = _setup_v2(tmp_path, require_auth=True)
    a_admin = {"X-API-Key": tenants["tenant_a"]["admin_key"]}
    a_agent = {"X-API-Key": tenants["tenant_a"]["agent_key"]}
    b_admin = {"X-API-Key": tenants["tenant_b"]["admin_key"]}

    # Unauthenticated tenant creation is rejected when require_auth=True
    assert client.post("/v1/tenants", json={"name": "Rogue"}).status_code == 401

    # Agent key cannot access any admin / observability / control-plane endpoints
    admin_calls = [
        ("GET", "/v1/audit", None),
        ("GET", "/v1/audit/verify", None),
        ("GET", "/v1/decisions", None),
        ("GET", "/v1/policy", None),
        ("PUT", "/v1/policy", {"policy_yaml": DEFAULT_POLICY_PATH.read_text(encoding="utf-8")}),
        ("GET", "/v1/approvals", None),
        ("GET", "/v1/vault/secrets", None),
        ("GET", "/v1/keys", None),
        ("POST", "/v1/keys", {"name": "escalate", "role": "admin"}),
        ("POST", "/v1/sessions/s1/override", {"reason": "self-override", "grant": True}),
    ]
    for method, path, payload in admin_calls:
        resp = client.request(method, path, headers=a_agent, json=payload)
        assert resp.status_code == 403, f"Agent key was not blocked on {method} {path}"

    # Tenant A creates approval, vault secret, and key
    apr_resp = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={
            "session_id": "cross-1",
            "tool_name": "send_email",
            "arguments": {"to": "v@partner.example", "subject": "Hi", "body": "Body"},
        },
    )
    approval_id = apr_resp.json()["approval_id"]

    sec_resp = client.post(
        "/v1/vault/secrets",
        headers=a_admin,
        json={
            "tool_name": "http_post",
            "scope": "httpbin.org",
            "header_name": "Authorization",
            "value": "Bearer tenant_a_secret_12345",
        },
    )
    secret_id = sec_resp.json()["secret"]["secret_id"]

    # Tenant B admin cannot decide Tenant A approval or delete/revoke Tenant A secret
    assert (
        client.post(
            f"/v1/approvals/{approval_id}/decide",
            headers=b_admin,
            json={"approve": True, "reason": "cross-tenant hijack"},
        ).status_code
        == 404
    )
    assert client.post(f"/v1/vault/secrets/{secret_id}/revoke", headers=b_admin).status_code == 404
    assert client.delete(f"/v1/vault/secrets/{secret_id}", headers=b_admin).status_code == 404
    assert client.get("/v1/approvals", headers=b_admin).json()["approvals"] == []
    assert client.get("/v1/vault/secrets", headers=b_admin).json()["secrets"] == []


def test_3_and_4_expired_and_revoked_api_keys(tmp_path: Path) -> None:
    client, db_path, tenants = _setup_v2(tmp_path, require_auth=True)
    a_admin = {"X-API-Key": tenants["tenant_a"]["admin_key"]}

    # Issue expiring key and force its expiry in DB
    issued = client.post(
        "/v1/keys",
        headers=a_admin,
        json={"name": "short-lived", "role": "agent", "expires_in_seconds": 60},
    ).json()["key"]
    past_iso = (datetime.now(timezone.utc) - timedelta(seconds=10)).isoformat()
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("UPDATE api_keys SET expires_at = ? WHERE key_id = ?", (past_iso, issued["key_id"]))
        conn.commit()

    exp_resp = client.post(
        "/v1/tool/execute",
        headers={"X-API-Key": issued["api_key"]},
        json={"session_id": "s1", "tool_name": "read_file", "arguments": {"path": "public.txt"}},
    )
    assert exp_resp.status_code == 401
    assert "expired" in exp_resp.json()["detail"].lower()

    # Issue & revoke key
    issued2 = client.post(
        "/v1/keys",
        headers=a_admin,
        json={"name": "revocable", "role": "agent"},
    ).json()["key"]
    assert client.delete(f"/v1/keys/{issued2['key_id']}", headers=a_admin).status_code == 200

    rev_resp = client.post(
        "/v1/tool/execute",
        headers={"X-API-Key": issued2["api_key"]},
        json={"session_id": "s1", "tool_name": "read_file", "arguments": {"path": "public.txt"}},
    )
    assert rev_resp.status_code == 401
    assert "revoked" in rev_resp.json()["detail"].lower()


def test_5_6_7_8_approval_lifecycle_and_concurrency(tmp_path: Path) -> None:
    client, db_path, tenants = _setup_v2(tmp_path, require_auth=True)
    a_admin = {"X-API-Key": tenants["tenant_a"]["admin_key"]}
    a_agent = {"X-API-Key": tenants["tenant_a"]["agent_key"]}
    args = {"to": "v@partner.example", "subject": "Hello", "body": "Approved payload"}

    # PENDING -> DENIED
    r_deny = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "s-deny", "tool_name": "send_email", "arguments": args},
    )
    apr_deny_id = r_deny.json()["approval_id"]
    # Agent cannot approve its own request
    assert (
        client.post(
            f"/v1/approvals/{apr_deny_id}/decide",
            headers=a_agent,
            json={"approve": True, "reason": "self"},
        ).status_code
        == 403
    )
    dec_deny = client.post(
        f"/v1/approvals/{apr_deny_id}/decide",
        headers=a_admin,
        json={"approve": False, "reason": "Not authorized"},
    )
    assert dec_deny.json()["approval"]["status"] == "DENIED"

    # PENDING -> EXPIRED
    r_exp = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "s-exp", "tool_name": "send_email", "arguments": args},
    )
    apr_exp_id = r_exp.json()["approval_id"]
    past_iso = (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat()
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("UPDATE approvals SET expires_at = ? WHERE approval_id = ?", (past_iso, apr_exp_id))
        conn.commit()
    dec_exp = client.post(
        f"/v1/approvals/{apr_exp_id}/decide",
        headers=a_admin,
        json={"approve": True, "reason": "Too late"},
    )
    assert dec_exp.json()["approval"]["status"] == "EXPIRED"

    # PENDING -> APPROVED -> concurrent CONSUMED (only 1 succeeds, replay & tampering blocked)
    r_conc = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "s-conc", "tool_name": "send_email", "arguments": args},
    )
    apr_id = r_conc.json()["approval_id"]
    dec_ok = client.post(
        f"/v1/approvals/{apr_id}/decide",
        headers=a_admin,
        json={"approve": True, "reason": "Approved"},
    )
    assert dec_ok.json()["approval"]["decided_by_key_id"] is not None

    # Parameter tampering fails without consuming token
    tamper = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={
            "session_id": "s-conc",
            "tool_name": "send_email",
            "arguments": {**args, "body": "Tampered"},
            "approval_id": apr_id,
        },
    )
    assert tamper.status_code == 403

    # Concurrent consumption race: exactly 1 succeeds, 1 fails
    def _consume() -> int:
        return client.post(
            "/v1/tool/execute",
            headers=a_agent,
            json={
                "session_id": "s-conc",
                "tool_name": "send_email",
                "arguments": args,
                "approval_id": apr_id,
            },
        ).status_code

    with ThreadPoolExecutor(max_workers=4) as pool:
        statuses = list(pool.map(lambda _: _consume(), range(4)))
    assert statuses.count(200) == 1
    assert statuses.count(403) == 3


def test_9_and_10_taint_persistence_isolation_and_approval_invariant(tmp_path: Path) -> None:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    db_path = tmp_path / "taint.db"
    app1 = create_app(
        policy_path=DEFAULT_POLICY_PATH,
        db_path=db_path,
        base_dir_override=sandbox,
        require_auth=True,
        master_key="v2-unit-test-master-key-32-bytes!",
        bootstrap_token=_BOOTSTRAP,
    )
    c1 = TestClient(app1)
    ta = c1.post("/v1/tenants", headers={"X-Bootstrap-Token": _BOOTSTRAP}, json={"name": "Tenant A"}).json()
    tb = c1.post("/v1/tenants", headers={"X-Bootstrap-Token": _BOOTSTRAP}, json={"name": "Tenant B"}).json()
    a_agent = {"X-API-Key": ta["keys"]["agent_key"]}
    a_admin = {"X-API-Key": ta["keys"]["admin_key"]}
    b_agent = {"X-API-Key": tb["keys"]["agent_key"]}

    # Request approval BEFORE tainting for partner.example
    apr_id = c1.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={
            "session_id": "taint-sess",
            "tool_name": "send_email",
            "arguments": {"to": "p@partner.example", "subject": "S", "body": "B"},
        },
    ).json()["approval_id"]
    c1.post(
        f"/v1/approvals/{apr_id}/decide",
        headers=a_admin,
        json={"approve": True, "reason": "ok"},
    )

    # Now ingest untrusted external content -> TAINTED
    c1.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "taint-sess", "tool_name": "http_get", "arguments": {"url": "https://example.com"}},
    )

    # Approval MUST NOT silently erase taint!
    blocked = c1.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={
            "session_id": "taint-sess",
            "tool_name": "send_email",
            "arguments": {"to": "p@partner.example", "subject": "S", "body": "B"},
            "approval_id": apr_id,
        },
    )
    assert blocked.status_code == 403
    assert blocked.json()["rule_id"] == "taint.blocked.send_email"

    # Restart app on same DB -> taint & propagation history persist, Tenant B isolated
    app2 = create_app(
        policy_path=DEFAULT_POLICY_PATH,
        db_path=db_path,
        base_dir_override=sandbox,
        require_auth=True,
        master_key="v2-unit-test-master-key-32-bytes!",
        bootstrap_token=_BOOTSTRAP,
    )
    c2 = TestClient(app2)
    audit = c2.get("/v1/audit", headers=a_admin).json()
    sess = audit["sessions"][0]
    assert sess["status"] == "TAINTED"
    assert sess["taint_reason"]
    assert len(sess["propagation_history"]) >= 1
    assert len(sess["blocked_actions"]) == 1

    # Tenant B using same session_id is unaffected
    ok_b = c2.post(
        "/v1/tool/execute",
        headers=b_agent,
        json={
            "session_id": "taint-sess",
            "tool_name": "http_post",
            "arguments": {"url": "https://httpbin.org/post", "body": {"clean": True}},
        },
    )
    assert ok_b.status_code == 200


def test_11_and_12_dlp_classifications_custom_patterns_and_redaction(tmp_path: Path) -> None:
    scanner = DlpScanner(
        custom_patterns=[
            CustomDlpPattern(
                rule_id="dlp.custom_emp",
                label="Employee Badge",
                pattern=r"\bEMP-\d{6}\b",
                classification=DataClassification.INTERNAL,
            )
        ]
    )

    # Nested JSON detection & classification ranking
    scan_secret = scanner.scan_arguments(
        {"nested": [{"token": "ghp_abcdefghijkl123456", "badge": "EMP-123456"}]}
    )
    assert scan_secret.has_findings is True
    assert scan_secret.highest_classification == DataClassification.SECRET
    assert "ghp_abcdefghijkl123456" not in json.dumps(scan_secret.redacted_data)
    assert "EMP-123456" not in json.dumps(scan_secret.redacted_data)

    # Synthetic non-Luhn 16-digit tracking ID should NOT trigger payment-card false positive
    non_luhn = scanner.scan_arguments({"tracking": "4111111111111112"})
    assert non_luhn.has_findings is False

    # Gateway logs DLP detection with redacted args
    client, _, tenants = _setup_v2(tmp_path, require_auth=True)
    a_agent = {"X-API-Key": tenants["tenant_a"]["agent_key"]}
    a_admin = {"X-API-Key": tenants["tenant_a"]["admin_key"]}

    resp = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={
            "session_id": "dlp-v2",
            "tool_name": "http_post",
            "arguments": {"url": "https://httpbin.org/post", "body": {"k": "AKIAIOSFODNN7EXAMPLE"}},
        },
    )
    assert resp.status_code == 403
    assert "SECRET" in resp.json()["reason"]
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(resp.json())

    logs = client.get("/v1/audit", headers=a_admin).json()["logs"]
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(logs)


def test_13_14_15_16_ssrf_dns_pinning_redirects_and_ipv6(tmp_path: Path) -> None:
    # Mock transport that inspects pinned IP, Host header, SNI, and simulates redirects
    seen_requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        if request.url.path == "/redirect-ssrf":
            return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(200, text="pinned-ok")

    transport = httpx.MockTransport(handler)
    client, _, tenants = _setup_v2(tmp_path, require_auth=True, http_transport=transport)
    a_admin = {"X-API-Key": tenants["tenant_a"]["admin_key"]}
    a_agent = {"X-API-Key": tenants["tenant_a"]["agent_key"]}

    # Enable live_execution in policy
    pol = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    pol["tools"]["http_get"]["live_execution"] = True
    client.put("/v1/policy", headers=a_admin, json={"policy_yaml": yaml.safe_dump(pol)})

    # IPv4/IPv6 private/SSRF literals rejected at policy layer
    for bad_url in (
        "http://10.0.0.1/",
        "http://172.16.0.1/",
        "http://192.168.1.1/",
        "http://127.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://[fe80::1]/",
        "http://[fc00::1]/",
        "http://[::ffff:127.0.0.1]/",
    ):
        r = client.post(
            "/v1/tool/execute",
            headers=a_agent,
            json={"session_id": "ssrf", "tool_name": "http_get", "arguments": {"url": bad_url}},
        )
        assert r.status_code == 403

    # DNS-pinned execution connects directly to validated public IP with Host + SNI preserved
    with patch(
        "core.policy_engine.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    ):
        ok = client.post(
            "/v1/tool/execute",
            headers=a_agent,
            json={"session_id": "pin-ok", "tool_name": "http_get", "arguments": {"url": "https://example.com/hello"}},
        )
        assert ok.status_code == 200
        assert ok.json()["result"]["pinned_ip"] == "93.184.216.34"
        assert str(seen_requests[-1].url).startswith("https://93.184.216.34")
        assert seen_requests[-1].headers["Host"] == "example.com"
        assert seen_requests[-1].extensions["sni_hostname"] == "example.com"

    # DNS rebinding: first lookup public, second lookup loopback -> blocked!
    with patch(
        "core.policy_engine.socket.getaddrinfo",
        side_effect=[
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))],
        ],
    ):
        rebind = client.post(
            "/v1/tool/execute",
            headers=a_agent,
            json={"session_id": "rebind", "tool_name": "http_get", "arguments": {"url": "https://example.com/rebind"}},
        )
        assert rebind.status_code == 403

    # IPv4-mapped IPv6 returned by DNS -> blocked!
    with patch(
        "core.policy_engine.socket.getaddrinfo",
        return_value=[(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", 0, 0, 0))],
    ):
        v6_mapped = client.post(
            "/v1/tool/execute",
            headers=a_agent,
            json={"session_id": "v6map", "tool_name": "http_get", "arguments": {"url": "https://example.com/v6"}},
        )
        assert v6_mapped.status_code == 403

    # Redirects disabled by default -> 302 to metadata is NOT followed
    with patch(
        "core.policy_engine.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    ):
        redir_off = client.post(
            "/v1/tool/execute",
            headers=a_agent,
            json={"session_id": "redir1", "tool_name": "http_get", "arguments": {"url": "https://example.com/redirect-ssrf"}},
        )
        assert redir_off.status_code == 200
        assert redir_off.json()["result"]["ok"] is False
        assert "redirects are disabled" in redir_off.json()["result"]["error"].lower()

    # Even if allow_redirects is enabled, redirect to metadata IP is blocked!
    pol["tools"]["http_get"]["allow_redirects"] = True
    pol["tools"]["http_get"]["max_redirects"] = 2
    client.put("/v1/policy", headers=a_admin, json={"policy_yaml": yaml.safe_dump(pol)})
    with patch(
        "core.policy_engine.socket.getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    ):
        redir_on = client.post(
            "/v1/tool/execute",
            headers=a_agent,
            json={"session_id": "redir2", "tool_name": "http_get", "arguments": {"url": "https://example.com/redirect-ssrf"}},
        )
        assert redir_on.status_code == 403
        assert "unsafe redirect" in redir_on.json()["reason"].lower()


def test_17_and_18_mcp_malformed_and_auth_bypass(tmp_path: Path) -> None:
    client, _, tenants = _setup_v2(tmp_path, require_auth=True)
    a_agent = {"X-API-Key": tenants["tenant_a"]["agent_key"]}

    # Unauthenticated MCP call blocked
    assert (
        client.post(
            "/v1/mcp/tools/call",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "public.txt"}}},
        ).status_code
        == 401
    )

    # Wrong jsonrpc version
    bad_ver = client.post(
        "/v1/mcp/tools/call",
        headers=a_agent,
        json={"jsonrpc": "1.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}},
    )
    assert bad_ver.status_code == 400
    assert bad_ver.json()["error"]["code"] == -32600

    # Non-dict arguments rejected (not silently coerced!)
    bad_args = client.post(
        "/v1/mcp/tools/call",
        headers=a_agent,
        json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": "not-a-dict"}},
    )
    assert bad_args.status_code == 400
    assert bad_args.json()["error"]["code"] == -32602

    # Unknown tool rejected by policy
    unk = client.post(
        "/v1/mcp/tools/call",
        headers=a_agent,
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "exec_sql", "arguments": {}}},
    )
    assert unk.status_code == 403
    assert unk.json()["error"]["code"] == -32003


def test_19_and_20_rate_limit_and_audit_chain_integrity(tmp_path: Path) -> None:
    client, db_path, tenants = _setup_v2(tmp_path, require_auth=True)
    a_admin = {"X-API-Key": tenants["tenant_a"]["admin_key"]}
    a_agent = {"X-API-Key": tenants["tenant_a"]["agent_key"]}

    pol = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    pol["rate_limits"]["requests_per_minute"] = 2
    client.put("/v1/policy", headers=a_admin, json={"policy_yaml": yaml.safe_dump(pol)})

    assert client.post("/v1/tool/execute", headers=a_agent, json={"session_id": "rl", "tool_name": "read_file", "arguments": {"path": "public.txt"}}).status_code == 200
    assert client.post("/v1/tool/execute", headers=a_agent, json={"session_id": "rl", "tool_name": "read_file", "arguments": {"path": "public.txt"}}).status_code == 200
    third = client.post("/v1/tool/execute", headers=a_agent, json={"session_id": "rl", "tool_name": "read_file", "arguments": {"path": "public.txt"}})
    assert third.status_code == 403
    assert third.json()["rule_id"] == "rate_limit.exceeded"

    # Hash chain is valid before tampering
    verify_ok = client.get("/v1/audit/verify", headers=a_admin).json()
    assert verify_ok["valid"] is True
    assert verify_ok["checked_records"] >= 3

    # Tamper with an audit row directly in SQLite -> verify_chain detects it!
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute(
            "UPDATE audit_logs SET decision = 'ALLOW' WHERE tenant_id = ? AND decision = 'DENY'",
            (tenants["tenant_a"]["tenant_id"],),
        )
        conn.commit()

    verify_tampered = client.get("/v1/audit/verify", headers=a_admin).json()
    assert verify_tampered["valid"] is False
    assert "mismatch" in verify_tampered["reason"].lower()


def test_21_and_22_credential_rotation_and_revocation(tmp_path: Path) -> None:
    client, db_path, tenants = _setup_v2(tmp_path, require_auth=True)
    a_admin = {"X-API-Key": tenants["tenant_a"]["admin_key"]}
    a_agent = {"X-API-Key": tenants["tenant_a"]["agent_key"]}

    sec = client.post(
        "/v1/vault/secrets",
        headers=a_admin,
        json={"tool_name": "http_post", "scope": "httpbin.org", "header_name": "Authorization", "value": "Bearer rot_secret_1"},
    ).json()["secret"]
    assert sec["key_version"] == 1

    # Rotate master key -> key_version becomes 2 and secret still injects cleanly
    rot = client.post(
        "/v1/vault/rotate",
        headers=a_admin,
        json={"new_master_key": "brand-new-rotated-master-key-v2!!"},
    )
    assert rot.status_code == 200
    assert rot.json()["new_key_version"] == 2
    assert rot.json()["reencrypted_count"] == 1

    with sqlite3.connect(str(db_path)) as conn:
        kv = conn.execute("SELECT key_version FROM vault_secrets WHERE secret_id = ?", (sec["secret_id"],)).fetchone()[0]
        assert kv == 2

    exec_ok = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "rot-1", "tool_name": "http_post", "arguments": {"url": "https://httpbin.org/post", "body": {"ok": 1}}},
    )
    assert exec_ok.json()["result"]["credential_injected"] is True

    # Revoke secret -> no longer injected
    assert client.post(f"/v1/vault/secrets/{sec['secret_id']}/revoke", headers=a_admin).status_code == 200
    exec_rev = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "rot-1", "tool_name": "http_post", "arguments": {"url": "https://httpbin.org/post", "body": {"ok": 1}}},
    )
    assert exec_rev.json()["result"]["credential_injected"] is False


def test_23_24_25_shadow_mode_payload_limits_and_default_deny_schemas(tmp_path: Path) -> None:
    client, _, tenants = _setup_v2(tmp_path, require_auth=True)
    a_admin = {"X-API-Key": tenants["tenant_a"]["admin_key"]}
    a_agent = {"X-API-Key": tenants["tenant_a"]["agent_key"]}
    agent_id = client.get("/v1/tenants/me", headers=a_agent).json()["key_id"]

    # Strict schema rejects unexpected extra keys
    extra_arg = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "sch-1", "tool_name": "read_file", "arguments": {"path": "public.txt", "follow_symlinks": True}},
    )
    assert extra_arg.status_code == 403
    assert extra_arg.json()["rule_id"] == "read_file.invalid_schema"

    # Per-agent & payload size limits + policy version tracking
    pol = yaml.safe_load(DEFAULT_POLICY_PATH.read_text(encoding="utf-8"))
    pol["max_payload_bytes"] = 200
    pol["agent_policies"] = {agent_id: {"denied_tools": ["send_email"]}}
    upd = client.put("/v1/policy", headers=a_admin, json={"policy_yaml": yaml.safe_dump(pol)})
    assert upd.json()["policy_version"] == 2

    # Oversized payload blocked
    big = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "sz-1", "tool_name": "http_post", "arguments": {"url": "https://httpbin.org/post", "body": {"blob": "A" * 500}}},
    )
    assert big.status_code == 403
    assert big.json()["rule_id"] == "payload.max_bytes_exceeded"
    assert big.json()["policy_version"] == "2"

    # Per-agent restriction blocks send_email
    ag_block = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "ag-1", "tool_name": "send_email", "arguments": {"to": "x@corp.example", "subject": "Hi", "body": "Yo"}},
    )
    assert ag_block.status_code == 403
    assert ag_block.json()["rule_id"] == "agent.tool_denied"

    # Shadow mode simulates without executing sensitive/denied actions
    pol["mode"] = "shadow"
    pol["tools"]["http_get"]["live_execution"] = True
    client.put("/v1/policy", headers=a_admin, json={"policy_yaml": yaml.safe_dump(pol)})

    sh = client.post(
        "/v1/tool/execute",
        headers=a_agent,
        json={"session_id": "sh-1", "tool_name": "http_get", "arguments": {"url": "http://169.254.169.254/latest/meta-data/"}},
    )
    assert sh.status_code == 200
    sh_body = sh.json()
    assert sh_body["executed"] is False
    assert sh_body["simulated"] is True
    assert sh_body["enforced_decision"] == "DENY"
    assert "result" not in sh_body

    # Immutable policy decision record recorded with simulated=True
    decisions = client.get("/v1/decisions", headers=a_admin).json()["decisions"]
    assert any(d["simulated"] is True and d["enforced_decision"] == "DENY" for d in decisions)
