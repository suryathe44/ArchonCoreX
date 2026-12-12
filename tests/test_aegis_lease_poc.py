"""Tests for the ArchonCoreX + Aegis Action Firewall PoC lease contract."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from core.aegis_lease import (
    AegisExecutionReceipt,
    AegisLeaseClient,
    compute_jcs_args_sha256,
)
from core.session_manager import WorkflowSessionManager
from core.storage import ArchonStore


def test_aegis_poc_envelope_mint_and_receipt_attachment(tmp_path: Path) -> None:
    captured: list[dict] = []

    def _mock_aegis(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/v1/leases/mint"
        payload = json.loads(request.content.decode("utf-8"))
        captured.append(payload)
        return httpx.Response(
            200,
            json={
                "lease_id": "lease-ed25519-001",
                "lease_token": "eyJhbGciOiJFZERTQSJ9.demo",
                "expires_in": payload["ttl_seconds"],
            },
        )

    client = AegisLeaseClient(
        base_url="http://aegis.local",
        bearer_token="aegis-poc-token",
        transport=httpx.MockTransport(_mock_aegis),
    )

    env = client.build_envelope(
        tenant_id="default",
        agent_id="agent-1",
        session_id="sess-aegis-1",
        taint_status="CLEAN",
        tool_name="http_post",
        arguments={"b": 2, "a": 1},
        ttl_seconds=15,
    )
    assert env.taint_watermark == "CLEAN"
    assert env.trust_level == "HIGH"
    assert env.args_sha256 == compute_jcs_args_sha256({"a": 1, "b": 2})

    minted = client.mint_lease(env)
    assert minted["lease_id"] == "lease-ed25519-001"
    assert captured[0]["args_sha256"] == env.args_sha256

    # Tainted session without explicit policy_override fails closed locally before calling Aegis
    tainted_env = client.build_envelope(
        tenant_id="default",
        agent_id="agent-1",
        session_id="sess-aegis-1",
        taint_status="TAINTED",
        tool_name="http_post",
        arguments={"a": 1, "b": 2},
    )
    with pytest.raises(PermissionError):
        client.mint_lease(tainted_env)

    # Attach Aegis execution receipt into ArchonCoreX workflow_context
    store = ArchonStore(tmp_path / "aegis_poc.db")
    store.ensure_tenant("default", name="Default")
    mgr = WorkflowSessionManager(store)
    mgr.validate_and_touch(tenant_id="default", session_id="sess-aegis-1", agent_id="agent-1", role="agent")

    receipt = AegisExecutionReceipt(
        lease_id="lease-ed25519-001",
        args_sha256=env.args_sha256,
        outcome="EXECUTED",
        timestamp="2026-12-12T04:10:00Z",
    )
    updated = client.attach_receipt(
        mgr,
        tenant_id="default",
        session_id="sess-aegis-1",
        tool_name="http_post",
        receipt=receipt,
    )
    assert updated is not None
    assert updated["workflow_context"]["steps"][-1]["aegis_lease_id"] == "lease-ed25519-001"
