"""Tests for the ArchonCoreX + Aegis Action Firewall PoC lease contract."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from core.aegis_lease import (
    AegisDecisionEnvelope,
    AegisExecutionReceipt,
    AegisLeaseClient,
    compute_jcs_args_sha256,
    sign_receipt,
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

    # Tainted session always fails closed locally before calling Aegis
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

    # Spoofed policy_override fields are rejected fail-closed (extra="forbid")
    with pytest.raises(ValidationError):
        AegisDecisionEnvelope.model_validate({**env.model_dump(), "policy_override": True})
    with pytest.raises(TypeError):
        client.build_envelope(
            tenant_id="default",
            agent_id="agent-1",
            session_id="sess-aegis-1",
            taint_status="TAINTED",
            tool_name="http_post",
            arguments={"a": 1, "b": 2},
            policy_override=True,  # type: ignore[call-arg]
        )

    # Attach Aegis execution receipt into ArchonCoreX workflow_context
    store = ArchonStore(tmp_path / "aegis_poc.db")
    store.ensure_tenant("default", name="Default")
    mgr = WorkflowSessionManager(store)
    mgr.validate_and_touch(tenant_id="default", session_id="sess-aegis-1", agent_id="agent-1", role="agent")

    receipt_hmac = b"archon-aegis-poc-receipt-hmac-secret-32b"
    receipt = AegisExecutionReceipt(
        lease_id="lease-ed25519-001",
        args_sha256=env.args_sha256,
        outcome="EXECUTED",
        timestamp="2026-12-12T04:10:00Z",
    )
    receipt = receipt.model_copy(
        update={"aegis_signature": sign_receipt(receipt_hmac, receipt)}
    )
    updated = client.attach_receipt(
        mgr,
        tenant_id="default",
        session_id="sess-aegis-1",
        tool_name="http_post",
        receipt=receipt,
        hmac_secret=receipt_hmac,
        sent_envelope=env,
    )
    assert updated is not None
    assert updated["workflow_context"]["steps"][-1]["aegis_lease_id"] == "lease-ed25519-001"


def test_aegis_v030_digest_parity_and_receipt_dispatch(tmp_path):
    """Verify pre-redaction JCS digest parity and OUTCOME_UNKNOWN on network drop."""
    from core.aegis_lease import (
        IntegrityLevel,
        ProvenanceHopEnvelope,
        compute_request_digest,
        dispatch_with_receipt,
    )

    secret = b"archon-aegis-shared-hmac-secret-32b!"
    raw_args_a = {"b": 2, "a": {"z": 9, "y": "secret_token_123"}}
    raw_args_b = {"a": {"y": "secret_token_123", "z": 9}, "b": 2}

    digest_a = compute_request_digest("send_email", raw_args_a)
    digest_b = compute_request_digest("send_email", raw_args_b)
    assert digest_a == digest_b
    assert len(digest_a) == 64

    with pytest.raises(ValueError):
        compute_request_digest("send_email", {"bad": float("nan")})

    headers = AegisLeaseClient.build_provenance_headers(
        secret,
        tenant_id="tenant-alpha",
        origin_node_id="archon-gateway",
        target_node_id="aegis-executor",
        origin_integrity=IntegrityLevel.HIGH,
        origin_epoch=1,
        tool_name="send_email",
        raw_arguments=raw_args_a,
        nonce="nonce-001",
        issued_at_ts=1700000000.0,
    )
    assert "X-Aegis-Provenance" in headers

    # Post-execution receipt binding: commit binds attempt_id + request_digest
    res_ok, receipt_ok = dispatch_with_receipt(
        lease_id="lease-commit-1",
        tool_name="send_email",
        raw_arguments=raw_args_a,
        attempt_id="att-ok-01",
        executor=lambda: {"sent": True},
        hmac_secret=secret,
    )
    assert res_ok == {"sent": True}
    assert receipt_ok.outcome == "EXECUTED"
    assert receipt_ok.attempt_id == "att-ok-01"
    assert receipt_ok.request_digest == digest_a

    # Network drop leaves receipt in OUTCOME_UNKNOWN
    res_drop, receipt_drop = dispatch_with_receipt(
        lease_id="lease-drop-1",
        tool_name="send_email",
        raw_arguments=raw_args_a,
        attempt_id="att-drop-01",
        executor=lambda: (_ for _ in ()).throw(TimeoutError("upstream timeout")),
        hmac_secret=secret,
    )
    assert res_drop is None
    assert receipt_drop.outcome == "OUTCOME_UNKNOWN"
    assert receipt_drop.attempt_id == "att-drop-01"
    assert receipt_drop.request_digest == digest_a

    # Attach both receipts to ArchonCoreX session history
    store = ArchonStore(tmp_path / "aegis_receipts.db")
    store.ensure_tenant("tenant-alpha", name="Alpha")
    mgr = WorkflowSessionManager(store)
    mgr.validate_and_touch(
        tenant_id="tenant-alpha",
        session_id="sess-receipts",
        agent_id="agent-1",
        role="agent",
    )
    after_ok = AegisLeaseClient.attach_receipt(
        mgr,
        tenant_id="tenant-alpha",
        session_id="sess-receipts",
        tool_name="send_email",
        receipt=receipt_ok,
        hmac_secret=secret,
        expected_request_digest=digest_a,
    )
    after_drop = AegisLeaseClient.attach_receipt(
        mgr,
        tenant_id="tenant-alpha",
        session_id="sess-receipts",
        tool_name="send_email",
        receipt=receipt_drop,
        hmac_secret=secret,
        expected_request_digest=digest_a,
    )
    steps = after_drop["workflow_context"]["steps"]
    assert steps[0]["aegis_attempt_id"] == "att-ok-01"
    assert steps[0]["aegis_request_digest"] == digest_a
    assert steps[1]["aegis_outcome"] == "OUTCOME_UNKNOWN"
    assert after_ok is not None


def test_aegis_v030_real_verify_service_hop_e2e(tmp_path):
    """E2E test against Aegis Action Firewall v0.3.0 verify_service_hop when available."""
    import sys
    import time
    import types
    from pathlib import Path

    aegis_src = Path(
        r"C:\Users\SURYA\.gemini\antigravity\brain\5615df66-46ce-495a-abe8-497e4d6022cd\scratch\aegis-action-firewall\src"
    )
    if aegis_src.exists():
        if str(aegis_src) not in sys.path:
            sys.path.insert(0, str(aegis_src))
        if "aegis_firewall" not in sys.modules:
            pkg = types.ModuleType("aegis_firewall")
            pkg.__path__ = [str(aegis_src / "aegis_firewall")]
            sys.modules["aegis_firewall"] = pkg

    try:
        from aegis_firewall.mesh import (
            IntegrityLevel as AegisIntegrity,
            MeshQuarantineCoordinator,
            SqliteNodeStateStore,
            compute_request_digest as aegis_compute_request_digest,
        )
        from aegis_firewall.mesh.adapters.service_edge import verify_service_hop
    except ImportError:
        pytest.skip("aegis-action-firewall package not present in environment")

    from core.aegis_lease import IntegrityLevel, compute_request_digest

    class _SpyRevoker:
        def __init__(self) -> None:
            self.revocations: list[tuple[str, str, int]] = []

        def revoke_node_leases(self, tenant_id: str, node_id: str, epoch: int) -> None:
            self.revocations.append((tenant_id, node_id, epoch))

    secret = b"archon-aegis-e2e-shared-hmac-secret!"
    store = SqliteNodeStateStore(str(tmp_path / "aegis_mesh.db"))
    revoker = _SpyRevoker()
    coord = MeshQuarantineCoordinator(store=store, revoker=revoker, hmac_secret=secret)
    now = time.time()
    store.record_heartbeat("tenant-a", "archon-node", now)
    store.record_heartbeat("tenant-a", "exec-node", now)

    # 1. Pre-redaction JCS digest parity
    raw_args = {"recipient": "ops@example.com", "meta": {"b": 2, "a": 1}}
    assert compute_request_digest("send_email", raw_args) == aegis_compute_request_digest(
        "send_email", raw_args
    )

    # 2. Clean hop allowed, then monotonic Biba LOW taint fails closed on privileged write
    clean_headers = AegisLeaseClient.build_provenance_headers(
        secret,
        tenant_id="tenant-a",
        origin_node_id="archon-node",
        target_node_id="exec-node",
        origin_integrity=IntegrityLevel.HIGH,
        origin_epoch=1,
        tool_name="send_email",
        raw_arguments=raw_args,
        nonce="n-clean-1",
        issued_at_ts=now,
    )
    dec_clean, _ = verify_service_hop(
        coord,
        expected_tenant_id="tenant-a",
        expected_target_node_id="exec-node",
        action_name="send_email",
        payload=raw_args,
        headers=clean_headers,
        require_high_integrity=True,
        now_ts=now,
    )
    assert dec_clean.allowed is True
    assert dec_clean.effective_integrity == AegisIntegrity.HIGH

    # 3a. Single-use nonce replay rejected
    dec_replay, _ = verify_service_hop(
        coord,
        expected_tenant_id="tenant-a",
        expected_target_node_id="exec-node",
        action_name="send_email",
        payload=raw_args,
        headers=clean_headers,
        require_high_integrity=True,
        now_ts=now,
    )
    assert dec_replay.allowed is False

    # 2b. Tainted (LOW) origin fails closed on privileged write tool
    tainted_headers = AegisLeaseClient.build_provenance_headers(
        secret,
        tenant_id="tenant-a",
        origin_node_id="archon-node",
        target_node_id="exec-node",
        origin_integrity=IntegrityLevel.LOW,
        origin_epoch=1,
        tool_name="send_email",
        raw_arguments=raw_args,
        nonce="n-tainted-1",
        issued_at_ts=now,
    )
    dec_tainted, _ = verify_service_hop(
        coord,
        expected_tenant_id="tenant-a",
        expected_target_node_id="exec-node",
        action_name="send_email",
        payload=raw_args,
        headers=tainted_headers,
        require_high_integrity=True,
        now_ts=now,
    )
    assert dec_tainted.allowed is False
    assert dec_tainted.code in {"DENY_TAINTED_EGRESS", "DENY_TAINTED_PRIVILEGED_HOP"}

    # 3b. Quarantine bumps fencing_epoch so stale epoch=0 envelopes fail closed
    coord.quarantine_node("tenant-a", "archon-node", reason="test-fence", now_ts=now)
    stale_headers = AegisLeaseClient.build_provenance_headers(
        secret,
        tenant_id="tenant-a",
        origin_node_id="archon-node",
        target_node_id="exec-node",
        origin_integrity=IntegrityLevel.HIGH,
        origin_epoch=1,
        tool_name="send_email",
        raw_arguments=raw_args,
        nonce="n-stale-1",
        issued_at_ts=now,
    )
    dec_stale, _ = verify_service_hop(
        coord,
        expected_tenant_id="tenant-a",
        expected_target_node_id="exec-node",
        action_name="send_email",
        payload=raw_args,
        headers=stale_headers,
        require_high_integrity=True,
        now_ts=now,
    )
    assert dec_stale.allowed is False
