"""Isolated offline E2E interoperability tests between ArchonCoreX and Aegis mesh v0.3.0."""

from __future__ import annotations

import hmac
import threading
import time
from pathlib import Path

import httpx
import pytest

aegis_mesh = pytest.importorskip("aegis_firewall.mesh")
from aegis_firewall.mesh import (  # noqa: E402
    IntegrityLevel as AegisIntegrity,
    MeshQuarantineCoordinator,
    SqliteNodeStateStore,
    compute_request_digest as aegis_compute_request_digest,
    verify_service_hop,
)

from core.aegis_lease import (  # noqa: E402
    AegisExecutionReceipt,
    AegisLeaseClient,
    IntegrityLevel,
    ProvenanceHopEnvelope,
    compute_jcs_args_sha256,
    compute_request_digest,
    dispatch_with_receipt,
    sign_receipt,
)
from core.session_manager import WorkflowSessionManager  # noqa: E402
from core.storage import ArchonStore  # noqa: E402

SHARED_SECRET = b"archon-aegis-mesh-e2e-shared-hmac-32b!"


class _SpyRevoker:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, int]] = []

    def revoke_node_leases(self, tenant_id: str, node_id: str, epoch: int) -> None:
        self.calls.append((tenant_id, node_id, epoch))


def test_jcs_utf8_digest_parity_and_service_edge_acceptance(tmp_path: Path) -> None:
    store = SqliteNodeStateStore(tmp_path / "mesh_parity.db")
    revoker = _SpyRevoker()
    coord = MeshQuarantineCoordinator(store=store, revoker=revoker, hmac_secret=SHARED_SECRET)
    now = time.time()
    try:
        store.record_heartbeat("tenant-a", "archon-gw", now)
        store.record_heartbeat("tenant-a", "exec-svc", now)

        args_a = {"z": 42, "meta": {"label": "café", "nested": True, "a": 1}}
        args_b = {"meta": {"a": 1, "nested": True, "label": "café"}, "z": 42}

        archon_env = ProvenanceHopEnvelope.create_signed(
            SHARED_SECRET,
            tenant_id="tenant-a",
            origin_node_id="archon-gw",
            target_node_id="exec-svc",
            origin_integrity=IntegrityLevel.HIGH,
            origin_epoch=1,
            tool_name="issue_payout",
            raw_arguments=args_a,
            nonce="nonce-utf8-01",
            issued_at_ts=now,
        )
        aegis_digest = aegis_compute_request_digest("issue_payout", args_b)
        assert hmac.compare_digest(archon_env.request_digest, aegis_digest)
        assert hmac.compare_digest(
            compute_jcs_args_sha256(args_a),
            compute_jcs_args_sha256(args_b),
        )

        decision, resp_headers = verify_service_hop(
            coord,
            expected_tenant_id="tenant-a",
            expected_target_node_id="exec-svc",
            action_name="issue_payout",
            payload=args_b,
            headers=archon_env.to_headers(),
            require_high_integrity=True,
            now_ts=now,
        )
        assert decision.allowed is True
        assert decision.code == "ALLOW_CLEAN"
        assert resp_headers["X-Aegis-Integrity"] == "HIGH"
    finally:
        store.close()


def test_monotonic_biba_low_propagation_and_restart_persistence(tmp_path: Path) -> None:
    mesh_db = tmp_path / "mesh_taint.db"
    archon_db = tmp_path / "archon_taint.db"
    now = time.time()

    store = SqliteNodeStateStore(mesh_db)
    revoker = _SpyRevoker()
    coord = MeshQuarantineCoordinator(store=store, revoker=revoker, hmac_secret=SHARED_SECRET)
    store.record_heartbeat("tenant-a", "archon-gw", now)
    store.record_heartbeat("tenant-a", "exec-svc", now)
    payload = {"invoice": "INV-8841"}

    tainted_headers = AegisLeaseClient.build_provenance_headers(
        SHARED_SECRET,
        tenant_id="tenant-a",
        origin_node_id="archon-gw",
        target_node_id="exec-svc",
        origin_integrity=IntegrityLevel.LOW,
        origin_epoch=1,
        tool_name="read_invoice",
        raw_arguments=payload,
        nonce="nonce-low-read",
        issued_at_ts=now,
    )
    dec_read, resp_headers = verify_service_hop(
        coord,
        expected_tenant_id="tenant-a",
        expected_target_node_id="exec-svc",
        action_name="read_invoice",
        payload=payload,
        headers=tainted_headers,
        require_high_integrity=False,
        now_ts=now,
    )
    assert dec_read.allowed is True
    assert dec_read.code == "ALLOW_TAINTED"
    assert dec_read.effective_integrity == AegisIntegrity.LOW
    assert resp_headers["X-Aegis-Integrity"] == "LOW"

    priv_headers = AegisLeaseClient.build_provenance_headers(
        SHARED_SECRET,
        tenant_id="tenant-a",
        origin_node_id="archon-gw",
        target_node_id="exec-svc",
        origin_integrity=IntegrityLevel.LOW,
        origin_epoch=1,
        tool_name="wire_transfer",
        raw_arguments=payload,
        nonce="nonce-low-write",
        issued_at_ts=now,
    )
    dec_priv, _ = verify_service_hop(
        coord,
        expected_tenant_id="tenant-a",
        expected_target_node_id="exec-svc",
        action_name="wire_transfer",
        payload=payload,
        headers=priv_headers,
        require_high_integrity=True,
        now_ts=now,
    )
    assert dec_priv.allowed is False
    assert dec_priv.code == "DENY_TAINTED_PRIVILEGED_HOP"
    store.close()

    # Persist return-path taint in ArchonCoreX session store and simulate restart
    archon_store = ArchonStore(archon_db)
    archon_store.ensure_tenant("tenant-a", name="Tenant A")
    mgr = WorkflowSessionManager(archon_store)
    mgr.validate_and_touch(
        tenant_id="tenant-a",
        session_id="sess-taint",
        agent_id="agent-1",
        role="agent",
    )
    rec = AegisExecutionReceipt(
        lease_id="lease-low-01",
        args_sha256=compute_jcs_args_sha256(payload),
        outcome="EXECUTED",
        timestamp="2026-12-19T20:00:00Z",
        request_digest=compute_request_digest("read_invoice", payload),
    )
    rec = rec.model_copy(update={"aegis_signature": sign_receipt(SHARED_SECRET, rec)})
    AegisLeaseClient.attach_receipt(
        mgr,
        tenant_id="tenant-a",
        session_id="sess-taint",
        tool_name="read_invoice",
        receipt=rec,
        hmac_secret=SHARED_SECRET,
        taint_propagated=True,
    )

    reopened_mesh = SqliteNodeStateStore(mesh_db)
    reopened_archon = ArchonStore(archon_db)
    try:
        target_state = reopened_mesh.get_node_state("tenant-a", "exec-svc")
        assert target_state is not None
        assert target_state.integrity == AegisIntegrity.LOW

        reopened_mgr = WorkflowSessionManager(reopened_archon)
        _, _, _, sess = reopened_mgr.validate_and_touch(
            tenant_id="tenant-a",
            session_id="sess-taint",
            agent_id="agent-1",
            role="agent",
        )
        assert sess is not None
        assert sess["trust_level"] == "LOW"
    finally:
        reopened_mesh.close()


def test_nonce_replay_quarantine_epoch_bump_and_eight_thread_race(tmp_path: Path) -> None:
    store = SqliteNodeStateStore(tmp_path / "mesh_race.db")
    revoker = _SpyRevoker()
    coord = MeshQuarantineCoordinator(store=store, revoker=revoker, hmac_secret=SHARED_SECRET)
    now = time.time()
    try:
        store.record_heartbeat("tenant-a", "archon-gw", now)
        store.record_heartbeat("tenant-a", "exec-svc", now)
        payload = {"order_id": "ORD-77"}

        headers_race = AegisLeaseClient.build_provenance_headers(
            SHARED_SECRET,
            tenant_id="tenant-a",
            origin_node_id="archon-gw",
            target_node_id="exec-svc",
            origin_integrity=IntegrityLevel.HIGH,
            origin_epoch=1,
            tool_name="submit_order",
            raw_arguments=payload,
            nonce="nonce-race-01",
            issued_at_ts=now,
        )

        # 8-thread concurrent race on identical signed envelope
        barrier = threading.Barrier(8)
        decisions = []
        lock = threading.Lock()

        def _worker() -> None:
            barrier.wait()
            dec, _ = verify_service_hop(
                coord,
                expected_tenant_id="tenant-a",
                expected_target_node_id="exec-svc",
                action_name="submit_order",
                payload=payload,
                headers=headers_race,
                require_high_integrity=True,
                now_ts=now,
            )
            with lock:
                decisions.append(dec)

        threads = [threading.Thread(target=_worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        allowed = [d for d in decisions if d.allowed]
        replayed = [d for d in decisions if d.code == "DENY_NONCE_REPLAY"]
        assert len(allowed) == 1
        assert len(replayed) == 7

        # Explicit replay after race also fails closed
        dec_replay, _ = verify_service_hop(
            coord,
            expected_tenant_id="tenant-a",
            expected_target_node_id="exec-svc",
            action_name="submit_order",
            payload=payload,
            headers=headers_race,
            require_high_integrity=True,
            now_ts=now,
        )
        assert dec_replay.allowed is False
        assert dec_replay.code == "DENY_NONCE_REPLAY"

        # Pre-issued envelope becomes invalid after quarantine_node() bumps epoch
        stale_headers = AegisLeaseClient.build_provenance_headers(
            SHARED_SECRET,
            tenant_id="tenant-a",
            origin_node_id="archon-gw",
            target_node_id="exec-svc",
            origin_integrity=IntegrityLevel.HIGH,
            origin_epoch=1,
            tool_name="submit_order",
            raw_arguments=payload,
            nonce="nonce-stale-02",
            issued_at_ts=now,
        )
        q_state = coord.quarantine_node("tenant-a", "archon-gw", "compromise", now_ts=now)
        assert q_state.epoch == 2
        assert revoker.calls == [("tenant-a", "archon-gw", 2)]

        dec_q, _ = verify_service_hop(
            coord,
            expected_tenant_id="tenant-a",
            expected_target_node_id="exec-svc",
            action_name="submit_order",
            payload=payload,
            headers=stale_headers,
            require_high_integrity=True,
            now_ts=now,
        )
        assert dec_q.allowed is False
        assert dec_q.code == "DENY_ORIGIN_QUARANTINED"

        rel_state = coord.release_quarantine(
            "tenant-a",
            "archon-gw",
            "secops-lead",
            "sha256_approved_release",
            now_ts=now,
        )
        assert rel_state.epoch == 3
        stale_after_rel = AegisLeaseClient.build_provenance_headers(
            SHARED_SECRET,
            tenant_id="tenant-a",
            origin_node_id="archon-gw",
            target_node_id="exec-svc",
            origin_integrity=IntegrityLevel.HIGH,
            origin_epoch=1,
            tool_name="submit_order",
            raw_arguments=payload,
            nonce="nonce-stale-03",
            issued_at_ts=now,
        )
        dec_stale, _ = verify_service_hop(
            coord,
            expected_tenant_id="tenant-a",
            expected_target_node_id="exec-svc",
            action_name="submit_order",
            payload=payload,
            headers=stale_after_rel,
            require_high_integrity=True,
            now_ts=now,
        )
        assert dec_stale.allowed is False
        assert dec_stale.code == "DENY_STALE_EPOCH"
    finally:
        store.close()


def test_receipt_verification_and_httpx_timeout_outcome_unknown(tmp_path: Path) -> None:
    store = ArchonStore(tmp_path / "archon_receipt_e2e.db")
    store.ensure_tenant("tenant-a", name="Tenant A")
    mgr = WorkflowSessionManager(store)
    mgr.validate_and_touch(
        tenant_id="tenant-a",
        session_id="sess-rec",
        agent_id="agent-1",
        role="agent",
    )

    payload = {"amount": 250, "memo": "café"}
    req_digest = compute_request_digest("charge_card", payload)
    args_sha = compute_jcs_args_sha256(payload)

    # 1. Valid signed receipt attaches cleanly
    valid_rec = AegisExecutionReceipt(
        lease_id="lease-ok",
        args_sha256=args_sha,
        outcome="EXECUTED",
        timestamp="2026-12-19T20:05:00Z",
        attempt_id="att-1",
        request_digest=req_digest,
    )
    valid_rec = valid_rec.model_copy(
        update={"aegis_signature": sign_receipt(SHARED_SECRET, valid_rec)}
    )
    attached = AegisLeaseClient.attach_receipt(
        mgr,
        tenant_id="tenant-a",
        session_id="sess-rec",
        tool_name="charge_card",
        receipt=valid_rec,
        hmac_secret=SHARED_SECRET,
        expected_request_digest=req_digest,
        expected_args_sha256=args_sha,
    )
    assert attached is not None
    assert attached["step_count"] == 1
    assert attached["trust_level"] == "TRUSTED"

    # 2. Missing signature, tampered signature, digest mismatch all fail closed with zero mutation
    unsigned = valid_rec.model_copy(update={"aegis_signature": None})
    with pytest.raises(ValueError, match="RECEIPT_INVALID_SIGNATURE"):
        AegisLeaseClient.attach_receipt(
            mgr,
            tenant_id="tenant-a",
            session_id="sess-rec",
            tool_name="charge_card",
            receipt=unsigned,
            hmac_secret=SHARED_SECRET,
        )

    tampered = valid_rec.model_copy(update={"aegis_signature": "0" * 64})
    with pytest.raises(ValueError, match="RECEIPT_INVALID_SIGNATURE"):
        AegisLeaseClient.attach_receipt(
            mgr,
            tenant_id="tenant-a",
            session_id="sess-rec",
            tool_name="charge_card",
            receipt=tampered,
            hmac_secret=SHARED_SECRET,
        )

    with pytest.raises(ValueError, match="RECEIPT_REQUEST_DIGEST_MISMATCH"):
        AegisLeaseClient.attach_receipt(
            mgr,
            tenant_id="tenant-a",
            session_id="sess-rec",
            tool_name="charge_card",
            receipt=valid_rec,
            hmac_secret=SHARED_SECRET,
            expected_request_digest="f" * 64,
        )

    with pytest.raises(ValueError, match="RECEIPT_ARGS_SHA256_MISMATCH"):
        AegisLeaseClient.attach_receipt(
            mgr,
            tenant_id="tenant-a",
            session_id="sess-rec",
            tool_name="charge_card",
            receipt=valid_rec,
            hmac_secret=SHARED_SECRET,
            expected_args_sha256="e" * 64,
        )

    _, _, _, unchanged = mgr.validate_and_touch(
        tenant_id="tenant-a",
        session_id="sess-rec",
        agent_id="agent-1",
        role="agent",
    )
    assert unchanged is not None
    assert unchanged["step_count"] == 1
    assert unchanged["trust_level"] == "TRUSTED"

    # 3. httpx.ReadTimeout yields OUTCOME_UNKNOWN and propagates return-path LOW taint
    def _raise_timeout() -> None:
        raise httpx.ReadTimeout("simulated socket timeout")

    res_drop, rec_drop = dispatch_with_receipt(
        lease_id="lease-timeout",
        tool_name="charge_card",
        raw_arguments=payload,
        attempt_id="att-timeout",
        executor=_raise_timeout,
        hmac_secret=SHARED_SECRET,
    )
    assert res_drop is None
    assert rec_drop.outcome == "OUTCOME_UNKNOWN"
    after_unknown = AegisLeaseClient.attach_receipt(
        mgr,
        tenant_id="tenant-a",
        session_id="sess-rec",
        tool_name="charge_card",
        receipt=rec_drop,
        hmac_secret=SHARED_SECRET,
        expected_request_digest=req_digest,
    )
    assert after_unknown is not None
    assert after_unknown["step_count"] == 2
    assert after_unknown["trust_level"] == "LOW"
