"""Phase 6, 7 & 8: Signed audit checkpoints, SOC posture, encrypted backup/restore, and dependency checks."""

from __future__ import annotations

import sqlite3
import pytest

from core.audit_logger import AuditLogger
from core.crypto import EncryptionKeyring, SigningKeyring
from core.monitoring import AgentMonitor
from core.resilience import (
    create_encrypted_backup,
    restore_encrypted_backup,
    verify_dependency_integrity,
)
from core.storage import ArchonStore


def test_signed_audit_checkpoint_and_tamper_detection(tmp_path):
    db_path = tmp_path / "audit_signed.db"
    store = ArchonStore(db_path)
    store.ensure_tenant("tenant-sec", name="Sec")
    logger = AuditLogger(store=store)
    signer = SigningKeyring()

    logger.log_attempt(
        tenant_id="tenant-sec",
        event_type="TOOL_CALL",
        session_id="s-1",
        agent_id="agent-1",
        tool_name="read_file",
        sanitized_args={"path": "README.md"},
        taint_status="CLEAN",
        decision="ALLOW",
        reason="ok",
        execution_status="EXECUTED",
    )
    cp = logger.sign_checkpoint(signer, tenant_id="tenant-sec")
    assert logger.verify_checkpoint(cp, signer)["valid"] is True

    # Simulate out-of-band DB row tampering
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE audit_logs SET decision = 'DENY' WHERE tenant_id = 'tenant-sec'")
        conn.commit()

    res_tampered = logger.verify_checkpoint(cp, signer)
    assert res_tampered["valid"] is False


def test_soc_posture_auth_failure_burst_and_severity(tmp_path):
    store = ArchonStore(tmp_path / "soc.db")
    store.ensure_tenant("tenant-soc", name="SOC")
    logger = AuditLogger(store=store)
    monitor = AgentMonitor(store)

    for i in range(5):
        logger.log_attempt(
            tenant_id="tenant-soc",
            event_type="AUTH_FAILURE",
            session_id="auth",
            agent_id="unknown",
            tool_name="/v1/tool/execute",
            sanitized_args={"attempt": i},
            taint_status="N/A",
            decision="DENY",
            reason="Invalid API key",
            execution_status="AUTH_REJECTED",
        )

    posture = monitor.get_tenant_security_posture("tenant-soc", audit_logger=logger)
    assert posture["auth_failures_recent"] == 5
    assert posture["auth_burst_alert"] is True
    assert posture["severity"] == "HIGH"
    assert posture["audit_chain_valid"] is True


def test_encrypted_backup_restore_and_dependency_integrity(tmp_path):
    db_path = tmp_path / "live.db"
    store = ArchonStore(db_path)
    store.ensure_tenant("tenant-dr", name="DR")
    logger = AuditLogger(store=store)
    logger.log_attempt(
        tenant_id="tenant-dr",
        event_type="TOOL_CALL",
        session_id="s-dr",
        agent_id="a-dr",
        tool_name="read_file",
        sanitized_args={"path": "a.txt"},
        taint_status="CLEAN",
        decision="ALLOW",
        reason="ok",
        execution_status="EXECUTED",
    )

    enc = EncryptionKeyring("dr-backup-master-secret-32-bytes!!")
    sig = SigningKeyring()
    backup_file = tmp_path / "backups" / "live.archonbak"
    meta = create_encrypted_backup(db_path, backup_file, enc, sig)
    assert meta["size_bytes"] > 0

    restored_db = tmp_path / "restored" / "live.db"
    restored = restore_encrypted_backup(backup_file, restored_db, enc, sig)
    assert restored["sha256"] == meta["sha256"]

    restored_store = ArchonStore(restored_db)
    restored_logger = AuditLogger(store=restored_store)
    assert restored_logger.verify_chain("tenant-dr")["valid"] is True

    # Tampered backup signature fails closed
    wrong_sig = SigningKeyring()
    with pytest.raises(PermissionError, match="signature"):
        restore_encrypted_backup(backup_file, tmp_path / "bad.db", enc, wrong_sig)

    deps = verify_dependency_integrity()
    assert deps["ok"] is True
    assert deps["packages"]["cryptography"] is not None
