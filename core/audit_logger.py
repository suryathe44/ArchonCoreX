"""Tamper-evident SHA-256 hash-chained SQLite audit logger for ArchonCoreX V2.1.

Security limitation note:
Hash chaining detects out-of-band modification or deletion of chained rows,
but does not independently prevent a privileged database administrator with
full write access from rewriting the entire chain from genesis.
"""

from __future__ import annotations

import csv
from dataclasses import asdict, dataclass
import hashlib
import io
import json
from pathlib import Path
from typing import Any

from core.storage import ArchonStore, utc_now_iso


_GENESIS_HASH = "0" * 64
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_csv_cell(value: Any) -> str:
    text = str(value if value is not None else "")
    if text.startswith(_CSV_FORMULA_PREFIXES):
        return f"'{text}"
    return text


def compute_audit_hash(
    *,
    prev_hash: str,
    tenant_id: str,
    timestamp: str,
    event_type: str,
    session_id: str,
    agent_id: str,
    tool_name: str,
    args_json: str,
    taint_status: str,
    decision: str,
    reason: str,
    execution_status: str,
    mode: str,
    policy_version: str,
    dlp_classification: str,
    correlation_id: str = "",
) -> str:
    """Compute deterministic SHA-256 chain link for an audit record."""
    canonical = json.dumps(
        {
            "prev_hash": prev_hash,
            "tenant_id": tenant_id,
            "timestamp": timestamp,
            "event_type": event_type,
            "session_id": session_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "sanitized_args": args_json,
            "taint_status": taint_status,
            "decision": decision,
            "reason": reason,
            "execution_status": execution_status,
            "mode": mode,
            "policy_version": policy_version,
            "dlp_classification": dlp_classification,
            "correlation_id": correlation_id,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class AuditEntry:
    """Single immutable hash-chained audit record."""

    id: int
    tenant_id: str
    timestamp: str
    event_type: str
    session_id: str
    agent_id: str
    tool_name: str
    sanitized_args: dict[str, Any]
    taint_status: str
    decision: str
    reason: str
    execution_status: str
    mode: str = "enforce"
    policy_version: str = "1"
    dlp_classification: str = "PUBLIC"
    correlation_id: str = ""
    prev_hash: str = _GENESIS_HASH
    record_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return dictionary representation suitable for JSON serialization."""
        return asdict(self)


class AuditLogger:
    """Deterministic multi-tenant SHA-256 hash-chained audit logger."""

    def __init__(
        self,
        db_path: str | Path = "archon_audit.db",
        *,
        store: ArchonStore | None = None,
    ) -> None:
        self.store = store or ArchonStore(db_path=db_path)
        self.db_path = self.store.db_path

    def log_attempt(
        self,
        *,
        tenant_id: str = "default",
        event_type: str = "TOOL_CALL",
        session_id: str,
        agent_id: str = "unknown",
        tool_name: str,
        sanitized_args: dict[str, Any],
        taint_status: str,
        decision: str,
        reason: str,
        execution_status: str,
        mode: str = "enforce",
        policy_version: str = "1",
        dlp_classification: str = "PUBLIC",
        correlation_id: str = "",
    ) -> AuditEntry:
        """Persist a hash-chained security event and return the created AuditEntry."""
        timestamp = utc_now_iso()
        args_json = json.dumps(sanitized_args, sort_keys=True, default=str)

        with self.store._lock, self.store.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            prev_row = conn.execute(
                "SELECT record_hash FROM audit_logs WHERE tenant_id = ? ORDER BY id DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
            prev_hash = (
                str(prev_row["record_hash"])
                if (prev_row and prev_row["record_hash"])
                else _GENESIS_HASH
            )
            record_hash = compute_audit_hash(
                prev_hash=prev_hash,
                tenant_id=tenant_id,
                timestamp=timestamp,
                event_type=event_type,
                session_id=session_id,
                agent_id=agent_id,
                tool_name=tool_name,
                args_json=args_json,
                taint_status=taint_status,
                decision=decision,
                reason=reason,
                execution_status=execution_status,
                mode=mode,
                policy_version=policy_version,
                dlp_classification=dlp_classification,
                correlation_id=correlation_id,
            )

            cursor = conn.execute(
                """
                INSERT INTO audit_logs (
                    tenant_id, timestamp, event_type, session_id, agent_id,
                    tool_name, sanitized_args, taint_status, decision, reason,
                    execution_status, mode, policy_version, dlp_classification,
                    prev_hash, record_hash, correlation_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    timestamp,
                    event_type,
                    session_id,
                    agent_id,
                    tool_name,
                    args_json,
                    taint_status,
                    decision,
                    reason,
                    execution_status,
                    mode,
                    policy_version,
                    dlp_classification,
                    prev_hash,
                    record_hash,
                    correlation_id,
                ),
            )
            conn.commit()
            row_id = int(cursor.lastrowid or 0)

        return AuditEntry(
            id=row_id,
            tenant_id=tenant_id,
            timestamp=timestamp,
            event_type=event_type,
            session_id=session_id,
            agent_id=agent_id,
            tool_name=tool_name,
            sanitized_args=sanitized_args,
            taint_status=taint_status,
            decision=decision,
            reason=reason,
            execution_status=execution_status,
            mode=mode,
            policy_version=policy_version,
            dlp_classification=dlp_classification,
            correlation_id=correlation_id,
            prev_hash=prev_hash,
            record_hash=record_hash,
        )

    def verify_chain(self, tenant_id: str = "default") -> dict[str, Any]:
        """Verify SHA-256 hash chain continuity across all records for ``tenant_id``."""
        with self.store._lock, self.store.connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_logs WHERE tenant_id = ? ORDER BY id ASC",
                (tenant_id,),
            ).fetchall()

        expected_prev = _GENESIS_HASH
        for idx, row in enumerate(rows):
            if row["prev_hash"] != expected_prev:
                return {
                    "valid": False,
                    "checked_records": idx + 1,
                    "broken_at_id": row["id"],
                    "reason": "prev_hash mismatch (possible deletion or reordering)",
                }
            recomputed = compute_audit_hash(
                prev_hash=row["prev_hash"],
                tenant_id=row["tenant_id"],
                timestamp=row["timestamp"],
                event_type=row["event_type"],
                session_id=row["session_id"],
                agent_id=row["agent_id"],
                tool_name=row["tool_name"],
                args_json=row["sanitized_args"],
                taint_status=row["taint_status"],
                decision=row["decision"],
                reason=row["reason"],
                execution_status=row["execution_status"],
                mode=row["mode"],
                policy_version=row["policy_version"],
                dlp_classification=row["dlp_classification"],
                correlation_id=row["correlation_id"] if "correlation_id" in row.keys() else "",
            )
            if row["record_hash"] != recomputed:
                return {
                    "valid": False,
                    "checked_records": idx + 1,
                    "broken_at_id": row["id"],
                    "reason": "record_hash mismatch (record payload modified)",
                }
            expected_prev = row["record_hash"]

        return {
            "valid": True,
            "checked_records": len(rows),
            "head_hash": expected_prev if rows else _GENESIS_HASH,
        }

    def get_recent_logs(
        self,
        *,
        tenant_id: str = "default",
        limit: int = 50,
        session_id: str | None = None,
        decision: str | None = None,
        event_type: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return recent audit logs for ``tenant_id`` ordered newest-first."""
        safe_limit = max(1, min(limit, 500))
        clauses: list[str] = ["tenant_id = ?"]
        params: list[Any] = [tenant_id]

        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if decision:
            clauses.append("decision = ?")
            params.append(decision)
        if event_type:
            clauses.append("event_type = ?")
            params.append(event_type)

        where_sql = f"WHERE {' AND '.join(clauses)}"
        query = (
            "SELECT id, tenant_id, timestamp, event_type, session_id, agent_id, tool_name, "
            "sanitized_args, taint_status, decision, reason, execution_status, mode, "
            "policy_version, dlp_classification, correlation_id, prev_hash, record_hash "
            f"FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ?"
        )
        params.append(safe_limit)

        with self.store._lock, self.store.connect() as conn:
            rows = conn.execute(query, params).fetchall()

        return [
            {
                "id": row["id"],
                "tenant_id": row["tenant_id"],
                "timestamp": row["timestamp"],
                "event_type": row["event_type"],
                "session_id": row["session_id"],
                "agent_id": row["agent_id"],
                "tool_name": row["tool_name"],
                "sanitized_args": json.loads(row["sanitized_args"]),
                "taint_status": row["taint_status"],
                "decision": row["decision"],
                "reason": row["reason"],
                "execution_status": row["execution_status"],
                "mode": row["mode"],
                "policy_version": row["policy_version"],
                "dlp_classification": row["dlp_classification"],
                "correlation_id": row["correlation_id"],
                "prev_hash": row["prev_hash"],
                "record_hash": row["record_hash"],
            }
            for row in rows
        ]

    def export_csv(self, *, tenant_id: str = "default", limit: int = 500) -> str:
        """Export tenant-scoped sanitized audit logs as formula-safe CSV."""
        rows = self.get_recent_logs(tenant_id=tenant_id, limit=limit)
        buf = io.StringIO()
        fieldnames = [
            "id",
            "timestamp",
            "correlation_id",
            "tenant_id",
            "event_type",
            "session_id",
            "agent_id",
            "tool_name",
            "sanitized_args",
            "taint_status",
            "dlp_classification",
            "decision",
            "execution_status",
            "mode",
            "policy_version",
            "reason",
            "record_hash",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for r in rows:
            writer.writerow(
                {
                    "id": r["id"],
                    "timestamp": _safe_csv_cell(r["timestamp"]),
                    "correlation_id": _safe_csv_cell(r.get("correlation_id", "")),
                    "tenant_id": _safe_csv_cell(r["tenant_id"]),
                    "event_type": _safe_csv_cell(r["event_type"]),
                    "session_id": _safe_csv_cell(r["session_id"]),
                    "agent_id": _safe_csv_cell(r["agent_id"]),
                    "tool_name": _safe_csv_cell(r["tool_name"]),
                    "sanitized_args": _safe_csv_cell(json.dumps(r["sanitized_args"], sort_keys=True)),
                    "taint_status": _safe_csv_cell(r["taint_status"]),
                    "dlp_classification": _safe_csv_cell(r["dlp_classification"]),
                    "decision": _safe_csv_cell(r["decision"]),
                    "execution_status": _safe_csv_cell(r["execution_status"]),
                    "mode": _safe_csv_cell(r["mode"]),
                    "policy_version": _safe_csv_cell(r["policy_version"]),
                    "reason": _safe_csv_cell(r["reason"]),
                    "record_hash": _safe_csv_cell(r["record_hash"]),
                }
            )
        return buf.getvalue()

    def get_stats(self, *, tenant_id: str = "default") -> dict[str, int]:
        """Return aggregate counts across recorded tool calls for ``tenant_id``."""
        with self.store._lock, self.store.connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END), 0) AS allowed,
                    COALESCE(SUM(CASE WHEN decision = 'DENY' THEN 1 ELSE 0 END), 0) AS denied,
                    COALESCE(SUM(CASE WHEN decision = 'REQUIRE_APPROVAL' THEN 1 ELSE 0 END), 0) AS require_approval,
                    COALESCE(SUM(CASE WHEN execution_status LIKE 'SHADOW_%' THEN 1 ELSE 0 END), 0) AS shadow_alerts
                FROM audit_logs
                WHERE tenant_id = ? AND event_type = 'TOOL_CALL'
                """,
                (tenant_id,),
            ).fetchone()

        if row is None:
            return {
                "total": 0,
                "allowed": 0,
                "denied": 0,
                "require_approval": 0,
                "shadow_alerts": 0,
            }
        return {
            "total": int(row["total"]),
            "allowed": int(row["allowed"]),
            "denied": int(row["denied"]),
            "require_approval": int(row["require_approval"]),
            "shadow_alerts": int(row["shadow_alerts"]),
        }

    def sign_checkpoint(
        self,
        signing_keyring: Any,
        *,
        tenant_id: str = "default",
    ) -> dict[str, Any]:
        """Verify the hash chain and sign an Ed25519 tamper-evident checkpoint."""
        chain_status = self.verify_chain(tenant_id=tenant_id)
        if not chain_status.get("valid"):
            raise ValueError(f"Cannot sign broken audit chain: {chain_status.get('reason')}")
        with self.store._lock, self.store.connect() as conn:
            row = conn.execute(
                "SELECT id, record_hash, timestamp FROM audit_logs WHERE tenant_id = ? ORDER BY id DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
        checkpoint_claims = {
            "tenant_id": tenant_id,
            "checked_records": int(chain_status.get("checked_records", 0)),
            "head_id": int(row["id"]) if row else 0,
            "head_hash": str(row["record_hash"]) if row else _GENESIS_HASH,
            "timestamp": utc_now_iso(),
        }
        sig_bundle = signing_keyring.sign_canonical(checkpoint_claims)
        return {"checkpoint": checkpoint_claims, "signature_bundle": sig_bundle}

    def verify_checkpoint(
        self,
        checkpoint_doc: dict[str, Any],
        signing_keyring: Any,
    ) -> dict[str, Any]:
        """Verify Ed25519 checkpoint signature AND current SQLite hash chain consistency."""
        claims = checkpoint_doc.get("checkpoint")
        sig_bundle = checkpoint_doc.get("signature_bundle")
        if not isinstance(claims, dict) or not isinstance(sig_bundle, dict):
            return {"valid": False, "reason": "Malformed checkpoint document."}
        if not signing_keyring.verify_canonical(claims, sig_bundle):
            return {"valid": False, "reason": "Invalid or revoked Ed25519 checkpoint signature."}
        tenant_id = str(claims.get("tenant_id", "default"))
        chain_status = self.verify_chain(tenant_id=tenant_id)
        if not chain_status.get("valid"):
            return {"valid": False, "reason": f"Chain verification failed: {chain_status.get('reason')}"}
        head_id = int(claims.get("head_id", 0))
        if head_id > 0:
            with self.store._lock, self.store.connect() as conn:
                row = conn.execute(
                    "SELECT record_hash FROM audit_logs WHERE tenant_id = ? AND id = ?",
                    (tenant_id, head_id),
                ).fetchone()
            if row is None or str(row["record_hash"]) != str(claims.get("head_hash")):
                return {"valid": False, "reason": "Checkpoint head_hash does not match stored audit record."}
        return {"valid": True, "tenant_id": tenant_id, "head_id": head_id}
