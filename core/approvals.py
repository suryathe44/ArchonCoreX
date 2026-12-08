"""Hardened human-in-the-loop approval workflow (V2.1).

Enforces:
- Cryptographic SHA-256 binding to (tenant_id, session_id, agent_id, tool_name, arguments, policy_version)
- Mandatory expiration (PENDING/APPROVED -> EXPIRED)
- Administrator-only approval decisions (agents cannot self-approve)
- Atomic single-use consumption via BEGIN IMMEDIATE + conditional UPDATE
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from typing import Any
import uuid

from core.storage import ArchonStore, utc_now_iso


def compute_payload_hash(
    tenant_id: str,
    session_id: str,
    agent_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    policy_version: str = "1",
) -> str:
    """Bind approval to tenant, session, agent, tool, canonical arguments, and policy version."""
    canonical = json.dumps(
        {
            "tenant_id": tenant_id,
            "session_id": session_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "arguments": arguments,
            "policy_version": str(policy_version),
        },
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _is_past(ts_iso: str | None) -> bool:
    if not ts_iso:
        return True
    try:
        dt = datetime.fromisoformat(ts_iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) >= dt
    except ValueError:
        return True


class ApprovalManager:
    """Atomic, payload-bound, policy-version-locked, expiring human approval queue."""

    def __init__(self, store: ArchonStore, *, default_ttl_seconds: int = 300) -> None:
        self.store = store
        self.default_ttl_seconds = default_ttl_seconds

    def create_request(
        self,
        *,
        tenant_id: str,
        session_id: str,
        agent_id: str = "unknown",
        tool_name: str,
        arguments: dict[str, Any],
        sanitized_args: dict[str, Any],
        reason: str,
        taint_status: str,
        policy_version: str = "1",
        ttl_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Create or return an unexpired PENDING approval request for exact payload & policy version."""
        payload_hash = compute_payload_hash(
            tenant_id, session_id, agent_id, tool_name, arguments, policy_version
        )
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        ttl = ttl_seconds if ttl_seconds is not None else self.default_ttl_seconds
        expires_at = (now_dt + timedelta(seconds=ttl)).isoformat()

        with self.store._lock, self.store.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                """
                SELECT * FROM approvals
                WHERE tenant_id = ? AND payload_hash = ? AND status = 'PENDING'
                ORDER BY created_at DESC LIMIT 1
                """,
                (tenant_id, payload_hash),
            ).fetchone()
            if existing is not None:
                if _is_past(existing["expires_at"]):
                    conn.execute(
                        "UPDATE approvals SET status = 'EXPIRED' WHERE approval_id = ? AND status = 'PENDING'",
                        (existing["approval_id"],),
                    )
                else:
                    conn.commit()
                    return self._row_to_dict(existing)

            approval_id = f"apr_{uuid.uuid4().hex[:16]}"
            conn.execute(
                """
                INSERT INTO approvals (
                    approval_id, tenant_id, session_id, agent_id, tool_name,
                    sanitized_args, payload_hash, reason, taint_status,
                    status, created_at, expires_at, policy_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)
                """,
                (
                    approval_id,
                    tenant_id,
                    session_id,
                    agent_id,
                    tool_name,
                    json.dumps(sanitized_args, sort_keys=True, default=str),
                    payload_hash,
                    reason,
                    taint_status,
                    now,
                    expires_at,
                    str(policy_version),
                ),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            return self._row_to_dict(row)

    def decide(
        self,
        *,
        tenant_id: str,
        approval_id: str,
        approve: bool,
        actor: str,
        admin_key_id: str,
        admin_role: str,
        reason: str,
    ) -> dict[str, Any] | None:
        """Approve or deny a PENDING request. Strictly requires admin role."""
        if admin_role != "admin":
            raise PermissionError("Only authenticated administrators may approve or deny requests.")

        new_status = "APPROVED" if approve else "DENIED"
        now = utc_now_iso()
        with self.store._lock, self.store.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM approvals WHERE tenant_id = ? AND approval_id = ?",
                (tenant_id, approval_id),
            ).fetchone()
            if row is None:
                conn.rollback()
                return None

            if row["status"] == "PENDING" and _is_past(row["expires_at"]):
                conn.execute(
                    "UPDATE approvals SET status = 'EXPIRED' WHERE tenant_id = ? AND approval_id = ? AND status = 'PENDING'",
                    (tenant_id, approval_id),
                )
                conn.commit()
                expired_row = conn.execute(
                    "SELECT * FROM approvals WHERE tenant_id = ? AND approval_id = ?",
                    (tenant_id, approval_id),
                ).fetchone()
                return self._row_to_dict(expired_row)

            if row["status"] != "PENDING":
                conn.commit()
                return self._row_to_dict(row)

            cur = conn.execute(
                """
                UPDATE approvals
                SET status = ?, decided_by = ?, decided_by_key_id = ?, decision_reason = ?, decided_at = ?
                WHERE tenant_id = ? AND approval_id = ? AND status = 'PENDING'
                """,
                (new_status, actor, admin_key_id, reason, now, tenant_id, approval_id),
            )
            conn.commit()
            if cur.rowcount != 1:
                updated = conn.execute(
                    "SELECT * FROM approvals WHERE tenant_id = ? AND approval_id = ?",
                    (tenant_id, approval_id),
                ).fetchone()
                return self._row_to_dict(updated) if updated else None

            updated = conn.execute(
                "SELECT * FROM approvals WHERE tenant_id = ? AND approval_id = ?",
                (tenant_id, approval_id),
            ).fetchone()
            return self._row_to_dict(updated)

    def verify_and_consume(
        self,
        *,
        tenant_id: str,
        approval_id: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        policy_version: str = "1",
    ) -> tuple[bool, str]:
        """Atomically verify and consume a single-use APPROVED token."""
        try:
            expected_hash = compute_payload_hash(
                tenant_id, session_id, agent_id, tool_name, arguments, policy_version
            )
        except (TypeError, ValueError):
            return False, "Non-canonical approval payload (NaN/Infinity or non-JSON type rejected)."
        now = utc_now_iso()
        with self.store._lock, self.store.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM approvals WHERE tenant_id = ? AND approval_id = ?",
                (tenant_id, approval_id),
            ).fetchone()
            if row is None:
                conn.rollback()
                return False, f"Approval ID '{approval_id}' not found for tenant."

            current_status = row["status"]
            if current_status in {"PENDING", "APPROVED"} and _is_past(row["expires_at"]):
                conn.execute(
                    "UPDATE approvals SET status = 'EXPIRED' WHERE tenant_id = ? AND approval_id = ?",
                    (tenant_id, approval_id),
                )
                conn.commit()
                return False, f"Approval '{approval_id}' has expired."

            if current_status != "APPROVED":
                conn.rollback()
                return False, f"Approval '{approval_id}' is not APPROVED (status: {current_status})."

            if row["agent_id"] != agent_id:
                conn.rollback()
                return False, "Approval agent mismatch: token was issued for a different agent."

            if str(row["policy_version"]) != str(policy_version):
                conn.rollback()
                return (
                    False,
                    f"Approval policy version mismatch (issued under v{row['policy_version']}, current v{policy_version}).",
                )

            if not hmac.compare_digest(str(row["payload_hash"]), expected_hash):
                conn.rollback()
                return (
                    False,
                    "Approval payload mismatch: arguments, session, or tool were modified after approval.",
                )

            cur = conn.execute(
                """
                UPDATE approvals
                SET status = 'CONSUMED', consumed_at = ?, consumed_by_agent = ?
                WHERE tenant_id = ? AND approval_id = ? AND status = 'APPROVED'
                """,
                (now, agent_id, tenant_id, approval_id),
            )
            if cur.rowcount != 1:
                conn.rollback()
                return False, f"Approval '{approval_id}' was already consumed concurrently."
            conn.commit()
            return True, ""

    def list_approvals(
        self,
        tenant_id: str,
        *,
        status: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        with self.store._lock, self.store.connect() as conn:
            if status:
                rows = conn.execute(
                    """
                    SELECT * FROM approvals
                    WHERE tenant_id = ? AND status = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (tenant_id, status, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT * FROM approvals
                    WHERE tenant_id = ?
                    ORDER BY created_at DESC LIMIT ?
                    """,
                    (tenant_id, safe_limit),
                ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "approval_id": row["approval_id"],
            "tenant_id": row["tenant_id"],
            "session_id": row["session_id"],
            "agent_id": row["agent_id"],
            "tool_name": row["tool_name"],
            "sanitized_args": json.loads(row["sanitized_args"]),
            "payload_hash": row["payload_hash"],
            "policy_version": str(row["policy_version"]),
            "reason": row["reason"],
            "taint_status": row["taint_status"],
            "status": row["status"],
            "decided_by": row["decided_by"],
            "decided_by_key_id": row["decided_by_key_id"],
            "decision_reason": row["decision_reason"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "decided_at": row["decided_at"],
            "consumed_at": row["consumed_at"],
            "consumed_by_agent": row["consumed_by_agent"],
        }
