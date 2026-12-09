"""Persistent multi-step MCP & agent workflow session lifecycle manager.

Backed by the existing SQLite WAL ``sessions`` table in ``ArchonStore``:
- Enforces strict tenant-scoped & owner-agent session ownership
- Distinguishes persistent multi-step sessions from single-use ephemeral sessions
- Enforces explicit TTL expiration & safe cleanup
- Enforces session revocation (fail-closed)
- Tracks monotonic Biba integrity level (TRUSTED -> LOW) and sanitized workflow context
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from typing import Any

from core.storage import ArchonStore, utc_now_iso


def _is_expired(expires_at: str | None) -> bool:
    if not expires_at:
        return False
    try:
        dt = datetime.fromisoformat(expires_at)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) >= dt
    except ValueError:
        return True


class WorkflowSessionManager:
    """Atomic, tenant-scoped persistent session & workflow context manager."""

    def __init__(
        self,
        store: ArchonStore,
        *,
        default_ttl_seconds: int = 3600,
        ephemeral_ttl_seconds: int = 60,
    ) -> None:
        self.store = store
        self.default_ttl_seconds = default_ttl_seconds
        self.ephemeral_ttl_seconds = ephemeral_ttl_seconds

    def validate_and_touch(
        self,
        *,
        tenant_id: str,
        session_id: str,
        agent_id: str,
        role: str,
        ephemeral: bool = False,
        ttl_seconds: int | None = None,
    ) -> tuple[bool, str, str, dict[str, Any] | None]:
        """Atomically initialize or validate session ownership, expiry, revocation, and ephemeral rules.

        Returns:
            ``(ok, rule_id, error_reason, session_dict)``
        """
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        ttl = (
            ttl_seconds
            if ttl_seconds is not None
            else (self.ephemeral_ttl_seconds if ephemeral else self.default_ttl_seconds)
        )
        expires_at = (now_dt + timedelta(seconds=ttl)).isoformat()

        with self.store._lock, self.store.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()

            if row is None:
                # Reject attempts to manually claim an mcp-ephem- prefix as a persistent session
                if not ephemeral and session_id.startswith("mcp-ephem-"):
                    conn.rollback()
                    return (
                        False,
                        "session.ephemeral_prefix_reserved",
                        "Reserved ephemeral session prefix cannot be reused as a persistent session.",
                        None,
                    )
                init_ctx = {
                    "tools_used": [],
                    "last_tool": None,
                    "last_decision": None,
                    "provenance": [],
                }
                initial_step_count = 1 if ephemeral else 0
                conn.execute(
                    """
                    INSERT INTO sessions (
                        tenant_id, session_id, status, taint_reason, taint_sources,
                        propagation_history, blocked_actions, override_history,
                        manual_override, owner_agent_id, ephemeral, trust_level,
                        step_count, workflow_context, expires_at, revoked,
                        created_at, updated_at
                    ) VALUES (?, ?, 'CLEAN', NULL, '[]', '[]', '[]', '[]', 0, ?, ?, 'TRUSTED', ?, ?, ?, 0, ?, ?)
                    """,
                    (
                        tenant_id,
                        session_id,
                        agent_id,
                        1 if ephemeral else 0,
                        initial_step_count,
                        json.dumps(init_ctx),
                        expires_at,
                        now,
                        now,
                    ),
                )
                conn.commit()
                created = conn.execute(
                    "SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?",
                    (tenant_id, session_id),
                ).fetchone()
                return True, "session.created", "", self._row_to_dict(created)

            if bool(row["revoked"]):
                conn.rollback()
                return (
                    False,
                    "session.revoked",
                    f"Session '{session_id}' has been revoked ({row['revoke_reason'] or 'admin action'}).",
                    None,
                )

            if _is_expired(row["expires_at"]):
                conn.rollback()
                return (
                    False,
                    "session.expired",
                    f"Session '{session_id}' has expired.",
                    None,
                )

            if bool(row["ephemeral"]) and int(row["step_count"] or 0) >= 1:
                conn.rollback()
                return (
                    False,
                    "session.ephemeral_exhausted",
                    "Ephemeral session cannot be reused across multiple requests.",
                    None,
                )

            owner = str(row["owner_agent_id"] or "")
            if role != "admin" and owner and owner != agent_id:
                conn.rollback()
                return (
                    False,
                    "session.ownership_mismatch",
                    f"Session '{session_id}' belongs to a different agent.",
                    None,
                )

            # Bind owner_agent_id if session was pre-created without one
            if not owner and agent_id:
                conn.execute(
                    "UPDATE sessions SET owner_agent_id = ?, updated_at = ? WHERE tenant_id = ? AND session_id = ?",
                    (agent_id, now, tenant_id, session_id),
                )
            elif not bool(row["ephemeral"]):
                # Refresh sliding TTL on valid persistent activity
                conn.execute(
                    "UPDATE sessions SET expires_at = ?, updated_at = ? WHERE tenant_id = ? AND session_id = ?",
                    (expires_at, now, tenant_id, session_id),
                )
            conn.commit()
            updated = conn.execute(
                "SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()
            return True, "session.valid", "", self._row_to_dict(updated)

    def record_step(
        self,
        *,
        tenant_id: str,
        session_id: str,
        tool_name: str,
        decision: str,
        rule_id: str,
        taint_propagated: bool = False,
        provenance_source: str | None = None,
        sanitized_summary: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Atomically increment step_count and update workflow_context & monotonic Biba trust_level."""
        now = utc_now_iso()
        with self.store._lock, self.store.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                conn.rollback()
                return None

            ctx = json.loads(row["workflow_context"] or "{}")
            tools_used = list(ctx.get("tools_used", []))
            tools_used.append(tool_name)
            ctx["tools_used"] = tools_used[-50:]
            ctx["last_tool"] = tool_name
            ctx["last_decision"] = decision
            ctx["last_rule_id"] = rule_id
            ctx["last_step_at"] = now
            if sanitized_summary:
                steps = list(ctx.get("steps", []))
                steps.append(
                    {
                        "step": int(row["step_count"] or 0) + 1,
                        "timestamp": now,
                        "tool_name": tool_name,
                        "decision": decision,
                        "rule_id": rule_id,
                        **sanitized_summary,
                    }
                )
                ctx["steps"] = steps[-25:]

            # Monotonic Biba LOW taint: once LOW, trust_level never returns to TRUSTED
            current_trust = str(row["trust_level"] or "TRUSTED")
            new_trust = "LOW" if (taint_propagated or current_trust == "LOW") else "TRUSTED"

            if taint_propagated and provenance_source:
                prov = list(ctx.get("provenance", []))
                prov.append(
                    {
                        "timestamp": now,
                        "tool_name": tool_name,
                        "source": str(provenance_source)[:256],
                        "integrity": "LOW",
                    }
                )
                ctx["provenance"] = prov[-25:]

            serialized_ctx = json.dumps(ctx, sort_keys=True)
            if len(serialized_ctx.encode("utf-8")) > 32768:
                ctx["steps"] = list(ctx.get("steps", []))[-5:]
                ctx["provenance"] = list(ctx.get("provenance", []))[-5:]
                ctx["tools_used"] = list(ctx.get("tools_used", []))[-10:]
                serialized_ctx = json.dumps(ctx, sort_keys=True)

            conn.execute(
                """
                UPDATE sessions
                SET step_count = CASE WHEN ephemeral = 1 THEN 1 ELSE step_count + 1 END,
                    workflow_context = ?,
                    trust_level = ?,
                    updated_at = ?
                WHERE tenant_id = ? AND session_id = ?
                """,
                (serialized_ctx, new_trust, now, tenant_id, session_id),
            )
            conn.commit()
            updated = conn.execute(
                "SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()
            return self._row_to_dict(updated) if updated else None

    def get_session(
        self,
        *,
        tenant_id: str,
        session_id: str,
        agent_id: str,
        role: str,
    ) -> tuple[bool, str, dict[str, Any] | None]:
        """Read session state enforcing tenant and owner-agent isolation."""
        with self.store._lock, self.store.connect() as conn:
            row = conn.execute(
                "SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                return False, "session.not_found", None
            owner = str(row["owner_agent_id"] or "")
            if role != "admin" and owner and owner != agent_id:
                return False, "session.ownership_mismatch", None
            return True, "", self._row_to_dict(row)

    def revoke_session(
        self,
        *,
        tenant_id: str,
        session_id: str,
        revoked_by: str,
        reason: str,
    ) -> dict[str, Any] | None:
        """Atomically revoke a session so it fails closed on all subsequent calls."""
        now = utc_now_iso()
        with self.store._lock, self.store.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()
            if row is None:
                conn.rollback()
                return None
            conn.execute(
                """
                UPDATE sessions
                SET revoked = 1, revoked_at = ?, revoked_by = ?, revoke_reason = ?, updated_at = ?
                WHERE tenant_id = ? AND session_id = ?
                """,
                (now, revoked_by, reason, now, tenant_id, session_id),
            )
            conn.commit()
            updated = conn.execute(
                "SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()
            return self._row_to_dict(updated) if updated else None

    def cleanup_expired_sessions(self, *, tenant_id: str | None = None) -> int:
        """Safely delete expired sessions inside an atomic transaction."""
        now = utc_now_iso()
        with self.store._lock, self.store.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if tenant_id is not None:
                cur = conn.execute(
                    "DELETE FROM sessions WHERE tenant_id = ? AND expires_at IS NOT NULL AND expires_at <= ?",
                    (tenant_id, now),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM sessions WHERE expires_at IS NOT NULL AND expires_at <= ?",
                    (now,),
                )
            conn.commit()
            return int(cur.rowcount or 0)

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "session_id": row["session_id"],
            "status": row["status"],
            "trust_level": str(row["trust_level"] or "TRUSTED"),
            "owner_agent_id": str(row["owner_agent_id"] or ""),
            "ephemeral": bool(row["ephemeral"]),
            "step_count": int(row["step_count"] or 0),
            "workflow_context": json.loads(row["workflow_context"] or "{}"),
            "taint_reason": row["taint_reason"],
            "taint_sources": json.loads(row["taint_sources"] or "[]"),
            "propagation_history": json.loads(row["propagation_history"] or "[]"),
            "blocked_actions": json.loads(row["blocked_actions"] or "[]"),
            "override_history": json.loads(row["override_history"] or "[]"),
            "manual_override": bool(row["manual_override"]),
            "expires_at": row["expires_at"],
            "revoked": bool(row["revoked"]),
            "revoked_at": row["revoked_at"],
            "revoked_by": row["revoked_by"],
            "revoke_reason": row["revoke_reason"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }
