"""Advanced persistent session taint tracking to break the lethal trifecta.

Tracks per-tenant session taint state, untrusted source provenance, taint reason,
propagation history, blocked outbound action attempts, and explicit admin
override audit history.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from threading import RLock
from typing import Any

from core.storage import ArchonStore


class TaintStatus(str, Enum):
    """Taint state for an agent session."""

    CLEAN = "CLEAN"
    TAINTED = "TAINTED"
    OVERRIDDEN = "OVERRIDDEN"


@dataclass
class SessionState:
    """Tracked security and provenance state for a single tenant session."""

    session_id: str
    tenant_id: str = "default"
    status: TaintStatus = TaintStatus.CLEAN
    taint_reason: str | None = None
    taint_sources: list[dict[str, Any]] = field(default_factory=list)
    propagation_history: list[dict[str, Any]] = field(default_factory=list)
    blocked_actions: list[dict[str, Any]] = field(default_factory=list)
    override_history: list[dict[str, Any]] = field(default_factory=list)
    manual_override: bool = False
    override_by: str | None = None
    override_reason: str | None = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        """Serialize session state for API responses and dashboards."""
        return {
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "status": self.status.value,
            "taint_reason": self.taint_reason,
            "taint_sources": list(self.taint_sources),
            "propagation_history": list(self.propagation_history),
            "blocked_actions": list(self.blocked_actions),
            "override_history": list(self.override_history),
            "manual_override": self.manual_override,
            "override_by": self.override_by,
            "override_reason": self.override_reason,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class TaintTracker:
    """Thread-safe tracker for persistent per-tenant session taint state."""

    def __init__(self, store: ArchonStore | None = None) -> None:
        self._store = store
        self._sessions: dict[tuple[str, str], SessionState] = {}
        self._lock = store._lock if store is not None else RLock()

    def _load_or_create(self, tenant_id: str, session_id: str) -> SessionState:
        key = (tenant_id, session_id)
        if self._store is None:
            if key not in self._sessions:
                self._sessions[key] = SessionState(session_id=session_id, tenant_id=tenant_id)
            return self._sessions[key]

        with self._store._lock, self._store.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()
            if row is not None:
                conn.rollback()
                return SessionState(
                    tenant_id=row["tenant_id"],
                    session_id=row["session_id"],
                    status=TaintStatus(row["status"]),
                    taint_reason=row["taint_reason"],
                    taint_sources=json.loads(row["taint_sources"]),
                    propagation_history=json.loads(row["propagation_history"] or "[]"),
                    blocked_actions=json.loads(row["blocked_actions"] or "[]"),
                    override_history=json.loads(row["override_history"] or "[]"),
                    manual_override=bool(row["manual_override"]),
                    override_by=row["override_by"],
                    override_reason=row["override_reason"],
                    created_at=row["created_at"],
                    updated_at=row["updated_at"],
                )
            fresh = SessionState(session_id=session_id, tenant_id=tenant_id)
            conn.execute(
                """
                INSERT INTO sessions (
                    tenant_id, session_id, status, taint_reason, taint_sources,
                    propagation_history, blocked_actions, override_history,
                    manual_override, override_by, override_reason,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    fresh.tenant_id,
                    fresh.session_id,
                    fresh.status.value,
                    fresh.taint_reason,
                    json.dumps(fresh.taint_sources),
                    json.dumps(fresh.propagation_history),
                    json.dumps(fresh.blocked_actions),
                    json.dumps(fresh.override_history),
                    0,
                    None,
                    None,
                    fresh.created_at,
                    fresh.updated_at,
                ),
            )
            conn.commit()
            return fresh

    def _save(self, state: SessionState) -> None:
        if self._store is None:
            self._sessions[(state.tenant_id, state.session_id)] = state
            return
        with self._store._lock, self._store.connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO sessions (
                    tenant_id, session_id, status, taint_reason, taint_sources,
                    propagation_history, blocked_actions, override_history,
                    manual_override, override_by, override_reason,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, session_id) DO UPDATE SET
                    status = excluded.status,
                    taint_reason = excluded.taint_reason,
                    taint_sources = excluded.taint_sources,
                    propagation_history = excluded.propagation_history,
                    blocked_actions = excluded.blocked_actions,
                    override_history = excluded.override_history,
                    manual_override = excluded.manual_override,
                    override_by = excluded.override_by,
                    override_reason = excluded.override_reason,
                    updated_at = excluded.updated_at
                """,
                (
                    state.tenant_id,
                    state.session_id,
                    state.status.value,
                    state.taint_reason,
                    json.dumps(state.taint_sources),
                    json.dumps(state.propagation_history),
                    json.dumps(state.blocked_actions),
                    json.dumps(state.override_history),
                    1 if state.manual_override else 0,
                    state.override_by,
                    state.override_reason,
                    state.created_at,
                    state.updated_at,
                ),
            )
            conn.commit()

    def get_session(self, session_id: str, *, tenant_id: str = "default") -> SessionState:
        """Return a snapshot of the session's taint state."""
        with self._lock:
            state = self._load_or_create(tenant_id, session_id)
            return SessionState(
                tenant_id=state.tenant_id,
                session_id=state.session_id,
                status=state.status,
                taint_reason=state.taint_reason,
                taint_sources=list(state.taint_sources),
                propagation_history=list(state.propagation_history),
                blocked_actions=list(state.blocked_actions),
                override_history=list(state.override_history),
                manual_override=state.manual_override,
                override_by=state.override_by,
                override_reason=state.override_reason,
                created_at=state.created_at,
                updated_at=state.updated_at,
            )

    def get_status(self, session_id: str, *, tenant_id: str = "default") -> TaintStatus:
        """Return the current taint status for ``session_id``."""
        with self._lock:
            return self._load_or_create(tenant_id, session_id).status

    def mark_tainted(
        self,
        session_id: str,
        source_tool: str,
        detail: str = "",
        *,
        tenant_id: str = "default",
        reason: str | None = None,
        agent_id: str = "unknown",
    ) -> SessionState:
        """Mark a session as TAINTED after ingesting untrusted content."""
        now = datetime.now(timezone.utc).isoformat()
        taint_reason = reason or f"Ingested untrusted external content via {source_tool}"
        with self._lock:
            state = self._load_or_create(tenant_id, session_id)
            prev_status = state.status.value
            state.status = TaintStatus.TAINTED
            state.taint_reason = taint_reason
            state.manual_override = False
            state.override_by = None
            state.override_reason = None
            state.updated_at = now
            state.taint_sources.append(
                {
                    "timestamp": now,
                    "tool_name": source_tool,
                    "detail": detail,
                    "reason": taint_reason,
                    "agent_id": agent_id,
                }
            )
            state.propagation_history.append(
                {
                    "timestamp": now,
                    "from_status": prev_status,
                    "to_status": TaintStatus.TAINTED.value,
                    "trigger_tool": source_tool,
                    "source": detail,
                    "reason": taint_reason,
                    "agent_id": agent_id,
                }
            )
            self._save(state)
            return self.get_session(session_id, tenant_id=tenant_id)

    def grant_override(
        self,
        session_id: str,
        actor: str,
        reason: str,
        *,
        tenant_id: str = "default",
        admin_key_id: str = "admin",
    ) -> SessionState:
        """Explicitly override taint blocking for a session (authenticated admin only)."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            state = self._load_or_create(tenant_id, session_id)
            prev_status = state.status.value
            if state.status == TaintStatus.TAINTED:
                state.status = TaintStatus.OVERRIDDEN
            state.manual_override = True
            state.override_by = actor
            state.override_reason = reason
            state.updated_at = now
            state.override_history.append(
                {
                    "timestamp": now,
                    "action": "GRANT_OVERRIDE",
                    "actor": actor,
                    "admin_key_id": admin_key_id,
                    "reason": reason,
                }
            )
            state.propagation_history.append(
                {
                    "timestamp": now,
                    "from_status": prev_status,
                    "to_status": state.status.value,
                    "trigger_tool": "admin_override",
                    "source": actor,
                    "reason": reason,
                }
            )
            self._save(state)
            return self.get_session(session_id, tenant_id=tenant_id)

    def revoke_override(
        self,
        session_id: str,
        *,
        tenant_id: str = "default",
        actor: str = "admin",
        admin_key_id: str = "admin",
        reason: str = "Override revoked",
    ) -> SessionState:
        """Revoke any active manual taint override for a session."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            state = self._load_or_create(tenant_id, session_id)
            prev_status = state.status.value
            state.manual_override = False
            state.override_by = None
            state.override_reason = None
            state.status = TaintStatus.TAINTED if state.taint_sources else TaintStatus.CLEAN
            state.updated_at = now
            state.override_history.append(
                {
                    "timestamp": now,
                    "action": "REVOKE_OVERRIDE",
                    "actor": actor,
                    "admin_key_id": admin_key_id,
                    "reason": reason,
                }
            )
            state.propagation_history.append(
                {
                    "timestamp": now,
                    "from_status": prev_status,
                    "to_status": state.status.value,
                    "trigger_tool": "admin_revoke",
                    "source": actor,
                    "reason": reason,
                }
            )
            self._save(state)
            return self.get_session(session_id, tenant_id=tenant_id)

    def record_blocked_action(
        self,
        session_id: str,
        tool_name: str,
        reason: str,
        *,
        tenant_id: str = "default",
        agent_id: str = "unknown",
    ) -> None:
        """Record an outbound action blocked because of active session taint."""
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            state = self._load_or_create(tenant_id, session_id)
            state.blocked_actions.append(
                {
                    "timestamp": now,
                    "tool_name": tool_name,
                    "agent_id": agent_id,
                    "reason": reason,
                }
            )
            state.updated_at = now
            self._save(state)

    def is_outbound_blocked(
        self,
        session_id: str,
        tool_name: str,
        blocked_when_tainted: set[str] | list[str],
        *,
        tenant_id: str = "default",
    ) -> tuple[bool, str]:
        """Check whether ``tool_name`` must be blocked due to session taint."""
        with self._lock:
            state = self._load_or_create(tenant_id, session_id)
            if tool_name not in set(blocked_when_tainted):
                return False, ""
            if state.status == TaintStatus.TAINTED and not state.manual_override:
                last_src = (
                    state.taint_sources[-1]["detail"]
                    if state.taint_sources
                    else "untrusted external input"
                )
                return (
                    True,
                    f"Lethal-trifecta protection: session '{session_id}' is TAINTED "
                    f"(source: {last_src}); outbound tool '{tool_name}' is blocked "
                    f"unless manually overridden.",
                )
            return False, ""

    def list_sessions(self, *, tenant_id: str = "default") -> list[dict[str, Any]]:
        """Return serialized states for tracked sessions in ``tenant_id``."""
        with self._lock:
            if self._store is None:
                items = [s for (tid, _), s in self._sessions.items() if tid == tenant_id]
                return [
                    s.to_dict()
                    for s in sorted(items, key=lambda x: x.updated_at, reverse=True)
                ]

            with self._store.connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM sessions WHERE tenant_id = ? ORDER BY updated_at DESC",
                    (tenant_id,),
                ).fetchall()
            return [
                SessionState(
                    tenant_id=r["tenant_id"],
                    session_id=r["session_id"],
                    status=TaintStatus(r["status"]),
                    taint_reason=r["taint_reason"],
                    taint_sources=json.loads(r["taint_sources"]),
                    propagation_history=json.loads(r["propagation_history"] or "[]"),
                    blocked_actions=json.loads(r["blocked_actions"] or "[]"),
                    override_history=json.loads(r["override_history"] or "[]"),
                    manual_override=bool(r["manual_override"]),
                    override_by=r["override_by"],
                    override_reason=r["override_reason"],
                    created_at=r["created_at"],
                    updated_at=r["updated_at"],
                ).to_dict()
                for r in rows
            ]

    def reset_session(self, session_id: str, *, tenant_id: str = "default") -> None:
        """Remove tracked state for ``session_id``."""
        with self._lock:
            if self._store is None:
                self._sessions.pop((tenant_id, session_id), None)
                return
            with self._store.connect() as conn:
                conn.execute(
                    "DELETE FROM sessions WHERE tenant_id = ? AND session_id = ?",
                    (tenant_id, session_id),
                )
                conn.commit()
