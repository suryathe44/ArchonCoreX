"""Agent monitoring, suspicious-frequency detection, and latency/policy metrics."""

from __future__ import annotations

from collections import Counter, deque
from datetime import datetime, timedelta, timezone
import json
from threading import Lock
from typing import Any

from core.storage import ArchonStore


class MetricsCollector:
    """Thread-safe request latency and policy evaluation metrics."""

    def __init__(self, *, max_samples: int = 1000) -> None:
        self._lock = Lock()
        self._request_ms: deque[float] = deque(maxlen=max_samples)
        self._policy_ms: deque[float] = deque(maxlen=max_samples)
        self._decisions: Counter[str] = Counter()
        self._status_codes: Counter[str] = Counter()
        self._total_requests = 0

    def record(
        self,
        *,
        status_code: int,
        request_ms: float,
        policy_eval_ms: float | None = None,
        decision: str | None = None,
    ) -> None:
        with self._lock:
            self._total_requests += 1
            self._status_codes[str(status_code)] += 1
            self._request_ms.append(round(request_ms, 3))
            if policy_eval_ms is not None:
                self._policy_ms.append(round(policy_eval_ms, 3))
            if decision:
                self._decisions[decision] += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            req_list = sorted(self._request_ms)
            pol_list = sorted(self._policy_ms)

            def _avg(vals: list[float]) -> float:
                return round(sum(vals) / len(vals), 3) if vals else 0.0

            def _p95(vals: list[float]) -> float:
                if not vals:
                    return 0.0
                idx = min(len(vals) - 1, int(0.95 * len(vals)))
                return round(vals[idx], 3)

            return {
                "total_requests": self._total_requests,
                "request_avg_ms": _avg(req_list),
                "request_p95_ms": _p95(req_list),
                "policy_eval_avg_ms": _avg(pol_list),
                "policy_eval_p95_ms": _p95(pol_list),
                "decisions": dict(self._decisions),
                "status_codes": dict(self._status_codes),
            }


class AgentMonitor:
    """Tenant-scoped agent activity, suspicious-burst, and session-security monitor."""

    def __init__(self, store: ArchonStore) -> None:
        self.store = store

    def get_tenant_agent_activity(
        self,
        tenant_id: str,
        *,
        suspicious_block_threshold: int = 3,
        window_minutes: int = 5,
    ) -> list[dict[str, Any]]:
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=window_minutes)).isoformat()
        with self.store._lock, self.store.connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    agent_id,
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN event_type = 'TOOL_CALL' THEN 1 ELSE 0 END) AS tool_calls,
                    SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) AS allowed,
                    SUM(CASE WHEN decision = 'DENY' THEN 1 ELSE 0 END) AS blocked,
                    SUM(CASE WHEN decision = 'REQUIRE_APPROVAL' THEN 1 ELSE 0 END) AS require_approval,
                    SUM(CASE WHEN event_type = 'DLP_DETECTED' THEN 1 ELSE 0 END) AS dlp_hits,
                    SUM(CASE WHEN decision = 'DENY' AND timestamp >= ? THEN 1 ELSE 0 END) AS recent_blocks,
                    MAX(timestamp) AS last_seen
                FROM audit_logs
                WHERE tenant_id = ?
                GROUP BY agent_id
                ORDER BY blocked DESC, total_events DESC
                """,
                (cutoff, tenant_id),
            ).fetchall()

        results: list[dict[str, Any]] = []
        for r in rows:
            total = int(r["total_events"] or 0)
            blocked = int(r["blocked"] or 0)
            recent_blocks = int(r["recent_blocks"] or 0)
            block_rate = round((blocked / total), 3) if total > 0 else 0.0
            suspicious = recent_blocks >= suspicious_block_threshold or (total >= 4 and block_rate >= 0.5)
            results.append(
                {
                    "tenant_id": tenant_id,
                    "agent_id": r["agent_id"],
                    "total_events": total,
                    "tool_calls": int(r["tool_calls"] or 0),
                    "allowed": int(r["allowed"] or 0),
                    "blocked": blocked,
                    "require_approval": int(r["require_approval"] or 0),
                    "dlp_hits": int(r["dlp_hits"] or 0),
                    "recent_blocks_window": recent_blocks,
                    "block_rate": block_rate,
                    "suspicious": suspicious,
                    "last_seen": r["last_seen"],
                }
            )
        return results

    def get_session_summary(self, tenant_id: str, session_id: str) -> dict[str, Any]:
        with self.store._lock, self.store.connect() as conn:
            sess_row = conn.execute(
                "SELECT * FROM sessions WHERE tenant_id = ? AND session_id = ?",
                (tenant_id, session_id),
            ).fetchone()
            agg = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) AS allowed,
                    SUM(CASE WHEN decision = 'DENY' THEN 1 ELSE 0 END) AS blocked,
                    SUM(CASE WHEN decision = 'REQUIRE_APPROVAL' THEN 1 ELSE 0 END) AS require_approval,
                    MIN(timestamp) AS first_seen,
                    MAX(timestamp) AS last_seen
                FROM audit_logs
                WHERE tenant_id = ? AND session_id = ?
                """,
                (tenant_id, session_id),
            ).fetchone()

        return {
            "tenant_id": tenant_id,
            "session_id": session_id,
            "taint_status": sess_row["status"] if sess_row else "CLEAN",
            "taint_reason": sess_row["taint_reason"] if sess_row else None,
            "taint_sources": json.loads(sess_row["taint_sources"]) if sess_row else [],
            "blocked_actions": json.loads(sess_row["blocked_actions"] or "[]") if sess_row else [],
            "override_history": json.loads(sess_row["override_history"] or "[]") if sess_row else [],
            "total_events": int(agg["total_events"] or 0) if agg else 0,
            "allowed": int(agg["allowed"] or 0) if agg else 0,
            "blocked": int(agg["blocked"] or 0) if agg else 0,
            "require_approval": int(agg["require_approval"] or 0) if agg else 0,
            "first_seen": agg["first_seen"] if agg else None,
            "last_seen": agg["last_seen"] if agg else None,
        }

    def get_tenant_security_posture(
        self,
        tenant_id: str,
        *,
        audit_logger: Any | None = None,
        auth_failure_threshold: int = 5,
        window_minutes: int = 15,
    ) -> dict[str, Any]:
        """Return unified tenant-level SOC posture: auth failures, taint, quarantine, and audit status."""
        cutoff = (datetime.now(timezone.utc) - timedelta(minutes=window_minutes)).isoformat()
        with self.store._lock, self.store.connect() as conn:
            auth_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt
                FROM audit_logs
                WHERE tenant_id = ? AND event_type = 'AUTH_FAILURE' AND timestamp >= ?
                """,
                (tenant_id, cutoff),
            ).fetchone()
            sess_row = conn.execute(
                """
                SELECT
                    SUM(CASE WHEN status = 'TAINTED' THEN 1 ELSE 0 END) AS tainted_sessions,
                    SUM(CASE WHEN revoked = 1 THEN 1 ELSE 0 END) AS revoked_sessions
                FROM sessions
                WHERE tenant_id = ?
                """,
                (tenant_id,),
            ).fetchone()

        auth_failures = int(auth_row["cnt"] or 0) if auth_row else 0
        tainted_sessions = int(sess_row["tainted_sessions"] or 0) if sess_row else 0
        revoked_sessions = int(sess_row["revoked_sessions"] or 0) if sess_row else 0
        agents = self.get_tenant_agent_activity(tenant_id)
        suspicious_agents = [a["agent_id"] for a in agents if a["suspicious"]]
        auth_burst = auth_failures >= auth_failure_threshold

        audit_valid: bool | None = None
        if audit_logger is not None:
            audit_valid = bool(audit_logger.verify_chain(tenant_id=tenant_id).get("valid"))

        if audit_valid is False:
            severity = "CRITICAL"
        elif auth_burst or len(suspicious_agents) >= 2:
            severity = "HIGH"
        elif suspicious_agents or tainted_sessions > 0:
            severity = "MEDIUM"
        else:
            severity = "LOW"

        return {
            "tenant_id": tenant_id,
            "severity": severity,
            "auth_failures_recent": auth_failures,
            "auth_burst_alert": auth_burst,
            "tainted_sessions": tainted_sessions,
            "revoked_sessions": revoked_sessions,
            "suspicious_agents": suspicious_agents,
            "audit_chain_valid": audit_valid,
        }
