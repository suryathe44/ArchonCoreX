"""Persistent multi-tenant SQLite storage for ArchonCoreX V2."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
from threading import RLock
from typing import Any, Iterator


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


def hash_api_key(raw_key: str) -> str:
    """Hash a raw API key using SHA-256 so raw keys are never stored."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class ArchonStore:
    """Thread-safe multi-tenant SQLite backing store with migrations."""

    def __init__(self, db_path: str | Path = "archon_audit.db") -> None:
        self.db_path = Path(db_path)
        if self.db_path.parent and not self.db_path.parent.exists():
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = RLock()
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=10000")
            with conn:
                yield conn
        finally:
            conn.close()

    @staticmethod
    def _ensure_column(
        conn: sqlite3.Connection,
        table: str,
        column: str,
        ddl_type: str,
    ) -> None:
        cols = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl_type}")

    def _init_schema(self) -> None:
        with self._lock, self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tenants (
                    tenant_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    plan TEXT NOT NULL DEFAULT 'free',
                    monthly_quota INTEGER NOT NULL DEFAULT 10000,
                    webhook_url TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS api_keys (
                    key_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    key_prefix TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL,
                    expires_at TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at TEXT,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS tenant_policies (
                    tenant_id TEXT PRIMARY KEY,
                    policy_yaml TEXT NOT NULL,
                    policy_version INTEGER NOT NULL DEFAULT 1,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS policy_versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    policy_version INTEGER NOT NULL,
                    policy_yaml TEXT NOT NULL,
                    updated_by TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS policy_decisions (
                    decision_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    enforced_decision TEXT NOT NULL,
                    simulated INTEGER NOT NULL DEFAULT 0,
                    rule_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    tenant_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    taint_reason TEXT,
                    taint_sources TEXT NOT NULL,
                    propagation_history TEXT NOT NULL DEFAULT '[]',
                    blocked_actions TEXT NOT NULL DEFAULT '[]',
                    override_history TEXT NOT NULL DEFAULT '[]',
                    manual_override INTEGER NOT NULL DEFAULT 0,
                    override_by TEXT,
                    override_reason TEXT,
                    owner_agent_id TEXT NOT NULL DEFAULT '',
                    ephemeral INTEGER NOT NULL DEFAULT 0,
                    trust_level TEXT NOT NULL DEFAULT 'TRUSTED',
                    step_count INTEGER NOT NULL DEFAULT 0,
                    workflow_context TEXT NOT NULL DEFAULT '{}',
                    expires_at TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at TEXT,
                    revoked_by TEXT,
                    revoke_reason TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, session_id),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL DEFAULT 'unknown',
                    tool_name TEXT NOT NULL,
                    sanitized_args TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    taint_status TEXT NOT NULL,
                    status TEXT NOT NULL,
                    decided_by TEXT,
                    decided_by_key_id TEXT,
                    decision_reason TEXT,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    decided_at TEXT,
                    consumed_at TEXT,
                    consumed_by_agent TEXT,
                    policy_version TEXT NOT NULL DEFAULT '1',
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS vault_secrets (
                    secret_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    header_name TEXT NOT NULL,
                    encrypted_value TEXT NOT NULL,
                    key_version INTEGER NOT NULL DEFAULT 1,
                    masked_preview TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_at TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE (tenant_id, tool_name, scope, header_name),
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL DEFAULT 'default',
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL DEFAULT 'TOOL_CALL',
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL DEFAULT 'unknown',
                    tool_name TEXT NOT NULL,
                    sanitized_args TEXT NOT NULL,
                    taint_status TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    execution_status TEXT NOT NULL,
                    mode TEXT NOT NULL DEFAULT 'enforce',
                    policy_version TEXT NOT NULL DEFAULT '1',
                    dlp_classification TEXT NOT NULL DEFAULT 'PUBLIC',
                    prev_hash TEXT NOT NULL DEFAULT '',
                    record_hash TEXT NOT NULL DEFAULT '',
                    correlation_id TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS local_ai_configs (
                    tenant_id TEXT PRIMARY KEY,
                    config_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS revoked_tokens (
                    token_id TEXT PRIMARY KEY,
                    revoked_at TEXT NOT NULL
                );
                """
            )

            # Backward-compatible column migrations for existing V1 databases
            self._ensure_column(conn, "api_keys", "expires_at", "TEXT")
            self._ensure_column(conn, "api_keys", "revoked_at", "TEXT")

            self._ensure_column(conn, "tenant_policies", "policy_version", "INTEGER NOT NULL DEFAULT 1")

            self._ensure_column(conn, "sessions", "taint_reason", "TEXT")
            self._ensure_column(conn, "sessions", "propagation_history", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "sessions", "blocked_actions", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "sessions", "override_history", "TEXT NOT NULL DEFAULT '[]'")
            self._ensure_column(conn, "sessions", "owner_agent_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "sessions", "ephemeral", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "sessions", "trust_level", "TEXT NOT NULL DEFAULT 'TRUSTED'")
            self._ensure_column(conn, "sessions", "step_count", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "sessions", "workflow_context", "TEXT NOT NULL DEFAULT '{}'")
            self._ensure_column(conn, "sessions", "expires_at", "TEXT")
            self._ensure_column(conn, "sessions", "revoked", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "sessions", "revoked_at", "TEXT")
            self._ensure_column(conn, "sessions", "revoked_by", "TEXT")
            self._ensure_column(conn, "sessions", "revoke_reason", "TEXT")

            self._ensure_column(conn, "approvals", "agent_id", "TEXT NOT NULL DEFAULT 'unknown'")
            self._ensure_column(conn, "approvals", "decided_by_key_id", "TEXT")
            self._ensure_column(conn, "approvals", "expires_at", "TEXT NOT NULL DEFAULT '9999-12-31T23:59:59+00:00'")
            self._ensure_column(conn, "approvals", "consumed_at", "TEXT")
            self._ensure_column(conn, "approvals", "consumed_by_agent", "TEXT")
            self._ensure_column(conn, "approvals", "policy_version", "TEXT NOT NULL DEFAULT '1'")

            self._ensure_column(conn, "vault_secrets", "key_version", "INTEGER NOT NULL DEFAULT 1")
            self._ensure_column(conn, "vault_secrets", "revoked", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "vault_secrets", "revoked_at", "TEXT")

            self._ensure_column(conn, "audit_logs", "tenant_id", "TEXT NOT NULL DEFAULT 'default'")
            self._ensure_column(conn, "audit_logs", "event_type", "TEXT NOT NULL DEFAULT 'TOOL_CALL'")
            self._ensure_column(conn, "audit_logs", "agent_id", "TEXT NOT NULL DEFAULT 'unknown'")
            self._ensure_column(conn, "audit_logs", "mode", "TEXT NOT NULL DEFAULT 'enforce'")
            self._ensure_column(conn, "audit_logs", "policy_version", "TEXT NOT NULL DEFAULT '1'")
            self._ensure_column(conn, "audit_logs", "dlp_classification", "TEXT NOT NULL DEFAULT 'PUBLIC'")
            self._ensure_column(conn, "audit_logs", "prev_hash", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "audit_logs", "record_hash", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(conn, "audit_logs", "correlation_id", "TEXT NOT NULL DEFAULT ''")

            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_tenant_id ON audit_logs (tenant_id, id DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_logs (tenant_id, session_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_approvals_tenant ON approvals (tenant_id, status, created_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_decisions_tenant ON policy_decisions (tenant_id, created_at DESC)"
            )
            conn.commit()

    def ensure_tenant(
        self,
        tenant_id: str,
        name: str,
        *,
        plan: str = "free",
        monthly_quota: int = 10000,
        default_policy_yaml: str = "",
        webhook_url: str | None = None,
    ) -> dict[str, Any]:
        """Idempotently create or fetch a tenant workspace."""
        now = utc_now_iso()
        with self._lock, self.connect() as conn:
            existing = conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO tenants (tenant_id, name, plan, monthly_quota, webhook_url, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (tenant_id, name, plan, monthly_quota, webhook_url, now),
                )
                if default_policy_yaml:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO tenant_policies (tenant_id, policy_yaml, policy_version, updated_at)
                        VALUES (?, ?, 1, ?)
                        """,
                        (tenant_id, default_policy_yaml, now),
                    )
                    conn.execute(
                        """
                        INSERT INTO policy_versions (tenant_id, policy_version, policy_yaml, updated_by, updated_at)
                        VALUES (?, 1, ?, 'system', ?)
                        """,
                        (tenant_id, default_policy_yaml, now),
                    )
                conn.commit()
                existing = conn.execute(
                    "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
                ).fetchone()
            return dict(existing) if existing else {}

    def get_tenant(self, tenant_id: str) -> dict[str, Any] | None:
        with self._lock, self.connect() as conn:
            row = conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
            return dict(row) if row else None

    def update_tenant_webhook(self, tenant_id: str, webhook_url: str | None) -> dict[str, Any] | None:
        with self._lock, self.connect() as conn:
            conn.execute(
                "UPDATE tenants SET webhook_url = ? WHERE tenant_id = ?",
                (webhook_url, tenant_id),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM tenants WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()
            return dict(row) if row else None

    def create_api_key(
        self,
        *,
        key_id: str,
        tenant_id: str,
        name: str,
        role: str,
        raw_key: str,
        expires_at: str | None = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        prefix = raw_key[:14]
        digest = hash_api_key(raw_key)
        with self._lock, self.connect() as conn:
            conn.execute(
                """
                INSERT INTO api_keys (key_id, tenant_id, name, role, key_prefix, key_hash, created_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (key_id, tenant_id, name, role, prefix, digest, now, expires_at),
            )
            conn.commit()
        return {
            "key_id": key_id,
            "tenant_id": tenant_id,
            "name": name,
            "role": role,
            "key_prefix": prefix,
            "created_at": now,
            "expires_at": expires_at,
            "revoked": False,
        }

    def resolve_api_key_record(self, raw_key: str) -> dict[str, Any] | None:
        """Resolve an API key record regardless of revocation/expiry so caller can audit reason."""
        digest = hash_api_key(raw_key)
        with self._lock, self.connect() as conn:
            row = conn.execute(
                """
                SELECT k.key_id, k.tenant_id, k.name, k.role, k.key_prefix,
                       k.expires_at, k.revoked, t.plan, t.monthly_quota
                FROM api_keys k
                JOIN tenants t ON t.tenant_id = k.tenant_id
                WHERE k.key_hash = ?
                """,
                (digest,),
            ).fetchone()
            return dict(row) if row else None

    def list_api_keys(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._lock, self.connect() as conn:
            rows = conn.execute(
                """
                SELECT key_id, tenant_id, name, role, key_prefix, created_at, expires_at, revoked, revoked_at
                FROM api_keys WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
            return [{**dict(r), "revoked": bool(r["revoked"])} for r in rows]

    def revoke_api_key(self, tenant_id: str, key_id: str) -> bool:
        now = utc_now_iso()
        with self._lock, self.connect() as conn:
            cursor = conn.execute(
                "UPDATE api_keys SET revoked = 1, revoked_at = ? WHERE tenant_id = ? AND key_id = ? AND revoked = 0",
                (now, tenant_id, key_id),
            )
            conn.commit()
            return cursor.rowcount > 0

    def revoke_token_id(self, token_id: str) -> None:
        now = utc_now_iso()
        with self._lock, self.connect() as conn:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_tokens (token_id, revoked_at) VALUES (?, ?)",
                (token_id, now),
            )
            conn.commit()

    def is_token_revoked(self, token_id: str) -> bool:
        with self._lock, self.connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM revoked_tokens WHERE token_id = ?",
                (token_id,),
            ).fetchone()
            return row is not None

    def get_tenant_policy_record(self, tenant_id: str) -> dict[str, Any] | None:
        with self._lock, self.connect() as conn:
            row = conn.execute(
                "SELECT tenant_id, policy_yaml, policy_version, updated_at FROM tenant_policies WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            return dict(row) if row else None

    def get_tenant_policy_yaml(self, tenant_id: str) -> str | None:
        rec = self.get_tenant_policy_record(tenant_id)
        return str(rec["policy_yaml"]) if rec else None

    def save_tenant_policy_yaml(
        self,
        tenant_id: str,
        policy_yaml: str,
        *,
        updated_by: str = "admin",
        policy_version_override: int | None = None,
    ) -> int:
        now = utc_now_iso()
        with self._lock, self.connect() as conn:
            row = conn.execute(
                "SELECT policy_version FROM tenant_policies WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            current_version = int(row["policy_version"]) if row else 0
            if policy_version_override is not None:
                if int(policy_version_override) <= current_version:
                    raise ValueError("policy_version_override must be > current version.")
                next_version = int(policy_version_override)
            else:
                next_version = current_version + 1
            conn.execute(
                """
                INSERT INTO tenant_policies (tenant_id, policy_yaml, policy_version, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    policy_yaml = excluded.policy_yaml,
                    policy_version = excluded.policy_version,
                    updated_at = excluded.updated_at
                """,
                (tenant_id, policy_yaml, next_version, now),
            )
            conn.execute(
                """
                INSERT INTO policy_versions (tenant_id, policy_version, policy_yaml, updated_by, updated_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (tenant_id, next_version, policy_yaml, updated_by, now),
            )
            conn.commit()
            return next_version

    def list_policy_versions(self, tenant_id: str, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock, self.connect() as conn:
            rows = conn.execute(
                """
                SELECT tenant_id, policy_version, updated_by, updated_at
                FROM policy_versions WHERE tenant_id = ?
                ORDER BY policy_version DESC LIMIT ?
                """,
                (tenant_id, max(1, min(limit, 100))),
            ).fetchall()
            return [dict(r) for r in rows]

    def record_policy_decision(
        self,
        *,
        decision_id: str,
        tenant_id: str,
        policy_version: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        decision: str,
        enforced_decision: str,
        simulated: bool,
        rule_id: str,
        reason: str,
    ) -> None:
        now = utc_now_iso()
        with self._lock, self.connect() as conn:
            conn.execute(
                """
                INSERT INTO policy_decisions (
                    decision_id, tenant_id, policy_version, session_id, agent_id,
                    tool_name, decision, enforced_decision, simulated, rule_id, reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision_id,
                    tenant_id,
                    policy_version,
                    session_id,
                    agent_id,
                    tool_name,
                    decision,
                    enforced_decision,
                    1 if simulated else 0,
                    rule_id,
                    reason,
                    now,
                ),
            )
            conn.commit()

    def list_policy_decisions(self, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self.connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM policy_decisions
                WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?
                """,
                (tenant_id, max(1, min(limit, 200))),
            ).fetchall()
            return [{**dict(r), "simulated": bool(r["simulated"])} for r in rows]

    def count_tenant_calls(self, tenant_id: str) -> int:
        with self._lock, self.connect() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE tenant_id = ? AND event_type = 'TOOL_CALL'",
                (tenant_id,),
            ).fetchone()
            return int(row["cnt"]) if row else 0

    def get_local_ai_config(self, tenant_id: str) -> dict[str, Any] | None:
        with self._lock, self.connect() as conn:
            row = conn.execute(
                "SELECT config_json FROM local_ai_configs WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchone()
            return json.loads(row["config_json"]) if row else None

    def save_local_ai_config(self, tenant_id: str, config_dict: dict[str, Any]) -> None:
        now = utc_now_iso()
        with self._lock, self.connect() as conn:
            conn.execute(
                """
                INSERT INTO local_ai_configs (tenant_id, config_json, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    config_json = excluded.config_json,
                    updated_at = excluded.updated_at
                """,
                (tenant_id, json.dumps(config_dict, sort_keys=True), now),
            )
            conn.commit()
