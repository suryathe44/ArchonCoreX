"""Storage backend abstraction supporting SQLite (default) and optional PostgreSQL."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any


POSTGRES_SCHEMA_DDL = """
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
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    role TEXT NOT NULL,
    key_prefix TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT,
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS tenant_policies (
    tenant_id TEXT PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    policy_yaml TEXT NOT NULL,
    policy_version INTEGER NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_versions (
    id SERIAL PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    policy_version INTEGER NOT NULL,
    policy_yaml TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_decisions (
    decision_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    policy_version TEXT NOT NULL,
    session_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    decision TEXT NOT NULL,
    enforced_decision TEXT NOT NULL,
    simulated INTEGER NOT NULL DEFAULT 0,
    rule_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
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
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, session_id)
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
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
    policy_version TEXT NOT NULL DEFAULT '1'
);

CREATE TABLE IF NOT EXISTS vault_secrets (
    secret_id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    scope TEXT NOT NULL,
    header_name TEXT NOT NULL,
    encrypted_value TEXT NOT NULL,
    key_version INTEGER NOT NULL DEFAULT 1,
    masked_preview TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (tenant_id, tool_name, scope, header_name)
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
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
    tenant_id TEXT PRIMARY KEY REFERENCES tenants(tenant_id) ON DELETE CASCADE,
    config_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


class DatabaseBackend(ABC):
    """Abstract database backend contract for ArchonCoreX storage."""

    backend_name: str

    @abstractmethod
    def connect(self) -> Any:
        """Open a transactional database connection."""

    @abstractmethod
    def health_check(self) -> dict[str, Any]:
        """Return backend connectivity status."""


class SQLiteBackend(DatabaseBackend):
    """Default local WAL-mode SQLite backend."""

    backend_name = "sqlite"

    def __init__(self, db_path: str | Path = "archon_audit.db") -> None:
        self.db_path = Path(db_path)

    def connect(self) -> Any:
        import sqlite3

        conn = sqlite3.connect(str(self.db_path), check_same_thread=False, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def health_check(self) -> dict[str, Any]:
        with self.connect() as conn:
            conn.execute("SELECT 1").fetchone()
        return {"backend": self.backend_name, "ok": True, "path": str(self.db_path)}


class PostgresBackend(DatabaseBackend):
    """Optional PostgreSQL production backend (requires ``psycopg`` or ``psycopg2``)."""

    backend_name = "postgresql"

    def __init__(self, dsn: str) -> None:
        if not dsn.startswith(("postgresql://", "postgres://")):
            raise ValueError("PostgreSQL DSN must start with postgresql:// or postgres://")
        self.dsn = dsn

    def connect(self) -> Any:
        try:
            import psycopg  # type: ignore

            return psycopg.connect(self.dsn)
        except ImportError:
            try:
                import psycopg2  # type: ignore

                return psycopg2.connect(self.dsn)
            except ImportError as exc:
                raise ImportError(
                    "PostgreSQL backend requires 'psycopg' (v3) or 'psycopg2' installed."
                ) from exc

    def init_schema(self) -> None:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute(POSTGRES_SCHEMA_DDL)
            conn.commit()

    def health_check(self) -> dict[str, Any]:
        with self.connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        return {"backend": self.backend_name, "ok": True}


def create_database_backend(database_url: str | None = None, *, db_path: str | Path = "archon_audit.db") -> DatabaseBackend:
    """Factory selecting PostgreSQL when ``database_url`` is a Postgres DSN, else SQLite."""
    if database_url and database_url.startswith(("postgresql://", "postgres://")):
        return PostgresBackend(database_url)
    return SQLiteBackend(db_path=db_path)
