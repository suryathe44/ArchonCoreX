# Storage, Migrations, Backup & Restore Guide

## SQLite Concurrency & Isolation (Default)
- `ArchonStore` (`core/storage.py`) enables `PRAGMA journal_mode=WAL`, `PRAGMA foreign_keys=ON`, and `PRAGMA busy_timeout=10000`.
- Critical state transitions (`ApprovalManager.create_request`, `ApprovalManager.decide`, `ApprovalManager.verify_and_consume`, `AuditLogger.log_attempt`, `CredentialVault.rotate_master_key`) execute inside `BEGIN IMMEDIATE` transactions guarded by `store._lock`.
- Every multi-tenant query scopes explicitly by `tenant_id`.

## Optional PostgreSQL Production Backend
`core/db_backend.py` provides `PostgresBackend` and `POSTGRES_SCHEMA_DDL` for multi-replica deployments:
1. Install `psycopg[binary]` (or `psycopg2-binary`) in your production image.
2. Set `ARCHON_DATABASE_URL=postgresql://user:pass@host:5432/archoncorex`.
3. Initialize schema with `PostgresBackend(dsn).init_schema()`.

## Migrations
`ArchonStore._init_schema()` runs idempotent `CREATE TABLE IF NOT EXISTS` and `_ensure_column()` migrations automatically on startup so existing V1/V2 SQLite databases upgrade safely to V2.1 without data loss.

## Backup & Restore
### SQLite Online Backup (Safe While Server Runs)
```bash
sqlite3 /app/data/archon_audit.db ".backup '/backups/archon_audit_$(date +%F).db'"
```
### Restore & Verify Integrity
```bash
cp /backups/archon_audit_2026-12-06.db /app/data/archon_audit.db
# Start server and verify hash chain continuity:
curl -H "X-API-Key: $ADMIN_KEY" http://127.0.0.1:8000/v1/audit/verify
```
### PostgreSQL Backup
```bash
pg_dump --format=custom --no-owner "$ARCHON_DATABASE_URL" > archon_$(date +%F).dump
```
