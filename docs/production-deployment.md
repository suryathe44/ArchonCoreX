# Production Deployment & Operations Guide

## Secure Defaults
- `ARCHON_REQUIRE_AUTH=true`: Enforces API key authentication and role separation on all control-plane and data-plane routes.
- `ARCHON_DASHBOARD_ENABLED=false`: Disables the unauthenticated HTML console shell in API-only deployments (admin consoles should sit behind SSO/VPN/mTLS).
- `ARCHON_MASTER_KEY` (>= 16 chars) and `ARCHON_BOOTSTRAP_TOKEN` must be injected via a secrets manager (AWS Secrets Manager, GCP Secret Manager, HashiCorp Vault), **never** committed to source control.
- Docker container runs as non-root user `archon` with `read_only: true` root filesystem, `no-new-privileges:true`, `:ro` workspace mount, and `127.0.0.1:8000` loopback bind behind a reverse proxy.

## TLS & Reverse Proxy
Terminate TLS 1.3 at an upstream reverse proxy (NGINX, Caddy, Envoy, or cloud ALB) before forwarding to `uvicorn`:
- Enforce HTTPS only with HSTS.
- Restrict `/v1/tenants` (or remove `ARCHON_BOOTSTRAP_TOKEN` after initial provisioning) and admin routes (`/v1/audit`, `/v1/policy`, `/v1/vault/*`, `/v1/keys`) to internal VPN / mTLS networks where applicable.

## Secrets Management & Key Rotation
1. Supply `ARCHON_MASTER_KEY` from your KMS / secret store.
2. Rotate vault encryption keys regularly via `POST /v1/vault/rotate` (`CredentialVault.rotate_master_key()`), which increments `key_version` and re-encrypts all stored secrets atomically.
3. Revoke compromised credentials immediately via `POST /v1/vault/secrets/{secret_id}/revoke` and compromised API keys via `DELETE /v1/keys/{key_id}`.

## Database Backups, Audit Integrity & Monitoring
- **SQLite / PostgreSQL**: Back up `/app/data/archon_audit.db` using SQLite online backup (`sqlite3 ... ".backup ..."`) to an encrypted S3/GCS bucket with object lock. For multi-replica horizontal scaling, migrate `ArchonStore` to PostgreSQL + Redis.
- **Tamper-Evident Audit Chain**: Periodically call `GET /v1/audit/verify` (or `AuditLogger.verify_chain(tenant_id)`) to verify SHA-256 continuity. *Note:* Hash chaining detects out-of-band row modification/deletion, but does not prevent a privileged DB root from rewriting the entire chain from genesis—ship audit logs continuously to an append-only SIEM (Splunk, Datadog, S3 Object Lock).
- **Health Checks**: `GET /health` returns `200 {"status": "ok", "version": "2.0.0"}` (configured in `Dockerfile` `HEALTHCHECK`).
