# Tenant Isolation Design

## Identity Derivation
- Every API request resolves an `AuthContext(tenant_id, role, key_id, ...)` via `AuthManager.authenticate()` (`core/auth.py`).
- `POST /v1/tool/execute` and `POST /v1/mcp/tools/call` accept no `tenant_id` field from the caller; `tenant_id` is always taken from `auth.tenant_id`.
- When `ARCHON_REQUIRE_AUTH=true` (production default in Docker and `.env.example`), unauthenticated requests return `401 Unauthorized`, and `POST /v1/tenants` requires either `X-Bootstrap-Token` or an authenticated `admin` key.

## Storage-Level Isolation
Every multi-tenant table in `core/storage.py` enforces `tenant_id` scoping:
- `api_keys`: `WHERE tenant_id = ? AND key_id = ?`
- `tenant_policies` & `policy_versions`: keyed by `tenant_id`
- `policy_decisions`: filtered by `tenant_id`
- `sessions`: composite primary key `PRIMARY KEY (tenant_id, session_id)` so identical `session_id` values across Tenant A and Tenant B never collide or leak taint
- `approvals`: `WHERE tenant_id = ? AND approval_id = ?` on decide and consume
- `vault_secrets`: `UNIQUE (tenant_id, tool_name, scope, header_name)` and `WHERE tenant_id = ?`
- `audit_logs`: separate SHA-256 hash chain per `tenant_id`

## Role Boundaries
- `agent` keys are blocked (`403 Forbidden`) from reading `/v1/audit`, `/v1/audit/verify`, `/v1/decisions`, `/v1/policy`, `/v1/approvals`, `/v1/vault/*`, `/v1/keys`, and `/v1/sessions/*/override`.
- `admin` keys are scoped strictly to their own `tenant_id`.
