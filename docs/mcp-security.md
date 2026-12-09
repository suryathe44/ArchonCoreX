# MCP Security Proxy (`POST /v1/mcp/tools/call`)

ArchonCoreX exposes a hardened Model Context Protocol (MCP) JSON-RPC 2.0 gateway at `POST /v1/mcp/tools/call`.

## Protocol & Security Validation

1. **Authentication & Tenancy**: Requires valid API key when `ARCHON_REQUIRE_AUTH=true`. `tenant_id` and `agent_id` are derived strictly from the credential, never from JSON-RPC `params`.
2. **Strict JSON-RPC 2.0 Validation**:
   - Rejects `jsonrpc != "2.0"` (`-32600 Invalid Request`).
   - Rejects methods other than `tools/call` (`-32601 Method not found`).
   - Rejects missing/empty `name`, non-dict `arguments` (no silent coercion to `{}`), or invalid/overlong `session_id` (`-32602 Invalid params`).
   - Logs all rejected malformed requests as `MCP_REJECTED` audit events.
3. **Full Security Pipeline Parity**: Every valid `tools/call` routes through `_run_tool_pipeline()`, enforcing default-deny, strict tool argument schemas (`extra="forbid"`), rate limits, payload size caps, lethal-trifecta taint checks, outbound DLP, human approvals, and server-side credential injection.
4. **Structured Error Mapping**: Policy/taint/DLP denials return HTTP `403` with JSON-RPC error code `-32003` and structured rule metadata (`error.data.rule_id`).

---

## Multi-Step Session Persistence & Identity Model

ArchonCoreX persists workflow session state in SQLite (WAL mode) via `WorkflowSessionManager` (`core/session_manager.py`) backed by the `sessions` table (`core/storage.py`).

### 1. Session Identity & Ownership
- Every session is keyed by `(tenant_id, session_id)`.
- On first use, the session records `owner_agent_id = auth.key_id`.
- Subsequent reads (`GET /v1/sessions/{session_id}`) and tool executions validate both `tenant_id` and `owner_agent_id`:
  - Cross-tenant requests are isolated into separate `(tenant_id, session_id)` namespaces or rejected.
  - Same-tenant requests from a different agent key are rejected with HTTP `403` (`session.ownership_mismatch`).
  - Tenant `admin` keys may inspect, override, revoke, or clean up sessions within their own tenant.

### 2. Persistent vs. Ephemeral Sessions
| Mode | Trigger | `ephemeral` flag | Reuse allowed? | Default TTL |
| :--- | :--- | :---: | :--- | :---: |
| **Persistent workflow** | Caller supplies `params.session_id` or `x-session-id` header | `false` | Yes, until expired or revoked | `3600s` (configurable via `session_ttl_seconds`) |
| **Ephemeral single-call** | Neither `params.session_id` nor `x-session-id` is supplied | `true` | **No** (`step_count >= 1` fails closed with `session.ephemeral_exhausted`) | `60s` |

- Missing session IDs receive a unique `mcp-ephem-<12-hex>` identifier.
- Ephemeral sessions cannot be hijacked or reused across callers or steps.

### 3. Monotonic Biba `LOW` Taint & Workflow Context
- Sessions start with `trust_level = "TRUSTED"` and `status = "CLEAN"`.
- When any tool configured in `taint_policy.taint_sources` (e.g. `http_get`) completes, `TaintTracker` records taint provenance (`taint_sources`, `taint_reason`, `propagation_history`) and `WorkflowSessionManager.record_step()` monotonically downgrades `trust_level` to `"LOW"`.
- Subsequent `read_file` or other clean tools never upgrade `trust_level` back to `"TRUSTED"`.
- `workflow_context` stores only sanitized metadata (`last_tool`, `last_decision`, `last_rule_id`, `tools_used`, `tainted_at_step`) — never raw secrets or tool outputs.

### 4. Lifecycle, TTL, Revocation & Restart Recovery
- **TTL Expiration**: `validate_and_touch()` checks `expires_at` inside a `BEGIN IMMEDIATE` transaction. Expired sessions fail closed with HTTP `403` (`session.expired`).
- **Cleanup**: Admins can purge expired sessions via `POST /v1/sessions/cleanup`, which returns `deleted_count` and logs a `SESSION_CLEANUP` audit event.
- **Revocation**: Admins can immediately terminate a workflow via `POST /v1/sessions/{session_id}/revoke`. Revoked sessions fail closed with HTTP `403` (`session.revoked`) and cannot be resumed.
- **Restart Recovery**: Because `step_count`, `trust_level`, `workflow_context`, `expires_at`, `revoked`, and taint provenance are persisted in SQLite, workflows and taint blocks survive process restarts.
- **Concurrency**: Session validation and step recording execute inside SQLite `BEGIN IMMEDIATE` transactions so concurrent updates serialize safely without losing `step_count` increments.

### 5. Known Limitations
- **Admin key privilege**: A tenant `admin` key can inspect/revoke any session within its own tenant and can grant manual taint overrides when `allow_manual_override: true` in policy.
- **SQLite single-node concurrency**: `BEGIN IMMEDIATE` serializes writes within one node cleanly, but multi-instance horizontal scaling requires a shared database backend (e.g., PostgreSQL) with row-level locking (`SELECT ... FOR UPDATE`).
- **Session IDs without cryptographic MAC**: Persistent `session_id` values are caller-chosen strings scoped to `(tenant_id, owner_agent_id)`. An agent key holder can create new sessions under its own identity, so API key confidentiality remains critical.
