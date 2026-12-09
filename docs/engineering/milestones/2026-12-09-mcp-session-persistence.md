# Milestone: MCP Session Persistence & Multi-Step Workflow Hardening

- **Date:** 2026-12-09
- **Branch:** `feat/mcp-session-persistence`
- **Reported Implementation Commits:**
  - `93d6999` — `feat(mcp): add persistent multi-step session management and lifecycle hardening`
  - `e121e17` — `security(mcp): make ephemeral single-use reservation atomic and bound workflow context size`
  - `0686bcc` — `docs(validation): prepare Sprint 1 external validation package for Christian Lamas`
- **Status:** Implemented, internally regression-tested, and independently read-only validated (3 minor residual hardening findings remain **open** for a future sprint; Sprint 2 has not started).

> **Scope & Claims Notice:** This document records architectural changes and observed/reported validation evidence. It does not claim that ArchonCoreX is production-certified, penetration-tested, or completely secure.

---

## 1. MCP Persistent Session Architecture

Previously, `POST /v1/mcp/tools/call` (`server.py`) only checked taint state per `session_id` and generated unattributed `mcp-ephem-*` IDs without single-use enforcement, ownership binding, TTL expiration, revocation, or workflow step context.

Sprint 1 introduced `WorkflowSessionManager` (`core/session_manager.py`), backed by the existing SQLite WAL `sessions` table (`core/storage.py`):

- **Schema Extensions (`core/storage.py`):** Added `owner_agent_id`, `ephemeral`, `trust_level`, `step_count`, `workflow_context`, `expires_at`, `revoked`, `revoked_at`, `revoked_by`, and `revoke_reason` to `sessions` (with idempotent `_ensure_column` migrations for existing databases).
- **Pipeline Integration (`server.py`):** `_run_tool_pipeline()` calls `session_manager.validate_and_touch()` before policy/tool execution and `session_manager.record_step()` on completion (including `200`, `SHADOW`, `DENY`, and `REQUIRE_APPROVAL` outcomes).
- **MCP Metadata (`POST /v1/mcp/tools/call`):** Responses include `result.archon.ephemeral`, `step_count`, `trust_level`, and `workflow_context`.

---

## 2. Tenant and Agent Ownership

- Every session is keyed by `(tenant_id, session_id)` where `tenant_id` is derived strictly from the authenticated API key (`AuthContext`), never from untrusted request arguments or headers.
- On session creation, `owner_agent_id` is bound to `auth.key_id`.
- Subsequent `validate_and_touch()` and `GET /v1/sessions/{session_id}` calls reject same-tenant requests from a different agent key with HTTP `403` (`session.ownership_mismatch`).
- Tenant `admin` keys (`role == "admin"`) are permitted to inspect, revoke, clean up, and (when enabled by policy) override taint on sessions within their own tenant; these actions emit structured audit events.

---

## 3. Workflow Context Persistence & Integrity

- `WorkflowSessionManager.record_step()` persists sanitized workflow metadata (`tools_used`, `last_tool`, `last_decision`, `last_rule_id`, `last_step_at`, `steps`, `provenance`) in `sessions.workflow_context`.
- **Bounds:** `tools_used` is capped to the last 50 entries, `steps` and `provenance` to the last 25 entries, `provenance_source` to 256 characters, and total serialized JSON to 32 KiB (`32768` UTF-8 bytes) with automatic trimming if exceeded.
- **Non-bypass invariant:** `workflow_context` is observational/stateful metadata only and is never used by `PolicyEngine`, `TaintTracker`, `DLP`, or `ApprovalManager` to bypass security gates.

---

## 4. Taint Provenance Across Calls and Restarts

- Sessions initialize with `trust_level = "TRUSTED"` and `status = "CLEAN"`.
- When any tool listed in `taint_policy.taint_sources` (such as `http_get`) executes, `TaintTracker` persists `taint_sources`, `taint_reason`, and `propagation_history` in SQLite, and `record_step()` applies a monotonic Biba integrity downgrade (`TRUSTED -> LOW`).
- Subsequent clean tool calls (e.g., `read_file`) never restore `trust_level` back to `TRUSTED`, and reloading the FastAPI application (`create_app()`) against the same SQLite WAL database preserves `TAINTED`, `LOW`, and `workflow_context.provenance`.

---

## 5. Session Expiry, Revocation, and Cleanup

- **TTL Expiration:** `default_ttl_seconds = 3600` (sliding refresh on valid persistent activity) and `ephemeral_ttl_seconds = 60`. Expired sessions fail closed with HTTP `403` (`session.expired`).
- **Revocation (`POST /v1/sessions/{session_id}/revoke`):** Admin-only endpoint setting `revoked = 1`, `revoked_at`, `revoked_by`, and `revoke_reason`, plus logging `SESSION_REVOKED`. Subsequent calls fail closed with HTTP `403` (`session.revoked`).
- **Cleanup (`POST /v1/sessions/cleanup`):** Admin-only endpoint atomically deleting rows where `expires_at IS NOT NULL AND expires_at <= now` and logging `SESSION_CLEANUP`. Active sessions with future `expires_at` are untouched.

---

## 6. Atomic Ephemeral Single-Use Enforcement & Concurrency Protections

- Unattributed MCP calls (missing `params.session_id` and `x-session-id`) receive a generated `mcp-ephem-<12-hex>` ID with `ephemeral = True`.
- **Atomic Reservation (`e121e17`):** `validate_and_touch()` inserts new ephemeral sessions with `ephemeral = 1, step_count = 1` inside `self.store._lock` + SQLite `BEGIN IMMEDIATE`. Any concurrent or subsequent request targeting that ephemeral ID sees `step_count >= 1` and fails closed with `403 session.ephemeral_exhausted`.
- **Reserved Prefix:** Attempting to initialize a persistent session (`ephemeral = False`) with an `mcp-ephem-*` ID fails closed with `403 session.ephemeral_prefix_reserved`.
- **Persistent Concurrency:** `record_step()` reads the latest committed row and updates `step_count` and `workflow_context` inside `self.store._lock` + `BEGIN IMMEDIATE`.

---

## 7. Test Coverage and Reported Results

- **Internal Regression Suite (observed prior to this documentation-only pass):**
  - Command: `.\.venv\Scripts\python.exe -m pytest -v --basetemp=.pytest_tmp`
  - Result: **`43 passed, 0 failed, 0 skipped`** (`1` Starlette/httpx deprecation warning), covering `test_security.py`, `test_saas.py`, `test_security_v2.py`, `test_local_ai.py`, `test_security_lab_v21.py`, and 14 tests in `tests/test_mcp_session_persistence.py` (including 8-thread `Barrier(8)` ephemeral race and 6-thread concurrent revocation).
- **Independent Read-Only External Validation (reported by Christian Lamas Leigh on 2026-12-09; not independently reproduced by this documentation task):**
  - Reported **`43/43` baseline tests passing** in an isolated environment, `aegis-mcp-hardening-audit` static AST scan, and **3/3 dynamic boundary vectors passing**. See [christian-lamas-leigh-2026-12-09.md](../external-reviews/christian-lamas-leigh-2026-12-09.md).

---

## 8. Known Limitations

1. **SQLite Single-Node Limitation:** `self.store._lock` + SQLite `BEGIN IMMEDIATE` serializes writes within a single process/node. Multi-instance horizontal deployment requires a shared database backend (e.g., PostgreSQL with row-level locking).
2. **In-Flight Revocation Limitation:** Revocation is checked atomically in `validate_and_touch()` at request entry. An external HTTP or tool call already in flight when an admin calls `/revoke` will complete its current execution; all subsequent requests on that session fail closed.
3. **Open Residual Hardening Items:** Three minor residual items identified in Christian Lamas Leigh's report (cross-lock consistency between `TaintTracker` and `WorkflowSessionManager`, raw exception sanitization in 5 HTTP handlers, and offline mocking for `test_7`/`test_9` in `test_mcp_session_persistence.py`) remain open.
