# External Security Validation Report — Christian Lamas Leigh (Sprint 2, 2026-12-10)

- **Reviewer:** Christian Lamas Leigh
- **Review Type:** Independent, read-only external technical validation (Sprint 2)
- **Date:** 2026-12-10
- **Target Branch:** `feat/sprint2-hardening` (`897d0af`)
- **Reported Baseline:** `50/50` pytest tests passing in an air-gapped stripped environment (`127.0.0.1:0` proxy), `aegis-mcp-hardening-audit` static AST scan, and 16-thread `Barrier(16)` stress probe.

> **Attribution & Verification Notice:** The Sprint 2 outcomes below are **reported directly from Christian Lamas Leigh's independent read-only validation pass** on `feat/sprint2-hardening`. Following his report, `ArchonStore.connect()` was also updated to deterministically close SQLite connections (`@contextlib.contextmanager`), and the `AegisLeaseClient` PoC adapter (`core/aegis_lease.py`) was prototyped.

---

## 1. Reported Sprint 2 Verification Summary (RESOLVED)

1. **Unified DB Locking (`core/storage.py:31`, `core/taint_tracker.py:71,80,136`) — RESOLVED:**
   - `TaintTracker` aliases `store._lock` (`RLock`) and wraps `_load_or_create` and `_save` in `BEGIN IMMEDIATE`, matching `WorkflowSessionManager` with zero lock-order inversion.
   - Reported 16-thread `Barrier(16)` stress probe hammering concurrent `TaintTracker` writes alongside `validate_and_touch`, `record_step`, and `revoke_session` on SQLite WAL completed with **0 `database is locked` errors**, **0 deadlocks**, and **16/16 immediate post-revocation rejections**.
2. **Error Sanitization (`server.py:1378-1962`) — RESOLVED:**
   - All 7 prior `HIGH (SECRET_OR_ERROR_LEAKAGE)` AST findings cleared; client HTTP responses return static messages while `_logger.warning(...)` retains full diagnostic details server-side.
   - Static AST scan reduced from 10 findings to 3 expected contextual `DELETE` checks (`cleanup_expired_sessions` and unexposed `reset_session`).
3. **Air-Gapped Regression Suite (`50/50` passing) — RESOLVED:**
   - Executed `pytest -v` in a stripped environment with outbound proxies pointed to `127.0.0.1:0`; all 50 tests (including `tests/test_archon_boundaries.py` and `tests/test_mcp_session_persistence.py`) passed deterministically offline.

---

## 2. New Catch Identified During 16-Thread Stress Probe (Fixed Post-Report)

- **Finding (`core/storage.py:34-40`):** `ArchonStore.connect()` returned a raw `sqlite3.Connection`. In Python's `sqlite3`, `Connection.__exit__` commits/rolls back the transaction but does **not** close the connection, leaving file descriptors open until GC runs (which surfaced a `WinError 32` file-lock on Windows teardown immediately after the 16-thread burst).
- **Post-Report Remediation:** Wrapped `ArchonStore.connect()` in `@contextlib.contextmanager` with `with conn: yield conn` inside `try ... finally: conn.close()`, and added `test_vector_4b_16thread_burst_closes_sqlite_handles_on_teardown` in `tests/test_archon_boundaries.py`.

---

## 3. Proposed ArchonCoreX + Aegis PoC Decision / Lease Contract

- **ArchonCoreX → Aegis (`POST /v1/leases/mint`):** Sends `AegisDecisionEnvelope` (`tenant_id`, `agent_id`, `session_id`, `taint_watermark`, `trust_level`, `tool_name`, canonical `args_sha256`, optional `approval_id`/`approval_consumed_at`, `ttl_seconds`).
- **Aegis Action Firewall:** Verifies invariants and mints a single-use Ed25519 execution lease token bound to `(tenant_id, session_id, tool_name, args_sha256)`.
- **Receipt Attachment:** Aegis burns the lease once and emits `AegisExecutionReceipt` (`lease_id`, `args_sha256`, `outcome`, `timestamp`), which ArchonCoreX attaches to `workflow_context`.
- **Prototype Implementation:** `core/aegis_lease.py` (`AegisLeaseClient`) + `tests/test_aegis_lease_poc.py`.
