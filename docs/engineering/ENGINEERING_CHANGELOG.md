# ArchonCoreX Engineering Changelog

Chronological engineering milestone log for **ArchonCoreX**. Earlier baseline entries reflect observed Git commit references without invented dates or unverified claims.

---

## 2026-12-12 — SQLite Handle Closure Fix & ArchonCoreX + Aegis Lease PoC

- **Changes:**
  - **Deterministic SQLite Handle Closure (`core/storage.py`):** Wrapped `ArchonStore.connect()` in `@contextlib.contextmanager` (`with conn: yield conn` inside `try ... finally: conn.close()`), resolving the `WinError 32` teardown leak caught during Christian Lamas Leigh's 16-thread stress probe.
  - **16-Thread Teardown Regression (`tests/test_archon_boundaries.py`):** Added `test_vector_4b_16thread_burst_closes_sqlite_handles_on_teardown` using `threading.Barrier(16)` + immediate `db_path.unlink()`.
  - **Aegis PoC Lease Contract (`core/aegis_lease.py`, `tests/test_aegis_lease_poc.py`):** Added `AegisDecisionEnvelope`, `AegisExecutionReceipt`, `compute_jcs_args_sha256`, and `AegisLeaseClient` (`POST /v1/leases/mint` + fail-closed taint check + `workflow_context` receipt attachment).
  - **External Review Record:** Added [christian-lamas-leigh-2026-12-10-sprint2.md](external-reviews/christian-lamas-leigh-2026-12-10-sprint2.md) and updated [VALIDATION_REGISTER.md](VALIDATION_REGISTER.md).

---

## 2026-12-10 — Sprint 2: Residual Hardening & Boundary Vector Suite (`feat/sprint2-hardening`)

- **Changes:**
  - **Shared DB Locking (`core/taint_tracker.py`):** Unified `TaintTracker._lock` to `store._lock` when backed by `ArchonStore`, and wrapped `_load_or_create` and `_save` in `BEGIN IMMEDIATE` transactions under `self._store._lock` to match `WorkflowSessionManager`.
  - **HTTP Exception Sanitization (`server.py`):** Replaced raw `exc` details with static client error messages while logging full exceptions via `_logger.warning(...)` in `simulate_policy`, `update_policy`, `list_local_ai_models`, `local_ai_chat`, and `openai_compatible_chat`.
  - **Air-Gapped CI Determinism (`tests/test_mcp_session_persistence.py`):** Stubbed `server._execute_live_http` via `monkeypatch` in `test_7` and `test_9` for offline determinism.
  - **Standalone Boundary Suite (`tests/test_archon_boundaries.py`):** Added 7 reproducible tests covering Christian Lamas Leigh's Vector 1, Vector 2A/2B/2C, Vector 3A/3B/3C, and Sprint 2 hardening (`Vector 4`).
- **Validation Summary:**
  - Internal regression suite: `50 passed, 0 failed, 0 skipped` (pending external Sprint 2 re-validation).

---

## 2026-12-09 — Sprint 1: MCP Session Persistence & External Peer Validation (`feat/mcp-session-persistence`)

- **Milestone Record:** [2026-12-09-mcp-session-persistence.md](milestones/2026-12-09-mcp-session-persistence.md)
- **External Review Record:** [christian-lamas-leigh-2026-12-09.md](external-reviews/christian-lamas-leigh-2026-12-09.md)
- **Commits:**
  - `93d6999`: Added `WorkflowSessionManager` (`core/session_manager.py`), extended `sessions` schema (`core/storage.py`), wired session lifecycle validation/recording and `/v1/sessions/*` management endpoints into `server.py`, added 12 regression tests (`tests/test_mcp_session_persistence.py`), and updated `docs/mcp-security.md`.
  - `e121e17`: Fixed ephemeral single-use TOCTOU race by reserving `ephemeral=1, step_count=1` atomically in `validate_and_touch()` inside `BEGIN IMMEDIATE`; added 32 KiB serialized `workflow_context` size cap and 256-char `provenance_source` cap; added `test_13_ephemeral_single_use_race_is_atomic` and `test_14_concurrent_revocation_blocks_subsequent_calls`.
  - `0686bcc`: Prepared reproducible Sprint 1 external validation package (`docs/EXTERNAL_VALIDATION_PACKAGE.md`) and updated `README.md` and `docs/EXTERNAL_SECURITY_REVIEWS.md`.
- **Validation Summary:**
  - Internal regression suite: `43 passed, 0 failed, 0 skipped`.
  - Independent read-only review (Christian Lamas Leigh, reported 2026-12-09): `43/43` baseline tests passing, 3/3 dynamic boundary vectors passing, 0 AST findings in `core/approvals.py`, and 3 minor residual hardening findings logged as **open** for future work.

---

## Earlier Recorded Baseline Commits (Observed in Git History)

- `d628db8` (`main`): Added `docs/EXTERNAL_SECURITY_REVIEWS.md` tracking December 2026 community technical review findings and remediations.
- `66c03ca` (`main`): ArchonCoreX V2.1 — policy simulator, explainable traces, and taint/MCP/approval canonicalization hardening.
- `0a54548` (`main`): Initial repository upload.
