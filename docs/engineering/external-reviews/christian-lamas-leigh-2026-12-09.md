# External Security Validation Report — Christian Lamas Leigh (2026-12-09)

- **Reviewer:** Christian Lamas Leigh
- **Review Type:** Independent, read-only external technical validation
- **Date:** 2026-12-09
- **Target Branch:** `feat/mcp-session-persistence`
- **Reported Baseline:** `43/43` pytest baseline tests passing in an isolated environment, `aegis-mcp-hardening-audit` static AST scan, and 3 dynamic boundary vectors.

> **Attribution & Verification Notice:** All test outcomes, static AST scan counts, and residual findings recorded below are **reported directly from Christian Lamas Leigh's independent validation report** on `feat/mcp-session-persistence`. They were **not independently reproduced** during this documentation-only task. ArchonCoreX is not claimed to be production-certified, penetration-tested, or fully secure.

---

## 1. Reported Validation Scope & Baseline

- **Branch validated:** `feat/mcp-session-persistence`
- **Baseline test suite:** `43/43` tests reported passing in an isolated environment.
- **Static analysis (`aegis-mcp-hardening-audit` AST scan):** Reported **0 findings** in `core/approvals.py`.

---

## 2. Reported Dynamic Boundary Vector Matrix (PASS)

### Vector 1 — Cross-Tool Monotonic Taint Ratchet & Restart Persistence: **PASS**
- `http_get` sets `TAINTED` / `LOW`.
- Subsequent `read_file` preserves the `TAINTED` / `LOW` state (monotonic Biba ratchet).
- Reloading `create_app()` against the same SQLite WAL database retains `TAINTED`, `LOW`, and original `workflow_context.provenance` across restarts.
- Outbound `send_email` is blocked with `403 DENY` (`taint.blocked.send_email`).

### Vector 2 — MCP Session/Tenant Isolation & Ephemeral Single-Use Race: **PASS**
- **Argument spoofing:** `read_file` rejects injected `tenant_id`/`session_id` keys via `extra="forbid"` (`403 read_file.invalid_schema`), and `http_post` payloads remain strictly scoped to the API-key-derived tenant (`tenant_beta` returns `404`).
- **Cross-agent & revocation:** Same-tenant `alpha_agent_2` access to `sess_alpha_01` fails closed with `403` (`session.ownership_mismatch`), and `/v1/sessions/{id}/revoke` immediately rejects subsequent calls (`403 session.revoked`).
- **Concurrency:** Parallel tainted vs. clean sessions showed zero taint bleed. An 8-thread `Barrier(8)` race on `validate_and_touch(..., ephemeral=True)` yielded strictly **1 `session.created`** and **7 `session.ephemeral_exhausted`** (and `ephemeral=False` on `mcp-ephem-*` is rejected with `session.ephemeral_prefix_reserved`).

### Vector 3 — Strict Approval Payload Binding & Single-Use Consumption: **PASS**
- `core/approvals.py` reported **0 findings** under `aegis-mcp-hardening-audit` (`hmac.compare_digest` + `allow_nan=False`).
- Mutated `beneficiary_id`, extra keys, and `int` vs. `str` coercion all fail closed without consuming the approval token.
- Reordered canonical keys succeed and transition atomically to `CONSUMED`.
- A 2-thread `Barrier(2)` race allows strictly **1** execution.

---

## 3. Three Residual Hardening Findings (OPEN — Not Implemented Yet)

The following three minor residual hardening items were reported by Christian Lamas Leigh and remain **open** (Sprint 2 has not started):

1. **Shared Database Locking Consistency (`OPEN`)**
   - **Location:** `core/taint_tracker.py:134` vs. `core/session_manager.py:70`
   - **Reported Finding:** `WorkflowSessionManager` wraps `BEGIN IMMEDIATE` under `self.store._lock`, whereas `TaintTracker._save` / `_load_or_create` uses `taint_tracker._lock` without `BEGIN IMMEDIATE` or `self.store._lock`. Unifying both classes under `self.store._lock` + `BEGIN IMMEDIATE` would eliminate cross-lock contention if taint updates and session lifecycle writes race concurrently.

2. **Raw Exception Sanitization (`OPEN`)**
   - **Location:** `server.py:1378, 1488, 1891, 1914-1950`
   - **Reported Finding:** Static AST flagged 7 remaining `HIGH` findings where raw exception messages (`exc`) are returned in HTTP responses (`simulate_policy`, `update_policy`, `list_local_ai_models`, `local_ai_chat`, `openai_compatible_chat`). Returning static error codes to clients while keeping full exception details in server logs would clear those findings.

3. **Air-Gapped CI Determinism (`OPEN`)**
   - **Location:** `tests/test_mcp_session_persistence.py` (`test_7`, `test_9`)
   - **Reported Finding:** Both tests invoke live `https://api.github.com/zen` via `http_get`; mocking that transport would keep the test suite green in offline/air-gapped CI runners.
