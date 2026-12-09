# External Security Reviews & Remediation Tracking

## Purpose
This document provides a transparent, evidence-based record of external technical reviews, community security feedback, identified boundary issues, implemented remediations, automated regression tests, and independent re-validation status for **ArchonCoreX**.

Internal regression tests verify that fixes behave as intended under synthetic test cases; however, an issue is only marked **Independently Re-Validated** once the original reviewer or an independent third party confirms the remediation.

---

## Review Entry: December 2026

- **Reviewer:** Christian Lamas
- **Review Type:** Read-only community technical review
- **Project Version:** ArchonCoreX V2.1
- **Remediation Commit:** `66c03ca` (`main`)
- **Automated Regression Suite:** `29 passed, 0 failed, 0 skipped` (`pytest`)
- **Independent Re-Validation Status:** Pending external re-validation

### Finding 1 — Policy-Driven Taint Propagation
- **Component:** `server.py` (`_run_tool_pipeline`)
- **Original Concern:** Taint propagation via `taint_tracker.mark_tainted(...)` was gated strictly on `req.tool_name == "http_get"`, allowing other tools configured in `engine.policy.taint_policy.taint_sources` (such as `read_file` or `http_post`) to execute without marking the session `TAINTED`.
- **Implemented Remediation:** Generalized `_run_tool_pipeline` to evaluate `req.tool_name in set(engine.policy.taint_policy.taint_sources)` alongside `http_get.taint_on_call` / `http_post.taint_on_call`, preserving `trusted_domains` checks for HTTP tools and extracting resource provenance (`path`, `command`, `to`, or `tool_name`) for non-HTTP taint sources.
- **Regression Evidence:** `tests/test_security_lab_v21.py::test_peer_review_seam_fixes_taint_mcp_and_approval_canonicalization` verifies that adding `"read_file"` to `taint_policy.taint_sources` marks the session `TAINTED` and blocks subsequent outbound `http_post` (`taint.blocked.http_post`).
- **Status:** Remediated & internally verified (pending external re-validation).

### Finding 2 — MCP Session Isolation & Shadow Mode Error Signaling
- **Component:** `server.py` (`mcp_tools_call`)
- **Original Concern:** When `rpc.params.get("session_id")` and the `x-session-id` header were omitted, `mcp_tools_call` fell back to a shared `"mcp-default"` session ID, mixing taint state across unattributed callers. Additionally, blocked calls simulated under `PolicyMode.SHADOW` returned `"isError": False`.
- **Implemented Remediation:** Unattributed MCP requests now receive a unique ephemeral session ID (`mcp-ephem-<12-hex>`) so taint state never bleeds across unattributed callers, while explicitly provided malformed `session_id` values still fail closed with JSON-RPC `-32602`. Shadow-mode simulated blocks now return `"isError": true` and `"simulated": true`.
- **Regression Evidence:** `tests/test_security_lab_v21.py::test_peer_review_seam_fixes_taint_mcp_and_approval_canonicalization` verifies distinct `mcp-ephem-*` session IDs across unattributed calls and `"isError": True` under shadow-mode simulation.
- **Status:** Remediated & internally verified (pending external re-validation).

### Finding 3 — Approval Payload Canonicalization & Digest Comparison
- **Component:** `core/approvals.py` (`compute_payload_hash`, `ApprovalManager.verify_and_consume`)
- **Original Concern:** `compute_payload_hash` serialized payloads using `default=str` without `allow_nan=False`, silently coercing non-JSON types and accepting `NaN`/`Infinity` instead of rejecting non-canonical inputs. Furthermore, `verify_and_consume` compared hashes using `!=` rather than constant-time `hmac.compare_digest()`.
- **Implemented Remediation:** Removed `default=str` and enabled `allow_nan=False` in `compute_payload_hash` so `NaN`, `Infinity`, and non-JSON-serializable types raise `ValueError`/`TypeError` deterministically (handled fail-closed in `verify_and_consume`). Replaced `!=` with `hmac.compare_digest(str(row["payload_hash"]), expected_hash)`.
- **Regression Evidence:** `tests/test_security_lab_v21.py::test_peer_review_seam_fixes_taint_mcp_and_approval_canonicalization` verifies `ValueError` on `float("nan")` and `TypeError` on non-JSON objects in `compute_payload_hash`, alongside `tests/test_security_v2.py` approval lifecycle & concurrency tests.
- **Status:** Remediated & internally verified (pending external re-validation).

---

## Sprint 1 Follow-Up: MCP Session Persistence & Ephemeral Isolation (`feat/mcp-session-persistence`)

- **Branch:** `feat/mcp-session-persistence` (commits `93d6999`, `e121e17`)
- **Validation Package:** [External Validation Package](EXTERNAL_VALIDATION_PACKAGE.md)
- **Independent Re-Validation Status:** Pending external validation by Christian Lamas

### Implemented Enhancements (Internally Verified via Synthetic Tests)
1. **Persistent Multi-Step MCP Workflow Context (`core/session_manager.py`, `core/storage.py`)**:
   - Extended `sessions` with `owner_agent_id`, `ephemeral`, `trust_level`, `step_count`, `workflow_context`, `expires_at`, `revoked`, `revoked_at`, `revoked_by`, `revoke_reason`.
   - Enforces monotonic Biba `LOW` integrity (`TRUSTED -> LOW`), sanitized `workflow_context` (capped at 32 KiB, `provenance_source` capped at 256 chars), and sliding TTL persistence across restarts.
2. **Atomic Ephemeral Single-Use Reservation (`core/session_manager.py`)**:
   - Unattributed MCP calls (`mcp-ephem-*`) are inserted atomically with `ephemeral=1, step_count=1` inside `BEGIN IMMEDIATE` so concurrent requests targeting the same ephemeral ID cannot pass `validate_and_touch()` twice (`session.ephemeral_exhausted`).
3. **Tenant & Owner-Agent Isolation + Lifecycle Controls (`server.py`)**:
   - Non-admin callers cannot access or hijack another agent's `session_id` (`403 session.ownership_mismatch`).
   - Added `GET /v1/sessions/{session_id}`, `POST /v1/sessions/{session_id}/revoke`, and `POST /v1/sessions/cleanup`.
