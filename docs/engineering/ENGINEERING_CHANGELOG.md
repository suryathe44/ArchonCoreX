# ArchonCoreX Engineering Changelog

Chronological engineering milestone log for **ArchonCoreX**. Earlier baseline entries reflect observed Git commit references without invented dates or unverified claims.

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
