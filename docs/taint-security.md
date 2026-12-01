# Advanced Taint Tracking (`core/taint_tracker.py`)

## Purpose
ArchonCoreX breaks the **lethal trifecta** (sensitive local access + untrusted external ingestion + external outbound exfiltration) deterministically outside the LLM.

## Tracked Provenance
Per `(tenant_id, session_id)` persisted in SQLite (`sessions` table):
- `status`: `CLEAN`, `TAINTED`, or `OVERRIDDEN`
- `taint_reason`: human-readable cause of taint
- `taint_sources`: append-only list of `{timestamp, tool_name, detail, reason, agent_id}`
- `propagation_history`: state transitions (`CLEAN -> TAINTED`, `TAINTED -> OVERRIDDEN`, `OVERRIDDEN -> TAINTED`)
- `blocked_actions`: outbound attempts blocked while tainted
- `override_history`: explicit admin `GRANT_OVERRIDE` / `REVOKE_OVERRIDE` audit entries including `actor` and `admin_key_id`

## Security Invariants
- **Persistence**: Taint state survives process restarts and new `create_app()` instances.
- **Tenant Isolation**: Primary key `(tenant_id, session_id)` prevents cross-tenant taint leakage.
- **Re-Tainting**: Ingesting new untrusted external content revokes any prior `manual_override` and transitions the session back to `TAINTED`.
- **Approval Non-Bypass**: Consuming a `REQUIRE_APPROVAL` token does not clear taint.
- **Explicit Admin Override**: Only authenticated `admin` keys can call `POST /v1/sessions/{session_id}/override`, and every override is logged both in `sessions.override_history` and the hash-chained `audit_logs`.
