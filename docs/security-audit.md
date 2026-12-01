# ArchonCoreX Security Audit Report (Baseline V1 -> Hardened V2)

**Audit Scope:** Full static and behavioral security review of `server.py`, `core/auth.py`, `core/storage.py`, `core/policy_engine.py`, `core/taint_tracker.py`, `core/approvals.py`, `core/dlp.py`, `core/vault.py`, `core/audit_logger.py`, `core/dashboard.py`, `sdk/client.py`, `examples/demo_agent.py`, `Dockerfile`, `docker-compose.yml`, and `tests/`.

---

## Findings Summary

| ID | Severity | Component | Title | Status |
|---|---|---|---|---|
| ARCHON-001 | Critical | `server.py` | Shadow mode executes denied/SSRF/dangerous tool calls and returns 200 | Fixed in V2 |
| ARCHON-002 | Critical | `server.py`, `core/auth.py`, `core/storage.py` | Unauthenticated `POST /v1/tenants`, dev-admin fallback by default, no key expiration, agent keys can read audit/policy/approvals | Fixed in V2 |
| ARCHON-003 | High | `server.py`, `core/policy_engine.py` | DNS-rebinding TOCTOU in `_execute_live_http`, unpinned `httpx` connection, IPv4-mapped IPv6 edge case, unbounded response buffering | Fixed in V2 |
| ARCHON-004 | High | `core/approvals.py`, `server.py` | Non-atomic approval consumption race (TOCTOU), missing expiration, missing agent binding, caller-spoofable `actor` | Fixed in V2 |
| ARCHON-005 | High | `core/vault.py`, `server.py` | Hardcoded fallback master key, no key rotation/revocation, 500 crash on secret-leak check | Fixed in V2 |
| ARCHON-006 | High | `core/audit_logger.py`, `core/storage.py` | No SHA-256 tamper-evident hash chain, missing auth/approval/taint/DLP/key-revocation events, DLP findings not redacted in logs | Fixed in V2 |
| ARCHON-007 | Medium | `core/policy_engine.py` | Missing per-agent policies, per-session overrides/caps, strict tool argument schemas, payload size limits, and policy versioning | Fixed in V2 |
| ARCHON-008 | Medium | `server.py` | MCP JSON-RPC 2.0 validation gaps (`jsonrpc` version, malformed `arguments` coercion, unlogged malformed requests) | Fixed in V2 |
| ARCHON-009 | Medium | `core/taint_tracker.py` | Missing taint reason/propagation history, blocked-action tracking, and structured override audit history | Fixed in V2 |
| ARCHON-010 | Medium | `Dockerfile`, `docker-compose.yml` | Container runs as root, weak default secrets, `ARCHON_REQUIRE_AUTH=false` default | Fixed in V2 |

---

## Detailed Findings

### ARCHON-001 — Shadow Mode Executes Denied Tool Calls
- **Severity:** Critical
- **Affected Component:** `server.py` (`_run_tool_pipeline`, lines 419–456)
- **Description:** When `policy.mode == PolicyMode.SHADOW`, any request returning `DENY` or `REQUIRE_APPROVAL` (including SSRF, path traversal, shell injection, DLP leaks, or tainted exfiltration) still calls `_execute_sandboxed_tool(...)` and returns HTTP `200` with `"status": "executed_shadow"`. If `live_execution` is enabled on HTTP tools, shadow mode would actually dispatch forbidden outbound SSRF/exfiltration requests.
- **Reproduction (Safe Test Case):** Set `mode: shadow` via `PUT /v1/policy` and POST `http_get` targeting `http://169.254.169.254/latest/meta-data/`. Observed: HTTP `200` with `"status": "executed_shadow"` and tool execution result returned.
- **Recommended Fix:** Never execute denied, tainted, DLP-flagged, or unapproved sensitive actions in shadow mode. Evaluate deterministically, record an immutable simulated decision (`SHADOW_WOULD_DENY` / `SHADOW_WOULD_REQUIRE_APPROVAL`) with `policy_version`, `simulated: true`, and `enforced_decision`, and block execution with structured simulation metadata (or non-executing dry-run response).
- **Verification Result:** Verified fixed in `tests/test_security_v2.py::test_shadow_mode_safety_never_executes_sensitive_actions`.

---

### ARCHON-002 — Weak Default Auth, Unauthenticated Tenant Signup, and Over-Permissive Agent Key Read Access
- **Severity:** Critical
- **Affected Component:** `server.py` (lines 307–313, 700–768, 839–852), `core/auth.py` (lines 74–113), `core/storage.py` (lines 54–64)
- **Description:**
  1. `ARCHON_REQUIRE_AUTH` defaults to `"false"` (`server.py` L310); unauthenticated requests receive `tenant_id="default", role="admin"` (`core/auth.py` L88–L94).
  2. `POST /v1/tenants` (`server.py` L839) is unauthenticated even when `require_auth=True`, allowing arbitrary workspace/enterprise-plan creation.
  3. `GET /v1/audit`, `GET /v1/policy`, and `GET /v1/approvals` only call `auth_manager.authenticate(request)` without `required_role="admin"`, allowing an untrusted AI agent key to inspect audit logs, security policies, and pending approvals.
  4. `api_keys` table has no `expires_at` column or expiration validation.
- **Reproduction (Safe Test Case):** With `require_auth=True`, authenticate using an `agent` key and call `GET /v1/audit` or `GET /v1/policy`; both succeed with `200`. Call `POST /v1/tenants` without any credentials; succeeds with `201`.
- **Recommended Fix:** Default to fail-closed authentication in production/strict mode (`require_auth=True` default in Docker/.env), require `X-Bootstrap-Token` or admin key for `POST /v1/tenants` when auth is enabled, require `admin` role on `/v1/audit`, `/v1/policy`, `/v1/approvals`, `/v1/vault/*`, `/v1/keys/*`, and `/v1/sessions/*/override`, and enforce `expires_at` on API keys.
- **Verification Result:** Verified fixed in `tests/test_security_v2.py` (cross-tenant access, unauthorized admin access, expired API keys, revoked API keys).

---

### ARCHON-003 — DNS-Rebinding TOCTOU and Unbounded Streaming in Live HTTP Connector
- **Severity:** High
- **Affected Component:** `server.py` (`_execute_live_http`, lines 120–157), `core/policy_engine.py` (`_is_non_public_ip`, `validate_public_dns`, lines 225–249)
- **Description:**
  1. `_execute_live_http` calls `validate_public_dns(hostname)` and then passes `url` directly to `httpx.Client.get/post`, causing `httpx` to perform a second DNS lookup (classic TOCTOU DNS-rebinding window).
  2. `_is_non_public_ip` does not explicitly unwrap IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`) via `ipv4_mapped`.
  3. `_execute_live_http` buffers `resp.text` into memory before slicing `[:4096]` without streaming byte limits.
- **Reproduction (Safe Test Case):** Mock `socket.getaddrinfo` to return a public IP (`93.184.216.34`) on the first lookup and `127.0.0.1` on the second lookup; `_execute_live_http` would connect to loopback if `httpx` re-resolves DNS.
- **Recommended Fix:** Pin the validated public IP directly on the `httpx` transport/connection (`extensions={"sni_hostname": hostname}` + `Host` header + `verify=True` over HTTPS) so `httpx` never re-resolves DNS, unwrap `ipv4_mapped` addresses in `_is_non_public_ip`, stream responses with a strict `max_response_bytes` cap, and enforce policy-configured timeouts.
- **Verification Result:** Verified fixed in `tests/test_security_v2.py` (DNS rebinding resistance, IPv6 validation, redirect restrictions, payload-size limits).

---

### ARCHON-004 — Non-Atomic Approval Consumption, Missing Expiration, and Spoofable Approver Actor
- **Severity:** High
- **Affected Component:** `core/approvals.py` (lines 13–161), `server.py` (lines 76–82, 379–417, 769–785)
- **Description:**
  1. `verify_and_consume` performs a `SELECT` followed by `UPDATE approvals SET status = 'CONSUMED' WHERE tenant_id = ? AND approval_id = ?` without `AND status = 'APPROVED'` or a serialized `BEGIN IMMEDIATE` transaction, creating a concurrent double-consumption race.
  2. Approvals never expire (`expires_at` is absent).
  3. `compute_payload_hash` does not bind `agent_id` (`key_id`), allowing another agent in the same tenant/session to use an approval.
  4. `decide_approval` accepts `actor` from the request body rather than recording the authenticated admin key identity (`auth.key_id`).
- **Reproduction (Safe Test Case):** Submit two concurrent `POST /v1/tool/execute` calls with the same `APPROVED` `approval_id`; without atomic `UPDATE ... WHERE status = 'APPROVED' AND expires_at > now`, both threads can observe `APPROVED` prior to update.
- **Recommended Fix:** Execute `BEGIN IMMEDIATE` + atomic conditional `UPDATE approvals SET status = 'CONSUMED' WHERE ... AND status = 'APPROVED'` checking `cursor.rowcount == 1`, enforce `expires_at` (transitioning expired rows to `EXPIRED`), bind `agent_id` in `payload_hash`, prevent agent keys from approving requests, and record authenticated `admin_key_id` + `actor`.
- **Verification Result:** Verified fixed in `tests/test_security_v2.py` (approval lifecycle `PENDING -> APPROVED -> CONSUMED`, `DENIED`, `EXPIRED`, replay, tampering, concurrent consumption).

---

### ARCHON-005 — Hardcoded Vault Master Key Fallback & Missing Key Rotation / Revocation
- **Severity:** High
- **Affected Component:** `core/vault.py` (lines 59–64, 147–175), `server.py` (line 583–584)
- **Description:**
  1. `CredentialVault` silently falls back to hardcoded `"archon-dev-master-key-change-in-production"` if `ARCHON_MASTER_KEY` is missing.
  2. Vault secrets lack `key_version` / rotation support (`rotate_keys`) and soft revocation (`revoked` flag) distinct from deletion.
  3. `server.py` L583 raises `RuntimeError` (unhandled 500) instead of failing closed cleanly if raw secret detection triggers.
- **Recommended Fix:** Require explicit `ARCHON_MASTER_KEY` in strict/production mode (warn/error on startup if weak/missing), add versioned key derivation (`key_version`) + `rotate_master_key()`, add `revoked` state on credentials (`POST /v1/vault/secrets/{id}/revoke`), and handle leak-guard failures cleanly with `403` + audit event without exposing secrets.
- **Verification Result:** Verified fixed in `tests/test_security_v2.py` (credential rotation, credential revocation, secret redaction).

---

### ARCHON-006 — Audit Log Missing Hash Chaining, Security Event Types, and DLP Redaction
- **Severity:** High
- **Affected Component:** `core/audit_logger.py`, `core/storage.py` (lines 117–129), `server.py`
- **Description:**
  1. `audit_logs` has no `prev_hash` / `record_hash` SHA-256 chain.
  2. Authentication failures, API key revocations, policy updates, approval decisions, and taint overrides are not logged in `audit_logs`.
  3. `sanitized_args` only masks credential key markers and vault values—not DLP-detected secrets (e.g., `AKIA...` inside `body.config`).
- **Recommended Fix:** Add `event_type`, `agent_id`, `policy_version`, `dlp_classification`, `prev_hash`, and `record_hash` to `audit_logs` with `verify_chain(tenant_id)` verification, log all security-relevant lifecycle events, and run `DlpScanner` redaction on `sanitized_args` before persisting.
- **Verification Result:** Verified fixed in `tests/test_security_v2.py` (`test_audit_chain_integrity_detects_tampering`).

---

### ARCHON-007 — Missing Per-Agent Policies, Strict Argument Schemas, Payload Caps, and Policy Versioning
- **Severity:** Medium
- **Affected Component:** `core/policy_engine.py`
- **Description:** Policy schema lacks `policy_version`, `max_payload_bytes`, `request_timeout_seconds`, per-agent overrides (`agent_policies`), per-session overrides (`session_policies`), resource-level path/domain constraints, and strict per-tool argument schema validation (extra unknown keys are silently ignored).
- **Recommended Fix:** Add strict Pydantic argument validators per tool (`extra="forbid"`), enforce `max_payload_bytes`, add `policy_version` tracking + immutable decision records, and support `agent_policies` and `session_policies`.
- **Verification Result:** Verified fixed in `tests/test_security_v2.py`.

---

### ARCHON-008 — MCP JSON-RPC Protocol Validation Gaps
- **Severity:** Medium
- **Affected Component:** `server.py` (`mcp_tools_call`, lines 641–697)
- **Description:** `mcp_tools_call` does not validate `jsonrpc == "2.0"`, coerces non-dict `arguments` into `{}` rather than rejecting malformed params (`-32602`), does not reject invalid/overlong `session_id` or unknown tools prior to validation, and does not log malformed MCP requests as audit events.
- **Recommended Fix:** Strictly validate `jsonrpc == "2.0"`, require `name` (non-empty string in allowlist) and `arguments` (`dict`), reject malformed payloads with JSON-RPC `-32602`, and log rejected MCP requests to the audit log.
- **Verification Result:** Verified fixed in `tests/test_security_v2.py`.

---

### ARCHON-009 — Taint History & Blocked-Action Audit Completeness
- **Severity:** Medium
- **Affected Component:** `core/taint_tracker.py`
- **Description:** `SessionState` records `taint_sources` and a single `manual_override` field, omitting structured `taint_reason`, `propagation_history`, `blocked_actions` history, and an append-only `override_history` list.
- **Recommended Fix:** Enrich `SessionState` and persistent storage with `taint_reason`, `propagation_history`, `blocked_actions`, and `override_history` while preserving strict tenant isolation and restart persistence.
- **Verification Result:** Verified fixed in `tests/test_security_v2.py`.

---

### ARCHON-010 — Container & Default Deployment Hardening
- **Severity:** Medium
- **Affected Component:** `Dockerfile`, `docker-compose.yml`, `.env.example`
- **Description:** `Dockerfile` runs as `root` with no `HEALTHCHECK`, and `docker-compose.yml` defaults `ARCHON_REQUIRE_AUTH=false` with writable workspace mount.
- **Recommended Fix:** Run as non-root `archon` user in `Dockerfile`, add `HEALTHCHECK`, mount `sandbox_workspace` as `:ro` in `docker-compose.yml`, default `ARCHON_REQUIRE_AUTH=true` in production templates, and document TLS, KMS, backups, and monitoring.
- **Verification Result:** Verified via Docker configuration validation and `docs/production-deployment.md`.
