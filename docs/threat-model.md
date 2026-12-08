# ArchonCoreX V2.1 Threat Model

## Scope & Assets Protected
- **Protected Assets:** Local sandbox files, customer API tokens in `CredentialVault`, internal/private network services (SSRF targets), outbound communication channels (`http_post`, `send_email`, `run_shell`), tenant policies, and audit trail integrity.
- **Untrusted Inputs:** LLM-generated tool calls, external HTTP responses, user prompts containing indirect prompt injections, and unauthenticated network requests.

## STRIDE & Agentic Threat Matrix

| Threat | Attack Vector | Deterministic Control |
|---|---|---|
| **Spoofing** | Forged `tenant_id` or `actor` in JSON payload; expired/revoked API keys | `AuthManager` derives `tenant_id`, `role`, and `key_id` solely from SHA-256 hashed API keys; checks `revoked` and `expires_at`. |
| **Tampering (Approvals)** | Modifying tool arguments, session, agent, or policy after human approval | `ApprovalManager` binds SHA-256 hash over `(tenant_id, session_id, agent_id, tool_name, arguments, policy_version)` + atomic `BEGIN IMMEDIATE` single-use consumption. |
| **Tampering (Audit)** | Direct SQLite modification/deletion of audit rows | `AuditLogger` maintains per-tenant SHA-256 `prev_hash -> record_hash` chain (`GET /v1/audit/verify`). *Limitation: privileged DB root can rewrite from genesis; ship logs to external WORM/SIEM.* |
| **Repudiation** | Missing trace of who approved/overrode or why a call was blocked | `ExplainableDecisionTrace`, `correlation_id`, `decided_by_key_id`, `override_history`, and `policy_decisions` immutable records. |
| **Information Disclosure (Exfiltration)** | Indirect prompt injection ("Lethal Trifecta"): read file -> fetch untrusted web -> POST/email data | `TaintTracker` persists `TAINTED` state across restarts; blocks outbound tools even if an approval exists; `DlpScanner` classifies (`PUBLIC`..`SECRET`) & redacts logs; `CredentialVault` never returns raw secrets. |
| **Elevation of Privilege** | Agent key calling admin endpoints (`/v1/policy`, `/v1/approvals/*/decide`, `/v1/vault/*`, `/v1/keys`) | Strict RBAC (`required_role="admin"`) returns `403`; agents cannot self-approve or override taint. |
| **SSRF / DNS Rebinding** | Raw/obfuscated IPs, IPv6 loopback/mapped `::ffff:127.0.0.1`, 302 redirects, TTL=0 DNS rebinding | `PolicyEngine` + `_execute_live_http` validate public DNS, pin `pinned_ip` with `Host` + TLS SNI, disable auto-redirects, and strip cross-host credentials. |
| **Denial of Service / Abuse** | Infinite agent loops, huge payloads, unbounded HTTP responses | Per-session sliding-window RPM, `max_tool_calls_per_session`, `max_payload_bytes`, `max_response_bytes`, `request_timeout_seconds`, and monthly tenant quotas. |
