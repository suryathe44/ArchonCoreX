# ArchonCoreX V2.1 API Reference

All `/v1/*` endpoints return `X-Correlation-ID` headers and enforce tenant derivation from `X-API-Key` or `Authorization: Bearer <key>` when `ARCHON_REQUIRE_AUTH=true`.

## Tool & Protocol Execution
- `POST /v1/tool/execute` *(agent | admin)* — Evaluate policy, taint, DLP, approval, inject vault headers, execute sandboxed/pinned tool, and return `result` + `decision_trace`.
- `POST /v1/mcp/tools/call` *(agent | admin)* — JSON-RPC 2.0 MCP proxy validating allowlisted tools, input/output schemas, permission scopes, and taint propagation.
- `POST /v1/policy/simulate` *(agent for active policy; admin for custom `policy_yaml`)* — Dry-run Policy Simulator returning `decision`, `triggered_rules`, `explanation`, and `decision_trace` without executing tools or mutating state.

## Local AI Integration
- `GET /v1/local-ai/config` *(agent | admin)* — Get tenant's local OpenAI-compatible model config & tool schemas.
- `PUT /v1/local-ai/config` *(admin)* — Update `base_url`, `model`, `temperature`, `max_tokens`, `max_tool_iterations`.
- `GET /v1/local-ai/models` *(agent | admin)* — Probe local inference server `/models`.
- `POST /v1/local-ai/chat` *(agent | admin)* — Run protected local LLM turn returning `assistant_reply`, `security_decisions`, and `blocked_explanations`.
- `POST /v1/chat/completions` *(agent | admin)* — OpenAI-compatible proxy endpoint returning standard completion + `archon_security`.

## Approvals, Taint & Policy Governance *(Admin Only)*
- `GET /v1/policy`, `PUT /v1/policy` — View/deploy versioned YAML policy (`enforce` or `shadow`).
- `GET /v1/approvals`, `POST /v1/approvals/{approval_id}/decide` — List and approve/deny policy-version-bound requests.
- `POST /v1/sessions/{session_id}/override` — Grant or revoke explicit admin taint override.
- `GET /v1/decisions` — View immutable `policy_decisions` records.

## Monitoring, Audit & Vault *(Admin Only)*
- `GET /v1/monitoring/agents` — Per-agent tool calls, blocks, DLP hits, and suspicious burst detection.
- `GET /v1/monitoring/sessions/{session_id}` — Session-level taint, blocked actions, and event summary.
- `GET /v1/metrics` — Request latency (`request_avg_ms`, `request_p95_ms`), `policy_eval_avg_ms`, and decision counts.
- `GET /v1/audit`, `GET /v1/audit/verify`, `GET /v1/audit/export?format=json|csv` — Query, verify SHA-256 hash chain, and export logs.
- `GET/POST/DELETE /v1/vault/secrets`, `POST /v1/vault/secrets/{id}/revoke`, `POST /v1/vault/rotate` — Encrypted credential lifecycle.
- `POST /v1/tenants`, `GET /v1/tenants/me`, `GET/POST/DELETE /v1/keys` — Tenant provisioning and expiring/revocable API keys.
