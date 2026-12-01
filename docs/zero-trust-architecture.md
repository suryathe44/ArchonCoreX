# Zero-Trust Architecture (ArchonCoreX V2)

ArchonCoreX V2 enforces security deterministically **outside the LLM**, treating every AI agent, prompt context, and external tool response as untrusted by default.

## Core Security Principles

1. **Default-Deny Gateway**: Every unknown tool, unlisted domain, unapproved recipient, or unexpected argument field is rejected before execution.
2. **Credential-Derived Identity**: Tenant and agent identity (`tenant_id`, `role`, `key_id`) are derived strictly from SHA-256 hashed API keys (`core/auth.py`), never from caller-supplied fields.
3. **Least-Privilege RBAC**: `agent` keys may only invoke `/v1/tool/execute`, `/v1/mcp/tools/call`, and `/v1/tenants/me`. All policy, audit, approval decision, vault, and key-management endpoints require `admin` keys.
4. **Lethal-Trifecta Isolation**: Ingesting untrusted external content marks the session `TAINTED`, blocking outbound exfiltration channels even for normally allowlisted destinations.
5. **Zero-Knowledge Agent Execution**: Encrypted credentials in `core/vault.py` are decrypted and injected server-side strictly after policy, schema, taint, DLP, and approval checks pass.

## Request Evaluation Pipeline

```
Agent / MCP Request
   │
   ▼
[1] AuthManager (API key hash, expiry, revocation, RBAC)
   │
   ▼
[2] Tenant Quota & Rate Limiter (per-tenant monthly quota + per-session/agent RPM)
   │
   ▼
[3] PolicyEngine (Payload cap, strict Pydantic schema, parameter/resource checks, agent/session overrides)
   │
   ▼
[4] TaintTracker (Persistent lethal-trifecta check; approvals never clear taint)
   │
   ▼
[5] DlpScanner (PUBLIC/INTERNAL/CONFIDENTIAL/SECRET classification & redaction)
   │
   ▼
[6] ApprovalManager (SHA-256 payload-bound atomic single-use check if REQUIRE_APPROVAL)
   │
   ▼
[7] Shadow Gate (If mode=shadow, record simulation & return without executing denied calls)
   │
   ▼
[8] CredentialVault + Sandboxed / DNS-Pinned HTTP Connector
   │
   ▼
[9] AuditLogger (SHA-256 hash-chained immutable record with DLP-redacted args)
```
