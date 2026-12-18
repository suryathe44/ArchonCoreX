# ArchonCoreX Zero-Trust Policy

## 1. Identity & Authentication (`core/auth.py`)
- **No Implicit Network Trust:** Requests are never trusted based on source IP or internal network origin.
- **Strict Mode (`ARCHON_STRICT_AUTH=1`):** Forces fail-closed authentication (`401`) even if `require_auth=False` is passed in code.
- **Short-Lived Agent Capability Tokens (`arch_tok_`):**
  - Signed with `Ed25519` (`ttl_seconds` bounded `1..86400`, default `300s`).
  - Bound to `tenant_id`, `agent_id`, `role`, least-privilege `scopes`, and `abac_attrs`.
  - Immediately revocable via `POST /v1/tokens/{token_id}/revoke`.

## 2. Continuous Authorization (RBAC + ABAC + Least Privilege)
- `AuthManager.authorize_action` enforces tool-level least-privilege `scopes` (`ScopeDenied` `403`) and ABAC clearance levels (`PUBLIC < INTERNAL < CONFIDENTIAL < SECRET`).
- Caller-supplied `x-tenant-id` or `x-agent-id` headers that conflict with the verified token claims are rejected with `403`.
- Tenant isolation is enforced across `ArchonStore`, `WorkflowSessionManager`, `TaintTracker`, `ApprovalManager`, and `CredentialVault`.
