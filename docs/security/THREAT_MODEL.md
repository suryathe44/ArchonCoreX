# ArchonCoreX Threat Model

## 1. Assets Protected
- Tenant credentials and API secrets (`core/vault.py`, `core/crypto.py`)
- Multi-step MCP workflow state & taint provenance (`core/session_manager.py`, `core/taint_tracker.py`)
- Tool execution boundary (filesystem, outbound HTTP, email, shell) (`server.py`, `core/policy_engine.py`)
- Audit trail & execution receipts (`core/audit_logger.py`, `core/aegis_lease.py`)

## 2. Threat Matrix & Mitigations

| Threat | Attack Vector | Implemented Mitigation | Residual Risk |
|---|---|---|---|
| **Prompt Injection / Indirect Exfiltration** | Untrusted web/file content instructs agent to call `send_email` / `http_post` | Monotonic Biba `LOW` taint (`core/taint_tracker.py`), `RuntimeDefenseEngine` inspection, default-deny egress blocks | Novel obfuscated injections not matching regex rules still require taint + policy egress gates |
| **Token Forgery & Header Spoofing** | Attacker modifies `x-tenant-id` / `x-agent-id` or forges bearer token | Ed25519 signature verification (`core/auth.py`), header-to-claim mismatch rejection (`403`) | Long-lived API keys remain supported for backward compatibility unless `arch_tok_` is enforced |
| **Replay & Stale Lease Execution** | Reusing captured provenance header or in-flight lease after quarantine | Single-use nonce (`INSERT OR IGNORE` in Aegis) + `origin_epoch >= 1` quarantine fencing | In-flight network call already dispatched before revocation cannot be recalled (`OUTCOME_UNKNOWN`) |
| **Approval Payload Tampering / Race** | Mutating args or concurrent consumption of one approval ID | `allow_nan=False` canonical hash + `hmac.compare_digest` + `BEGIN IMMEDIATE` atomic update | Relies on SQLite single-node transactional locking |
| **Privileged DBA Audit Rewrite** | DBA rewrites entire SHA-256 chain from genesis | Ed25519-signed checkpoints (`AuditLogger.sign_checkpoint` / `verify_checkpoint`) | Requires external storage of signed checkpoints for true immutability |
