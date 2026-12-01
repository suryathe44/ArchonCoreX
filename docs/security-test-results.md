# ArchonCoreX V2 Security Test Results

## Test Execution Summary

- **Command Executed:** `.\.venv\Scripts\python.exe -m pytest -v`
- **Environment:** Windows, Python `3.12.10`, `pytest-9.2.0`, isolated temporary SQLite databases (`tmp_path`), synthetic secrets/PII, and controlled mock DNS (`unittest.mock.patch`) and HTTP (`httpx.MockTransport`) transports.
- **Outcome:** **22 passed, 1 warning in 21.32s** (Starlette deprecation notice on `TestClient`).

## Passing Test Cases

### Core Sandbox & Security (`tests/test_security.py`)
1. `test_blocks_path_traversal_and_outside_paths` — PASSED
2. `test_blocks_symlink_escape` — PASSED
3. `test_blocks_ssrf_and_unlisted_domains` — PASSED
4. `test_blocks_command_injection_default_and_enabled_allowlist` — PASSED
5. `test_blocks_indirect_prompt_injection_exfiltration_lethal_trifecta` — PASSED
6. `test_vault_never_leaks_secrets_and_blocks_unauthorized_injection` — PASSED
7. `test_default_deny_require_approval_rate_limit_and_dashboard` — PASSED

### Multi-Tenant SaaS Controls (`tests/test_saas.py`)
8. `test_multitenant_auth_rbac_and_isolation` — PASSED
9. `test_encrypted_vault_at_rest_and_injection` — PASSED
10. `test_human_approval_payload_binding_and_single_use` — PASSED
11. `test_outbound_dlp_blocks_secret_leaks_even_when_clean` — PASSED
12. `test_shadow_mode_mcp_sdk_and_persistent_taint` — PASSED

### V2 Enterprise Security Hardening (`tests/test_security_v2.py`)
13. `test_1_and_2_cross_tenant_and_unauthorized_admin_access` — PASSED (cross-tenant isolation + agent-role blocking across all admin routes)
14. `test_3_and_4_expired_and_revoked_api_keys` — PASSED (expired and revoked API keys rejected with `401`)
15. `test_5_6_7_8_approval_lifecycle_and_concurrency` — PASSED (`PENDING -> DENIED`, `PENDING -> EXPIRED`, `PENDING -> APPROVED -> CONSUMED`, parameter tampering, replay, concurrent 4-thread race allowing exactly 1 execution)
16. `test_9_and_10_taint_persistence_isolation_and_approval_invariant` — PASSED (restart persistence, provenance/propagation/blocked-action history, tenant isolation, approval non-bypass)
17. `test_11_and_12_dlp_classifications_custom_patterns_and_redaction` — PASSED (classifications `PUBLIC`/`INTERNAL`/`CONFIDENTIAL`/`SECRET`, custom patterns, nested JSON, synthetic non-Luhn false-positive check, audit log redaction)
18. `test_13_14_15_16_ssrf_dns_pinning_redirects_and_ipv6` — PASSED (private IPv4/IPv6 rejection, IPv4-mapped IPv6 `::ffff:127.0.0.1`, DNS-pinned transport with `Host` + SNI verification, DNS rebinding rejection, redirect blocking & revalidation)
19. `test_17_and_18_mcp_malformed_and_auth_bypass` — PASSED (JSON-RPC 2.0 validation, non-dict `arguments` rejection, unknown tool blocking, unauthenticated rejection)
20. `test_19_and_20_rate_limit_and_audit_chain_integrity` — PASSED (per-session RPM rate limit + SHA-256 `verify_chain` detecting SQLite row tampering)
21. `test_21_and_22_credential_rotation_and_revocation` — PASSED (master key rotation re-encrypting stored secrets + soft credential revocation)
22. `test_23_24_25_shadow_mode_payload_limits_and_default_deny_schemas` — PASSED (non-executing shadow simulation, strict tool argument schemas, `max_payload_bytes`, per-agent restrictions, policy versioning)
