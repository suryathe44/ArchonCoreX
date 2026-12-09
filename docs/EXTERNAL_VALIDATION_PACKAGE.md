# ArchonCoreX — External Security Validation Package (Sprint 1)

**Target Branch:** `feat/mcp-session-persistence`  
**Prepared For:** External Peer Validation (Christian Lamas)  
**Scope:** Peer-review remediation verification + MCP multi-step session persistence, ephemeral single-use atomicity, ownership isolation, and lifecycle controls.

> **Verification Boundary:** All checks documented here are **implemented and internally verified** using synthetic data and isolated temporary SQLite databases. Independent external validation has not yet been completed.

---

## 1. Environment Setup

```bash
git clone https://github.com/suryathe44/ArchonCoreX.git
cd ArchonCoreX
git checkout feat/mcp-session-persistence

python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

- **Test Data & Secrets:** All tests use synthetic credentials, isolated `pytest` `tmp_path` SQLite databases, and mocked transports/DNS where applicable. No real secrets, customer data, or production databases are included or required.

---

## 2. Test Commands

### Complete Regression Suite (43 tests)
```bash
pytest -v
# Windows (avoids temp junction permission issues):
pytest -v --basetemp=.pytest_tmp
```

### Targeted Verification Suites
```bash
# 1. Peer-review remediation checks (taint_sources, MCP isolation/SHADOW, approval canonicalization + hmac.compare_digest)
pytest -v tests/test_security_lab_v21.py -k test_peer_review_seam_fixes

# 2. MCP session persistence, ephemeral race & revocation suite (14 tests)
pytest -v tests/test_mcp_session_persistence.py

# 3. Core security, V2 enterprise hardening, SaaS isolation, and local AI suites
pytest -v tests/test_security.py tests/test_security_v2.py tests/test_saas.py tests/test_local_ai.py
```

---

## 3. Relevant Test Files & Expected Security Behavior

| Test File | What It Verifies |
| :--- | :--- |
| `tests/test_security_lab_v21.py` | Policy simulator dry-run, explainable traces, `taint_policy.taint_sources` propagation for non-HTTP tools, `mcp-ephem-*` isolation, SHADOW mode `isError: true`, strict JSON canonicalization (`allow_nan=False`, no `default=str`), `hmac.compare_digest` approval check. |
| `tests/test_mcp_session_persistence.py` | 14 tests covering multi-step context continuity, cross-session & cross-tenant isolation, unique ephemeral IDs, atomic single-use ephemeral reservation under an 8-thread barrier (`test_13_ephemeral_single_use_race_is_atomic`), TTL expiry & cleanup, restart recovery, 6-thread concurrent step updates, monotonic Biba `LOW` taint persistence, revocation & 6-thread post-revocation rejection (`test_14`), same-tenant cross-agent ownership rejection, and malformed MCP rejection. |
| `tests/test_security.py` | Path traversal, symlink escape, SSRF/unlisted domain blocks, command injection blocks, lethal-trifecta exfiltration blocks, vault non-leakage, default-deny & rate limits. |
| `tests/test_security_v2.py` | 25-point enterprise suite: cross-tenant isolation, RBAC, expired/revoked keys, approval replay/tampering/concurrency, DLP classification & redaction, DNS-pinned SSRF/IPv6/redirect blocks, MCP auth bypass, hash-chained audit integrity. |
| `tests/test_saas.py` | Multi-tenant onboarding, encrypted vault injection, payload-bound approvals, outbound DLP, shadow mode & persistent taint. |
| `tests/test_local_ai.py` | Local OpenAI-compatible adapter, security decision explanations, and audit integration. |

---

## 4. Known Limitations & Deployment Assumptions

1. **Single-node SQLite concurrency:** `WorkflowSessionManager` uses `self.store._lock` + SQLite `BEGIN IMMEDIATE` WAL transactions. This serializes concurrent updates safely on a single process/node, but horizontal multi-instance deployment requires a shared database backend (e.g., PostgreSQL with row-level locking).
2. **In-flight revocation boundary:** `validate_and_touch()` checks `revoked` and `expires_at` atomically before tool execution begins. An HTTP/tool call already in flight at the exact moment an admin revokes the session finishes its current execution; all subsequent calls fail closed (`403 session.revoked`).
3. **Same-tenant admin privilege:** Tenant `admin` keys can inspect, revoke, clean up, and (if `allow_manual_override: true`) override taint on sessions within their own tenant. All such actions require `role == "admin"` and emit audit events.
4. **Caller-chosen persistent `session_id`:** Persistent session IDs are caller-supplied strings scoped to `(tenant_id, owner_agent_id)` rather than server-signed opaque tokens; API key confidentiality remains required.
5. **External network tests:** `test_7` and `test_9` in `test_mcp_session_persistence.py` call `https://api.github.com/zen` (a public allowlisted URL in `default_policy.yaml`) if reachable; offline/air-gapped environments would need a local mock HTTP server for `http_get` live forwarding.
