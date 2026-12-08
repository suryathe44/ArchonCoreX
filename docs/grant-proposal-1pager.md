# ArchonCoreX — Grant Proposal (1-Pager)

**Applicant:** Surya Singh Chauhan (Founder of AI-Shield | Class 12 Graduate)  
**Project:** ArchonCoreX V2 — Deterministic Zero-Trust Permission Firewall & Taint Lock for AI Agents  
**Target Programs:** SSIP Gujarat (Student Startup & Innovation Policy) / DST NIDHI-PRAYAS / MeitY TIDE 2.0 (EiR) / Open-Source AI Security Grants  
**Contact:** `demonix.site@gmail.com` | GitHub: `https://github.com/suryathe44`

---

## 1. Problem Statement
Enterprises and developers are rapidly connecting autonomous AI agents (LLMs, MCP servers, local models) to filesystems, internal APIs, email, and shell tools. When an agent ingests untrusted external data (e.g., a webpage or document), **indirect prompt injection** can hijack the model into exfiltrating secrets, triggering SSRF, or executing unauthorized tools—known as the **Lethal Trifecta** (*sensitive data access + untrusted input + outbound exfiltration*). Guardrails that live *inside* the LLM prompt are probabilistic and can be bypassed.

## 2. Proposed Solution (Working MVP Built)
**ArchonCoreX V2** enforces security **deterministically outside the LLM** as a FastAPI zero-trust proxy gateway (`server.py`, `sdk/client.py`):
- **Default-Deny Policy Engine (`core/policy_engine.py`):** Strict Pydantic tool-argument schemas, path/symlink confinement, payload limits, rate limits, and shadow simulation mode.
- **Persistent Taint Firewall (`core/taint_tracker.py`):** Sessions ingesting untrusted data are persistently marked `TAINTED` across restarts, blocking outbound exfiltration (`http_post`, `send_email`, `run_shell`) until explicit admin review.
- **Atomic Payload-Bound Approvals (`core/approvals.py`):** Single-use SHA-256 tokens bound to `(tenant, session, agent, tool, arguments)` with TTL expiration and concurrency protection.
- **DLP & Encrypted Vault (`core/dlp.py`, `core/vault.py`):** Data classification (`PUBLIC`–`SECRET`), redaction, and PBKDF2 + Fernet credential injection with key rotation.
- **SSRF-Hardened Connector & MCP Proxy (`server.py`):** DNS-pinned HTTP requests, private IPv4/IPv6 blocking, redirect blocking, and JSON-RPC 2.0 MCP validation.
- **Tamper-Evident Audit Trail (`core/audit_logger.py`):** SHA-256 hash-chained multi-tenant SQLite audit logs (`core/storage.py`).

## 3. Existing Verification & Readiness
- **Automated Security Suite:** Verified in `docs/security-test-results.md` (22 passing `pytest` tests across `tests/test_security.py`, `tests/test_saas.py`, and `tests/test_security_v2.py` covering SSRF/DNS rebinding, symlink escape, taint persistence, DLP, approval race conditions, and audit hash-chain verification), plus `tests/test_local_ai.py`.
- **Deployment Ready:** Includes Python SDK (`ArchonClient`), Security Console UI (`core/dashboard.py`), `Dockerfile`, and `docker-compose.yml`.

## 4. Grant Utilization & 6-Month Milestones
| Phase | Timeline | Key Deliverables |
| :--- | :--- | :--- |
| **Phase 1: Benchmarking & Hardening** | Months 1–2 | Execute `docs/benchmark-plan.md` (latency, attack block rate, concurrency), PostgreSQL + Redis backend support |
| **Phase 2: Ecosystem Packaging** | Months 3–4 | PyPI SDK & MCP stdio/HTTP gateway release, SSO/OAuth admin auth, 5+ developer/startup pilot integrations |
| **Phase 3: Pilot Validation & Incorporation** | Months 5–6 | SIEM/webhook log streaming, formal security whitepaper, DPIIT startup registration |

## 5. Why This Matters Now
Deterministic, external runtime firewalls for AI agents are becoming mandatory infrastructure—similar to how WAFs became mandatory for web apps. Backing ArchonCoreX enables an early-stage Indian student/young-founder security tool to transition from a tested MVP into production-grade AI agent infrastructure.
