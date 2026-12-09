# ArchonCoreX V2.1 — Deterministic AI-Agent Permission Security Gateway

**ArchonCoreX V2.1** is a zero-trust, multi-tenant AI-agent permission firewall, policy simulator, persistent taint tracker, DLP classifier, encrypted credential vault, and MCP/tool-call proxy built in Python (FastAPI). Every security decision is deterministic and enforced outside the LLM.

## Architecture

```
archoncorex/
├── policies/
│   └── default_policy.yaml        # Default-deny V2 policy, schemas, DLP, taint & rate limits
├── core/
│   ├── storage.py                 # Multi-tenant SQLite store with migrations & immutable decisions
│   ├── auth.py                    # Zero-trust API key auth (SHA-256), expiration, revocation, RBAC
│   ├── policy_engine.py           # Versioned policy engine, strict tool schemas, agent/session overrides
│   ├── taint_tracker.py           # Persistent taint provenance, propagation & admin override history
│   ├── session_manager.py         # Atomic multi-step & ephemeral MCP workflow session lifecycle
│   ├── dlp.py                     # Data classification (PUBLIC..SECRET), Luhn, custom regex & redaction
│   ├── approvals.py               # Atomic single-use SHA-256 payload-bound expiring approval queue
│   ├── vault.py                   # PBKDF2 + Fernet encrypted vault with key rotation & revocation
│   ├── audit_logger.py            # SHA-256 hash-chained tamper-evident multi-tenant audit logger
│   ├── local_llm.py               # Local AI integration (OpenAI-compatible adapter & explanations)
│   └── dashboard.py               # Dark-mode SaaS Security Console UI (with Local AI Playground)
├── sdk/
│   └── client.py                  # Drop-in Python SDK (`ArchonClient`)
├── examples/
│   ├── demo_agent.py              # End-to-end indirect prompt injection defense demo
│   └── local_llm_agent.py         # Real-time LM Studio / Ollama CLI testbed
├── docs/                          # Security audit, architecture, SSRF, MCP & deployment docs
├── tests/
│   ├── test_security.py           # Core sandbox & lethal-trifecta security tests
│   ├── test_saas.py               # SaaS workflow, vault, approvals & SDK tests
│   ├── test_security_v2.py        # 25-point enterprise security hardening test suite
│   ├── test_local_ai.py           # Local AI integration, adapter & explanation tests
│   ├── test_security_lab_v21.py   # V2.1 Policy Simulator, traces, monitoring & export lab
│   └── test_mcp_session_persistence.py  # Multi-step MCP session, ephemeral race & revocation tests
├── server.py                      # FastAPI gateway, DNS-pinned HTTP connector & MCP JSON-RPC proxy
├── Dockerfile                     # Non-root hardened container with healthcheck
└── docker-compose.yml             # Production-hardened Compose stack
```

## Documentation Index

- [Threat Model](docs/threat-model.md)
- [External Security Reviews](docs/EXTERNAL_SECURITY_REVIEWS.md)
- [External Validation Package](docs/EXTERNAL_VALIDATION_PACKAGE.md)
- [API Reference](docs/api-reference.md)
- [Python SDK, FastAPI & Local LLM Guide](docs/sdk-guide.md)
- [Storage, Migrations & Backup](docs/database-migrations-backup.md)
- [Security Audit](docs/security-audit.md)
- [Zero-Trust Architecture](docs/zero-trust-architecture.md)
- [Tenant Isolation](docs/tenant-isolation.md)
- [Approval Security](docs/approval-security.md)
- [Taint Security](docs/taint-security.md)
- [DLP Design](docs/dlp-design.md)
- [SSRF Defense & HTTP Connector](docs/ssrf-defense.md)
- [MCP Security](docs/mcp-security.md)
- [Production Deployment](docs/production-deployment.md)
- [Security Test Results](docs/security-test-results.md)

## Quick Start (Local Development)

```bash
cd archoncorex
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
uvicorn server:app --host 127.0.0.1 --port 8000 --reload
```

## Production / Strict Mode Startup

```bash
export ARCHON_REQUIRE_AUTH=true
export ARCHON_DASHBOARD_ENABLED=false
export ARCHON_MASTER_KEY="your-strong-random-32-char-secret"
export ARCHON_BOOTSTRAP_TOKEN="your-bootstrap-provisioning-token"
uvicorn server:app --host 127.0.0.1 --port 8000
```

Or via Docker Compose:

```bash
cp .env.example .env
# Edit .env with strong ARCHON_MASTER_KEY and ARCHON_BOOTSTRAP_TOKEN
docker compose up --build
```

## Local AI Integration (LM Studio / Ollama)

Configure and query any OpenAI-compatible local LLM through ArchonCoreX:
- `GET/PUT /v1/local-ai/config` — Configure `base_url` (e.g., `http://127.0.0.1:1234/v1`), `model`, `temperature`, and `max_tool_iterations`.
- `GET /v1/local-ai/models` — Auto-discover loaded models from the local inference server.
- `POST /v1/local-ai/chat` — Run a protected agent turn returning `security_decisions`, `blocked_explanations`, `taint_status`, and `assistant_reply`.
- `POST /v1/chat/completions` — OpenAI-compatible proxy endpoint returning standard completions plus `archon_security` traces.
- **Local AI Playground** tab at `http://127.0.0.1:8000/` for interactive prompts & one-click attack testing.

## Running the Complete Test Suite

```bash
pytest -v
# On Windows (if temp junction permissions occur):
pytest -v --basetemp=.pytest_tmp
```
