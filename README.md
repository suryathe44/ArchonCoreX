# ArchonCoreX — Deterministic AI-Agent Permission Firewall & Security Gateway

> **"Your AI can decide what it wants to do. ArchonCoreX decides what it is allowed to do."**

**ArchonCoreX** is a lightweight, deterministic, multi-tenant AI-agent security proxy, persistent taint tracker, policy simulator, DLP classifier, encrypted credential vault, and MCP/OpenAI-compatible gateway built in Python (**FastAPI**) with an optional **React Enterprise SOC Dashboard** (`/soc/`).

Every authorization decision is **deterministic and enforced completely outside the LLM**.

---

## Why I Built ArchonCoreX

Modern AI agents read untrusted external content (webpages, emails, documents, MCP tool outputs) and also have access to local files, internal APIs, shell tools, and outbound webhooks. Prompt-level instructions (*"ignore malicious instructions"*) are **not** a security boundary: once an LLM ingests an indirect prompt injection, the model itself can be hijacked into exfiltrating sensitive data.

ArchonCoreX was built to break this **"Lethal Trifecta"** (untrusted input + sensitive data + external action) at the infrastructure layer:
- Even if the LLM is completely tricked or hijacked, **the proxy refuses unauthorized tool calls deterministically**.
- If a session reads untrusted external data, ArchonCoreX marks that session **`TAINTED` (`LOW` Biba integrity)** in SQLite and **automatically blocks outbound exfiltration tools** (`http_post`, `send_email`, `run_shell`)—even across process restarts.
- Raw API keys and credentials stay in an **encrypted server-side vault** and are never exposed to the LLM context.

---

## Core Capabilities

- **Default-Deny Policy Engine & Dry-Run Simulator (`core/policy_engine.py`)**: Strict Pydantic argument schemas (`extra="forbid"`), path/symlink confinement, explicit `system_control` & `run_shell` allowlists, per-session rate limits, payload size caps, and `POST /v1/policy/simulate` dry-run traces.
- **Persistent Multi-Step MCP Session & Taint Tracker (`core/session_manager.py`, `core/taint_tracker.py`)**: Monotonic Biba `TRUSTED → LOW` taint ratchet, `(tenant_id, session_id)` + `owner_agent_id` isolation, sliding TTLs, admin revocation (`POST /v1/sessions/{id}/revoke`), and atomic single-use `mcp-ephem-*` reservation.
- **Atomic Human-in-the-Loop Approvals (`core/approvals.py`)**: Single-use SHA-256 approvals (`allow_nan=False`, constant-time `hmac.compare_digest`) bound to tenant, session, agent, tool, exact arguments, and policy version.
- **DLP & Encrypted Credential Vault (`core/dlp.py`, `core/vault.py`)**: Outbound secret/PII/financial redaction (`PUBLIC`..`SECRET`), PBKDF2 + Fernet credential storage with rotation and revocation.
- **DNS-Pinned SSRF Defense (`server.py`)**: Strict hostname allowlists, private/loopback/link-local/IPv6 rejection, DNS pinning, and redirect re-validation.
- **Tamper-Evident Audit Logging (`core/audit_logger.py`)**: SQLite WAL storage with SHA-256 hash chaining (`GET /v1/audit`, `GET /v1/audit/verify`, `GET /v1/audit/export`).
- **Aegis Action Firewall PoC Contract (`core/aegis_lease.py`)**: Optional `POST /v1/leases/mint` decision envelope and receipt attachment for external cryptographic execution leases.
- **Enterprise SOC Dashboard (`frontend/` → `/soc/`)**: React + TypeScript + Tailwind + Recharts console for live Threat Monitor, Approvals, MCP Sessions, Policy Simulator, Audit Logs, API Keys, and Local/Cloud GPU AI Playground.

---

## Repository Structure

```text
archoncorex/
├── policies/
│   └── default_policy.yaml            # Default-deny policy, tool schemas, DLP, taint & rate limits
├── core/
│   ├── storage.py                     # Thread-safe multi-tenant SQLite WAL store + contextmanager close
│   ├── auth.py                        # Zero-trust API key auth (SHA-256), expiry, revocation, RBAC
│   ├── policy_engine.py               # Versioned policy engine, strict schemas & dry-run simulator
│   ├── session_manager.py             # Persistent multi-step & atomic single-use ephemeral MCP sessions
│   ├── taint_tracker.py               # Persistent taint provenance & monotonic Biba integrity
│   ├── approvals.py                   # Atomic single-use SHA-256 payload-bound approval queue
│   ├── dlp.py                         # Data classification, pattern detection & secret redaction
│   ├── vault.py                       # Fernet encrypted vault with key rotation & revocation
│   ├── audit_logger.py                # SHA-256 hash-chained audit logger
│   ├── aegis_lease.py                 # ArchonCoreX + Aegis PoC decision/lease contract adapter
│   ├── local_llm.py                   # OpenAI-compatible local/cloud LLM adapter & explanations
│   └── dashboard.py                   # Built-in lightweight dark-mode HTML dashboard (GET /)
├── frontend/                          # React + TypeScript + Tailwind Enterprise SOC UI (GET /soc/)
├── sdk/
│   └── client.py                      # Drop-in Python SDK (`ArchonClient`)
├── examples/
│   ├── demo_agent.py                  # Indirect prompt injection defense demo
│   └── local_llm_agent.py             # CLI testbed for LM Studio / Ollama / Cloud GPU
├── docs/                              # Security audit, validation register, feedback & specs
├── tests/                             # 52 automated security, boundary, session & PoC tests
├── server.py                          # FastAPI gateway, SSRF-safe HTTP, OpenAI proxy & MCP proxy
├── Dockerfile                         # Non-root hardened container with healthcheck
└── docker-compose.yml                 # Production-hardened Compose stack
```

---

## Quick Start (Local Gateway + SOC Dashboard)

### 1. Install Backend Dependencies & Start Gateway
```powershell
cd C:\Users\SURYA\.gemini\antigravity\scratch\archoncorex
python -m venv .venv
.\.venv\Scripts\Activate.ps1
# Linux/macOS: source .venv/bin/activate

pip install -r requirements.txt
uvicorn server:app --host 127.0.0.1 --port 8000
```

Once running:
- **Health Check:** `http://127.0.0.1:8000/health`
- **Enterprise SOC Dashboard (React):** `http://127.0.0.1:8000/soc/`
- **Minimal HTML Dashboard:** `http://127.0.0.1:8000/`

### 2. (Optional) Build or Develop the React SOC Frontend
If you modify files inside `frontend/`:
```powershell
cd frontend
npm install
npm run build     # Outputs to frontend/dist/, served automatically at /soc/
# Or for hot-reload dev: npm run dev
```

---

## How to Connect Your AI Models & Assistants

### Option A: Connect Local LLM or Cloud GPU (LM Studio / Ollama / vLLM)
Point ArchonCoreX to any OpenAI-compatible inference server (local LM Studio on `:1234/v1`, Ollama on `:11434/v1`, or a Cloud GPU forwarded over SSH tunnel):

1. **Via SOC Dashboard:** Open `http://127.0.0.1:8000/soc/` → **Integrations** (connect to `http://127.0.0.1:8000`) → **Local AI** tab → enter your LLM Base URL (e.g., `http://127.0.0.1:11434/v1`) → click **Save Endpoint & Discover Models**.
2. **Via API:**
   ```bash
   curl -X PUT http://127.0.0.1:8000/v1/local-ai/config \
     -H "Content-Type: application/json" \
     -d '{"base_url": "http://127.0.0.1:11434/v1", "model": "qwen3-4b:latest", "temperature": 0.2}'
   ```

### Option B: Connect Desktop Assistants (LM Studio / Bionic) via OpenAI Proxy
ArchonCoreX exposes OpenAI-compatible endpoints (`GET /v1/models` and `POST /v1/chat/completions` with both `stream: true` SSE and `stream: false`):
- Set **Base URL** in your client (e.g., `external-api-models.json`) to: `http://127.0.0.1:8000/v1`
- Every chat turn and tool call passes through ArchonCoreX before reaching your model or executing tools.

### Option C: Connect via MCP (`POST /v1/mcp/tools/call`)
Send JSON-RPC 2.0 `tools/call` requests with `params.session_id` (or `x-session-id` header) for persistent multi-step workflows, or omit `session_id` to receive an isolated single-use `mcp-ephem-*` session.

### Option D: Connect via Python SDK (`sdk/client.py`)
```python
from sdk.client import ArchonClient

client = ArchonClient(base_url="http://127.0.0.1:8000", api_key="<your-key>")
res = client.execute_tool(
    session_id="wf-101",
    tool_name="read_file",
    arguments={"path": "notes.txt"},
)
```

---

## Running Security & Regression Tests

```powershell
# Run full suite (52 tests)
.\.venv\Scripts\python.exe -m pytest -v --basetemp=.pytest_tmp
```

Key test suites:
- `tests/test_security.py` — Path traversal, symlink escape, SSRF, command injection, lethal trifecta, vault non-leakage.
- `tests/test_security_v2.py` — 25-point enterprise hardening suite (tenant isolation, RBAC, approvals, DLP, DNS pinning, audit chain).
- `tests/test_mcp_session_persistence.py` — 14 tests for persistent MCP sessions, atomic ephemeral race, TTL expiry, and revocation.
- `tests/test_archon_boundaries.py` — Standalone air-gapped boundary vectors (taint ratchet, spoofing, 8-way ephemeral race, approval canonicalization, 16-thread SQLite handle teardown).
- `tests/test_aegis_lease_poc.py` — ArchonCoreX + Aegis Action Firewall PoC lease contract.
- `tests/test_security_lab_v21.py`, `tests/test_saas.py`, `tests/test_local_ai.py`.

---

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

---

## Documentation & External Validation Index

- [Validation Register](docs/engineering/VALIDATION_REGISTER.md)
- [Engineering Changelog](docs/engineering/ENGINEERING_CHANGELOG.md)
- [External Security Reviews](docs/EXTERNAL_SECURITY_REVIEWS.md)
- [External Engineering Feedback (Marcin Marzec)](docs/EXTERNAL_FEEDBACK.md)
- [Sprint 1 Validation Package](docs/EXTERNAL_VALIDATION_PACKAGE.md)
- [Bionic + ArchonCoreX Integration Architecture](docs/engineering/BIONIC_ARCHONCOREX_ARCHITECTURE.md)
- [Threat Model](docs/threat-model.md) · [MCP Security](docs/mcp-security.md) · [SSRF Defense](docs/ssrf-defense.md) · [Approval Security](docs/approval-security.md) · [Taint Security](docs/taint-security.md) · [DLP Design](docs/dlp-design.md) · [Production Deployment](docs/production-deployment.md)

### Known Limitations
- **Single-node SQLite locking:** SQLite WAL + `BEGIN IMMEDIATE` serializes writes safely on one node; horizontal multi-instance deployment requires a shared backend (e.g., PostgreSQL with row-level locking).
- **In-flight revocation:** An external HTTP/tool call already executing when an admin revokes a session completes its current call; all subsequent calls fail closed.
- **Verification scope:** All automated tests run against synthetic data and isolated local environments; ArchonCoreX is an active engineering project and does not claim third-party security certification.
