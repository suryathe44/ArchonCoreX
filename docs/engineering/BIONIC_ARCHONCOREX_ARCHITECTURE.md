# Integration Architecture: Bionic (DemonAI) + ArchonCoreX

**Status:** Architecture Reconnaissance & Proposed Design (Awaiting Implementation Approval)  
**Target Assistant:** `C:\Users\SURYA\.gemini\antigravity\scratch\DemonAI` (Local Windows Assistant, referred to as Bionic/DemonAI)  
**Security Gateway:** `C:\Users\SURYA\.gemini\antigravity\scratch\archoncorex` (ArchonCoreX V2)

---

## 1. Read-Only Reconnaissance Findings (Existing Bionic / DemonAI)

| Component | Exact Module | Current Behavior |
| :--- | :--- | :--- |
| **Model Provider & Endpoint** | `demonai/config.py`, `demonai/ai_brain.py` | Connects to local OpenAI-compatible server (`AppConfig.lm_studio_url`, default `http://127.0.0.1:1234/v1`), prefers quantized `qwen` models (`Qwen3-4B-Instruct-2507-Q4_K_M`), enforces local-only URLs via `SecurityGateway.validate_local_endpoint()`, and falls back to `_fallback_reply()` when offline. |
| **Agent Loop & Chat** | `demonai/ai_brain.py` (`LocalAIBrain.generate`) | Single-turn HTTP `POST /chat/completions` with bounded context (`max_context_turns`, `max_context_tokens`) and `ResourceManager.acquire_heavy_slot()`. Currently has no OpenAI `tools` schema or multi-step tool loop. |
| **Tool / Action Registry** | `demonai/system_control.py` (`SystemController.execute`), `demonai/security_gateway.py` | Supports Windows actions (`system_status`, `open_notepad`, `open_calculator`, `open_explorer`, `volume_up/down/mute`, `media_play_pause`), gated by `SecurityGateway.authorize_action(action_name, detail)` using keyword/allowlist checks (`READ_ONLY_ACTIONS`, `STANDARD_ACTIONS`, `SENSITIVE_KEYWORDS`) and a UI confirmation callback. |
| **Memory** | `demonai/memory_store.py` | Local SQLite WAL store for bounded conversation turns and user key-value memories. |
| **UI** | `demonai/ui/dashboard.py` | Dark `PySide6-Essentials` desktop app (`_brain.generate(prompt)` at line 98, `_sys_ctrl.execute(action)` at line 477). |

---

## 2. Exact Interception Points

1. **Tool/Action Execution Seam (`demonai/system_control.py` → `SystemController.execute` & `demonai/security_gateway.py` → `SecurityGateway.authorize_action`)**:
   - Every local Windows action already passes through `SystemController.execute(action_name, detail)`.
   - Routing this seam through ArchonCoreX (`POST /v1/tool/execute` or `POST /v1/mcp/tools/call`) places deterministic policy, taint tracking, approval binding, and audit logging **outside** Bionic and the LLM.
2. **AI Tool-Calling Seam (`demonai/ai_brain.py` → `LocalAIBrain.generate`)**:
   - When Bionic invokes file/HTTP/shell/system tools from an AI turn, tool calls emitted by the local model will be forwarded to ArchonCoreX (`POST /v1/tool/execute` or `POST /v1/local-ai/chat` adapter), treating all tool outputs (file contents, webpages, retrieved docs) as untrusted input that propagates session taint.

---

## 3. Existing ArchonCoreX API Contracts Used

- `POST /v1/tool/execute` (or `POST /v1/mcp/tools/call`) — Deterministic evaluation (`ALLOW`, `DENY`, `REQUIRE_APPROVAL`), taint ratchet (`CLEAN → TAINTED`, `LOW`), DLP redaction, and SQLite audit logging.
- `GET /v1/sessions/{session_id}` — Session ownership, step count, and taint status inspection.
- `GET /v1/approvals` & `POST /v1/approvals/{approval_id}/decide` — Admin human-approval queue for sensitive actions.
- `GET /v1/audit`, `GET /v1/audit/verify`, `GET /v1/monitoring/agents` — Live telemetry consumed by the ArchonCoreX React SOC Dashboard (`/soc/`).

---

## 4. Target Architecture

```text
User → Bionic UI (PySide6)
         │
         ├── Conversational Chat ──→ LocalAIBrain (existing Qwen3-4B / Ollama / LM Studio)
         │
         └── Protected Tool / Action Request
                 │
                 ▼
         ArchonCoreX Gateway (http://127.0.0.1:8000)
           ├─ Tenant & Agent Auth (X-API-Key, role=agent)
           ├─ Session & Taint Gate (WorkflowSessionManager + TaintTracker)
           ├─ Default-Deny Policy & Schema Validation
           ├─ Human Approval Queue (REQUIRE_APPROVAL)
           └─ Tamper-Evident Audit Log + Execution Receipt
                 │ (only on ALLOW)
                 ▼
         Authorized Local Tool / SystemController Execution
```

---

## 5. Identified Integration Risks & Mitigations

| Risk | Mitigation |
| :--- | :--- |
| **Bypassing ArchonCoreX if gateway is offline** | **Fail-closed** for protected actions: if ArchonCoreX is unreachable, protected tool execution must return `DENY` (never silently fall back to unguarded execution). Normal pure-text conversation continues uninterrupted. |
| **Leaking policy internals or API keys to user/LLM** | Store Bionic's `ARCHON_API_KEY` in environment/secure local config (never in source or LLM context). On `DENY`, Bionic shows a concise, user-friendly security restriction message without exposing raw policy rules or secrets. |
| **Untrusted content in local files/web responses** | Mark tool outputs from `read_file` (when configured in `taint_sources`) and `http_get` as untrusted (`TAINTED` / `LOW` trust) in ArchonCoreX so downstream outbound/sensitive actions are blocked deterministically. |
| **Bionic Windows actions not in ArchonCoreX default policy** | Add explicit, schema-validated `system_control` tool policy entries (default-deny for unknown actions, `REQUIRE_APPROVAL` for sensitive actions) in ArchonCoreX `default_policy.yaml` without weakening existing rules. |
| **Test false confidence (model refusal vs. gateway block)** | Integration tests must assert on **both** Bionic's user-facing response and ArchonCoreX's `audit` / `decision` records (`rule_id`, `decision="DENY"`, `executed=False`). |

---

## 6. Proposed Implementation Plan (Pending Review)

1. **ArchonCoreX Policy & Agent Provisioning:** Register a dedicated `bionic-assistant` agent key (non-admin) and add strict `system_control` / `read_file` / `http_get` policy rules.
2. **Bionic Gateway Adapter (`demonai/archon_bridge.py`):** Lightweight `httpx`/`requests` client calling ArchonCoreX `/v1/tool/execute` with persistent `session_id` per Bionic conversation, fail-closed on gateway errors, and returning sanitized UX messages on `DENY` / `REQUIRE_APPROVAL`.
3. **Wire Interception Points (`demonai/system_control.py` & `demonai/ai_brain.py`):** Route protected actions and model tool-calls through `ArchonBridge`, preserving Bionic's existing PySide6 UI, voice/vision, memory, and local model config.
4. **SOC Dashboard Visibility (`/soc/`):** Tag Bionic's `agent_id` so live Bionic tool calls, taint events, approvals, and audit receipts appear clearly in the ArchonCoreX SOC Dashboard (distinct from Demo Mode).
5. **10-Scenario Integration Test Suite:** Automated pytest suite covering normal chat, authorized read, unknown tool, invalid args, indirect prompt injection in dummy doc, post-taint unauthorized action, multi-tool taint propagation, human approval, session isolation, and audit receipt verification.
