# ArchonCoreX AI Runtime Security

## 1. Authority Invariant
`PolicyEngine` (`core/policy_engine.py`) is the sole authorization authority. Neither the LLM (`core/local_llm.py`) nor `RuntimeDefenseEngine` (`core/runtime_defense.py`) can grant permissions or bypass policy/DLP/approval gates.

## 2. Runtime Controls
- **Prompt Injection Inspection (`core/runtime_defense.py`):** Detects instruction override directives, role-delimiter spoofing (`<|im_start|>system`, `[SYSTEM]`), exfiltration directives, and policy-bypass attempts. Findings escalate session taint (`TAINTED` / `LOW`), never grant `ALLOW`.
- **Persistent Monotonic Biba Taint (`core/taint_tracker.py`):** Untrusted sources (`http_get`, `read_file`, etc. per `taint_sources`) ratchet session integrity to `LOW` across tool calls and process restarts.
- **Outbound DLP & Output Validation (`core/dlp.py`, `core/runtime_defense.py`):** Classifies (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET`) and redacts AWS/GitHub/API keys, private keys, JWTs, and Luhn-valid card numbers.
- **Human-in-the-Loop Approvals (`core/approvals.py`):** Sensitive actions require single-use, payload-bound (`allow_nan=False` + `hmac.compare_digest`) human approval.
