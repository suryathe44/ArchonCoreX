# ArchonCoreX Security Architecture

> **Engineering Notice:** High-assurance security is an ongoing engineering standard, not an automatic certification. This document describes implemented controls in `ArchonCoreX` and explicitly separates implemented behavior from planned enhancements.

## 1. Defense-in-Depth Architecture

```mermaid
flowchart LR
    Agent["AI Agent / Bionic / MCP Client"] -->|"Bearer arch_tok_ (Ed25519) or API Key"| Auth["core/auth.py: AuthManager"]
    Auth -->|"Verified AuthContext (tenant, agent, scopes, ABAC)"| Scope["Least-Privilege Scope & Header Spoof Guard"]
    Scope --> Session["core/session_manager.py: WorkflowSessionManager"]
    Session --> Policy["core/policy_engine.py: Default-Deny PolicyEngine"]
    Policy --> Taint["core/taint_tracker.py: Monotonic Biba LOW"]
    Policy --> Runtime["core/runtime_defense.py: Prompt Injection & Output DLP"]
    Policy --> Approval["core/approvals.py: Single-Use JCS Approval"]
    Approval --> Provenance["core/aegis_lease.py: Aegis v0.3.0 Provenance & Receipt"]
    Provenance --> Vault["core/vault.py + core/crypto.py: Scoped Credentials"]
    Vault --> Audit["core/audit_logger.py: SHA-256 Chain + Ed25519 Checkpoint"]
    Audit --> SOC["core/monitoring.py: SOC Posture & Burst Alerts"]
```

## 2. Core Design Principles
- **Minimal Trust & Cryptographic Verification:** Every short-lived capability token (`arch_tok_`), license, audit checkpoint, and encrypted backup verifies its `Ed25519` signature before any payload claim is trusted (`core/auth.py`, `core/crypto.py`).
- **Deterministic Authority Separation:** Neither an LLM nor `RuntimeDefenseEngine` can override `PolicyEngine`. Authorization remains strictly deterministic and fail-closed.
- **Tenant & Session Isolation:** Tenant identity is derived exclusively from verified credentials; caller-supplied `x-tenant-id` / `x-agent-id` mismatches are rejected with `403`.
- **Tamper-Evident Accountability:** Every decision and execution outcome (`EXECUTED`, `DENIED`, `OUTCOME_UNKNOWN`) is recorded in a per-tenant SHA-256 hash chain with optional Ed25519-signed checkpoints.
