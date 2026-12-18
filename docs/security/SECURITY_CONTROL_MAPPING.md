# ArchonCoreX Security Control Mapping

> **Disclaimer:** Mapping controls to industry standards demonstrates engineering alignment and test traceability; it does **not** constitute formal certification or government/regulatory accreditation.

| Framework / Standard | Control / Category | Status | Evidence / Module | Residual Risk |
|---|---|---|---|---|
| **NIST CSF 2.0** | `PR.AA` Identity Mgmt & Access Control | **Implemented** | `core/auth.py` (Ed25519 tokens, RBAC/ABAC, `ARCHON_STRICT_AUTH`) | Long-lived API keys still supported for legacy callers |
| **NIST SP 800-207** | Zero Trust Architecture (Continuous AuthZ, No Implicit Network Trust) | **Implemented** | `core/auth.py`, `core/session_manager.py`, `server.py` | Single-node SQLite state store |
| **NIST SP 800-53** | `AU-9` Protection of Audit Information | **Partially Implemented** | `core/audit_logger.py` (SHA-256 chain + Ed25519 checkpoints) | Requires external WORM storage for true immutability |
| **NIST FIPS 203/204/205** | `ML-KEM`, `ML-DSA`, `SLH-DSA` Post-Quantum Crypto | **Missing (Ready)** | `core/crypto.py` (`CryptoAlgorithmRegistry` agility hooks) | `liboqs-python` not installed; fails closed |
| **OWASP ASVS** | `V6` Stored Cryptography & `V4` Access Control | **Implemented** | `core/crypto.py` (`AES-256-GCM`, `Ed25519`), `core/vault.py` | `core/vault.py` retains `Fernet` for legacy rows |
| **OWASP Top 10 for LLM** | `LLM01` Prompt Injection & `LLM06` Excessive Agency | **Implemented** | `core/runtime_defense.py`, `core/taint_tracker.py`, `core/approvals.py` | Regex-based inspection can miss novel obfuscation |
| **ISO/IEC 27001** | `A.8.13` Information Backup & `A.8.24` Cryptography | **Implemented** | `core/resilience.py`, `core/crypto.py`, `tests/test_mission_security_e2e.py` | Automated off-host backup replication not bundled |
