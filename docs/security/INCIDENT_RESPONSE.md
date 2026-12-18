# ArchonCoreX Incident Response Plan

## 1. Detection & Triage (`core/monitoring.py`)
- `AgentMonitor.get_tenant_security_posture` classifies tenant posture into `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`:
  - `CRITICAL`: Audit hash-chain integrity failure (`audit_chain_valid == False`).
  - `HIGH`: Repeated authentication failure burst (`>= 5` in 15m) or `>= 2` suspicious agents.
  - `MEDIUM`: Active tainted sessions or `>= 1` suspicious agent.

## 2. Containment Procedures
1. **Session Quarantine:** Revoke compromised session immediately via `POST /v1/sessions/{session_id}/revoke`.
2. **Credential Revocation:** Revoke compromised API keys (`DELETE /v1/keys/{key_id}`) or short-lived tokens (`POST /v1/tokens/{token_id}/revoke`).
3. **Key Rotation:** Rotate vault encryption (`POST /v1/vault/rotate` / `EncryptionKeyring.rotate`) and Ed25519 signing keys (`SigningKeyring.rotate`), then revoke retired versions.
4. **Evidence Preservation:** Export signed audit checkpoint (`AuditLogger.sign_checkpoint`) and formula-safe CSV (`GET /v1/audit/export`) before remediation.
