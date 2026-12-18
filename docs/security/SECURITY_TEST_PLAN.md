# ArchonCoreX Security Test Plan

All security tests run against isolated temporary SQLite WAL databases with synthetic test data (`.\.venv\Scripts\python.exe -m pytest -v --basetemp=.pytest_tmp`).

| # | Required Security Category | Test File(s) |
|---|---|---|
| 1 | Authentication failures | `tests/test_zero_trust_identity.py`, `tests/test_security_v2.py` |
| 2 | Unauthorized tool execution | `tests/test_zero_trust_identity.py`, `tests/test_security.py` |
| 3 | Expired credential rejection | `tests/test_security_v2.py`, `tests/test_crypto_foundation.py` |
| 4 | Signature verification failures | `tests/test_zero_trust_identity.py`, `tests/test_crypto_foundation.py`, `tests/test_mission_security_e2e.py` |
| 5 | Replay protection | `tests/test_aegis_lease_poc.py`, `tests/test_archon_boundaries.py` |
| 6 | Tenant isolation | `tests/test_mcp_session_persistence.py`, `tests/test_saas.py`, `tests/test_security_v2.py` |
| 7 | Prompt injection resistance | `tests/test_runtime_defense.py`, `tests/test_security.py` |
| 8 | Taint propagation | `tests/test_archon_boundaries.py`, `tests/test_mcp_session_persistence.py`, `tests/test_aegis_lease_poc.py` |
| 9 | DLP enforcement | `tests/test_saas.py`, `tests/test_security_v2.py`, `tests/test_runtime_defense.py` |
| 10 | Audit integrity | `tests/test_security_v2.py`, `tests/test_mission_security_e2e.py` |
| 11 | Concurrent authorization requests | `tests/test_archon_boundaries.py`, `tests/test_mcp_session_persistence.py` |
| 12 | Key rotation | `tests/test_crypto_foundation.py`, `tests/test_security_v2.py` |
| 13 | Credential revocation | `tests/test_zero_trust_identity.py`, `tests/test_security_v2.py` |
| 14 | Backup restoration | `tests/test_mission_security_e2e.py` |
| 15 | Service recovery & restart persistence | `tests/test_archon_boundaries.py`, `tests/test_mcp_session_persistence.py`, `tests/test_mission_security_e2e.py` |
