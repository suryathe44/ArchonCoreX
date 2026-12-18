# ArchonCoreX Provenance Specification & Aegis v0.3.0 Evaluation

## 1. Wire Contract (`core/aegis_lease.py`)
- **Pre-Redaction Digest:** `compute_request_digest(tool_name, raw_arguments)` hashes `{"tool_name": tool_name, "arguments": arguments}` via `canonical_json_bytes(..., allow_nan=False)` (SHA-256 hex).
- **Signed Hop Envelope:** `ProvenanceHopEnvelope` encodes `tenant_id`, `origin_node_id`, `target_node_id`, `origin_integrity` (`HIGH=0`, `LOW=1`, `QUARANTINED=2`), `origin_epoch >= 1`, `request_digest`, `nonce`, `issued_at_ts`, and `signature_hex` (HMAC-SHA256) into `X-Aegis-Provenance` (base64url JSON).
- **Receipt Binding:** `dispatch_with_receipt(...)` records `EXECUTED` with `attempt_id` + `request_digest` only after upstream commit; transport drops (`TimeoutError`, `ConnectionError`, `OSError`) record `OUTCOME_UNKNOWN`.

## 2. Independent Evaluation of Aegis Action Firewall (`v0.3.0`)
- **Scope Inspected:** `aegis_firewall.mesh` (`contracts.py`, `adapters/service_edge.py`, `adapters/_common.py`).
- **Dependencies:** `aegis_firewall.mesh` itself uses Python stdlib only (`sqlite3`, `hmac`, `hashlib`, `json`, `base64`), though the top-level `aegis_firewall/__init__.py` imports `z3` (`z3_arbitrator.py`).
- **Verified Properties (`tests/test_aegis_lease_poc.py`):**
  - Byte-for-byte `compute_request_digest` parity between ArchonCoreX and Aegis.
  - Monotonic Biba `LOW` propagation failing closed on `require_high_integrity=True` (`DENY_TAINTED_PRIVILEGED_HOP`).
  - Single-use nonce replay rejection and `quarantine_node()` epoch fencing (`origin_epoch >= 1` enforced).
  - `OUTCOME_UNKNOWN` receipt handling on upstream network drops.
