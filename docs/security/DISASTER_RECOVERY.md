# ArchonCoreX Disaster Recovery Plan

## 1. Recovery Objectives (Single-Node SQLite WAL Baseline)
- **RPO (Recovery Point Objective):** Determined by backup cadence (recommended: every 15 minutes for active deployments).
- **RTO (Recovery Time Objective):** `< 5 minutes` for automated restore + integrity verification on single-node deployments.

## 2. Encrypted Backup & Verified Restore (`core/resilience.py`)
- **Backup (`create_encrypted_backup`):** Uses `sqlite3.Connection.backup()` for a consistent WAL snapshot, encrypts with `AES-256-GCM` (`EncryptionKeyring`), and signs the manifest (`sha256`, `size_bytes`, `created_at`) with `Ed25519` (`SigningKeyring`).
- **Restore (`restore_encrypted_backup`):** Verifies the `Ed25519` signature BEFORE decrypting, decrypts `AES-256-GCM` with AAD binding, verifies the SHA-256 checksum, and writes the restored SQLite file.
- **Post-Restore Verification:** Run `AuditLogger.verify_chain()` and `verify_dependency_integrity()` before re-enabling traffic.
