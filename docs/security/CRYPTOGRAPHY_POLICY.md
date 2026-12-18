# ArchonCoreX Cryptography Policy

## 1. Approved Primitives (`core/crypto.py`)
All cryptographic operations use maintained, audited `cryptography` (`50.0.2`) primitives. Custom cryptographic algorithms are strictly prohibited.

| Purpose | Algorithm | Library |
|---|---|---|
| Authenticated Encryption | `AES-256-GCM` (96-bit `os.urandom(12)` nonce + AAD) | `cryptography.hazmat.primitives.ciphers.aead.AESGCM` |
| Legacy Vault Compatibility | `Fernet` (`AES-128-CBC + HMAC-SHA256`) | `cryptography.fernet.Fernet` |
| Digital Signatures | `Ed25519` | `cryptography.hazmat.primitives.asymmetric.ed25519` |
| Key Derivation | `HKDF-SHA256` / `PBKDF2-HMAC-SHA256` | `cryptography.hazmat.primitives.kdf` |
| Hashing & Canonicalization | `SHA-256` over `canonical_json_bytes` (`allow_nan=False`) | Python `hashlib` + `json` |

## 2. Key Separation, Rotation & Revocation
- **Key Separation:** `KeyPurpose.ENCRYPTION` and `KeyPurpose.SIGNING` are strictly separated (`derive_aes256_key` rejects `SIGNING`).
- **Rotation & Revocation:** `EncryptionKeyring` and `SigningKeyring` support non-destructive rotation and fail-closed revocation of retired versions (`revoke_version`, `revoke_key`). Active keys cannot be revoked until rotated.
- **Signature-Before-Trust:** `verify_agent_token`, `verify_signed_license`, `verify_checkpoint`, and `restore_encrypted_backup` verify the `Ed25519` signature prior to parsing or trusting claims.

## 3. NIST Post-Quantum Cryptography (FIPS 203, 204, 205)
- `CryptoAlgorithmRegistry` tracks readiness for `ML-KEM-768` (FIPS 203), `ML-DSA-65` (FIPS 204), and `SLH-DSA-SHA2-128f` (FIPS 205).
- In the current environment, `liboqs-python` (`oqs`) is **not installed**; `CryptoAlgorithmRegistry.require_pqc_backend()` fails closed with `NotImplementedError` rather than simulating PQC.
