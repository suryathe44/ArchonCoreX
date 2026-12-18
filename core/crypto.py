"""High-assurance cryptographic foundation for ArchonCoreX.

Implemented strictly with maintained, audited primitives from ``cryptography``:
- AES-256-GCM authenticated encryption with HKDF-SHA256 key derivation
- Ed25519 digital signatures with strict canonical JSON serialization
- Strict separation between encryption keys and signing keys
- Key rotation, key revocation, and fail-closed verification
- Ed25519-signed license verification
- Algorithm agility registry with NIST PQC readiness (FIPS 203/204/205)
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import importlib.util
import json
import os
from threading import RLock
from typing import Any
import uuid

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class KeyPurpose(str, Enum):
    """Enforces cryptographic separation between encryption and signing keys."""

    ENCRYPTION = "ENCRYPTION"
    SIGNING = "SIGNING"


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj deterministically (RFC 8785-style, allow_nan=False)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    """Return lowercase SHA-256 hex digest."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + ("=" * ((4 - len(text) % 4) % 4)))


def derive_aes256_key(master_secret: bytes | str, *, key_version: int, purpose: KeyPurpose) -> bytes:
    """Derive a 256-bit key using HKDF-SHA256 bound to purpose and version."""
    if purpose != KeyPurpose.ENCRYPTION:
        raise ValueError("AES-256-GCM keys may only be derived for KeyPurpose.ENCRYPTION.")
    raw_secret = master_secret.encode("utf-8") if isinstance(master_secret, str) else bytes(master_secret)
    if len(raw_secret) < 16:
        raise ValueError("Master secret must be at least 16 bytes.")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=f"archoncorex-hkdf-v{key_version}".encode("utf-8"),
        info=f"purpose:{purpose.value}".encode("utf-8"),
    )
    return hkdf.derive(raw_secret)


class EncryptionKeyring:
    """Versioned AES-256-GCM keyring with rotation and revocation."""

    def __init__(self, initial_master_secret: bytes | str) -> None:
        self._lock = RLock()
        self._current_version = 1
        self._keys: dict[int, bytes] = {
            1: derive_aes256_key(initial_master_secret, key_version=1, purpose=KeyPurpose.ENCRYPTION)
        }
        self._revoked_versions: set[int] = set()

    @property
    def current_version(self) -> int:
        with self._lock:
            return self._current_version

    def rotate(self, new_master_secret: bytes | str) -> int:
        with self._lock:
            next_ver = self._current_version + 1
            self._keys[next_ver] = derive_aes256_key(
                new_master_secret, key_version=next_ver, purpose=KeyPurpose.ENCRYPTION
            )
            self._current_version = next_ver
            return next_ver

    def revoke_version(self, version: int) -> None:
        with self._lock:
            if version == self._current_version:
                raise ValueError("Cannot revoke the active encryption key version; rotate first.")
            self._revoked_versions.add(version)

    def encrypt(self, plaintext: bytes | str, *, associated_data: bytes | None = None) -> dict[str, Any]:
        raw_pt = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
        with self._lock:
            ver = self._current_version
            key = self._keys[ver]
        nonce = os.urandom(12)
        ct = AESGCM(key).encrypt(nonce, raw_pt, associated_data)
        return {
            "alg": "AES-256-GCM",
            "purpose": KeyPurpose.ENCRYPTION.value,
            "key_version": ver,
            "nonce": _b64e(nonce),
            "ciphertext": _b64e(ct),
        }

    def decrypt(self, envelope: dict[str, Any], *, associated_data: bytes | None = None) -> bytes:
        if envelope.get("alg") != "AES-256-GCM" or envelope.get("purpose") != KeyPurpose.ENCRYPTION.value:
            raise ValueError("Unsupported encryption envelope algorithm or purpose.")
        ver = int(envelope["key_version"])
        with self._lock:
            if ver in self._revoked_versions:
                raise PermissionError(f"Encryption key version {ver} has been revoked.")
            key = self._keys.get(ver)
            if key is None:
                raise KeyError(f"Unknown encryption key version {ver}.")
        nonce = _b64d(str(envelope["nonce"]))
        ct = _b64d(str(envelope["ciphertext"]))
        try:
            return AESGCM(key).decrypt(nonce, ct, associated_data)
        except InvalidTag as exc:
            raise ValueError("AES-256-GCM authentication tag verification failed.") from exc


class SigningKeyring:
    """Versioned Ed25519 signing keyring with rotation, revocation, and fail-closed verification."""

    def __init__(self, initial_private_key: Ed25519PrivateKey | None = None) -> None:
        self._lock = RLock()
        key = initial_private_key or Ed25519PrivateKey.generate()
        key_id = f"ed25519-v1-{uuid.uuid4().hex[:8]}"
        self._active_key_id = key_id
        self._private_keys: dict[str, Ed25519PrivateKey] = {key_id: key}
        self._public_keys: dict[str, Ed25519PublicKey] = {key_id: key.public_key()}
        self._revoked_key_ids: set[str] = set()

    @property
    def active_key_id(self) -> str:
        with self._lock:
            return self._active_key_id

    def rotate(self, new_private_key: Ed25519PrivateKey | None = None) -> str:
        with self._lock:
            key = new_private_key or Ed25519PrivateKey.generate()
            ver = len(self._private_keys) + 1
            key_id = f"ed25519-v{ver}-{uuid.uuid4().hex[:8]}"
            self._private_keys[key_id] = key
            self._public_keys[key_id] = key.public_key()
            self._active_key_id = key_id
            return key_id

    def revoke_key(self, key_id: str) -> None:
        with self._lock:
            if key_id == self._active_key_id:
                raise ValueError("Cannot revoke the active signing key; rotate first.")
            self._revoked_key_ids.add(key_id)

    def export_public_pem(self, key_id: str | None = None) -> str:
        with self._lock:
            kid = key_id or self._active_key_id
            pub = self._public_keys[kid]
        return pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")

    def sign_canonical(self, payload: Any) -> dict[str, str]:
        msg = canonical_json_bytes(payload)
        with self._lock:
            kid = self._active_key_id
            priv = self._private_keys[kid]
        sig = priv.sign(msg)
        return {
            "alg": "Ed25519",
            "purpose": KeyPurpose.SIGNING.value,
            "key_id": kid,
            "payload_sha256": sha256_hex(msg),
            "signature": _b64e(sig),
        }

    def verify_canonical(self, payload: Any, signature_bundle: dict[str, Any]) -> bool:
        if (
            signature_bundle.get("alg") != "Ed25519"
            or signature_bundle.get("purpose") != KeyPurpose.SIGNING.value
        ):
            return False
        kid = str(signature_bundle.get("key_id", ""))
        with self._lock:
            if not kid or kid in self._revoked_key_ids:
                return False
            pub = self._public_keys.get(kid)
        if pub is None:
            return False
        try:
            msg = canonical_json_bytes(payload)
            sig = _b64d(str(signature_bundle.get("signature", "")))
            pub.verify(sig, msg)
            return True
        except (ValueError, InvalidSignature):
            return False


@dataclass(frozen=True)
class LicenseVerificationResult:
    valid: bool
    reason: str
    tenant_id: str | None = None
    plan: str | None = None


def issue_signed_license(
    signing_keyring: SigningKeyring,
    *,
    license_id: str,
    tenant_id: str,
    plan: str,
    features: list[str],
    expires_at: str,
) -> dict[str, Any]:
    """Issue an Ed25519-signed ArchonCoreX license object."""
    claims = {
        "license_id": license_id,
        "tenant_id": tenant_id,
        "plan": plan,
        "features": sorted(set(features)),
        "expires_at": expires_at,
    }
    sig_bundle = signing_keyring.sign_canonical(claims)
    return {"claims": claims, "signature_bundle": sig_bundle}


def verify_signed_license(
    signing_keyring: SigningKeyring,
    license_doc: dict[str, Any],
) -> LicenseVerificationResult:
    """Verify Ed25519 signature and expiry before trusting any license claims."""
    claims = license_doc.get("claims")
    sig_bundle = license_doc.get("signature_bundle")
    if not isinstance(claims, dict) or not isinstance(sig_bundle, dict):
        return LicenseVerificationResult(valid=False, reason="Malformed license structure.")
    if not signing_keyring.verify_canonical(claims, sig_bundle):
        return LicenseVerificationResult(valid=False, reason="Invalid or revoked Ed25519 license signature.")
    try:
        exp_dt = datetime.fromisoformat(str(claims.get("expires_at", "")))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) >= exp_dt:
            return LicenseVerificationResult(valid=False, reason="License has expired.")
    except ValueError:
        return LicenseVerificationResult(valid=False, reason="Invalid license expiration timestamp.")
    return LicenseVerificationResult(
        valid=True,
        reason="License verified.",
        tenant_id=str(claims.get("tenant_id")),
        plan=str(claims.get("plan")),
    )


class CryptoAlgorithmRegistry:
    """Algorithm-agility capability registry including NIST PQC (FIPS 203/204/205) readiness."""

    @staticmethod
    def capabilities() -> dict[str, Any]:
        has_oqs = importlib.util.find_spec("oqs") is not None
        return {
            "symmetric_aead": ["AES-256-GCM", "Fernet-AES128-CBC-HMAC-SHA256-Legacy"],
            "signatures": ["Ed25519"],
            "hashing_kdf": ["SHA-256", "HKDF-SHA256", "PBKDF2-HMAC-SHA256"],
            "pqc_backend_available": has_oqs,
            "pqc_standards_planned": {
                "FIPS_203_KEM": {"algorithm": "ML-KEM-768", "ready": has_oqs},
                "FIPS_204_SIG": {"algorithm": "ML-DSA-65", "ready": has_oqs},
                "FIPS_205_SIG": {"algorithm": "SLH-DSA-SHA2-128f", "ready": has_oqs},
            },
        }

    @staticmethod
    def require_pqc_backend() -> None:
        if importlib.util.find_spec("oqs") is None:
            raise NotImplementedError(
                "Post-quantum cryptography (FIPS 203/204/205) requires an audited external "
                "provider such as liboqs-python ('oqs'); custom PQC primitives are prohibited."
            )
