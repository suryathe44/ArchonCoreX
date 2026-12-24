"""Offline Ed25519 Policy Signing & Fail-Closed Gateway Verification.

Security invariant:
The Ed25519 private signing key lives strictly offline on the policy owner's
hardware and never resides on the agent or gateway server. The gateway holds
only the public key (e.g. ``ARCHON_POLICY_PUBLIC_KEY``) and verifies both:
1. Authentic Ed25519 signature over canonical (tenant_id, policy_version, policy_yaml_sha256)
2. Strictly monotonic anti-rollback (policy_version > current_version)
"""

from __future__ import annotations

import base64
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from core.crypto import canonical_json_bytes, sha256_hex


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + ("=" * ((4 - len(text) % 4) % 4)))


def load_ed25519_public_key(raw: str | bytes | Ed25519PublicKey) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM, raw 32-byte hex/base64url, or key object."""
    if isinstance(raw, Ed25519PublicKey):
        return raw
    if isinstance(raw, (bytes, bytearray)):
        text = bytes(raw).decode("utf-8").strip()
    elif isinstance(raw, str):
        text = raw.strip()
    else:
        raise ValueError("Unsupported public key type.")

    if "BEGIN PUBLIC KEY" in text:
        loaded = serialization.load_pem_public_key(text.encode("utf-8"))
        if not isinstance(loaded, Ed25519PublicKey):
            raise ValueError("Public key must be Ed25519.")
        return loaded

    try:
        raw_bytes = bytes.fromhex(text)
        if len(raw_bytes) == 32:
            return Ed25519PublicKey.from_public_bytes(raw_bytes)
    except ValueError:
        pass

    raw_bytes = _b64d(text)
    if len(raw_bytes) == 32:
        return Ed25519PublicKey.from_public_bytes(raw_bytes)
    raise ValueError("Invalid Ed25519 public key encoding.")


def _policy_signing_payload(
    *,
    tenant_id: str,
    policy_version: int,
    policy_yaml: str,
) -> bytes:
    return canonical_json_bytes(
        {
            "tenant_id": tenant_id,
            "policy_version": int(policy_version),
            "policy_yaml_sha256": sha256_hex(policy_yaml.encode("utf-8")),
        }
    )


def sign_policy_bundle(
    private_key: Ed25519PrivateKey | str | bytes,
    *,
    tenant_id: str,
    policy_version: int,
    policy_yaml: str,
) -> dict[str, Any]:
    """Offline owner helper: sign a policy update without exposing the private key to the gateway."""
    if isinstance(private_key, Ed25519PrivateKey):
        priv = private_key
    else:
        pem_bytes = private_key.encode("utf-8") if isinstance(private_key, str) else bytes(private_key)
        loaded = serialization.load_pem_private_key(pem_bytes, password=None)
        if not isinstance(loaded, Ed25519PrivateKey):
            raise ValueError("Private key must be Ed25519.")
        priv = loaded

    if int(policy_version) < 1:
        raise ValueError("policy_version must be >= 1.")
    msg = _policy_signing_payload(
        tenant_id=tenant_id,
        policy_version=int(policy_version),
        policy_yaml=policy_yaml,
    )
    sig = priv.sign(msg)
    return {
        "tenant_id": tenant_id,
        "policy_version": int(policy_version),
        "policy_yaml": policy_yaml,
        "policy_signature": _b64e(sig),
    }


def verify_signed_policy_update(
    *,
    public_key: Ed25519PublicKey | str | bytes | None,
    tenant_id: str,
    policy_version: int | None,
    current_version: int,
    policy_yaml: str,
    policy_signature: str | None,
) -> tuple[bool, str]:
    """Verify Ed25519 policy signature and strict monotonic anti-rollback fail-closed."""
    if public_key is None:
        return False, "Signed policy required but no policy public key is configured."
    if policy_version is None or isinstance(policy_version, bool) or int(policy_version) <= int(current_version):
        return (
            False,
            f"Policy rollback/replay rejected: policy_version must be > current version ({current_version}).",
        )
    if not isinstance(policy_signature, str) or not policy_signature.strip():
        return False, "Missing Ed25519 policy_signature."

    try:
        pub = load_ed25519_public_key(public_key)
        sig_bytes = _b64d(policy_signature.strip())
        msg = _policy_signing_payload(
            tenant_id=tenant_id,
            policy_version=int(policy_version),
            policy_yaml=policy_yaml,
        )
        pub.verify(sig_bytes, msg)
        return True, "Signed policy verified."
    except (ValueError, InvalidSignature):
        return False, "Invalid Ed25519 policy signature."
