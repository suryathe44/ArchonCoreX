"""Phase 3 Cryptographic Foundation & Key Management tests."""

from __future__ import annotations

import pytest

from core.crypto import (
    CryptoAlgorithmRegistry,
    EncryptionKeyring,
    KeyPurpose,
    SigningKeyring,
    derive_aes256_key,
    issue_signed_license,
    verify_signed_license,
)


def test_aes256_gcm_key_rotation_revocation_and_aad():
    ring = EncryptionKeyring("initial-master-secret-at-least-16")
    aad = b"tenant:alpha|scope:vault"
    env_v1 = ring.encrypt("top-secret-api-token", associated_data=aad)
    assert env_v1["alg"] == "AES-256-GCM"
    assert env_v1["key_version"] == 1
    assert ring.decrypt(env_v1, associated_data=aad) == b"top-secret-api-token"

    # Wrong AAD fails tag verification
    with pytest.raises(ValueError, match="authentication tag"):
        ring.decrypt(env_v1, associated_data=b"tenant:beta|scope:vault")

    # Rotate and decrypt old & new
    v2 = ring.rotate("rotated-master-secret-at-least-16")
    assert v2 == 2
    env_v2 = ring.encrypt("new-secret", associated_data=aad)
    assert env_v2["key_version"] == 2
    assert ring.decrypt(env_v1, associated_data=aad) == b"top-secret-api-token"
    assert ring.decrypt(env_v2, associated_data=aad) == b"new-secret"

    # Revoke v1 -> fail closed
    ring.revoke_version(1)
    with pytest.raises(PermissionError, match="revoked"):
        ring.decrypt(env_v1, associated_data=aad)

    # Key separation enforced
    with pytest.raises(ValueError, match="ENCRYPTION"):
        derive_aes256_key("secret-at-least-16", key_version=1, purpose=KeyPurpose.SIGNING)


def test_ed25519_signing_rotation_revocation_and_license():
    signer = SigningKeyring()
    kid1 = signer.active_key_id

    lic = issue_signed_license(
        signer,
        license_id="lic-001",
        tenant_id="tenant-alpha",
        plan="enterprise",
        features=["mcp_gateway", "aegis_provenance"],
        expires_at="2099-01-01T00:00:00+00:00",
    )
    res_ok = verify_signed_license(signer, lic)
    assert res_ok.valid is True
    assert res_ok.plan == "enterprise"

    # Tampered license claim fails closed
    tampered = {
        "claims": {**lic["claims"], "plan": "unlimited"},
        "signature_bundle": lic["signature_bundle"],
    }
    assert verify_signed_license(signer, tampered).valid is False

    # Expired license fails closed
    expired_lic = issue_signed_license(
        signer,
        license_id="lic-exp",
        tenant_id="tenant-alpha",
        plan="pro",
        features=[],
        expires_at="2020-01-01T00:00:00+00:00",
    )
    assert verify_signed_license(signer, expired_lic).valid is False

    # Rotate signing key and revoke old key -> old license fails closed
    signer.rotate()
    signer.revoke_key(kid1)
    assert verify_signed_license(signer, lic).valid is False


def test_pqc_agility_registry_never_fakes_pqc():
    caps = CryptoAlgorithmRegistry.capabilities()
    assert "AES-256-GCM" in caps["symmetric_aead"]
    assert "Ed25519" in caps["signatures"]
    assert "FIPS_203_KEM" in caps["pqc_standards_planned"]
    if not caps["pqc_backend_available"]:
        with pytest.raises(NotImplementedError):
            CryptoAlgorithmRegistry.require_pqc_backend()
