"""Tests for offline Ed25519-signed policy updates and anti-rollback enforcement."""

from __future__ import annotations

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from core.policy_signing import sign_policy_bundle
from server import DEFAULT_POLICY_PATH, create_app


def test_offline_ed25519_signed_policy_and_anti_rollback(tmp_path):
    # Owner keeps private key offline; only public PEM is given to the gateway
    owner_priv = Ed25519PrivateKey.generate()
    owner_pub_pem = owner_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    app = create_app(
        db_path=tmp_path / "signed_policy.db",
        require_auth=True,
        master_key="signed-policy-test-master-key-32b!",
        policy_public_key=owner_pub_pem,
        require_signed_policy=True,
    )
    client = TestClient(app)
    store = app.state.store
    auth_mgr = app.state.auth_manager

    store.ensure_tenant("tenant-sp", name="Signed Policy Tenant")
    admin_rec = auth_mgr.issue_key(tenant_id="tenant-sp", name="SP Admin", role="admin")
    admin_headers = {"Authorization": f"Bearer {admin_rec['api_key']}"}
    policy_yaml = DEFAULT_POLICY_PATH.read_text(encoding="utf-8")

    # 1. Unsigned update with stolen/valid Admin API key MUST fail closed (403)
    res_unsigned = client.put(
        "/v1/policy",
        headers=admin_headers,
        json={"policy_yaml": policy_yaml},
    )
    assert res_unsigned.status_code == 403

    # 2. Forged signature signed by another key MUST fail closed (403)
    attacker_priv = Ed25519PrivateKey.generate()
    forged = sign_policy_bundle(
        attacker_priv,
        tenant_id="tenant-sp",
        policy_version=2,
        policy_yaml=policy_yaml,
    )
    res_forged = client.put(
        "/v1/policy",
        headers=admin_headers,
        json={
            "policy_yaml": forged["policy_yaml"],
            "policy_version": forged["policy_version"],
            "policy_signature": forged["policy_signature"],
        },
    )
    assert res_forged.status_code == 403

    # 3. Cross-tenant replay (signed for tenant-other, replayed to tenant-sp) MUST fail closed (403)
    wrong_tenant = sign_policy_bundle(
        owner_priv,
        tenant_id="tenant-other",
        policy_version=2,
        policy_yaml=policy_yaml,
    )
    res_cross = client.put(
        "/v1/policy",
        headers=admin_headers,
        json={
            "policy_yaml": wrong_tenant["policy_yaml"],
            "policy_version": wrong_tenant["policy_version"],
            "policy_signature": wrong_tenant["policy_signature"],
        },
    )
    assert res_cross.status_code == 403

    # 4. Valid owner-signed policy update (version 2) SUCCEEDS
    valid_v2 = sign_policy_bundle(
        owner_priv,
        tenant_id="tenant-sp",
        policy_version=2,
        policy_yaml=policy_yaml,
    )
    res_ok = client.put(
        "/v1/policy",
        headers=admin_headers,
        json={
            "policy_yaml": valid_v2["policy_yaml"],
            "policy_version": valid_v2["policy_version"],
            "policy_signature": valid_v2["policy_signature"],
        },
    )
    assert res_ok.status_code == 200
    assert res_ok.json()["policy_version"] == 2

    # 5. Replay / rollback of version 2 MUST fail closed (403)
    res_replay = client.put(
        "/v1/policy",
        headers=admin_headers,
        json={
            "policy_yaml": valid_v2["policy_yaml"],
            "policy_version": valid_v2["policy_version"],
            "policy_signature": valid_v2["policy_signature"],
        },
    )
    assert res_replay.status_code == 403
