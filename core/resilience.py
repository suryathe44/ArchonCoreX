"""Resilience, encrypted backup/restore, and dependency integrity verification."""

from __future__ import annotations

import importlib.metadata
import json
from pathlib import Path
import sqlite3
from typing import Any

from core.crypto import EncryptionKeyring, SigningKeyring, sha256_hex
from core.storage import utc_now_iso


_CRITICAL_PACKAGES = (
    "cryptography",
    "fastapi",
    "pydantic",
    "httpx",
    "pyyaml",
)


def create_encrypted_backup(
    db_path: str | Path,
    backup_path: str | Path,
    enc_keyring: EncryptionKeyring,
    signing_keyring: SigningKeyring,
) -> dict[str, Any]:
    """Create a consistent SQLite WAL snapshot, encrypt with AES-256-GCM, and sign manifest."""
    src = Path(db_path)
    if not src.exists():
        raise FileNotFoundError(f"Database not found: {src}")

    dst = Path(backup_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_snap = dst.with_suffix(".snap.tmp")

    src_conn = sqlite3.connect(str(src))
    dst_conn = sqlite3.connect(str(tmp_snap))
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    try:
        raw_bytes = tmp_snap.read_bytes()
    finally:
        if tmp_snap.exists():
            tmp_snap.unlink()

    digest = sha256_hex(raw_bytes)
    aad = f"archon-backup:{src.name}:{digest}".encode("utf-8")
    encrypted_env = enc_keyring.encrypt(raw_bytes, associated_data=aad)
    manifest = {
        "db_name": src.name,
        "sha256": digest,
        "size_bytes": len(raw_bytes),
        "created_at": utc_now_iso(),
        "encryption_envelope": encrypted_env,
    }
    sig_bundle = signing_keyring.sign_canonical(manifest)
    bundle = {"manifest": manifest, "signature_bundle": sig_bundle}
    dst.write_text(json.dumps(bundle, sort_keys=True), encoding="utf-8")
    return {"backup_path": str(dst), "sha256": digest, "size_bytes": len(raw_bytes)}


def restore_encrypted_backup(
    backup_path: str | Path,
    restore_db_path: str | Path,
    enc_keyring: EncryptionKeyring,
    signing_keyring: SigningKeyring,
) -> dict[str, Any]:
    """Verify Ed25519 signature, decrypt AES-256-GCM backup, verify SHA-256, and restore."""
    bundle = json.loads(Path(backup_path).read_text(encoding="utf-8"))
    manifest = bundle.get("manifest")
    sig_bundle = bundle.get("signature_bundle")
    if not isinstance(manifest, dict) or not isinstance(sig_bundle, dict):
        raise ValueError("Malformed backup bundle.")
    if not signing_keyring.verify_canonical(manifest, sig_bundle):
        raise PermissionError("Backup Ed25519 signature verification failed.")

    digest = str(manifest["sha256"])
    aad = f"archon-backup:{manifest['db_name']}:{digest}".encode("utf-8")
    raw_bytes = enc_keyring.decrypt(manifest["encryption_envelope"], associated_data=aad)
    if sha256_hex(raw_bytes) != digest:
        raise ValueError("Restored database SHA-256 checksum mismatch.")

    target = Path(restore_db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw_bytes)
    return {"restored_path": str(target), "sha256": digest, "size_bytes": len(raw_bytes)}


def verify_dependency_integrity() -> dict[str, Any]:
    """Inspect installed critical security packages and versions."""
    versions: dict[str, str | None] = {}
    missing: list[str] = []
    for pkg in _CRITICAL_PACKAGES:
        try:
            versions[pkg] = importlib.metadata.version(pkg)
        except importlib.metadata.PackageNotFoundError:
            versions[pkg] = None
            missing.append(pkg)
    return {"ok": len(missing) == 0, "packages": versions, "missing": missing}
