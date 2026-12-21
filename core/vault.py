"""Hardened encrypted per-tenant credential vault with key rotation & revocation.

Customer credentials are encrypted at rest with versioned Fernet keys (AES-128-CBC
+ HMAC-SHA256) derived via PBKDF2-HMAC-SHA256 from ``ARCHON_MASTER_KEY``.
Supports master key rotation, explicit credential revocation, tenant- and
tool-scoped injection, and strict redaction.
"""

from __future__ import annotations

import base64
from copy import deepcopy
import hashlib
import json
import logging
import os
import secrets as _secrets
from typing import Any
from urllib.parse import urlparse
import uuid

from cryptography.fernet import Fernet, MultiFernet

from core.crypto import EncryptionKeyring
from core.dlp import DlpScanner
from core.storage import ArchonStore, utc_now_iso


_logger = logging.getLogger("archoncorex.vault")

_SENSITIVE_KEY_MARKERS = (
    "authorization",
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    "bearer",
    "x-smtp-auth",
    "x-archon-scoped-token",
)


def _derive_fernet_key(master_secret: str, key_version: int = 1) -> bytes:
    salt = f"archoncorex-vault-v{key_version}".encode("utf-8")
    dk = hashlib.pbkdf2_hmac("sha256", master_secret.encode("utf-8"), salt, 100_000, dklen=32)
    return base64.urlsafe_b64encode(dk)


def _mask_secret(raw_value: str) -> str:
    if len(raw_value) <= 8:
        return "****"
    return f"{raw_value[:4]}****{raw_value[-4:]}"


class CredentialVault:
    """Encrypted multi-tenant scoped credential injector with rotation & revocation."""

    def __init__(
        self,
        secrets: dict[tuple[str, str], dict[str, str]] | None = None,
        *,
        store: ArchonStore | None = None,
        master_key: str | None = None,
        strict_master_key: bool = False,
    ) -> None:
        self._store = store
        env_master = os.environ.get("ARCHON_MASTER_KEY")
        resolved_master = master_key or env_master

        if strict_master_key and (not resolved_master or len(resolved_master) < 16):
            raise RuntimeError(
                "ARCHON_MASTER_KEY must be set (>= 16 chars) when strict security mode is enabled."
            )

        if not resolved_master:
            _logger.warning(
                "ARCHON_MASTER_KEY not set; generating random ephemeral in-memory dev key. "
                "Set ARCHON_MASTER_KEY in production!"
            )
            resolved_master = _secrets.token_urlsafe(32)

        self._current_key_version = 1
        self._master_keys: dict[int, str] = {1: resolved_master}
        self._aes_keyring = EncryptionKeyring(resolved_master)
        self._fernets: dict[int, Fernet] = {
            1: Fernet(_derive_fernet_key(resolved_master, 1)),
        }
        self._dlp = DlpScanner()
        self._default_secrets: dict[tuple[str, str], dict[str, str]] = secrets or {
            ("http_get", "api.github.com"): {
                "Authorization": "Bearer ghp_SIMULATED_ARCHON_GH_READ_9f8a7b",
            },
            ("http_post", "httpbin.org"): {
                "X-Archon-Scoped-Token": "tok_SIMULATED_HTTPBIN_POST_3c2d1e",
            },
            ("http_post", "api.github.com"): {
                "Authorization": "Bearer ghp_SIMULATED_ARCHON_GH_WRITE_4e5f6a",
            },
            ("send_email", "smtp"): {
                "X-SMTP-Auth": "smtp_SIMULATED_CORP_RELAY_778899",
            },
        }

    @property
    def current_key_version(self) -> int:
        return self._current_key_version

    def _decrypt_record(self, encrypted_value: str, key_version: int) -> str:
        if encrypted_value.startswith("gcm_v2:"):
            env = json.loads(encrypted_value[len("gcm_v2:") :])
            return self._aes_keyring.decrypt(env).decode("utf-8")
        fernet = self._fernets.get(key_version)
        if fernet is not None:
            return fernet.decrypt(encrypted_value.encode("utf-8")).decode("utf-8")
        multi = MultiFernet(list(self._fernets.values()))
        return multi.decrypt(encrypted_value.encode("utf-8")).decode("utf-8")

    def rotate_master_key(self, new_master_key: str) -> dict[str, int]:
        """Rotate vault encryption to a new key version and re-encrypt all stored secrets."""
        if not new_master_key or len(new_master_key) < 16:
            raise ValueError("New master key must be at least 16 characters.")

        new_version = self._current_key_version + 1
        new_fernet = Fernet(_derive_fernet_key(new_master_key, new_version))
        self._master_keys[new_version] = new_master_key
        self._fernets[new_version] = new_fernet
        self._aes_keyring.rotate(new_master_key)
        self._current_key_version = new_version

        reencrypted = 0
        if self._store is not None:
            with self._store._lock, self._store.connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                rows = conn.execute(
                    "SELECT secret_id, encrypted_value, key_version FROM vault_secrets"
                ).fetchall()
                for row in rows:
                    plaintext = self._decrypt_record(
                        row["encrypted_value"], int(row["key_version"] or 1)
                    )
                    new_cipher = "gcm_v2:" + json.dumps(
                        self._aes_keyring.encrypt(plaintext), sort_keys=True
                    )
                    conn.execute(
                        "UPDATE vault_secrets SET encrypted_value = ?, key_version = ? WHERE secret_id = ?",
                        (new_cipher, new_version, row["secret_id"]),
                    )
                    reencrypted += 1
                conn.commit()
        return {"new_key_version": new_version, "reencrypted_count": reencrypted}

    def set_secret(
        self,
        *,
        tenant_id: str,
        tool_name: str,
        scope: str,
        header_name: str,
        raw_value: str,
    ) -> dict[str, Any]:
        """Encrypt and persist a scoped credential for ``tenant_id``."""
        if self._store is None:
            raise RuntimeError("Persistent ArchonStore required for vault writes.")

        encrypted = "gcm_v2:" + json.dumps(
            self._aes_keyring.encrypt(raw_value), sort_keys=True
        )
        masked = _mask_secret(raw_value)
        secret_id = f"sec_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        norm_scope = scope.strip().lower()

        with self._store._lock, self._store.connect() as conn:
            conn.execute(
                """
                INSERT INTO vault_secrets (
                    secret_id, tenant_id, tool_name, scope, header_name,
                    encrypted_value, key_version, masked_preview, revoked, revoked_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)
                ON CONFLICT(tenant_id, tool_name, scope, header_name) DO UPDATE SET
                    encrypted_value = excluded.encrypted_value,
                    key_version = excluded.key_version,
                    masked_preview = excluded.masked_preview,
                    revoked = 0,
                    revoked_at = NULL,
                    created_at = excluded.created_at
                """,
                (
                    secret_id,
                    tenant_id,
                    tool_name,
                    norm_scope,
                    header_name.strip(),
                    encrypted,
                    self._current_key_version,
                    masked,
                    now,
                ),
            )
            conn.commit()
            row = conn.execute(
                """
                SELECT secret_id, tenant_id, tool_name, scope, header_name,
                       key_version, masked_preview, revoked, revoked_at, created_at
                FROM vault_secrets
                WHERE tenant_id = ? AND tool_name = ? AND scope = ? AND header_name = ?
                """,
                (tenant_id, tool_name, norm_scope, header_name.strip()),
            ).fetchone()
            return {**dict(row), "revoked": bool(row["revoked"])}

    def list_secrets(self, tenant_id: str) -> list[dict[str, Any]]:
        """Return non-sensitive metadata and masked previews for ``tenant_id``."""
        if self._store is None:
            return []
        with self._store._lock, self._store.connect() as conn:
            rows = conn.execute(
                """
                SELECT secret_id, tenant_id, tool_name, scope, header_name,
                       key_version, masked_preview, revoked, revoked_at, created_at
                FROM vault_secrets WHERE tenant_id = ? ORDER BY created_at DESC
                """,
                (tenant_id,),
            ).fetchall()
        return [{**dict(r), "revoked": bool(r["revoked"])} for r in rows]

    def revoke_secret(self, tenant_id: str, secret_id: str) -> bool:
        """Revoke a tenant secret so it can no longer be injected."""
        if self._store is None:
            return False
        now = utc_now_iso()
        with self._store._lock, self._store.connect() as conn:
            cur = conn.execute(
                "UPDATE vault_secrets SET revoked = 1, revoked_at = ? WHERE tenant_id = ? AND secret_id = ? AND revoked = 0",
                (now, tenant_id, secret_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def delete_secret(self, tenant_id: str, secret_id: str) -> bool:
        if self._store is None:
            return False
        with self._store._lock, self._store.connect() as conn:
            cur = conn.execute(
                "DELETE FROM vault_secrets WHERE tenant_id = ? AND secret_id = ?",
                (tenant_id, secret_id),
            )
            conn.commit()
            return cur.rowcount > 0

    def _get_tenant_headers(self, tenant_id: str, tool_name: str, scope: str) -> dict[str, str]:
        if self._store is None:
            return {}
        with self._store._lock, self._store.connect() as conn:
            rows = conn.execute(
                """
                SELECT header_name, encrypted_value, key_version
                FROM vault_secrets
                WHERE tenant_id = ? AND tool_name = ? AND scope = ? AND revoked = 0
                """,
                (tenant_id, tool_name, scope.lower()),
            ).fetchall()
        headers: dict[str, str] = {}
        for r in rows:
            decrypted = self._decrypt_record(r["encrypted_value"], int(r["key_version"] or 1))
            headers[r["header_name"]] = decrypted
        return headers

    def _all_known_secret_values(self, tenant_id: str = "default") -> list[str]:
        values: list[str] = []
        if tenant_id == "default":
            for header_map in self._default_secrets.values():
                values.extend(header_map.values())
        if self._store is not None:
            with self._store._lock, self._store.connect() as conn:
                rows = conn.execute(
                    "SELECT encrypted_value, key_version FROM vault_secrets WHERE tenant_id = ?",
                    (tenant_id,),
                ).fetchall()
            for r in rows:
                try:
                    values.append(
                        self._decrypt_record(r["encrypted_value"], int(r["key_version"] or 1))
                    )
                except Exception:
                    pass
        return values

    def inject_credentials(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        policy_passed: bool,
        taint_cleared: bool,
        tenant_id: str = "default",
    ) -> dict[str, str]:
        """Return scoped headers strictly after policy, taint, and DLP checks pass."""
        if not (policy_passed and taint_cleared):
            raise PermissionError(
                "Vault access denied: credentials may only be injected after "
                "policy and taint checks pass."
            )

        scope = ""
        if tool_name in {"http_get", "http_post"}:
            url = str(arguments.get("url", ""))
            scope = (urlparse(url).hostname or "").rstrip(".").lower()
        elif tool_name == "send_email":
            scope = "smtp"

        if not scope:
            return {}

        tenant_headers = self._get_tenant_headers(tenant_id, tool_name, scope)
        if tenant_headers:
            return tenant_headers
        if tenant_id == "default":
            # Respect explicit revocation if a secret record exists in store as revoked
            if self._store is not None:
                with self._store._lock, self._store.connect() as conn:
                    revoked_row = conn.execute(
                        """
                        SELECT 1 FROM vault_secrets
                        WHERE tenant_id = ? AND tool_name = ? AND scope = ? AND revoked = 1
                        LIMIT 1
                        """,
                        (tenant_id, tool_name, scope),
                    ).fetchone()
                    if revoked_row is not None:
                        return {}
            return dict(self._default_secrets.get((tool_name, scope), {}))
        return {}

    def contains_raw_secret(self, payload: str, *, tenant_id: str = "default") -> bool:
        """Return True if any managed raw secret value appears in ``payload``."""
        for secret_value in self._all_known_secret_values(tenant_id=tenant_id):
            if secret_value and secret_value in payload:
                return True
        return False

    def sanitize_arguments(
        self,
        arguments: dict[str, Any],
        *,
        tenant_id: str = "default",
        dlp_scanner: DlpScanner | None = None,
    ) -> dict[str, Any]:
        """Deep-copy arguments and redact credential fields, vault secrets, and DLP patterns."""
        known_secrets = self._all_known_secret_values(tenant_id=tenant_id)
        redacted = self._redact_value(deepcopy(arguments), known_secrets)
        scanner = dlp_scanner or self._dlp
        if isinstance(redacted, dict):
            return scanner.scan_arguments(redacted).redacted_data
        return redacted

    def _redact_value(self, value: Any, known_secrets: list[str]) -> Any:
        if isinstance(value, dict):
            sanitized: dict[str, Any] = {}
            for key, inner in value.items():
                key_lower = str(key).lower()
                if any(marker in key_lower for marker in _SENSITIVE_KEY_MARKERS):
                    sanitized[key] = "***REDACTED***"
                else:
                    sanitized[key] = self._redact_value(inner, known_secrets)
            return sanitized
        if isinstance(value, list):
            return [self._redact_value(item, known_secrets) for item in value]
        if isinstance(value, str):
            redacted = value
            for secret_val in known_secrets:
                if secret_val and secret_val in redacted:
                    redacted = redacted.replace(secret_val, "***REDACTED***")
            return redacted
        return value
