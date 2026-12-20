"""ArchonCoreX + Aegis Action Firewall PoC Decision & Execution Lease Contract.

This module implements the minimal, decoupled interoperability contract
between ArchonCoreX (policy, session, taint, approval state) and an external
Aegis Action Firewall (single-use cryptographic execution lease + receipt).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

import httpx
from pydantic import BaseModel, Field

from core.session_manager import WorkflowSessionManager


import base64
import hmac
import time
import uuid
from enum import IntEnum


class IntegrityLevel(IntEnum):
    """Monotonic Biba integrity levels matching Aegis Action Firewall v0.3.0."""

    HIGH = 0
    LOW = 1
    QUARANTINED = 2


def canonical_json_bytes(obj: Any) -> bytes:
    """Encode obj as strict RFC 8785-style canonical JSON UTF-8 bytes without NaN/Infinity."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def compute_request_digest(tool_name: str, arguments: Any) -> str:
    """Compute lowercase SHA-256 hex digest over {"tool_name": tool_name, "arguments": arguments}."""
    if not isinstance(tool_name, str) or not tool_name.strip():
        raise ValueError("tool_name must be a non-empty string")
    payload = {"tool_name": tool_name.strip(), "arguments": arguments}
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def compute_jcs_args_sha256(arguments: dict[str, Any]) -> str:
    """Compute canonical JSON SHA-256 digest rejecting NaN/Infinity/non-JSON types."""
    canonical = json.dumps(
        arguments,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _normalize_hmac_secret(hmac_secret: str | bytes) -> bytes:
    if isinstance(hmac_secret, (bytes, bytearray)):
        secret_bytes = bytes(hmac_secret)
    elif isinstance(hmac_secret, str):
        secret_bytes = hmac_secret.encode("utf-8")
    else:
        raise ValueError("hmac_secret must be str or bytes")
    if len(secret_bytes) < 32:
        raise ValueError("hmac_secret must be at least 32 bytes")
    return secret_bytes


def sign_receipt(
    hmac_secret: str | bytes,
    receipt: AegisExecutionReceipt | dict[str, Any],
) -> str:
    """Compute lowercase hex HMAC-SHA256 signature over canonical receipt fields."""
    secret_bytes = _normalize_hmac_secret(hmac_secret)
    if isinstance(receipt, AegisExecutionReceipt):
        fields: dict[str, Any] = {
            "lease_id": receipt.lease_id,
            "args_sha256": receipt.args_sha256,
            "outcome": receipt.outcome,
            "timestamp": receipt.timestamp,
            "attempt_id": receipt.attempt_id,
            "request_digest": receipt.request_digest,
        }
    elif isinstance(receipt, dict):
        fields = {
            "lease_id": receipt.get("lease_id"),
            "args_sha256": receipt.get("args_sha256"),
            "outcome": receipt.get("outcome"),
            "timestamp": receipt.get("timestamp"),
            "attempt_id": receipt.get("attempt_id"),
            "request_digest": receipt.get("request_digest"),
        }
    else:
        raise ValueError("receipt must be AegisExecutionReceipt or dict")
    return hmac.new(secret_bytes, canonical_json_bytes(fields), hashlib.sha256).hexdigest()


class AegisDecisionEnvelope(BaseModel):
    """Decision envelope sent from ArchonCoreX to Aegis Action Firewall (POST /v1/leases/mint)."""

    tenant_id: str = Field(..., min_length=1)
    agent_id: str = Field(..., min_length=1)
    session_id: str = Field(..., min_length=1)
    taint_watermark: Literal["CLEAN", "TAINTED"]
    trust_level: Literal["HIGH", "LOW"]
    tool_name: str = Field(..., min_length=1)
    args_sha256: str = Field(..., min_length=64, max_length=64)
    approval_id: str | None = None
    approval_consumed_at: str | None = None
    ttl_seconds: int = Field(default=15, ge=1, le=300)
    policy_override: bool = False


class AegisExecutionReceipt(BaseModel):
    """Append-only execution receipt returned by Aegis after atomic lease burn."""

    lease_id: str = Field(..., min_length=1)
    args_sha256: str = Field(..., min_length=64, max_length=64)
    outcome: Literal["EXECUTED", "DENIED", "EXPIRED", "OUTCOME_UNKNOWN"]
    timestamp: str = Field(..., min_length=1)
    aegis_signature: str | None = None
    attempt_id: str | None = None
    request_digest: str | None = None


class ProvenanceHopEnvelope(BaseModel):
    """Signed provenance envelope compatible with Aegis `ProvenanceEnvelope` and `X-Aegis-Provenance`."""

    tenant_id: str = Field(..., min_length=1)
    origin_node_id: str = Field(..., min_length=1)
    target_node_id: str = Field(..., min_length=1)
    origin_integrity: IntegrityLevel
    origin_epoch: int = Field(..., ge=1)
    request_digest: str = Field(..., min_length=64, max_length=64)
    nonce: str = Field(..., min_length=1)
    issued_at_ts: float
    signature_hex: str = Field(..., min_length=64, max_length=64)

    @classmethod
    def create_signed(
        cls,
        hmac_secret: bytes,
        *,
        tenant_id: str,
        origin_node_id: str,
        target_node_id: str,
        origin_integrity: IntegrityLevel | str,
        origin_epoch: int,
        tool_name: str,
        raw_arguments: Any,
        nonce: str | None = None,
        issued_at_ts: float | None = None,
    ) -> "ProvenanceHopEnvelope":
        if not isinstance(hmac_secret, (bytes, bytearray)) or len(hmac_secret) < 32:
            raise ValueError("hmac_secret must be at least 32 bytes")
        if isinstance(origin_integrity, str):
            norm = origin_integrity.strip().upper()
            integrity = IntegrityLevel.HIGH if norm in {"HIGH", "CLEAN"} else (
                IntegrityLevel.QUARANTINED if norm == "QUARANTINED" else IntegrityLevel.LOW
            )
        else:
            integrity = IntegrityLevel(origin_integrity)

        ts = float(time.time() if issued_at_ts is None else issued_at_ts)
        hop_nonce = nonce or uuid.uuid4().hex
        req_digest = compute_request_digest(tool_name, raw_arguments)
        signed_bytes = canonical_json_bytes(
            {
                "tenant_id": tenant_id,
                "origin_node_id": origin_node_id,
                "target_node_id": target_node_id,
                "origin_integrity": int(integrity),
                "origin_epoch": int(origin_epoch),
                "request_digest": req_digest,
                "nonce": hop_nonce,
                "issued_at_ts": ts,
            }
        )
        sig = hmac.new(bytes(hmac_secret), signed_bytes, hashlib.sha256).hexdigest()
        return cls(
            tenant_id=tenant_id,
            origin_node_id=origin_node_id,
            target_node_id=target_node_id,
            origin_integrity=integrity,
            origin_epoch=int(origin_epoch),
            request_digest=req_digest,
            nonce=hop_nonce,
            issued_at_ts=ts,
            signature_hex=sig,
        )

    def to_wire_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "origin_node_id": self.origin_node_id,
            "target_node_id": self.target_node_id,
            "origin_integrity": int(self.origin_integrity),
            "origin_epoch": self.origin_epoch,
            "request_digest": self.request_digest,
            "nonce": self.nonce,
            "issued_at_ts": self.issued_at_ts,
            "signature_hex": self.signature_hex,
        }

    def to_header_value(self) -> str:
        raw = canonical_json_bytes(self.to_wire_dict())
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    def to_headers(self) -> dict[str, str]:
        return {"X-Aegis-Provenance": self.to_header_value()}


def dispatch_with_receipt(
    *,
    lease_id: str,
    tool_name: str,
    raw_arguments: Any,
    executor: Any,
    attempt_id: str | None = None,
    timestamp: str | None = None,
    hmac_secret: str | bytes | None = None,
) -> tuple[Any | None, AegisExecutionReceipt]:
    """Execute upstream tool call and bind attempt_id + pre-redaction request_digest on commit.

    If the upstream transport drops or times out (TimeoutError / ConnectionError / OSError /
    httpx.TimeoutException / httpx.TransportError), the receipt is recorded fail-safe as
    OUTCOME_UNKNOWN so callers never fabricate EXECUTED.
    """
    att_id = attempt_id or f"att_{uuid.uuid4().hex[:12]}"
    req_digest = compute_request_digest(tool_name, raw_arguments)
    args_sha = compute_jcs_args_sha256(
        raw_arguments if isinstance(raw_arguments, dict) else {"value": raw_arguments}
    )
    ts = timestamp or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    try:
        result = executor()
        receipt = AegisExecutionReceipt(
            lease_id=lease_id,
            args_sha256=args_sha,
            outcome="EXECUTED",
            timestamp=ts,
            attempt_id=att_id,
            request_digest=req_digest,
        )
        if hmac_secret is not None:
            receipt = receipt.model_copy(
                update={"aegis_signature": sign_receipt(hmac_secret, receipt)}
            )
        return result, receipt
    except (
        TimeoutError,
        ConnectionError,
        OSError,
        httpx.TimeoutException,
        httpx.TransportError,
    ):
        receipt = AegisExecutionReceipt(
            lease_id=lease_id,
            args_sha256=args_sha,
            outcome="OUTCOME_UNKNOWN",
            timestamp=ts,
            attempt_id=att_id,
            request_digest=req_digest,
        )
        if hmac_secret is not None:
            receipt = receipt.model_copy(
                update={"aegis_signature": sign_receipt(hmac_secret, receipt)}
            )
        return None, receipt


class AegisLeaseClient:
    """HTTP adapter for minting Aegis execution leases and recording receipts."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:9000",
        *,
        bearer_token: str | None = None,
        timeout_seconds: float = 5.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.bearer_token = bearer_token
        self.timeout_seconds = timeout_seconds
        self.transport = transport

    @staticmethod
    def build_envelope(
        *,
        tenant_id: str,
        agent_id: str,
        session_id: str,
        taint_status: str,
        tool_name: str,
        arguments: dict[str, Any],
        approval_id: str | None = None,
        approval_consumed_at: str | None = None,
        ttl_seconds: int = 15,
        policy_override: bool = False,
    ) -> AegisDecisionEnvelope:
        is_tainted = taint_status.upper() == "TAINTED"
        return AegisDecisionEnvelope(
            tenant_id=tenant_id,
            agent_id=agent_id,
            session_id=session_id,
            taint_watermark="TAINTED" if is_tainted else "CLEAN",
            trust_level="LOW" if is_tainted else "HIGH",
            tool_name=tool_name,
            args_sha256=compute_jcs_args_sha256(arguments),
            approval_id=approval_id,
            approval_consumed_at=approval_consumed_at,
            ttl_seconds=ttl_seconds,
            policy_override=policy_override,
        )

    def mint_lease(self, envelope: AegisDecisionEnvelope) -> dict[str, Any]:
        """Request a single-use execution lease from mock/external adapter POST /v1/leases/mint.

        Note: `aegis_firewall.mesh` verifies inline hops via signed `X-Aegis-Provenance` headers
        rather than this HTTP endpoint; `policy_override` defaults to False and never bypasses
        cryptographic verification in `ProvenanceHopEnvelope`.
        """
        if envelope.taint_watermark == "TAINTED" and not envelope.policy_override:
            raise PermissionError(
                "Fail-closed: cannot mint Aegis execution lease for TAINTED session without explicit policy_override."
            )
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"

        with httpx.Client(
            base_url=self.base_url,
            timeout=self.timeout_seconds,
            transport=self.transport,
            follow_redirects=False,
        ) as client:
            resp = client.post("/v1/leases/mint", json=envelope.model_dump(), headers=headers)
            resp.raise_for_status()
            return resp.json()

    @staticmethod
    def build_provenance_headers(
        hmac_secret: bytes,
        *,
        tenant_id: str,
        origin_node_id: str,
        target_node_id: str,
        origin_integrity: IntegrityLevel | str,
        origin_epoch: int,
        tool_name: str,
        raw_arguments: Any,
        nonce: str | None = None,
        issued_at_ts: float | None = None,
    ) -> dict[str, str]:
        """Build signed X-Aegis-Provenance HTTP headers for service-edge verification."""
        env = ProvenanceHopEnvelope.create_signed(
            hmac_secret,
            tenant_id=tenant_id,
            origin_node_id=origin_node_id,
            target_node_id=target_node_id,
            origin_integrity=origin_integrity,
            origin_epoch=origin_epoch,
            tool_name=tool_name,
            raw_arguments=raw_arguments,
            nonce=nonce,
            issued_at_ts=issued_at_ts,
        )
        return env.to_headers()

    @staticmethod
    def attach_receipt(
        session_manager: WorkflowSessionManager,
        *,
        tenant_id: str,
        session_id: str,
        tool_name: str,
        receipt: AegisExecutionReceipt,
        hmac_secret: str | bytes,
        expected_request_digest: str | None = None,
        expected_args_sha256: str | None = None,
        sent_envelope: ProvenanceHopEnvelope | AegisDecisionEnvelope | None = None,
        taint_propagated: bool | None = None,
    ) -> dict[str, Any] | None:
        """Verify receipt HMAC + digest bindings fail-closed, then record in workflow_context.

        Raises ValueError without mutating session state if signature or digest checks fail.
        """
        if not isinstance(receipt.aegis_signature, str) or not receipt.aegis_signature.strip():
            raise ValueError("RECEIPT_INVALID_SIGNATURE")

        expected_sig = sign_receipt(hmac_secret, receipt)
        if not hmac.compare_digest(expected_sig, receipt.aegis_signature.strip().lower()):
            raise ValueError("RECEIPT_INVALID_SIGNATURE")

        req_digest_expected = expected_request_digest
        args_sha_expected = expected_args_sha256
        if isinstance(sent_envelope, ProvenanceHopEnvelope) and req_digest_expected is None:
            req_digest_expected = sent_envelope.request_digest
        if isinstance(sent_envelope, AegisDecisionEnvelope) and args_sha_expected is None:
            args_sha_expected = sent_envelope.args_sha256

        if req_digest_expected is not None:
            if (
                not isinstance(receipt.request_digest, str)
                or not receipt.request_digest.strip()
                or not hmac.compare_digest(
                    receipt.request_digest.strip().lower(),
                    req_digest_expected.strip().lower(),
                )
            ):
                raise ValueError("RECEIPT_REQUEST_DIGEST_MISMATCH")

        if args_sha_expected is not None:
            if not hmac.compare_digest(
                receipt.args_sha256.strip().lower(),
                args_sha_expected.strip().lower(),
            ):
                raise ValueError("RECEIPT_ARGS_SHA256_MISMATCH")

        effective_taint = (
            receipt.outcome == "OUTCOME_UNKNOWN"
            if taint_propagated is None
            else bool(taint_propagated)
        )
        summary: dict[str, Any] = {
            "aegis_lease_id": receipt.lease_id,
            "aegis_args_sha256": receipt.args_sha256,
            "aegis_outcome": receipt.outcome,
        }
        if receipt.attempt_id is not None:
            summary["aegis_attempt_id"] = receipt.attempt_id
        if receipt.request_digest is not None:
            summary["aegis_request_digest"] = receipt.request_digest
        return session_manager.record_step(
            tenant_id=tenant_id,
            session_id=session_id,
            tool_name=tool_name,
            decision="ALLOW" if receipt.outcome == "EXECUTED" else "DENY",
            rule_id=f"aegis.lease.{receipt.outcome.lower()}",
            taint_propagated=effective_taint,
            provenance_source=(
                f"aegis:{receipt.lease_id}:{receipt.outcome}" if effective_taint else None
            ),
            sanitized_summary=summary,
        )
