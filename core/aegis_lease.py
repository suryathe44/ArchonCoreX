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


def compute_jcs_args_sha256(arguments: dict[str, Any]) -> str:
    """Compute canonical JSON SHA-256 digest rejecting NaN/Infinity/non-JSON types."""
    canonical = json.dumps(
        arguments,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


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
    outcome: Literal["EXECUTED", "DENIED", "EXPIRED"]
    timestamp: str = Field(..., min_length=1)
    aegis_signature: str | None = None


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
        """Request a single-use execution lease from Aegis POST /v1/leases/mint."""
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
        ) as client:
            resp = client.post("/v1/leases/mint", json=envelope.model_dump(), headers=headers)
            resp.raise_for_status()
            return resp.json()

    @staticmethod
    def attach_receipt(
        session_manager: WorkflowSessionManager,
        *,
        tenant_id: str,
        session_id: str,
        tool_name: str,
        receipt: AegisExecutionReceipt,
    ) -> dict[str, Any] | None:
        """Attach an Aegis execution receipt to ArchonCoreX workflow_context."""
        return session_manager.record_step(
            tenant_id=tenant_id,
            session_id=session_id,
            tool_name=tool_name,
            decision="ALLOW" if receipt.outcome == "EXECUTED" else "DENY",
            rule_id=f"aegis.lease.{receipt.outcome.lower()}",
            taint_propagated=False,
            sanitized_summary={
                "aegis_lease_id": receipt.lease_id,
                "aegis_args_sha256": receipt.args_sha256,
                "aegis_outcome": receipt.outcome,
            },
        )
