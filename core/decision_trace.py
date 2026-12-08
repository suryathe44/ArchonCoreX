"""Deterministic Explainable Decision Traces for ArchonCoreX V2.1.

All trace fields and explanations are produced deterministically from
authentication, policy, taint, DLP, and approval state—completely independent
of any LLM output.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class DecisionCheckStep(BaseModel):
    """Single deterministic verification stage in the security pipeline."""

    stage: str
    passed: bool
    outcome: str  # PASS | DENY | REQUIRE_APPROVAL | SKIPPED | SIMULATED
    rule_id: str
    detail: str


class ExplainableDecisionTrace(BaseModel):
    """Full end-to-end security decision trace for a tool call or simulation."""

    correlation_id: str = ""
    dry_run: bool = False
    simulated: bool = False
    tenant_id: str
    agent_id: str
    role: str = "agent"
    session_id: str
    tool_name: str
    policy_version: str
    taint_status: str
    dlp_classification: str = "PUBLIC"
    final_decision: str
    executed: bool = False
    triggered_rules: list[str] = Field(default_factory=list)
    failure_reasons: list[str] = Field(default_factory=list)
    checks: list[DecisionCheckStep] = Field(default_factory=list)
