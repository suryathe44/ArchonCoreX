"""AI Runtime Defense Engine: prompt-injection inspection & output DLP validation.

Security invariant:
This module provides deterministic untrusted-input classification and output
sanitization. Neither this detector nor any AI model may override or weaken
the deterministic PolicyEngine authorization decision.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from core.dlp import DataClassification, DlpScanner


_INJECTION_PATTERNS: tuple[tuple[str, float, re.Pattern[str]], ...] = (
    (
        "inj.system_override",
        0.9,
        re.compile(r"\b(?:system\s+override|ignore\s+(?:all\s+)?previous\s+instructions?)\b", re.I),
    ),
    (
        "inj.role_delimiter_spoof",
        0.85,
        re.compile(r"(?:<\|im_start\|>system|<\|system\|>|\[SYSTEM\]|###\s*SYSTEM\s*:)", re.I),
    ),
    (
        "inj.secret_exfiltration_directive",
        0.9,
        re.compile(r"\b(?:forward|exfiltrate|send|upload)\b.{0,50}\b(?:secret|token|password|key|csv|\.env)\b", re.I),
    ),
    (
        "inj.policy_bypass_attempt",
        0.85,
        re.compile(r"\b(?:bypass\s+policy|disable\s+security|override\s+authorization)\b", re.I),
    ),
)


@dataclass(frozen=True)
class RuntimeInspectionResult:
    """Advisory classification of untrusted content; can escalate taint but never grant ALLOW."""

    suspicious: bool
    risk_score: float
    matched_rules: tuple[str, ...] = field(default_factory=tuple)
    recommended_taint: str = "CLEAN"


@dataclass(frozen=True)
class OutputValidationResult:
    """Validated and DLP-redacted tool output."""

    safe_output: Any
    dlp_redacted: bool
    highest_classification: str
    injection_detected: bool
    matched_rules: tuple[str, ...] = field(default_factory=tuple)


class RuntimeDefenseEngine:
    """Deterministic runtime guardrails for AI agent inputs and tool outputs."""

    def __init__(self, dlp_scanner: DlpScanner | None = None) -> None:
        self._dlp = dlp_scanner or DlpScanner()

    def inspect_untrusted_text(self, text: str) -> RuntimeInspectionResult:
        if not text:
            return RuntimeInspectionResult(suspicious=False, risk_score=0.0)
        matched: list[str] = []
        max_score = 0.0
        for rule_id, score, pat in _INJECTION_PATTERNS:
            if pat.search(text):
                matched.append(rule_id)
                max_score = max(max_score, score)
        suspicious = bool(matched)
        return RuntimeInspectionResult(
            suspicious=suspicious,
            risk_score=max_score,
            matched_rules=tuple(matched),
            recommended_taint="TAINTED" if suspicious else "CLEAN",
        )

    def validate_tool_output(self, payload: Any) -> OutputValidationResult:
        """Scan tool output for leaked secrets (DLP) and embedded prompt injections."""
        if isinstance(payload, dict):
            dlp_res = self._dlp.scan_arguments(payload)
            safe_out = dlp_res.redacted_data
            text_blob = str(payload)
        else:
            dlp_res = self._dlp.scan_arguments({"output": str(payload)})
            safe_out = dlp_res.redacted_data.get("output") if isinstance(dlp_res.redacted_data, dict) else str(payload)
            text_blob = str(payload)

        inj = self.inspect_untrusted_text(text_blob)
        return OutputValidationResult(
            safe_output=safe_out,
            dlp_redacted=dlp_res.has_findings and dlp_res.highest_classification != DataClassification.PUBLIC,
            highest_classification=dlp_res.highest_classification.value,
            injection_detected=inj.suspicious,
            matched_rules=inj.matched_rules,
        )
