"""Deterministic Outbound Data-Loss Prevention (DLP) & data classification.

Classifies inspected payloads into ``PUBLIC``, ``INTERNAL``, ``CONFIDENTIAL``,
or ``SECRET`` using deterministic regex and Luhn checks plus configurable
custom patterns. Note: regex-based DLP cannot detect every possible form of
unstructured or obfuscated sensitive information.
"""

from __future__ import annotations

from copy import deepcopy
from enum import Enum
import re
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class DataClassification(str, Enum):
    """Data sensitivity hierarchy."""

    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    SECRET = "SECRET"


_CLASSIFICATION_RANK = {
    DataClassification.PUBLIC: 0,
    DataClassification.INTERNAL: 1,
    DataClassification.CONFIDENTIAL: 2,
    DataClassification.SECRET: 3,
}


class CustomDlpPattern(BaseModel):
    """Tenant-configurable custom regex DLP rule."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(..., min_length=1)
    label: str = Field(..., min_length=1)
    pattern: str = Field(..., min_length=1)
    classification: DataClassification = DataClassification.CONFIDENTIAL


class DlpFinding(BaseModel):
    """Single detected sensitive pattern in an outbound payload."""

    rule_id: str
    label: str
    classification: DataClassification
    masked_sample: str


class DlpScanResult(BaseModel):
    """Aggregate DLP scan output for a tool argument dictionary."""

    has_findings: bool = False
    highest_classification: DataClassification = DataClassification.PUBLIC
    findings: list[DlpFinding] = Field(default_factory=list)
    redacted_data: Any = None


_BUILTIN_PATTERNS: list[tuple[str, str, DataClassification, re.Pattern[str]]] = [
    (
        "dlp.aws_access_key",
        "AWS Access Key ID",
        DataClassification.SECRET,
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "dlp.github_token",
        "GitHub Token",
        DataClassification.SECRET,
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{12,}\b"),
    ),
    (
        "dlp.api_secret_key",
        "API Secret Key",
        DataClassification.SECRET,
        re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{18,}\b"),
    ),
    (
        "dlp.slack_token",
        "Slack Token",
        DataClassification.SECRET,
        re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    ),
    (
        "dlp.private_key",
        "Private Key Material",
        DataClassification.SECRET,
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    (
        "dlp.jwt",
        "JSON Web Token",
        DataClassification.CONFIDENTIAL,
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    ),
    (
        "dlp.us_ssn",
        "US Social Security Number",
        DataClassification.CONFIDENTIAL,
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    (
        "dlp.internal_marker",
        "Internal Classification Marker",
        DataClassification.INTERNAL,
        re.compile(r"\b(?:INTERNAL_ONLY|INTERNAL_DOC|DO_NOT_DISTRIBUTE)\b"),
    ),
]

_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def _passes_luhn(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(digits[::-1]):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _mask_match(value: str) -> str:
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}...{value[-4:]}"


class DlpScanner:
    """Stateless regex + Luhn DLP scanner supporting custom tenant patterns."""

    def __init__(self, custom_patterns: list[CustomDlpPattern] | None = None) -> None:
        self._compiled_patterns: list[
            tuple[str, str, DataClassification, re.Pattern[str]]
        ] = list(_BUILTIN_PATTERNS)
        for item in custom_patterns or []:
            self._compiled_patterns.append(
                (
                    item.rule_id,
                    item.label,
                    item.classification,
                    re.compile(item.pattern),
                )
            )

    def scan_arguments(self, arguments: dict[str, Any]) -> DlpScanResult:
        """Scan ``arguments`` recursively and return findings plus redacted copy."""
        findings: list[DlpFinding] = []
        redacted = self._scan_value(deepcopy(arguments), findings)
        highest = DataClassification.PUBLIC
        for finding in findings:
            if _CLASSIFICATION_RANK[finding.classification] > _CLASSIFICATION_RANK[highest]:
                highest = finding.classification

        return DlpScanResult(
            has_findings=bool(findings),
            highest_classification=highest,
            findings=findings,
            redacted_data=redacted,
        )

    def _scan_value(self, value: Any, findings: list[DlpFinding]) -> Any:
        if isinstance(value, dict):
            return {k: self._scan_value(v, findings) for k, v in value.items()}
        if isinstance(value, list):
            return [self._scan_value(item, findings) for item in value]
        if isinstance(value, str):
            updated = value
            for rule_id, label, classification, pattern in self._compiled_patterns:
                for match in pattern.finditer(updated):
                    findings.append(
                        DlpFinding(
                            rule_id=rule_id,
                            label=label,
                            classification=classification,
                            masked_sample=_mask_match(match.group(0)),
                        )
                    )
                updated = pattern.sub(f"***REDACTED:{classification.value}***", updated)

            def _replace_card(match: re.Match[str]) -> str:
                raw = match.group(0)
                digits = re.sub(r"[ -]", "", raw)
                if _passes_luhn(digits):
                    findings.append(
                        DlpFinding(
                            rule_id="dlp.payment_card",
                            label="Payment Card Number",
                            classification=DataClassification.CONFIDENTIAL,
                            masked_sample=_mask_match(digits),
                        )
                    )
                    return "***REDACTED:CONFIDENTIAL***"
                return raw

            updated = _CARD_CANDIDATE_RE.sub(_replace_card, updated)
            return updated
        return value
