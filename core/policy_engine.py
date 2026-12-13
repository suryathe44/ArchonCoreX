"""Deterministic Pydantic-validated policy engine for ArchonCoreX V2."""

from __future__ import annotations

from collections import defaultdict, deque
from email.utils import parseaddr
from enum import Enum
import fnmatch
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import socket
from threading import Lock
import time
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
import yaml

from core.decision_trace import DecisionCheckStep, ExplainableDecisionTrace
from core.dlp import CustomDlpPattern, DataClassification, DlpScanner
from core.taint_tracker import TaintStatus, TaintTracker


class Decision(str, Enum):
    """Policy evaluation outcomes."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"


class PolicyMode(str, Enum):
    """Execution enforcement mode for a tenant policy."""

    ENFORCE = "enforce"
    SHADOW = "shadow"


class RateLimitConfig(BaseModel):
    """Per-session rate limit settings."""

    model_config = ConfigDict(extra="forbid")

    requests_per_minute: int = Field(default=30, ge=1, le=10000)
    window_seconds: int = Field(default=60, ge=1, le=3600)
    max_tool_calls_per_session: int = Field(default=100, ge=1, le=100000)


class TaintPolicyConfig(BaseModel):
    """Lethal-trifecta taint enforcement configuration."""

    model_config = ConfigDict(extra="forbid")

    taint_sources: list[str] = Field(default_factory=lambda: ["http_get"])
    blocked_when_tainted: list[str] = Field(
        default_factory=lambda: ["http_post", "send_email", "run_shell"]
    )
    allow_manual_override: bool = True


class DlpPolicyConfig(BaseModel):
    """Outbound DLP / secret-leak scanning policy."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    action: Decision = Decision.DENY
    scan_tools: list[str] = Field(default_factory=lambda: ["http_post", "send_email", "run_shell"])
    custom_patterns: list[CustomDlpPattern] = Field(default_factory=list)


class ScopedRuleOverride(BaseModel):
    """Per-agent or per-session policy restrictions."""

    model_config = ConfigDict(extra="forbid")

    allowed_tools: list[str] | None = None
    denied_tools: list[str] = Field(default_factory=list)
    require_approval_tools: list[str] = Field(default_factory=list)
    requests_per_minute: int | None = Field(default=None, ge=1, le=10000)


class ReadFilePolicy(BaseModel):
    """Constraints for ``read_file``."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    action: Decision = Decision.ALLOW
    base_dir: str = "./sandbox_workspace"
    allow_symlinks: bool = False
    max_file_size_bytes: int = Field(default=1_048_576, ge=1)
    allowed_paths: list[str] = Field(default_factory=list)


class HttpPolicy(BaseModel):
    """Constraints for ``http_get`` and ``http_post``."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    action: Decision = Decision.ALLOW
    allowed_schemes: list[str] = Field(default_factory=lambda: ["https", "http"])
    allowed_domains: list[str] = Field(default_factory=list)
    approval_required_domains: list[str] = Field(default_factory=list)
    trusted_domains: list[str] = Field(default_factory=list)
    allowed_path_prefixes: list[str] = Field(default_factory=list)
    blocked_path_prefixes: list[str] = Field(default_factory=list)
    block_private_ips: bool = True
    require_dns_resolution: bool = False
    taint_on_call: bool = False
    live_execution: bool = False
    allow_redirects: bool = False
    max_redirects: int = Field(default=0, ge=0, le=5)
    max_response_bytes: int = Field(default=1_048_576, ge=128, le=10_485_760)

    @field_validator("allowed_schemes")
    @classmethod
    def normalize_schemes(cls, values: list[str]) -> list[str]:
        return [v.lower().strip() for v in values]


class SendEmailPolicy(BaseModel):
    """Constraints for ``send_email``."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    action: Decision = Decision.ALLOW
    allowed_recipient_domains: list[str] = Field(default_factory=list)
    approval_required_domains: list[str] = Field(default_factory=list)
    max_recipients: int = Field(default=5, ge=1, le=100)


class RunShellPolicy(BaseModel):
    """Constraints for ``run_shell``."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    action: Decision = Decision.DENY
    allowed_commands: list[str] = Field(default_factory=list)
    forbidden_tokens: list[str] = Field(
        default_factory=lambda: [";", "&&", "||", "|", "$(", "`", ">", "<", "\n", "\r", "&"]
    )


class SystemControlPolicy(BaseModel):
    """Constraints for Bionic/DemonAI local ``system_control`` actions."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = True
    action: Decision = Decision.ALLOW
    allowed_actions: list[str] = Field(
        default_factory=lambda: [
            "system_status",
            "active_window",
            "list_processes",
            "battery_status",
            "open_notepad",
            "open_calculator",
            "open_explorer",
            "volume_up",
            "volume_down",
            "volume_mute",
            "media_play_pause",
        ]
    )
    approval_required_actions: list[str] = Field(default_factory=lambda: ["screenshot_clipboard"])


class ToolsConfig(BaseModel):
    """Supported tool policy blocks."""

    model_config = ConfigDict(extra="forbid")

    read_file: ReadFilePolicy = Field(default_factory=ReadFilePolicy)
    http_get: HttpPolicy = Field(default_factory=HttpPolicy)
    http_post: HttpPolicy = Field(default_factory=HttpPolicy)
    send_email: SendEmailPolicy = Field(default_factory=SendEmailPolicy)
    run_shell: RunShellPolicy = Field(default_factory=RunShellPolicy)
    system_control: SystemControlPolicy = Field(default_factory=SystemControlPolicy)


class SecurityPolicy(BaseModel):
    """Top-level validated V2 policy schema."""

    model_config = ConfigDict(extra="forbid")

    version: str = "2.0"
    policy_version: int = Field(default=1, ge=1)
    mode: PolicyMode = PolicyMode.ENFORCE
    default_action: Decision = Decision.DENY
    max_payload_bytes: int = Field(default=65_536, ge=64, le=10_485_760)
    request_timeout_seconds: float = Field(default=10.0, gt=0.1, le=120.0)
    approval_ttl_seconds: int = Field(default=300, ge=10, le=86_400)
    rate_limits: RateLimitConfig = Field(default_factory=RateLimitConfig)
    taint_policy: TaintPolicyConfig = Field(default_factory=TaintPolicyConfig)
    dlp: DlpPolicyConfig = Field(default_factory=DlpPolicyConfig)
    agent_policies: dict[str, ScopedRuleOverride] = Field(default_factory=dict)
    session_policies: dict[str, ScopedRuleOverride] = Field(default_factory=dict)
    tools: ToolsConfig = Field(default_factory=ToolsConfig)


class ReadFileArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str


class HttpGetArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str
    headers: dict[str, str] | None = None


class HttpPostArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str
    headers: dict[str, str] | None = None
    body: Any = None
    data: Any = None


class SendEmailArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    to: str | list[str]
    subject: str = ""
    body: str = ""


class RunShellArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    command: str


class SystemControlArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action_name: str
    detail: str = ""


_TOOL_ARG_SCHEMAS: dict[str, type[BaseModel]] = {
    "read_file": ReadFileArgs,
    "http_get": HttpGetArgs,
    "http_post": HttpPostArgs,
    "send_email": SendEmailArgs,
    "run_shell": RunShellArgs,
    "system_control": SystemControlArgs,
}


class PolicyEvaluation(BaseModel):
    """Immutable decision output returned by ``PolicyEngine.evaluate``."""

    decision: Decision
    enforced_decision: Decision
    reason: str
    rule_id: str
    taint_status: str = TaintStatus.CLEAN.value
    mode: PolicyMode = PolicyMode.ENFORCE
    policy_version: str = "1"
    simulated: bool = False
    dlp_classification: str = DataClassification.PUBLIC.value
    agent_id: str = "unknown"


_LOCAL_SSRF_HOSTS = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
}

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_ALWAYS_FORBIDDEN_SHELL_TOKENS = (";", "&&", "||", "|", "$(", "`", ">", "<", "\n", "\r", "&", "\x00")


def _domain_matches(hostname: str, pattern: str) -> bool:
    host = hostname.rstrip(".").lower()
    pat = pattern.rstrip(".").lower()
    if not host or not pat:
        return False
    if pat.startswith("*."):
        suffix = pat[2:]
        return host.endswith(f".{suffix}") and len(host) > len(suffix) + 1
    return host == pat


def _is_ip_or_obfuscated_ip(hostname: str) -> bool:
    """Detect raw IPv4/IPv6 literals as well as decimal/hex/octal obfuscated IPs."""
    cleaned = hostname.strip().strip("[]").split("%")[0]
    if not cleaned:
        return True
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        pass

    parts = cleaned.split(".")
    if len(parts) <= 4 and all(part != "" for part in parts):
        numeric_parts = 0
        for part in parts:
            try:
                if part.lower().startswith("0x"):
                    int(part, 16)
                    numeric_parts += 1
                elif part.startswith("0") and len(part) > 1 and all(c in "01234567" for c in part):
                    int(part, 8)
                    numeric_parts += 1
                elif part.isdigit():
                    int(part, 10)
                    numeric_parts += 1
            except ValueError:
                break
        if numeric_parts == len(parts):
            return True

    return False


def _is_non_public_ip(ip_str: str) -> bool:
    """Reject private, loopback, link-local, multicast, reserved, and IPv4-mapped IPv6."""
    ip_obj = ipaddress.ip_address(ip_str.split("%")[0])
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return _is_non_public_ip(str(ip_obj.ipv4_mapped))
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or getattr(ip_obj, "is_site_local", False)
    )


def validate_public_dns(hostname: str) -> list[str]:
    """Resolve ``hostname`` and verify every returned IP is strictly public."""
    addr_info = socket.getaddrinfo(hostname, None)
    resolved: list[str] = []
    for item in addr_info:
        ip_str = item[4][0]
        if _is_non_public_ip(ip_str):
            raise ValueError(
                f"Domain '{hostname}' resolved to non-public IP '{ip_str}' (SSRF blocked)."
            )
        if ip_str not in resolved:
            resolved.append(ip_str)
    if not resolved:
        raise OSError(f"No IP addresses resolved for '{hostname}'.")
    return resolved


class PolicyEngine:
    """Deterministic policy, schema, resource, DLP, and taint evaluator."""

    def __init__(
        self,
        policy_path: str | Path | None = None,
        *,
        policy_yaml: str | None = None,
        project_root: str | Path | None = None,
        base_dir_override: str | Path | None = None,
        policy_version_override: int | None = None,
    ) -> None:
        if policy_path is None and policy_yaml is None:
            raise ValueError("Either policy_path or policy_yaml must be provided.")

        if policy_path is not None:
            self.policy_path = Path(policy_path).resolve()
            self.project_root = (
                Path(project_root).resolve()
                if project_root
                else self.policy_path.parent.parent.resolve()
            )
            self.policy_yaml_text = self.policy_path.read_text(encoding="utf-8")
        else:
            self.policy_path = Path("in_memory_policy.yaml")
            self.project_root = (
                Path(project_root).resolve() if project_root else Path.cwd().resolve()
            )
            self.policy_yaml_text = policy_yaml or ""

        self.policy = self.parse_policy_yaml(self.policy_yaml_text)
        if policy_version_override is not None:
            self.policy.policy_version = policy_version_override
        self._dlp = DlpScanner(self.policy.dlp.custom_patterns)

        if base_dir_override is not None:
            self.read_base_dir = Path(base_dir_override).resolve()
        else:
            raw_base = Path(self.policy.tools.read_file.base_dir)
            if raw_base.is_absolute():
                self.read_base_dir = raw_base.resolve()
            else:
                self.read_base_dir = (self.project_root / raw_base).resolve()

        self._rate_lock = Lock()
        self._session_windows: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._session_totals: dict[tuple[str, str], int] = defaultdict(int)

    @staticmethod
    def parse_policy_yaml(yaml_text: str) -> SecurityPolicy:
        raw_data = yaml.safe_load(yaml_text) or {}
        return SecurityPolicy.model_validate(raw_data)

    def reload_from_yaml(
        self,
        yaml_text: str,
        *,
        policy_version: int | None = None,
    ) -> SecurityPolicy:
        """Validate and hot-reload policy YAML in place."""
        new_policy = self.parse_policy_yaml(yaml_text)
        if policy_version is not None:
            new_policy.policy_version = policy_version
        self.policy = new_policy
        self.policy_yaml_text = yaml_text
        self._dlp = DlpScanner(new_policy.dlp.custom_patterns)
        return new_policy

    def _effective_rpm(self, agent_id: str, session_id: str) -> int:
        rpm = self.policy.rate_limits.requests_per_minute
        agent_ovr = self.policy.agent_policies.get(agent_id)
        if agent_ovr and agent_ovr.requests_per_minute is not None:
            rpm = min(rpm, agent_ovr.requests_per_minute)
        sess_ovr = self.policy.session_policies.get(session_id)
        if sess_ovr and sess_ovr.requests_per_minute is not None:
            rpm = min(rpm, sess_ovr.requests_per_minute)
        return rpm

    def _check_rate_limit(
        self,
        tenant_id: str,
        session_id: str,
        agent_id: str,
        *,
        dry_run: bool = False,
    ) -> tuple[bool, str]:
        now = time.monotonic()
        window = float(self.policy.rate_limits.window_seconds)
        limit = self._effective_rpm(agent_id, session_id)
        max_total = self.policy.rate_limits.max_tool_calls_per_session
        key = (tenant_id, session_id)

        with self._rate_lock:
            timestamps = self._session_windows[key]
            while timestamps and (now - timestamps[0]) > window:
                timestamps.popleft()

            if len(timestamps) >= limit:
                return (
                    False,
                    f"Rate limit exceeded for session '{session_id}': "
                    f"max {limit} requests per {int(window)}s.",
                )

            if self._session_totals[key] >= max_total:
                return (
                    False,
                    f"Session call cap exceeded for '{session_id}': "
                    f"max {max_total} total tool calls.",
                )

            if not dry_run:
                timestamps.append(now)
                self._session_totals[key] += 1
            return True, ""

    def _make_eval(
        self,
        *,
        decision: Decision,
        reason: str,
        rule_id: str,
        taint_status: str,
        agent_id: str,
        dlp_classification: str = DataClassification.PUBLIC.value,
    ) -> PolicyEvaluation:
        mode = self.policy.mode
        simulated = mode == PolicyMode.SHADOW and decision != Decision.ALLOW
        return PolicyEvaluation(
            decision=decision,
            enforced_decision=decision,
            reason=reason,
            rule_id=rule_id,
            taint_status=taint_status,
            mode=mode,
            policy_version=str(self.policy.policy_version),
            simulated=simulated,
            dlp_classification=dlp_classification,
            agent_id=agent_id,
        )

    def _check_scoped_overrides(
        self,
        *,
        scope_label: str,
        override: ScopedRuleOverride | None,
        tool_name: str,
        taint_status: str,
        agent_id: str,
    ) -> PolicyEvaluation | None:
        if override is None:
            return None
        if override.allowed_tools is not None and tool_name not in override.allowed_tools:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"{scope_label} restriction denies tool '{tool_name}'.",
                rule_id=f"{scope_label.lower()}.tool_not_allowed",
                taint_status=taint_status,
                agent_id=agent_id,
            )
        if tool_name in override.denied_tools:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"{scope_label} restriction explicitly blocks tool '{tool_name}'.",
                rule_id=f"{scope_label.lower()}.tool_denied",
                taint_status=taint_status,
                agent_id=agent_id,
            )
        if tool_name in override.require_approval_tools:
            return self._make_eval(
                decision=Decision.REQUIRE_APPROVAL,
                reason=f"{scope_label} restriction requires human approval for '{tool_name}'.",
                rule_id=f"{scope_label.lower()}.require_approval",
                taint_status=taint_status,
                agent_id=agent_id,
            )
        return None

    def evaluate(
        self,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        taint_tracker: TaintTracker | None = None,
        *,
        tenant_id: str = "default",
        agent_id: str = "unknown",
        dry_run: bool = False,
    ) -> PolicyEvaluation:
        """Deterministically evaluate ``(tenant_id, agent_id, session_id, tool_name, arguments)``."""
        evaluation, _ = self.evaluate_with_trace(
            session_id,
            tool_name,
            arguments,
            taint_tracker=taint_tracker,
            tenant_id=tenant_id,
            agent_id=agent_id,
            dry_run=dry_run,
        )
        return evaluation

    def evaluate_with_trace(
        self,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        taint_tracker: TaintTracker | None = None,
        *,
        tenant_id: str = "default",
        agent_id: str = "unknown",
        role: str = "agent",
        correlation_id: str = "",
        dry_run: bool = False,
    ) -> tuple[PolicyEvaluation, ExplainableDecisionTrace]:
        """Evaluate tool call and return both ``PolicyEvaluation`` and ``ExplainableDecisionTrace``."""
        args = arguments if isinstance(arguments, dict) else {}
        taint_status = (
            taint_tracker.get_status(session_id, tenant_id=tenant_id).value
            if taint_tracker is not None
            else TaintStatus.CLEAN.value
        )
        checks: list[DecisionCheckStep] = [
            DecisionCheckStep(
                stage="authentication",
                passed=True,
                outcome="PASS",
                rule_id="auth.verified",
                detail=f"Authenticated tenant='{tenant_id}', agent='{agent_id}', role='{role}'.",
            )
        ]
        triggered_rules: list[str] = []
        failure_reasons: list[str] = []

        def _finish(ev: PolicyEvaluation) -> tuple[PolicyEvaluation, ExplainableDecisionTrace]:
            if ev.rule_id not in triggered_rules:
                triggered_rules.append(ev.rule_id)
            if ev.decision != Decision.ALLOW and ev.reason not in failure_reasons:
                failure_reasons.append(ev.reason)
            trace = ExplainableDecisionTrace(
                correlation_id=correlation_id,
                dry_run=dry_run,
                simulated=dry_run or ev.simulated,
                tenant_id=tenant_id,
                agent_id=agent_id,
                role=role,
                session_id=session_id,
                tool_name=tool_name,
                policy_version=ev.policy_version,
                taint_status=ev.taint_status,
                dlp_classification=ev.dlp_classification,
                final_decision=ev.decision.value,
                executed=False,
                triggered_rules=triggered_rules,
                failure_reasons=failure_reasons,
                checks=checks,
            )
            return ev, trace

        if not session_id or not isinstance(session_id, str) or not session_id.strip():
            ev = self._make_eval(
                decision=Decision.DENY,
                reason="Invalid or empty session_id.",
                rule_id="session.invalid",
                taint_status=taint_status,
                agent_id=agent_id,
            )
            checks.append(DecisionCheckStep(stage="session", passed=False, outcome="DENY", rule_id=ev.rule_id, detail=ev.reason))
            return _finish(ev)

        payload_bytes = len(json.dumps(args, default=str).encode("utf-8"))
        if payload_bytes > self.policy.max_payload_bytes:
            ev = self._make_eval(
                decision=Decision.DENY,
                reason=(
                    f"Payload size ({payload_bytes} bytes) exceeds policy limit "
                    f"({self.policy.max_payload_bytes} bytes)."
                ),
                rule_id="payload.max_bytes_exceeded",
                taint_status=taint_status,
                agent_id=agent_id,
            )
            checks.append(DecisionCheckStep(stage="payload_limit", passed=False, outcome="DENY", rule_id=ev.rule_id, detail=ev.reason))
            return _finish(ev)
        checks.append(DecisionCheckStep(stage="payload_limit", passed=True, outcome="PASS", rule_id="payload.within_limit", detail=f"{payload_bytes} bytes <= {self.policy.max_payload_bytes} bytes."))

        within_limit, rate_reason = self._check_rate_limit(
            tenant_id, session_id, agent_id, dry_run=dry_run
        )
        if not within_limit:
            ev = self._make_eval(
                decision=Decision.DENY,
                reason=rate_reason,
                rule_id="rate_limit.exceeded",
                taint_status=taint_status,
                agent_id=agent_id,
            )
            checks.append(DecisionCheckStep(stage="rate_limit", passed=False, outcome="DENY", rule_id=ev.rule_id, detail=ev.reason))
            return _finish(ev)
        checks.append(DecisionCheckStep(stage="rate_limit", passed=True, outcome="PASS", rule_id="rate_limit.ok", detail="Session within rate limit."))

        known_tools = {"read_file", "http_get", "http_post", "send_email", "run_shell", "system_control"}
        if tool_name not in known_tools:
            ev = self._make_eval(
                decision=self.policy.default_action,
                reason=f"Tool '{tool_name}' is not in the allowlist (default-deny policy).",
                rule_id="default_deny.unknown_tool",
                taint_status=taint_status,
                agent_id=agent_id,
            )
            checks.append(DecisionCheckStep(stage="policy_schema_and_params", passed=False, outcome=ev.decision.value, rule_id=ev.rule_id, detail=ev.reason))
            return _finish(ev)

        schema_cls = _TOOL_ARG_SCHEMAS[tool_name]
        try:
            schema_cls.model_validate(args)
        except ValidationError as exc:
            extra_errors = [e for e in exc.errors() if e.get("type") == "extra_forbidden"]
            if extra_errors:
                bad_keys = ", ".join(str(e["loc"][-1]) for e in extra_errors)
                ev = self._make_eval(
                    decision=Decision.DENY,
                    reason=f"Unexpected argument(s) '{bad_keys}' rejected by {tool_name} schema.",
                    rule_id=f"{tool_name}.invalid_schema",
                    taint_status=taint_status,
                    agent_id=agent_id,
                )
                checks.append(DecisionCheckStep(stage="policy_schema_and_params", passed=False, outcome="DENY", rule_id=ev.rule_id, detail=ev.reason))
                return _finish(ev)

        if tool_name == "read_file":
            eval_result = self._validate_read_file(args, taint_status, agent_id)
        elif tool_name == "http_get":
            eval_result = self._validate_http(
                tool_name, args, self.policy.tools.http_get, taint_status, agent_id
            )
        elif tool_name == "http_post":
            eval_result = self._validate_http(
                tool_name, args, self.policy.tools.http_post, taint_status, agent_id
            )
        elif tool_name == "send_email":
            eval_result = self._validate_send_email(args, taint_status, agent_id)
        elif tool_name == "system_control":
            eval_result = self._validate_system_control(args, taint_status, agent_id)
        else:
            eval_result = self._validate_run_shell(args, taint_status, agent_id)

        triggered_rules.append(eval_result.rule_id)
        checks.append(
            DecisionCheckStep(
                stage="policy_schema_and_params",
                passed=eval_result.decision != Decision.DENY,
                outcome=eval_result.decision.value,
                rule_id=eval_result.rule_id,
                detail=eval_result.reason,
            )
        )
        if eval_result.decision == Decision.DENY:
            return _finish(eval_result)

        for scope_label, ovr in (
            ("Agent", self.policy.agent_policies.get(agent_id)),
            ("Session", self.policy.session_policies.get(session_id)),
        ):
            scoped_eval = self._check_scoped_overrides(
                scope_label=scope_label,
                override=ovr,
                tool_name=tool_name,
                taint_status=taint_status,
                agent_id=agent_id,
            )
            if scoped_eval is not None:
                triggered_rules.append(scoped_eval.rule_id)
                checks.append(
                    DecisionCheckStep(
                        stage=f"{scope_label.lower()}_policy",
                        passed=scoped_eval.decision != Decision.DENY,
                        outcome=scoped_eval.decision.value,
                        rule_id=scoped_eval.rule_id,
                        detail=scoped_eval.reason,
                    )
                )
                if scoped_eval.decision == Decision.DENY:
                    return _finish(scoped_eval)
                if scoped_eval.decision == Decision.REQUIRE_APPROVAL:
                    eval_result = scoped_eval

        if taint_tracker is not None:
            blocked, taint_reason = taint_tracker.is_outbound_blocked(
                session_id,
                tool_name,
                self.policy.taint_policy.blocked_when_tainted,
                tenant_id=tenant_id,
            )
            if blocked:
                ev = self._make_eval(
                    decision=Decision.DENY,
                    reason=taint_reason,
                    rule_id=f"taint.blocked.{tool_name}",
                    taint_status=taint_status,
                    agent_id=agent_id,
                )
                checks.append(DecisionCheckStep(stage="taint_check", passed=False, outcome="DENY", rule_id=ev.rule_id, detail=ev.reason))
                return _finish(ev)
        checks.append(DecisionCheckStep(stage="taint_check", passed=True, outcome="PASS", rule_id="taint.cleared", detail=f"Session taint status '{taint_status}' permits '{tool_name}'."))

        if self.policy.dlp.enabled and tool_name in self.policy.dlp.scan_tools:
            scan = self._dlp.scan_arguments(args)
            if scan.has_findings:
                labels = ", ".join(sorted({f.label for f in scan.findings}))
                ev = self._make_eval(
                    decision=self.policy.dlp.action,
                    reason=(
                        f"Outbound DLP detected {scan.highest_classification.value} data "
                        f"({labels}) in {tool_name} payload."
                    ),
                    rule_id="dlp.sensitive_data_detected",
                    taint_status=taint_status,
                    agent_id=agent_id,
                    dlp_classification=scan.highest_classification.value,
                )
                checks.append(DecisionCheckStep(stage="dlp_scan", passed=False, outcome=ev.decision.value, rule_id=ev.rule_id, detail=ev.reason))
                return _finish(ev)
        checks.append(DecisionCheckStep(stage="dlp_scan", passed=True, outcome="PASS", rule_id="dlp.clean", detail="No sensitive DLP patterns detected."))

        return _finish(eval_result)

    def _validate_read_file(
        self, args: dict[str, Any], taint_status: str, agent_id: str
    ) -> PolicyEvaluation:
        cfg = self.policy.tools.read_file
        if not cfg.enabled:
            return self._make_eval(
                decision=Decision.DENY,
                reason="Tool 'read_file' is disabled by policy.",
                rule_id="read_file.disabled",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        raw_path = args.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return self._make_eval(
                decision=Decision.DENY,
                reason="Missing or invalid 'path' argument for read_file.",
                rule_id="read_file.invalid_args",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if "\x00" in raw_path:
            return self._make_eval(
                decision=Decision.DENY,
                reason="Null byte detected in file path.",
                rule_id="read_file.null_byte",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if raw_path.startswith("\\\\") or raw_path.startswith("//"):
            return self._make_eval(
                decision=Decision.DENY,
                reason="UNC/network paths are forbidden for read_file.",
                rule_id="read_file.unc_blocked",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        normalized_slashes = raw_path.replace("\\", "/")
        raw_parts = [part for part in normalized_slashes.split("/") if part]
        if ".." in raw_parts:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Path traversal ('..') detected in path '{raw_path}'.",
                rule_id="read_file.path_traversal",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        raw_obj = Path(raw_path)
        candidate = raw_obj if raw_obj.is_absolute() else (self.read_base_dir / raw_obj)

        if not cfg.allow_symlinks:
            check_paths: list[Path] = []
            if raw_obj.is_absolute():
                acc = Path(raw_obj.anchor) if raw_obj.anchor else Path("/")
                for part in raw_obj.parts[1:]:
                    acc = acc / part
                    check_paths.append(acc)
            else:
                acc = self.read_base_dir
                for part in raw_obj.parts:
                    acc = acc / part
                    check_paths.append(acc)

            for path_piece in check_paths:
                if os.path.islink(path_piece):
                    return self._make_eval(
                        decision=Decision.DENY,
                        reason=f"Symlinks are forbidden by policy: '{path_piece}'.",
                        rule_id="read_file.symlink_blocked",
                        taint_status=taint_status,
                        agent_id=agent_id,
                    )

        base_real = os.path.realpath(self.read_base_dir)
        target_real = os.path.realpath(candidate)

        try:
            common = os.path.commonpath([base_real, target_real])
        except ValueError:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Path '{raw_path}' escapes allowed base directory '{self.read_base_dir}'.",
                rule_id="read_file.outside_base_dir",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if common != base_real:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Path '{raw_path}' escapes allowed base directory '{self.read_base_dir}'.",
                rule_id="read_file.outside_base_dir",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if cfg.allowed_paths:
            rel = Path(target_real).relative_to(Path(base_real)).as_posix()
            if not any(fnmatch.fnmatch(rel, pat) for pat in cfg.allowed_paths):
                return self._make_eval(
                    decision=Decision.DENY,
                    reason=f"Resource path '{rel}' is not permitted by read_file.allowed_paths.",
                    rule_id="read_file.resource_not_allowed",
                    taint_status=taint_status,
                    agent_id=agent_id,
                )

        return self._make_eval(
            decision=cfg.action,
            reason=f"Path '{raw_path}' is inside allowed sandbox directory.",
            rule_id="read_file.allowed",
            taint_status=taint_status,
            agent_id=agent_id,
        )

    def _validate_http(
        self,
        tool_name: str,
        args: dict[str, Any],
        cfg: HttpPolicy,
        taint_status: str,
        agent_id: str,
    ) -> PolicyEvaluation:
        if not cfg.enabled:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Tool '{tool_name}' is disabled by policy.",
                rule_id=f"{tool_name}.disabled",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        raw_url = args.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Missing or invalid 'url' argument for {tool_name}.",
                rule_id=f"{tool_name}.invalid_url",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if any(ch.isspace() or ord(ch) < 32 for ch in raw_url):
            return self._make_eval(
                decision=Decision.DENY,
                reason="URL contains forbidden whitespace or control characters.",
                rule_id=f"{tool_name}.malformed_url",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        parsed = urlparse(raw_url)
        scheme = parsed.scheme.lower()
        if scheme not in cfg.allowed_schemes:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"URL scheme '{scheme}' is not allowed (allowed: {cfg.allowed_schemes}).",
                rule_id=f"{tool_name}.disallowed_scheme",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if parsed.username is not None or parsed.password is not None:
            return self._make_eval(
                decision=Decision.DENY,
                reason="Embedded credentials in URL are forbidden (SSRF authority confusion risk).",
                rule_id=f"{tool_name}.url_userinfo_blocked",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        hostname = (parsed.hostname or "").rstrip(".").lower()
        if not hostname:
            return self._make_eval(
                decision=Decision.DENY,
                reason="URL must include a valid hostname.",
                rule_id=f"{tool_name}.missing_host",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if _is_ip_or_obfuscated_ip(hostname):
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Raw IP addresses are blocked (SSRF protection): '{hostname}'.",
                rule_id=f"{tool_name}.raw_ip_blocked",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if (
            hostname in _LOCAL_SSRF_HOSTS
            or hostname.endswith(".localhost")
            or hostname.endswith(".local")
            or hostname.endswith(".internal")
        ):
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Local/internal hostname is blocked (SSRF protection): '{hostname}'.",
                rule_id=f"{tool_name}.local_host_blocked",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        approval_match = any(
            _domain_matches(hostname, pattern) for pattern in cfg.approval_required_domains
        )
        allow_match = any(
            _domain_matches(hostname, pattern) for pattern in cfg.allowed_domains
        )

        if not allow_match and not approval_match:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Domain '{hostname}' is not in the {tool_name} allowlist.",
                rule_id=f"{tool_name}.domain_not_allowed",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        req_path = parsed.path or "/"
        if any(req_path.startswith(pfx) for pfx in cfg.blocked_path_prefixes):
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"URL path '{req_path}' is blocked by {tool_name} resource policy.",
                rule_id=f"{tool_name}.blocked_path",
                taint_status=taint_status,
                agent_id=agent_id,
            )
        if cfg.allowed_path_prefixes and not any(
            req_path.startswith(pfx) for pfx in cfg.allowed_path_prefixes
        ):
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"URL path '{req_path}' is not in {tool_name}.allowed_path_prefixes.",
                rule_id=f"{tool_name}.path_not_allowed",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if cfg.block_private_ips:
            try:
                validate_public_dns(hostname)
            except ValueError as exc:
                return self._make_eval(
                    decision=Decision.DENY,
                    reason=str(exc),
                    rule_id=f"{tool_name}.private_ip_resolution",
                    taint_status=taint_status,
                    agent_id=agent_id,
                )
            except OSError:
                if cfg.require_dns_resolution:
                    return self._make_eval(
                        decision=Decision.DENY,
                        reason=f"DNS resolution failed for '{hostname}' and is required by policy.",
                        rule_id=f"{tool_name}.dns_resolution_failed",
                        taint_status=taint_status,
                        agent_id=agent_id,
                    )

        if approval_match and not allow_match:
            return self._make_eval(
                decision=Decision.REQUIRE_APPROVAL,
                reason=f"Domain '{hostname}' requires explicit human approval for {tool_name}.",
                rule_id=f"{tool_name}.require_approval",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        return self._make_eval(
            decision=cfg.action,
            reason=f"Domain '{hostname}' is permitted by {tool_name} allowlist.",
            rule_id=f"{tool_name}.allowed",
            taint_status=taint_status,
            agent_id=agent_id,
        )

    def _validate_send_email(
        self, args: dict[str, Any], taint_status: str, agent_id: str
    ) -> PolicyEvaluation:
        cfg = self.policy.tools.send_email
        if not cfg.enabled:
            return self._make_eval(
                decision=Decision.DENY,
                reason="Tool 'send_email' is disabled by policy.",
                rule_id="send_email.disabled",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        raw_to = args.get("to")
        if isinstance(raw_to, str):
            recipients = [raw_to]
        elif isinstance(raw_to, list) and all(isinstance(x, str) for x in raw_to):
            recipients = raw_to
        else:
            return self._make_eval(
                decision=Decision.DENY,
                reason="Missing or invalid 'to' recipient(s) for send_email.",
                rule_id="send_email.invalid_recipients",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if not recipients or len(recipients) > cfg.max_recipients:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Recipient count must be between 1 and {cfg.max_recipients}.",
                rule_id="send_email.recipient_limit",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        subject = args.get("subject", "")
        if not isinstance(subject, str) or "\r" in subject or "\n" in subject:
            return self._make_eval(
                decision=Decision.DENY,
                reason="Invalid email subject or CRLF header injection detected.",
                rule_id="send_email.header_injection",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        requires_approval = False
        for recipient in recipients:
            if "\r" in recipient or "\n" in recipient:
                return self._make_eval(
                    decision=Decision.DENY,
                    reason="CRLF header injection detected in recipient address.",
                    rule_id="send_email.header_injection",
                    taint_status=taint_status,
                    agent_id=agent_id,
                )
            _, addr = parseaddr(recipient)
            if not _EMAIL_RE.match(addr):
                return self._make_eval(
                    decision=Decision.DENY,
                    reason=f"Malformed recipient email address: '{recipient}'.",
                    rule_id="send_email.malformed_address",
                    taint_status=taint_status,
                    agent_id=agent_id,
                )
            domain = addr.split("@", 1)[1].lower()
            in_allowed = any(_domain_matches(domain, pat) for pat in cfg.allowed_recipient_domains)
            in_approval = any(_domain_matches(domain, pat) for pat in cfg.approval_required_domains)
            if not in_allowed and not in_approval:
                return self._make_eval(
                    decision=Decision.DENY,
                    reason=f"Recipient domain '{domain}' is not in the send_email allowlist.",
                    rule_id="send_email.domain_not_allowed",
                    taint_status=taint_status,
                    agent_id=agent_id,
                )
            if in_approval and not in_allowed:
                requires_approval = True

        if requires_approval:
            return self._make_eval(
                decision=Decision.REQUIRE_APPROVAL,
                reason="Email recipient domain requires explicit human approval.",
                rule_id="send_email.require_approval",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        return self._make_eval(
            decision=cfg.action,
            reason="All email recipients match allowed domains.",
            rule_id="send_email.allowed",
            taint_status=taint_status,
            agent_id=agent_id,
        )

    def _validate_run_shell(
        self, args: dict[str, Any], taint_status: str, agent_id: str
    ) -> PolicyEvaluation:
        cfg = self.policy.tools.run_shell
        command = args.get("command")
        if not isinstance(command, str) or not command.strip():
            if not cfg.enabled:
                return self._make_eval(
                    decision=Decision.DENY,
                    reason="Tool 'run_shell' is disabled by policy.",
                    rule_id="run_shell.disabled",
                    taint_status=taint_status,
                    agent_id=agent_id,
                )
            return self._make_eval(
                decision=Decision.DENY,
                reason="Missing or invalid 'command' argument for run_shell.",
                rule_id="run_shell.invalid_args",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        forbidden = set(cfg.forbidden_tokens) | set(_ALWAYS_FORBIDDEN_SHELL_TOKENS)
        for token in sorted(forbidden):
            if token in command:
                return self._make_eval(
                    decision=Decision.DENY,
                    reason=f"Command injection / shell chaining token '{token}' detected and blocked.",
                    rule_id="run_shell.chaining_blocked",
                    taint_status=taint_status,
                    agent_id=agent_id,
                )

        if not cfg.enabled:
            return self._make_eval(
                decision=Decision.DENY,
                reason="Tool 'run_shell' is disabled by default policy.",
                rule_id="run_shell.disabled",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        try:
            tokens = shlex.split(command, posix=True)
        except ValueError as exc:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Malformed shell command syntax: {exc}",
                rule_id="run_shell.malformed_command",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if not tokens:
            return self._make_eval(
                decision=Decision.DENY,
                reason="Empty command is not permitted.",
                rule_id="run_shell.empty_command",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        executable = tokens[0]
        if "/" in executable or "\\" in executable:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Explicit path executable '{executable}' is forbidden.",
                rule_id="run_shell.path_executable_blocked",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        if executable not in cfg.allowed_commands:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"Command '{executable}' is not in the read-only allowlist ({cfg.allowed_commands}).",
                rule_id="run_shell.command_not_allowed",
                taint_status=taint_status,
                agent_id=agent_id,
            )

        for arg in tokens[1:]:
            if ".." in arg.replace("\\", "/").split("/"):
                return self._make_eval(
                    decision=Decision.DENY,
                    reason="Path traversal ('..') is forbidden in run_shell arguments.",
                    rule_id="run_shell.arg_traversal_blocked",
                    taint_status=taint_status,
                    agent_id=agent_id,
                )

        decision = cfg.action if cfg.action != Decision.DENY else Decision.ALLOW
        return self._make_eval(
            decision=decision,
            reason=f"Read-only command '{executable}' is permitted by allowlist.",
            rule_id="run_shell.allowed",
            taint_status=taint_status,
            agent_id=agent_id,
        )

    def _validate_system_control(
        self, args: dict[str, Any], taint_status: str, agent_id: str
    ) -> PolicyEvaluation:
        cfg = self.policy.tools.system_control
        if not cfg.enabled:
            return self._make_eval(
                decision=Decision.DENY,
                reason="Tool 'system_control' is disabled by policy.",
                rule_id="system_control.disabled",
                taint_status=taint_status,
                agent_id=agent_id,
            )
        action_name = args.get("action_name")
        if not isinstance(action_name, str) or not action_name.strip():
            return self._make_eval(
                decision=Decision.DENY,
                reason="Missing or invalid 'action_name' argument for system_control.",
                rule_id="system_control.invalid_args",
                taint_status=taint_status,
                agent_id=agent_id,
            )
        clean_action = action_name.strip()
        if clean_action in cfg.approval_required_actions:
            return self._make_eval(
                decision=Decision.REQUIRE_APPROVAL,
                reason=f"System action '{clean_action}' requires human approval.",
                rule_id="system_control.approval_required",
                taint_status=taint_status,
                agent_id=agent_id,
            )
        if clean_action not in cfg.allowed_actions:
            return self._make_eval(
                decision=Decision.DENY,
                reason=f"System action '{clean_action}' is not in the allowlist.",
                rule_id="system_control.action_not_allowed",
                taint_status=taint_status,
                agent_id=agent_id,
            )
        return self._make_eval(
            decision=cfg.action,
            reason=f"System action '{clean_action}' is permitted by policy.",
            rule_id="system_control.allowed",
            taint_status=taint_status,
            agent_id=agent_id,
        )
