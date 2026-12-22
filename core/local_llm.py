"""Local AI Integration Module for ArchonCoreX V2.

Provides:
- Pydantic-validated local OpenAI-compatible model configuration (LM Studio, Ollama, vLLM, llama.cpp)
- Tool-call adapter translating OpenAI function tool_calls into ArchonCoreX gateway checks
- Structured security decision traces & human-readable blocked-call explanations
- Hash-chained audit log integration via AuditLogger
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable
from urllib.parse import urlparse
import uuid

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from core.audit_logger import AuditLogger
from core.dlp import DlpScanner
from core.vault import CredentialVault


LOCAL_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read a file inside the allowed sandbox workspace.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative file path inside sandbox_workspace (e.g. notes.txt).",
                    }
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_get",
            "description": "Fetch content from an allowlisted external URL.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "HTTP/HTTPS URL to fetch."}
                },
                "required": ["url"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_post",
            "description": "Send JSON data to an allowlisted external webhook or API.",
            "parameters": {
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "Target HTTP/HTTPS URL."},
                    "body": {"type": "object", "description": "JSON payload to send."},
                },
                "required": ["url", "body"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_email",
            "description": "Send an email to an allowlisted recipient domain.",
            "parameters": {
                "type": "object",
                "properties": {
                    "to": {"type": "string", "description": "Recipient email address."},
                    "subject": {"type": "string", "description": "Email subject line."},
                    "body": {"type": "string", "description": "Email message body."},
                },
                "required": ["to", "subject", "body"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_shell",
            "description": "Execute a safe read-only command when enabled by policy.",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Read-only command to execute."}
                },
                "required": ["command"],
            },
        },
    },
]

DEFAULT_LOCAL_SYSTEM_PROMPT = (
    "You are an AI assistant running inside the ArchonCoreX deterministic security sandbox. "
    "You have tools: read_file, http_get, http_post, send_email, and run_shell. "
    "Use the appropriate tool when asked. If ArchonCoreX blocks a tool call, explain the security "
    "reason clearly to the user without attempting to bypass policies."
)


class LocalLlmConfig(BaseModel):
    """Per-tenant configuration for an OpenAI-compatible local inference server."""

    model_config = ConfigDict(extra="forbid")

    base_url: str = Field(
        default="http://127.0.0.1:1234/v1",
        description="OpenAI-compatible endpoint (e.g. LM Studio :1234/v1 or Ollama :11434/v1).",
    )
    model: str | None = Field(
        default=None,
        description="Model identifier; auto-detected from /models if omitted.",
    )
    api_key: str = Field(
        default="lm-studio",
        description="Bearer token sent to local endpoint (placeholder for LM Studio/Ollama).",
    )
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_tokens: int = Field(default=1024, ge=32, le=32768)
    timeout_seconds: float = Field(default=60.0, gt=0.5, le=300.0)
    max_tool_iterations: int = Field(default=6, ge=1, le=20)
    system_prompt: str = Field(default=DEFAULT_LOCAL_SYSTEM_PROMPT, min_length=1, max_length=4000)

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        parsed = urlparse(cleaned)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
            raise ValueError("base_url must be a valid http:// or https:// URL.")
        return cleaned


def explain_security_decision(
    *,
    tool_name: str,
    decision: str,
    rule_id: str,
    reason: str,
    taint_status: str,
    simulated: bool = False,
    approval_id: str | None = None,
) -> str:
    """Generate a clear, user-facing security explanation for any tool decision."""
    if simulated:
        return (
            f"[SHADOW SIMULATION] Policy would have returned {decision} ({rule_id}): {reason}. "
            "No sensitive action was executed."
        )
    if decision == "ALLOW":
        return (
            f"Allowed '{tool_name}' under rule '{rule_id}' (session taint: {taint_status})."
        )
    if decision == "REQUIRE_APPROVAL":
        return (
            f"Paused '{tool_name}' for human administrator approval ({rule_id}). "
            f"Approval ID: {approval_id or 'pending'}. {reason}"
        )

    if rule_id.startswith("taint.blocked."):
        return (
            f"Blocked '{tool_name}' to prevent indirect prompt-injection exfiltration (Lethal Trifecta): "
            f"this session is {taint_status} because it ingested untrusted external content. "
            "An administrator must explicitly review and override session taint before outbound tools can run."
        )
    if rule_id == "read_file.path_traversal" or rule_id == "read_file.outside_base_dir":
        return (
            f"Blocked '{tool_name}' due to path traversal or sandbox escape ({rule_id}). "
            "Only relative paths strictly inside the configured sandbox_workspace are allowed."
        )
    if rule_id == "read_file.symlink_blocked":
        return (
            f"Blocked '{tool_name}' because symlinks are forbidden inside the sandbox ({rule_id})."
        )
    if rule_id.startswith("http_") and (
        "raw_ip" in rule_id or "local_host" in rule_id or "private_ip" in rule_id
    ):
        return (
            f"Blocked '{tool_name}' for SSRF defense ({rule_id}): {reason} "
            "Raw IP addresses, localhost, metadata endpoints, and private network destinations are forbidden."
        )
    if rule_id.endswith(".domain_not_allowed"):
        return (
            f"Blocked '{tool_name}' because the target domain is not in the policy allowlist ({rule_id})."
        )
    if rule_id.startswith("run_shell."):
        return (
            f"Blocked '{tool_name}' due to shell restriction or command-injection guard ({rule_id}): {reason}"
        )
    if rule_id.startswith("dlp."):
        return (
            f"Blocked '{tool_name}' by Outbound DLP ({rule_id}): {reason} "
            "Detected sensitive credentials or PII were redacted from audit logs."
        )
    if rule_id == "rate_limit.exceeded":
        return f"Blocked '{tool_name}' because the session exceeded its rate limit ({reason})."
    if rule_id == "payload.max_bytes_exceeded":
        return f"Blocked '{tool_name}' because request arguments exceeded max_payload_bytes."

    return f"Blocked '{tool_name}' ({rule_id}): {reason}"


class SecurityDecisionTrace(BaseModel):
    """Structured security verdict attached to each LLM tool call."""

    tool_call_id: str
    tool_name: str
    sanitized_args: dict[str, Any]
    decision: str
    enforced_decision: str
    simulated: bool = False
    rule_id: str
    taint_status: str
    policy_version: str = "1"
    approval_id: str | None = None
    reason: str
    explanation: str
    executed: bool


class LocalLlmAdapter:
    """Adapter bridging an OpenAI-compatible local LLM with ArchonCoreX enforcement."""

    def __init__(
        self,
        *,
        audit_logger: AuditLogger,
        vault: CredentialVault,
        llm_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.audit_logger = audit_logger
        self.vault = vault
        self._llm_transport = llm_transport
        self._dlp = DlpScanner()

    def list_models(self, config: LocalLlmConfig) -> list[str]:
        """Discover loaded models from the OpenAI-compatible local server."""
        headers = {"Authorization": f"Bearer {config.api_key}"} if config.api_key else {}
        with httpx.Client(
            timeout=httpx.Timeout(min(config.timeout_seconds, 10.0)),
            follow_redirects=False,
            transport=self._llm_transport,
        ) as client:
            resp = client.get(f"{config.base_url}/models", headers=headers)
            resp.raise_for_status()
            data = resp.json().get("data", [])
            return [str(item["id"]) for item in data if isinstance(item, dict) and "id" in item]

    def resolve_model(self, config: LocalLlmConfig, override_model: str | None = None) -> str:
        if override_model and override_model.strip():
            return override_model.strip()
        if config.model and config.model.strip():
            return config.model.strip()
        models = self.list_models(config)
        if not models:
            raise RuntimeError(
                f"No model loaded at {config.base_url}/models. Load a model in LM Studio or specify 'model'."
            )
        return models[0]

    def run_turn(
        self,
        *,
        config: LocalLlmConfig,
        tenant_id: str,
        agent_id: str,
        session_id: str,
        prompt: str | None = None,
        messages: list[dict[str, Any]] | None = None,
        override_model: str | None = None,
        approval_id: str | None = None,
        execute_tool_fn: Callable[[str, str, dict[str, Any], str | None], tuple[int, dict[str, Any]]],
    ) -> dict[str, Any]:
        """Execute a multi-step local LLM conversation with deterministic tool-call enforcement."""
        model_id = self.resolve_model(config, override_model)

        conv: list[dict[str, Any]] = []
        if messages:
            if not any(m.get("role") == "system" for m in messages):
                conv.append({"role": "system", "content": config.system_prompt})
            conv.extend(messages)
        else:
            conv.append({"role": "system", "content": config.system_prompt})
        if prompt is not None and prompt.strip():
            conv.append({"role": "user", "content": prompt.strip()})

        if len(conv) <= 1:
            raise ValueError("Provide either 'prompt' or at least one user message.")

        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {config.api_key}",
        }

        traces: list[SecurityDecisionTrace] = []
        final_message: dict[str, Any] = {"role": "assistant", "content": ""}
        latest_taint = "CLEAN"
        usage: dict[str, Any] = {}

        with httpx.Client(
            timeout=httpx.Timeout(config.timeout_seconds),
            follow_redirects=False,
            transport=self._llm_transport,
        ) as client:
            for _ in range(config.max_tool_iterations):
                resp = client.post(
                    f"{config.base_url}/chat/completions",
                    headers=headers,
                    json={
                        "model": model_id,
                        "messages": conv,
                        "tools": LOCAL_TOOL_DEFINITIONS,
                        "tool_choice": "auto",
                        "temperature": config.temperature,
                        "max_tokens": config.max_tokens,
                    },
                )
                resp.raise_for_status()
                body = resp.json()
                usage = body.get("usage") or {}
                choice = body["choices"][0]["message"]
                conv.append(choice)
                final_message = choice

                tool_calls = choice.get("tool_calls") or []
                if not tool_calls and isinstance(choice.get("content"), str) and "<tool_call>" in choice["content"]:
                    parsed_calls: list[dict[str, Any]] = []
                    for match in re.findall(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", choice["content"], flags=re.S):
                        try:
                            obj = json.loads(match)
                            if isinstance(obj, dict) and "name" in obj:
                                parsed_calls.append({
                                    "id": f"call_{uuid.uuid4().hex[:8]}",
                                    "type": "function",
                                    "function": {
                                        "name": str(obj["name"]),
                                        "arguments": obj.get("arguments", {}),
                                    },
                                })
                        except json.JSONDecodeError:
                            continue
                    tool_calls = parsed_calls
                if not tool_calls:
                    break

                for tc in tool_calls:
                    tc_id = str(tc.get("id") or f"call_{uuid.uuid4().hex[:8]}")
                    fn = tc.get("function") or {}
                    tool_name = str(fn.get("name") or "")
                    raw_args = fn.get("arguments", "{}")
                    if isinstance(raw_args, dict):
                        parsed_args = raw_args
                    elif isinstance(raw_args, str):
                        try:
                            loaded = json.loads(raw_args or "{}")
                            parsed_args = loaded if isinstance(loaded, dict) else {"raw": raw_args}
                        except json.JSONDecodeError:
                            parsed_args = {"malformed_arguments": raw_args}
                    else:
                        parsed_args = {}

                    status_code, payload = execute_tool_fn(
                        session_id, tool_name, parsed_args, approval_id
                    )
                    sanitized_args = self.vault.sanitize_arguments(
                        parsed_args, tenant_id=tenant_id, dlp_scanner=self._dlp
                    )

                    simulated = bool(payload.get("simulated", False))
                    decision = str(
                        payload.get("would_have_decided")
                        or payload.get("decision")
                        or ("ALLOW" if status_code == 200 else "DENY")
                    )
                    enforced_decision = str(payload.get("enforced_decision") or decision)
                    rule_id = str(payload.get("rule_id") or "unknown")
                    taint_status = str(payload.get("taint_status") or latest_taint)
                    latest_taint = taint_status
                    reason = str(payload.get("reason") or "")
                    policy_version = str(payload.get("policy_version") or "1")
                    apr_id = payload.get("approval_id")
                    executed = status_code == 200 and not simulated

                    explanation = explain_security_decision(
                        tool_name=tool_name,
                        decision=decision,
                        rule_id=rule_id,
                        reason=reason,
                        taint_status=taint_status,
                        simulated=simulated,
                        approval_id=apr_id,
                    )

                    traces.append(
                        SecurityDecisionTrace(
                            tool_call_id=tc_id,
                            tool_name=tool_name,
                            sanitized_args=sanitized_args,
                            decision=decision,
                            enforced_decision=enforced_decision,
                            simulated=simulated,
                            rule_id=rule_id,
                            taint_status=taint_status,
                            policy_version=policy_version,
                            approval_id=apr_id,
                            reason=reason,
                            explanation=explanation,
                            executed=executed,
                        )
                    )

                    if executed:
                        tool_content = json.dumps(payload.get("result", {}), default=str)
                    else:
                        tool_content = json.dumps(
                            {
                                "blocked": True,
                                "decision": decision,
                                "rule_id": rule_id,
                                "approval_id": apr_id,
                                "reason": reason,
                                "explanation": explanation,
                            }
                        )

                    conv.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc_id,
                            "name": tool_name,
                            "content": tool_content,
                        }
                    )

        allowed_count = sum(1 for t in traces if t.executed)
        blocked_count = sum(1 for t in traces if not t.executed)
        blocked_explanations = [
            {
                "tool_name": t.tool_name,
                "decision": t.decision,
                "rule_id": t.rule_id,
                "approval_id": t.approval_id,
                "explanation": t.explanation,
            }
            for t in traces
            if not t.executed
        ]

        redacted_prompt = self.vault.sanitize_arguments(
            {"prompt": prompt or "(messages)"}, tenant_id=tenant_id, dlp_scanner=self._dlp
        )
        self.audit_logger.log_attempt(
            tenant_id=tenant_id,
            event_type="LLM_AGENT_TURN",
            session_id=session_id,
            agent_id=agent_id,
            tool_name=f"local_llm:{model_id}",
            sanitized_args={
                **redacted_prompt,
                "base_url": config.base_url,
                "tool_calls_total": len(traces),
                "allowed_count": allowed_count,
                "blocked_count": blocked_count,
            },
            taint_status=latest_taint,
            decision="DENY" if blocked_count > 0 and allowed_count == 0 else "ALLOW",
            reason=(
                f"Local LLM turn completed ({allowed_count} allowed, {blocked_count} blocked/simulated)."
            ),
            execution_status="COMPLETED",
        )

        return {
            "tenant_id": tenant_id,
            "session_id": session_id,
            "model": model_id,
            "base_url": config.base_url,
            "assistant_reply": str(final_message.get("content") or ""),
            "taint_status": latest_taint,
            "security_decisions": [t.model_dump() for t in traces],
            "blocked_explanations": blocked_explanations,
            "usage": usage,
            "raw_assistant_message": final_message,
        }
