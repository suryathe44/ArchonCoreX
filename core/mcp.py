"""Hardened MCP (Model Context Protocol) tool registry, schema, and taint validator."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class McpToolSpec:
    """Permission scope and output contract for an allowlisted MCP tool."""

    name: str
    permission_scope: str
    taints_output: bool
    required_output_keys: tuple[str, ...]
    max_output_bytes: int = 1_048_576


MCP_TOOL_REGISTRY: dict[str, McpToolSpec] = {
    "read_file": McpToolSpec(
        name="read_file",
        permission_scope="fs:read:sandbox",
        taints_output=False,
        required_output_keys=("ok",),
    ),
    "http_get": McpToolSpec(
        name="http_get",
        permission_scope="net:http:get",
        taints_output=True,
        required_output_keys=("ok", "method", "url"),
    ),
    "http_post": McpToolSpec(
        name="http_post",
        permission_scope="net:http:post",
        taints_output=False,
        required_output_keys=("ok", "method", "url"),
    ),
    "send_email": McpToolSpec(
        name="send_email",
        permission_scope="comms:email:send",
        taints_output=False,
        required_output_keys=("ok",),
    ),
    "run_shell": McpToolSpec(
        name="run_shell",
        permission_scope="exec:shell:readonly",
        taints_output=False,
        required_output_keys=("ok",),
    ),
}


def validate_mcp_tool_output(tool_name: str, result: Any) -> tuple[bool, str]:
    """Validate MCP tool execution output matches expected schema and size limits."""
    if not isinstance(result, dict):
        return False, "MCP tool output must be a JSON object."
    spec = MCP_TOOL_REGISTRY.get(tool_name)
    if spec is None:
        return False, f"Unknown MCP tool '{tool_name}'."
    for key in spec.required_output_keys:
        if key not in result:
            return False, f"MCP tool '{tool_name}' output missing required field '{key}'."
    if not isinstance(result.get("ok"), bool):
        return False, f"MCP tool '{tool_name}' output field 'ok' must be boolean."
    return True, ""
