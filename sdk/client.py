"""Drop-in Python SDK for routing AI-agent tool calls through ArchonCoreX."""

from __future__ import annotations

from functools import wraps
from typing import Any, Callable

import httpx


class ArchonPolicyViolationError(PermissionError):
    """Raised when ArchonCoreX blocks or pauses a tool call."""

    def __init__(self, payload: dict[str, Any]) -> None:
        self.payload = payload
        self.decision = str(payload.get("decision", "DENY"))
        self.rule_id = str(payload.get("rule_id", "unknown"))
        self.reason = str(payload.get("reason", "Policy violation"))
        self.approval_id = payload.get("approval_id")
        self.taint_status = str(payload.get("taint_status", "UNKNOWN"))
        super().__init__(f"[{self.decision}:{self.rule_id}] {self.reason}")


class ArchonClient:
    """Lightweight SDK client for the ArchonCoreX Security Gateway."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        *,
        api_key: str | None = None,
        timeout: float = 15.0,
        http_client: Any | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(base_url=self.base_url, timeout=timeout)

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> ArchonClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        return headers

    def execute_tool(
        self,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        approval_id: str | None = None,
        raise_on_violation: bool = True,
    ) -> dict[str, Any]:
        """Execute a tool call through ArchonCoreX deterministic enforcement."""
        body: dict[str, Any] = {
            "session_id": session_id,
            "tool_name": tool_name,
            "arguments": arguments or {},
        }
        if approval_id is not None:
            body["approval_id"] = approval_id

        resp = self._client.post("/v1/tool/execute", json=body, headers=self._headers())
        data = resp.json()
        if resp.status_code >= 400 and raise_on_violation:
            raise ArchonPolicyViolationError(data)
        return data

    def mcp_call(
        self,
        session_id: str,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        approval_id: str | None = None,
        request_id: str | int = 1,
    ) -> dict[str, Any]:
        """Send an MCP JSON-RPC 2.0 ``tools/call`` request through ArchonCoreX."""
        params: dict[str, Any] = {
            "session_id": session_id,
            "name": name,
            "arguments": arguments or {},
        }
        if approval_id is not None:
            params["approval_id"] = approval_id

        resp = self._client.post(
            "/v1/mcp/tools/call",
            json={"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params},
            headers=self._headers(),
        )
        return resp.json()

    def guard_tool(
        self,
        session_id: str,
        tool_name: str,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator that gates any local Python tool function behind ArchonCoreX."""

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            @wraps(func)
            def wrapper(**kwargs: Any) -> Any:
                self.execute_tool(session_id, tool_name, kwargs, raise_on_violation=True)
                return func(**kwargs)

            return wrapper

        return decorator

    def decide_approval(
        self,
        approval_id: str,
        *,
        approve: bool,
        actor: str = "sdk-operator",
        reason: str = "Reviewed via SDK",
    ) -> dict[str, Any]:
        resp = self._client.post(
            f"/v1/approvals/{approval_id}/decide",
            json={"approve": approve, "actor": actor, "reason": reason},
            headers=self._headers(),
        )
        resp.raise_for_status()
        return resp.json()

    def get_audit(self, limit: int = 50) -> dict[str, Any]:
        resp = self._client.get(f"/v1/audit?limit={limit}", headers=self._headers())
        resp.raise_for_status()
        return resp.json()
