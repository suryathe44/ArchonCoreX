# MCP Security Proxy (`POST /v1/mcp/tools/call`)

ArchonCoreX exposes a hardened Model Context Protocol (MCP) JSON-RPC 2.0 gateway at `POST /v1/mcp/tools/call`.

## Protocol & Security Validation

1. **Authentication & Tenancy**: Requires valid API key when `ARCHON_REQUIRE_AUTH=true`. `tenant_id` and `agent_id` are derived strictly from the credential, never from JSON-RPC `params`.
2. **Strict JSON-RPC 2.0 Validation**:
   - Rejects `jsonrpc != "2.0"` (`-32600 Invalid Request`).
   - Rejects methods other than `tools/call` (`-32601 Method not found`).
   - Rejects missing/empty `name`, non-dict `arguments` (no silent coercion to `{}`), or invalid/overlong `session_id` (`-32602 Invalid params`).
   - Logs all rejected malformed requests as `MCP_REJECTED` audit events.
3. **Full Security Pipeline Parity**: Every valid `tools/call` routes through `_run_tool_pipeline()`, enforcing default-deny, strict tool argument schemas (`extra="forbid"`), rate limits, payload size caps, lethal-trifecta taint checks, outbound DLP, human approvals, and server-side credential injection.
4. **Structured Error Mapping**: Policy/taint/DLP denials return HTTP `403` with JSON-RPC error code `-32003` and structured rule metadata.
