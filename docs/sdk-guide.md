# Python SDK, FastAPI & Local LLM Integration Guide

## 1. Python SDK (`sdk/client.py`)
```python
from sdk import ArchonClient, ArchonPolicyViolationError

with ArchonClient(base_url="http://127.0.0.1:8000", api_key="arch_agt_...") as archon:
    try:
        res = archon.execute_tool("session-1", "read_file", {"path": "notes.txt"})
        print(res["result"]["content"])
    except ArchonPolicyViolationError as exc:
        print(f"Blocked ({exc.decision} / {exc.rule_id}): {exc.reason}")
```

### Guarding Local Python Functions (`@guard_tool`)
```python
@archon.guard_tool("session-1", "read_file")
def read_local_doc(path: str) -> str:
    return open(f"./sandbox_workspace/{path}", encoding="utf-8").read()
```

## 2. FastAPI Integration Pattern
Route untrusted agent tool requests from your FastAPI backend through `ArchonClient` before invoking any internal service:
```python
from fastapi import FastAPI, HTTPException
from sdk import ArchonClient, ArchonPolicyViolationError

app = FastAPI()
archon = ArchonClient(base_url="http://127.0.0.1:8000", api_key="arch_agt_...")

@app.post("/agent/run-tool")
def run_agent_tool(session_id: str, tool_name: str, arguments: dict):
    try:
        return archon.execute_tool(session_id, tool_name, arguments)
    except ArchonPolicyViolationError as exc:
        raise HTTPException(status_code=403, detail=exc.payload)
```

## 3. Local LLM Configuration (LM Studio & Ollama)
- **LM Studio:** Start Local Server on `http://127.0.0.1:1234/v1` and load a tool-capable model (e.g., `qwen3-4b-instruct-2507`).
- **Ollama:** Run `ollama serve` (`http://127.0.0.1:11434/v1`) and pull a tool-calling model (`ollama pull qwen2.5:7b`).
- Configure ArchonCoreX via `PUT /v1/local-ai/config` or the **Local AI Playground** tab at `http://127.0.0.1:8000/`, then send prompts to `POST /v1/local-ai/chat` or `POST /v1/chat/completions`.
