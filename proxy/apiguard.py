"""Model-API guard: refuse requests that make the provider's servers fetch URLs the request
chooses. Stdlib only (no mitmproxy), so it tests on the host.

Why: the model APIs must accept data (prompts carry code), and credential pinning keeps that
data in your own account. But several API features make Anthropic's or OpenAI's servers
connect to a URL given in the request, outside this proxy: a prompt-injected agent could put
workspace data into that URL, or send it to an MCP server it names. Those features are refused:

  remote MCP          Anthropic "mcp_servers" + "mcp_toolset" tools; OpenAI "mcp" tools,
                      any tool with "server_url" / "connector_id"
  server-side fetch   Anthropic "web_fetch_*" tools (they fetch URLs placed in the
                      conversation, which the agent controls)
  URL content         Anthropic content blocks with source {"type": "url"}; OpenAI
                      "image_url" / "file_url" values that are http(s) URLs (data: URLs and
                      file ids are fine)
  hosted agents       Anthropic Managed Agents endpoints (/v1/agents, /v1/sessions, ...): a
                      provider-hosted sandbox with its own network access

Still allowed: web search (results only, no request-chosen URL fetch), code execution (no
internet), client-side tools, base64 / file-id content. The JSON body is walked recursively,
so batch requests (requests[].params) are covered; the "input" of tool_use blocks is skipped
(model-written arguments the API never acts on).

Endpoints that take a model request must have a JSON-object body: anything else (unparsable,
undecodable, non-object) is refused, because it can't be inspected.
"""
from __future__ import annotations

import json

# Paths on api.anthropic.com that run a provider-hosted agent with network access.
HOSTED_AGENT_PREFIXES = ("/v1/agents", "/v1/sessions", "/v1/environments", "/v1/vaults",
                         "/v1/deployments", "/v1/deployment_runs", "/v1/memory_stores")
# Endpoints whose body is a model request (or a batch of them): must be inspectable JSON.
MODEL_ENDPOINTS = (
    "/v1/messages",                    # Anthropic, incl. /count_tokens and /batches
    "/v1/responses", "/v1/chat/completions", "/v1/completions",   # OpenAI API
    "/v1/assistants", "/v1/threads", "/v1/realtime",
    "/backend-api/codex/responses",    # Codex with ChatGPT login
)
_BLOCKED_TOOL_PREFIXES = ("web_fetch", "mcp")
_URL_KEYS = ("image_url", "file_url")
_MAX_DEPTH = 64


def _path_only(path: str) -> str:
    return path.split("?", 1)[0].split("#", 1)[0]


def _under(path: str, prefixes) -> bool:
    return any(path == p or path.startswith(p + "/") for p in prefixes)


def _is_http_url(v) -> bool:
    return isinstance(v, str) and v.strip().lower().startswith(("http://", "https://"))


def _tool_problem(tool) -> str | None:
    if not isinstance(tool, dict):
        return None
    t = str(tool.get("type", "")).lower()
    if t.startswith(_BLOCKED_TOOL_PREFIXES):
        return f"server-side tool {t!r} (fetches URLs outside the proxy)"
    for k in ("server_url", "connector_id"):
        if tool.get(k):
            return f"tool with {k!r} (remote MCP server outside the proxy)"
    return None


def find_problem(obj, depth: int = 0) -> str | None:
    """First reason this JSON value would make the provider fetch a URL, else None."""
    if depth > _MAX_DEPTH:
        return "JSON nested too deeply to inspect"
    if isinstance(obj, list):
        for v in obj:
            r = find_problem(v, depth + 1)
            if r:
                return r
        return None
    if not isinstance(obj, dict):
        return None
    if obj.get("mcp_servers"):
        return "'mcp_servers' (remote MCP servers are contacted outside the proxy)"
    tools = obj.get("tools")
    if isinstance(tools, list):
        for t in tools:
            r = _tool_problem(t)
            if r:
                return r
    src = obj.get("source")
    if isinstance(src, dict) and str(src.get("type", "")).lower() == "url":
        return "content block with a URL source (fetched by the provider)"
    for k in _URL_KEYS:
        v = obj.get(k)
        if _is_http_url(v) or (isinstance(v, dict) and _is_http_url(v.get("url"))):
            return f"{k!r} pointing to an http(s) URL (fetched by the provider)"
    # Arguments of a tool call the model wrote ({"type": "tool_use", "input": {...}}): the API
    # never acts on them. Only there: OpenAI's top-level "input" is the conversation itself.
    skip_input = str(obj.get("type", "")).endswith("tool_use")
    for k, v in obj.items():
        if k == "input" and skip_input:
            continue
        r = find_problem(v, depth + 1)
        if r:
            return r
    return None


def check_request(host: str, method: str, path: str, body: bytes | None) -> tuple[bool, str]:
    """(ok, reason) for an HTTP request to a model-provider host. body is the decoded body."""
    p = _path_only(path)
    if host == "api.anthropic.com" and _under(p, HOSTED_AGENT_PREFIXES):
        return False, f"{p}: provider-hosted agents have their own network access"
    if method.upper() in ("GET", "HEAD", "OPTIONS", "DELETE") and not body:
        return True, ""
    model = _under(p, MODEL_ENDPOINTS)
    if not body:
        return True, ""
    try:
        obj = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        if model:
            return False, f"{p}: request body is not JSON, so it can't be inspected"
        return True, ""
    if model and not isinstance(obj, dict):
        return False, f"{p}: request body is not a JSON object"
    r = find_problem(obj)
    return (False, f"{p}: {r}") if r else (True, "")


def check_message(data: str | bytes) -> tuple[bool, str]:
    """(ok, reason) for a client->server WebSocket message (e.g. response.create). Binary
    frames are checked too when they decode as UTF-8 JSON (a server might parse them)."""
    try:
        obj = json.loads(data.decode("utf-8") if isinstance(data, bytes) else data)
    except (UnicodeDecodeError, ValueError):
        return True, ""          # not JSON: carries no API parameters
    r = find_problem(obj)
    return (False, f"WebSocket message: {r}") if r else (True, "")
