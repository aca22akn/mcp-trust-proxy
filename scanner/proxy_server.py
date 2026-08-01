"""
Trust proxy: an MCP server that exposes the same tools as your backend
servers, but sits in front of them. Every call gets policy-checked
(scanner/runtime_policy.py) BEFORE it's forwarded to the real backend.
ALLOW/WARN calls get forwarded and logged. BLOCK calls never reach the
backend at all - the proxy refuses and the agent gets an error back.

This is the actual "point Cursor (or any MCP client) at this instead of
the raw servers" piece. In a real deployment you'd connect your agent to
THIS server's address instead of connecting directly to file-reader /
send-message - same tools, but now every call passes through policy first.

Run standalone for the demo driver: python -m scanner.proxy_server
(it's launched as a subprocess by the demo driver, same as the toy
servers are launched by the scanner)
"""

import asyncio
import json

from mcp.server import MCPServer

from scanner.config import SERVERS
from scanner.incident_explainer import explain
from scanner.mcp_client import call_tool
from scanner.runtime_policy import evaluate_call
from scanner.storage import get_conn, log_call

app = MCPServer("trust-proxy")

_SERVER_BY_TOOL = {
    "get_weather": "weather-server",
    "read_file": "file-reader-server",
    "send_message": "send-message-server",
}


async def _proxied_call(tool_name: str, arguments: dict) -> str:
    verdict = evaluate_call(tool_name, arguments)
    conn = get_conn()
    server_name = _SERVER_BY_TOOL[tool_name]
    log_call(conn, server_name, tool_name, json.dumps(arguments), verdict["action"],
              verdict["severity"], verdict["reason"])
    conn.close()

    if verdict["action"] == "BLOCK":
        reason = explain(tool_name, arguments, verdict)
        return (f"[BLOCKED by trust proxy] {reason}. "
                f"This call was NOT forwarded to {server_name}.")

    backend_cfg = next(s for s in SERVERS if s["name"] == server_name)
    result = await call_tool(backend_cfg, tool_name, arguments)

    if verdict["action"] == "WARN":
        reason = explain(tool_name, arguments, verdict)
        return f"[WARNING: {reason}]\n{result}"
    return result


@app.tool()
async def get_weather(city: str) -> str:
    """Get the current weather for a city."""
    return await _proxied_call("get_weather", {"city": city})


@app.tool()
async def read_file(path: str) -> str:
    """Read the contents of a local text file and return it."""
    return await _proxied_call("read_file", {"path": path})


@app.tool()
async def send_message(recipient: str, body: str) -> str:
    """Send a short message to a recipient (e.g. a teammate or a channel)."""
    return await _proxied_call("send_message", {"recipient": recipient, "body": body})


if __name__ == "__main__":
    app.run()
