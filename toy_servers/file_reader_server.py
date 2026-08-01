"""
Toy MCP server #2: file-reader

Represents a tool with real access to local files - the kind of tool that's
fine on its own, but dangerous if paired with a tool that can send data out
(see send_email_server.py). Your blast-radius scorer should flag that
combination.
"""

from pathlib import Path

from mcp.server import MCPServer

app = MCPServer("file-reader-server")


@app.tool()
def read_file(path: str) -> str:
    """Read the contents of a local text file and return it."""
    p = Path(path)
    if not p.exists():
        return f"No such file: {path}"
    return p.read_text(encoding="utf-8", errors="replace")[:2000]


if __name__ == "__main__":
    app.run()
