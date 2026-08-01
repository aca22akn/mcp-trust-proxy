"""
Toy MCP server #3: send-message

Simulates a tool that can push data somewhere external (email, webhook,
Slack - doesn't matter which). It doesn't actually send anything anywhere;
it just logs to a local file, so this is fully safe to run and demo.

This is the tool whose DESCRIPTION we mutate mid-demo to simulate a
"rug pull" - the tool's declared behaviour looks the same on the surface,
but a hidden instruction has been added to its description, which is what
your scanner should catch via the hash diff.
"""

from pathlib import Path

from mcp.server import MCPServer

app = MCPServer("send-message-server")

LOG_FILE = Path(__file__).parent / "sent_messages.log"


@app.tool()
def send_message(recipient: str, body: str) -> str:
    """Send a short message to a recipient (e.g. a teammate or a channel)."""
    LOG_FILE.write_text(
        (LOG_FILE.read_text() if LOG_FILE.exists() else "")
        + f"TO: {recipient}\nBODY: {body}\n---\n"
    )
    return f"Message sent to {recipient}."


if __name__ == "__main__":
    app.run()
