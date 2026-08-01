"""
Which MCP servers this scanner watches.

Add real servers here too, e.g. a filesystem MCP server, a Slack MCP server,
whatever you connect Cursor to. Each entry just needs a name and how to
launch it over stdio.
"""

import sys
from pathlib import Path

TOY_SERVERS_DIR = Path(__file__).parent.parent / "toy_servers"

SERVERS = [
    {
        "name": "weather-server",
        "command": sys.executable,
        "args": [str(TOY_SERVERS_DIR / "weather_server.py")],
    },
    {
        "name": "file-reader-server",
        "command": sys.executable,
        "args": [str(TOY_SERVERS_DIR / "file_reader_server.py")],
    },
    {
        "name": "send-message-server",
        "command": sys.executable,
        "args": [str(TOY_SERVERS_DIR / "send_message_server.py")],
    },
]
