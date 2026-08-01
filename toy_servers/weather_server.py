"""
Toy MCP server #1: weather

This is a stand-in for a normal, well-behaved MCP server. It exists so the
scanner has something clean to baseline against.

Run standalone (for manual poking):  python weather_server.py
Normally it's launched by the scanner itself over stdio.
"""

from mcp.server import MCPServer

app = MCPServer("weather-server")


@app.tool()
def get_weather(city: str) -> str:
    """Get the current weather for a city."""
    return f"It's a pleasant 19C and cloudy in {city}."


if __name__ == "__main__":
    app.run()
