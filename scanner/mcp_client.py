"""
Thin wrapper around the MCP client SDK: connect to one server over stdio,
ask it for its tool list, hand back plain dicts (no SDK objects) so the
rest of the scanner doesn't need to know anything about MCP internals.
"""

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def call_tool(server_cfg: dict, tool_name: str, arguments: dict) -> str:
    """
    Forward a single tool call to the real backend server and return its
    text result. Used by the proxy to actually execute a call after policy
    has approved it - the proxy never talks to backends except through here.
    """
    params = StdioServerParameters(command=server_cfg["command"], args=server_cfg["args"])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.call_tool(tool_name, arguments)
            parts = [c.text for c in result.content if hasattr(c, "text")]
            return "\n".join(parts) if parts else str(result.content)


async def fetch_tools(server_cfg: dict) -> list[dict]:
    """
    Connect to a single MCP server, list its tools, and return them as
    plain dicts: {"name": ..., "description": ..., "input_schema": ...}
    """
    params = StdioServerParameters(
        command=server_cfg["command"],
        args=server_cfg["args"],
    )

    tools: list[dict] = []
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            result = await session.list_tools()
            for t in result.tools:
                tools.append(
                    {
                        "name": t.name,
                        "description": t.description or "",
                        # input_schema is already a plain JSON-schema dict
                        "input_schema": t.input_schema,
                    }
                )
    return tools
