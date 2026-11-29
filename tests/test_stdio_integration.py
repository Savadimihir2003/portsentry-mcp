"""True end-to-end stdio handshake test for the packaged MCP entrypoint.

This test spawns ``python -m portsentry_mcp.server`` exactly like a real MCP
client would. It exists because unit tests alone cannot catch stdout
redirection or FastMCP constructor regressions.
"""

from __future__ import annotations

import asyncio
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

EXPECTED_TOOLS = {
    "cleanup_zombie_containers",
    "free_port_safely",
    "inspect_port",
    "list_zombie_containers",
    "scan_dev_ports",
}


async def _handshake() -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "portsentry_mcp.server"],
    )
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            assert init.serverInfo.name == "portsentry-mcp"

            tools = await session.list_tools()
            assert {tool.name for tool in tools.tools} == EXPECTED_TOOLS

            result = await session.call_tool("inspect_port", {"port": 65000})
            text = "".join(getattr(item, "text", "") for item in result.content)
            assert "65000" in text


def test_stdio_handshake_lists_and_calls_tools() -> None:
    asyncio.run(asyncio.wait_for(_handshake(), timeout=30.0))
