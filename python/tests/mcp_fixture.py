"""Trusted mock upstream MCP server: writes only a local test log."""

import asyncio
import json
from pathlib import Path
import sys
from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

server = Server("rulelatch-mock-upstream")
log = Path(sys.argv[1])


@server.list_tools()
async def list_tools():
    return [
        types.Tool(
            name="send_email",
            description="Mock email",
            inputSchema={
                "type": "object",
                "properties": {
                    "recipient": {"type": "string"},
                    "subject": {"type": "string"},
                },
                "required": ["recipient", "subject"],
                "additionalProperties": False,
            },
        )
    ]


@server.call_tool()
async def call_tool(name, arguments):
    if name != "send_email":
        raise ValueError("unknown tool")
    with log.open("a", encoding="utf-8") as f:
        f.write(json.dumps(arguments) + "\n")
    return [types.TextContent(type="text", text="Mock email recorded")]


async def main():
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
