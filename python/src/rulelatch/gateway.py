"""Minimal MCP stdio tools-only gateway. Requires the optional MCP v1 SDK.

The gateway terminates both protocol sessions; it never forwards arbitrary RPCs.
Configure the upstream command and trust root in the trusted deployment only.
"""

from __future__ import annotations
import argparse
import asyncio
import sys
from .guard import ConfigurationError, Denied, Guard


async def serve(guard: Guard, command: list[str]) -> None:
    from mcp import ClientSession, StdioServerParameters, types
    from mcp.client.stdio import stdio_client
    from mcp.server import Server
    from mcp.server.stdio import stdio_server

    params = StdioServerParameters(command=command[0], args=command[1:])
    async with stdio_client(params) as (up_read, up_write):
        async with ClientSession(up_read, up_write) as upstream:
            await upstream.initialize()
            # Snapshot discovery. No dynamic tool updates in this preview.
            discovered = {}
            seen_cursors = set()
            cursor = None
            while True:
                page = (
                    await upstream.list_tools(cursor=cursor)
                    if cursor
                    else await upstream.list_tools()
                )
                for tool in page.tools:
                    if tool.name in discovered:
                        raise RuntimeError("Duplicate upstream tool name")
                    discovered[tool.name] = tool
                cursor = page.nextCursor
                if not cursor:
                    break
                if cursor in seen_cursors or len(seen_cursors) >= 100:
                    raise RuntimeError("Invalid upstream tool pagination")
                seen_cursors.add(cursor)

            server = Server("rulelatch-gateway")

            @server.list_tools()
            async def list_tools():
                return list(discovered.values())

            @server.call_tool()
            async def call_tool(name: str, arguments: dict):
                if name not in discovered:
                    return types.CallToolResult(
                        isError=True,
                        content=[types.TextContent(type="text", text="Unknown tool")],
                    )
                try:
                    return await guard.dispatch_async(
                        upstream.call_tool,
                        name,
                        arguments if arguments is not None else {},
                    )
                except Denied:
                    return types.CallToolResult(
                        isError=True,
                        content=[
                            types.TextContent(
                                type="text",
                                text="RuleLatch denied the requested operation",
                            )
                        ],
                    )

            async with stdio_server() as (read, write):
                await server.run(read, write, server.create_initialization_options())


def main():
    parser = argparse.ArgumentParser(
        description="RuleLatch tools-only MCP stdio gateway"
    )
    parser.add_argument("--contract", required=True)
    parser.add_argument("--trusted-key", required=True)
    parser.add_argument("--principal", default="agent")
    parser.add_argument("--binary", default=None)
    parser.add_argument(
        "upstream", nargs=argparse.REMAINDER, help="-- upstream-command [arguments]"
    )
    args = parser.parse_args()
    command = args.upstream[1:] if args.upstream[:1] == ["--"] else args.upstream
    if not command:
        parser.error("upstream command required after --")
    try:
        guard = Guard(
            contract=args.contract,
            trusted_key=args.trusted_key,
            principal=args.principal,
            binary=args.binary,
        )
    except (ConfigurationError, OSError, ValueError) as exc:
        print(f"RuleLatch gateway: {exc}", file=sys.stderr)
        raise SystemExit(1)
    try:
        asyncio.run(serve(guard, command))
    except ImportError:
        print("Install RuleLatch with the optional [mcp] extra", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
