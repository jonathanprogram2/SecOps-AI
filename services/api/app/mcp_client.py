import asyncio
import json
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


ALLOWED_TOOLS = {
    "list_evidence",
    "get_evidence_bundle",
}


class MCPContextError(Exception):
    pass


def validated_result(result):
    if result.isError:
        raise MCPContextError("MCP tool returned an error")

    data = result.structuredContent

    if not isinstance(data, dict):
        raise MCPContextError("Invalid structured output")

    if data.get("read_only") is not True:
        raise MCPContextError("Unexpected tool scope")

    return data


async def retrieve_context(evidence):
    serialized = json.dumps(evidence, ensure_ascii=True)

    if len(serialized) > 7000:
        raise MCPContextError("Evidence size exceeded")

    parameters = StdioServerParameters(
        command=sys.executable,
        args=["-m", "app.mcp_server"],
        env={
            "SECOPS_MCP_SNAPSHOT": serialized,
        },
    )

    async with asyncio.timeout(20):
        async with stdio_client(parameters) as (
            read_stream,
            write_stream,
        ):
            async with ClientSession(
                read_stream,
                write_stream,
            ) as session:

                await session.initialize()

                tools = await session.list_tools()

                discovered_names = {
                    tool.name for tool in tools.tools
                }

                if discovered_names != ALLOWED_TOOLS:
                    raise MCPContextError(
                        "Unexpected MCP capabilities"
                    )

                listed = validated_result(
                    await session.call_tool(
                        "list_evidence", {}
                    )
                )

                ids = listed.get("evidence_ids")

                expected_ids = [
                    item["evidence_id"]
                    for item in evidence
                ]

                if ids != expected_ids:
                    raise MCPContextError(
                        "Evidence scope mismatch"
                    )

                bundle = validated_result(
                    await session.call_tool(
                        "get_evidence_bundle",
                        {"evidence_ids": ids},
                    )
                )

                retrieved = bundle.get("evidence")

                if retrieved != evidence:
                    raise MCPContextError(
                        "Retrieved snapshot mismatch"
                    )

                return retrieved


def retrieve_via_mcp(evidence):
    try:
        return asyncio.run(
            retrieve_context(evidence)
        )

    except Exception as exc:
        raise MCPContextError(
            "MCP context retrieval failed"
        ) from exc