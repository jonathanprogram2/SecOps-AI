import json
import os

from typing import Any

from mcp.server.fastmcp import FastMCP


server = FastMCP("SecOps AI Evidence Tools")


def read_snapshot():
    raw = os.environ.get("SECOPS_MCP_SNAPSHOT", "")

    if not raw or len(raw) > 7000:
        raise ValueError("Invalid evidence snapshot")

    evidence = json.loads(raw)

    if not isinstance(evidence, list):
        raise ValueError("Evidence must be a list")

    if not evidence or len(evidence) > 12:
        raise ValueError("Invalid evidence count")

    if any(
        not isinstance(item, dict)
        or not isinstance(item.get("evidence_id"), str)
        or item.get("provider_status") != "available"
        for item in evidence
    ):
        raise ValueError("Invalid evidence records")

    ids = [item["evidence_id"] for item in evidence]

    if len(set(ids)) != len(ids):
        raise ValueError("Duplicate evidence IDs")

    return evidence


@server.tool()
def list_evidence() -> dict[str, Any]:
    """List available evidence IDs in the scoped case snapshot."""

    evidence = read_snapshot()

    return {
        "evidence_ids": [
            item["evidence_id"]
            for item in evidence
        ],
        "count": len(evidence),
        "read_only": True,
    }


@server.tool()
def get_evidence_bundle(
    evidence_ids: list[str],
) -> dict[str, Any]:
    """Retrieve specified evidence from the scoped snapshot."""

    if not evidence_ids or len(evidence_ids) > 12:
        raise ValueError("Invalid evidence request")

    if len(set(evidence_ids)) != len(evidence_ids):
        raise ValueError("Duplicate requested IDs")

    index = {
        item["evidence_id"]: item
        for item in read_snapshot()
    }

    if not set(evidence_ids).issubset(index):
        raise ValueError("Evidence reference outside scope")

    return {
        "evidence": [
            index[evidence_id]
            for evidence_id in evidence_ids
        ],
        "read_only": True,
    }


if __name__ == "__main__":
    server.run(transport="stdio")