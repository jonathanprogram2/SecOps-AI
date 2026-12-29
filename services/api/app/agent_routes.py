import hashlib
import json
import os
import secrets

from threading import BoundedSemaphore
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from .agent_graph import (
    MODEL,
    GRAPH_VERSION,
    run_agentic_investigation,
)
from .db import connect_db
from .ops_service import start_read


preview_slot = BoundedSemaphore(1)


def require_investigation_key(
    api_key: str | None = Header(
        default=None,
        alias="X-SecOps-Investigation-Key",
    ),
):
    expected = os.getenv("SECOPS_INVESTIGATION_API_KEY")

    if not expected:
        raise HTTPException(503, "Investigation unavailable")

    if not api_key or not secrets.compare_digest(
        api_key.encode(), expected.encode()
    ):
        raise HTTPException(401, "Invalid investigation API key")


router = APIRouter(
    prefix="/v1/agentic",
    tags=["Agentic Investigation"],
    dependencies=[Depends(require_investigation_key)],
)


class AgenticRequest(BaseModel):
    case_revision: int = Field(ge=1)


def load_snapshot(case_id, requested_revision):
    with connect_db() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            start_read(cur)

            cur.execute(
                """
                SELECT case_id, revision, priority
                FROM secops.cases
                WHERE case_id = %s
                """,
                (case_id,),
            )

            case = cur.fetchone()

            if case is None:
                raise HTTPException(404, "Case not found")

            if case["revision"] != requested_revision:
                raise HTTPException(409, "Stale case revision")

            cur.execute(
                """
                SELECT
                    evidence_id::text,
                    source_type,
                    source_id,
                    source_version,
                    freshness_status,
                    provider_status,
                    sanitized_payload
                FROM secops.evidence
                WHERE case_id = %s
                ORDER BY created_at, evidence_id
                LIMIT 13
                """,
                (case_id,),
            )

            evidence = cur.fetchall()

            return {
                "case_id": str(case_id),
                "case_revision": case["revision"],
                "priority": case["priority"],
                "evidence": evidence,
            }


@router.post("/cases/{case_id}/investigate")
def agentic_investigation(
    case_id: UUID,
    body: AgenticRequest,
):
    if not preview_slot.acquire(blocking=False):
        raise HTTPException(
            429,
            "Another agentic preview is running",
        )

    try:
        snapshot = load_snapshot(
            case_id, body.case_revision
        )

        serialized = json.dumps(
            snapshot,
            sort_keys=True,
            separators=(",", ":"),
        )

        snapshot_hash = hashlib.sha256(
            serialized.encode("utf-8")
        ).hexdigest()

        result = run_agentic_investigation(
            snapshot["evidence"]
        )

        return {
            "case_id": snapshot["case_id"],
            "case_revision": snapshot["case_revision"],
            "priority": snapshot["priority"],
            "graph_version": GRAPH_VERSION,
            "model_id": MODEL,
            "bounded_snapshot_hash": snapshot_hash,
            "evidence_limit_exceeded": (
                len(snapshot["evidence"]) > 12
            ),
            "status": result["status"],
            "reason": result["reason"],
            "analysis": result.get("analysis"),
            "review": result.get("review"),
            "trace": result["trace"],
            "mcp_tools": result.get("mcp_tools", []),
            "knowledge_context": result.get("knowledge_context"),
            "knowledge_status": result.get(
                "knowledge_status", "not_attempted"
            ),
            "knowledge_query_hash": result.get(
                "knowledge_query_hash"
            ),
            "retrieval_attempts": result.get(
                "retrieval_attempts", 0
            ),
            "model_calls": result["model_calls"],
            "read_only": True,
            "persisted": False,
            "requires_review": True,
            "action_authorized": False,
        }

    except psycopg.Error:
        raise HTTPException(
            503,
            "Agentic evidence database unavailable",
        )

    finally:
        preview_slot.release()