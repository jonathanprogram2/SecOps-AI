import os
import secrets

from typing import Literal
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

from .db import connect_db


def require_recovery_key(
    api_key: str | None = Header(
        default=None,
        alias="X-SecOps-Recovery-Key",
    ),
):
    expected = os.getenv("SECOPS_RECOVERY_API_KEY")

    if not expected:
        raise HTTPException(503, "Recovery API unavailable")

    if not api_key or not secrets.compare_digest(
        api_key.encode(), expected.encode()
    ):
        raise HTTPException(401, "Invalid recovery API key")


router = APIRouter(
    prefix="/v1/recovery",
    tags=["Recovery"],
    dependencies=[Depends(require_recovery_key)],
)


class RecoveryRequest(BaseModel):
    case_revision: int = Field(ge=1)
    request_id: UUID


class RecoveryResult(BaseModel):
    transport: Literal["returned", "error"]


def lock_case(cur, case_id):
    cur.execute(
        """
        SELECT case_id, revision, status
        FROM secops.cases
        WHERE case_id = %s
        FOR UPDATE
        """,
        (case_id,),
    )

    case = cur.fetchone()

    if case is None:
        raise HTTPException(404, "Case not found")

    return case


@router.post("/cases/{case_id}/requests")
def register_recovery(case_id: UUID, body: RecoveryRequest):
    try:
        with connect_db() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                case = lock_case(cur, case_id)

                if case["revision"] != body.case_revision:
                    raise HTTPException(409, "Stale case revision")

                result = {
                    "case_id": str(case_id),
                    "case_revision": body.case_revision,
                    "request_id": str(body.request_id),
                    "dispatch": False,
                    "action_authorized": False,
                }

                cur.execute(
                    """
                    SELECT case_id, component, event_type, details
                    FROM secops.audit_events
                    WHERE audit_id = %s
                    """,
                    (body.request_id,),
                )

                existing = cur.fetchone()

                if existing:
                    if (
                        existing["case_id"] != case_id
                        or existing["component"] != "recovery"
                        or existing["event_type"] != "RECOVERY_REQUESTED"
                        or existing["details"].get("case_revision")
                            != body.case_revision
                    ):
                        raise HTTPException(409, "Request ID conflict")

                    return {
                        **result,
                        "outcome": "replayed",
                    }

                if case["status"] != "TRIAGED":
                    return {
                        **result,
                        "outcome": "manual_review_required",
                    }

                cur.execute(
                    """
                    SELECT EXISTS (
                        SELECT 1 FROM secops.analyses
                        WHERE case_id = %s AND case_revision = %s
                    ) AS analysis_exists
                    """,
                    (case_id, body.case_revision),
                )

                if cur.fetchone()["analysis_exists"]:
                    return {
                        **result,
                        "outcome": "analysis_already_recorded",
                    }

                cur.execute(
                    """
                    SELECT EXISTS (
                        SELECT 1 FROM secops.proposals
                        WHERE case_id = %s AND case_revision = %s
                    ) AS proposal_exists
                    """,
                    (case_id, body.case_revision),
                )

                if cur.fetchone()["proposal_exists"]:
                    return {
                        **result,
                        "outcome": "proposal_already_recorded",
                    }

                cur.execute(
                    """
                    SELECT audit_id
                    FROM secops.audit_events
                    WHERE case_id = %s
                      AND component = 'recovery'
                      AND event_type = 'RECOVERY_REQUESTED'
                      AND details->>'case_revision' = %s
                    LIMIT 1
                    """,
                    (case_id, str(body.case_revision)),
                )

                if cur.fetchone():
                    return {
                        **result,
                        "outcome": "recovery_already_requested",
                    }

                cur.execute(
                    """
                    INSERT INTO secops.audit_events (
                        audit_id,
                        correlation_id,
                        case_id,
                        component,
                        event_type,
                        actor_id_or_service,
                        reason,
                        details
                    )
                    VALUES (
                        %s, %s, %s,
                        'recovery',
                        'RECOVERY_REQUESTED',
                        'recovery-api',
                        'Manual investigation re-drive',
                        %s
                    )
                    ON CONFLICT (audit_id) DO NOTHING
                    RETURNING audit_id
                    """,
                    (
                        body.request_id,
                        body.request_id,
                        case_id,
                        Jsonb({
                            "case_revision": body.case_revision,
                            "scope": "investigation_only",
                        }),
                    ),
                )

                if cur.fetchone() is None:
                    raise HTTPException(409, "Request ID conflict")

                return {
                    **result,
                    "dispatch": True,
                    "outcome": "registered",
                }

    except psycopg.Error:
        raise HTTPException(503, "Recovery database unavailable")


@router.post("/cases/{case_id}/requests/{request_id}/finish")
def finish_recovery(
    case_id: UUID,
    request_id: UUID,
    body: RecoveryResult,
):
    try:
        with connect_db() as conn:
            with conn.cursor(row_factory=dict_row) as cur:
                case = lock_case(cur, case_id)

                cur.execute(
                    """
                    SELECT details
                    FROM secops.audit_events
                    WHERE audit_id = %s
                      AND case_id = %s
                      AND component = 'recovery'
                      AND event_type = 'RECOVERY_REQUESTED'
                    """,
                    (request_id, case_id),
                )

                request = cur.fetchone()

                if request is None:
                    raise HTTPException(404, "Recovery request not found")

                revision = request["details"]["case_revision"]

                cur.execute(
                    """
                    SELECT details
                    FROM secops.audit_events
                    WHERE correlation_id = %s
                      AND case_id = %s
                      AND component = 'recovery'
                      AND event_type = 'RECOVERY_RECONCILED'
                    LIMIT 1
                    """,
                    (request_id, case_id),
                )

                previous = cur.fetchone()

                if previous:
                    return {
                        **previous["details"],
                        "replayed": True,
                    }

                cur.execute(
                    """
                    SELECT analysis_id, correlation_id, validation_status
                    FROM secops.analyses
                    WHERE case_id = %s AND case_revision = %s
                    ORDER BY created_at DESC, analysis_id DESC
                    LIMIT 1
                    """,
                    (case_id, revision),
                )

                analysis = cur.fetchone()

                if case["revision"] != revision:
                    disposition = "stale_revision"
                elif analysis is None:
                    disposition = "needs_manual_review"
                elif analysis["validation_status"] == "validated":
                    disposition = "validated_analysis_observed"
                else:
                    disposition = "needs_manual_review"

                result = {
                    "case_id": str(case_id),
                    "case_revision": revision,
                    "request_id": str(request_id),
                    "transport": body.transport,
                    "disposition": disposition,
                    "observed_analysis_id": (
                        str(analysis["analysis_id"])
                        if analysis else None
                    ),
                    "validation_status": (
                        analysis["validation_status"]
                        if analysis else None
                    ),
                    "correlation_matches": (
                        analysis["correlation_id"] == request_id
                        if analysis else False
                    ),
                    "automatic_retry": False,
                    "action_authorized": False,
                }

                cur.execute(
                    """
                    INSERT INTO secops.audit_events (
                        correlation_id,
                        case_id,
                        component,
                        event_type,
                        actor_id_or_service,
                        details
                    )
                    VALUES (
                        %s, %s,
                        'recovery',
                        'RECOVERY_RECONCILED',
                        'recovery-api',
                        %s
                    )
                    """,
                    (request_id, case_id, Jsonb(result)),
                )

                return result

    except psycopg.Error:
        raise HTTPException(503, "Recovery database unavailable")