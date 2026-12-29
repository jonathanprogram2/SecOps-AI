import hmac
import os
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from .response_planning import create_proposal

from typing import Literal
from .human_review import record_review

from .response_execution import execute_simulation

from .runbook_retrieval import (
    RunbookUnavailable,
    retrieve_guidance,
)

from .case_investigation import (
    CaseConflict,
    CaseNotFound,
    run_case_investigation,
)


router = APIRouter(prefix="/v1/cases", tags=["Investigation"])


class InvestigationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_revision: int = Field(ge=1, strict=True)
    correlation_id: UUID


def require_investigation_key(
    key: str | None = Header(
        default=None,
        alias="X-SecOps-Investigation-Key",
    ),
):

    expected = os.getenv("SECOPS_INVESTIGATION_API_KEY")

    if not expected:
        raise HTTPException(503, "Investigation authentication unavailable")

    if not key or not hmac.compare_digest(
        key.encode(), expected.encode()
    ):
        raise HTTPException(401, "Invalid investigation API key")


@router.post(
    "/{case_id}/investigate",
    dependencies=[Depends(require_investigation_key)],
)
def investigate_case(
    case_id: UUID,
    request: InvestigationRequest,
):

    try:
        response = run_case_investigation(
            case_id,
            request.case_revision,
            request.correlation_id,
        )

    except CaseNotFound as exc:
        raise HTTPException(404, str(exc)) from None

    except CaseConflict as exc:
        raise HTTPException(409, str(exc)) from None

    except psycopg.Error:
        raise HTTPException(503, "Investigation database unavailable") from None

    if response["validation_status"] == "model_unavailable":
        raise HTTPException(
            503,
            {
                "reason": "model_unavailable",
                "analysis_id": str(response["analysis_id"]),
            },
        )

    if response["validation_status"] == "invalid_output":
        raise HTTPException(
            502,
            {
                "reason": "invalid_output",
                "analysis_id": str(response["analysis_id"]),
            },
        )

    return response

class RunbookRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_revision: int = Field(ge=1, strict=True)
    analysis_id: UUID


@router.post(
    "/{case_id}/runbooks/retrieve",
    dependencies=[Depends(require_investigation_key)],
)
def retrieve_case_runbook(
    case_id: UUID,
    request: RunbookRequest,
):

    try:
        return retrieve_guidance(
            case_id,
            request.case_revision,
            request.analysis_id,
        )

    except CaseNotFound as exc:
        raise HTTPException(404, str(exc)) from None

    except CaseConflict as exc:
        raise HTTPException(409, str(exc)) from None

    except RunbookUnavailable:
        raise HTTPException(503, "Runbook catalog unavailable") from None

    except psycopg.Error:
        raise HTTPException(503, "Database unavailable") from None


def require_proposal_key(
    key: str | None = Header(
        default=None,
        alias="X-SecOps-Proposal-Key",
    ),
):

    expected = os.getenv("SECOPS_PROPOSAL_API_KEY")

    if not expected:
        raise HTTPException(503, "Proposal authentication unavailable")

    if not key or not hmac.compare_digest(
        key.encode(), expected.encode()
    ):
        raise HTTPException(401, "Invalid proposal API key")


@router.post(
    "/{case_id}/proposals",
    dependencies=[Depends(require_proposal_key)],
)
def propose_case_response(
    case_id: UUID,
    request: RunbookRequest,
):

    try:
        return create_proposal(
            case_id,
            request.case_revision,
            request.analysis_id,
        )

    except CaseNotFound as exc:
        raise HTTPException(404, str(exc)) from None

    except CaseConflict as exc:
        raise HTTPException(409, str(exc)) from None

    except RunbookUnavailable:
        raise HTTPException(503, "Runbook unavailable") from None

    except psycopg.Error:
        raise HTTPException(503, "Proposal database unavailable") from None
    

class ReviewRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
    )

    case_revision: int = Field(ge=1, strict=True)

    proposal_hash: str = Field(
        pattern=r"^[0-9a-f]{64}$"
    )

    decision: Literal["approve", "deny", "revise"]

    reason: str = Field(min_length=1, max_length=500)


def require_reviewer(
    key: str | None = Header(
        default=None,
        alias="X-SecOps-Reviewer-Key",
    ),
):

    expected = os.getenv("SECOPS_REVIEWER_API_KEY")
    reviewer_id = os.getenv("SECOPS_REVIEWER_ID")

    if not expected or not reviewer_id:
        raise HTTPException(503, "Reviewer authentication unavailable")

    if not key or not hmac.compare_digest(
        key.encode(), expected.encode()
    ):
        raise HTTPException(401, "Invalid reviewer API key")

    return reviewer_id


@router.post("/{case_id}/proposals/{proposal_id}/review")
def review_case_proposal(
    case_id: UUID,
    proposal_id: UUID,
    request: ReviewRequest,
    reviewer_id: str = Depends(require_reviewer),
):

    try:
        return record_review(
            case_id,
            proposal_id,
            request.case_revision,
            request.proposal_hash,
            reviewer_id,
            request.decision,
            request.reason,
        )

    except CaseNotFound as exc:
        raise HTTPException(404, str(exc)) from None

    except CaseConflict as exc:
        raise HTTPException(409, str(exc)) from None

    except RunbookUnavailable:
        raise HTTPException(503, "Runbook unavailable") from None

    except psycopg.Error:
        raise HTTPException(503, "Review database unavailable") from None
    

class ExecutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    case_revision: int = Field(ge=1, strict=True)

    proposal_hash: str = Field(
        pattern=r"^[0-9a-f]{64}$"
    )

    approval_id: UUID


def require_execution_key(
    key: str | None = Header(
        default=None,
        alias="X-SecOps-Execution-Key",
    ),
):

    expected = os.getenv("SECOPS_EXECUTION_API_KEY")

    if not expected:
        raise HTTPException(503, "Execution authentication unavailable")

    if not key or not hmac.compare_digest(
        key.encode(), expected.encode()
    ):
        raise HTTPException(401, "Invalid execution API key")


@router.post(
    "/{case_id}/proposals/{proposal_id}/execute",
    dependencies=[Depends(require_execution_key)],
)
def execute_case_proposal(
    case_id: UUID,
    proposal_id: UUID,
    request: ExecutionRequest,
):

    try:
        return execute_simulation(
            case_id,
            proposal_id,
            request.approval_id,
            request.case_revision,
            request.proposal_hash,
        )

    except CaseNotFound as exc:
        raise HTTPException(404, str(exc)) from None

    except CaseConflict as exc:
        raise HTTPException(409, str(exc)) from None

    except RunbookUnavailable:
        raise HTTPException(503, "Runbook unavailable") from None

    except psycopg.Error:
        raise HTTPException(503, "Execution database unavailable") from None