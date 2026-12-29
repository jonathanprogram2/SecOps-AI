import os
import secrets
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, Header, HTTPException, Query

from .audit_service import audit_case

from .ops_service import (
    CaseNotFound,
    inspect_case,
    list_cases,
    operations_summary,
)


def require_read_key(
    api_key: str | None = Header(
        default=None,
        alias="X-SecOps-Read-Key",
    ),
):
    expected = os.getenv("SECOPS_READ_API_KEY")

    if not expected:
        raise HTTPException(
            status_code=503,
            detail="Read API unavailable",
        )

    if not api_key or not secrets.compare_digest(
        api_key.encode("utf-8"),
        expected.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid read API key",
        )


router = APIRouter(
    prefix="/v1/ops",
    tags=["Operations"],
    dependencies=[Depends(require_read_key)],
)


@router.get("/cases")
def get_cases(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=10000),
):
    try:
        return list_cases(limit, offset)
    except psycopg.Error:
        raise HTTPException(
            status_code=503,
            detail="Operations database unavailable",
        )


@router.get("/cases/{case_id}")
def get_case(case_id: UUID):
    try:
        return inspect_case(case_id)
    except CaseNotFound:
        raise HTTPException(
            status_code=404,
            detail="Case not found",
        )
    except psycopg.Error:
        raise HTTPException(
            status_code=503,
            detail="Operations database unavailable",
        )


@router.get("/summary")
def get_summary():
    try:
        return operations_summary()
    except psycopg.Error:
        raise HTTPException(
            status_code=503,
            detail="Operations database unavailable",
        )
    
@router.get("/cases/{case_id}/audit")
def get_case_audit(case_id: UUID):
    try:
        return audit_case(case_id)
    except CaseNotFound:
        raise HTTPException(
            status_code=404,
            detail="Case not found",
        )
    except psycopg.Error:
        raise HTTPException(
            status_code=503,
            detail="Audit database unavailable",
        )