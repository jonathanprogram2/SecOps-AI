import hmac
import json
import os

import psycopg

from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from app.persistence import (
    CaseStateConflict,
    ingest_alert,
)

from fastapi import APIRouter, HTTPException, Request

from app.normalization import normalize_alert
from app.schemas import AlertInput


router = APIRouter(
    prefix="/v1/alerts",
    tags=["Alerts"],
)

MAX_BODY_BYTES = 8192


def require_api_key(request: Request) -> None:
    expected = os.environ.get("SECOPS_INGEST_API_KEY")

    if not expected:
        raise HTTPException(
            status_code=503,
            detail="Intake authentication unavailable",
        )

    provided = request.headers.getlist(
        "X-SecOps-Api-Key"
    )

    if len(provided) != 1 or not hmac.compare_digest(
        provided[0].encode("utf-8"),
        expected.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized",
        )


def unique_json_keys(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")

        result[key] = value

    return result


async def read_alert(request: Request) -> AlertInput:
    content_type = request.headers.get(
        "content-type", ""
    ).split(";", 1)[0].strip().lower()

    if content_type != "application/json":
        raise HTTPException(
            status_code=415,
            detail="JSON content required",
        )

    body = bytearray()

    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY_BYTES:
            raise HTTPException(
                status_code=413,
                detail="Alert payload too large",
            )

        body.extend(chunk)

    try:
        payload = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=unique_json_keys,
        )

        return AlertInput.model_validate(payload)

    except (ValueError, RecursionError):
        raise HTTPException(
            status_code=422,
            detail="Invalid alert payload",
        ) from None


@router.post("/normalize")
async def normalize(request: Request):
    require_api_key(request)

    alert = await read_alert(request)

    fingerprint_key = os.environ.get(
        "SECOPS_FINGERPRINT_KEY"
    )

    if not fingerprint_key:
        raise HTTPException(
            status_code=503,
            detail="Normalization unavailable",
        )

    canonical = normalize_alert(
        alert,
        fingerprint_key,
    )

    canonical.pop("input_fingerprint")

    return {
        "status": "normalized",
        "persisted": False,
        "alert": canonical,
    }

@router.post("")
async def ingest(request: Request):
    require_api_key(request)
    alert = await read_alert(request)
    if alert.source_system == "wazuh-lab":
        raise HTTPException(
            422,
            "Wazuh lab events must use the telemetry ingestion endpoint",
        )
    fingerprint_key = os.environ.get(
        "SECOPS_FINGERPRINT_KEY"
    )

    if not fingerprint_key:
        raise HTTPException(
            status_code=503,
            detail="Intake unavailable",
        )

    try:
        result = await run_in_threadpool(
            ingest_alert,
            alert,
            fingerprint_key,
        )

    except CaseStateConflict:
        raise HTTPException(
            status_code=409,
            detail="Case requires manual review",
        ) from None

    except (psycopg.Error, OSError, ValueError):
        raise HTTPException(
            status_code=503,
            detail="Incident persistence unavailable",
        ) from None

    if result["outcome"] == "conflict":
        return JSONResponse(
            status_code=409,
            content=result,
        )

    return result