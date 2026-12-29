import json
import os

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from .agent_routes import require_investigation_key
from .intake import require_api_key, unique_json_keys
from .persistence import CaseStateConflict, ingest_alert
from .schemas import AlertInput
from .wazuh_adapter import TelemetryRequest, preview_telemetry


MAX_BODY_BYTES = 32768

router = APIRouter(
    prefix="/v1/telemetry",
    tags=["Security Telemetry"],
)


async def read_preview(request: Request):
    media_type = (
        request.headers.get("content-type", "")
        .split(";")[0].strip().lower()
    )
    if media_type != "application/json":
        raise HTTPException(415, "JSON request required")

    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY_BYTES:
            raise HTTPException(413, "Telemetry payload exceeds size limit")
        body.extend(chunk)

    try:
        payload = json.loads(
            body.decode("utf-8"), object_pairs_hook=unique_json_keys
        )
        telemetry = TelemetryRequest.model_validate(payload)
        return preview_telemetry(telemetry)
    except (ValueError, RecursionError):
        raise HTTPException(422, "Invalid telemetry payload") from None


@router.post(
    "/wazuh/preview",
    dependencies=[Depends(require_investigation_key)],
)
async def wazuh_preview(request: Request):
    return await read_preview(request)


@router.post("/wazuh/ingest")
async def wazuh_ingest(request: Request):
    # The preview key cannot authorize writes. Recompute the preview from
    # the original bounded envelope; never accept a client-supplied preview.
    require_api_key(request)
    preview = await read_preview(request)
    if preview["status"] != "preview_ready":
        raise HTTPException(422, "Telemetry requires manual review")

    fingerprint_key = os.environ.get("SECOPS_FINGERPRINT_KEY")
    if not fingerprint_key:
        raise HTTPException(503, "Intake unavailable")

    candidate = dict(preview["candidate_alert"])
    candidate["summary"] = candidate.pop("sanitized_summary")
    try:
        alert = AlertInput.model_validate({
            "schema_version": "1.0", **candidate
        })
    except ValueError:
        raise HTTPException(422, "Invalid canonical telemetry alert") from None

    try:
        result = await run_in_threadpool(
            ingest_alert, alert, fingerprint_key,
            telemetry_preview=preview,
        )    
    except CaseStateConflict:
        raise HTTPException(409, "Case requires manual review") from None
    except (psycopg.Error, OSError, ValueError):
        raise HTTPException(503, "Incident persistence unavailable") from None

    result = {
        **result,
        "telemetry_preview": preview,
        "telemetry_persisted": result["outcome"] != "conflict",
        "action_authorized": False,
    }
    if result["outcome"] == "conflict":
        return JSONResponse(status_code=409, content=result)
    return result
