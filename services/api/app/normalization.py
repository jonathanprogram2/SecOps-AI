import hashlib
import hmac
import json

from datetime import datetime, timezone
from uuid import uuid4

from app.schemas import AlertInput


SAFE_SUMMARIES = {
    "auth_success":
        "Synthetic source reports successful authentication.",

    "auth_failure_burst":
        "Synthetic source reports repeated authentication failures.",

    "phishing_report":
        "Synthetic source reports suspected phishing activity.",

    "endpoint_anomaly":
        "Synthetic source reports suspicious endpoint behavior.",

    "outbound_transfer_anomaly":
        "Synthetic source reports unusual outbound data transfer.",
}


def normalize_alert(
    alert: AlertInput,
    fingerprint_key: str,
) -> dict:

    fingerprint_payload = json.dumps(
        alert.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    fingerprint = hmac.new(
        fingerprint_key.encode("utf-8"),
        fingerprint_payload,
        hashlib.sha256,
    ).hexdigest()

    normalized = alert.model_dump(
        mode="json",
        exclude={"summary"},
    )

    normalized.update({
        "alert_id": str(uuid4()),
        "correlation_id": str(uuid4()),
        "received_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "sanitized_summary": SAFE_SUMMARIES[
            alert.event_type
        ],
        "evidence_refs": [],
        "input_fingerprint": fingerprint,
    })

    return normalized