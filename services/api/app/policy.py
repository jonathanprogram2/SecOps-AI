import json

from pathlib import Path

from app.schemas import AlertInput, AssetRecord


POLICY_VERSION = "1.0"

PRIORITIES = [
    "low",
    "medium",
    "high",
    "critical",
]

BASELINE_PRIORITY = {
    "auth_success": "low",
    "auth_failure_burst": "medium",
    "phishing_report": "medium",
    "endpoint_anomaly": "high",
    "outbound_transfer_anomaly": "high",
}


def load_assets():
    path = Path("/app/fixtures/assets.json")

    records = json.loads(
        path.read_text(encoding="utf-8-sig")
    )

    assets = {}

    for record in records:
        asset = AssetRecord.model_validate(record)

        if asset.asset_id in assets:
            raise ValueError("Duplicate asset identifier")

        assets[asset.asset_id] = asset

    return assets


def evaluate_alert(
    alert: AlertInput,
    asset: AssetRecord | None,
) -> dict:

    priority = BASELINE_PRIORITY[alert.event_type]

    rule_hits = [
        f"baseline:{alert.event_type}"
    ]

    status = "TRIAGED"

    if asset is None:
        status = "NEEDS_EVIDENCE"
        rule_hits.append("unknown_asset")

    elif (
        asset.criticality == "critical"
        and alert.event_type != "auth_success"
    ):
        index = min(
            PRIORITIES.index(priority) + 1,
            len(PRIORITIES) - 1,
        )

        priority = PRIORITIES[index]
        rule_hits.append("critical_asset_escalation")

    bucket = alert.observed_at.replace(
        minute=(alert.observed_at.minute // 15) * 15,
        second=0,
        microsecond=0,
    )

    correlation_key = (
        f"{alert.asset_id}|"
        f"{alert.event_type}|"
        f"{bucket.isoformat()}"
    )

    return {
        "priority": priority,
        "status": status,
        "correlation_key": correlation_key,
        "rule_hits": rule_hits,
        "policy_version": POLICY_VERSION,
    }