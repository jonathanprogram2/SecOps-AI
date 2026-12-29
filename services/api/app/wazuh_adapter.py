import json

from datetime import timezone
from hashlib import sha256
from typing import Any, Literal
from uuid import UUID

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
)

from .threat_intelligence import (
    CATALOG_VERSION,
    catalog_hash,
    classify_technique,
    lookup_indicator,
)


ADAPTER_VERSION = "1.0"

LAB_AGENTS = {
    "001": "ASSET-001",
}

LEGACY_RULES = {
    "100101": "auth_failure_burst",
    "100102": "phishing_report",
}

WCS_RULES = {
    "10000000-0000-4000-8000-000000000101":
        "auth_failure_burst",

    "10000000-0000-4000-8000-000000000102":
        "phishing_report",
}

SUMMARIES = {
    "auth_failure_burst": (
        "Synthetic Wazuh telemetry reports repeated "
        "authentication failures."
    ),

    "phishing_report": (
        "Synthetic Wazuh telemetry reports "
        "a suspicious email."
    ),
}


class IgnoreExtra(BaseModel):
    model_config = ConfigDict(extra="ignore")


class Agent(IgnoreExtra):
    id: str = Field(pattern=r"^[0-9]{3,8}$")


class LegacyRule(IgnoreExtra):
    id: str = Field(pattern=r"^[0-9]{1,6}$")
    level: int = Field(ge=0, le=16, strict=True)


class LegacyData(IgnoreExtra):
    srcip: Any = None


class LegacyAlert(IgnoreExtra):
    id: str = Field(
        pattern=r"^[0-9]{1,20}\.[0-9]{1,12}$"
    )

    timestamp: AwareDatetime
    agent: Agent
    rule: LegacyRule

    data: LegacyData = Field(
        default_factory=LegacyData
    )


class WcsRule(IgnoreExtra):
    id: UUID

    level: Literal[
        "informational",
        "low",
        "medium",
        "high",
        "critical",
    ]


class WcsEvent(IgnoreExtra):
    id: UUID


class WcsMetadata(IgnoreExtra):
    agent: Agent
    rule: WcsRule
    event: WcsEvent


class WcsSource(IgnoreExtra):
    ip: Any = None


class WcsEventDetails(IgnoreExtra):
    start: AwareDatetime | None = None


class WcsFinding(IgnoreExtra):
    timestamp: AwareDatetime = Field(alias="@timestamp")
    wazuh: WcsMetadata

    source: WcsSource = Field(
        default_factory=WcsSource
    )

    event: WcsEventDetails = Field(
        default_factory=WcsEventDetails
    )


class TelemetryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: Literal["synthetic_lab"]

    format: Literal[
        "wazuh_4_alert",
        "wazuh_5_finding",
    ]

    payload: dict[str, Any]


def legacy_severity(level: int) -> str:
    if level >= 14:
        return "critical"

    if level >= 10:
        return "high"

    if level >= 5:
        return "medium"

    return "low"


def stable_hash(value) -> str:
    serialized = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
    )

    return sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def utc_timestamp(value) -> str:
    return value.astimezone(
        timezone.utc
    ).isoformat().replace("+00:00", "Z")


def decode_telemetry(request: TelemetryRequest) -> dict:

    if request.format == "wazuh_4_alert":
        alert = LegacyAlert.model_validate(
            request.payload
        )

        return {
            "format": request.format,
            "event_id": alert.id,
            "rule_id": alert.rule.id,
            "agent_id": alert.agent.id,
            "observed_at": utc_timestamp(alert.timestamp),
            "timestamp_kind": "wazuh_alert_timestamp",
            "event_type": LEGACY_RULES.get(
                alert.rule.id
            ),
            "severity_hint": legacy_severity(
                alert.rule.level
            ),
            "indicator": alert.data.srcip,
        }

    finding = WcsFinding.model_validate(
        request.payload
    )

    rule_id = str(finding.wazuh.rule.id)

    timestamp = (
        finding.event.start
        or finding.timestamp
    )

    severity = finding.wazuh.rule.level

    if severity == "informational":
        severity = "low"

    return {
        "format": request.format,
        "event_id": str(finding.wazuh.event.id),
        "rule_id": rule_id,
        "agent_id": finding.wazuh.agent.id,
        "observed_at": utc_timestamp(timestamp),
        "timestamp_kind": (
            "event_start"
            if finding.event.start
            else "wazuh_manager_received_at"
        ),
        "event_type": WCS_RULES.get(rule_id),
        "severity_hint": severity,
        "indicator": finding.source.ip,
    }


def preview_telemetry(request: TelemetryRequest) -> dict:
    event = decode_telemetry(request)

    # Stable identity includes both the event and rule,
    # so separate rule matches remain distinguishable.
    identity = stable_hash({
        "format": event["format"],
        "event_id": event["event_id"],
        "rule_id": event["rule_id"],
        "agent_id": event["agent_id"],
    })

    asset_id = LAB_AGENTS.get(event["agent_id"])
    event_type = event["event_type"]

    result = {
        "scope": "synthetic_lab",
        "adapter_version": ADAPTER_VERSION,
        "source_format": event["format"],
        "source_rule_id": event["rule_id"],
        "source_event_id": "WZ-" + identity[:40],
        "timestamp_kind": event["timestamp_kind"],
        "catalog_version": CATALOG_VERSION,
        "catalog_hash": catalog_hash(),
        "candidate_alert": None,
        "techniques": [],
        "indicator_enrichment": {
            "status": "not_evaluated",
            "external_lookup_performed": False,
        },
        "read_only": True,
        "persisted": False,
        "requires_review": True,
        "action_authorized": False,
        "confirmed_attack": False,
    }

    if event_type is None:
        result.update({
            "status": "manual_review",
            "reason": "unsupported_rule",
        })

    elif asset_id is None:
        result.update({
            "status": "manual_review",
            "reason": "unmapped_asset",
        })

    else:
        enrichment = lookup_indicator(
            event["indicator"]
        )

        result["indicator_enrichment"] = enrichment

        if enrichment["status"] in (
            "invalid_indicator",
            "outside_fixture_scope",
        ):
            result.update({
                "status": "manual_review",
                "reason": enrichment["status"],
            })

        else:
            result.update({
                "status": "preview_ready",
                "reason": "telemetry_normalized",
                "candidate_alert": {
                    "source_system": "wazuh-lab",
                    "source_event_id": result[
                        "source_event_id"
                    ],
                    "observed_at": event["observed_at"],
                    "event_type": event_type,
                    "asset_id": asset_id,
                    "severity_hint": event["severity_hint"],
                    "sanitized_summary": SUMMARIES[
                        event_type
                    ],
                },
                "techniques": classify_technique(
                    event_type
                ),
            })

    result["preview_hash"] = stable_hash(result)

    return result