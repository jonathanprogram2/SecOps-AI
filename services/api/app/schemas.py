import re

from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    StringConstraints,
    field_validator,
)


Identifier = Annotated[
    str,
    StringConstraints(
        min_length=1,
        max_length=128,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]*$",
    ),
]

Summary = Annotated[
    str,
    StringConstraints(min_length=1, max_length=2000),
]

EventType = Literal[
    "auth_success",
    "auth_failure_burst",
    "phishing_report",
    "endpoint_anomaly",
    "outbound_transfer_anomaly",
]

SeverityHint = Literal[
    "low",
    "medium",
    "high",
    "critical",
    "unknown",
]


class AlertInput(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        hide_input_in_errors=True,
    )

    schema_version: Literal["1.0"]
    source_system: Literal["synthetic-siem", "wazuh-lab"]
    source_event_id: Identifier
    observed_at: AwareDatetime
    event_type: EventType
    asset_id: Identifier
    severity_hint: SeverityHint
    summary: Summary

    @field_validator("observed_at", mode="before")
    @classmethod
    def validate_timestamp_format(cls, value):
        if not isinstance(value, str) or not re.fullmatch(
            r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
            r"(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})",
            value,
        ):
            raise ValueError(
                "A timezone-aware timestamp is required"
            )

        return value

    @field_validator("observed_at")
    @classmethod
    def normalize_timestamp(
        cls, value: datetime
    ) -> datetime:
        return value.astimezone(timezone.utc)


class AssetRecord(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        hide_input_in_errors=True,
    )

    asset_id: Identifier
    hostname: Identifier
    type: Literal["workstation", "server"]
    department: Annotated[
        str,
        StringConstraints(min_length=1, max_length=100),
    ]
    criticality: Literal["standard", "critical"]