import json

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.schemas import AlertInput, AssetRecord


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

ALERTS = json.loads(
    (FIXTURES / "alerts.json").read_text(
        encoding="utf-8-sig"
    )
)

ASSETS = json.loads(
    (FIXTURES / "assets.json").read_text(
        encoding="utf-8-sig"
    )
)


@pytest.mark.parametrize(
    "step, payload",
    list(enumerate(ALERTS, start=1)),
)
def test_alert_fixtures(step, payload):
    if step == 8:
        with pytest.raises(ValidationError):
            AlertInput.model_validate(payload)
    else:
        alert = AlertInput.model_validate(payload)

        assert alert.source_event_id
        assert alert.observed_at.utcoffset().total_seconds() == 0


@pytest.mark.parametrize("payload", ASSETS)
def test_asset_fixtures(payload):
    asset = AssetRecord.model_validate(payload)

    assert asset.asset_id
    assert asset.criticality in ("standard", "critical")


@pytest.mark.parametrize(
    "changes",
    [
        {"schema_version": "2.0"},
        {"source_system": "unknown-source"},
        {"event_type": "unsupported-event"},
        {"observed_at": "2026-12-23T15:00:00"},
        {"summary": "x" * 2001},
        {"approved": True},
    ],
)
def test_invalid_alerts(changes):
    payload = {**ALERTS[0], **changes}

    with pytest.raises(ValidationError):
        AlertInput.model_validate(payload)


def test_duplicate_fixture_matches():
    assert ALERTS[0] == ALERTS[2]


def test_unique_asset_identifiers():
    identifiers = [asset["asset_id"] for asset in ASSETS]

    assert len(identifiers) == len(set(identifiers))