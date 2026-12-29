import json

from pathlib import Path

import pytest

from app.policy import evaluate_alert, load_assets
from app.schemas import AlertInput


FIXTURES = Path("/app/fixtures")

ALERTS = json.loads(
    (FIXTURES / "alerts.json").read_text(
        encoding="utf-8-sig"
    )
)

EXPECTED = json.loads(
    (FIXTURES / "expected_alerts.json").read_text(
        encoding="utf-8-sig"
    )
)["scenarios"]


@pytest.mark.parametrize(
    "index",
    [0, 1, 2, 3, 4, 5, 6, 8, 9],
)
def test_expected_priorities(index):
    alert = AlertInput.model_validate(ALERTS[index])

    asset = load_assets().get(alert.asset_id)

    result = evaluate_alert(alert, asset)

    assert result["priority"] == EXPECTED[index]["priority"]


def test_related_alerts_correlation():
    first = AlertInput.model_validate(ALERTS[0])
    second = AlertInput.model_validate(ALERTS[1])

    assets = load_assets()

    assert (
        evaluate_alert(first, assets[first.asset_id])[
            "correlation_key"
        ]
        ==
        evaluate_alert(second, assets[second.asset_id])[
            "correlation_key"
        ]
    )


def test_unknown_asset_requires_evidence():
    alert = AlertInput.model_validate(ALERTS[8])

    result = evaluate_alert(alert, None)

    assert result["status"] == "NEEDS_EVIDENCE"