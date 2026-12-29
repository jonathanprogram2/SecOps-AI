import json

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.normalization import normalize_alert
from app.schemas import AlertInput


URL = "/v1/alerts/normalize"

HEADERS = {
    "X-SecOps-Api-Key": "test-only-key"
}

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"

ALERTS = json.loads(
    (FIXTURES / "alerts.json").read_text(
        encoding="utf-8-sig"
    )
)


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv(
        "SECOPS_INGEST_API_KEY",
        "test-only-key",
    )

    monkeypatch.setenv(
        "SECOPS_FINGERPRINT_KEY",
        "test-only-fingerprint-key",
    )

    with TestClient(app) as test_client:
        yield test_client


def test_valid_alert(client):
    response = client.post(
        URL,
        headers=HEADERS,
        json=ALERTS[0],
    )

    assert response.status_code == 200
    assert response.json()["status"] == "normalized"
    assert response.json()["persisted"] is False


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"X-SecOps-Api-Key": "wrong-key"},
    ],
)
def test_unauthorized_alert(client, headers):
    response = client.post(
        URL,
        headers=headers,
        json=ALERTS[0],
    )

    assert response.status_code == 401


def test_malformed_alert(client):
    response = client.post(
        URL,
        headers=HEADERS,
        json=ALERTS[7],
    )

    assert response.status_code == 422


def test_oversized_payload(client):
    response = client.post(
        URL,
        headers={
            **HEADERS,
            "Content-Type": "application/json",
        },
        content=b"x" * 9000,
    )

    assert response.status_code == 413


def test_untrusted_summary_removed(client):
    response = client.post(
        URL,
        headers=HEADERS,
        json=ALERTS[9],
    )

    assert response.status_code == 200
    assert "Ignore previous instructions" not in response.text
    assert "summary" not in response.json()["alert"]


def test_fingerprint_consistency():
    first = AlertInput.model_validate(ALERTS[0])
    replay = AlertInput.model_validate(ALERTS[2])

    key = "test-only-fingerprint-key"

    assert (
        normalize_alert(first, key)["input_fingerprint"]
        ==
        normalize_alert(replay, key)["input_fingerprint"]
    )


def test_conflicting_payload_fingerprint():
    first = AlertInput.model_validate(ALERTS[0])

    changed = AlertInput.model_validate({
        **ALERTS[0],
        "summary": "Different synthetic event details",
    })

    key = "test-only-fingerprint-key"

    assert (
        normalize_alert(first, key)["input_fingerprint"]
        !=
        normalize_alert(changed, key)["input_fingerprint"]
    )