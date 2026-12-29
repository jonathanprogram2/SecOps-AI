import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.case_investigation import (
    CaseConflict,
    build_evidence,
)
from app import investigation_routes


client = TestClient(app)

CASE_ID = "a204907a-bc59-46ed-9102-051250c5141a"
ENDPOINT = f"/v1/cases/{CASE_ID}/investigate"

BODY = {
    "case_revision": 1,
    "correlation_id": "852965d0-8ea3-43a3-9019-f2bf429e4cd1",
}


def sample_evidence():
    return {
        "evidence_id": "E-001",
        "source_type": "synthetic_alert",
        "source_version": "1.0",
        "observed_at": None,
        "freshness_status": "unknown",
        "provider_status": "available",
        "sanitized_payload": {
            "summary": "Repeated authentication failures.",
            "event_type": "auth_failure_burst",
            "unapproved_field": "exclude this value",
        },
    }


def test_evidence_allowlist():
    items = build_evidence([sample_evidence()])

    assert len(items) == 1
    assert items[0].evidence_id == "E-001"
    assert "exclude this value" not in items[0].text


def test_stale_evidence():
    row = sample_evidence()
    row["freshness_status"] = "stale"

    with pytest.raises(CaseConflict):
        build_evidence([row])


def test_evidence_budget():
    with pytest.raises(CaseConflict):
        build_evidence([sample_evidence()] * 9)


def test_missing_investigation_key(monkeypatch):
    monkeypatch.setenv("SECOPS_INVESTIGATION_API_KEY", "test-key")

    response = client.post(ENDPOINT, json=BODY)

    assert response.status_code == 401


def test_wrong_investigation_key(monkeypatch):
    monkeypatch.setenv("SECOPS_INVESTIGATION_API_KEY", "test-key")

    response = client.post(
        ENDPOINT,
        json=BODY,
        headers={"X-SecOps-Investigation-Key": "wrong-key"},
    )

    assert response.status_code == 401


def test_authenticated_investigation(monkeypatch):
    monkeypatch.setenv("SECOPS_INVESTIGATION_API_KEY", "test-key")

    monkeypatch.setattr(
        investigation_routes,
        "run_case_investigation",
        lambda *args: {
            "outcome": "stored",
            "validation_status": "validated",
            "advisory_only": True,
            "requires_review": True,
        },
    )

    response = client.post(
        ENDPOINT,
        json=BODY,
        headers={"X-SecOps-Investigation-Key": "test-key"},
    )

    assert response.status_code == 200
    assert response.json()["advisory_only"] is True