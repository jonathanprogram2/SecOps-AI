import json
from datetime import datetime, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import intake, telemetry_routes
from app.case_investigation import build_evidence
from app.persistence import bind_telemetry_fingerprint


LEGACY = {
    "scope": "synthetic_lab",
    "format": "wazuh_4_alert",
    "payload": {
        "id": "1798376400.2001",
        "timestamp": "2026-12-27T13:00:00Z",
        "agent": {"id": "001"},
        "rule": {"id": "100101", "level": 10},
        "data": {"srcip": "198.51.100.24"},
        "full_log": "UNTRUSTED_RAW_LOG",
    },
}
WCS = {
    "scope": "synthetic_lab",
    "format": "wazuh_5_finding",
    "payload": {
        "@timestamp": "2026-12-27T13:01:00Z",
        "wazuh": {
            "agent": {"id": "001"},
            "event": {"id": "20000000-0000-4000-8000-000000000002"},
            "rule": {
                "id": "10000000-0000-4000-8000-000000000102",
                "level": "medium",
            },
        },
        "source": {"ip": "203.0.113.7"},
    },
}

INGEST_HEADERS = {"X-SecOps-Api-Key": "test-ingest"}
PREVIEW_HEADERS = {"X-SecOps-Investigation-Key": "test-investigate"}
PATH = "/v1/telemetry/wazuh/ingest"


@pytest.fixture
def lab(monkeypatch):
    monkeypatch.setenv("SECOPS_INGEST_API_KEY", "test-ingest")
    monkeypatch.setenv("SECOPS_INVESTIGATION_API_KEY", "test-investigate")
    monkeypatch.setenv("SECOPS_FINGERPRINT_KEY", "test-fingerprint")
    calls = []

    def fake_ingest(alert, fingerprint_key, *, telemetry_preview):
        calls.append((alert, fingerprint_key, telemetry_preview))
        return {"outcome": "new_case", "revision": 1, "new_alert": True}

    monkeypatch.setattr(telemetry_routes, "ingest_alert", fake_ingest)
    application = FastAPI()
    application.include_router(telemetry_routes.router)
    application.include_router(intake.router)
    with TestClient(application) as client:
        yield client, calls


@pytest.mark.parametrize("event, technique", [(LEGACY, "T1110"), (WCS, "T1566")])
def test_ingest_recomputes_and_projects_preview(lab, event, technique):
    client, calls = lab
    response = client.post(PATH, json=event, headers=INGEST_HEADERS)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result["telemetry_persisted"] is True
    assert result["action_authorized"] is False
    assert len(calls) == 1
    alert, fingerprint_key, preview = calls[0]
    assert alert.source_system == "wazuh-lab"
    assert fingerprint_key == "test-fingerprint"
    assert preview == result["telemetry_preview"]
    assert "UNTRUSTED_RAW_LOG" not in json.dumps(preview)
    evidence = build_evidence([{
        "evidence_id": "00000000-0000-4000-8000-000000000001",
        "source_type": "synthetic_alert",
        "source_version": "1.0",
        "observed_at": datetime(2026, 12, 27, 13, tzinfo=timezone.utc),
        "freshness_status": "unknown",
        "provider_status": "available",
        "sanitized_payload": {
            "summary": "Synthetic source reports suspected security activity.",
            "event_type": alert.event_type,
            "telemetry_preview": preview,
        },
    }])
    assert technique in evidence[0].text
    assert "mock_lookup_status" in evidence[0].text
    assert len(evidence[0].text) <= 500


def test_preview_key_cannot_write(lab):
    client, calls = lab
    assert client.post(PATH, json=LEGACY, headers=PREVIEW_HEADERS).status_code == 401
    assert not calls


def test_ingest_key_cannot_preview(lab):
    client, calls = lab
    response = client.post(
        "/v1/telemetry/wazuh/preview", json=LEGACY, headers=INGEST_HEADERS
    )
    assert response.status_code == 401
    assert not calls


def test_unknown_rule_never_reaches_persistence(lab):
    client, calls = lab
    event = json.loads(json.dumps(LEGACY))
    event["payload"]["rule"]["id"] = "100999"
    assert client.post(PATH, json=event, headers=INGEST_HEADERS).status_code == 422
    assert not calls


def test_direct_wazuh_write_rejected(lab):
    client, calls = lab
    response = client.post("/v1/alerts", headers=INGEST_HEADERS, json={
        "schema_version": "1.0",
        "source_system": "wazuh-lab",
        "source_event_id": "WZ-test",
        "observed_at": "2026-12-27T13:00:00Z",
        "event_type": "auth_failure_burst",
        "asset_id": "ASSET-001",
        "severity_hint": "high",
        "summary": "Synthetic Wazuh event.",
    })
    assert response.status_code == 422
    assert not calls


def test_preview_hash_changes_bound_fingerprint():
    original = "a" * 64
    first = bind_telemetry_fingerprint(original, "b" * 64, "test-key")
    assert first == bind_telemetry_fingerprint(original, "b" * 64, "test-key")
    assert first != bind_telemetry_fingerprint(original, "c" * 64, "test-key")
    assert len(first) == 64
