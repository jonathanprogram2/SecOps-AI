import json

import pytest

from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)

URL = "/v1/telemetry/wazuh/preview"

HEADERS = {
    "X-SecOps-Investigation-Key": "test-investigation"
}


@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    monkeypatch.setenv(
        "SECOPS_INVESTIGATION_API_KEY",
        "test-investigation",
    )


@pytest.fixture
def legacy():
    return {
        "scope": "synthetic_lab",
        "format": "wazuh_4_alert",
        "payload": {
            "id": "1798333200.1001",
            "timestamp": "2026-12-26T20:00:00Z",
            "agent": {"id": "001"},
            "rule": {
                "id": "100101",
                "level": 10,
            },
            "data": {
                "srcip": "198.51.100.24",
            },
        },
    }


@pytest.fixture
def wcs():
    return {
        "scope": "synthetic_lab",
        "format": "wazuh_5_finding",
        "payload": {
            "@timestamp": "2026-12-26T20:01:00Z",
            "wazuh": {
                "agent": {"id": "001"},
                "event": {
                    "id": (
                        "20000000-0000-4000-8000-"
                        "000000000001"
                    ),
                },
                "rule": {
                    "id": (
                        "10000000-0000-4000-8000-"
                        "000000000102"
                    ),
                    "level": "medium",
                },
            },
            "source": {
                "ip": "203.0.113.7",
            },
        },
    }


def submit(payload):
    return client.post(
        URL,
        headers=HEADERS,
        json=payload,
    )


def test_legacy_alert_normalization(legacy):
    response = submit(legacy)

    assert response.status_code == 200

    result = response.json()

    assert result["status"] == "preview_ready"
    assert result["candidate_alert"]["event_type"] == (
        "auth_failure_burst"
    )
    assert result["candidate_alert"]["asset_id"] == "ASSET-001"
    assert result["techniques"][0]["technique_id"] == "T1110"
    assert result["indicator_enrichment"]["status"] == "matched"
    assert result["persisted"] is False
    assert result["action_authorized"] is False


def test_wcs_finding_normalization(wcs):
    response = submit(wcs)

    assert response.status_code == 200

    result = response.json()

    assert result["status"] == "preview_ready"
    assert result["candidate_alert"]["event_type"] == (
        "phishing_report"
    )
    assert result["techniques"][0]["technique_id"] == "T1566"
    assert result["confirmed_attack"] is False


def test_untrusted_raw_fields_excluded(legacy):
    legacy["payload"]["full_log"] = "PRIVATE-RAW-TEXT"

    legacy["payload"]["rule"]["description"] = (
        "UNTRUSTED-SOURCE-DESCRIPTION"
    )

    legacy["payload"]["rule"]["mitre"] = {
        "id": ["FAKE-TECHNIQUE"]
    }

    result = submit(legacy).json()
    serialized = json.dumps(result)

    assert "PRIVATE-RAW-TEXT" not in serialized
    assert "UNTRUSTED-SOURCE-DESCRIPTION" not in serialized
    assert "FAKE-TECHNIQUE" not in serialized


def test_unknown_rule_held(legacy):
    legacy["payload"]["rule"]["id"] = "100999"

    result = submit(legacy).json()

    assert result["status"] == "manual_review"
    assert result["reason"] == "unsupported_rule"
    assert result["candidate_alert"] is None


def test_unknown_asset_held(legacy):
    legacy["payload"]["agent"]["id"] = "999"

    result = submit(legacy).json()

    assert result["reason"] == "unmapped_asset"
    assert result["action_authorized"] is False


def test_non_fixture_ip_rejected(legacy):
    legacy["payload"]["data"]["srcip"] = "10.0.0.5"

    result = submit(legacy).json()

    assert result["reason"] == "outside_fixture_scope"
    assert "10.0.0.5" not in json.dumps(result)
    assert result["candidate_alert"] is None


def test_invalid_indicator_held(legacy):
    legacy["payload"]["data"]["srcip"] = "not-an-ip"

    result = submit(legacy).json()

    assert result["reason"] == "invalid_indicator"


def test_unknown_reputation(legacy):
    legacy["payload"]["data"]["srcip"] = "192.0.2.90"

    result = submit(legacy).json()

    assert result["status"] == "preview_ready"
    assert result["indicator_enrichment"]["status"] == (
        "not_found"
    )

    assert result["confirmed_attack"] is False


def test_timezone_required(legacy):
    legacy["payload"]["timestamp"] = "2026-12-26T20:00:00"

    assert submit(legacy).status_code == 422


def test_non_lab_scope_rejected(legacy):
    legacy["scope"] = "production"

    assert submit(legacy).status_code == 422


def test_authentication_required(legacy):
    response = client.post(URL, json=legacy)

    assert response.status_code == 401


def test_oversized_body_rejected():
    response = client.post(
        URL,
        headers={
            **HEADERS,
            "Content-Type": "application/json",
        },
        content=b"x" * 33000,
    )

    assert response.status_code == 413


def test_stable_preview_identity(legacy):
    first = submit(legacy).json()
    second = submit(legacy).json()

    assert first["source_event_id"] == second["source_event_id"]
    assert first["preview_hash"] == second["preview_hash"]


def test_wcs_rule_changes_identity(wcs):
    first = submit(wcs).json()

    wcs["payload"]["wazuh"]["rule"]["id"] = (
        "10000000-0000-4000-8000-000000000101"
    )

    second = submit(wcs).json()

    assert first["source_event_id"] != second["source_event_id"]