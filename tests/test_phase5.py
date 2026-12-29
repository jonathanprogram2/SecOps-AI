from unittest.mock import MagicMock
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app import ops_routes, recovery_routes


client = TestClient(app)

CASE_ID = UUID("e2f50349-c463-4252-a437-f0ea9b3fee4c")

READ = {"X-SecOps-Read-Key": "test-read"}
RECOVERY = {"X-SecOps-Recovery-Key": "test-recovery"}


@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    monkeypatch.setenv("SECOPS_READ_API_KEY", "test-read")
    monkeypatch.setenv(
        "SECOPS_RECOVERY_API_KEY", "test-recovery"
    )


def mock_db(monkeypatch, rows):
    db = MagicMock()
    conn = db.__enter__.return_value
    cur = conn.cursor.return_value.__enter__.return_value
    cur.fetchone.side_effect = rows

    monkeypatch.setattr(
        recovery_routes, "connect_db", lambda: db
    )

    return cur


def case_row(revision=2):
    return {
        "case_id": CASE_ID,
        "revision": revision,
        "status": "TRIAGED",
    }


def register(request_id, revision=2, headers=RECOVERY):
    return client.post(
        f"/v1/recovery/cases/{CASE_ID}/requests",
        headers=headers,
        json={
            "request_id": str(request_id),
            "case_revision": revision,
        },
    )


def finish(request_id, transport="returned"):
    return client.post(
        f"/v1/recovery/cases/{CASE_ID}/requests/"
        f"{request_id}/finish",
        headers=RECOVERY,
        json={"transport": transport},
    )


def test_audit_requires_credentials():
    response = client.get(f"/v1/ops/cases/{CASE_ID}/audit")
    assert response.status_code == 401


def test_audit_read_only(monkeypatch):
    monkeypatch.setattr(
        ops_routes,
        "audit_case",
        lambda case_id: {
            "integrity_passed": True,
            "read_only": True,
            "action_authorized": False,
        },
    )

    response = client.get(
        f"/v1/ops/cases/{CASE_ID}/audit",
        headers=READ,
    )

    assert response.status_code == 200
    assert response.json()["integrity_passed"] is True
    assert response.json()["action_authorized"] is False


def test_read_credential_cannot_recover():
    response = register(uuid4(), headers=READ)
    assert response.status_code == 401


def test_register_recovery(monkeypatch):
    request_id = uuid4()

    mock_db(monkeypatch, [
        case_row(),
        None,
        {"analysis_exists": False},
        {"proposal_exists": False},
        None,
        {"audit_id": request_id},
    ])

    response = register(request_id)

    assert response.status_code == 200
    assert response.json()["dispatch"] is True
    assert response.json()["action_authorized"] is False


def test_recovery_replay(monkeypatch):
    mock_db(monkeypatch, [
        case_row(),
        {
            "case_id": CASE_ID,
            "component": "recovery",
            "event_type": "RECOVERY_REQUESTED",
            "details": {"case_revision": 2},
        },
    ])

    response = register(uuid4())

    assert response.status_code == 200
    assert response.json()["dispatch"] is False
    assert response.json()["outcome"] == "replayed"


def test_existing_analysis_blocks_recovery(monkeypatch):
    mock_db(monkeypatch, [
        case_row(),
        None,
        {"analysis_exists": True},
    ])

    response = register(uuid4())

    assert response.status_code == 200
    assert response.json()["dispatch"] is False
    assert response.json()["outcome"] == "analysis_already_recorded"


def test_stale_revision_rejected(monkeypatch):
    mock_db(monkeypatch, [case_row()])

    response = register(uuid4(), revision=1)

    assert response.status_code == 409


def test_recovery_error_requires_review(monkeypatch):
    mock_db(monkeypatch, [
        case_row(),
        {"details": {"case_revision": 2}},
        None,
        None,
    ])

    response = finish(uuid4(), transport="error")

    assert response.status_code == 200
    assert response.json()["disposition"] == "needs_manual_review"
    assert response.json()["automatic_retry"] is False
    assert response.json()["action_authorized"] is False


def test_recovery_reconciliation_replay(monkeypatch):
    mock_db(monkeypatch, [
        case_row(),
        {"details": {"case_revision": 2}},
        {
            "details": {
                "disposition": "validated_analysis_observed",
                "action_authorized": False,
            }
        },
    ])

    response = finish(uuid4())

    assert response.status_code == 200
    assert response.json()["replayed"] is True
    assert response.json()["action_authorized"] is False