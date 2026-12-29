import pytest
from fastapi.testclient import TestClient

from app.main import app
from app import ops_routes


client = TestClient(app)


@pytest.fixture
def headers(monkeypatch):
    monkeypatch.setenv(
        "SECOPS_READ_API_KEY",
        "test-read-key",
    )
    return {
        "X-SecOps-Read-Key": "test-read-key"
    }


def test_missing_read_key(headers):
    response = client.get("/v1/ops/cases")
    assert response.status_code == 401


def test_invalid_read_key(headers):
    response = client.get(
        "/v1/ops/cases",
        headers={"X-SecOps-Read-Key": "wrong"},
    )
    assert response.status_code == 401


def test_invalid_limit(headers):
    response = client.get(
        "/v1/ops/cases?limit=101",
        headers=headers,
    )
    assert response.status_code == 422


def test_list_cases(headers, monkeypatch):
    monkeypatch.setattr(
        ops_routes,
        "list_cases",
        lambda limit, offset: {
            "items": [],
            "count": 0,
            "limit": limit,
            "offset": offset,
            "read_only": True,
        },
    )

    response = client.get(
        "/v1/ops/cases?limit=5&offset=2",
        headers=headers,
    )

    assert response.status_code == 200
    assert response.json()["limit"] == 5
    assert response.json()["offset"] == 2
    assert response.json()["read_only"] is True


def test_case_not_found(headers, monkeypatch):
    def missing(case_id):
        raise ops_routes.CaseNotFound()

    monkeypatch.setattr(
        ops_routes,
        "inspect_case",
        missing,
    )

    response = client.get(
        "/v1/ops/cases/00000000-0000-0000-0000-000000000001",
        headers=headers,
    )

    assert response.status_code == 404


def test_operations_summary(headers, monkeypatch):
    monkeypatch.setattr(
        ops_routes,
        "operations_summary",
        lambda: {
            "totals": {"cases": 5},
            "read_only": True,
        },
    )

    response = client.get(
        "/v1/ops/summary",
        headers=headers,
    )

    assert response.status_code == 200
    assert response.json()["totals"]["cases"] == 5
    assert response.json()["read_only"] is True