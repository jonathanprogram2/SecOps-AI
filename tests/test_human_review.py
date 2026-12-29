import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.case_investigation import CaseConflict
from app.human_review import (
    validate_binding,
    check_same_review,
)
from app.response_planning import proposal_digest


client = TestClient(app)


def sample_proposal():

    proposal = {
        "case_id": "e2f50349-c463-4252-a437-f0ea9b3fee4c",
        "case_revision": 2,
        "analysis_id": "c49b029a-63ed-4c19-a389-5f01d35aa5ca",
        "action_type": "mock_ticket",
        "mock_target_id": "lab-case:test",
        "parameters": {"priority": "medium"},
        "evidence_snapshot_hash": "a" * 64,
        "catalog_version": "1.0",
        "catalog_hash": "b" * 64,
        "runbook_refs": [],
        "rationale": "Synthetic lab review.",
    }

    proposal["proposal_hash"] = proposal_digest(proposal)

    return proposal


def test_valid_proposal_binding():

    proposal = sample_proposal()

    validate_binding(
        proposal, 2, proposal["proposal_hash"]
    )


def test_stale_revision():

    proposal = sample_proposal()

    with pytest.raises(CaseConflict):
        validate_binding(
            proposal, 3, proposal["proposal_hash"]
        )


def test_modified_proposal():

    proposal = sample_proposal()
    proposal["parameters"]["priority"] = "critical"

    with pytest.raises(CaseConflict):
        validate_binding(
            proposal, 2, proposal["proposal_hash"]
        )


def test_same_review_replayed():

    existing = {
        "reviewer_id": "lab-reviewer",
        "decision": "approve",
        "reason": "Reviewed synthetic evidence.",
    }

    check_same_review(
        existing,
        "lab-reviewer",
        "approve",
        "Reviewed synthetic evidence.",
    )


def test_conflicting_review_rejected():

    existing = {
        "reviewer_id": "lab-reviewer",
        "decision": "approve",
        "reason": "Reviewed synthetic evidence.",
    }

    with pytest.raises(CaseConflict):
        check_same_review(
            existing,
            "lab-reviewer",
            "deny",
            "Changed decision.",
        )


def test_review_requires_authentication(monkeypatch):

    monkeypatch.setenv("SECOPS_REVIEWER_API_KEY", "test-key")
    monkeypatch.setenv("SECOPS_REVIEWER_ID", "lab-reviewer")

    response = client.post(
        "/v1/cases/e2f50349-c463-4252-a437-f0ea9b3fee4c"
        "/proposals/11111111-1111-4111-8111-111111111111/review",
        json={
            "case_revision": 2,
            "proposal_hash": "a" * 64,
            "decision": "approve",
            "reason": "Reviewed synthetic evidence.",
        },
    )

    assert response.status_code == 401