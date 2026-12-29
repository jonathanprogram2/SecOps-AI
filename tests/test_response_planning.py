import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.case_investigation import CaseConflict
from app.response_planning import (
    build_proposal,
    proposal_digest,
)


client = TestClient(app)


def sample_guidance():

    return {
        "case_id": "a204907a-bc59-46ed-9102-051250c5141a",
        "case_revision": 1,
        "analysis_id": "adde3d55-0cc0-4f06-bc47-9655841dbd12",
        "analysis_status": "advisory",
        "retrieval_status": "matched",
        "event_type": "phishing_report",
        "advisory_only": True,
        "requires_review": True,
        "evidence_snapshot_hash": "a" * 64,
        "catalog_version": "1.0",
        "catalog_hash": "b" * 64,
        "runbook_refs": [
            {
                "source_id": "RB-PHISH-001",
                "source_version": "1.0",
                "passage_id": "review",
                "scope": "synthetic_lab",
                "allowed_mock_action_types": ["mock_ticket"],
            }
        ],
    }


def test_valid_mock_proposal():
    proposal = build_proposal(sample_guidance(), "medium")

    assert proposal["action_type"] == "mock_ticket"
    assert proposal["mock_target_id"].startswith("lab-case:")


def test_insufficient_evidence():
    guidance = sample_guidance()
    guidance["analysis_status"] = "insufficient_evidence"

    with pytest.raises(CaseConflict):
        build_proposal(guidance, "medium")


def test_missing_runbook():
    guidance = sample_guidance()
    guidance["retrieval_status"] = "no_match"

    with pytest.raises(CaseConflict):
        build_proposal(guidance, "medium")


def test_invalid_scope():
    guidance = sample_guidance()
    guidance["runbook_refs"][0]["scope"] = "external"

    with pytest.raises(CaseConflict):
        build_proposal(guidance, "medium")


def test_proposal_hash_binding():
    proposal = build_proposal(sample_guidance(), "medium")

    original_hash = proposal_digest(proposal)

    proposal["case_revision"] = 2

    assert proposal_digest(proposal) != original_hash


def test_proposal_requires_authentication(monkeypatch):

    monkeypatch.setenv("SECOPS_PROPOSAL_API_KEY", "test-key")

    response = client.post(
        "/v1/cases/a204907a-bc59-46ed-9102-051250c5141a/proposals",
        json={
            "case_revision": 1,
            "analysis_id": "adde3d55-0cc0-4f06-bc47-9655841dbd12",
        },
    )

    assert response.status_code == 401