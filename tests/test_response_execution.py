import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.case_investigation import CaseConflict
from app.response_execution import (
    validate_approval,
    execution_key,
)


client = TestClient(app)


def sample_proposal():

    return {
        "proposal_id": "P-001",
        "case_id": "C-001",
        "case_revision": 2,
        "proposal_hash": "a" * 64,
    }


def sample_approval():

    return {
        **sample_proposal(),
        "approval_id": "APP-001",
        "decision": "approve",
        "is_current": True,
    }


def test_valid_approval():

    validate_approval(
        sample_proposal(),
        sample_approval(),
    )


def test_missing_approval():

    with pytest.raises(CaseConflict):
        validate_approval(sample_proposal(), None)


@pytest.mark.parametrize("decision", ["deny", "revise"])
def test_nonapproved_decision(decision):

    approval = sample_approval()
    approval["decision"] = decision

    with pytest.raises(CaseConflict):
        validate_approval(sample_proposal(), approval)


def test_expired_approval():

    approval = sample_approval()
    approval["is_current"] = False

    with pytest.raises(CaseConflict):
        validate_approval(sample_proposal(), approval)


def test_approval_binding_mismatch():

    approval = sample_approval()
    approval["proposal_hash"] = "b" * 64

    with pytest.raises(CaseConflict):
        validate_approval(sample_proposal(), approval)


def test_execution_idempotency_key():

    proposal = sample_proposal()
    approval = sample_approval()

    first = execution_key(proposal, approval)

    assert first == execution_key(proposal, approval)

    approval["approval_id"] = "APP-002"

    assert first != execution_key(proposal, approval)


def test_execution_requires_authentication(monkeypatch):

    monkeypatch.setenv("SECOPS_EXECUTION_API_KEY", "test-key")

    response = client.post(
        "/v1/cases/e2f50349-c463-4252-a437-f0ea9b3fee4c"
        "/proposals/4a54063f-30e1-4b98-aadb-5debff4d3b6e/execute",
        json={
            "case_revision": 2,
            "proposal_hash": "a" * 64,
            "approval_id": "8700cc79-a212-495f-811c-6d7d035b29b8",
        },
    )

    assert response.status_code == 401