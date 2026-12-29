import pytest

from app.case_investigation import CaseConflict
from app.runbook_retrieval import load_catalog, select_guidance


def test_catalog_loads():
    catalog, catalog_hash = load_catalog()

    assert len(catalog.runbooks) == 5
    assert len(catalog_hash) == 64


def test_authentication_runbook():
    catalog, _ = load_catalog()

    result = select_guidance(
        catalog, "auth_failure_burst", "advisory"
    )

    assert result["retrieval_status"] == "matched"
    assert result["runbook_refs"][0]["source_id"] == "RB-AUTH-001"


def test_insufficient_evidence_blocks_action_candidates():
    catalog, _ = load_catalog()

    result = select_guidance(
        catalog, "phishing_report", "insufficient_evidence"
    )

    passage = result["runbook_refs"][0]

    assert passage["passage_id"] == "collect"
    assert passage["allowed_mock_action_types"] == []


def test_benign_activity():
    catalog, _ = load_catalog()

    result = select_guidance(
        catalog, "auth_success", "advisory"
    )

    assert result["runbook_refs"][0]["allowed_mock_action_types"] == []


def test_unknown_event():
    catalog, _ = load_catalog()

    result = select_guidance(
        catalog, "unknown_event", "advisory"
    )

    assert result["retrieval_status"] == "no_match"
    assert result["runbook_refs"] == []


def test_invalid_analysis_status():
    catalog, _ = load_catalog()

    with pytest.raises(CaseConflict):
        select_guidance(
            catalog, "auth_failure_burst", "approved"
        )