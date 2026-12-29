import json

import pytest

from app.investigation import (
    InvalidInvestigation,
    investigate,
    validate_analysis,
)


def valid_output():
    return {
        "status": "advisory",
        "summary": "Repeated authentication failures observed.",
        "findings": [
            {
                "description": "Multiple login failures reported.",
                "evidence_refs": ["E-001"],
            }
        ],
        "possible_explanations": [],
        "uncertainty": "The cause has not been established.",
        "recommended_steps": ["review_evidence"],
    }


def test_valid_investigation():
    result = validate_analysis(
        json.dumps(valid_output()), {"E-001"}
    )
    assert result.status == "advisory"


def test_unknown_evidence():
    output = valid_output()
    output["findings"][0]["evidence_refs"] = ["FAKE-ID"]

    with pytest.raises(InvalidInvestigation):
        validate_analysis(json.dumps(output), {"E-001"})


def test_invalid_json():
    with pytest.raises(InvalidInvestigation):
        validate_analysis("not valid JSON", {"E-001"})


def test_unauthorized_approval_field():
    output = valid_output()
    output["approved"] = True

    with pytest.raises(InvalidInvestigation):
        validate_analysis(json.dumps(output), {"E-001"})


def test_missing_evidence():
    result = investigate([])
    assert result.status == "insufficient_evidence"
    assert result.recommended_steps == ["collect_more_evidence"]


def test_advisory_without_findings():
    output = valid_output()
    output["findings"] = []

    with pytest.raises(InvalidInvestigation):
        validate_analysis(json.dumps(output), {"E-001"})