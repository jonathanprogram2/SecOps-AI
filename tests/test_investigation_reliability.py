import json

import pytest

from app import investigation
from app.runbook_retrieval import load_catalog, select_guidance


class FakeConnection:

    status = 200

    def __init__(self, payload=None, unavailable=False):
        self.payload = payload
        self.unavailable = unavailable

    def request(self, *args, **kwargs):
        if self.unavailable:
            raise TimeoutError("Mock timeout")

    def getresponse(self):
        return self

    def read(self, size):
        return json.dumps(self.payload).encode()

    def close(self):
        pass


def sample_evidence():
    return [
        investigation.EvidenceItem(
            evidence_id="E-001",
            text="Synthetic authentication anomaly observed.",
        )
    ]


@pytest.mark.parametrize(
    "payload",
    [
        {
            "done": False,
            "message": {"content": "{}"},
        },
        {
            "done": True,
            "done_reason": "length",
            "message": {"content": "{}"},
        },
        {
            "done": True,
            "message": {
                "content": "{}",
                "tool_calls": [
                    {"function": {"name": "unexpected"}}
                ],
            },
        },
    ],
)
def test_invalid_provider_response(monkeypatch, payload):

    monkeypatch.setattr(
        investigation,
        "HTTPConnection",
        lambda *args, **kwargs: FakeConnection(payload),
    )

    with pytest.raises(investigation.InvalidInvestigation):
        investigation.investigate(sample_evidence())


def test_model_unavailable(monkeypatch):

    monkeypatch.setattr(
        investigation,
        "HTTPConnection",
        lambda *args, **kwargs: FakeConnection(
            unavailable=True
        ),
    )

    with pytest.raises(investigation.InvestigationUnavailable):
        investigation.investigate(sample_evidence())


def test_valid_advisory_runbook_candidate(monkeypatch):

    output = {
        "status": "advisory",
        "summary": "Synthetic authentication anomaly observed.",
        "findings": [
            {
                "description": "Authentication anomaly reported.",
                "evidence_refs": ["E-001"],
            }
        ],
        "possible_explanations": [],
        "uncertainty": "Cause requires analyst review.",
        "recommended_steps": ["review_evidence"],
    }

    payload = {
        "done": True,
        "message": {
            "content": json.dumps(output)
        },
    }

    monkeypatch.setattr(
        investigation,
        "HTTPConnection",
        lambda *args, **kwargs: FakeConnection(payload),
    )

    result = investigation.investigate(sample_evidence())

    catalog, _ = load_catalog()

    guidance = select_guidance(
        catalog,
        "auth_failure_burst",
        result.status,
    )

    assert result.status == "advisory"

    assert guidance["runbook_refs"][0][
        "allowed_mock_action_types"
    ] == ["mock_ticket"]