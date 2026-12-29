import json

import pytest

from app import agent_graph, mcp_server

from app.mcp_client import (
    MCPContextError,
    retrieve_via_mcp,
)

pytestmark = pytest.mark.usefixtures(
    "mock_graph_knowledge"
)


EVIDENCE = [{
    "evidence_id": "E-001",
    "provider_status": "available",
    "freshness_status": "unknown",
    "sanitized_payload": {
        "summary": "Synthetic phishing report",
    },
}]


@pytest.fixture
def snapshot(monkeypatch):
    monkeypatch.setenv(
        "SECOPS_MCP_SNAPSHOT",
        json.dumps(EVIDENCE),
    )


def test_list_evidence(snapshot):
    result = mcp_server.list_evidence()

    assert result["evidence_ids"] == ["E-001"]
    assert result["read_only"] is True


def test_unknown_reference_rejected(snapshot):
    with pytest.raises(ValueError):
        mcp_server.get_evidence_bundle(["UNKNOWN-ID"])


def test_duplicate_reference_rejected(snapshot):
    with pytest.raises(ValueError):
        mcp_server.get_evidence_bundle(
            ["E-001", "E-001"]
        )


def test_real_mcp_stdio_roundtrip():
    result = retrieve_via_mcp(EVIDENCE)

    assert result == EVIDENCE


def test_mcp_failure_stops_investigation(monkeypatch):
    def unavailable(evidence):
        raise MCPContextError("Synthetic MCP failure")

    def unexpected_model_call(*args):
        pytest.fail("Model must not run after MCP failure")

    monkeypatch.setattr(
        agent_graph, "retrieve_via_mcp", unavailable
    )

    monkeypatch.setattr(
        agent_graph, "call_model", unexpected_model_call
    )

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["status"] == "manual_review"
    assert result["reason"] == "mcp_context_unavailable"
    assert result["model_calls"] == 0


def test_agent_receives_real_mcp_context(monkeypatch):
    def model(schema, prompt, payload):
        assert payload["evidence"] == EVIDENCE

        return schema.model_validate({
            "status": "insufficient_evidence",
            "summary": "Additional confirmation is needed",
            "findings": [],
            "uncertainties": [
                "Freshness remains unknown"
            ],
        })

    monkeypatch.setattr(agent_graph, "call_model", model)

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["mcp_tools"] == [
        "list_evidence",
        "get_evidence_bundle",
    ]

    assert result["status"] == "manual_review"
    assert result["model_calls"] == 1
    assert "retrieve_mcp_context" in result["trace"]