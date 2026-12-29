from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app import agent_graph, agent_routes

pytestmark = pytest.mark.usefixtures(
    "mock_graph_knowledge"
)


client = TestClient(app)

CASE_ID = "e2f50349-c463-4252-a437-f0ea9b3fee4c"

HEADERS = {
    "X-SecOps-Investigation-Key": "test-investigation"
}

EVIDENCE = [{
    "evidence_id": "E-001",
    "provider_status": "available",
    "freshness_status": "unknown",
    "sanitized_payload": {
        "summary": "Synthetic phishing report"
    },
}]


@pytest.fixture(autouse=True)
def credentials(monkeypatch):
    monkeypatch.setenv(
        "SECOPS_INVESTIGATION_API_KEY",
        "test-investigation",
    )

@pytest.fixture(autouse=True)
def mock_mcp_context(monkeypatch):
    monkeypatch.setattr(
        agent_graph,
        "retrieve_via_mcp",
        lambda evidence: evidence,
    )


def fake_model(schema, prompt, payload):
    knowledge_id = payload["knowledge"][0]["knowledge_id"]

    if schema is agent_graph.AnalystReport:
        return schema.model_validate({
            "status": "advisory",
            "summary": "Synthetic report requires review",
            "findings": [{
                "claim": "A phishing report was recorded",
                "evidence_refs": ["E-001"],
            }],
            "uncertainties": [
                "Malicious activity is not confirmed"
            ],
            "guidance": [{
                "recommendation": (
                    "Review sanitized email metadata."
                ),
                "knowledge_refs": [knowledge_id],
            }],
        })

    return schema.model_validate({
        "verdict": "supported",
        "note": "Finding and guidance are supported",
        "evidence_refs": ["E-001"],
        "knowledge_refs": [knowledge_id],
    })


def test_valid_specialist_pipeline(monkeypatch):
    monkeypatch.setattr(
        agent_graph, "call_model", fake_model
    )

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["status"] == "advisory_preview"
    assert result["model_calls"] == 2
    assert result["trace"] == [
        "prepare_evidence",
        "retrieve_mcp_context",
        "retrieve_rag_context",
        "investigator_agent",
        "evidence_reviewer_agent",
        "finalize",
    ]

    assert result["knowledge_status"] == "retrieved"
    assert result["retrieval_attempts"] == 1
    assert len(result["analysis"]["guidance"]) == 1


def test_empty_evidence():
    result = agent_graph.run_agentic_investigation([])

    assert result["status"] == "manual_review"
    assert result["model_calls"] == 0


def test_unavailable_evidence():
    evidence = [{
        "evidence_id": "E-001",
        "provider_status": "unavailable",
    }]

    result = agent_graph.run_agentic_investigation(evidence)

    assert result["status"] == "manual_review"
    assert result["model_calls"] == 0


def test_evidence_limit():
    result = agent_graph.run_agentic_investigation(
        EVIDENCE * 13
    )

    assert result["reason"] == "evidence_limit_exceeded"
    assert result["model_calls"] == 0


def test_fabricated_reference_rejected(monkeypatch):
    def fabricated(schema, prompt, payload):
        return schema.model_validate({
            "status": "advisory",
            "summary": "Unsupported finding",
            "findings": [{
                "claim": "A finding",
                "evidence_refs": ["FAKE-ID"],
            }],
            "uncertainties": [],
        })

    monkeypatch.setattr(
        agent_graph, "call_model", fabricated
    )

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["status"] == "manual_review"
    assert result["reason"] == "investigator_failed_validation"
    assert result["model_calls"] == 1


def test_reviewer_rejection(monkeypatch):
    def rejecting(schema, prompt, payload):
        if schema is agent_graph.AnalystReport:
            return fake_model(schema, prompt, payload)

        return schema.model_validate({
            "verdict": "unsupported",
            "note": "Insufficient supporting context",
            "evidence_refs": ["E-001"],
        })

    monkeypatch.setattr(
        agent_graph, "call_model", rejecting
    )

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["status"] == "manual_review"
    assert result["reason"] == "unsupported"


def test_model_failure(monkeypatch):
    def failure(*args):
        raise TimeoutError("Synthetic timeout")

    monkeypatch.setattr(
        agent_graph, "call_model", failure
    )

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["status"] == "manual_review"
    assert result["model_calls"] == 1


def test_missing_credentials():
    response = client.post(
        f"/v1/agentic/cases/{CASE_ID}/investigate",
        json={"case_revision": 2},
    )

    assert response.status_code == 401


def test_preview_never_authorizes_action(monkeypatch):
    monkeypatch.setattr(
        agent_routes,
        "load_snapshot",
        lambda case_id, revision: {
            "case_id": str(case_id),
            "case_revision": revision,
            "priority": "medium",
            "evidence": EVIDENCE,
        },
    )

    monkeypatch.setattr(
        agent_graph, "call_model", fake_model
    )

    response = client.post(
        f"/v1/agentic/cases/{CASE_ID}/investigate",
        headers=HEADERS,
        json={"case_revision": 2},
    )

    assert response.status_code == 200
    assert response.json()["persisted"] is False
    assert response.json()["requires_review"] is True
    assert response.json()["action_authorized"] is False


def test_stale_revision_rejected(monkeypatch):
    db = MagicMock()
    conn = db.__enter__.return_value
    cur = conn.cursor.return_value.__enter__.return_value

    cur.fetchone.return_value = {
        "revision": 3,
        "priority": "medium",
    }

    monkeypatch.setattr(
        agent_routes, "connect_db", lambda: db
    )

    response = client.post(
        f"/v1/agentic/cases/{CASE_ID}/investigate",
        headers=HEADERS,
        json={"case_revision": 2},
    )

    assert response.status_code == 409


def test_rag_failure_stops_investigation(monkeypatch):
    def unavailable(query):
        raise agent_graph.RagContextError(
            "Synthetic retrieval failure"
        )

    def unexpected(*args):
        pytest.fail("Model must not run after RAG failure")

    monkeypatch.setattr(
        agent_graph, "build_rag_context", unavailable
    )

    monkeypatch.setattr(
        agent_graph, "call_model", unexpected
    )

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["status"] == "manual_review"
    assert result["reason"] == "rag_context_unavailable"
    assert result["model_calls"] == 0
    assert result["retrieval_attempts"] == 1


def test_hallucinated_knowledge_reference(monkeypatch):
    def fabricated(schema, prompt, payload):
        data = fake_model(
            schema, prompt, payload
        ).model_dump()

        data["guidance"][0]["knowledge_refs"] = [
            "KB-FAKE-999"
        ]

        return schema.model_validate(data)

    monkeypatch.setattr(
        agent_graph, "call_model", fabricated
    )

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["status"] == "manual_review"
    assert result["reason"] == "investigator_failed_validation"


def test_reviewer_omits_knowledge_citation(monkeypatch):
    def incomplete(schema, prompt, payload):
        data = fake_model(
            schema, prompt, payload
        ).model_dump()

        if schema is agent_graph.ReviewerReport:
            data["knowledge_refs"] = []

        return schema.model_validate(data)

    monkeypatch.setattr(
        agent_graph, "call_model", incomplete
    )

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["status"] == "manual_review"
    assert result["reason"] == "reviewer_failed_validation"


def test_knowledge_cannot_replace_evidence(monkeypatch):
    def confused(schema, prompt, payload):
        data = fake_model(
            schema, prompt, payload
        ).model_dump()

        data["findings"][0]["evidence_refs"] = [
            payload["knowledge"][0]["knowledge_id"]
        ]

        return schema.model_validate(data)

    monkeypatch.setattr(
        agent_graph, "call_model", confused
    )

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["status"] == "manual_review"
    assert result["reason"] == "investigator_failed_validation"


def test_abstention_after_rag(monkeypatch):
    def abstain(schema, prompt, payload):
        assert schema is agent_graph.AnalystReport

        return schema.model_validate({
            "status": "insufficient_evidence",
            "summary": "Additional evidence required",
            "findings": [],
            "uncertainties": ["Unknown freshness"],
            "guidance": [],
        })

    monkeypatch.setattr(
        agent_graph, "call_model", abstain
    )

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["knowledge_status"] == "retrieved"
    assert result["status"] == "manual_review"
    assert result["model_calls"] == 1
    assert "evidence_reviewer_agent" not in result["trace"]


def test_missing_retrieval_query():
    evidence = [{
        "evidence_id": "E-001",
        "provider_status": "available",
        "sanitized_payload": {},
    }]

    result = agent_graph.run_agentic_investigation(evidence)

    assert result["reason"] == "knowledge_query_unavailable"
    assert result["model_calls"] == 0


def test_retrieval_query_is_bounded():
    evidence = [
        {
            "sanitized_payload": {
                "summary": str(i) + "x" * 400
            }
        }
        for i in range(12)
    ]

    query = agent_graph.build_knowledge_query(evidence)

    assert 0 < len(query) <= 1800


def test_unknown_reviewer_knowledge_reference(monkeypatch):
    def invalid(schema, prompt, payload):
        data = fake_model(
            schema, prompt, payload
        ).model_dump()

        if schema is agent_graph.ReviewerReport:
            data["knowledge_refs"] = ["UNKNOWN-KB"]

        return schema.model_validate(data)

    monkeypatch.setattr(
        agent_graph, "call_model", invalid
    )

    result = agent_graph.run_agentic_investigation(EVIDENCE)

    assert result["status"] == "manual_review"
    assert result["reason"] == "reviewer_failed_validation"