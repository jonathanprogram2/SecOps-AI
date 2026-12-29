import pytest

from app import rag_context as rag
from app.knowledge_corpus import CORPUS, content_hash


@pytest.fixture
def retrieval():
    item = CORPUS[0]

    return {
        "catalog_version": "1.0",
        "embedding_model": "nomic-embed-text:latest",
        "embedding_digest": "a" * 64,
        "read_only": True,
        "advisory_only": True,
        "action_authorized": False,
        "matches": [{
            **item,
            "source_version": "1.0",
            "content_hash": content_hash(item["content"]),
            "similarity": 0.82,
        }],
    }


@pytest.fixture
def mock_search(monkeypatch, retrieval):
    monkeypatch.setattr(
        rag,
        "search_knowledge",
        lambda query, limit: retrieval,
    )

    return retrieval


def test_valid_rag_context(mock_search):
    context = rag.build_rag_context(
        "Repeated authentication failures"
    )

    assert len(context["passages"]) == 1
    assert len(context["knowledge_context_hash"]) == 64
    assert context["read_only"] is True
    assert context["action_authorized"] is False


def test_stable_context_hash(mock_search):
    first = rag.build_rag_context("Authentication")
    second = rag.build_rag_context("Authentication")

    assert (
        first["knowledge_context_hash"]
        == second["knowledge_context_hash"]
    )


def test_rejects_modified_content(mock_search):
    mock_search["matches"][0]["content"] = "Modified text"

    with pytest.raises(rag.RagContextError):
        rag.build_rag_context("Authentication")


def test_rejects_authorized_action(mock_search):
    mock_search["action_authorized"] = True

    with pytest.raises(rag.RagContextError):
        rag.build_rag_context("Authentication")


def test_rejects_duplicate_passages(mock_search):
    mock_search["matches"].append(
        dict(mock_search["matches"][0])
    )

    with pytest.raises(rag.RagContextError):
        rag.build_rag_context("Authentication")


def test_valid_guidance_citation(mock_search):
    context = rag.build_rag_context("Authentication")

    guidance = rag.GuidanceItem(
        recommendation="Review authentication records.",
        knowledge_refs=[
            context["passages"][0]["knowledge_id"]
        ],
    )

    rag.validate_guidance([guidance], context)


def test_rejects_hallucinated_citation(mock_search):
    context = rag.build_rag_context("Authentication")

    guidance = rag.GuidanceItem(
        recommendation="Review authentication records.",
        knowledge_refs=["KB-UNKNOWN-999"],
    )

    with pytest.raises(rag.RagContextError):
        rag.validate_guidance([guidance], context)


def test_retrieval_failure(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("Unavailable")

    monkeypatch.setattr(rag, "search_knowledge", fail)

    with pytest.raises(rag.RagContextError):
        rag.build_rag_context("Authentication")