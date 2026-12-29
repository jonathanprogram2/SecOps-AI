import pytest

from app import rag_context
from app.knowledge_corpus import CORPUS, content_hash


@pytest.fixture
def mock_graph_knowledge(monkeypatch):
    item = next(
        item for item in CORPUS
        if item["source_id"] == "KB-PHISH-001"
    )

    def fake_search(query, limit=3):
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
                "content_hash": content_hash(
                    item["content"]
                ),
                "similarity": 0.82,
            }],
        }

    monkeypatch.setattr(
        rag_context,
        "search_knowledge",
        fake_search,
    )