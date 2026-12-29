import json
import math
import re
from hashlib import sha256

from pydantic import BaseModel, ConfigDict, Field

from app.knowledge import search_knowledge, EMBEDDING_MODEL
from app.knowledge_corpus import (
    CATALOG_VERSION,
    SOURCE_VERSION,
    CORPUS,
    content_hash,
)


class RagContextError(RuntimeError):
    pass


class GuidanceItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recommendation: str = Field(
        min_length=1,
        max_length=500,
    )

    knowledge_refs: list[str] = Field(
        min_length=1,
        max_length=3,
    )


def build_rag_context(query: str) -> dict:
    if (
        not isinstance(query, str)
        or not query.strip()
        or len(query) > 2000
    ):
        raise RagContextError("Invalid retrieval query")

    try:
        result = search_knowledge(query, limit=3)
    except Exception as exc:
        raise RagContextError(
            "Knowledge retrieval failed"
        ) from exc

    if (
        not isinstance(result, dict)
        or result.get("read_only") is not True
        or result.get("advisory_only") is not True
        or result.get("action_authorized") is not False
        or result.get("catalog_version") != CATALOG_VERSION
        or result.get("embedding_model") != EMBEDDING_MODEL
    ):
        raise RagContextError(
            "Invalid retrieval metadata"
        )

    digest = result.get("embedding_digest")

    if not isinstance(digest, str) or not re.fullmatch(
        r"(?:sha256:)?[a-f0-9]{64}",
        digest,
    ):
        raise RagContextError("Invalid model digest")

    matches = result.get("matches")

    if not isinstance(matches, list) or not 1 <= len(matches) <= 3:
        raise RagContextError("Invalid retrieval results")

    trusted = {
        (item["source_id"], item["passage_id"]): item
        for item in CORPUS
    }

    passages = []
    seen = set()

    for match in matches:
        if not isinstance(match, dict):
            raise RagContextError("Invalid knowledge passage")

        source_id = match.get("source_id")
        passage_id = match.get("passage_id")

        if not isinstance(source_id, str) or not isinstance(passage_id, str):
            raise RagContextError("Invalid knowledge identifier")

        key = (source_id, passage_id)
        original = trusted.get(key)

        if (
            original is None
            or match.get("source_version") != SOURCE_VERSION
            or match.get("title") != original["title"]
            or match.get("content") != original["content"]
            or match.get("content_hash") != content_hash(
                original["content"]
            )
        ):
            raise RagContextError(
                "Untrusted knowledge passage"
            )

        citation_id = (
            f"{source_id}:{SOURCE_VERSION}:{passage_id}"
        )

        if citation_id in seen:
            raise RagContextError(
                "Duplicate knowledge citation"
            )

        seen.add(citation_id)

        similarity = match.get("similarity")

        if (
            type(similarity) not in (int, float)
            or not math.isfinite(similarity)
            or not -1 <= similarity <= 1
        ):
            raise RagContextError(
                "Invalid similarity score"
            )

        passages.append({
            "knowledge_id": citation_id,
            "source_id": source_id,
            "source_version": SOURCE_VERSION,
            "passage_id": passage_id,
            "title": original["title"],
            "content": original["content"],
            "content_hash": match["content_hash"],
            "similarity": similarity,
        })

    context = {
        "catalog_version": CATALOG_VERSION,
        "embedding_model": EMBEDDING_MODEL,
        "embedding_digest": digest,
        "passages": passages,
        "read_only": True,
        "advisory_only": True,
        "action_authorized": False,
    }

    canonical = json.dumps(
        context,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )

    context["knowledge_context_hash"] = sha256(
        canonical.encode("utf-8")
    ).hexdigest()

    return context


def validate_guidance(
    guidance: list[GuidanceItem],
    context: dict,
) -> None:

    if len(guidance) > 3:
        raise RagContextError(
            "Guidance limit exceeded"
        )

    allowed = {
        passage["knowledge_id"]
        for passage in context["passages"]
    }

    for item in guidance:
        refs = item.knowledge_refs

        if len(refs) != len(set(refs)):
            raise RagContextError(
                "Duplicate guidance citations"
            )

        if not set(refs).issubset(allowed):
            raise RagContextError(
                "Unknown knowledge citation"
            )