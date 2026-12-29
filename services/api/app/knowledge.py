import json
import math
import re
import urllib.request

from psycopg.rows import dict_row

from app.db import connect_db
from app.knowledge_corpus import (
    CATALOG_VERSION,
    SOURCE_VERSION,
    CORPUS,
    content_hash,
)


OLLAMA_URL = "http://host.docker.internal:11434"
EMBEDDING_MODEL = "nomic-embed-text:latest"
EMBEDDING_DIMENSIONS = 768
MAX_RESPONSE_BYTES = 512_000


class KnowledgeError(RuntimeError):
    pass


def request_json(path: str, payload=None):
    body = (
        json.dumps(payload).encode("utf-8")
        if payload is not None
        else None
    )

    request = urllib.request.Request(
        OLLAMA_URL + path,
        data=body,
        headers={"Content-Type": "application/json"},
    )

    with urllib.request.urlopen(
        request,
        timeout=90,
    ) as response:
        raw = response.read(MAX_RESPONSE_BYTES + 1)

    if len(raw) > MAX_RESPONSE_BYTES:
        raise KnowledgeError("Embedding response exceeds limit")

    result = json.loads(raw)

    if not isinstance(result, dict):
        raise KnowledgeError("Invalid Ollama response")

    return result


def model_digest() -> str:
    result = request_json("/api/tags")

    for model in result.get("models", []):
        if model.get("name") == EMBEDDING_MODEL:
            digest = model.get("digest", "")

            if re.fullmatch(
                r"(?:sha256:)?[a-f0-9]{64}",
                digest,
            ):
                return digest

    raise KnowledgeError("Embedding model digest unavailable")


def vector_text(vector: list) -> str:
    if not isinstance(vector, list):
        raise KnowledgeError("Invalid embedding")

    if len(vector) != EMBEDDING_DIMENSIONS:
        raise KnowledgeError("Invalid embedding dimensions")

    if any(
        type(value) not in (int, float)
        or not math.isfinite(value)
        for value in vector
    ):
        raise KnowledgeError("Non-finite embedding value")

    if not any(vector):
        raise KnowledgeError("Zero embedding vector")

    return json.dumps(
        vector,
        separators=(",", ":"),
        allow_nan=False,
    )


def embed_texts(texts: list[str], purpose: str):
    if purpose not in ("search_document", "search_query"):
        raise KnowledgeError("Unsupported embedding purpose")

    if not 1 <= len(texts) <= 12:
        raise KnowledgeError("Invalid embedding batch size")

    if any(
        not isinstance(text, str)
        or not text.strip()
        or len(text) > 2000
        for text in texts
    ):
        raise KnowledgeError("Invalid embedding input")

    digest = model_digest()

    result = request_json(
        "/api/embed",
        {
            "model": EMBEDDING_MODEL,
            "input": [
                f"{purpose}: {text}"
                for text in texts
            ],
            "truncate": False,
            "keep_alive": "0s",
        },
    )

    embeddings = result.get("embeddings", [])

    if len(embeddings) != len(texts):
        raise KnowledgeError("Embedding count mismatch")

    if model_digest() != digest:
        raise KnowledgeError("Embedding model changed")

    return digest, [
        vector_text(vector)
        for vector in embeddings
    ]


def search_knowledge(query: str, limit: int = 3):
    if type(limit) is not int or not 1 <= limit <= 4:
        raise KnowledgeError("Invalid retrieval limit")

    digest, vectors = embed_texts(
        [query],
        "search_query",
    )

    vector = vectors[0]

    with connect_db() as conn:
        with conn.cursor(row_factory=dict_row) as cur:
            cur.execute(
                "SET TRANSACTION ISOLATION LEVEL "
                "REPEATABLE READ, READ ONLY"
            )

            cur.execute(
                """
                SELECT COUNT(*) AS count
                FROM secops.knowledge_passages
                WHERE catalog_version = %s
                  AND source_version = %s
                  AND embedding_model = %s
                  AND embedding_digest = %s
                """,
                (
                    CATALOG_VERSION,
                    SOURCE_VERSION,
                    EMBEDDING_MODEL,
                    digest,
                ),
            )

            if cur.fetchone()["count"] != len(CORPUS):
                raise KnowledgeError(
                    "Knowledge catalog is incomplete or outdated"
                )

            cur.execute(
                """
                SELECT
                    source_id,
                    source_version,
                    passage_id,
                    title,
                    content,
                    content_hash,
                    1 - (
                        embedding OPERATOR(public.<=>)
                        %s::public.vector(768)
                    ) AS similarity
                FROM secops.knowledge_passages
                WHERE catalog_version = %s
                  AND source_version = %s
                  AND embedding_model = %s
                  AND embedding_digest = %s
                ORDER BY
                    similarity DESC,
                    source_id,
                    passage_id
                LIMIT %s
                """,
                (
                    vector,
                    CATALOG_VERSION,
                    SOURCE_VERSION,
                    EMBEDDING_MODEL,
                    digest,
                    limit,
                ),
            )

            rows = cur.fetchall()

    trusted = {
        (item["source_id"], item["passage_id"]): item
        for item in CORPUS
    }

    for row in rows:
        original = trusted.get(
            (row["source_id"], row["passage_id"])
        )

        if (
            original is None
            or row["title"] != original["title"]
            or row["content"] != original["content"]
            or row["content_hash"] != content_hash(
                original["content"]
            )
        ):
            raise KnowledgeError(
                "Knowledge integrity validation failed"
            )

        row["similarity"] = round(
            float(row["similarity"]),
            4,
        )

    return {
        "catalog_version": CATALOG_VERSION,
        "embedding_model": EMBEDDING_MODEL,
        "embedding_digest": digest,
        "matches": rows,
        "read_only": True,
        "advisory_only": True,
        "action_authorized": False,
    }