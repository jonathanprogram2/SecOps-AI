from psycopg import sql

from app.knowledge import (
    EMBEDDING_MODEL,
    embed_texts,
)

from app.knowledge_corpus import (
    CATALOG_VERSION,
    SOURCE_VERSION,
    CORPUS,
    content_hash,
)


def main():
    digest, vectors = embed_texts(
        [item["content"] for item in CORPUS],
        "search_document",
    )

    statements = ["BEGIN;"]

    for item, vector in zip(
        CORPUS,
        vectors,
        strict=True,
    ):
        values = (
            CATALOG_VERSION,
            item["source_id"],
            SOURCE_VERSION,
            item["passage_id"],
            item["title"],
            item["content"],
            content_hash(item["content"]),
            EMBEDDING_MODEL,
            digest,
            vector,
        )

        statement = sql.SQL(
            """
            INSERT INTO secops.knowledge_passages (
                catalog_version,
                source_id,
                source_version,
                passage_id,
                title,
                content,
                content_hash,
                embedding_model,
                embedding_digest,
                embedding
            )
            VALUES (
                {}, {}, {}, {}, {}, {},
                {}, {}, {},
                {}::public.vector(768)
            )
            ON CONFLICT DO NOTHING;
            """
        ).format(
            *(sql.Literal(value) for value in values)
        )

        statements.append(statement.as_string())

    statements.append("COMMIT;")

    print("\n".join(statements))


if __name__ == "__main__":
    main()