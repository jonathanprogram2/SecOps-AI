BEGIN;

CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public;

CREATE TABLE IF NOT EXISTS secops.knowledge_passages (
    catalog_version TEXT NOT NULL,
    source_id TEXT NOT NULL,
    source_version TEXT NOT NULL,
    passage_id TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    content_hash TEXT NOT NULL
        CHECK (content_hash ~ '^[0-9a-f]{64}$'),
    embedding_model TEXT NOT NULL,
    embedding_digest TEXT NOT NULL,
    embedding public.vector(768) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (
        catalog_version,
        source_id,
        source_version,
        passage_id,
        embedding_model,
        embedding_digest
    ),

    CHECK (char_length(content) BETWEEN 1 AND 2000)
);

REVOKE ALL PRIVILEGES
ON secops.knowledge_passages
FROM PUBLIC, secops_app;

GRANT SELECT
ON secops.knowledge_passages
TO secops_app;

GRANT USAGE ON SCHEMA public TO secops_app;

INSERT INTO secops.schema_migrations (
    version,
    description
)
VALUES (
    8,
    'Versioned semantic knowledge base'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;