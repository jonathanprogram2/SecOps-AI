BEGIN;

CREATE TABLE IF NOT EXISTS secops.analyses (
    analysis_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    case_id UUID NOT NULL
        REFERENCES secops.cases(case_id),

    case_revision INTEGER NOT NULL
        CHECK (case_revision >= 1),

    correlation_id UUID NOT NULL,

    model_id TEXT NOT NULL,
    prompt_version TEXT NOT NULL,

    evidence_snapshot_hash TEXT NOT NULL,
    evidence_refs JSONB NOT NULL,

    validation_status TEXT NOT NULL CHECK (
        validation_status IN (
            'validated',
            'invalid_output',
            'model_unavailable'
        )
    ),

    result JSONB,

    latency_ms INTEGER NOT NULL
        CHECK (latency_ms >= 0),

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (jsonb_typeof(evidence_refs) = 'array'),

    CHECK (
        (validation_status = 'validated'
            AND result IS NOT NULL)
        OR
        (validation_status <> 'validated'
            AND result IS NULL)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_analyses_valid_snapshot
ON secops.analyses (
    case_id,
    case_revision,
    model_id,
    prompt_version,
    evidence_snapshot_hash
)
WHERE validation_status = 'validated';

CREATE INDEX IF NOT EXISTS idx_analyses_case
ON secops.analyses(case_id, created_at);

GRANT SELECT, INSERT ON secops.analyses TO secops_app;

INSERT INTO secops.schema_migrations (version, description)
VALUES (2, 'Structured AI investigation records')
ON CONFLICT (version) DO NOTHING;

COMMIT;