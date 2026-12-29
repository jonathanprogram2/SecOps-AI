BEGIN;

CREATE TABLE IF NOT EXISTS secops.proposals (
    proposal_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    case_id UUID NOT NULL
        REFERENCES secops.cases(case_id),

    case_revision INTEGER NOT NULL
        CHECK (case_revision >= 1),

    analysis_id UUID NOT NULL
        REFERENCES secops.analyses(analysis_id),

    action_type TEXT NOT NULL
        CHECK (action_type = 'mock_ticket'),

    mock_target_id TEXT NOT NULL,
    parameters JSONB NOT NULL,

    evidence_snapshot_hash TEXT NOT NULL,
    catalog_version TEXT NOT NULL,
    catalog_hash TEXT NOT NULL,
    runbook_refs JSONB NOT NULL,

    rationale TEXT NOT NULL,
    proposal_hash TEXT NOT NULL UNIQUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (jsonb_typeof(parameters) = 'object'),
    CHECK (jsonb_typeof(runbook_refs) = 'array')
);

CREATE INDEX IF NOT EXISTS idx_proposals_case
ON secops.proposals(case_id, created_at);

GRANT SELECT, INSERT ON secops.proposals TO secops_app;

INSERT INTO secops.schema_migrations (version, description)
VALUES (3, 'Governed response proposals')
ON CONFLICT (version) DO NOTHING;

COMMIT;