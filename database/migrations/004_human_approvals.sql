BEGIN;

CREATE UNIQUE INDEX IF NOT EXISTS idx_proposals_review_binding
ON secops.proposals (
    proposal_id,
    case_id,
    case_revision,
    proposal_hash
);

CREATE TABLE IF NOT EXISTS secops.approvals (
    approval_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    proposal_id UUID NOT NULL UNIQUE,
    case_id UUID NOT NULL,
    case_revision INTEGER NOT NULL,
    proposal_hash TEXT NOT NULL,

    reviewer_id TEXT NOT NULL,

    decision TEXT NOT NULL
        CHECK (decision IN ('approve', 'deny', 'revise')),

    reason TEXT NOT NULL
        CHECK (length(btrim(reason)) BETWEEN 1 AND 500),

    decided_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,

    FOREIGN KEY (
        proposal_id,
        case_id,
        case_revision,
        proposal_hash
    )
    REFERENCES secops.proposals (
        proposal_id,
        case_id,
        case_revision,
        proposal_hash
    ),

    CHECK (
        (decision = 'approve'
            AND expires_at IS NOT NULL
            AND expires_at > decided_at)
        OR
        (decision <> 'approve'
            AND expires_at IS NULL)
    )
);

GRANT SELECT, INSERT ON secops.approvals TO secops_app;

INSERT INTO secops.schema_migrations (version, description)
VALUES (4, 'Authenticated human review records')
ON CONFLICT (version) DO NOTHING;

COMMIT;