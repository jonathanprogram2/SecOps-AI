BEGIN;

CREATE UNIQUE INDEX IF NOT EXISTS idx_approvals_execution_binding
ON secops.approvals (
    approval_id,
    proposal_id,
    case_id,
    case_revision,
    proposal_hash,
    decision
);

CREATE TABLE IF NOT EXISTS secops.simulated_actions (
    action_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    proposal_id UUID NOT NULL UNIQUE,
    approval_id UUID NOT NULL UNIQUE,

    case_id UUID NOT NULL,
    case_revision INTEGER NOT NULL,
    proposal_hash TEXT NOT NULL,

    approval_decision TEXT NOT NULL
        CHECK (approval_decision = 'approve'),

    idempotency_key TEXT NOT NULL UNIQUE,

    action_type TEXT NOT NULL
        CHECK (action_type = 'mock_ticket'),

    mock_target_id TEXT NOT NULL,
    parameters JSONB NOT NULL,

    result_reference TEXT NOT NULL UNIQUE,

    status TEXT NOT NULL
        CHECK (status = 'simulated'),

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CHECK (mock_target_id = 'lab-case:' || case_id::text),
    CHECK (jsonb_typeof(parameters) = 'object'),

    FOREIGN KEY (
        approval_id,
        proposal_id,
        case_id,
        case_revision,
        proposal_hash,
        approval_decision
    )
    REFERENCES secops.approvals (
        approval_id,
        proposal_id,
        case_id,
        case_revision,
        proposal_hash,
        decision
    )
);

GRANT SELECT, INSERT ON secops.simulated_actions TO secops_app;

INSERT INTO secops.schema_migrations (version, description)
VALUES (5, 'Governed mock response execution')
ON CONFLICT (version) DO NOTHING;

COMMIT;