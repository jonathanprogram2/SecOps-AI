BEGIN;

CREATE OR REPLACE VIEW secops.case_overview
WITH (security_invoker = true) AS
SELECT
    c.case_id,
    c.status AS case_status,
    c.priority,
    c.revision,
    c.created_at,
    c.updated_at,
    a.analysis_id,
    a.validation_status,
    a.result->>'status' AS analysis_status,
    p.proposal_id,
    p.proposal_hash,
    r.approval_id,
    r.decision AS review_decision,
    r.expires_at,
    COALESCE(
        r.decision = 'approve'
        AND r.expires_at > CURRENT_TIMESTAMP,
        false
    ) AS approval_unexpired,
    s.action_id,
    s.result_reference,
    CASE
        WHEN c.status <> 'TRIAGED'
            THEN c.status
        WHEN s.action_id IS NOT NULL
            THEN 'SIMULATED'
        WHEN r.decision = 'deny'
            THEN 'DENIED'
        WHEN r.decision = 'revise'
            THEN 'REVISED'
        WHEN r.decision = 'approve'
            AND r.expires_at > CURRENT_TIMESTAMP
            THEN 'APPROVED'
        WHEN r.decision = 'approve'
            THEN 'APPROVAL_EXPIRED'
        WHEN p.proposal_id IS NOT NULL
            THEN 'REVIEW_REQUIRED'
        WHEN a.validation_status IN (
            'invalid_output', 'model_unavailable'
        )
            THEN 'INVESTIGATION_FAILED'
        WHEN a.result->>'status' = 'insufficient_evidence'
            THEN 'NEEDS_EVIDENCE'
        WHEN a.validation_status = 'validated'
            THEN 'ADVISORY_AVAILABLE'
        ELSE c.status
    END AS lifecycle_state

FROM secops.cases c

LEFT JOIN LATERAL (
    SELECT
        aa.analysis_id,
        aa.validation_status,
        aa.result
    FROM secops.analyses aa
    WHERE aa.case_id = c.case_id
      AND aa.case_revision = c.revision
    ORDER BY aa.created_at DESC, aa.analysis_id DESC
    LIMIT 1
) a ON true

LEFT JOIN LATERAL (
    SELECT
        pp.proposal_id,
        pp.proposal_hash
    FROM secops.proposals pp
    WHERE pp.case_id = c.case_id
      AND pp.case_revision = c.revision
      AND pp.analysis_id = a.analysis_id
    ORDER BY pp.created_at DESC, pp.proposal_id DESC
    LIMIT 1
) p ON true

LEFT JOIN secops.approvals r
    ON r.proposal_id = p.proposal_id

LEFT JOIN secops.simulated_actions s
    ON s.proposal_id = p.proposal_id;

GRANT SELECT ON secops.case_overview TO secops_app;

INSERT INTO secops.schema_migrations (
    version, description
)
VALUES (
    6, 'Read-only incident lifecycle projection'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;