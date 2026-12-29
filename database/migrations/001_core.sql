BEGIN;

CREATE SCHEMA secops;

-- Migration history
CREATE TABLE secops.schema_migrations (
    version INTEGER PRIMARY KEY,
    description TEXT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Canonical security alerts
CREATE TABLE secops.alerts (
    alert_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    schema_version TEXT NOT NULL,
    source_system TEXT NOT NULL,
    source_event_id TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    event_type TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    severity_hint TEXT NOT NULL CHECK (
        severity_hint IN (
            'low', 'medium', 'high', 'critical', 'unknown'
        )
    ),
    sanitized_summary TEXT NOT NULL,
    correlation_id UUID NOT NULL,
    input_fingerprint TEXT NOT NULL CHECK (
        input_fingerprint ~ '^[0-9a-f]{64}$'
    ),

    CONSTRAINT unique_source_event
        UNIQUE (source_system, source_event_id)
);

-- Security incident cases
CREATE TABLE secops.cases (
    case_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    status TEXT NOT NULL CHECK (
        status IN (
            'RECEIVED',
            'TRIAGED',
            'INVESTIGATING',
            'REVIEW_REQUIRED',
            'APPROVED',
            'SIMULATED',
            'CLOSED',
            'NEEDS_EVIDENCE',
            'DENIED',
            'FAILED',
            'REVISED'
        )
    ),

    priority TEXT NOT NULL CHECK (
        priority IN ('low', 'medium', 'high', 'critical')
    ),

    priority_rule_version TEXT NOT NULL,

    revision INTEGER NOT NULL DEFAULT 1
        CHECK (revision >= 1),

    correlation_key TEXT NOT NULL UNIQUE,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Alert-to-case relationships
CREATE TABLE secops.case_alerts (
    case_id UUID NOT NULL
        REFERENCES secops.cases(case_id),

    alert_id UUID NOT NULL
        REFERENCES secops.alerts(alert_id),

    linked_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    PRIMARY KEY (case_id, alert_id),
    UNIQUE (alert_id)
);

-- Investigation evidence
CREATE TABLE secops.evidence (
    evidence_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    case_id UUID NOT NULL
        REFERENCES secops.cases(case_id),

    alert_id UUID,

    source_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    source_version TEXT,
    observed_at TIMESTAMPTZ,

    sanitized_payload JSONB NOT NULL DEFAULT '{}'
        CHECK (jsonb_typeof(sanitized_payload) = 'object'),

    freshness_status TEXT NOT NULL CHECK (
        freshness_status IN ('fresh', 'stale', 'unknown')
    ),

    provider_status TEXT NOT NULL CHECK (
        provider_status IN (
            'available',
            'not_found',
            'unavailable',
            'error',
            'blocked',
            'rate_limited'
        )
    ),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    FOREIGN KEY (case_id, alert_id)
        REFERENCES secops.case_alerts(case_id, alert_id)
);

-- Operational audit history
CREATE TABLE secops.audit_events (
    audit_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    correlation_id UUID NOT NULL,

    case_id UUID
        REFERENCES secops.cases(case_id),

    component TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor_id_or_service TEXT NOT NULL,
    before_state TEXT,
    after_state TEXT,
    reason TEXT,

    details JSONB NOT NULL DEFAULT '{}'
        CHECK (jsonb_typeof(details) = 'object'),

    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Query performance indexes
CREATE INDEX idx_alerts_correlation
    ON secops.alerts(correlation_id);

CREATE INDEX idx_cases_status_priority
    ON secops.cases(status, priority);

CREATE INDEX idx_evidence_case
    ON secops.evidence(case_id);

CREATE INDEX idx_audit_case_time
    ON secops.audit_events(case_id, occurred_at);

CREATE INDEX idx_audit_correlation
    ON secops.audit_events(correlation_id);

-- Register this migration
INSERT INTO secops.schema_migrations (version, description)
VALUES (1, 'Core incident management schema');

COMMIT;