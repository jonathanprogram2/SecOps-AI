BEGIN;

CREATE SCHEMA job_registry;

REVOKE ALL ON SCHEMA job_registry FROM PUBLIC;

CREATE TABLE job_registry.jobs (
    job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    request_id UUID NOT NULL UNIQUE,

    idempotency_key TEXT NOT NULL UNIQUE,

    schema_version TEXT NOT NULL
        CHECK (schema_version = '1.0'),

    job_type TEXT NOT NULL
        CHECK (job_type = 'telemetry_lab_intake'),

    scope TEXT NOT NULL
        CHECK (scope = 'synthetic_lab'),

    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN (
            'queued',
            'running',
            'succeeded',
            'failed',
            'manual_review'
        )),

    attempt_count INTEGER NOT NULL DEFAULT 0
        CHECK (attempt_count >= 0),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CHECK (
        idempotency_key =
        'lab-telemetry:' || request_id::TEXT
    )
);

CREATE INDEX jobs_dispatch_idx
ON job_registry.jobs (status, created_at);

CREATE FUNCTION job_registry.submit_job(
    p_request_id UUID,
    p_idempotency_key TEXT,
    p_schema_version TEXT,
    p_job_type TEXT,
    p_scope TEXT
)
RETURNS TABLE (
    job_id UUID,
    request_id UUID,
    idempotency_key TEXT,
    schema_version TEXT,
    job_type TEXT,
    scope TEXT,
    status TEXT,
    attempt_count INTEGER,
    created_at TIMESTAMPTZ,
    action_authorized BOOLEAN
)
LANGUAGE SQL
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    INSERT INTO job_registry.jobs AS j (
        request_id,
        idempotency_key,
        schema_version,
        job_type,
        scope
    )
    VALUES (
        p_request_id,
        p_idempotency_key,
        p_schema_version,
        p_job_type,
        p_scope
    )
    ON CONFLICT ON CONSTRAINT jobs_request_id_key
    DO UPDATE SET
        request_id = EXCLUDED.request_id
    RETURNING
        j.job_id,
        j.request_id,
        j.idempotency_key,
        j.schema_version,
        j.job_type,
        j.scope,
        j.status,
        j.attempt_count,
        j.created_at,
        FALSE;
$$;

REVOKE ALL ON FUNCTION job_registry.submit_job(
    UUID, TEXT, TEXT, TEXT, TEXT
) FROM PUBLIC;

GRANT USAGE ON SCHEMA job_registry
TO secops_job_submit;

GRANT EXECUTE ON FUNCTION job_registry.submit_job(
    UUID, TEXT, TEXT, TEXT, TEXT
) TO secops_job_submit;

COMMIT;