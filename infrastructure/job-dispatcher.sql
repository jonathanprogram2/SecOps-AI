BEGIN;

ALTER TABLE job_registry.jobs
    ADD COLUMN claim_token UUID UNIQUE,
    ADD COLUMN execution_id TEXT UNIQUE,
    ADD COLUMN started_at TIMESTAMPTZ,
    ADD COLUMN finished_at TIMESTAMPTZ,
    ADD COLUMN result_code TEXT,
    ADD COLUMN result_item_count INTEGER;

CREATE FUNCTION job_registry.claim_next_job(
    p_execution_id TEXT
)
RETURNS TABLE (
    claimed BOOLEAN,
    job_id UUID,
    request_id UUID,
    job_type TEXT,
    scope TEXT,
    claim_token UUID,
    execution_id TEXT,
    status TEXT,
    attempt_count INTEGER,
    action_authorized BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF p_execution_id IS NULL
        OR p_execution_id !~ '^[0-9]{1,30}$'
    THEN
        RAISE EXCEPTION 'Invalid execution identifier';
    END IF;

    RETURN QUERY
    WITH next_job AS (
        SELECT j.job_id
        FROM job_registry.jobs AS j
        WHERE j.status = 'queued'
          AND NOT EXISTS (
              SELECT 1
              FROM job_registry.jobs AS existing
              WHERE existing.execution_id = p_execution_id
          )
        ORDER BY j.created_at, j.job_id
        LIMIT 1
        FOR UPDATE SKIP LOCKED
    ),
    claimed_job AS (
        UPDATE job_registry.jobs AS j
        SET status = 'running',
            attempt_count = j.attempt_count + 1,
            claim_token = gen_random_uuid(),
            execution_id = p_execution_id,
            started_at = clock_timestamp(),
            updated_at = clock_timestamp()
        FROM next_job AS n
        WHERE j.job_id = n.job_id
        RETURNING
            j.job_id,
            j.request_id,
            j.job_type,
            j.scope,
            j.claim_token,
            j.execution_id,
            j.status,
            j.attempt_count
    )
    SELECT
        TRUE,
        c.job_id,
        c.request_id,
        c.job_type,
        c.scope,
        c.claim_token,
        c.execution_id,
        c.status,
        c.attempt_count,
        FALSE
    FROM claimed_job AS c

    UNION ALL

    SELECT
        FALSE,
        NULL::UUID,
        NULL::UUID,
        NULL::TEXT,
        NULL::TEXT,
        NULL::UUID,
        p_execution_id,
        'no_job_available'::TEXT,
        0,
        FALSE
    WHERE NOT EXISTS (
        SELECT 1 FROM claimed_job
    );
END;
$$;

CREATE FUNCTION job_registry.finish_job(
    p_job_id UUID,
    p_claim_token UUID,
    p_execution_id TEXT,
    p_status TEXT,
    p_result_code TEXT,
    p_item_count INTEGER
)
RETURNS TABLE (
    job_id UUID,
    status TEXT,
    attempt_count INTEGER,
    result_code TEXT,
    result_item_count INTEGER,
    finished_at TIMESTAMPTZ,
    action_authorized BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF p_item_count IS NULL
        OR p_item_count NOT BETWEEN 0 AND 100
        OR NOT COALESCE(
            (
                p_status = 'succeeded'
                AND p_result_code = 'telemetry_processed'
                AND p_item_count = 2
            )
            OR (
                p_status = 'failed'
                AND p_result_code = 'subworkflow_error'
            )
            OR (
                p_status = 'manual_review'
                AND p_result_code = 'unexpected_result'
            ),
            FALSE
        )
    THEN
        RAISE EXCEPTION 'Invalid job result';
    END IF;

    RETURN QUERY
    UPDATE job_registry.jobs AS j
    SET status = p_status,
        result_code = p_result_code,
        result_item_count = p_item_count,
        finished_at = clock_timestamp(),
        updated_at = clock_timestamp()
    WHERE j.job_id = p_job_id
      AND j.claim_token = p_claim_token
      AND j.execution_id = p_execution_id
      AND j.status = 'running'
    RETURNING
        j.job_id,
        j.status,
        j.attempt_count,
        j.result_code,
        j.result_item_count,
        j.finished_at,
        FALSE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Job claim mismatch or already finalized';
    END IF;
END;
$$;

REVOKE ALL ON FUNCTION
job_registry.claim_next_job(TEXT)
FROM PUBLIC;

REVOKE ALL ON FUNCTION
job_registry.finish_job(UUID, UUID, TEXT, TEXT, TEXT, INTEGER)
FROM PUBLIC;

GRANT USAGE ON SCHEMA job_registry
TO secops_job_dispatch;

GRANT EXECUTE ON FUNCTION
job_registry.claim_next_job(TEXT)
TO secops_job_dispatch;

GRANT EXECUTE ON FUNCTION
job_registry.finish_job(UUID, UUID, TEXT, TEXT, TEXT, INTEGER)
TO secops_job_dispatch;

COMMIT;