BEGIN;

ALTER TABLE job_registry.jobs
ADD COLUMN dispatch_started_at TIMESTAMPTZ;

CREATE TABLE job_registry.recovery_events (
    recovery_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id UUID NOT NULL REFERENCES job_registry.jobs(job_id),
    execution_id TEXT NOT NULL UNIQUE,
    attempt_count INTEGER NOT NULL,
    dispatch_started_at TIMESTAMPTZ,
    decision TEXT NOT NULL CHECK (
        decision IN (
            'requeued',
            'dispatch_outcome_unknown',
            'retry_limit_reached'
        )
    ),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE FUNCTION job_registry.mark_dispatch(
    p_job_id UUID,
    p_claim_token UUID,
    p_execution_id TEXT
)
RETURNS TABLE (
    job_id UUID,
    request_id UUID,
    job_type TEXT,
    scope TEXT,
    dispatch_permitted BOOLEAN,
    action_authorized BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    RETURN QUERY
    UPDATE job_registry.jobs AS j
    SET dispatch_started_at = clock_timestamp(),
        updated_at = clock_timestamp()
    WHERE j.job_id = p_job_id
      AND j.claim_token = p_claim_token
      AND j.execution_id = p_execution_id
      AND j.status = 'running'
      AND j.dispatch_started_at IS NULL
    RETURNING
        j.job_id,
        j.request_id,
        j.job_type,
        j.scope,
        TRUE,
        FALSE;

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Invalid, expired or repeated dispatch claim';
    END IF;
END;
$$;

CREATE FUNCTION job_registry.recover_job(
    p_job_id UUID,
    p_execution_id TEXT,
    p_confirmed_stopped BOOLEAN
)
RETURNS TABLE (
    job_id UUID,
    status TEXT,
    attempt_count INTEGER,
    recovery_outcome TEXT,
    action_authorized BOOLEAN
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_job job_registry.jobs%ROWTYPE;
    v_decision TEXT;
BEGIN
    IF p_confirmed_stopped IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'Stopped execution confirmation required';
    END IF;

    SELECT j.*
    INTO v_job
    FROM job_registry.jobs AS j
    WHERE j.job_id = p_job_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Unknown job';
    END IF;

    IF v_job.status <> 'running'
       OR v_job.execution_id IS DISTINCT FROM p_execution_id
    THEN
        RETURN QUERY SELECT
            v_job.job_id,
            v_job.status,
            v_job.attempt_count,
            'no_change'::TEXT,
            FALSE;
        RETURN;
    END IF;

    IF v_job.dispatch_started_at IS NOT NULL THEN
        v_decision := 'dispatch_outcome_unknown';

    ELSIF v_job.attempt_count >= 2 THEN
        v_decision := 'retry_limit_reached';

    ELSE
        v_decision := 'requeued';
    END IF;

    INSERT INTO job_registry.recovery_events (
        job_id,
        execution_id,
        attempt_count,
        dispatch_started_at,
        decision
    )
    VALUES (
        v_job.job_id,
        v_job.execution_id,
        v_job.attempt_count,
        v_job.dispatch_started_at,
        v_decision
    );

    IF v_decision = 'requeued' THEN

        UPDATE job_registry.jobs AS j
        SET status = 'queued',
            claim_token = NULL,
            execution_id = NULL,
            started_at = NULL,
            dispatch_started_at = NULL,
            finished_at = NULL,
            result_code = NULL,
            result_item_count = NULL,
            updated_at = clock_timestamp()
        WHERE j.job_id = p_job_id;

    ELSE

        UPDATE job_registry.jobs AS j
        SET status = 'manual_review',
            claim_token = NULL,
            result_code = v_decision,
            finished_at = clock_timestamp(),
            updated_at = clock_timestamp()
        WHERE j.job_id = p_job_id;

    END IF;

    RETURN QUERY
    SELECT
        j.job_id,
        j.status,
        j.attempt_count,
        v_decision,
        FALSE
    FROM job_registry.jobs AS j
    WHERE j.job_id = p_job_id;
END;
$$;

CREATE FUNCTION job_registry.guard_execution()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NEW.execution_id IS NOT NULL
       AND NEW.execution_id IS DISTINCT FROM OLD.execution_id
       AND EXISTS (
           SELECT 1
           FROM job_registry.recovery_events AS r
           WHERE r.execution_id = NEW.execution_id
       )
    THEN
        RAISE EXCEPTION 'Recovered execution cannot claim another job';
    END IF;

    IF OLD.status = 'running'
       AND NEW.status IN ('succeeded', 'failed')
       AND OLD.dispatch_started_at IS NULL
    THEN
        RAISE EXCEPTION 'Dispatch checkpoint required';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER guard_job_execution
BEFORE UPDATE OF execution_id, status
ON job_registry.jobs
FOR EACH ROW
EXECUTE FUNCTION job_registry.guard_execution();

REVOKE ALL ON FUNCTION
job_registry.mark_dispatch(UUID, UUID, TEXT)
FROM PUBLIC;

REVOKE ALL ON FUNCTION
job_registry.recover_job(UUID, TEXT, BOOLEAN)
FROM PUBLIC;

REVOKE ALL ON FUNCTION
job_registry.guard_execution()
FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
job_registry.mark_dispatch(UUID, UUID, TEXT)
TO secops_job_dispatch;

GRANT USAGE ON SCHEMA job_registry
TO secops_job_recover;

GRANT EXECUTE ON FUNCTION
job_registry.recover_job(UUID, TEXT, BOOLEAN)
TO secops_job_recover;

COMMIT;