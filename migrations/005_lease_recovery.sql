CREATE OR REPLACE FUNCTION asm_claim_jobs(
    p_worker_id text,
    p_limit integer,
    p_lease interval DEFAULT interval '5 minutes'
)
RETURNS SETOF jobs
LANGUAGE plpgsql
AS $$
DECLARE
    stale_job record;
BEGIN
    IF p_worker_id IS NULL OR btrim(p_worker_id) = '' THEN
        RAISE EXCEPTION 'worker id must not be empty';
    END IF;

    IF p_limit IS NULL OR p_limit <= 0 THEN
        RAISE EXCEPTION 'claim limit must be positive';
    END IF;

    IF p_lease IS NULL OR p_lease <= interval '0 seconds' THEN
        RAISE EXCEPTION 'lease duration must be positive';
    END IF;

    FOR stale_job IN
        SELECT j.id, j.state, j.attempts, j.max_attempts
          FROM jobs j
         WHERE j.state IN ('leased', 'running')
           AND j.lease_expires_at <= now()
         ORDER BY j.lease_expires_at
         FOR UPDATE SKIP LOCKED
         LIMIT 100
    LOOP
        UPDATE job_attempts
           SET outcome = 'failed',
               finished_at = now(),
               error_class = 'lease_expired',
               metrics = metrics || '{"lease_recovered":true}'::jsonb
         WHERE job_id = stale_job.id
           AND outcome = 'running';

        IF stale_job.attempts >= stale_job.max_attempts THEN
            UPDATE jobs
               SET state = 'dead', last_error = 'worker lease expired'
             WHERE id = stale_job.id;
        ELSIF stale_job.state = 'leased' THEN
            UPDATE jobs
               SET state = 'queued', not_before = now(),
                   last_error = 'worker lease expired before execution'
             WHERE id = stale_job.id;
        ELSE
            UPDATE jobs
               SET state = 'retry_wait', not_before = now(),
                   last_error = 'worker lease expired during execution'
             WHERE id = stale_job.id;
        END IF;
    END LOOP;

    RETURN QUERY
    WITH candidates AS (
        SELECT j.id
          FROM jobs j
          JOIN programs p ON p.id = j.program_id
         WHERE j.state IN ('queued', 'retry_wait')
           AND j.not_before <= now()
           AND j.attempts < j.max_attempts
           AND p.enabled
         ORDER BY j.priority DESC, j.not_before, j.created_at
         FOR UPDATE OF j SKIP LOCKED
         LIMIT p_limit
    )
    UPDATE jobs j
       SET state = 'leased',
           lease_owner = p_worker_id,
           lease_expires_at = now() + p_lease,
           attempts = j.attempts + 1
      FROM candidates c
     WHERE j.id = c.id
    RETURNING j.*;
END;
$$;

CREATE OR REPLACE FUNCTION asm_api_claim_alert(p_worker_id text)
RETURNS SETOF public.alert_outbox
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_worker_id IS NULL OR btrim(p_worker_id) = '' THEN
        RAISE EXCEPTION 'worker id must not be empty';
    END IF;

    UPDATE public.alert_outbox
       SET state = 'dead', lease_owner = NULL, lease_expires_at = NULL,
           last_error = 'alert delivery lease expired at retry limit'
     WHERE state = 'delivering'
       AND lease_expires_at <= now()
       AND attempts >= max_attempts;

    RETURN QUERY
    WITH candidate AS (
        SELECT id
          FROM public.alert_outbox
         WHERE (
                 (state IN ('queued', 'retry_wait') AND not_before <= now())
                 OR
                 (state = 'delivering' AND lease_expires_at <= now())
               )
           AND attempts < max_attempts
         ORDER BY not_before, created_at
         FOR UPDATE SKIP LOCKED
         LIMIT 1
    )
    UPDATE public.alert_outbox a
       SET state = 'delivering', attempts = attempts + 1,
           lease_owner = p_worker_id,
           lease_expires_at = now() + interval '2 minutes'
      FROM candidate c
     WHERE a.id = c.id
    RETURNING a.*;
END;
$$;

DROP FUNCTION asm_api_finish_alert(uuid, boolean, text);

CREATE FUNCTION asm_api_finish_alert(
    p_alert_id uuid,
    p_worker_id text,
    p_delivered boolean,
    p_error text
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_alert public.alert_outbox%ROWTYPE;
BEGIN
    IF p_worker_id IS NULL OR btrim(p_worker_id) = '' THEN
        RETURN false;
    END IF;

    SELECT * INTO v_alert
      FROM public.alert_outbox
     WHERE id = p_alert_id
       AND state = 'delivering'
       AND lease_owner = p_worker_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    IF p_delivered THEN
        UPDATE public.alert_outbox
           SET state = 'delivered', delivered_at = now(), lease_owner = NULL,
               lease_expires_at = NULL, last_error = NULL
         WHERE id = p_alert_id;
        UPDATE public.change_events
           SET state = 'alerted'
         WHERE id = v_alert.change_event_id AND state = 'alert_pending';
    ELSE
        UPDATE public.alert_outbox
           SET state = CASE
                 WHEN attempts >= max_attempts THEN 'dead'::public.asm_alert_state
                 ELSE 'retry_wait'::public.asm_alert_state
               END,
               last_error = left(COALESCE(p_error, 'delivery failed'), 1000),
               not_before = now() + make_interval(mins => LEAST(240, (2 ^ attempts)::integer)),
               lease_owner = NULL, lease_expires_at = NULL
         WHERE id = p_alert_id;
    END IF;
    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION asm_api_claim_alert(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_finish_alert(uuid, text, boolean, text) FROM PUBLIC;
