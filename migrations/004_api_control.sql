CREATE FUNCTION asm_api_pause_program(p_slug text, p_reason text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_program_id uuid;
BEGIN
    UPDATE public.programs
       SET enabled = false,
           paused_reason = 'manual:' || left(COALESCE(NULLIF(btrim(p_reason), ''), 'api_request'), 993)
     WHERE slug = p_slug
     RETURNING id INTO v_program_id;

    IF v_program_id IS NULL THEN
        RETURN false;
    END IF;

    UPDATE public.jobs
       SET state = 'cancelled', last_error = 'program paused through authenticated API'
     WHERE program_id = v_program_id
       AND state IN ('queued', 'retry_wait');
    RETURN true;
END;
$$;

CREATE FUNCTION asm_api_resume_program(p_slug text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_updated boolean;
BEGIN
    UPDATE public.programs p
       SET enabled = true, paused_reason = NULL
      FROM public.program_revisions r
     WHERE p.slug = p_slug
       AND r.id = p.current_revision_id
       AND r.state = 'published'
       AND COALESCE((r.config->>'enabled')::boolean, false)
     RETURNING true INTO v_updated;
    RETURN COALESCE(v_updated, false);
END;
$$;

CREATE FUNCTION asm_api_enqueue_scan(p_slug text, p_requested_by text)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_program public.programs%ROWTYPE;
    v_job_id uuid;
    v_nonce text := clock_timestamp()::text || ':' || gen_random_uuid()::text;
BEGIN
    SELECT * INTO v_program
      FROM public.programs
     WHERE slug = p_slug AND enabled
     FOR UPDATE;
    IF NOT FOUND OR v_program.current_revision_id IS NULL THEN
        RETURN NULL;
    END IF;

    INSERT INTO public.jobs (
        program_id, revision_id, stage, subject_type, subject_id, reason,
        priority, dedupe_key, payload
    ) VALUES (
        v_program.id,
        v_program.current_revision_id,
        'passive_discovery',
        'program',
        v_program.id,
        'authenticated_api_request',
        200,
        encode(digest(v_program.id::text || ':api:' || v_nonce, 'sha256'), 'hex'),
        jsonb_build_object('manual', true, 'requested_by', left(p_requested_by, 200))
    )
    RETURNING id INTO v_job_id;
    RETURN v_job_id;
END;
$$;

CREATE FUNCTION asm_api_claim_alert(p_worker_id text)
RETURNS SETOF public.alert_outbox
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF p_worker_id IS NULL OR btrim(p_worker_id) = '' THEN
        RAISE EXCEPTION 'worker id must not be empty';
    END IF;
    RETURN QUERY
    WITH candidate AS (
        SELECT id
          FROM public.alert_outbox
         WHERE state IN ('queued', 'retry_wait')
           AND not_before <= now()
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

CREATE FUNCTION asm_api_finish_alert(p_alert_id uuid, p_delivered boolean, p_error text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_alert public.alert_outbox%ROWTYPE;
BEGIN
    SELECT * INTO v_alert
      FROM public.alert_outbox
     WHERE id = p_alert_id AND state = 'delivering'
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

REVOKE ALL ON FUNCTION asm_api_pause_program(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_resume_program(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_enqueue_scan(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_claim_alert(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_finish_alert(uuid, boolean, text) FROM PUBLIC;
