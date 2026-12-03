CREATE TYPE asm_triage_state AS ENUM (
    'unreviewed',
    'watching',
    'investigating',
    'ready_to_report',
    'reported',
    'dismissed'
);

CREATE TYPE asm_scan_plan_state AS ENUM (
    'ready',
    'executed',
    'blocked',
    'expired'
);

CREATE TABLE operator_annotations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    subject_type text NOT NULL,
    subject_id uuid NOT NULL,
    triage_state asm_triage_state NOT NULL DEFAULT 'unreviewed',
    note text NOT NULL DEFAULT '',
    tags text[] NOT NULL DEFAULT '{}'::text[],
    version integer NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (subject_type, subject_id),
    CONSTRAINT operator_annotations_subject_type CHECK (
        subject_type IN ('program', 'asset', 'web_asset', 'event', 'finding', 'job')
    ),
    CONSTRAINT operator_annotations_version_positive CHECK (version > 0),
    CONSTRAINT operator_annotations_note_length CHECK (length(note) <= 10000),
    CONSTRAINT operator_annotations_tags_count CHECK (cardinality(tags) <= 25)
);

CREATE TABLE operator_actions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor text NOT NULL,
    action text NOT NULL,
    subject_type text NOT NULL,
    subject_id uuid,
    reason text NOT NULL,
    outcome text NOT NULL DEFAULT 'succeeded',
    details jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT operator_actions_actor_nonempty CHECK (btrim(actor) <> ''),
    CONSTRAINT operator_actions_action_nonempty CHECK (btrim(action) <> ''),
    CONSTRAINT operator_actions_subject_nonempty CHECK (btrim(subject_type) <> ''),
    CONSTRAINT operator_actions_reason_nonempty CHECK (btrim(reason) <> ''),
    CONSTRAINT operator_actions_outcome CHECK (outcome IN ('accepted', 'succeeded', 'failed')),
    CONSTRAINT operator_actions_details_object CHECK (jsonb_typeof(details) = 'object')
);

CREATE TABLE scan_plans (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL REFERENCES programs(id) ON DELETE RESTRICT,
    revision_id uuid NOT NULL,
    stage asm_job_stage NOT NULL,
    subject_type asm_subject_type NOT NULL,
    subject_id uuid NOT NULL,
    estimated_units integer NOT NULL,
    reason text NOT NULL,
    requested_by text NOT NULL,
    policy_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
    state asm_scan_plan_state NOT NULL DEFAULT 'ready',
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '10 minutes'),
    executed_job_id uuid REFERENCES jobs(id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    executed_at timestamptz,
    CONSTRAINT scan_plans_revision_fk FOREIGN KEY (program_id, revision_id)
        REFERENCES program_revisions(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT scan_plans_estimated_units_nonnegative CHECK (estimated_units >= 0),
    CONSTRAINT scan_plans_reason_nonempty CHECK (btrim(reason) <> ''),
    CONSTRAINT scan_plans_requested_by_nonempty CHECK (btrim(requested_by) <> ''),
    CONSTRAINT scan_plans_policy_object CHECK (jsonb_typeof(policy_summary) = 'object')
);

ALTER TABLE jobs
    ADD COLUMN cancel_requested_at timestamptz,
    ADD COLUMN cancel_reason text;

CREATE INDEX operator_actions_created_idx ON operator_actions(created_at DESC);
CREATE INDEX operator_annotations_state_idx
    ON operator_annotations(triage_state, updated_at DESC);
CREATE INDEX scan_plans_ready_idx
    ON scan_plans(expires_at) WHERE state = 'ready';
CREATE INDEX jobs_cancel_requested_idx
    ON jobs(cancel_requested_at) WHERE cancel_requested_at IS NOT NULL;

CREATE TRIGGER operator_annotations_set_updated_at
BEFORE UPDATE ON operator_annotations
FOR EACH ROW EXECUTE FUNCTION asm_set_updated_at();

CREATE FUNCTION asm_api_record_action(
    p_actor text,
    p_action text,
    p_subject_type text,
    p_subject_id uuid,
    p_reason text,
    p_outcome text DEFAULT 'succeeded',
    p_details jsonb DEFAULT '{}'::jsonb
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_id uuid;
BEGIN
    INSERT INTO public.operator_actions (
        actor, action, subject_type, subject_id, reason, outcome, details
    ) VALUES (
        left(COALESCE(NULLIF(btrim(p_actor), ''), 'api'), 200),
        left(p_action, 200),
        left(p_subject_type, 100),
        p_subject_id,
        left(p_reason, 1000),
        p_outcome,
        COALESCE(p_details, '{}'::jsonb)
    ) RETURNING id INTO v_id;
    RETURN v_id;
END;
$$;

CREATE FUNCTION asm_api_put_annotation(
    p_actor text,
    p_subject_type text,
    p_subject_id uuid,
    p_triage_state asm_triage_state,
    p_note text,
    p_tags text[],
    p_expected_version integer,
    p_reason text
)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_version integer;
BEGIN
    IF p_expected_version IS NULL THEN
        INSERT INTO public.operator_annotations (
            subject_type, subject_id, triage_state, note, tags
        ) VALUES (
            p_subject_type, p_subject_id, p_triage_state,
            left(COALESCE(p_note, ''), 10000),
            COALESCE(p_tags, '{}'::text[])
        )
        ON CONFLICT (subject_type, subject_id) DO NOTHING
        RETURNING version INTO v_version;
    ELSE
        UPDATE public.operator_annotations
           SET triage_state = p_triage_state,
               note = left(COALESCE(p_note, ''), 10000),
               tags = COALESCE(p_tags, '{}'::text[]),
               version = version + 1
         WHERE subject_type = p_subject_type
           AND subject_id = p_subject_id
           AND version = p_expected_version
        RETURNING version INTO v_version;
    END IF;

    IF v_version IS NULL THEN
        RETURN NULL;
    END IF;

    PERFORM public.asm_api_record_action(
        p_actor, 'annotation.updated', p_subject_type, p_subject_id,
        p_reason, 'succeeded',
        jsonb_build_object('triage_state', p_triage_state, 'version', v_version)
    );
    RETURN v_version;
END;
$$;

CREATE FUNCTION asm_api_update_finding(
    p_actor text,
    p_finding_id uuid,
    p_status asm_finding_status,
    p_reason text
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_old asm_finding_status;
BEGIN
    SELECT status INTO v_old FROM public.findings WHERE id = p_finding_id FOR UPDATE;
    IF v_old IS NULL THEN
        RETURN false;
    END IF;
    IF p_status <> v_old AND NOT (
        (v_old = 'candidate' AND p_status IN ('validating', 'rejected')) OR
        (v_old = 'validating' AND p_status IN ('verified', 'rejected')) OR
        (v_old = 'verified' AND p_status IN ('validating', 'stale', 'resolved')) OR
        (v_old = 'rejected' AND p_status = 'validating') OR
        (v_old = 'stale' AND p_status IN ('validating', 'resolved')) OR
        (v_old = 'resolved' AND p_status = 'validating')
    ) THEN
        RAISE EXCEPTION 'invalid finding transition: % -> %', v_old, p_status;
    END IF;
    UPDATE public.findings SET status = p_status WHERE id = p_finding_id;
    PERFORM public.asm_api_record_action(
        p_actor, 'finding.status_changed', 'finding', p_finding_id,
        p_reason, 'succeeded', jsonb_build_object('from', v_old, 'to', p_status)
    );
    RETURN true;
END;
$$;

CREATE FUNCTION asm_api_create_scan_plan(
    p_actor text,
    p_slug text,
    p_stage asm_job_stage,
    p_subject_type asm_subject_type,
    p_subject_id uuid,
    p_reason text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_program public.programs%ROWTYPE;
    v_config jsonb;
    v_estimate integer;
    v_limit integer;
    v_used integer;
    v_plan_id uuid;
BEGIN
    SELECT p.* INTO v_program
      FROM public.programs p
      JOIN public.program_revisions r ON r.id = p.current_revision_id
     WHERE p.slug = p_slug AND p.enabled AND r.state = 'published';
    IF NOT FOUND THEN
        RETURN NULL;
    END IF;
    SELECT r.config INTO v_config
      FROM public.program_revisions r
     WHERE r.id = v_program.current_revision_id;

    IF p_stage = 'passive_discovery' THEN
        IF p_subject_type <> 'program' OR p_subject_id <> v_program.id THEN
            RAISE EXCEPTION 'passive discovery requires the selected program';
        END IF;
        v_estimate := GREATEST(1, jsonb_array_length(v_config #> '{scope,domains}')) * 18;
    ELSIF p_stage IN ('crawl', 'screenshot', 'nuclei_scan') THEN
        IF p_subject_type <> 'web_asset' OR NOT EXISTS (
            SELECT 1 FROM public.web_assets w
             WHERE w.id = p_subject_id AND w.program_id = v_program.id AND w.active
        ) THEN
            RAISE EXCEPTION 'stage requires an active web asset in the selected program';
        END IF;
        IF p_stage = 'crawl' AND NOT COALESCE((v_config #>> '{features,crawling}')::boolean, false) THEN
            RAISE EXCEPTION 'crawling is disabled by program policy';
        END IF;
        IF p_stage = 'screenshot' AND NOT COALESCE((v_config #>> '{features,screenshots}')::boolean, false) THEN
            RAISE EXCEPTION 'screenshots are disabled by program policy';
        END IF;
        IF p_stage = 'nuclei_scan' AND NOT COALESCE((v_config #>> '{features,nuclei}')::boolean, false) THEN
            RAISE EXCEPTION 'nuclei is disabled by program policy';
        END IF;
        v_estimate := CASE p_stage
            WHEN 'crawl' THEN COALESCE((v_config #>> '{limits,max_urls_per_origin}')::integer, 250)
            WHEN 'screenshot' THEN 5
            ELSE COALESCE((v_config #>> '{limits,nuclei_request_units_per_origin}')::integer, 300)
        END;
    ELSIF p_stage = 'validate_finding' THEN
        IF p_subject_type <> 'finding' OR NOT EXISTS (
            SELECT 1 FROM public.findings f
             WHERE f.id = p_subject_id AND f.program_id = v_program.id
        ) THEN
            RAISE EXCEPTION 'validation requires a finding in the selected program';
        END IF;
        IF NOT COALESCE((v_config #>> '{features,nuclei}')::boolean, false) THEN
            RAISE EXCEPTION 'nuclei is disabled by program policy';
        END IF;
        v_estimate := COALESCE(
            (v_config #>> '{limits,nuclei_request_units_per_origin}')::integer, 300
        );
    ELSE
        RAISE EXCEPTION 'stage is not available for manual execution';
    END IF;

    v_limit := COALESCE((v_config #>> '{limits,daily_request_budget}')::integer, 10000);
    SELECT COALESCE(b.used_units, 0) INTO v_used
      FROM (SELECT 1) AS seed
      LEFT JOIN public.request_budget_daily b
        ON b.program_id = v_program.id
       AND b.budget_date = (now() AT TIME ZONE 'UTC')::date;
    IF v_estimate > GREATEST(0, v_limit - v_used) THEN
        RAISE EXCEPTION 'estimated request units exceed the remaining daily budget';
    END IF;

    INSERT INTO public.scan_plans (
        program_id, revision_id, stage, subject_type, subject_id,
        estimated_units, reason, requested_by, policy_summary
    ) VALUES (
        v_program.id, v_program.current_revision_id, p_stage, p_subject_type,
        p_subject_id, v_estimate, left(p_reason, 1000), left(p_actor, 200),
        jsonb_build_object(
            'scope_checked', true,
            'revision_id', v_program.current_revision_id,
            'daily_budget', v_limit,
            'used_today', v_used,
            'remaining_before_plan', GREATEST(0, v_limit - v_used),
            'remaining_after_plan', GREATEST(0, v_limit - v_used - v_estimate)
        )
    ) RETURNING id INTO v_plan_id;

    PERFORM public.asm_api_record_action(
        p_actor, 'scan.previewed', p_subject_type::text, p_subject_id,
        p_reason, 'accepted', jsonb_build_object('plan_id', v_plan_id, 'stage', p_stage)
    );
    RETURN v_plan_id;
END;
$$;

CREATE FUNCTION asm_api_execute_scan_plan(p_actor text, p_plan_id uuid)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_plan public.scan_plans%ROWTYPE;
    v_job_id uuid;
    v_config_sha text;
BEGIN
    SELECT * INTO v_plan FROM public.scan_plans WHERE id = p_plan_id FOR UPDATE;
    IF NOT FOUND OR v_plan.state <> 'ready' THEN
        RETURN NULL;
    END IF;
    IF v_plan.expires_at <= now() THEN
        UPDATE public.scan_plans SET state = 'expired' WHERE id = p_plan_id;
        RETURN NULL;
    END IF;
    SELECT r.config_sha256 INTO v_config_sha
      FROM public.programs p
      JOIN public.program_revisions r ON r.id = p.current_revision_id
     WHERE p.id = v_plan.program_id AND p.enabled
       AND p.current_revision_id = v_plan.revision_id;
    IF v_config_sha IS NULL THEN
        UPDATE public.scan_plans SET state = 'blocked' WHERE id = p_plan_id;
        RETURN NULL;
    END IF;

    INSERT INTO public.jobs (
        program_id, revision_id, stage, subject_type, subject_id, reason,
        priority, dedupe_key, payload
    ) VALUES (
        v_plan.program_id, v_plan.revision_id, v_plan.stage,
        v_plan.subject_type, v_plan.subject_id, 'operator_scan_plan', 250,
        encode(digest(v_plan.id::text || ':' || clock_timestamp()::text, 'sha256'), 'hex'),
        jsonb_build_object(
            'manual', true,
            'requested_by', left(p_actor, 200),
            'config_sha256', v_config_sha,
            'scan_plan_id', v_plan.id
        )
    ) RETURNING id INTO v_job_id;

    UPDATE public.scan_plans
       SET state = 'executed', executed_job_id = v_job_id, executed_at = now()
     WHERE id = p_plan_id;
    PERFORM public.asm_api_record_action(
        p_actor, 'scan.executed', v_plan.subject_type::text, v_plan.subject_id,
        v_plan.reason, 'accepted',
        jsonb_build_object('plan_id', v_plan.id, 'job_id', v_job_id, 'stage', v_plan.stage)
    );
    RETURN v_job_id;
END;
$$;

CREATE FUNCTION asm_api_cancel_job(
    p_actor text,
    p_job_id uuid,
    p_reason text
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_changed boolean := false;
BEGIN
    UPDATE public.jobs
       SET state = 'cancelled', last_error = left('operator cancellation: ' || p_reason, 2000)
     WHERE id = p_job_id AND state IN ('queued', 'retry_wait', 'leased')
    RETURNING true INTO v_changed;
    IF NOT v_changed THEN
        UPDATE public.jobs
           SET cancel_requested_at = now(), cancel_reason = left(p_reason, 1000)
         WHERE id = p_job_id AND state = 'running' AND cancel_requested_at IS NULL
        RETURNING true INTO v_changed;
    END IF;
    IF v_changed THEN
        PERFORM public.asm_api_record_action(
            p_actor, 'job.cancelled', 'job', p_job_id, p_reason, 'accepted', '{}'::jsonb
        );
    END IF;
    RETURN COALESCE(v_changed, false);
END;
$$;

CREATE FUNCTION asm_api_retry_job(
    p_actor text,
    p_job_id uuid,
    p_reason text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_old public.jobs%ROWTYPE;
    v_revision_id uuid;
    v_config_sha text;
    v_new_id uuid;
BEGIN
    SELECT * INTO v_old FROM public.jobs WHERE id = p_job_id;
    IF NOT FOUND OR v_old.state NOT IN (
        'failed', 'dead', 'cancelled', 'blocked_policy', 'noop'
    ) THEN
        RETURN NULL;
    END IF;
    SELECT p.current_revision_id, r.config_sha256 INTO v_revision_id, v_config_sha
      FROM public.programs p
      JOIN public.program_revisions r ON r.id = p.current_revision_id
     WHERE p.id = v_old.program_id AND p.enabled;
    IF v_revision_id IS NULL THEN
        RETURN NULL;
    END IF;
    INSERT INTO public.jobs (
        program_id, revision_id, stage, subject_type, subject_id, reason,
        priority, dedupe_key, payload
    ) VALUES (
        v_old.program_id, v_revision_id, v_old.stage, v_old.subject_type,
        v_old.subject_id, 'operator_retry', GREATEST(v_old.priority, 200),
        encode(digest(p_job_id::text || ':retry:' || clock_timestamp()::text, 'sha256'), 'hex'),
        v_old.payload || jsonb_build_object(
            'manual', true, 'retry_of', p_job_id,
            'requested_by', left(p_actor, 200), 'config_sha256', v_config_sha
        )
    ) RETURNING id INTO v_new_id;
    PERFORM public.asm_api_record_action(
        p_actor, 'job.retried', 'job', p_job_id, p_reason, 'accepted',
        jsonb_build_object('new_job_id', v_new_id)
    );
    RETURN v_new_id;
END;
$$;

CREATE FUNCTION asm_api_pause_program(p_actor text, p_slug text, p_reason text)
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
    IF v_program_id IS NULL THEN RETURN false; END IF;
    UPDATE public.jobs
       SET state = 'cancelled', last_error = 'program paused through authenticated API'
     WHERE program_id = v_program_id AND state IN ('queued', 'retry_wait');
    PERFORM public.asm_api_record_action(
        p_actor, 'program.paused', 'program', v_program_id, p_reason, 'succeeded', '{}'::jsonb
    );
    RETURN true;
END;
$$;

CREATE FUNCTION asm_api_resume_program(p_actor text, p_slug text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_program_id uuid;
BEGIN
    UPDATE public.programs p
       SET enabled = true, paused_reason = NULL
      FROM public.program_revisions r
     WHERE p.slug = p_slug AND r.id = p.current_revision_id
       AND r.state = 'published'
       AND COALESCE((r.config->>'enabled')::boolean, false)
     RETURNING p.id INTO v_program_id;
    IF v_program_id IS NULL THEN RETURN false; END IF;
    PERFORM public.asm_api_record_action(
        p_actor, 'program.resumed', 'program', v_program_id,
        'resumed through authenticated API', 'succeeded', '{}'::jsonb
    );
    RETURN true;
END;
$$;

REVOKE ALL ON FUNCTION asm_api_record_action(text, text, text, uuid, text, text, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_put_annotation(text, text, uuid, asm_triage_state, text, text[], integer, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_update_finding(text, uuid, asm_finding_status, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_create_scan_plan(text, text, asm_job_stage, asm_subject_type, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_execute_scan_plan(text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_cancel_job(text, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_retry_job(text, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_pause_program(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION asm_api_resume_program(text, text) FROM PUBLIC;
