CREATE EXTENSION IF NOT EXISTS citext;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TYPE asm_revision_state AS ENUM (
    'draft',
    'published',
    'retired'
);

CREATE TYPE asm_scope_effect AS ENUM (
    'allow',
    'deny'
);

CREATE TYPE asm_scope_capability AS ENUM (
    'passive',
    'dns',
    'active_http',
    'crawl',
    'screenshot',
    'nuclei',
    'portscan'
);

CREATE TYPE asm_scope_subject_type AS ENUM (
    'domain',
    'hostname',
    'cidr',
    'url_prefix'
);

CREATE TYPE asm_run_status AS ENUM (
    'queued',
    'running',
    'succeeded',
    'partial',
    'failed',
    'cancelled'
);

CREATE TYPE asm_asset_kind AS ENUM (
    'hostname',
    'ip'
);

CREATE TYPE asm_asset_relation AS ENUM (
    'resolves_to',
    'cname_to',
    'discovered_from'
);

CREATE TYPE asm_scope_decision AS ENUM (
    'allow',
    'deny',
    'seed_only'
);

CREATE TYPE asm_severity AS ENUM (
    'unknown',
    'info',
    'low',
    'medium',
    'high',
    'critical'
);

CREATE TYPE asm_finding_status AS ENUM (
    'candidate',
    'validating',
    'verified',
    'rejected',
    'stale',
    'resolved'
);

CREATE TYPE asm_subject_type AS ENUM (
    'program',
    'asset',
    'web_asset',
    'endpoint',
    'finding'
);

CREATE TYPE asm_change_state AS ENUM (
    'new',
    'scored',
    'suppressed',
    'alert_pending',
    'alerted'
);

CREATE TYPE asm_job_stage AS ENUM (
    'passive_discovery',
    'dns_probe',
    'http_probe',
    'crawl',
    'screenshot',
    'nuclei_scan',
    'validate_finding',
    'score_change',
    'deliver_alert',
    'maintenance'
);

CREATE TYPE asm_job_state AS ENUM (
    'queued',
    'leased',
    'running',
    'retry_wait',
    'succeeded',
    'noop',
    'failed',
    'dead',
    'cancelled',
    'blocked_scope',
    'blocked_policy'
);

CREATE TYPE asm_attempt_outcome AS ENUM (
    'running',
    'succeeded',
    'failed',
    'cancelled'
);

CREATE TYPE asm_alert_state AS ENUM (
    'queued',
    'delivering',
    'retry_wait',
    'delivered',
    'dead',
    'cancelled'
);

CREATE TABLE evidence_objects (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    sha256 text NOT NULL UNIQUE,
    storage_backend text NOT NULL DEFAULT 'local',
    storage_key text NOT NULL UNIQUE,
    content_type text,
    content_encoding text,
    size_bytes bigint NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    CONSTRAINT evidence_sha256_format CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    CONSTRAINT evidence_storage_backend_nonempty CHECK (btrim(storage_backend) <> ''),
    CONSTRAINT evidence_storage_key_nonempty CHECK (btrim(storage_key) <> ''),
    CONSTRAINT evidence_size_nonnegative CHECK (size_bytes >= 0),
    CONSTRAINT evidence_metadata_object CHECK (jsonb_typeof(metadata) = 'object'),
    CONSTRAINT evidence_expiry_after_creation CHECK (
        expires_at IS NULL OR expires_at > created_at
    )
);

CREATE TABLE programs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    slug citext NOT NULL UNIQUE,
    name text NOT NULL,
    enabled boolean NOT NULL DEFAULT true,
    current_revision_id uuid,
    paused_reason text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT programs_slug_format CHECK (
        slug::text ~ '^[a-z0-9][a-z0-9_-]{0,62}$'
    ),
    CONSTRAINT programs_name_nonempty CHECK (btrim(name) <> ''),
    CONSTRAINT programs_pause_consistency CHECK (
        enabled OR paused_reason IS NOT NULL
    )
);

CREATE TABLE program_revisions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL REFERENCES programs(id) ON DELETE RESTRICT,
    revision integer NOT NULL,
    state asm_revision_state NOT NULL DEFAULT 'draft',
    config jsonb NOT NULL,
    config_sha256 text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    published_at timestamptz,
    retired_at timestamptz,
    UNIQUE (program_id, revision),
    UNIQUE (program_id, id),
    CONSTRAINT program_revision_positive CHECK (revision > 0),
    CONSTRAINT program_revision_config_object CHECK (jsonb_typeof(config) = 'object'),
    CONSTRAINT program_revision_sha256_format CHECK (
        config_sha256 ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT program_revision_lifecycle CHECK (
        (state = 'draft' AND published_at IS NULL AND retired_at IS NULL)
        OR
        (state = 'published' AND published_at IS NOT NULL AND retired_at IS NULL)
        OR
        (state = 'retired' AND published_at IS NOT NULL AND retired_at IS NOT NULL)
    ),
    CONSTRAINT program_revision_retirement_order CHECK (
        retired_at IS NULL OR retired_at >= published_at
    )
);

ALTER TABLE programs
    ADD CONSTRAINT programs_current_revision_fk
    FOREIGN KEY (id, current_revision_id)
    REFERENCES program_revisions(program_id, id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE scope_rules (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    revision_id uuid NOT NULL REFERENCES program_revisions(id) ON DELETE CASCADE,
    effect asm_scope_effect NOT NULL,
    capability asm_scope_capability NOT NULL,
    subject_type asm_scope_subject_type NOT NULL,
    pattern text NOT NULL,
    priority integer NOT NULL DEFAULT 100,
    enabled boolean NOT NULL DEFAULT true,
    notes text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (revision_id, effect, capability, subject_type, pattern),
    CONSTRAINT scope_rules_pattern_nonempty CHECK (btrim(pattern) <> '')
);

CREATE TABLE runs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    kind text NOT NULL,
    status asm_run_status NOT NULL DEFAULT 'queued',
    tool_name text,
    tool_version text,
    tool_arguments jsonb NOT NULL DEFAULT '[]'::jsonb,
    started_at timestamptz,
    finished_at timestamptz,
    raw_evidence_id uuid REFERENCES evidence_objects(id) ON DELETE SET NULL,
    stats jsonb NOT NULL DEFAULT '{}'::jsonb,
    error_summary text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (program_id, id),
    CONSTRAINT runs_revision_fk FOREIGN KEY (program_id, revision_id)
        REFERENCES program_revisions(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT runs_kind_nonempty CHECK (btrim(kind) <> ''),
    CONSTRAINT runs_tool_arguments_array CHECK (jsonb_typeof(tool_arguments) = 'array'),
    CONSTRAINT runs_stats_object CHECK (jsonb_typeof(stats) = 'object'),
    CONSTRAINT runs_time_order CHECK (
        finished_at IS NULL OR (started_at IS NOT NULL AND finished_at >= started_at)
    )
);

CREATE TABLE assets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL REFERENCES programs(id) ON DELETE RESTRICT,
    kind asm_asset_kind NOT NULL,
    canonical_key text NOT NULL,
    hostname citext,
    ip_address inet,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    last_checked timestamptz,
    active boolean NOT NULL DEFAULT true,
    missing_count integer NOT NULL DEFAULT 0,
    wildcard boolean NOT NULL DEFAULT false,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (program_id, kind, canonical_key),
    UNIQUE (program_id, id),
    CONSTRAINT assets_canonical_key_nonempty CHECK (btrim(canonical_key) <> ''),
    CONSTRAINT assets_typed_value CHECK (
        (kind = 'hostname' AND hostname IS NOT NULL AND ip_address IS NULL)
        OR
        (kind = 'ip' AND hostname IS NULL AND ip_address IS NOT NULL)
    ),
    CONSTRAINT assets_seen_order CHECK (last_seen >= first_seen),
    CONSTRAINT assets_checked_order CHECK (
        last_checked IS NULL OR last_checked >= first_seen
    ),
    CONSTRAINT assets_missing_count_nonnegative CHECK (missing_count >= 0),
    CONSTRAINT assets_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE TABLE asset_edges (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL,
    from_asset_id uuid NOT NULL,
    to_asset_id uuid NOT NULL,
    relation asm_asset_relation NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (program_id, from_asset_id, to_asset_id, relation),
    CONSTRAINT asset_edges_from_fk FOREIGN KEY (program_id, from_asset_id)
        REFERENCES assets(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT asset_edges_to_fk FOREIGN KEY (program_id, to_asset_id)
        REFERENCES assets(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT asset_edges_not_self CHECK (from_asset_id <> to_asset_id),
    CONSTRAINT asset_edges_seen_order CHECK (last_seen >= first_seen),
    CONSTRAINT asset_edges_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE TABLE discoveries (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL,
    run_id uuid NOT NULL,
    asset_id uuid,
    source text NOT NULL,
    raw_value text NOT NULL,
    normalized_value text NOT NULL,
    scope_decision asm_scope_decision NOT NULL,
    scope_rule_id uuid REFERENCES scope_rules(id) ON DELETE SET NULL,
    rejection_reason text,
    row_hash text NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT now(),
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (run_id, row_hash),
    CONSTRAINT discoveries_run_fk FOREIGN KEY (program_id, run_id)
        REFERENCES runs(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT discoveries_asset_fk FOREIGN KEY (program_id, asset_id)
        REFERENCES assets(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT discoveries_source_nonempty CHECK (btrim(source) <> ''),
    CONSTRAINT discoveries_raw_value_nonempty CHECK (btrim(raw_value) <> ''),
    CONSTRAINT discoveries_normalized_value_nonempty CHECK (btrim(normalized_value) <> ''),
    CONSTRAINT discoveries_row_hash_format CHECK (row_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT discoveries_rejection_reason CHECK (
        scope_decision <> 'deny' OR rejection_reason IS NOT NULL
    ),
    CONSTRAINT discoveries_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE TABLE dns_observations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL,
    run_id uuid NOT NULL,
    asset_id uuid NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT now(),
    successful boolean NOT NULL,
    rcode text,
    rrsets jsonb NOT NULL DEFAULT '{}'::jsonb,
    fingerprint text,
    response_ms integer,
    error_class text,
    raw_evidence_id uuid REFERENCES evidence_objects(id) ON DELETE SET NULL,
    UNIQUE (run_id, asset_id),
    CONSTRAINT dns_observations_run_fk FOREIGN KEY (program_id, run_id)
        REFERENCES runs(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT dns_observations_asset_fk FOREIGN KEY (program_id, asset_id)
        REFERENCES assets(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT dns_observations_rrsets_object CHECK (jsonb_typeof(rrsets) = 'object'),
    CONSTRAINT dns_observations_response_time CHECK (
        response_ms IS NULL OR response_ms >= 0
    ),
    CONSTRAINT dns_observations_success_consistency CHECK (
        (successful AND rcode IS NOT NULL AND error_class IS NULL)
        OR
        (NOT successful)
    )
);

CREATE TABLE web_assets (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL,
    hostname_asset_id uuid NOT NULL,
    scheme text NOT NULL,
    port integer NOT NULL,
    canonical_origin text NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    last_checked timestamptz,
    current_observation_id uuid,
    active boolean NOT NULL DEFAULT true,
    missing_count integer NOT NULL DEFAULT 0,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (program_id, canonical_origin),
    UNIQUE (program_id, id),
    CONSTRAINT web_assets_hostname_fk FOREIGN KEY (program_id, hostname_asset_id)
        REFERENCES assets(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT web_assets_scheme CHECK (scheme IN ('http', 'https')),
    CONSTRAINT web_assets_port CHECK (port BETWEEN 1 AND 65535),
    CONSTRAINT web_assets_origin_nonempty CHECK (btrim(canonical_origin) <> ''),
    CONSTRAINT web_assets_seen_order CHECK (last_seen >= first_seen),
    CONSTRAINT web_assets_checked_order CHECK (
        last_checked IS NULL OR last_checked >= first_seen
    ),
    CONSTRAINT web_assets_missing_count_nonnegative CHECK (missing_count >= 0),
    CONSTRAINT web_assets_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE TABLE http_observations (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL,
    run_id uuid NOT NULL,
    web_asset_id uuid NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT now(),
    successful boolean NOT NULL,
    status_code integer,
    title text,
    technologies jsonb NOT NULL DEFAULT '[]'::jsonb,
    selected_headers jsonb NOT NULL DEFAULT '{}'::jsonb,
    redirect_location text,
    favicon_hash text,
    body_hash text,
    body_length bigint,
    response_ms integer,
    material_fingerprint text,
    error_class text,
    raw_evidence_id uuid REFERENCES evidence_objects(id) ON DELETE SET NULL,
    UNIQUE (run_id, web_asset_id),
    UNIQUE (web_asset_id, id),
    CONSTRAINT http_observations_run_fk FOREIGN KEY (program_id, run_id)
        REFERENCES runs(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT http_observations_web_asset_fk FOREIGN KEY (program_id, web_asset_id)
        REFERENCES web_assets(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT http_observations_status_code CHECK (
        status_code IS NULL OR status_code BETWEEN 100 AND 599
    ),
    CONSTRAINT http_observations_technologies_array CHECK (
        jsonb_typeof(technologies) = 'array'
    ),
    CONSTRAINT http_observations_headers_object CHECK (
        jsonb_typeof(selected_headers) = 'object'
    ),
    CONSTRAINT http_observations_body_length CHECK (
        body_length IS NULL OR body_length >= 0
    ),
    CONSTRAINT http_observations_response_time CHECK (
        response_ms IS NULL OR response_ms >= 0
    ),
    CONSTRAINT http_observations_success_consistency CHECK (
        (successful AND status_code IS NOT NULL AND error_class IS NULL)
        OR
        (NOT successful)
    )
);

ALTER TABLE web_assets
    ADD CONSTRAINT web_assets_current_observation_fk
    FOREIGN KEY (id, current_observation_id)
    REFERENCES http_observations(web_asset_id, id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE endpoints (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL,
    web_asset_id uuid NOT NULL,
    canonical_key text NOT NULL,
    path text NOT NULL,
    method text NOT NULL DEFAULT 'GET',
    parameter_names text[] NOT NULL DEFAULT '{}'::text[],
    content_type text,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    active boolean NOT NULL DEFAULT true,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (program_id, canonical_key),
    UNIQUE (program_id, id),
    CONSTRAINT endpoints_web_asset_fk FOREIGN KEY (program_id, web_asset_id)
        REFERENCES web_assets(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT endpoints_canonical_key_nonempty CHECK (btrim(canonical_key) <> ''),
    CONSTRAINT endpoints_path_absolute CHECK (left(path, 1) = '/'),
    CONSTRAINT endpoints_method_format CHECK (method ~ '^[A-Z]+$'),
    CONSTRAINT endpoints_seen_order CHECK (last_seen >= first_seen),
    CONSTRAINT endpoints_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE TABLE findings (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL REFERENCES programs(id) ON DELETE RESTRICT,
    subject_type asm_subject_type NOT NULL,
    subject_id uuid NOT NULL,
    detector text NOT NULL,
    rule_id text NOT NULL,
    finding_key text NOT NULL,
    severity asm_severity NOT NULL DEFAULT 'unknown',
    confidence numeric(4, 3) NOT NULL DEFAULT 0,
    status asm_finding_status NOT NULL DEFAULT 'candidate',
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    current_evidence_hash text,
    title text,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (program_id, finding_key),
    UNIQUE (program_id, id),
    CONSTRAINT findings_detector_nonempty CHECK (btrim(detector) <> ''),
    CONSTRAINT findings_rule_id_nonempty CHECK (btrim(rule_id) <> ''),
    CONSTRAINT findings_key_nonempty CHECK (btrim(finding_key) <> ''),
    CONSTRAINT findings_confidence_range CHECK (confidence BETWEEN 0 AND 1),
    CONSTRAINT findings_seen_order CHECK (last_seen >= first_seen),
    CONSTRAINT findings_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE TABLE finding_occurrences (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL,
    finding_id uuid NOT NULL,
    run_id uuid NOT NULL,
    occurrence_key text NOT NULL,
    evidence_hash text,
    evidence_id uuid REFERENCES evidence_objects(id) ON DELETE SET NULL,
    observed_at timestamptz NOT NULL DEFAULT now(),
    reproducible boolean,
    validation_notes text,
    metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (finding_id, occurrence_key),
    CONSTRAINT finding_occurrences_finding_fk FOREIGN KEY (program_id, finding_id)
        REFERENCES findings(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT finding_occurrences_run_fk FOREIGN KEY (program_id, run_id)
        REFERENCES runs(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT finding_occurrences_key_nonempty CHECK (btrim(occurrence_key) <> ''),
    CONSTRAINT finding_occurrences_metadata_object CHECK (jsonb_typeof(metadata) = 'object')
);

CREATE TABLE change_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL REFERENCES programs(id) ON DELETE RESTRICT,
    subject_type asm_subject_type NOT NULL,
    subject_id uuid NOT NULL,
    kind text NOT NULL,
    event_key text NOT NULL,
    previous jsonb,
    current jsonb NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT now(),
    score integer,
    score_components jsonb NOT NULL DEFAULT '{}'::jsonb,
    state asm_change_state NOT NULL DEFAULT 'new',
    suppressed_reason text,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (program_id, event_key),
    UNIQUE (program_id, id),
    CONSTRAINT change_events_kind_nonempty CHECK (btrim(kind) <> ''),
    CONSTRAINT change_events_key_nonempty CHECK (btrim(event_key) <> ''),
    CONSTRAINT change_events_previous_object CHECK (
        previous IS NULL OR jsonb_typeof(previous) = 'object'
    ),
    CONSTRAINT change_events_current_object CHECK (jsonb_typeof(current) = 'object'),
    CONSTRAINT change_events_score_range CHECK (score IS NULL OR score BETWEEN 0 AND 100),
    CONSTRAINT change_events_components_object CHECK (
        jsonb_typeof(score_components) = 'object'
    ),
    CONSTRAINT change_events_suppression_consistency CHECK (
        state <> 'suppressed' OR suppressed_reason IS NOT NULL
    )
);

CREATE TABLE jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    stage asm_job_stage NOT NULL,
    subject_type asm_subject_type NOT NULL,
    subject_id uuid NOT NULL,
    reason text NOT NULL,
    priority integer NOT NULL DEFAULT 100,
    state asm_job_state NOT NULL DEFAULT 'queued',
    dedupe_key text NOT NULL,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    not_before timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 3,
    lease_owner text,
    lease_expires_at timestamptz,
    last_error text,
    finished_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT jobs_revision_fk FOREIGN KEY (program_id, revision_id)
        REFERENCES program_revisions(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT jobs_reason_nonempty CHECK (btrim(reason) <> ''),
    CONSTRAINT jobs_dedupe_key_nonempty CHECK (btrim(dedupe_key) <> ''),
    CONSTRAINT jobs_payload_object CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT jobs_attempts_valid CHECK (
        attempts >= 0 AND max_attempts > 0 AND attempts <= max_attempts
    ),
    CONSTRAINT jobs_lease_pair CHECK (
        (lease_owner IS NULL) = (lease_expires_at IS NULL)
    ),
    CONSTRAINT jobs_active_lease CHECK (
        state NOT IN ('leased', 'running')
        OR (lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL)
    ),
    CONSTRAINT jobs_finished_at_consistency CHECK (
        state NOT IN (
            'succeeded', 'noop', 'failed', 'dead', 'cancelled',
            'blocked_scope', 'blocked_policy'
        )
        OR finished_at IS NOT NULL
    )
);

CREATE TABLE job_attempts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id uuid NOT NULL REFERENCES jobs(id) ON DELETE RESTRICT,
    attempt integer NOT NULL,
    worker_id text NOT NULL,
    outcome asm_attempt_outcome NOT NULL DEFAULT 'running',
    started_at timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    exit_code integer,
    error_class text,
    stdout_evidence_id uuid REFERENCES evidence_objects(id) ON DELETE SET NULL,
    stderr_evidence_id uuid REFERENCES evidence_objects(id) ON DELETE SET NULL,
    metrics jsonb NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (job_id, attempt),
    CONSTRAINT job_attempts_attempt_positive CHECK (attempt > 0),
    CONSTRAINT job_attempts_worker_nonempty CHECK (btrim(worker_id) <> ''),
    CONSTRAINT job_attempts_time_order CHECK (
        finished_at IS NULL OR finished_at >= started_at
    ),
    CONSTRAINT job_attempts_outcome_consistency CHECK (
        (outcome = 'running' AND finished_at IS NULL)
        OR
        (outcome <> 'running' AND finished_at IS NOT NULL)
    ),
    CONSTRAINT job_attempts_metrics_object CHECK (jsonb_typeof(metrics) = 'object')
);

CREATE TABLE alert_outbox (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL,
    change_event_id uuid NOT NULL,
    channel text NOT NULL,
    grouping_key text NOT NULL,
    dedupe_key text NOT NULL UNIQUE,
    payload jsonb NOT NULL,
    state asm_alert_state NOT NULL DEFAULT 'queued',
    not_before timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    max_attempts integer NOT NULL DEFAULT 5,
    lease_owner text,
    lease_expires_at timestamptz,
    last_error text,
    delivered_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT alert_outbox_change_event_fk FOREIGN KEY (program_id, change_event_id)
        REFERENCES change_events(program_id, id) ON DELETE RESTRICT,
    CONSTRAINT alert_outbox_channel_nonempty CHECK (btrim(channel) <> ''),
    CONSTRAINT alert_outbox_grouping_key_nonempty CHECK (btrim(grouping_key) <> ''),
    CONSTRAINT alert_outbox_dedupe_key_nonempty CHECK (btrim(dedupe_key) <> ''),
    CONSTRAINT alert_outbox_payload_object CHECK (jsonb_typeof(payload) = 'object'),
    CONSTRAINT alert_outbox_attempts_valid CHECK (
        attempts >= 0 AND max_attempts > 0 AND attempts <= max_attempts
    ),
    CONSTRAINT alert_outbox_lease_pair CHECK (
        (lease_owner IS NULL) = (lease_expires_at IS NULL)
    ),
    CONSTRAINT alert_outbox_delivery_consistency CHECK (
        (state = 'delivered' AND delivered_at IS NOT NULL)
        OR
        (state <> 'delivered' AND delivered_at IS NULL)
    )
);

CREATE INDEX evidence_objects_expires_at_idx
    ON evidence_objects(expires_at)
    WHERE expires_at IS NOT NULL;

CREATE INDEX program_revisions_program_state_idx
    ON program_revisions(program_id, state, revision DESC);

CREATE INDEX scope_rules_lookup_idx
    ON scope_rules(revision_id, capability, enabled, effect, priority DESC);

CREATE INDEX runs_program_created_idx
    ON runs(program_id, created_at DESC);

CREATE INDEX runs_active_idx
    ON runs(status, created_at)
    WHERE status IN ('queued', 'running');

CREATE INDEX assets_active_check_idx
    ON assets(program_id, kind, last_checked)
    WHERE active;

CREATE INDEX assets_hostname_idx
    ON assets(program_id, hostname)
    WHERE kind = 'hostname';

CREATE INDEX assets_ip_idx
    ON assets(program_id, ip_address)
    WHERE kind = 'ip';

CREATE INDEX asset_edges_from_idx
    ON asset_edges(program_id, from_asset_id, relation);

CREATE INDEX asset_edges_to_idx
    ON asset_edges(program_id, to_asset_id, relation);

CREATE INDEX discoveries_program_observed_idx
    ON discoveries(program_id, observed_at DESC);

CREATE INDEX discoveries_normalized_value_idx
    ON discoveries(program_id, normalized_value);

CREATE INDEX discoveries_denied_idx
    ON discoveries(program_id, observed_at DESC)
    WHERE scope_decision = 'deny';

CREATE INDEX dns_observations_asset_time_idx
    ON dns_observations(asset_id, observed_at DESC);

CREATE INDEX dns_observations_fingerprint_idx
    ON dns_observations(program_id, fingerprint)
    WHERE fingerprint IS NOT NULL;

CREATE INDEX web_assets_active_check_idx
    ON web_assets(program_id, last_checked)
    WHERE active;

CREATE INDEX web_assets_hostname_idx
    ON web_assets(program_id, hostname_asset_id);

CREATE INDEX http_observations_web_time_idx
    ON http_observations(web_asset_id, observed_at DESC);

CREATE INDEX http_observations_material_fingerprint_idx
    ON http_observations(program_id, material_fingerprint)
    WHERE material_fingerprint IS NOT NULL;

CREATE INDEX endpoints_web_last_seen_idx
    ON endpoints(web_asset_id, last_seen DESC);

CREATE INDEX endpoints_active_idx
    ON endpoints(program_id, last_seen DESC)
    WHERE active;

CREATE INDEX findings_triage_idx
    ON findings(program_id, status, severity, last_seen DESC);

CREATE INDEX finding_occurrences_finding_time_idx
    ON finding_occurrences(finding_id, observed_at DESC);

CREATE INDEX change_events_work_idx
    ON change_events(program_id, state, score DESC NULLS LAST, observed_at DESC)
    WHERE state IN ('new', 'scored', 'alert_pending');

CREATE UNIQUE INDEX jobs_one_active_dedupe_idx
    ON jobs(dedupe_key)
    WHERE state IN ('queued', 'leased', 'running', 'retry_wait');

CREATE INDEX jobs_runnable_idx
    ON jobs(priority DESC, not_before, created_at)
    WHERE state IN ('queued', 'retry_wait');

CREATE INDEX jobs_expired_lease_idx
    ON jobs(lease_expires_at)
    WHERE state IN ('leased', 'running');

CREATE INDEX jobs_subject_idx
    ON jobs(program_id, subject_type, subject_id, created_at DESC);

CREATE INDEX job_attempts_job_idx
    ON job_attempts(job_id, attempt DESC);

CREATE INDEX alert_outbox_runnable_idx
    ON alert_outbox(not_before, created_at)
    WHERE state IN ('queued', 'retry_wait');

CREATE INDEX alert_outbox_expired_lease_idx
    ON alert_outbox(lease_expires_at)
    WHERE state = 'delivering';

CREATE INDEX alert_outbox_group_idx
    ON alert_outbox(program_id, channel, grouping_key, created_at DESC);

CREATE FUNCTION asm_set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

CREATE FUNCTION asm_validate_current_revision()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.current_revision_id IS NULL THEN
        RETURN NEW;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM program_revisions r
        WHERE r.id = NEW.current_revision_id
          AND r.program_id = NEW.id
          AND r.state = 'published'
    ) THEN
        RAISE EXCEPTION
            'current revision % for program % must be a published revision of that program',
            NEW.current_revision_id,
            NEW.id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE FUNCTION asm_protect_program_revision()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF OLD.state <> 'draft'
       AND (
           NEW.program_id IS DISTINCT FROM OLD.program_id
           OR NEW.revision IS DISTINCT FROM OLD.revision
           OR NEW.config IS DISTINCT FROM OLD.config
           OR NEW.config_sha256 IS DISTINCT FROM OLD.config_sha256
           OR NEW.published_at IS DISTINCT FROM OLD.published_at
       ) THEN
        RAISE EXCEPTION 'published revision % is immutable', OLD.id;
    END IF;

    IF NOT (
        NEW.state = OLD.state
        OR (OLD.state = 'draft' AND NEW.state = 'published')
        OR (OLD.state = 'published' AND NEW.state = 'retired')
    ) THEN
        RAISE EXCEPTION 'invalid revision transition: % -> % for revision %',
            OLD.state,
            NEW.state,
            OLD.id;
    END IF;

    IF OLD.state = 'published'
       AND NEW.state <> 'published'
       AND EXISTS (
           SELECT 1
           FROM programs p
           WHERE p.id = OLD.program_id
             AND p.current_revision_id = OLD.id
       ) THEN
        RAISE EXCEPTION
            'revision % is still the current revision for program %',
            OLD.id,
            OLD.program_id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE FUNCTION asm_require_hostname_asset()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    referenced_asset_id uuid;
BEGIN
    referenced_asset_id := (to_jsonb(NEW) ->> TG_ARGV[0])::uuid;

    IF NOT EXISTS (
        SELECT 1
        FROM assets a
        WHERE a.id = referenced_asset_id
          AND a.program_id = NEW.program_id
          AND a.kind = 'hostname'
    ) THEN
        RAISE EXCEPTION
            '% must reference a hostname asset in program %',
            TG_ARGV[0],
            NEW.program_id;
    END IF;

    RETURN NEW;
END;
$$;

CREATE FUNCTION asm_validate_job_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    transition_allowed boolean := false;
BEGIN
    IF NEW.state = OLD.state THEN
        transition_allowed := true;
    ELSE
        transition_allowed := CASE OLD.state
            WHEN 'queued' THEN NEW.state IN (
                'leased', 'cancelled', 'blocked_scope', 'blocked_policy'
            )
            WHEN 'leased' THEN NEW.state IN (
                'running', 'queued', 'cancelled', 'dead',
                'blocked_scope', 'blocked_policy'
            )
            WHEN 'running' THEN NEW.state IN (
                'succeeded', 'noop', 'retry_wait', 'failed', 'dead',
                'cancelled', 'blocked_scope', 'blocked_policy'
            )
            WHEN 'retry_wait' THEN NEW.state IN (
                'leased', 'cancelled', 'dead', 'blocked_scope', 'blocked_policy'
            )
            ELSE false
        END;
    END IF;

    IF NOT transition_allowed THEN
        RAISE EXCEPTION 'invalid job transition: % -> % for job %',
            OLD.state,
            NEW.state,
            OLD.id;
    END IF;

    IF NEW.state NOT IN ('leased', 'running') THEN
        NEW.lease_owner := NULL;
        NEW.lease_expires_at := NULL;
    END IF;

    IF NEW.state IN (
        'succeeded', 'noop', 'failed', 'dead', 'cancelled',
        'blocked_scope', 'blocked_policy'
    ) AND NEW.finished_at IS NULL THEN
        NEW.finished_at := now();
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER programs_set_updated_at
BEFORE UPDATE ON programs
FOR EACH ROW EXECUTE FUNCTION asm_set_updated_at();

CREATE TRIGGER programs_validate_current_revision
BEFORE INSERT OR UPDATE OF current_revision_id ON programs
FOR EACH ROW EXECUTE FUNCTION asm_validate_current_revision();

CREATE TRIGGER revisions_protect_published
BEFORE UPDATE ON program_revisions
FOR EACH ROW EXECUTE FUNCTION asm_protect_program_revision();

CREATE TRIGGER dns_observations_require_hostname
BEFORE INSERT OR UPDATE OF program_id, asset_id ON dns_observations
FOR EACH ROW EXECUTE FUNCTION asm_require_hostname_asset('asset_id');

CREATE TRIGGER web_assets_require_hostname
BEFORE INSERT OR UPDATE OF program_id, hostname_asset_id ON web_assets
FOR EACH ROW EXECUTE FUNCTION asm_require_hostname_asset('hostname_asset_id');

CREATE TRIGGER assets_set_updated_at
BEFORE UPDATE ON assets
FOR EACH ROW EXECUTE FUNCTION asm_set_updated_at();

CREATE TRIGGER web_assets_set_updated_at
BEFORE UPDATE ON web_assets
FOR EACH ROW EXECUTE FUNCTION asm_set_updated_at();

CREATE TRIGGER endpoints_set_updated_at
BEFORE UPDATE ON endpoints
FOR EACH ROW EXECUTE FUNCTION asm_set_updated_at();

CREATE TRIGGER findings_set_updated_at
BEFORE UPDATE ON findings
FOR EACH ROW EXECUTE FUNCTION asm_set_updated_at();

CREATE TRIGGER jobs_validate_transition
BEFORE UPDATE OF state ON jobs
FOR EACH ROW EXECUTE FUNCTION asm_validate_job_transition();

CREATE TRIGGER jobs_set_updated_at
BEFORE UPDATE ON jobs
FOR EACH ROW EXECUTE FUNCTION asm_set_updated_at();

CREATE TRIGGER alert_outbox_set_updated_at
BEFORE UPDATE ON alert_outbox
FOR EACH ROW EXECUTE FUNCTION asm_set_updated_at();

CREATE FUNCTION asm_claim_jobs(
    p_worker_id text,
    p_limit integer,
    p_lease interval DEFAULT interval '5 minutes'
)
RETURNS SETOF jobs
LANGUAGE plpgsql
AS $$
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
