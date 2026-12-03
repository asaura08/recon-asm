CREATE TABLE request_budget_daily (
    program_id uuid NOT NULL REFERENCES programs(id) ON DELETE RESTRICT,
    budget_date date NOT NULL,
    limit_units integer NOT NULL,
    used_units integer NOT NULL DEFAULT 0,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (program_id, budget_date),
    CONSTRAINT request_budget_limit_positive CHECK (limit_units > 0),
    CONSTRAINT request_budget_used_valid CHECK (
        used_units >= 0 AND used_units <= limit_units
    )
);

CREATE TABLE request_budget_ledger (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    program_id uuid NOT NULL REFERENCES programs(id) ON DELETE RESTRICT,
    job_id uuid NOT NULL REFERENCES jobs(id) ON DELETE RESTRICT,
    budget_date date NOT NULL,
    stage asm_job_stage NOT NULL,
    category text NOT NULL,
    units integer NOT NULL,
    subjects integer NOT NULL,
    unit_cost integer NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (job_id, category),
    CONSTRAINT request_budget_category_nonempty CHECK (btrim(category) <> ''),
    CONSTRAINT request_budget_units_positive CHECK (units > 0),
    CONSTRAINT request_budget_subjects_positive CHECK (subjects > 0),
    CONSTRAINT request_budget_unit_cost_positive CHECK (unit_cost > 0),
    CONSTRAINT request_budget_arithmetic CHECK (units = subjects * unit_cost)
);

CREATE INDEX request_budget_ledger_program_date_idx
    ON request_budget_ledger(program_id, budget_date, created_at DESC);
