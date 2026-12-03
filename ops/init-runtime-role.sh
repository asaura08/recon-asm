#!/bin/sh
set -eu

owner_password="$(cat /run/secrets/postgres_password)"
runtime_password="$(cat /run/secrets/runtime_password)"
api_password="$(cat /run/secrets/api_database_password)"
export PGPASSWORD="$owner_password"

psql \
  --host="${PGHOST:-postgres}" \
  --username="${POSTGRES_USER:-asm}" \
  --dbname="${POSTGRES_DB:-asm}" \
  --set=ON_ERROR_STOP=1 \
  --set=runtime_password="$runtime_password" \
  --set=api_password="$api_password" <<'SQL'
SELECT format(
  'CREATE ROLE asm_runtime LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION',
  :'runtime_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'asm_runtime') \gexec

SELECT format('ALTER ROLE asm_runtime PASSWORD %L', :'runtime_password') \gexec
ALTER ROLE asm_runtime NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;

SELECT format(
  'CREATE ROLE asm_api LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION',
  :'api_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'asm_api') \gexec

SELECT format('ALTER ROLE asm_api PASSWORD %L', :'api_password') \gexec
ALTER ROLE asm_api NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;

GRANT CONNECT ON DATABASE asm TO asm_runtime;
GRANT USAGE ON SCHEMA public TO asm_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO asm_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO asm_runtime;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO asm_runtime;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
REVOKE INSERT, UPDATE, DELETE ON public.schema_migrations FROM asm_runtime;

GRANT CONNECT ON DATABASE asm TO asm_api;
GRANT USAGE ON SCHEMA public TO asm_api;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO asm_api;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
  ON ALL TABLES IN SCHEMA public FROM asm_api;

ALTER DEFAULT PRIVILEGES FOR ROLE asm IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO asm_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE asm IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO asm_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE asm IN SCHEMA public
  GRANT EXECUTE ON FUNCTIONS TO asm_runtime;
ALTER DEFAULT PRIVILEGES FOR ROLE asm IN SCHEMA public
  GRANT SELECT ON TABLES TO asm_api;
ALTER DEFAULT PRIVILEGES FOR ROLE asm IN SCHEMA public
  REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;

REVOKE EXECUTE ON FUNCTION public.asm_api_pause_program(text, text) FROM asm_api;
REVOKE EXECUTE ON FUNCTION public.asm_api_resume_program(text) FROM asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_pause_program(text, text, text) TO asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_resume_program(text, text) TO asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_enqueue_scan(text, text) TO asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_claim_alert(text) TO asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_finish_alert(uuid, text, boolean, text) TO asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_record_action(text, text, text, uuid, text, text, jsonb) TO asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_put_annotation(text, text, uuid, asm_triage_state, text, text[], integer, text) TO asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_update_finding(text, uuid, asm_finding_status, text) TO asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_create_scan_plan(text, text, asm_job_stage, asm_subject_type, uuid, text) TO asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_execute_scan_plan(text, uuid) TO asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_cancel_job(text, uuid, text) TO asm_api;
GRANT EXECUTE ON FUNCTION public.asm_api_retry_job(text, uuid, text) TO asm_api;

-- citext operators call extension-owned functions. Revoking PUBLIC execution
-- above would otherwise make even read-only slug comparisons fail.
SELECT format('GRANT EXECUTE ON FUNCTION %s TO asm_api', p.oid::regprocedure)
  FROM pg_catalog.pg_proc p
  JOIN pg_catalog.pg_depend d
    ON d.classid = 'pg_proc'::regclass
   AND d.objid = p.oid
   AND d.deptype = 'e'
  JOIN pg_catalog.pg_extension e ON e.oid = d.refobjid
 WHERE e.extname = 'citext'
 ORDER BY p.oid::regprocedure::text
\gexec
SQL
