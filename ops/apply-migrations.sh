#!/bin/sh
set -eu

owner_password="$(cat /run/secrets/postgres_password)"
export PGPASSWORD="$owner_password"

run_psql() {
  psql \
    --host="${PGHOST:-postgres}" \
    --username="${POSTGRES_USER:-asm}" \
    --dbname="${POSTGRES_DB:-asm}" \
    --set=ON_ERROR_STOP=1 \
    "$@"
}

baseline_checksum="$(sha256sum /migrations/001_init.sql | cut -d' ' -f1)"
run_psql --set=baseline_checksum="$baseline_checksum" <<'SQL'
CREATE TABLE IF NOT EXISTS public.schema_migrations (
  version text PRIMARY KEY,
  checksum text NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO public.schema_migrations(version, checksum)
SELECT '001_init.sql', :'baseline_checksum'
WHERE to_regclass('public.programs') IS NOT NULL
ON CONFLICT (version) DO NOTHING;
SQL

for migration in /migrations/[0-9][0-9][0-9]_*.sql; do
  [ -f "$migration" ] || continue
  version="${migration##*/}"
  checksum="$(sha256sum "$migration" | cut -d' ' -f1)"
  run_psql --set=version="$version" --set=checksum="$checksum" <<SQL
BEGIN;
SELECT pg_advisory_xact_lock(hashtext('recon-asm-schema-migrations'));
SELECT NOT EXISTS (
  SELECT 1 FROM public.schema_migrations WHERE version = :'version'
) AS should_apply \gset
\if :should_apply
  \echo applying :version
  \i $migration
  INSERT INTO public.schema_migrations(version, checksum)
  VALUES (:'version', :'checksum');
\else
  SELECT checksum = :'checksum' AS checksum_ok
  FROM public.schema_migrations WHERE version = :'version' \gset
  \if :checksum_ok
    \echo already applied :version
  \else
    \echo checksum mismatch for :version
    \quit 3
  \endif
\endif
COMMIT;
SQL
done
