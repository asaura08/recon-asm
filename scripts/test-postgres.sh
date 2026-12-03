#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
container="recon-asm-migrations-$PPID-$$"
secret_file="$(mktemp)"

cleanup() {
  docker rm --force "$container" >/dev/null 2>&1 || true
  rm -f "$secret_file"
}
trap cleanup EXIT

printf '%s\n' 'migration-test-only' >"$secret_file"
chmod 0600 "$secret_file"
docker run --detach --name "$container" \
  --env POSTGRES_DB=asm \
  --env POSTGRES_USER=asm \
  --env POSTGRES_PASSWORD_FILE=/run/secrets/postgres_password \
  --volume "$secret_file:/run/secrets/postgres_password:ro" \
  --volume "$repo_root/migrations:/migrations:ro" \
  --volume "$repo_root/ops/apply-migrations.sh:/usr/local/bin/apply-migrations:ro" \
  postgres:17-alpine@sha256:b0f9560a2de083e2cc7382e75f808c7381a32852a7ec49117deedb300e552b24 \
  >/dev/null

for _ in {1..60}; do
  if docker exec "$container" pg_isready --username asm --dbname asm >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
docker exec "$container" pg_isready --username asm --dbname asm >/dev/null

for _ in 1 2; do
  docker exec \
    --env PGHOST=/var/run/postgresql \
    --env POSTGRES_USER=asm \
    --env POSTGRES_DB=asm \
    "$container" /usr/local/bin/apply-migrations >/dev/null
done

expected="$(find "$repo_root/migrations" -maxdepth 1 -type f -name '*.sql' | wc -l)"
actual="$(docker exec "$container" psql --username asm --dbname asm --tuples-only --no-align \
  --command 'SELECT count(*) FROM schema_migrations')"
[[ "$actual" == "$expected" ]]
echo "postgres-migrations: $actual applied; second pass idempotent"
