#!/usr/bin/env bash
set -euo pipefail

target=""
sha=""
force_active=0

while (($#)); do
  case "$1" in
    --target) target="$2"; shift 2 ;;
    --sha) sha="$2"; shift 2 ;;
    --force-active-jobs) force_active=1; shift ;;
    *) echo "invalid remote option: $1" >&2; exit 2 ;;
  esac
done

[[ "$target" =~ ^/[A-Za-z0-9_./-]+$ ]] || { echo "invalid target" >&2; exit 2; }
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "invalid SHA" >&2; exit 2; }
stage="$(pwd -P)"
[[ "$stage" == "$target/.deploy/staging/$sha" ]] \
  || { echo "unexpected staging directory: $stage" >&2; exit 2; }

mkdir -p "$target/.deploy/history"
exec 9>"$target/.deploy/deploy.lock"
flock --nonblock 9 || { echo "another deployment is already running" >&2; exit 1; }

image_env="$target/.deploy/image.env"
if [[ -r "$image_env" ]]; then
  previous_image="$(sed -n 's/^ASM_IMAGE=//p' "$image_env")"
else
  previous_container="$(ASM_IMAGE=recon-asm/controller:bootstrap docker compose \
    --project-directory "$target" ps --quiet api 2>/dev/null || true)"
  previous_image="$(docker inspect --format '{{.Config.Image}}' "$previous_container" 2>/dev/null || true)"
fi
[[ "$previous_image" =~ ^recon-asm/controller:[A-Za-z0-9._-]+$ ]] \
  || { echo "could not determine the previous image" >&2; exit 1; }
new_image="recon-asm/controller:$sha"
timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
receipt="$target/.deploy/history/$timestamp-$sha.json"
step="preflight"
changed=0

write_receipt() {
  local outcome="$1"
  local rollback_image="${2:-}"
  printf '{"schema_version":1,"deployed_at":"%s","sha":"%s","image":"%s","previous_image":"%s","outcome":"%s","step":"%s","rollback_image":"%s"}\n' \
    "$timestamp" "$sha" "$new_image" "$previous_image" "$outcome" "$step" "$rollback_image" \
    >"$receipt"
  chmod 0640 "$receipt"
  echo "receipt: $receipt"
}

compose_old() {
  ASM_IMAGE="$previous_image" docker compose --project-directory "$target" "$@"
}

active_jobs() {
  compose_old exec -T postgres psql --username asm --dbname asm \
    --tuples-only --no-align --command \
    "SELECT count(*) FROM jobs WHERE state IN ('leased','running');" 2>/dev/null
}

wait_seconds=900
interval=15
if [[ "${ASM_DEPLOY_TESTING:-0}" == "1" ]]; then
  wait_seconds="${ASM_DEPLOY_WAIT_SECONDS:-0}"
  interval=1
fi
deadline=$((SECONDS + wait_seconds))
count="$(active_jobs)"
while [[ "$count" != "0" && "$SECONDS" -lt "$deadline" ]]; do
  echo "waiting for $count active jobs..."
  sleep "$interval"
  count="$(active_jobs)"
done
if [[ "$count" != "0" && "$force_active" -eq 0 ]]; then
  step="active_jobs"
  write_receipt "aborted"
  echo "$count active jobs remain; services were not changed" >&2
  exit 1
fi

rsync --archive --delete \
  --exclude=.deploy/ --include=.env.example --exclude=.env --exclude='.env.*' \
  --exclude=secrets/ \
  --exclude=runtime/ --exclude=data/ --exclude=evidence/ --exclude=scope-inbox/ \
  --exclude=backups/ --exclude=.venv/ --exclude=console/node_modules/ \
  --exclude=console/dist/ --exclude=app/console/static/ \
  "$stage/" "$target/"

rollback() {
  step="rollback"
  printf 'ASM_IMAGE=%s\n' "$previous_image" >"$image_env"
  compose_old up --detach --no-deps --force-recreate \
    scheduler worker api dashboard scope-importer
  previous_sha="${previous_image##*:}"
  if [[ "$previous_sha" =~ ^[0-9a-f]{7,64}$ ]]; then
    "$target/ops/verify-production.sh" --local --path "$target" --expected-sha "$previous_sha"
  else
    legacy_services="$(compose_old ps --status running --services)"
    for service in scheduler worker api dashboard scope-importer; do
      grep -qx "$service" <<<"$legacy_services" \
        || { echo "legacy rollback: $service is not active" >&2; return 1; }
    done
    curl --fail --silent --show-error "http://127.0.0.1:8100/health/live" >/dev/null
    curl --fail --silent --show-error "http://127.0.0.1:8100/health/ready" >/dev/null
  fi
  write_receipt "rolled_back" "$previous_image"
}

step="build"
if ! docker build --build-arg "BUILD_SHA=$sha" --tag "$new_image" "$target"; then
  write_receipt "failed"
  exit 1
fi

step="migrate"
if ! ASM_IMAGE="$new_image" docker compose --project-directory "$target" run --rm migrate; then
  write_receipt "failed"
  exit 1
fi
step="roles"
if ! ASM_IMAGE="$new_image" docker compose --project-directory "$target" run --rm init-runtime-role; then
  write_receipt "failed"
  exit 1
fi
ASM_IMAGE="$new_image" docker compose --project-directory "$target" run --rm init-scope-config

printf 'ASM_IMAGE=%s\n' "$new_image" >"$image_env"
changed=1
step="services"
if ! ASM_IMAGE="$new_image" docker compose --project-directory "$target" up \
  --detach --no-deps --force-recreate scheduler worker api dashboard scope-importer; then
  rollback
  exit 1
fi

step="verify"
if ! "$target/ops/verify-production.sh" --local --path "$target" --expected-sha "$sha"; then
  rollback
  exit 1
fi
changed=0
printf '%s\n' "$sha" >"$target/.deploy/current-sha"
write_receipt "succeeded"

docker image ls --format '{{.Repository}}:{{.Tag}}' recon-asm/controller \
  | grep -E '^recon-asm/controller:[0-9a-f]{40}$' \
  | tail -n +4 \
  | xargs --no-run-if-empty docker image rm >/dev/null 2>&1 || true

if ((changed)); then
  echo "unexpected internal state after deployment" >&2
  exit 1
fi
