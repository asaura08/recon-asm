#!/usr/bin/env bash
set -euo pipefail

host="${ASM_DEPLOY_HOST:-}"
target="${ASM_DEPLOY_PATH:-/opt/recon-asm}"
expected_sha=""
local_mode=0

usage() {
  echo "usage: ops/verify-production.sh [--host USER@HOST] [--path PATH] [--expected-sha SHA] [--local]"
}

while (($#)); do
  case "$1" in
    --host) host="$2"; shift 2 ;;
    --path) target="$2"; shift 2 ;;
    --expected-sha) expected_sha="$2"; shift 2 ;;
    --local) local_mode=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

if ((local_mode == 0)); then
  [[ -n "$host" ]] || { echo "--host or ASM_DEPLOY_HOST is required" >&2; exit 2; }
  [[ "$host" =~ ^[A-Za-z0-9_.@-]+$ ]] || { echo "invalid host" >&2; exit 2; }
fi
[[ "$target" =~ ^/[A-Za-z0-9_./-]+$ ]] || { echo "invalid path" >&2; exit 2; }
if [[ -n "$expected_sha" ]]; then
  [[ "$expected_sha" =~ ^[0-9a-f]{7,64}$ ]] || { echo "invalid SHA" >&2; exit 2; }
fi

if ((local_mode == 0)); then
  remote_args=(--local --path "$target")
  [[ -z "$expected_sha" ]] || remote_args+=(--expected-sha "$expected_sha")
  quoted_args=""
  printf -v quoted_args ' %q' "${remote_args[@]}"
  exec ssh "$host" "cd $(printf '%q' "$target") && ops/verify-production.sh$quoted_args"
fi

cd "$target"
image_env="$target/.deploy/image.env"
[[ -r "$image_env" ]] || { echo "missing $image_env" >&2; exit 1; }
image="$(sed -n 's/^ASM_IMAGE=//p' "$image_env")"
[[ "$image" =~ ^recon-asm/controller:[0-9a-f]{7,64}$ ]] \
  || { echo "deployed ASM_IMAGE is not immutable: $image" >&2; exit 1; }
compose=(docker compose --project-directory "$target" --env-file "$image_env")

running="$("${compose[@]}" ps --status running --services)"
for service in api dashboard scheduler worker scope-importer postgres redis; do
  grep -qx "$service" <<<"$running" || { echo "service is not operational: $service" >&2; exit 1; }
done

curl --fail --silent --show-error --max-time 5 \
  http://127.0.0.1:8000/api/v1/health/live >/dev/null
curl --fail --silent --show-error --max-time 5 \
  http://127.0.0.1:8000/api/v1/health/ready >/dev/null

status_line="$("${compose[@]}" exec -T api python -c \
  'import json, pathlib, urllib.request; token=pathlib.Path("/run/secrets/api_token").read_text().strip(); request=urllib.request.Request("http://127.0.0.1:8000/api/v1/system/status", headers={"Authorization": "Bearer " + token}); data=json.load(urllib.request.urlopen(request, timeout=5)); print(data["version"] + "\t" + data["build_sha"])')"
IFS=$'\t' read -r version observed_sha <<<"$status_line"
[[ "$observed_sha" =~ ^[0-9a-f]{7,64}$ ]] \
  || { echo "observed build_sha is invalid: $observed_sha" >&2; exit 1; }
[[ -z "$expected_sha" || "$observed_sha" == "$expected_sha" ]] \
  || { echo "unexpected SHA: expected=$expected_sha observed=$observed_sha" >&2; exit 1; }

active_jobs="$("${compose[@]}" exec -T postgres psql --username asm --dbname asm \
  --tuples-only --no-align --command \
  "SELECT count(*) FROM jobs WHERE state IN ('leased','running');")"
queued_jobs="$("${compose[@]}" exec -T postgres psql --username asm --dbname asm \
  --tuples-only --no-align --command \
  "SELECT count(*) FROM jobs WHERE state IN ('queued','retry_wait');")"

recent_logs="$("${compose[@]}" logs --no-color --since 5m --tail 200 scheduler worker 2>&1 || true)"
recent_errors="$(grep -Ei 'traceback|panic|fatal|unhandled exception' <<<"$recent_logs" || true)"
if [[ -n "$recent_errors" ]]; then
  echo "recent critical scheduler/worker errors:" >&2
  tail -n 20 <<<"$recent_errors" >&2
  exit 1
fi

printf 'production ok: version=%s build_sha=%s image=%s active_jobs=%s queued_jobs=%s\n' \
  "$version" "$observed_sha" "$image" "$active_jobs" "$queued_jobs"
