#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
host="${ASM_DEPLOY_HOST:-}"
target="${ASM_DEPLOY_PATH:-/opt/recon-asm}"
force_active=0
print_excludes=0

exclude_patterns=(
  ".git/"
  ".env"
  ".env.*"
  "secrets/"
  "runtime/"
  "data/"
  "evidence/"
  "scope-inbox/"
  "backups/"
  ".deploy/"
  ".venv/"
  "console/node_modules/"
  "console/dist/"
  "app/console/static/"
  "**/__pycache__/"
)

usage() {
  echo "usage: ops/deploy.sh --host USER@HOST [--path PATH] [--force-active-jobs]"
}

while (($#)); do
  case "$1" in
    --host) host="$2"; shift 2 ;;
    --path) target="$2"; shift 2 ;;
    --force-active-jobs) force_active=1; shift ;;
    --print-excludes) print_excludes=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

if ((print_excludes)); then
  printf '%s\n' "${exclude_patterns[@]}"
  exit 0
fi

[[ -n "$host" ]] || { echo "--host or ASM_DEPLOY_HOST is required" >&2; exit 2; }
[[ "$host" =~ ^[A-Za-z0-9_.@-]+$ ]] || { echo "invalid host" >&2; exit 2; }
[[ "$target" =~ ^/[A-Za-z0-9_./-]+$ ]] || { echo "invalid path" >&2; exit 2; }
cd "$repo_root"

[[ -z "$(git status --porcelain)" ]] || { echo "the Git working tree must be clean" >&2; exit 1; }
sha="$(git rev-parse HEAD)"
git fetch --quiet origin main
git merge-base --is-ancestor "$sha" origin/main \
  || { echo "commit $sha is not present on origin/main" >&2; exit 1; }
scripts/check.sh full

staging="$target/.deploy/staging/$sha"
ssh "$host" mkdir -p -- "$staging"
rsync_args=(--archive --delete --safe-links --include=.env.example)
for pattern in "${exclude_patterns[@]}"; do
  rsync_args+=(--exclude="$pattern")
done
rsync "${rsync_args[@]}" "$repo_root/" "$host:$staging/"

remote_args=(--target "$target" --sha "$sha")
((force_active == 0)) || remote_args+=(--force-active-jobs)
ssh "$host" bash -s -- "$staging" "${remote_args[@]}" <<'REMOTE'
set -euo pipefail
stage="$1"
shift
cd "$stage"
exec ops/remote-deploy.sh "$@"
REMOTE
ops/verify-production.sh --host "$host" --path "$target" --expected-sha "$sha"
