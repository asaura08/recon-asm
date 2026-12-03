#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mode="${1:-fast}"
cd "$repo_root"

check_fast() {
  uv run ruff format --check .
  uv run ruff check .
  uv run ty check
  uv run pytest
  npm --prefix console test
}

case "$mode" in
  fast)
    check_fast
    ;;
  full)
    generated_status_before="$(git status --short -- console/dist app/console/static)"
    scripts/repo-guard.sh
    uv lock --check
    npm --prefix console ci --ignore-scripts --no-audit --no-fund
    check_fast
    scripts/generate-openapi.sh --check
    npm --prefix console run typecheck
    npm --prefix console run build
    uv run shellcheck scripts/*.sh ops/*.sh .githooks/*
    ASM_IMAGE=recon-asm/controller:0000000000000000000000000000000000000000 \
      docker compose config --quiet
    uv run asmctl validate --directory config/programs >/dev/null
    scripts/test-postgres.sh
    generated_status_after="$(git status --short -- console/dist app/console/static)"
    [[ "$generated_status_after" == "$generated_status_before" ]] || {
      echo "the build modified tracked artifacts" >&2
      exit 1
    }
    ;;
  *)
    echo "usage: scripts/check.sh [fast|full]" >&2
    exit 2
    ;;
esac
