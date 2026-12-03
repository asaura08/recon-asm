#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

for command in git uv node npm docker; do
  command -v "$command" >/dev/null || {
    echo "bootstrap: required tool is missing: $command" >&2
    exit 1
  }
done
docker compose version >/dev/null
uv sync --frozen --all-groups
npm --prefix console ci --ignore-scripts --no-audit --no-fund
git config core.hooksPath .githooks
uv run shellcheck --version >/dev/null
echo "bootstrap: locked dependencies installed and hooks configured"
