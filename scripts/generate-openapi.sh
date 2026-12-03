#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
mode="${1:-write}"

generate() {
  local schema_path="$1"
  local types_path="$2"
  uv run --project "$repo_root" python "$repo_root/scripts/generate_openapi.py" \
    --output "$schema_path"
  "$repo_root/console/node_modules/.bin/openapi-typescript" "$schema_path" \
    --output "$types_path"
  uv run --project "$repo_root" python "$repo_root/scripts/normalize_openapi_types.py" \
    "$types_path"
}

if [[ "$mode" == "--check" ]]; then
  temp_dir="$(mktemp -d)"
  trap 'rm -rf "$temp_dir"' EXIT
  generate "$temp_dir/openapi.json" "$temp_dir/api.ts"
  cmp "$repo_root/contracts/openapi.json" "$temp_dir/openapi.json"
  cmp "$repo_root/console/src/generated/api.ts" "$temp_dir/api.ts"
elif [[ "$mode" == "write" ]]; then
  generate \
    "$repo_root/contracts/openapi.json" \
    "$repo_root/console/src/generated/api.ts"
else
  echo "usage: scripts/generate-openapi.sh [write|--check]" >&2
  exit 2
fi
