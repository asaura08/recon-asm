#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"
failed=0

fail() {
  echo "repo-guard: $*" >&2
  failed=1
}

while IFS= read -r path; do
  [[ ! -L "$path" || -e "$path" ]] || fail "broken symbolic link: $path"
done < <(git ls-files -s | awk '$1 == "120000" {print $4}')

expected=1
while IFS= read -r migration; do
  filename="${migration##*/}"
  number="${filename%%_*}"
  [[ "$filename" =~ ^[0-9]{3}_[a-z0-9_]+\.sql$ ]] \
    || fail "invalid migration name: $filename"
  actual=$((10#$number))
  [[ "$actual" -eq "$expected" ]] \
    || fail "expected migration $(printf '%03d' "$expected"), found $filename"
  expected=$((expected + 1))
done < <(find migrations -maxdepth 1 -type f -name '*.sql' | sort)

base_ref="${BASE_REF:-origin/main}"
if git rev-parse --verify --quiet "$base_ref" >/dev/null; then
  while IFS=$'\t' read -r status path; do
    [[ -z "$status" ]] && continue
    [[ "$status" == A* ]] || fail "published migrations are append-only: $status $path"
  done < <(git diff --name-status "$base_ref" -- 'migrations/*.sql')
fi

while IFS= read -r path; do
  [[ -e "$path" || -L "$path" ]] || continue
  fail "generated artifact is tracked: $path"
done < <(git ls-files | grep -E '(^app/console/static/|^console/dist/|(^|/)node_modules/|(^|/)(__pycache__|\.pytest_cache|\.mypy_cache|\.ruff_cache|htmlcov|coverage)/|(^|/)\.coverage$|\.(pyc|pyo)$)' || true)

if git grep -nE 'recon-asm/controller:[0-9]+\.[0-9]+\.[0-9]+' -- . ':!README.md' >/dev/null; then
  fail "the application image must come exclusively from ASM_IMAGE"
fi
if grep -qE "^__version__[[:space:]]*=[[:space:]]*['\"][0-9]" src/recon_asm/__init__.py; then
  fail "the Python version must be read from package metadata"
fi
if grep -q '"version"' console/package.json; then
  fail "package.json must not duplicate the pyproject.toml version"
fi

work_marker_pattern='\b(TOD''O|FIX''ME|X''XX|H''ACK)\b'
while IFS= read -r marker; do
  [[ "$marker" =~ (https?://|#[0-9]+|[A-Z]+-[0-9]+) ]] \
    || fail "work marker has no traceable reference: $marker"
done < <(git grep -nEI "$work_marker_pattern" -- \
  ':!console/src/generated/api.ts' ':!contracts/openapi.json' \
  ':!AGENTS.md' ':!**/AGENTS.md' || true)

secret_pattern='-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KE''Y-----|AKI''A[0-9A-Z]{16}|gh''[pousr]_[A-Za-z0-9]{30,}|xo''x[baprs]-[A-Za-z0-9-]{20,}'
if git grep -nEI -- "$secret_pattern" -- . >/dev/null; then
  fail "possible secret in a tracked file"
fi

private_environment_pattern='/home/[A-Za-z0-9._-]+/(Projects|Proyectos|Downloads|Descargas)/|/Users/[A-Za-z0-9._-]+/(Projects|Downloads|Desktop)/|[A-Za-z0-9._%+-]+@(gmail\.com|hotmail\.com|outlook\.com|localhost)'
if git grep -I -n -E -- "$private_environment_pattern" -- . >/dev/null; then
  fail "a personal path or email remains in the public tree"
fi

if ((failed)); then
  exit 1
fi
echo "repo-guard: ok"
