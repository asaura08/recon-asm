#!/usr/bin/env bash
set -Eeuo pipefail

scope_file="${1:-}"
remote="${2:-${ASM_DEPLOY_HOST:-}}"
remote_root="${ASM_DEPLOY_PATH:-/opt/recon-asm}"
remote_inbox="$remote_root/scope-inbox/incoming"

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

[[ -n "$scope_file" ]] || die "usage: $0 SCOPE.csv [user@host]"
[[ -f "$scope_file" && ! -L "$scope_file" ]] ||
  die "scope input must be a regular, non-symlinked file"
[[ "$remote" =~ ^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$ ]] ||
  die "remote must have the form user@host (or set ASM_DEPLOY_HOST)"
[[ "$remote_root" =~ ^/[A-Za-z0-9_./-]+$ ]] || die "ASM_DEPLOY_PATH is invalid"

filename="${scope_file##*/}"
[[ "$filename" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*\.[cC][sS][vV]$ ]] ||
  die "CSV filename may only contain letters, digits, dot, underscore and dash"

temporary_name=".${filename}.$$.part"
scp -F /dev/null -- "$scope_file" "$remote:$remote_inbox/$temporary_name"
ssh -F /dev/null -- "$remote" \
  "if test -e '$remote_inbox/$filename'; then rm -- '$remote_inbox/$temporary_name'; exit 1; fi; mv -- '$remote_inbox/$temporary_name' '$remote_inbox/$filename'"

printf 'Uploaded %s. The scope importer will validate and archive it automatically.\n' "$filename"
printf 'Check: ops/verify-production.sh --host %s\n' "$remote"
