#!/usr/bin/env bash
set -Eeuo pipefail

umask 077

BACKUP_DIR="${BACKUP_DIR:-/var/backups/recon-asm}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
PROJECT_DIR="${PROJECT_DIR:-/opt/recon-asm}"
COMPOSE_FILE="${COMPOSE_FILE:-${PROJECT_DIR}/compose.yaml}"
IMAGE_ENV="${IMAGE_ENV:-${PROJECT_DIR}/.deploy/image.env}"
POSTGRES_SERVICE="${POSTGRES_SERVICE:-postgres}"
POSTGRES_DB="${POSTGRES_DB:-asm}"
POSTGRES_USER="${POSTGRES_USER:-asm}"
DUMP_COMPRESSION="${DUMP_COMPRESSION:-6}"
COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-recon-asm}"

readonly BACKUP_PREFIX="recon-asm"
readonly ROOT_MARKER=".recon-asm-backup-root"
readonly SET_MARKER=".recon-asm-backup-set"

log() {
  printf '%s %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*" >&2
}

die() {
  log "ERROR: $*"
  exit 1
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

validate_identifier() {
  local label="$1"
  local value="$2"

  [[ "$value" =~ ^[A-Za-z0-9_.-]+$ ]] ||
    die "$label contains unsupported characters"
}

validate_backup_dir() {
  local requested="$1"
  local canonical

  [[ "$requested" == /* ]] || die "BACKUP_DIR must be an absolute path"
  [[ "$requested" != *$'\n'* && "$requested" != *$'\r'* ]] ||
    die "BACKUP_DIR must not contain control characters"

  canonical="$(realpath -m -- "$requested")"
  case "$canonical" in
    / | /bin | /boot | /dev | /etc | /home | /opt | /proc | /root | /run | /sbin | /srv | /sys | /tmp | /usr | /var)
      die "refusing unsafe BACKUP_DIR: $canonical"
      ;;
  esac

  printf '%s\n' "$canonical"
}

require_command date
require_command docker
require_command find
require_command flock
require_command install
require_command mktemp
require_command python3
require_command realpath
require_command sha256sum
require_command stat
require_command tar
require_command tr

[[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] || die "RETENTION_DAYS must be an integer"
((RETENTION_DAYS >= 1 && RETENTION_DAYS <= 3650)) ||
  die "RETENTION_DAYS must be between 1 and 3650"
[[ "$DUMP_COMPRESSION" =~ ^[0-9]$ ]] || die "DUMP_COMPRESSION must be between 0 and 9"

validate_identifier POSTGRES_SERVICE "$POSTGRES_SERVICE"
validate_identifier POSTGRES_DB "$POSTGRES_DB"
validate_identifier POSTGRES_USER "$POSTGRES_USER"
validate_identifier COMPOSE_PROJECT_NAME "$COMPOSE_PROJECT_NAME"

[[ "$PROJECT_DIR" == /* && -d "$PROJECT_DIR" ]] ||
  die "PROJECT_DIR is not an absolute directory: $PROJECT_DIR"
[[ "$COMPOSE_FILE" == /* && -f "$COMPOSE_FILE" ]] ||
  die "COMPOSE_FILE is not an absolute regular file: $COMPOSE_FILE"
[[ "$IMAGE_ENV" == /* && -f "$IMAGE_ENV" && ! -L "$IMAGE_ENV" ]] ||
  die "IMAGE_ENV is not an absolute regular file: $IMAGE_ENV"

BACKUP_DIR="$(validate_backup_dir "$BACKUP_DIR")"
if [[ -e "$BACKUP_DIR" && -L "$BACKUP_DIR" ]]; then
  die "BACKUP_DIR must not be a symbolic link: $BACKUP_DIR"
fi

install -d -m 0700 -- "$BACKUP_DIR"
[[ "$(realpath -e -- "$BACKUP_DIR")" == "$BACKUP_DIR" ]] ||
  die "BACKUP_DIR did not resolve to the expected path"
chmod 0700 -- "$BACKUP_DIR"

if [[ ! -e "$BACKUP_DIR/$ROOT_MARKER" ]]; then
  printf 'recon-asm-backup-root-v1\n' >"$BACKUP_DIR/$ROOT_MARKER"
  chmod 0600 -- "$BACKUP_DIR/$ROOT_MARKER"
elif [[ ! -f "$BACKUP_DIR/$ROOT_MARKER" || -L "$BACKUP_DIR/$ROOT_MARKER" ]]; then
  die "invalid backup root marker: $BACKUP_DIR/$ROOT_MARKER"
fi

exec 9>"$BACKUP_DIR/.backup.lock"
flock -n 9 || die "another backup is already running"

compose=(
  docker compose
  --env-file "$IMAGE_ENV"
  --project-name "$COMPOSE_PROJECT_NAME"
  --project-directory "$PROJECT_DIR"
  --file "$COMPOSE_FILE"
)

"${compose[@]}" config --quiet

service_found=false
while IFS= read -r service; do
  if [[ "$service" == "$POSTGRES_SERVICE" ]]; then
    service_found=true
    break
  fi
done < <("${compose[@]}" config --services)
[[ "$service_found" == true ]] ||
  die "Compose service not found: $POSTGRES_SERVICE"

"${compose[@]}" exec -T "$POSTGRES_SERVICE" \
  pg_isready --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" >/dev/null

timestamp="$(date -u +'%Y%m%dT%H%M%SZ')"
set_name="${BACKUP_PREFIX}-${timestamp}"
final_dir="$BACKUP_DIR/$set_name"
[[ ! -e "$final_dir" ]] || die "backup set already exists: $final_dir"

tmp_dir="$(mktemp -d --tmpdir="$BACKUP_DIR" ".${BACKUP_PREFIX}.tmp.XXXXXX")"
chmod 0700 -- "$tmp_dir"

cleanup() {
  local status=$?
  if [[ -n "${tmp_dir:-}" && -d "$tmp_dir" ]]; then
    case "$tmp_dir" in
      "$BACKUP_DIR"/."$BACKUP_PREFIX".tmp.*)
        rm -rf --one-file-system -- "$tmp_dir"
        ;;
      *)
        log "refusing to clean unexpected temporary path: $tmp_dir"
        ;;
    esac
  fi
  return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

dump_file="$tmp_dir/database.dump"
log "creating consistent PostgreSQL dump for database $POSTGRES_DB"
"${compose[@]}" exec -T "$POSTGRES_SERVICE" \
  pg_dump \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --format=custom \
  --compress="$DUMP_COMPRESSION" \
  --no-owner \
  --no-privileges >"$dump_file"

[[ -s "$dump_file" ]] || die "pg_dump produced an empty file"
"${compose[@]}" exec -T "$POSTGRES_SERVICE" pg_restore --list \
  <"$dump_file" >/dev/null

read -r dump_sha256 _ < <(sha256sum -- "$dump_file")
dump_bytes="$(stat -c '%s' -- "$dump_file")"
pg_dump_version="$(
  "${compose[@]}" exec -T "$POSTGRES_SERVICE" pg_dump --version |
    tr -d '\r\n'
)"

scope_state_dir="$PROJECT_DIR/runtime/programs"
scope_lock="$scope_state_dir/.scope-import.lock"
[[ -d "$scope_state_dir" && ! -L "$scope_state_dir" ]] ||
  die "scope state directory is missing or unsafe: $scope_state_dir"
[[ -f "$scope_lock" && ! -L "$scope_lock" ]] ||
  die "scope import lock is missing or unsafe: $scope_lock"
exec 8<"$scope_lock"
flock 8
scope_archive="$tmp_dir/scope-state.tar.gz"
python3 - "$scope_state_dir" "$scope_archive" <<'PY'
from pathlib import Path
import sys
import tarfile

source = Path(sys.argv[1])
destination = Path(sys.argv[2])
for candidate in source.rglob("*"):
    if candidate.is_symlink():
        raise SystemExit(f"refusing symlink in scope state: {candidate}")
with tarfile.open(destination, mode="x:gz", compresslevel=6) as archive:
    archive.add(source, arcname="runtime/programs", recursive=True)
with tarfile.open(destination, mode="r:gz") as archive:
    if not archive.getmembers():
        raise SystemExit("scope state archive is empty")
PY
flock --unlock 8
tar --list --gzip --file "$scope_archive" >/dev/null
read -r scope_sha256 _ < <(sha256sum -- "$scope_archive")
scope_bytes="$(stat -c '%s' -- "$scope_archive")"

{
  printf 'format_version=2\n'
  printf 'created_at_utc=%s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')"
  printf 'database=%s\n' "$POSTGRES_DB"
  printf 'database_user=%s\n' "$POSTGRES_USER"
  printf 'postgres_service=%s\n' "$POSTGRES_SERVICE"
  printf 'compose_project=%s\n' "$COMPOSE_PROJECT_NAME"
  printf 'dump_format=postgresql-custom\n'
  printf 'dump_file=database.dump\n'
  printf 'dump_bytes=%s\n' "$dump_bytes"
  printf 'dump_sha256=%s\n' "$dump_sha256"
  printf 'scope_state_file=scope-state.tar.gz\n'
  printf 'scope_state_bytes=%s\n' "$scope_bytes"
  printf 'scope_state_sha256=%s\n' "$scope_sha256"
  printf 'pg_dump_version=%s\n' "$pg_dump_version"
} >"$tmp_dir/manifest.txt"

printf 'recon-asm-backup-set-v1\n' >"$tmp_dir/$SET_MARKER"
(
  cd "$tmp_dir"
  sha256sum -- database.dump scope-state.tar.gz manifest.txt "$SET_MARKER" >SHA256SUMS
)
chmod 0600 -- "$tmp_dir/database.dump" "$tmp_dir/scope-state.tar.gz" "$tmp_dir/manifest.txt" \
  "$tmp_dir/$SET_MARKER" "$tmp_dir/SHA256SUMS"

mv -- "$tmp_dir" "$final_dir"
tmp_dir=""
log "backup completed: $final_dir"

while IFS= read -r -d '' candidate; do
  candidate_name="${candidate##*/}"
  [[ "$candidate_name" =~ ^recon-asm-[0-9]{8}T[0-9]{6}Z$ ]] || continue
  [[ -f "$candidate/$SET_MARKER" && ! -L "$candidate/$SET_MARKER" ]] || {
    log "skipping unmarked retention candidate: $candidate"
    continue
  }

  resolved_candidate="$(realpath -e -- "$candidate")"
  [[ "${resolved_candidate%/*}" == "$BACKUP_DIR" ]] || {
    log "skipping retention candidate outside backup root: $candidate"
    continue
  }
  [[ "$resolved_candidate" != "$final_dir" ]] || continue

  log "removing expired backup set: $resolved_candidate"
  rm -rf --one-file-system -- "$resolved_candidate"
done < <(
  find "$BACKUP_DIR" \
    -mindepth 1 -maxdepth 1 \
    -type d -name 'recon-asm-????????T??????Z' \
    -mtime "+$RETENTION_DAYS" -print0
)
