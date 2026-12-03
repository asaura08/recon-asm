#!/usr/bin/env bash
set -Eeuo pipefail

umask 022

readonly PROJECT_DIR="/opt/recon-asm"
readonly COMPOSE_FILE="$PROJECT_DIR/compose.yaml"
readonly IMAGE_ENV="$PROJECT_DIR/.deploy/image.env"
readonly BACKUP_SCRIPT="$PROJECT_DIR/ops/backup.sh"
readonly SECURITY_RUNBOOK="$PROJECT_DIR/ops/SECURITY.md"
readonly UNIT_DIR="/etc/systemd/system"
readonly ENV_DIR="/etc/recon-asm"
readonly ENV_FILE="$ENV_DIR/backup.env"
readonly SERVICE_NAME="recon-asm-backup.service"
readonly TIMER_NAME="recon-asm-backup.timer"

BACKUP_DIR="${BACKUP_DIR:-/var/backups/recon-asm}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
POSTGRES_SERVICE="${POSTGRES_SERVICE:-postgres}"
POSTGRES_DB="${POSTGRES_DB:-asm}"
POSTGRES_USER="${POSTGRES_USER:-asm}"
DUMP_COMPRESSION="${DUMP_COMPRESSION:-6}"
COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-recon-asm}"
SCOPE_GROUP_NAME="${SCOPE_GROUP_NAME:-recon-asm-scope}"
SCOPE_GROUP_GID="${SCOPE_GROUP_GID:-10001}"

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

validate_privileged_path() {
  local path="$1"

  [[ ! -L "$path" ]] || die "privileged path must not be a symlink: $path"
  [[ "$(stat -c '%u' -- "$path")" == 0 ]] ||
    die "privileged path must be owned by root: $path"
  if find "$path" -maxdepth 0 -perm /022 -print -quit | grep -q .; then
    die "privileged path must not be writable by group or others: $path"
  fi
}

[[ "$EUID" -eq 0 ]] || die "run this installer as root"

require_command bash
require_command date
require_command docker
require_command find
require_command getent
require_command grep
require_command groupadd
require_command install
require_command mktemp
require_command realpath
require_command stat
require_command systemctl
require_command systemd-analyze

[[ "$BACKUP_DIR" =~ ^/[A-Za-z0-9_./-]+$ ]] ||
  die "BACKUP_DIR must be an absolute path without whitespace"
BACKUP_DIR="$(realpath -m -- "$BACKUP_DIR")"
case "$BACKUP_DIR" in
  / | /bin | /boot | /dev | /etc | /home | /opt | /proc | /root | /run | /sbin | /srv | /sys | /tmp | /usr | /var)
    die "refusing unsafe BACKUP_DIR: $BACKUP_DIR"
    ;;
esac

[[ "$RETENTION_DAYS" =~ ^[0-9]+$ ]] || die "RETENTION_DAYS must be an integer"
((RETENTION_DAYS >= 1 && RETENTION_DAYS <= 3650)) ||
  die "RETENTION_DAYS must be between 1 and 3650"
[[ "$DUMP_COMPRESSION" =~ ^[0-9]$ ]] || die "DUMP_COMPRESSION must be between 0 and 9"
validate_identifier POSTGRES_SERVICE "$POSTGRES_SERVICE"
validate_identifier POSTGRES_DB "$POSTGRES_DB"
validate_identifier POSTGRES_USER "$POSTGRES_USER"
validate_identifier COMPOSE_PROJECT_NAME "$COMPOSE_PROJECT_NAME"
validate_identifier SCOPE_GROUP_NAME "$SCOPE_GROUP_NAME"
[[ "$SCOPE_GROUP_GID" =~ ^[0-9]+$ ]] || die "SCOPE_GROUP_GID must be numeric"
((SCOPE_GROUP_GID >= 1 && SCOPE_GROUP_GID <= 60000)) ||
  die "SCOPE_GROUP_GID must be between 1 and 60000"

scope_group_record="$(getent group "$SCOPE_GROUP_NAME" || true)"
scope_gid_record="$(getent group "$SCOPE_GROUP_GID" || true)"
if [[ -n "$scope_group_record" ]]; then
  IFS=: read -r scope_group _ scope_group_gid _ <<<"$scope_group_record"
  [[ "$scope_group_gid" == "$SCOPE_GROUP_GID" ]] ||
    die "$SCOPE_GROUP_NAME exists with GID $scope_group_gid, expected $SCOPE_GROUP_GID"
elif [[ -n "$scope_gid_record" ]]; then
  IFS=: read -r scope_group _ _ _ <<<"$scope_gid_record"
else
  groupadd --gid "$SCOPE_GROUP_GID" "$SCOPE_GROUP_NAME"
  scope_group="$SCOPE_GROUP_NAME"
fi

[[ -d "$PROJECT_DIR" ]] || die "project is not installed at $PROJECT_DIR"
[[ -f "$COMPOSE_FILE" ]] || die "Compose file not found: $COMPOSE_FILE"
[[ -f "$IMAGE_ENV" ]] || die "deployed image file not found: $IMAGE_ENV"
[[ -f "$BACKUP_SCRIPT" ]] || die "backup script not found: $BACKUP_SCRIPT"
[[ -f "$SECURITY_RUNBOOK" ]] || die "security runbook not found: $SECURITY_RUNBOOK"

validate_privileged_path "$PROJECT_DIR"
validate_privileged_path "$PROJECT_DIR/ops"
validate_privileged_path "$BACKUP_SCRIPT"
validate_privileged_path "$COMPOSE_FILE"
validate_privileged_path "$IMAGE_ENV"
if [[ -e "$PROJECT_DIR/.env" ]]; then
  validate_privileged_path "$PROJECT_DIR/.env"
fi
chmod 0750 -- "$BACKUP_SCRIPT"
bash -n "$BACKUP_SCRIPT"

docker compose version >/dev/null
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

log "checking PostgreSQL readiness and dump permissions"
"${compose[@]}" exec -T "$POSTGRES_SERVICE" \
  pg_isready --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" >/dev/null
"${compose[@]}" exec -T "$POSTGRES_SERVICE" \
  pg_dump \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  --schema-only \
  --no-owner \
  --no-privileges >/dev/null

install -d -m 0755 -- "$ENV_DIR"
install -d -m 0700 -- "$BACKUP_DIR"

tmp_dir="$(mktemp -d)"
cleanup() {
  local status=$?
  rm -rf -- "$tmp_dir"
  return "$status"
}
trap cleanup EXIT

cat >"$tmp_dir/backup.env" <<EOF
BACKUP_DIR=$BACKUP_DIR
RETENTION_DAYS=$RETENTION_DAYS
PROJECT_DIR=$PROJECT_DIR
COMPOSE_FILE=$COMPOSE_FILE
IMAGE_ENV=$IMAGE_ENV
POSTGRES_SERVICE=$POSTGRES_SERVICE
POSTGRES_DB=$POSTGRES_DB
POSTGRES_USER=$POSTGRES_USER
DUMP_COMPRESSION=$DUMP_COMPRESSION
COMPOSE_PROJECT_NAME=$COMPOSE_PROJECT_NAME
EOF

cat >"$tmp_dir/$SERVICE_NAME" <<EOF
[Unit]
Description=Recon ASM PostgreSQL backup
Documentation=file://$SECURITY_RUNBOOK
Wants=docker.service
After=docker.service
ConditionPathExists=$COMPOSE_FILE

[Service]
Type=oneshot
User=root
Group=root
SupplementaryGroups=$scope_group
EnvironmentFile=$ENV_FILE
Environment=DOCKER_CONFIG=/run/recon-asm-backup
RuntimeDirectory=recon-asm-backup
RuntimeDirectoryMode=0700
WorkingDirectory=$PROJECT_DIR
ExecStart=$BACKUP_SCRIPT
UMask=0077
TimeoutStartSec=45min
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateNetwork=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=$BACKUP_DIR
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX
SystemCallArchitectures=native
EOF

cat >"$tmp_dir/$TIMER_NAME" <<'EOF'
[Unit]
Description=Daily Recon ASM PostgreSQL backup

[Timer]
OnCalendar=*-*-* 03:15:00
RandomizedDelaySec=30min
Persistent=yes
AccuracySec=1min
Unit=recon-asm-backup.service

[Install]
WantedBy=timers.target
EOF

install -m 0644 -- "$tmp_dir/backup.env" "$ENV_FILE"
systemd-analyze verify \
  "$tmp_dir/$SERVICE_NAME" \
  "$tmp_dir/$TIMER_NAME"
install -m 0644 -- "$tmp_dir/$SERVICE_NAME" "$UNIT_DIR/$SERVICE_NAME"
install -m 0644 -- "$tmp_dir/$TIMER_NAME" "$UNIT_DIR/$TIMER_NAME"

systemctl daemon-reload
systemctl enable --now "$TIMER_NAME"
systemctl is-enabled --quiet "$TIMER_NAME" || die "timer was not enabled"
systemctl is-active --quiet "$TIMER_NAME" || die "timer is not active"

log "installed and enabled $TIMER_NAME"
systemctl list-timers "$TIMER_NAME" --no-pager
log "run an initial backup with: systemctl start $SERVICE_NAME"
