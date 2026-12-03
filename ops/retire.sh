#!/usr/bin/env bash
set -Eeuo pipefail

project_dir="${PROJECT_DIR:-/opt/recon-asm}"
backup_dir="${BACKUP_DIR:-/var/backups/recon-asm}"
project_name="${COMPOSE_PROJECT_NAME:-recon-asm}"
unit_dir="${ASM_RETIRE_UNIT_DIR:-/etc/systemd/system}"
config_dir="${ASM_RETIRE_CONFIG_DIR:-/etc/recon-asm}"
drain_timeout="${ASM_RETIRE_DRAIN_SECONDS:-900}"
drain_interval="${ASM_RETIRE_DRAIN_INTERVAL:-15}"
purge_data=0
purge_images=0
purge_build_cache=0
remove_source=0
skip_backup=0
backup_created=0
force_active_jobs=0
dry_run=0
confirmation=""

readonly runtime_unit="recon-asm.service"
readonly firewall_unit="recon-asm-egress-firewall.service"
readonly backup_service="recon-asm-backup.service"
readonly backup_timer="recon-asm-backup.timer"

usage() {
  cat <<'EOF'
usage: ops/retire.sh [options]

Safely stop and disable Recon ASM. Data, images, build cache and source are
preserved unless their explicit purge flags are supplied.

  --project-dir PATH       installation root (default: /opt/recon-asm)
  --backup-dir PATH        backup root (default: /var/backups/recon-asm)
  --skip-backup            do not create the default final backup
  --drain-timeout SECONDS  wait for executing jobs (default: 900)
  --force-active-jobs      retire even if executing jobs do not drain
  --purge-data             delete Compose volumes, backups, secrets and state
  --purge-images           delete recon-asm/controller images
  --purge-build-cache      prune the host-wide Docker build cache
  --remove-source          delete the project directory after shutdown
  --confirm recon-asm      required by every purge/remove option
  --dry-run                print mutating commands without executing them
EOF
}

die() {
  printf 'retire: %s\n' "$*" >&2
  exit 1
}

run() {
  if ((dry_run)); then
    printf 'DRY-RUN'
    printf ' %q' "$@"
    printf '\n'
    return 0
  fi
  "$@"
}

while (($#)); do
  case "$1" in
    --project-dir) (($# >= 2)) || die "--project-dir requires a value"; project_dir="$2"; shift 2 ;;
    --backup-dir) (($# >= 2)) || die "--backup-dir requires a value"; backup_dir="$2"; shift 2 ;;
    --skip-backup) skip_backup=1; shift ;;
    --drain-timeout) (($# >= 2)) || die "--drain-timeout requires a value"; drain_timeout="$2"; shift 2 ;;
    --force-active-jobs) force_active_jobs=1; shift ;;
    --purge-data) purge_data=1; shift ;;
    --purge-images) purge_images=1; shift ;;
    --purge-build-cache) purge_build_cache=1; shift ;;
    --remove-source) remove_source=1; shift ;;
    --confirm) (($# >= 2)) || die "--confirm requires a value"; confirmation="$2"; shift 2 ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 2 ;;
  esac
done

[[ "$project_dir" =~ ^/[A-Za-z0-9_./-]+$ ]] || die "invalid project directory"
[[ "$backup_dir" =~ ^/[A-Za-z0-9_./-]+$ ]] || die "invalid backup directory"
[[ "$project_name" =~ ^[A-Za-z0-9_.-]+$ ]] || die "invalid Compose project name"
[[ "$unit_dir" =~ ^/[A-Za-z0-9_./-]+$ ]] || die "invalid systemd unit directory"
[[ "$config_dir" =~ ^/[A-Za-z0-9_./-]+$ ]] || die "invalid configuration directory"
[[ "$drain_timeout" =~ ^[0-9]+$ ]] || die "drain timeout must be a non-negative integer"
[[ "$drain_interval" =~ ^[1-9][0-9]*$ ]] || die "drain interval must be a positive integer"
for command_name in docker systemctl iptables ss find flock grep realpath tr; do
  command -v "$command_name" >/dev/null || die "$command_name is required"
done
project_dir="$(realpath -m -- "$project_dir")"
backup_dir="$(realpath -m -- "$backup_dir")"
unit_dir="$(realpath -m -- "$unit_dir")"
config_dir="$(realpath -m -- "$config_dir")"
case "$project_dir" in
  /|/bin|/boot|/dev|/etc|/home|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var)
    die "refusing unsafe project directory: $project_dir"
    ;;
esac
case "$backup_dir" in
  /|/bin|/boot|/dev|/etc|/home|/opt|/proc|/root|/run|/sbin|/srv|/sys|/tmp|/usr|/var)
    die "refusing unsafe backup directory: $backup_dir"
    ;;
esac

if ((purge_data || purge_images || purge_build_cache || remove_source)); then
  [[ "$confirmation" == "recon-asm" ]] ||
    die "destructive options require --confirm recon-asm"
fi
if ((purge_data && skip_backup)); then
  die "--purge-data cannot be combined with --skip-backup"
fi
if [[ "${ASM_RETIRE_TESTING:-0}" != "1" ]]; then
  [[ "$EUID" -eq 0 ]] || die "run as root"
fi
[[ -d "$project_dir" && ! -L "$project_dir" ]] || die "unsafe or missing project directory"

compose_file="$project_dir/compose.yaml"
image_env="$project_dir/.deploy/image.env"
[[ -f "$compose_file" && ! -L "$compose_file" ]] || die "missing compose.yaml"
[[ -f "$image_env" && ! -L "$image_env" ]] || die "missing .deploy/image.env"

exec 9>"$project_dir/.retire.lock"
flock -n 9 || die "another retirement is already running"

compose=(
  docker compose
  --env-file "$image_env"
  --project-name "$project_name"
  --project-directory "$project_dir"
  --file "$compose_file"
)
"${compose[@]}" config --quiet

other_container_names() {
  local name owner
  while read -r name owner; do
    [[ -n "$name" ]] || continue
    [[ "$owner" == "$project_name" ]] || printf '%s\n' "$name"
  done < <(docker ps -a --format '{{.Names}} {{.Label "com.docker.compose.project"}}')
}

if ((purge_build_cache)); then
  unrelated_containers="$(other_container_names)"
  [[ -z "$unrelated_containers" ]] ||
    die "refusing host-wide build-cache prune while unrelated containers exist: $unrelated_containers"
fi

mapfile -t reported_services < <("${compose[@]}" ps --status running --services)
running_services=()
for service in "${reported_services[@]}"; do
  [[ -n "$service" ]] && running_services+=("$service")
done
postgres_running=0
for service in "${running_services[@]}"; do
  [[ "$service" == "postgres" ]] && postgres_running=1
done

if ((${#running_services[@]} > 0 && postgres_running == 0 && skip_backup == 0)); then
  die "services are running without PostgreSQL; refusing an unbacked retirement"
fi

active_jobs() {
  "${compose[@]}" exec -T postgres psql --username asm --dbname asm \
    --tuples-only --no-align --command \
    "SELECT count(*) FROM jobs WHERE state IN ('leased','running');" 2>/dev/null |
    tr -d '[:space:]'
}

if ((postgres_running)); then
  if ! job_count="$(active_jobs)" || [[ ! "$job_count" =~ ^[0-9]+$ ]]; then
    die "could not determine executing job count"
  fi
  deadline=$((SECONDS + drain_timeout))
  while ((job_count > 0 && SECONDS < deadline)); do
    printf 'retire: waiting for %s executing jobs\n' "$job_count" >&2
    sleep "$drain_interval"
    if ! job_count="$(active_jobs)" || [[ ! "$job_count" =~ ^[0-9]+$ ]]; then
      die "could not determine executing job count"
    fi
  done
  if ((job_count > 0 && force_active_jobs == 0)); then
    die "$job_count jobs are still executing; use --force-active-jobs only when authorized"
  fi

  if ((skip_backup == 0)); then
    [[ -x "$project_dir/ops/backup.sh" ]] || die "backup script is unavailable"
    if ((dry_run)); then
      printf 'DRY-RUN PROJECT_DIR=%q BACKUP_DIR=%q %q\n' \
        "$project_dir" "$backup_dir" "$project_dir/ops/backup.sh"
    else
      PROJECT_DIR="$project_dir" BACKUP_DIR="$backup_dir" \
        COMPOSE_PROJECT_NAME="$project_name" "$project_dir/ops/backup.sh"
      backup_created=1
    fi
  fi
elif ((skip_backup == 0)); then
  printf 'retire: services already stopped; existing backups are left unchanged\n' >&2
fi

# Stop containers before touching systemd. The installed unit may predate the
# image env file and its ExecStop can no longer parse the current Compose file.
run "${compose[@]}" down --remove-orphans

# Compose only knows resources declared by the current file. Remove stale
# project networks from older deployments by their exact Compose project label.
while IFS= read -r network_name; do
  [[ -n "$network_name" ]] || continue
  run docker network rm -- "$network_name"
done < <(docker network ls \
  --filter "label=com.docker.compose.project=$project_name" --format '{{.Name}}')

for unit in "$backup_timer" "$backup_service" "$runtime_unit" "$firewall_unit"; do
  run systemctl disable "$unit" || true
  run systemctl stop "$unit" || true
  run systemctl reset-failed "$unit" || true
done

remove_chain() {
  local binary="$1"
  local parent="$2"
  local chain="$3"
  command -v "$binary" >/dev/null 2>&1 || return 0
  if ((dry_run)); then
    if "$binary" -w -C "$parent" -j "$chain" >/dev/null 2>&1; then
      run "$binary" -w -D "$parent" -j "$chain"
    fi
  else
    while "$binary" -w -C "$parent" -j "$chain" >/dev/null 2>&1; do
      run "$binary" -w -D "$parent" -j "$chain"
    done
  fi
  if "$binary" -w -nL "$chain" >/dev/null 2>&1; then
    run "$binary" -w -F "$chain"
    run "$binary" -w -X "$chain"
  fi
}

remove_chain iptables DOCKER-USER RECON_ASM_EGRESS
remove_chain iptables INPUT RECON_ASM_INPUT
remove_chain ip6tables DOCKER-USER RECON_ASM_EGRESS6
remove_chain ip6tables INPUT RECON_ASM_INPUT6

for unit_path in \
  "$unit_dir/$runtime_unit" \
  "$unit_dir/$firewall_unit" \
  "$unit_dir/$backup_service" \
  "$unit_dir/$backup_timer"; do
  [[ ! -e "$unit_path" ]] || run rm -f -- "$unit_path"
done
[[ ! -e "$config_dir/backup.env" ]] || run rm -f -- "$config_dir/backup.env"
if [[ -d "$config_dir" ]] && [[ -z "$(find "$config_dir" -mindepth 1 -print -quit)" ]]; then
  run rmdir -- "$config_dir"
fi
run systemctl daemon-reload

if ((purge_data)); then
  run "${compose[@]}" down --volumes --remove-orphans
  while IFS= read -r volume_name; do
    [[ -n "$volume_name" ]] || continue
    run docker volume rm -- "$volume_name"
  done < <(docker volume ls \
    --filter "label=com.docker.compose.project=$project_name" --format '{{.Name}}')
  for state_path in secrets runtime data evidence scope-inbox; do
    if [[ -e "$project_dir/$state_path" || -L "$project_dir/$state_path" ]]; then
      run rm -rf --one-file-system -- "$project_dir/$state_path"
    fi
  done
  while IFS= read -r -d '' env_path; do
    run rm -f -- "$env_path"
  done < <(find "$project_dir" -maxdepth 1 \( -type f -o -type l \) \
    \( -name .env -o -name '.env.*' \) -print0)
  if [[ -e "$backup_dir" || -L "$backup_dir" ]]; then
    run rm -rf --one-file-system -- "$backup_dir"
  fi
fi

if ((purge_images)); then
  while IFS= read -r image; do
    [[ "$image" == recon-asm/controller:* ]] || continue
    run docker image rm -- "$image"
  done < <(docker image ls --format '{{.Repository}}:{{.Tag}}')
fi

if ((purge_build_cache)); then
  containers_after_down="$(docker ps -a --format '{{.Names}}')"
  [[ -z "$containers_after_down" ]] ||
    die "refusing host-wide build-cache prune while any container remains"
  run docker builder prune --all --force
fi

if ((remove_source)); then
  # The shell and lock descriptor can safely keep removed inodes open until exit.
  run rm -rf --one-file-system -- "$project_dir"
fi

if ((dry_run)); then
  printf 'retire: dry run complete; final state was not verified\n'
  exit 0
fi

remaining_containers="$(docker ps -a --filter "label=com.docker.compose.project=$project_name" --format '{{.Names}}')"
[[ -z "$remaining_containers" ]] || die "project containers remain: $remaining_containers"
remaining_networks="$(docker network ls --filter "label=com.docker.compose.project=$project_name" --format '{{.Name}}')"
[[ -z "$remaining_networks" ]] || die "project networks remain: $remaining_networks"
for unit in "$runtime_unit" "$firewall_unit" "$backup_service" "$backup_timer"; do
  if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
    die "unit remains enabled: $unit"
  fi
  if systemctl is-active --quiet "$unit" 2>/dev/null; then
    die "unit remains active: $unit"
  fi
done
for chain in RECON_ASM_EGRESS RECON_ASM_INPUT; do
  ! iptables -w -nL "$chain" >/dev/null 2>&1 || die "firewall chain remains: $chain"
done
if command -v ip6tables >/dev/null 2>&1; then
  for chain in RECON_ASM_EGRESS6 RECON_ASM_INPUT6; do
    ! ip6tables -w -nL "$chain" >/dev/null 2>&1 || die "IPv6 firewall chain remains: $chain"
  done
fi
if ss -H -ltn '( sport = :8000 or sport = :8080 )' | grep -q .; then
  die "a listener remains on port 8000 or 8080"
fi
if ((purge_data)); then
  remaining_volumes="$(docker volume ls --filter "label=com.docker.compose.project=$project_name" --format '{{.Name}}')"
  [[ -z "$remaining_volumes" ]] || die "project volumes remain: $remaining_volumes"
  for state_path in secrets runtime data evidence scope-inbox; do
    if [[ -e "$project_dir/$state_path" || -L "$project_dir/$state_path" ]]; then
      die "state path remains: $project_dir/$state_path"
    fi
  done
  if [[ -d "$project_dir" ]] && find "$project_dir" -maxdepth 1 \
    \( -type f -o -type l \) \( -name .env -o -name '.env.*' \) \
    -print -quit | grep -q .; then
    die "environment file remains in project directory"
  fi
  [[ ! -e "$backup_dir" && ! -L "$backup_dir" ]] || die "backup directory remains: $backup_dir"
fi
if ((purge_images)); then
  if docker image ls --format '{{.Repository}}:{{.Tag}}' | grep -q '^recon-asm/controller:'; then
    die "recon-asm/controller images remain"
  fi
fi

printf 'retire: complete project=%s backup=%s purged_data=%s purged_images=%s\n' \
  "$project_name" "$backup_created" "$purge_data" "$purge_images"
