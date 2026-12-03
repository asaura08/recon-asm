#!/usr/bin/env bash
set -Eeuo pipefail

readonly PROJECT_DIR="/opt/recon-asm"
readonly APPLY_SCRIPT="$PROJECT_DIR/ops/apply-egress-firewall.sh"
readonly MIGRATION_SCRIPT="$PROJECT_DIR/ops/apply-migrations.sh"
readonly ROLE_SCRIPT="$PROJECT_DIR/ops/init-runtime-role.sh"
readonly SECRETS_SCRIPT="$PROJECT_DIR/ops/init-secrets.sh"
readonly IMAGE_ENV="$PROJECT_DIR/.deploy/image.env"
readonly UNIT="recon-asm-egress-firewall.service"
readonly RUNTIME_UNIT="recon-asm.service"

[[ "$EUID" -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
[[ -x "$APPLY_SCRIPT" ]] || { echo "$APPLY_SCRIPT must be executable" >&2; exit 1; }
[[ -f "$IMAGE_ENV" ]] || { echo "$IMAGE_ENV must identify the deployed image" >&2; exit 1; }
[[ "$(stat -c '%u' "$PROJECT_DIR")" == 0 ]] || { echo "$PROJECT_DIR must be root-owned" >&2; exit 1; }
if find "$PROJECT_DIR/ops" -maxdepth 0 -perm /022 -print -quit | grep -q .; then
  echo "$PROJECT_DIR/ops must not be group/world writable" >&2
  exit 1
fi
[[ ! -L "$APPLY_SCRIPT" && "$(stat -c '%u' "$APPLY_SCRIPT")" == 0 ]] || {
  echo "$APPLY_SCRIPT must be a root-owned regular file" >&2
  exit 1
}
if find "$APPLY_SCRIPT" -maxdepth 0 -perm /022 -print -quit | grep -q .; then
  echo "$APPLY_SCRIPT must not be group/world writable" >&2
  exit 1
fi
for required_script in "$MIGRATION_SCRIPT" "$ROLE_SCRIPT" "$SECRETS_SCRIPT"; do
  [[ -f "$required_script" && ! -L "$required_script" && -x "$required_script" ]] || {
    echo "$required_script must be a regular executable file" >&2
    exit 1
  }
  [[ "$(stat -c '%u' "$required_script")" == 0 ]] || {
    echo "$required_script must be root-owned" >&2
    exit 1
  }
  if find "$required_script" -maxdepth 0 -perm /022 -print -quit | grep -q .; then
    echo "$required_script must not be group/world writable" >&2
    exit 1
  fi
done

cat >"/etc/systemd/system/$UNIT" <<EOF
[Unit]
Description=Private and metadata egress guard for Recon ASM containers
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target
PartOf=docker.service

[Service]
Type=oneshot
ExecStart=$APPLY_SCRIPT
ExecReload=$APPLY_SCRIPT
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target docker.service
EOF

cat >"/etc/systemd/system/$RUNTIME_UNIT" <<EOF
[Unit]
Description=Recon ASM controller
Requires=docker.service $UNIT
After=docker.service $UNIT
PartOf=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=$PROJECT_DIR
ExecStartPre=$SECRETS_SCRIPT
ExecStartPre=/usr/bin/docker compose --env-file $IMAGE_ENV up -d postgres redis
ExecStartPre=/usr/bin/docker compose --env-file $IMAGE_ENV run --rm migrate
ExecStartPre=/usr/bin/docker compose --env-file $IMAGE_ENV run --rm init-runtime-role
ExecStartPre=/usr/bin/docker compose --env-file $IMAGE_ENV run --rm init-evidence
ExecStartPre=/usr/bin/docker compose --env-file $IMAGE_ENV run --rm init-scope-config
ExecStart=/usr/bin/docker compose --env-file $IMAGE_ENV up -d --no-deps scheduler worker scope-importer api dashboard
ExecStop=/usr/bin/docker compose --env-file $IMAGE_ENV stop -t 30 dashboard api scope-importer worker scheduler redis postgres
TimeoutStartSec=60min
TimeoutStopSec=2min

[Install]
WantedBy=multi-user.target docker.service
EOF

systemctl daemon-reload
systemctl enable "$UNIT" "$RUNTIME_UNIT"
systemctl start "$UNIT"
systemctl is-active --quiet "$UNIT"
echo "installed $UNIT and $RUNTIME_UNIT"
