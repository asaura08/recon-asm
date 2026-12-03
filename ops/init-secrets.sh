#!/usr/bin/env bash
set -Eeuo pipefail

readonly PROJECT_DIR="${PROJECT_DIR:-/opt/recon-asm}"
readonly SECRETS_DIR="$PROJECT_DIR/secrets"
readonly APP_UID="${APP_UID:-10001}"
readonly APP_GID="${APP_GID:-10001}"
readonly SCANNER_GID="${SCANNER_GID:-10002}"

[[ "$EUID" -eq 0 ]] || { echo "run as root" >&2; exit 1; }
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }
[[ -d "$PROJECT_DIR" && ! -L "$PROJECT_DIR" ]] || {
  echo "invalid PROJECT_DIR: $PROJECT_DIR" >&2
  exit 1
}

install -d -o root -g root -m 0750 "$SECRETS_DIR"
chown root:"$APP_GID" "$SECRETS_DIR"

create_secret() {
  local name="$1"
  local owner="$2"
  local group="$3"
  local mode="$4"
  local path="$SECRETS_DIR/$name"
  if [[ ! -e "$path" ]]; then
    umask 077
    openssl rand -base64 48 >"$path"
  fi
  [[ -f "$path" && ! -L "$path" ]] || { echo "invalid secret: $path" >&2; exit 1; }
  chown "$owner:$group" "$path"
  chmod "$mode" "$path"
}

create_secret postgres_password root root 0600
for name in runtime_password api_database_password api_token redis_password; do
  create_secret "$name" root "$APP_GID" 0640
done

webhook="$SECRETS_DIR/webhook_url"
if [[ ! -e "$webhook" ]]; then
  install -o root -g root -m 0640 /dev/null "$webhook"
fi
[[ -f "$webhook" && ! -L "$webhook" ]] || { echo "invalid secret: $webhook" >&2; exit 1; }
chown root:"$APP_GID" "$webhook"
chmod 0640 "$webhook"

bbot_secrets="$SECRETS_DIR/bbot_secrets.yml"
if [[ ! -e "$bbot_secrets" ]]; then
  printf '{}\n' >"$bbot_secrets"
fi
[[ -f "$bbot_secrets" && ! -L "$bbot_secrets" ]] || {
  echo "invalid secret: $bbot_secrets" >&2
  exit 1
}
chown root:"$SCANNER_GID" "$bbot_secrets"
chmod 0640 "$bbot_secrets"

redis_password="$(<"$SECRETS_DIR/redis_password")"
[[ "$redis_password" != *[$'\r\n\t ']* ]] || {
  echo "redis password contains unsupported whitespace" >&2
  exit 1
}
redis_acl="$SECRETS_DIR/redis_acl"
umask 077
{
  printf 'user default off\n'
  printf 'user asm on >%s ~asm:* +ping +lpush +ltrim +brpop +client|setinfo\n' "$redis_password"
} >"$redis_acl.tmp"
chown root:"$APP_GID" "$redis_acl.tmp"
chmod 0640 "$redis_acl.tmp"
mv -f "$redis_acl.tmp" "$redis_acl"

echo "secrets initialized without rotation in $SECRETS_DIR"
