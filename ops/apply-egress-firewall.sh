#!/usr/bin/env bash
set -Eeuo pipefail

readonly EGRESS_CHAIN="RECON_ASM_EGRESS"
readonly INPUT_CHAIN="RECON_ASM_INPUT"
readonly BLOCKED=(
  "0.0.0.0/8" "10.0.0.0/8" "100.64.0.0/10" "127.0.0.0/8"
  "169.254.0.0/16" "172.16.0.0/12" "192.0.0.0/24" "192.0.2.0/24"
  "192.168.0.0/16" "198.18.0.0/15" "198.51.100.0/24"
  "203.0.113.0/24" "224.0.0.0/4" "240.0.0.0/4"
)

[[ "$EUID" -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
for command_name in iptables iptables-restore mktemp; do
  command -v "$command_name" >/dev/null || { echo "$command_name is required" >&2; exit 1; }
done

ensure_ipv4_chain() {
  local table_chain="$1"
  if ! iptables -w -nL "$table_chain" >/dev/null 2>&1; then
    iptables -w -N "$table_chain"
    # First installation is fail-closed even if rule generation fails later.
    iptables -w -A "$table_chain" -j REJECT
  fi
}

ensure_ipv4_chain "$EGRESS_CHAIN"
ensure_ipv4_chain "$INPUT_CHAIN"
iptables -w -C DOCKER-USER -j "$EGRESS_CHAIN" 2>/dev/null || \
  iptables -w -I DOCKER-USER 1 -j "$EGRESS_CHAIN"
iptables -w -C INPUT -j "$INPUT_CHAIN" 2>/dev/null || \
  iptables -w -I INPUT 1 -j "$INPUT_CHAIN"

rules_file="$(mktemp /run/recon-asm-firewall.XXXXXX)"
cleanup() { rm -f -- "$rules_file"; }
trap cleanup EXIT
chmod 0600 "$rules_file"

{
  printf '*filter\n'
  printf -- '-F %s\n' "$EGRESS_CHAIN"
  printf -- '-A %s -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n' "$EGRESS_CHAIN"
  printf -- '-A %s -s 172.30.80.20/32 -d 172.30.80.10/32 -p tcp --dport 5432 -j RETURN\n' "$EGRESS_CHAIN"
  printf -- '-A %s -s 172.30.80.30/32 -d 172.30.80.10/32 -p tcp --dport 5432 -j RETURN\n' "$EGRESS_CHAIN"
  printf -- '-A %s -s 172.30.82.40/32 -d 172.30.82.10/32 -p tcp --dport 5432 -j RETURN\n' "$EGRESS_CHAIN"
  printf -- '-A %s -s 172.30.83.20/32 -d 172.30.83.10/32 -p tcp --dport 6379 -j RETURN\n' "$EGRESS_CHAIN"
  printf -- '-A %s -s 172.30.83.30/32 -d 172.30.83.10/32 -p tcp --dport 6379 -j RETURN\n' "$EGRESS_CHAIN"
  printf -- '-A %s -s 172.30.84.20/32 -d 172.30.84.10/32 -p tcp --dport 8000 -j RETURN\n' "$EGRESS_CHAIN"
  for source in \
    172.30.80.20 172.30.80.30 \
    172.30.81.30 172.30.81.40 \
    172.30.82.40 \
    172.30.83.20 172.30.83.30 \
    172.30.84.10 172.30.84.20; do
    for destination in "${BLOCKED[@]}"; do
      printf -- '-A %s -s %s/32 -d %s -j REJECT\n' "$EGRESS_CHAIN" "$source" "$destination"
    done
  done
  # The dashboard joins a non-internal bridge only so Docker can publish its
  # loopback port. It must never initiate traffic over that default route.
  printf -- '-A %s -s 172.30.81.20/32 -j REJECT\n' "$EGRESS_CHAIN"
  printf -- '-A %s -j RETURN\n' "$EGRESS_CHAIN"

  printf -- '-F %s\n' "$INPUT_CHAIN"
  for bridge in br-asm-data br-asm-egress br-asm-admin br-asm-queue br-asm-ui; do
    printf -- '-A %s -i %s -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n' "$INPUT_CHAIN" "$bridge"
    printf -- '-A %s -i %s -j REJECT\n' "$INPUT_CHAIN" "$bridge"
  done
  printf -- '-A %s -j RETURN\n' "$INPUT_CHAIN"
  printf 'COMMIT\n'
} >"$rules_file"

# A table commit swaps the generated rules as one update, so neither managed
# chain is live in an empty state.
iptables-restore --wait 10 --noflush <"$rules_file"
iptables -w -C DOCKER-USER -j "$EGRESS_CHAIN" >/dev/null
iptables -w -C INPUT -j "$INPUT_CHAIN" >/dev/null

# Compose disables IPv6 on every project bridge. These rules retain a
# fail-closed boundary if a Docker or host default later enables it.
if command -v ip6tables >/dev/null 2>&1; then
  ip6tables -w -N RECON_ASM_INPUT6 2>/dev/null || true
  ip6tables -w -C INPUT -j RECON_ASM_INPUT6 2>/dev/null || \
    ip6tables -w -I INPUT 1 -j RECON_ASM_INPUT6
  ip6tables -w -F RECON_ASM_INPUT6
  ip6tables -w -A RECON_ASM_INPUT6 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
  for bridge in br-asm-data br-asm-egress br-asm-admin br-asm-queue br-asm-ui; do
    ip6tables -w -A RECON_ASM_INPUT6 -i "$bridge" -j REJECT
  done
  ip6tables -w -A RECON_ASM_INPUT6 -j RETURN
  if ip6tables -w -nL DOCKER-USER >/dev/null 2>&1; then
    ip6tables -w -N RECON_ASM_EGRESS6 2>/dev/null || true
    ip6tables -w -C DOCKER-USER -j RECON_ASM_EGRESS6 2>/dev/null || \
      ip6tables -w -I DOCKER-USER 1 -j RECON_ASM_EGRESS6
    ip6tables -w -F RECON_ASM_EGRESS6
    ip6tables -w -A RECON_ASM_EGRESS6 -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    for bridge in br-asm-data br-asm-egress br-asm-admin br-asm-queue br-asm-ui; do
      ip6tables -w -A RECON_ASM_EGRESS6 -i "$bridge" -j REJECT
    done
    ip6tables -w -A RECON_ASM_EGRESS6 -j RETURN
  fi
fi
