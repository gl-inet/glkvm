#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ENV_FILE="$SCRIPT_DIR/state.env"
# shellcheck source=/dev/null
[ -f "$ENV_FILE" ] && . "$ENV_FILE"

IFACE="${IFACE:-wlan0}"
CHAIN=KVM-WLAN-IN

# Dedicated chain on Wi-Fi interface only; default INPUT policy is untouched.
# Uses individual --dport rules because Buildroot kernels often lack multiport.
for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  "$ipt" -N "$CHAIN" 2>/dev/null || "$ipt" -F "$CHAIN"
  "$ipt" -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  "$ipt" -A "$CHAIN" -p tcp --dport 22 -j DROP
  "$ipt" -A "$CHAIN" -p tcp --dport 80 -j DROP
  "$ipt" -A "$CHAIN" -p tcp --dport 443 -j DROP
  "$ipt" -A "$CHAIN" -p udp --dport 5353 -j DROP
  "$ipt" -A "$CHAIN" -j RETURN
  "$ipt" -C INPUT -i "$IFACE" -j "$CHAIN" 2>/dev/null || "$ipt" -A INPUT -i "$IFACE" -j "$CHAIN"
done

[ -d /etc/dropbear ] && chmod 700 /etc/dropbear
[ -f /etc/kvmd/user/htpasswd ] && chmod 600 /etc/kvmd/user/htpasswd

# Disable SSH password auth only if at least one authorized key is installed.
if [ -s /root/.ssh/authorized_keys ]; then
  mkdir -p /etc/default
  echo 'DROPBEAR_ARGS="-s -g"' > /etc/default/dropbear
  chmod 644 /etc/default/dropbear
  if ! pgrep -f '^/usr/sbin/dropbear .*-s' >/dev/null 2>&1; then
    /etc/init.d/S50dropbear restart
  fi
else
  echo "SKIP: /root/.ssh/authorized_keys is missing or empty; leaving dropbear password auth enabled." >&2
fi

# Disable gl-cloud if jq is available and config exists.
if [ -f /etc/glinet/gl-cloud.conf ] && command -v jq >/dev/null 2>&1; then
  if [ ! -f "$SCRIPT_DIR/backups/gl-cloud.conf" ]; then
    mkdir -p "$SCRIPT_DIR/backups"
    chmod 700 "$SCRIPT_DIR/backups"
    cp -a /etc/glinet/gl-cloud.conf "$SCRIPT_DIR/backups/gl-cloud.conf"
  fi
  if [ "$(jq -r '.enable' /etc/glinet/gl-cloud.conf 2>/dev/null)" = "true" ]; then
    tmp=$(mktemp)
    jq '.enable = false' /etc/glinet/gl-cloud.conf > "$tmp"
    chmod --reference=/etc/glinet/gl-cloud.conf "$tmp" 2>/dev/null || chmod 600 "$tmp"
    mv "$tmp" /etc/glinet/gl-cloud.conf
  fi
fi
[ -x /etc/init.d/S99gl-cloud ] && /etc/init.d/S99gl-cloud stop >/dev/null 2>&1 || true

# Stop writable root web terminal.
[ -x /etc/init.d/S80ttyd ] && /etc/init.d/S80ttyd stop >/dev/null 2>&1 || true

touch "$SCRIPT_DIR/.harden-enabled"
