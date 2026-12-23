#!/bin/sh
set -u

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ENV_FILE="$SCRIPT_DIR/state.env"
# shellcheck source=/dev/null
[ -f "$ENV_FILE" ] && . "$ENV_FILE"

IFACE="${IFACE:-wlan0}"
CHAIN=KVM-WLAN-IN

for ipt in iptables ip6tables; do
  command -v "$ipt" >/dev/null 2>&1 || continue
  while "$ipt" -C INPUT -i "$IFACE" -j "$CHAIN" 2>/dev/null; do
    "$ipt" -D INPUT -i "$IFACE" -j "$CHAIN" 2>/dev/null || true
  done
  "$ipt" -F "$CHAIN" 2>/dev/null || true
  "$ipt" -X "$CHAIN" 2>/dev/null || true
done

rm -f /etc/default/dropbear "$SCRIPT_DIR/.harden-enabled"
[ -x /etc/init.d/S50dropbear ] && /etc/init.d/S50dropbear restart 2>/dev/null || true

if [ -f "$SCRIPT_DIR/backups/gl-cloud.conf" ]; then
  cp -a "$SCRIPT_DIR/backups/gl-cloud.conf" /etc/glinet/gl-cloud.conf
fi
[ -x /etc/init.d/S80ttyd ] && /etc/init.d/S80ttyd start 2>/dev/null || true
[ -x /etc/init.d/S99gl-cloud ] && /etc/init.d/S99gl-cloud start 2>/dev/null || true
