#!/bin/sh
set -u

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ENV_FILE="$SCRIPT_DIR/state.env"
# shellcheck source=/dev/null
[ -f "$ENV_FILE" ] && . "$ENV_FILE"

IFACE="${IFACE:-wlan0}"
TARGET_SSID="${SSID:-eduroam}"
LOG=/tmp/glkvm-8021x-rollback.log
exec >> "$LOG" 2>&1
echo "=== ROLLBACK START $(date) ==="

for pf in /tmp/glkvm-8021x-dms.pid /tmp/glkvm-8021x-wpacli.pid /tmp/glkvm-8021x-udhcpc.pid /tmp/glkvm-8021x-wpa.pid; do
  if [ -f "$pf" ]; then
    _pid=$(cat "$pf" 2>/dev/null || true)
    [ -n "$_pid" ] && kill "$_pid" 2>/dev/null || true
    rm -f "$pf"
  fi
done
rm -f /tmp/glkvm-8021x-confirm /tmp/glkvm-8021x-noip.count
pkill -x wpa_supplicant 2>/dev/null || true
sleep 1

[ -f "$SCRIPT_DIR/backups/wpa_supplicant.conf" ] && cp -a "$SCRIPT_DIR/backups/wpa_supplicant.conf" /etc/wpa_supplicant.conf
[ -f "$SCRIPT_DIR/backups/$TARGET_SSID.config" ] && cp -a "$SCRIPT_DIR/backups/$TARGET_SSID.config" "/etc/kvmd/user/connman/$TARGET_SSID.config"

ip addr flush dev "$IFACE" 2>/dev/null || true
[ -x /etc/init.d/S45connman ] && /etc/init.d/S45connman stop 2>/dev/null || true
sleep 1
pgrep -f "wpa_supplicant -u" >/dev/null 2>&1 || wpa_supplicant -B -u -Dnl80211 -i"$IFACE" -c/etc/wpa_supplicant.conf || true
[ -x /etc/init.d/S45connman ] && /etc/init.d/S45connman start 2>/dev/null || true
[ -x /etc/init.d/S80repeater ] && /etc/init.d/S80repeater start 2>/dev/null || true
[ -x /etc/init.d/S99gl_kvm_monitor ] && /etc/init.d/S99gl_kvm_monitor start 2>/dev/null || true
sleep 4
echo "=== STOCK STATE ==="
wpa_cli -i "$IFACE" status 2>&1 | grep -E "ssid|wpa_state|ip_address" || true
ip -4 -br addr 2>&1 || true
echo "=== ROLLBACK DONE $(date) ==="
