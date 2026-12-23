#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ENV_FILE="$SCRIPT_DIR/state.env"
# shellcheck source=/dev/null
[ -f "$ENV_FILE" ] && . "$ENV_FILE"

IFACE="${IFACE:-wlan0}"
TARGET_SSID="${SSID:-eduroam}"
CONF="$SCRIPT_DIR/wpa_supplicant-8021x.conf"
BACKUP_DIR="$SCRIPT_DIR/backups"
LOG=/tmp/glkvm-8021x-apply.log
WPA_LOG=/tmp/glkvm-8021x-wpa.log
CONFIRM_FILE=/tmp/glkvm-8021x-confirm
DMS_SECS=120

[ -f "$CONF" ] || { echo "ERROR: $CONF missing. Run setup.sh first." >&2; exit 1; }
chmod 600 "$CONF"

# Fail fast before stopping stock Wi-Fi if ca_cert path is missing.
CA_PATH=$(sed -n 's/^[[:space:]]*ca_cert="\([^"]*\)".*/\1/p' "$CONF" | head -n 1 || true)
if [ -n "$CA_PATH" ] && [ ! -f "$CA_PATH" ]; then
  echo "ERROR: Configured ca_cert not found: $CA_PATH" >&2
  exit 1
fi

# One-time baseline backup (idempotent).
if [ ! -f "$BACKUP_DIR/.baseline_complete" ]; then
  mkdir -p "$BACKUP_DIR"
  chmod 700 "$BACKUP_DIR"
  [ -f /etc/wpa_supplicant.conf ] && cp -a /etc/wpa_supplicant.conf "$BACKUP_DIR/wpa_supplicant.conf"
  [ -f /etc/kvmd/user/connman/"$TARGET_SSID".config ] && cp -a /etc/kvmd/user/connman/"$TARGET_SSID".config "$BACKUP_DIR/$TARGET_SSID.config"
  [ -f /etc/glinet/gl-cloud.conf ] && cp -a /etc/glinet/gl-cloud.conf "$BACKUP_DIR/gl-cloud.conf"
  : > "$BACKUP_DIR/.baseline_complete"
fi

rm -f "$CONFIRM_FILE" "$WPA_LOG" "$LOG"
: > "$LOG"
chmod 600 "$LOG" "$WPA_LOG" 2>/dev/null || true

echo "=== APPLY START $(date) ===" >> "$LOG"

# Arm dead-man's switch when no wired eth0 IPv4 is present.
ETH_UP=$(ip -4 -br addr 2>/dev/null | awk '$1=="eth0" && $2=="UP" && $3!=""{print $3}' || true)
if [ -z "$ETH_UP" ]; then
  (
    sleep "$DMS_SECS"
    if [ ! -f "$CONFIRM_FILE" ]; then
      echo "DEAD-MAN SWITCH TRIGGERED at $(date)" >> "$LOG"
      "$SCRIPT_DIR/rollback.sh"
    fi
  ) </dev/null >/dev/null 2>&1 &
  echo $! > /tmp/glkvm-8021x-dms.pid
  echo "Dead-man switch armed (${DMS_SECS}s)." >> "$LOG"
fi

# Stop monitor first so it cannot respawn connmand or repeater.
[ -x /etc/init.d/S99gl_kvm_monitor ] && /etc/init.d/S99gl_kvm_monitor stop >> "$LOG" 2>&1 || true
pkill -f /usr/bin/gl_kvm_monitor 2>/dev/null || true
[ -x /etc/init.d/S80repeater ] && /etc/init.d/S80repeater stop >> "$LOG" 2>&1 || true
pkill -f /usr/bin/repeater 2>/dev/null || true
[ -x /etc/init.d/S45connman ] && /etc/init.d/S45connman stop >> "$LOG" 2>&1 || true
pkill -x connmand 2>/dev/null || true
if [ -f /tmp/glkvm-8021x-wpacli.pid ]; then
  _pid=$(cat /tmp/glkvm-8021x-wpacli.pid 2>/dev/null || true)
  [ -n "$_pid" ] && kill "$_pid" 2>/dev/null || true
  rm -f /tmp/glkvm-8021x-wpacli.pid
fi
pkill -x wpa_supplicant 2>/dev/null || true
sleep 1
rm -f "/var/run/wpa_supplicant/$IFACE" /tmp/glkvm-8021x-wpa.pid /tmp/glkvm-8021x-udhcpc.pid

wpa_supplicant -B -Dnl80211 -i"$IFACE" -c "$CONF" -P /tmp/glkvm-8021x-wpa.pid -f "$WPA_LOG" >> "$LOG" 2>&1

OK=0
for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25; do
  sleep 1
  INFO=$(wpa_cli -i "$IFACE" status 2>/dev/null || true)
  ST=$(printf '%s\n' "$INFO" | awk -F= '/^wpa_state=/{print $2}')
  CUR_SSID=$(printf '%s\n' "$INFO" | awk -F= '/^ssid=/{print $2}')
  echo "t=${_i}s wpa_state=${ST} ssid=${CUR_SSID}" >> "$LOG"
  if [ "$ST" = "COMPLETED" ] && [ "$CUR_SSID" = "$TARGET_SSID" ]; then
    OK=1
    break
  fi
done

if [ "$OK" -eq 1 ]; then
  udhcpc -i "$IFACE" -b -t 8 -p /tmp/glkvm-8021x-udhcpc.pid >> "$LOG" 2>&1 || true
  wpa_cli -B -i "$IFACE" -a "$SCRIPT_DIR/wpa-action.sh" -P /tmp/glkvm-8021x-wpacli.pid >> "$LOG" 2>&1 || true
  ip -4 -br addr >> "$LOG" 2>&1 || true
  GW=$(ip route | awk '/^default/{print $3; exit}' || true)
  [ -n "$GW" ] && ping -c 2 -W 2 "$GW" >> "$LOG" 2>&1 || true
  echo "=== APPLY DONE $(date) ===" >> "$LOG"
  echo "Connected to $TARGET_SSID."
  if [ -z "$ETH_UP" ]; then
    echo "Cancel dead-man switch once SSH is confirmed: touch $CONFIRM_FILE"
  fi
  echo "Rollback command: $SCRIPT_DIR/rollback.sh"
else
  echo "FAILED to associate with $TARGET_SSID within 25s. Rolling back." >> "$LOG"
  "$SCRIPT_DIR/rollback.sh"
  exit 1
fi
