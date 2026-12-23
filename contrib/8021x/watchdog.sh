#!/bin/sh
set -u

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
ENV_FILE="$SCRIPT_DIR/state.env"
# shellcheck source=/dev/null
[ -f "$ENV_FILE" ] && . "$ENV_FILE"

IFACE="${IFACE:-wlan0}"
WPA_LOG=/tmp/glkvm-8021x-wpa.log
CONFIRM_FILE=/tmp/glkvm-8021x-confirm
NOIP_FILE=/tmp/glkvm-8021x-noip.count
MAX_LOG_BYTES=262144

# Only guard an active, confirmed custom session.
[ -f "$CONFIRM_FILE" ] || exit 0

# Prevent concurrent runs from dual crond daemons on stock firmware.
LOCK_DIR=/tmp/glkvm-8021x-watchdog.lock
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  exit 0
fi
trap 'rmdir "$LOCK_DIR" 2>/dev/null || true' INT TERM EXIT

if [ -f "$WPA_LOG" ]; then
  SZ=$(wc -c < "$WPA_LOG" 2>/dev/null | tr -d ' ' || echo 0)
  if [ "$SZ" -gt "$MAX_LOG_BYTES" ]; then
    : > "$WPA_LOG"
  fi
fi

pid_alive() {
  [ -f "$1" ] || return 1
  _pid=$(cat "$1" 2>/dev/null || true)
  [ -n "$_pid" ] && kill -0 "$_pid" 2>/dev/null
}

if ! pid_alive /tmp/glkvm-8021x-wpa.pid; then
  "$SCRIPT_DIR/apply.sh" && touch "$CONFIRM_FILE"
  exit 0
fi

if ! pid_alive /tmp/glkvm-8021x-udhcpc.pid; then
  udhcpc -i "$IFACE" -b -t 8 -p /tmp/glkvm-8021x-udhcpc.pid >/dev/null 2>&1 || true
fi

if ! pid_alive /tmp/glkvm-8021x-wpacli.pid; then
  wpa_cli -B -i "$IFACE" -a "$SCRIPT_DIR/wpa-action.sh" -P /tmp/glkvm-8021x-wpacli.pid >/dev/null 2>&1 || true
fi

IP4=$(ip -4 -br addr show "$IFACE" 2>/dev/null | awk '$3!=""{print $3}' || true)
if [ -n "$IP4" ]; then
  rm -f "$NOIP_FILE"
else
  COUNT=0
  [ -f "$NOIP_FILE" ] && COUNT=$(cat "$NOIP_FILE" 2>/dev/null || echo 0)
  COUNT=$((COUNT + 1))
  echo "$COUNT" > "$NOIP_FILE"
  if [ "$COUNT" -ge 2 ]; then
    "$SCRIPT_DIR/rollback.sh"
  fi
fi
