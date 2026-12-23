#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

file_mode() {
  stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"
}

assert_contains() {
  if ! grep -Fq "$2" "$1"; then
    echo "FAIL: expected '$2' in $1" >&2
    exit 1
  fi
}

assert_mode() {
  _got=$(file_mode "$1")
  if [ "$_got" != "$2" ]; then
    echo "FAIL: expected mode $2 for $1, got $_got" >&2
    exit 1
  fi
}

# 1. Syntax & ShellCheck on every POSIX script.
for f in "$SCRIPT_DIR"/*.sh "$SCRIPT_DIR/S99glkvm-8021x"; do
  sh -n "$f"
  if command -v shellcheck >/dev/null 2>&1; then
    shellcheck -s sh "$f"
  fi
done

# 2. Non-interactive setup.sh smoke test.
TMPDIR_TEST=$(mktemp -d)
trap 'rm -rf "$TMPDIR_TEST"' EXIT

SECRET_PW="smoke-test'pw-123"
SECRET_PSK="smoke-test-fallback-psk-456"
OUT_LOG="$TMPDIR_TEST/setup.out"

run_setup() {
  _dir="$1"; _ssid="$2"; _pw="$3"
  printf '%s\n' \
    "$_ssid" \
    "PEAP" \
    "MSCHAPV2" \
    "user@example.edu" \
    "" \
    "radius.example.edu" \
    "/etc/ssl/certs/ca-certificates.crt" \
    "hotspot-fallback" \
    "$_pw" \
    "$SECRET_PSK" \
    | TARGET_DIR="$_dir" "$SCRIPT_DIR/setup.sh"
}

run_setup "$TMPDIR_TEST/out" "eduroam" "$SECRET_PW" >"$OUT_LOG" 2>&1

CONF="$TMPDIR_TEST/out/wpa_supplicant-8021x.conf"
STATE="$TMPDIR_TEST/out/state.env"

[ -f "$CONF" ] || { echo "FAIL: missing $CONF" >&2; exit 1; }
[ -f "$STATE" ] || { echo "FAIL: missing $STATE" >&2; exit 1; }
assert_mode "$CONF" "600"
assert_mode "$STATE" "600"
assert_mode "$TMPDIR_TEST/out/apply.sh" "700"
assert_mode "$TMPDIR_TEST/out/rollback.sh" "700"

assert_contains "$CONF" 'ssid="eduroam"'
assert_contains "$CONF" 'eap=PEAP'
assert_contains "$CONF" 'domain_suffix_match="radius.example.edu"'
assert_contains "$CONF" 'priority=10'
assert_contains "$CONF" 'priority=5'

if grep -Fq "$SECRET_PW" "$OUT_LOG" || grep -Fq "$SECRET_PSK" "$OUT_LOG"; then
  echo "FAIL: secret leaked to setup.sh output" >&2
  exit 1
fi

# 3. Reject single quotes in SSID (state.env safety) and quotes/backslashes in password.
if run_setup "$TMPDIR_TEST/bad1" "edu'roam" "$SECRET_PW" >/dev/null 2>&1; then
  echo "FAIL: setup.sh accepted single quote in SSID" >&2
  exit 1
fi
if run_setup "$TMPDIR_TEST/bad2" "eduroam" 'bad\pass' >/dev/null 2>&1; then
  echo "FAIL: setup.sh accepted backslash in password" >&2
  exit 1
fi
if run_setup "$TMPDIR_TEST/bad3" "eduroam" 'bad"pass' >/dev/null 2>&1; then
  echo "FAIL: setup.sh accepted double quote in password" >&2
  exit 1
fi

# 4. Watchdog exits 0 cleanly and leaves no lock when session is unconfirmed.
if [ ! -f /tmp/glkvm-8021x-confirm ]; then
  "$SCRIPT_DIR/watchdog.sh"
  [ ! -d /tmp/glkvm-8021x-watchdog.lock ] || { echo "FAIL: watchdog left lock dir" >&2; exit 1; }
fi

echo "PASS: all syntax, shellcheck, and smoke tests passed."
