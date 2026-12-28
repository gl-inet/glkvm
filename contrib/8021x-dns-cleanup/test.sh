#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
SCRIPT="$SCRIPT_DIR/strip-loopback-dns.sh"
TMPDIR_TEST=$(mktemp -d)
trap 'rm -rf "$TMPDIR_TEST"' EXIT

# 1. Strips stale 127.0.0.1 and ::1 while keeping upstream DHCP nameservers.
RESOLV_TEST="$TMPDIR_TEST/resolv.conf"
printf 'nameserver 127.0.0.1\nnameserver ::1\nnameserver 198.51.100.1\n' >"$RESOLV_TEST"
GLKVM_RESOLV_CONF="$RESOLV_TEST" "$SCRIPT"
if grep -qE '^nameserver (127\.0\.0\.1|::1)$' "$RESOLV_TEST"; then
  echo "FAIL: stale loopback DNS entry remained" >&2
  exit 1
fi
grep -q '^nameserver 198.51.100.1$' "$RESOLV_TEST"

# 2. Does not clobber resolv.conf when only loopback entries exist.
RESOLV_ONLY_LO="$TMPDIR_TEST/resolv-only-lo.conf"
printf 'nameserver 127.0.0.1\nnameserver ::1\n' >"$RESOLV_ONLY_LO"
GLKVM_RESOLV_CONF="$RESOLV_ONLY_LO" "$SCRIPT"
if [ ! -s "$RESOLV_ONLY_LO" ]; then
  echo "FAIL: resolv.conf was emptied when only loopback entries existed" >&2
  exit 1
fi

# 3. Missing file is a clean no-op.
GLKVM_RESOLV_CONF="$TMPDIR_TEST/nonexistent.conf" "$SCRIPT"

echo "PASS: strip-loopback-dns tests passed."
