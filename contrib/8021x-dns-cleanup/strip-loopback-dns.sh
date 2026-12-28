#!/bin/sh
# Remove stale loopback nameserver entries left by stopped connmand so libc
# MAXNS=3 does not block DHCP-supplied nameservers on /etc/resolv.conf.
set -eu

RESOLV_CONF="${GLKVM_RESOLV_CONF:-/etc/resolv.conf}"

strip_loopback_dns() {
  if [ -f "$RESOLV_CONF" ]; then
    _rdir=$(dirname "$RESOLV_CONF")
    _tmp=$(mktemp "${_rdir}/.resolv.XXXXXX")
    grep -vE '^nameserver (127\.0\.0\.1|::1)$' "$RESOLV_CONF" >"$_tmp" || true
    if [ -s "$_tmp" ]; then
      chmod 644 "$_tmp"
      mv -f "$_tmp" "$RESOLV_CONF"
    else
      rm -f "$_tmp"
    fi
  fi
}

strip_loopback_dns
