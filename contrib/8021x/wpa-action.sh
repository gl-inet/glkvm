#!/bin/sh
# Trigger immediate DHCP renewal on AP roam or reconnect.
[ "${2:-}" = "CONNECTED" ] || exit 0
if [ -f /tmp/glkvm-8021x-udhcpc.pid ]; then
  _pid=$(cat /tmp/glkvm-8021x-udhcpc.pid 2>/dev/null || true)
  [ -n "$_pid" ] && kill -USR1 "$_pid" 2>/dev/null || true
fi
