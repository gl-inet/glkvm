#!/bin/sh
set -u

DEST_DIR="${DEST_DIR:-/userdata/nas-kvm-custom/agent-plane}"

[ -x "$DEST_DIR/kvm-mode-ctl" ] && "$DEST_DIR/kvm-mode-ctl" human || true
[ -x /etc/kvmd/user/scripts/S99agent-plane ] && /etc/kvmd/user/scripts/S99agent-plane stop || true
rm -f /etc/kvmd/user/scripts/S99agent-plane /usr/bin/agent-kvm /usr/bin/kvm-mode-ctl
rm -rf /usr/share/kvmd/extras/agent-plane /run/agent-kvm

if [ -f /etc/crontabs/root ]; then
  grep -v "kvm-mode-ctl watchdog" /etc/crontabs/root >/etc/crontabs/root.tmp || true
  mv /etc/crontabs/root.tmp /etc/crontabs/root
  chmod 600 /etc/crontabs/root
fi

if [ -f /run/kvmd/nginx.pid ]; then
  kill -HUP "$(cat /run/kvmd/nginx.pid)" 2>/dev/null || true
fi
echo "agent-plane rolled back to stock HUMAN mode."
