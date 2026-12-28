#!/bin/sh
set -eu

SRC_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
DEST_DIR="${DEST_DIR:-/userdata/nas-kvm-custom/agent-plane}"
WOL_CMD=""
BIND=""

while [ $# -gt 0 ]; do
  case "$1" in
  --wol-cmd)
    WOL_CMD="${2:-}"
    shift 2
    ;;
  --bind)
    BIND="${2:-}"
    shift 2
    ;;
  *)
    shift
    ;;
  esac
done

mkdir -p "$DEST_DIR" /run/agent-kvm /etc/kvmd/user/scripts /usr/share/kvmd/extras/agent-plane /etc/crontabs
chmod 700 "$DEST_DIR"

for f in kvm-mode-ctl agent-kvmd.py agent-kvm rollback.sh; do
  if [ "$SRC_DIR" != "$DEST_DIR" ] && [ -f "$SRC_DIR/$f" ]; then
    cp -a "$SRC_DIR/$f" "$DEST_DIR/$f"
  fi
  chmod 755 "$DEST_DIR/$f"
done

ln -sf "$DEST_DIR/kvm-mode-ctl" /usr/bin/kvm-mode-ctl
ln -sf "$DEST_DIR/agent-kvm" /usr/bin/agent-kvm

if [ ! -f "$DEST_DIR/api.token" ]; then
  umask 077
  openssl rand -hex 32 >"$DEST_DIR/api.token"
fi
chmod 600 "$DEST_DIR/api.token"

# Empty nginx include so HUMAN mode stays completely untouched.
: >/usr/share/kvmd/extras/agent-plane/nginx.ctx-server.conf

cat <<EOF >"$DEST_DIR/agent-plane.env"
WOL_CMD='$WOL_CMD'
BIND='$BIND'
EOF
chmod 600 "$DEST_DIR/agent-plane.env"

cat <<EOF >/etc/kvmd/user/scripts/S99agent-plane
#!/bin/sh
DIR='$DEST_DIR'
PIDFILE=/run/agent-kvm/agent-kvmd.pid
# shellcheck source=/dev/null
[ -f "\$DIR/agent-plane.env" ] && . "\$DIR/agent-plane.env"

start_daemon() {
  mkdir -p /run/agent-kvm
  if [ -f "\$PIDFILE" ] && kill -0 "\$(cat "\$PIDFILE" 2>/dev/null)" 2>/dev/null; then
    return 0
  fi
  EXTRA=""
  [ -n "\${WOL_CMD:-}" ] && EXTRA="\$EXTRA --wol-cmd \$WOL_CMD"
  [ -n "\${BIND:-}" ] && EXTRA="\$EXTRA --bind \$BIND"
  # shellcheck disable=SC2086
  nohup /usr/bin/python3 "\$DIR/agent-kvmd.py" \$EXTRA >/tmp/agent-kvmd.log 2>&1 &
  echo \$! > "\$PIDFILE"
}

stop_daemon() {
  if [ -f "\$PIDFILE" ]; then
    kill "\$(cat "\$PIDFILE" 2>/dev/null)" 2>/dev/null || true
    rm -f "\$PIDFILE"
  fi
}

case "\${1:-start}" in
  start) start_daemon ;;
  stop) stop_daemon ;;
  restart) stop_daemon; sleep 1; start_daemon ;;
esac
EOF
chmod 700 /etc/kvmd/user/scripts/S99agent-plane

touch /etc/crontabs/root
chmod 600 /etc/crontabs/root
CRON_LINE="* * * * * $DEST_DIR/kvm-mode-ctl watchdog"
grep -qxF "$CRON_LINE" /etc/crontabs/root || echo "$CRON_LINE" >>/etc/crontabs/root

/etc/kvmd/user/scripts/S99agent-plane restart
sleep 1
"$DEST_DIR/kvm-mode-ctl" human
echo "agent-plane installed cleanly in $DEST_DIR."
