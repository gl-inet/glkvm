#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

# Choose persistent directory (prefer /userdata on GL.iNet Comet overlayfs).
if [ -d /userdata ]; then
  DEFAULT_DIR=/userdata/glkvm-8021x
else
  DEFAULT_DIR=/etc/kvmd/user/glkvm-8021x
fi

TARGET_DIR="${TARGET_DIR:-$DEFAULT_DIR}"
mkdir -p "$TARGET_DIR"
chmod 700 "$TARGET_DIR"

# Load optional non-secret defaults.
# shellcheck source=/dev/null
[ -f "$SCRIPT_DIR/config.env" ] && . "$SCRIPT_DIR/config.env"

if [ -z "${IFACE:-}" ]; then
  IFACE=$(iw dev 2>/dev/null | awk '$1=="Interface"{print $2; exit}' || true)
fi
[ -n "$IFACE" ] || IFACE=wlan0

prompt() {
  _label="$1"
  _default="${2:-}"
  if [ -n "$_default" ]; then
    printf '%s [%s]: ' "$_label" "$_default" >&2
  else
    printf '%s: ' "$_label" >&2
  fi
  IFS= read -r _val
  if [ -z "$_val" ]; then
    printf '%s' "$_default"
  else
    printf '%s' "$_val"
  fi
}

read_secret() {
  _label="$1"
  printf '%s: ' "$_label" >&2
  if [ -t 0 ]; then
    trap 'stty echo 2>/dev/null || true' INT TERM EXIT
    stty -echo
    IFS= read -r _secret
    stty echo
    trap - INT TERM EXIT
    printf '\n' >&2
  else
    IFS= read -r _secret
  fi
  printf '%s' "$_secret"
}

validate_wpa_value() {
  _name="$1"
  _value="$2"
  case "$_value" in
    *\"*|*\\*)
      echo "ERROR: $_name must not contain double quotes or backslashes." >&2
      exit 1
      ;;
  esac
  case "$_value" in
    *'
'*)
      echo "ERROR: $_name must not contain newlines." >&2
      exit 1
      ;;
  esac
}

validate_env_value() {
  _name="$1"
  _value="$2"
  case "$_value" in
    *\'*)
      echo "ERROR: $_name must not contain single quotes." >&2
      exit 1
      ;;
  esac
  case "$_value" in
    *'
'*)
      echo "ERROR: $_name must not contain newlines." >&2
      exit 1
      ;;
  esac
}

SSID=$(prompt "802.1X SSID" "${SSID:-eduroam}")
EAP_METHOD=$(prompt "EAP method (PEAP/TTLS)" "${EAP_METHOD:-PEAP}")
PHASE2_AUTH=$(prompt "Phase 2 auth (MSCHAPV2/PAP/GTC)" "${PHASE2_AUTH:-MSCHAPV2}")
IDENTITY=$(prompt "Identity (user@domain)" "${IDENTITY:-}")
[ -n "$IDENTITY" ] || { echo "ERROR: Identity is required." >&2; exit 1; }
ANONYMOUS_IDENTITY=$(prompt "Anonymous identity (blank to omit)" "${ANONYMOUS_IDENTITY:-}")
DOMAIN_SUFFIX_MATCH=$(prompt "Domain suffix match (recommended)" "${DOMAIN_SUFFIX_MATCH:-}")
CA_CERT=$(prompt "CA cert path" "${CA_CERT:-/etc/ssl/certs/ca-certificates.crt}")
FALLBACK_SSID=$(prompt "Optional fallback PSK SSID (blank to skip)" "${FALLBACK_SSID:-}")

validate_env_value "IFACE" "$IFACE"
validate_env_value "SSID" "$SSID"
validate_wpa_value "SSID" "$SSID"
validate_wpa_value "IDENTITY" "$IDENTITY"
validate_wpa_value "ANONYMOUS_IDENTITY" "$ANONYMOUS_IDENTITY"
validate_wpa_value "DOMAIN_SUFFIX_MATCH" "$DOMAIN_SUFFIX_MATCH"
validate_wpa_value "CA_CERT" "$CA_CERT"
validate_wpa_value "FALLBACK_SSID" "$FALLBACK_SSID"

if [ -n "$CA_CERT" ] && [ ! -f "$CA_CERT" ]; then
  echo "WARNING: CA cert not found at $CA_CERT" >&2
fi

if command -v wpa_supplicant >/dev/null 2>&1; then
  WPA_VER=$(wpa_supplicant -v 2>&1 | head -n 1 || true)
  echo "Detected: $WPA_VER"
else
  echo "WARNING: wpa_supplicant not found on PATH." >&2
fi

PASSWORD=$(read_secret "Password (hidden)")
[ -n "$PASSWORD" ] || { echo "ERROR: Password cannot be empty." >&2; exit 1; }
validate_wpa_value "PASSWORD" "$PASSWORD"

FALLBACK_PSK=""
if [ -n "$FALLBACK_SSID" ]; then
  FALLBACK_PSK=$(read_secret "Fallback PSK for $FALLBACK_SSID (hidden)")
  validate_wpa_value "FALLBACK_PSK" "$FALLBACK_PSK"
fi

CONF="$TARGET_DIR/wpa_supplicant-8021x.conf"
umask 077
{
  echo "ctrl_interface=DIR=/var/run/wpa_supplicant GROUP=netdev"
  echo "update_config=0"
  echo ""
  echo "network={"
  echo "    ssid=\"$SSID\""
  echo "    key_mgmt=WPA-EAP"
  echo "    eap=$EAP_METHOD"
  echo "    identity=\"$IDENTITY\""
  if [ -n "$ANONYMOUS_IDENTITY" ]; then
    echo "    anonymous_identity=\"$ANONYMOUS_IDENTITY\""
  fi
  echo "    password=\"$PASSWORD\""
  echo "    phase2=\"auth=$PHASE2_AUTH\""
  if [ -n "$CA_CERT" ]; then
    echo "    ca_cert=\"$CA_CERT\""
  fi
  if [ -n "$DOMAIN_SUFFIX_MATCH" ]; then
    echo "    domain_suffix_match=\"$DOMAIN_SUFFIX_MATCH\""
  fi
  echo "    priority=10"
  echo "}"
  if [ -n "$FALLBACK_SSID" ] && [ -n "$FALLBACK_PSK" ]; then
    echo ""
    echo "network={"
    echo "    ssid=\"$FALLBACK_SSID\""
    echo "    psk=\"$FALLBACK_PSK\""
    echo "    priority=5"
    echo "}"
  fi
} > "$CONF"
chmod 600 "$CONF"

# Clear password variables from memory.
unset PASSWORD FALLBACK_PSK

# Copy runtime scripts into persistent directory if invoked from elsewhere.
if [ "$SCRIPT_DIR" != "$TARGET_DIR" ]; then
  for f in apply.sh rollback.sh wpa-action.sh watchdog.sh harden.sh harden-rollback.sh S99glkvm-8021x; do
    if [ -f "$SCRIPT_DIR/$f" ]; then
      cp -a "$SCRIPT_DIR/$f" "$TARGET_DIR/$f"
      chmod 700 "$TARGET_DIR/$f"
    fi
  done
fi

cat > "$TARGET_DIR/state.env" <<EOF
IFACE='$IFACE'
SSID='$SSID'
EOF
chmod 600 "$TARGET_DIR/state.env"

echo "Wrote $CONF (chmod 600) and $TARGET_DIR/state.env."
echo "Live Wi-Fi interface was NOT modified."
echo "Next: review $CONF, then run $TARGET_DIR/apply.sh"
