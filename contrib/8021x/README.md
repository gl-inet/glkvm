# glkvm-8021x

Idempotent, fully reversible **WPA2/WPA3-Enterprise (802.1X / eduroam)** setup for **GL.iNet Comet IP KVMs** (Buildroot firmware, e.g. `RM1` / `RM10`), plus optional Wi-Fi hardening.

## Why This Exists

Stock GL.iNet Comet firmware manages Wi-Fi with `connmand` + GL.iNet's `repeater` and `gl_kvm_monitor` daemons. On enterprise 802.1X networks such as `eduroam`, three stock behaviors cause repeated failures:

1. `repeater` forcibly disconnects 802.1X associations to jump to stronger PSK networks, and `gl_kvm_monitor` respawns both `connmand` and `repeater` if stopped.
2. ConnMan 1.44 ignores `Password=` in `/var/lib/connman/*.config` and requires `Passphrase=`.
3. One-shot `udhcpc -n -q` exits after obtaining a lease, so short enterprise leases (e.g. 30 minutes) silently expire without renewal.

`glkvm-8021x` isolates a standalone `wpa_supplicant` + persistent `udhcpc -b` + `wpa_cli -a` roam-renewal hook + cron watchdog in a persistent overlay directory (`/userdata/glkvm-8021x` if present, otherwise `/etc/kvmd/user/glkvm-8021x`), leaving stock files backed up with `cp -a`.

## Guardrails

- **Secrets hygiene:** `setup.sh` prompts for passwords with `stty -echo`, never writes credentials to shell history or stdout, and enforces `chmod 600` on `wpa_supplicant-8021x.conf`.
- **Reversible:** `apply.sh` takes a one-time baseline backup (`backups/.baseline_complete`) before changing anything; `rollback.sh` restores stock daemons and removes confirmation state.
- **Dead-man's switch:** When no wired `eth0` IPv4 address is detected, `apply.sh` arms a 120-second auto-rollback timer unless `/tmp/glkvm-8021x-confirm` is created.
- **Remote-safe hardening:** `harden.sh` is opt-in, uses a dedicated `KVM-WLAN-IN` chain on the Wi-Fi interface only (never changing default `INPUT` policy), avoids kernel `multiport` (often absent on Buildroot kernels), and refuses to disable SSH password auth unless `/root/.ssh/authorized_keys` is non-empty.

## Quick Start

Copy this directory onto the KVM, then run as `root`:

```sh
# 1. Generate chmod 600 config (does NOT touch the live Wi-Fi radio)
./setup.sh

# 2. Apply with automatic 120s rollback if you are not on Ethernet
./apply.sh

# 3. Once you confirm SSH/Tailscale access works, cancel the dead-man's switch
touch /tmp/glkvm-8021x-confirm
```

To install boot persistence and the 2-minute watchdog cron:

```sh
cp S99glkvm-8021x /etc/kvmd/user/scripts/S99glkvm-8021x
chmod 700 /etc/kvmd/user/scripts/S99glkvm-8021x

# Optional hardening (review harden.sh first)
./harden.sh
```

Add the watchdog to `/etc/crontabs/root` (`chmod 600`):

```cron
*/2 * * * * /userdata/glkvm-8021x/watchdog.sh
```

## Rollback

```sh
/userdata/glkvm-8021x/rollback.sh
/userdata/glkvm-8021x/harden-rollback.sh
# Disable boot hook and cron watchdog if you want to revert permanently:
rm -f /etc/kvmd/user/scripts/S99glkvm-8021x
# Remove the watchdog.sh line from /etc/crontabs/root
```

## Troubleshooting

| Symptom | Likely Cause | Fix |
|---|---|---|
| `EAP-MSCHAPV2: error 691` | Wrong username/realm or password | Re-run `./setup.sh`; verify full identity format against a working device |
| TLS / certificate verification failure | Wrong `domain_suffix_match` | Match the RADIUS server cert SAN suffix (not always your email domain) |
| `ERROR: Configured ca_cert not found` | Missing CA bundle path | Check `/etc/ssl/certs/ca-certificates.crt` on the KVM before running `apply.sh` |
| Drops or fails silently | Association or DHCP issue | Inspect `/tmp/glkvm-8021x-apply.log` and `/tmp/glkvm-8021x-wpa.log` |

## Files

| File | Purpose |
|---|---|
| `setup.sh` | Interactive config generator (`stty -echo`, `chmod 600`, auto-detects interface & persistent dir) |
| `apply.sh` | Baseline backup, stop stock Wi-Fi managers, start `wpa_supplicant` + `udhcpc -b` + `wpa_cli -a`, 120s dead-man's switch |
| `rollback.sh` | Stop custom daemons, restore baseline backups, restart stock services |
| `wpa-action.sh` | Sends `SIGUSR1` to `udhcpc` on `CONNECTED` to renew immediately after roaming |
| `watchdog.sh` | Cron health check: rotates log, restarts dead daemons, rolls back after 2 consecutive no-IP checks |
| `S99glkvm-8021x` | Boot hook for `/etc/kvmd/user/scripts/` with scan-race retries |
| `harden.sh` / `harden-rollback.sh` | Optional `KVM-WLAN-IN` firewall, key-only dropbear (if `authorized_keys` exists), disable `gl-cloud` and `ttyd` |

## Testing & Verification

Every shell script is POSIX `#!/bin/sh` and validated by `./test.sh` (syntax check, `shellcheck -s sh` when installed, and non-interactive `setup.sh` smoke test verifying `chmod 600`/`700` permissions and secret non-echo). Standalone mirror with CI: `https://github.com/edithatogo/glkvm-8021x`.

## License

Distributed under the repository's GPLv3 license (standalone mirror at `https://github.com/edithatogo/glkvm-8021x` is MIT-licensed).
