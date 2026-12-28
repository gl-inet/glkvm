# 802.1X / Custom `wpa_supplicant` Loopback DNS Cleanup

Standalone POSIX `sh` helper that atomically removes stale `nameserver 127.0.0.1`
and `nameserver ::1` lines left in `/etc/resolv.conf` after stopping `connmand`
for a custom `wpa_supplicant` / 802.1X switchover.

## Why

When `connmand` is stopped and `udhcpc` acquires a lease on an 802.1X network,
stale loopback entries can remain at the top of `/etc/resolv.conf`. Because
libc enforces `MAXNS=3`, those unreachable entries stall DNS resolution and
increase connection timeouts.

## Usage

```sh
./strip-loopback-dns.sh
```

Set `GLKVM_RESOLV_CONF` to target an alternate file path for testing.

If removing loopback entries would leave `/etc/resolv.conf` empty, the script
leaves the original file untouched rather than clobbering it.

## Verification

```sh
sh -n strip-loopback-dns.sh test.sh
./test.sh
```
