# Dual-Mode Agentic Control Plane (`agent-plane`)

Runs alongside stock GL.iNet Comet (`GL-RM1V2` / Buildroot `SysVinit`) services without replacing any browser UI or hardware feature.

## Modes (`kvm-mode-ctl`)

| Mode | Video Stack | Human Web HID | Agent Plane |
|---|---|---|---|
| `human` (default) | `gl-pion`, `janus`, `kvmd-media` active | Unlocked | Passive reads + CLI/API available |
| `hybrid` | `gl-pion`, `janus`, `kvmd-media` active | Locked (`HTTP 423`) | Primary HID owner |
| `agent` | Stops `gl-pion`, `janus`, `kvmd-media` | Locked (`HTTP 423`) | Exclusive low-overhead capture + dead-man's switch (`--ttl`, default `1800s`) |

## CLI Reference (`agent-kvm`)

Every command supports `--json` for agent consumption:

```sh
agent-kvm mode [human|hybrid|agent|status] [--ttl 1800] [--json]
agent-kvm screen [--diff-only] [--crop rx,ry,rw,rh] [--out /tmp/frame.jpg] [--json]
agent-kvm click --x 0.5 --y 0.5 [--button left] [--double] [--wait-stable] [--json]
agent-kvm type "systemctl status" [--enter] [--ignore-caps] [--wait-stable] [--json]
agent-kvm key-chord ControlLeft,AltLeft,Delete [--wait-stable] [--json]
agent-kvm atx [status|power-short|power-long|reset] [--force] [--json]
agent-kvm mount-iso netboot.xyz.iso [--json]
agent-kvm unmount-iso [--json]
```

## Guardrails

- **Zero regression:** Switching back to `human` clears the Nginx include, reloads Nginx after `nginx -t`, and restarts `S98kvmd-media`, `S99kvmd-janus`, and `S99gl-pion`.
- **Dead-man's switch:** Cron runs `kvm-mode-ctl watchdog` every minute and reverts `agent` → `human` if no heartbeat arrives within `ttl`.
- **Destructive action gate:** `atx power-long` and `atx reset` require `--force` (`HTTP 403` otherwise).
- **CapsLock guard:** `type` refuses to paste when `keyboard.leds.caps` is `true` unless `--ignore-caps` is passed (`HTTP 409`).
- **Rollback:** `/userdata/nas-kvm-custom/agent-plane/rollback.sh`.
