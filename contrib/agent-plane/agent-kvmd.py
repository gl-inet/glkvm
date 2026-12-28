#!/usr/bin/env python3
"""Pure frame-diff, perceptual-hash, coordinate scaling, and agent-kvmd HTTP/Unix daemon."""

from __future__ import annotations

import argparse
import asyncio
import hmac
import http.client
import importlib
import io
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

# Pure helpers (safe to import without aiohttp/Pillow for lightweight unit tests).

ALLOWED_MOUSE_BUTTONS = frozenset({"left", "right", "middle"})
ALLOWED_ATX_ACTIONS = frozenset({"status", "power-short", "power-long", "reset"})


def read_mode_fast(state_dir: Path) -> str:
    """Read current KVM mode directly from state dir without spawning kvm-mode-ctl."""
    try:
        raw = (state_dir / "mode").read_text(encoding="utf-8").strip()
    except OSError:
        return "human"
    return raw or "human"


def write_bytes_nofollow(path: Path, data: bytes) -> None:
    """Write bytes without following symlinks and with owner-only mode 0600."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)


def validate_out_path(raw: str, allowed_root: Path | None = None) -> Path:
    if "\x00" in raw:
        raise ValueError("invalid NUL byte in path")
    root_str = os.path.realpath(str(allowed_root or Path("/tmp")))  # noqa: S108
    raw_root_str = os.path.normpath(str(allowed_root or Path("/tmp")))  # noqa: S108
    # Normalize purely as a string first so untrusted input never hits realpath outside root.
    norm = os.path.normpath(raw)
    if norm.startswith(root_str + os.sep):
        rel = os.path.relpath(norm, root_str)
    elif norm.startswith(raw_root_str + os.sep):
        rel = os.path.relpath(norm, raw_root_str)
    else:
        raise ValueError(f"out path must reside under {root_str}")
    joined = os.path.normpath(os.path.join(root_str, rel))
    if not joined.startswith(root_str + os.sep):
        raise ValueError(f"out path must reside under {root_str}")
    resolved = os.path.realpath(joined)
    if not resolved.startswith(root_str + os.sep):
        raise ValueError(f"out path must reside under {root_str}")
    return Path(resolved)


def verify_bearer_token(auth_header: str, expected_token: str | None) -> bool:
    if not expected_token:
        return False
    return hmac.compare_digest(auth_header, f"Bearer {expected_token}")


def encode_kvmd_query(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def validate_mouse_button(btn: str) -> str:
    if btn not in ALLOWED_MOUSE_BUTTONS:
        raise ValueError(f"invalid mouse button: {btn}")
    return btn


def validate_atx_action(action: str) -> str:
    if action not in ALLOWED_ATX_ACTIONS:
        raise ValueError(f"invalid atx action: {action}")
    return action


def scale_coords(x: float, y: float, width: int, height: int) -> tuple[int, int]:
    """Scale normalized (0.0..1.0) or pixel coordinates to kvmd absolute HID (-32768..32767)."""
    if 0.0 <= x <= 1.0 and 0.0 <= y <= 1.0:
        rx, ry = x, y
    else:
        if width <= 0 or height <= 0:
            raise ValueError("screen dimensions must be positive for pixel coordinates")
        rx = max(0.0, min(1.0, x / float(width)))
        ry = max(0.0, min(1.0, y / float(height)))
    hx = max(-32768, min(32767, round(rx * 65535.0 - 32768.0)))
    hy = max(-32768, min(32767, round(ry * 65535.0 - 32768.0)))
    return hx, hy


def parse_crop(spec: str | None) -> tuple[float, float, float, float] | None:
    if not spec:
        return None
    parts = [float(p.strip()) for p in spec.split(",")]
    if len(parts) != 4:
        raise ValueError("crop must be rx,ry,rw,rh")
    rx, ry, rw, rh = parts
    if not (0.0 <= rx <= 1.0 and 0.0 <= ry <= 1.0 and rw > 0.0 and rh > 0.0):
        raise ValueError("crop values out of range")
    return rx, ry, rw, rh


def check_atx_force(action: str, force: bool) -> None:
    if action in ("power-long", "reset") and not force:
        raise PermissionError(f"atx action '{action}' requires force=true / --force")


def compute_dhash_from_luma(pixels_9x8: list[int]) -> str:
    """Compute 64-bit difference hash (16 hex chars) from 9x8 row-major grayscale values."""
    if len(pixels_9x8) != 72:
        raise ValueError("expected 72 grayscale pixels (9x8)")
    bits = 0
    for row in range(8):
        base = row * 9
        for col in range(8):
            bits = (bits << 1) | (1 if pixels_9x8[base + col] > pixels_9x8[base + col + 1] else 0)
    return f"{bits:016x}"


def compute_diff_and_rect_from_luma(
    a: list[int], b: list[int], width: int, height: int, threshold: int = 12
) -> tuple[float, dict[str, float] | None]:
    """Return (diff_pct, normalized_dirty_rect_or_None) for two equal-sized grayscale buffers."""
    if len(a) != len(b) or width <= 0 or height <= 0:
        raise ValueError("invalid frame buffers")
    total = len(a)
    changed = 0
    min_x, min_y = width, height
    max_x, max_y = -1, -1
    for i in range(total):
        if abs(a[i] - b[i]) > threshold:
            changed += 1
            y, x = divmod(i, width)
            if x < min_x:
                min_x = x
            if x > max_x:
                max_x = x
            if y < min_y:
                min_y = y
            if y > max_y:
                max_y = y
    pct = (changed / float(total)) * 100.0 if total else 0.0
    if changed == 0 or max_x < min_x or max_y < min_y:
        return pct, None
    rect = {
        "rx": round(min_x / width, 4),
        "ry": round(min_y / height, 4),
        "rw": round((max_x - min_x + 1) / width, 4),
        "rh": round((max_y - min_y + 1) / height, 4),
    }
    return pct, rect


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.socket_path)
        except Exception:
            sock.close()
            raise
        self.sock = sock


def unix_http_request(
    socket_path: str,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, bytes]:
    conn = _UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def _create_app(args: argparse.Namespace) -> Any:
    web: Any = importlib.import_module("aiohttp.web")
    Image: Any = importlib.import_module("PIL.Image")

    state: dict[str, Any] = {
        "last_frame": None,
        "last_size": (1920, 1080),
        "last_dhash": None,
        "token": None,
    }

    if args.token_file and Path(args.token_file).exists():
        state["token"] = Path(args.token_file).read_text(encoding="utf-8").strip()

    def _kvmd_headers(ctype: str | None = None) -> dict[str, str]:
        hdrs: dict[str, str] = {}
        if ctype:
            hdrs["Content-Type"] = ctype
        user = os.environ.get("AGENT_KVMD_USER", "")
        passwd = os.environ.get("AGENT_KVMD_PASS", "")
        if user and passwd:
            hdrs["X-KVMD-User"] = user
            hdrs["X-KVMD-Passwd"] = passwd
        return hdrs

    def _capture_jpeg() -> bytes:
        # 1. Try lock-free ustreamer shared memory sink via ustreamer-dump (fast when active).
        if (
            Path("/usr/bin/ustreamer-dump").exists()
            and Path("/dev/shm/kvmd::ustreamer::jpeg").exists()  # noqa: S108
        ):
            try:
                proc = subprocess.run(
                    [
                        "/usr/bin/ustreamer-dump",
                        "--sink",
                        "kvmd::ustreamer::jpeg",
                        "--count",
                        "1",
                        "--sink-timeout",
                        "1",
                        "--output",
                        "-",
                    ],
                    capture_output=True,
                    timeout=3,
                )
                if proc.returncode == 0 and proc.stdout.startswith(b"\xff\xd8"):
                    return proc.stdout
            except (subprocess.TimeoutExpired, OSError):
                pass
        # 2. Fall back to ustreamer Unix socket (no auth required locally).
        try:
            code, data = unix_http_request(args.ustreamer_sock, "GET", "/snapshot", timeout=5.0)
            if code == 200 and data.startswith(b"\xff\xd8"):
                return data
        except OSError:
            pass
        # 3. Fall back to kvmd Unix socket.
        try:
            code, data = unix_http_request(
                args.kvmd_sock,
                "GET",
                "/streamer/snapshot?allow_offline=1",
                headers=_kvmd_headers(),
                timeout=10.0,
            )
            if code == 200 and data.startswith(b"\xff\xd8"):
                return data
            raise RuntimeError(f"streamer_idle_or_unavailable (kvmd HTTP {code})")
        except OSError as exc:
            raise RuntimeError(f"streamer_idle_or_unavailable ({exc})") from exc

    def _analyze_frame(
        raw: bytes, crop: tuple[float, float, float, float] | None
    ) -> dict[str, Any]:
        img = Image.open(io.BytesIO(raw)).convert("L")
        w, h = img.size
        state["last_size"] = (w, h)
        if crop:
            rx, ry, rw, rh = crop
            box = (
                max(0, round(rx * w)),
                max(0, round(ry * h)),
                min(w, round((rx + rw) * w)),
                min(h, round((ry + rh) * h)),
            )
            img = img.crop(box)
        def _luma_pixels(im: Any, size: tuple[int, int]) -> list[int]:
            resized = im.resize(size)
            getter = getattr(resized, "get_flattened_data", resized.getdata)
            return list(getter())

        dhash = compute_dhash_from_luma(_luma_pixels(img, (9, 8)))
        tw, th = 160, 90
        cur_luma = _luma_pixels(img, (tw, th))
        diff_pct = 0.0
        dirty_rect = None
        prev_raw = state.get("last_frame")
        if prev_raw is not None:
            pimg = Image.open(io.BytesIO(prev_raw)).convert("L")
            if crop:
                pw, ph = pimg.size
                rx, ry, rw, rh = crop
                pimg = pimg.crop(
                    (
                        max(0, round(rx * pw)),
                        max(0, round(ry * ph)),
                        min(pw, round((rx + rw) * pw)),
                        min(ph, round((ry + rh) * ph)),
                    )
                )
            prev_luma = _luma_pixels(pimg, (tw, th))
            diff_pct, dirty_rect = compute_diff_and_rect_from_luma(prev_luma, cur_luma, tw, th)
        state["last_frame"] = raw
        state["last_dhash"] = dhash
        return {
            "width": w,
            "height": h,
            "dhash": dhash,
            "diff_pct": round(diff_pct, 3),
            "dirty_rect": dirty_rect,
            "bytes": len(raw),
        }

    def _run_mode_ctl(*ctl_args: str) -> dict[str, Any]:
        proc = subprocess.run(  # noqa: S603
            ["/bin/sh", args.mode_ctl, *ctl_args, "--json"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or proc.stdout.strip() or "kvm-mode-ctl failed")
        return json.loads(proc.stdout.strip())

    def _hid_caps_lock() -> bool | None:
        code, data = unix_http_request(
            args.kvmd_sock, "GET", "/hid", headers=_kvmd_headers(), timeout=5.0
        )
        if code != 200:
            return None
        try:
            payload = json.loads(data)
            return payload.get("result", {}).get("keyboard", {}).get("leds", {}).get("caps")
        except Exception:
            return None

    def _kvmd_post(
        path: str, body: bytes | None = None, ctype: str | None = None
    ) -> tuple[int, bytes]:
        return unix_http_request(
            args.kvmd_sock, "POST", path, body=body, headers=_kvmd_headers(ctype), timeout=15.0
        )

    def _wait_stable(
        timeout_ms: int, threshold: float, crop: tuple[float, float, float, float] | None
    ) -> dict[str, Any]:
        deadline = time.monotonic() + (timeout_ms / 1000.0)
        baseline = _capture_jpeg()
        _analyze_frame(baseline, crop)
        changed = False
        settled = False
        stable_ticks = 0
        max_diff = 0.0
        start = time.monotonic()
        while time.monotonic() < deadline:
            time.sleep(0.25)
            raw = _capture_jpeg()
            info = _analyze_frame(raw, crop)
            max_diff = max(max_diff, info["diff_pct"])
            if info["diff_pct"] >= threshold:
                changed = True
                stable_ticks = 0
            elif changed:
                stable_ticks += 1
                if stable_ticks >= 2:
                    settled = True
                    break
        return {
            "changed": changed,
            "settled": settled,
            "max_diff_pct": round(max_diff, 3),
            "elapsed_ms": round((time.monotonic() - start) * 1000),
            "dhash": state["last_dhash"],
        }

    def _check_auth(request: Any) -> bool:
        # Unix socket requests are gated by filesystem mode (0660); TCP requires Bearer token.
        transport = request.transport
        if transport is None:
            return False
        sock = transport.get_extra_info("socket")
        if sock is not None and sock.family == socket.AF_UNIX:
            return True
        token = state.get("token")
        auth = request.headers.get("Authorization", "")
        return verify_bearer_token(auth, token)

    @web.middleware
    async def auth_mw(request: Any, handler: Any) -> Any:
        if request.path == "/health":
            return await handler(request)
        if not _check_auth(request):
            return web.json_response({"ok": False, "error": "unauthorized"}, status=401)
        return await handler(request)

    async def _wake_and_capture() -> bytes:
        aiohttp: Any = importlib.import_module("aiohttp")
        timeout = aiohttp.ClientTimeout(total=4.0)
        connector = aiohttp.UnixConnector(path=args.kvmd_sock)
        last_err: RuntimeError | None = None
        try:
            async with (
                aiohttp.ClientSession(connector=connector, timeout=timeout) as session,
                session.ws_connect(
                    "http://localhost/ws?stream=1",
                    headers=_kvmd_headers(),
                    heartbeat=1.0,
                ) as ws,
            ):
                for _ in range(6):
                    await asyncio.sleep(0.25)
                    try:
                        raw = await asyncio.to_thread(_capture_jpeg)
                        await ws.close()
                        return raw
                    except RuntimeError as exc:
                        last_err = exc
                await ws.close()
        except Exception as exc:
            # Mock or older kvmd may close/reject /ws before upgrading; still retry snapshot once.
            if last_err is None:
                last_err = RuntimeError(str(exc))
        try:
            return await asyncio.to_thread(_capture_jpeg)
        except RuntimeError as exc:
            raise exc if last_err is None else RuntimeError(str(exc)) from exc

    async def handle_health(_request: Any) -> Any:
        state_dir = Path(getattr(args, "state_dir", "/run/agent-kvm"))
        mode = read_mode_fast(state_dir)
        return web.json_response({"ok": True, "service": "agent-kvmd", "mode": mode})

    async def handle_mode_get(_request: Any) -> Any:
        return web.json_response(
            {"ok": True, "result": await asyncio.to_thread(_run_mode_ctl, "status")}
        )

    async def handle_mode_post(request: Any) -> Any:
        body = await request.json()
        mode = str(body.get("mode", "status"))
        if mode not in ("human", "hybrid", "agent", "status"):
            return web.json_response({"ok": False, "error": f"invalid mode: {mode}"}, status=400)
        ctl = [mode]
        if mode == "agent" and body.get("ttl"):
            ctl.extend(["--ttl", str(int(body["ttl"]))])
        return web.json_response(
            {"ok": True, "result": await asyncio.to_thread(_run_mode_ctl, *ctl)}
        )

    async def handle_heartbeat(_request: Any) -> Any:
        return web.json_response(
            {"ok": True, "result": await asyncio.to_thread(_run_mode_ctl, "heartbeat")}
        )

    async def handle_screen(request: Any) -> Any:
        crop = parse_crop(request.query.get("crop"))
        wake = request.query.get("wake", "").lower() in ("1", "true", "yes")
        out_raw = request.query.get("out")
        out_path: Path | None = None
        if out_raw:
            try:
                out_path = validate_out_path(out_raw)
            except ValueError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=400)
        try:
            raw = await asyncio.to_thread(_capture_jpeg)
        except RuntimeError as exc:
            if not wake:
                return web.json_response({"ok": False, "error": str(exc)}, status=503)
            try:
                raw = await _wake_and_capture()
            except RuntimeError as retry_exc:
                return web.json_response({"ok": False, "error": str(retry_exc)}, status=503)
        info = await asyncio.to_thread(_analyze_frame, raw, crop)
        if out_path is not None:
            await asyncio.to_thread(write_bytes_nofollow, out_path, raw)
            info["out"] = str(out_path)
        return web.json_response({"ok": True, "result": info})

    async def handle_wait_stable(request: Any) -> Any:
        body = await request.json() if request.can_read_body else {}
        timeout_ms = int(body.get("timeout_ms", 3000))
        threshold = float(body.get("threshold", 1.0))
        crop = parse_crop(body.get("crop"))
        res = await asyncio.to_thread(_wait_stable, timeout_ms, threshold, crop)
        return web.json_response({"ok": True, "result": res})

    async def handle_click(request: Any) -> Any:
        body = await request.json()
        w, h = state["last_size"]
        hx, hy = scale_coords(float(body["x"]), float(body["y"]), w, h)
        try:
            btn = validate_mouse_button(str(body.get("button", "left")))
        except ValueError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)
        clicks = 2 if body.get("double") else int(body.get("clicks", 1))
        code, _ = await asyncio.to_thread(
            _kvmd_post, f"/hid/events/send_mouse_move?to_x={hx}&to_y={hy}"
        )
        if code != 200:
            return web.json_response({"ok": False, "error": f"move failed HTTP {code}"}, status=502)
        btn_q = encode_kvmd_query(btn)
        for _ in range(max(1, clicks)):
            code, _ = await asyncio.to_thread(
                _kvmd_post, f"/hid/events/send_mouse_button?button={btn_q}"
            )
            if code != 200:
                return web.json_response(
                    {"ok": False, "error": f"click failed HTTP {code}"}, status=502
                )
        res: dict[str, Any] = {"hid_x": hx, "hid_y": hy, "button": btn, "clicks": clicks}
        if body.get("wait_stable"):
            res["settle"] = await asyncio.to_thread(
                _wait_stable, int(body.get("timeout_ms", 3000)), 1.0, None
            )
        return web.json_response({"ok": True, "result": res})

    async def handle_type(request: Any) -> Any:
        body = await request.json()
        text = str(body.get("text", ""))
        if not body.get("ignore_caps") and await asyncio.to_thread(_hid_caps_lock) is True:
            return web.json_response({"ok": False, "error": "caps_lock_on"}, status=409)
        code, _ = await asyncio.to_thread(
            _kvmd_post, "/hid/print", text.encode("utf-8"), "text/plain; charset=utf-8"
        )
        if code != 200:
            return web.json_response(
                {"ok": False, "error": f"print failed HTTP {code}"}, status=502
            )
        if body.get("enter"):
            await asyncio.to_thread(_kvmd_post, "/hid/events/send_key?key=Enter")
        res: dict[str, Any] = {"chars": len(text), "enter": bool(body.get("enter"))}
        if body.get("wait_stable"):
            res["settle"] = await asyncio.to_thread(
                _wait_stable, int(body.get("timeout_ms", 3000)), 1.0, None
            )
        return web.json_response({"ok": True, "result": res})

    async def handle_key_chord(request: Any) -> Any:
        body = await request.json()
        keys = [str(k) for k in body.get("keys", [])]
        if not keys:
            return web.json_response({"ok": False, "error": "keys required"}, status=400)
        joined = ",".join(keys)
        code, _ = await asyncio.to_thread(
            _kvmd_post, f"/hid/events/send_shortcut?keys={encode_kvmd_query(joined)}"
        )
        if code != 200:
            return web.json_response(
                {"ok": False, "error": f"shortcut failed HTTP {code}"}, status=502
            )
        res: dict[str, Any] = {"keys": keys}
        if body.get("wait_stable"):
            res["settle"] = await asyncio.to_thread(
                _wait_stable, int(body.get("timeout_ms", 3000)), 1.0, None
            )
        return web.json_response({"ok": True, "result": res})

    async def handle_atx(request: Any) -> Any:
        glatx_devs = list(Path("/dev").glob("ttyUSB*")) + list(Path("/dev").glob("ttyACM*"))
        wol_cmd = args.wol_cmd or ""
        wol_available = bool(wol_cmd and Path(wol_cmd).exists())
        if request.method == "GET":
            return web.json_response(
                {
                    "ok": True,
                    "result": {
                        "glatx_present": bool(glatx_devs),
                        "serial_devices": [str(p) for p in glatx_devs],
                        "wol_available": wol_available,
                    },
                }
            )
        body = await request.json()
        try:
            action = validate_atx_action(str(body.get("action", "status")))
        except ValueError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=400)
        force = bool(body.get("force", False))
        if action == "status":
            return web.json_response(
                {
                    "ok": True,
                    "result": {"glatx_present": bool(glatx_devs), "wol_available": wol_available},
                }
            )
        try:
            check_atx_force(action, force)
        except PermissionError as exc:
            return web.json_response({"ok": False, "error": str(exc)}, status=403)
        if action == "power-short" and not glatx_devs and wol_available:
            proc = await asyncio.to_thread(
                subprocess.run, [wol_cmd], capture_output=True, text=True, timeout=10
            )
            return web.json_response(
                {
                    "ok": proc.returncode == 0,
                    "result": {"via": "wol", "stdout": proc.stdout.strip()},
                }
            )
        if not glatx_devs:
            return web.json_response(
                {"ok": False, "error": "no glatx serial dongle attached"}, status=503
            )
        code, data = await asyncio.to_thread(
            _kvmd_post, f"/atx/click?button={encode_kvmd_query(action)}"
        )
        return web.json_response({"ok": code == 200, "result": data.decode("utf-8", "replace")})

    async def handle_msd(request: Any) -> Any:
        if request.method == "GET":
            code, data = await asyncio.to_thread(
                unix_http_request, args.kvmd_sock, "GET", "/msd", None, _kvmd_headers(), 5.0
            )
            return web.Response(status=code, body=data, content_type="application/json")
        body = await request.json()
        action = str(body.get("action", "unmount"))
        if action == "mount":
            image = str(body.get("image", ""))
            await asyncio.to_thread(
                _kvmd_post, f"/msd/set_params?image={encode_kvmd_query(image)}&cdrom=true"
            )
            code, data = await asyncio.to_thread(_kvmd_post, "/msd/set_connected?connected=true")
        else:
            code, data = await asyncio.to_thread(_kvmd_post, "/msd/set_connected?connected=false")
        return web.Response(status=code, body=data, content_type="application/json")

    app = web.Application(middlewares=[auth_mw])
    app.router.add_get("/health", handle_health)
    app.router.add_get("/mode", handle_mode_get)
    app.router.add_post("/mode", handle_mode_post)
    app.router.add_post("/heartbeat", handle_heartbeat)
    app.router.add_get("/screen", handle_screen)
    app.router.add_post("/wait-stable", handle_wait_stable)
    app.router.add_post("/click", handle_click)
    app.router.add_post("/type", handle_type)
    app.router.add_post("/key-chord", handle_key_chord)
    app.router.add_get("/atx", handle_atx)
    app.router.add_post("/atx", handle_atx)
    app.router.add_get("/msd", handle_msd)
    app.router.add_post("/msd", handle_msd)
    return app


async def _serve(args: argparse.Namespace) -> None:
    web: Any = importlib.import_module("aiohttp.web")

    app = _create_app(args)
    runner = web.AppRunner(app)
    await runner.setup()

    sock_path = Path(args.unix_sock)
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    if sock_path.exists():
        sock_path.unlink()
    unix_site = web.UnixSite(runner, str(sock_path))
    await unix_site.start()
    sock_path.chmod(stat.S_IRUSR | stat.S_IWUSR)

    if args.bind:
        host, port_str = args.bind.rsplit(":", 1)
        tcp_site = web.TCPSite(runner, host, int(port_str))
        await tcp_site.start()

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)
    await stop_event.wait()
    await runner.cleanup()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="agent-kvmd dual-mode control plane daemon")
    parser.add_argument("--unix-sock", default="/run/agent-kvm/api.sock")
    parser.add_argument("--kvmd-sock", default="/run/kvmd/kvmd.sock")
    parser.add_argument("--ustreamer-sock", default="/run/kvmd/ustreamer.sock")
    parser.add_argument("--mode-ctl", default="/usr/bin/kvm-mode-ctl")
    parser.add_argument(
        "--state-dir", default=os.environ.get("AGENT_KVM_STATE_DIR", "/run/agent-kvm")
    )
    parser.add_argument("--token-file", default="/userdata/nas-kvm-custom/agent-plane/api.token")
    parser.add_argument("--wol-cmd", default="")
    parser.add_argument(
        "--bind", default="", help="Optional private IP:PORT (e.g. Tailscale IP:8765)"
    )
    args = parser.parse_args(argv)
    asyncio.run(_serve(args))
    return 0


if __name__ == "__main__":
    sys.exit(main())
