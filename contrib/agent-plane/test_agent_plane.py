import importlib
import importlib.util
import json
import os
import pathlib
import stat
import subprocess
import tempfile
import time
import unittest

MOD_PATH = pathlib.Path(__file__).with_name("agent-kvmd.py")
CTL_PATH = pathlib.Path(__file__).with_name("kvm-mode-ctl")
spec = importlib.util.spec_from_file_location("agent_kvmd", MOD_PATH)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

HAS_AIOHTTP_AND_PIL = bool(importlib.util.find_spec("aiohttp") and importlib.util.find_spec("PIL"))


class TestAgentPlaneHelpers(unittest.TestCase):
    def test_scale_coords_normalized_and_pixel(self) -> None:
        self.assertEqual(mod.scale_coords(0.0, 0.0, 1920, 1080), (-32768, -32768))
        self.assertEqual(mod.scale_coords(1.0, 1.0, 1920, 1080), (32767, 32767))
        mx, my = mod.scale_coords(960, 540, 1920, 1080)
        self.assertLessEqual(abs(mx), 1)
        self.assertLessEqual(abs(my), 1)

    def test_parse_crop(self) -> None:
        self.assertIsNone(mod.parse_crop(None))
        self.assertEqual(mod.parse_crop("0.1,0.2,0.3,0.4"), (0.1, 0.2, 0.3, 0.4))
        with self.assertRaises(ValueError):
            mod.parse_crop("0.1,0.2")

    def test_atx_force_gate(self) -> None:
        with self.assertRaises(PermissionError):
            mod.check_atx_force("reset", False)
        with self.assertRaises(PermissionError):
            mod.check_atx_force("power-long", False)
        mod.check_atx_force("reset", True)
        mod.check_atx_force("power-short", False)

    def test_dhash_and_dirty_rect(self) -> None:
        pixels_flat = [10] * 72
        self.assertEqual(mod.compute_dhash_from_luma(pixels_flat), "0000000000000000")
        a = [10] * (10 * 10)
        b = list(a)
        b[2 * 10 + 3] = 200
        b[2 * 10 + 4] = 200
        pct, rect = mod.compute_diff_and_rect_from_luma(a, b, 10, 10)
        self.assertAlmostEqual(pct, 2.0)
        assert rect is not None
        self.assertAlmostEqual(rect["rx"], 0.3)
        self.assertAlmostEqual(rect["ry"], 0.2)
        self.assertAlmostEqual(rect["rw"], 0.2)
        self.assertAlmostEqual(rect["rh"], 0.1)

    def test_validate_out_path_blocks_traversal_and_outside_tmp(self) -> None:
        ok = mod.validate_out_path("/tmp/ok.jpg")
        self.assertEqual(ok, pathlib.Path("/tmp/ok.jpg").resolve())
        for bad in ("/etc/passwd", "/tmp/../etc/shadow", "/userdata/x", "/tmp", "/tmp/a\x00b"):
            with self.assertRaises(ValueError, msg=bad):
                mod.validate_out_path(bad)
        with tempfile.TemporaryDirectory(dir="/tmp") as td:
            link = pathlib.Path(td) / "escape.jpg"
            link.symlink_to("/etc/passwd")
            with self.assertRaises(ValueError):
                mod.validate_out_path(str(link))

    def test_verify_bearer_token_constant_time(self) -> None:
        self.assertTrue(mod.verify_bearer_token("Bearer secret-tok", "secret-tok"))
        self.assertFalse(mod.verify_bearer_token("Bearer wrong-tok", "secret-tok"))
        self.assertFalse(mod.verify_bearer_token("secret-tok", "secret-tok"))
        self.assertFalse(mod.verify_bearer_token("Bearer secret-tok", None))
        self.assertFalse(mod.verify_bearer_token("Bearer ", ""))

    def test_encode_kvmd_query_and_validators(self) -> None:
        self.assertEqual(mod.encode_kvmd_query("left&x=1"), "left%26x%3D1")
        self.assertEqual(mod.validate_mouse_button("left"), "left")
        with self.assertRaises(ValueError):
            mod.validate_mouse_button("left&x=1")
        self.assertEqual(mod.validate_atx_action("reset"), "reset")
        with self.assertRaises(ValueError):
            mod.validate_atx_action("reset&x=1")

    def test_read_mode_fast_reads_state_files_without_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = pathlib.Path(td) / "state"
            self.assertEqual(mod.read_mode_fast(state_dir), "human")
            state_dir.mkdir(parents=True)
            (state_dir / "mode").write_text("agent\n", encoding="utf-8")
            self.assertEqual(mod.read_mode_fast(state_dir), "agent")
            (state_dir / "mode").write_text("   \n", encoding="utf-8")
            self.assertEqual(mod.read_mode_fast(state_dir), "human")

    def test_write_bytes_nofollow_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory(dir="/tmp") as td:
            target = pathlib.Path(td) / "target.bin"
            target.write_bytes(b"original")
            link = pathlib.Path(td) / "link.bin"
            link.symlink_to(target)
            with self.assertRaises(OSError):
                mod.write_bytes_nofollow(link, b"overwritten")
            self.assertEqual(target.read_bytes(), b"original")
            real_out = pathlib.Path(td) / "real.bin"
            mod.write_bytes_nofollow(real_out, b"ok")
            self.assertEqual(real_out.read_bytes(), b"ok")

    def test_kvm_mode_ctl_watchdog_auto_reverts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = pathlib.Path(td) / "state"
            nginx_dir = pathlib.Path(td) / "nginx"
            nginx_pid = pathlib.Path(td) / "nginx.pid"
            env = {
                **os.environ,
                "AGENT_KVM_STATE_DIR": str(state_dir),
                "AGENT_KVM_NGINX_EXTRA_DIR": str(nginx_dir),
                "AGENT_KVM_NGINX_PID": str(nginx_pid),
                "AGENT_KVM_SKIP_SYS": "1",
            }
            subprocess.run(
                ["sh", str(CTL_PATH), "agent", "--ttl", "60", "--json"],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            (state_dir / "heartbeat").write_text(str(int(time.time()) - 120), encoding="utf-8")
            subprocess.run(["sh", str(CTL_PATH), "watchdog"], env=env, check=True)
            res = subprocess.run(
                ["sh", str(CTL_PATH), "status", "--json"],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            data = json.loads(res.stdout)
            self.assertEqual(data["mode"], "human")
            self.assertEqual((nginx_dir / "nginx.ctx-server.conf").read_text(encoding="utf-8"), "")


@unittest.skipUnless(HAS_AIOHTTP_AND_PIL, "aiohttp/PIL not installed locally")
class TestAgentKvmdUnixSocketE2E(unittest.TestCase):
    def test_unix_socket_e2e_security_and_routes(self) -> None:
        import argparse
        import asyncio
        import http.server
        import io
        import socketserver
        import threading

        web = importlib.import_module("aiohttp.web")
        Image = importlib.import_module("PIL.Image")

        buf = io.BytesIO()
        Image.new("RGB", (32, 24), (20, 80, 160)).save(buf, format="JPEG")
        jpg_bytes = buf.getvalue()
        seen_paths: list[str] = []
        snapshot_calls = 0
        ws_woke = False

        class _MockKvmdHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                pass

            def _reply(self) -> None:
                nonlocal snapshot_calls, ws_woke
                seen_paths.append(self.path)
                if self.path.startswith("/ws"):
                    ws_woke = True
                    self.send_response(426)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                elif self.path.startswith("/streamer/snapshot"):
                    snapshot_calls += 1
                    if snapshot_calls == 1:
                        body = b'{"ok":false,"error":"streamer_idle"}'
                        self.send_response(503)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    else:
                        self.send_response(200)
                        self.send_header("Content-Type", "image/jpeg")
                        self.send_header("Content-Length", str(len(jpg_bytes)))
                        self.end_headers()
                        self.wfile.write(jpg_bytes)
                else:
                    body = b'{"ok":true,"result":{}}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def do_GET(self) -> None:
                self._reply()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                self._reply()

        class _UnixThreadingServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
            daemon_threads = True

        async def run_scenario() -> None:
            with tempfile.TemporaryDirectory() as td:
                td_path = pathlib.Path(td)
                kvmd_sock = td_path / "kvmd.sock"
                api_sock = td_path / "api.sock"
                token_file = td_path / "api.token"
                token_file.write_text("e2e-secret-token\n", encoding="utf-8")

                # Mock mode-ctl script that records invocations.
                state_dir = td_path / "state"
                state_dir.mkdir(parents=True)
                (state_dir / "mode").write_text("hybrid\n", encoding="utf-8")
                mode_ctl_called = td_path / "mode_ctl_called"
                mode_ctl = td_path / "mode-ctl"
                mode_ctl.write_text(
                    f'#!/bin/sh\ntouch "{mode_ctl_called}"\necho \'{{"mode":"human"}}\'\n',
                    encoding="utf-8",
                )
                mode_ctl.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)

                # Mock kvmd Unix HTTP server on its own thread (like real kvmd process).
                kvmd_server = _UnixThreadingServer(str(kvmd_sock), _MockKvmdHandler)
                kvmd_thread = threading.Thread(target=kvmd_server.serve_forever, daemon=True)
                kvmd_thread.start()

                args = argparse.Namespace(
                    unix_sock=str(api_sock),
                    kvmd_sock=str(kvmd_sock),
                    ustreamer_sock=str(td_path / "none.sock"),
                    mode_ctl=str(mode_ctl),
                    state_dir=str(state_dir),
                    token_file=str(token_file),
                    wol_cmd="",
                    bind="",
                )
                api_app = mod._create_app(args)
                api_runner = web.AppRunner(api_app)
                await api_runner.setup()
                api_site = web.UnixSite(api_runner, str(api_sock))
                await api_site.start()

                try:
                    # Run sync Unix socket requests in a thread so aiohttp stays responsive.
                    def req(method: str, path: str, body: dict | None = None) -> tuple[int, bytes]:
                        raw_body = json.dumps(body).encode("utf-8") if body is not None else None
                        hdrs = (
                            {"Content-Type": "application/json"} if raw_body is not None else None
                        )
                        return mod.unix_http_request(
                            str(api_sock), method, path, body=raw_body, headers=hdrs
                        )

                    code, health_raw = await asyncio.to_thread(req, "GET", "/health")
                    self.assertEqual(code, 200)
                    self.assertEqual(json.loads(health_raw)["mode"], "hybrid")
                    self.assertFalse(
                        mode_ctl_called.exists(), "GET /health should not invoke mode-ctl"
                    )

                    code, _ = await asyncio.to_thread(req, "GET", "/screen?out=/etc/passwd")
                    self.assertEqual(code, 400)

                    # First snapshot returns 503; wake=1 should touch /ws and retry once.
                    code, _ = await asyncio.to_thread(req, "GET", "/screen?wake=1")
                    self.assertEqual(code, 200)
                    self.assertTrue(ws_woke, "expected /screen?wake=1 to touch /ws")
                    self.assertEqual(snapshot_calls, 2)

                    ok_out = "/tmp/test_ap_e2e.jpg"
                    try:
                        code, _ = await asyncio.to_thread(req, "GET", f"/screen?out={ok_out}")
                        self.assertEqual(code, 200)
                        self.assertTrue(pathlib.Path(ok_out).exists())
                    finally:
                        pathlib.Path(ok_out).unlink(missing_ok=True)

                    code, _ = await asyncio.to_thread(
                        req, "POST", "/click", {"x": 0.5, "y": 0.5, "button": "left&x=1"}
                    )
                    self.assertEqual(code, 400)

                    code, _ = await asyncio.to_thread(
                        req, "POST", "/click", {"x": 0.5, "y": 0.5, "button": "left"}
                    )
                    self.assertEqual(code, 200)

                    code, _ = await asyncio.to_thread(
                        req, "POST", "/key-chord", {"keys": ["Enter&x=1"]}
                    )
                    self.assertEqual(code, 200)
                    self.assertTrue(
                        any("Enter%26x%3D1" in p for p in seen_paths),
                        f"expected percent-encoded key chord in {seen_paths}",
                    )

                    code, _ = await asyncio.to_thread(
                        req, "POST", "/atx", {"action": "reset", "force": False}
                    )
                    self.assertEqual(code, 403)

                    # TCP auth check
                    tcp_site = web.TCPSite(api_runner, "127.0.0.1", 0)
                    await tcp_site.start()
                    port = tcp_site._server.sockets[0].getsockname()[1]

                    import http.client

                    def tcp_req(auth: str | None) -> int:
                        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                        hdrs = {"Authorization": auth} if auth else {}
                        conn.request("GET", "/mode", headers=hdrs)
                        status = conn.getresponse().status
                        conn.close()
                        return status

                    self.assertEqual(await asyncio.to_thread(tcp_req, None), 401)
                    self.assertEqual(await asyncio.to_thread(tcp_req, "Bearer wrong"), 401)
                    self.assertEqual(
                        await asyncio.to_thread(tcp_req, "Bearer e2e-secret-token"), 200
                    )
                finally:
                    await api_runner.cleanup()
                    kvmd_server.shutdown()
                    kvmd_server.server_close()

        asyncio.run(run_scenario())


if __name__ == "__main__":
    unittest.main()
