"""Deterministic adversarial parser fuzz tests for agent-plane (#19)."""

from __future__ import annotations

import importlib.util
import pathlib
import random
import unittest

MOD_PATH = pathlib.Path(__file__).with_name("agent-kvmd.py")
spec = importlib.util.spec_from_file_location("agent_kvmd_fuzz", MOD_PATH)
if not spec or not spec.loader:
    raise RuntimeError(f"failed to load {MOD_PATH}")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


class TestAgentPlaneParserFuzz(unittest.TestCase):
    def test_fuzz_parse_crop_and_validate_out_path(self) -> None:
        rng = random.Random(42)  # noqa: S311
        alphabet = "0123456789.,-/\\a-z\x00 \t\n"
        for _ in range(500):
            s = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 48)))
            try:
                res = mod.parse_crop(s)
                if res is not None:
                    rx, ry, rw, rh = res
                    self.assertTrue(0.0 <= rx <= 1.0 and 0.0 <= ry <= 1.0)
                    self.assertTrue(rw > 0.0 and rh > 0.0)
            except ValueError:
                pass
            try:
                out = mod.validate_out_path(s)
                self.assertTrue(str(out).startswith(("/tmp/", "/private/tmp/")))
            except ValueError:
                pass

    def test_fuzz_scale_coords_and_dhash_inputs(self) -> None:
        rng = random.Random(1337)  # noqa: S311
        for _ in range(500):
            x = rng.uniform(-1e5, 1e5)
            y = rng.uniform(-1e5, 1e5)
            w = rng.choice([-1, 0, 1, 640, 1920, 4096])
            h = rng.choice([-1, 0, 1, 480, 1080, 2160])
            try:
                hx, hy = mod.scale_coords(x, y, w, h)
                self.assertTrue(-32768 <= hx <= 32767)
                self.assertTrue(-32768 <= hy <= 32767)
            except ValueError:
                pass
        with self.assertRaises(ValueError):
            mod.compute_dhash_from_luma([0] * 10)
        with self.assertRaises(ValueError):
            mod.compute_diff_and_rect_from_luma([0], [0, 1], 1, 1)


if __name__ == "__main__":
    unittest.main()
