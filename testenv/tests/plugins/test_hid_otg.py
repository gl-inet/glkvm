# SPDX-License-Identifier: GPL-3.0-or-later

from unittest.mock import patch

import pytest
from evdev import ecodes

from kvmd.aiomulti import AioProcessNotifier

# The OTG package reads /proc/gl-hw-info/model at import time.
with patch("kvmd.utils.get_model_name", return_value="rm1pe"):
    from kvmd.plugins.hid.otg.events import MouseButtonEvent
    from kvmd.plugins.hid.otg.events import make_keyboard_event
    from kvmd.plugins.hid.otg.keyboard import KeyboardProcess
    from kvmd.plugins.hid.otg.mouse import MouseProcess


def _device_options() -> dict:
    return {
        "notifier": AioProcessNotifier(),
        "device_path": "/dev/null",
        "select_timeout": 0.1,
        "queue_timeout": 0.1,
        "write_retries": 1,
        "noop": True,
    }


@pytest.mark.parametrize(("key", "pressed"), [
    (ecodes.KEY_A, b"\x00\x00\x04" + bytes(5)),
    (ecodes.KEY_LEFTSHIFT, b"\x02" + bytes(7)),
])
def test_keyboard_duplicate_states(key: int, pressed: bytes) -> None:
    keyboard = KeyboardProcess(**_device_options())
    reports = [
        report
        for state in (True, True, False, False, True, False)
        for report in keyboard._process_event(make_keyboard_event(key, state))
    ]
    assert reports == [pressed, bytes(8), pressed, bytes(8)]


def test_mouse_duplicate_states() -> None:
    mouse = MouseProcess(absolute=True, horizontal_wheel=True, **_device_options())
    reports = [
        report
        for state in (True, True, False, False, True, False)
        for report in mouse._process_event(MouseButtonEvent(ecodes.BTN_LEFT, state))
    ]
    assert [report[0] for report in reports] == [1, 0, 1, 0]
