"""The first window must lie inside the screen, also on a small or a scaled one."""
import importlib.util
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2] / "desktop" / "launcher.py"


@pytest.mark.parametrize("area,scale", [((0, 0, 1280, 920), 1), ((0, 0, 1920, 1032), 1.5), ((0, 0, 1366, 728), 1), ((0, 0, 2560, 1400), 1), ((60, 0, 1540, 1000), 1.25), ((0, 0, 1024, 728), 1)])
def test_window_lies_inside_the_usable_screen(area, scale):
    spec = importlib.util.spec_from_file_location("mamzo_launcher", SRC)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    w, h, x, y = m.fit(*area, scale)
    left, top, wide, high = (v / scale for v in area)
    assert x >= int(left) and y >= int(top) and x + w <= left + wide + 1 and y + h <= top + high + 1 and w <= 1320 and h <= 860
