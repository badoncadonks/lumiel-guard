"""Time limits for tests, scaled by how busy the machine is at that moment.

The limits themselves are for an idle reference machine and stay fixed. The probe does not touch the guard's code, so
a guard that gets slower fails on a busy machine as it does on an idle one.
"""

from __future__ import annotations

import gc
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Callable

from lumiel_guard import quick_re

_IDLE_MS_PER_LOOP = 2.6  # reference machine, idle
_LOOPS = 40  # about 0.1 s: Windows counts CPU time in steps of 16 ms
# Only stops a broken probe. It was 4.0, which is less than a busy host slows a virtual machine (7.7 times, measured):
# the guard and the probe were slowed alike, and the test failed because the scale could not follow.
_MAX_SCALE = 32.0
_WORD = re.compile(r"[a-z]+\d+")
_TEXT = " ".join(f"tok{i} val{i * 7}" for i in range(4_000))


def compile_patterns() -> None:
    """Compile what the loaded modules define. A process does it once, so it is no part of the time of one scan."""
    for item in gc.get_objects():
        if isinstance(item, quick_re.LazyPattern):
            item.compiled()


def machine_scale() -> float:
    """1.0 on an idle reference machine, more when it is shared or throttled.

    In CPU time, like the tests that use it. Clock time also grows while other programs run, so a busy machine would
    excuse slow code.
    """
    compile_patterns()
    runs = []
    for _ in range(3):
        t0 = time.process_time()
        for _ in range(_LOOPS):
            hits = [m.group(0).upper() for m in _WORD.finditer(_TEXT)]
            {h: len(h) for h in hits}
        runs.append((time.process_time() - t0) * 1000.0 / _LOOPS)
    return min(_MAX_SCALE, max(1.0, sorted(runs)[1] / _IDLE_MS_PER_LOOP))


def scale_apart() -> float:
    """`machine_scale` measured in a program of its own, for tests that run under tracemalloc: that slows this one."""
    done = subprocess.run([sys.executable, "-c", "from tests.cpu_budget import machine_scale; print(machine_scale())"],
                          capture_output=True, text=True, cwd=Path(__file__).resolve().parents[1], timeout=120, check=True)
    return float(done.stdout)


def idle_ms(run: Callable[[], Any], limit_ms: float, tries: int = 5) -> float:
    """CPU milliseconds `run` would take on the idle reference machine: the best of a few tries.

    The machine is probed before and after each try, because its load changes in between. A busy moment slows some
    tries. Slow code is slow in all of them.
    """
    best = float("inf")
    before = machine_scale()
    for _ in range(tries):
        t0 = time.process_time()
        run()
        spent = (time.process_time() - t0) * 1000.0
        after = machine_scale()
        best = min(best, spent / max(before, after))
        if best < limit_ms:
            break
        before = after
    return best
