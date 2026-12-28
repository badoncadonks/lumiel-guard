"""The time limits follow the load of the machine, and still catch slow code.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import time
import unittest
from unittest import mock

from tests import cpu_budget


def _quadratic(size: int) -> None:
    text = "![" * (size // 2)
    for i in range(0, len(text), 2):
        text.count("]", i)


class TestCpuBudget(unittest.TestCase):
    def test_a_slow_machine_slows_the_probe_and_the_code_alike(self) -> None:
        for slower in (1.0, 7.7):
            clock = iter([0.0, 0.1 * slower])  # 100 ms of work on the reference machine
            with mock.patch.object(cpu_budget, "machine_scale", return_value=slower), mock.patch.object(time, "process_time", lambda: next(clock)):
                self.assertAlmostEqual(cpu_budget.idle_ms(lambda: None, 150.0), 100.0)

    def test_slow_code_fails_on_a_slow_machine_too(self) -> None:
        for slower in (1.0, 7.7):
            ticks = iter([t for i in range(5) for t in (i * 10.0, i * 10.0 + 0.2 * slower)])  # 200 ms, every time
            with mock.patch.object(cpu_budget, "machine_scale", return_value=slower), mock.patch.object(time, "process_time", lambda: next(ticks)):
                self.assertAlmostEqual(cpu_budget.idle_ms(lambda: None, 150.0), 200.0)

    def test_a_quadratic_scan_fails(self) -> None:
        self.assertGreater(cpu_budget.idle_ms(lambda: _quadratic(200_000), 150.0, tries=1), 150.0)


if __name__ == "__main__":
    unittest.main()
