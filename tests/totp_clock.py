# SPDX-License-Identifier: AGPL-3.0-only
"""Authenticator codes for tests that go through the real clock.

A code is valid only in its own 30-second step. One generated just before the step ends can expire before the test uses
it, more often on a busy machine. That refusal is correct, so the tests wait for a fresh step instead.
"""
from __future__ import annotations

import time

from lumiel_guard.totp_auth import generate_totp_code

STEP_S = 30
ROOM_S = 15  # what a slow machine may need between generating the code and checking it


def fresh_code(secret: str, steps: int = 0) -> str:
    left = STEP_S - time.time() % STEP_S
    if left < ROOM_S:
        time.sleep(left + 0.05)
    return generate_totp_code(secret, timestamp=time.time() + steps * STEP_S)
