"""How much of a tool call is looked at. A longer one is refused, so nothing passes because it comes after the last value read.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from typing import Any

MAX_DEPTH = 12
MAX_VALUES = 2_000


def too_big_to_check(obj: Any) -> bool:
    """More values or levels than the checks look at."""
    level, seen = [obj], 0
    for _ in range(MAX_DEPTH):
        deeper: list[Any] = []
        for cur in level:
            if isinstance(cur, (dict, list)):
                inner = list(cur.values()) if isinstance(cur, dict) else cur
                seen += len(inner)
                if seen > MAX_VALUES:
                    return True
                deeper.extend(inner)
        if not deeper:
            return False
        level = deeper
    return any(isinstance(cur, (dict, list)) and cur for cur in level)
