"""The `re` module, with patterns that are compiled the first time they are used.

An agent waits for the hook before every call, and one call needs only a small part of the
patterns the package defines. A pattern that cannot be compiled raises when it is used, so the
hook blocks the call; tests/test_quick_start.py compiles every pattern in the package.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import re as _re
from re import *  # noqa: F403 - this module stands in for `re`
from re import A, ASCII, DOTALL, I, IGNORECASE, M, MULTILINE, S, U, UNICODE, VERBOSE, X, Match, Pattern, error, escape  # noqa: F401
from typing import Any

_FLAGS_INSIDE = _re.compile(r"\(\?[aiLmsux]+\)")  # flags written inside the pattern
_METHODS = ("search", "match", "fullmatch", "findall", "finditer", "sub", "subn", "split", "scanner")


class LazyPattern:
    """Behaves as the compiled pattern and becomes one on first use."""

    def __init__(self, pattern: str, flags: int) -> None:
        self.pattern = pattern
        self.flags = flags if flags & ASCII else flags | UNICODE

    def compiled(self) -> Pattern[str]:
        kept = self.__dict__.get("_kept")
        if kept is None:
            kept = _re.compile(self.pattern, self.flags)
            for name in _METHODS:  # later calls go straight to the compiled pattern
                self.__dict__[name] = getattr(kept, name)
            self.__dict__["_kept"] = kept
        return kept

    def __getattr__(self, name: str) -> Any:
        if name.startswith("__"):
            raise AttributeError(name)
        return getattr(self.compiled(), name)

    def __reduce__(self) -> tuple[Any, ...]:
        return _re.compile, (self.pattern, self.flags)

    def __eq__(self, other: object) -> bool:
        return self.compiled() == ready(other)

    def __hash__(self) -> int:
        return hash(self.compiled())

    def __repr__(self) -> str:
        return repr(self.compiled())


def ready(pattern: Any) -> Any:
    return pattern.compiled() if isinstance(pattern, LazyPattern) else pattern


def compile(pattern: Any, flags: int = 0) -> Any:  # noqa: A001 - same name as in `re`
    if isinstance(pattern, str) and not _FLAGS_INSIDE.search(pattern):
        return LazyPattern(pattern, int(flags))
    return _re.compile(ready(pattern), flags)


def search(pattern: Any, string: Any, flags: int = 0) -> Any:
    return _re.search(ready(pattern), string, flags)


def match(pattern: Any, string: Any, flags: int = 0) -> Any:
    return _re.match(ready(pattern), string, flags)


def fullmatch(pattern: Any, string: Any, flags: int = 0) -> Any:
    return _re.fullmatch(ready(pattern), string, flags)


def findall(pattern: Any, string: Any, flags: int = 0) -> Any:
    return _re.findall(ready(pattern), string, flags)


def finditer(pattern: Any, string: Any, flags: int = 0) -> Any:
    return _re.finditer(ready(pattern), string, flags)


def split(pattern: Any, string: Any, maxsplit: int = 0, flags: int = 0) -> Any:
    return _re.split(ready(pattern), string, maxsplit=maxsplit, flags=flags)


def sub(pattern: Any, repl: Any, string: Any, count: int = 0, flags: int = 0) -> Any:
    return _re.sub(ready(pattern), repl, string, count=count, flags=flags)
