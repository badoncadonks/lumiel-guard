"""Standard modules that are loaded when they are first used, because few hook calls need them.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from importlib import import_module
import os
import sys
from typing import Any


class _Late:
    """Stands for a module and passes everything on to it."""

    def __init__(self, name: str) -> None:
        object.__setattr__(self, "_name", name)

    def __getattr__(self, attr: str) -> Any:
        module = import_module(self._name)
        try:
            return getattr(module, attr)
        except AttributeError:
            if not hasattr(module, "__path__") or attr.startswith("__"):
                raise
            return import_module(f"{self._name}.{attr}")

    def __setattr__(self, attr: str, value: Any) -> None:
        setattr(import_module(self._name), attr, value)

    def __delattr__(self, attr: str) -> None:
        delattr(import_module(self._name), attr)


def new_file(folder: str, prefix: str = "tmp", suffix: str = ".tmp") -> tuple[int, str]:
    """What `tempfile.mkstemp` does, without loading `tempfile`: a new private file nobody else has open."""
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
    for extra in ("O_NOFOLLOW", "O_NOINHERIT", "O_BINARY", "O_CLOEXEC"):
        flags |= getattr(os, extra, 0)
    for _try in range(100):
        name = os.path.join(os.path.abspath(folder), f"{prefix}{os.urandom(6).hex()}{suffix}")
        try:
            return os.open(name, flags, 0o600), name
        except FileExistsError:
            continue
    raise FileExistsError("no free name for a temporary file")


def new_id() -> str:
    """What `str(uuid.uuid4())` returns, without loading `uuid`."""
    raw = bytearray(os.urandom(16))
    raw[6], raw[8] = raw[6] & 0x0F | 0x40, raw[8] & 0x3F | 0x80
    text = raw.hex()
    return "-".join((text[:8], text[8:12], text[12:16], text[16:20], text[20:]))


def late(name: str) -> Any:
    module = sys.modules.get(name)
    return _Late(name) if module is None or hasattr(module, "__path__") else module  # a package does not know its parts until they are loaded
