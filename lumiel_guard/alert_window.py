"""Shows the desktop alerts of stopped agents, one window at a time.

A block leaves its message in a queue file and starts this script. The first one to start shows a window; the
others find it open and end. Messages that arrive while a window is open are shown together in the next one, so
many sessions stopped at once never cover the screen.

It runs by path with ``python -I``, apart from the hook, and only the standard library is used.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Iterator

QUEUE_NAME = "alerts.jsonl"
_MAX_QUEUE_BYTES = 256 * 1024
_WINDOWS_FLAGS = 0x00000010 | 0x00001000 | 0x00040000  # error icon, system modal, always on top
_NOTICE_GAP_S = 20  # a Linux notice goes away by itself, so the next one waits


@contextmanager
def _held(path: Path, wait_s: float) -> Iterator[bool]:
    """Hold a lock file shared by processes and threads. Yields False when it stays taken for `wait_s`."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+b") as fh:
        end, got = time.monotonic() + wait_s, False
        while not got:
            try:
                if os.name == "nt":
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                got = True
            except OSError:
                if time.monotonic() >= end:
                    break
                time.sleep(0.01)
        try:
            yield got
        finally:
            if got and os.name == "nt":
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)


def add(folder: Path, title: str, body: str) -> None:
    """Leave one message for the window. A queue that nobody empties stops growing."""
    queue = folder / QUEUE_NAME
    with _held(folder / (QUEUE_NAME + ".lock"), 5) as got:
        if not got:
            raise TimeoutError("the alert queue is busy")
        if queue.exists() and queue.stat().st_size > _MAX_QUEUE_BYTES:
            return
        with open(queue, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"title": title, "body": body}) + "\n")


def _take(queue: Path) -> list[dict[str, str]]:
    try:
        lines = queue.read_text(encoding="utf-8", errors="replace").splitlines()
        queue.unlink()
    except FileNotFoundError:
        return []
    found: list[dict[str, str]] = []
    for line in lines:
        try:
            item: Any = json.loads(line)
            found.append({"title": str(item["title"])[:200], "body": str(item["body"])[:4000]})
        except (ValueError, KeyError, TypeError):
            continue
    return found


def message(items: list[dict[str, str]]) -> tuple[str, str]:
    if len(items) == 1:
        return items[0]["title"], items[0]["body"]
    return (
        "Lumiel Guard: agents stopped",
        f"Lumiel Guard stopped {len(items)} more agent sessions.\n\nThey cannot use any tool until you restore access.\n"
        "Open the Lumiel Guard app to review each one.",
    )


def show(title: str, body: str) -> None:
    """One native window. Returns when the user closes it."""
    if os.name == "nt":
        import ctypes

        ctypes.windll.user32.MessageBoxW(None, body, title, _WINDOWS_FLAGS)
    elif sys.platform == "darwin":
        script = (
            "on run argv\n  display dialog (item 1 of argv) with title (item 2 of argv) "
            "with icon stop buttons {\"OK\"} default button \"OK\"\nend run"
        )
        subprocess.run(["osascript", "-e", script, "--", body, title], capture_output=True, check=False)
    elif shutil.which("zenity"):
        subprocess.run(["zenity", "--error", "--no-markup", f"--title={title}", f"--text={body}"], capture_output=True, check=False)
    else:
        subprocess.run(["notify-send", "-u", "critical", title, body], capture_output=True, check=False)
        time.sleep(_NOTICE_GAP_S)


def run(folder: Path, window: Callable[[str, str], None] = show) -> int:
    """Show what is waiting until nothing is left. Returns how many windows this process opened."""
    shown = 0
    while True:
        with _held(folder / "alert_window.lock", 0) as mine:
            if not mine:
                return shown  # the open window shows the rest when it closes
            while True:
                with _held(folder / (QUEUE_NAME + ".lock"), 5) as got:
                    items = _take(folder / QUEUE_NAME) if got else []
                if not items:
                    break
                window(*message(items))
                shown += 1
        # A message may have arrived between the last look and letting go of the window.
        if not (folder / QUEUE_NAME).exists():
            return shown


if __name__ == "__main__":
    run(Path(sys.argv[1]))
