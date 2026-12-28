"""Terminal rendering for the operator commands. Used only when a person is reading (stdout is a TTY).

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import os
import shutil
import sys
import textwrap
from typing import Any, Callable

from . import quick_re as re

_CODES = {"green": "32", "amber": "33", "red": "31", "dim": "2", "bold": "1", "badge_green": "1;30;42",
          "badge_amber": "1;30;43", "badge_red": "1;37;41"}
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")
_STATUS_COLOR = {"pass": "green", "warn": "amber", "fail": "red", "OK": "green", "WARN": "amber", "FAIL": "red"}


def _enable_windows_ansi() -> bool:
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel = ctypes.windll.kernel32
        handle = kernel.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        return bool(kernel.GetConsoleMode(handle, ctypes.byref(mode)) and kernel.SetConsoleMode(handle, mode.value | 4))
    except (AttributeError, OSError):
        return False


def is_interactive() -> bool:
    try:
        return bool(sys.stdout.isatty())
    except (AttributeError, ValueError):
        return False


def use_color() -> bool:
    if os.environ.get("NO_COLOR") or (os.environ.get("TERM") or "").lower() == "dumb":
        return False
    return is_interactive() and _enable_windows_ansi()


def clean(value: Any) -> str:
    """Drop control and bidi characters: values may come from a hostile file name or log entry."""
    return _CTRL_RE.sub(" ", str(value if value is not None else ""))


class Painter:
    def __init__(self, color: bool) -> None:
        self.color = color

    def __call__(self, text: str, style: str) -> str:
        return f"\x1b[{_CODES[style]}m{text}\x1b[0m" if self.color else text


def _width() -> int:
    return max(60, min(120, shutil.get_terminal_size((100, 24)).columns))


def _fields(rows: list[tuple[str, str]]) -> list[str]:
    pad = max(len(k) for k, _ in rows)
    out = []
    for key, value in rows:
        lines = textwrap.wrap(clean(value), max(30, _width() - pad - 4)) or [""]
        out.append(f"  {key.ljust(pad)}  {lines[0]}")
        out += [" " * (pad + 4) + ln for ln in lines[1:]]
    return out


def render_status(p: dict[str, Any], paint: Painter) -> str:
    if p.get("frozen") or p.get("corrupted_state"):
        badge, note = paint(" FROZEN ", "badge_red"), "Every tool call is blocked until you unfreeze."
    elif p.get("tainted"):
        badge, note = paint(" TAINTED ", "badge_amber"), "Untrusted input was read. Risky actions are blocked."
    else:
        badge, note = paint(" PROTECTED ", "badge_green"), "No untrusted input in this session."
    out = ["", f"  {badge}  {note}", ""]
    rows: list[tuple[str, str]] = []
    info = p.get("freeze_info") if isinstance(p.get("freeze_info"), dict) else None
    if info:
        rows += [("Rule", info.get("rule", "")), ("Tool", info.get("tool", "")), ("Reason", info.get("reason", "")),
                 ("Frozen at", info.get("timestamp_utc", ""))]
    rows += [("Sessions", str(p.get("sessions", 0))), ("State file", p.get("state_path", ""))]
    out += _fields(rows)
    if p.get("frozen") or p.get("corrupted_state"):
        out += ["", "  Review what happened, then run: " + paint("lumiel-guard unfreeze", "bold")]
    return "\n".join(out) + "\n"


def render_doctor(p: dict[str, Any], paint: Painter) -> str:
    out = [""]
    checks = p.get("checks") or []
    pad = max((len(clean(c.get("name")).replace("_", " ")) for c in checks), default=10)
    room = max(30, _width() - pad - 12)
    for c in checks:
        status = str(c.get("status"))
        lines = textwrap.wrap(clean(c.get("detail")), room) or [""]
        name = clean(c.get("name")).replace("_", " ").ljust(pad)
        out.append(f"  {paint(status.upper().ljust(4), _STATUS_COLOR.get(status, 'dim'))}  {name}  {lines[0]}")
        out += [" " * (pad + 10) + ln for ln in lines[1:]]
    counts = {s: sum(1 for c in checks if c.get("status") == s) for s in ("pass", "warn", "fail")}
    overall = str(p.get("status"))
    out += ["", f"  {paint(overall, _STATUS_COLOR.get(overall, 'dim'))}  "
                f"{counts['pass']} passed, {counts['warn']} warnings, {counts['fail']} failed"]
    return "\n".join(out) + "\n"


def render_init(p: dict[str, Any], paint: Painter) -> str:
    head = "Dry run, nothing was written" if p.get("dry_run") else "Lumiel Guard is set up"
    out = ["", f"  {paint(head, 'bold')}", ""]
    key = p.get("signing_key") if isinstance(p.get("signing_key"), dict) else {}
    key_text = "created" if key.get("created") else "already present" if key.get("exists") else "not created"
    rows = [("Project", p.get("target_dir", "")), ("Signing key", key_text)]
    rows += [("Planned" if p.get("dry_run") else "Written", a.split(":", 1)[-1]) for a in p.get("planned_actions", [])]
    rows += [("Backup", b) for b in p.get("backups_created", [])]
    out += _fields(rows)
    if not p.get("dry_run"):
        out += ["", f"  Next: {paint('lumiel-guard doctor', 'bold')}, then {paint('lumiel-guard ui', 'bold')}"]
    return "\n".join(out) + "\n"


def render_config(p: dict[str, Any], paint: Painter) -> str:
    rows = p.get("settings") or []
    pad = max(len(r["name"]) for r in rows)
    vpad = min(40, max(len(clean(r["value"]) or "not set") for r in rows))
    out = [""]
    if p.get("problem"):
        out += [f"  {paint('IGNORED', 'red')}  {clean(p.get('config_path'))} is {clean(p['problem'])}", ""]
    for r in rows:
        value = clean(r["value"]) or "not set"
        src = clean(r["source"]).ljust(11)
        out.append(f"  {r['name'].ljust(pad)}  {value.ljust(vpad)}  {paint(src, 'dim')}  {r['description']}")
    return "\n".join(out) + "\n"


def render_allowlist(p: dict[str, Any], paint: Painter) -> str:
    out = [""]
    if p.get("problem"):
        out += [f"  {paint('IGNORED', 'red')}  the stored list is {clean(p['problem'])}", ""]
    out += [f"  {clean(d)}" for d in p.get("allowed_domains", [])] or [
        "  The allowlist is empty: tainted sessions cannot reach any domain."
    ]
    return "\n".join(out) + "\n"


RENDERERS: dict[str, Callable[[dict[str, Any], Painter], str]] = {
    "status": render_status,
    "doctor": render_doctor,
    "init": render_init,
    "config": render_config,
    "allowlist": render_allowlist,
}
