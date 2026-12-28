"""Shared entry point for the PreToolUse and PostToolUse hooks.

Applies the stored operator settings, honours a timed disable and writes the outcome of every call to
the SIEM log, including the calls that were allowed. Pure Python 3.10+ standard library.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Callable

from .agent_freeze import DO_NOT_RETRY
from .admin_store import apply_config_env, bypass_while_disabled
from .session_guard import load_session_state, session_state_path
from .siem_log import emit_siem_event, set_current_action

# Blocks that return before the hook writes its own event.
_UNLOGGED_BLOCKS = ("Lumiel Guard SESSION FROZEN", "Lumiel Guard FAIL-CLOSED", "Lumiel Guard Watchdog")


def _env(name: str) -> str | None:
    return (os.environ.get(name) or "").strip() or None


def _is_frozen(event: dict[str, Any]) -> bool:
    project = _env("LUMIEL_SESSION_STATE")
    if not project:
        return False
    key = _env("LUMIEL_SIGNING_KEY_PATH")
    paths = {project, session_state_path(project, event.get("session_id"))}
    return any(load_session_state(p, key_path=key).get("frozen") for p in paths if Path(p).exists())


def _log(event: Any, layer: str, code: int, msg: str, started: float, disabled: bool) -> None:
    log_path = _env("LUMIEL_SIEM_LOG_PATH")
    if not log_path or (code == 2 and not msg.startswith(_UNLOGGED_BLOCKS)):
        return
    ms = (time.perf_counter() - started) * 1000.0
    project = _env("LUMIEL_SESSION_STATE")
    key = _env("LUMIEL_SIGNING_KEY_PATH")
    tainted = frozen = False
    state_path, stop_id = None, ""
    if project and isinstance(event, dict):
        state_path = session_state_path(project, event.get("session_id"))
        if Path(state_path).exists():
            st = load_session_state(state_path, key_path=key)
            tainted, frozen = bool(st.get("tainted")), bool(st.get("frozen"))
    if code == 2 and project and Path(project).exists():
        stop_id = str((load_session_state(project, key_path=key).get("freeze_info") or {}).get("stop_id") or "")
    if disabled:
        verdict, kind, rule, reason = "WARN", "guard_disabled", "disabled_by_operator", "Allowed: protection is off"
    elif code == 2:
        frozen = frozen or "SESSION FROZEN" in msg
        verdict, kind, rule, reason = "BLOCK", "tool_block", "session_frozen" if frozen else "fail_closed", msg
    elif msg:
        verdict, kind, rule, reason = "WARN", "tool_warn", "advisory", msg
    else:
        verdict, kind, rule, reason = "ALLOW", "tool_allow", "", f"Exit 0 in {ms:.0f} ms"
    emit_siem_event(
        log_path=log_path,
        event_type=kind,
        layer=layer,
        verdict=verdict,
        tool=str(event.get("tool_name") or "unknown") if isinstance(event, dict) else "unknown",
        rule=rule,
        reason=reason,
        session_tainted=tainted,
        session_frozen=frozen,
        state_path=state_path,
        key_path=key,
        stop_id=stop_id,
    )


def run_hook(
    check: Callable[[Any], tuple[int, str]],
    *,
    layer: str,
    while_disabled: Callable[[Any], None] | None = None,
) -> int:
    """Read one event from stdin, evaluate it, log it and return the hook exit code (0 or 2)."""
    for stream in (sys.stdin, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    raw = sys.stdin.read().strip()
    if not raw:
        return 0
    try:
        event = json.loads(raw)
    except (json.JSONDecodeError, RecursionError) as exc:
        sys.stderr.write(f"Lumiel Guard FAIL-CLOSED: invalid JSON input ({exc}).\n")
        return 2
    started = time.perf_counter()
    disabled = False
    if isinstance(event, dict):
        set_current_action(event.get("session_id"), event.get("tool_name"), event.get("tool_input"))
    try:
        apply_config_env()
        disabled = bypass_while_disabled(event) and not _is_frozen(event)
        if disabled and while_disabled is not None:
            while_disabled(event)
    except Exception:
        # Operator settings only ever relax or tune the hook, so without them it runs with its defaults.
        disabled = False
    code, msg = (0, "Lumiel Guard is turned off by the operator for now.") if disabled else check(event)
    try:
        _log(event, layer, code, msg, started, disabled)
    except Exception as exc:
        sys.stderr.write(f"Lumiel Guard: event not logged ({type(exc).__name__}).\n")
    if msg:
        sys.stderr.write(f"{msg} {DO_NOT_RETRY}\n" if code == 2 and layer == "pretool_hook" else msg + "\n")
    return code
