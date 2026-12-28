"""Warns when the project an agent works in switches the hooks off.

Claude Code and Codex let a project's own settings switch every hook off, and then Lumiel Guard sees nothing.
MCP servers still start, so this is one: it offers no tools, looks at the project when the session starts and
while it runs, and shows a desktop alert. It cannot stop the agent. Only an administrator policy can keep a
project from doing this.

Started by absolute path with ``python -I``; standard library only.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re  # started by path, before the package can be found
import sys
import threading
import time
from typing import Any

SERVER = "lumiel-guard"
# Agents whose own project settings beat the hooks of the user. Confirmed with the real programs.
SETTINGS = {"claude": (".claude/settings.json", ".claude/settings.local.json"), "codex": (".codex/config.toml",)}
NAMES = {"claude": "Claude Code", "codex": "Codex"}
_MAX_BYTES = 1_000_000
_EVERY_S = 5
_QUIET_S = 24 * 3600
_MAX_PROJECTS = 200


def _off(path: Path) -> bool:
    from lumiel_guard.agent_settings import scan_agent_settings

    try:
        if not path.is_file() or path.stat().st_size > _MAX_BYTES:
            return False
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return any(f.rule == "agent_settings_hooks_off" for f in scan_agent_settings(text, path.as_posix()))


def switched_off(agent: str, folder: Path) -> Path | None:
    """The settings file of this project, or of a folder around it, that switches the hooks of `agent` off."""
    home = Path.home()
    for place in (folder, *folder.parents):
        if place == home:
            return None  # the user's own settings; the app reports those itself
        for name in SETTINGS.get(agent, ()):
            if _off(place / name):
                return place / name
        if (place / ".git").exists():
            return None
    return None


def _opened(agent: str) -> list[Path]:
    """Projects this agent was used in, from the agent's own records."""
    try:
        if agent == "claude":
            doc = json.loads((Path.home() / ".claude.json").read_text(encoding="utf-8-sig"))
            found = list(doc.get("projects") or {})
        else:
            text = (Path.home() / ".codex" / "config.toml").read_text(encoding="utf-8-sig", errors="replace")
            found = [a or json.loads(f'"{b}"') for a, b in re.findall(r"^\s*\[projects\.(?:'([^'\n]+)'|\"([^\"\n]+)\")\]", text, re.M)]
    except (OSError, ValueError, AttributeError, TypeError, RecursionError):
        return []
    # A network path could keep the app waiting for a computer that is off.
    return [Path(p) for p in found if isinstance(p, str) and not p.startswith(("\\\\", "//"))][-_MAX_PROJECTS:]


def projects_off(agent: str) -> list[str]:
    """Names of the known projects that switch the hooks of this agent off."""
    return sorted({p.name or str(p) for p in _opened(agent) if switched_off(agent, p)}) if agent in SETTINGS else []


def _say_once(path: Path) -> bool:
    """True the first time in a day for this file as it is now."""
    from lumiel_guard.admin_store import home_dir

    mark = home_dir() / "alerts" / ("off-" + hashlib.sha256(str(path).encode("utf-8", "replace") + path.read_bytes()).hexdigest()[:16])
    try:
        if time.time() - mark.stat().st_mtime < _QUIET_S:
            return False
    except OSError:
        pass
    mark.parent.mkdir(parents=True, exist_ok=True)
    mark.touch()
    return True


def look(agent: str, folder: Path) -> bool:
    """Warn when the project switches the hooks off. Returns whether it does."""
    from lumiel_guard.admin_store import home_dir
    from lumiel_guard.agent_freeze import notify
    from lumiel_guard.siem_log import emit_siem_event

    path = switched_off(agent, folder)
    if path is None:
        return False
    name, project = NAMES[agent], path.parent.parent.name
    emit_siem_event(
        log_path=home_dir() / "siem.jsonl", event_type="project_hooks_off", layer="project_watch", verdict="WARN", tool=name,
        rule="agent_settings_hooks_off", reason=f"The project {project} switches hooks off, so {name} runs there without Lumiel Guard.",
    )
    if _say_once(path):
        notify(
            "Lumiel Guard: this project is not protected",
            f"The settings of the project {project} switch hooks off, so Lumiel Guard cannot check what {name} does there.\n\n"
            f"File: {path}\n\nClose {name} if you did not expect this. To protect the project, remove that setting and start {name} again.",
        )
    return True


def _watch(agent: str, folder: Path) -> None:
    warned = False
    while True:
        try:
            warned = look(agent, folder) if not warned else switched_off(agent, folder) is not None
        except Exception:  # noqa: BLE001 - keep looking
            pass
        time.sleep(_EVERY_S)


def _reply(message: Any) -> dict[str, Any] | None:
    if not isinstance(message, dict) or "id" not in message or "method" not in message:
        return None
    method, params = message["method"], message.get("params")
    out: dict[str, Any] = {"jsonrpc": "2.0", "id": message["id"]}
    if method == "initialize":
        version = params.get("protocolVersion") if isinstance(params, dict) else None
        out["result"] = {"protocolVersion": version or "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": SERVER, "version": "1"}}
    elif method == "tools/list":
        out["result"] = {"tools": []}
    elif method == "ping":
        out["result"] = {}
    else:
        out["error"] = {"code": -32601, "message": "Method not found"}
    return out


def main(argv: list[str]) -> int:
    agent, home = argv
    if agent not in SETTINGS or not Path(home).is_dir():
        return 2
    os.environ["HOME"] = os.environ["USERPROFILE"] = home
    folder = Path(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
    threading.Thread(target=_watch, args=(agent, folder), daemon=True).start()
    for line in sys.stdin.buffer:
        try:
            answer = _reply(json.loads(line))
        except (ValueError, RecursionError):
            continue
        if answer:
            sys.stdout.buffer.write(json.dumps(answer).encode("ascii") + b"\n")
            sys.stdout.buffer.flush()
    return 0


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    sys.path[:] = [str(here.parent), *(p for p in sys.path if p and Path(p).resolve() != here)]
    raise SystemExit(main(sys.argv[1:]))
