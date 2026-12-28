"""Protect every supported agent on this computer, without choosing a project.

Adds one entry to each agent's user-level hook file and removes exactly that entry again. Every file is backed up
before it changes. A file that cannot be parsed is left alone and reported. What cannot be protected is said so.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import sys
import time
from typing import Any, Callable

from . import quick_re as re
from . import project_watch
from .admin_store import audit, home_dir, new_signing_key, require_totp
from .onboarding import _atomic_write_json
from .trust_signing import resolve_key_path

_HOOK = Path(__file__).resolve().with_name("agent_hook.py")
_MARK = "lumiel_guard/agent_hook.py"
_PLUGIN = """// Lumiel Guard. Written by "lumiel-guard protect"; remove it with "lumiel-guard protect --undo".
import { spawnSync } from "node:child_process"

const check = (stage, cwd, input, args, output) => {
  const event = { session_id: input.sessionID, cwd, tool_name: input.tool, tool_input: args ?? {} }
  if (stage === "post") event.tool_response = output ?? ""
  const run = spawnSync(@@PYTHON@@, ["-I", @@HOOK@@, "opencode", stage, @@HOME@@],
    { input: JSON.stringify(event), encoding: "utf8", windowsHide: true, timeout: 60000, maxBuffer: 8 << 20 })
  const said = (run.stderr || "").trim()
  if (run.status === 0 && !run.error) return { problem: "", note: said }
  return { problem: said || "Lumiel Guard could not check this call, so it was blocked.", note: "" }
}

export const LumielGuard = async ({ directory }) => ({
  "tool.execute.before": async (input, output) => {
    const { problem } = check("pre", directory, input, output.args)
    if (problem) throw new Error(problem)
  },
  "tool.execute.after": async (input, output) => {
    const { problem, note } = check("post", directory, input, input.args, output.output)
    if (problem) output.output = problem
    else if (note) output.output = note + "\\n\\n" + (output.output ?? "")
  },
})
"""


def _python() -> str:
    exe = Path(sys.executable)
    console = exe.with_name("python.exe")
    return str(console if exe.name.lower() == "pythonw.exe" and console.exists() else exe)


def _argv(agent: str, stage: str) -> list[str]:
    return [_python(), "-I", str(_HOOK), agent, stage, str(Path.home())]


def _line(agent: str, stage: str) -> str:
    """A command line that reads the same in cmd, PowerShell (after &), Git Bash and sh."""
    parts = [a.replace("\\", "/") for a in _argv(agent, stage)]
    if any(c in p for p in parts for c in "\"'`$%\n"):
        raise ValueError("The Python or home folder path has characters that cannot be quoted safely.")
    return " ".join(f'"{p}"' if i in (0, 2, 5) else p for i, p in enumerate(parts))


def _claude(stage: str) -> dict[str, Any]:
    python, *args = _argv("claude", stage)
    return {"matcher": "*", "hooks": [{"type": "command", "command": python, "args": args, "timeout": 60, "onFailure": "block"}]}


def _codex(stage: str) -> dict[str, Any]:
    line = _line("codex", stage)
    return {"matcher": ".*", "hooks": [{"type": "command", "command": line, "commandWindows": line if os.name != "nt" else "& " + line, "timeout": 60}]}


def _gemini(stage: str) -> dict[str, Any]:
    line = _line("gemini", stage)
    return {"matcher": ".*", "hooks": [{"type": "command", "name": "lumiel-guard", "command": ("& " if os.name == "nt" else "") + line, "timeout": 60_000}]}


def _antigravity(stage: str) -> dict[str, Any]:
    return {"matcher": ".*", "hooks": [{"type": "command", "command": _line("antigravity", stage), "timeout": 60}]}


def _cursor(stage: str) -> dict[str, Any]:
    return {"command": _line("cursor", stage), "timeout": 60, "failClosed": stage == "pre"}


class Agent:
    def __init__(self, aid: str, name: str, folder: str, binary: str, config: str,
                 stages: tuple[str, str], entry: Callable[[str], dict[str, Any]] | None, note: str = "") -> None:
        self.id, self.name, self.folder, self.binary = aid, name, folder, binary
        self.config, self.stages, self.entry, self.note = config, stages, entry, note

    @property
    def path(self) -> Path:
        return Path.home() / self.config

    def installed(self) -> bool:
        return (Path.home() / self.folder).is_dir() or shutil.which(self.binary) is not None

    def table(self, doc: dict[str, Any], *, create: bool) -> dict[str, Any] | None:
        """The object that maps event names to entries."""
        key = "lumiel-guard" if self.id == "antigravity" else "hooks"
        if key not in doc and create:
            doc[key] = {}
        found = doc.get(key)
        if found is not None and not isinstance(found, dict):
            raise ValueError(f"{self.path} has an unexpected layout")
        return found


AGENTS = (
    Agent("claude", "Claude Code", ".claude", "claude", ".claude/settings.json", ("PreToolUse", "PostToolUse"), _claude),
    Agent("codex", "Codex", ".codex", "codex", ".codex/hooks.json", ("PreToolUse", "PostToolUse"), _codex,
          "Codex asks you to approve new hooks. Open Codex and run /hooks."),
    Agent("gemini", "Gemini CLI", ".gemini", "gemini", ".gemini/settings.json", ("BeforeTool", "AfterTool"), _gemini,
          "Gemini CLI lets a call through if a hook fails to start."),
    Agent("antigravity", "Antigravity", ".gemini/config", "agy", ".gemini/config/hooks.json", ("PreToolUse", "PostToolUse"), _antigravity,
          "Antigravity lets a call through if a hook fails to start."),
    Agent("cursor", "Cursor", ".cursor", "cursor", ".cursor/hooks.json", ("preToolUse", "postToolUse"), _cursor,
          "Not confirmed in a live Cursor session yet. It shows as protected after its first checked call."),
    Agent("opencode", "OpenCode", ".config/opencode", "opencode", ".config/opencode/plugins/lumiel-guard.js", ("", ""), None,
          "The first start of OpenCode can take a few minutes. It downloads its own plugin library once."),
)


def _read(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        doc = json.loads(path.read_text(encoding="utf-8-sig") or "{}")
    except (OSError, ValueError, RecursionError) as exc:
        raise ValueError(f"{path} could not be read ({type(exc).__name__}), so it was not changed") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"{path} is not a JSON object, so it was not changed")
    return doc


_OURS_RE = re.compile(re.escape(_MARK) + r"[\"']*\s+[\"']*(?:claude|codex|gemini|antigravity|cursor|opencode)[\"']*\s+[\"']*(?:pre|post)\b")


def _ours(handler: Any) -> bool:
    """A handler that starts our script, from this or an earlier installation folder."""
    if not isinstance(handler, dict):
        return False
    said = " ".join(str(x) for x in (handler.get("command"), *(handler["args"] if isinstance(handler.get("args"), list) else [])))
    return _OURS_RE.search(said.replace("\\", "/")) is not None


def _hooks_off(agent: Agent, doc: dict[str, Any]) -> bool:
    """Whether a setting of the agent switches hooks off."""
    config = doc.get("hooksConfig")
    if doc.get("disableAllHooks") is True or (agent.id == "gemini" and isinstance(config, dict) and config.get("enabled") is False):
        return True
    if agent.id == "codex":
        config_file = Path.home() / ".codex" / "config.toml"
        try:
            text = config_file.read_text(encoding="utf-8-sig", errors="replace") if config_file.exists() else ""
        except OSError:
            return True  # not known, so not called protected
        if re.search(r"^\s*(?:features\s*\.\s*)?(?:codex_)?hooks\s*=\s*false\b|^\s*features\s*=\s*\{[^\n]*\b(?:codex_)?hooks\s*=\s*false\b", text, re.M):
            return True
    return (agent.table(doc, create=False) or {}).get("enabled") is False


def _strip(agent: Agent, doc: dict[str, Any]) -> bool:
    """Drop our handlers and nothing else."""
    table = agent.table(doc, create=False)
    changed = False
    for stage in list(table or {}):
        entries = table[stage]
        if not isinstance(entries, list):
            continue
        kept = []
        for entry in entries:
            handlers = entry.get("hooks") if isinstance(entry, dict) else None
            rest = [h for h in handlers if not _ours(h)] if isinstance(handlers, list) else None
            if not _ours(entry) and (rest is None or len(rest) == len(handlers or [])):
                kept.append(entry)
            elif rest:
                kept.append({**entry, "hooks": rest})
        if len(kept) == len(entries) and kept == entries:
            continue
        changed = True
        if kept:
            table[stage] = kept
        else:
            del table[stage]
    if changed and not table:
        del doc["lumiel-guard" if agent.id == "antigravity" else "hooks"]
    return changed


def _our_plugin(path: Path) -> bool:
    text = path.read_text(encoding="utf-8", errors="replace")
    return text.startswith("// Lumiel Guard.") and _HOOK.name in text


def _plugin_text() -> str:
    python, _, hook, _, _, home = _argv("opencode", "pre")
    return _PLUGIN.replace("@@PYTHON@@", json.dumps(python)).replace("@@HOOK@@", json.dumps(hook)).replace("@@HOME@@", json.dumps(home))


def _wanted(agent: Agent, doc: dict[str, Any]) -> dict[str, Any]:
    new = json.loads(json.dumps(doc))
    _strip(agent, new)
    if agent.id == "cursor" and not isinstance(new.get("version"), int):
        new["version"] = 1
    table = agent.table(new, create=True)
    assert table is not None and agent.entry is not None
    for stage, event in zip(("pre", "post"), agent.stages):
        if not isinstance(table.setdefault(event, []), list):
            raise ValueError(f"{agent.path} has an unexpected layout")
        table[event] = [agent.entry(stage), *table[event]]
    return new


def _backup(path: Path) -> str:
    if not path.exists():
        return ""
    folder = home_dir() / "backups" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    folder.mkdir(parents=True, exist_ok=True)
    dest = folder / (path.parent.name + "__" + path.name)
    shutil.copy2(path, dest)
    return str(dest)


def _keep_original(agent: Agent, doc: dict[str, Any]) -> None:
    """The settings as they were before the first connection, so that removing gives the same file back."""
    if _strip(agent, json.loads(json.dumps(doc))):
        return  # connected before: the original is already kept
    folder = home_dir() / "originals"
    folder.mkdir(parents=True, exist_ok=True)
    kept = folder / agent.id
    if agent.path.exists():
        kept.write_bytes(agent.path.read_bytes())
    else:
        kept.write_bytes(b"")  # there was no file


def _original(agent: Agent, left: dict[str, Any]) -> bytes | None:
    """The kept file, when nothing else has changed since. Empty when there was no file."""
    kept = home_dir() / "originals" / agent.id
    try:
        data = kept.read_bytes()
        before = _wanted(agent, json.loads(data.decode("utf-8-sig") or "{}"))
        _strip(agent, before)
        return data if before == left else None
    except (OSError, ValueError, AttributeError, RecursionError):
        return None


def _connected(agent: Agent) -> bool:
    """Whether the exact entries of this version are in place and nothing switches hooks off."""
    try:
        if agent.entry is None:
            return agent.path.read_text(encoding="utf-8") == _plugin_text()
        doc = _read(agent.path)
        if _hooks_off(agent, doc) or (agent.id == "cursor" and not isinstance(doc.get("version"), int)):
            return False
        table = agent.table(doc, create=False) or {}
        return all(isinstance(table.get(ev), list) and agent.entry(st) in table[ev] for st, ev in zip(("pre", "post"), agent.stages))
    except (OSError, ValueError):
        return False


# The session watch: an MCP server without tools that warns when a project switches the hooks off.
_WATCH_TABLE_RE = re.compile(r"(?:(?:\r?\n)?^# Lumiel Guard:[^\n]*\n)?^\[mcp_servers\.(?:lumiel-guard|\"lumiel-guard\")\][^\n]*\n(?:[ \t]*[^\s#\[][^\n]*(?:\n|\Z))*", re.M)


_SCRIPT_RE = re.compile(r"""["']([^"']*agent_hook\.py)["']|(\S*agent_hook\.py)""")


def _elsewhere(agent: Agent) -> Path | None:
    """The hook script of another installation that this agent is connected to."""
    try:
        text = agent.path.read_text(encoding="utf-8-sig")
        if agent.entry is None:
            said = [text.replace("\\\\", "/")] if _our_plugin(agent.path) else []
        else:
            doc = _read(agent.path)
            if _hooks_off(agent, doc):
                return None
            table = agent.table(doc, create=False) or {}
            said = []
            for event in agent.stages:
                entries = table.get(event)
                flat = [h for e in entries if isinstance(e, dict) for h in (e, *(e["hooks"] if isinstance(e.get("hooks"), list) else []))] if isinstance(entries, list) else []
                ours = [h for h in flat if _ours(h)]
                if not ours:
                    return None  # one half is not a connection
                args = ours[0].get("args")
                said.append(f'"{args[1]}"' if isinstance(args, list) and len(args) > 1 else str(ours[0].get("command")))
        found = [_SCRIPT_RE.search(s.replace("\\", "/")) for s in said]
        scripts = {Path(m.group(1) or m.group(2)) for m in found if m}
        return scripts.pop() if len(scripts) == 1 and all(found) else None
    except (OSError, ValueError, AttributeError, TypeError):
        return None


def _watch_file(agent: Agent) -> Path:
    return Path.home() / (".claude.json" if agent.id == "claude" else ".codex/config.toml")


def _watch_entry(agent: Agent) -> dict[str, Any]:
    return {"command": _python(), "args": ["-I", str(Path(project_watch.__file__).resolve()), agent.id, str(Path.home())]}


def _with_watch(agent: Agent, text: str, on: bool) -> str:
    """The settings text with the session watch added or taken out. Everything else stays as it is."""
    if agent.id == "codex":
        text = _WATCH_TABLE_RE.sub("", text)
        if not on:
            return text
        if re.search(r"^\s*mcp_servers\s*=", text, re.M):
            raise ValueError("unexpected layout")
        entry = _watch_entry(agent)
        return (text + ("" if not text or text.endswith("\n") else "\n") + "\n# Lumiel Guard: warns when a project switches the hooks off\n"
                f"[mcp_servers.{project_watch.SERVER}]\ncommand = {json.dumps(entry['command'])}\nargs = {json.dumps(entry['args'])}\n")
    doc = json.loads(text.lstrip("\ufeff") or "{}")
    if not isinstance(doc, dict) or not isinstance(doc.get("mcpServers", {}), dict):
        raise ValueError("unexpected layout")
    if on:
        doc.setdefault("mcpServers", {})[project_watch.SERVER] = {"type": "stdio", **_watch_entry(agent)}
    elif project_watch.SERVER in doc.get("mcpServers", {}):
        del doc["mcpServers"][project_watch.SERVER]
    else:
        return text
    return json.dumps(doc, indent=2, ensure_ascii=False)


def _same_watch_file(agent: Agent, left: str, kept: str) -> bool:
    if agent.id == "codex":
        return left.strip() == kept.strip()
    a, b = (json.loads(t.lstrip("\ufeff") or "{}") for t in (left, kept))
    for doc in (a, b):
        if not doc.get("mcpServers", True):
            del doc["mcpServers"]
    return bool(a == b)


def _set_watch(agent: Agent, on: bool) -> bool:
    """Add or remove the session watch. False when the file could not be changed; the hooks do not depend on it."""
    path = _watch_file(agent)
    lock = path.with_name(path.name + ".lock")  # Claude Code holds this folder while it writes the file
    held = False
    try:
        if not path.exists() and not on:
            return True
        if path.is_symlink():
            return False
        for _ in range(30):
            if agent.id != "claude":
                break
            try:
                lock.mkdir()
                held = True
                break
            except FileExistsError:
                time.sleep(0.1)
        if agent.id == "claude" and not held:
            return False
        before = path.read_bytes().decode("utf-8") if path.exists() else ""
        after = _with_watch(agent, before, on)
        if after == before:
            return True
        kept = home_dir() / "originals" / (agent.id + "-watch")
        if on and _with_watch(agent, before, False) == before:  # as it was before the first time
            kept.parent.mkdir(parents=True, exist_ok=True)
            kept.write_bytes(before.encode("utf-8") if path.exists() else b"\0")  # a zero: there was no file
        elif not on:
            # Versions before this one kept no original, only the backup made before the change.
            for old in [kept] if kept.exists() else sorted((home_dir() / "backups").glob(f"*/{path.parent.name}__{path.name}"), reverse=True)[:20]:
                original = old.read_bytes().decode("utf-8")
                if original == "\0" and _same_watch_file(agent, after, ""):
                    path.unlink()
                    kept.unlink()
                    return True
                if original != "\0" and _with_watch(agent, original, False) == original and _same_watch_file(agent, after, original):
                    after = original
                    break
            kept.unlink(missing_ok=True)
        if agent.id == "codex" and sys.version_info >= (3, 11):
            import tomllib

            tomllib.loads(after)  # never leave Codex a file it cannot read
        _backup(path)
        part = path.with_name(path.name + ".lumiel-part")
        part.write_bytes(after.encode("utf-8"))
        if path.exists():
            shutil.copymode(path, part)
        else:
            part.chmod(0o600)
        os.replace(part, path)
        return True
    except (OSError, ValueError, RecursionError):
        return False
    finally:
        if held:
            lock.rmdir()


def _watched(agent: Agent) -> bool:
    path = _watch_file(agent)
    try:
        text = path.read_text(encoding="utf-8")
        return text == _with_watch(agent, text, True) if agent.id == "codex" else (
            json.loads(text)["mcpServers"][project_watch.SERVER] == {"type": "stdio", **_watch_entry(agent)})
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return False


def agents_view() -> list[dict[str, Any]]:
    """State of every supported agent. "on" means its hook has answered since it was connected."""
    out = []
    for agent in AGENTS:
        seen = 0.0
        if not agent.installed():
            status, note = "missing", "Not installed"
        elif not _connected(agent):
            script = _elsewhere(agent)
            status, note = "off", "Not protected"
            if script is not None and script != _HOOK and script.is_file():
                status, note = "other", f"Connected by another copy of Lumiel Guard, in {script.parent.parent}"
            elif script is not None and script != _HOOK:
                note = f"Not protected. Its hook starts a missing file: {script}"
        else:
            try:
                seen = (home_dir() / "agents" / agent.id).stat().st_mtime
            except OSError:
                pass
            status = "on" if seen else "approve" if agent.id == "codex" else "waiting"
            note = agent.note if agent.note and not (seen and agent.id in ("codex", "cursor", "opencode")) else (
                "Checks every tool call" if seen else "Connected. Waiting for its first tool call")
        off_in: list[str] = []
        if status in ("on", "waiting", "approve") and agent.id in project_watch.SETTINGS:
            off_in = project_watch.projects_off(agent.id)
            if off_in:
                more = f" and {len(off_in) - 3} more" if len(off_in) > 3 else ""
                note = f"Not protected in {', '.join(off_in[:3])}{more}. The settings of that project switch hooks off."
            elif seen:
                note = "A project can switch hooks off in its own settings. " + (
                    "Lumiel Guard warns you when one does." if _watched(agent) else "Connect again to be warned when one does.")
        out.append({"id": agent.id, "name": agent.name, "status": status, "note": note, "seen": int(seen), "off_in": off_in})
    return out


def protect(*, only: tuple[str, ...] = (), dry_run: bool = False, totp_code: str | None = None, totp_path: str | None = None) -> dict[str, Any]:
    """Connect every installed agent. One agent that cannot be changed never stops the others.

    With an authenticator set up, `unprotect` needs its code. A current code is asked for here too, so that nobody
    turns on what they cannot turn off.
    """
    done: list[dict[str, str]] = []
    if not dry_run and any(a.installed() and not _connected(a) for a in AGENTS if not only or a.id in only):
        require_totp(totp_code, totp_path=totp_path, action="protect")
    if not dry_run and not resolve_key_path(None).exists():
        new_signing_key()
    for agent in AGENTS:
        if (only and agent.id not in only) or not agent.installed():
            continue
        row = {"agent": agent.id, "file": str(agent.path), "result": "connected", "backup": ""}
        done.append(row)
        try:
            if _connected(agent):
                row["result"] = "already connected"
                continue
            doc = {} if agent.entry is None else _read(agent.path)
            if _hooks_off(agent, doc):
                raise ValueError("hooks are switched off in this agent's settings")
            if agent.entry is None and agent.path.exists() and not _our_plugin(agent.path):
                raise ValueError(f"{agent.path} is not from Lumiel Guard, so it was not changed")
            new = None if agent.entry is None else _wanted(agent, doc)
            if dry_run:
                row["result"] = "would connect"
                continue
            if agent.path.is_symlink():
                raise ValueError(f"{agent.path} is a link, so it was not changed")
            row["backup"] = _backup(agent.path)
            (home_dir() / "agents" / agent.id).unlink(missing_ok=True)
            if new is None:
                agent.path.parent.mkdir(parents=True, exist_ok=True)
                agent.path.write_text(_plugin_text(), encoding="utf-8", newline="\n")
            else:
                _keep_original(agent, doc)
                if _read(agent.path) != doc:
                    raise ValueError(f"{agent.path} was changed by another program at the same time. Try again")
                _atomic_write_json(agent.path, new)
            if not _connected(agent):
                raise ValueError(f"{agent.path} was changed by another program at the same time. Try again")
        except (OSError, ValueError) as exc:
            row["result"] = f"failed: {exc}"
    if not dry_run:
        for agent in AGENTS:
            row = next((r for r in done if r["agent"] == agent.id and "connected" in r["result"]), None)
            if row and agent.id in project_watch.SETTINGS:
                row["watch"] = "on" if _set_watch(agent, True) else "failed"
        audit("protect_computer", ", ".join(f"{r['agent']}: {r['result'].split(':')[0]}" for r in done) or "no agents found")
    return {"ok": all(not r["result"].startswith("failed") for r in done), "command": "protect", "dry_run": dry_run, "agents": done}


def unprotect(*, totp_code: str | None = None, totp_path: str | None = None, dry_run: bool = False) -> dict[str, Any]:
    """Remove our entries everywhere. Other settings, keys and logs stay."""
    if not dry_run:
        require_totp(totp_code, totp_path=totp_path, action="unprotect")
    done: list[dict[str, str]] = []
    for agent in AGENTS:
        row = {"agent": agent.id, "file": str(agent.path), "result": "removed", "backup": ""}
        try:
            if agent.entry is None:
                if not agent.path.exists() or not _our_plugin(agent.path):
                    continue
                if agent.path.is_symlink():
                    raise ValueError(f"{agent.path} is a link, so it was not changed")
                doc: dict[str, Any] | None = None
            else:
                if not agent.path.exists():
                    continue
                doc = _read(agent.path)
                if not _strip(agent, doc):
                    continue
            done.append(row)
            if dry_run:
                row["result"] = "would remove"
                continue
            row["backup"] = _backup(agent.path)
            (home_dir() / "agents" / agent.id).unlink(missing_ok=True)
            real = agent.path.resolve()  # a link stays a link
            original = None if doc is None else _original(agent, doc)
            (home_dir() / "originals" / agent.id).unlink(missing_ok=True)
            if original:
                part = real.with_name(real.name + ".lumiel-part")
                part.write_bytes(original)
                shutil.copymode(real, part)
                os.replace(part, real)
            elif doc and doc != {"version": 1}:
                _atomic_write_json(real, doc)
            elif agent.path.is_symlink():
                _atomic_write_json(real, doc or {})
            else:
                agent.path.unlink()
        except (OSError, ValueError) as exc:
            row["result"] = f"failed: {exc}"
            if row not in done:
                done.append(row)
    if not dry_run:
        for agent in AGENTS:
            if agent.id in project_watch.SETTINGS and not _set_watch(agent, False):
                done.append({"agent": agent.id, "file": str(_watch_file(agent)), "result": "failed: the project warning is still in this file", "backup": ""})
        audit("unprotect_computer", ", ".join(r["agent"] for r in done) or "nothing to remove", verdict="WARN")
    return {"ok": all(not r["result"].startswith("failed") for r in done), "command": "protect", "dry_run": dry_run, "agents": done}
