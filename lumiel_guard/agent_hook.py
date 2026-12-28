"""One hook for every supported agent on this computer.

Each agent sends its own event format and expects its own answer. This entry point translates both ways around
the same checks the Claude Code hooks run. It is started by absolute path with ``python -I`` and gets the home
folder as an argument, so a project cannot redirect it through environment variables, ``PYTHONPATH`` or the
working directory. Any failure blocks the call.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import gc
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sys
import threading
import time
from typing import Any

AGENTS = ("claude", "codex", "gemini", "antigravity", "cursor", "opencode")
_MAX_EVENT_BYTES = 32 * 1024 * 1024
# Several agents run the call anyway when a hook is too slow (they wait 60 s). An event big enough to be slow is
# checked in a second process that is stopped, and the call blocked, before that.
_BIG_EVENT_BYTES = 16_000
_TIME_LIMIT_S = 45
# Operator choices that may still come from the environment. They only change notifications.
_ENV_KEPT = {"LUMIEL_DESKTOP_ALERT"}
_TOOLS = {
    "run_command": "Bash", "run_shell_command": "Bash", "shell": "Bash", "bash": "Bash", "terminal": "Bash",
    "local_shell": "Bash", "exec_command": "Bash", "powershell": "Bash",
    "read_file": "Read", "read": "Read", "view_file": "Read",
    "write_file": "Write", "write": "Write", "write_to_file": "Write",
    "edit_file": "Edit", "edit": "Edit", "replace": "Edit", "replace_file_content": "Edit", "multi_replace_file_content": "Edit",
    "web_fetch": "WebFetch", "webfetch": "WebFetch", "read_url_content": "WebFetch",
}
# Antigravity's own names for starting a helper and for messages between helpers. They go through this hook as well, and
# what they return still counts as outside content. A tool of the same name on a server arrives through call_mcp_tool.
_ANTIGRAVITY_HELPERS = {"invoke_subagent": "Task", "send_message": "Task"}
# Its own plan, and the line that says what it is doing. They reach no file and no network, so the answer is local.
_ANTIGRAVITY_PLAN = {"update_steps", "update_focus"}
_KEYS = {
    "commandline": "command", "cmd": "command", "script": "command",
    "absolutepath": "file_path", "absolute_path": "file_path", "filepath": "file_path", "targetfile": "file_path",
    "newstring": "new_string", "oldstring": "old_string", "replacement": "new_string", "target": "old_string",
    "codecontent": "content", "replacementcontent": "new_string", "targetcontent": "old_string", "dir_path": "path", "searchpath": "path", "directorypath": "path",
    **{k: k for k in ("command", "url", "file_path", "new_string", "old_string", "content", "paths")},
}
# Where a command runs. A relative path in it is relative to this folder.
_FOLDER_KEYS = {"workdir", "working_directory", "workingdirectory", "cwd", "dir_path", "directory"}
_OPENCODE_TOOLS = {
    "bash", "read", "write", "edit", "multiedit", "patch", "apply_patch", "glob", "grep", "list", "ls", "task", "todowrite", "todoread",
    "webfetch", "websearch", "codesearch", "skill", "question", "lsp", "batch", "invalid", "plan_enter", "plan_exit",
}
_PATCH_FILE_RE = re.compile(r"^[ \t]*\*\*\* (Add File|Update File|Delete File|Move to): (.+?)\s*$", re.M | re.I)


def _dict(value: Any) -> dict[str, Any]:
    if value is None or value == "":
        return {}
    if isinstance(value, str) and value.lstrip().startswith("{"):
        value = json.loads(value)
    if not isinstance(value, dict):
        raise ValueError("tool arguments are not an object")
    return value


def _canonical_input(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    extra: list[Any] = []
    for key, value in args.items():
        low = str(key).lower()
        new = _KEYS.get(low, key)
        if low == "path" and tool in ("Read", "Write", "Edit"):
            new = "file_path"
        elif low == "content":
            new = "content"
        elif low == "include" and tool == "read_many_files" and isinstance(value, list):
            # A pattern stands for the folder it starts in.
            found = [str(v) if not re.search(r"[*?\[{]", str(v)) else re.split(r"[^/\\]*[*?\[{]", str(v))[0] for v in value]
            from lumiel_guard.command_guard import _is_secret

            ends = [re.split(r"[/\\]", str(v))[-1] for v in value]
            extra += [e for e in ends if _is_secret(e, e.lower())]
            extra += [v for v, raw in zip(found, value) if v == raw or (v and os.path.isdir(os.path.expanduser(v)))]
        elif low in _FOLDER_KEYS and tool == "Bash":
            continue  # already the folder of the event
        elif low == "replacementchunks" and isinstance(value, list):
            new, value = "new_string", "\n".join(str(v) for c in value if isinstance(c, dict) for k, v in c.items() if str(k).lower() == "replacementcontent")
        if new == "file_path" and (new in out or (new != key and new in args)):
            extra.append(value)  # two names for the file: check both
            continue
        if new in ("command", "content", "new_string") and isinstance(value, str) and isinstance(out.get(new), str) and out[new] != value:
            out[new] += "\n" + value  # two names for the same thing: check both
            continue
        # Never let a renamed argument hide one that is already there.
        out[key if new in out or (new != key and new in args and new not in ("command", "content", "new_string")) else new] = value
    if extra:
        out["paths"] = [*extra, *(out["paths"] if isinstance(out.get("paths"), list) else [])]
    if tool == "Bash" and isinstance(out.get("command"), (list, tuple)):
        parts = [str(x) for x in out["command"]]
        shell = len(parts) >= 3 and re.search(r"(?:^|[/\\])(?:(?:ba|z|da|k)?sh|pwsh|powershell)(?:\.exe)?$", parts[0], re.I) and parts[1].startswith("-")
        # Words after the script are its arguments, so the script is not always the last one.
        out["command"] = "\n".join(p for p in parts[1:] if not re.fullmatch(r"-{1,2}[A-Za-z][\w-]*", p)) if shell else " ".join(parts)
    return out


def _patch_events(patch: str) -> list[tuple[str, dict[str, Any]]]:
    """One edit per file named in an apply_patch body, so every target is checked."""
    marks = list(_PATCH_FILE_RE.finditer(patch))
    if not marks:
        raise ValueError("patch without a file header")
    events = []
    for i, m in enumerate(marks):
        body = patch[m.end(): marks[i + 1].start() if i + 1 < len(marks) else len(patch)]
        added = "\n".join(line[1:] for line in body.splitlines() if line.startswith("+"))
        name = "Write" if m.group(1).lower() == "add file" else "Edit"
        events.append((name, {"file_path": m.group(2), ("content" if name == "Write" else "new_string"): added}))
    return events


def _session_folder(raw: dict[str, Any]) -> str:
    roots = raw.get("workspacePaths") or raw.get("workspace_roots") or []
    return str(raw.get("cwd") or (roots if isinstance(roots, str) else next(iter(roots), "")) or "")


def _mcp_name(agent: str, name: str) -> str:
    """The MCP tools of every agent under the one name the checks look for."""
    if agent == "gemini" and re.match(r"mcp_[^_]", name):
        return "mcp__" + name[4:]
    if agent == "cursor" and name[:4].upper() == "MCP:":
        return "mcp__cursor__" + name[4:].strip()
    if agent == "opencode" and name.lower() not in _OPENCODE_TOOLS and not name.startswith("mcp__"):
        return "mcp__opencode__" + name
    return name


def normalize(agent: str, raw: dict[str, Any]) -> list[dict[str, Any]]:
    """Translate one agent event into the events the checks understand."""
    call = raw.get("toolCall") if agent == "antigravity" else None
    if isinstance(call, dict):
        parts = [raw[k] for k in ("error", "result") if raw.get(k)]
        name, args, output = call.get("name"), call.get("args"), parts[0] if len(parts) == 1 else parts or None
    else:
        name, args = raw.get("tool_name"), raw.get("tool_input")
        output = next((raw[k] for k in ("tool_response", "tool_output", "output") if raw.get(k) is not None), None)
    if not isinstance(name, str) or not name:
        raise ValueError("event without a tool name")
    if name.lower() == "apply_patch" and isinstance(args, str) and args.lstrip().startswith("***"):
        args = {"patch": args}
    args = _dict(args)
    if name == "call_mcp_tool":
        name = f"mcp__{args.get('ServerName')}__{args.get('ToolName')}"
        args = _dict(args.get("Arguments"))
    name = _mcp_name(agent, name)
    if agent == "opencode" and name.lower() == "batch" and isinstance(args.get("tool_calls"), list) and args["tool_calls"]:
        return [e for c in map(_dict, args["tool_calls"]) for e in normalize(agent, {**raw, "tool_name": c.get("tool"), "tool_input": c.get("parameters")})]
    session = raw.get("session_id") or raw.get("conversationId") or raw.get("conversation_id") or ""
    base = {
        "session_id": f"{agent}-{session}" if session else "",
        "cwd": _session_folder(raw),
        "hook_event_name": raw.get("hook_event_name") or "",
    }
    if output is not None:
        base["tool_response"] = output
    if name.lower() == "apply_patch" or (agent == "opencode" and name.lower() == "patch"):
        patch = "\n".join(args[k] for k in ("command", "input", "patch", "patchText") if isinstance(args.get(k), str) and args[k])
        if patch or output is None:
            return [{**base, "tool_name": n, "tool_input": i} for n, i in _patch_events(patch)]
    tool = name if agent == "claude" else _TOOLS.get(name.lower(), name)
    if agent == "antigravity":
        tool = _ANTIGRAVITY_HELPERS.get(name, tool)
        if name in _ANTIGRAVITY_PLAN:
            tool, base["own_plan"] = "TodoWrite", True
    if tool == "Bash":
        if agent == "claude" and "command" in args and not isinstance(args["command"], str):
            raise ValueError("the command is not text")
        folders = {v for k, v in args.items() if k.lower() in _FOLDER_KEYS and isinstance(v, str) and v}
        if len(folders) > 1:
            raise ValueError("the command names two folders to run in")
        folder = next(iter(folders), "")
        base["cwd"] = os.path.join(base["cwd"], os.path.expanduser(folder)) if folder else base["cwd"]
    return [{**base, "tool_name": tool, "tool_input": args if agent == "claude" else _canonical_input(tool, args)}]


def _project_root(cwd: Path) -> Path:
    for folder in (cwd, *cwd.parents):
        if (folder / ".git").exists():
            return folder
    return cwd


def session_root(home: Path, session: str, cwd: Path) -> Path:
    """The project a session started in. Remembered, so a later `cd` cannot leave a freeze behind."""
    root = _project_root(cwd)
    if not session:
        return root
    memo = home / "sessions" / "roots" / (hashlib.sha256(session.encode("utf-8")).hexdigest()[:32] + ".txt")
    try:
        saved = Path(memo.read_text(encoding="utf-8"))
        if saved.is_absolute():
            return saved
    except (OSError, UnicodeDecodeError):
        pass
    memo.parent.mkdir(parents=True, exist_ok=True)
    memo.write_text(str(root), encoding="utf-8")
    return root


def _prepare(home_user: str, event: dict[str, Any], start: str, agent: str) -> None:
    """Pin the environment the checks read: nothing from the project counts."""
    for name in [n for n in os.environ if n.startswith("LUMIEL_") and n not in _ENV_KEPT]:
        del os.environ[name]
    os.environ["HOME"] = os.environ["USERPROFILE"] = home_user
    os.environ["LUMIEL_AGENT"] = agent
    from lumiel_guard.onboarding import _default_state_env

    if start and Path(start).is_dir():
        os.chdir(start)
    root = session_root(Path(home_user) / ".lumiel_guard", event["session_id"], Path.cwd())
    if event["cwd"] != start and Path(event["cwd"]).is_dir():
        os.chdir(event["cwd"])  # relative paths in the call are relative to the folder it runs in
    state = _default_state_env(root)
    os.environ.update(state)
    from lumiel_guard.admin_store import load_config

    stored_log = load_config()[0]["settings"].get("siem_log_path")
    if stored_log:
        os.environ["LUMIEL_SIEM_LOG_PATH"] = stored_log
    label = Path(state["LUMIEL_SESSION_STATE"]).with_name("project.txt")
    if not label.exists():  # the app names the project a freeze belongs to
        label.parent.mkdir(parents=True, exist_ok=True)
        label.write_text(str(root), encoding="utf-8")
    os.environ["LUMIEL_CONTAINMENT_POLICY"] = "default"
    os.environ["CLAUDE_PROJECT_DIR"] = str(root)
    os.environ["LUMIEL_EVERYDAY"] = "1"  # the stored setting outside_content can still turn this off


def _seen(home_user: str, agent: str) -> None:
    """Remember that this agent really called the hook. The app shows it."""
    path = Path(home_user) / ".lumiel_guard" / "agents" / agent
    try:
        if time.time() - path.stat().st_mtime < 20:
            return
    except OSError:
        pass
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
    except OSError:
        pass


def _run(stage: str, events: list[dict[str, Any]]) -> tuple[int, str]:
    if stage == "pre":
        from integrations.pretool_hook import main
    else:
        from integrations.posttool_hook import main
    notes = []
    real_in, real_err = sys.stdin, sys.stderr
    for i, event in enumerate(events):
        if i and Path(event["cwd"]).is_dir():
            os.chdir(event["cwd"])  # each call of a batch runs in its own folder
        sys.stdin, sys.stderr = io.StringIO(json.dumps(event)), io.StringIO()
        try:
            code, text = main(), sys.stderr.getvalue().strip()
        finally:
            sys.stdin, sys.stderr = real_in, real_err
        if code != 0:
            return 2, text or "Lumiel Guard blocked this call."
        if text:
            notes.append(text)
    return 0, " ".join(notes)


def answer(agent: str, stage: str, code: int, text: str) -> tuple[int, str, str]:
    """Exit code, stdout and stderr in the form each agent documents."""
    if agent == "antigravity":  # only an exit code of 0 with valid JSON counts as a decision
        if stage == "pre":
            out: dict[str, Any] = {"decision": "deny", "reason": text} if code else {"decision": "allow"}
        else:
            out = {"overwriteResult": text} if code else {}
        return 0, json.dumps(out), ""
    if agent == "cursor":
        if stage == "pre":
            out = {"permission": "deny", "user_message": text, "agent_message": text} if code else {"permission": "allow"}
        else:
            out = {"additional_context": text} if text else {}
        return code, json.dumps(out), text if code else ""
    event = {"claude": "PostToolUse", "codex": "PostToolUse", "gemini": "AfterTool"}.get(agent)
    if stage == "post" and not code and text and event:  # what goes to stderr with code 0 never reaches the agent
        return 0, json.dumps({"hookSpecificOutput": {"hookEventName": event, "additionalContext": text}}), ""
    return code, "", text


def _checked_apart(args: list[str], data: bytes) -> int:
    import subprocess  # few calls are this big

    try:
        done = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), *args, "timed"], input=data,
                              capture_output=True, timeout=_TIME_LIMIT_S, check=False)
    except subprocess.TimeoutExpired:
        raise ValueError(f"checking took longer than {_TIME_LIMIT_S} seconds") from None
    if done.returncode not in (0, 2):
        raise ValueError(f"the check ended with code {done.returncode}")
    if args[0] in ("antigravity", "cursor"):
        json.loads(done.stdout)  # these agents ignore an answer that is not JSON
    sys.stdout.buffer.write(done.stdout)
    sys.stdout.flush()
    sys.stderr.buffer.write(done.stderr)
    sys.stderr.flush()
    return done.returncode


def _too_long(agent: str, stage: str, turn: threading.Lock) -> None:
    if turn.acquire(blocking=False):
        said = answer(agent, stage, 2, f"Lumiel Guard FAIL-CLOSED: checking took longer than {_TIME_LIMIT_S} seconds, so this call was blocked.")
        os._exit(_say(*said))


def main(argv: list[str] | None = None) -> int:
    turn = threading.Lock()  # one answer only
    args = list(sys.argv[1:] if argv is None else argv)
    agent = args[0] if args and args[0] in AGENTS else ""
    timed = args[3:] == ["timed"]
    stage = "post" if "post" in args[1:2] else "pre"
    try:
        if not agent or len(args) != 3 + timed or args[1] not in ("pre", "post") or not Path(args[2]).is_dir():
            raise ValueError("wrong hook arguments")
        data = sys.stdin.buffer.read(_MAX_EVENT_BYTES + 1)
        if len(data) > _MAX_EVENT_BYTES:
            raise ValueError("event is too large")
        if len(data) > _BIG_EVENT_BYTES and not timed:
            return _checked_apart(args, data)
        if not timed:  # a check that waits for something, such as a name lookup
            limit = threading.Timer(_TIME_LIMIT_S, _too_long, (agent, stage, turn))
            limit.daemon = True
            limit.start()
        raw = json.loads(data.decode("utf-8-sig"))
        if not isinstance(raw, dict):
            raise ValueError("event is not an object")
        events = normalize(agent, raw)
        _prepare(args[2], events[0], _session_folder(raw), agent)
        _seen(args[2], agent)
        code, text = _run(stage, events)
    except BaseException as exc:  # noqa: BLE001 - an unchecked call must never pass
        code, text = 2, f"Lumiel Guard FAIL-CLOSED: this call could not be checked ({type(exc).__name__}: {exc})."
    if not turn.acquire(blocking=False):
        time.sleep(5)  # the time limit is answering
    return _say(*answer(agent, stage, code, text))


def _say(code: int, out: str, err: str) -> int:
    if out:
        sys.stdout.buffer.write(out.encode("ascii"))
        sys.stdout.flush()
    if err:
        stream = sys.stderr if hasattr(sys.stderr, "buffer") else sys.__stderr__  # a check holds the first one
        stream.buffer.write((err + "\n").encode("utf-8", "replace"))
        stream.flush()
    return code


if __name__ == "__main__":
    # Started by path: put the package folder first and drop this file's own folder.
    here = Path(__file__).resolve().parent
    sys.path[:] = [str(here.parent), *(p for p in sys.path if p and Path(p).resolve() != here)]
    gc.set_threshold(50_000, 20, 100)  # one short check; collecting while modules load only costs time
    code = main()
    sys.stdout.flush()
    os._exit(code)  # nothing is left to tidy up, and the agent is waiting
