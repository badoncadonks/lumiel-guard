"""Agent Freeze kill-switch + native OS desktop alert (Windows MessageBoxW, macOS, Linux).

When Lumiel Guard detects corruption of an AI agent (CaMeL tainted high-risk action,
reasoning_guard goal hijack / Crescendo, DLP secret egress, hidden structural injection,
or tampered HMAC-signed file/manifest), this module:
1. Persists `"frozen": true` into the session state JSON with timestamp, rule, tool,
   reason, and a sanitized/secret-masked summary of the blocked action.
2. Causes every subsequent PreToolUse / PostToolUse hook call to fail-closed (`exit 2`)
   until explicit human unlock (`lumiel-guard unfreeze <state_path>`).
3. Fires one native desktop alert per stop, in a process of its own (`alert_window.py`: Windows
   `MessageBoxW`; macOS `osascript`; Linux `zenity`/`notify-send`). It is suppressed when
   `LUMIEL_DESKTOP_ALERT=0`, in headless/CI/non-GUI environments and for throwaway folders.

Zero external dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import sys
from typing import Any

from . import quick_re as re
from .late import late, new_id
from .containment import file_lock
from .detector import _redact_alert_text
from .session_guard import list_session_files, load_session_state, project_state_path, save_session_state
from .trust_signing import load_key_redaction_tokens

alert_window = late("lumiel_guard.alert_window")
subprocess, shutil, tempfile = late("subprocess"), late("shutil"), late("tempfile")

# Said to the agent on every blocked call, so it stops instead of trying the same thing again.
DO_NOT_RETRY = "Do not repeat this call: it stays blocked. Stop and tell the user."

_EXTRA_SECRET_RE = re.compile(
    r"(?:"
    r"gh[pousr]_[A-Za-z0-9_]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"sk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_\-]{20,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z\-_]{35}|"
    r"xox[baprs]-[0-9A-Za-z\-]{10,}|"
    r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|"
    r"LUMIEL-CANARY-[A-Za-z0-9_\-]{6,}"
    r")",
    re.IGNORECASE,
)

_CREDENTIAL_URI_RE = re.compile(
    r"((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|https?|ftps?)://[^/\s:@]{1,80}:)([^/\s@]{1,160})(@)",
    re.IGNORECASE,
)


def _load_active_session_canaries(
    state_path: str | Path | None = None,
    *,
    key_path: str | Path | None = None,
) -> list[str]:
    """Return active session canary token(s) strictly for redaction in freeze alerts/metadata."""
    canaries: list[str] = []
    candidates: list[str | Path] = []
    if state_path:
        candidates.append(state_path)
    env_sp = (os.environ.get("LUMIEL_SESSION_STATE") or "").strip()
    if env_sp and str(env_sp) != str(state_path or ""):
        candidates.append(env_sp)
    for sp in candidates:
        try:
            p = Path(sp)
            if p.exists() and p.is_file():
                st = load_session_state(p, key_path=key_path)
                c = str(st.get("canary") or "").strip()
                if c and c not in canaries:
                    canaries.append(c)
        except (OSError, RuntimeError, ValueError):
            continue
    return canaries


def mask_sensitive_summary(
    text: str,
    *,
    max_chars: int = 360,
    extra_tokens: list[str] | tuple[str, ...] | None = None,
) -> str:
    """Sanitize and mask any secret tokens, keys, URIs, canaries, or control characters before storing or alerting."""
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+", " ", str(text or ""))
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    cleaned = _CREDENTIAL_URI_RE.sub(r"\1[REDACTED_SECRET]\3", cleaned)
    cleaned = _redact_alert_text(cleaned)
    cleaned = _EXTRA_SECRET_RE.sub("[REDACTED_SECRET]", cleaned)
    for tok in load_key_redaction_tokens():
        if tok and tok in cleaned:
            cleaned = cleaned.replace(tok, "[REDACTED_SIGNING_KEY]")
    if extra_tokens:
        for tok in extra_tokens:
            if tok and tok in cleaned:
                cleaned = cleaned.replace(tok, "[REDACTED_CANARY]")
    if len(cleaned) > max_chars:
        cleaned = cleaned[: max_chars - 3].rstrip() + "..."
    return cleaned


def _is_windows() -> bool:
    return os.name == "nt"


def is_desktop_alert_enabled(*, force: bool = False) -> tuple[bool, str]:
    """Return `(enabled, reason)` checking `LUMIEL_DESKTOP_ALERT` and headless/CI context."""
    env_raw = (os.environ.get("LUMIEL_DESKTOP_ALERT") or "").strip().lower()
    if env_raw in ("0", "false", "no", "off", "disable", "disabled"):
        return (False, "disabled_by_env")
    if force:
        return (True, "forced")
    if env_raw not in ("1", "true", "yes", "on"):
        if (
            os.environ.get("CI")
            or os.environ.get("GITHUB_ACTIONS")
            or os.environ.get("PYTEST_CURRENT_TEST")
            or "unittest" in sys.modules
        ):
            return (False, "ci_or_test_env")
        if not _is_windows() and sys.platform != "darwin":
            if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
                return (False, "no_linux_display")
        elif _is_windows():
            if os.environ.get("SSH_CONNECTION") and not os.environ.get("SESSIONNAME"):
                return (False, "windows_ssh_headless")
    return (True, "enabled")


def _account_home() -> Path | None:
    """The home folder the system has for this account, whatever HOME and USERPROFILE say."""
    try:
        if os.name == "nt":
            import ctypes

            buf = ctypes.create_unicode_buffer(520)
            if ctypes.windll.shell32.SHGetFolderPathW(None, 0x28, None, 0, buf) != 0:  # CSIDL_PROFILE
                return None
            return Path(buf.value)
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError, OSError, AttributeError):
        return None


def _is_throwaway(state_path: str | Path | None) -> bool:
    """A made-up home or a state file in the temporary folder: a test or a trial, never the user's own session."""
    def real(p: str | Path) -> str:
        return os.path.normcase(os.path.realpath(p))

    home = _account_home()
    if home is None or real(Path.home()) != real(home):
        return True
    temp = real(tempfile.gettempdir())
    return bool(state_path) and real(state_path).startswith(temp.rstrip(os.sep) + os.sep)


def build_freeze_alert_message(
    *,
    tool: str,
    action_summary: str,
    rule: str,
    reason: str = "",
    state_path: str | Path | None = None,
) -> tuple[str, str]:
    """Build `(title, body)` for the native desktop popup with masked payload and unlock instructions."""
    canaries = _load_active_session_canaries(state_path)
    safe_tool = mask_sensitive_summary(tool or "unknown", max_chars=80, extra_tokens=canaries) or "unknown"
    safe_action = mask_sensitive_summary(action_summary or "(no text)", max_chars=320, extra_tokens=canaries)
    safe_rule = mask_sensitive_summary(rule or "security_policy_violation", max_chars=100, extra_tokens=canaries)
    safe_reason = mask_sensitive_summary(reason or "", max_chars=220, extra_tokens=canaries)
    sp_display = str(state_path) if state_path else "<state_path>"

    title = "Lumiel Guard: agent stopped"
    lines = [
        "Lumiel Guard blocked a dangerous action and stopped this agent session.",
        "",
        f"Tool: {safe_tool}",
        f"Blocked action: {safe_action}",
        f"Rule: {safe_rule}",
    ]
    if safe_reason:
        lines.append(f"Details: {safe_reason}")
    lines.extend(
        [
            "",
            "The agent cannot use any tool until you restore access.",
            f'Review it in the Lumiel Guard app, or run: lumiel-guard unfreeze "{sp_display}"',
        ]
    )
    return (title, "\n".join(lines))


def _start_apart(argv: list[str]) -> None:
    """Start the alert and go on. The hook must answer the agent now: some agents let a call through when no answer comes."""
    extra: dict[str, Any] = {"creationflags": 0x08000000 | 0x00000200} if os.name == "nt" else {"start_new_session": True}  # no console, own group
    subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True, **extra)


def _open_window(title: str, body: str) -> str:
    """Queue one message for the alert window and start it. Returns the kind of window, or "" when there is none."""
    backend = (
        "windows_messagebox" if _is_windows()
        else "macos_osascript" if sys.platform == "darwin" and shutil.which("osascript")
        else "linux_zenity" if shutil.which("zenity")
        else "linux_notify_send" if shutil.which("notify-send")
        else ""
    )
    if backend:
        folder = Path.home() / ".lumiel_guard" / "alerts"
        alert_window.add(folder, title, body)
        _start_apart([sys.executable, "-I", str(Path(alert_window.__file__).resolve()), str(folder)])
    return backend


def notify(title: str, body: str) -> bool:
    """Show one message that is not about a stopped session, under the same rules. Never raises."""
    try:
        return is_desktop_alert_enabled()[0] and not _is_throwaway(None) and bool(_open_window(title, mask_sensitive_summary_lines(body)))
    except Exception:  # noqa: BLE001 - a missing alert must not end its caller
        return False


def mask_sensitive_summary_lines(text: str) -> str:
    return "\n".join(mask_sensitive_summary(line, max_chars=400) for line in text.split("\n"))


def show_desktop_freeze_alert(
    *,
    tool: str,
    action_summary: str,
    rule: str,
    reason: str = "",
    state_path: str | Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Queue a native OS alert that an agent was stopped and start its window. Never raises."""
    try:
        return _show_alert(tool=tool, action_summary=action_summary, rule=rule, reason=reason, state_path=state_path, force=force)
    except Exception as exc:  # noqa: BLE001 - the block stands whatever happens to its alert
        return {"shown": False, "backend": "error", "suppressed_reason": type(exc).__name__, "title": "", "body": ""}


def _show_alert(
    *, tool: str, action_summary: str, rule: str, reason: str, state_path: str | Path | None, force: bool
) -> dict[str, Any]:
    enabled, check_reason = is_desktop_alert_enabled(force=force)
    title, body = build_freeze_alert_message(
        tool=tool,
        action_summary=action_summary,
        rule=rule,
        reason=reason,
        state_path=state_path,
    )
    if not enabled:
        return {
            "shown": False,
            "backend": "none",
            "suppressed_reason": check_reason,
            "title": title,
            "body": body,
        }

    try:
        if _is_throwaway(state_path):
            return {"shown": False, "backend": "none", "suppressed_reason": "throwaway_folder", "title": title, "body": body}
        if backend := _open_window(title, body):
            return {"shown": True, "backend": backend, "title": title, "body": body}
        return {
            "shown": False,
            "backend": "none",
            "suppressed_reason": "no_native_backend_available",
            "title": title,
            "body": body,
        }
    except Exception as exc:
        return {
            "shown": False,
            "backend": "error",
            "suppressed_reason": f"{type(exc).__name__}: {exc}",
            "title": title,
            "body": body,
        }


def freeze_session(
    state_path: str | Path | None,
    *,
    tool: str,
    rule: str,
    reason: str,
    action_summary: str = "",
    trigger_popup: bool = True,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Persist `frozen=True` in the session state and show one desktop alert per stop.

    `stop_id` in the result names the stop: hooks that run at the same time and later attempts share it until
    the user restores access. Only the call that starts the stop shows the alert.
    """
    ts_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
    stop_id, is_new = "", True
    # A freeze belongs to the project: opening a session with another id must not get around it. The project
    # file goes first and decides, under its lock, which of several blocks at the same time is the first one.
    project_path = project_state_path(state_path) if state_path else None
    if project_path and project_path != Path(state_path):
        project = freeze_session(
            project_path, tool=tool, rule=rule, reason=reason, action_summary=action_summary,
            trigger_popup=False, key_path=key_path,
        )
        stop_id, is_new = project.get("stop_id", ""), project.get("is_new", True)
    if state_path:
        with file_lock(state_path):
            st = load_session_state(state_path, key_path=key_path)
            if st.get("corrupted_state"):
                return {
                    "frozen": True,
                    "corrupted_state": True,
                    "reason": "corrupted_session_state_preserved",
                    "freeze_info": st.get("freeze_info"),
                    "popup_shown": False,
                    "stop_id": stop_id,
                    "is_new": False,
                }
            if not stop_id:
                before = st.get("freeze_info") if st.get("frozen") else None
                is_new = not st.get("frozen")
                stop_id = str((before or {}).get("stop_id") or "") or new_id().replace("-", "")[:16]
            canaries = _load_active_session_canaries(state_path, key_path=key_path)
            st_canary = str(st.get("canary") or "").strip()
            if st_canary and st_canary not in canaries:
                canaries.append(st_canary)
            safe_tool = mask_sensitive_summary(tool or "unknown", max_chars=80, extra_tokens=canaries) or "unknown"
            safe_rule = mask_sensitive_summary(rule or "security_block", max_chars=120, extra_tokens=canaries)
            safe_reason = mask_sensitive_summary(reason or "Security violation detected", max_chars=260, extra_tokens=canaries)
            safe_action = mask_sensitive_summary(action_summary or "", max_chars=360, extra_tokens=canaries)
            freeze_info = {
                "timestamp_utc": ts_utc,
                "tool": safe_tool,
                "rule": safe_rule,
                "reason": safe_reason,
                "action_summary": safe_action,
                "stop_id": stop_id,
            }
            st["frozen"] = True
            st["tainted"] = True
            st["freeze_info"] = freeze_info
            hist = st.setdefault("freeze_history", [])
            hist.append(freeze_info)
            if len(hist) > 20:
                del hist[:-20]
            save_session_state(st, state_path, key_path=key_path)
    else:
        canaries = _load_active_session_canaries(None, key_path=key_path)
        safe_tool = mask_sensitive_summary(tool or "unknown", max_chars=80, extra_tokens=canaries) or "unknown"
        safe_rule = mask_sensitive_summary(rule or "security_block", max_chars=120, extra_tokens=canaries)
        safe_reason = mask_sensitive_summary(reason or "Security violation detected", max_chars=260, extra_tokens=canaries)
        safe_action = mask_sensitive_summary(action_summary or "", max_chars=360, extra_tokens=canaries)
        freeze_info = {
            "timestamp_utc": ts_utc,
            "tool": safe_tool,
            "rule": safe_rule,
            "reason": safe_reason,
            "action_summary": safe_action,
        }

    popup_res = (
        show_desktop_freeze_alert(
            tool=safe_tool,
            action_summary=safe_action,
            rule=safe_rule,
            reason=safe_reason,
            state_path=state_path,
        )
        if trigger_popup and is_new
        else {"shown": False, "backend": "none"}
    )

    return {
        "frozen": True,
        "state_path": str(state_path) if state_path else "",
        "freeze_info": freeze_info,
        "popup": {"shown": popup_res["shown"], "backend": popup_res["backend"]},
        "stop_id": stop_id,
        "is_new": is_new,
    }


def unfreeze_session(
    state_path: str | Path,
    *,
    reason: str = "human_reviewed_unfreeze",
    clear_taint_flag: bool = True,
    key_path: str | Path | None = None,
    totp_code: str | None = None,
    totp_path: str | Path | None = None,
) -> dict[str, Any]:
    """Explicit human unlock: clears `frozen` (and optionally `tainted`) in the session state file."""
    from .totp_auth import enforce_totp_if_configured

    enforce_totp_if_configured(totp_code, totp_path=totp_path, action="unfreeze_session")
    p = Path(state_path).expanduser()
    project_path = project_state_path(p)
    if project_path != p and project_path.exists():
        p = project_path
    sessions = list_session_files(p)
    if not p.exists() and not sessions:
        raise FileNotFoundError(f"Session state file not found: {p}")
    # Project file first: a freeze landing in between leaves the project frozen, never half open.
    result = _unfreeze_file(p, reason=reason, clear_taint_flag=clear_taint_flag, key_path=key_path)
    cleared = 0
    for f in list_session_files(p):
        st = load_session_state(f, key_path=key_path)
        if st.get("frozen") or st.get("corrupted_state") or (clear_taint_flag and st.get("tainted")):
            one = _unfreeze_file(f, reason=reason, clear_taint_flag=clear_taint_flag, key_path=key_path)
            result["was_frozen"] = result["was_frozen"] or one["was_frozen"]
            result["tainted"] = result["tainted"] or one["tainted"]
            cleared += 1
    result["sessions_cleared"] = cleared
    return result


def _unfreeze_file(
    p: Path, *, reason: str, clear_taint_flag: bool, key_path: str | Path | None
) -> dict[str, Any]:
    with file_lock(p):
        st = load_session_state(p, key_path=key_path)
        was_frozen = bool(st.get("frozen"))
        prev_info = st.get("freeze_info")
        ts_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
        st["frozen"] = False
        st["corrupted_state"] = False
        st["freeze_info"] = None
        if clear_taint_flag:
            st["tainted"] = False
        st.setdefault("unfreeze_history", []).append(
            {
                "timestamp_utc": ts_utc,
                "reason": mask_sensitive_summary(reason or "human_reviewed_unfreeze", max_chars=160),
                "previous_rule": (prev_info or {}).get("rule", "") if isinstance(prev_info, dict) else "",
            }
        )
        save_session_state(st, p, key_path=key_path)
    return {
        "state_path": str(p),
        "was_frozen": was_frozen,
        "frozen": False,
        "tainted": bool(st.get("tainted")),
        "unfrozen_at_utc": ts_utc,
        "reason": mask_sensitive_summary(reason or "human_reviewed_unfreeze", max_chars=160),
    }


def get_session_freeze_status(
    state_path: str | Path,
    *,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Inspect current freeze/taint status of a session state file."""
    p = Path(state_path).expanduser()
    sessions = list_session_files(p)
    exists = p.exists() or bool(sessions)
    st = load_session_state(p, key_path=key_path) if p.exists() else {}
    if sessions:
        # Taint is per session, so report the one in use; a freeze anywhere is a freeze.
        states = [load_session_state(f, key_path=key_path) for f in sessions]
        latest = states[0]
        try:
            if p.exists() and p.stat().st_mtime > sessions[0].stat().st_mtime and not st.get("frozen"):
                latest = st
        except OSError:
            pass
        frozen_st = next((s for s in [st, *states] if s.get("corrupted_state")), None) or next(
            (s for s in [st, *states] if s.get("frozen")), None
        )
        st = {**latest, **{k: (frozen_st or {}).get(k) for k in ("frozen", "corrupted_state", "freeze_info")}}
        if frozen_st:
            st["tainted"] = True
    return {
        "state_path": str(p),
        "exists": exists,
        "frozen": bool(st.get("frozen", False)),
        "tainted": bool(st.get("tainted", False)),
        "mode": st.get("mode", "standard") if exists else "standard",
        "corrupted_state": bool(st.get("corrupted_state", False)),
        "freeze_info": st.get("freeze_info") if exists else None,
        "history_entries": len(st.get("history", [])) if isinstance(st.get("history"), list) else 0,
        "sessions": len(sessions),
    }
