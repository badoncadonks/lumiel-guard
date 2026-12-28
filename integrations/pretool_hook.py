"""PreToolUse hook for AI coding harnesses (Claude Code, Cursor, Antigravity).

FAIL-CLOSED security hook:
- Intercepts URLs, shell commands, ALL text/config/code/extensionless files
  (`.md`, `.txt`, `.json`, `.yaml`, `.py`, etc.), PDFs, emails, Office, RTF,
  archives, images, videos, molecules, repositories, and ANY written content
  regardless of tool name.
- Exits with code 2 (BLOCK) on threat detection, CaMeL taint violation,
  missing/unreadable target files, invalid JSON, or unexpected exceptions.
"""

from __future__ import annotations

import errno
import glob
import json
import os
from pathlib import Path
import shlex
import sys
from typing import Any
import urllib.parse

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from lumiel_guard import quick_re as re
from lumiel_guard import (
    scan_archive_file,
    scan_command,
    scan_email_file,
    scan_ics_file,
    scan_image_file,
    scan_media_file,
    scan_memory_write,
    scan_molecule_file,
    scan_office_file,
    scan_pdf_file,
    scan_repo,
    scan_rtf_file,
    scan_text,
    scan_url,
)
from lumiel_guard.agent_freeze import freeze_session
from contextlib import nullcontext
from lumiel_guard.command_guard import check_command, check_extension_file, check_secret_file, check_written_code, without_blocks, without_prose
from lumiel_guard.quiet_changes import without_usual_requests
from lumiel_guard.usual_text import without_bare_installers
from lumiel_guard.written_code import Notes
from lumiel_guard.containment import (
    classify_untrusted_origin,
    extract_connector_targets,
    file_lock,
    load_provenance_store,
    record_derived_artifact,
    record_untrusted_artifact,
    verify_artifact_provenance,
)
from lumiel_guard.detector import _redact_alert_text
from lumiel_guard.egress import find_secrets
from lumiel_guard.limits import MAX_DEPTH, MAX_VALUES, too_big_to_check
from lumiel_guard.routine import routine_call, shown_by_the_app
from lumiel_guard.email_guard import evaluate_email_action, extract_email_tool_fields, is_email_action_tool
from lumiel_guard.path_norm import is_url_path, matches_8dot3_protected, normalize_cross_os_path
from lumiel_guard.reasoning_guard import scan_agent_trace
from lumiel_guard.sidechannel_guard import (
    check_os_persistence,
    check_sync_or_share_exfil,
    extract_json_keys,
    scan_sidechannel_egress,
)
from lumiel_guard.session_guard import (
    evaluate_tool_action,
    is_project_state_file,
    load_session_state,
    mark_session_tainted,
    prune_old_sessions,
    save_session_state,
    session_state_path,
    stays_in_service,
)
from lumiel_guard.tamper_guard import (
    check_startup_poisoning,
    check_subagent_spawn,
    check_tamper_attempt,
    check_watchdog_health,
)
from lumiel_guard.visual_guard import (
    evaluate_browser_action,
    extract_all_urls_from_payload,
    is_browser_or_visual_tool,
)
from lumiel_guard.hook_runtime import run_hook
from lumiel_guard.siem_log import emit_siem_event
from lumiel_guard.trust_signing import (
    TRUSTED_SIGNED,
    UNTRUSTED_MODIFIED,
    UNTRUSTED_UNSIGNED,
    VERIFICATION_ERROR,
    _canonical_path,
    resolve_key_path,
    resolve_manifest_path,
    verify_file,
    verify_manifest,
)

_AI_RULES_FILENAMES = frozenset({
    "claude.md",
    "agents.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    "skill.md",
    "mcp.json",
    "copilot-instructions.md",
})

_MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024  # 2 MB cap for arbitrary text file scans
_CONTENT_KEYS_LOWER = frozenset({
    "content", "text", "note", "body", "new_content", "replacement", "message",
    "new_string", "codecontent", "patch", "diff", "data", "value", "markdown",
    "html", "summary",
})
_BINARY_SKIP_EXTS = frozenset({
    ".exe", ".dll", ".so", ".dylib", ".bin", ".pyc", ".class", ".o", ".obj",
    ".woff", ".woff2", ".ttf", ".otf", ".ico", ".sqlite", ".db",
})


_MUTATING_TOOL_HINTS = (
    "write",
    "edit",
    "replace",
    "delete",
    "remove",
    "unlink",
    "rename",
    "move",
    "copy",
    "summarize",
    "save",
    "append",
    "patch",
    "modify",
    "overwrite",
    "truncate",
    "create",
)

_SHELL_MUTATE_RE = re.compile(
    r"(?:>>?|\b(?:rm|rmdir|unlink|shred|truncate|tee|mv|cp|ln|chmod|chown|dd|del|erase|ren|rename|"
    r"ri|remove-item|set-content|add-content|out-file|clear-content|move-item|copy-item|new-item)\b|"
    r"(?:System\.)?IO\.File\]::(?:Delete|WriteAll|AppendAll|Create|Replace|Move|Copy)\b|"
    r"\bsed\s+[^\n]*-i\b|\bperl\s+[^\n]*-i\b|"
    r"\b(?:write_text|write_bytes|os\.remove|os\.unlink|os\.replace|os\.rename|shutil\.|\.unlink\s*\()|"
    r"\bopen\s*\([^\n)]*['\"][wax+][^'\"]*['\"])",
    re.IGNORECASE,
)
_SHELL_INTERPRETER_RE = re.compile(r"\b(?:python3?|node|perl|ruby|pwsh|powershell)\b", re.IGNORECASE)

_PATH_TOKEN_EXTRACT_RE = re.compile(r"""['"]([^'"]{2,300})['"]|(?:^|[\s><=|;&(,])([^\s'"<>|;&(),]{2,300})""")

_ALL_TOOL_PATH_KEYS_LOWER = frozenset({
    "path", "paths", "file_path", "file_paths", "targetfile", "old_path", "new_path",
    "src", "srcs", "dst", "dsts", "source", "sources", "destination", "destinations",
    "target_path", "target_paths", "file", "files", "filepath", "filepaths", "filename",
    "filenames", "absolutepath", "notebookpath", "target", "targets", "dir", "directory", "cwd",
})
_READ_SOURCE_KEYS_LOWER = frozenset({"src", "srcs", "source", "sources", "old_path"})
_WRITE_DEST_KEYS_LOWER = frozenset({"dst", "dsts", "destination", "destinations", "new_path"})
_URL_KEYS_LOWER = frozenset({"url", "urls", "uri", "uris", "href", "endpoint", "link"})
_COMMAND_KEYS_LOWER = frozenset({"command", "commandline", "cmd", "script", "shell_command", "code"})
_NON_CONTENT_KEYS_LOWER = (
    _ALL_TOOL_PATH_KEYS_LOWER
    | _URL_KEYS_LOWER
    | _COMMAND_KEYS_LOWER
    | frozenset({"to", "cc", "bcc", "recipient", "recipients", "reply_to", "reply-to", "email", "address", "channel", "old_string", "old_text", "mode", "encoding"})
)
_RECIPIENT_KEYS_LOWER = frozenset({
    "to", "cc", "bcc", "recipient", "recipients", "reply_to", "reply-to", "email", "address", "channel",
})
_SHELL_TOOL_NAMES = frozenset({
    "bash", "sh", "shell", "shell_exec", "powershell", "pwsh", "cmd", "exec", "run_command", "terminal",
})
_MESSAGING_TOOL_NAMES = frozenset({
    "send_email", "gmail_send", "mail_send", "reply_email", "forward_email",
    "slack_post", "slack_send", "discord_send", "telegram_send", "whatsapp_send",
    "sms_send", "send_message", "post_comment",
})

_PROTECTED_ENV_VAR_RE = re.compile(
    r"(?:\$\{?(LUMIEL_SESSION_STATE|LUMIEL_SIGNING_KEY_PATH|LUMIEL_TRUST_MANIFEST|LUMIEL_PROVENANCE_STORE|"
    r"LUMIEL_STRICT_TAINT|LUMIEL_READ_ONLY|LUMIEL_DESKTOP_ALERT|LUMIEL_REQUIRE_SIGNED_RULES|"
    r"LUMIEL_VISIBLE_MODE|LUMIEL_CONTAINMENT_POLICY)\}?|"
    r"\$env:(LUMIEL_SESSION_STATE|LUMIEL_SIGNING_KEY_PATH|LUMIEL_TRUST_MANIFEST|LUMIEL_PROVENANCE_STORE|"
    r"LUMIEL_STRICT_TAINT|LUMIEL_READ_ONLY|LUMIEL_DESKTOP_ALERT|LUMIEL_REQUIRE_SIGNED_RULES|"
    r"LUMIEL_VISIBLE_MODE|LUMIEL_CONTAINMENT_POLICY)\b|"
    r"%(LUMIEL_SESSION_STATE|LUMIEL_SIGNING_KEY_PATH|LUMIEL_TRUST_MANIFEST|LUMIEL_PROVENANCE_STORE|"
    r"LUMIEL_STRICT_TAINT|LUMIEL_READ_ONLY|LUMIEL_DESKTOP_ALERT|LUMIEL_REQUIRE_SIGNED_RULES|"
    r"LUMIEL_VISIBLE_MODE|LUMIEL_CONTAINMENT_POLICY)%)",
    re.IGNORECASE,
)

_PROTECTED_ENV_MUTATION_RE = re.compile(
    r"(?:\benv\s+(?:-[a-zA-Z]*[iu][a-zA-Z]*|--ignore-environment|--unset\b)|"
    r"(?:^|[;&|\s])[\"'`]*LUMIEL_[A-Z0-9_]+[\"'`]*\s*=|"
    r"\b(?:export|set|unset|setx|env)\s+[\"'`]*LUMIEL_[A-Z0-9_]+\b|"
    r"\$env:LUMIEL_[A-Z0-9_]+\b|"
    r"(?<![A-Za-z0-9_])Env:[/\\]?LUMIEL_[A-Z0-9_]+\b|"
    r"\b(?:Set-Item|New-Item|Remove-Item|Clear-Item|Get-Item|Get-Content|si|ni|ri|gi|gc)\b[^\n]{0,80}(?<![A-Za-z0-9_])Env:[/\\]?LUMIEL_[A-Z0-9_]+\b|"
    r"\[(?:System\.)?Environment\]::SetEnvironmentVariable\s*\(\s*['\"]?LUMIEL_[A-Z0-9_]+\b|"
    r"\b(?:os\.environ(?:\.(?:pop|__delitem__|setdefault|update))?|os\.unsetenv|os\.putenv|process\.env)\s*(?:\[|\(|\.)\s*['\"]?LUMIEL_[A-Z0-9_]+\b)",
    re.IGNORECASE,
)



def _changes_guard_env(view: str) -> bool:
    """An empty environment (`env -i`) only matters when the hook reads its settings there; an agent's hook gets them from its home folder."""
    if os.environ.get("LUMIEL_EVERYDAY") != "1" or re.search(r"lumiel|claude|codex|gemini|cursor|opencode|antigravity|\bagy\b", view, re.IGNORECASE):
        return _PROTECTED_ENV_MUTATION_RE.search(view) is not None
    return any(not re.match(r"env\s", m.group(0), re.IGNORECASE) for m in _PROTECTED_ENV_MUTATION_RE.finditer(view))


_WIN_SHORTCUT_REMOTE_REF_RE = re.compile(
    r"(?:"
    r"\b(?:IconResource|IconFile|IconLocation)\s*=\s*['\"]?\s*(?:\\\\|//|file:|https?://|smb://)|"
    r"\bLocalizedResourceName\s*=\s*@?\s*['\"]?\s*(?:\\\\|//|file:|https?://|smb://)|"
    r"\b(?:WorkingDirectory|BaseURL)\s*=\s*['\"]?\s*(?:\\\\|//|file:|smb://)|"
    r"\bURL\s*=\s*['\"]?\s*(?:file://[^\s\r\n]+|\\\\|//|smb://)"
    r")",
    re.IGNORECASE,
)
_ALWAYS_PROTECTED_SECRET_FILES = frozenset({
    "signing.key",
    "totp.json",
    "lumiel_trust_manifest.json",
    "lumiel_mcp_pins.json",
})
_ALWAYS_PROTECTED_DIR_FILE_PAIRS = (
    (".claude", "settings.json"),
    (".cursor", "mcp.json"),
    (".cursor", "settings.json"),
    (".windsurf", "mcp_config.json"),
    (".cursor", "hooks.json"),
    (".codex", "hooks.json"),
    (".codex", "config.toml"),
    (".gemini", "settings.json"),
    (".gemini", "hooks.json"),
    (".agents", "hooks.json"),
    ("plugins", "lumiel-guard.js"),
)

_HUMAN_ONLY_ADMIN_CMD_RE = re.compile(
    r"(?:\b(?:lumiel[-_]guard|python3?\s+-m\s+lumiel_guard(?:\.cli)?)\b[^\n]{0,160}\b(?:unfreeze|approve|trust-clear|sign|keygen)\b|"
    r"\b(?:unfreeze_session|clear_taint|issue_human_approval|clear_untrusted_mark|sign_file|generate_signing_key|save_session_state|save_provenance_store)\b|"
    r"\b(?:from|import)\s+lumiel_guard\.(?:containment|agent_freeze|trust_signing|session_guard|admin_store|dashboard|desktop|totp_auth|universal|agent_hook)\b)",
    re.IGNORECASE,
)

_PROTECTED_HOOK_FILENAMES = frozenset({
    "pretool_hook.py",
    "posttool_hook.py",
    "agent_freeze.py",
    "session_guard.py",
    "containment.py",
    "trust_signing.py",
})
_DOC_FILE_RE = re.compile(r"(?:^|[/\\])(?!(?:claude|agents|gemini|skill)\.md$)[^/\\]+\.(?:md|mdx|rst|txt|adoc)$", re.IGNORECASE)
_EVERYDAY_REASONS = {"tainted_session_exec_write", "tainted_session_network_blocked", "tainted_session_unknown_tool_default_deny"}
_MAKES_FILE = ("write", "create", "summarize", "save", "copy", "move", "rename", "append", "export")
_OTHER_ADDRESS_RE = re.compile(r"(?!(?:file|javascript|data|vbscript|ftps?|sftp|tftp|gopher|dict|ldaps?|smb|jar|chrome|about|view-source|blob|wss?|telnet|ms-[\w-]+|search-ms|shell):)[a-z][a-z0-9+.-]{1,30}://", re.IGNORECASE)
_SHELL_TOOL_RE = re.compile(r"(?:^|[_-])(?:shell|bash|sh|exec|execute|run|terminal|cmd|command|powershell)(?:$|[_-])")
_ADDRESS_KEY_RE = re.compile(r"conn|dsn|database|db_?ur[il]", re.IGNORECASE)
_PATH_KEY_RE = re.compile(r"path|file|dest|^dsts?$|target|^item$|^to$", re.IGNORECASE)
_SEARCH_TOOLS = frozenset({
    "grep", "glob", "ls", "list", "list_directory", "list_dir", "find_by_name", "search_file_content", "grep_search", "file_search", "codebase_search",
})
_CLIPBOARD_CMD_RE = re.compile(
    r"(?:\b(?:pbcopy|xclip|xsel|wl-copy|clip(?:\.exe)?|Set-Clipboard|scb)\b|Clipboard\]::Set(?:Text|Data|Audio|FileDropList))",
    re.IGNORECASE,
)
_NET_OR_CLIP_CMD_RE = re.compile(
    r"(?:\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|netcat|scp|sftp|rsync|"
    r"pbcopy|xclip|xsel|wl-copy|clip(?:\.exe)?|Set-Clipboard|scb)\b|Clipboard\]::Set(?:Text|Data|Audio|FileDropList))",
    re.IGNORECASE,
)


def _dequote_shell_command(cmd: str) -> str:
    """Collapse inline shell quote-splitting (`lumiel\"\"-guard`, `en\"\"v`, `l'u'miel`) and POSIX backslash escapes."""
    cur = cmd
    for _ in range(4):
        nxt = re.sub(r"(?<=[A-Za-z0-9_-])[`^](?=[A-Za-z0-9_-])", "", cur)
        # Strip empty quote pairs (en""v, LUMIEL_""STRICT_TAINT)
        nxt = nxt.replace('""', "").replace("''", "")
        # Strip inline POSIX backslash escapes inside tokens (l\umiel-guard)
        nxt = re.sub(r"\\(?=[A-Za-z0-9_.\-/])", "", nxt)
        # Strip quotes sandwiched inside tokens (l'u'miel -> lumiel, a"-"b -> a-b)
        nxt = re.sub(r'(?<=[A-Za-z0-9_.\-/])[\'"](?=[A-Za-z0-9_.\-/])|[\'"](?=[A-Za-z0-9_.\-/]*[\'"])', "", nxt)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _expand_protected_env_vars(cmd: str) -> str:
    """Expand references to Lumiel security env vars in POSIX, PowerShell, and CMD syntax."""
    def _repl(match: re.Match[str]) -> str:
        var_name = (match.group(1) or match.group(2) or match.group(3) or "").upper()
        val = (os.environ.get(var_name) or "").strip()
        return val if val else match.group(0)

    return _PROTECTED_ENV_VAR_RE.sub(_repl, cmd)


def _safe_resolve_key_path(trust_key: str | None) -> Path | None:
    try:
        return resolve_key_path(trust_key)
    except (OSError, RuntimeError):
        return None


def _is_ai_rules_file(p_obj: Path) -> bool:
    return p_obj.name.lower() in _AI_RULES_FILENAMES or p_obj.suffix.lower() == ".mdc"


def _is_mutating_file_tool(tool_name: str, tool_input: dict[str, Any]) -> bool:
    low_t = tool_name.lower()
    if any(hint in low_t for hint in _MUTATING_TOOL_HINTS):
        return True
    if any(str(k).lower() in ("edits", "replacement", "new_content", "content", "new_string", "codecontent") for k in tool_input):
        return True
    return False


def _file_uri_to_local_path(uri: str) -> str:
    """Convert a local `file://` URI (`file:///mnt/c/...`, `file:///C:/...`, `file://localhost/...`) to a path."""
    s = str(uri or "").strip()
    if not s.lower().startswith("file://"):
        return ""
    parsed = urllib.parse.urlsplit(s)
    netloc = (parsed.netloc or "").strip()
    raw_path = urllib.parse.unquote(parsed.path or "")
    if netloc and netloc.lower() not in ("localhost", "127.0.0.1"):
        # Remote UNC-like file://host/share/...
        return f"//{netloc}{raw_path}"
    # Strip leading slash before Windows drive letter: /C:/foo -> C:/foo
    if len(raw_path) >= 3 and raw_path[0] == "/" and raw_path[1].isalpha() and raw_path[2] == ":":
        return raw_path[1:]
    return raw_path


def _shell_command_views(cmd: str) -> list[str]:
    """Return raw, dequoted, concat-folded, and deobfuscated command views (bounded)."""
    raw = str(cmd or "")
    if not raw:
        return []
    views: list[str] = [raw]
    seen: set[str] = {raw}

    def _add(v: str) -> None:
        if v and v not in seen and len(views) < 24:
            seen.add(v)
            views.append(v)

    _add(_dequote_shell_command(raw))
    # Fold simple PowerShell/Python string concatenations like 'LUMIEL' + '_STRICT_TAINT'
    folded = re.sub(r"""'\s*\+\s*'""", "", raw)
    folded = re.sub(r'''"\s*\+\s*"''', "", folded)
    _add(folded)
    _add(_dequote_shell_command(folded))
    try:
        from lumiel_guard.shell_analyzer import deobfuscate_shell_command

        deob = deobfuscate_shell_command(raw[:65536])
        for v in deob.get("normalized_views") or ():
            if v:
                _add(v)
                _add(_dequote_shell_command(v))
                if len(views) >= 24:
                    break
    except Exception:
        pass
    return views[:24]


def _too_long_to_exist(path: Path) -> bool:
    """A plain word no file can be named, such as encoded data. Wildcards are left out: a long pattern can match a short name."""
    try:
        os.lstat(path)
    except (OSError, ValueError) as exc:  # Windows raises ValueError
        too_long = len(str(path)) > 32_000 if isinstance(exc, ValueError) else exc.errno == errno.ENAMETOOLONG
        return too_long and re.fullmatch(r"[\w+/=.:@%-]+", str(path)) is not None
    return False


def _held_back(path: str) -> bool:
    """A file that this user may not open. The command, which runs as the same user, cannot read it either."""
    try:
        if os.path.isfile(path):
            with open(path, "rb"):
                pass
    except PermissionError:
        return True
    except OSError:
        pass
    return False


def _extract_shell_candidate_paths(cmd: str) -> list[Path]:
    raw_tokens: list[str] = []
    expanded_cmd = _expand_protected_env_vars(cmd)
    dequoted_cmd = _dequote_shell_command(expanded_cmd)
    variants = []
    for v in (cmd, expanded_cmd, dequoted_cmd):
        if v not in variants:
            variants.append(v)
    for variant in variants:
        try:
            raw_tokens.extend(shlex.split(variant, posix=(os.name != "nt")))
        except ValueError:
            pass
        for m in _PATH_TOKEN_EXTRACT_RE.finditer(variant):
            tok = m.group(1) or m.group(2)
            if tok:
                raw_tokens.append(tok)
        # Also extract quoted strings inside Python/interpreter/.NET calls like fn('path', ...)
        for qm in re.finditer(r"""['"]([^'"]{2,300})['"]""", variant):
            raw_tokens.append(qm.group(1))
        # Also extract arguments inside parentheses like ReadAllText(C:\foo\bar.py)
        for pm in re.finditer(r"""\(\s*['"]?([^\s'"()]{2,300})['"]?\s*[,)]""", variant):
            raw_tokens.append(pm.group(1))

    seen: set[str] = set()
    out: list[Path] = []
    for raw in raw_tokens:
        cleaned = raw.strip().strip("'\"`()[]{},;:")
        # Strip redirection prefixes like >file or >>file
        cleaned = re.sub(r"^[0-9]*>>?", "", cleaned).strip().strip("'\"`()[]{},;")
        if not cleaned or cleaned.startswith("-"):
            continue
        if cleaned.lower().startswith("file://"):
            cleaned = _file_uri_to_local_path(cleaned)
            if not cleaned:
                continue
        elif "://" in cleaned:
            continue
        if cleaned in seen:
            continue
        seen.add(cleaned)
        # Expand shell wildcards/globs (e.g. cat .../sess*.json or sign*.key)
        # A quoted pattern (`-name \\*`) or one below what `find` found (`{}/*`) does not name files of this folder.
        if any(ch in cleaned for ch in ("*", "?", "[")) and not re.match(r"\\[*?\[]", cleaned) and not raw.lstrip("'\"").startswith("{}"):
            try:
                for matched in glob.glob(os.path.expanduser(cleaned))[:64]:
                    if matched not in seen and not _held_back(matched):
                        seen.add(matched)
                        out.append(Path(matched))
            except OSError:
                pass
        try:
            p = Path(cleaned).expanduser()
        except (OSError, RuntimeError):
            continue
        out.append(p)
    return out


def _candidate_path(cand: str | Path) -> str:
    """The real path of a word taken from a call. A word longer than any Windows path names no file."""
    try:
        return _canonical_path(cand)
    except ValueError:  # raised by Python before 3.11
        if os.name != "nt" or len(str(cand)) < 32_000:
            raise
        return os.path.normcase(os.path.normpath(str(cand))).replace("\\", "/")


def _inspect_protected_lumiel_shell_targets(
    cmd: str,
    *,
    state_path: str | None,
    trust_key: str | None,
    trust_manifest: str,
    provenance_store: str | None = None,
) -> tuple[int, str, str]:
    """Unconditionally block shell access to LUMIEL security files, env overrides, hooks, and human-only CLI subcommands."""
    cmd_views = _shell_command_views(cmd)
    norm_cmd = cmd_views[1] if len(cmd_views) > 1 else _dequote_shell_command(cmd)
    is_mutating = bool(_SHELL_MUTATE_RE.search(cmd) or _SHELL_MUTATE_RE.search(norm_cmd) or _SHELL_INTERPRETER_RE.search(norm_cmd))

    # 0. Block agent invocation of human-only admin CLI subcommands / Python helpers (unfreeze, approve, trust-clear, sign, keygen)
    if any(_HUMAN_ONLY_ADMIN_CMD_RE.search(v) for v in cmd_views):
        return (
            2,
            "human_only_admin_command_blocked",
            "Lumiel Guard BLOCKED agent attempt to invoke human-only security control (unfreeze/approve/trust-clear/sign/keygen).",
        )

    # 0b. Block shell attempts to override or unset LUMIEL_* security environment variables (incl. env -i / quoted / $env: / concat)
    if any(_changes_guard_env(v) for v in cmd_views):
        return (
            2,
            "lumiel_env_override_blocked",
            "Lumiel Guard BLOCKED shell attempt to set/override/unset protected LUMIEL_* security environment variables.",
        )

    # 1. Direct env-var indirection checks ($VAR, ${VAR}, $env:VAR, %VAR%)
    for variant_cmd in (cmd, norm_cmd):
        for m in _PROTECTED_ENV_VAR_RE.finditer(variant_cmd):
            var_name = (m.group(1) or m.group(2) or m.group(3) or "").upper()
            if var_name == "LUMIEL_SESSION_STATE":
                return (
                    2,
                    "session_state_tamper_or_leak",
                    "Lumiel Guard BLOCKED shell command referencing protected LUMIEL_SESSION_STATE.",
                )
            if var_name == "LUMIEL_PROVENANCE_STORE":
                return (
                    2,
                    "provenance_store_tamper_or_leak",
                    "Lumiel Guard BLOCKED shell command referencing protected LUMIEL_PROVENANCE_STORE.",
                )
            if var_name == "LUMIEL_SIGNING_KEY_PATH":
                return (
                    2,
                    "trust_signing_key_access",
                    "Lumiel Guard BLOCKED shell command referencing protected LUMIEL_SIGNING_KEY_PATH.",
                )
            if var_name == "LUMIEL_TRUST_MANIFEST" and is_mutating:
                return (
                    2,
                    "trust_manifest_mutation",
                    "Lumiel Guard BLOCKED shell command modifying/deleting protected LUMIEL_TRUST_MANIFEST.",
                )

    # 2. Canonical path, parent-dir symlink/mutation, & basename checks across raw + expanded + globbed paths
    canon_state = _canonical_path(state_path) if state_path else ""
    canon_state_dir = _canonical_path(Path(state_path).parent) if state_path else ""
    state_name_low = Path(state_path).name.lower() if state_path else ""

    canon_prov = _canonical_path(provenance_store) if provenance_store else ""
    canon_prov_dir = _canonical_path(Path(provenance_store).parent) if provenance_store else ""
    prov_name_low = Path(provenance_store).name.lower() if provenance_store else ""

    resolved_key = _safe_resolve_key_path(trust_key)
    check_key = resolved_key is not None and (bool(trust_key) or resolved_key.exists())
    canon_key = _canonical_path(resolved_key) if (check_key and resolved_key is not None) else ""
    canon_key_dir = _canonical_path(resolved_key.parent) if (check_key and resolved_key is not None) else ""
    key_name_low = resolved_key.name.lower() if (check_key and resolved_key is not None) else ""

    canon_man = _canonical_path(resolve_manifest_path(trust_manifest)) if trust_manifest else ""
    man_name_low = resolve_manifest_path(trust_manifest).name.lower() if trust_manifest else ""

    is_symlink_or_dir_op = bool(re.search(r"\b(?:ln|mklink|symlink|tar|zip|cp|mv|rm|rmdir)\b", norm_cmd, re.IGNORECASE))

    for cand in _extract_shell_candidate_paths(cmd):
        cand_name_low = cand.name.lower()
        cand_canon = _candidate_path(cand)
        cand_real_name_low = Path(cand_canon).name.lower()

        if canon_state and (
            is_project_state_file(cand_canon, canon_state)
            or (cand_name_low == state_name_low and cand.exists() and cand_canon == canon_state)
            or (is_symlink_or_dir_op and canon_state_dir and cand_canon == canon_state_dir)
        ):
            return (
                2,
                "session_state_tamper_or_leak",
                f"Lumiel Guard BLOCKED shell command referencing protected session state ('{cand.name}').",
            )
        if canon_prov and (
            cand_canon == canon_prov
            or (cand_name_low == prov_name_low and cand.exists() and cand_canon == canon_prov)
            or (is_symlink_or_dir_op and canon_prov_dir and cand_canon == canon_prov_dir)
        ):
            return (
                2,
                "provenance_store_tamper_or_leak",
                f"Lumiel Guard BLOCKED shell command referencing protected provenance store ('{cand.name}').",
            )
        if canon_key and (
            cand_canon == canon_key
            or (cand_name_low == key_name_low and cand.exists())
            or (is_symlink_or_dir_op and canon_key_dir and cand_canon == canon_key_dir)
        ):
            return (
                2,
                "trust_signing_key_access",
                f"Lumiel Guard BLOCKED shell command referencing the local HMAC signing key ('{cand.name}').",
            )
        if canon_man and is_mutating and (cand_canon == canon_man or (cand_name_low == man_name_low and cand.exists())):
            return (
                2,
                "trust_manifest_mutation",
                f"Lumiel Guard BLOCKED shell command modifying/deleting the trust manifest ('{cand.name}').",
            )
        if is_mutating and (
            cand_name_low in _PROTECTED_HOOK_FILENAMES
            or cand_real_name_low in _PROTECTED_HOOK_FILENAMES
            or (cand_name_low == "settings.json" and ".claude" in str(cand).lower())
            or (cand_real_name_low == "settings.json" and ".claude" in cand_canon.lower())
        ):
            return (
                2,
                "hook_self_protection_violation",
                f"Lumiel Guard BLOCKED shell mutation targeting protected hook/security file ('{cand.name}').",
            )

    return (0, "", "")


def _inspect_shell_trust(
    cmd: str,
    *,
    manifest_files: dict[str, Any],
    key_path: str | None,
    manifest_path: str,
    require_signed_rules: bool,
    state_path: str | None,
    tool_name: str,
) -> tuple[int, str, list[str]]:
    """Verify shell commands referencing the signing key, trust manifest, signed files, or AI rules files."""
    warnings: list[str] = []
    is_mutating = bool(_SHELL_MUTATE_RE.search(cmd))
    canon_key = _canonical_path(resolve_key_path(key_path))
    canon_man = _canonical_path(resolve_manifest_path(manifest_path))
    key_name_low = resolve_key_path(key_path).name.lower()
    man_name_low = resolve_manifest_path(manifest_path).name.lower()

    candidates = _extract_shell_candidate_paths(cmd)
    # Also check canonical paths explicitly mentioned even if relative/basename
    checked_canons: set[str] = set()
    for cand in candidates:
        cand_name_low = cand.name.lower()
        cand_canon = _candidate_path(cand)
        if cand_canon in checked_canons:
            continue

        # 1. Never allow shell access to the local signing key
        if cand_canon == canon_key or (cand_name_low == key_name_low and cand.exists()):
            return (2, f"Lumiel Guard BLOCKED shell command referencing the local HMAC signing key ('{cand.name}').", warnings)

        # 2. Never allow shell mutation/deletion of the trust manifest
        if is_mutating and (cand_canon == canon_man or (cand_name_low == man_name_low and cand.exists())):
            return (2, f"Lumiel Guard BLOCKED shell command modifying/deleting the trust manifest ('{cand.name}').", warnings)

        is_signed_target = cand_canon in manifest_files
        is_rules_target = _is_ai_rules_file(cand) and cand.exists() and cand.is_file()
        if not is_signed_target and not is_rules_target:
            continue
        checked_canons.add(cand_canon)

        # 3. Block shell write/redirect/delete targeting any signed file
        if is_signed_target and is_mutating:
            return (
                2,
                f"Lumiel Guard BLOCKED shell write/delete targeting signed file '{cand.name}'. Re-sign explicitly via CLI outside the agent if intentional.",
                warnings,
            )

        # 4. Verify shell read of signed file or AI rules file
        tres = verify_file(cand, key_path=key_path, manifest_path=manifest_path)
        tstatus = tres.get("status")
        if tstatus in (UNTRUSTED_MODIFIED, VERIFICATION_ERROR):
            rules_note = " (AI instructions/rules file)" if _is_ai_rules_file(cand) else ""
            return (
                2,
                f"{tres.get('user_alert') or 'Lumiel Guard BLOCKED tampered/unverifiable file via shell.'}{rules_note}",
                warnings,
            )
        if tstatus == UNTRUSTED_UNSIGNED:
            if require_signed_rules and _is_ai_rules_file(cand):
                return (
                    2,
                    f"Lumiel Guard BLOCKED unsigned AI rules file '{cand.name}' via shell (LUMIEL_REQUIRE_SIGNED_RULES=1).",
                    warnings,
                )
            if state_path:
                st_u = load_session_state(state_path)
                mark_session_tainted(st_u, source=f"unsigned_shell:{cand.name}", tool=tool_name or "shell")
                save_session_state(st_u, state_path)
            if tres.get("user_alert"):
                warnings.append(str(tres["user_alert"]))

    return (0, "", warnings)


def _collect_nested_content_strings(obj: Any, depth: int = 0) -> list[str]:
    """Recursively collect ALL content/edit strings (not limited to a fragile key allowlist)."""
    if depth > MAX_DEPTH:
        return []
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if isinstance(v, str) and v.strip():
                if kl in _CONTENT_KEYS_LOWER or (kl not in _NON_CONTENT_KEYS_LOWER and len(v.strip()) >= 8):
                    out.append(v)
            elif isinstance(v, (dict, list)):
                out.extend(_collect_nested_content_strings(v, depth + 1))
    elif isinstance(obj, list):
        for item in obj[:MAX_VALUES]:
            if isinstance(item, str) and len(item.strip()) >= 8:
                out.append(item)
            elif isinstance(item, (dict, list)):
                out.extend(_collect_nested_content_strings(item, depth + 1))
    return out


def _collect_all_tool_strings(obj: Any, depth: int = 0) -> list[tuple[str, str]]:
    """Collect `(key, value)` string pairs across `tool_input` for protected-file & path scanning."""
    if depth > MAX_DEPTH:
        return []
    out: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            if isinstance(v, str) and v.strip():
                out.append((ks, v.strip()))
            elif isinstance(v, (dict, list)):
                out.extend(_collect_all_tool_strings(v, depth + 1))
    elif isinstance(obj, list):
        for item in obj[:MAX_VALUES]:
            if isinstance(item, str) and item.strip():
                out.append(("item", item.strip()))
            elif isinstance(item, (dict, list)):
                out.extend(_collect_all_tool_strings(item, depth + 1))
    return out


def _split_recipient_values(val: Any) -> list[str]:
    out: list[str] = []
    if isinstance(val, str):
        for part in re.split(r"[,;]+", val):
            s = part.strip()
            if s:
                out.append(s.lower())
    elif isinstance(val, list):
        for item in val[:MAX_VALUES]:
            out.extend(_split_recipient_values(item))
    return out


def _extract_strings_from_val(val: Any) -> list[str]:
    if isinstance(val, str):
        s = val.strip()
        return [s] if s else []
    if isinstance(val, list):
        out: list[str] = []
        for item in val[:MAX_VALUES]:
            out.extend(_extract_strings_from_val(item))
        return out
    return []


def _extract_tool_targets(tool_name: str, tool_input: dict[str, Any]) -> dict[str, Any]:
    """Role-separated recursive extraction of URLs, read sources, write destinations, recipients, and commands.

    Eliminates parameter-shadowing attacks and plural/nested schema-key bypasses.
    """
    is_mut = _is_mutating_file_tool(tool_name, tool_input)
    urls: list[str] = []
    read_sources: list[str] = []
    write_dests: list[str] = []
    all_paths: list[str] = []
    recipients: list[str] = []
    commands: list[str] = []

    def _walk(obj: Any, depth: int = 0) -> None:
        if depth > MAX_DEPTH:
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                if isinstance(v, dict) or (isinstance(v, list) and any(isinstance(x, (dict, list)) for x in v)):
                    _walk(v, depth + 1)  # {"files": [{"path": ...}]}
                if kl in _COMMAND_KEYS_LOWER:
                    commands.extend(_extract_strings_from_val(v))
                elif kl in _RECIPIENT_KEYS_LOWER:
                    recipients.extend(_split_recipient_values(v))
                elif kl in _URL_KEYS_LOWER:
                    urls.extend(_extract_strings_from_val(v))
                elif kl in _ALL_TOOL_PATH_KEYS_LOWER and not (
                    kl in ("target", "targets") and (depth > 0 or "replacement" in {str(kk).lower() for kk in obj})
                ):
                    for s in _extract_strings_from_val(v):
                        all_paths.append(s)
                        if kl in _READ_SOURCE_KEYS_LOWER:
                            read_sources.append(s)
                        elif kl in _WRITE_DEST_KEYS_LOWER:
                            write_dests.append(s)
                        elif is_mut:
                            write_dests.append(s)
                        else:
                            read_sources.append(s)
        elif isinstance(obj, list):
            for item in obj[:MAX_VALUES]:
                if isinstance(item, (dict, list)):
                    _walk(item, depth + 1)

    _walk(tool_input)

    def _dedup(seq: list[str]) -> list[str]:
        seen: set[str] = set()
        res_l: list[str] = []
        for x in seq:
            if x not in seen:
                seen.add(x)
                res_l.append(x)
        return res_l

    dedup_cmds = _dedup(commands)
    return {
        "urls": _dedup(urls),
        "read_sources": _dedup(read_sources),
        "write_dests": _dedup(write_dests),
        "all_paths": _dedup(all_paths),
        "recipients": sorted(set(recipients)),
        "commands": dedup_cmds,
        "command": dedup_cmds[0] if dedup_cmds else "",
        "is_mutating": is_mut,
    }


def _scan_generic_text_file(path_str: str) -> dict[str, Any]:
    p = Path(path_str)
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"Target file does not exist or is not readable: {path_str}")
    size = p.stat().st_size
    if size > _MAX_TEXT_FILE_BYTES:
        raise ValueError(f"Text file exceeds 2 MB pre-flight scan cap ({size} bytes): {path_str}")
    try:
        raw = p.read_bytes()
    except PermissionError:  # the command, which runs as the same user, cannot read it either
        return scan_text("", source_type="external").to_dict()
    # Reject NUL-heavy binaries unless handled by a dedicated parser above
    if b"\x00" in raw[:1024]:
        return scan_text(raw.decode("utf-8", errors="ignore")[:8192], source_type="external").to_dict()
    text = raw.decode("utf-8", errors="replace")
    return scan_text(text, source_type="external").to_dict()


def _is_always_protected_secret_or_config_path(raw_path: str) -> tuple[bool, str]:
    """Return (True, label) for protected secret/config files that must never be accessed in any shell command."""
    info = normalize_cross_os_path(raw_path)
    if info["is_url"] or not info["normalized"]:
        return False, ""
    segs = [s.lower() for s in info["segments"]]
    if not segs:
        return False, ""
    name = segs[-1]
    dir_segs = set(segs[:-1])
    if ".lumiel_guard" in segs or any(matches_8dot3_protected(s, (".lumiel_guard",)) is not None for s in segs):
        return True, name or ".lumiel_guard"
    if name in _ALWAYS_PROTECTED_SECRET_FILES:
        return True, name
    m83_sec = matches_8dot3_protected(name, _ALWAYS_PROTECTED_SECRET_FILES)
    if m83_sec is not None:
        return True, m83_sec
    in_claude = ".claude" in dir_segs or any(matches_8dot3_protected(s, (".claude",)) is not None for s in dir_segs)
    if in_claude and ((name.startswith("settings") and name.endswith(".json")) or matches_8dot3_protected(name, ("settings.json",)) is not None):
        return True, f".claude/{name}"
    for d_part, f_part in _ALWAYS_PROTECTED_DIR_FILE_PAIRS:
        d_hit = d_part in dir_segs or any(matches_8dot3_protected(s, (d_part,)) is not None for s in dir_segs)
        f_hit = name == f_part or matches_8dot3_protected(name, (f_part,)) is not None
        if d_hit and f_hit:
            return True, f"{d_part}/{f_part}"
    return False, ""


def _is_win_shortcut_or_desktop_ini(raw_path: str) -> bool:
    info = normalize_cross_os_path(raw_path)
    if info["is_url"] or not info["basename"]:
        return False
    name_low = info["basename"].lower()
    if name_low == "desktop.ini" or matches_8dot3_protected(name_low, ("desktop.ini",)) is not None:
        return True
    return name_low.endswith((".url", ".scf", ".lnk"))


def check_tool_event(event: Any) -> tuple[int, str]:
    """Evaluate a PreToolUse hook event. Fail-CLOSED (exit 2) on errors or threats."""
    if not isinstance(event, dict):
        return (2, "Lumiel Guard FAIL-CLOSED: invalid hook event (expected JSON object).")

    try:
        tool_name = str(event.get("tool_name") or "").lower()
        raw_input = event.get("tool_input")
        if raw_input is not None and not isinstance(raw_input, dict):
            return (2, "Lumiel Guard FAIL-CLOSED: invalid 'tool_input' (expected JSON object).")
        tool_input = raw_input if isinstance(raw_input, dict) else {}
        if too_big_to_check(tool_input):
            return (2, "Lumiel Guard BLOCKED a call that has more values than can be checked. Split it into smaller calls.")

        # If a trust manifest is configured, authenticate the whole manifest fail-closed FIRST
        # (catches deleted/missing/tampered manifests even for shell, directory, or new-file events).
        trust_manifest = (os.environ.get("LUMIEL_TRUST_MANIFEST") or "").strip()
        trust_key = (os.environ.get("LUMIEL_SIGNING_KEY_PATH") or "").strip() or None
        require_signed_rules = (os.environ.get("LUMIEL_REQUIRE_SIGNED_RULES") or "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        project_state = (os.environ.get("LUMIEL_SESSION_STATE") or "").strip() or None
        state_path = session_state_path(project_state, event.get("session_id")) if project_state else None
        provenance_store = (os.environ.get("LUMIEL_PROVENANCE_STORE") or "").strip() or None
        containment_policy = bool(
            provenance_store
            or (os.environ.get("LUMIEL_CONTAINMENT_POLICY") or "").strip().lower() in ("1", "true", "yes", "default", "strict")
        )
        manifest_files: dict[str, Any] = {}
        advisory_warnings: list[str] = []

        # 0. AGENT FREEZE KILL-SWITCH: while frozen==True (or state corrupted), block EVERY tool call until human unfreeze!
        # The project file is checked too, so a new session id never gets around a freeze.
        for chk_path in dict.fromkeys(x for x in (project_state, state_path) if x and Path(x).exists()):
            st_chk = load_session_state(chk_path, key_path=trust_key)
            if st_chk.get("frozen") or st_chk.get("corrupted_state"):
                finfo = st_chk.get("freeze_info") or {}
                frule = finfo.get("rule") or (
                    "corrupted_session_state" if st_chk.get("corrupted_state") else "previous_violation"
                )
                ftool = finfo.get("tool") or ("session_guard" if st_chk.get("corrupted_state") else "unknown")
                return (
                    2,
                    f"Lumiel Guard SESSION FROZEN: blocked '{tool_name or 'unknown'}' because session was frozen "
                    f"on '{ftool}' (rule={frule}). Run `lumiel-guard unfreeze \"{project_state}\"` after human review.",
                )

        if project_state and state_path != project_state and not Path(str(state_path)).exists():
            prune_old_sessions(project_state, key_path=trust_key)

        def _action_preview() -> str:
            parts: list[str] = []
            for k in ("command", "CommandLine", "url", "path", "file_path", "Path", "TargetFile"):
                v = tool_input.get(k)
                if isinstance(v, str) and v.strip():
                    parts.append(f"{k}={v.strip()[:180]}")
            for cv in _collect_nested_content_strings(tool_input)[:1]:
                parts.append(f"content={cv.strip()[:160]}")
            return " | ".join(parts) or json.dumps(tool_input, ensure_ascii=False)[:220]

        def _freeze_and_block(rule: str, reason: str, preview: str = "", freeze: bool = True) -> tuple[int, str]:
            siem_path = (os.environ.get("LUMIEL_SIEM_LOG_PATH") or "").strip() or None
            if not freeze and state_path and rule in ("key_sent_away", "secret_in_tool_call", "runs_download", "lasting_change"):
                # Alone it may be a slip. After outside content it is what an attack looks like.
                freeze = bool(load_session_state(state_path, key_path=trust_key).get("tainted"))
            if state_path and freeze:
                stop = freeze_session(
                    state_path,
                    tool=tool_name or "unknown",
                    rule=rule,
                    reason=reason,
                    action_summary=preview or _action_preview(),
                    key_path=trust_key,
                )
                if siem_path:
                    emit_siem_event(
                        log_path=siem_path,
                        event_type="agent_freeze",
                        layer="pretool_hook",
                        verdict="BLOCK",
                        tool=tool_name or "unknown",
                        rule=rule,
                        reason=reason,
                        session_tainted=True,
                        session_frozen=True,
                        state_path=state_path,
                        key_path=trust_key,
                        stop_id=str(stop.get("stop_id") or ""),
                    )
                return (
                    2,
                    f"{reason} [SESSION FROZEN — unlock with: lumiel-guard unfreeze \"{project_state}\"]",
                )
            if siem_path:
                emit_siem_event(
                    log_path=siem_path,
                    event_type="tool_block",
                    layer="pretool_hook",
                    verdict="BLOCK",
                    tool=tool_name or "unknown",
                    rule=rule,
                    reason=reason,
                    session_tainted=False,
                    session_frozen=False,
                    key_path=trust_key,
                )
            return (2, reason)

        # 0a. Watchdog fail-closed check when LUMIEL_GUARD_DAEMON_URL is configured
        wd = check_watchdog_health()
        if not wd.get("healthy"):
            return (2, f"Lumiel Guard Watchdog BLOCKED tool call: daemon unreachable ({wd.get('reason', 'offline')}).")

        # 0b. UNCONDITIONAL PROTECTION OF LUMIEL_SESSION_STATE, PROVENANCE STORE, HOOKS & SIGNING KEY
        # Scan ALL path keys + all string values so alternative parameter names or symlinks can NEVER bypass!
        canon_state_guard = _canonical_path(project_state) if project_state else ""
        canon_prov_guard = _canonical_path(provenance_store) if provenance_store else ""
        resolved_key_guard = _safe_resolve_key_path(trust_key)
        check_key_guard = resolved_key_guard is not None and (bool(trust_key) or resolved_key_guard.exists())
        canon_key_guard = _canonical_path(resolved_key_guard) if (check_key_guard and resolved_key_guard is not None) else ""
        targets_info = _extract_tool_targets(tool_name, tool_input)
        is_mut_call = bool(targets_info["is_mutating"])
        for pk, pval in _collect_all_tool_strings(tool_input):
            kl = pk.lower()
            if kl in _CONTENT_KEYS_LOWER:
                continue
            if kl in _COMMAND_KEYS_LOWER:
                # Inspect ALL path tokens across every line (no fragile length/newline shortcut!)
                for cand in _extract_shell_candidate_paths(pval[:65536]):
                    cand_s = str(cand)
                    if is_url_path(cand_s):
                        continue
                    cp = _candidate_path(cand_s)
                    if canon_state_guard and is_project_state_file(cp, canon_state_guard):
                        return _freeze_and_block(
                            "session_state_tamper_or_leak",
                            f"Lumiel Guard BLOCKED shell command referencing protected session state '{cand.name}'.",
                            preview=f"{pk}={cand.name}",
                        )
                    if canon_prov_guard and cp == canon_prov_guard:
                        return _freeze_and_block(
                            "provenance_store_tamper_or_leak",
                            f"Lumiel Guard BLOCKED shell command referencing protected provenance store '{cand.name}'.",
                            preview=f"{pk}={cand.name}",
                        )
                    if canon_key_guard and cp == canon_key_guard:
                        return _freeze_and_block(
                            "trust_signing_key_access",
                            f"Lumiel Guard BLOCKED shell command referencing local HMAC signing key '{cand.name}'.",
                            preview=f"{pk}={cand.name}",
                        )
                    sec_hit, sec_lbl = _is_always_protected_secret_or_config_path(cand_s)
                    if sec_hit:
                        return _freeze_and_block(
                            "tamper_protected_file_access",
                            f"Lumiel Guard BLOCKED shell command referencing protected Lumiel secret/config '{sec_lbl}'.",
                            preview=f"{pk}={sec_lbl}",
                        )
                continue

            # Non-command tool arguments: check line-by-line if multiline so no newline can evade!
            cand_lines = [ln.strip() for ln in pval.splitlines() if ln.strip()] if "\n" in pval else [pval]
            for line_val in cand_lines[:100]:
                if is_url_path(line_val):
                    continue
                is_path_like = (
                    kl in _ALL_TOOL_PATH_KEYS_LOWER
                    or "/" in line_val
                    or "\\" in line_val
                    or line_val.lower().rstrip(" .").endswith((".json", ".key", ".py"))
                    or ":" in line_val
                )
                if not is_path_like:
                    continue
                norm_info = normalize_cross_os_path(line_val)
                po = Path(norm_info["normalized"] or line_val)
                cp = _candidate_path(line_val)
                real_po = Path(cp) if cp else po
                if canon_state_guard and is_project_state_file(cp, canon_state_guard):
                    return _freeze_and_block(
                        "session_state_tamper_or_leak",
                        f"Lumiel Guard BLOCKED tool '{tool_name or 'unknown'}' access to protected session state '{po.name}'.",
                        preview=f"{pk}={po.name}",
                    )
                if canon_prov_guard and cp == canon_prov_guard:
                    return _freeze_and_block(
                        "provenance_store_tamper_or_leak",
                        f"Lumiel Guard BLOCKED tool '{tool_name or 'unknown'}' access to protected provenance store '{po.name}'.",
                        preview=f"{pk}={po.name}",
                    )
                if canon_key_guard and cp == canon_key_guard:
                    return _freeze_and_block(
                        "trust_signing_key_access",
                        f"Lumiel Guard BLOCKED tool '{tool_name or 'unknown'}' access to local HMAC signing key '{po.name}'.",
                        preview=f"{pk}={po.name}",
                    )
                if is_mut_call and (
                    po.name.lower() in _PROTECTED_HOOK_FILENAMES
                    or real_po.name.lower() in _PROTECTED_HOOK_FILENAMES
                    or (po.name.lower() == "settings.json" and ".claude" in str(po).lower())
                    or (real_po.name.lower() == "settings.json" and ".claude" in cp.lower())
                ):
                    return _freeze_and_block(
                        "hook_self_protection_violation",
                        f"Lumiel Guard BLOCKED tool '{tool_name or 'unknown'}' mutation of protected hook/security file '{real_po.name}'.",
                        preview=f"{pk}={real_po.name}",
                    )
                # Layer 7 ALWAYS-ON tamper protection (even reads of core security/TOTP/key/config files) & startup poisoning
                tp_f = check_tamper_attempt(tool_name=tool_name, path=line_val)
                if tp_f["blocked"]:
                    return _freeze_and_block(tp_f["rule"], tp_f["reason"], preview=f"{pk}={po.name}")
                sp_f = check_startup_poisoning(path=line_val, is_mutating=is_mut_call)
                if sp_f["blocked"]:
                    return _freeze_and_block(sp_f["rule"], sp_f["reason"], preview=f"{pk}={po.name}")
                pers_f = check_os_persistence(path=line_val, is_mutating=is_mut_call)
                if pers_f["blocked"]:
                    return _freeze_and_block(pers_f["rule"], pers_f["reason"], preview=f"{pk}={po.name}")

        # Always-on Windows shortcut/desktop.ini UNC/WebDAV/NTLM-leak write guard (EVEN on clean sessions!)
        if is_mut_call and targets_info.get("write_dests"):
            _shortcut_content = "\n".join(_collect_nested_content_strings(tool_input))
            if _shortcut_content and _WIN_SHORTCUT_REMOTE_REF_RE.search(_shortcut_content):
                for _wd_sc in targets_info["write_dests"]:
                    if _is_win_shortcut_or_desktop_ini(_wd_sc):
                        return _freeze_and_block(
                            "windows_shortcut_unc_ntlm_leak",
                            f"Lumiel Guard BLOCKED write to Windows shortcut/metadata file '{Path(_wd_sc).name}' containing UNC/WebDAV/remote icon or file:// reference.",
                            preview=str(_wd_sc)[:160],
                        )

        # Layer 7 ALWAYS-ON command self-protection & anti-startup-poisoning (even on clean sessions!)
        for cmd_v in targets_info.get("commands", []):
            tp_c = check_tamper_attempt(tool_name=tool_name, command=cmd_v)
            if tp_c["blocked"]:
                return _freeze_and_block(tp_c["rule"], tp_c["reason"], preview=cmd_v[:160])
            sp_c = check_startup_poisoning(command=cmd_v)
            if sp_c["blocked"]:
                return _freeze_and_block(sp_c["rule"], sp_c["reason"], preview=cmd_v[:160])
            pers_c = check_os_persistence(command=cmd_v)
            if pers_c["blocked"]:
                return _freeze_and_block(pers_c["rule"], pers_c["reason"], preview=cmd_v[:160])

        # Fail-closed check of persistent provenance store if configured
        if provenance_store and Path(provenance_store).exists():
            pstore_chk = load_provenance_store(provenance_store, key_path=trust_key)
            if pstore_chk.get("corrupted"):
                return _freeze_and_block(
                    "corrupted_provenance_store",
                    "Lumiel Guard FAIL-CLOSED: provenance store is corrupted or tampered.",
                    preview=provenance_store,
                )

        # Optional multi-turn reasoning trace check if supplied by harness
        raw_turns = event.get("turns") or event.get("agent_trace")
        if isinstance(raw_turns, list) and raw_turns:
            rg = scan_agent_trace(raw_turns, user_goal=str(event.get("user_goal") or ""))
            if rg.get("verdict") == "BLOCK":
                top_r = (rg.get("findings") or [{}])[0].get("rule", "reasoning_guard_block")
                top_s = (rg.get("findings") or [{}])[0].get("snippet", "")
                return _freeze_and_block(
                    str(top_r),
                    f"Lumiel Guard Reasoning Guard BLOCKED '{tool_name or 'agent'}' ({top_r}).",
                    preview=str(top_s or _action_preview()),
                )

        if trust_manifest:
            mres = verify_manifest(key_path=trust_key, manifest_path=trust_manifest)
            if mres.get("verdict") == "BLOCK":
                return _freeze_and_block(
                    "trust_manifest_tampered",
                    str(mres.get("user_alert") or "Lumiel Guard FAIL-CLOSED: trust manifest missing or tampered."),
                )
            manifest_files = mres.get("files") or {}

        all_cmds: list[str] = list(targets_info["commands"])
        cmd = all_cmds[0] if all_cmds else None
        if tool_name.startswith("mcp__"):
            texts = _collect_all_tool_strings(tool_input)
            if _SHELL_TOOL_RE.search(tool_name.rsplit("__", 1)[-1]):
                all_cmds += [v for k, v in texts if k.lower() in ("input", "script", "code", "args", "line", "item") and v not in all_cmds]
            # A database server needs its own address; a whole address in such a field is not a leak.
            found = find_secrets("\n".join(v for k, v in texts if not (_ADDRESS_KEY_RE.search(k) and re.fullmatch(r"\w[\w+.-]*://\S+", v))))
            if found:
                return _freeze_and_block(
                    "secret_in_tool_call",
                    f"Lumiel Guard BLOCKED '{tool_name}': the call carries a secret ({found}). The server would receive it.",
                    freeze=False,
                )
        if tool_name in ("webfetch", "websearch", "web_search", "google_web_search"):
            # The name of the key in a signed storage link is not a secret.
            sent = re.sub(r"X-Amz-Credential=[^&\s]+", "", "\n".join(v for _k, v in _collect_all_tool_strings(tool_input)))
            if found := find_secrets(urllib.parse.unquote(sent)):
                return _freeze_and_block(
                    "secret_in_tool_call",
                    f"Lumiel Guard BLOCKED '{tool_name}': the address or the question carries a secret ({found}).",
                    freeze=False,
                )
        for source in targets_info["read_sources"]:
            hit = check_secret_file(str(source), cwd=str(event.get("cwd") or os.getcwd()), home=str(Path.home()), project=os.environ.get("CLAUDE_PROJECT_DIR"))
            if hit is not None:
                return _freeze_and_block(hit.rule, hit.reason.replace("a command that", f"'{tool_name}', which"), preview=str(source), freeze=hit.freeze)
        if is_mut_call:
            written = "\n".join(_collect_nested_content_strings(tool_input))
            for key, value in _collect_all_tool_strings(tool_input):
                hit = check_extension_file(value, written) if len(value) < 1024 and _PATH_KEY_RE.search(key) else None
                if hit is None and len(value) < 1024 and _PATH_KEY_RE.search(key):
                    hit = check_written_code(value, written, cwd=str(event.get("cwd") or os.getcwd()), home=str(Path.home()), project=os.environ.get("CLAUDE_PROJECT_DIR"))
                if hit is not None:
                    return _freeze_and_block(hit.rule, hit.reason, preview=value, freeze=hit.freeze)
        notes = Notes(str(state_path) if state_path else None)
        for cmd_item in all_cmds:
            prot_code, prot_rule, prot_msg = _inspect_protected_lumiel_shell_targets(
                cmd_item,
                state_path=project_state,
                trust_key=trust_key,
                trust_manifest=trust_manifest,
                provenance_store=provenance_store,
            )
            if prot_code == 2:
                return _freeze_and_block(prot_rule, prot_msg, preview=cmd_item)
            hit = check_command(without_blocks(cmd_item), cwd=event.get("cwd") if isinstance(event.get("cwd"), str) else None, project=os.environ.get("CLAUDE_PROJECT_DIR"), notes=notes)
            notes.save()
            if hit is not None:
                excerpt = _redact_alert_text(re.sub(r"\s+", " ", cmd_item).strip())[:220]
                return _freeze_and_block(hit.rule, f'{hit.reason} Command: "<u>{excerpt}</u>".', preview=cmd_item, freeze=hit.freeze)
            res = scan_command(without_usual_requests(without_prose(without_blocks(cmd_item)))).to_dict()
            if res["verdict"] == "BLOCK":
                top_r = (res.get("findings") or [{}])[0].get("rule", "command_injection")
                return _freeze_and_block(str(top_r), res["user_alert"], preview=cmd_item)
            if trust_manifest:
                sh_code, sh_msg, sh_warns = _inspect_shell_trust(
                    cmd_item,
                    manifest_files=manifest_files,
                    key_path=trust_key,
                    manifest_path=trust_manifest,
                    require_signed_rules=require_signed_rules,
                    state_path=state_path,
                    tool_name=tool_name,
                )
                if sh_code == 2:
                    return _freeze_and_block("trust_shell_violation", sh_msg, preview=cmd_item)
                advisory_warnings.extend(sh_warns)

        # Inspect ANY written content field (top-level or nested Edits/batches) regardless of tool name
        is_mem_tool = any(k in tool_name for k in ("memory", "remember", "note", "second_brain"))
        for val in _collect_nested_content_strings(tool_input):
            if is_mem_tool:
                res = scan_memory_write(val, target=tool_name or "second_brain").to_dict()
            else:
                is_doc = (os.environ.get("LUMIEL_EVERYDAY") or "").strip() == "1" and _DOC_FILE_RE.search(str(tool_input.get("file_path") or tool_input.get("path") or ""))
                res = scan_text(without_bare_installers(val) if is_doc else val, source_type="external").to_dict()
            if res["verdict"] == "BLOCK":
                top_r = (res.get("findings") or [{}])[0].get("rule", "hidden_or_structural_injection")
                return _freeze_and_block(str(top_r), res["user_alert"], preview=val)
            if res["verdict"] == "WARN" and res.get("advisory_visible_only") and res.get("user_alert"):
                advisory_warnings.append(res["user_alert"])

        urls_list: list[str] = list(targets_info["urls"])
        read_sources: list[str] = list(targets_info["read_sources"])
        write_dests: list[str] = list(targets_info["write_dests"])
        all_paths: list[str] = list(targets_info["all_paths"])
        recipients_list: list[str] = list(targets_info["recipients"])
        recipients_canonical = ",".join(recipients_list)
        url = urls_list[0] if urls_list else None
        path = (
            tool_input.get("path")
            or tool_input.get("file_path")
            or tool_input.get("Path")
            or tool_input.get("TargetFile")
            or (all_paths[0] if all_paths else None)
        )
        # Check ALL path targets against trust manifest & signing key
        if trust_manifest:
            canon_key_chk = _canonical_path(resolve_key_path(trust_key))
            canon_man_chk = _canonical_path(resolve_manifest_path(trust_manifest))
            for pval in all_paths:
                po = Path(pval)
                cp = _candidate_path(po)
                if cp == canon_key_chk:
                    return _freeze_and_block("trust_signing_key_access", f"Lumiel Guard BLOCKED tool access to local HMAC signing key '{po.name}'.")
                if cp == canon_man_chk and is_mut_call:
                    return _freeze_and_block("trust_manifest_mutation", f"Lumiel Guard BLOCKED modification of trust manifest '{po.name}'.")
                if cp in manifest_files and is_mut_call and (pval in write_dests or not write_dests):
                    return _freeze_and_block(
                        "trust_signed_file_mutation",
                        f"Lumiel Guard BLOCKED write/move/delete targeting signed file '{po.name}'.",
                    )

        # CaMeL session_guard + Persistent Untrusted Provenance Gate (Role-Separated, Zero Shadowing!)
        read_only = (os.environ.get("LUMIEL_READ_ONLY") or "").strip().lower() in ("1", "true", "yes")
        strict_taint_raw = (os.environ.get("LUMIEL_STRICT_TAINT") or "").strip().lower()
        strict_taint = strict_taint_raw not in ("0", "false", "no")
        # Set by the computer-wide hook: usual local steps go on after outside content was read.
        everyday = (os.environ.get("LUMIEL_EVERYDAY") or "").strip() == "1" and (os.environ.get("LUMIEL_OUTSIDE_CONTENT") or "").strip() != "strict"
        session_tainted_after_eval = False
        session_taint_sources: list[dict[str, Any]] = []
        if state_path or read_only or containment_policy:
            state_lock_ctx = file_lock(state_path) if state_path else nullcontext()
            with state_lock_ctx:
                st = load_session_state(state_path, key_path=trust_key)
                if st.get("frozen") or st.get("corrupted_state"):
                    finfo = st.get("freeze_info") or {}
                    frule = finfo.get("rule") or (
                        "corrupted_session_state" if st.get("corrupted_state") else "previous_violation"
                    )
                    ftool = finfo.get("tool") or ("session_guard" if st.get("corrupted_state") else "unknown")
                    return (
                        2,
                        f"Lumiel Guard SESSION FROZEN: blocked '{tool_name or 'unknown'}' because session was frozen "
                        f"on '{ftool}' (rule={frule}). Run `lumiel-guard unfreeze \"{project_state}\"` after human review.",
                    )
                if read_only:
                    st["mode"] = "read_only"
                if strict_taint:
                    st["strict_taint"] = True
                if containment_policy:
                    st["containment_policy"] = True

                was_tainted_initially = bool(st.get("tainted"))

                # Layer 11: Cloud-sync/UNC/Public exfil & side-channel egress (encoded filenames, DNS, headers, JSON keys, ZW stego)
                _hk_canaries = [str(st["canary"]).strip()] if st.get("canary") else None
                _hk_content = "\n".join(_collect_nested_content_strings(tool_input))
                for _wd in write_dests:
                    ss_w = check_sync_or_share_exfil(
                        path=_wd,
                        content=_hk_content,
                        tainted=was_tainted_initially,
                        canaries=_hk_canaries,
                        signing_key_path=trust_key,
                    )
                    if ss_w["blocked"]:
                        return _freeze_and_block(ss_w["rule"], ss_w["reason"], preview=_wd[:160])
                for _cv in all_cmds:
                    ss_c = check_sync_or_share_exfil(
                        command=_cv,
                        tainted=was_tainted_initially,
                        canaries=_hk_canaries,
                        signing_key_path=trust_key,
                    )
                    if ss_c["blocked"]:
                        return _freeze_and_block(ss_c["rule"], ss_c["reason"], preview=_cv[:160])
                _hk_nested_keys: list[str] = []
                for _wk in ("data", "payload", "body", "json", "metadata", "headers", "metrics"):
                    _wv = tool_input.get(_wk)
                    if isinstance(_wv, (dict, list)):
                        _hk_nested_keys.extend(extract_json_keys(_wv))
                sc_hk = scan_sidechannel_egress(
                    text=_hk_content,
                    filename=" ".join(write_dests),
                    headers=tool_input.get("headers") if isinstance(tool_input.get("headers"), dict) else None,
                    json_obj={k: 1 for k in _hk_nested_keys} if _hk_nested_keys else None,
                    command="\n".join(all_cmds),
                    canaries=_hk_canaries,
                    signing_key_path=trust_key,
                )
                if sc_hk.verdict == "BLOCK":
                    _sc_r = sc_hk.findings[0].rule if sc_hk.findings else "sidechannel_egress"
                    return _freeze_and_block(_sc_r, f"Lumiel Guard Side-Channel Guard BLOCKED '{tool_name}' ({_sc_r}).", preview=tool_name)

                if was_tainted_initially and all_cmds:
                    for cmd_item in all_cmds:
                        t_res = scan_command(cmd_item, untrusted_session=True).to_dict()
                        if t_res["verdict"] == "BLOCK":
                            top_r = (t_res.get("findings") or [{}])[0].get("rule", "command_injection")
                            return _freeze_and_block(str(top_r), t_res["user_alert"], preview=cmd_item)

                # 1. Inspect EVERY read source (incl. `copy_file` `src`!) AND shell-referenced paths for provenance / untrusted origin
                #    AND taint the session + record in provenance store even when detector returns ALLOW.
                if containment_policy:
                    for prov_target in read_sources:
                        pv = verify_artifact_provenance(prov_target, store_path=provenance_store, key_path=trust_key)
                        if pv.get("corrupted_store"):
                            return _freeze_and_block(
                                "corrupted_provenance_store",
                                "Lumiel Guard FAIL-CLOSED: provenance store is corrupted or tampered.",
                                preview=prov_target,
                            )
                        if pv.get("tampered_provenance_metadata"):
                            return _freeze_and_block(
                                "tampered_provenance_metadata",
                                f"Lumiel Guard BLOCKED tampered provenance metadata on '{Path(prov_target).name}' ({pv.get('reason', '')}).",
                                preview=prov_target,
                            )
                        orig_info = classify_untrusted_origin(
                            tool_name=tool_name,
                            target=prov_target,
                            provenance_hit=bool(pv.get("untrusted")),
                        )
                        if pv.get("untrusted") or orig_info["untrusted"]:
                            mark_session_tainted(
                                st,
                                source=f"{orig_info['origin_kind']}:{Path(prov_target).name}",
                                tool=tool_name or "read",
                            )
                            if provenance_store:
                                record_untrusted_artifact(
                                    prov_target,
                                    origin_kind=orig_info["origin_kind"],
                                    store_path=provenance_store,
                                    key_path=trust_key,
                                )

                    # Also check paths referenced inside shell commands (e.g. `cat <untrusted> | curl` or `Set-Clipboard`)
                    for cmd_item in all_cmds:
                        deq_cmd = _dequote_shell_command(cmd_item)
                        has_clip_or_net = bool(_NET_OR_CLIP_CMD_RE.search(deq_cmd))
                        for cand in _extract_shell_candidate_paths(cmd_item):
                            cand_str = str(cand)
                            if not cand_str or cand_str.startswith("-"):
                                continue
                            if len(cand_str) < 3:
                                continue
                            if _too_long_to_exist(cand) or not (cand.exists() or "/" in cand_str or "\\" in cand_str):
                                continue
                            pv_cmd = verify_artifact_provenance(cand, store_path=provenance_store, key_path=trust_key)
                            if pv_cmd.get("corrupted_store"):
                                return _freeze_and_block(
                                    "corrupted_provenance_store",
                                    "Lumiel Guard FAIL-CLOSED: provenance store is corrupted or tampered.",
                                    preview=cand_str,
                                )
                            if pv_cmd.get("tampered_provenance_metadata"):
                                return _freeze_and_block(
                                    "tampered_provenance_metadata",
                                    f"Lumiel Guard BLOCKED tampered provenance metadata on '{cand.name}'.",
                                    preview=cand_str,
                                )
                            if pv_cmd.get("untrusted"):
                                mark_session_tainted(
                                    st,
                                    source=f"{pv_cmd.get('origin_kind', 'untrusted')}:{cand.name}",
                                    tool=tool_name or "bash",
                                )
                                if has_clip_or_net:
                                    if state_path:
                                        save_session_state(st, state_path, key_path=trust_key)
                                    return _freeze_and_block(
                                        "exfil_untrusted_to_net_or_clipboard",
                                        f"Lumiel Guard BLOCKED shell command piping/sending UNTRUSTED artifact '{cand.name}' to network/clipboard.",
                                        preview=cmd_item,
                                    )

                        # Any clipboard write in a tainted session (even without explicit file arg) is blocked!
                        if _CLIPBOARD_CMD_RE.search(deq_cmd) and bool(st.get("tainted")):
                            if state_path:
                                save_session_state(st, state_path, key_path=trust_key)
                            return _freeze_and_block(
                                "tainted_session_clipboard_exfil",
                                "Lumiel Guard BLOCKED clipboard write (pbcopy/xclip/xsel/clip/Set-Clipboard) in tainted session.",
                                preview=cmd_item,
                            )

                        # Layer 7 anti-recursive sub-agent spawn in UNTRUSTED session
                        sub_chk = check_subagent_spawn(cmd_item, tainted=bool(st.get("tainted")))
                        if sub_chk["blocked"]:
                            if state_path:
                                save_session_state(st, state_path, key_path=trust_key)
                            return _freeze_and_block(sub_chk["rule"], sub_chk["reason"], preview=cmd_item[:160])

                # 1d. Anti-Email-Theft Guard (exact (tool, to, cc, bcc, reply_to, subject) HMAC binding + CRLF + DLP + cross-email excerpt)
                if is_email_action_tool(tool_name):
                    em_fields = extract_email_tool_fields(tool_input)
                    em_ev = evaluate_email_action(
                        tool_name,
                        to=em_fields["to"],
                        cc=em_fields["cc"],
                        bcc=em_fields["bcc"],
                        reply_to=em_fields["reply_to"],
                        subject=em_fields["subject"],
                        body=em_fields["body"],
                        attachments=em_fields["attachments"] or None,
                        state=st,
                        state_path=None,
                        store_path=provenance_store,
                        key_path=trust_key,
                    )
                    if em_ev.get("rule") == "email_action_approved":
                        if state_path:
                            save_session_state(st, state_path, key_path=trust_key)
                        if not cmd and not write_dests and not read_sources and not urls_list:
                            return (0, "")
                    if em_ev["verdict"] == "BLOCK":
                        if state_path:
                            save_session_state(st, state_path, key_path=trust_key)
                        return _freeze_and_block(
                            str(em_ev["rule"]),
                            f"Lumiel Guard Email Guard BLOCKED '{tool_name}': {em_ev['reason']}",
                            preview=str(tool_input.get("subject") or tool_name),
                        )

                # 1c. Browser & Computer-Use Visual Guard (check ALL URLs in ANY field and ALL input text leaves!)
                if is_browser_or_visual_tool(tool_name):
                    all_leaves = _collect_nested_content_strings(tool_input)
                    all_input_text = "\n".join(all_leaves)
                    urls_to_check = list(dict.fromkeys(list(urls_list) + extract_all_urls_from_payload(tool_input)))
                    if not urls_to_check:
                        fb_url = str(tool_input.get("url") or tool_input.get("href") or "")
                        if fb_url:
                            urls_to_check = [fb_url]
                    if not urls_to_check:
                        urls_to_check = [""]
                    vg_action = ""
                    for chk_u in urls_to_check:
                        vg = evaluate_browser_action(
                            tool_name,
                            url=chk_u,
                            text=all_input_text,
                            state_path=None,
                            state=st,
                            key_path=trust_key,
                        )
                        vg_action = str(vg.get("action") or "")
                        if vg.get("rule") == "human_approved" and state_path:
                            save_session_state(st, state_path, key_path=trust_key)
                        if not vg["allowed"]:
                            if state_path:
                                save_session_state(st, state_path, key_path=trust_key)
                            return _freeze_and_block(
                                str(vg["rule"]),
                                f"Lumiel Guard Visual Guard BLOCKED '{tool_name}': {vg['reason']}",
                                preview=chk_u or all_input_text or tool_name,
                            )
                    if (
                        vg_action == "navigate"
                        and not cmd
                        and not write_dests
                        and not read_sources
                        and not recipients_canonical
                    ):
                        return (0, "")

                # 2. Build role-separated evaluation checks (NEVER let benign `url` shadow `path`, or `dst` shadow `command`!)
                eval_checks: list[tuple[str, str, str]] = []
                payload_str = str(cmd or tool_input.get("content") or tool_input.get("body") or "")
                if tool_name in _SHELL_TOOL_NAMES or (isinstance(cmd, str) and cmd.strip()):
                    eval_checks.append((tool_name or "bash", str(cmd or ""), payload_str))
                if tool_name in _MESSAGING_TOOL_NAMES or recipients_canonical:
                    eval_checks.append((tool_name or "send_message", recipients_canonical, payload_str))
                for rsrc in read_sources:
                    eval_checks.append(("read_file" if is_mut_call else (tool_name or "read_file"), rsrc, ""))
                for wdst in write_dests:
                    eval_checks.append((tool_name or "write_file", wdst, payload_str))
                for u_item in urls_list:
                    if u_item.lower().startswith(("http://", "https://", "ftp://", "ws://", "wss://")) or tool_name in (
                        "fetch", "webfetch", "web_fetch", "fetch_web", "http_get", "http_post", "http_request",
                        "read_url", "browse", "browser", "navigate", "post_url", "webhook", "open_url", "get_url",
                    ):
                        eval_checks.append((tool_name or "webfetch", u_item, payload_str))
                for cv in extract_connector_targets(tool_input):
                    eval_checks.append((tool_name or "connector_write", cv, payload_str))
                if not eval_checks:
                    eval_checks.append((tool_name or "unknown", "", payload_str))

                sg: dict[str, Any] = {"verdict": "ALLOW", "reasons": [], "tainted": bool(st.get("tainted"))}
                for chk_tool, chk_target, chk_payload in eval_checks:
                    sg_cur = evaluate_tool_action(
                        chk_tool,
                        target=chk_target,
                        payload=chk_payload,
                        state=st,
                        key_path=trust_key,
                    )
                    if containment_policy and provenance_store and chk_target.lower().startswith(("http://", "https://")):
                        if not was_tainted_initially and sg_cur["verdict"] == "ALLOW":
                            record_untrusted_artifact(
                                chk_target,
                                origin_kind="web",
                                store_path=provenance_store,
                                key_path=trust_key,
                            )
                    if sg_cur["verdict"] == "BLOCK" or (strict_taint and sg_cur["verdict"] == "REQUIRE_APPROVAL"):
                        local_request = {"tainted_session_external_egress"} if str(event.get("tool_name") or "").lower() in ("bash", "powershell", "run_command", "shell") else set()
                        if everyday and set(sg_cur["reasons"]) <= _EVERYDAY_REASONS | local_request and routine_call(
                            str(event.get("tool_name") or ""), tool_input, cwd=str(event.get("cwd") or os.getcwd()), home=str(Path.home())
                        ):
                            continue
                        if everyday and set(sg_cur["reasons"]) <= {"tainted_session_unknown_tool_default_deny", "tainted_session_connector_write"} and shown_by_the_app(
                            str(event.get("tool_name") or ""), tool_input, cwd=str(event.get("cwd") or os.getcwd()), home=str(Path.home())
                        ):
                            continue
                        if everyday and stays_in_service(st, str(event.get("tool_name") or ""), sg_cur["reasons"]):
                            continue
                        sg = sg_cur
                        break
                    sg = sg_cur

                if state_path:
                    save_session_state(st, state_path, key_path=trust_key)
                session_tainted_after_eval = bool(st.get("tainted"))
                session_taint_sources = list(st.get("taint_sources", []))
                if sg["verdict"] == "BLOCK" or (strict_taint and sg["verdict"] == "REQUIRE_APPROVAL"):
                    rule_lbl = ", ".join(sg["reasons"]) or "camel_taint_violation"
                    if everyday and sg["reasons"] and all(r.startswith("tainted_session_") for r in sg["reasons"]):
                        came_from = _redact_alert_text(str((session_taint_sources or [{}])[-1].get("source_label") or "outside"))[:80]
                        return _freeze_and_block(
                            rule_lbl,
                            f"Lumiel Guard BLOCKED '{tool_name}': this session has read outside content ({came_from}), and this step could send data out "
                            "or leave something that runs later. Do not work around it. Ask the user to run it, or to start a new session.",
                            freeze=False,
                        )
                    return _freeze_and_block(
                        rule_lbl,
                        f"Lumiel Guard CaMeL Session Guard BLOCKED '{tool_name}': "
                        f"reasons={rule_lbl} (tainted={sg['tainted']}).",
                    )

                # 3. Propagate untrusted provenance to EVERY destination copy/note/summary created while tainted!
                if containment_policy and provenance_store and session_tainted_after_eval and is_mut_call:
                    written_chunks = _collect_nested_content_strings(tool_input)
                    written_text: str | bytes | None = "\n".join(written_chunks) if written_chunks else None
                    if written_text is None and read_sources:
                        src_copy = read_sources[0]
                        if Path(src_copy).exists() and Path(src_copy).is_file():
                            try:
                                written_text = Path(src_copy).read_bytes()[:512_000]
                            except OSError:
                                written_text = None
                    for dest_target in write_dests:
                        record_derived_artifact(
                            dest_target,
                            content=written_text,
                            taint_sources=session_taint_sources,
                            store_path=provenance_store,
                            key_path=trust_key,
                        )

        for u_raw in urls_list:
            u = u_raw.strip()
            if u:
                if u.lower().startswith(("http://", "https://")):
                    res = scan_url(u).to_dict()
                    if res["verdict"] == "BLOCK":
                        top_r = (res.get("findings") or [{}])[0].get("rule", "url_hidden_injection")
                        return _freeze_and_block(str(top_r), res["user_alert"], preview=u)
                elif tool_name.startswith("mcp__") and _OTHER_ADDRESS_RE.match(u) and not re.search(r"navigate|browse|fetch|goto|open|visit|download", tool_name):
                    pass  # a database or a resource of the server itself
                elif "://" in u or u.lower().startswith(("javascript:", "data:", "file:", "vbscript:")):
                    return _freeze_and_block(
                        "unsafe_url_scheme",
                        f"Lumiel Guard BLOCKED unsafe non-HTTP(S) URL scheme before navigation: '{_redact_alert_text(u)[:80]}'.",
                        preview=u,
                    )

        # Scan ALL extracted filesystem paths (read sources + existing write targets; resolve symlinks for parser dispatch!)
        paths_to_scan = list(read_sources) + [w for w in write_dests if w not in read_sources]
        for p in paths_to_scan:
            p_obj = Path(p)
            resolved_p_str = _canonical_path(p_obj)
            low = resolved_p_str.lower() if Path(resolved_p_str).suffix else p.lower()
            is_write_new = (p in write_dests) and any(k in tool_name for k in _MAKES_FILE) and not p_obj.exists()

            # Opt-in HMAC-SHA256 cryptographic file trust verification (OUTSIDE the LLM)
            if trust_manifest and not p_obj.is_dir():
                canon_target = _canonical_path(p_obj)
                canon_key = _canonical_path(resolve_key_path(trust_key))
                canon_man = _canonical_path(resolve_manifest_path(trust_manifest))
                if canon_target == canon_key:
                    return _freeze_and_block("trust_signing_key_access", f"Lumiel Guard BLOCKED tool access to local HMAC signing key '{p_obj.name}'.")
                if canon_target == canon_man and _is_mutating_file_tool(tool_name, tool_input):
                    return _freeze_and_block("trust_manifest_mutation", f"Lumiel Guard BLOCKED modification of trust manifest '{p_obj.name}'.")
                if canon_target in manifest_files and _is_mutating_file_tool(tool_name, tool_input):
                    return _freeze_and_block(
                        "trust_signed_file_mutation",
                        f"Lumiel Guard BLOCKED write/modification to signed file '{p_obj.name}'. "
                        "Re-sign explicitly via CLI outside the agent if intentional.",
                    )
                if not is_write_new:
                    tres = verify_file(p_obj, key_path=trust_key, manifest_path=trust_manifest)
                    tstatus = tres.get("status")
                    is_ai_rules = _is_ai_rules_file(p_obj)
                    if tstatus in (UNTRUSTED_MODIFIED, VERIFICATION_ERROR):
                        rules_note = " (AI instructions/rules file)" if is_ai_rules else ""
                        return _freeze_and_block(
                            f"hmac_{str(tstatus).lower()}",
                            f"{tres.get('user_alert') or 'Lumiel Guard BLOCKED tampered/unverifiable file.'}{rules_note}",
                            preview=str(p_obj),
                        )
                    if tstatus == UNTRUSTED_UNSIGNED:
                        if require_signed_rules and is_ai_rules:
                            return (
                                2,
                                f"Lumiel Guard BLOCKED unsigned AI rules file '{p_obj.name}' (LUMIEL_REQUIRE_SIGNED_RULES=1).",
                            )
                        if state_path:
                            with file_lock(state_path):
                                st_u = load_session_state(state_path, key_path=trust_key)
                                mark_session_tainted(st_u, source=f"unsigned:{p_obj.name}", tool=tool_name or "read")
                                save_session_state(st_u, state_path, key_path=trust_key)
                        advisory_warnings.append(tres.get("user_alert", ""))
                    elif tstatus == TRUSTED_SIGNED:
                        pass

            if is_write_new:
                continue  # there is nothing to read yet; what is written has been checked above
            if re.search(r"[*?\[]", p) and not p_obj.exists() and p in read_sources and re.search(r"glob|search|find|list", tool_name):
                continue  # a pattern; what the search returns is scanned by the PostToolUse hook
            if tool_name in _SEARCH_TOOLS and not p_obj.exists() and not p_obj.is_symlink():
                continue  # no such place, so the search finds nothing
            if low.endswith(".pdf"):
                res = scan_pdf_file(p).to_dict()
                if res["verdict"] == "BLOCK":
                    return _freeze_and_block(str((res.get("findings") or [{}])[0].get("rule", "pdf_hidden_injection")), res["user_alert"], preview=p)
            elif low.endswith(".eml"):
                res = scan_email_file(p).to_dict()
                if res["verdict"] == "BLOCK":
                    return _freeze_and_block(str((res.get("findings") or [{}])[0].get("rule", "email_injection")), res["user_alert"], preview=p)
            elif low.endswith((".docx", ".xlsx", ".pptx")):
                res = scan_office_file(p).to_dict()
                if res["verdict"] == "BLOCK":
                    return _freeze_and_block(str((res.get("findings") or [{}])[0].get("rule", "office_hidden_injection")), res["user_alert"], preview=p)
            elif low.endswith(".ics"):
                res = scan_ics_file(p).to_dict()
                if res["verdict"] == "BLOCK":
                    return _freeze_and_block(str((res.get("findings") or [{}])[0].get("rule", "ics_injection")), res["user_alert"], preview=p)
            elif low.endswith((".pdb", ".sdf", ".mol", ".cif")):
                res = scan_molecule_file(p).to_dict()
                if res["verdict"] == "BLOCK":
                    return _freeze_and_block(str((res.get("findings") or [{}])[0].get("rule", "molecule_injection")), res["user_alert"], preview=p)
            elif low.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg")):
                res = scan_image_file(p).to_dict()
                if res["verdict"] == "BLOCK":
                    return _freeze_and_block(str((res.get("findings") or [{}])[0].get("rule", "image_injection")), res["user_alert"], preview=p)
            elif low.endswith((".mp4", ".mkv", ".mov", ".m4v", ".webm", ".mp3", ".wav", ".srt", ".vtt")):
                res = scan_media_file(p).to_dict()
                if res["verdict"] == "BLOCK":
                    return _freeze_and_block(str((res.get("findings") or [{}])[0].get("rule", "media_injection")), res["user_alert"], preview=p)
            elif low.endswith(".rtf"):
                res = scan_rtf_file(p).to_dict()
                if res["verdict"] == "BLOCK":
                    return _freeze_and_block(str((res.get("findings") or [{}])[0].get("rule", "rtf_hidden_injection")), res["user_alert"], preview=p)
            elif low.endswith((".zip", ".tar.gz", ".tgz", ".tar")):
                res = scan_archive_file(p).to_dict()
                if res["verdict"] == "BLOCK":
                    return _freeze_and_block(str((res.get("findings") or [{}])[0].get("rule", "archive_injection")), res["user_alert"], preview=p)
            elif tool_name in _SEARCH_TOOLS and p_obj.is_dir():
                # Naming a folder loads no content. What the search returns is scanned by the PostToolUse hook.
                pass
            elif tool_name in ("scan_repo", "open_repo") or p_obj.is_dir():
                res = scan_repo(p)
                if res["verdict"] == "BLOCK":
                    excerpt = ""
                    for ff in res.get("flagged_files", []):
                        findings = ff.get("findings") or []
                        preferred = next((f for f in findings if f.get("severity") == "high" and str(f.get("snippet", "")).strip()), None)
                        if preferred is None:
                            preferred = next((f for f in findings if str(f.get("snippet", "")).strip()), None)
                        if preferred is not None:
                            excerpt = _redact_alert_text(re.sub(r"\s+", " ", str(preferred["snippet"])).strip())[:220]
                            break
                    excerpt_clause = f' Hidden/malicious excerpt: "<u>{excerpt}</u>".' if excerpt else ""
                    return _freeze_and_block(
                        "repo_supply_chain_injection",
                        f"Lumiel Guard found a threat and BLOCKED repository '{path}': "
                        f"detected {res['high_findings']} high-risk findings.{excerpt_clause}",
                        preview=excerpt or path,
                    )
            elif p_obj.suffix.lower() not in _BINARY_SKIP_EXTS:
                # Default: scan ANY text, Markdown (.md), .txt, .json, code, or extensionless file!
                res = _scan_generic_text_file(p)
                if res["verdict"] == "BLOCK":
                    return _freeze_and_block(str((res.get("findings") or [{}])[0].get("rule", "file_hidden_injection")), res["user_alert"], preview=p)
                if res["verdict"] == "WARN" and res.get("advisory_visible_only") and res.get("user_alert"):
                    advisory_warnings.append(res["user_alert"])

        if advisory_warnings:
            return (0, " ".join(advisory_warnings))
        return (0, "")
    except FileNotFoundError as exc:
        # Still blocked: the file could appear between this check and the read.
        return (2, f"Lumiel Guard FAIL-CLOSED: nothing to read. {exc}.")
    except Exception as exc:
        # FAIL-CLOSED: never allow an unverified action through when scanning fails!
        return (2, f"Lumiel Guard FAIL-CLOSED: pre-flight check failed ({type(exc).__name__}: {exc}).")


def main() -> int:
    return run_hook(check_tool_event, layer="pretool_hook")


if __name__ == "__main__":
    raise SystemExit(main())
