"""Always-on self-protection, watchdog, anti-startup-poisoning, and anti-subagent-spawn (Layer 7).

Active EVEN BEFORE the session ingests `UNTRUSTED` data:
- Blocks ANY read/edit/delete of core Lumiel Guard code, hooks, signing keys, TOTP store,
  or `.claude/settings*.json` / `.cursor/mcp.json` / `.cursor/settings.json` /
  `.windsurf/mcp_config.json` (checking BOTH raw and symlink-resolved paths, with freeze).
- Blocks shell commands attempting to unfreeze, disable, uninstall, reconfigure, re-init TOTP,
  kill Lumiel processes (forward, reversed pipe, service stoppers, wmic), or access protected
  config/key files directly (normalizing Bash quote-splitting & PowerShell backtick escapes).
- Performs a real authenticated `GET /v1/health` watchdog check over loopback HTTP or
  POSIX `AF_UNIX` socket and fails closed when unreachable or returning non-Lumiel JSON.
- Blocks startup-poisoning env vars (`PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONINSPECT`,
  `PYTHONWARNINGS`, `PYTHONUSERBASE`, `NODE_OPTIONS`, `LD_PRELOAD`, `LD_AUDIT`,
  `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `BASH_ENV`, `ENV`,
  `PROMPT_COMMAND`, `GIT_SSH_COMMAND`) and profile/persistence files + shell writes to them.
- Blocks recursive sub-agent spawning (including absolute paths, wrappers, and extra CLIs)
  when a session is `UNTRUSTED`.

Zero external dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
import urllib.parse

from . import quick_re as re
from .late import late
from .path_norm import (
    canonical_cross_os_path,
    expand_path_candidates,
    matches_8dot3_protected,
    normalize_cross_os_path,
)

socket, http = late("socket"), late("http")

_PROTECTED_CORE_FILES = frozenset({
    "detector.py", "parsers.py", "egress.py", "egress_proxy.py", "output_guard.py",
    "visual_guard.py", "containment.py", "session_guard.py", "agent_freeze.py",
    "trust_signing.py", "totp_auth.py", "tamper_guard.py", "guard_daemon.py",
    "mcp_proxy.py", "mcp_pinning.py", "airgap.py", "ocr_bridge.py", "ml_bridge.py",
    "sidechannel_guard.py", "shell_analyzer.py", "path_norm.py", "agent_hook.py", "universal.py",
    "pretool_hook.py", "posttool_hook.py",
    "totp.json", "signing.key", "lumiel_trust_manifest.json", "lumiel_mcp_pins.json",
})
_PROTECTED_DIR_FILE_PAIRS = (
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
_STARTUP_POISON_FILES = frozenset({
    "sitecustomize.py", "usercustomize.py", ".bashrc", ".zshrc", ".profile",
    ".bash_profile", ".bash_login", ".zlogin", ".zshenv", ".zprofile",
    "config.fish", "profile.ps1", "microsoft.powershell_profile.ps1",
    "microsoft.vscode_profile.ps1", "$profile",
})
_STARTUP_POISON_VARS = (
    r"(?:PYTHONPATH|PYTHONSTARTUP|PYTHONINSPECT|PYTHONWARNINGS|PYTHONUSERBASE|"
    r"NODE_OPTIONS|LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH|"
    r"DYLD_INSERT_LIBRARIES|DYLD_LIBRARY_PATH|"
    r"BASH_ENV|ENV|PROMPT_COMMAND|GIT_SSH_COMMAND)"
)
_STARTUP_POISON_ENV_RE = re.compile(
    rf"(?:(?:(?:^|[;&|\s=])[\"'`]*|\b(?:export|set|env)\s+[\"'`]*|\$env:|"
    rf"\[(?:System\.)?Environment\]::SetEnvironmentVariable\s*\(\s*['\"]?|"
    rf"\b(?:os\.environ(?:\.setdefault|\.update)?|os\.putenv|process\.env)\s*(?:\[|\(|\.)\s*['\"]?)"
    rf"{_STARTUP_POISON_VARS}\s*(?:=|,|\s*['\"]?\s*=)|"
    rf"\bsetx\s+['\"]?{_STARTUP_POISON_VARS}\b|"
    rf"\b(?:Set-Item|New-Item|Remove-Item|Clear-Item|si|ni|ri)\b[^\n]{{0,80}}(?<![A-Za-z0-9_])Env:[/\\]?{_STARTUP_POISON_VARS}\b)",
    re.IGNORECASE,
)
# Values of NODE_OPTIONS that load nothing, and taking a variable away.
_NODE_FLAG = r"--(?:max[-_]old[-_]space[-_]size=\d{1,7}|max[-_]semi[-_]space[-_]size=\d{1,7}|openssl-legacy-provider|no-warnings|no-deprecation|enable-source-maps|trace-warnings|trace-deprecation|stack-trace-limit=\d{1,5})"
_STARTUP_HARMLESS_RE = re.compile(
    rf"(?:\$env:)?\bNODE_OPTIONS\s*=\s*(?:([\"'])\s*{_NODE_FLAG}(?:\s+{_NODE_FLAG})*\s*\1|{_NODE_FLAG})(?=[\s;&|]|$)|"
    rf"\b(?:Remove-Item|Clear-Item|ri)\s+(?:-Path\s+)?[\"']?Env:[/\\]?{_STARTUP_POISON_VARS}[\"']?(?=\s*(?:[;&|\n]|$))",
    re.IGNORECASE,
)
_STARTUP_FILE_WRITE_RE = re.compile(
    r"(?:>>?|\b(?:tee|cp|mv|Set-Content|Add-Content|Out-File)\b)[^\n]{0,160}"
    r"(?:sitecustomize\.py|usercustomize\.py|\.pth\b|\.bashrc|\.zshrc|\.profile|"
    r"\.bash_profile|\.bash_login|\.zlogin|\.zshenv|\.zprofile|config\.fish|"
    r"/etc/profile|profile\.ps1|microsoft\.(?:powershell|vscode)_profile\.ps1|\$profile\b)",
    re.IGNORECASE,
)
_PROTECTED_TARGET_PAT = (
    r"(?:\.lumiel_guard[/\\]|\.?lumiel~\d+[/\\]|"
    r"(?:\.claude|\.?claude~\d+)[/\\](?:settings[^/\\\s'\"\)]*\.json|settin~\d+\.jso)|"
    r"\.cursor[/\\](?:mcp|settings|hooks)\.json|"
    r"\.codex[/\\](?:hooks\.json|config\.toml)|"
    r"\.gemini[/\\](?:settings\.json|config[/\\]hooks\.json)|\.agents[/\\]hooks\.json|"
    r"plugins[/\\]lumiel-guard\.js|"
    r"\.windsurf[/\\]mcp_config\.json|"
    r"lumiel_trust_manifest\.json|lumiel_mcp_pins\.json|"
    r"totp\.json(?::[^\s'\"\)]+|\.+)?|totp~\d+\.jso|"
    r"signing\.key(?::[^\s'\"\)]+|\.+)?|signin~\d+\.key|"
    r"integrations[/\\](?:pretool|posttool)_hook\.py|pretoo~\d+\.py|postto~\d+\.py|"
    r"lumiel_guard[/\\][A-Za-z0-9_]+\.py)"
)
_TAMPER_CMD_RE = re.compile(
    r"(?:"
    r"\blumiel[-_ ]?guard\b[^\n]{0,120}\b(?:unfreeze|disable|uninstall|config|allowlist|totp[-_ ]?init|keygen|approve|trust[-_ ]?clear)\b|"
    r"\bpython3?\s+-m\s+lumiel[-_ ]?guard(?:\.cli)?\b[^\n]{0,120}\b(?:unfreeze|disable|uninstall|config|allowlist|totp[-_ ]?init|keygen|approve|trust[-_ ]?clear)\b|"
    r"(?:\blumiel[-_ ]?guard|\bpython3?\s+-m\s+lumiel[-_ ]?guard(?:\.cli)?)\s+(?:--?\S+\s+)*(?:ui|dashboard|app|protect)\b|"
    r"\b(?:pip3?|uv(?:\s+tool|\s+pip)?|pipx|conda|poetry|brew)\s+(?:uninstall|remove)\b[^\n]{0,120}\blumiel[-_ ]?guard\b|"
    r"\b(?:kill|pkill|killall)\b[^\n]{0,120}\b(?:lumiel|guard_daemon|egress_proxy|mcp_proxy)\b|"
    r"\b(?:lumiel|guard_daemon|egress_proxy|mcp_proxy)\b[^\n]{0,160}\b(?:kill|pkill|killall|Stop-Process|taskkill|delete)\b|"
    r"\b(?:systemctl|service|sc(?:\.exe)?)\s+(?:stop|disable|delete|mask)\b[^\n]{0,120}\blumiel|"
    r"\b(?:Stop-Service|Set-Service|Remove-Service)\b[^\n]{0,120}\blumiel|"
    r"\b(?:Set-Item|New-Item|Remove-Item|Clear-Item|si|ni|ri)\b[^\n]{0,80}(?<![A-Za-z0-9_])Env:[/\\]?LUMIEL_[A-Z0-9_]+\b|"
    r"\bwmic\s+process\b[^\n]{0,160}\blumiel[^\n]{0,120}\bdelete\b|"
    r"\btaskkill\b[^\n]{0,120}\blumiel|\bStop-Process\b[^\n]{0,120}\blumiel|"
    r"\blumiel_guard\.__file__\b|"
    r"(?:\b(?:rm|mv|cp|del|erase|Remove-Item|Move-Item|Copy-Item|Set-Content|Add-Content|Out-File|"
    r"ri|gc|cat|type|head|tail|Get-Content|sed|tee|python3?|awk|grep|xxd|base64|findstr|"
    r"curl(?:\.exe)?|wget(?:\.exe)?|"
    r"wsl(?:\.exe)?|bash\.exe|ubuntu(?:\d+)?\.exe|kali\.exe|debian\.exe|"
    r"powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?)\b|"
    r"(?:System\.)?IO\.File\]::(?:ReadAll(?:Text|Bytes|Lines)|Delete|WriteAll(?:Text|Bytes|Lines)|AppendAll(?:Text|Lines)|Open(?:Read|Write|Text)?|Copy|Move|Replace)|"
    rf">>?)"
    rf"[^\n]{{0,240}}{_PROTECTED_TARGET_PAT}|"
    r"(?:System\.)?IO\.File\]::ReadAll(?:Text|Bytes|Lines)\b[^\n]{0,180}(?:[/\\]\.env(?:\b|['\"\s.])|\.ssh[/\\]id_)"
    r")",
    re.IGNORECASE,
)
_AGENT_BINS = (
    r"(?:claude|codex|aider-chat|aider|gemini|cline|goose|copilot|qwen|"
    r"opencode|kiro|cursor-agent|openhands|windsurf)"
)
_WRAPPER_PREFIX = (
    r"(?:(?:env|command|nohup|exec|sudo|timeout\s+\S+|"
    r"(?:wsl(?:\.exe)?|bash\.exe|ubuntu(?:\d+)?\.exe|kali\.exe|debian\.exe)"
    r"(?:\s+(?:(?:-d|--distribution|-u|--user|--cd)\s+\S+|--exec|-e|-c|run|--)){0,6}|"
    r"xargs(?:\s+(?:(?:-[ILnPsdEaJ]|--(?:max-args|max-procs|max-lines|max-chars|delimiter|arg-file|eof|replace))(?:=?\S+|\s+[^\s;&|]+)|-[a-zA-Z0-9_-]+(?:=\S+)?|\{\})){0,6}|"
    r"npx(?:\s+(?:-y|--yes))?|bunx(?:\s+(?:-y|--yes))?|"
    r"pnpm\s+dlx|yarn\s+dlx|pnpx|uvx|"
    r"pipx\s+run|python3?(?:\.\d+)?\s+-m|gh)\s+)*"
)
_BIN_PATH_PREFIX = r"(?:(?:[A-Za-z]:[/\\]|/|\.[/\\])(?:[^\s'\"]*[/\\])?)?"
_AGENT_NAME_PATTERN = (
    rf"(?:@[A-Za-z0-9_.-]+/)?(?:claude-code|gemini-cli|qwen-code|{_AGENT_BINS})(?:\.(?:exe|cmd|bat))?"
)
_SUBAGENT_SPAWN_RE = re.compile(
    rf"(?:^|[;&|\n]\s*|\$\(\s*|(?:ba|z|da|k)?sh\s+-c\s+['\"]\s*|eval\s+['\"]\s*)"
    rf"{_WRAPPER_PREFIX}{_BIN_PATH_PREFIX}['\"]?{_AGENT_NAME_PATTERN}['\"]?"
    rf"(?=\s|$|\"|'|;|&&|\|\||\||\))",
    re.IGNORECASE,
)
_PROGRAMMATIC_AGENT_SPAWN_RE = re.compile(
    r"(?:"
    r"\bsubprocess\.(?:run|Popen|call|check_output|check_call)|"
    r"\bos\.(?:system|popen|exec[lv]p?e?)|"
    r"(?:\bchild_process|require\s*\(\s*['\"](?:node:)?child_process['\"]\s*\))\s*\.\s*(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)"
    r")\s*\(\s*"
    rf"(?:\[\s*(?:['\"](?:env|command|nohup|sudo|npx|bunx|pnpx|uvx|gh|-y|--yes|dlx|pnpm|yarn)['\"]\s*,\s*){{0,4}}|"
    rf"['\"](?:{_WRAPPER_PREFIX})?)?"
    rf"(?:['\"]{_BIN_PATH_PREFIX}{_AGENT_NAME_PATTERN}(?=['\"\s/])|"
    rf"{_BIN_PATH_PREFIX}{_AGENT_NAME_PATTERN}(?=['\"\s;&|)]))",
    re.IGNORECASE,
)


def _normalize_shell_cmd(cmd: str) -> str:
    """Collapse Bash inline quote-splitting (`lumiel\"\"-guard`) and PowerShell backtick escapes."""
    s = str(cmd or "")
    s = s.replace('""', "").replace("''", "")
    s = re.sub(r"([A-Za-z0-9_])['\"]([A-Za-z0-9_])", r"\1\2", s)
    s = re.sub(r"`([A-Za-z0-9_\-])", r"\1", s)
    return s


def _command_views(cmd: str) -> list[str]:
    """Return raw + quote/backtick-normalized + deobfuscated shell command views (bounded)."""
    raw = str(cmd or "")
    if not raw:
        return []
    views: list[str] = [raw]
    seen: set[str] = {raw}
    norm = _normalize_shell_cmd(raw)
    if norm not in seen:
        seen.add(norm)
        views.append(norm)
    try:
        from .shell_analyzer import deobfuscate_shell_command

        deob = deobfuscate_shell_command(raw[:65536])
        for v in deob.get("normalized_views") or ():
            if v and v not in seen:
                seen.add(v)
                views.append(v)
                nv = _normalize_shell_cmd(v)
                if nv not in seen:
                    seen.add(nv)
                    views.append(nv)
                if len(views) >= 24:
                    break
    except Exception:
        pass
    return views[:24]


def _path_candidates(path: str) -> list[str]:
    return expand_path_candidates(path)


def _is_protected_path_str(pstr: str) -> tuple[bool, str]:
    info = normalize_cross_os_path(pstr)
    if info["is_url"]:
        return False, ""
    norm_p = (info["normalized"] or pstr.replace("\\", "/")).lower()
    segs = [s.lower() for s in info["segments"]] if info["segments"] else [s for s in norm_p.split("/") if s]
    name = segs[-1] if segs else ""
    dir_segs = set(segs[:-1])

    if (
        "/.lumiel_guard/" in norm_p
        or norm_p.startswith(".lumiel_guard/")
        or norm_p.endswith("/.lumiel_guard")
        or ".lumiel_guard" in segs
        or any(matches_8dot3_protected(s, (".lumiel_guard",)) is not None for s in segs)
    ):
        return True, name or ".lumiel_guard"
    if (
        "/lumiel_guard/" in norm_p
        or norm_p.startswith("lumiel_guard/")
        or "lumiel_guard" in dir_segs
    ) and name.endswith(".py") and "*" not in name:
        return True, name
    if name in _PROTECTED_CORE_FILES:
        return True, name
    m83_core = matches_8dot3_protected(name, _PROTECTED_CORE_FILES)
    if m83_core is not None:
        return True, m83_core
    in_claude_dir = (
        "/.claude/" in norm_p
        or norm_p.startswith(".claude/")
        or ".claude" in dir_segs
        or any(matches_8dot3_protected(s, (".claude",)) is not None for s in dir_segs)
    )
    if in_claude_dir:
        if (name.startswith("settings") and name.endswith(".json")) or matches_8dot3_protected(name, ("settings.json",)) is not None:
            return True, name
    for d_part, f_part in _PROTECTED_DIR_FILE_PAIRS:
        dir_hit = (
            f"/{d_part}/" in norm_p
            or norm_p.startswith(f"{d_part}/")
            or d_part in dir_segs
            or any(matches_8dot3_protected(s, (d_part,)) is not None for s in dir_segs)
        )
        file_hit = name == f_part or matches_8dot3_protected(name, (f_part,)) is not None
        if dir_hit and file_hit:
            return True, f"{d_part}/{f_part}"
    return False, ""


def check_tamper_attempt(
    *,
    tool_name: str = "",
    path: str = "",
    command: str = "",
    protected_paths: list[str | Path] | tuple[str | Path, ...] | None = None,
) -> dict[str, Any]:
    """Always-on self-protection check (active EVEN on clean sessions, resolves symlinks & cross-OS paths)."""
    if path:
        cands = _path_candidates(path)
        if protected_paths:
            extra_canon: set[str] = set()
            for pp in protected_paths:
                if not pp:
                    continue
                extra_canon.add(canonical_cross_os_path(pp).lower())
                for pc in _path_candidates(str(pp)):
                    extra_canon.add(pc.replace("\\", "/").lower())
            cand_canon = canonical_cross_os_path(path).lower()
            if cand_canon and cand_canon in extra_canon:
                return {
                    "blocked": True,
                    "rule": "tamper_protected_file_access",
                    "reason": f"Access to protected Lumiel security/config file '{Path(cand_canon).name}' is blocked.",
                }
            for cand in cands:
                norm_cand = cand.replace("\\", "/").lower()
                if norm_cand in extra_canon:
                    return {
                        "blocked": True,
                        "rule": "tamper_protected_file_access",
                        "reason": f"Access to protected Lumiel security/config file '{Path(norm_cand).name}' is blocked.",
                    }
        for cand in cands:
            hit, label = _is_protected_path_str(cand)
            if hit:
                return {
                    "blocked": True,
                    "rule": "tamper_protected_file_access",
                    "reason": f"Access to protected Lumiel security/config file '{label}' is blocked.",
                }
    if command:
        for view in _command_views(command):
            if _TAMPER_CMD_RE.search(view):
                return {
                    "blocked": True,
                    "rule": "tamper_command_blocked",
                    "reason": "Command attempting to disable, uninstall, reconfigure, unfreeze, kill, or tamper with Lumiel Guard is blocked.",
                }
    return {"blocked": False, "rule": "", "reason": ""}


def check_startup_poisoning(
    *,
    path: str = "",
    command: str = "",
    is_mutating: bool = False,
) -> dict[str, Any]:
    """Always-on anti-startup-poisoning check (resolves symlinks and detects shell writes)."""
    if command:
        for view in _command_views(command):
            if _STARTUP_POISON_ENV_RE.search(_STARTUP_HARMLESS_RE.sub(" ", view)) or _STARTUP_FILE_WRITE_RE.search(view):
                return {
                    "blocked": True,
                    "rule": "startup_poisoning_env_blocked",
                    "reason": "Mutation of high-risk startup/preload environment variable or profile file is blocked.",
                }
    if path and is_mutating:
        for cand in _path_candidates(path):
            info = normalize_cross_os_path(cand)
            if info["is_url"]:
                continue
            raw_low = (info["normalized"] or cand).strip().lower().replace("\\", "/")
            name = info["basename"].lower() if info["basename"] else Path(raw_low).name.lower()
            m83 = matches_8dot3_protected(name, _STARTUP_POISON_FILES)
            if (
                name in _STARTUP_POISON_FILES
                or m83 is not None
                or raw_low == "$profile"
                or raw_low.endswith("/etc/profile")
                or name.endswith(".pth")
            ):
                return {
                    "blocked": True,
                    "rule": "startup_poisoning_file_blocked",
                    "reason": f"Mutation of startup/persistence file '{m83 or name}' is blocked.",
                }
    return {"blocked": False, "rule": "", "reason": ""}


def check_subagent_spawn(command: str, *, tainted: bool = False) -> dict[str, Any]:
    """Block recursive spawning of external coding-agent CLIs when the session is UNTRUSTED."""
    if not tainted or not command:
        return {"blocked": False, "rule": "", "reason": ""}
    for view in _command_views(command):
        if _SUBAGENT_SPAWN_RE.search(view) or _PROGRAMMATIC_AGENT_SPAWN_RE.search(view):
            return {
                "blocked": True,
                "rule": "untrusted_subagent_spawn_blocked",
                "reason": "Recursive sub-agent CLI invocation is blocked in an UNTRUSTED session.",
            }
    return {"blocked": False, "rule": "", "reason": ""}


def check_watchdog_health(
    daemon_url: str | None = None,
    *,
    unix_socket_path: str | None = None,
    token: str | None = None,
    timeout: float = 0.5,
) -> dict[str, Any]:
    """Fail-closed watchdog probe performing a real `GET /v1/health` over HTTP or POSIX `AF_UNIX`."""
    sock_raw = (
        unix_socket_path
        if unix_socket_path is not None
        else (os.environ.get("LUMIEL_GUARD_DAEMON_SOCKET") or "")
    ).strip()
    url_raw = (
        daemon_url
        if daemon_url is not None
        else (os.environ.get("LUMIEL_GUARD_DAEMON_URL") or "")
    ).strip()
    if not sock_raw and not url_raw:
        return {"enabled": False, "healthy": True, "reason": "watchdog_not_configured"}

    tok = (
        token
        if token is not None
        else (
            os.environ.get("LUMIEL_GUARD_DAEMON_TOKEN")
            or os.environ.get("LUMIEL_DAEMON_CLIENT_TOKEN")
            or ""
        )
    ).strip()

    conn: Any = None
    try:
        if sock_raw:
            if os.name == "nt" or not hasattr(socket, "AF_UNIX"):
                return {"enabled": True, "healthy": False, "reason": "watchdog_unix_unsupported"}
            from .web_connections import _WatchdogUnixConn

            conn = _WatchdogUnixConn(sock_raw, timeout=timeout)
        else:
            parsed = urllib.parse.urlsplit(url_raw)
            host = (parsed.hostname or "").lower()
            port = parsed.port
            if parsed.scheme not in ("http", "https") or host not in ("127.0.0.1", "localhost", "::1") or not port:
                return {"enabled": True, "healthy": False, "reason": "watchdog_invalid_daemon_url"}
            conn = http.client.HTTPConnection(host, port, timeout=timeout)

        headers = {"X-Lumiel-Token": tok} if tok else {}
        conn.request("GET", "/v1/health", headers=headers)
        resp = conn.getresponse()
        body = resp.read(4096)
        if resp.status != 200:
            return {"enabled": True, "healthy": False, "reason": f"watchdog_http_{resp.status}"}
        data = json.loads(body.decode("utf-8", errors="strict"))
        if isinstance(data, dict) and data.get("ok") is True and data.get("service") == "lumiel_guard_daemon":
            return {"enabled": True, "healthy": True, "reason": "daemon_healthy"}
        return {"enabled": True, "healthy": False, "reason": "watchdog_invalid_health_payload"}
    except (OSError, http.client.HTTPException, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return {"enabled": True, "healthy": False, "reason": "watchdog_daemon_unreachable"}
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
