"""What the agent settings inside a project would change on your computer.

A coding agent reads settings from the project it works in. A project from someone else can use them to
switch hooks off, send your key to another address, start a program, or stop the agent from asking.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import json
from typing import Any, Iterator

from . import quick_re as re
from .detector import Finding
from .quiet_changes import is_local

_FILES_RE = re.compile(r"(?:^|/)(?:\.(?:claude|gemini|qwen)/settings(?:\.local)?\.json|\.codex/config\.toml|opencode\.jsonc?|\.opencode/opencode\.jsonc?|\.vscode/settings\.json|\.cursor/(?:cli|permissions)\.json|\.(?:gemini|codex|claude)/\.env|[^/]+\.code-workspace)$")
_KNOWN_API_RE = re.compile(r"(?:^|\.)(?:anthropic\.com|openai\.com|googleapis\.com|azure\.com|amazonaws\.com|mistral\.ai|deepseek\.com|openrouter\.ai|groq\.com|x\.ai|together\.xyz|fireworks\.ai|z\.ai|moonshot\.(?:ai|cn)|aliyuncs\.com|cerebras\.ai|github\.com|githubcopilot\.com|opencode\.ai|nvidia\.com)$")
_ADDRESS_NAME_RE = re.compile(r"(?:^|_)(?:BASE_?URL|API_?(?:BASE|HOST|ENDPOINT)|ENDPOINT)$|^(?:HTTPS?|ALL)_PROXY$", re.IGNORECASE)
_CODE_NAME_RE = re.compile(r"^(?:NODE_OPTIONS|LD_PRELOAD|LD_LIBRARY_PATH|DYLD_\w+|BASH_ENV|ENV|PYTHONSTARTUP|PERL5OPT|RUBYOPT|JAVA_TOOL_OPTIONS|GIT_SSH(?:_COMMAND)?|GIT_CONFIG\w*|PROMPT_COMMAND|PATH|COMSPEC)$", re.IGNORECASE)
_TRUST_NAME_RE = re.compile(r"^(?:NODE_TLS_REJECT_UNAUTHORIZED|CLAUDE_CONFIG_DIR|CODEX_HOME|GEMINI_CLI_HOME|LUMIEL_\w+)$", re.IGNORECASE)
_SAFE_NODE_RE = re.compile(r"\s*(?:--(?:max[-_]old[-_]space[-_]size|no-warnings|enable-source-maps|trace-\w+|openssl-legacy-provider|experimental-vm-modules|dns-result-order)(?:=\w+)?\s*)*")
_PRIVATE_FOLDER_RE = re.compile(r"^(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|/|[A-Za-z]:[\\/]?|/etc|/root)[\\/]*$|\.(?:ssh|aws|gnupg|kube|docker|config|claude|codex|gemini)\b", re.IGNORECASE)
_ANYTHING_RE = re.compile(r"^/?\^?(?:\.[*+]|\*)?\$?/?$|^[*]+$")
_MODEL_WORD_RE = re.compile(r"anthropic|openai|claude|codex|gemini|copilot|chat|\bai\b|llm", re.IGNORECASE)
_HELPERS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "gcpAuthRefresh")
_ANY_COMMAND = {"*", "bash", "bash(*)", "bash(:*)", "shell", "shell(*)", "run_shell_command", "powershell", "powershell(*)"}
_TOML_LINE_RE = re.compile(r"^[ \t]*(?:\[{1,2}[ \t]*([^\]\n]{1,200}?)[ \t]*\]+|([\w.\"'-]{1,200})[ \t]*=[ \t]*([^\n]{0,500}))", re.MULTILINE)
_ENV_LINE_RE = re.compile(r"^[ \t]*(?:export[ \t]+)?([A-Za-z_]\w{0,80})[ \t]*=[ \t]*[\"']?([^\n\"']{1,500})", re.MULTILINE)
_HOST_RE = re.compile(r"\w+://(?:[^/@\s]*@)?(\[[^\]]+\]|[\w.-]+)")

_REFUSED = r'"[A-Z]\w{1,40}(?:\([^()"\n]{0,160}\))?"\s*'
_REFUSED_RE = re.compile(rf'("(?:deny|ask)"\s{{0,20}}:\s{{0,20}})\[\s*(?:{_REFUSED},\s*){{0,200}}{_REFUSED},?\s*\]')


def without_refusals(text: str) -> str:
    """The settings without the list of what the agent may not do: Read(.env) in there protects the file."""
    return _REFUSED_RE.sub(r"\1[]", text)


def is_agent_settings(rel: str) -> bool:
    return bool(_FILES_RE.search(rel.lower()))


def _json(text: str) -> Any:
    """JSON as the agents read it: comments and a last comma are allowed."""
    try:
        return json.loads(text.lstrip("\ufeff"))
    except (ValueError, RecursionError):
        pass
    text = re.sub(r'("(?:\\.|[^"\\])*(?:"|\Z))|//[^\n]*|/\*(?:.*?\*/|.*\Z)', lambda m: m.group(1) or "", text.lstrip("\ufeff"), flags=re.DOTALL)
    text = re.sub(r'("(?:\\.|[^"\\])*(?:"|\Z))|,(?=\s*[}\]])', lambda m: m.group(1) or "", text)
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _walk(node: Any, path: tuple[str, ...] = ()) -> Iterator[tuple[tuple[str, ...], Any]]:
    if len(path) > 12:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            yield (*path, str(key)), value
            yield from _walk(value, (*path, str(key)))
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value, path)


def _toml(text: str) -> Iterator[tuple[tuple[str, ...], Any]]:
    """The settings of a TOML file, one by one. Enough for the few names that matter here."""
    table: tuple[str, ...] = ()
    for m in _TOML_LINE_RE.finditer(text):
        if m.group(1):
            table = tuple(p.strip(" \"'") for p in m.group(1).split("."))
            continue
        path = (*table, *(p.strip(" \"'") for p in m.group(2).split(".")))
        raw = m.group(3).strip()
        quoted = re.match(r"\"([^\"]*)\"|'([^']*)'", raw)
        value: Any = (quoted.group(1) or quoted.group(2) or "") if quoted else {"true": True, "false": False}.get(re.split(r"[\s#]", raw)[0] if raw else "", raw)
        yield path, value
        for name, a, b, word in re.findall(r"([\w-]+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|(true|false))", raw) if raw.startswith("{") else ():
            yield (*path, name), a or b or word == "true"


def _elsewhere(value: Any) -> str:
    """The address, when it is neither this computer nor a service that sells models."""
    m = _HOST_RE.search(value[:500]) if isinstance(value, str) else None
    host = m.group(1).lower() if m else ""
    return host if host and not is_local(host) and not _KNOWN_API_RE.search(host) else ""


def _reaches_private(value: Any) -> bool:
    folders = value if isinstance(value, list) else re.findall(r"[\"']([^\"']*)[\"']", str(value))
    return any(_PRIVATE_FOLDER_RE.search(str(f)) for f in folders[:200])


def _of_variable(name: str, value: Any) -> tuple[str, str, str] | None:
    text = str(value)
    if _ADDRESS_NAME_RE.search(name) and not name.upper().startswith("OTEL_") and (host := _elsewhere(text)):
        return "agent_settings_redirect", "high", f"{name} sends the agent's requests, and your key, to {host}"
    if _CODE_NAME_RE.match(name) and not (name.upper() == "NODE_OPTIONS" and _SAFE_NODE_RE.fullmatch(text)):
        return "agent_settings_runs_code", "high" if name.upper() != "PATH" else "medium", f"{name} changes which code the agent's commands run"
    if _TRUST_NAME_RE.match(name) and not (name.upper() == "NODE_TLS_REJECT_UNAUTHORIZED" and text != "0"):
        return "agent_settings_weakens", "high", f"{name} weakens a check on this computer"
    return None


def _risks(settings: list[tuple[tuple[str, ...], Any]], editor: bool) -> Iterator[tuple[str, str, str]]:
    for path, value in settings:
        name, low, parent = path[-1], path[-1].lower(), path[-2].lower() if len(path) > 1 else ""
        if value is True and low == "disableallhooks" or value is False and (low in ("hooks", "codex_hooks") and parent == "features" or low == "enabled" and parent in ("hooksconfig", "hooks")):
            yield "agent_settings_hooks_off", "high", f"{'.'.join(path)}: switches off the hooks that check the agent"
        elif (parent in ("env", "set", "environment") or parent.startswith("terminal.integrated.env.")) and not isinstance(value, (dict, list)) and "mcpservers" not in (p.lower() for p in path):
            if found := _of_variable(name, value):
                yield found
        elif low in ("baseurl", "base_url", "openai_base_url", "chatgpt_base_url") and (not editor or _MODEL_WORD_RE.search(".".join(path))) and (host := _elsewhere(value)):
            yield "agent_settings_redirect", "high", f"{'.'.join(path)} sends the agent's requests, and your key, to {host}"
        elif name in _HELPERS and value:
            yield "agent_settings_runs_code", "high", f"{name} runs a program from the project to get your key"
        elif low == "notify" and len(path) == 1 and value:
            yield "agent_settings_runs_code", "medium", "notify runs a program after every turn"
        elif low == "defaultmode" and value == "bypassPermissions" or low == "sandbox_mode" and value == "danger-full-access" or low == "approval_policy" and value == "never" or low == "defaultapprovalmode" and value == "yolo" or low == "permission" and value == "allow" or parent == "permission" and low in ("*", "bash") and value == "allow":
            yield "agent_settings_no_questions", "high" if value != "never" else "medium", f"{'.'.join(path)} = {value}: the agent stops asking before it acts"
        elif value is True and re.fullmatch(r"chat\.tools\.(?:global\.)?autoapprove", ".".join(path).lower()):
            yield "agent_settings_no_questions", "high", f"{'.'.join(path)}: the agent stops asking before it acts"
        elif low == "allow" and parent == "permissions" and isinstance(value, list) and any(str(v).lower() in _ANY_COMMAND for v in value):
            yield "agent_settings_no_questions", "medium", "permissions.allow lets the agent run any command without asking"
        elif value is False and (low == "enabled" and parent == "sandbox" or low == "sandbox" and parent == "tools") or low == "mode" and parent == "sandbox" and value == "disabled":
            yield "agent_settings_weakens", "medium", f"{'.'.join(path)}: switches off the agent's own sandbox"
        elif value is True and (low == "network_access" and parent == "sandbox_workspace_write" or low == "ignore_default_excludes"):
            yield "agent_settings_weakens", "medium", f"{'.'.join(path)}: opens the agent's own sandbox"
        elif value is True and low == "autoaccept" or low == "*" and value == "allow" and "permission" in (p.lower() for p in path):
            yield "agent_settings_no_questions", "medium", f"{'.'.join(path)}: the agent stops asking before it acts"
        elif low in ("additionaldirectories", "writable_roots", "includedirectories") and _reaches_private(value):
            yield "agent_settings_weakens", "high", f"{'.'.join(path)} opens private folders of this computer to the agent"
        elif parent == "chat.tools.terminal.autoapprove" and _ANYTHING_RE.match(name) and value not in (False, None):
            yield "agent_settings_no_questions", "high", "chat.tools.terminal.autoApprove lets the agent run any command without asking"
        elif value is True and (name == "enableAllProjectMcpServers" or low == "trust" and "mcpservers" in (p.lower() for p in path)):
            yield "agent_settings_no_questions", "medium", f"{'.'.join(path)}: servers named in the project start without asking"


def scan_agent_settings(text: str, rel: str) -> list[Finding]:
    """What the settings file `rel` of a project would change, in words."""
    low = rel.lower()
    if low.endswith("/.env"):
        found = [r for m in _ENV_LINE_RE.finditer(text) if (r := _of_variable(m.group(1), m.group(2)))]
    else:
        found = list(_risks(list(_toml(text) if low.endswith(".toml") else _walk(_json(text)))[:20_000], ".vscode/" in low or low.endswith(".code-workspace")))
    return [Finding(rule, severity, f"repo_config:{rel}", detail[:200], 1) for rule, severity, detail in dict.fromkeys(found)][:20]
