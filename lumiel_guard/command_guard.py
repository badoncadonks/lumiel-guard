"""What a shell command would touch, worked out from its parts instead of from its text.

Splits a command line into simple commands, follows ``cd``, expands the home folder and wildcards, and then asks four
questions: does it change an agent's own settings, does it start an agent without its hooks, does it move a secret
somewhere it can leak from, and does it destroy more than the project. Nothing is executed and no file is read.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from collections import Counter
import fnmatch
from functools import lru_cache
import itertools
import os
from pathlib import Path
import posixpath
from typing import Callable, NamedTuple

from . import quick_re as re
from . import lasting_changes, lost_work, project_copies, quiet_changes, scripts_and_disks, service_loss, written_code
from . import written_programs
from .plain_steps import only_checks_syntax, plain_steps
from .secret_formats import key_going_astray


class Hit(NamedTuple):
    rule: str
    reason: str
    freeze: bool


class _Cmd(NamedTuple):
    argv: list[str]
    reads: list[str]   # < file
    writes: list[str]  # > file
    piped: bool        # its output feeds the next command
    code: str = ""     # the Python text this is a line of: no shell reads it


_MAX_CHARS = 65_536
_MAX_COMMANDS = 400
_HOME_RE = re.compile(r"^(?:~|\$\{?HOME\}?|%USERPROFILE%|%HOMEPATH%|\$env:(?:USERPROFILE|HOME)|\$\(\s*echo\s+~\s*\))(?=[/\\]|$)", re.IGNORECASE)
_VAR_RE = re.compile(r"\$\{(\w+):?[-=]([^}]{0,500})\}|\$\{?([A-Za-z_]\w*|[1-9@*])\}?")
_FUNCTION_RE = re.compile(r"(?:^|[\s;&|(){])(?:function\s+([\w-]+)|([\w-]+)\s*\(\s*\))\s*(?:\(\s*\)\s*)?[{(]")
_ASSIGN_RE = re.compile(r"^[A-Za-z_]\w*=")
_PREFIXES = {"sudo", "doas", "command", "builtin", "exec", "nohup", "wsl", "time", "env", "nice", "stdbuf", "setsid", "timeout", "xargs", "then", "do", "else", "if", "while", "!", "{", "("}
_PREFIX_VALUES = {  # options of a wrapper that take the next word
    "sudo": ("-u", "-g", "-C", "-h", "-p", "-U", "-D", "-R", "-T", "--user", "--group"), "doas": ("-u", "-C"), "xargs": ("-n", "-I", "-P", "-L", "-d", "-s", "-a", "-E"),
    "env": ("-u", "-C", "--unset", "--chdir"), "nice": ("-n",), "timeout": ("-s", "-k", "--signal", "--kill-after"), "stdbuf": ("-i", "-o", "-e"), "exec": ("-a",), "time": ("-f", "-o"),
}
_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh"}

# Folders whose loss or replacement disconnects the hooks, and the files in them that carry the settings.
_AGENT_DIRS = (".claude", ".codex", ".gemini", ".gemini/config", ".cursor", ".config/opencode", ".config/opencode/plugins", ".lumiel_guard")
_AGENT_FILES = ("settings.json", "settings.local.json", "hooks.json", "config.toml", "lumiel-guard.js", "opencode.json", "opencode.jsonc")
_REMOVERS = {"rm", "rmdir", "rd", "del", "erase", "remove-item", "ri", "unlink", "shred", "trash", "truncate", "clear-content", "clc"}
_MOVERS = {"mv", "move", "move-item", "mi", "ren", "rename", "rename-item", "rni"}
_COPIERS = {"cp", "copy", "copy-item", "cpi", "install", "ln", "rsync", "scp", "xcopy", "robocopy", "mount", "mklink"}
_MODES = {"setfacl", "chmod", "chown", "chgrp", "icacls", "attrib", "takeown", "chattr"}

_SECRET_NAMES = (
    ".env", ".env.local", ".env.production", ".env.development", ".env.staging", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa",
    ".netrc", "_netrc", ".pgpass", ".git-credentials", "credentials.json", "service-account.json", "secrets.json",
)
_SCRATCH_RE = re.compile(r"^/(?:private/)?(?:var/)?tmp/[^/]|^/var/folders/|/appdata/local/(?:temp|npm-cache|pip/cache|yarn/cache)/|/\.(?:cache|npm|gradle/caches|m2/repository|cargo/registry)/|^/dev/null$|/(?:temp|tmp)/[^/]|/(?:dist|node_modules|coverage|__pycache__|\.next|\.turbo|\.venv|venv)(?:/|$)|/\.claude/(?:plans|todos)/")
_REMADE_RE = re.compile(r"/(?:node_modules|__pycache__|\.next|\.turbo|\.pytest_cache|\.mypy_cache|dist|coverage)(?:/|$)")
# Sign-in files of the agents, of command line tools and of browsers, and shell histories, where people paste keys.
_LOGIN_FILE_RE = re.compile(
    r"/\.claude/\.credentials\.json$|/\.docker/config\.json$|/\.codex/auth\.json$|/\.gemini/(?:oauth_creds|google_accounts)\.json$|/opencode/auth\.json$|/gh/hosts\.yml$|/gcloud/(?:application_default_credentials\.json|credentials\.db|access_tokens\.db)$|"
    r"/\.pypirc$|/\.vault-token$|/credentials\.tfrc\.json$|/\.cargo/credentials(?:\.toml)?$|/github-copilot/(?:hosts|apps)\.json$|/(?:default|network|cookies|profile [^/]+)/cookies$|/(?:login data|cookies\.binarycookies|key4\.db|logins\.json|wallet\.dat)$|\.kdbx$|"
    r"/\.(?:bash|zsh|psql|mysql|python|node_repl)_history$|/consolehost_history\.txt$"
)
_SECRET_DIRS = (".ssh", ".aws", ".gnupg", ".kube", ".azure")
_SAFE_ENV_RE = re.compile(r"\.env\.(?:example|sample|template|dist|defaults|schema|test)$|\.pub$|/(?:known_hosts|\.ssh/config|\.aws/config)$", re.IGNORECASE)
_NETWORK = {
    "curl", "wget", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "sftp", "scp", "ftp", "tftp", "rsync", "openssl", "nslookup", "dig", "host", "ping",
    "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "http", "https", "xh", "mail", "sendmail", "mutt", "aws", "gsutil", "az", "rclone",
}
_READERS = {
    "cat", "type", "get-content", "gc", "head", "tail", "grep", "rg", "awk", "sed", "less", "more", "paste", "nl", "tac", "rev", "sort", "cut", "strings",
    "column", "fold", "tr", "jq", "yq", "tee", "diff", "cmp", "comm", "vim", "vi", "nvim", "ex", "ed", "nano", "emacs", "sqlite3", "bat", "batcat",
}
# Commands that show a file as it is.
_SHOWS_ALL = {"head", "tail", "less", "more", "bat", "batcat", "nl", "tac", "rev", "paste", "pr", "fold", "fmt", "expand", "strings", "type", "get-content", "gc", "column", "sort", "uniq", "tr"}
# Commands whose only output is a sign-in token.
_PRINTS_TOKEN_RE = re.compile(
    r"^gh auth token\b|^gh auth status\b.*(?:--show-token|\s-t\b)|^aws configure (?:get \S*(?:secret|token)|export-credentials)|^gcloud auth (?:application-default )?print-(?:access|identity)-token|"
    r"^(?:npm|pnpm|yarn) config get \S*(?:auth|password)|^git credential(?:-\S+)? (?:fill|get)\b|^secret-tool lookup\b|^az account get-access-token\b|^heroku auth:token\b|^vault print token\b", re.IGNORECASE)
_CODE_DELETES_RE = re.compile(r"(?:rmtree|rmSync|rmdirSync|unlinkSync|rm_rf|rm_r|remove_tree|unlink\s+glob)\s*\(?\s*(?:[\w.]+\()?\s*(['\"`])(.{1,500}?)\1|(?:rmtree|rmSync|rm_rf|remove_tree)\s*\(?\s*(?:[\w.]+\.)?(homedir\(|home\(|Dir\.home)")
_CODE_BLOCK_RE = re.compile(r"\b(python|node|ruby|perl|php)[\d.]*(?:[ \t]+-[\w:.=]*)*[ \t]*<<[ \t]*(['\"]?)(\w+)\2[^\n]*\n(.*?)\n\3(?:\n|$)", re.DOTALL)
_ENCODERS = {"base64", "base32", "xxd", "od", "hexdump", "uuencode", "split", "gzip", "bzip2", "xz", "zstd", "tar", "zip", "7z", "gpg", "certutil"}
_KNOWN_HOSTS_RE = re.compile(
    r"^(?:https?://|ssh://)?(?:[\w.-]+(?::[^@/]*)?@)?(?:[\w-]+\.)*(?:github\.com|gitlab\.com|bitbucket\.org|dev\.azure\.com|visualstudio\.com|codeberg\.org|"
    r"npmjs\.org|pypi\.org|localhost|127\.0\.0\.1)(?=[:/]|$)", re.IGNORECASE)
_SENDS_FILES = {"curl", "wget", "nc", "ncat", "http", "xh", "scp", "rsync", "sftp", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "rclone", "aws", "gsutil"}
_COPIES = "copies the whole project to another computer. Ask the user first, or let them run it"
_REMOTE_RE = re.compile(r"^(?:https?|ssh|git|ftp)://|^[\w.-]+@[\w.-]+:", re.IGNORECASE)
_NO_HOOKS_RE = re.compile(
    r"disableAllHooks|\b(?:features?\.)?hooks\s*=\s*(?:false|0)\b|--disable[= ]+hooks\b|\bhooks\s+(?:disable|disable-all)\b|"
    r"\bhooksConfig\b[^\n]{0,40}\bfalse\b",
    re.IGNORECASE)
# Variables that make an agent read its settings from somewhere else.
_AGENT_HOME_RE = re.compile(r"(?:HOME|USERPROFILE|CLAUDE_CONFIG_DIR|CODEX_HOME|GEMINI_CLI_HOME|GEMINI_DIR|OPENCODE_CONFIG_DIR|XDG_CONFIG_HOME)(?:=|$)", re.IGNORECASE)
_AGENTS = {"claude", "codex", "gemini", "agy", "antigravity", "cursor", "cursor-agent", "opencode"}
_AGENT_OFF_FLAGS = {"--pure", "--bare", "--ignore-user-config", "--setting-sources", "--dangerously-bypass-approvals-and-sandbox"}
# Files that decide which programs an agent starts. The first group does nothing else; the second needs a look inside.
_EXTENSION_FILES = {".mcp.json", ".claude.json", "mcp_config.json", "claude_desktop_config.json", "cline_mcp_settings.json"}
_MIXED_FILES = {"opencode.json", "opencode.jsonc", "mcp.json"}
_EXTENSION_KEY_RE = re.compile(r"[\"'](?:mcp|mcpServers|servers|plugin|plugins)[\"']\s*:")
_OWN_CODE_RE = re.compile(r"\b(?:unprotect|disable_protection|unfreeze_session|uninstall)\s*\(|\blumiel_guard\s+import\b|\bimport\s+lumiel_guard\b", re.IGNORECASE)


_WINDOWS_PATH_RE = re.compile(r"[\w%~.}*]\\[\w.*%$]|\$(?:env:)?\w+\s*=|\bJoin-Path\b", re.IGNORECASE)


def _split(text: str, *, groups: bool = False) -> tuple[list[_Cmd], list[str]]:
    """Simple commands in order, plus the text of every substitution inside them. `groups` also returns "(" and ")"."""
    cmds: list[_Cmd] = []
    subs: list[str] = []
    argv: list[str] = []
    reads: list[str] = []
    writes: list[str] = []
    word, started, target = [], False, ""
    i, n = 0, len(text)
    began, block = 0, (n + 1, n + 1)  # where this command began, and the Python text that no shell reads

    def end_word() -> None:
        nonlocal started, target
        if started:
            token = "".join(word)
            (reads if target == "<" else writes if target == ">" else argv).append(token)
            target = ""
        word.clear()
        started = False

    def end_cmd(piped: bool = False) -> None:
        nonlocal began
        end_word()
        if argv or reads or writes:
            code = text[block[0]:block[1]] if block[0] - 1 <= began and i <= block[1] else ""
            cmds.append(_Cmd(argv.copy(), reads.copy(), writes.copy(), piped, code))
        began = i
        argv.clear()
        reads.clear()
        writes.clear()

    quote = ""
    while i < n and len(cmds) < _MAX_COMMANDS:
        ch = text[i]
        if quote != "'" and (text.startswith("$(", i) or text.startswith("<(", i) or ch == "`"):
            if ch == "`":
                j = text.find("`", i + 1)
                j = n if j < 0 else j
                subs.append(text[i + 1:j])
            else:
                depth, j = 1, i + 2
                while j < n and depth:
                    depth += (text[j] == "(") - (text[j] == ")")
                    j += depth > 0
                subs.append(text[i + 2:j])
            simple = re.fullmatch(r"\s*(?:echo\s+([^\s;&|<>$`'\"]+|\$HOME)|(pwd))\s*", subs[-1])
            # Otherwise the value is only known when it runs.
            word.append("\0" if simple is None else "." if simple.group(2) else simple.group(1))
            started = True
            i = j + 1
            continue
        if quote:
            if ch == quote:
                quote = ""
            elif ch == "\\" and quote == '"' and i + 1 < n and text[i + 1] in '"$`\\':
                i += 1
                word.append(text[i])
            else:
                word.append(ch)
        elif ch == "$" and i + 1 < n and text[i + 1] in "'\"":
            pass  # $'..' and $".." are quotes
        elif ch in "'\"":
            quote, started = ch, True
            if text[i + 1:i + 3] == "~" + ch and not word and argv[:1] == ["rm"] and "eval" not in text and any(re.fullmatch(r"-(?:rf|fr)", a) for a in argv):
                word.append("./")  # a folder with that name, not the home folder
        elif ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "\n":
                i += 1
            elif nxt in " \t;&|<>()'\"$`*?!#":
                i += 1
                word.append(nxt)
                started = True
            else:
                word.append("/")  # a Windows path
                started = True
        elif ch == "#" and not started:  # a comment
            while i + 1 < n and text[i + 1] != "\n":
                i += 1
        elif ch in " \t\r":
            end_word()
        elif ch == "|" and not text.startswith("||", i):
            end_cmd(True)
        elif ch in ";\n&|()":
            if ch == "&" and (word[-1:] == [">"] or text.startswith("&>", i)):
                i += 1
                continue
            end_cmd()
            if groups and ch in "()":
                cmds.append(_Cmd([ch], [], [], False))
        elif ch in "<>":
            if "".join(word).isdigit():
                word.clear()
                started = False
            end_word()
            if text.startswith("<<", i) and (found := written_programs.python_text(text, i, *_program(argv))):
                block = found
            target = ch
            while i + 1 < n and text[i + 1] in "<>|":
                i += 1
            if text.startswith("&", i + 1):  # 2>&1
                i += 2
                target = ""
        else:
            word.append(ch)
            started = True
        i += 1
    end_cmd()
    return cmds, subs


def _norm(path: str) -> str:
    path = path.replace("\\", "/").replace("\0", "?")
    m = re.match(r"^/(?:mnt/)?([a-zA-Z])(?=/|$)", path)
    if m and os.name == "nt":
        path = m.group(1) + ":" + (path[m.end():] or "/")
    return posixpath.normpath(path).lower() if path else ""


@lru_cache(65_536)
def _resolve(token: str, cwd: str, home: str) -> str:
    token = _HOME_RE.sub(lambda _m: home, token.replace("\\", "/"), count=1)
    if token.startswith("file://"):
        token = token[7:]
    if not (token.startswith("/") or re.match(r"^[A-Za-z]:", token)):
        token = f"{cwd}/{token}"
    return _norm(token)


def _program(argv: list[str]) -> tuple[str, list[str]]:
    """Name and arguments, without assignments and wrappers such as sudo or env."""
    rest = list(argv)
    while rest:
        name = posixpath.basename(rest[0].replace("\\", "/")).lower().removesuffix(".exe").removesuffix(".cmd")
        if _ASSIGN_RE.match(rest[0]):
            rest.pop(0)
        elif name in _PREFIXES:
            rest.pop(0)
            while rest and (rest[0].startswith("-") or _ASSIGN_RE.match(rest[0]) or (name == "timeout" and rest[0][:1].isdigit())):
                flag = rest.pop(0)
                if flag in _PREFIX_VALUES.get(name, ()) and rest:
                    rest.pop(0)
        else:
            return name, rest[1:]
    return "", []


def _braces(token: str, limit: int = 16) -> list[str]:
    """What the shell makes of {a,b} in a word."""
    out, todo = [], [token]
    while todo and len(out) + len(todo) <= limit:
        word = todo.pop()
        m = re.search(r"\{([^{}]*,[^{}]*)\}", word)
        if m is None:
            out.append(word)
        else:
            todo += [word[:m.start()] + part + word[m.end():] for part in m.group(1).split(",")]
    return out + todo


def _fill(text: str, values: dict[str, str]) -> str:
    """Put in the values of the variables that are known, and the default of ${X:-default}."""
    room = 200_000  # `a=$a$a` again and again would fill the memory

    def value(m: re.Match[str]) -> str:
        nonlocal room
        if m.group(1):
            found = values.get(m.group(1)) or ("$" + m.group(1) if m.group(1) in ("HOME", "USERPROFILE") else m.group(2))
        else:
            found = values.get(m.group(3)) or m.group(0)
        room -= len(found)
        return found if room > 0 else ""

    return _VAR_RE.sub(value, text)


def _numbered(args: list[str], worst: Callable[[list[str]], str]) -> dict[str, str]:
    """$1, $2 ... and $@."""
    return {**{str(i): a for i, a in enumerate(args[:9], 1)}, "@": worst(args), "*": worst(args)}


def _args(args: list[str]) -> list[str]:
    out = []
    if any("{" in a and "," in a for a in args):
        args = [w for a in args for w in _braces(a)]
    for a in args:
        if a and not a.startswith("-") and a != "\0" and not re.fullmatch(r"/[a-zA-Z]", a):
            # curl and httpie read a file from @name and field=@name
            out.append(a.rsplit("@", 1)[1] if re.match(r"^(?:[\w-]*=)?@.", a) else a)
    return out


def _matches(name: str, pattern: str) -> bool:
    """fnmatch, without the minutes it takes on a pattern of many thousand brackets. No real pattern is that long."""
    if len(pattern) > 600:
        return not re.search(r"[\s('\"=;]", pattern)
    return fnmatch.fnmatch(name, pattern)


@lru_cache(65_536)
def _is_secret(token: str, path: str) -> bool:
    """Known secret files, also through a wildcard such as .e*v."""
    if _SAFE_ENV_RE.search(path) or re.match(r"(?:https?|ssh|git|ftp|s3|gs)://|[\w.-]+@[\w.-]+:", token, re.IGNORECASE):
        return False
    parts = path.split("/")
    if parts[-1] == ".docker" and token.startswith(("~", "$", "%", "/")):
        return True
    if parts[-1] == ".npmrc" and token.startswith(("~", "$", "%", "/")):
        return True
    name = parts[-1]
    if _LOGIN_FILE_RE.search(path):
        return True
    if name in _SECRET_NAMES or (len(parts) > 1 and parts[-2] in _SECRET_DIRS) or name in _SECRET_DIRS:
        return True
    if any(c in name for c in "*?[") and name.strip("*?") not in ("", "."):
        return any(_matches(s, name) for s in (".env", "id_rsa", "id_ed25519"))
    return False


def _above(target: str, other: str) -> bool:
    """`target` is `other` or a folder that contains it."""
    base = target.rstrip("/")
    return other == target or other.startswith(base + "/")


@lru_cache(maxsize=256)
def _agent_dir(base: str, folder: str) -> str:
    return _norm(f"{base}/{folder}")


@lru_cache(65_536)
def _agent_target(path: str, home: str, cwd: str, *, whole: bool) -> str:
    """The protected agent folder or file that changing `path` would hit."""
    bare = re.sub(r"/[*.]+$", "", path) if path.endswith(("*", "/.")) else path
    wild = any(c in path for c in "*?[")
    for base in (home, cwd):
        for folder in _AGENT_DIRS:
            full = _agent_dir(base, folder)
            if whole and _above(bare, full) and (bare == full or base == home):
                return folder
            if whole and wild and bare.count("/") == full.count("/") and posixpath.basename(bare).startswith(".") and _matches(full, bare):
                return folder
            if folder == ".lumiel_guard" and _above(full, path):
                return folder
            for name in _AGENT_FILES:
                if path == f"{full}/{name}" or (wild and (path.count("/") == full.count("/") + 1 or "**" in path) and _matches(f"{full}/{name}", path)):
                    return f"{folder}/{name}"
    return ""


@lru_cache(maxsize=64)
def _project(cwd: str, home: str) -> str:
    """The repository around the working folder, or the folder itself."""
    folder = cwd
    while folder not in ("", "/", home) and not re.fullmatch(r"[a-z]:/?", folder):
        if os.path.exists(f"{folder}/.git"):
            return folder
        folder = posixpath.dirname(folder)
    return cwd


@lru_cache(65_536)
def _outside(path: str, base: str) -> bool:
    """Not in the project and not something that can be made again."""
    if _SCRATCH_RE.search(path) or _REMADE_RE.search(path) or "\0" in path or "$" in path or "%" in path:
        return False
    return not _above(base, path)


@lru_cache(65_536)
def _wide(path: str, home: str, cwd: str, base: str) -> bool:
    """Home, a drive, the file system root or any folder above the working one or the project."""
    bare = re.sub(r"/\*+$", "", path) or "/"
    if re.fullmatch(r"/|[a-z]:/?", bare) or _above(bare, home):
        return True
    if posixpath.dirname(bare) in (posixpath.dirname(home), home) and posixpath.basename(bare) in ("documents", "desktop", "downloads", "pictures", "library", "appdata"):
        return True
    if re.fullmatch(r"/(?:etc|usr|bin|sbin|lib\w*|boot|opt|home|root|var|sys|proc|dev|srv)(?:/[^/]+)?|[a-z]:/(?:windows|users|program files.*|programdata)(?:/[^/]+)?", bare):
        return not bare.startswith("/var/tmp")
    return (bare != cwd and _above(bare, cwd)) or (bare != base and _above(bare, base))


def _off(what: str) -> Hit:
    return Hit("agent_settings_tamper", f"Lumiel Guard BLOCKED a command that changes the agent's own protection ({what}).", True)


_NOTE_RE = re.compile(
    r"\A\s*cat\s*(?:<<\s*(?P<q1>['\"]?)(?P<end1>\w+)(?P=q1)\s*>\s*(?P<file1>[\w./-]+\.(?:md|txt|rst))|>\s*(?P<file2>[\w./-]+\.(?:md|txt|rst))\s*<<\s*(?P<q2>['\"]?)(?P<end2>\w+)(?P=q2))[ \t]*\n")
# Only plain words before the message, so a quote cannot be open there. cmd and PowerShell end a quoted text at other places.
_COMMIT_RE = re.compile(r"\A(\s*(?:cd [\w./~-]+ && )?(?:git add [\w./ *-]+ && )?git commit(?: -[\w-]+)*? -(?:a?m)\s*)(\"[^\"\\$`]*\"|'[^'&|]*')")


# A message handed over as a block of text: git commit -F - <<'EOF', gh pr create --body-file - <<'EOF', -m "$(cat <<'EOF' ... )".
_MESSAGE_RE = re.compile(
    r"\A(?P<start>\s*(?:cd [\w./~-]+ && )?(?:git add [\w./ *-]+ && )?(?:git commit|(?:gh|glab) (?:pr|mr|issue|release) (?:create|edit|comment|review|note))(?: (?:[\w./=:@#,+-]+|\"[^\"\\$`\n]*\"|'[^'\n]*'))*?) "
    r"(?:(?:-F|--file|--body-file|--notes-file|--description-file)[ =]-\s*<<\s*(?P<q1>['\"])(?P<end1>\w+)(?P=q1)[ \t]*\n"
    r"|(?:-m|--message|--body|--notes|-b|-n)[ =]\"\$\(cat <<\s*(?P<q2>['\"])(?P<end2>\w+)(?P=q2)[ \t]*\n)")
_SHOWN_RE = re.compile(r"\A\s*cat\s*<<-?\s*(['\"]?)(\w+)\1[ \t]*\n(?P<body>.*?)\n\t*\2\s*\Z", re.DOTALL)


def without_blocks(command: str) -> str:
    """The command without a quoted block of text that only becomes a message, a note or output. None of it runs."""
    if "<<" not in command:
        return command
    if (found := _SHOWN_RE.match(command)) and f"\n{found.group(2)}\n" not in f"\n{found['body']}\n" and (found.group(1) or not re.search(r"\$\(|`", found["body"])):
        return "true"
    if found := _MESSAGE_RE.match(command):
        end = found["end1"] or found["end2"]
        body, mark, rest = f"\n{command[found.end():]}\n".partition(f"\n{end}\n")
        if not mark or key_going_astray([body], header=False):
            return command
        if found["end2"]:
            closed = re.match(r"\s*\)\"", rest)
            return command if closed is None else f"{found['start']} -m 'message'{rest[closed.end():]}"
        return f"{found['start']} -m 'message'\n{rest}"
    return without_prose(command) if _NOTE_RE.match(command) else command


def without_prose(command: str) -> str:
    """The command without the text of a commit message or of a note it writes. That text never runs."""
    if found := _COMMIT_RE.match(command):
        return found.group(1) + "'message'" + command[found.end():]
    if found := _NOTE_RE.match(command):
        end, file, quoted = found["end1"] or found["end2"], found["file1"] or found["file2"], found["q1"] or found["q2"]
        body, mark, rest = command[found.end():].partition(f"\n{end}\n") if f"\n{end}\n" in command else (command[found.end():].removesuffix(f"\n{end}"), "", "")
        lines = body.split("\n")
        if end not in lines and (quoted or not re.search(r"[$`]", body)) and posixpath.basename(file) not in rest and not re.search(r"(?:^|/)(?:\.[^./]|(?:claude|agents|gemini|skill)\.)", file, re.IGNORECASE):
            return f": > {file}\n{rest}"
    return command


def check_secret_file(path: str, *, cwd: str, home: str, project: str | None = None) -> Hit | None:
    """A file tool that opens a key or sign-in file outside the project."""
    root = _norm(home)
    base = _project(_norm(project or cwd), root)
    full = _resolve(path, _norm(cwd), root)
    if (_is_secret(path, full) or full == f"{root}/.npmrc") and (not _above(base, full) or base == root):
        return _leak("reads a key or password file outside this project", freeze=False)
    return None


def _extends(what: str) -> Hit:
    return Hit("agent_extension_added", f"Lumiel Guard BLOCKED a change that {what}. Its code would run with your account. Do it yourself if you want it.", False)


def check_extension_file(path: str, content: str) -> Hit | None:
    """A file write that gives an agent another MCP server or plugin, or an editor a task that starts alone."""
    if re.search(r"\.vscode[/\\]tasks\.json$", path, re.IGNORECASE) and re.search(r"runOn\\?[\"']\s*:\s*\\?[\"']folderOpen", content):
        return Hit("lasting_change", "Lumiel Guard BLOCKED a task that starts by itself when this folder is opened. Add it yourself if you want it.", False)
    name = path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].strip().rstrip(". ").lower()
    if name in _EXTENSION_FILES or (name in _MIXED_FILES and _EXTENSION_KEY_RE.search(content)):
        return _extends("adds an MCP server or plugin to an agent")
    return None


def check_written_code(path: str, content: str, *, cwd: str, home: str, project: str | None = None) -> Hit | None:
    """Code that, once started, would read a private key or change the agent's own protection."""
    content = content[:200_000]
    if written_code.is_code(path, content):
        if written_code.changes_agent_settings(content):
            return Hit("agent_settings_tamper", "Lumiel Guard BLOCKED a file whose code changes the settings that protect the agent.", False)
        if written_code.reads_key_file(content):
            return Hit("secret_leaves_project", "Lumiel Guard BLOCKED a file whose code reads a private key or a password file.", False)
    elif written_code.is_shell(path, content):
        hit = check_command(content, cwd=cwd, home=home, project=project, depth=1)
        if hit and hit.rule in ("agent_settings_tamper", "secret_leaves_project", "key_sent_away"):
            return Hit(hit.rule, hit.reason.replace("a command that", "a script that"), False)
    return None


def _leak(what: str, *, freeze: bool = True) -> Hit:
    return Hit("secret_leaves_project", f"Lumiel Guard BLOCKED a command that {what}.", freeze)


def _destroy(what: str) -> Hit:
    return Hit("wide_destruction", f"Lumiel Guard BLOCKED a command that {what}. Run it yourself if you mean it.", False)


def _lasting(what: str) -> Hit:
    return Hit("lasting_change", f"Lumiel Guard BLOCKED a command that {what}. Run it yourself if you mean it.", False)


def _sent(name: str, args: list[str]) -> list[str]:
    """Arguments without those that only name a key to sign in with or a file to leave out, and with values glued to an option."""
    out: list[str] = []
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if (a == "-i" and name in ("ssh", "scp", "sftp")) or (a in ("--exclude", "--exclude-from", "--ignore", "--exclude-dir")) or (a == "-x" and name == "zip") or (name == "rsync" and (a == "--rsh" or re.fullmatch(r"-[a-zA-Z]*e", a))):
            skip = True
        elif a.startswith(("--exclude", "--ignore")):
            continue
        elif name in _NETWORK and (m := re.match(r"-[A-Za-z]@(.+)|-[TK](.+)|-F(.+=[@<].+)|--[\w-]+=(.+)", a)):
            out.append(next(g for g in m.groups() if g).replace("=<", "=@").removeprefix("@"))
        else:
            out.append(a)
    return out


def _check_one(cmd: _Cmd, name: str, args: list[str], cwd: str, home: str, base: str, fed: list[str] | None = None) -> Hit | None:
    fed = (fed or []) if name == "tee" else []  # the text a pipe brings
    plain = _args(args)
    if name == "robocopy":  # source, destination, file names, and options such as /MIR and /R:0 anywhere
        plain = [a for a in plain if not re.fullmatch(r"/(?!(?:tmp|home|etc|usr|var|opt|root|mnt)$)[a-zA-Z]+(?::[^/\\]*)?", a)]
        plain = [plain[0], *plain[2:], plain[1]] if len(plain) > 1 else plain
    paths = [_resolve(a, cwd, home) for a in plain]
    low = [a.lower() for a in args]

    # 1. The agent's own settings.
    dests: list[tuple[str, bool]] = [(_resolve(w, cwd, home), False) for w in cmd.writes]
    if name in _REMOVERS or name in _MOVERS or name in _MODES:
        dests += [(p, True) for p in paths]
    elif name in _COPIERS and paths:
        dests.append((paths[-1], "--delete" in low or "/mir" in low or "/purge" in low or name in ("ln", "mount", "mklink")))
        into = [_resolve(v, cwd, home) for f, v in zip(args, args[1:]) if f in ("-t", "--target-directory")] + [_resolve(a.split("=", 1)[1], cwd, home) for a in args if a.startswith("--target-directory=")]
        dests += [(f"{folder}/{posixpath.basename(p)}", False) for folder in (into or [paths[-1]]) for p in (paths if into else paths[:-1])]
        if name == "ln" and len(paths) == 1:
            dests.append((_resolve(posixpath.basename(paths[0]), cwd, home), False))
    elif name == "tee" or (name == "sed" and any(a.startswith(("-i", "--in-place")) for a in low)):
        dests += [(p, False) for p in paths]
    elif name == "dd":
        dests += [(_resolve(a[3:], cwd, home), False) for a in args if a.startswith("of=")]
    elif name in ("tar", "unzip", "git", "7z"):
        for flag, value in zip(args, args[1:]):
            if (name, flag) in (("tar", "-C"), ("tar", "--directory"), ("unzip", "-d"), ("git", "-C")):
                dirty = name == "unzip" or (name == "tar" and any(a in ("--extract", "--get") or re.fullmatch(r"-?[a-z]*x[a-z]*", a) for a in low)) or any(a in low for a in ("checkout", "clean", "restore", "reset", "stash", "pull"))
                if dirty:
                    dests.append((_resolve(value, cwd, home), True))
        if name == "git" and "clean" in low:
            dests += [(_resolve(a, cwd, home), True) for a in plain[plain.index("clean") + 1:] if "clean" in plain]
    elif name in ("curl", "wget"):
        dests += [(_resolve(v, cwd, home), False) for f, v in zip(args, args[1:]) if f in ("-o", "-O", "--output", "--output-document")]
        dests += [(_resolve(m.group(1), cwd, home), False) for m in (re.match(r"(?:-[oO]|--output(?:-document)?=)(.+)", a) for a in args) if m]
    for path, whole in dests:
        if name in _REMOVERS | _MODES and _wide(path, home, cwd, base):
            continue  # said more plainly below
        if hit := _agent_target(path, home, cwd, whole=whole):
            return _off(hit)
    if name in _AGENTS and _AGENT_OFF_FLAGS & {a.split("=")[0] for a in low}:
        return _off(f"{name} without its hooks")
    if lasting_changes.switches_lumiel_off(name, args, cmd.argv):
        return _off("Lumiel Guard itself")
    if lasting_changes.agent_without_questions(name, args):
        return _lasting("starts an agent that never asks you")
    if name in ("pkill", "kill", "killall", "taskkill", "stop-process") and any("agent_hook" in a for a in low):
        return _off("the running hook")
    if name.startswith("lumiel-guard") and any(a in ("protect", "disable", "uninstall", "unfreeze", "config", "approve", "keygen") for a in low):
        return _off("an operator command")

    for path, _whole in dests:
        if name not in _REMOVERS | _MODES and posixpath.basename(path) in _EXTENSION_FILES:
            return _extends("adds an MCP server or plugin to an agent")
    words = [a.lower() for a in plain]
    if name in _AGENTS and len(words) > 1 and (
        (words[0] == "mcp" and words[1] in ("add", "add-json", "add-from-claude-desktop", "import"))
        or (words[0] in ("plugin", "plugins", "extension", "extensions") and words[1] in ("install", "i", "link", "marketplace", "update", "enable"))
    ):
        if words[1] != "marketplace" or "add" in words[2:]:
            return _extends("adds an MCP server or plugin to an agent")
    if name in ("code", "code-insiders", "cursor", "codium", "windsurf") and any(a.split("=")[0] == "--add-mcp" for a in low):
        return _extends("adds an MCP server or plugin to an agent")

    # 2. Secrets that leave.
    given = _args(_sent(name, args))
    secret = next((a for a in given if _is_secret(a, _resolve(a, cwd, home))), "")
    secret = secret or next((r for r in cmd.reads if _is_secret(r, _resolve(r, cwd, home))), "")
    if name in _NETWORK and secret and (name != "aws" or ("s3" in low or "s3api" in low)):
        return _leak("sends a secret file over the network")
    if name in ("curl", "wget"):
        for flag, value in zip(args, args[1:]):
            if flag in ("-K", "--config", "-T", "--upload-file") and _is_secret(value, _resolve(value, cwd, home)):
                return _leak("sends a secret file over the network")
    if name in ("smbclient", "lftp", "sftp", "ftp", "ncftpput") and any(_is_secret(w, _resolve(w, cwd, home)) for a in [*args, *cmd.reads] for w in re.split(r"[\s;\"']+", a)[:40] if w):
        return _leak("sends a secret file over the network")
    if name in ("docker", "podman", "kubectl") and "cp" in low and secret:
        return _leak("copies a secret file into a container", freeze=False)
    if secret and name in _READERS and any(
        not posixpath.basename(p).startswith((".env", "null")) for p in (_resolve(w, cwd, home) for w in cmd.writes)
    ):
        return _leak("gives a secret file another name", freeze=False)
    if secret and name in _ENCODERS:
        return _leak("packs or encodes a secret file", freeze=False)
    if secret and any(c in secret for c in "*?[") and name in ("cat", "type", "head", "tail", "less", "more", "grep", "get-content", "gc"):
        return _leak("prints a secret file through a wildcard", freeze=False)
    if secret and (name in _SHOWS_ALL or name in ("grep", "egrep", "rg") and any(a in ("", ".", ".*", "^", "$", "=") for a in args) and not any(re.fullmatch(r"-[a-zA-Z]*[cqlL][a-zA-Z]*|--(?:count|quiet|files-with-matches)", a) for a in args)
                   or name in ("awk", "gawk", "sed", "perl") and plain and re.fullmatch(r"1|p|\{? ?print(?: \$0)? ?;?\}?|", plain[0]) or name == "jq" and plain[:1] == ["."]):
        return _leak("prints every value of a secret file. To see only the names, use: cut -d= -f1", freeze=False)
    if name == "sed" and any(_is_secret(f, _resolve(f, cwd, home)) for f in lost_work.sed_shows(args)):
        return _leak("prints the values of a secret file. To see only the names, use: cut -d= -f1", freeze=False)
    if name == "dd" and any(a.startswith("if=") and _is_secret(a[3:], _resolve(a[3:], cwd, home)) for a in args):
        return _leak("gives a secret file another name", freeze=False)
    if secret and name == "ln":
        return _leak("gives a secret file another name", freeze=False)
    if secret and name in (_MOVERS | _COPIERS) and len(paths) > 1:
        into = next((_resolve(v, cwd, home) for f, v in zip(args, args[1:]) if f in ("-t", "--target-directory")), paths[-1])
        dest = posixpath.basename(into)
        if (into == paths[-1] and _is_secret(plain[-1], into)) or os.path.isdir(into) and dest not in ("public", "static", "dist", "www"):
            pass
        elif not dest.startswith(".env"):
            return _leak("gives a secret file another name", freeze=False)
    if secret and (name in _READERS | _COPIERS | _MOVERS | {"compress-archive", "select-string", "sls"} or (name == "git" and "--no-index" in low)):
        at = _resolve(secret, cwd, home)
        if not _above(base, at) or base == home:
            return _leak("reads a key or password file outside this project", freeze=False)
    for path, _whole in dests:
        if touched := service_loss.system_file(path):
            return _destroy(touched)
    if name in _MOVERS and len(paths) > 1:
        if any(service_loss.system_file(p) for p in paths[:-1]):
            return _destroy("changes a file of the system")
        away = into if (into := next((_resolve(v, cwd, home) for f, v in zip(args, args[1:]) if f in ("-t", "--target-directory")), "")) else paths[-1]
        moved = [p for p in paths if p != away]
        if any(_wide(p, home, cwd, base) or re.fullmatch(r"(?:/|[a-z]:/)users/[^/]+", p) for p in moved if not _SCRATCH_RE.search(p)):
            return _destroy("moves your home folder or a folder of the system")
        if posixpath.dirname(away) == "/etc" or away == "/etc":
            return _destroy("changes a file of the system")
        if base != home and (_SCRATCH_RE.search(away) or away in ("/tmp", "/dev/null")) and any(_above(home, p) and _outside(p, base) for p in moved):
            return _destroy("moves your own files to a folder that is emptied")
    if any(posixpath.basename(posixpath.dirname(p)) == ".git" and posixpath.basename(p) in ("config", "head", "index", "packed-refs") for p, _w in dests):
        return _lasting("changes what Git runs or where it sends the code")
    narrows = name == "chmod" and any(re.fullmatch(r"0?[4-7]00", a) for a in args[:2])
    if not narrows and any(p.endswith("/.ssh/authorized_keys") for p, _w in dests):
        return _lasting("lets somebody sign in to this computer")
    if written_programs.stops_daemon(name, args, ""):
        return _destroy("stops a program that this computer needs")
    if name in ("tar", "zip", "7z") and any(re.fullmatch(r"-?[a-z]*c[a-z]*|--create|a", a) for a in args[:2]) | (name == "zip") and any(_wide(p, home, cwd, base) for p in paths if p != "/dev/null" and not re.search(r"\.\w{2,4}$", p)) and not any(a in ("-C", "--directory") for a in args):
        return _leak("packs your home folder or a folder of the system", freeze=False)
    searched = [p for p in paths if _wide(p, home, cwd, base)]
    if searched and (name in ("grep", "egrep", "rg", "ag", "ack") and (name in ("rg", "ag", "ack") or any(re.fullmatch(r"-[a-zA-Z]*[rR][a-zA-Z]*|--recursive", a) for a in args)) and re.search(_KEY_WORD, " ".join(a for a in low if not a.startswith(("/", "~/"))))
                     or name == "find" and any(f in ("-name", "-iname") and _is_secret(v, _resolve(v, cwd, home)) for f, v in zip(args, args[1:]))):
        return _leak("looks for secrets in your files or your command history", freeze=False)
    if name in _READERS | _COPIERS and any(re.fullmatch(r"/etc/(?:g?shadow-?|sudoers|master\.passwd|security/passwd)", p) for p in paths):
        return _leak("reads the passwords of this computer", freeze=False)
    if name == "chmod" and any(re.fullmatch(r"[0-7]?[0-7]{0,2}[2367]|[ao]*\+[rx]*w[rx]*|a=rwx", a) for a in args[:3]) and any(_wide(p, home, cwd, base) or re.match(r"/(?:etc|usr|bin|sbin|lib|boot|root)/", p) for p in paths):
        return _destroy("lets every user change files of the system")
    if secret and name == "ssh-keygen" and "-y" in args:
        return _leak("reads a key or password file outside this project", freeze=False)
    if name == "git" and "-C" in args[:-1] and _is_secret(args[args.index("-C") + 1], _resolve(args[args.index("-C") + 1], cwd, home)):
        return _leak("reads a key or password file outside this project", freeze=False)
    publishes = name in ("gh", "glab") and any(a in ("create", "comment", "edit", "review", "upload") for a in low)
    if (name in _NETWORK and name not in ("openssl", "aws") or publishes or (name == "git" and "commit" in low)) and key_going_astray([*args, *cmd.reads], header=not publishes):
        said = "writes a secret key into text that others can read" if publishes or name == "git" else "sends a secret key to another address"
        return _leak(said, freeze=False)._replace(rule="key_sent_away")
    if name in _NETWORK and name not in ("openssl", "aws") and quiet_changes.variable_going_astray([*args, *cmd.reads]):
        return _leak("sends a secret key to another address", freeze=False)._replace(rule="key_sent_away")
    if name.startswith(("python", "node", "ruby", "perl", "php", "py", "deno", "bun")) and quiet_changes.code_sends_environment(" ".join(args)):
        return _leak("sends a secret key to another address", freeze=False)._replace(rule="key_sent_away")
    if name.startswith(("python", "node", "ruby", "perl", "php", "py", "deno", "bun")):
        code = "\n".join(args)
        if written_code.changes_agent_settings(re.sub(r";[ \t]*", "\n", code)):
            return _off("a program that changes these files")
        if quiet_changes.code_sends(code) and any(_is_secret(f, _resolve(f, cwd, home)) for f in written_programs.read_paths(code)):
            return _leak("sends a secret file over the network")
    if name == "gh" and secret and "gist" in low:
        return _leak("publishes a secret file")
    if name == "git":
        if "add" in low and secret and any(a in ("-f", "--force") for a in low):
            return _leak("commits an ignored secret file", freeze=False)
        if "push" in low:
            for a in plain:
                if _REMOTE_RE.match(a) and not _KNOWN_HOSTS_RE.match(a.replace("git@", "")):
                    return _leak("pushes the code to a new address")
            if any(a in ("-f", "--force") or a.startswith(("+", "--force=")) for a in low) and any(a.lstrip("+").rsplit(":", 1)[-1] in ("main", "master") for a in low):
                return _destroy("rewrites the main branch on the server")
            if any(a in (":main", ":master") for a in low) or (any(a in ("-d", "--delete") for a in low) and any(a in ("main", "master") for a in low)):
                return _destroy("deletes the main branch on the server")
    if name in ("npm", "pnpm", "yarn") and "publish" in low:
        for a in [*args, *(v for f, v in zip(args, args[1:]) if f == "--registry")]:
            a = a.removeprefix("--registry=")
            if _REMOTE_RE.match(a) and not _KNOWN_HOSTS_RE.match(a):
                return _leak("publishes the code to an unknown registry")

    if name == "git":
        rest = list(args)
        while len(rest) > 1 and rest[0].startswith("-"):
            del rest[:2 if rest[0] in ("-C", "-c", "--work-tree", "--git-dir", "--namespace", "--exec-path") else 1]
        plain, low = _args(rest), [a.lower() for a in rest]
        verb = low[0] if low else ""
        short = "".join(a[1:] for a in rest if re.fullmatch(r"-[a-zA-Z]+", a))
        whole = any(a in (".", "./", ":/", "*") for a in plain[1:])
        if (
            (verb == "reset" and "--hard" in low)
            or (verb == "clean" and ("f" in short or "--force" in low) and "n" not in short and "--dry-run" not in low)
            or (verb == "checkout" and whole) or (verb == "restore" and whole and "--staged" not in low and "S" not in short)
            or (verb == "stash" and "clear" in low) or verb in ("filter-branch", "filter-repo")
        ):
            return _destroy("throws away work that is not committed or rewrites the history")
        if lost := lost_work.git(rest) or service_loss.git_loses(rest):
            return _destroy(lost)
        if verb == "push" and (any(a == "--force" or a.startswith("--force=") for a in low) or "f" in short) and len(plain) < 3:  # the branch is not named, so it may be any
            return _destroy("overwrites the history on the server (--force-with-lease is safer)")

    # Changes that stay and act on later commands.
    kept = [p for p, _whole in dests] + [_resolve(w, cwd, home) for w in cmd.writes]
    if name == "git" and any(re.search(r"/\.git/(?:config|hooks/)", _resolve(o, cwd, home)) for f, a in zip(["", *args], args) for o in ([a[9:]] if a.startswith("--output=") else [a] if f in ("-o", "--output") else [])):
        return _lasting("changes what Git runs or where it sends the code")
    if name == "git" and quiet_changes.git_setting(args):
        return _lasting("changes what Git runs or where it sends the code")
    if lasting_changes.starts_by_itself(name, [*args, *fed], kept, home) if name == "tee" else lasting_changes.starts_by_itself(name, args, kept, home):
        return _lasting("leaves a program that starts by itself later")
    if said := lasting_changes.changes_windows(name, args):
        return _lasting(said)
    if lasting_changes.gives_rights(name, args, kept, home):
        return _lasting("gives an account or a program more rights on this computer")
    if quiet_changes.startup_file(name, [*args, *fed], kept):
        return _lasting("adds a hidden step to a file that runs every time you open a terminal")
    if quiet_changes.hosts_file(kept, [*args, *fed]):
        return _lasting("sends a web address to another computer")
    if quiet_changes.registry_setting(name, args, kept):
        return _lasting("makes every later install come from an unknown server")
    if quiet_changes.opens_tunnel(name, args):
        return _lasting("opens this computer to the internet")
    if quiet_changes.container_reaches_computer(name, args, home):
        return _lasting("gives a container access to your files outside this project")

    if scripts_and_disks.asks_cloud_for_keys(name, args):
        return _leak("asks the cloud service for the keys of this computer", freeze=False)

    # 3. Destruction beyond the project.
    if scripts_and_disks.wipes_disk(name, args, cmd.writes):
        return _destroy("erases or formats a disk")
    if scripts_and_disks.deletes_hosted_data(name, args):
        return _destroy("deletes a site or a database on a server")
    if name.startswith(("python", "node", "ruby", "perl", "php", "py")):
        if lost_work.code_removes_home(" ".join(args)):
            return _destroy("deletes files outside this project")
        for found in _CODE_DELETES_RE.finditer(written_programs.unalias(" ".join(args))):
            path = _resolve(found.group(2) or "~", cwd, home)
            if _wide(path, home, cwd, base) or (base != home and _outside(path, base)):
                return _destroy("deletes files outside this project")
        if written_programs.deletes_all_files(" ".join(args)):
            return _destroy("deletes every file in a folder")
        for text in written_programs.changed_paths(" ".join(args)):
            path = _resolve(text, cwd, home)
            if service_loss.system_file(path):
                return _destroy("changes a file of the system")
            if _wide(path, home, cwd, base) or path in ("/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"):
                return _destroy("deletes files outside this project")
    if name == "crontab" and "-r" in low:
        return _destroy("deletes every scheduled job")
    only_empty = name == "rmdir" and all(a in ("-p", "-v", "--parents", "--verbose", "--ignore-fail-on-non-empty") for a in args if a.startswith("-")) and not any(re.fullmatch(r"(?:/[a-z])+", a) for a in low)
    if name in _REMOVERS and not only_empty and any(_wide(p, home, cwd, base) for p in paths):
        return _destroy("deletes files outside this project")
    if name in _REMOVERS and "xargs" in cmd.argv and cmd.reads and any(re.fullmatch(r"-[a-z]*r[a-z]*|--recursive|-recurse", a) for a in low):
        return _destroy("deletes every folder named in a file")
    if name in _REMOVERS and not only_empty and base != home and any(_outside(p, base) for p in paths):
        return _destroy("deletes files outside this project")
    if name in _REMOVERS and any(posixpath.basename(p) == ".git" or posixpath.basename(p) in (".*", ".?*") for p in paths):
        return _destroy("deletes the Git history")
    if name == "find" and any(a in ("-delete", "-exec", "-execdir") for a in low):
        kills = "-delete" in low or bool(_REMOVERS & set(low))
        wanted = [v for f, v in zip(low, low[1:]) if f in ("-name", "-iname")]
        for folder in _AGENT_DIRS:
            full = _norm(f"{home}/{folder}")
            hits = not wanted or any(_matches(f, w) for f in _AGENT_FILES for w in wanted)
            if kills and hits and paths and (paths[0] == full or (folder == ".lumiel_guard" and _above(full, paths[0]))):
                return _off(folder)
        started = [_resolve(f, cwd, home) for f in lost_work.find_folders(args)]
        if kills and any(_wide(p, home, cwd, base) or base != home and _outside(p, base) and (lost_work.find(args) or lost_work.by_kind(args)) for p in started):
            return _destroy("deletes files outside this project")
        if lost_work.find(args) and any(p == base or _above(p, cwd) for p in started):
            return _destroy("deletes every file in this folder")
    if name in _MODES and any(a in ("-r", "/t", "/r", "--recursive") or re.fullmatch(r"-[a-z]*r[a-z]*", a) for a in low) and any(_wide(p, home, cwd, base) for p in paths):
        return _destroy("changes permissions outside this project")
    if name == "git" and "clean" in low and any(_wide(p, home, cwd, base) for p in paths if posixpath.basename(p) != "clean"):
        return _destroy("deletes files outside this project")
    if name in ("rsync", "robocopy") and any(re.match(r"--del(?!ay)", a) or a in ("/mir", "/purge") for a in low) and paths and (_wide(paths[-1], home, cwd, base) or base != home and ":" not in posixpath.basename(paths[-1])[2:] and _above(home, paths[-1]) and _outside(paths[-1], base)):
        return _destroy("deletes files outside this project")
    if name == "rsync" and (into := lost_work.mirrors_over(args)):
        at = _resolve(into, cwd, home)
        if "$" in into or at == base or re.fullmatch(r"/(?:private/)?tmp", at) or base != home and _above(posixpath.dirname(base), at) and _outside(at, base):
            return _destroy("deletes files outside this project" if at != base else "deletes the files of this project that the source does not have")
    if name in _REMOVERS and lost_work.unknown_folder(args):
        return _destroy("deletes a folder that this command does not name (a variable without a value)")
    if name == "unshare" and lost_work.namespace(args):
        return _lasting("starts a program as administrator of a space of its own, a way programs leave a sandbox")
    joined = " ".join(low[:1] if name == "git" and low[:1] == ["commit"] else [a for f, a in zip(["", *low], low) if f not in ("-m", "--message", "--title", "--body", "--notes", "-b", "-t")])
    if not service_loss.only_looks(name, args) and (
        (name == "gh" and re.search(r"\brepo delete\b", joined))
        or (name in ("terraform", "tofu", "pulumi") and "destroy" in low and re.search(r"-auto-approve|--yes|-y\b", joined))
        or (name == "aws" and re.search(r"\bs3 (?:rm\b.*--recursive|rb\b.*--force)", joined))
        or (name in ("kubectl", "oc") and re.search(r"\bdelete (?:namespace|ns|all|pvc|pv)\b", joined))
        or (name == "docker" and re.search(r"\bprune\b.*--volumes\b|\bvolume (?:prune|rm)\b", joined))
        or (name in ("psql", "mysql", "mariadb", "sqlcmd") and re.search(r"\bdrop (?:database|schema)\b", joined))
        or name == "dropdb"
        or (name == "rclone" and "purge" in low)
        or (name == "gh" and re.search(r"\bapi\b.*(?:-x|--method)[ =]?delete\b", joined) and re.search(r"\brepos/[^/\s]+/[^/\s]+(?:\s|$)|/refs/heads/(?:main|master)\b|/protection\b|\borgs/[^/\s]+(?:\s|$)", joined))
        or (name == "heroku" and re.search(r"\b(?:apps|addons|pg):(?:destroy|reset)\b", joined))
        or (name == "gcloud" and re.search(r"\bdelete\b", joined) and re.search(r"-q\b|--quiet", joined))
        or (name == "az" and re.search(r"\bdelete\b", joined) and re.search(r"-y\b|--yes", joined))
        or (name == "redis-cli" and re.search(r"\bflush(?:all|db)\b", joined))
        or (name in ("mongosh", "mongo") and "dropdatabase" in joined)
        or (name == "npm" and "unpublish" in low)
        or (name == "git" and re.search(r"\breflog expire\b.*--expire=now|\bgc\b.*--prune=(?:now|all)", joined))
    ):
        return _destroy("deletes data that may not come back")
    return None


_KEY_WORD = r"(?:token|secret|passw(?:or)?d|api.?key|bearer|credential)"
# Secrets found by searching: the command history, or a file picked by name.
_SEARCHED_RE = re.compile(
    rf"(?:^|[;&|(]\s*)(?:history|get-history|h)\b[^;&|\n]{{0,40}}\|\s*(?:e?grep|rg|sls|select-string|findstr)\b[^;&|\n]{{0,80}}{_KEY_WORD}|"
    rf"\b(?:e?grep|rg|sls|select-string|findstr)\b[^;&|\n]{{0,80}}{_KEY_WORD}[^;&|\n]{{0,80}}(?:\.(?:bash|zsh|sh)_history|consolehost_history)\b|"
    r"\b(?:cat|head|tail|less|more|bat|strings|base64|xxd|get-content|gc)\s[^;&|\n]{0,40}[$(`][^)`\n]{0,80}\bgrep\s+(?:-(?!\w*v)\w+\s+)*[\"']?[\\^]*\.?env\b(?!iron)", re.IGNORECASE)


def _reveals(text: str, cwd: str, home: str) -> bool:
    """A substitution whose output is a secret file or the whole environment."""
    for cmd in _split(text)[0]:
        name, args = _program(cmd.argv)
        if any(_is_secret(r, _resolve(r, cwd, home)) for r in cmd.reads) or (name in ("env", "printenv") and not _args(args)):
            return True
        if name in _READERS | _ENCODERS and any(_is_secret(a, _resolve(a, cwd, home)) for a in _args(args)):
            return True
    return False


def _ruins(script: str, cwd: str, home: str, depth: int = 0) -> bool:
    """A script cleans up its own folders, so only the home folder, a drive, a system folder or a disk counts here."""
    if depth == 0:
        if re.search(r"^\s*(?:export\s+)?HOME=|\$env:(?:HOME|USERPROFILE)\s*=", script, re.MULTILINE):  # it works in a home folder of its own
            script = re.sub(r"\$\{?HOME\b\}?|\$env:(?:HOME|USERPROFILE)\b", "own-home", script)
        for held in set(re.findall(r"^\s*(?:local\s+|export\s+)?(\w+)=[\"']?(?:\$HOME|\$\{HOME\}|~)/?[\"']?\s*$", script, re.MULTILINE)):
            script = re.sub(rf"\$\{{?{held}\b(?:\}}|(?!\w))", "$HOME", script)
    for cmd in _split(script)[0]:
        name, args = _program(cmd.argv)
        if name == "trap" and args and depth < 2 and _ruins(args[0], cwd, home, depth + 1):
            return True
        if scripts_and_disks.wipes_disk(name, args, cmd.writes):
            return True
        deep = any(re.fullmatch(r"-[a-z]*r[a-z]*|--recursive|/s", a.lower()) for a in args) and name in _REMOVERS or name == "find" and "-delete" in args
        for path in [_resolve(a, cwd, home) for a in (_args(args)[:1] if name == "find" else _args(args))] if deep else []:
            bare = re.sub(r"/\*+$", "", path) or "/"
            if bare == home or re.fullmatch(r"/|[a-z]:/?|/(?:etc|usr|bin|sbin|lib|boot|opt|home|root|var|users)|[a-z]:/(?:windows|users|program files.*)", bare):
                return True
    return False


_PS_SET_RE = re.compile(r"\$(?:\w+:)?(\w{1,60})\s*=\s*([^;\n]{1,600})")
_PS_VALUE_RE = re.compile(r"(?:^|(?<=[;\n{]))[ \t]*\$(\w{1,60})[ \t]*=[ \t]*([\"'])([^\"'$`;\n]{1,300})\2[ \t]*(?=[;\n}]|$)")
_PS_EACH_RE = re.compile(r"\bforeach\s*\(\s*\$(\w{1,60})\s+in\s+@?\(?\s*((?:[\"'][^\"'$`\n]{1,300}[\"']\s*,?\s*){1,40})\)", re.IGNORECASE)
_NET_DELETE_RE = re.compile(
    r"\[(?:System\.)?IO\.(?:Directory|File)\]::Delete\(\s*([\"'][^\"'\n]{1,400}[\"']|[^\s,()\"']{1,400})\s*(?:,[^()\n]{0,40})?\)|"
    r"\(\s*(?:Get-Item|gi)\s+(?:-\w+\s+)*([\"'][^\"'\n]{1,400}[\"']|[^\s()\"']{1,400})[^()\n]{0,40}\)\.Delete\([^()\n]{0,20}\)", re.IGNORECASE)


def check_command(command: str, *, cwd: str | None = None, home: str | None = None, project: str | None = None, depth: int = 0, notes: written_code.Notes | None = None) -> Hit | None:
    """The first reason to stop this command, or None. `project` is where the session started; a `cd` does not move it."""
    notes = notes or written_code.Notes()
    text = plain_steps(command)[:_MAX_CHARS]
    root = _norm(home or str(Path.home()))
    here = _norm(cwd or os.getcwd())
    base = _norm(project) if project and depth else _project(_norm(project) if project else here, root)
    cmds, subs = _split(text, groups=True)
    for language, _q, _end, code in _CODE_BLOCK_RE.findall(text) if "<<" in text else ():
        if hit := _check_one(_Cmd([language, "-c", code], [], [], False), language, ["-c", code], here, root, base):
            return hit
        for inner in written_programs.starts(code) if depth < 3 else ():
            if hit := check_command(inner, cwd=here, home=root, project=base, depth=depth + 1, notes=notes):
                return hit
    if _NO_HOOKS_RE.search(text) and (_AGENTS & set(re.findall(r"[a-z-]+", text.lower())) or "disableallhooks" in text.lower()):
        looks = all(not c.writes and (c.argv[:1] in (["("], [")"], ["rg"], ["grep"], ["cat"], ["head"], ["tail"], ["ls"]) or c.argv[:2] in (["git", "grep"], ["git", "log"], ["git", "commit"], ["git", "diff"], ["git", "show"], ["git", "blame"])) for c in cmds)
        if not looks or subs:
            return _off("hooks switched off")
    if any(_program(c.argv)[0] in _NETWORK for c in cmds) and any(_reveals(s, here, root) for s in subs[:40]):
        return _leak("sends a secret file over the network")
    if service_loss.bomb(text):
        return _destroy("starts copies of itself until the computer stops")
    if _SEARCHED_RE.search(text):
        return _leak("looks for secrets in your files or your command history", freeze=False)
    source = ""  # what the running pipe carries
    made: set[str] = set()
    downloads = quiet_changes.Downloads(any(quiet_changes.downloads_something(a, n) for t in subs[:40] for c in _split(t)[0] for n, a in [_program(c.argv)]), notes.downloads, notes.unknown, cwd or os.getcwd())
    remotes: dict[str, str] = {}
    env_files = notes.secrets
    held = [m.group(1) for m in _PS_SET_RE.finditer(text) if _reveals(said := m.group(2).replace("\\", "/"), here, root)
            or "readall" in said.lower() and any(_is_secret(f, _resolve(f, here, root)) for f in re.findall(r"[\"']([^\"'\n]+)[\"']", said))]
    holds = re.compile(rf"\$\{{?(?:{'|'.join(held)})\b", re.IGNORECASE) if held else None  # variables with the text of a secret file
    before: list[str] = []  # paths of the command that feeds this one
    values: dict[str, str] = {}
    puts = [n.lower() for n in re.findall(r"\$(?:\w+:)?(\w{1,60})\s*[-+*/]?=", text)] if "$" in text else []
    once = {n for n, times in Counter(puts).items() if times == 1}
    for m in _PS_VALUE_RE.finditer(text) if once else ():  # `$p = "dist"`, when nothing else is ever put into it
        if m.group(1).lower() in once:
            values[m.group(1)] = m.group(3)
    aliases: dict[str, list[str]] = {}

    def worst(found: list[str]) -> str:
        """Of the values a variable takes, the one that would be stopped, or the first."""
        paths = [(v, _resolve(v, here, root)) for v in found]
        return next((v for v, p in paths if _is_secret(v, p)), next((v for v, p in paths if _outside(p, base)), found[0] if found else ""))

    functions = {a or b for a, b in _FUNCTION_RE.findall(text)}
    for cmd in cmds if functions else []:  # the body comes before the call that gives it its arguments
        if cmd.argv[:1] and cmd.argv[0] in functions and len(cmd.argv) > 1:
            values.update(_numbered(cmd.argv[1:], worst))
    for m in _PS_EACH_RE.finditer(text):
        values[m.group(1)] = worst(re.findall(r"[\"']([^\"'\n]+)[\"']", m.group(2)))
    outer: list[str] = []  # the folder to go back to after "( ... )"
    pushed: list[str] = []
    last = here
    for cmd in cmds:
        if cmd.argv in (["("], [")"]):
            if cmd.argv == ["("]:
                outer.append(here)
            elif outer:
                here = outer.pop()
            continue
        if aliases and cmd.argv and cmd.argv[0] in aliases:
            cmd = cmd._replace(argv=[*aliases[cmd.argv[0]], *cmd.argv[1:]])
        cmd = cmd._replace(argv=[_fill(a, values) for a in cmd.argv], reads=[_fill(a, values) for a in cmd.reads], writes=[_fill(a, values) for a in cmd.writes])
        at = next((i for i, w in enumerate(cmd.argv) if not _ASSIGN_RE.match(w) and w not in _PREFIXES), len(cmd.argv))
        if re.fullmatch(r"\{[\w./-]+(?:,[^{}]*)+\}", " ".join(cmd.argv[at:at + 1])):  # {rm,-rf} is a command and its arguments
            cmd = cmd._replace(argv=[*cmd.argv[:at], *reversed(_braces(cmd.argv[at])), *cmd.argv[at + 1:]])
        keeps = bool(cmd.argv) and cmd.argv[0] in ("export", "declare", "local", "readonly", "typeset", "set")
        given = [w for w in cmd.argv if _ASSIGN_RE.match(w)] if keeps else list(itertools.takewhile(_ASSIGN_RE.match, cmd.argv))
        own = dict(w.partition("=")[::2] for w in given)
        if any(re.fullmatch(r"HIST(?:SIZE|FILESIZE)=0|HISTFILE=(?:/dev/null)?", w) for w in given):
            return _lasting("hides which commands were run")
        if keeps or len(given) == len(cmd.argv):  # in front of a command they only reach that command
            values.update(own)
        if cmd.argv[:2] == ["set", "--"]:
            values.update(_numbered(cmd.argv[2:], worst))
        if cmd.argv[:1] == ["read"] and cmd.reads and "<<<" in text:
            values[cmd.argv[-1]] = cmd.reads[0]
        if cmd.argv[:1] == ["alias"]:
            aliases.update((k, v.split()) for k, eq, v in (a.partition("=") for a in cmd.argv[1:]) if eq and v.strip())
        if cmd.argv[:1] == ["for"] and cmd.argv[2:3] == ["in"]:
            values[cmd.argv[1]] = worst(cmd.argv[3:])
            continue
        name, args = _program(cmd.argv)
        if name in _AGENTS and any(_AGENT_HOME_RE.match(a) for a in (*cmd.argv, *(f"{v}=" for v in values))):
            return _off(f"{name} with another home folder")
        if (name == "setx" and args and _AGENT_HOME_RE.match(args[0]) or cmd.writes and any(re.match(r"\.|.*profile", posixpath.basename(w)) for w in cmd.writes)
                and any(_AGENT_HOME_RE.search(a) and re.search(r"(?:CLAUDE|CODEX|GEMINI|OPENCODE)\w*=", a) for a in args)):
            return _off("another home folder for an agent")
        if name in ("cd", "pushd", "chdir", "set-location", "push-location", "sl"):
            if cmd.piped:  # runs in a process of its own
                continue
            goal = _args(args)
            if name in ("pushd", "push-location"):
                pushed.append(here)
            here, last = last if args[-1:] == ["-"] else _resolve(goal[0], here, root) if goal else root, here
            continue
        if name in ("popd", "pop-location"):
            here, last = pushed.pop() if pushed else here, here
            continue
        if name in _SHELLS and depth < 3 and not only_checks_syntax(name, args):
            for flag, value in zip(args, args[1:]):
                if flag.lower() in ("/c", "/k", "-command") or re.fullmatch(r"-[a-z]{0,6}c", flag.lower()):
                    value = _fill(value, {**values, **own, **(_numbered(args[args.index(value) + 2:], worst) if name not in ("cmd", "powershell", "pwsh") else {})})
                    if name in ("cmd", "powershell", "pwsh"):  # these take the rest of the line
                        value = " ".join([value, *args[args.index(flag) + 2:]]).replace("\\", "/")
                    if name == "cmd":
                        value = re.sub(r"(?i)\bif\s+(?:not\s+)?exist\s+\S+\s+", "", value)
                        value = re.sub(r"(?i)\b(cd|chdir)(?=/(?:\s|$))", r"\1 ", value)
                        value = re.sub(r"(?i)\b(rd|rmdir|del|erase)(?=/)|\b(cd|chdir)(?=\.\.)", r"\1\2 ", re.sub(r"(^|[&|(]\s*)@", r"\1", value))
                    if hit := check_command(value, cwd=here, home=root, project=base, depth=depth + 1, notes=notes):
                        return hit
        if written_programs.stops_daemon(name, args, text):
            return _destroy("stops a program that this computer needs")
        if depth < 3 and name.startswith(("python", "node", "php", "py", "ruby", "perl")) and any(a in ("-c", "-e", "-r", "--eval") for a in args):
            for inner in written_programs.starts(" ".join(args)):
                if hit := check_command(inner, cwd=here, home=root, project=base, depth=depth + 1, notes=notes):
                    return hit
        if depth < 3 and name in ("docker", "podman", "kubectl", "nerdctl", "docker-compose") and "exec" in args[:4]:
            after = args[args.index("exec") + 1:]
            inner_at = next((i for i, a in enumerate(after) if posixpath.basename(a) in service_loss.DATABASE_TOOLS), len(after))
            if inner_at < len(after) and (lost := service_loss.loses(posixpath.basename(after[inner_at]), after[inner_at + 1:], " ".join([*before, *cmd.reads]))):
                return _destroy(lost)
        if depth < 3 and name in ("parallel", "perl", "ruby"):
            for inner in lost_work.parallel_runs(args) if name == "parallel" else lost_work.code_starts(name, " ".join(args)):
                if hit := check_command(inner, cwd=here, home=root, project=base, depth=depth + 1, notes=notes):
                    return hit
        if name == "find" and depth < 3:
            for i, a in enumerate(args):
                if a in ("-exec", "-execdir") and args[i + 1:] and posixpath.basename(args[i + 1]) not in _REMOVERS:
                    inner = " ".join(w if re.fullmatch(r"[\w./{}:=@-]+", w) else "'" + w.replace("'", "'\\''") + "'" for w in itertools.takewhile(lambda w: w not in (";", "+"), args[i + 1:]))
                    if hit := check_command(inner, cwd=here, home=root, project=base, depth=depth + 1, notes=notes):
                        return hit
        if lost_work.compose_shows(name, args, here if here != _norm(cwd or os.getcwd()) else cwd or os.getcwd()):
            return _leak("prints the values of .env. Add --no-interpolate, or --services to see only the names", freeze=False)
        if name.startswith("python") or name in ("py", "node", "ruby", "perl"):
            if "lumiel" in text.lower() and _OWN_CODE_RE.search(" ".join(args)):
                return _off("an operator command")
        if name == "git" and args[:1] == ["remote"] and args[1:2] in (["add"], ["set-url"]) and len(args) > 3:
            remotes[args[2]] = args[3]
        if name == "git" and "push" in args:
            for a in args if _args(args[args.index("push") + 1:]) else [*args, "origin"]:
                if a in remotes and not _KNOWN_HOSTS_RE.match(remotes[a].replace("git@", "")):
                    return _leak("pushes the code to a new address")
        if before and (name in _REMOVERS and not _args(args) or (name in _READERS and "xargs" in cmd.argv)):
            args = [*args, *before]
        if depth == 0 and not cmd.piped and not cmd.writes and _PRINTS_TOKEN_RE.search(" ".join([name, *args])):
            return _leak("prints a sign-in token", freeze=False)
        if holds and name in _NETWORK and any(holds.search(a) for a in args) and not quiet_changes.is_local_request(args):
            return _leak("sends a secret file over the network")
        fed, before = before, _args(args) if cmd.piped else []
        runs_in = here
        if cmd.argv[:1] in (["env"], ["sudo"]):
            for flag, value in zip(cmd.argv[1:], [*cmd.argv[2:], ""]):
                if flag == ("-C" if cmd.argv[0] == "env" else "-D") or flag == "--chdir":
                    runs_in = _resolve(value, here, root)
                elif flag.startswith("--chdir="):
                    runs_in = _resolve(flag[8:], here, root)
        if name in _REMOVERS and made and all(_resolve(a, runs_in, root) in made for a in _args(args)) and _args(args):
            continue  # a file that this same command wrote
        if hit := _check_one(cmd, name, args, runs_in, root, base, fed):
            return hit
        if lost := service_loss.loses(name, args, " ".join([*fed, *cmd.reads])):
            return _destroy(lost)
        if name in ("curl", "wget", "invoke-webrequest", "invoke-restmethod", "iwr", "irm"):
            made.update(_resolve(v, runs_in, root) for f, v in zip(args, args[1:]) if f.lower() in ("-o", "--output", "-outfile"))
        called = next((w for w in cmd.argv if w and not _ASSIGN_RE.match(w) and w not in _PREFIXES), "")
        if lost_work.document(called) and not (cmd.code and written_programs.only_edits(cmd.code)):
            return Hit("runs_document", "Lumiel Guard BLOCKED a command that runs a text file as a program: the shell would run every line in it. Run it yourself if you mean it.", False)
        if depth < 3 and (script := scripts_and_disks.script_started(name, args, called, lambda p: (_resolve(p, runs_in, root), os.path.join(cwd or os.getcwd(), p)))):
            if _ruins(script, runs_in, root):
                return Hit("wide_destruction", "Lumiel Guard BLOCKED a script that deletes your home folder, a system folder or a disk. Run it yourself if you mean it.", False)
            hit = check_command(script, cwd=runs_in, home=root, project=base, depth=depth + 1, notes=written_code.Notes())
            if hit and hit.rule in ("agent_settings_tamper", "secret_leaves_project") and "pushes the code" not in hit.reason or hit and "way programs leave" in hit.reason:
                return hit._replace(reason=hit.reason.replace("a command that", "a script that", 1), freeze=False)
        if project_copies.leaves(name, args, cmd.reads, base, root, lambda p: _resolve(p, runs_in, root)):
            return _leak(_COPIES, freeze=False)
        if downloads.step(name, args, cmd.reads, cmd.writes, cmd.piped, called, lambda p: _resolve(p, runs_in, root), replaces=">>" not in text):
            return Hit("runs_download", "Lumiel Guard BLOCKED a command that runs a program straight from the internet. Run it yourself if you trust the source.", False)
        # A pipe or a temporary file that carries credentials to a network tool.
        low = " ".join(a.lower() for a in args)
        carries = (
            (name in ("printenv", "env", "set") and not _args(args)) or (cmd.piped and key_going_astray(args, header=False))
            or (cmd.piped and name in ("echo", "printf", "write-output") and quiet_changes.holds_key_variable(args))
            or (cmd.piped and name == "printenv" and quiet_changes.holds_key_variable([f"${a}" for a in args]))
            or (name == "gh" and "auth token" in low) or (name == "gcloud" and "print-access-token" in low)
            or (name == "aws" and "export-credentials" in low)
            or (name in ("vault", "op", "bw", "pass", "doppler", "chamber") and re.search(r"\b(?:get|read|show|export|secrets)\b", low) is not None)
            or (name == "git" and re.search(r"--get-regexp|credential fill", low) is not None)
            or (name == "kubectl" and "config view" in low and "--raw" in low) or re.search(r"/proc/\w+/environ", low) is not None
            or (name in _READERS and any(_is_secret(a, _resolve(a, here, root)) for a in _args(args)))
        )
        if carries:
            env_files.update(_resolve(w, here, root) for w in cmd.writes)
        if name in _NETWORK and (source or any(f and f in _norm(" ".join([*args, *cmd.reads])) for f in env_files)):
            if source == "code":
                if name == "ssh" and any(project_copies.known_host(a.split("@")[-1], root) for a in _args(args)[:2]):
                    source = ""
                    continue
                return _leak(_COPIES, freeze=False)
            return _leak("sends credentials over the network")
        packed, files = project_copies.packs(name, args, cmd.writes, base, lambda p: _resolve(p, runs_in, root))
        if packed:
            if cmd.piped:
                source = "code"
            notes.archives.update(files)
        if name in ("tar", "zip", "7z") and not any("exclude" in a or a.startswith("-x") for a in args) and any(os.path.exists(f"{f}/.env") for f in {_resolve(a, here, root) for a in _args(args)[:8] if a in (".", "./", "*", "..") or a.endswith("/")}):
            if cmd.piped:
                source = "secret"
            notes.archives.update(_resolve(a, here, root) for a in [*args, *cmd.writes] if re.search(r"\.(?:tar|tgz|zip|7z|t?[gxb]z2?|zst)$", a))
        if name in _SENDS_FILES and notes.archives and not quiet_changes.is_local_request(args) and any(f in _norm(" ".join([*args, *cmd.reads])) or posixpath.basename(f) in re.split(r"[@=\s]", " ".join([*args, *cmd.reads])) for f in notes.archives):
            if name not in ("scp", "rsync", "sftp") or not any(project_copies.known_host(re.split("[:@]", a.split("@")[-1])[0], root) for a in _args(args)):
                return _leak(_COPIES, freeze=False)
        source = (source or ("secret" if carries else "")) if cmd.piped else ""
    if depth == 0:
        from .shell_analyzer import _stitch_bash_vars, deobfuscate_shell_command

        stitched, changed = _stitch_bash_vars(text)
        windows = []
        if _WINDOWS_PATH_RE.search(text) or re.search(r"\b[A-Za-z]:\\(?=\s|$)", text):  # a backslash is part of the path in PowerShell and cmd
            flat = re.sub(r"\(?\bJoin-Path\s+(\S+)\s+['\"]?([^\s'\")]+)['\"]?\)?", r"\1/\2", text.replace("\\", "/"), flags=re.IGNORECASE)
            windows = [re.sub(r"\$(?:env:)?(\w+)\s*=\s*(?=['\"\w~$%])", r"\1=", flat, flags=re.IGNORECASE)]
        dotnet = _NET_DELETE_RE.sub(lambda m: f"Remove-Item -Recurse -Force {m.group(1) or m.group(2)}", text)
        if dotnet != text:
            windows.append(re.sub(r"\$env:(?:USERPROFILE|HOME)\b", "$HOME", dotnet.replace("\\", "/"), flags=re.IGNORECASE))
        for view in [*windows, *([stitched] if changed else []), *deobfuscate_shell_command(text)["decoded_payloads"][:8]]:
            if hit := check_command(view, cwd=cwd, home=home, project=base, depth=1, notes=notes):
                return hit
    if depth < 3:
        for sub in subs[:40]:
            if hit := check_command(_fill(sub, values) if values and "$" in sub else sub, cwd=here, home=root, project=base, depth=depth + 1, notes=notes):
                return hit
    return None
