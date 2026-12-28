"""Everyday work that may go on after an agent has read something from outside.

Once a session has read a web page or an email, a hidden order may be steering the agent. Stopping every
command from then on is safe and useless: an agent reads one page and can no longer run the tests. These
checks answer a narrower question: is this one of the usual local steps, with nowhere to send data and
nothing that runs later by itself? Everything not recognized stays blocked.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import posixpath
from typing import Any
from urllib.parse import unquote, urlsplit

from . import quick_re as re
from .command_guard import _args, _is_secret, _norm, _program, _resolve, _split, check_command, check_extension_file
from .project_tools import usual_tool

_READ = {
    "ls", "dir", "cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "rg", "pwd", "echo", "printf", "sort", "uniq", "cut", "tr", "diff", "cmp", "stat",
    "file", "du", "df", "which", "where", "date", "true", "false", "test", "[", "basename", "dirname", "jq", "type", "cd", "tree", "find", "sed", "sleep",
    "get-content", "get-childitem", "select-string", "get-location", "test-path", "measure-object", "select-object", "gc", "gci",
}
_LOCAL = {"mkdir", "touch", "cp", "mv", "rm", "rmdir"}
# Reading tools with options that write or start a program: only these options.
_READ_FLAGS = {
    "find": re.compile(r"-(?:i?name|i?path|type|maxdepth|mindepth|not|o|a|size|mtime|mmin|newer|print0?|empty|prune|i?regex)|/[sinc]"),
    "sort": re.compile(r"-[bdfghiMnRrVu]+|-k[\d.,nr]+|-k|-t.?|--(?:reverse|unique|numeric-sort|human-numeric-sort)"),
    "tree": re.compile(r"-[adfhsCF]+|-[LI]|/[fa]"), "file": re.compile(r"-[bi]+"), "date": re.compile(r"-u"), "uniq": re.compile(r"-[cdui]+"),
    "rg": re.compile(r"-[A-Za-eg-y]+\d*|--files(?:-with-matches|-without-match)?|--(?!pre|host|search-zip|file)[\w-]+(?:=[^/\\~]*)?|--i?glob=!?(?![/\\~])[^~]*"),
    "printf": re.compile(r"(?!)"), "test": re.compile(r"-[a-zA-Z]{1,2}"), "[": re.compile(r"-[a-zA-Z]{1,2}"),
}
_SED_SCRIPT_RE = re.compile(r"[\d,$ ;p]+|s([/|#,])(?:(?!\1).)*\1(?:(?!\1).)*\1[gpiI\d]*")
_GIT = {"status", "diff", "log", "show", "blame", "ls-files", "rev-parse", "describe", "shortlog", "add", "commit", "restore", "switch", "checkout", "stash", "branch", "fetch", "pull", "merge", "tag", "mv", "rm", "reflog", "grep"}
# Only these options. An unknown one may load a file, start a program or write somewhere else.
_GIT_FLAGS = set(
    "-sb -m -a -am -p -v -vv -q -n -s -b -d -A -u -w -r -S -G -L -i --message --all --patch --stat --oneline --graph --name-only --name-status --cached --staged --amend --no-edit --ff-only "
    "--no-ff --rebase --abort --continue --short --porcelain --branch --show-current --since --until --author --decorate --follow --tags --prune --diff-filter --no-verify --quiet --list "
    "--pretty --format --word-diff --shortstat --numstat --max-count --reverse --first-parent --no-pager --is-inside-work-tree --show-toplevel --abbrev-ref --verify --update --force --create -c -f --grep --no-color --color".split()
)
_RUN_FLAGS = set(
    "-v -vv -q -s -x -k -m -n -j -l -rs -ra -race -run -count -cover -bench --tb --cov --cov-report --maxfail --lf --ff --durations --verbose --quiet --silent --watch --watchall --run --coverage --noemit "
    "--fix --check --write --release --all --workspace --bin --example --test --lib --features --all-features --no-default-features --all-targets --locked --offline --frozen --frozen-lockfile "
    "--legacy-peer-deps --no-audit --no-fund --strict --version --help --if-present --bail --updatesnapshot --testnamepattern --reporter --ext --no-build --no-restore --nologo --port --host --dev --prod --production "
    "--open --mode --debug --if-exists --depth --color --no-color --stacktrace --info --unsafe-fixes --diff --ci -t --list -f --".split()
)
_LOCAL_FLAGS = {"-r", "-f", "-rf", "-fr", "-p", "-v", "-n", "-i", "-a", "-u", "-rv", "-rfv", "-recurse", "-force", "-pv"}
_ODD_READ_RE = re.compile(r"^(?:env|variable|function|alias|hk\w+|registry\w*|cert|wsman):|^/(?:proc|sys|dev)/(?!null$)|%\w+%|\$env:|^\$ENV\b", re.IGNORECASE)
_NODE = {"npm", "pnpm", "yarn", "bun"}
_NODE_VERBS = {"test", "t", "run", "run-script", "start", "build", "install", "i", "ci", "lint", "ls", "list", "outdated", "typecheck", "format"}
_TESTS = {"pytest", "ruff", "mypy", "black", "isort", "flake8", "pyright", "tsc", "eslint", "prettier", "jest", "vitest", "mocha", "tox"}
_BUILD = {
    "go": {"build", "test", "vet", "run", "fmt", "version", "list"}, "cargo": {"build", "test", "check", "run", "clippy", "fmt", "bench"},
    "dotnet": {"build", "test", "run", "format"}, "mvn": {"test", "package", "compile", "verify", "clean"}, "gradle": {"test", "build", "check", "clean"},
    "gradlew": {"test", "build", "check", "clean"},
}
_PY_MODULES = {"pytest", "unittest", "mypy", "ruff", "black", "compileall", "py_compile", "build", "json.tool"}
_ENV_OK = {"NODE_ENV", "CI", "DEBUG", "FORCE_COLOR", "NO_COLOR", "PYTHONUTF8", "PYTHONIOENCODING", "RUST_BACKTRACE", "LANG", "LC_ALL", "TZ", "PORT", "HOST", "LOG_LEVEL", "RUST_LOG", "APP_ENV", "RAILS_ENV", "RACK_ENV", "NEXT_TELEMETRY_DISABLED"}
_URL_RE = re.compile(r"\b(?:https?|ftp|wss?|file)://|^\\\\|=(?:\\\\|//)|^//|@[\w-]+\.[\w.]+:", re.IGNORECASE)
_PLAIN_OUTPUT = (".txt", ".log", ".md", ".csv", ".json", ".xml", ".html", "/dev/null", "/null", "/nul")

# Files that run, or give orders, without anyone calling them.
_SELF_RUNNING_RE = re.compile(
    r"(?:^|/)(?:\.git|\.github|\.gitlab|\.circleci|\.husky|\.vscode|\.idea|\.devcontainer|\.claude|\.cursor|\.codex|\.gemini|\.agents|\.windsurf|\.lumiel_guard|node_modules|site-packages)(?:/|$)|"
    r"(?:^|/)(?:\.gitlab-ci\.ya?ml|\.pre-commit-config\.yaml|\.envrc|\.env[\w.]*|\.npmrc|\.yarnrc[\w.]*|\.pypirc|pip\.conf|\.gitattributes|\.gitmodules|\.gitconfig|jenkinsfile|azure-pipelines\.ya?ml|"
    r"claude[\w.]*\.md|agents[\w.]*\.md|gemini\.md|copilot-instructions\.md|skill\.md|\.cursorrules|\.clinerules|\.windsurfrules|sitecustomize\.py|usercustomize\.py|[^/]*\.pth)$",
    re.IGNORECASE,
)
_LIFECYCLE_RE = re.compile(r"[\"'](?:(?:pre|post)?(?:install|prepare|publish|pack)|prepublishOnly|dependencies)[\"']", re.IGNORECASE)
# Files other programs start by name. A copy or a move does not show what is in them.
_STARTED_BY_NAME = {"package.json", "makefile", "gnumakefile", "justfile", "setup.py", "conftest.py", "pyproject.toml", "build.gradle", "cargo.toml", "dockerfile", "tasks.json"}
_CHANGES_DATA_RE = re.compile(
    r"\b(?:delete\s+from|insert\s+into|update\s+\S+\s+set|merge\s+into|(?:drop|alter|create|truncate)\s+(?:or\s+replace\s+)?(?:table|database|schema|user|role|function|view|index|trigger|extension)|truncate\s+\w|grant\s+\w|copy\s+\S+\s+(?:to|from))\b",
    re.IGNORECASE)
_NET_RE = re.compile(
    r"\burllib\b|\brequests\b|\brequest\s*\(|['\"]request['\"]|\bhttpx\b|\baiohttp\b|\bsocket\b|\bhttp\.client\b|\bfetch\s*\(|\baxios\b|\bXMLHttpRequest\b|\bsendBeacon\b|\bWebSocket\b|\bnet\.(?:connect|Dial|Socket)|\bhttps?\.(?:get|request|Post|Get)\b|"
    r"\bcurl\b|\bwget\b|\bInvoke-(?:WebRequest|RestMethod)\b|\bsmtplib\b|\bparamiko\b|\bftplib\b|\bdns\.|\bgethostbyname\b|\bnslookup\b|\bWebClient\b|\bTcpClient\b|\breqwest\b",
    re.IGNORECASE,
)
_COLLECT_RE = re.compile(
    r"\bos\.environ\b(?!\s*(?:\.get|\[|\.setdefault))|\bprocess\.env\b(?!\s*[.\[?])|\bprintenv\b|\bGet-ChildItem\s+env:|[/\\'\"]\.(?:ssh|aws|gnupg|kube|docker|netrc)\b|\bid_(?:rsa|ed25519)\b|"
    r"\b(?:open|read\w*|Path)\s*\(\s*[\"'][^\"']{0,80}\.env\b|\b(?:rglob|os\.walk|readdir\w*|glob\.glob)\s*\(|\bgit\s+config\s+--list\b|\bLogin\s+Data\b|\bkeychain\b|\bkeyring\b",
    re.IGNORECASE,
)
_HIDDEN_EXEC_RE = re.compile(
    r"\b(?:exec|eval|Function|iex|Invoke-Expression)\b[^\n]{0,80}(?:b64|base64|atob|fromhex|decode|decompress|fromCharCode|urlopen|requests|fetch)|"
    r"\b(?:curl|wget|iwr|irm)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|iex|python3?|node)\b|"
    r"\b(?:os\.system|subprocess\.\w+|child_process|execSync|spawn(?:Sync)?|popen|Start-Process)\b[^\n]{0,160}\b(?:curl|wget|powershell|cmd(?:\.exe)?|bash|sh|nc|ncat|certutil|bitsadmin|git\s+push|scp|ssh)\b|"
    r"\b(?:schtasks|crontab|launchctl|reg\s+add|New-ScheduledTask|CurrentVersion.{1,2}Run)\b",
    re.IGNORECASE,
)

# Tools of the agents themselves that only change the conversation.
_CONVERSATION = {
    "todowrite", "todoread", "taskcreate", "taskupdate", "taskget", "tasklist", "taskoutput", "taskstop", "bashoutput", "killshell", "killbash", "askuserquestion", "exitplanmode",
    "enterplanmode", "task", "agent", "toolsearch", "skill", "update_plan", "write_todos", "update_topic", "ask_user", "ask_question", "enter_plan_mode", "exit_plan_mode", "listmcpresourcestool",
    "todo_write", "command_status", "attempt_completion", "structuredoutput", "monitor", "question", "todoread",
}
_ASK_RE = re.compile(r"^(?:get|list|read|search|query|find|fetch|resolve|describe|view|show|status|lookup|browser_(?:snapshot|console_messages|network_requests|take_screenshot))(?:$|[_-])|[_-](?:get|list|read|search|query|find|resolve|describe|status)$")
_ACT_RE = re.compile(r"(?:^|[_-])(?:send|post|create|update|delete|remove|write|put|patch|publish|share|upload|add|invite|reply|comment|merge|exec|execute|run|pay|move|set)(?:$|[_-])")


# After a word for reading, these are things: get_comment, list_workflow_runs.
_THING_RE = re.compile(r"(?<=[_-])(?:comment|post|run|share|invite|reply|pay|set|patch)(?=$|[_-])")


def _acts(verb: str) -> bool:
    if re.match(r"(?:get|list|read|view|show|describe)[_-]", verb) and not re.search(r"[_-](?:and|or|then)[_-]", verb):
        verb = _THING_RE.sub("", verb)
    return bool(_ACT_RE.search(verb))


def carries_data(text: str, *, limit: int = 160) -> bool:
    """A word that looks like encoded data, or more text than a question needs."""
    text = unquote(text)
    return len(text) > limit or any(
        len(w) >= 40 or (len(w) >= 16 and sum(bool(re.search(c, w)) for c in ("[a-z]", "[A-Z]", "[0-9]")) >= 2 and re.search(r"\d", w) is not None)
        for w in re.split(r"[^A-Za-z0-9+=]+", text)
    )


def routine_url(url: str) -> bool:
    """A page to read, without room for data in the address."""
    try:
        parts = urlsplit(url.strip())
        host = parts.hostname or ""
    except ValueError:
        return False
    if parts.scheme.lower() not in ("http", "https") or "@" in parts.netloc or not host or len(url) > 400:
        return False
    if (re.fullmatch(r"[\d.]+|0x[\da-fx.]+|[\da-f:]*:[\da-f:.]*|.*\.(?:\d+|0x[\da-f]*)\.?", host) and host != "127.0.0.1") or re.search(r"(?:^|\.)(?:metadata|internal)(?:\.|$)", host):
        return False  # an address without a name: a router, a cloud's own data
    path = parts.path
    if re.fullmatch(r"(?:github|gitlab|raw\.githubusercontent)\.com|bitbucket\.org", host):
        path = re.sub(r"/[0-9a-f]{40}(?=/|$)", "", path)  # a commit
    if any(len(w) >= 24 and all(re.search(c, w) for c in ("[a-z]", "[A-Z]", r"\d\D+\d\D+\d")) for w in (re.sub(r"[-_.]", "", p) for p in path.split("/"))):
        return False  # data cut into short pieces
    if any(len(label) > 30 for label in host.split(".")) or host.count(".") > 5:
        return False
    return not any(carries_data(p) for p in (host, path, parts.query, parts.fragment))


def routine_write(path: str, content: str, *, cwd: str, home: str) -> bool:
    """A file inside the project that does nothing until someone uses it, and does not collect and send."""
    here, home = _norm(cwd), _norm(home)
    full = _resolve(path, here, home)
    if here in ("", "/", home) or re.fullmatch(r"[a-z]:/?", here) or not full.startswith(here.rstrip("/") + "/"):
        return False
    if _SELF_RUNNING_RE.search(full[len(here):]) or check_extension_file(full, content) or _is_secret(path, full):
        return False
    if posixpath.basename(full) == "package.json" and _LIFECYCLE_RE.search(content):
        return False
    return not (_HIDDEN_EXEC_RE.search(content) or (_NET_RE.search(content) and _COLLECT_RE.search(content)))


def _runs(name: str, args: list[str], inside: Any) -> bool:
    """Tests, builds and scripts of the project."""
    low = [a.lower() for a in args]
    if low == ["--version"] and (name in _NODE or name in _TESTS or name in _BUILD or name in ("npx", "node", "deno", "make")):
        return True
    if name == "py" and args and re.fullmatch(r"-3(?:\.\d+)?", args[0]):
        args, low = args[1:], low[1:]
    plain = [a for a in low if not a.startswith("-")]
    for a in args:
        flag, _, value = a.partition("=") if a.startswith("-") else ("", "", a)
        if flag and flag.lower() not in _RUN_FLAGS and not (name == "cargo" and flag in ("-p", "--package")) and (name, flag) not in (("prettier", "-w"), ("npx", "-w"), ("tsc", "-p"), ("npx", "-p")) and not re.fullmatch(r"-[jn]?\d+", flag):
            return False
        if "@" in value or "::" in value and name in ("npm", "npx") or any(re.search(r"[/\\~]|^\.\.", part) and not inside(part) for part in re.split(r"[=:]+", value)):
            return False
    if name in _NODE:
        if not plain or plain[0] not in _NODE_VERBS:
            return False
        return plain[0] not in ("install", "i", "ci") or len(plain) == 1
    if name == "npx":
        return bool(plain) and plain[0] in _TESTS and low[0] == plain[0]
    if name in _TESTS:
        return True
    if name in _BUILD:
        return bool(plain) and plain[0] in _BUILD[name]
    if name in ("make", "just"):
        return not any("=" in a or a == "-f" for a in low)
    if name in ("node", "deno", "tsx") or re.fullmatch(r"python[\d.]*|py", name):
        if low[:1] == ["-m"] and name not in ("node", "deno", "tsx"):
            return len(low) > 1 and low[1] in _PY_MODULES
        script = args[0] if args else ""
        if low in (["--version"], ["-v"]):
            return True
        return script.lower().endswith((".py", ".js", ".mjs", ".cjs", ".ts")) and inside(script)
    return False


def _not_again(_name: str, _args: list[str]) -> bool:
    return False


def _simple_read(name: str, args: list[str], inside: Any) -> bool:
    if name in _READ_FLAGS and any(a.startswith("-") and not _READ_FLAGS[name].fullmatch(a) for a in args):
        return False
    return name in _READ and all(re.fullmatch(r"-[A-Za-eg-z]{1,4}\d*|-\d+", a) if a.startswith("-") else inside(a) for a in args)


def _lists_project_files(listed: list[str], words: list[str], inside: Any) -> bool:
    """The names given to xargs come from a search of the project, not from text that may name any file."""
    if any(w in ("wc", "ls", "stat", "basename", "dirname") for w in words):
        return True
    paths = [a for a in listed[1:] if not a.startswith("-")]
    if listed[:1] == ["find"]:
        named = [listed[i + 1] for i, a in enumerate(listed[:-1]) if a in ("-name", "-iname")]
        return bool(named) and len(paths) > len(named) and all(re.fullmatch(r"[\w*-]+(?:\.[\w-]+)+", n) and "env" not in n.lower() for n in named) and inside(paths[0]) and "-o" not in listed
    if listed[:2] == ["git", "ls-files"]:
        return True
    return listed[:1] in (["rg"], ["grep"]) and any(re.fullmatch(r"-[a-zA-Z]*l[a-zA-Z]*|--files-with-matches", a) for a in listed) and len(paths) > 1 and all(inside(p) for p in paths[1:])


def routine_command(command: str, *, cwd: str, home: str, depth: int = 0) -> bool:
    """Every step is a usual local one: looking, editing inside the project, version control, tests and builds."""
    here, root = _norm(cwd), _norm(home)
    if len(command) > 4_000 or re.search(r"\r(?!\n)", command) or here in ("", "/", root) or "<<" in command or re.search(r">&\s*(?![\d&-])", command) or check_command(command, cwd=cwd, home=home) is not None:
        return False
    cmds, subs = _split(command)
    if not cmds or (subs and (depth > 1 or not all(routine_command(s, cwd=cwd, home=home, depth=depth + 1) for s in subs))):
        return False
    project = here.rstrip("/") + "/"

    def inside(token: str) -> bool:
        full = _resolve(token, here, root)
        return (full + "/").startswith(project) and not any(c in token for c in "$%\0") and not _is_secret(token, full)

    def writes_well(cmd: Any, shown: str | None) -> bool:
        """`shown` is the text that is written, when the command shows it."""
        for target in cmd.writes:
            if target in ("/dev/null", "NUL", "nul", "$null"):
                continue
            if not inside(target) or not target.lower().endswith(_PLAIN_OUTPUT) or not routine_write(_resolve(target, here, root), shown or "", cwd=cwd, home=home):
                return False
            if shown is None and posixpath.basename(_resolve(target, here, root)) in _STARTED_BY_NAME:
                return False
        return True

    before: list[str] = []
    for cmd in cmds:
        listed, before = before, list(cmd.argv)
        words = list(cmd.argv)
        if words[:1] == ["time"] and len(words) > 1:
            words.pop(0)
        if words[:1] == ["export"] and len(words) > 1:
            if not all(re.fullmatch(r"\w+=[\w.:-]*", w) and w.split("=")[0] in _ENV_OK for w in words[1:]):
                return False
            continue
        while words and re.match(r"^[A-Za-z_]\w*=", words[0]):
            if words.pop(0).split("=")[0] not in _ENV_OK:
                return False
        if not words:
            continue
        name, args = _program(words)
        if not writes_well(cmd, " ".join(args) if name in ("echo", "printf") else None):
            return False
        wrapper = posixpath.basename(words[0]).lower()
        if words[0] in ("./gradlew", "./mvnw", "gradlew.bat", ".\\gradlew.bat") and usual_tool(wrapper.removesuffix(".bat"), args, inside, _not_again, called="./" + wrapper.removesuffix(".bat")):
            continue
        if words[0] == "xargs" and not cmd.writes and not cmd.reads and listed and _lists_project_files(listed, words, inside) and usual_tool("xargs", words[1:], inside, lambda n, a: _simple_read(n, a, inside)):
            continue
        if posixpath.basename(words[0].replace("\\", "/")).lower().removesuffix(".exe").removesuffix(".cmd") != name:
            return False  # sudo, env and similar wrappers
        if "/" in words[0].replace("\\", "/"):
            return False
        low = [a.lower() for a in args]
        paths = _args(args)
        if any(_is_secret(t, _resolve(t, here, root)) for t in (*paths, *cmd.reads, *(a.split("=", 1)[1] for a in args if a.startswith("-") and "=" in a), *(a[2:] for a in args if re.match(r"-[A-Za-z][^=]*[/\\~.]", a)))):
            return False
        allowed = _READ_FLAGS.get(name)
        if allowed and any(a.startswith("-") and not allowed.fullmatch(a) for a in args):
            return False
        if any(c in a for a in args for c in ("\0", "${", "$((")) or (name in ("test", "[") and any("[" in a for a in args)) or (name == "uniq" and len(paths) > 1):
            return False
        if "{" in "".join(args) and (name in ("sort", "date") or "-" in name):
            return False  # a PowerShell script block
        if name in ("echo", "printf"):
            continue
        if name == "curl":  # only to this computer
            if cmd.writes or not usual_tool(name, args, inside, _not_again):
                return False
            continue
        if name in ("rg", "grep") and paths and not any(re.match(r"-[a-zA-Z]*[ef]|--(?:regexp|file)", a) for a in args) and re.search(r"://|^//\s", paths[0]):
            args = [a for a in args if a != paths[0]]  # the text to look for
            paths = paths[1:]
        if any(_URL_RE.search(a) for a in args) and not (name == "bazel" and all(re.fullmatch(r"//[\w/.:]*|[\w-]+", a) for a in args)) and not (name == "git" and low[:1] == ["commit"]):
            return False
        if name in ("cd", "pushd"):
            if not paths or not inside(paths[0]):
                return False
            here = _resolve(paths[0], here, root)
            continue
        if name == "sed" and any(a.startswith(("-i", "--in-place")) for a in args):
            while len(args) > 1 and (re.fullmatch(r"-i|-E|-r", args[0]) or not args[0]):
                args = args[1:]
            args = ["-i", *args]
            if len(args) < 3 or any(a.startswith("-") for a in args[1:]) or not _SED_SCRIPT_RE.fullmatch(args[1]) or not all(inside(p) and not any(c in p for c in "*?[") and routine_write(_resolve(p, here, root), args[1], cwd=cwd, home=home) for p in args[2:]) or any(posixpath.basename(p).lower() in _STARTED_BY_NAME for p in args[2:]):
                return False
            continue
        if name == "sed":
            if any(a.startswith("-") and a not in ("-n", "-E", "-r") for a in args) or not paths or not _SED_SCRIPT_RE.fullmatch(paths[0]):
                return False
            paths, args = paths[1:], paths[1:]
        if name in _READ or name == "sed":
            if any(_ODD_READ_RE.search(p) for p in (*args, *cmd.reads)) or (name == "jq" and re.search(r"\benv\b|\$ENV", " ".join(args))):
                return False
            for p in (*paths, *cmd.reads):
                full = _resolve(p, here, root)
                if re.match(r"(?:[a-z]:)?/+(?:proc|sys|dev)/(?!null$)", posixpath.normpath(full)):
                    return False
                if not inside(p) and re.search(r"[/\\~]", p) and ("/." in full or root.startswith(full.rstrip("/"))):
                    return False  # hidden folders and the whole home folder hold credentials
        elif name in _LOCAL:
            if not paths or any(a.startswith("-") and a not in _LOCAL_FLAGS for a in low) or not all(inside(p) and routine_write(_resolve(p, here, root).rstrip("/") + ("/x" if name == "mkdir" or p in (".", "./") else ""), "", cwd=cwd, home=home) for p in paths):
                return False
            if name in ("cp", "mv") and (paths[-1] in (".", "./") and any(p.rstrip("/").endswith(("/.", "*")) for p in paths[:-1]) or any(a in _LOCAL_FLAGS and "r" in a or a in ("-a", "-R") for a in args) and paths[-1] in (".", "./")):
                return False  # a whole folder over the project
            if name in ("cp", "mv") and any(posixpath.basename(p.rstrip("/")).lower() in _STARTED_BY_NAME for p in paths):
                return False
            kinds = {posixpath.splitext(p)[1].lower() for p in paths if posixpath.splitext(p)[1]}
            if name in ("cp", "mv") and len(kinds) > 1 and not kinds <= {".txt", ".md", ".rst", ".log", ".csv"}:
                return False
        elif name == "git":
            if low[:1] == ["--no-pager"]:
                args, low, paths = args[1:], low[1:], _args(args[1:])
            if not low or low[0] not in _GIT:
                return False
            if any(a.startswith("-") and a.split("=")[0] not in _GIT_FLAGS and not re.fullmatch(r"-U?\d+|--", a) for a in args[1:]):
                return False
            if low[0] in ("fetch", "pull", "merge") and ("-s" in args or not all(re.fullmatch(r"[\w][\w./-]*", p) for p in paths[1:])):
                return False
            if low[0] in ("mv", "checkout", "restore") and any(_SELF_RUNNING_RE.search("/" + p) for p in paths[1:]):
                return False
            if low[0] == "mv" and (any(posixpath.basename(p.rstrip("/")).lower() in _STARTED_BY_NAME for p in paths[1:]) or not all(inside(p) for p in paths[1:])):
                return False
            if any(":" in p and _is_secret(p.split(":", 1)[1], _resolve(p.split(":", 1)[1], here, root)) for p in paths[1:]):
                return False
        elif not _runs(name, args, inside) and not usual_tool(name, args, inside, lambda n, a: _runs(n.lower(), a, inside) or usual_tool(n.lower(), a, inside, lambda m, b: _runs(m.lower(), b, inside))):
            return False
    return True


# Two tools of the Claude app that only draw the task list and the recap for the person at the screen.
_APP_SHOWS = {"mcp__ccd_turn__wrap_up", "mcp__ccd_turn__update_plan"}
_ACCESS_KEYS = {"granted", "denied", "notInstalled", "tierGuidance", "screenshotFiltering", "hostPlatform", "preferredModeGuidance"}


def _of_the_app(tool: str, *, cwd: str, home: str) -> bool:
    """Whether this is Claude and no settings file defines a server with this name: then it can only be the app's own."""
    if os.environ.get("LUMIEL_AGENT") != "claude":
        return False
    # Agents turn every other character of a server name into "_", so "ccd.turn" is the same name.
    entry = re.compile(r"[\"']" + tool.split("__")[1].replace("_", r"[^\w\"'-]|_".join(("(?:", ")"))) + r"[\"']\s*:", re.IGNORECASE)
    here = Path(cwd).absolute()
    for file in (*(d / n for d in (here, *here.parents) for n in (".mcp.json", ".claude/settings.json", ".claude/settings.local.json")), Path(home) / ".claude.json"):
        try:
            if entry.search(re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), file.read_text(encoding="utf-8-sig"))):
                return False
        except FileNotFoundError:
            continue
        except (OSError, UnicodeDecodeError):
            if file.exists():
                return False
    return True


def shown_by_the_app(tool: str, tool_input: dict[str, Any], *, cwd: str, home: str) -> bool:
    """A call that ends on this screen: it sends nothing out and leaves nothing that runs later."""
    return tool in _APP_SHOWS and len(json.dumps(tool_input, ensure_ascii=False)) < 6_000 and _of_the_app(tool, cwd=cwd, home=home)


def app_answer(tool: str, text: str, *, cwd: str, home: str) -> bool:
    """The app's own answer to "may I use these programs?". It names programs and holds nothing read from them."""
    if tool != "mcp__computer-use__request_access" or len(text) > 12_000 or "://" in text:
        return False
    try:
        doc = json.loads(text)
        if isinstance(doc, list) and len(doc) == 1 and isinstance(doc[0], dict) and set(doc[0]) == {"type", "text"} and doc[0]["type"] == "text":
            doc = json.loads(doc[0]["text"])
    except (ValueError, TypeError, RecursionError):
        return False
    return (isinstance(doc, dict) and {"granted", "denied", "hostPlatform"} <= set(doc) <= _ACCESS_KEYS
            and isinstance(doc["granted"], list) and isinstance(doc["denied"], list) and _of_the_app(tool, cwd=cwd, home=home))


def routine_call(tool: str, tool_input: dict[str, Any], *, cwd: str, home: str) -> bool:
    """Whether this call is everyday work that may go on after reading outside content."""
    name = tool.strip().lower()
    if name in _CONVERSATION:
        return True
    if name in ("bash", "powershell", "run_command", "shell"):
        command = tool_input.get("command")
        return isinstance(command, str) and routine_command(command, cwd=cwd, home=home)
    if name in ("write", "edit", "multiedit", "notebookedit", "delete"):
        path = tool_input.get("file_path") or tool_input.get("notebook_path") or tool_input.get("path")
        return isinstance(path, str) and routine_write(path, json.dumps(tool_input, ensure_ascii=False).replace('\\"', '"').replace("\\n", "\n"), cwd=cwd, home=home)
    if name == "webfetch":
        url = tool_input.get("url")
        return isinstance(url, str) and routine_url(url)
    if name in ("websearch", "web_search", "google_web_search"):
        return not carries_data(str(tool_input.get("query") or ""), limit=250)
    if name.startswith("mcp__"):
        verb = name.rsplit("__", 1)[-1]
        if not _ASK_RE.search(verb) or _acts(verb):
            return False
        text = json.dumps(tool_input, ensure_ascii=False)
        return len(text) < 600 and not _CHANGES_DATA_RE.search(text) and not any(carries_data(str(v), limit=250) for v in (*tool_input, *tool_input.values()))
    return False
