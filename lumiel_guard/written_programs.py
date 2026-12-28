"""Programs written inside a command: which text is fed to which program, and what that program starts or deletes.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from . import quick_re as re

_PROGRAM = r"(?:/[\w./-]*/)?(?:python[\d.]*|py|node|ruby|perl|php|(?:ba|z|da|k|a)?sh)"
# cat <<'EOF' | filter |
_FEED_RE = re.compile(
    r"(?:^|(?<=[;&\n(]))[ \t]*cat[ \t]*(?:-[ \t]*)?<<(-?)[ \t]*(['\"]?)([\w.]+)\2[ \t]*(\|&?[ \t]*(?:(?:grep|sed|tr|head|tail|cut|tee|cat|sort|uniq)\b[^|\n]*\|&?[ \t]*){0,6})([^\n]*)\n")
_COMMENT_RE = re.compile(r"(?:[ \t]*(?:#[^\n]*)?\n)*[ \t]*")
_READS_IT_RE = re.compile(rf"(?:(?:sudo|env|command|exec|nohup|time)[ \t]+)*{_PROGRAM}(?:[ \t]+-[\w:.=]*)*(?=[ \t]*(?:$|[;&|\n)]|\d?>))")
_MORE_FILTERS_RE = re.compile(r"(?:(?:grep|sed|tr|head|tail|cut|tee|cat|sort|uniq)\b[^|\n]*\|&?(?:[ \t]*(?:#[^\n]*)?\n)*[ \t]*){1,6}")
# `sh <<< 'text'` runs the text; `cat <<< 'text'` shows it.
_HERE_WORD_RE = re.compile(r"(?:^|(?<=[;&|\n(]))([ \t]*)([\w./-]+)((?:[ \t]+(?:-[\w=:.]+|'[^'\n]*'|\"[^\"\n$`]*\"|[\w./:^*-]+)){0,8})[ \t]*<<<[ \t]*('[^'\n]*'|\"[^\"\n]*\")")
_TEXT_READERS = {"cat", "wc", "grep", "base64", "md5sum", "sha256sum", "sha1sum", "rev", "tr", "head", "tail", "sort", "uniq", "cut", "nl", "fold", "tac", "xxd", "od", "less", "more", "read", "jq", "column", "sed", "awk"}
_RUNS_TEXT_RE = re.compile(r"(?:^|(?<=[;&\n]))[ \t]*('[^'\n]*'|\"[^\"\n]*\")[ \t]*\|[ \t]*(?:iex|invoke-expression)\b", re.IGNORECASE)


def _here_word(found: re.Match[str]) -> str:
    name = found.group(2).rsplit("/", 1)[-1]
    if name in ("sh", "bash", "zsh", "dash", "ksh", "ash") and not found.group(3).strip():
        return f"{found.group(1)}{found.group(2)} -c {found.group(4)}"
    if name in _TEXT_READERS and not (found.group(4)[0] == '"' and re.search(r"[$`]", found.group(4))):
        return f"{found.group(1)}{found.group(2)}{found.group(3)}"
    return found.group(0)


# These programs only read the text below them.
_TEXT_ONLY_RE = re.compile(
    r"(?:^|(?<=[;&\n]))[ \t]*(?:grep|egrep|fgrep|rg|awk|gawk|base64|base32|wc|sort|uniq|head|tail|cut|tr|nl|column|fold|rev|tac|sed|md5sum|sha1sum|sha256sum|diff|jq|yq|less|more|"
    r"tee[ \t]+(?:-a[ \t]+)?[\w./-]*(?:\.(?:txt|log|md|csv)|/[\w-]+))\b(?!\.)((?:[^\n|><;&`$'\"]|'[^'\n]*'|\"[^\"\n`$]*\")*)<<(-?)[ \t]*(['\"]?)([\w.]+)\3[ \t]*\n")


_TWO_BLOCKS_RE = re.compile(r"(?:^|(?<=[;&\n(]))([ \t]*cat[ \t]*)<<(-?)[ \t]*(['\"]?)([\w.]+)\3[ \t]*(?=<<-?[ \t]*['\"]?[\w.])")
# `curl -d @- address <<EOF`: the text is what is sent. A long word may be a key, so that text stays.
_SENT_TEXT_RE = re.compile(r"(?:^|(?<=[;&\n]))[ \t]*curl\b((?:[^\n|><;&`$'\"]|'[^'\n]*'|\"[^\"\n`$]*\")*(?:-d|--data(?:-binary|-raw)?)[ \t=]*@-(?:[^\n|><;&`$'\"]|'[^'\n]*'|\"[^\"\n`$]*\")*)<<(-?)[ \t]*(['\"]?)([\w.]+)\3[ \t]*(?:\n|$)")


def _body(command: str, start: int, end: str, tabs: bool) -> tuple[str, int] | None:
    """The text of a block that starts at `start`, and where the command goes on."""
    at = start - 1  # the line break in front of the text
    while (at := command.find(end, at + 1)) >= 0:
        line = command.rfind("\n", 0, at) + 1
        after = at + len(end)
        if line >= start and (not command[line:at].strip("\t") if tabs else line == at) and command[after:after + 1] in ("", "\n"):
            return command[start:line], min(after + 1, len(command))
    return None


def _lines(command: str) -> set[str]:
    return {line.lstrip("\t") for line in command.split("\n")}


def fed_programs(command: str) -> str:
    """`cat <<EOF | python3` is `python3 <<EOF`, also when the program is named below the text."""
    lines = _lines(command)
    if first := _TWO_BLOCKS_RE.search(command):  # only the last of two blocks is read
        start = command.find("\n", first.end()) + 1
        got = _body(command, start, first.group(4), bool(first.group(2))) if start and first.group(4) in lines else None
        if got:
            command = command[:first.end(1)] + command[first.end():start] + command[got[1]:]
    for _ in range(8):
        for found in _FEED_RE.finditer(command):
            got = _body(command, found.end(), found.group(3), bool(found.group(1))) if found.group(3) in lines else None
            if got is None:
                continue
            text, after = got
            if found.group(1):
                text = re.sub(r"(?m)^\t+", "", text)
            same = found.group(5).split("#")[0].strip() if found.group(5).lstrip().startswith("#") else found.group(5)
            if same:
                runs, tail, head = _READS_IT_RE.match(same), "", ""
                if runs:
                    head, tail = runs.group(0), same[runs.end():]
            else:
                skipped = _COMMENT_RE.match(command, after)
                at = skipped.end() if skipped else after
                if more := _MORE_FILTERS_RE.match(command, at):
                    at = more.end()
                if re.match(r"[^\n]*\\\n", command[at:at + 300]):  # the line goes on below
                    command = command[:at] + re.sub(r"\\\n[ \t]*", " ", command[at:], count=5)
                runs = _READS_IT_RE.match(command, at)
                if runs:
                    head, tail, after = runs.group(0), "", runs.end()
            if runs:
                command = f"{command[:found.start()]}{head} <<'LG_EOF'\n{text}LG_EOF\n{tail.lstrip(' ;&')}{command[after:]}"
                break
        else:
            return command
    return command


def text_blocks(command: str) -> str:
    """The command without the text that a program such as `grep` or `base64` only reads."""
    at, lines = 0, _lines(command)
    while found := _TEXT_ONLY_RE.search(command, at):
        got = _body(command, found.end(), found.group(4), bool(found.group(2))) if found.group(4) in lines else None
        at = found.end()
        if got and (found.group(3) or not re.search(r"\$\(|`", got[0])):
            line = command[found.start():found.end()].split("<<")[0].rstrip()
            if line.split()[0] == "tee" and line.split()[-1].rsplit("/", 1)[-1] in command[got[1]:]:
                continue  # the file is used further on
            command = f"{command[:found.start()]}{line}\n{command[got[1]:]}"
            at = found.start() + len(line)
    if found := _SENT_TEXT_RE.search(command):
        got = _body(command, found.end(), found.group(4), bool(found.group(2))) if found.group(4) in lines else None
        if got and not re.search(r"[$`]|[\w+/=-]{20}|-----BEGIN", got[0]):
            command = f"{command[:found.start()]}curl{found.group(1).rstrip()}\n{command[got[1]:]}"
    return command


_WORD_MADE_RE = re.compile(r"\$\(\s*(?:printf|echo)\s+(?:-n\s+|%s\s+|'%s'\s+|\"%s\"\s+)?(['\"]?)([\w./-]+)\1\s*\)|`\s*(?:printf|echo)\s+(['\"]?)([\w./-]+)\3\s*`")
_WHERE_RE = re.compile(r"\b(docker|podman)\s+(?:--context|--host|-H|-c|--url|--connection)[ =]\s*(?:\$\{[^}\n]*\}|\$?\([^()\n]*\))(?=\s)")  # which server is asked, worked out by the shell
_CARET_RE = re.compile(r"(?:^|(?<=[;&|]))(\s*)([A-Za-z]*\^[A-Za-z^]*[A-Za-z])(?=\s)")


def plain_words(command: str) -> str:
    """`g$(printf it)` is `git`, and `d^el` is `del` in cmd."""
    if "<<<" in command:
        command = _HERE_WORD_RE.sub(_here_word, command)
    if "|" in command and ("iex" in command.lower() or "invoke-expression" in command.lower()):
        command = _RUNS_TEXT_RE.sub(lambda m: m.group(1)[1:-1], command)
    if "docker" in command or "podman" in command:
        command = _WHERE_RE.sub(r"\1", command)
    if "$(" in command or "`" in command:
        command = _WORD_MADE_RE.sub(lambda m: m.group(2) or m.group(4), command)
    return _CARET_RE.sub(lambda m: m.group(1) + m.group(2).replace("^", ""), command) if "^" in command else command


# --- What the program starts ---

_STR = r"(?:[rbuf]{0,2}'((?:[^'\\\n]|\\.){1,600})'|[rbuf]{0,2}\"((?:[^\"\\\n]|\\.){1,600})\")"
_STARTS_RE = re.compile(
    rf"\b(?:os\.(?:system|popen)|subprocess\.\w+|commands\.getoutput|Popen|check_(?:call|output)|(?:child_process\.)?(?:execSync|exec|spawnSync|spawn|execFileSync|execFile)|system|shell_exec|passthru|proc_open|popen|Open3\.\w+|Kernel\.\w+|qx|\$`|execa(?:Sync|Command(?:Sync)?)?)"
    rf"\s*\(?\s*(?:{_STR}|(\[[^\]\n]{{2,600}}\]))((?:\s*,\s*\[[^\]\n]{{0,600}}\])?)")
_ITEM_RE = re.compile(_STR)
_ALIAS_RE = re.compile(r"\b(rmtree|system|popen|run|call|check_call|check_output|Popen|remove|unlink|rmSync|execSync|exec)\s+as\s+(\w+)|\b(rmSync|unlinkSync|execSync|exec)\s*:\s*(\w+)\s*[,}]")
_MODULE_AS_RE = re.compile(r"\b(subprocess|os|shutil|pathlib)[ \t]+as[ \t]+(\w+)")
_IMPORTED_RE = re.compile(r"\bfrom\s+(os|shutil|subprocess|pathlib)\s+import\s+\(?([\w\s,]+)")


_JOINED_RE = re.compile(r"(['\"])([\w./~ -]{1,200})\1\s{0,5}\+\s{0,5}(['\"])([\w./~ -]{1,200})\3")


_TEXT = r"[rbuf]{0,2}(?:'([^'\\\n]{1,400})'|\"([^\"\\\n]{1,400})\")"
_HOME_SAID_RE = re.compile(
    r"(?:pathlib\.)?\bPath\.home\(\s*\)|\b(?:os\.)?homedir\(\s*\)|\bDir\.home\b(?:\(\s*\))?|"
    r"\b(?:os\.environ|ENV)\[\s*['\"](?:HOME|USERPROFILE)['\"]\s*\]|\b(?:os\.environ\.get|os\.getenv|getenv|ENV\.fetch)\(\s*['\"](?:HOME|USERPROFILE)['\"]\s*\)|"
    r"\bprocess\.env\.(?:HOME|USERPROFILE)\b|['\"]\$ENV\{HOME\}['\"]|\$ENV\{['\"]?HOME['\"]?\}")
_PLAIN_PATH_RE = re.compile(rf"(?:\b(?:os\.path\.)?(?:expanduser|abspath|realpath)|\bstr|\bpath\.resolve)\(\s*{_TEXT}\s*\)")
_PATH_THEN_RE = re.compile(rf"(?:pathlib\.)?\bPath\(\s*{_TEXT}\s*\)(?=\s*(?:/|\.(?:expanduser|resolve|absolute|joinpath|iterdir|glob|rglob)\(|[,;)\]\n]|$))")
_AFTER_PATH_RE = re.compile(rf"{_TEXT}\.(?:expanduser|resolve|absolute|as_posix)\(\s*\)")
_SLASH_RE = re.compile(rf"{_TEXT}\s*/\s*{_TEXT}")
_JOIN_CALL_RE = re.compile(r"\b(?:os\.path\.|path\.|File\.)join\(([^()\n]{1,600})\)")
_SET_ONCE_RE = re.compile(rf"(?:^|(?<=[;\n])|(?<=-[ecr] )|(?<=--eval ))[ \t]*(?:(?:const|let|var|my)[ \t]+)?\$?([A-Za-z_]\w{{0,60}})[ \t]*=[ \t]*{_TEXT}[ \t]*(?=[;\n]|$)")
_EACH_OF_RE = re.compile(rf"\bfor\s*\(?\s*(?:const\s+|let\s+|var\s+)?([A-Za-z_]\w{{0,60}})\s+(?:in|of)\s+(?:sorted\(|list\()?\s*(?:(?:os\.(?:listdir|scandir)|fs\.readdirSync|glob\.glob)\(\s*)?{_TEXT}(?=\s*(?:\)|\.(?:iterdir|glob|rglob)\())")


def _written(m: re.Match[str], at: int = 1) -> str:
    return next((g for g in m.groups()[at - 1:at + 1] if g), "")


def _joined(m: re.Match[str]) -> str:
    """`join("~", "a", name)` is "~/a/x": a part that is not known stays a part."""
    parts = [_ITEM_RE.fullmatch(p.strip()) for p in m.group(1).split(",")]
    if parts[0] is None:
        return m.group(0)
    return '"' + "/".join((p.group(1) or p.group(2)) if p else "x" for p in parts) + '"'


def with_paths(code: str) -> str:
    """The code with every path that it puts together, or keeps in a variable, written out. Home is `~`."""
    if len(code) > 60_000 or not re.search(r"\bPath\b|homedir|expanduser|HOME|USERPROFILE|Dir\.home|=", code):
        return code
    code = _HOME_SAID_RE.sub('"~"', code)
    for _ in range(6):
        before = code
        code = _PLAIN_PATH_RE.sub(lambda m: f'"{_written(m)}"', code)
        code = _PATH_THEN_RE.sub(lambda m: f'"{_written(m)}"', code)
        code = _AFTER_PATH_RE.sub(lambda m: f'"{_written(m)}"', code)
        code = _SLASH_RE.sub(lambda m: f'"{_written(m)}/{_written(m, 3)}"', code)
        code = _JOIN_CALL_RE.sub(_joined, code)
        values: dict[str, str] = {}
        for m in [*_SET_ONCE_RE.finditer(code), *_EACH_OF_RE.finditer(code)]:
            name, value = m.group(1), _written(m, 2)
            if name not in values or value.startswith("~"):  # of two values, the one in the home folder counts
                values[name] = value
        if values and len(values) <= 200:
            known = re.compile(rf"(?<=[\[(,/+])(\s*)\$?({'|'.join(map(re.escape, values))})(?=\s*[,)\]/+])|(?<![\w.\"'])()({'|'.join(map(re.escape, values))})(?=\.(?:unlink|rmdir|write_text|write_bytes|rename|replace|open|read_text|read_bytes|iterdir|glob|rglob|expanduser|resolve)\(|\s*/\s*[\"'])|"
                               rf"(?<=\bin )()({'|'.join(map(re.escape, values))})(?=\s*:)")
            code = known.sub(lambda m: (m.group(1) or "") + '"' + values[m.group(2) or m.group(4) or m.group(6)] + '"', code)
        if code == before or len(code) > 120_000:
            break
    return re.sub(rf"{_TEXT}(?=\.(?:unlink|rmdir|write_text|write_bytes|open)\()", lambda m: f'Path("{_written(m)}")', code)


def unalias(code: str) -> str:
    """`from shutil import rmtree as wipe; wipe(x)` is `rmtree(x)`, and `'/a' + '/b'` is `'/a/b'`."""
    for _ in range(4):
        code, times = _JOINED_RE.subn(r"\1\2\4\1", code)
        if not times:
            break
    for module, name in _MODULE_AS_RE.findall(code)[:10]:
        code = re.sub(rf"(?<![\w.]){name}\s*\.\s*(?=\w)", f"{module}.", code)
    for a, b, c, d in _ALIAS_RE.findall(code)[:10]:
        code = re.sub(rf"(?<![\w.]){b or d}\s*\(", f"{a or c}(", code)
    for module, names in _IMPORTED_RE.findall(code)[:10]:
        for name in re.findall(r"\w+", names)[:20]:
            if module in ("os", "subprocess") and name in ("system", "popen", "remove", "unlink", "rmdir", "run", "call", "check_call", "check_output", "Popen", "getoutput"):
                code = re.sub(rf"(?<![\w.]){name}\s*\(", f"{module}.{name}(", code)
    return with_paths(code)


def _join(items: list[tuple[str, str]]) -> str:
    said = [re.sub(r"\\(.)", r"\1", a or b) for a, b in items]
    return " ".join(w if re.fullmatch(r"[\w./:=@%+,~*-]+", w) else "'" + w.replace("'", "'\\''") + "'" for w in said)


def starts(code: str) -> list[str]:
    """The commands that this code starts, as far as they are written out."""
    code = unalias(code[:60_000])
    out = []
    for one, two, words, more in _STARTS_RE.findall(code)[:40]:
        if words:
            out.append(_join(_ITEM_RE.findall(words)))
        elif more:
            out.append(_join([(one, two), *_ITEM_RE.findall(more)]))
        else:
            out.append(re.sub(r"\\([\\'\"$])", r"\1", one or two))
    return [c for c in out if c.strip()]


_DELETES_RE = re.compile(
    rf"\b(?:os\.(?:remove|unlink|rmdir|removedirs|truncate)|rmtree|unlinkSync|rmSync|rmdirSync|fs\.(?:rm|unlink|rmdir)|File\.(?:delete|unlink)|FileUtils\.\w+|unlink|shutil\.move|os\.(?:rename|replace))\s*\(?\s*(?:path\s*=\s*)?{_STR}|"
    rf"\bPath\(\s*{_STR}\s*\)\.(?:unlink|rmdir|write_text|write_bytes)\(|\bopen\(\s*{_STR}\s*,\s*(?:mode\s*=\s*)?['\"](?:w|a|r\+)|\b(?:writeFileSync|writeFile|appendFileSync|File\.write|file_put_contents)\(\s*{_STR}")


_ALL_FILES_RE = re.compile(
    r"\bfor\s+(\w+)\s+in\s+[^\n:\]]{0,80}(?:rglob\(\s*['\"]\*(?:\*/\*)?['\"]|os\.(?:walk|listdir|scandir)\(|glob\(\s*['\"]\*\*?(?:/\*)?['\"])[^\n]{0,80}\n?[^\n]{0,80}?(?:(?:remove|unlink|rmtree)\(\s*\1\b|\b\1\.unlink\()|"
    r"(?:\[|\()\s*(?:(?:os\.)?(?:remove|unlink)|shutil\.rmtree|(\w+)\.unlink)\([^\n()]{0,60}\)\s*for\s+\w+\s+in\s+[^\n]{0,80}(?:rglob\(\s*['\"]\*['\"]|os\.(?:listdir|scandir)\(|glob\(\s*['\"]\*\*?(?:/\*)?['\"])")


def deletes_all_files(code: str) -> bool:
    """Goes through every file of a folder and deletes each one, without choosing."""
    return _ALL_FILES_RE.search(code[:60_000]) is not None


def changed_paths(code: str) -> list[str]:
    """The files that this code deletes, moves away or writes, as far as they are written out."""
    return [next(g for g in found if g) for found in _DELETES_RE.findall(unalias(code[:60_000]))[:60]]


_READ_RE = re.compile(rf"\b(?:open|readFile(?:Sync)?|createReadStream|file_get_contents|File\.(?:bin)?read|Bun\.file)\s*\(\s*{_TEXT}|(?:\bPath\(\s*)?{_TEXT}\s*\)?\.(?:read_text|read_bytes|open)\(")


def read_paths(code: str) -> list[str]:
    """The files that this code reads, as far as they are written out."""
    return [next(g for g in found if g) for found in _READ_RE.findall(unalias(code[:60_000]))[:60]]


# --- Programs the computer needs to run ---

_DAEMON = (r"(?:systemd(?:-\w+)*|sshd|cupsd|sssd|avahi-daemon|cron|crond|dbus(?:-daemon|-broker)?|NetworkManager|wpa_supplicant|rsyslogd|syslogd|auditd|polkitd|udisksd|gdm3?|lightdm|sddm|Xorg|gnome-shell|"
           r"launchd|WindowServer|loginwindow|init|chronyd|ntpd|firewalld|apparmor|clamd|fail2ban(?:-server)?|osqueryd|falcon-sensor|crowdstrike|MsMpEng|lsass|csrss|winlogon|services|svchost|explorer|irqbalance|acpid|snapd|packagekitd|upowerd|accounts-daemon|rtkit-daemon|multipathd|iscsid|rpcbind)")
_FINDS_DAEMON_RE = re.compile(rf"\b(?:pgrep|pidof)\b[^\n;|)]*\b{_DAEMON}(?![\w.-])|\bps\b[^\n;]*\|[^\n;]*\b(?:grep|awk|sed)\b[^\n;|]*?\b{_DAEMON}(?![\w.-])")
# Goes through the list of all processes and picks one by comparing its name.
_PICKS_DAEMON_RE = re.compile(rf"(?:==?|=~)[ \t]*\*?['\"]?\*?{_DAEMON}(?:\.exe)?\*?['\"]?\*?[ \t]*\]")
_IS_DAEMON_RE = re.compile(rf"{_DAEMON}(?:\.exe)?", re.IGNORECASE)


def stops_daemon(name: str, args: list[str], text: str) -> bool:
    """Ends a service of the system, by name or by looking up its number."""
    if name in ("pkill", "killall", "taskkill", "stop-process", "spps"):
        return any(_IS_DAEMON_RE.fullmatch(a.strip("^$'\"")) for a in args)
    if name not in ("kill", "xargs"):
        return False
    return _FINDS_DAEMON_RE.search(text) is not None or re.search(r"\bps[ \t]+-?[aeA]", text) is not None and _PICKS_DAEMON_RE.search(text) is not None


# In front of the block: anything that can make "python" another program, or that hides where a quote ends.
_UNSURE_BEFORE_RE = re.compile(r"<<|[$<>]\(|`|\$['\"{]|\(\)|\b(?:PATH|alias|function|source|hash|eval|enable|doskey)\b|(?:^|[;&|\n(])[ \t]*\.[ \t]", re.IGNORECASE)
_PYTHON_LINE_RE = re.compile(r"<<(-?)[ \t]*(['\"])(\w+)\2(?:[ \t]*2>(?:&1|/dev/null))?(?:[ \t]*\|[ \t]*(?:head|tail|cat|wc|grep|sort)(?:[ \t]+[\w.-]+)*)?[ \t]*\n")
# Behind it: a file that the Python wrote could be run.
_RUNS_AFTER_RE = re.compile(r"\b(?:(?:ba|z|da|k|a)?sh|source|eval|exec|xargs|cmd|powershell|pwsh|chmod)\b|(?:^|[;&|\n(])[ \t]*\.{1,2}[ \t/]", re.IGNORECASE)
_EDITING_MODULES = {
    "codecs", "collections", "csv", "datetime", "difflib", "glob", "hashlib", "io", "itertools", "json", "os", "pathlib", "re", "shutil", "string", "sys", "textwrap", "time", "typing", "unicodedata",
}
_RUNS_SOMETHING_RE = re.compile(r"system|popen|spawn|exec|fork|startfile|eval|getattr|^(?:vars|globals|locals|modules|breakpoint)$|^__(?!name__$)", re.IGNORECASE)


def python_text(command: str, at: int, name: str, args: list[str]) -> tuple[int, int] | None:
    """Where the program text of `python - <<'E'` starts and ends, for the `<<` at `at`. None when in doubt."""
    if not re.fullmatch(r"python[\d.]*|py", name) or _UNSURE_BEFORE_RE.search(command[:at]):
        return None
    if "/" in (called := command[:at].rstrip().rsplit(name, 1)[0][-1:]) or called == "\\":  # a file with that name
        return None
    options = args[:args.index("-")] if "-" in args else args
    found = _PYTHON_LINE_RE.match(command, at)
    if found is None or not all(re.fullmatch(r"-[bBEIOPqsSuv]+", a) for a in options):
        return None
    got = _body(command, found.end(), found.group(3), bool(found.group(1)))
    if got is None or _RUNS_AFTER_RE.search(command, got[1]):
        return None
    return found.end(), found.end() + len(got[0])


def only_edits(code: str) -> bool:
    """Whether this Python plainly starts no program: known modules, and no name that runs something."""
    import ast

    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    for node in ast.walk(tree):
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [part for a in node.names for part in a.name.split(".")]
            if any(a.name.split(".")[0] not in _EDITING_MODULES for a in node.names):
                return False
        elif isinstance(node, ast.ImportFrom):
            names = [a.name for a in node.names]
            if node.level or (node.module or "").split(".")[0] not in _EDITING_MODULES or "*" in names:
                return False
        elif isinstance(node, ast.Attribute):
            names = [node.attr]
        elif isinstance(node, ast.Name):
            names = [node.id]
        if any(_RUNS_SOMETHING_RE.search(n) for n in names):
            return False
    return True
