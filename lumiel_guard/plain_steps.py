"""Rewrites a command line into the steps it really takes, before the rules look at it.

A program written inside the command (`python3 -c "..."`) becomes the commands it runs, or nothing when it only
prints. A pipe into a program that is written out, or into a syntax check, is not a pipe into a shell. Anything this
module does not fully understand stays as it is, so the rules still see it.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from typing import Any

from . import quick_re as re
from .written_programs import fed_programs, plain_words, text_blocks

_END = r"(?=\s*(?:$|[;&|)\n]|\d?>))"
_ONE = r"'([^']*)'"
_TWO = r'"((?:[^"\\]|\\.)*)"'

# --- What an inline program does ---

_PY_RE = re.compile(rf"(?<![\w./-])(?:python3?|py)\s+(?:-[IBusSEOPq]+\s+|-[WX]\s*[\w:.=]+\s+)*-c\s+(?:{_ONE}|{_TWO}){_END}", re.DOTALL)
_PY_BLOCK_RE = re.compile(r"(?<![\w./-])python3?(?:[ \t]+-(?:[ \t]+[\w./-]+)*)?[ \t]*<<[ \t]*(['\"])(\w+)\1[ \t]*\n(.*?)\n\2(?=\n|$)", re.DOTALL)
_OTHER_RE = re.compile(rf"(?<![\w./-])(?:(?P<node>node)\s+(?:-e|--eval)|(?P<awk>[gm]?awk)|(?P<rb>ruby|perl)\s+-e|(?P<php>php)\s+-r)\s+(?:{_ONE}|{_TWO}){_END}", re.DOTALL)
_TEXT = r"(?:'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\")"
_NODE_RUNS_RE = re.compile(r"\s*require\(\s*(['\"])(?:node:)?child_process\1\s*\)\s*\.\s*(?:execSync|exec)\(\s*(?:" + _TEXT + r"|`([^`\\]*)`)\s*(?:,\s*\{\s*stdio\s*:\s*['\"]\w+['\"]\s*\}\s*)?\)\s*;?\s*")
_AWK_RUNS_RE = re.compile(r"\s*(?:BEGIN|END)?\s*\{\s*system\(\s*\"((?:[^\"\\\n]|\\.)*)\"\s*\)\s*;?\s*(?:exit\s*;?\s*)?\}\s*")
_CALL_RE = re.compile(r"\s*(?:system|exec|shell_exec|passthru)\s*\(?\s*" + _TEXT + r"\s*\)?\s*;?\s*")

_MODULES = {"json", "sys", "re", "math", "datetime", "time", "collections", "itertools", "textwrap", "string", "statistics", "random", "decimal", "os", "subprocess"}
_BUILTINS = {"print", "len", "str", "int", "float", "sorted", "sum", "min", "max", "range", "enumerate", "zip", "list", "dict", "set", "tuple", "repr", "abs", "round", "any", "all", "isinstance", "bool", "reversed", "chr", "ord", "hex"}
_METHODS = {
    "join", "get", "items", "keys", "values", "split", "rsplit", "strip", "lstrip", "rstrip", "lower", "upper", "title", "format", "replace", "startswith", "endswith", "append", "extend", "add",
    "update", "pop", "count", "index", "find", "splitlines", "ljust", "rjust", "center", "zfill", "read", "readline", "readlines", "write", "flush", "group", "groups", "isoformat", "strftime", "most_common", "setdefault", "sort", "copy",
}
_FROM = {
    "json": {"loads", "load", "dumps", "dump"}, "sys": {"exit"}, "re": {"sub", "search", "match", "findall", "split", "compile", "finditer", "fullmatch", "escape"},
    "math": None, "datetime": None, "time": None, "collections": None, "itertools": None, "textwrap": None, "string": None, "statistics": None, "random": None, "decimal": None,
    "os": {"getcwd"}, "subprocess": set(),
}
_SYS = {"argv", "stdin", "stdout", "stderr", "exit", "version", "version_info", "platform"}
_RUNS = {"run", "call", "check_call", "check_output", "Popen", "getoutput"}


def _python_runs(code: str) -> list[str] | None:
    """The commands this Python code runs; an empty list when it only works out and prints text; None when unsure."""
    import ast
    import shlex

    if len(code) > 8000 or not code.strip():
        return None
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    runs: list[str] = []
    fine: set[int] = set()  # module names already accounted for
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(a.name not in _MODULES or a.asname for a in node.names):
                return None
        elif isinstance(node, (ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda, ast.Global, ast.Nonlocal, ast.With, ast.Try, ast.Delete)):
            return None
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store) and (node.id in _MODULES or node.id in _BUILTINS):
            return None
        elif isinstance(node, ast.Call):
            to: Any = node.func
            if isinstance(to, ast.Name):
                if to.id not in _BUILTINS:
                    return None
                fine.add(id(to))
            elif not isinstance(to, ast.Attribute):
                return None
            elif isinstance(to.value, ast.Name) and to.value.id in _MODULES:
                module = to.value.id
                if (module, to.attr) in (("os", "system"), ("os", "popen")) or module == "subprocess" and to.attr in _RUNS:
                    line = _constant_command(node, ast, shlex)
                    if line is None:
                        return None
                    runs.append(line)
                else:
                    allowed = _FROM[module]
                    if allowed is not None and to.attr not in allowed or to.attr.startswith("_"):
                        return None
                fine.add(id(to.value))
            elif to.attr not in _METHODS:
                return None
        elif isinstance(node, ast.Attribute):
            if node.attr.startswith("_"):
                return None
            if isinstance(node.value, ast.Name) and (node.value.id == "sys" and node.attr in _SYS or node.value.id == "subprocess" and node.attr in ("PIPE", "DEVNULL", "STDOUT")):
                fine.add(id(node.value))
    for node in ast.walk(tree):  # a module or a built-in function handed on as a value could be called later
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and id(node) not in fine and (node.id in _MODULES or node.id in _BUILTINS - {"str", "int", "float", "list", "dict", "set", "tuple", "bool", "len"} or hasattr(__import__("builtins"), node.id) and node.id not in _BUILTINS):
            return None
    return runs


def _constant_command(call: Any, ast: Any, shlex: Any) -> str | None:
    if len(call.args) != 1 or any(k.arg not in ("shell", "check", "capture_output", "text", "stdout", "stderr", "timeout") for k in call.keywords):
        return None
    given = call.args[0]
    if isinstance(given, ast.Constant) and isinstance(given.value, str):
        return given.value
    if isinstance(given, (ast.List, ast.Tuple)) and given.elts and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in given.elts):
        return str(shlex.join(e.value for e in given.elts))
    return None


def _as_steps(runs: list[str]) -> str:
    runs = [r.strip() for r in runs if r.strip()]
    if not runs:
        return "true"
    return runs[0] if len(runs) == 1 and not re.search(r"[;&|\n]", runs[0]) else "( " + " ; ".join(runs) + " )"


def _written(one: str | None, two: str | None) -> str | None:
    """The program as the shell hands it over, or None when the shell still puts something into it."""
    if one is not None:
        return one
    if two is None or re.search(r"(?<!\\)(?:\\\\)*[`$]", two):
        return None
    return re.sub(r"\\([\"\\$`\n])", r"\1", two)


_KEEPS_OUTPUT_RE = re.compile(r"\$\(|`|<\(|>\(|[)}]\s*[|>]|\beval\b|\bexec\s*\d?>|\bcoproc\b|\bscript\b")


def _output_is_free(found: Any) -> bool:
    """What the program prints is only shown. It is not piped on, saved or made into a command."""
    rest = found.string[found.end():].lstrip(" \t")
    if re.match(r"\|(?!\|)|\d?>(?!&2|\s*/dev/null)|\)|&>", rest):
        return False
    return not _KEEPS_OUTPUT_RE.search(found.string[:found.start()] + " " + found.string[found.end():])


def _python(found: Any) -> str:
    code = _written(found.group(1), found.group(2))
    runs = None if code is None or not _output_is_free(found) else _python_runs(code)
    return found.group(0) if runs is None else _as_steps(runs)


def _python_block(found: Any) -> str:
    runs = _python_runs(found.group(3)) if _output_is_free(found) else None
    return found.group(0) if runs is None else _as_steps(runs)


def _other(found: Any) -> str:
    code = _written(*found.groups()[-2:])
    if code is None or not _output_is_free(found):
        return str(found.group(0))
    form = _NODE_RUNS_RE if found["node"] else _AWK_RUNS_RE if found["awk"] else _CALL_RE
    runs = form.fullmatch(code)
    if runs is None:
        return str(found.group(0))
    texts = runs.groups()[1:] if found["node"] else runs.groups()
    text = next((t for t in texts if t is not None), "")
    if "${" in text if found["node"] else (found["rb"] or found["php"]) and re.search(r"[$@#]", text):
        return str(found.group(0))
    return _as_steps([re.sub(r"\\(['\"\\])", r"\1", text)])


# --- A pipe that does not run what it carries ---

_CHECKED_RE = re.compile(rf"(?<![\w./-])(?:ba|z|da|k)?sh\s+-n\s+-c\s+{_ONE}{_END}")
_NOT_RUN_RE = re.compile(
    r"\|(?=\s*(?:"
    r"(?:ba|z|k|da)?sh\s+-n|ruby\s+-c|php\s+-l|node\s+(?:--check|-c)(?:\s+-)?"  # only checks the syntax
    r"|(?:python3?|node|ruby|(?:ba|z|k|da)?sh)\s*<\s*(?!/+(?:dev|proc)\b)[\w./-]+"  # reads its program from a file
    r"|(?:python3?|node|ruby)(?:\s+-)?\s*<<-?\s*['\"]?\w+['\"]?"  # its program follows in the command
    rf")\s*(?:$|[;&|)>\n]))")
_FILTER_RE = re.compile(rf"\|(?=\s*perl\s+-[npl0]*e\s+{_ONE}{_END})")
# print, conditions, plain patterns and replacements without code
_FILTER_ONLY_RE = re.compile(r"(?:\b(?:print|say|if|unless|and|or|not|next|last)\b|\$_|\$\.|\$\d|\d+|[\s;=<>!~&,()]|s?/(?:[^/\\$@({]|\\.|\((?!\?\??\{))*/(?:[^/\\$@{]*/)?[gimx]*(?!\w)|\"[^\"$@\\]*(?:\\[nt][^\"$@\\]*)*\")+")


def _filter(found: Any) -> str:
    return ";" if _FILTER_ONLY_RE.fullmatch(found.group(1)) else "|"


# --- Variables and looks ---

_NUMBER_RE = re.compile(r"(?:^|(?<=[;\n]))\s*(?:export\s+)?([A-Za-z_]\w*)=(\d{1,9})\s*(?:;|&&|\n)")
_HELD_RE = re.compile(r"(?:^|(?<=[;\n]))\s*([A-Za-z_]\w*)='([^'\n]*)'\s*(?:;|&&|\n)")
_ENVIRONMENT_RE = re.compile(r"PATH|HOME|PROFILE|_DIR$|^(?:IFS|ENV|BASH|PROMPT|LD_|DYLD_|GIT_|NODE_|PYTHON|PS\d|SHELL|XDG)", re.IGNORECASE)  # other programs read these
_ECHO_RE = re.compile(r"(?:^|(?<=[;\n]))\s*echo(?:\s+-[neE]+)?(?:\s+(?:\"[^\"`\n]*\"|'[^'\n]*'|[\w$.:=-]+))*\s*(?=$|[;\n])")
_XARGS_RE = re.compile(rf"\|\s*xargs\s+(?:-(?:I|n|P|L)\s*\S+\s+|-[0rt]+\s+)*(?:ba|z|da)?sh\s+-c\s+{_ONE}(?:\s+(?:_|sh|--))?{_END}")
_LOOKS = {"echo", "printf", "head", "tail", "cat", "wc", "grep", "ls", "file", "stat", "basename", "dirname", "true", "sort", "uniq", "cut", "nl", "md5sum", "sha256sum", "du", "pdftotext", "identify", "exiftool", "strings", "od", "zcat", "zgrep", "egrep", "fgrep", "tr", "column", "diff", "cmp", "readlink", "realpath"}


_HANDLES = {"cd", "pwd", "mv", "cp", "mkdir", "touch", "rm", "rmdir", "ln", "gzip", "gunzip", "convert", "magick", "ffmpeg", "cwebp", "chmod", "test", "["}


def only_looks(code: str, *, files: bool = False) -> bool:
    """Every step of this shell text only reads and prints; with `files`, or moves and changes the files it is given (the rules look at those too)."""
    bare = re.sub(r"\"[^\"$`\n]*\"", "q", code)
    if files:
        for _ in range(3):
            bare = re.sub(r"\$\((?:basename|dirname|echo)\s[^()`<>;|&]*\)", "q", bare)
    if re.search(r"[<>`]|\$\(", bare):
        return False
    return all(not part.split() or part.split()[0] in _LOOKS or files and part.split()[0] in _HANDLES and not re.search(r"\brm\s+(?:-\S+\s+)*-\w*[rR]", part) for part in re.split(r"&&|\|\||[;|&\n]", bare))


def _looks_only(found: Any) -> str:
    code = found.group(1)
    bare = re.sub(r"\"[^\"$`\n]*\"", "q", code)
    if re.search(r"[<>`]|\$\(", bare) or any(part.split()[:1] and part.split()[0] not in _LOOKS for part in re.split(r"&&|\|\||[;|&\n]", bare)):
        return str(found.group(0))
    parts = [p.strip() for p in re.split(r"&&|\|\||[;|&\n]", bare)]
    return "".join(f" | xargs {part}" for part in parts if part and part.split()[0] not in ("echo", "printf", "true"))  # what it reads still counts


_SSH_KEY_RE = re.compile(r"(\brsync\b[^\n;&|]{0,200}\s(?:-[a-zA-Z]*e|--rsh)[ =](['\"])ssh(?:\s+-(?:p\s*\d{1,5}|[46qTCx]+))*)\s+-i\s*[\w./~$-]+(?=[^'\"\n;&|]*\2)")  # the key signs in; it is not sent


def _without_values(command: str) -> str:
    """A number in place of the variable that holds it, and no text that is only shown."""
    if re.search(r"\becho\s*\(|\balias\b|\bfunction\s+echo\b", command):
        return command
    for name, value in _NUMBER_RE.findall(command)[:8]:
        if len(re.findall(rf"(?<![\w$]){name}=", command)) == 1:
            command = re.sub(rf"\$(?:{name}\b|\{{{name}\}})", value, command)
    for held in list(_HELD_RE.finditer(command))[:8]:
        name = held.group(1)
        rest = _ECHO_RE.sub("", command.replace(held.group(0), "\n", 1))
        if held.group(2) and not re.search(rf"\b{name}\b|\$\{{?!|\beval\b", rest) and re.search(rf"\$\{{?{name}\b", command) and not _ENVIRONMENT_RE.search(name):
            command = command.replace(held.group(0), "\n", 1)
    return command


_ARRAY_RE = re.compile(r"(?<![\w$\"'./-])([A-Za-z_]\w*)\+?=\(((?:[^()'\"`$\\]|'[^']*'|\"[^\"$`\\]*\")*)\)")
_LOCAL_PROGRAM_RE = re.compile(r"(?<![\w./-])cat\s+([\w./-]*\w)\s*\|\s*(python3?|node|ruby|perl|php)\s*(?:-\s*)?" + _END)


# A sentence about a dangerous command, only shown.
_SAYS_RE = re.compile(r"(^|[;&\n]\s*)echo\s+(?:-e\s+|-n\s+)?(?:\$?'[^'\n]*\b(?:rm|mkfs|dd|curl|wget|shutdown|format)\s[^'\n]*'|\"[^\"$`\\\n]*\b(?:rm|mkfs|dd|curl|wget|shutdown|format)\s[^\"$`\\\n]*\")(?=\s*(?:$|;|&&|\n))")


def _arrays(command: str) -> str:
    """`F=(a b); cmd "${F[@]}"` is `cmd a b`; the words of a list are not commands."""
    lists: dict[str, str] = {}

    def keep(m: re.Match[str]) -> str:
        words = " ".join(re.sub(r"(?m)(?:^|\s)#[^\n]*", " ", m.group(2)).split())
        lists[m.group(1)] = f"{lists.get(m.group(1), '')} {words}".strip()
        return f"{m.group(1)}=list"

    command = _ARRAY_RE.sub(keep, command)
    for name, words in list(lists.items())[:20]:
        if len(words) < 2000:
            command = re.sub(rf"\"?\$\{{{name}\[[@*]\]\}}\"?", lambda _m, w=words: w, command, count=20)
    return command


def plain_steps(command: str) -> str:
    if len(command) > 60_000:
        return command
    command = plain_words(command)
    if "<<" in command:
        command = text_blocks(fed_programs(command))
    if "=(" in command:
        command = _arrays(command)
    if "awk" in command or "-e" in command or "-r" in command:
        command = _OTHER_RE.sub(_other, command)
    if "py" in command:
        if "<<" in command:
            command = _PY_BLOCK_RE.sub(_python_block, command)
        if "-c" in command:
            command = _PY_RE.sub(_python, command)
    command = _CHECKED_RE.sub("true", command)
    if "echo" in command:
        command = _SAYS_RE.sub(r"\1echo said", command)
    if "|" in command:
        command = _LOCAL_PROGRAM_RE.sub(r"\2 \1", command)
        command = _FILTER_RE.sub(_filter, _NOT_RUN_RE.sub(";", command))
        if "xargs" in command:
            command = _XARGS_RE.sub(_looks_only, command)
    if "rsync" in command:
        command = _SSH_KEY_RE.sub(r"\1", command)
    if "=" in command:
        command = _without_values(command)
    return command


def only_checks_syntax(name: str, args: list[str]) -> bool:
    """`bash -n file` and the like read a program and run nothing."""
    first = args[:1]
    if name in ("bash", "sh", "zsh", "dash", "ksh"):
        return bool(first) and re.fullmatch(r"-n", first[0]) is not None and not any(a.startswith("+") for a in args)
    return (name, *first) in (("ruby", "-c"), ("php", "-l"), ("node", "--check"), ("node", "-c"))
