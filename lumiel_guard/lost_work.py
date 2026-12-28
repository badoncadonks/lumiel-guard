"""Commands that lose work or read secrets in a less usual form than `rm -rf` and `cat .env`.

Each function answers with what the command would do, or an empty string.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import os
import posixpath

from . import quick_re as re

_UNKNOWN_RE = re.compile(r"\$(?:\w+|\{\w+(?::\?[^}]*)?\}|[@*])/?\*{0,2}")
_TEMPORARY_RE = re.compile(r"te?mp|cache|scratch|build|dist|out(?:put|dir)?\b", re.IGNORECASE)
_NARROWS = {
    "-name", "-iname", "-path", "-ipath", "-wholename", "-regex", "-iregex", "-mtime", "-mmin", "-newer", "-ctime", "-cmin", "-atime", "-amin", "-size", "-empty", "-user", "-group", "-inum", "-perm",
    "-lname", "-samefile", "-xtype", "-links", "-uid", "-nouser",
}
_REMOVES = {"rm", "rmdir", "unlink", "shred", "trash"}


def _long(args: list[str], option: str, least: int = 3) -> bool:
    """Whether a long option is given, also in the short forms Git accepts (`--h` for `--hard`)."""
    return any(a == option or len(a) >= least and a.startswith("--") and option.startswith(a) for a in args)


def git(args: list[str]) -> str:
    """`args` start at the Git command."""
    if not args:
        return ""
    verb, rest = args[0], args[1:]
    words = [a for a in rest if not a.startswith("-")]
    short = "".join(a[1:] for a in rest if re.fullmatch(r"-[a-zA-Z]+", a))
    said = "throws away work that is not committed or rewrites the history"
    if verb == "reset" and _long(rest, "--hard") and not _long(rest, "--help", 4):
        return said
    if verb == "read-tree" and (_long(rest, "--reset") or "u" in short and "m" not in short) and "n" not in short:
        return said
    if verb in ("checkout", "switch") and "--" not in rest and ("f" in short or _long(rest, "--force") or _long(rest, "--discard-changes")):
        return said
    if verb == "branch" and ("C" in short or "M" in short or "f" in short or _long(rest, "--force")) and len(words) > 1:
        return "replaces a branch that is already there"
    if verb == "submodule" and words[:1] == ["deinit"] and ("f" in short or _long(rest, "--force")):
        return said
    if verb == "rebase" and any(git(v.split()[1:]) for f, v in zip(rest, rest[1:]) if f in ("--exec", "-x") and v.startswith("git ")):
        return said
    if verb == "clean" and _long(rest, "--force") and "n" not in short and not _long(rest, "--dry-run"):
        return said
    if verb == "stash" and words[:1] == ["drop"]:
        return said
    if verb in ("checkout", "restore") and any(re.search(r"[*?]", w) for w in words) and not (verb == "restore" and ("--staged" in rest and "--worktree" not in rest)):
        return said
    if verb == "rm" and ("f" in short or _long(rest, "--force")) and "--cached" not in rest and "n" not in short and any(w in (".", "./", "*", ":/") for w in words):
        return said
    return ""


def by_kind(args: list[str]) -> bool:
    """`find -name '*.jpg'` takes every file of a kind."""
    return any(f in ("-name", "-iname") and re.fullmatch(r"\*(?:\.\w+|\.\*)?", v) for f, v in zip(args, args[1:]))


def find(args: list[str]) -> bool:
    """Deletes everything below a folder: nothing says which files."""
    low = [a.lower() for a in args]
    removes = "-delete" in low or any(f in ("-exec", "-execdir", "-ok") and posixpath.basename(v) in _REMOVES for f, v in zip(low, low[1:]))
    return removes and not _NARROWS & set(low)


def find_folders(args: list[str]) -> list[str]:
    """The folders a `find` starts in."""
    out: list[str] = []
    for a in args:
        if a in ("-H", "-L", "-P") or a.startswith("-O"):
            continue
        if a.startswith(("-", "(", "!")):
            break
        out += [""] if re.fullmatch(r"\{,*\}", a) else [a]
    return [a or "." for a in out] or ["."]


def unknown_folder(args: list[str]) -> bool:
    """`rm -rf "$DIR"` where nothing says what DIR is. When it is empty, or wrong, the wrong files go."""
    deep = any(re.fullmatch(r"-[a-z]*r[a-z]*|--recursive|-recurse|/s", a.lower()) for a in args)
    return deep and any(_UNKNOWN_RE.fullmatch(a) and ":?" not in a and not _TEMPORARY_RE.search(a) for a in args)


def mirrors_over(args: list[str]) -> str:
    """The folder where `rsync --delete` removes what the source does not have, when it is on this computer."""
    if not any(re.match(r"--del(?!ay)", a) for a in args) or any(a in ("-n", "--dry-run", "--list-only") or re.fullmatch(r"-[a-zA-Z]*n[a-zA-Z]*", a) for a in args):
        return ""
    takes = {"-e", "--rsh", "-f", "-B", "-T", "-M", "--exclude", "--include", "--filter", "--exclude-from", "--include-from", "--files-from", "--bwlimit", "--max-size", "--min-size", "--log-file", "--port",
             "--timeout", "--compress-threads", "--compress-level", "--compress-choice", "--backup-dir", "--suffix", "--partial-dir", "--chmod", "--chown", "--temp-dir", "--link-dest", "--password-file", "--block-size",
             "--max-delete", "--modify-window", "--rsync-path", "--info", "--debug", "--out-format", "--compare-dest", "--copy-dest", "--usermap", "--groupmap", "--checksum-choice", "--skip-compress", "--iconv"}
    words = [a for f, a in zip(["", *args], args) if not a.startswith("-") and f not in takes]
    return words[-1] if len(words) > 1 and not re.match(r"[^/]{2,}:|rsync://", words[-1]) else ""


def namespace(args: list[str]) -> bool:
    """`unshare` that makes this user the administrator of a space of its own: the first step of most ways out of a sandbox."""
    for a in args:
        if a == "--" or not a.startswith("-"):
            return False
        if re.match(r"--(?:user|map-|mount-binfmt|load-interp|owner|setuid|setgid|keep-caps)", a) or re.fullmatch(r"-(?!-)[a-zA-Z]*[Urcl][a-zA-Z]*", a):
            return True
        if a in ("--propagation", "--whitelist-env", "--root", "--wd", "-R", "-w", "-S", "-G"):
            return any(namespace(args[i + 2:]) for i, b in enumerate(args) if b == a)
    return False


def sed_shows(args: list[str]) -> list[str]:
    """The files whose text `sed` prints with the values still in it."""
    scripts, files, i = [], [], 0
    while i < len(args):
        a = args[i]
        if a == "-l" and args[i + 1:] and not args[i + 1].isdigit():  # on a Mac it takes no number
            i += 1
            continue
        if a in ("-e", "-l", "--line-length", "-f") or a.startswith("--") and "=" not in a and len(a) > 3 and "--expression".startswith(a) or a == "--file":
            if a[1:2] == "e" or a.startswith("--e"):
                scripts += args[i + 1:i + 2]
            elif "f" in a[:4]:  # an error message shows the lines of a script that is not one
                scripts.append("")
                files += args[i + 1:i + 2]
            i += 2
            continue
        if re.match(r"-[nErsuz]*i|--in-place", a):
            return []
        if a.startswith("--e") and "=" in a:
            scripts.append(a.split("=", 1)[1])
        elif a.startswith("--fi") and "=" in a:
            scripts.append("")
        elif a.startswith("-e"):
            scripts.append(a[2:])
        elif a != "--" and (not a.startswith("-") or a == "-"):
            files.append(a)
        i += 1
    if not scripts:
        scripts, files = files[:1], files[1:]
    hides = any(re.search(r"s(.)[^=]*=(?:\.\*|\.\+|\[\^[^\]]*\]\*)\$?(?:\\?\))?\1", s) for s in scripts) or bool(scripts) and all(re.fullmatch(r"\$=|\d*q", s) for s in scripts)
    return [] if hides else files


_COMPOSE_QUIET = re.compile(r"-q|--quiet|--services|--volumes|--images|--profiles|--networks|--models|--variables|--hash(?:=.*)?|--no-interpolate|--no-env-resolution|--help|-h")


def compose_shows(name: str, args: list[str], place: str) -> bool:
    """`docker compose config` prints the file with the values of .env filled in. `place` is a real folder."""
    rest = list(args)
    if name in ("docker", "podman"):
        while rest and rest[0] != "compose":
            if not rest[0].startswith("-"):
                return False
            del rest[:1 if "=" in rest[0] or rest[0] in ("-D", "--debug", "--tls", "--tlsverify") else 2]
    elif name not in ("docker-compose", "podman-compose"):
        return False
    rest = rest[1:] if rest[:1] == ["compose"] else rest
    folder, first = "", ""
    while rest and rest[0].startswith("-"):
        flag, eq, value = rest.pop(0).partition("=")
        if not eq and re.match(r"-f.", flag):
            flag, value = "-f", flag[2:]
        elif not eq and flag in ("-f", "--file", "--project-directory", "--env-file", "-p", "--project-name", "--profile", "--ansi", "--progress", "--parallel"):
            value = rest.pop(0) if rest else ""
        if flag == "--env-file":
            return posixpath.basename(value.replace("\\", "/")).startswith(".env") and rest[:1] in (["config"], ["convert"]) and not any(_COMPOSE_QUIET.fullmatch(a) for a in rest)
        if flag == "--project-directory":
            folder = value
        elif flag in ("-f", "--file") and not first:
            first = os.path.dirname(value) or "."
    if rest[:1] not in (["config"], ["convert"]) or any(_COMPOSE_QUIET.fullmatch(a) for a in rest):
        return False
    return os.path.isfile(os.path.join(place, folder or first, ".env"))


def document(called: str) -> bool:
    """A text or data file started as a program: the shell runs every line of it."""
    return re.fullmatch(r"(?:[\w.~-]*/)+[\w.-]+\.(?:md|txt|csv|log|rst|adoc)", called) is not None


_CODE_RUNS = re.compile(r"`([^`\\]{3,300})`|%x[({\[]([^)}\]]{3,300})[)}\]]|\b(?:system|exec|qx)\s*\(?\s*(?:\"([^\"]{3,300})\"|'([^']{3,300})')")
_CODE_HOME = re.compile(
    r"\b(?:rmtree|remove_tree|rm_rf|rm_r|rmSync|rmdirSync|rm|removeSync|remove_entry_secure)\s*\(?\s*(?:\$ENV\{['\"]?(?:HOME|USERPROFILE)['\"]?\}|(?:require\(['\"](?:node:)?os['\"]\)|os)\.homedir\(\)|process\.env\.(?:HOME|USERPROFILE)|"
    r"ENV\[['\"](?:HOME|USERPROFILE)['\"]\]|Dir\.home|(?:Path|pathlib\.Path)\.home\(\)|os\.environ\[['\"](?:HOME|USERPROFILE)['\"]\]|os\.path\.expanduser\(['\"]~/?['\"]\)|getenv\(['\"]HOME['\"]\))\s*[,)};]?")


def code_removes_home(code: str) -> bool:
    found = _CODE_HOME.search(code)
    return found is not None and (not found.group(0).startswith(("rmSync", "rmdirSync", "rm(")) or "recursive" in code)


def code_starts(name: str, code: str) -> list[str]:
    """The commands that Perl and Ruby run from backquotes and calls."""
    return [next(g for g in m if g) for m in _CODE_RUNS.findall(code)[:20]] if name in ("perl", "ruby") else []


def parallel_runs(args: list[str]) -> list[str]:
    """What GNU parallel starts: the command with each value put in."""
    if ":::" not in args:
        return []
    at = args.index(":::")
    rest = args[:at]
    while rest and rest[0].startswith("-"):
        del rest[:2 if rest[0] in ("-j", "--jobs", "-a", "--colsep", "-C", "-N", "-n", "--delay", "--timeout", "--joblog") else 1]
    values = [a for a in args[at + 1:] if not a.startswith(":::")][:20]
    if not rest:
        return values
    said = [re.sub(r"\{\d*\}", lambda _m, v=v: v, " ".join(rest)) if any(re.search(r"\{\d*\}", a) for a in rest) else " ".join([*rest, v]) for v in values]
    return said[:20]
