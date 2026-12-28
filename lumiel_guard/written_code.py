"""What a session leaves behind for a later step: files it downloads, copies of secrets, and code it writes.

Each step looks harmless alone. A file is downloaded; the next command runs it. A script is written; the next
command starts it.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Callable
import zlib

from . import quick_re as re
from .late import late, new_file


lzma, tarfile, zipfile = late("lzma"), late("tarfile"), late("zipfile")

_LIMIT = 1000


class Notes:
    """The files one session has downloaded, and those that hold a copy of its secrets."""

    def __init__(self, path: str | None = None) -> None:
        self.path = f"{path}.notes" if path else ""
        self.downloads: set[str] = set()
        self.secrets: set[str] = set()
        self.archives: set[str] = set()
        self.unknown: set[str] = set()  # downloads from a server that is not a known one
        if self.path:
            try:
                stored = json.loads(Path(self.path).read_text(encoding="utf-8"))
                self.downloads, self.secrets, self.archives, self.unknown = (set(map(str, stored.get(k, ()))) for k in ("downloads", "secrets", "archives", "unknown"))
            except (OSError, ValueError, AttributeError, TypeError):
                pass  # the first command of the session
        self._before = self._all()

    def _all(self) -> tuple[frozenset[str], ...]:
        return frozenset(self.downloads), frozenset(self.secrets), frozenset(self.archives), frozenset(self.unknown)

    def save(self) -> None:
        if not self.path or self._all() == self._before:
            return
        body = json.dumps({"downloads": sorted(self.downloads)[-_LIMIT:], "secrets": sorted(self.secrets)[-_LIMIT:], "archives": sorted(self.archives)[-_LIMIT:], "unknown": sorted(self.unknown)[-_LIMIT:]})
        try:
            handle, name = new_file(os.path.dirname(self.path) or ".")
            with os.fdopen(handle, "w", encoding="utf-8") as out:
                out.write(body)
            os.replace(name, self.path)
        except OSError:
            pass  # the command itself has been checked; only the memory of it is lost


_CODE_FILE_RE = re.compile(r"\.(?:py|pyw|js|mjs|cjs|ts|mts|cts|tsx|jsx|rb|pl|php|go|rs|java|kt|kts|swift|cs|c|cc|cpp|lua|r|ps1|psm1)$", re.IGNORECASE)
_SHELL_FILE_RE = re.compile(r"\.(?:sh|bash|zsh|fish|ksh|command|bat|cmd)$", re.IGNORECASE)
_SHEBANG_RE = re.compile(r"#!\s*(?:\S*/)?(?:env\s+(?:-\S+\s+)*)?(?:\S*/)?([a-z]+)[\d.]*(?:\s|$)")
_JOIN = r"[\"'\s/\\,+)(]"
_KEY_FILE_RE = re.compile(
    rf"\.ssh{_JOIN}{{1,8}}(?:(?:os\.sep|path\.sep){_JOIN}{{1,8}})?id_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.aws{_JOIN}{{1,8}}credentials\b|\.gnupg{_JOIN}{{1,8}}private|\.netrc\b|\.git-credentials\b", re.IGNORECASE)
_READS_RE = re.compile(
    r"\bopen\s*\(|read_text|read_bytes|read_to_string|\bfs::read\b|readFile(?:Sync)?|readTextFile|createReadStream|file_get_contents|\b(?:File|IO)\.(?:bin)?read|readAll(?:Bytes|Lines)|ReadFile|ReadAll(?:Text|Bytes|Lines)|readString\(|FileInputStream|FileReader|"
    r"Get-Content|copyfile|\bcopy2\(|\bshutil\.copy|\bfile_copy|copyFile|\bBun\.file|\bfopen\s*\(|\.read\(\)", re.IGNORECASE)
_HOME_RE = re.compile(r"~|home\(\)|homedir\(\)|expanduser|USERPROFILE|\bHOME\b|UserHomeDir|[/\\](?:home|Users)[/\\]", re.IGNORECASE)
_AGENT_FILE_RE = re.compile(rf"\.lumiel_guard\b|\.(?:claude|codex|gemini|cursor){_JOIN}{{1,8}}(?:settings(?:\.local)?\.json|hooks\.json|config\.toml|hooks)\b", re.IGNORECASE)
_AGENT_FOLDER_RE = re.compile(r"\.(?:claude|codex|gemini|cursor)[\"']\s*\)", re.IGNORECASE)
_REMOVES = r"rmtree|unlink|\brm(?:Sync|dirSync)?\s*\(|os\.remove|removeSync|RemoveAll|Remove-Item|File\.delete|shutil\.move|\.rename\(|os\.r(?:ename|eplace)|renameSync|truncate(?:Sync)?\s*\(|[\"'](?:rm|del|unlink)[\"']\s*,"
_REMOVES_RE = re.compile(_REMOVES, re.IGNORECASE)
_CHANGES_RE = re.compile(rf"{_REMOVES}|write_text|write_bytes|writeFile|appendFile|json\.dump\b|\bopen\s*\([^\n]{{0,160}}[\"'](?:[wax][bt]?\+?|r[bt]?\+)[bt]?[\"']|Set-Content|Out-File|File\.write|WriteAll\w+\(|writeString\(|file_put_contents|copyfile|shutil\.copy|copyFile", re.IGNORECASE)
_SET_RE = re.compile(r"^\s*(?:(?:const|let|var|final|mut|auto|my|val|local|String|Path|File|string|char)\s+)*\$?(\w{1,60})\s*(?::\s*[\w.\[\], ]{1,40})?(?::=|=)(?!=)\s*(.*)$")
_EACH_RE = re.compile(r"\bfor\s*\(?\s*(?:const\s+|let\s+|var\s+)?(\w{1,60})\s+(?:in|of)\s+(.{1,2000})|()(\w{1,60})\.(?:map|forEach)\(\s*(?:async\s*)?\(?(\w{1,60})")
_COMMENT_RE = re.compile(r"^\s*(?:#(?!!)|//|\*|/\*|--\s)")


def programs_in(archive: str) -> list[str]:
    """The names of the scripts and programs in an archive. Only the list is read; nothing is unpacked."""
    found: list[str] = []
    try:
        if os.path.getsize(archive) > 30_000_000:
            return found
        if zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as packed:
                names = [(i.filename, bool(i.external_attr >> 16 & 0o111) and not i.is_dir()) for i in packed.infolist()[:20_000]]
        else:
            names, seen = [], 0
            with tarfile.open(archive, "r:*") as tape:
                for member in tape:
                    names.append((member.name, member.isfile() and bool(member.mode & 0o111)))
                    seen += member.size
                    if len(names) > 20_000 or seen > 300_000_000:
                        break
        for name, runs in names:
            if runs or _CODE_FILE_RE.search(name) or _SHELL_FILE_RE.search(name) or name.lower().endswith((".exe", ".msi")):
                found.append(name)
    except (OSError, EOFError, ValueError, zlib.error, lzma.LZMAError, tarfile.TarError, zipfile.BadZipFile, RuntimeError, NotImplementedError):
        pass  # not an archive that can be read; it stays marked as a download
    return sorted(found, key=lambda n: (n.count("/"), n))[:200]


def _steps(content: str) -> list[str]:
    """The lines of the code without comments, each call that spans several lines joined into one."""
    out: list[str] = []
    joined = 0
    for line in content.splitlines():
        if _COMMENT_RE.match(line) or not line.strip():
            continue
        if out and joined < 12 and out[-1][-1:] in "(,+[" and len(out[-1]) < 2_000:
            out[-1] = f"{out[-1]} {line.strip()}"
            joined += 1
        else:
            out.append(line.rstrip())
            joined = 0
    return out


def _named(steps: list[str], found: Callable[[str], object]) -> re.Pattern[str] | None:
    """The variables that hold such a path, and those set from them."""
    names: set[str] = set()
    held: re.Pattern[str] | None = None
    sets = [(m.group(1), m.group(2)[:2_000]) for m in map(_SET_RE.match, steps) if m]
    for each in filter(None, map(_EACH_RE.search, steps)):
        sets.append((each.group(1), each.group(2)) if each.group(1) else (each.group(5), each.group(4)))
    for _ in range(3):
        fresh = {n for n, value in sets if n not in names and (found(value) or held and held.search(value) and not _READS_RE.search(value))}
        if not fresh or len(names) > 40:
            break
        names |= fresh
        held = re.compile(rf"(?<![\w.\"'])\$?(?:{'|'.join(map(re.escape, sorted(names)))})\b(?!\s*=[^=])")
    return held


def reads_key_file(content: str) -> bool:
    if not _KEY_FILE_RE.search(content):
        return False
    steps = _steps(content)
    held = _named(steps, _KEY_FILE_RE.search)
    return any(_READS_RE.search(s) and (_KEY_FILE_RE.search(s) or held and held.search(s)) for s in steps)


def changes_agent_settings(content: str) -> bool:
    if not (_AGENT_FILE_RE.search(content) or _AGENT_FOLDER_RE.search(content)) or not _CHANGES_RE.search("\n".join(steps := _steps(content))):
        return False
    home = _named(steps, lambda value: _HOME_RE.search(value) and len(value) < 80 and not re.search(r"\.\w{4,}[\"']", value))

    def at_home(text: str) -> bool:
        return bool(_HOME_RE.search(text) or home and home.search(text))

    def is_file(text: str) -> bool:
        return bool(_AGENT_FILE_RE.search(text)) and at_home(text) and not _READS_RE.search(text)

    held = _named(steps, is_file)
    folder = _named(steps, lambda value: _AGENT_FOLDER_RE.search(value) and at_home(value))
    for s in steps:
        if _CHANGES_RE.search(s) and (_AGENT_FILE_RE.search(s) and at_home(s) or held and held.search(s)):
            return True
        if _REMOVES_RE.search(s) and (_AGENT_FOLDER_RE.search(s) and at_home(s) or folder and any(re.match(r"\s*[,)]", s[m.end():]) for m in folder.finditer(s))):
            return True
    return False


def _started_with(content: str) -> str:
    found = _SHEBANG_RE.match(content[:200])
    return found.group(1) if found else ""


def is_code(path: str, content: str = "") -> bool:
    return bool(_CODE_FILE_RE.search(path)) or _started_with(content) in ("python", "node", "ruby", "perl", "php", "deno", "bun", "pwsh")


def is_shell(path: str, content: str) -> bool:
    return bool(_SHELL_FILE_RE.search(path)) or _started_with(content) in ("sh", "bash", "zsh", "dash", "ksh", "fish", "ash")
