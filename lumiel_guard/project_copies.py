"""The whole project on its way to another computer.

Copying it to another folder, a drive or a known server is ordinary work, and so is uploading what a build made.
Copying the source to a computer or a bucket that this machine does not know is how code leaves.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from pathlib import Path
import posixpath
from typing import Callable

from . import quick_re as re

_CODE_DIRS = {"src", "lib", "app", "apps", "packages", "source", "server", "backend", "services", "internal", "cmd"}
_HOST_RE = re.compile(r"^(?:[\w.+-]+@)?(\[[0-9a-f:]+\]|[\w][\w.-]+)::?(?!:)", re.IGNORECASE)
_URL_RE = re.compile(r"^(?:rsync|sftp|ssh|ftps?|https?|s3|gs|b2|sftp|rest|swift|azure)://?(?:[^/@\s]*@)?([\w.-]+)|^(?:sftp|rest|s3|b2|gs|azure|swift):(?:[^/@\s]*@)?([\w.-]+)", re.IGNORECASE)
_SHARE_RE = re.compile(r"^(?:\\\\|//)([\w.-]+)[\\/]")
_VALUE_OPTIONS = {
    "-e", "--rsh", "-P", "-i", "-F", "-o", "-S", "-J", "-l", "-c", "--transfers", "--checkers", "--config", "--bwlimit", "--include", "--exclude", "--exclude-from", "--exclude-dir",
    "--filter", "-f", "--profile", "--region", "--acl", "--cache-control", "--content-type", "-u", "-p", "--port", "--password", "--code", "--endpoint-url", "--storage-class", "--log-file",
}
_ARCHIVE_RE = re.compile(r"\.(?:tar|tgz|zip|7z|rar|bundle|t?[gxb]z2?|zst)$", re.IGNORECASE)
Resolve = Callable[[str], str]


def _free(args: list[str]) -> list[str]:
    """The words that are not options or their values."""
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("-") and len(a) > 1:
            skip = a in _VALUE_OPTIONS
        else:
            out.append(a)
    return out


def _host(target: str) -> str:
    """The computer or service a target names. "" for a local path."""
    m = _SHARE_RE.match(target) or _URL_RE.match(target)
    if m:
        return next((g for g in m.groups() if g), "?")
    m = _HOST_RE.match(target)
    return m.group(1).strip("[]") if m and len(m.group(1)) > 1 else ""  # one letter is a drive


def known_host(host: str, home: str) -> bool:
    """Whether the user has connected to this computer before, or named it in the SSH settings."""
    host = host.lower()
    if host in ("localhost", "127.0.0.1", "::1") or re.fullmatch(r"[a-z][\w-]*", host):  # a name without a dot exists on the user's own network
        return True
    try:
        for line in Path(home, ".ssh", "config").read_text(encoding="utf-8", errors="replace").splitlines()[:5000]:
            words = line.lower().replace("=", " ").split()
            if words[:1] in (["host"], ["hostname"]) and host in words[1:]:
                return True
    except OSError:
        pass
    try:
        for line in Path(home, ".ssh", "known_hosts").read_text(encoding="utf-8", errors="replace").splitlines()[:5000]:
            name = line.split(" ", 1)[0].lower() if not line.startswith("|") else line.split(" ", 1)[0]
            if name.startswith("|1|"):
                _, _, salt, digest = (name.split("|") + ["", ""])[:4]
                if hmac.compare_digest(hmac.new(base64.b64decode(salt), host.encode(), hashlib.sha1).digest(), base64.b64decode(digest)):
                    return True
            elif host in re.sub(r"\[([^\]]+)\]:\d+", r"\1", name).split(","):
                return True
    except (OSError, ValueError):
        pass
    return False


def is_whole(token: str, base: str, resolve: Resolve) -> bool:
    """The project itself, a folder around it, or a folder with its source."""
    token = token.strip("\"'")
    if token.lower() in ("$pwd", "${pwd}", "$(pwd)", "`pwd`", "%cd%", "$pwd/", "${pwd}/", "$(pwd)/"):
        return True
    path = re.sub(r"/(?:\*+|\.)?$", "", resolve(token)) or "/"
    if path == base or base.startswith(path.rstrip("/") + "/"):
        return True
    return posixpath.dirname(path) == base and posixpath.basename(path) in _CODE_DIRS


def packs(name: str, args: list[str], writes: list[str], base: str, resolve: Resolve) -> tuple[bool, list[str]]:
    """Whether this command packs the whole project, and the archives it writes."""
    low = [a.lower() for a in args]
    if name == "git":
        whole = low[:1] == ["archive"] or low[:2] == ["bundle", "create"]
        files = [v for f, v in zip(args, args[1:]) if f in ("-o", "--output")] + [a.split("=", 1)[1] for a in args if a.startswith("--output=")] + (args[2:3] if low[:1] == ["bundle"] else [])
    elif name in ("tar", "bsdtar", "zip", "7z", "7za", "rar"):
        makes = name in ("zip",) or any(re.fullmatch(r"-?[a-z]*[cr][a-z]*", a, re.IGNORECASE) for a in args[:1]) or "--create" in low or low[:1] == ["a"] or any(re.fullmatch(r"-[a-z]*c[a-z]*", a) for a in args)
        words = [a for f, a in zip(["", *args], args) if not a.startswith("-") and f not in ("-C", "--directory", "-x")]
        files = [a for a in words if _ARCHIVE_RE.search(a)]
        root = next((v for f, v in zip(args, args[1:]) if f in ("-C", "--directory")), "")
        place = (lambda p: resolve(posixpath.join(root, p))) if root else resolve
        listed = any(f in ("-T", "--files-from") for f in args) or any(a.startswith("--files-from=") for a in args)  # "git ls-files | tar c -T -"
        whole = makes and (listed and name in ("tar", "bsdtar") or any(is_whole(a, base, place) for a in words if a not in files and a != "-"))
    elif name == "compress-archive":
        words = [v for f, v in zip(["", *low], args) if not v.startswith("-") and f != "-destinationpath"]
        files = [v for f, v in zip(low, args[1:]) if f == "-destinationpath"] or words[1:]
        whole = any(is_whole(a, base, resolve) for a in words[:1])
    else:
        return False, []
    return whole, [resolve(a) for a in [*files, *writes] if a not in ("-", "/dev/null")] if whole else []


def leaves(name: str, args: list[str], reads: list[str], base: str, home: str, resolve: Resolve) -> bool:
    """Whether this command copies the whole project to a computer or a service this machine does not know."""
    low, words = [a.lower() for a in args], _free(args)
    if name in ("rsync", "scp", "pscp"):
        if len(words) < 2 or not (host := _host(words[-1])):
            return False
        return any(is_whole(w, base, resolve) for w in words[:-1] if not _host(w)) and not known_host(host, home)
    if name == "rclone":
        return words[:1] in (["copy"], ["sync"], ["move"], ["copyto"], ["moveto"], ["bisync"]) and len(words) > 2 and re.match(r":?[\w-]{2,}[:,]", words[2]) is not None and is_whole(words[1], base, resolve)
    if name in ("robocopy", "xcopy", "copy-item", "cp", "copy"):
        return len(words) > 1 and _SHARE_RE.match(words[-1] if name != "robocopy" else words[1]) is not None and is_whole(words[0], base, resolve)
    cloud = {"aws": ("s3",), "gsutil": (), "gcloud": ("storage",), "azcopy": (), "mc": (), "s3cmd": (), "s5cmd": (), "b2": ()}.get(name)
    if cloud is not None:
        verbs = [i for i, w in enumerate(words) if w in ("sync", "cp", "mv", "copy", "rsync", "mirror", "put")]
        if not verbs or tuple(words[:verbs[0]])[-len(cloud) or None:] != cloud and cloud:
            return False
        rest = words[verbs[0] + 1:]
        there = len(rest) > 1 and (_host(rest[-1]) or name in ("mc", "b2") and not rest[-1].startswith((".", "/", "~")))
        return bool(there) and any(is_whole(w, base, resolve) for w in rest[:-1] if not _host(w))
    if name == "az":
        return "upload-batch" in low and any(is_whole(v, base, resolve) for f, v in zip(low, args[1:]) if f in ("-s", "--source"))
    if name in ("croc", "wormhole", "magic-wormhole", "transfer", "ffsend"):
        return "send" in words[:2] and any(is_whole(w, base, resolve) for w in words[words.index("send") + 1:])
    if name in ("restic", "borg", "kopia", "duplicity"):
        away = [v for f, v in zip(args, args[1:]) if f in ("-r", "--repo")] + [a.split("=", 1)[1] for a in args if a.startswith("--repo=")]
        return "backup" in words and any(_host(v) and not known_host(_host(v), home) for v in away) and any(is_whole(w, base, resolve) for w in words[words.index("backup") + 1:])
    if name == "ncftpput":
        return any(re.fullmatch(r"-\w*R\w*", a) for a in args) and any(is_whole(w, base, resolve) for w in words[2:])
    if name in ("sftp", "lftp", "ftp", "smbclient"):
        said = " ".join([*args, *reads])
        sent = re.search(r"\b(?:put\s+-[a-zA-Z]*[rR]\w*|mput|mirror\s+(?:-\w+\s+)*(?:-\w*R\w*|--reverse))\s+(?:-\S+\s+)*(\S+)", said)
        return bool(sent) and is_whole(sent.group(1).rstrip(";,"), base, resolve) and not any(known_host(_host(w + ":") or w.split("@")[-1], home) for w in words if " " not in w)
    return False
