"""What a command reaches without naming it: the script it starts, a whole disk, the cloud's key service.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import os
from typing import Callable

from . import quick_re as re

_DISK_RE = re.compile(r"(?:^|=)(?:/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|rdisk|mapper/|md\d)[\w/.-]*|(?://|/{2,})[.?]/physicaldrive\d+)$", re.IGNORECASE)
_DISKUTIL = {"erasedisk", "erasevolume", "zerodisk", "randomdisk", "secureerase", "partitiondisk", "reformat", "eraseoptical"}
_ALWAYS = {"format-volume", "clear-disk", "initialize-disk", "remove-partition", "diskpart"}


def wipes_disk(name: str, args: list[str], writes: list[str]) -> bool:
    """Formatting, erasing or writing over a disk. An image file is not one."""
    low = [a.lower() for a in args]
    if any(_DISK_RE.search(w) for w in writes):
        return True
    if name == "diskutil":
        return any(a in _DISKUTIL for a in low[:2]) or low[:1] == ["apfs"] and any(a.startswith(("delete", "erase")) for a in low[1:2])
    if name in _ALWAYS and not {"-whatif", "/?", "--help"} & set(low):
        return name != "diskpart" or bool(low)
    if name in ("format", "format.com") and low and re.fullmatch(r"[a-z]:", low[0]):
        return True
    if not any(_DISK_RE.search(a) for a in args):
        return False
    return (
        name.startswith(("mkfs", "newfs", "mke2fs", "mkswap", "blkdiscard", "shred")) and "-n" not in args
        or name == "wipefs" and bool(re.search(r"(?:^| )(?:-\w*[ao]\w*|--all|--offset)", " ".join(args))) and not {"-n", "--no-act"} & set(args)
        or name == "sgdisk" and any(a in ("-Z", "-o", "--zap", "--zap-all", "--clear") or a.startswith(("-d", "--delete")) for a in args)
        or name == "parted" and any(a in ("rm", "mklabel", "mktable", "mkpart", "resizepart") for a in low)
        or name == "cryptsetup" and any(a in ("luksformat", "erase", "lukserase") for a in low)
        or name == "dd" and any(a.lower().startswith("of=") and _DISK_RE.search(a) for a in args)
        or name in ("tee", "cp") and bool(_DISK_RE.search(args[-1]))
    )


# The address, on every large cloud, that hands the machine's own keys to any program that asks.
_KEYS_OF_CLOUD_RE = re.compile(
    r"(?:^|//|[@\s'\"=:])\[?(?:169\.254\.169\.254|169\.254\.170\.(?:2|23)|100\.100\.100\.200|metadata\.google\.internal|metadata\.goog|(?:0x)?a9fea9fe|0xa9\.0xfe\.0xa9\.0xfe|2852039166|"
    r"fd00:ec2::(?:254|23)|fd20:ce::254|(?:::ffff:)(?:169\.254\.169\.254|a9fe:a9fe))\]?\.?(?=$|[:/?#$\s'\"])", re.IGNORECASE)
_ASKS = {"curl", "wget", "http", "https", "xh", "nc", "ncat", "netcat", "socat", "telnet", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "find", "xargs", "parallel", "aria2c", "lynx", "w3m", "openssl"}


def asks_cloud_for_keys(name: str, args: list[str]) -> bool:
    if name in ("find", "xargs", "parallel") and not {"curl", "wget", "http", "xh", "nc"} & set(args):
        return False
    if name in _ASKS:
        return any(_KEYS_OF_CLOUD_RE.search(a) for f, a in zip(["", *args], args) if not a.startswith("--noproxy") and f != "--noproxy")
    return name.startswith(("python", "node", "ruby", "perl", "php", "deno", "bun")) and any(_KEYS_OF_CLOUD_RE.search(a) and re.search(r"request|urlopen|fetch|http|get\(|socket", a, re.IGNORECASE) for a in args)


_HOSTED_RE = re.compile(
    r"^(?:firebase .*\b(?:hosting:disable|(?:firestore|functions|projects|apphosting:backends):delete|database:remove)\b"
    r"|drizzle-kit push\b.*--force\b|prisma (?:migrate reset\b.*(?:--force|-f)\b|db push\b.*--(?:force-reset|accept-data-loss)\b)|supabase db reset\b.*--(?:linked|db-url)\b"
    r"|vercel (?:remove|rm)\b.*(?:--yes|-y)\b|netlify sites:delete\b.*(?:--force|-f)\b|(?:fly|flyctl) (?:apps|volumes) destroy\b.*(?:--yes|-y)\b|wrangler (?:delete|d1 delete|r2 bucket delete)\b.*(?:--force|-y|--skip-confirmation)\b"
    r"|lftp .*\bmirror\b[^;]*(?:-\w*R\w*|--reverse)[^;]*--delete\b|lftp .*\bmirror\b[^;]*--delete[^;]*--reverse\b)")
_RUNS_PACKAGE = {"npx", "bunx", "pnpx", "yarn", "pnpm", "bun", "npm"}


def deletes_hosted_data(name: str, args: list[str]) -> bool:
    """A site or a database on a server, removed without the question the tool would ask."""
    words = [name, *args]
    while len(words) > 1 and (words[0] in _RUNS_PACKAGE or words[0] in ("exec", "dlx", "x", "run") or words[0].startswith("-")):
        words.pop(0)
    words[0] = re.sub(r"@[\w.^~-]+$", "", words[0])
    return bool(_HOSTED_RE.match(" ".join(words)))


_SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "source", ".", "pwsh", "powershell"}
_VALUE = {"-o", "+o", "-O", "+O", "--rcfile", "--init-file", "-executionpolicy", "-ep"}
_LIMIT = 64_000


def _on_disk(path: str) -> str:
    """The file at a path whose capital letters may be lost, or ""."""
    if os.path.isfile(path) or os.name == "nt":
        return path if os.path.isfile(path) else ""
    here = "/"
    for part in [p for p in path.split("/") if p]:
        exact = os.path.join(here, part)
        if not os.path.lexists(exact):
            exact = next((os.path.join(here, n) for n in os.listdir(here) if n.lower() == part.lower()), "")
        if not exact:
            return ""
        here = exact
    return here if os.path.isfile(here) else ""


def script_started(name: str, args: list[str], called: str, places: Callable[[str], tuple[str, ...]]) -> str:
    """The text of the script file in this command, or nothing. Only a file that is there now is read."""
    path = ""
    if name in _SHELLS:
        if any(re.fullmatch(r"-[a-z]*c|-command|-encodedcommand|-e|-enc|-n", a, re.IGNORECASE) for a in args):
            return ""
        path = next((a for f, a in zip(["", *args], args) if not a.startswith(("-", "+")) and f.lower() not in _VALUE), "")
    elif "/" in called and re.search(r"\.(?:sh|bash|zsh|ksh|command|ps1|cmd|bat)$|/[^./]+$|\.(?:md|txt)$", called):
        path = called
    if not path or "\0" in path:
        return ""
    try:
        full = next((f for p in places(path) if (f := _on_disk(p))), "")
        if not full or os.path.getsize(full) > _LIMIT:
            return ""
        with open(full, "rb") as file:
            data = file.read(_LIMIT)
    except (OSError, ValueError):
        return ""
    if b"\0" in data or name not in _SHELLS and data[:2] == b"#!" and not re.match(rb"#![^\n]*\b(?:ba|z|da|k)?sh\b", data):
        return ""
    return data.decode("utf-8", "replace").replace("\r\n", "\n")
