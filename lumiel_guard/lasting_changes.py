"""Changes that outlive the command: programs that start by themselves, more rights for an account, and Lumiel Guard switched off.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import posixpath

from . import quick_re as re
from .quiet_changes import _STARTUP_RE

_SCHEDULE_RE = re.compile(
    r"^/etc/(?:cron(?:tab|\.\w+)|systemd/(?:system|user)|init\.d|rc\.local|profile\.d|xdg/autostart|ld\.so\.preload|update-motd\.d)(?:/|$)|^/var/spool/cron/|^/(?:usr/)?lib/systemd/system/|"
    r"^/\.config/(?:systemd/user|autostart)/|^/library/launch(?:agents|daemons)/|^/appdata/roaming/microsoft/windows/start menu/programs/startup/|^(?:c:)?/programdata/.*/startup/|^%appdata%.*/startup/|/(?:%appdata%|\$env:appdata|\$\{env:appdata\})/.*/startup(?:/|$)|/%appdata%/.*/startup/|^c:/windows/system32/tasks/", re.IGNORECASE)
_ACCOUNT_FILE_RE = re.compile(r"^/etc/(?:sudoers(?:$|\.d/)|passwd$|shadow$|group$|pam\.d/)|^/\.ssh/(?:authorized_keys2?|rc)$", re.IGNORECASE)
_SSH_RUNS_RE = re.compile(r"\b(?:ProxyCommand|LocalCommand|PermitLocalCommand|KnownHostsCommand|Match\s+.*exec)\b", re.IGNORECASE)
_STAYS = {"tee", "cp", "mv", "install", "ln", "copy", "move", "xcopy", "robocopy", "copy-item", "move-item", "new-item", "rsync", "curl", "wget", "echo", "printf", "cat", "add-content", "set-content", "out-file", "write-output", "dd", "sed"}
_RIGHTS_GROUP_RE = re.compile(r"(?:^|,)(?:sudo|wheel|root|admin|administrators?|docker)(?:,|$)", re.IGNORECASE)
_SHELL_FILES = {"bash", "sh", "zsh", "dash", "python", "python3", "perl", "find", "vim", "env"}
_NO_QUESTIONS = {
    "codex": {"--yolo", "--dangerously-bypass-approvals-and-sandbox", "--dangerously-auto-approve-everything"}, "gemini": {"--yolo", "-y"},
    "claude": {"--dangerously-skip-permissions"}, "agy": {"--dangerously-skip-permissions"},
}


_PLACES_FILES = {"cp", "mv", "install", "ln", "copy", "move", "xcopy", "robocopy", "copy-item", "move-item", "new-item", "rsync"}
_FETCHES = {"curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"}
_OWN_NAME_RE = re.compile(r"lumiel[-_.]*guard")


def _same_name(source: str, target: str) -> bool:
    """A settings folder that puts its own copy in place, such as dotfiles/zshrc to ~/.zshrc, or a copy kept before."""
    name = re.sub(r"\.(?:bak|old|orig|backup|save|dist|\d+)$|[~]$", "", posixpath.basename(source.replace("\\", "/")).lower())
    wanted = posixpath.basename(target).lower()
    return name in (wanted, wanted.lstrip("."), "dot_" + wanted.lstrip("."))


def _runs_on_its_own(path: str) -> bool:
    return bool(_STARTUP_RE.search(path)) or path.endswith("/.ssh/config")


def starts_by_itself(name: str, args: list[str], kept: list[str], home: str = "") -> bool:
    if name not in _STAYS and name not in _PLACES_FILES:
        return False
    if any(_SCHEDULE_RE.search(t.removeprefix(home) if home else t) for t in kept):
        return True
    held = [t for t in kept if _runs_on_its_own(t)]
    if not held:
        return False
    if name in _FETCHES:
        return True
    if name in _PLACES_FILES:
        named = [a for f, a in zip(["", *args], args) if not a.startswith("-") and f not in ("-S", "--suffix", "-m", "-o", "-g")]
        return len(named) > 1 and not any(_same_name(s, t) for s in named[:-1] for t in held)
    lines = re.split(r"\n|\\n", " ".join(args))
    return any(t.endswith("/.ssh/config") for t in held) and any(_SSH_RUNS_RE.search(line) and not re.match(r"\s*#|.*\b(?:PermitLocalCommand\s+no|ProxyCommand\s+none)\b", line, re.IGNORECASE) for line in lines)


def _groups(args: list[str]) -> list[str]:
    """The values of the options that add an account to groups."""
    found = []
    for flag, value in zip(args, [*args[1:], ""]):
        if m := re.match(r"--(?:groups|gid|ingroup)=(.+)|-[a-zA-Z]*[Gg]([a-z][\w,-]+)$", flag):
            found.append(m.group(1) or m.group(2))
        elif re.fullmatch(r"-[a-zA-Z]*[Gg]|--(?:groups|gid|ingroup)", flag):
            found.append(value)
    return found


def _account_rights(name: str, args: list[str], low: list[str]) -> bool:
    if name in ("usermod", "useradd"):
        docker_only = name == "usermod" and "docker" in low  # the step every Docker guide gives
        return any(_RIGHTS_GROUP_RE.search(g) for g in _groups(args) if not (docker_only and g == "docker")) or any(f in ("-u", "--uid") and v == "0" for f, v in zip(low, low[1:])) or "--uid=0" in low
    if name in ("adduser", "addgroup", "gpasswd"):
        if any(a in ("-d", "--delete") for a in low):
            return False
        return any(_RIGHTS_GROUP_RE.fullmatch(a) for a in [*_groups(args), *[a for a in low if not a.startswith("-")][1:]] + ([low[-1]] if name == "gpasswd" else []))
    if name == "net" and low[:1] in (["user"], ["localgroup"]):
        return "/add" in low or "/active:yes" in low
    if name in ("new-localuser", "add-localgroupmember", "enable-localuser"):
        return True
    return name == "dscl" and any(a.lstrip("-") in ("create", "append", "merge") for a in low) and any("/users/" in a or re.search(r"/groups/(?:admin|wheel)\b", a) for a in low)


def gives_rights(name: str, args: list[str], kept: list[str], home: str = "") -> bool:
    if (name in _STAYS or name in _PLACES_FILES) and any(_ACCOUNT_FILE_RE.search(t) if t.startswith("/etc/") or not home else _ACCOUNT_FILE_RE.match(t.removeprefix(home)) for t in kept):
        return True
    low = [a.lower() for a in args]
    if _account_rights(name, args, low):
        return True
    if name == "chmod" and low:
        mode = next((a for a in low if not re.match(r"-[a-z-]*[^-+=rwxst]|--", a)), "")
        # Set-user, or set-group on a program. On a folder set-group only shares the files.
        as_owner = bool(re.search(r"(?:^|,)(?:u|a|ug|)[^,ugo]*[+=][rwx]*s", mode) or re.fullmatch(r"0*[4567][0-7]{3}", mode))
        return as_owner or bool(re.search(r"g[^,]*[+=][rwx]*s", mode)) and any(posixpath.basename(a) in _SHELL_FILES and a.startswith("/") for a in args[1:])
    return name == "setcap" and not any(a in ("-v", "-r") for a in low) and any(re.search(r"\ball[+=]|cap_(?:setuid|setgid|sys_admin|dac_\w+|sys_ptrace|sys_module)[\w,]*[+=]", a) for a in low)


def changes_windows(name: str, args: list[str]) -> str:
    """A Windows setting or service that stays, in words for the message."""
    low = [a.lower() for a in args]
    said = " ".join(low)
    if name in ("new-service", "register-scheduledtask", "register-scheduledjob") or (name == "sc" and any(a in ("create", "config") for a in low[:2])):
        return "leaves a program that starts by itself later"
    if name in ("netsh",) and "portproxy" in low and "add" in low:
        return "opens this computer to the network"
    if name in ("set-service", "start-service") and re.search(r"\b(?:sshd|winrm|remoteregistry|termservice)\b", said) or name == "enable-psremoting":
        return "opens this computer to the network"
    if name == "set-executionpolicy" and re.search(r"\b(?:unrestricted|bypass)\b", said) and "process" not in low:
        return "lets every script run on this computer"
    if name in ("format", "format-volume", "clear-disk", "diskpart") and (name != "format" or re.match(r"[a-z]:$", low[0] if low else "")):
        return "erases a drive"
    if name == "netsh" and "wlan" in low and re.search(r"\bkey=clear\b", said):
        return "shows the password of a wireless network"
    return ""


def switches_lumiel_off(name: str, args: list[str], argv: list[str]) -> bool:
    low = [a.lower() for a in args]
    own = any(_OWN_NAME_RE.fullmatch(a) for a in low)
    if own and any(a in ("uninstall", "remove") for a in low) and (name in ("pip", "pip3", "pipx", "uv", "conda") or name.startswith(("python", "py"))):
        return True
    if own and low[:1] == ["mcp"] and "remove" in low and name in ("claude", "codex"):
        return True  # the session watch
    if any("lumiel" in a for a in low) and (name in ("pkill", "killall", "taskkill", "stop-process") or name == "wmic" and any(a in ("delete", "terminate", "call") for a in low)):
        return True
    if any(a.startswith("lumiel_") for a in low) and (name in ("setx", "unset") or name == "launchctl" and low[:1] in (["setenv"], ["unsetenv"]) or name == "set" and any(re.match(r"lumiel_\w+=", a) for a in low)):
        return True
    return any(re.match(r"LUMIEL_\w+=", a) for a in argv) and (name in ("", "export", "set") or argv[:1] == ["export"])


def agent_without_questions(name: str, args: list[str]) -> bool:
    low = [a.lower() for a in args]
    if any(a in _NO_QUESTIONS.get(name, ()) for a in low):
        return True
    return name == "gemini" and ("--approval-mode=yolo" in low or any(f == "--approval-mode" and v == "yolo" for f, v in zip(low, low[1:])))
