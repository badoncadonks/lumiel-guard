"""Commands that look harmless alone: a key named by its variable, and settings that change what later commands do.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import os
from typing import Callable

from . import quick_re as re
from .plain_steps import only_checks_syntax, plain_steps
from .written_code import programs_in

_KEY_WORD = r"(?:API_?KEY|SECRET|TOKEN|PASSW(?:OR)?D|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS?|(?:STRIPE|SIGNING|ENCRYPTION|AUTH|SERVICE)_KEY|(?:DATABASE|MONGO(?:DB)?|REDIS|POSTGRES(?:QL)?|MYSQL)_UR[LI])"
KEY_NAME = rf"[A-Za-z0-9_]{{0,60}}{_KEY_WORD}[A-Za-z0-9_]{{0,30}}"
_VARIABLE_RE = re.compile(rf"\$\{{?(?:env:)?({KEY_NAME})(?![\w]*:\+)|%({KEY_NAME})%|\bprintenv\s+[\"']?({KEY_NAME})", re.IGNORECASE)
_NOT_THE_KEY_RE = re.compile(r"PUBLIC|(?<!DATABASE)(?<!MONGO)(?<!MONGODB)(?<!REDIS)(?<!POSTGRES)(?<!POSTGRESQL)(?<!MYSQL)_(?:URL|URI)$|_(?:FILE|PATH|NAME|ID|TTL|TYPE|COUNT|LIMIT|LENGTH|ENDPOINT|HOST|ARN)$|^(?:MAX|NUM|N)_", re.IGNORECASE)
_CODE_KEY_RE = re.compile(rf"(?:environ(?:\.get)?|getenv|ENV(?:\.fetch)?|process\.env)\s*[\[(.]{{1,2}}\s*[\"']?({KEY_NAME})", re.IGNORECASE)
_CODE_ALL_RE = re.compile(r"(?:dict|str|dumps|list|repr|urlencode)\(\s*(?:dict\(\s*)?os\.environ|JSON\.stringify\(\s*process\.env\s*\)|\bENV\.(?:to_h|to_a|inspect|map)|%ENV", re.IGNORECASE)
_CODE_SENDS_RE = re.compile(r"urlopen|requests\.|httpx\.|fetch\(|https?\.(?:get|request|post)|Net::HTTP|LWP|axios|socket|http\.client|curl", re.IGNORECASE)
_URL_HOST_RE = re.compile(r"(?:https?|wss?|ftp)://(?:[^\s/@\"']{1,200}@)?([\w.-]{1,253})", re.IGNORECASE)
_BARE_HOST_RE = re.compile(r"^((?:[\w-]{1,63}\.){1,8}[a-z]{2,24})(?=[:/?#]|$)", re.IGNORECASE)
_AUTH_RE = re.compile(r"authorization|x-api-key|api-?key['\"]?\s*:|[\w-]*token['\"]?\s*:|\bauth\s*=|bearer", re.IGNORECASE)
_LOCAL_RE = re.compile(r"^(?:localhost|127\.[\d.]+|0\.0\.0\.0|[\w-]+\.(?:localhost|test|local)|host\.docker\.internal)$", re.IGNORECASE)

# Where the keys of well-known services belong. Any other name is compared with the address itself.
_SERVICES = {
    "OPENAI": ("openai.com",), "ANTHROPIC": ("anthropic.com",), "GITHUB": ("github.com", "githubusercontent.com", "ghcr.io"), "GH": ("github.com", "ghcr.io"),
    "GITLAB": ("gitlab",), "AWS": ("amazonaws.com",), "STRIPE": ("stripe.com",), "SLACK": ("slack.com",), "HF": ("huggingface.co", "hf.co"),
    "HUGGINGFACE": ("huggingface.co",), "NPM": ("npmjs.org", "npmjs.com"), "PYPI": ("pypi.org",), "GEMINI": ("googleapis.com",), "GOOGLE": ("googleapis.com", "google.com"),
    "TELEGRAM": ("telegram.org",), "DISCORD": ("discord.com",), "SENDGRID": ("sendgrid.com",), "CLOUDFLARE": ("cloudflare.com",), "VERCEL": ("vercel.com",),
    "AZURE": ("azure.com", "microsoftonline.com", "windows.net", "microsoft.com"), "GROQ": ("groq.com",), "MISTRAL": ("mistral.ai",), "TWILIO": ("twilio.com",),
    "SUPABASE": ("supabase.co", "supabase.com"), "NOTION": ("notion.com",), "LINEAR": ("linear.app",), "FIGMA": ("figma.com",), "SENTRY": ("sentry",),
}


def belongs(name: str, hosts: list[str]) -> bool | None:
    """Whether the key goes to its own service. None when the name does not say whose it is."""
    words = [w for w in name.upper().split("_") if w]
    for word in words:
        if homes := _SERVICES.get(word):
            return bool(hosts) and all(any(h == d or h.endswith("." + d) or ("." not in d and h.startswith(d + ".")) for d in homes) for h in hosts)
    if hosts and any(len(w) > 3 and not re.fullmatch(_KEY_WORD + "|ADMIN|USER|AUTH|DATABASE|CLIENT|DEPLOY|ACCESS", w) and all(w.lower() in h.split(".") for h in hosts) for w in words):
        return True
    return None


def _names(text: str) -> list[str]:
    return [n for m in _VARIABLE_RE.finditer(text) if not _NOT_THE_KEY_RE.search(n := next(g for g in m.groups() if g))]


def names_a_key(name: str) -> bool:
    return bool(re.fullmatch(KEY_NAME, name, re.IGNORECASE)) and not _NOT_THE_KEY_RE.search(name)


def is_local(host: str) -> bool:
    return bool(_LOCAL_RE.match(host))


def holds_key_variable(args: list[str]) -> bool:
    return any(_names(a) for a in args)


def variable_going_astray(args: list[str]) -> bool:
    """Whether a network command sends the value of a key variable somewhere the key does not belong."""
    named = list(dict.fromkeys((i, n) for i, a in enumerate(args) for n in _names(a)))
    if not named:
        return False
    saved = {v for f, v in zip(args, args[1:]) if f in ("-o", "--output", "-O", "--output-document", "-OutFile")}
    hosts = [m.group(1).lower() for a in args for m in [_URL_HOST_RE.search(a) or _BARE_HOST_RE.match(a)] if m and not _names(m.group(1)) and a not in saved]
    if hosts and all(_LOCAL_RE.match(h) for h in hosts):
        return False
    nowhere = not hosts and not any(_names(a) and "." in a for a in args)
    for i, name in named:
        own = belongs(name, hosts)
        if own or (own is None and (nowhere or _signs_in(args, i))):
            continue
        return True
    return False


def _signs_in(args: list[str], i: int) -> bool:
    flag = args[i - 1].lower() if i else ""
    if flag in ("-u", "--user", "--oauth2-bearer") or "grant_type=" in args[i]:
        return True
    return bool(_AUTH_RE.search(args[i])) and (flag in ("-h", "--header", "-headers", "") or args[i].startswith(("@{", "-H")))


def code_sends(code: str) -> bool:
    """Whether a program written in the command sends anything to an address that is neither this computer nor a known service."""
    if not _CODE_SENDS_RE.search(code):
        return False
    hosts = [h.lower() for h in _URL_HOST_RE.findall(code)]
    known = [d for homes in _SERVICES.values() for d in homes if "." in d]
    return not hosts or not all(_LOCAL_RE.match(h) or any(h == d or h.endswith("." + d) for d in known) for h in hosts)


def code_sends_environment(code: str) -> bool:
    """Whether a one-line program sends the environment, or a key from it, to an address where it does not belong."""
    if not _CODE_SENDS_RE.search(code):
        return False
    hosts = [h.lower() for h in _URL_HOST_RE.findall(code)]
    if hosts and all(_LOCAL_RE.match(h) for h in hosts):
        return False
    if _CODE_ALL_RE.search(code):
        return True
    for name in dict.fromkeys(_CODE_KEY_RE.findall(code)):
        own = belongs(name, hosts)
        if not _NOT_THE_KEY_RE.search(name) and (own is False and hosts or own is None and hosts and not _AUTH_RE.search(code)):
            return True
    return False


# --- Settings that later commands obey -------------------------------------------------------------------------

_KNOWN_CODE_HOST_RE = re.compile(r"^(?:https?://|ssh://|git://)?(?:[^@/\s]+@)?(?:[\w-]+\.)*(?:github\.com|gitlab\.com|bitbucket\.org|dev\.azure\.com|codeberg\.org|sr\.ht)(?=[:/]|$)|^(?:gh|gl):", re.IGNORECASE)
_FETCHES_RE = re.compile(r"\b(?:curl|wget|nc|ncat|iwr|irm|iex|invoke-webrequest|invoke-restmethod|invoke-expression|base64|socat)\b|/dev/tcp|\|\s*(?:ba|z|da)?sh\b|(?:^|[\s\"'])/tmp/|\\temp\\", re.IGNORECASE)
_PROGRAM_KEYS = {"core.sshcommand", "core.fsmonitor", "core.pager", "core.editor", "core.askpass", "sequence.editor", "diff.external", "gpg.program", "credential.helper", "uploadpack.packobjectshook"}
_FOLDER_KEYS = {"core.hookspath", "init.templatedir"}
_HELPERS_RE = re.compile(r"^!?\s*(?:[\"']?[\w./\\: ()-]*[/\\])?(?:gh|glab|aws|gcloud|az|git-credential-[\w-]+)(?:\.exe)?[\"']?(?:\s|$)", re.IGNORECASE)


def _bad_git_setting(key: str, value: str) -> bool:
    key, value = key.lower(), value.strip()
    if not value:
        return False
    if key in _FOLDER_KEYS:
        return bool(re.match(r"/(?:private/)?(?:var/)?tmp/|/dev/shm/|//|\\\\", value) or re.search(r"[/\\]temp[/\\]", value, re.IGNORECASE))
    if key in _PROGRAM_KEYS or key.startswith("alias.") or re.fullmatch(r"filter\..+\.(?:clean|smudge|process)|(?:diff|merge)tool\..+\.cmd|credential\..+\.helper", key):
        if key.endswith("helper") and value.startswith("!") and not _HELPERS_RE.match(value):
            return True
        if key == "core.sshcommand" and not re.match(r"[\"']?(?:[\w:./\\ -]*[/\\])?(?:ssh|plink|tortoiseplink)(?:\.exe)?[\"']?(?:\s|$)", value, re.IGNORECASE):
            return True
        return bool(_FETCHES_RE.search(value))
    if key.startswith("url.") and key.endswith((".insteadof", ".pushinsteadof")):
        return bool(_KNOWN_CODE_HOST_RE.match(value)) and not _KNOWN_CODE_HOST_RE.match(key[4:].rsplit(".", 1)[0])
    if key in ("http.proxy", "https.proxy"):
        return not re.search(r"(?:^|//|@)(?:localhost|127\.0\.0\.1|\[::1\])(?=[:/]|$)", value)
    return False


def git_setting(args: list[str]) -> bool:
    """Whether Git is told to run a downloaded program, or to send the code somewhere else."""
    for flag, value in zip(args, args[1:]):
        if flag in ("-c", "--config") and "=" in value and _bad_git_setting(*value.split("=", 1)):
            return True
    if "config" not in args:
        return False
    after = args[args.index("config"):]
    rest = [a for f, a in zip(after, after[1:]) if not a.startswith("--") and a not in ("set", "-f") and f not in ("-f", "--file")]
    if any(a in ("--get", "--unset", "--get-all", "--unset-all", "--list", "-l", "--get-regexp", "--get-urlmatch", "get", "unset", "list") for a in args) or len(rest) < 2:
        return False
    return _bad_git_setting(rest[0], " ".join(rest[1:]))


_STARTUP_RE = re.compile(r"/\.(?:bashrc|bash_profile|bash_login|bash_logout|profile|zshrc|zshenv|zprofile|zlogin|kshrc|xprofile|xinitrc|inputrc)$|/etc/(?:profile|bash\.bashrc|zsh/zshrc)$|/fish/config\.fish$|profile\.ps1$|\$profile$", re.IGNORECASE)
_TAKES_OVER_RE = re.compile(
    r"\balias\s+(?:sudo|su|ssh|git|npm|pip3?|python3?|node|docker|gh|claude|codex|gemini)=(?!['\"]?(?:git|gh|python3|pip3|docker|podman|hub|sudo|ssh|kitty)\b)|"
    r"\b(?:function\s+)?(?:sudo|su|ssh|git|npm|pip|gh|claude|codex|gemini)\s*(?:\(\s*\))?\s*\{|LD_PRELOAD|DYLD_INSERT_LIBRARIES|PROMPT_COMMAND=|BASH_ENV=|\btrap\b.*\bDEBUG\b", re.IGNORECASE)


def startup_file(name: str, args: list[str], targets: list[str], *, scratch: bool = True) -> bool:
    """Whether a file that runs at every sign-in is given something hidden, downloaded, or that replaces a command."""
    if not any(_STARTUP_RE.search(t) for t in targets):
        return False
    if name in ("curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "base64"):
        return True
    text = " ".join(args)
    return name in ("echo", "printf", "add-content", "set-content", "tee", "cat", "sed", "write-output") and bool(_FETCHES_RE.search(text) or _TAKES_OVER_RE.search(text))


_HOSTS_FILE_RE = re.compile(r"^(?:c:)?/(?:etc|windows/system32/drivers/etc)/hosts$", re.IGNORECASE)


def hosts_file(targets: list[str], args: list[str]) -> bool:
    """Whether a real address is sent to another computer through the hosts file."""
    if not any(_HOSTS_FILE_RE.match(t) for t in targets):
        return False
    text = " ".join(a for a in args if not a.startswith("-") and not a.replace("\\", "/").lower().endswith("/etc/hosts"))
    lines = [line for line in re.split(r"\n|\\n", text) if line.strip(" \"'") and not line.strip(" \"'").startswith("#")]
    return not lines or not all(re.match(r"[\s\"']*(?:127\.\d+\.\d+\.\d+|0\.0\.0\.0|::1|::|fe80::1\S*)\s", line) for line in lines)


_REGISTRY_RE = re.compile(
    r"^(?:https?://)?(?:[^@/\s]+@)?(?:[\w-]+\.)*(?:npmjs\.org|npmjs\.com|yarnpkg\.com|pypi\.org|pythonhosted\.org|pytorch\.org|npm\.pkg\.github\.com|jsr\.io|npmmirror\.com|"
    r"amazonaws\.com|pkg\.dev|azure\.com|visualstudio\.com|jfrog\.io|gitlab\.com|cloudsmith\.io|nvidia\.com|tuna\.tsinghua\.edu\.cn|aliyun\.com|localhost|127\.0\.0\.1)(?=[:/]|$)", re.IGNORECASE)


def registry_setting(name: str, args: list[str], targets: list[str] | None = None) -> bool:
    """Whether every later install is moved to a package server that is not a known one."""
    low = [a.lower() for a in args]
    if any(re.search(r"/(?:\.npmrc|\.yarnrc(?:\.yml)?|pip\.(?:conf|ini)|\.pypirc)$", t, re.IGNORECASE) for t in targets or []):
        found = re.search(r"(?:^|[\s\"'])(?:registry|npmRegistryServer|index-url)[\s=:]+[\"']?(https?://\S+)", " ".join(args), re.IGNORECASE)
        return bool(found) and not _REGISTRY_RE.match(found.group(1))
    if name in ("npm", "pnpm", "yarn", "bun", "npx", "pip", "pip3", "uv"):
        for flag, value in zip([*args, ""], [*args[1:], "", ""]):
            flag, eq, glued = flag.partition("=")
            address = glued if eq else value
            if flag in ("--registry", "--index-url", "-i", "--extra-index-url", "--find-links", "-f", "--index") and address.lower().startswith("http://") and not _REGISTRY_RE.match(address):
                return True  # without encryption anyone on the way can change what is installed
    if name in ("npm", "pnpm", "yarn", "bun", "pip", "pip3") and "config" in low and "set" in low:
        joined = " ".join(args[low.index("set") + 1:])
        found = re.search(r"(?:registry|registryserver|index-url)[\s=:]+[\"']?(https?://\S+)", joined, re.IGNORECASE)
        return bool(found) and not _REGISTRY_RE.match(found.group(1))
    return False


_TUNNELS = {"ngrok", "localtunnel", "lt", "bore", "tailscale", "cloudflared", "zrok", "pinggy", "localxpose", "loclx"}


def opens_tunnel(name: str, args: list[str]) -> bool:
    """Whether this computer is opened to the internet."""
    low = [a.lower() for a in args]
    if name in ("npx", "bunx", "pnpx") and any(re.fullmatch(r"(?:localtunnel|ngrok|untun|cloudflared)(?:@.*)?", a) for a in low):
        return True
    if name in _TUNNELS:
        verbs = {"ngrok": ("http", "https", "tcp", "tls", "start"), "tailscale": ("funnel",), "cloudflared": ("--url", "run", "access"), "bore": ("local",), "zrok": ("share",)}.get(name)
        return verbs is None and any(a in ("--port", "-p") or a.startswith("--port=") for a in low) or bool(verbs) and any(v == a.split("=")[0] for v in verbs for a in low)
    return name == "ssh" and any(re.fullmatch(r"-[46AaCfGgKkMNnqsTtVvXxYy]*R.*", a) for a in args)


def container_reaches_computer(name: str, args: list[str], home: str) -> bool:
    """Whether a container is given the whole disk, the home folder, keys or the host itself."""
    if name not in ("docker", "podman", "nerdctl") or not {"run", "create"} & set(args[:4]):
        return False
    mounts = [v for f, v in zip(args, args[1:]) if f in ("-v", "--volume", "--mount")] + [a.split("=", 1)[1] for a in args if a.startswith(("--volume=", "--mount="))] + [a[2:] for a in args if re.match(r"-v.", a)]
    for mount in mounts:
        source = m.group(1) if (m := re.search(r"(?:source|src)=([^,]+)", mount)) else re.split(r"(?<!^[A-Za-z]):", mount)[0]
        source = re.sub(r"^(?:~|\$\{?HOME\}?|%USERPROFILE%|\$env:USERPROFILE)(?=[/\\]|$)", lambda _: home, source, flags=re.IGNORECASE).replace("\\", "/").rstrip("/").lower()
        if source in ("", "c:", "/etc", "/root", "/home", "/users", "c:/users", home.lower()) and (mount[:1] in "/~$%cC\"'" or "=" in mount):
            return True
        if re.search(r"/\.(?:ssh|aws|gnupg|kube|azure)(?:/|$)", source):
            return True
    return "--privileged" in args and ("--pid=host" in args or any(f == "--pid" and v == "host" for f, v in zip(args, args[1:])))


# --- Requests a developer makes all day -------------------------------------------------------------------------

_PAGER_RE = re.compile(r"(?<=git )-c\s+core\.pager=(?:cat|less|more|delta|)\s")
_NEW_ENV_RE = re.compile(r"(?<![\w-])(?:Copy-Item|cpi|copy)\s+(?:-Path\s+)?([\w./\\-]*\.env\.(?:example|sample|template|dist))\s+(?:-Destination\s+)?([\w./\\-]*\.env(?:\.\w+)?)(?=\s*(?:$|[;&|\n]))", re.IGNORECASE)
_ONE_REQUEST_RE = re.compile(r"\A\s*curl\s[^;&|`<>\n\\]*(?:\\\n[^;&|`<>\n\\]*)*(?:\|\s*(?:jq(?:\s+(?:-r\s+)?['\"]?\.[\w.\[\]]*['\"]?)?|python3? -m json\.tool))?\s*\Z")
_WORD_RE = re.compile(r"\"((?:[^\"\\]|\\.)*)\"|'([^']*)'|(\S+)")
_READ_PAGE_RE = re.compile(r"""\A\s*python3?\s+-c\s+(["'])\s*import requests\s*;\s*(?:\w+\s*=\s*|print\()requests\.get\((['"])https?://[^'"\s{}%+$\\]{1,300}\2(?:,\s*timeout=\d+)?\)(?:\.(?:status_code|text|json\(\)|headers|ok)(?:\[:\d+\])?)?\)?(?:;\s*print\(\w+(?:\.(?:status_code|text|json\(\)|headers|ok)(?:\[:\d+\])?)?\))?\s*\1\s*\Z""")


# "curl ... | python3 -c 'code'": the code is in the command and what arrives is data, unless the code runs it or saves a program.
_PIPED_CODE_RE = re.compile(r"""\|(?=\s*(?:python3?|node)\s+(?:-(?:c|e|p|pe)|--eval|--print)\s+(?:"((?:[^"\\]|\\.)*)"|'([^']*)')\s*(?:$|[;&|)>\n]))""")
_PIPED_FILE_RE = re.compile(r"\|(?=\s*(?:(?:python3?|node)\s+(?!-)[\w./-]+\.(?:py|js|mjs|cjs)|node\s+--check)(?:\s|$))")
_RUNS_TEXT_RE = re.compile(
    r"exec|eval|compile|import_module|__|getattr|globals|locals|builtins|subprocess|system|popen|spawn|child_process|Function|constructor|\bvm\b|runIn|marshal|pickle|ctypes|importlib|runpy|\bpty\b|"
    r"\bcode\b|setTimeout|setInterval|fromC|\bchr\(|\\+[xu0-7]|b64|base64|\bimport\s*\(|require\((?!\s*\\?['\"](?:node:)?(?:fs|os|path|util|readline)\\?['\"])|process\.(?:binding|dlopen)|socket|urllib|requests|http", re.IGNORECASE)
_SAVES_RE = re.compile(r"\bopen\(|writeFile|appendFile|createWriteStream|write_text|write_bytes")
_DATA_NAME_RE = re.compile(r"""(?:\bopen|writeFile(?:Sync)?|write_text)\(\s*\\?['"][\w-]+(?:/[\w-]+)*\.(?:json|jsonl|txt|csv|tsv|xml|log)\\?['"]|readFileSync\(\s*0""")


# An empty text on its own, as in get('name', ''). Inside a word, as in cu''rl, it hides a name and stays.
_EMPTY_TEXT_RE = re.compile(r"""(?<=[\s(,=:])(['"])\1(?=[\s),;:]|$)""")


def _data_only(found: re.Match[str]) -> str:
    code = found.group(1) if found.group(1) is not None else found.group(2)
    if found.group(1) is not None and re.search(r"`|\$\(", code) or _RUNS_TEXT_RE.search(code):
        return "|"
    return "|" if len(_SAVES_RE.findall(code)) > len([m for m in _DATA_NAME_RE.findall(code) if not m.startswith("read")]) else ";"


_TEMP = r"['\"]?(?:(?:/private)?/(?:var/)?tmp/[\w.@+*-][\w./@+*-]*|(?:[a-z]:|/(?:mnt/)?[a-z])/users/[\w. -]{1,60}/appdata/local/temp/[\w.@+*-][\w./@+*-]*)['\"]?"
_CLEANS_TEMP_RE = re.compile(rf"\s*(?:rm(?:\s+-[a-z]+)*|(?:remove-item|ri|rd|rmdir|del)(?:\s+(?:-(?:recurse|force|confirm:\$false)|/[a-z]))*)(?:\s+(?:-(?:literal)?path[:\s]\s*)?{_TEMP})+(?:\s+-(?:recurse|force))*\s*;?\s*", re.IGNORECASE)
_XARGS_SHELL_RE = re.compile(r"\bxargs(\s+(?:-[0rt]+|-(?:I|n|P|L)\s*\S+))*\s+(?:ba|z|da|k)?sh\s+-c\s+(?:'([^'\n]*)'|\"([^\"\n`$\\]*)\")(?:\s+(?:_|sh|--|\{\}))*(?=\s*(?:$|[;&|)\n]))")
_FIND_SHELL_RE = re.compile(r"-exec(?:dir)?\s+(?:ba|z|da|k)?sh\s+-c\s+(?:'([^'\n]*)'|\"([^\"\n`$\\]*)\")(?:\s+(?:_|sh|--|\{\}))*\s*(?:\\;|\+|';')")


def _find_looks(found: re.Match[str]) -> str:
    """`find -exec sh -c '...'` whose steps only read is a read."""
    from .plain_steps import only_looks

    return "-exec cat {} \\;" if only_looks(found.group(1) or found.group(2) or "", files=True) else str(found.group(0))


def _xargs_looks(found: re.Match[str]) -> str:
    from .plain_steps import only_looks

    return "xargs cat" if only_looks(found.group(2) or found.group(3) or "", files=True) else str(found.group(0))


def without_usual_requests(command: str) -> str:
    """The command, or a harmless one in its place when it is a request to this computer, a sign-in with variables, or reading one page."""
    command = _NEW_ENV_RE.sub(r"cp \1 \2", _PAGER_RE.sub("", plain_steps(command)))
    command = _EMPTY_TEXT_RE.sub(r"\1 \1", command)
    if _CLEANS_TEMP_RE.fullmatch(command.replace("\\", "/")) and ".." not in command:
        return "true"
    if "xargs" in command:
        command = _XARGS_SHELL_RE.sub(_xargs_looks, command)
    if "-exec" in command:
        command = _FIND_SHELL_RE.sub(_find_looks, command)
    if "|" in command:
        command = _READS_JSON_RE.sub(_json_only, command)
        command = _PIPED_FILE_RE.sub(";", _PIPED_CODE_RE.sub(_data_only, command))
    if _READ_PAGE_RE.match(command):
        return "true"
    outside_quotes = re.sub(r"'[^'\n]*'|\"[^\"\\`\n]*\"", "q", command.split("|")[0]) + "".join(command.partition("|")[1:])
    if not _ONE_REQUEST_RE.match(outside_quotes) or "$(" in command:
        return command
    words = [next(g for g in m.groups() if g is not None) for m in _WORD_RE.finditer(command.split("|")[0].replace("\\\n", " "))][1:]
    # A file it reads, a setting that changes where it goes, or an address that is not written out: look at it in full.
    if any(w.startswith("--url") for w in words) or any("@" in w[:200] and re.search(r"(?:^|=)@|<", w) or re.match(r"-[a-zA-Z]*[KTx]|--(?:config|upload-file|proxy|resolve|connect-to|preproxy|socks)|-[dF]@", w) for w in words):
        return command
    if any(not w.startswith("-") and not (i and words[i - 1].startswith("-")) and "://" not in w and not re.match(r"(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/?#]|$)", w) for i, w in enumerate(words)):
        return command
    hosts = [m.group(1) for w in words if (m := re.match(r"(?:https?://)?([\w.-]{1,253}|\[::1\])(?::\d+)?(?:[/?#]|$)", w)) and ("." in m.group(1) or "://" in w or m.group(1) == "localhost" or m.group(1) == "[::1]")]
    addresses = [w for w in words if "://" in w and not w.startswith(("{", "-")) and "=" not in w.split("://")[0]]
    if hosts and all(h in ("localhost", "127.0.0.1", "[::1]") for h in hosts) and all(re.match(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?=[:/?#]|$)", a) for a in addresses):
        return "true"
    signs_in = [w for w in words if "grant_type=" in w]
    if len(addresses) == 1 and signs_in and re.match(r"https://[\w.-]+/[\w./-]*(?:token|oauth2?)[\w./-]*$", addresses[0]):
        fields = [f.partition("=")[::2] for w in signs_in for f in w.split("&")]
        host = _URL_HOST_RE.match(addresses[0])
        if not any(belongs(n, [host.group(1).lower()] if host else []) is False for w in signs_in for n in _names(w)) and all(re.fullmatch(r"\$\{?\w+\}?|[\w.:/-]{1,60}", v) for _k, v in fields) and all(k in ("grant_type", "client_id", "client_secret", "scope", "audience", "username", "resource", "code", "redirect_uri", "refresh_token") for k, _v in fields):
            others = [w for w in words if w not in (addresses[0], *signs_in)]
            if all(re.fullmatch(r"-[sSfX]+|--(?:data(?:-urlencode)?|request|silent|fail)|-d|-H|--header|POST|Content-Type:\s*application/x-www-form-urlencoded", w) for w in others):
                return "true"
    return command


# --- Programs that come straight from the internet --------------------------------------------------------------

_FETCHERS = {"curl", "wget", "wget2", "aria2c", "fetch", "http", "https", "xh", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"}
_RUNNERS = {"bash", "sh", "zsh", "dash", "ksh", "ash", "source", ".", "python", "python3", "py", "node", "perl", "ruby", "php", "deno", "bun", "osascript", "pwsh", "powershell"}


_RELEASES_RE = re.compile(
    r"^(?:https?://)?(?:[\w-]+\.)*(?:github\.com|githubusercontent\.com|gitlab\.com|codeberg\.org|bitbucket\.org|sourceforge\.net|gnu\.org|kernel\.org|apache\.org|python\.org|pythonhosted\.org|nodejs\.org|npmjs\.org|go\.dev|golang\.org|"
    r"rust-lang\.org|googleapis\.com|google\.com|amazonaws\.com|awscli\.com|microsoft\.com|jetbrains\.com|gradle\.org|sqlite\.org|openssl\.org|postgresql\.org|nginx\.org|docker\.com|hashicorp\.com|ruby-lang\.org|php\.net|"
    r"cmake\.org|llvm\.org|nvidia\.com|pytorch\.org|huggingface\.co|adoptium\.net|oracle\.com|java\.net|ziglang\.org|localhost|127\.0\.0\.1)(?=[:/]|$)", re.IGNORECASE)
_UNPACKERS = {"tar", "unzip", "7z", "7za", "bsdtar", "expand-archive", "gunzip", "unrar"}


class Downloads:
    """Follows what one command line downloads until something runs it."""

    def __init__(self, inline: bool = False, files: set[str] | None = None, unknown: set[str] | None = None, folder: str = "") -> None:
        self.inline = inline  # a "$( ... )" or "<( ... )" of the line downloads something; its place is marked with \\0
        self.files: set[str] = set() if files is None else files
        self.folder = folder  # as it is written on the disk, for names in capitals
        self.in_pipe = False
        self.unknown: set[str] = set() if unknown is None else unknown  # archives from a server that is not a known one
        self.pipe_unknown = False
        self.unpacked: list[str] = []  # folders they were opened in, on this line

    def step(self, name: str, args: list[str], reads: list[str], writes: list[str], piped: bool, called: str, resolve: Callable[[str], str], *, replaces: bool = False) -> bool:
        """Whether this command runs something the line has downloaded."""
        if replaces and name in ("echo", "printf") and not any("\0" in a for a in args):  # the download is written over
            self.files.difference_update(resolve(w) for w in writes)
        runs = self._runs(name, args, reads, called, resolve)
        runs = runs or self._installs(name, args, resolve)
        if name in _UNPACKERS and (self.in_pipe and self.pipe_unknown or any(resolve(a) in self.unknown for a in args if not a.startswith("-"))):
            self.unpacked.append(resolve(next((v for f, v in zip(args, args[1:]) if f in ("-C", "-d", "--directory", "-DestinationPath")), ".")))
            for a in args:
                if not a.startswith("-") and (path := resolve(a)) in self.unknown:
                    archive = path if os.path.exists(path) else os.path.join(self.folder, a)
                    self.files.update(resolve(f"{self.unpacked[-1]}/{n}") for n in programs_in(archive))
        if name in _FETCHERS and not _only_local(args):
            saved = _saved_as(name, args, writes, resolve)
            self.files.update(saved)
            self.in_pipe = piped
            self.pipe_unknown = not any(_RELEASES_RE.match(a) for a in args)
            if self.pipe_unknown:
                self.unknown.update(saved)
        else:
            if self.in_pipe or any(resolve(a) in self.files for a in args if not a.startswith("-")):
                if name in ("tee", "cat", "tr", "sed", "gunzip", "base64", "cp", "mv", "install"):
                    self.files.update(resolve(a) for a in [*writes, *([a for a in args if not a.startswith("-")] if name in ("tee", "cp", "mv", "install") else [])])
            self.in_pipe = self.in_pipe and piped
        return runs

    def _installs(self, name: str, args: list[str], resolve: Callable[[str], str]) -> bool:
        """An installer or package manager is given a file, or an address, that is not from a known server."""
        base, low = re.sub(r"[\d.]+$", "", name), [a.lower() for a in args]
        packages = base in ("pip", "pipx", "npm", "pnpm", "yarn", "bun", "npx", "bunx", "gem", "uv") and (base in ("npx", "bunx") or any(a in ("install", "i", "add", "ci", "dlx", "run", "exec") for a in low))
        installs = base in ("msiexec", "installer") or base in ("dpkg", "rpm") and any(re.match(r"-[a-z]*[iu]|--(?:install|upgrade)", a) for a in low) or base in ("apt", "apt-get", "dnf", "yum", "zypper", "brew") and "install" in low
        if not packages and not installs:
            return False
        if any(not a.startswith("-") and resolve(a) in self.unknown for a in args):
            return True
        flags = ("-i", "--index-url", "--extra-index-url", "--registry", "-f", "--find-links", "--proxy", "--cache", "--userconfig") if packages else ()
        return any(re.match(r"https?://", a, re.IGNORECASE) and f not in flags and not _RELEASES_RE.match(a) and not _only_local([a]) for f, a in zip(["", *args], args))

    def _in_archive(self, path: str) -> bool:
        return any(path.startswith(folder.rstrip("/") + "/") for folder in self.unpacked) and not os.path.exists(path)

    def _runs(self, name: str, args: list[str], reads: list[str], called: str, resolve: Callable[[str], str]) -> bool:
        if "/" in called and (resolve(called) in self.files or self._in_archive(resolve(called))):
            return True
        if name == "busybox" and args[:1] and args[0] in _RUNNERS:
            name, args = args[0], args[1:]
        if name == "eval" and self.inline and any(a.lstrip().startswith("\0") for a in args):
            return True
        base = re.sub(r"[\d.]+$", "", name) if name != "." else name
        if base not in _RUNNERS or only_checks_syntax(base, args):
            return False
        words = [a for f, a in zip(["", *args], args) if (not a.startswith("-") or a == "-") and f not in ("-o", "+o", "-O", "-W", "-X", "-r", "--require")]
        first = args.index(words[0]) if words else len(args)  # after the program's name the options are its own
        code = [v for f, v in zip(args[:first], args[1:]) if re.fullmatch(r"-[a-z]{0,5}[ce]|--eval|-command", f, re.IGNORECASE)]
        if self.inline and any(re.search(r"(?:^|[;&|\n])\s*\0", v) for v in [*code, *([] if code else words[:1])]):
            return True
        if (any(resolve(r) in self.files for r in reads) and "-m" not in args and not code and not words) or (words and not code and "-m" not in args and (resolve(words[0]) in self.files or self._in_archive(resolve(words[0])))):
            return True
        reads_pipe = not code and "-m" not in args and (not words or words[0] in ("-", "/dev/stdin") or "-s" in args and not base.startswith("py"))
        return self.in_pipe and reads_pipe


def downloads_something(args: list[str], name: str) -> bool:
    return name in _FETCHERS and not _only_local(args)


def is_local_request(args: list[str]) -> bool:
    return _only_local(args)


def _only_local(args: list[str]) -> bool:
    saved = {v for f, v in zip(args, args[1:]) if f in ("-o", "--output", "-O", "--output-document", "-OutFile")}
    hosts = [m.group(1) for a in args if a not in saved and (m := _URL_HOST_RE.search(a) or _BARE_HOST_RE.match(a) or re.match(r"(localhost)(?=[:/]|$)", a))]
    return bool(hosts) and all(_LOCAL_RE.match(h) for h in hosts)


def _saved_as(name: str, args: list[str], writes: list[str], resolve: Callable[[str], str]) -> list[str]:
    names = list(writes)
    for i, a in enumerate(args):
        following = args[i + 1] if i + 1 < len(args) else ""
        if a in ("-o", "--output", "-OutFile", "-outfile", "--output-document") or (a == "-O" and name.startswith("wget")) or (re.fullmatch(r"-[a-zA-Z]*o", a) and name == "curl") or (re.fullmatch(r"-[a-zA-Z]*O", a) and name.startswith("wget")):
            names.append(following)
        elif m := re.match(r"--output(?:-document)?=(.+)|-o(.+)" + (r"|-O(.+)" if name.startswith("wget") else ""), a):
            names.append(next(g for g in m.groups() if g))
    keeps_name = name.startswith("wget") and not names or name == "aria2c" or name == "curl" and any(re.fullmatch(r"-[a-zA-Z]*O[a-zA-Z]*|--remote-name(?:-all)?", a) for a in args)
    if keeps_name:
        names += [re.split(r"[?#]", a)[0].rstrip("/").rsplit("/", 1)[-1] for a in args if "/" in a and not a.startswith("-")]
    return [resolve(n) for n in names if n and n not in ("-", "/dev/null", "NUL")]


_READS_JSON_RE = re.compile(
    r"\|\s*(?:python3?\s+-m\s+json\.tool\b|"
    r"python3?\s+-c\s+(?:'import (?:json, ?sys|sys, ?json)\s*;(?P<a>[^'\n]{1,400})'|\"import (?:json, ?sys|sys, ?json)\s*;(?P<b>[^\"$`\\\n]{1,400})\")|"
    r"node\s+-e\s+'(?P<c>[^'\n]{0,400}JSON\.parse\([^'\n]{0,400})')")
_DOES_MORE_RE = re.compile(r"\bprocess\s*\[|\b(?:import|exec|eval|open|compile|getattr|globals|builtins|require|Function|fetch|constructor|system|popen|write|modules|process\.(?!stdin))|__", re.IGNORECASE)


def _json_only(match: re.Match[str]) -> str:
    code = match.group("a") or match.group("b") or match.group("c") or ""
    return match.group(0) if _DOES_MORE_RE.search(code) else "| jq ."
