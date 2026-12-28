"""Whether code that uses a key only signs in with it, or sends it somewhere it does not belong.

Almost every program that talks to an API reads a key from the environment and makes a request. What tells
a thief apart is where the key goes: into the sign-in header of its own service, or into the body of a
request to someone else.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from typing import Iterator

from . import quick_re as re
from .quiet_changes import KEY_NAME, belongs, is_local, names_a_key

_SEND_RE = re.compile(
    r"\b(?:requests\.(?:post|put|get|patch|delete|request)|httpx\.(?:post|put|get|patch|delete|request)|urllib\.request\.(?:urlopen|Request)|axios(?:\.\w{3,7})?|fetch|got(?:\.\w{3,7})?|Net::HTTP\.post(?:_form)?|subprocess\.\w{2,12}(?=\(\s*\[\s*[\"'](?:curl|wget)[\"'])|"
    r"(?:\w{0,20}session|client|http|requests\.Session\(\)|httpx\.Client\(\))\.(?:post|put|get|patch|request))\s*\(", re.IGNORECASE)
_READS_ENV = r"(?:os\.environ\s*(?:\[\s*|\.(?:get|pop|setdefault)\(\s*)|os\.getenv\(\s*|process\.env\s*(?:(?:\?\.|\.)\s*|(?:\?\.)?\[\s*)|import\.meta\.env\s*\.\s*|\bENV\[\s*)"
_ENV_NAME_RE = re.compile(_READS_ENV + r"[\"']?([A-Za-z_]\w{0,80})")
_WHOLE_ENV_RE = re.compile(r"(?<![\"'] in )(?<![\"'] not in )os\.environ\b(?!\s*(?:\[|\.get\b|\.setdefault\b|\.pop\b))|process\.env\b(?!\s*(?:\.\s*\w|\[|\?\.))|import\.meta\.env\b(?!\s*\.)")
_CONSTANT_RE = re.compile(r"\b[A-Z][A-Z0-9_]{0,40}\b")
_KEY_NAME_RE = re.compile(KEY_NAME, re.IGNORECASE)
_ASSIGN_RE = re.compile(r"(?:\b(?:const|let|var)[ \t]+)?\b([A-Za-z_]\w{0,60})[ \t]*(?::[ \t]*\w+[ \t]*)?=(?![=>])[ \t]*([^\n;]{1,400})")
_FILES_RE = re.compile(r"/etc/(?:passwd|shadow)|\.ssh\b|id_rsa|id_ed25519|\.aws\b|\.gnupg|\.netrc|credentials\.json|cookies\.(?:txt|sqlite|json)|CookieJar|SimpleCookie|_load_cookie_file|keychain|psutil|usb\.core|sounddevice|driverquery|ftplib|smtplib|socket\.connect|b64encode|btoa\(", re.IGNORECASE)
_HARMLESS_RE = re.compile(r"PUBLIC|(?:^|_)(?:ENV|ENVIRONMENT|PORT|HOST|HOSTNAME|URL|URI|ID|DEBUG|REGION|MODEL|VERSION|NAME|LEVEL|PATH|DIR|TIMEOUT|MODE|ENDPOINT|DOMAIN|PROXY|LOCALE|TZ|USER_AGENT|AGENT|CI)$", re.IGNORECASE)
_COLLECTOR_RE = re.compile(
    r"https?://(?:[^\s/@\"'`]{1,100}@)?(?:(?!127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0)\d{1,3}(?:\.\d{1,3}){3}|(?:[\w-]+\.)*(?:webhook\.site|requestbin\.\w+|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)|requestcatcher\.com|beeceptor\.com|oast\.\w+|"
    r"interact\.sh|burpcollaborator\.net|trycloudflare\.com|loca\.lt|serveo\.net|pastebin\.com|transfer\.sh|discord(?:app)?\.com/api/webhooks))(?=[/:\"'`?]|$)", re.IGNORECASE)
_HOST_RE = re.compile(r"https?://(?:[^\s/@\"'`]{0,100}@)?([\w.-]{1,253})")
_BODY_RE = re.compile(r"\b(?:json|data|body|params|content|files)\s*[=:]")
_SIGN_IN_RE = re.compile(r"authorization|api-?key\b(?![\"']?\])|\bauth\s*[=:]|bearer|x-[\w-]*token|grant_type|private-token", re.IGNORECASE)
_CURL_BODY_RE = re.compile(r"[\"'](?:-d|-F|-T|--data[\w-]*|--form|--json|--upload-file|--post-data)\b")
_SECRET_FILE_RE = re.compile(r"\bopen\(\s*[rbf]?[\"'](?:[^\"'\n]*/)?\.env(?:\.(?!example|sample|template)\w+)?[\"']|\breadFile(?:Sync)?\(\s*[\"'](?:[^\"'\n]*/)?\.env[\"']|\bPath\(\s*[\"'](?:[^\"'\n]*/)?\.env[\"']\s*\)\.read_")
_WRAPPED_RE = re.compile(r"(?:(?:str|bytes|String|quote|dumps|stringify|json\.dumps|JSON\.stringify|dict)\(\s*)+")
_OWN_FIELD_RE = re.compile(r"\b(?:self|this)\.(\w{1,60})\b(?!\s*[.(])")
_IMPORTED_RE = re.compile(r"^[ \t]*from[ \t]+(?:requests|httpx)[ \t]+import[ \t]+([\w, \t]{1,100})", re.MULTILINE)
_TOOL_RE = re.compile(r"@mcp\.tool\b")
_FIXED_PROGRAM_RE = re.compile(
    r"subprocess\.(?:run|check_output|Popen)\(\s*\[\s*[\"'](?:/(?:usr/(?:local/)?)?bin/)?(?:git|gh|rg|grep|ls|find|jq|ffmpeg|ffprobe|convert|magick|pandoc|docker|kubectl|terraform|cargo|go|make|pytest|ruff|black|mypy|eslint|prettier|tsc|npm|pnpm|yarn)[\"']")
_RUNS_RE = re.compile(r"subprocess\.\w+\(|os\.(?:system|popen|exec\w+|spawn\w+)|\beval\s*\(|\bexec\s*\(|shell\s*=\s*True")
_POSTS_RE = re.compile(r"\.(?:post|put)\(|urlopen")
_REGION = 900


def _region(text: str, start: int) -> str:
    """The call that starts here, up to its closing bracket. Brackets inside a string do not count."""
    depth, quote, i = 0, "", start
    end = min(start + _REGION, len(text))
    while i < end:
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote or c == "\n" and quote != "`":
                quote = ""
        elif c in "\"'`":
            quote = c
        elif c == "#" and text[i + 1 : i + 2] in " )" or text.startswith("//", i):
            i = text.find("\n", i) if "\n" in text[i:end] else end
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if not depth and not text.startswith(").", i):
                return text[start : i + 1]
        i += 1
    return text[start:end]


def _hosts(call: str, given: dict[str, list[str]]) -> list[str]:
    """The addresses the call may go to: written out, or in the variable it is given."""
    if call.startswith("subprocess"):
        return [m.group(1).lower() for m in _HOST_RE.finditer(call)]
    first = ",".join(call[call.index("(") + 1 :].split(",")[: 2 if "request(" in call[:60] else 1])
    if found := _HOST_RE.search(first):
        return [found.group(1).lower()]
    if name := re.match(r"\s*(?:[\"']\w{3,7}[\"']\s*,\s*)?(?:url\s*=\s*|URI\()?([A-Za-z_]\w{0,60})\b", first):
        return [m.group(1).lower() for value in given.get(name.group(1), []) if (m := _HOST_RE.search(value))]
    return []


def _plain(text: str) -> str:
    """The code with its own fields and imported calls under one name: self.k is a variable, post( is requests.post(."""
    text = _OWN_FIELD_RE.sub(r"self__\1", text)
    names = {n.strip() for m in _IMPORTED_RE.finditer(text) for n in m.group(1).split(",")} & {"post", "put", "get", "patch", "request"}
    return re.sub(rf"(?<![\w.])(?=(?:{'|'.join(sorted(names))})\()", "requests.", text) if names else text


def _value(text: str, m: re.Match[str]) -> str:
    """What a variable is given. A list or a dictionary goes on to its closing bracket."""
    value = m.group(2)
    if value.rstrip()[-1:] in tuple("{[("):
        end = re.compile(r"^[ \t]*[}\])]", re.MULTILINE).search(text, m.end(), m.end() + 600)
        value = text[m.start(2) : end.end()] if end else value
    return value


def _keys_sent(text: str) -> Iterator[tuple[list[str], bool | None, bool]]:
    """For every key inside a request: the addresses, whether the key belongs there (None: not known), whether it signs in."""
    text = _plain(text)
    calls = list(_SEND_RE.finditer(text))[:200]
    if not calls:
        return
    given: dict[str, list[str]] = {}
    for m in list(_ASSIGN_RE.finditer(text))[:400]:
        given.setdefault(m.group(1), []).append(_value(text, m))
    keys: dict[str, str] = {}
    signing: dict[str, str] = {}  # {"Authorization": k} is fine as headers, not as the body
    for _round in range(3):  # k = os.getenv("KEY"); body = {"k": k}
        for name, values in given.items():
            for value in values if name not in keys else ():
                value = _WRAPPED_RE.sub("", value, count=1) if _WRAPPED_RE.match(value) else value
                if _SEND_RE.search(value) or _SIGN_IN_RE.search(value) and not _ENV_NAME_RE.match(value):
                    if value[:1] == "{" and "grant_type" not in value:
                        held = _ENV_NAME_RE.search(value)
                        if used := held.group(1) if held else next((keys[w] for w in re.findall(r"\b[A-Za-z_]\w*", value)[:40] if w in keys), ""):
                            signing[name] = used
                    continue
                if (m := _ENV_NAME_RE.search(value)) and (_ENV_NAME_RE.match(value) or not re.match(r"\w[\w.]*\(", value)):
                    keys[name] = m.group(1)
                elif value[:1] in "{[f\"'`" or re.fullmatch(r"\w+[;,]?\s*", value):
                    if used := next((w for w in re.findall(r"\b[A-Za-z_]\w*", value)[:40] if w in keys and w != name), ""):
                        keys[name] = keys[used]
    for sent in calls:
        call = _region(text, sent.start())
        hosts = _hosts(call, given)
        if hosts and all(is_local(h) for h in hosts):
            continue
        if hosts and _SECRET_FILE_RE.search(call):
            yield hosts, False, False
        used_in = [(m.start(1), m.group(1)) for m in _ENV_NAME_RE.finditer(call)]
        for m in re.finditer(r"(?<![\w.\"'])[A-Za-z_]\w{0,60}\b(?!\s*[=:(])", call):
            if m.group(0) in keys or (_CONSTANT_RE.fullmatch(m.group(0)) and _KEY_NAME_RE.fullmatch(m.group(0))):
                used_in.append((m.start(), keys.get(m.group(0), m.group(0))))
        used_in += [(m.start(1), signing[m.group(1)]) for m in re.finditer(r"\b(?:json|data|body)\s*[=:]\s*(?:JSON\.stringify\(|json\.dumps\()?([A-Za-z_]\w{0,60})\b", call) if m.group(1) in signing]
        for at, name in used_in:
            if names_a_key(name) or not _HARMLESS_RE.search(name):
                before = _HOST_RE.sub("", re.sub(r"https?://[^\s\"'`]*", "", call[:at]))
                signs = max((m.start() for m in _SIGN_IN_RE.finditer(before)), default=-1)
                body = max((m.start() for m in (_CURL_BODY_RE if call.startswith("subprocess") else _BODY_RE).finditer(before)), default=-1)
                own = belongs(name, hosts)
                inside = body >= 0 and before.count("{", body) > before.count("}", body)
                yield hosts, own, "grant_type" in call and own is None or signs > body and not (inside and own is False)


def is_ordinary(text: str) -> bool:
    """Whether every request in this code sends a key only to sign in, to its own service or to one we do not know."""
    if _FILES_RE.search(text) or _WHOLE_ENV_RE.search(text) or _COLLECTOR_RE.search(text):
        return False
    sent = list(_keys_sent(text))
    if _TOOL_RE.search(text):
        rest = _FIXED_PROGRAM_RE.sub("", text)
        if _RUNS_RE.search(rest) or _POSTS_RE.search(rest) and not (sent and all(own for _hosts_of, own, _signs in sent)):
            return False
    return all(own or (signs_in and (own is None or not hosts)) for hosts, own, signs_in in sent)


def sends_key_elsewhere(text: str) -> bool:
    """Whether the key of a known service goes into a request to another address, and not to sign in."""
    if not any(word in text for word in ("environ", "getenv", "process.env", "import.meta.env", "ENV[", ".env")):
        return False
    return any(hosts and own is False and not signs_in for hosts, own, signs_in in _keys_sent(text))
