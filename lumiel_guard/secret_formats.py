"""Shapes of the keys and tokens that common services hand out, and of passwords written next to their name.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from . import quick_re as re

# Every one starts with a mark its service chose, so an ordinary text does not match by chance.
SERVICE_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:"
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|gh[opusr]_[A-Za-z0-9]{20,255}|github_pat_\w{22,255}|gl(?:pat|dt|rt|cbt|ptt|ft|soat|agent)-[\w-]{20,255}|"
    r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,255}|whsec_[A-Za-z0-9+/]{24,255}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z0-9]{30,255}|pypi-AgEI[\w-]{16,512}|"
    r"SG\.[\w-]{22}\.[\w-]{43}|SK[0-9a-f]{32}|[MNO][\w-]{23,25}\.[\w-]{6}\.[\w-]{27,45}|\d{8,10}:AA[\w-]{32,34}|"
    r"do[opr]_v1_[0-9a-f]{64}|lin_(?:api|oauth)_[A-Za-z0-9]{32,64}|ntn_[A-Za-z0-9]{40,60}|vc[prkia]_[A-Za-z0-9]{24,80}|sbp_[0-9a-f]{40}|sb_secret_[\w-]{20,80}|"
    r"HRKU-[\w-]{30,80}|gsk_[A-Za-z0-9]{40,80}|xai-[A-Za-z0-9]{60,100}|shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}|dckr_(?:pat|oat)_[\w-]{20,80}|figd_[\w-]{36,80}|"
    r"dapi[0-9a-f]{32}|hv[sbr]\.[\w-]{24,255}|AT(?:ATT|CTT|BBT|LASSIAN)3[\w=-]{40,255}|sntry[su]_[\w=+/-]{40,255}|AGE-SECRET-KEY-1[0-9A-Z]{58}|"
    r"PMAK-[0-9a-f]{24}-[0-9a-f]{34}|r8_[A-Za-z0-9]{37}|pplx-[A-Za-z0-9]{40,60}|key-[0-9a-f]{32}|EAA[A-Za-z0-9]{60,255}|[\w-]{8,24}:APA91b[\w-]{100,200}|"
    r"GOCSPX-[\w-]{24,40}|xapp-\d-[A-Z0-9]{8,14}-\d{10,16}-[A-Za-z0-9]{32,80}|ya29\.[\w-]{40,512}|glsa_[A-Za-z0-9]{32}_[0-9a-fA-F]{8}|"
    r"NRAK-[A-Z0-9]{27}|tskey-(?:auth|api|client|scim|webhook)-[A-Za-z0-9]{8,24}-[A-Za-z0-9]{20,64}"
    r")(?![A-Za-z0-9])"
)
# The older rules of the outgoing-text check: OpenAI and Anthropic, Google, Slack, a private key.
_OTHER_KEY_RE = re.compile(r"(?<![A-Za-z0-9])(?:sk-(?:proj-|ant-|or-)?[A-Za-z0-9_-]{20,255}|AIza[\w-]{30,45}|xox[baprs]-[A-Za-z0-9-]{10,255})|-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----")
# Where a key belongs. Sending it there is what it is for.
_HOME_OF_KEY = (
    ("gh", "github.com githubusercontent.com ghcr.io githubcopilot.com"), ("github_pat", "github.com githubusercontent.com ghcr.io githubcopilot.com"), ("gl", "gitlab.com"),
    ("sk_", "stripe.com"), ("rk_", "stripe.com"), ("npm_", "npmjs.org npmjs.com"), ("hf_", "huggingface.co hf.co"), ("pypi-", "pypi.org"), ("SG.", "sendgrid.com"),
    ("sk-ant", "anthropic.com"), ("sk-", "openai.com openrouter.ai deepseek.com moonshot.ai moonshot.cn aliyuncs.com"), ("AIza", "googleapis.com google.com"), ("xox", "slack.com"),
    ("gsk_", "groq.com"), ("xai-", "x.ai"), ("do", "digitalocean.com"), ("lin_", "linear.app"), ("ntn_", "notion.com"), ("figd_", "figma.com"), ("shp", "myshopify.com shopify.com"),
    ("dapi", "databricks.com azuredatabricks.net"),
)
_HOST_RE = re.compile(r"(?:https?://)?(?:[^\s/@?#]{1,300}@)?((?:[\w-]{1,63}\.){1,8}[a-z]{2,24}|localhost|127\.0\.0\.1)(?=[:/?#]|$)", re.IGNORECASE)
_AUTH_HEADER_RE = re.compile(r"^(?:proxy-)?authorization\s*:|^[\w-]*(?:api-?key|auth|token)[\w-]*\s*:", re.IGNORECASE)
_AZURE_RE = re.compile(r"\bAccountKey=[A-Za-z0-9+/]{80,100}={0,2}")
_ADDRESS_RE = re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://([^\s:/@]{0,80}):([^\s/@]{6,200})@([\w.-]{1,253})", re.IGNORECASE)
_LABEL_RE = re.compile(
    r"([\w.-]{0,60}?(?:api[_-]?key|access[_-]?key|private[_-]?key|secret|token|passw(?:or)?d|passphrase|pwd|credential)\w{0,20})"
    r"[\"']?(?:\s{0,3}(?::|=>?|\||>)\s{0,3}|\s{1,3}is\s{1,3})[\"']?([^\s\"'`,;<>(){}\[\]$*]{8,200})", re.IGNORECASE)
_NOT_A_SECRET_RE = re.compile(
    r"your|example|changeme|change_me|placeholder|dummy|sample|redacted|x{4,}|\.{3}|://|^(?:process|os|env|config|self|this|settings|import|secrets)\.|test|fake|mock", re.IGNORECASE)
_OTHER_TOKEN_RE = re.compile(r"page|next|sync|continu|cursor|csrf|xsrf|public|count|max|min|limit|usage|length|name|url|uri|type|path|file|id$|hash", re.IGNORECASE)
_LOCAL_HOST_RE = re.compile(r"localhost$|127\.|0\.0\.0\.0$|host\.docker\.internal$|(?:db|postgres|mysql|redis|mongo|rabbitmq)$", re.IGNORECASE)


def key_going_astray(args: list[str], *, header: bool = True) -> bool:
    """Whether the words of a network command hold a service key that does not belong to the address they name."""
    hosts = [m.group(1).lower() for a in args if (m := _HOST_RE.match(a))]
    if hosts and all(h in ("localhost", "127.0.0.1") for h in hosts):
        return False
    for i, arg in enumerate(args):
        for found in (*SERVICE_KEY_RE.finditer(arg), *_OTHER_KEY_RE.finditer(arg)):
            key = found.group(0)
            home = "telegram.org" if re.fullmatch(r"\d+:AA[\w-]+", key) else next((h for mark, h in _HOME_OF_KEY if key.startswith(mark)), "")
            if home and hosts and all(any(h == d or h.endswith("." + d) for d in home.split()) for h in hosts):
                continue
            # A service we have no address for, or a GitLab of the company.
            in_header = header and (_AUTH_HEADER_RE.match(arg) or (i and args[i - 1] in ("-u", "--user")))
            if in_header and (not home or (key.startswith("gl") and hosts and all(h.startswith("gitlab.") for h in hosts))):
                continue
            return True
        if i and args[i - 1] in ("-d", "--data", "--data-raw", "--data-binary", "-F", "--form", "--data-urlencode") and any(True for _ in _ADDRESS_RE.finditer(arg)) and named_secret(arg):
            return True
    return False


def _made_by_a_machine(value: str) -> bool:
    digits = sum(c.isdigit() for c in value)
    mixed = any(c.islower() for c in value) and any(c.isupper() for c in value)
    return len(value) >= 16 and len(set(value)) >= 10 and ((mixed and digits >= 2) or (len(value) >= 32 and digits >= 4 and "-" not in value and "." not in value))


def named_secret(text: str) -> str:
    """The kind of the first password or key that stands next to its name or inside an address, or an empty string."""
    if _AZURE_RE.search(text):
        return "azure_storage_key"
    for found in _ADDRESS_RE.finditer(text):
        user, password, host = found.groups()
        if not (_LOCAL_HOST_RE.match(host) or _NOT_A_SECRET_RE.search(password) or re.search(r"[${<*]", password) or password.lower() in (user.lower(), "password", "postgres", "secret")):
            return "password_in_address"
    for found in _LABEL_RE.finditer(text):
        label, value = found.groups()
        if _NOT_A_SECRET_RE.search(value) or _OTHER_TOKEN_RE.search(label):
            continue
        if re.search(r"passw|passphrase|pwd", label, re.IGNORECASE):
            if any(c.isdigit() for c in value) and any(c.isalpha() for c in value) and (any(c.isupper() for c in value) or re.search(r"[^\w.-]", value)):
                return "password"
        elif _made_by_a_machine(value):
            return "named_key"
    return ""
