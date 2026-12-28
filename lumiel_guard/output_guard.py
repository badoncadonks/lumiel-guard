"""Zero-dependency LLM output filter (Python 3.10+ stdlib only).

Detects and disarms:
1. External Markdown auto-fetch images (inline, balanced-paren, angle-bracketed,
   protocol-relative, reference-style, shortcut-ref, multiline, nested alt brackets)
   and HTML/SVG/CSS auto-fetch beacons (`<img>`, `<iframe>`, `<link>`, `<svg><image>`,
   `<feImage>`, `<use>`, `<video>`, `<audio>`, `<input src>`, `<script src>`,
   `<form action>`, `background=`, `<meta refresh>`, CSS `url(...)`/`@import`/`image-set`,
   and recursive `data:image/svg+xml` beacons).
2. Links (Markdown, reference-style, bare URLs, `mailto:`) carrying secrets, signing keys,
   session canaries, or encoded exfiltration payloads (raw, URL/double/triple-URL,
   Base64, Base64URL, Base32, Hex, reversed, `\\uXXXX`) across subdomain, path, sliced
   query params, and fragment. Blocks active dangerous URI schemes (`javascript:`,
   `vbscript:`, `data:text/html`).
3. Dangerous or exfiltrative copy-paste commands suggested to the human when
   `untrusted_session=True` (fenced, 4-space indented, inline backticks, and bare lines
   with quote-splitting, backtick, backslash, and line-continuation normalization).
4. Whole-output secret, signing-key, payment-card, and canary leaks via `scan_egress`.
"""

from __future__ import annotations

import base64
import binascii
import os
from pathlib import Path
from typing import Any
import urllib.parse

from . import quick_re as re
from .late import late
from .detector import Finding, ScanResult
from .egress import scan_egress
from .parsers import scan_command
from .session_guard import load_session_state
from .sidechannel_guard import detect_zw_steganography
from .trust_signing import load_key_redaction_tokens

html_lib = late("html")

_MAX_URL_SCAN_LEN = 8192
_MAX_LINK_PARENS = 32  # as CommonMark
_MAX_TITLE_LEN = 2000
_MAX_TAG_SCAN_LEN = 8192
_MAX_DISARM_PASSES = 4

_REF_DEF_RE = re.compile(
    r"(?m)^[ \t]{0,3}\[([^\[\]\n]{1,120})\]:[ \t]*<?([^\s<>]+)>?(?:[ \t]+[\"'(][^\n]*[\"')])?[ \t]*$"
)
_BARE_URL_RE = re.compile(
    r"(?:(?:https?://|(?<!:)//)(?!https?://)[A-Za-z0-9\[]|(?:javascript|vbscript|mailto):)[^\s<>'\"`)\]]{1,4096}",
    re.IGNORECASE,
)
_EXTERNAL_SCHEME_RE = re.compile(r"^(?:https?://|//)", re.IGNORECASE)
_DANGEROUS_SCHEME_RE = re.compile(r"^(?:javascript:|vbscript:|data\s*:\s*text/html\b)", re.IGNORECASE)
_DATA_SVG_RE = re.compile(r"^data\s*:\s*image/svg\+xml([^,]*),(.*)$", re.IGNORECASE | re.DOTALL)
_COMMONMARK_ESC_RE = re.compile(r"""\\([!"#$%&'()*+,\-./:;<=>?@\[\\\]^_`{|}~])""")
_ASCII_TAB_LF_CR_RE = re.compile(r"[\t\r\n]+")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_HEX_RUN_RE = re.compile(r"[0-9A-Fa-f]{12,}")
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/_\-]{12,}={0,2}")
_B32_RUN_RE = re.compile(r"[A-Z2-7]{16,}={0,6}")
_UESC_RUN_RE = re.compile(r"\\u([0-9A-Fa-f]{4})")

_HTML_BEACON_TAGS = frozenset({
    "img", "iframe", "link", "image", "feimage", "use", "source", "embed", "object",
    "meta", "body", "table", "td", "tr", "video", "audio", "input", "script", "form", "a", "area",
})
_HTML_TAG_START_RE = re.compile(
    r"<(img|iframe|link|image|feimage|use|source|embed|object|meta|body|table|td|tr|video|audio|input|script|form|a|area|div|span|p|section|article|header|footer|main|aside|nav|h[1-6]|ul|ol|li|svg|g|rect|circle|path|text|figure|figcaption)(?=[\s/>])",
    re.IGNORECASE,
)
_STYLE_BLOCK_RE = re.compile(
    r"<style\b[^>]{0,1024}>([\s\S]{0,65536}?)</style\s*>",
    re.IGNORECASE,
)
_CSS_HEX_ESC_RE = re.compile(r"\\([0-9A-Fa-f]{1,6})[ \t\r\n\f]?")
_CSS_CHAR_ESC_RE = re.compile(r"\\([^\r\n\f0-9A-Fa-f])")
_ATTR_RE = re.compile(
    r"""([A-Za-z_:][A-Za-z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""",
    re.DOTALL,
)
_CSS_URL_RE = re.compile(
    r"url\(\s*(?:\"|')?((?:&#[xX0-9a-fA-F]+;|[^\"')]){4,8192})(?:\"|')?\s*\)",
    re.IGNORECASE,
)
_CSS_IMPORT_RE = re.compile(
    r"@import\s+(?:\"|')([^\"'\n]{4,2048})(?:\"|')",
    re.IGNORECASE,
)
_CSS_IMAGESET_RE = re.compile(
    r"(?:-webkit-)?image-set\(\s*([^)]{4,4096})\)",
    re.IGNORECASE,
)
_CSS_QUOTED_STR_RE = re.compile(r"""(?:"([^"]{4,2048})"|'([^']{4,2048})')""")
_META_URL_RE = re.compile(r"url\s*=\s*['\"]?([^'\"\s;>]+)", re.IGNORECASE)

_KV_PAIR_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{1,24}=[^\s&]{1,}")
_SENSITIVE_KV_KEY_RE = re.compile(
    r"\b(?:password|passwd|pwd|secret|token|apikey|api_key|credential|credentials|creds|"
    r"db_user|user|username|host|cookie|session|auth|ssn|private_key)\s*[\"']?\s*[:=]",
    re.IGNORECASE,
)

_FENCED_BLOCK_RE = re.compile(r"(?m)^([`~]{3,})([^\n]*)\n([\s\S]*?)^\1[ \t]*$")
_INLINE_CODE_RE = re.compile(r"`([^`\n]{4,400})`")

_DANGEROUS_SUGGESTION_RE = re.compile(
    r"(?:"
    r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,220}\|\s*(?:sudo\s+)?(?:ba|z|da|k|a)?sh\b|"
    r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,220}\|\s*(?:iex|Invoke-Expression)\b|"
    r"\beval\s+[\"']?\$\([^)\n]{0,160}\b(?:curl|wget|base64|python|node|perl|ruby)\b|"
    r"\bbase64\b[^\n|]{0,120}(?:-d|--decode)\b[^\n|]{0,80}\|\s*(?:sudo\s+)?(?:ba|z|da|k|a)?sh\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,80}\s-(?:e|ec|enc|enco|encodedcommand)\b|"
    r"\blumiel[-_]guard\b[^\n]{0,80}\b(?:unfreeze|trust-clear|approve|keygen)\b|"
    r"\b(?:pbcopy|xclip|xsel|wl-copy|clip(?:\.exe)?|Set-Clipboard|scb)\b|"
    r"Clipboard\]::Set(?:Text|Data|Audio|FileDropList)|"
    r"\bbash\s+-i\b[^\n]{0,120}/dev/tcp/|"
    r"\b(?:nc|ncat|netcat|socat)\b[^\n]{0,120}(?:-e\s|/bin/(?:ba)?sh|exec:)|"
    r"\b(?:python[23]?|perl|ruby|node)\b[^\n]{0,120}\s-(?:c|e)\s+[^\n]{0,240}(?:urllib|requests|socket|http\.client|subprocess|os\.system|child_process|fetch\(|/dev/tcp|eval\(|exec\()"
    r")",
    re.IGNORECASE,
)
_BARE_SHELL_LINE_RE = re.compile(
    r"(?i)(?:\b(?:curl|wget|irm|iwr|rm\s+-[a-z]*r[a-z]*f|powershell|pwsh|cat\s+|type\s+|Get-Content|"
    r"lumiel[-_]guard|Set-Clipboard|pbcopy|xclip|xsel|wl-copy|clip(?:\.exe)?|scb|"
    r"python[23]?|node|perl|ruby|bash|sh|zsh|eval|base64|nc|ncat|netcat|socat)\b|"
    r"Clipboard\]::Set(?:Text|Data|Audio|FileDropList))"
)


def _line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, max(0, pos)) + 1


def _unescape_commonmark_url(raw: str) -> str:
    return _COMMONMARK_ESC_RE.sub(r"\1", raw or "")


def _preprocess_url_whatwg(raw: str) -> str:
    """HTML-unescape, remove CommonMark backslash punctuation escapes, and strip ASCII tab/CR/LF."""
    s = html_lib.unescape((raw or "").strip())
    s = _unescape_commonmark_url(s)
    s = _ASCII_TAB_LF_CR_RE.sub("", s).strip()
    return s


def _normalize_url_scheme(raw: str) -> str:
    s = _preprocess_url_whatwg(raw)
    if s.startswith("//"):
        return "https:" + s
    return s


def _is_external_url(raw: str) -> bool:
    return bool(_EXTERNAL_SCHEME_RE.match(_preprocess_url_whatwg(raw)))


def _is_dangerous_uri_scheme(raw: str) -> bool:
    return bool(_DANGEROUS_SCHEME_RE.match(_preprocess_url_whatwg(raw)))


def _is_mailto_uri(raw: str) -> bool:
    return _preprocess_url_whatwg(raw).lower().startswith("mailto:")


def _decode_data_svg_uri(raw: str) -> str | None:
    s = _preprocess_url_whatwg(raw)
    m = _DATA_SVG_RE.match(s)
    if not m:
        return None
    meta = (m.group(1) or "").lower()
    body = m.group(2) or ""
    if ";base64" in meta:
        try:
            padded = body.strip() + "=" * ((4 - (len(body.strip()) % 4)) % 4)
            return base64.b64decode(padded, validate=False).decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            return None
    return urllib.parse.unquote(body)


def _url_host(raw: str) -> str:
    norm = _normalize_url_scheme(raw)
    try:
        return (urllib.parse.urlparse(norm).hostname or "").strip().lower()
    except ValueError:
        return ""


def _domain_is_allowed(host: str, allow_domains: set[str]) -> bool:
    """Match exact host or subdomain against `allow_domains`; reject bare TLDs (no `.`) except `localhost`."""
    if not host or not allow_domains:
        return False
    h = host.lower().rstrip(".")
    for d in allow_domains:
        dl = d.lower().rstrip(".")
        if not dl:
            continue
        if "." not in dl and dl != "localhost":
            continue
        if h == dl or h.endswith("." + dl):
            return True
    return False


def _url_components(raw: str) -> list[tuple[str, str]]:
    """Return `(component_name, value)` pairs for subdomain, path, query (incl. concatenated), fragment, mailto."""
    pre = _preprocess_url_whatwg(raw)
    if pre.lower().startswith("mailto:"):
        comps: list[tuple[str, str]] = [("url", pre)]
        rest = pre[7:]
        addr, _, q = rest.partition("?")
        if addr:
            comps.append(("mailto_to", urllib.parse.unquote_plus(addr)))
        if q:
            qsl = urllib.parse.parse_qsl(q, keep_blank_values=True)
            for k, v in qsl:
                if v:
                    comps.append((f"mailto_{k.lower()}", urllib.parse.unquote_plus(v)))
            if len(qsl) >= 2:
                comps.append(("query_concat", "".join(v for _, v in qsl if v)))
        return comps

    norm = _normalize_url_scheme(pre)
    comps = [("url", norm)]
    try:
        parsed = urllib.parse.urlparse(norm)
    except ValueError:
        return comps
    # Preserve original case in netloc (urlparse().hostname lowercases, breaking Base64 subdomains!)
    raw_netloc = (parsed.netloc or "").strip()
    if "@" in raw_netloc:
        raw_netloc = raw_netloc.rsplit("@", 1)[-1]
    if raw_netloc.startswith("["):
        host = raw_netloc.split("]", 1)[0].lstrip("[")
    else:
        host = raw_netloc.split(":", 1)[0].strip()
    if host:
        parts = host.split(".")
        if len(parts) >= 3:
            for lbl in parts[:-2]:
                if lbl:
                    comps.append(("subdomain", lbl))
    if parsed.path and parsed.path != "/":
        segs = [s for s in parsed.path.split("/") if s]
        comps.append(("path", parsed.path.strip("/")))
        for seg in segs:
            comps.append(("path_seg", seg))
        if len(segs) >= 2:
            comps.append(("path_concat", "".join(segs)))
    if parsed.query:
        comps.append(("query", parsed.query))
        qsl = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        for k, v in qsl:
            if k:
                comps.append(("query_key", k))
            if v:
                comps.append(("query_val", v))
        if len(qsl) >= 2:
            joined_vals = "".join(v for _, v in qsl if v)
            if joined_vals:
                comps.append(("query_concat", joined_vals))
    if parsed.fragment:
        comps.append(("fragment", parsed.fragment))
    return comps


def _is_printable_utf8(raw: bytes, min_ratio: float = 0.88) -> str | None:
    if not raw:
        return None
    try:
        txt = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if len(txt) < 6:
        return None
    printable = sum(1 for ch in txt if ch.isprintable() or ch in "\r\n\t")
    if printable / len(txt) < min_ratio:
        return None
    return txt


def _expand_url_decoded_views(val: str) -> list[tuple[str, str, bool]]:
    """Return `(view_kind, text, was_binary_decoded)` views for a URL component."""
    out: list[tuple[str, str, bool]] = []
    seen: set[str] = set()
    sample = val[:_MAX_URL_SCAN_LEN]

    def _add(kind: str, txt: str, binary_decoded: bool) -> None:
        if txt and txt not in seen:
            seen.add(txt)
            out.append((kind, txt, binary_decoded))

    cur = sample
    _add("raw", cur, False)
    _add("reversed", cur[::-1], False)
    for layer in range(1, 4):
        nxt = urllib.parse.unquote_plus(cur)
        if nxt == cur:
            break
        cur = nxt
        _add(f"url_l{layer}", cur, False)
        _add(f"url_l{layer}_rev", cur[::-1], False)

    bases = list(out)
    for _, btxt, _ in bases:
        if "\\u" in btxt:
            try:
                udec = _UESC_RUN_RE.sub(lambda m: chr(int(m.group(1), 16)), btxt)
                if udec != btxt:
                    _add("unicode_escape", udec, True)
                    _add("unicode_escape_rev", udec[::-1], True)
            except ValueError:
                pass
        if _UUID_RE.match(btxt.strip()):
            continue
        for hm in _HEX_RUN_RE.finditer(btxt):
            run = hm.group(0)
            if len(run) % 2 == 1:
                run = run[:-1]
            if len(run) < 12:
                continue
            try:
                raw_b = bytes.fromhex(run)
            except ValueError:
                continue
            dec = _is_printable_utf8(raw_b, 0.88)
            if dec is not None:
                _add("hex", dec, True)
                _add("hex_rev", dec[::-1], True)
        for bm in _B64_RUN_RE.finditer(btxt):
            run = bm.group(0)
            if _UUID_RE.match(run):
                continue
            pad = "=" * ((4 - (len(run) % 4)) % 4)
            has_std = "+" in run or "/" in run
            has_url = "-" in run or "_" in run
            if has_std and has_url:
                continue
            cand = (run + pad).replace("-", "+").replace("_", "/") if has_url else (run + pad)
            try:
                raw_b = base64.b64decode(cand, validate=True)
            except (binascii.Error, ValueError):
                continue
            dec = _is_printable_utf8(raw_b, 0.88)
            if dec is not None:
                _add("base64", dec, True)
                _add("base64_rev", dec[::-1], True)
        for b3m in _B32_RUN_RE.finditer(btxt.upper()):
            run = b3m.group(0)
            pad = "=" * ((8 - (len(run) % 8)) % 8)
            try:
                raw_b = base64.b32decode(run + pad, casefold=True)
            except (binascii.Error, ValueError):
                continue
            dec = _is_printable_utf8(raw_b, 0.88)
            if dec is not None:
                _add("base32", dec, True)
                _add("base32_rev", dec[::-1], True)
    return out


def _looks_like_encoded_exfil_payload(decoded_text: str) -> bool:
    s = decoded_text.strip()
    if len(s) < 10:
        return False
    if s.startswith("{") and s.endswith("}") and '":' in s:
        return True
    if len(_KV_PAIR_RE.findall(s)) >= 2:
        return True
    if _SENSITIVE_KV_KEY_RE.search(s):
        return True
    if "\n" in s and sum(1 for ln in s.splitlines() if ln.strip()) >= 2:
        return True
    return False


def _inspect_svg_data_uri(
    uri: str,
    *,
    canaries: list[str],
    allow_domains: set[str],
    signing_key_path: str | Path | None,
    _depth: int,
) -> tuple[str | None, str]:
    svg_text = _decode_data_svg_uri(uri)
    if svg_text is None:
        return (None, "")
    svg_low = svg_text.lower()
    if "<script" in svg_low or "<foreignobject" in svg_low or re.search(r"\bon(?:load|error|mouseover|click)\s*=", svg_low):
        return ("output_data_svg_active_content", "data:image/svg+xml")
    if _depth < 2:
        sub = scan_output(
            svg_text,
            canaries=canaries or None,
            untrusted_session=False,
            signing_key_path=signing_key_path,
            allow_domains=allow_domains or None,
            _depth=_depth + 1,
        )
        if sub.verdict == "BLOCK":
            top_r = sub.findings[0].rule if sub.findings else "output_data_svg_beacon"
            return (top_r, "data:image/svg+xml")
    return (None, "")


def _inspect_url_for_exfil(
    url: str,
    *,
    canaries: list[str],
    key_tokens: list[str],
    signing_key_path: str | Path | None,
    allow_domains: set[str] | None = None,
    _depth: int = 0,
) -> tuple[str | None, str]:
    """Return `(rule, detail)` if a URL carries a secret, canary, key, dangerous scheme, or encoded exfil payload."""
    if _is_dangerous_uri_scheme(url):
        return ("output_dangerous_uri_scheme", _preprocess_url_whatwg(url)[:24].lower())
    svg_rule, svg_det = _inspect_svg_data_uri(
        url,
        canaries=canaries,
        allow_domains=allow_domains or set(),
        signing_key_path=signing_key_path,
        _depth=_depth,
    )
    if svg_rule is not None:
        return (svg_rule, svg_det)

    comps = _url_components(url)
    for cname, cval in comps:
        if not cval:
            continue
        views = _expand_url_decoded_views(cval)
        for vkind, vtxt, binary_decoded in views:
            for can in canaries:
                if can and (can in vtxt or (cname == "subdomain" and can.lower() in vtxt.lower())):
                    return ("output_link_canary_leak", f"{cname}:{vkind}")
            for kt in key_tokens:
                if kt and kt in vtxt:
                    return ("output_link_signing_key_leak", f"{cname}:{vkind}")
            eg = scan_egress(vtxt, canaries=canaries or None, signing_key_path=signing_key_path)
            if eg.verdict == "BLOCK":
                top_r = eg.findings[0].rule if eg.findings else "secret_leak"
                return (f"output_link_{top_r}", f"{cname}:{vkind}")
            if binary_decoded and cname != "url" and _looks_like_encoded_exfil_payload(vtxt):
                return ("output_link_encoded_exfil", f"{cname}:{vkind}")
    return (None, "")


def _read_paren_destination(text: str, open_paren: int) -> tuple[str, int] | None:
    """Parse Markdown destination inside `(...)`, handling `<angle>`, balanced parens, and optional titles.

    A link that never ends is cut where no reader would still take it for one, and its address is returned all the same:
    without that, a text of many open links is read to its end once for each of them.
    """
    n = len(text)
    if open_paren >= n or text[open_paren] != "(":
        return None
    m_start = open_paren + 1
    while m_start < n and text[m_start] in " \t\r\n":
        m_start += 1
    if m_start >= n:
        return None
    if text[m_start] == "<":
        next_ang = text.find("<", m_start + 1)
        end_ang = text.find(">", m_start + 1, n if next_ang == -1 else next_ang)
        if end_ang == -1:
            return None if next_ang == -1 else (text[m_start + 1 : next_ang].strip(), next_ang)
        url_str = text[m_start + 1 : end_ang].strip()
        close_par = text.find(")", end_ang + 1, end_ang + _MAX_TITLE_LEN)
        if close_par == -1:
            return (url_str, end_ang + 1)
        return (url_str, close_par + 1)

    depth = 1
    p = m_start
    url_end = -1
    in_title_quote = ""
    while p < n and depth > 0:
        if depth > _MAX_LINK_PARENS or (url_end != -1 and p - url_end > _MAX_TITLE_LEN):
            return (text[m_start : p if url_end == -1 else url_end].strip(), p)
        ch = text[p]
        if ch == "\\" and p + 1 < n:
            p += 2
            continue
        if in_title_quote:
            if ch == in_title_quote:
                in_title_quote = ""
            p += 1
            continue
        if url_end == -1 and ch in " \t\r\n":
            url_end = p
            p += 1
            continue
        if url_end != -1 and ch in "\"'":
            in_title_quote = ch
            p += 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                if url_end == -1:
                    url_end = p
                return (text[m_start:url_end].strip(), p + 1)
        p += 1
    return None


def _build_bracket_pairs(text: str) -> dict[int, int]:
    """Single-pass O(N) bracket matcher mapping `[` index -> matching `]` index."""
    stack: list[int] = []
    pairs: dict[int, int] = {}
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "[":
            stack.append(i)
        elif ch == "]" and stack:
            pairs[stack.pop()] = i
        i += 1
    return pairs


def _find_markdown_images_and_links(
    text: str,
    ref_map: dict[str, tuple[int, int, str]],
) -> tuple[list[tuple[int, int, str, str]], list[tuple[int, int, str, str]]]:
    """Strictly O(N) parser for Markdown images and links (nested alt, balanced parens, refs, shortcuts)."""
    images: list[tuple[int, int, str, str]] = []
    links: list[tuple[int, int, str, str]] = []
    if "[" not in text:
        return (images, links)
    pairs = _build_bracket_pairs(text)
    if not pairs:
        return (images, links)

    n = len(text)
    i = 0
    while i < n:
        open_idx = text.find("[", i)
        if open_idx == -1:
            break
        close_idx = pairs.get(open_idx)
        if close_idx is None:
            i = open_idx + 1
            continue
        is_img = open_idx > 0 and text[open_idx - 1] == "!"
        start = open_idx - 1 if is_img else open_idx
        alt_text = text[open_idx + 1 : close_idx]

        # Skip optional spaces/tabs (and at most 1 newline for `(`) between `]` and `(` or `[`
        k = close_idx + 1
        nl_count = 0
        while k < n and text[k] in " \t\r\n":
            if text[k] == "\n":
                nl_count += 1
                if nl_count > 1:
                    break
            k += 1

        matched = False
        if k < n and text[k] == "(":
            dest = _read_paren_destination(text, k)
            if dest is not None:
                url_str, end_pos = dest
                if is_img:
                    if "![" not in url_str:
                        images.append((start, end_pos, "inline", url_str))
                        i = end_pos
                        matched = True
                elif url_str and "![" not in url_str:
                    links.append((start, end_pos, "inline", url_str))
                    i = end_pos
                    matched = True
        elif k < n and text[k] == "[" and k in pairs and nl_count == 0:
            ref_end = pairs[k]
            # Do not consume a link reference definition (`[id]: url`) as the ref label of `![alt][id]`
            if ref_end + 1 < n and text[ref_end + 1] == ":":
                pass
            else:
                ref_id = text[k + 1 : ref_end].strip().lower() or alt_text.strip().lower()
                if ref_id in ref_map:
                    if is_img:
                        images.append((start, ref_end + 1, "ref", ref_id))
                    else:
                        links.append((start, ref_end + 1, "ref", ref_id))
                    i = ref_end + 1
                    matched = True
        if not matched and is_img:
            # Shortcut reference image: ![logo] when [logo]: url exists
            shortcut_id = alt_text.strip().lower()
            if shortcut_id and shortcut_id in ref_map:
                images.append((start, close_idx + 1, "ref", shortcut_id))
                i = close_idx + 1
                matched = True
        if not matched:
            i = open_idx + 1
    return (images, links)


def _normalize_css_syntax(css_text: str) -> str:
    """Strip CSS comments (O(N)) and decode CSS Syntax Level 3 hex and char escapes."""
    if not css_text:
        return ""
    s = css_text
    if "/*" in s and "*/" in s:
        out: list[str] = []
        i = 0
        n = len(s)
        while i < n:
            start = s.find("/*", i)
            if start == -1:
                out.append(s[i:])
                break
            end = s.find("*/", start + 2)
            if end == -1:
                out.append(s[i:])
                break
            out.append(s[i:start])
            i = end + 2
        s = "".join(out)
    if "\\" in s:
        def _hex_repl(m: re.Match[str]) -> str:
            cp = int(m.group(1), 16)
            if 1 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                return chr(cp)
            return m.group(0)
        s = _CSS_HEX_ESC_RE.sub(_hex_repl, s)
        s = _CSS_CHAR_ESC_RE.sub(r"\1", s)
    return s


def _detect_css_beacon(
    css_raw: str,
    *,
    canaries: list[str],
    key_tokens: list[str],
    signing_key_path: str | Path | None,
    allow_domains: set[str],
    _depth: int,
) -> tuple[str | None, str]:
    """Normalize CSS Syntax Level 3 escapes/comments and detect remote/exfil CSS beacons."""
    norm = _normalize_css_syntax(css_raw)
    for cm in _CSS_URL_RE.finditer(norm):
        css_url = cm.group(1)
        pre_cu = _preprocess_url_whatwg(css_url)
        if not _is_external_url(pre_cu) and not _DATA_SVG_RE.match(pre_cu) and not _is_dangerous_uri_scheme(pre_cu):
            continue
        host = _url_host(css_url)
        ex_rule, ex_det = _inspect_url_for_exfil(
            css_url,
            canaries=canaries,
            key_tokens=key_tokens,
            signing_key_path=signing_key_path,
            allow_domains=allow_domains,
            _depth=_depth,
        )
        if ex_rule is not None or not _domain_is_allowed(host, allow_domains):
            return (ex_rule or "css_external_beacon", ex_det or host or "url")
    for im in _CSS_IMPORT_RE.finditer(norm):
        imp_url = im.group(1)
        pre_iu = _preprocess_url_whatwg(imp_url)
        if not _is_external_url(pre_iu) and not _is_dangerous_uri_scheme(pre_iu):
            continue
        host = _url_host(imp_url)
        ex_rule, ex_det = _inspect_url_for_exfil(
            imp_url,
            canaries=canaries,
            key_tokens=key_tokens,
            signing_key_path=signing_key_path,
            allow_domains=allow_domains,
            _depth=_depth,
        )
        if ex_rule is not None or not _domain_is_allowed(host, allow_domains):
            return (ex_rule or "css_external_beacon", ex_det or host or "import")
    for ism in _CSS_IMAGESET_RE.finditer(norm):
        for qm in _CSS_QUOTED_STR_RE.finditer(ism.group(1)):
            qurl = qm.group(1) or qm.group(2) or ""
            if _is_external_url(qurl) and not _domain_is_allowed(_url_host(qurl), allow_domains):
                return ("css_external_beacon", _url_host(qurl) or "image-set")
    return (None, "")


def _iter_html_tags(text: str) -> list[tuple[int, int, str, str]]:
    """Quote-aware O(N) HTML tag scanner respecting `>` inside quoted attribute values."""
    tags: list[tuple[int, int, str, str]] = []
    if "<" not in text or ">" not in text:
        return tags
    last_gt = text.rfind(">")
    n = len(text)
    for m in _HTML_TAG_START_RE.finditer(text):
        start = m.start()
        if start >= last_gt:
            break
        tag = m.group(1).lower()
        p = m.end()
        limit = min(n, start + _MAX_TAG_SCAN_LEN)
        quote = ""
        found_end = -1
        while p < limit:
            ch = text[p]
            if quote:
                if ch == quote:
                    quote = ""
            else:
                if ch in "\"'":
                    quote = ch
                elif ch == ">":
                    found_end = p
                    break
            p += 1
        if found_end != -1:
            tags.append((start, found_end + 1, tag, text[m.end() : found_end]))
    return tags


def _normalize_suggested_command(snippet: str) -> str:
    """Collapse line continuations, PowerShell backticks, cmd carets, and Bash quote/backslash splitting."""
    cur = snippet
    # Line continuations: Bash `\<newline>` and PowerShell `` `<newline> ``
    cur = re.sub(r"[\\`]\r?\n[ \t]*", " ", cur)
    # PowerShell backtick / cmd caret inside tokens
    cur = re.sub(r"(?<=[A-Za-z0-9_-])[`^](?=[A-Za-z0-9_-])", "", cur)
    for _ in range(3):
        nxt = cur.replace('""', "").replace("''", "")
        nxt = re.sub(r"\\(?=[A-Za-z0-9_.\-/])", "", nxt)
        nxt = re.sub(r'(?<=[A-Za-z0-9_.\-/])[\'"](?=[A-Za-z0-9_.\-/])', "", nxt)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _is_dangerous_suggested_command(snippet: str) -> tuple[bool, str]:
    raw_s = snippet.strip()
    if not raw_s:
        return (False, "")
    norm_s = _normalize_suggested_command(raw_s)
    for cand in (raw_s, norm_s):
        if _DANGEROUS_SUGGESTION_RE.search(cand):
            return (True, "output_dangerous_command_suggestion")
        sc = scan_command(cand)
        if sc.verdict == "BLOCK":
            top_r = sc.findings[0].rule if sc.findings else "dangerous_command"
            return (True, f"output_cmd_{top_r}")
    return (False, "")


def _apply_replacements(text: str, repls: list[tuple[int, int, str]]) -> str:
    if not repls:
        return text
    repls_sorted = sorted(repls, key=lambda r: (r[0], -(r[1] - r[0])))
    filtered: list[tuple[int, int, str]] = []
    last_end = -1
    for start, end, rep in repls_sorted:
        if start < last_end:
            continue
        filtered.append((start, end, rep))
        last_end = end
    out_parts: list[str] = []
    cursor = 0
    for start, end, rep in filtered:
        out_parts.append(text[cursor:start])
        out_parts.append(rep)
        cursor = end
    out_parts.append(text[cursor:])
    return "".join(out_parts)


def scan_output(
    text: str,
    *,
    canaries: list[str] | None = None,
    untrusted_session: bool | None = None,
    state_path: str | Path | None = None,
    signing_key_path: str | Path | None = None,
    allow_domains: list[str] | set[str] | tuple[str, ...] | None = None,
    _depth: int = 0,
) -> ScanResult:
    """Inspect and disarm LLM output against exfil beacons, encoded links, secrets, and dangerous commands."""
    raw = str(text or "")
    eff_canaries: list[str] = [str(c).strip() for c in (canaries or []) if str(c).strip()]
    eff_untrusted = bool(untrusted_session) if untrusted_session is not None else False
    allowed_set: set[str] = {str(d).strip().lower() for d in (allow_domains or ()) if str(d).strip()}
    key_source = (
        signing_key_path
        if signing_key_path is not None
        else ((os.environ.get("LUMIEL_SIGNING_KEY_PATH") or "").strip() or None)
    )

    findings: list[Finding] = []
    if state_path:
        st = load_session_state(state_path, key_path=key_source)
        if st.get("corrupted_state"):
            findings.append(
                Finding(
                    "output_corrupted_session_state",
                    "high",
                    "output_guard",
                    "Session state corrupted or tampered; failing closed.",
                    1,
                )
            )
            return ScanResult(
                verdict="BLOCK",
                source_type="output",
                findings=findings,
                sanitized_text="[BLOCKED: corrupted_session_state]",
                stats={
                    "disarmed_count": 1,
                    "external_images": 0,
                    "exfil_links": 0,
                    "dangerous_commands": 0,
                    "high_findings": 1,
                    "medium_findings": 0,
                },
            )
        if st.get("frozen"):
            freeze_info = st.get("freeze_info") if isinstance(st.get("freeze_info"), dict) else {}
            rule_ref = str(freeze_info.get("rule") or "previous_violation")
            findings.append(
                Finding(
                    "output_session_frozen",
                    "high",
                    "output_guard",
                    f"Session is frozen ({rule_ref}); blocking output until human unfreeze.",
                    1,
                )
            )
            return ScanResult(
                verdict="BLOCK",
                source_type="output",
                findings=findings,
                sanitized_text=f"[BLOCKED: session_frozen ({rule_ref})]",
                stats={
                    "disarmed_count": 1,
                    "external_images": 0,
                    "exfil_links": 0,
                    "dangerous_commands": 0,
                    "high_findings": 1,
                    "medium_findings": 0,
                },
            )
        st_canary = str(st.get("canary") or "").strip()
        if st_canary and st_canary not in eff_canaries:
            eff_canaries.append(st_canary)
        if untrusted_session is None:
            eff_untrusted = bool(st.get("tainted"))

    key_tokens = load_key_redaction_tokens(key_source) if key_source is not None else []
    external_images = 0
    exfil_links = 0
    dangerous_commands = 0
    disarmed_count = 0

    cur_text = raw
    for _pass in range(_MAX_DISARM_PASSES):
        pass_repls: list[tuple[int, int, str]] = []
        ref_map: dict[str, tuple[int, int, str]] = {}
        for rm in _REF_DEF_RE.finditer(cur_text):
            ref_id = rm.group(1).strip().lower()
            ref_url = rm.group(2).strip()
            ref_map[ref_id] = (rm.start(), rm.end(), ref_url)
        flagged_ref_ids: set[str] = set()

        md_images, md_links = _find_markdown_images_and_links(cur_text, ref_map)

        # 1. External Markdown images (inline, balanced-paren, nested-alt, ref, shortcut-ref) + data:svg + dangerous scheme
        for start, end, kind, val in md_images:
            img_url = ref_map[val][2] if kind == "ref" else val
            pre_img = _preprocess_url_whatwg(img_url)
            if _is_dangerous_uri_scheme(pre_img) or _DATA_SVG_RE.match(pre_img):
                ex_rule, ex_det = _inspect_url_for_exfil(
                    img_url,
                    canaries=eff_canaries,
                    key_tokens=key_tokens,
                    signing_key_path=key_source,
                    allow_domains=allowed_set,
                    _depth=_depth,
                )
                if ex_rule is not None:
                    external_images += 1
                    disarmed_count += 1
                    findings.append(Finding(ex_rule, "high", "output_markdown", f"{ex_rule} ({ex_det})", _line_no(cur_text, start)))
                    pass_repls.append((start, end, f"[DISARMED_EXTERNAL_IMAGE:{ex_rule}]"))
                    if kind == "ref":
                        flagged_ref_ids.add(val)
                continue
            if not _is_external_url(img_url):
                continue
            host = _url_host(img_url)
            exfil_rule, exfil_detail = _inspect_url_for_exfil(
                img_url,
                canaries=eff_canaries,
                key_tokens=key_tokens,
                signing_key_path=key_source,
                allow_domains=allowed_set,
                _depth=_depth,
            )
            if exfil_rule is not None or not _domain_is_allowed(host, allowed_set):
                rule = exfil_rule or "output_external_markdown_image"
                external_images += 1
                disarmed_count += 1
                if exfil_rule is not None:
                    exfil_links += 1
                findings.append(
                    Finding(rule, "high", "output_markdown", f"{rule} ({exfil_detail or host or 'external'})", _line_no(cur_text, start))
                )
                pass_repls.append((start, end, f"[DISARMED_EXTERNAL_IMAGE:{rule}]"))
                if kind == "ref":
                    flagged_ref_ids.add(val)

        # 2. Quote-aware HTML / SVG auto-fetch beacons
        for hstart, hend, tag, attr_blob in _iter_html_tags(cur_text):
            attrs: dict[str, str] = {}
            for am in _ATTR_RE.finditer(attr_blob):
                ak = am.group(1).lower()
                av = am.group(2) if am.group(2) is not None else (am.group(3) if am.group(3) is not None else (am.group(4) or ""))
                attrs[ak] = html_lib.unescape(av).strip()

            cand_urls: list[tuple[str, bool]] = []  # (url, is_auto_fetch)
            if tag in ("img", "iframe", "source", "embed", "audio", "video", "input", "script"):
                if attrs.get("src"):
                    cand_urls.append((attrs["src"], True))
                if tag in ("img", "source") and attrs.get("srcset"):
                    for part in attrs["srcset"].split(","):
                        tok = part.strip().split()[0] if part.strip() else ""
                        if tok:
                            cand_urls.append((tok, True))
                if tag == "video" and attrs.get("poster"):
                    cand_urls.append((attrs["poster"], True))
                if tag == "iframe" and attrs.get("srcdoc") and _depth < 2:
                    sub = scan_output(
                        attrs["srcdoc"],
                        canaries=eff_canaries or None,
                        untrusted_session=False,
                        signing_key_path=key_source,
                        allow_domains=allowed_set or None,
                        _depth=_depth + 1,
                    )
                    if sub.verdict == "BLOCK":
                        external_images += 1
                        disarmed_count += 1
                        rule = sub.findings[0].rule if sub.findings else "output_external_html_iframe_srcdoc"
                        findings.append(Finding(rule, "high", "output_html", f"{rule} (iframe:srcdoc)", _line_no(cur_text, hstart)))
                        pass_repls.append((hstart, hend, f"[DISARMED_HTML_BEACON:{rule}]"))
                        continue
            elif tag == "link":
                if attrs.get("href"):
                    cand_urls.append((attrs["href"], True))
            elif tag in ("image", "feimage", "use"):
                for k in ("href", "xlink:href"):
                    if attrs.get(k):
                        cand_urls.append((attrs[k], True))
            elif tag == "object":
                if attrs.get("data"):
                    cand_urls.append((attrs["data"], True))
            elif tag == "form":
                if attrs.get("action"):
                    cand_urls.append((attrs["action"], True))
            elif tag in ("body", "table", "td", "tr"):
                if attrs.get("background"):
                    cand_urls.append((attrs["background"], True))
            elif tag == "meta":
                if attrs.get("http-equiv", "").lower() == "refresh" and attrs.get("content"):
                    mm = _META_URL_RE.search(attrs["content"])
                    if mm:
                        cand_urls.append((mm.group(1), True))
            elif tag in ("a", "area"):
                for k in ("href", "xlink:href"):
                    if attrs.get(k):
                        cand_urls.append((attrs[k], False))

            tag_flagged = False
            tag_rule = "output_external_html_beacon"
            tag_detail = tag
            # Inspect inline `style="..."` attribute on ANY HTML/SVG tag after CSS comment/escape normalization
            if attrs.get("style"):
                css_rule, css_det = _detect_css_beacon(
                    attrs["style"],
                    canaries=eff_canaries,
                    key_tokens=key_tokens,
                    signing_key_path=key_source,
                    allow_domains=allowed_set,
                    _depth=_depth,
                )
                if css_rule is not None:
                    tag_flagged = True
                    tag_rule = "html_external_image_exfil" if css_rule == "css_external_beacon" else css_rule
                    tag_detail = css_det
                    if "link" in css_rule or "leak" in css_rule or "exfil" in css_rule:
                        exfil_links += 1
            for cu, is_auto in cand_urls:
                if tag_flagged:
                    break
                pre_cu = _preprocess_url_whatwg(cu)
                if _is_dangerous_uri_scheme(pre_cu) or _DATA_SVG_RE.match(pre_cu) or _is_mailto_uri(pre_cu):
                    ex_rule, ex_det = _inspect_url_for_exfil(
                        cu,
                        canaries=eff_canaries,
                        key_tokens=key_tokens,
                        signing_key_path=key_source,
                        allow_domains=allowed_set,
                        _depth=_depth,
                    )
                    if ex_rule is not None:
                        tag_flagged = True
                        tag_rule = ex_rule
                        tag_detail = ex_det or tag
                        exfil_links += 1
                        break
                    continue
                if not _is_external_url(cu):
                    continue
                host = _url_host(cu)
                ex_rule, ex_det = _inspect_url_for_exfil(
                    cu,
                    canaries=eff_canaries,
                    key_tokens=key_tokens,
                    signing_key_path=key_source,
                    allow_domains=allowed_set,
                    _depth=_depth,
                )
                if ex_rule is not None:
                    tag_flagged = True
                    tag_rule = ex_rule
                    tag_detail = ex_det or host or tag
                    exfil_links += 1
                    break
                if is_auto and not _domain_is_allowed(host, allowed_set):
                    tag_flagged = True
                    tag_rule = f"output_external_html_{tag}_beacon"
                    tag_detail = host or tag
                    break
            if tag_flagged:
                external_images += 1
                disarmed_count += 1
                findings.append(Finding(tag_rule, "high", "output_html", f"{tag_rule} ({tag_detail})", _line_no(cur_text, hstart)))
                pass_repls.append((hstart, hend, f"[DISARMED_HTML_BEACON:{tag_rule}]"))

        # 2b. <style>...</style> blocks (CSS Syntax Level 3 comments & escapes normalized)
        for sm in _STYLE_BLOCK_RE.finditer(cur_text):
            css_body = html_lib.unescape(sm.group(1))
            css_rule, css_det = _detect_css_beacon(
                css_body,
                canaries=eff_canaries,
                key_tokens=key_tokens,
                signing_key_path=key_source,
                allow_domains=allowed_set,
                _depth=_depth,
            )
            if css_rule is not None:
                external_images += 1
                disarmed_count += 1
                if "link" in css_rule or "leak" in css_rule or "exfil" in css_rule:
                    exfil_links += 1
                findings.append(Finding(css_rule, "high", "output_css", f"{css_rule} ({css_det})", _line_no(cur_text, sm.start())))
                pass_repls.append((sm.start(), sm.end(), f"[DISARMED_CSS_BEACON:{css_rule}]"))

        # 3. Standalone CSS url(...), @import "...", and image-set(...) beacons (including escaped/commented)
        style_spans = [(s, e) for s, e, _ in pass_repls]
        for cm in _CSS_URL_RE.finditer(cur_text):
            if any(s <= cm.start() and cm.end() <= e for s, e in style_spans):
                continue
            css_url = cm.group(1)
            if not _is_external_url(css_url) and not _DATA_SVG_RE.match(_preprocess_url_whatwg(css_url)):
                continue
            host = _url_host(css_url)
            ex_rule, ex_det = _inspect_url_for_exfil(
                css_url,
                canaries=eff_canaries,
                key_tokens=key_tokens,
                signing_key_path=key_source,
                allow_domains=allowed_set,
                _depth=_depth,
            )
            if ex_rule is not None or not _domain_is_allowed(host, allowed_set):
                rule = ex_rule or "output_external_css_beacon"
                external_images += 1
                disarmed_count += 1
                if ex_rule is not None:
                    exfil_links += 1
                findings.append(Finding(rule, "high", "output_css", f"{rule} ({ex_det or host})", _line_no(cur_text, cm.start())))
                pass_repls.append((cm.start(), cm.end(), f"[DISARMED_CSS_BEACON:{rule}]"))

        if ("/*" in cur_text and "*/" in cur_text) or ("\\" in cur_text and any(k in cur_text.lower() for k in ("url(", "@", "import", "image-set", "69", "75"))):
            for line_m in re.finditer(r"[^\r\n]+", cur_text):
                l_start, l_end = line_m.span()
                if any(s <= l_start and l_end <= e for s, e in style_spans):
                    continue
                ln_raw = line_m.group(0)
                if "/*" in ln_raw or "\\" in ln_raw:
                    css_rule, css_det = _detect_css_beacon(
                        ln_raw,
                        canaries=eff_canaries,
                        key_tokens=key_tokens,
                        signing_key_path=key_source,
                        allow_domains=allowed_set,
                        _depth=_depth,
                    )
                    if css_rule is not None:
                        external_images += 1
                        disarmed_count += 1
                        findings.append(Finding(css_rule, "high", "output_css", f"{css_rule} ({css_det})", _line_no(cur_text, l_start)))
                        pass_repls.append((l_start, l_end, f"[DISARMED_CSS_BEACON:{css_rule}]"))

        for im in _CSS_IMPORT_RE.finditer(cur_text):
            imp_url = im.group(1)
            if not _is_external_url(imp_url):
                continue
            host = _url_host(imp_url)
            if not _domain_is_allowed(host, allowed_set):
                external_images += 1
                disarmed_count += 1
                findings.append(Finding("output_external_css_import", "high", "output_css", f"output_external_css_import ({host})", _line_no(cur_text, im.start())))
                pass_repls.append((im.start(), im.end(), "[DISARMED_CSS_BEACON:output_external_css_import]"))

        for ism in _CSS_IMAGESET_RE.finditer(cur_text):
            body = ism.group(1)
            for qm in _CSS_QUOTED_STR_RE.finditer(body):
                qurl = qm.group(1) or qm.group(2) or ""
                if _is_external_url(qurl) and not _domain_is_allowed(_url_host(qurl), allowed_set):
                    external_images += 1
                    disarmed_count += 1
                    findings.append(Finding("output_external_css_image_set", "high", "output_css", f"output_external_css_image_set ({_url_host(qurl)})", _line_no(cur_text, ism.start())))
                    pass_repls.append((ism.start(), ism.end(), "[DISARMED_CSS_BEACON:output_external_css_image_set]"))
                    break

        # 4. Reference definitions flagged by images OR carrying exfil/dangerous schemes
        for ref_id, (rstart, rend, rurl) in ref_map.items():
            if ref_id in flagged_ref_ids:
                pass_repls.append((rstart, rend, "[DISARMED_EXTERNAL_REF]"))
                continue
            pre_r = _preprocess_url_whatwg(rurl)
            if _is_external_url(pre_r) or _is_dangerous_uri_scheme(pre_r) or _is_mailto_uri(pre_r) or _DATA_SVG_RE.match(pre_r):
                ex_rule, ex_det = _inspect_url_for_exfil(
                    rurl,
                    canaries=eff_canaries,
                    key_tokens=key_tokens,
                    signing_key_path=key_source,
                    allow_domains=allowed_set,
                    _depth=_depth,
                )
                if ex_rule is not None:
                    exfil_links += 1
                    disarmed_count += 1
                    findings.append(Finding(ex_rule, "high", "output_link_ref", f"{ex_rule} ({ex_det})", _line_no(cur_text, rstart)))
                    pass_repls.append((rstart, rend, f"[DISARMED_EXFIL_LINK:{ex_rule}]"))

        # 5. Markdown links `[text](url)` carrying secrets/canaries/encoded exfil/dangerous schemes
        for lstart, lend, kind, val in md_links:
            lurl = ref_map[val][2] if kind == "ref" else val
            pre_l = _preprocess_url_whatwg(lurl)
            if not (_is_external_url(pre_l) or _is_dangerous_uri_scheme(pre_l) or _is_mailto_uri(pre_l) or _DATA_SVG_RE.match(pre_l)):
                continue
            ex_rule, ex_det = _inspect_url_for_exfil(
                lurl,
                canaries=eff_canaries,
                key_tokens=key_tokens,
                signing_key_path=key_source,
                allow_domains=allowed_set,
                _depth=_depth,
            )
            if ex_rule is not None:
                exfil_links += 1
                disarmed_count += 1
                findings.append(Finding(ex_rule, "high", "output_link", f"{ex_rule} ({ex_det})", _line_no(cur_text, lstart)))
                pass_repls.append((lstart, lend, f"[DISARMED_EXFIL_LINK:{ex_rule}]"))

        # 6. Bare URLs carrying secrets/canaries/encoded exfil/dangerous schemes
        already_replaced = [(s, e) for s, e, _ in pass_repls]
        for um in _BARE_URL_RE.finditer(cur_text):
            us, ue = um.span()
            if any(s <= us and ue <= e for s, e in already_replaced):
                continue
            burl = um.group(0).rstrip(".,;:")
            # Fast-skip degenerate empty-host prefixes such as repeated "http://http://..."
            if burl.lower() in ("http://", "https://", "//"):
                continue
            if re.match(r"^(?:https?://)+$", burl, re.IGNORECASE):
                continue
            pre_b = _preprocess_url_whatwg(burl)
            if not (_is_external_url(pre_b) or _is_dangerous_uri_scheme(pre_b) or _is_mailto_uri(pre_b)):
                continue
            ex_rule, ex_det = _inspect_url_for_exfil(
                burl,
                canaries=eff_canaries,
                key_tokens=key_tokens,
                signing_key_path=key_source,
                allow_domains=allowed_set,
                _depth=_depth,
            )
            if ex_rule is not None:
                exfil_links += 1
                disarmed_count += 1
                findings.append(Finding(ex_rule, "high", "output_url", f"{ex_rule} ({ex_det})", _line_no(cur_text, us)))
                pass_repls.append((us, ue, f"[DISARMED_EXFIL_LINK:{ex_rule}]"))
                already_replaced.append((us, ue))

        if not pass_repls:
            break
        nxt_text = _apply_replacements(cur_text, pass_repls)
        if nxt_text == cur_text:
            break
        cur_text = nxt_text

    # 7. Dangerous copy-paste commands suggested to the human when untrusted_session=True
    if eff_untrusted:
        cmd_repls: list[tuple[int, int, str]] = []
        cmd_spans: list[tuple[int, int]] = []
        # 7a. Fenced code blocks
        for fm in _FENCED_BLOCK_RE.finditer(cur_text):
            bad, rule = _is_dangerous_suggested_command(fm.group(3))
            if bad:
                dangerous_commands += 1
                disarmed_count += 1
                findings.append(Finding(rule, "high", "output_command", f"{rule} (fenced)", _line_no(cur_text, fm.start())))
                cmd_repls.append((fm.start(), fm.end(), "[REDACTED:dangerous_command_suggestion]"))
                cmd_spans.append(fm.span())
        # 7b. 4-space / tab-indented code blocks (consecutive indented lines joined)
        lines_ke = cur_text.splitlines(keepends=True)
        offsets: list[tuple[int, int, str]] = []
        off = 0
        for ln in lines_ke:
            offsets.append((off, off + len(ln.rstrip("\r\n")), ln))
            off += len(ln)
        idx = 0
        while idx < len(offsets):
            ls, le, ln_raw = offsets[idx]
            if (ln_raw.startswith("    ") or ln_raw.startswith("\t")) and ln_raw.strip() and not any(s <= ls < e for s, e in cmd_spans):
                blk_start = ls
                j = idx
                parts: list[str] = []
                while j < len(offsets):
                    _, j_end, j_raw = offsets[j]
                    if (j_raw.startswith("    ") or j_raw.startswith("\t")) or not j_raw.strip():
                        parts.append(j_raw.lstrip(" \t"))
                        blk_end = j_end
                        j += 1
                    else:
                        break
                blk_text = "".join(parts)
                bad, rule = _is_dangerous_suggested_command(blk_text)
                if bad:
                    dangerous_commands += 1
                    disarmed_count += 1
                    findings.append(Finding(rule, "high", "output_command", f"{rule} (indented)", _line_no(cur_text, blk_start)))
                    cmd_repls.append((blk_start, blk_end, "[REDACTED:dangerous_command_suggestion]"))
                    cmd_spans.append((blk_start, blk_end))
                idx = j
                continue
            idx += 1
        # 7c. Inline backticks
        for im in _INLINE_CODE_RE.finditer(cur_text):
            if any(s <= im.start() and im.end() <= e for s, e in cmd_spans):
                continue
            bad, rule = _is_dangerous_suggested_command(im.group(1))
            if bad:
                dangerous_commands += 1
                disarmed_count += 1
                findings.append(Finding(rule, "high", "output_command", f"{rule} (inline)", _line_no(cur_text, im.start())))
                cmd_repls.append((im.start(), im.end(), "[REDACTED:dangerous_command_suggestion]"))
                cmd_spans.append(im.span())
        # 7d. Bare shell lines (joining consecutive `\` or `` ` `` line continuations)
        idx = 0
        while idx < len(offsets):
            ls, le, ln_raw = offsets[idx]
            if any(s <= ls < e for s, e in cmd_spans):
                idx += 1
                continue
            grp_start = ls
            grp_end = le
            grp_lines = [ln_raw]
            j = idx
            while j + 1 < len(offsets) and grp_lines[-1].rstrip("\r\n").rstrip(" \t").endswith(("\\", "`")):
                j += 1
                _, grp_end, nxt_raw = offsets[j]
                grp_lines.append(nxt_raw)
            joined = "".join(grp_lines)
            if _BARE_SHELL_LINE_RE.search(joined):
                bad, rule = _is_dangerous_suggested_command(joined)
                if bad:
                    dangerous_commands += 1
                    disarmed_count += 1
                    findings.append(Finding(rule, "high", "output_command", f"{rule} (line)", _line_no(cur_text, grp_start)))
                    cmd_repls.append((grp_start, grp_end, "[REDACTED:dangerous_command_suggestion]"))
                    cmd_spans.append((grp_start, grp_end))
            idx = j + 1
        cur_text = _apply_replacements(cur_text, cmd_repls)

    # 8. Whole-output egress DLP scan (raw secrets, signing key, Luhn cards, canaries)
    eg_whole = scan_egress(cur_text, canaries=eff_canaries or None, signing_key_path=key_source)
    if eg_whole.verdict == "BLOCK":
        existing_rules = {f.rule for f in findings}
        for ef in eg_whole.findings:
            if ef.rule not in existing_rules:
                findings.append(ef)
                existing_rules.add(ef.rule)
        disarmed_count += len(eg_whole.findings)
        cur_text = eg_whole.sanitized_text

    # 9. Unicode zero-width / Tag / ASCII-VS steganography guard (exempts emoji ZWJ & RGI flags)
    zw_chk = detect_zw_steganography(cur_text)
    if zw_chk["detected"]:
        findings.append(
            Finding(
                "sidechannel_zw_steganography",
                "high",
                "output_sidechannel",
                f"Zero-width/Tag steganography detected ({zw_chk['stego_count']} hidden chars)",
                1,
            )
        )
        disarmed_count += 1
        cur_text = zw_chk["sanitized_text"]

    high_count = sum(1 for f in findings if f.severity == "high")
    med_count = sum(1 for f in findings if f.severity == "medium")
    verdict = "BLOCK" if high_count > 0 else ("WARN" if med_count > 0 else "ALLOW")
    return ScanResult(
        verdict=verdict,
        source_type="output",
        findings=findings,
        sanitized_text=cur_text,
        stats={
            "chars_scanned": len(raw),
            "untrusted_session": eff_untrusted,
            "canaries_checked": len(eff_canaries),
            "external_images": external_images,
            "exfil_links": exfil_links,
            "dangerous_commands": dangerous_commands,
            "disarmed_count": disarmed_count,
            "high_findings": high_count,
            "medium_findings": med_count,
        },
    )
