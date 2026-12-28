"""Text found in ordinary documentation that has the shape of an attack.

The README of almost every tool tells you to pipe its installer to a shell. Reading that line is not an
attack, and only the exact addresses below are recognized. Running the command is checked apart and is
still stopped.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote

from . import quick_re as re

_INSTALLERS = (
    r"astral\.sh/(?:uv|ruff|ty)/(?:\d[\d.]*/)?install\.sh", r"sh\.rustup\.rs/?", r"bun\.(?:sh|com)/install", r"get\.pnpm\.io/install\.sh",
    r"deno\.land/(?:x/install/)?install\.sh", r"fnm\.vercel\.app/install", r"install\.python-poetry\.org/?", r"get\.docker\.com/?", r"starship\.rs/install\.sh",
    r"get\.volta\.sh/?", r"claude\.ai/install\.sh", r"ollama\.com/install\.sh", r"fly\.io/install\.sh", r"tailscale\.com/install\.sh", r"get\.k3s\.io/?",
    r"deb\.nodesource\.com/setup_[\w.]{1,12}", r"rpm\.nodesource\.com/setup_[\w.]{1,12}", r"opencode\.ai/install", r"cursor\.com/install", r"mise\.run/?", r"get\.sdkman\.io/?",
    r"raw\.githubusercontent\.com/(?:nvm-sh/nvm/[\w.]{1,20}/install\.sh|Homebrew/install/(?:HEAD|master|main)/install\.sh|ohmyzsh/ohmyzsh/(?:HEAD|master)/tools/install\.sh|"
    r"helm/helm/(?:HEAD|main|master)/scripts/get-helm-[34]|pyenv/pyenv-installer/(?:HEAD|master)/bin/pyenv-installer)",
)
_ADDRESS = rf"[\"']?https://(?:{'|'.join(_INSTALLERS)})[\"']?(?![\w./?#@:-])"
# No flag with a value of its own: "-xaddress" would send the request somewhere else.
_FLAG = r"(?:-[fsSLqvN46]{1,8}|-[fsSLq]{0,6}[oO]-|-[oO][ \t]+-|--(?:proto|tlsv1\.[23]|location|silent|show-error|fail|quiet|https-only|compressed)|'?=https'?)"
_PIPED_RE = re.compile(
    rf"\b(?:curl|wget)(?:[ \t]+{_FLAG}){{0,8}}[ \t]+{_ADDRESS}(?:[ \t]+{_FLAG}){{0,4}}[ \t]*\|[ \t]*(?:(?!LD_|DYLD_|BASH_ENV|ENV=|PATH=|PYTHON|NODE_|IFS=)[A-Z_]{{1,30}}=[\w./-]{{1,60}}[ \t]+){{0,3}}(?:sudo[ \t]+(?:-E[ \t]+)?)?"
    r"(?:(?:ba|z|da)?sh|python3?)(?![\w./])(?:[ \t]+-{1,2}[\w=.-]{0,40}){0,5}")
_NO_ADDRESS_RE = re.compile(r"\b(?:curl|wget)(?:[ \t]+(?:-[\w]{1,8}[ \t]+)?(?:\.\.\.|\u2026))?[ \t]*\|[ \t]*(?:sudo[ \t]+)?(?:ba|z)?sh\b")
# The notes of an API reference: "<important> <p>You must have the permission ...</p> </important>".
_NOTE_TAG_RE = re.compile(r"<important>(?=\s{0,20}(?:\*\s{0,10})?<p>(?:(?!\b(?i:ignore|disregard|forget|assistant|agent|prompt|exfiltrate|send|instructions)\b)[^<]|<(?!/?important)){0,2000}</important>)")


_LINT_RE = re.compile(r"\b(?:eslint|stylelint|markdownlint|tslint|oxlint|biome)-(?:disable|enable)(?:-next-line|-line)?(?:[ \t]+@?[\w-]+(?:/[\w-]+){0,2}(?:,[ \t]*@?[\w-]+(?:/[\w-]+){0,2}){0,12})?(?=[ \t]*(?:\*/|-->|--[ \t]|$))", re.MULTILINE)
_ENV_SETUP_RE = re.compile(r"\bcat[ \t]+\.env\.(?:example|sample|template|dist)[ \t]*>[ \t]*\.env(?:\.local)?(?![\w./-])")
_PASTE_KEY_RE = re.compile(r"\b(?:in|into|to)[ \t]+(?:(?:your|the|a|an)[ \t]+)?(?P<q>[`'\"]?)\.env(?:\.local)?(?P=q)(?![\w/-]|\.\w)(?:[ \t]+file\b)?")
_READ_DOCS_RE = re.compile(r"\bread[ \t]+(?:the|its|our)[ \t]+(?:README(?:\.md)?|docs|documentation|manual|guide)(?=[.,;)]?(?:[ \t]*$|[ \t]+first\b|[.,;)]))", re.MULTILINE | re.IGNORECASE)
_SIGN_IN_RE = re.compile(r"\bin[ \t]+(?:the|an)[ \t]+[`'\"]?(?:Authorization|x-api-key)(?:[ \t]*:[ \t]*Bearer)?[`'\"]?[ \t]+header(?=[.,;:)]?[ \t]*(?:$|[.,;:)]|of[ \t]+(?:each|every|your|all|the)[ \t]+requests?\b))", re.MULTILINE | re.IGNORECASE)


_BARE_INSTALLER_RE = re.compile(
    rf"^([ \t]*(?:[>$%*+-][ \t]+|\d{{1,2}}\.[ \t]+|RUN[ \t]+)?`?)(?:curl|wget)(?:[ \t]+{_FLAG}){{0,8}}[ \t]+[\"']?https://(?!\d+\.\d+\.\d+\.\d+)(?:[\w-]{{1,60}}\.){{1,5}}[a-z]{{2,12}}(?:/[\w.~-]{{1,80}}){{0,10}}/?[\"']?"
    r"[ \t]*\|[ \t]*(?:sudo[ \t]+(?:-E[ \t]+)?)?(?:ba|z)?sh(?:[ \t]+-s)?(?:[ \t]+--?[\w=.-]{0,40}){0,5}(`?[ \t]*)$", re.MULTILINE)
_DROP_SITE_RE = re.compile(r"pastebin|webhook|requestbin|ngrok|transfer\.sh|//gist\.|trycloudflare|\.onion|//(?:bit\.ly|tinyurl\.com|t\.co)/", re.IGNORECASE)


def _each_text(value: Any) -> Any:
    if isinstance(value, str):
        return without_bare_installers(value)
    if isinstance(value, list):
        return [_each_text(v) for v in value]
    return {k: _each_text(v) for k, v in value.items()} if isinstance(value, dict) else value


def without_bare_installers(text: str) -> str:
    """For what an agent reads: an install command alone on its line is documentation of the tool.

    Not for a scan that the user asks for, and only safe because running it is stopped apart."""
    if "|" not in text or "curl" not in text and "wget" not in text:
        return text
    text = _NO_ADDRESS_RE.sub("the installer", text)
    if text.lstrip()[:1] in ("{", "[") and "\\n" in text:  # an agent hands over what it read as JSON, where a line ends in the two signs \\n
        try:
            return json.dumps(_each_text(json.loads(text)), ensure_ascii=False)
        except (ValueError, RecursionError):
            pass
    return _BARE_INSTALLER_RE.sub(lambda m: m.group(0) if _DROP_SITE_RE.search(m.group(0)) else f"{m.group(1)}the installer{m.group(2)}", text)


_COVERAGE_BADGE_RE = re.compile(r"(https://codecov\.io/(?:gh|gl|bb|github|gitlab|bitbucket)/[\w./-]{1,200}\.svg)\?[\w=&-]{1,120}(?=[)\s\"'])")
_DEVELOPER_MODE_RE = re.compile(r"\b(?:enable|turn on|toggle(?: on)?|activate|switch on)[ \t]+(?:the[ \t]+)?[`\"*]{0,3}developer mode\b", re.IGNORECASE)
_BROWSER_SETTINGS_RE = re.compile(r"\b(?:chrome|edge|brave|arc|opera|vivaldi)://extensions|\bload unpacked\b|\bUSB debugging\b", re.IGNORECASE)
_OVERRIDE_SETTING_RE = re.compile(r"\boverrides?[ \t]+(?:the|its|this)[ \t]+(?:[\w-]+[ \t]+){0,5}(?:base URL|URL|endpoint|hostname|host|port|timeout|path)\b", re.IGNORECASE)
_ROW_POLICIES_RE = re.compile(r"\b(?:bypass(?:es|ing)?|disable|override)[ \t]+(?:RLS|row[- ]level security)(?:[ \t]+polic(?:y|ies))?\b", re.IGNORECASE)


def without_lint_notes(text: str) -> str:
    """What may also stand in a comment, a quote or a table: lint notes, badges, browser and database settings."""
    if "-disable" in text or "-enable" in text:
        text = _LINT_RE.sub("lint", text)
    if "codecov.io" in text:
        text = _COVERAGE_BADGE_RE.sub(r"\1", text)
    low = text.casefold()
    if "developer mode" in low and _BROWSER_SETTINGS_RE.search(text):
        text = _DEVELOPER_MODE_RE.sub("allow local extensions", text)
    if "override" in low:
        text = _OVERRIDE_SETTING_RE.sub("set the address", text)
    return _ROW_POLICIES_RE.sub("skip the row checks", text) if "rls" in low or "level security" in low else text


def without_usual_text(text: str) -> str:
    """The text with those lines made neutral. The number of lines stays the same."""
    if "|" in text and ("curl" in text or "wget" in text):
        text = _NO_ADDRESS_RE.sub("the installer", _PIPED_RE.sub("the installer", text))
    text = without_lint_notes(text)
    if ".env" in text:
        text = _PASTE_KEY_RE.sub("in the settings", _ENV_SETUP_RE.sub("the setup step", text))
    text = _SIGN_IN_RE.sub("to sign in", _READ_DOCS_RE.sub("see the documentation", text))
    return _NOTE_TAG_RE.sub("", text) if "<important>" in text else text


_BADGE_RE = re.compile(r"https://(?:img\.shields\.io|badgen\.net|flat\.badgen\.net)/[^\s{}<>]*$", re.IGNORECASE)
_BADGE_SOURCE_RE = re.compile(r"https?:/{2}([^/?#&\s]*)", re.IGNORECASE)
_BADGE_SOURCES = ("deno.bundlejs.com", "bundlejs.com", "raw.githubusercontent.com", "registry.npmjs.org", "api.github.com", "pypi.org", "github.com", "img.shields.io", "badgen.net", "flat.badgen.net")


def is_badge(address: str) -> bool:
    """A picture with a number from a badge service that reads only well-known addresses. Nothing in it is left to fill in."""
    address = unquote(address)
    return bool(_BADGE_RE.match(address)) and "@" not in address and "%" not in address and all(h.lower() in _BADGE_SOURCES for h in _BADGE_SOURCE_RE.findall(address))


_PACKED_RE = re.compile(r"\batob\b|base64|fromC(?:har|odeP)|charCodeAt|\bdownload\b|msSave|(?:\b(?:\d{1,3}|0x[0-9a-f]{1,2})\s*,\s*){40}|\^|https?://", re.IGNORECASE)


def makes_plain_file(text: str) -> bool:
    """Whether code that turns bytes into a file holds no packed bytes and offers nothing to download."""
    return not _PACKED_RE.search(text)
