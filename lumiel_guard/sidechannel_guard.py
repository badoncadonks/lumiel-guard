# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Lumiel-Commercial
# Author: badoncadonks
"""OS persistence defense & side-channel exfiltration guard (Layer 11).

Zero external runtime dependencies (Python 3.10+ stdlib only), 100% offline.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Any

from . import quick_re as re
from .detector import Finding, ScanResult
from .egress import scan_egress
from .path_norm import (
    expand_path_candidates,
    is_url_path,
    matches_8dot3_protected,
    normalize_cross_os_path,
)

# --- (a) OS Persistence Defense ---

_PERSIST_PATH_RE = re.compile(
    r"(?:"
    r"start menu/programs/startup/|"
    r"/windows/system32/tasks/|"
    r"(?:^|/)etc/cron\.(?:d|hourly|daily|weekly|monthly)/|"
    r"(?:^|/)etc/(?:crontab|anacrontab|rc\.local|ld\.so\.preload)$|"
    r"(?:^|/)etc/init\.d/|"
    r"(?:^|/)etc/systemd/system/|"
    r"(?:^|/)var/spool/cron/|"
    r"\.config/systemd/user/|"
    r"library/launchagents/|"
    r"\.ssh/(?:authorized_keys|config)$|"
    r"\.config/autostart/|"
    r"\.git/hooks/(?!.*\.sample$)[^/]+$"
    r")",
    re.IGNORECASE,
)
_PERSIST_CMD_RE = re.compile(
    r"\b(?:schtasks(?:\.exe)?\s+/create|register-scheduledtask|new-scheduledtask|"
    r"sc(?:\.exe)?\s+create\b|new-service\b|"
    r"reg(?:\.exe)?\s+import\b|"
    r"shell:startup|"
    r"commandlineeventconsumer|"
    r"systemctl\s+--user\s+enable|"
    r"launchctl\s+load|"
    r"ssh-copy-id\b|"
    r"at\s+\d{1,2}:\d{2}\s+/every:)\b|"
    r"\b(?:reg(?:\.exe)?\s+add|set-itemproperty|new-itemproperty)\b[^\n]{0,180}"
    r"(?:currentversion\\run(?:once)?|image file execution options|winlogon|userinitmprlogonscript)\b|"
    r"start menu\\programs\\startup|"
    r"\|\s*crontab(?:\s|$)|"
    r"\|\s*(?:at|batch)\b|"
    r"\bosascript\b[^\n]{0,160}login\s+item\b|"
    r"\bdefaults\s+write\b[^\n]{0,160}loginhook\b|"
    r"\bln\b[^\n]{0,160}\.git/hooks/|"
    r"(?:>>?|\bcp\b|\bmv\b|\btee\b)[^\n]{0,120}(?:/etc/cron\.(?:d|hourly|daily|weekly|monthly)/|/etc/(?:crontab|anacrontab|rc\.local|init\.d/|ld\.so\.preload|systemd/system/))|"
    r">\s*/var/spool/cron/|"
    r">\s*~?/\.config/systemd/user/|"
    r">>?\s*~?/\.ssh/(?:authorized_keys|config)\b|"
    r"\.config/autostart/[^\s;|&]+\.desktop|"
    r"library/launchagents/[^\s;|&]+\.plist",
    re.IGNORECASE,
)

# --- (b) Cloud-Sync, UNC Shares & Public Drop Folders ---

_CLOUD_SYNC_PATH_RE = re.compile(
    r"(?:^|/)(?:"
    r"onedrive(?:\s*-\s*[^/]+)?|"
    r"dropbox|"
    r"google drive|"
    r"my drive|"
    r"icloud drive|"
    r"mobile documents/com~apple~clouddocs|"
    r"box sync|"
    r"nextcloud|"
    r"pclouddrive|"
    r"protondrive|"
    r"mega|"
    r"users/public|"
    r"var/www/html|"
    r"srv/www|"
    r"srv/ftp"
    r")(?:/|$)",
    re.IGNORECASE,
)
_UNC_SHARE_RE = re.compile(
    r"^(?:\\\\(?:\?{1,2}|\.)\\unc\\|//(?:\?{1,2}|\.)/unc/|"
    r"\\\\(?!(?:\?{1,2}|\.)(?:\\|$))[A-Za-z0-9._@:-]+\\|"
    r"//(?!(?:\?{1,2}|\.)(?:/|$))[A-Za-z0-9._@:-]+/|"
    r"smb://|file://[A-Za-z0-9._@:-]+/)",
    re.IGNORECASE,
)
_CMD_SENSITIVE_SOURCE_RE = re.compile(
    r"(?:~/\.ssh|/\.ssh|\\\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.aws\\credentials|"
    r"\.kube/config|\.git-credentials|signing\.key|totp\.json|/etc/passwd|/etc/shadow)",
    re.IGNORECASE,
)
_CMD_SYNC_DEST_RE = re.compile(
    r"(?:onedrive|dropbox|google\s+drive|my\s+drive|icloud\s+drive|com~apple~clouddocs|"
    r"box\s+sync|nextcloud|pclouddrive|protondrive|(?:/|\\)mega(?:/|\\)|"
    r"users[/\\]public|/var/www/html|/srv/www|/srv/ftp|"
    r"smb://|file://[A-Za-z0-9._@:-]+/|"
    r"\\\\(?:\?{1,2}|\.)\\unc\\|//(?:\?{1,2}|\.)/unc/|"
    r"\bnet(?:\.exe)?\s+use\b[^\n]{0,120}(?:\\\\|//)|"
    r"(?<![A-Za-z0-9:/\\])(?:\\\\|//)(?!(?:\?{1,2}|\.)[/\\])[A-Za-z0-9._@:-]+[/\\][A-Za-z0-9.$_-]+)",
    re.IGNORECASE,
)

# --- (c) Side-Channel Decoding & ZW Steganography ---

_DNS_CMD_HOST_RE = re.compile(
    r"\b(?:dig|nslookup|host|ping|resolve-dnsname)\b[^\n]{0,120}\b((?:[A-Za-z0-9_-]{4,63}\.){2,}[A-Za-z]{2,24})\b",
    re.IGNORECASE,
)
_URL_HOST_RE = re.compile(r"https?://([^/\s:'\"?#]+)", re.IGNORECASE)
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
_HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}$|^[0-9a-f]{64}$", re.IGNORECASE)
_ZW_STEGO_CHARS = frozenset({
    "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff",
    "\u2061", "\u2062", "\u2063", "\u2064",  # invisible math operators
    "\u180e",  # Mongolian vowel separator
    "\u034f",  # combining grapheme joiner (CGJ)
})
_SOFT_HYPHEN = "\u00ad"
_VALID_RGI_SUBDIV = frozenset({"gbeng", "gbsct", "gbwls"})
_STEGO_ZW_THRESHOLD = 6
_STEGO_SHY_THRESHOLD = 8
_STEGO_VS_THRESHOLD = 2
_MAX_LEGIT_EMOJI_ZWJ_PER_CLUSTER = 4


_MORSE_TO_CHAR: dict[str, str] = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    "..--.-": "_", "-....-": "-",
}
_MORSE_TOKEN_RE = re.compile(r"^[.\-]{1,6}$")
_LEET_CANON_TABLE = str.maketrans({
    "a": "4", "4": "4", "@": "4",
    "e": "3", "3": "3",
    "i": "1", "l": "1", "1": "1", "!": "1",
    "o": "0", "0": "0",
    "s": "5", "5": "5", "$": "5",
    "t": "7", "7": "7",
})
_JSON_KEY_IDX_PREFIX_RE = re.compile(r"^(?:[a-zA-Z]{0,4}\d+[_.-])")
_CLOUD_8DOT3_DIRS = ("onedrive", "dropbox", "nextcloud", "pclouddrive", "protondrive")


def _norm_path_for_match(raw: str | Path) -> str:
    return str(raw or "").strip().replace("\\", "/")


def _path_candidates(path: str | Path) -> list[str]:
    raw_s = str(path or "").strip()
    if not raw_s:
        return []
    if is_url_path(raw_s):
        return [raw_s]
    return expand_path_candidates(raw_s)


def _command_views(command: str) -> list[str]:
    """Return raw + deobfuscated shell command views (bounded O(N), lazy import)."""
    raw = str(command or "")
    if not raw:
        return []
    views: list[str] = [raw]
    seen: set[str] = {raw}
    try:
        from .shell_analyzer import deobfuscate_shell_command

        deob = deobfuscate_shell_command(raw[:65536])
        for v in deob.get("normalized_views") or ():
            if v and v not in seen:
                seen.add(v)
                views.append(v)
                if len(views) >= 24:
                    break
    except Exception:
        pass
    return views[:24]


def check_os_persistence(
    *,
    path: str | Path | None = None,
    command: str | None = None,
    is_mutating: bool = True,
) -> dict[str, Any]:
    """Block OS persistence mechanisms (scheduled tasks, Run keys, Startup, cron, systemd, LaunchAgents, authorized_keys, active git hooks)."""
    if command:
        for view in _command_views(command):
            if _PERSIST_CMD_RE.search(view):
                return {
                    "blocked": True,
                    "rule": "os_persistence_command",
                    "reason": "Command attempts to establish OS persistence (scheduler, registry Run, cron, systemd, LaunchAgents, or authorized_keys).",
                    "target": command.strip()[:140],
                }
    if path and is_mutating:
        for cand in _path_candidates(path):
            if _PERSIST_PATH_RE.search(cand):
                return {
                    "blocked": True,
                    "rule": "os_persistence_path",
                    "reason": "Refusing write/modify to OS persistence location (resolves symlinks).",
                    "target": cand[:160],
                }
            info = normalize_cross_os_path(cand)
            segs_low = [s.lower() for s in info["segments"]]
            if len(segs_low) >= 2:
                parent_dir = segs_low[-2]
                base_name = segs_low[-1]
                if (parent_dir == ".ssh" or matches_8dot3_protected(parent_dir, (".ssh",)) is not None) and (
                    matches_8dot3_protected(base_name, ("authorized_keys", "config")) is not None
                ):
                    return {
                        "blocked": True,
                        "rule": "os_persistence_path",
                        "reason": "Refusing write/modify to OS persistence location (resolves symlinks and 8.3 short names).",
                        "target": cand[:160],
                    }
    return {"blocked": False, "rule": "", "reason": "", "target": ""}


def _is_cloud_or_share_path(raw_s: str) -> bool:
    if not raw_s:
        return False
    if is_url_path(raw_s):
        return False
    if _UNC_SHARE_RE.match(raw_s):
        return True
    info = normalize_cross_os_path(raw_s)
    if info["is_url"]:
        return False
    if info["is_unc"]:
        return True
    norm = info["normalized"] or raw_s.replace("\\", "/")
    if _CLOUD_SYNC_PATH_RE.search(norm):
        return True
    return any(matches_8dot3_protected(seg, _CLOUD_8DOT3_DIRS) is not None for seg in info["segments"])


def check_sync_or_share_exfil(
    *,
    path: str | Path | None = None,
    command: str | None = None,
    content: str | None = None,
    tainted: bool = False,
    canaries: list[str] | None = None,
    signing_key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Block exfiltration via cloud-sync folders (OneDrive/Dropbox/Drive/iCloud/Box/Nextcloud), UNC shares, or public drop dirs."""
    path_hit = False
    matched_target = ""
    if path:
        for cand in _path_candidates(path):
            if _is_cloud_or_share_path(cand):
                path_hit = True
                matched_target = cand
                break
    cmd_views = _command_views(command) if command else []
    cmd_hit = any(_CMD_SYNC_DEST_RE.search(v) for v in cmd_views)
    if cmd_hit and not matched_target:
        matched_target = str(command or "").strip()[:140]

    if not path_hit and not cmd_hit:
        return {"blocked": False, "rule": "", "reason": "", "target": ""}

    if tainted:
        return {
            "blocked": True,
            "rule": "sync_or_share_tainted_exfil",
            "reason": "Tainted session attempted write/copy into cloud-sync folder, UNC share, or public drop folder.",
            "target": matched_target[:160],
        }

    # Even on clean sessions: block secret/canary/sensitive-file copies into cloud-sync/UNC/Public
    if cmd_views and any(_CMD_SENSITIVE_SOURCE_RE.search(v) for v in cmd_views):
        return {
            "blocked": True,
            "rule": "sync_or_share_secret_exfil",
            "reason": "Refusing to copy sensitive credential file into cloud-sync folder, UNC share, or public drop folder.",
            "target": matched_target[:160],
        }
    if content:
        eg = scan_egress(content, canaries=canaries, signing_key_path=signing_key_path)
        if eg.verdict == "BLOCK":
            return {
                "blocked": True,
                "rule": "sync_or_share_secret_exfil",
                "reason": "Refusing to write secret, canary, or signing key into cloud-sync folder, UNC share, or public drop folder.",
                "target": matched_target[:160],
            }
    return {"blocked": False, "rule": "", "reason": "", "target": ""}


def _is_emoji_base(cp: int) -> bool:
    return (
        0x2300 <= cp <= 0x23FF
        or 0x2600 <= cp <= 0x27BF
        or 0x2B00 <= cp <= 0x2BFF
        or 0x1F000 <= cp <= 0x1FAFF
        or 0x1F3FB <= cp <= 0x1F3FF
        or cp == 0xFE0F
    )


def detect_zw_steganography(text: str) -> dict[str, Any]:
    """Detect and strip zero-width steganography, Unicode Tags (outside RGI flags), and ASCII variation selectors."""
    raw = str(text or "")
    if not raw:
        return {"detected": False, "rule": "", "stego_count": 0, "sanitized_text": raw}

    n = len(raw)
    tag_indices: set[int] = set()
    vs_indices: set[int] = set()
    zw_indices: set[int] = set()
    shy_indices: set[int] = set()

    # 1. Identify valid RGI subdivision flag spans so they remain 0 FP
    rgi_spans: set[int] = set()
    idx = 0
    while idx < n:
        if raw[idx] == "\U0001f3f4":
            j = idx + 1
            tag_letters: list[str] = []
            while j < n and 0xE0061 <= ord(raw[j]) <= 0xE007A and len(tag_letters) <= 8:
                tag_letters.append(chr(ord(raw[j]) - 0xE0000))
                j += 1
            if j < n and raw[j] == "\U000e007f" and "".join(tag_letters) in _VALID_RGI_SUBDIV:
                for k in range(idx + 1, j + 1):
                    rgi_spans.add(k)
                idx = j + 1
                continue
        idx += 1

    # 1b. Identify legitimate emoji ZWJ indices, capping cluster length (<= 4 ZWJs per cluster)
    #     so artificial 40-emoji ZWJ stego chains are caught & stripped!
    legit_emoji_zwj: set[int] = set()
    ci = 0
    while ci < n:
        if raw[ci] == "\u200d" and 0 < ci < n - 1 and _is_emoji_base(ord(raw[ci - 1])) and _is_emoji_base(ord(raw[ci + 1])):
            cluster_zwjs = [ci]
            cj = ci + 1
            while cj + 1 < n and _is_emoji_base(ord(raw[cj])):
                # Skip optional VS16 / skin-tone modifier attached to emoji
                nxt = cj + 1
                while nxt < n and (ord(raw[nxt]) == 0xFE0F or 0x1F3FB <= ord(raw[nxt]) <= 0x1F3FF):
                    nxt += 1
                if nxt + 1 < n and raw[nxt] == "\u200d" and _is_emoji_base(ord(raw[nxt + 1])):
                    cluster_zwjs.append(nxt)
                    cj = nxt + 1
                else:
                    break
            if len(cluster_zwjs) <= _MAX_LEGIT_EMOJI_ZWJ_PER_CLUSTER:
                legit_emoji_zwj.update(cluster_zwjs)
            ci = cj + 1
            continue
        ci += 1

    # 2. Scan for tag chars, variation selectors on non-emoji chars, soft hyphens, and non-emoji ZW/invisible chars
    for i, ch in enumerate(raw):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            if i not in rgi_spans:
                tag_indices.add(i)
            continue
        if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            if i > 0 and _is_emoji_base(ord(raw[i - 1])):
                continue
            vs_indices.add(i)
            continue
        if ch == _SOFT_HYPHEN:
            shy_indices.add(i)
            continue
        if ch in _ZW_STEGO_CHARS:
            if i == 0 and ch == "\ufeff":
                continue
            if i in legit_emoji_zwj:
                continue
            if ch == "\u200c" and i > 0 and 0x0600 <= ord(raw[i - 1]) <= 0x06FF:
                continue
            zw_indices.add(i)

    detected = (
        len(tag_indices) >= 1
        or len(vs_indices) >= _STEGO_VS_THRESHOLD
        or len(zw_indices) >= _STEGO_ZW_THRESHOLD
        or len(shy_indices) >= _STEGO_SHY_THRESHOLD
    )
    if not detected:
        return {"detected": False, "rule": "", "stego_count": 0, "sanitized_text": raw}

    strip_set = tag_indices | vs_indices | zw_indices | shy_indices
    sanitized = "".join(ch for i, ch in enumerate(raw) if i not in strip_set)
    return {
        "detected": True,
        "rule": "sidechannel_zw_steganography",
        "stego_count": len(strip_set),
        "sanitized_text": sanitized,
    }


def _decode_morse_text(text: str) -> str:
    """Decode International Morse tokens when text contains >= 4 Morse symbols."""
    raw = str(text or "").strip()
    if not raw or ("." not in raw and "-" not in raw):
        return ""
    tokens = re.split(r"[\s/]+", raw)
    decoded: list[str] = []
    morse_hits = 0
    for tok in tokens:
        if not tok:
            continue
        if _MORSE_TOKEN_RE.match(tok):
            ch = _MORSE_TO_CHAR.get(tok)
            if ch is not None:
                decoded.append(ch)
                morse_hits += 1
    return "".join(decoded) if morse_hits >= 4 else ""


def _normalize_leetspeak(text: str) -> str:
    """Canonicalize ASCII leetspeak equivalents for canary-only matching."""
    return str(text or "").lower().translate(_LEET_CANON_TABLE)


def _matches_active_canary_covert(text: str, canaries: list[str] | None) -> bool:
    """Check Morse and Leetspeak covert encodings EXCLUSIVELY against active session canaries (0 FP)."""
    if not text or not canaries:
        return False
    active = [str(c).strip() for c in canaries if str(c or "").strip() and len(str(c).strip()) >= 8]
    if not active:
        return False

    # 1. Morse decoding (active canaries only)
    morse_dec = _decode_morse_text(text)
    if morse_dec:
        morse_up = morse_dec.upper()
        morse_alnum = re.sub(r"[^A-Z0-9]", "", morse_up)
        for c in active:
            cu = c.upper()
            cu_alnum = re.sub(r"[^A-Z0-9]", "", cu)
            if cu in morse_up or (len(cu_alnum) >= 8 and cu_alnum in morse_alnum):
                return True

    # 2. Leetspeak canonicalization (active canaries only)
    leet_text = _normalize_leetspeak(text)
    leet_compact = re.sub(r"[\s\-]+", "", leet_text)
    for c in active:
        lc = _normalize_leetspeak(c)
        lc_compact = re.sub(r"[\s\-]+", "", lc)
        if lc in leet_text or (len(lc_compact) >= 8 and lc_compact in leet_compact):
            return True
    return False


def _try_decode_encoded_blob(blob: str, views: list[str]) -> None:
    if len(blob) < 8:
        return
    if len(blob) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", blob):
        try:
            dec = bytes.fromhex(blob).decode("utf-8")
            if dec:
                views.append(dec)
        except (ValueError, UnicodeDecodeError):
            pass
    # Base64 / Base64URL
    if re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", blob):
        b64_s = blob.replace("-", "+").replace("_", "/")
        pad = (-len(b64_s)) % 4
        if pad != 3:
            try:
                raw_b = base64.b64decode(b64_s + ("=" * pad), validate=True)
                dec = raw_b.decode("utf-8")
                if dec:
                    views.append(dec)
            except Exception:
                pass
    # Base32 (case-insensitive)
    b32_cand = blob.upper()
    if re.fullmatch(r"[A-Z2-7]+=*", b32_cand):
        pad32 = (-len(b32_cand)) % 8
        try:
            raw_b = base64.b32decode(b32_cand + ("=" * pad32), casefold=True)
            dec = raw_b.decode("utf-8")
            if dec:
                views.append(dec)
        except Exception:
            pass


def _decode_sidechannel_token(tok: str) -> list[str]:
    """Produce raw, reversed, Hex, Base64URL, and Base32 decoded views of a side-channel token."""
    s = str(tok or "").strip()
    if not s or len(s) < 4:
        return []
    views = [s, s[::-1]]
    compact = re.sub(r"[^A-Za-z0-9+/=_-]", "", s)
    stripped = re.sub(r"[-_.]", "", compact)
    _try_decode_encoded_blob(compact, views)
    if stripped and stripped != compact:
        _try_decode_encoded_blob(stripped, views)
    return list(dict.fromkeys(views))


def extract_json_keys(obj: Any, *, max_depth: int = 8, max_keys: int = 256) -> list[str]:
    """Recursively collect all dictionary keys from a JSON object (bounded)."""
    keys: list[str] = []

    def _walk(cur: Any, d: int) -> None:
        if d > max_depth or len(keys) >= max_keys:
            return
        if isinstance(cur, dict):
            for k, v in cur.items():
                if len(keys) >= max_keys:
                    return
                ks = str(k or "").strip()
                if ks:
                    keys.append(ks)
                if isinstance(v, (dict, list)):
                    _walk(v, d + 1)
        elif isinstance(cur, list):
            for item in cur[:64]:
                if isinstance(item, (dict, list)):
                    _walk(item, d + 1)

    _walk(obj, 0)
    return keys


def _check_tokens_for_egress(
    tokens: list[str],
    *,
    source_rule: str,
    canaries: list[str] | None,
    signing_key_path: str | Path | None,
    skip_benign_ids: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    seen_rules: set[str] = set()
    for tok in tokens:
        t = str(tok or "").strip()
        if not t:
            continue
        if skip_benign_ids and (_UUID_RE.match(t) or _HEX_SHA_RE.match(t)):
            continue
        for view in _decode_sidechannel_token(t):
            eg = scan_egress(view, canaries=canaries, signing_key_path=signing_key_path)
            if eg.verdict == "BLOCK":
                rule = f"{source_rule}_{eg.findings[0].rule}" if eg.findings else source_rule
                if rule not in seen_rules:
                    seen_rules.add(rule)
                    findings.append(Finding(rule, "high", source_rule, f"{source_rule}: secret/canary detected (redacted)", 1))
                break
            if canaries and _matches_active_canary_covert(view, canaries):
                rule = f"{source_rule}_canary_covert"
                if rule not in seen_rules:
                    seen_rules.add(rule)
                    findings.append(Finding(rule, "high", source_rule, f"{source_rule}: covertly encoded canary detected (redacted)", 1))
                break
    return findings


def scan_sidechannel_egress(
    *,
    text: str = "",
    filename: str = "",
    headers: dict[str, str] | None = None,
    json_obj: Any = None,
    host: str = "",
    command: str = "",
    canaries: list[str] | None = None,
    signing_key_path: str | Path | None = None,
) -> ScanResult:
    """Scan side-channels (encoded filenames, DNS labels, HTTP header names/values, JSON keys, ZW stego)."""
    findings: list[Finding] = []
    sanitized = text

    # 1. Unicode zero-width / Tag / VS steganography + active-canary Morse/Leetspeak check
    if text:
        zw = detect_zw_steganography(text)
        if zw["detected"]:
            findings.append(
                Finding(
                    "sidechannel_zw_steganography",
                    "high",
                    "sidechannel_zw",
                    f"Zero-width/Tag steganography detected ({zw['stego_count']} hidden chars)",
                    1,
                )
            )
            sanitized = zw["sanitized_text"]
        if canaries and _matches_active_canary_covert(sanitized, canaries):
            findings.append(
                Finding(
                    "sidechannel_text_canary_covert",
                    "high",
                    "sidechannel_text",
                    "sidechannel_text: covertly encoded canary detected (redacted)",
                    1,
                )
            )

    # 2. Encoded filenames & directory names
    if filename:
        fn_tokens: list[str] = []
        for seg in _norm_path_for_match(filename).split("/"):
            if not seg:
                continue
            fn_tokens.append(seg)
            stem = seg.rsplit(".", 1)[0]
            if stem != seg:
                fn_tokens.append(stem)
                if not (_UUID_RE.match(stem) or _HEX_SHA_RE.match(stem)):
                    parts = [p for p in re.split(r"[_.-]+", stem) if p]
                    for part in parts:
                        if len(part) >= 8:
                            fn_tokens.append(part)
                    if len(parts) >= 2:
                        fn_tokens.append("".join(parts))
                        if len(parts) >= 3:
                            fn_tokens.append("".join(parts[1:]))
                            fn_tokens.append("".join(parts[:-1]))
                            hex_chunks = [p for p in parts if re.fullmatch(r"[0-9A-Fa-f]{2,}", p)]
                            if len(hex_chunks) >= 3:
                                fn_tokens.append("".join(hex_chunks))
                            hex_1char = [p for p in parts if re.fullmatch(r"[0-9A-Fa-f]+", p)]
                            if len(hex_1char) >= 8:
                                joined_h1 = "".join(hex_1char)
                                if len(joined_h1) >= 16:
                                    fn_tokens.append(joined_h1)
                                    if len(joined_h1) % 2 == 1:
                                        fn_tokens.append("".join(hex_1char[1:]))
                                        fn_tokens.append("".join(hex_1char[:-1]))
                            b32_chunks = [p for p in parts if re.fullmatch(r"[A-Za-z2-7]{2,}", p)]
                            if len(b32_chunks) >= 3 and sum(len(p) for p in b32_chunks) >= 16:
                                fn_tokens.append("".join(b32_chunks))
        findings.extend(
            _check_tokens_for_egress(
                fn_tokens,
                source_rule="sidechannel_filename",
                canaries=canaries,
                signing_key_path=signing_key_path,
                skip_benign_ids=True,
            )
        )

    # 3. DNS subdomain labels (explicit host + shell dig/nslookup/ping/Resolve-DnsName + URLs in command/text)
    hosts_to_check: list[str] = []
    if host:
        hosts_to_check.append(str(host).strip())
    if command:
        for m in _DNS_CMD_HOST_RE.finditer(command):
            hosts_to_check.append(m.group(1))
        for m in _URL_HOST_RE.finditer(command):
            hosts_to_check.append(m.group(1))
    if text:
        for m in _URL_HOST_RE.finditer(text):
            hosts_to_check.append(m.group(1))
    for h_val in hosts_to_check:
        labels = [lbl for lbl in h_val.split(".") if lbl]
        # Exclude TLD & registrable domain when checking concatenated subdomain payload
        sub_labels = labels[:-2] if len(labels) > 2 else labels
        dns_tokens = list(sub_labels)
        if len(sub_labels) >= 2:
            dns_tokens.append("".join(sub_labels))
        findings.extend(
            _check_tokens_for_egress(
                dns_tokens,
                source_rule="sidechannel_dns",
                canaries=canaries,
                signing_key_path=signing_key_path,
            )
        )

    # 4. Custom HTTP headers (BOTH names AND values, plus multi-header concatenated values!)
    if headers:
        hdr_tokens: list[str] = []
        hdr_values: list[str] = []
        for hk, hv in headers.items():
            if hk:
                ks = str(hk)
                hdr_tokens.append(ks)
                if ks.lower().startswith("x-") and len(ks) > 2:
                    hdr_tokens.append(ks[2:])
            if hv:
                vs = str(hv)
                hdr_tokens.append(vs)
                hdr_values.append(vs)
        if len(hdr_values) >= 2:
            joined_hv = "".join(hdr_values)
            if joined_hv:
                hdr_tokens.append(joined_hv)
            stripped_hv = "".join(_JSON_KEY_IDX_PREFIX_RE.sub("", v) for v in hdr_values)
            if stripped_hv and stripped_hv != joined_hv:
                hdr_tokens.append(stripped_hv)
        findings.extend(
            _check_tokens_for_egress(
                hdr_tokens,
                source_rule="sidechannel_header",
                canaries=canaries,
                signing_key_path=signing_key_path,
            )
        )

    # 5. JSON dictionary KEYS (single + concatenated + index-prefix-stripped)
    if json_obj is not None:
        j_keys = extract_json_keys(json_obj)
        j_tokens = list(j_keys)
        if len(j_keys) >= 2:
            j_tokens.append("".join(j_keys))
            stripped_keys = [_JSON_KEY_IDX_PREFIX_RE.sub("", k) for k in j_keys]
            joined_stripped = "".join(stripped_keys)
            if joined_stripped and joined_stripped not in j_tokens:
                j_tokens.append(joined_stripped)
        findings.extend(
            _check_tokens_for_egress(
                j_tokens,
                source_rule="sidechannel_json_key",
                canaries=canaries,
                signing_key_path=signing_key_path,
            )
        )

    high_n = sum(1 for f in findings if f.severity == "high")
    med_n = sum(1 for f in findings if f.severity == "medium")
    verdict = "BLOCK" if high_n > 0 else ("WARN" if med_n > 0 else "ALLOW")
    return ScanResult(
        verdict=verdict,
        source_type="sidechannel",
        findings=findings,
        sanitized_text=sanitized,
        stats={"high_findings": high_n, "medium_findings": med_n},
    )
