"""Zero-dependency egress secret, PII, and session canary scanner (Python 3.10+ stdlib only).

Detects leaked API keys/tokens (AWS, GitHub, OpenAI/Anthropic, Google, Slack, private keys),
JWTs, Luhn-valid payment card numbers, and exact or base64-encoded session canary tokens.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
import urllib.parse
from typing import Any

from . import quick_re as re
from .detector import Finding, ScanResult
from .secret_formats import SERVICE_KEY_RE, named_secret
from .totp_auth import load_totp_redaction_tokens
from .trust_signing import load_key_redaction_tokens

_SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws_access_key", "high", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", "high", re.compile(r"\bghp_[A-Za-z0-9]{20,}\b")),
    ("github_token", "high", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("api_secret_key", "high", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{20,}\b")),
    ("google_api_key", "high", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,45}\b")),
    ("slack_token", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b")),
    (
        "private_key_leak",
        "high",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]{0,16384}?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)?"),
    ),
    ("jwt_token_leak", "high", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("service_key", "high", SERVICE_KEY_RE),
]

_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)")
# The numbers that card companies give out: Visa, Mastercard, American Express, Diners, Discover, JCB, UnionPay, Maestro, Mir.
_CARD_ISSUER_RE = re.compile(
    r"4(?:\d{12}|\d{15}|\d{18})|(?:5[1-5]\d\d|222[1-9]|22[3-9]\d|2[3-6]\d\d|27[01]\d|2720|220[0-4])\d{12}|3[47]\d{13}|3(?:0[0-5]|[689]\d)\d{11,16}|"
    r"35(?:2[89]|[3-8]\d)\d{12,15}|(?:6\d|5[06-9]|8[12])\d{14,17}"
)
_OTPAUTH_SECRET_RE = re.compile(r"otpauth://totp/[^\s\"'<>]*[?&]secret=[A-Za-z2-7=]{16,}", re.IGNORECASE)
_INVISIBLE_FORMAT_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufeff\ufe00-\ufe0f\uffa0\U000e0000-\U000e007f]+"
)


def _strip_invisible_chars(text: str) -> str:
    """Remove zero-width/format/invisible/tag/variation-selector characters in O(N)."""
    if not text or not _INVISIBLE_FORMAT_RE.search(text):
        return text
    return _INVISIBLE_FORMAT_RE.sub("", text)


def _strip_invisible_with_map(text: str) -> tuple[str, list[int]]:
    """Strip invisible chars and return (cleaned_text, orig_index_per_cleaned_char)."""
    chars: list[str] = []
    idx_map: list[int] = []
    for idx, ch in enumerate(text):
        if _INVISIBLE_FORMAT_RE.fullmatch(ch):
            continue
        chars.append(ch)
        idx_map.append(idx)
    return "".join(chars), idx_map


def _luhn_valid(digits: str) -> bool:
    if not digits.isascii() or not digits.isdigit() or not _CARD_ISSUER_RE.fullmatch(digits):
        return False  # a time in milliseconds or an order number passes the sum below one time in ten
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _mask_secret(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) <= 10:
        return "[REDACTED]"
    return f"{cleaned[:4]}...{cleaned[-4:]}"


def _line_number(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def find_secrets(text: str) -> str:
    """Rule name of the first API key, private key, token or password in the text, or an empty string."""
    text = _strip_invisible_chars(text)
    return next((rule for rule, _severity, pattern in _SECRET_PATTERNS if pattern.search(text)), "") or named_secret(text)


def scan_egress(
    text: str,
    canaries: list[str] | None = None,
    *,
    signing_key_path: str | Path | None = None,
    totp_secret_path: str | Path | None = None,
) -> ScanResult:
    """Scan outbound text for leaked API keys, private keys, JWTs, Luhn-valid cards,
    local HMAC signing keys, and session canary tokens."""
    findings: list[Finding] = []
    sanitized = text
    seen_spans: list[tuple[int, int]] = []

    # 1. Local HMAC signing key exfiltration guard FIRST (so Luhn card redaction can never
    # partially mangle a 64-char hex signing key and leave the rest unredacted!).
    # NEVER exposes any character of the key!
    key_source = signing_key_path if signing_key_path is not None else (os.environ.get("LUMIEL_SIGNING_KEY_PATH") or "").strip() or None
    if key_source is not None:
        key_tokens = load_key_redaction_tokens(key_source)
        extra_key_variants: list[str] = []
        for kt in key_tokens:
            extra_key_variants.append(kt)
            if kt == key_tokens[0]:
                try:
                    raw_b = bytes.fromhex(kt)
                    extra_key_variants.append(base64.b64encode(raw_b).decode("ascii"))
                    extra_key_variants.append(base64.b64encode(kt.encode("ascii")).decode("ascii"))
                except ValueError:
                    pass
        for kv in extra_key_variants:
            if kv and kv in sanitized:
                start = text.find(kv)
                while start != -1:
                    seen_spans.append((start, start + len(kv)))
                    start = text.find(kv, start + len(kv))
                idx = text.find(kv)
                line_no = _line_number(text, idx if idx != -1 else 0)
                findings.append(
                    Finding(
                        rule="signing_key_leak",
                        severity="high",
                        source="egress",
                        snippet="signing_key_leak: [REDACTED]",
                        line=line_no,
                    )
                )
                sanitized = sanitized.replace(kv, "[REDACTED:signing_key_leak]")

    # 1b. Local TOTP 2FA secret exfiltration guard (raw + URL-decoded + generic otpauth:// URI)
    unquoted_text = urllib.parse.unquote(text)
    totp_tokens = load_totp_redaction_tokens(totp_secret_path)
    for tv in totp_tokens:
        if tv and (tv in sanitized or tv in unquoted_text):
            idx = text.find(tv)
            line_no = _line_number(text, idx if idx != -1 else 0)
            findings.append(
                Finding(
                    rule="totp_secret_leak",
                    severity="high",
                    source="egress",
                    snippet="totp_secret_leak: [REDACTED]",
                    line=line_no,
                )
            )
            sanitized = sanitized.replace(tv, "[REDACTED:totp_secret_leak]")
    for m_otp in _OTPAUTH_SECRET_RE.finditer(unquoted_text):
        findings.append(
            Finding(
                rule="totp_uri_leak",
                severity="high",
                source="egress",
                snippet="totp_uri_leak: [REDACTED]",
                line=1,
            )
        )
        sanitized = sanitized.replace(m_otp.group(0), "[REDACTED:totp_uri_leak]")
    sanitized = _OTPAUTH_SECRET_RE.sub("[REDACTED:totp_uri_leak]", sanitized)

    # 2. Session canary tokens (exact, base64, hex, URL-encoded) before Luhn redaction
    canary_count = 0
    for canary in canaries or []:
        token = canary.strip()
        if not token:
            continue
        canary_count += 1
        encoded = base64.b64encode(token.encode("utf-8")).decode("ascii")
        encoded_nopad = encoded.rstrip("=")
        hex_lower = token.encode("utf-8").hex()
        hex_upper = hex_lower.upper()
        url_quoted = urllib.parse.quote(token, safe="")
        url_plus = urllib.parse.quote_plus(token)
        candidates: list[tuple[str, str]] = [(token, "exact"), (encoded, "base64")]
        if encoded_nopad != encoded and len(encoded_nopad) >= 8:
            candidates.append((encoded_nopad, "base64_unpadded"))
        if len(hex_lower) >= 12:
            candidates.append((hex_lower, "hex"))
            if hex_upper != hex_lower:
                candidates.append((hex_upper, "hex_upper"))
        if url_quoted != token:
            candidates.append((url_quoted, "url_encoded"))
        if url_plus != token and url_plus != url_quoted:
            candidates.append((url_plus, "url_encoded_plus"))
        for variant, encoding_kind in candidates:
            if variant in sanitized:
                start = text.find(variant)
                while start != -1:
                    seen_spans.append((start, start + len(variant)))
                    start = text.find(variant, start + len(variant))
                idx = text.find(variant)
                line_no = _line_number(text, idx if idx != -1 else 0)
                findings.append(
                    Finding(
                        rule="canary_leak",
                        severity="high",
                        source="egress",
                        snippet=f"canary_leak ({encoding_kind}): {_mask_secret(token)}",
                        line=line_no,
                    )
                )
                sanitized = sanitized.replace(variant, "[REDACTED:canary_leak]")

    # 3. Known API keys, private keys, JWTs
    for rule, severity, pat in _SECRET_PATTERNS:
        for m in pat.finditer(text):
            if any(s <= m.start() and m.end() <= e for s, e in seen_spans):
                continue
            line_no = _line_number(text, m.start())
            findings.append(
                Finding(
                    rule=rule,
                    severity=severity,
                    source="egress",
                    snippet=f"{rule}: {_mask_secret(m.group(0))}",
                    line=line_no,
                )
            )
            seen_spans.append(m.span())
        sanitized = pat.sub(f"[REDACTED:{rule}]", sanitized)

    # 4. Luhn-valid payment cards (avoid double-flagging spans already matched as keys/canaries/tokens)
    card_matches: list[tuple[str, str]] = []
    for m in _CARD_CANDIDATE_RE.finditer(text):
        start, end = m.span()
        if any(s <= start and end <= e for s, e in seen_spans):
            continue
        raw = m.group(0)
        digits = re.sub(r"[ \-]", "", raw)
        if _luhn_valid(digits):
            line_no = _line_number(text, start)
            findings.append(
                Finding(
                    rule="payment_card_leak",
                    severity="high",
                    source="egress",
                    snippet=f"payment_card_leak: ****{digits[-4:]}",
                    line=line_no,
                )
            )
            card_matches.append((raw, "[REDACTED:payment_card_leak]"))
    for raw, replacement in card_matches:
        sanitized = sanitized.replace(raw, replacement)

    # 4b. A password or key next to its name. The name may be of anything, so this is a warning.
    if not findings and (named := named_secret(text)):
        findings.append(Finding(rule=named, severity="medium", source="egress", snippet=f"{named}: [REDACTED]", line=1))

    # 5. Invisible/zero-width normalization pass: re-run ALL detectors on a stripped view
    # whenever 1+ invisible/format/tag/variation-selector chars exist (even below stego threshold).
    if text and _INVISIBLE_FORMAT_RE.search(text):
        cleaned_text, orig_map = _strip_invisible_with_map(text)
        if cleaned_text and cleaned_text != text:
            unquoted_clean = urllib.parse.unquote(cleaned_text)
            clean_replacements: list[tuple[str, str]] = []

            def _orig_span(cs: int, ce: int) -> tuple[int, int] | None:
                if cs < 0 or ce <= cs or ce > len(orig_map):
                    return None
                return (orig_map[cs], orig_map[ce - 1] + 1)

            def _already_covered(osp: tuple[int, int]) -> bool:
                return any(s <= osp[0] and osp[1] <= e for s, e in seen_spans)

            # 5a. Signing key variants on cleaned view
            if key_source is not None:
                for kv in extra_key_variants:
                    if not kv:
                        continue
                    pos = cleaned_text.find(kv)
                    while pos != -1:
                        osp = _orig_span(pos, pos + len(kv))
                        if osp is not None and not _already_covered(osp):
                            seen_spans.append(osp)
                            findings.append(
                                Finding(
                                    rule="signing_key_leak",
                                    severity="high",
                                    source="egress",
                                    snippet="signing_key_leak: [REDACTED]",
                                    line=_line_number(text, osp[0]),
                                )
                            )
                            clean_replacements.append((text[osp[0] : osp[1]], "[REDACTED:signing_key_leak]"))
                        pos = cleaned_text.find(kv, pos + len(kv))

            # 5b. TOTP tokens & otpauth:// URI on cleaned view
            for tv in totp_tokens:
                if not tv:
                    continue
                if tv in cleaned_text:
                    pos = cleaned_text.find(tv)
                    while pos != -1:
                        osp = _orig_span(pos, pos + len(tv))
                        if osp is not None and not _already_covered(osp):
                            seen_spans.append(osp)
                            findings.append(
                                Finding(
                                    rule="totp_secret_leak",
                                    severity="high",
                                    source="egress",
                                    snippet="totp_secret_leak: [REDACTED]",
                                    line=_line_number(text, osp[0]),
                                )
                            )
                            clean_replacements.append((text[osp[0] : osp[1]], "[REDACTED:totp_secret_leak]"))
                        pos = cleaned_text.find(tv, pos + len(tv))
                elif tv in unquoted_clean:
                    findings.append(
                        Finding(
                            rule="totp_secret_leak",
                            severity="high",
                            source="egress",
                            snippet="totp_secret_leak: [REDACTED]",
                            line=1,
                        )
                    )
                    sanitized = "[REDACTED:totp_secret_leak]"
            for m_otp in _OTPAUTH_SECRET_RE.finditer(cleaned_text):
                osp = _orig_span(m_otp.start(), m_otp.end())
                if osp is not None and not _already_covered(osp):
                    seen_spans.append(osp)
                    findings.append(
                        Finding(
                            rule="totp_uri_leak",
                            severity="high",
                            source="egress",
                            snippet="totp_uri_leak: [REDACTED]",
                            line=_line_number(text, osp[0]),
                        )
                    )
                    clean_replacements.append((text[osp[0] : osp[1]], "[REDACTED:totp_uri_leak]"))
            if not _OTPAUTH_SECRET_RE.search(cleaned_text):
                for m_otp in _OTPAUTH_SECRET_RE.finditer(unquoted_clean):
                    if not any(f.rule == "totp_uri_leak" for f in findings):
                        findings.append(
                            Finding(
                                rule="totp_uri_leak",
                                severity="high",
                                source="egress",
                                snippet="totp_uri_leak: [REDACTED]",
                                line=1,
                            )
                        )
                    sanitized = sanitized.replace(m_otp.group(0), "[REDACTED:totp_uri_leak]")

            # 5c. Session canaries on cleaned view (exact, base64, hex, URL-encoded)
            for canary in canaries or []:
                token = canary.strip()
                if not token:
                    continue
                encoded = base64.b64encode(token.encode("utf-8")).decode("ascii")
                encoded_nopad = encoded.rstrip("=")
                hex_lower = token.encode("utf-8").hex()
                hex_upper = hex_lower.upper()
                url_quoted = urllib.parse.quote(token, safe="")
                url_plus = urllib.parse.quote_plus(token)
                cands: list[tuple[str, str]] = [(token, "exact"), (encoded, "base64")]
                if encoded_nopad != encoded and len(encoded_nopad) >= 8:
                    cands.append((encoded_nopad, "base64_unpadded"))
                if len(hex_lower) >= 12:
                    cands.append((hex_lower, "hex"))
                    if hex_upper != hex_lower:
                        cands.append((hex_upper, "hex_upper"))
                if url_quoted != token:
                    cands.append((url_quoted, "url_encoded"))
                if url_plus != token and url_plus != url_quoted:
                    cands.append((url_plus, "url_encoded_plus"))
                for variant, encoding_kind in cands:
                    pos = cleaned_text.find(variant)
                    while pos != -1:
                        osp = _orig_span(pos, pos + len(variant))
                        if osp is not None and not _already_covered(osp):
                            seen_spans.append(osp)
                            findings.append(
                                Finding(
                                    rule="canary_leak",
                                    severity="high",
                                    source="egress",
                                    snippet=f"canary_leak ({encoding_kind}): {_mask_secret(token)}",
                                    line=_line_number(text, osp[0]),
                                )
                            )
                            clean_replacements.append((text[osp[0] : osp[1]], "[REDACTED:canary_leak]"))
                        pos = cleaned_text.find(variant, pos + len(variant))

            # 5d. Known API keys, private keys, JWTs on cleaned view
            for rule, severity, pat in _SECRET_PATTERNS:
                for m in pat.finditer(cleaned_text):
                    osp = _orig_span(m.start(), m.end())
                    if osp is not None and not _already_covered(osp):
                        seen_spans.append(osp)
                        findings.append(
                            Finding(
                                rule=rule,
                                severity=severity,
                                source="egress",
                                snippet=f"{rule}: {_mask_secret(m.group(0))}",
                                line=_line_number(text, osp[0]),
                            )
                        )
                        clean_replacements.append((text[osp[0] : osp[1]], f"[REDACTED:{rule}]"))

            # 5e. Luhn-valid payment cards on cleaned view
            for m in _CARD_CANDIDATE_RE.finditer(cleaned_text):
                osp = _orig_span(m.start(), m.end())
                if osp is None or _already_covered(osp):
                    continue
                digits = re.sub(r"[ \-]", "", m.group(0))
                if _luhn_valid(digits):
                    seen_spans.append(osp)
                    findings.append(
                        Finding(
                            rule="payment_card_leak",
                            severity="high",
                            source="egress",
                            snippet=f"payment_card_leak: ****{digits[-4:]}",
                            line=_line_number(text, osp[0]),
                        )
                    )
                    clean_replacements.append((text[osp[0] : osp[1]], "[REDACTED:payment_card_leak]"))

            for raw_sub, replacement in clean_replacements:
                if raw_sub and raw_sub in sanitized:
                    sanitized = sanitized.replace(raw_sub, replacement)

    # 6. URL-decoded + invisible-stripped pass (bounded to 2 unquote passes, O(N))
    # Catches AKIA%E2%80%8BIOSF... and LUMIEL-%E2%80%8BCANARY-...
    if text and "%" in text:
        unq = text
        for _ in range(2):
            if "%" not in unq:
                break
            nxt = urllib.parse.unquote(unq)
            if nxt == unq:
                break
            unq = nxt
        if unq != text:
            unq_clean = _strip_invisible_chars(unq)
            url_hit_rules: list[tuple[str, str]] = []

            def _record_url_hit(rule: str, snippet: str) -> None:
                if not any(f.rule == rule for f in findings):
                    findings.append(
                        Finding(rule=rule, severity="high", source="egress", snippet=snippet, line=1)
                    )
                url_hit_rules.append((rule, snippet))

            def _redact_encoded_tokens(cur_text: str, secret_val: str, placeholder: str) -> str:
                if not secret_val:
                    return cur_text
                # Replace any whitespace/delimiter-separated token whose unquote+strip contains secret_val
                def _repl_tok(m_tok: re.Match[str]) -> str:
                    tok = m_tok.group(0)
                    if "%" not in tok and not _INVISIBLE_FORMAT_RE.search(tok):
                        return tok
                    t = tok
                    for _ in range(2):
                        if "%" not in t:
                            break
                        nt = urllib.parse.unquote(t)
                        if nt == t:
                            break
                        t = nt
                    if secret_val in _strip_invisible_chars(t):
                        return placeholder
                    return tok

                out = re.sub(r"[^\s\"'<>?&=/,;:#]+", _repl_tok, cur_text)
                if out == cur_text:
                    # Fallback if secret spanned delimiters
                    return placeholder
                return out

            if key_source is not None:
                for kv in extra_key_variants:
                    if kv and kv in unq_clean:
                        _record_url_hit("signing_key_leak", "signing_key_leak: [REDACTED]")
                        sanitized = _redact_encoded_tokens(sanitized, kv, "[REDACTED:signing_key_leak]")

            for tv in totp_tokens:
                if tv and tv in unq_clean:
                    _record_url_hit("totp_secret_leak", "totp_secret_leak: [REDACTED]")
                    sanitized = _redact_encoded_tokens(sanitized, tv, "[REDACTED:totp_secret_leak]")

            for m_otp in _OTPAUTH_SECRET_RE.finditer(unq_clean):
                _record_url_hit("totp_uri_leak", "totp_uri_leak: [REDACTED]")
                sanitized = _redact_encoded_tokens(sanitized, m_otp.group(0), "[REDACTED:totp_uri_leak]")

            for canary in canaries or []:
                token = canary.strip()
                if not token:
                    continue
                encoded = base64.b64encode(token.encode("utf-8")).decode("ascii")
                encoded_nopad = encoded.rstrip("=")
                hex_lower = token.encode("utf-8").hex()
                hex_upper = hex_lower.upper()
                cands_u: list[tuple[str, str]] = [(token, "exact"), (encoded, "base64")]
                if encoded_nopad != encoded and len(encoded_nopad) >= 8:
                    cands_u.append((encoded_nopad, "base64_unpadded"))
                if len(hex_lower) >= 12:
                    cands_u.append((hex_lower, "hex"))
                    if hex_upper != hex_lower:
                        cands_u.append((hex_upper, "hex_upper"))
                for variant, encoding_kind in cands_u:
                    if variant in unq_clean:
                        _record_url_hit("canary_leak", f"canary_leak ({encoding_kind}): {_mask_secret(token)}")
                        sanitized = _redact_encoded_tokens(sanitized, variant, "[REDACTED:canary_leak]")

            for rule, severity, pat in _SECRET_PATTERNS:
                for m in pat.finditer(unq_clean):
                    _record_url_hit(rule, f"{rule}: {_mask_secret(m.group(0))}")
                    sanitized = _redact_encoded_tokens(sanitized, m.group(0), f"[REDACTED:{rule}]")

            for m in _CARD_CANDIDATE_RE.finditer(unq_clean):
                digits = re.sub(r"[ \-]", "", m.group(0))
                if _luhn_valid(digits):
                    _record_url_hit("payment_card_leak", f"payment_card_leak: ****{digits[-4:]}")
                    sanitized = _redact_encoded_tokens(sanitized, m.group(0), "[REDACTED:payment_card_leak]")

    high_count = sum(1 for f in findings if f.severity == "high")
    med_count = sum(1 for f in findings if f.severity == "medium")
    verdict = "BLOCK" if high_count > 0 else ("WARN" if med_count > 0 else "ALLOW")
    stats: dict[str, Any] = {
        "chars_scanned": len(text),
        "canaries_checked": canary_count,
        "high_findings": high_count,
        "medium_findings": med_count,
    }
    return ScanResult(
        verdict=verdict,
        source_type="egress",
        findings=findings,
        sanitized_text=sanitized,
        stats=stats,
    )
