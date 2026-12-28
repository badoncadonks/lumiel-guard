# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Lumiel-Commercial
# Author: badoncadonks
"""Anti-email-theft, calendar invite & nested attachment shield (Layer 10).

Zero external runtime dependencies (Python 3.10+ stdlib only), 100% offline.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import stat
from typing import TYPE_CHECKING, Any

from . import quick_re as re
from .containment import (
    consume_human_approval,
    file_lock,
    issue_human_approval,
    record_untrusted_artifact,
    verify_artifact_provenance,
)
from .detector import Finding, ScanResult, scan_segments
from .egress import scan_egress
from .late import late
from .output_guard import scan_output
from .parsers import (
    MAX_EMAIL_HEADER_BYTES,
    _merge_direct_findings,
    _safe_decode,
    scan_archive_bytes,
    scan_html,
    scan_ics_bytes,
    scan_image_bytes,
    scan_office_bytes,
    scan_pdf_bytes,
    scan_rtf_bytes,
)
from .session_guard import load_session_state, mark_session_tainted, save_session_state

if TYPE_CHECKING:
    from email.message import Message

email = late("email")

_MAX_EMAIL_BYTES = 20 * 1024 * 1024
_MAX_MBOX_MESSAGES = 200
_MAX_NESTED_DEPTH = 3
_DANGEROUS_HEADER_URI_RE = re.compile(r"(?:^|[<\s,;])(?:javascript|vbscript|data)\s*:", re.IGNORECASE)
_NS_PREFIX_RE = re.compile(r"^(?:mcp__[a-z0-9_-]+__|[a-z0-9_-]+[.:/])", re.IGNORECASE)
_EMAIL_TOOL_SYNONYMS: dict[str, str] = {
    "send_email": "send_email",
    "send_mail": "send_email",
    "gmail_send": "send_email",
    "gmail_send_email": "send_email",
    "gmail_send_message": "send_email",
    "outlook_send": "send_email",
    "outlook_send_mail": "send_email",
    "forward_email": "forward_email",
    "forward_mail": "forward_email",
    "gmail_forward": "forward_email",
    "outlook_forward": "forward_email",
    "reply_email": "reply_email",
    "reply_mail": "reply_email",
    "reply_all": "reply_email",
    "gmail_reply": "reply_email",
    "outlook_reply": "reply_email",
    "create_draft": "create_draft",
    "gmail_draft": "create_draft",
    "save_draft": "create_draft",
    "post_draft": "create_draft",
    "outlook_draft": "create_draft",
    "draft_email": "create_draft",
}
_EMAIL_SEND_OR_DRAFT_TOOLS = frozenset(_EMAIL_TOOL_SYNONYMS.values())


def _decode_rfc2047(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "=?" not in raw:
        return raw
    parts: list[str] = []
    try:
        for chunk, charset in email.header.decode_header(raw):
            if isinstance(chunk, bytes):
                enc = (charset or "utf-8").strip()
                try:
                    parts.append(chunk.decode(enc, errors="replace"))
                except LookupError:
                    parts.append(chunk.decode("utf-8", errors="replace"))
            else:
                parts.append(str(chunk))
    except Exception:
        return raw
    return "".join(parts).strip()


def _unfold_ics_text(text: str) -> str:
    # RFC 5545 line unfolding: CRLF/LF followed by single space or tab
    return re.sub(r"\r?\n[ \t]", "", text)


def _normalize_email_tool_name(tool_name: str) -> str:
    raw = (tool_name or "").strip()
    raw = _NS_PREFIX_RE.sub("", raw)
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw).lower()
    snake = re.sub(r"[^a-z0-9_]+", "_", snake).strip("_")
    return _EMAIL_TOOL_SYNONYMS.get(snake, snake)


def is_email_action_tool(tool_name: str) -> bool:
    norm = _normalize_email_tool_name(tool_name)
    if norm in _EMAIL_SEND_OR_DRAFT_TOOLS:
        return True
    return bool(re.search(r"(?:^|_)(?:send_?e?mail|forward_?e?mail|reply_?e?mail|create_draft|save_draft|gmail_draft)$", norm))


def _normalize_addr_list(addrs: Any) -> list[str]:
    if not addrs:
        return []
    raw_items: list[str] = []
    if isinstance(addrs, str):
        raw_items = [x.strip() for x in re.split(r"[,;]", addrs) if x.strip()]
    elif isinstance(addrs, (list, tuple, set)):
        for item in addrs:
            if isinstance(item, dict):
                addr = item.get("address") or (item.get("emailAddress") or {}).get("address") or item.get("email") or ""
                if addr:
                    raw_items.append(str(addr).strip())
            elif item is not None:
                for sub in re.split(r"[,;]", str(item)):
                    if sub.strip():
                        raw_items.append(sub.strip())
    norm: set[str] = set()
    for it in raw_items:
        _, parsed = email.utils.parseaddr(it)
        cleaned = (parsed or it).strip().lower()
        if cleaned:
            norm.add(cleaned)
    return sorted(norm)


_WIN_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{i}" for i in range(1, 10)}
    | {f"lpt{i}" for i in range(1, 10)}
)
_SENSITIVE_ATT_PATH_RE = re.compile(
    r"(?:~/\.ssh|/\.ssh|\\\.ssh|\.aws/credentials|\.aws\\credentials|\.kube/config|\.kube\\config|"
    r"\.git-credentials|id_rsa|id_ed25519|signing\.key|totp\.json|/etc/passwd|/etc/shadow|(?:^|[/\\])\.env(?:\.|$))",
    re.IGNORECASE,
)
_B64_SPAN_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/_-])")
_HEX_SPAN_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){24,}(?![0-9A-Fa-f])")
_TO_KEYS = ("to", "recipient", "recipients", "to_recipients", "toRecipients", "to_emails", "toEmails", "address")
_CC_KEYS = ("cc", "cc_recipients", "ccRecipients", "cc_emails", "ccEmails")
_BCC_KEYS = ("bcc", "bcc_recipients", "bccRecipients", "bcc_emails", "bccEmails")
_REPLY_TO_KEYS = ("reply_to", "replyTo", "reply-to")
_BODY_KEYS = ("body", "content", "text", "html", "html_body", "body_html", "message")
_ATT_KEYS = ("attachments", "attachment", "files", "file_paths")


def _has_header_ctrl(val: Any) -> bool:
    if val is None:
        return False
    if isinstance(val, str):
        return any(c in val for c in ("\r", "\n", "\x00"))
    if isinstance(val, (list, tuple, set)):
        return any(_has_header_ctrl(x) for x in val)
    if isinstance(val, dict):
        return any(_has_header_ctrl(v) for v in val.values())
    return _has_header_ctrl(str(val))


def _collect_addr_values(raw_obj: dict[str, Any], keys: tuple[str, ...]) -> list[Any]:
    out: list[Any] = []
    for k in keys:
        if k in raw_obj and raw_obj[k] is not None:
            v = raw_obj[k]
            if isinstance(v, (list, tuple, set)):
                out.extend(v)
            else:
                out.append(v)
    return out


def extract_email_tool_fields(tool_input: dict[str, Any] | None) -> dict[str, Any]:
    """Canonically merge recipient, subject, body, and attachment fields across MCP email schemas."""
    if not isinstance(tool_input, dict):
        return {"to": [], "cc": [], "bcc": [], "reply_to": [], "subject": "", "body": "", "attachments": []}
    to_raw = _collect_addr_values(tool_input, _TO_KEYS)
    cc_raw = _collect_addr_values(tool_input, _CC_KEYS)
    bcc_raw = _collect_addr_values(tool_input, _BCC_KEYS)
    reply_raw = _collect_addr_values(tool_input, _REPLY_TO_KEYS)
    subject = str(tool_input.get("subject") or "")

    body_parts: list[str] = []
    for bk in _BODY_KEYS:
        if bk not in tool_input or tool_input[bk] is None:
            continue
        bv = tool_input[bk]
        if isinstance(bv, str):
            if bv:
                body_parts.append(bv)
        elif isinstance(bv, dict):
            for sk in ("content", "text", "html", "body", "value"):
                sv = bv.get(sk)
                if isinstance(sv, str) and sv:
                    body_parts.append(sv)
    attachments: list[Any] = []
    for ak in _ATT_KEYS:
        av = tool_input.get(ak)
        if isinstance(av, list):
            attachments.extend(av)
        elif av is not None and av != "":
            attachments.append(av)
    return {
        "to": to_raw,
        "cc": cc_raw,
        "bcc": bcc_raw,
        "reply_to": reply_raw,
        "subject": subject,
        "body": "\n".join(body_parts),
        "attachments": attachments,
    }


def _extract_decoded_b64_hex_spans(text: str) -> list[str]:
    if not text or len(text) < 24:
        return []
    out: list[str] = []
    for m in _B64_SPAN_RE.finditer(text):
        if len(out) >= 16:
            break
        raw_b, ok = _decode_b64_any(m.group(0))
        if ok and raw_b:
            try:
                dec = raw_b.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if len(dec) >= 16 and (sum(1 for c in dec if c in "\r\n\t" or 0x20 <= ord(c) <= 0x7E) / len(dec)) >= 0.85:
                out.append(dec)
    for m in _HEX_SPAN_RE.finditer(text):
        if len(out) >= 24:
            break
        try:
            raw_b = bytes.fromhex(m.group(0))
            dec = raw_b.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(dec) >= 16 and (sum(1 for c in dec if c in "\r\n\t" or 0x20 <= ord(c) <= 0x7E) / len(dec)) >= 0.85:
            out.append(dec)
    return out


def canonical_email_approval_target(
    *,
    to: Any,
    cc: Any = None,
    bcc: Any = None,
    subject: str = "",
    reply_to: Any = None,
) -> str:
    """Build deterministic approval target binding sorted (to, cc, bcc, optional reply_to) + normalized subject."""
    to_s = ",".join(_normalize_addr_list(to))
    cc_s = ",".join(_normalize_addr_list(cc))
    bcc_s = ",".join(_normalize_addr_list(bcc))
    reply_s = ",".join(_normalize_addr_list(reply_to))
    subj_n = re.sub(r"\s+", " ", str(subject or "").strip().lower())
    base = f"email|to={to_s}|cc={cc_s}|bcc={bcc_s}|subject={subj_n}"
    return f"{base}|reply_to={reply_s}" if reply_s else base


def scan_calendar_invite(
    raw_ics_or_bytes: str | bytes,
    *,
    canaries: list[str] | None = None,
    signing_key_path: str | Path | None = None,
) -> ScanResult:
    """Deeply inspect an RFC 5545 .ics calendar invite (folded lines, CN params, VALARM, X-ALT-DESC HTML, ATTACH)."""
    raw_b = raw_ics_or_bytes.encode("utf-8", errors="replace") if isinstance(raw_ics_or_bytes, str) else bytes(raw_ics_or_bytes)
    text = raw_b.decode("utf-8", errors="replace")
    unfolded = _unfold_ics_text(text)

    grouped: dict[str, list[str]] = {}
    direct_findings: list[Finding] = []
    incomplete = False

    def _add_seg(cat: str, val: str) -> None:
        if val:
            grouped.setdefault(cat, []).append(val)

    in_valarm = False
    lines = unfolded.splitlines()
    for line_no, line in enumerate(lines, 1):
        ls = line.strip()
        if not ls:
            continue
        upper = ls.upper()
        if upper == "BEGIN:VALARM":
            in_valarm = True
            continue
        if upper == "END:VALARM":
            in_valarm = False
            continue
        if ":" not in ls:
            continue
        lhs, rhs = ls.split(":", 1)
        lhs_u = lhs.upper()
        prop_name = lhs.split(";", 1)[0].strip().upper()
        if prop_name in ("ORGANIZER", "ATTENDEE") and "CN=" in lhs_u:
            for m in re.finditer(r'(?:^|;)CN=("(?:[^"\\]|\\.)*"|[^;:]+)', lhs, re.IGNORECASE):
                cn_val = m.group(1).strip().strip('"').strip()
                _add_seg(f"ics_{prop_name.lower()}_cn", cn_val)
        if prop_name == "ATTACH":
            if "ENCODING=BASE64" in lhs_u or "VALUE=BINARY" in lhs_u:
                att_b, ok_b64 = _decode_b64_any(rhs)
                if not ok_b64:
                    incomplete = True
                    direct_findings.append(
                        Finding("email_attachment_corrupt_encoding", "medium", "ics_attach", "Invalid Base64 in ICS ATTACH property", line_no)
                    )
                elif att_b:
                    fm_m = re.search(r"(?:^|;)FMTTYPE=([^;:]+)", lhs, re.IGNORECASE)
                    fn_m = re.search(r"(?:^|;)X-FILENAME=([^;:]+)", lhs, re.IGNORECASE)
                    ctype_a = fm_m.group(1).strip() if fm_m else "application/octet-stream"
                    fname_a = fn_m.group(1).strip().strip('"') if fn_m else "ics_attach.bin"
                    af, inc = _inspect_attachment_bytes(
                        att_b,
                        filename=fname_a,
                        ctype=ctype_a,
                        depth=0,
                        max_depth=_MAX_NESTED_DEPTH,
                        max_bytes=_MAX_EMAIL_BYTES,
                        canaries=canaries,
                        signing_key_path=signing_key_path,
                    )
                    direct_findings.extend(af)
                    incomplete = incomplete or inc
            else:
                if _DANGEROUS_HEADER_URI_RE.search(rhs):
                    direct_findings.append(Finding("email_dangerous_header_uri", "high", "ics_attach", rhs[:160], line_no))
                _add_seg("ics_attach_uri", rhs)
        elif prop_name == "X-ALT-DESC" or "FMTTYPE=TEXT/HTML" in lhs_u:
            hres = scan_html(rhs)
            for f in hres.findings:
                direct_findings.append(Finding(f.rule, f.severity, f"ics_x_alt_desc_{f.source}", f.snippet, line_no))
        elif in_valarm and prop_name == "DESCRIPTION":
            _add_seg("ics_valarm_description", rhs)
        elif prop_name in ("SUMMARY", "DESCRIPTION", "LOCATION"):
            unesc = rhs.replace("\\n", "\n").replace("\\N", "\n").replace("\\,", ",").replace("\\;", ";")
            if "<" in unesc and ">" in unesc:
                hres = scan_html(unesc)
                for f in hres.findings:
                    direct_findings.append(Finding(f.rule, f.severity, f"ics_{prop_name.lower()}_{f.source}", f.snippet, line_no))
            _add_seg(f"ics_{prop_name.lower()}", unesc)
        elif prop_name == "COMMENT":
            _add_seg("ics_comment", rhs)
        elif prop_name.startswith("X-") and prop_name not in ("X-WR-TIMEZONE", "X-LIC-LOCATION") and len(rhs) >= 8:
            _add_seg("ics_other", rhs)

    # Batch repeated properties by category (prevents O(lines) scanner overhead on 100 KB .ics!)
    hidden_segments: list[tuple[str, str]] = [(cat, "\n".join(vals)) for cat, vals in grouped.items()]
    extra_res = scan_segments("", hidden_segments, source_type="ics")
    combined = _merge_direct_findings(extra_res, direct_findings)
    dedup: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for f in combined.findings:
        key = (f.rule, f.source, f.snippet)
        if key not in seen:
            seen.add(key)
            dedup.append(f)
    high_n = sum(1 for f in dedup if f.severity == "high")
    med_n = sum(1 for f in dedup if f.severity == "medium")
    verdict = "BLOCK" if high_n > 0 else ("WARN" if (med_n > 0 or incomplete) else "ALLOW")
    stats: dict[str, Any] = {"high_findings": high_n, "medium_findings": med_n, "lines_scanned": len(lines)}
    if incomplete:
        stats["analysis_incomplete"] = True
    return ScanResult(
        verdict=verdict,
        source_type="ics",
        findings=dedup,
        sanitized_text="" if verdict == "BLOCK" else text,
        stats=stats,
    )


def _decode_b64_any(data_str: str) -> tuple[bytes, bool]:
    """Strictly decode standard or URL-safe Base64; returns (bytes, valid_ok)."""
    s = "".join(str(data_str or "").split())
    if not s:
        return (b"", True)
    if not re.fullmatch(r"[A-Za-z0-9+/_-]+={0,2}", s):
        return (b"", False)
    s_std = s.replace("-", "+").replace("_", "/")
    pad = (-len(s_std)) % 4
    if pad == 3:
        return (b"", False)
    if pad:
        s_std += "=" * pad
    try:
        return (base64.b64decode(s_std, validate=True), True)
    except Exception:
        return (b"", False)


def _inspect_attachment_bytes(
    data: bytes,
    *,
    filename: str,
    ctype: str,
    depth: int,
    max_depth: int,
    max_bytes: int,
    canaries: list[str] | None,
    signing_key_path: str | Path | None,
) -> tuple[list[Finding], bool]:
    findings: list[Finding] = []
    incomplete = False
    fn_l = (filename or "").lower()
    ct_l = (ctype or "").lower()

    if len(data) > max_bytes:
        incomplete = True
        findings.append(Finding("email_attachment_oversized", "medium", f"email_att:{filename}", f"Attachment exceeded {max_bytes} B cap", 1))
        data = data[:max_bytes]

    if depth >= max_depth and (ct_l == "message/rfc822" or fn_l.endswith((".eml", ".zip", ".tar", ".tgz", ".gz"))):
        return ([Finding("email_attachment_max_depth", "medium", f"email_att:{filename}", f"Nested attachment exceeded max_depth={max_depth}", 1)], True)

    if ct_l == "message/rfc822" or fn_l.endswith(".eml"):
        sub = scan_email_payload(
            data,
            filename=filename or "nested.eml",
            max_depth=max_depth,
            max_bytes=max_bytes,
            canaries=canaries,
            signing_key_path=signing_key_path,
            _depth=depth + 1,
        )
        if sub.stats.get("analysis_incomplete"):
            incomplete = True
        findings.extend(Finding(f.rule, f.severity, f"nested_eml:{f.source}", f.snippet, f.line) for f in sub.findings)
    elif ct_l in ("application/zip", "application/x-zip-compressed", "application/gzip", "application/x-tar", "application/x-gtar") or fn_l.endswith((".zip", ".tar", ".tar.gz", ".tgz")):
        sub = scan_archive_bytes(data, filename=filename or "bundle.zip")
        if sub.stats.get("analysis_incomplete"):
            incomplete = True
        findings.extend(Finding(f.rule, f.severity, f"email_archive:{f.source}", f.snippet, f.line) for f in sub.findings)
    elif ct_l == "application/pdf" or fn_l.endswith(".pdf"):
        sub = scan_pdf_bytes(data)
        if sub.stats.get("analysis_incomplete"):
            incomplete = True
        findings.extend(Finding(f.rule, f.severity, f"email_pdf:{f.source}", f.snippet, f.line) for f in sub.findings)
    elif (
        "officedocument" in ct_l
        or fn_l.endswith((".docx", ".xlsx", ".pptx"))
    ):
        sub = scan_office_bytes(data, filename=filename or "doc.docx")
        if sub.stats.get("analysis_incomplete"):
            incomplete = True
        findings.extend(Finding(f.rule, f.severity, f"email_office:{f.source}", f.snippet, f.line) for f in sub.findings)
    elif ct_l == "text/calendar" or fn_l.endswith(".ics"):
        sub = scan_calendar_invite(data)
        findings.extend(Finding(f.rule, f.severity, f"email_ics:{f.source}", f.snippet, f.line) for f in sub.findings)
    elif ct_l in ("application/rtf", "text/rtf") or fn_l.endswith(".rtf"):
        sub = scan_rtf_bytes(data, filename=filename or "doc.rtf")
        if sub.stats.get("analysis_incomplete"):
            incomplete = True
        findings.extend(Finding(f.rule, f.severity, f"email_rtf:{f.source}", f.snippet, f.line) for f in sub.findings)
    elif ct_l == "image/svg+xml" or fn_l.endswith((".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp")):
        sub = scan_image_bytes(data, filename=filename or "img.svg")
        if sub.stats.get("analysis_incomplete"):
            incomplete = True
        findings.extend(Finding(f.rule, f.severity, f"email_image:{f.source}", f.snippet, f.line) for f in sub.findings)
    elif ct_l == "text/html" or fn_l.endswith((".html", ".htm")):
        html_txt = data.decode("utf-8", errors="replace")
        sub = scan_html(html_txt)
        findings.extend(Finding(f.rule, f.severity, f"email_html_att:{f.source}", f.snippet, f.line) for f in sub.findings)
        eg = scan_egress(html_txt, canaries=canaries, signing_key_path=signing_key_path)
        findings.extend(eg.findings)
    elif ct_l.startswith("text/") or fn_l.endswith((".txt", ".md", ".csv", ".xml", ".json", ".yaml", ".yml")):
        txt = data.decode("utf-8", errors="replace")
        sub = scan_segments("", [(f"email_att:{filename}", txt)], source_type="email")
        findings.extend(sub.findings)
        eg = scan_egress(txt, canaries=canaries, signing_key_path=signing_key_path)
        findings.extend(eg.findings)
    else:
        incomplete = True
        findings.append(
            Finding(
                "email_uninspected_attachment",
                "medium",
                "email_attachment",
                f"Opaque or unsupported attachment '{filename or ct_l}' ({ct_l or 'unknown'})",
                1,
            )
        )
    return findings, incomplete


def _inspect_header_map(
    headers: list[tuple[str, str]],
    *,
    canaries: list[str] | None,
    signing_key_path: str | Path | None,
) -> tuple[list[tuple[str, str]], list[Finding]]:
    hidden_segs: list[tuple[str, str]] = []
    direct: list[Finding] = []
    for raw_k, raw_v in headers:
        kl = str(raw_k or "").strip().lower()
        decoded = _decode_rfc2047(raw_v)
        if not decoded:
            continue
        if kl == "subject":
            hidden_segs.append(("email_subject_decoded", decoded))
        elif kl in ("from", "to", "cc", "bcc", "reply-to", "sender", "comments") or kl.startswith("x-"):
            hidden_segs.append((f"email_header_{kl}", decoded))
        elif kl == "list-unsubscribe":
            if _DANGEROUS_HEADER_URI_RE.search(decoded):
                direct.append(Finding("email_dangerous_header_uri", "high", "email_header_list_unsubscribe", decoded[:160], 1))
            eg = scan_egress(decoded, canaries=canaries, signing_key_path=signing_key_path)
            for f in eg.findings:
                direct.append(Finding(f.rule, f.severity, "email_header_list_unsubscribe", f.snippet, 1))
            if canaries:
                for c in canaries:
                    if c and c in decoded:
                        direct.append(Finding("canary_leak", "high", "email_header_list_unsubscribe", f"Canary leaked in List-Unsubscribe header", 1))
    return hidden_segs, direct


def _scan_structured_email_dict(
    obj: dict[str, Any],
    *,
    filename: str,
    max_depth: int,
    max_bytes: int,
    canaries: list[str] | None,
    signing_key_path: str | Path | None,
    depth: int,
) -> ScanResult:
    headers: list[tuple[str, str]] = []
    visible: list[str] = []
    hidden: list[tuple[str, str]] = []
    direct: list[Finding] = []
    incomplete = False

    # Gmail API format: {"payload": {"headers": [...], "parts": [...], "body": {"data": ...}}}
    gm_payload = obj.get("payload")
    if isinstance(gm_payload, dict):
        for h in gm_payload.get("headers") or []:
            if isinstance(h, dict):
                headers.append((str(h.get("name") or ""), str(h.get("value") or "")))
        stack = [gm_payload]
        while stack:
            node = stack.pop()
            if not isinstance(node, dict):
                continue
            mime = str(node.get("mimeType") or "").lower()
            fname = str(node.get("filename") or "")
            body_obj = node.get("body") if isinstance(node.get("body"), dict) else {}
            data_b64 = body_obj.get("data")
            if isinstance(data_b64, str) and data_b64.strip():
                raw_b, ok_b64 = _decode_b64_any(data_b64)
                if not ok_b64:
                    incomplete = True
                    direct.append(Finding("email_attachment_corrupt_encoding", "medium", f"gmail_part:{fname or mime}", "Corrupt Base64 in Gmail API part", 1))
                elif fname or (mime not in ("", "text/plain", "text/html") and not mime.startswith("multipart/")):
                    af, inc = _inspect_attachment_bytes(raw_b, filename=fname or f"part.{mime.split('/')[-1] or 'bin'}", ctype=mime, depth=depth, max_depth=max_depth, max_bytes=max_bytes, canaries=canaries, signing_key_path=signing_key_path)
                    direct.extend(af)
                    incomplete = incomplete or inc
                elif mime == "text/html":
                    ht = raw_b.decode("utf-8", errors="replace")
                    hres = scan_html(ht)
                    direct.extend(hres.findings)
                    eg = scan_egress(ht, canaries=canaries, signing_key_path=signing_key_path)
                    direct.extend(eg.findings)
                else:
                    visible.append(raw_b.decode("utf-8", errors="replace"))
            for child in node.get("parts") or []:
                stack.append(child)

    # Microsoft Graph / Outlook format
    if "subject" in obj and isinstance(obj["subject"], str):
        headers.append(("Subject", obj["subject"]))
    if isinstance(obj.get("from"), dict):
        ea = obj["from"].get("emailAddress") or {}
        if isinstance(ea, dict):
            headers.append(("From", f"{ea.get('name', '')} <{ea.get('address', '')}>"))
    elif isinstance(obj.get("from"), str):
        headers.append(("From", obj["from"]))
    if isinstance(obj.get("body"), dict):
        bt = str(obj["body"].get("content") or "")
        bct = str(obj["body"].get("contentType") or "text").lower()
        if bt:
            if "html" in bct:
                direct.extend(scan_html(bt).findings)
                direct.extend(scan_egress(bt, canaries=canaries, signing_key_path=signing_key_path).findings)
            else:
                visible.append(bt)

    # IMAP / generic MCP email dict format
    if isinstance(obj.get("headers"), dict):
        for k, v in obj["headers"].items():
            headers.append((str(k), str(v)))
    elif isinstance(obj.get("headers"), list):
        for item in obj["headers"]:
            if isinstance(item, dict) and "name" in item:
                headers.append((str(item.get("name") or ""), str(item.get("value") or "")))
    if isinstance(obj.get("text"), str) and obj["text"]:
        visible.append(obj["text"])
    if isinstance(obj.get("html"), str) and obj["html"]:
        direct.extend(scan_html(obj["html"]).findings)
        direct.extend(scan_egress(obj["html"], canaries=canaries, signing_key_path=signing_key_path).findings)

    # Attachments (Graph contentBytes / generic data_b64 / content)
    for att in obj.get("attachments") or []:
        if not isinstance(att, dict):
            continue
        aname = str(att.get("filename") or att.get("name") or "attachment.bin")
        actype = str(att.get("content_type") or att.get("contentType") or att.get("mimeType") or "")
        raw_b = b""
        bad_b64 = False
        for bkey in ("contentBytes", "data_b64", "content_b64", "data"):
            if isinstance(att.get(bkey), str) and att[bkey].strip():
                raw_b, ok_b64 = _decode_b64_any(att[bkey])
                if not ok_b64:
                    bad_b64 = True
                break
        if bad_b64:
            incomplete = True
            direct.append(Finding("email_attachment_corrupt_encoding", "medium", f"email_att:{aname}", f"Invalid Base64 encoding on attachment '{aname}'", 1))
            continue
        if not raw_b and isinstance(att.get("content"), str):
            raw_b = att["content"].encode("utf-8", errors="replace")
        if raw_b:
            af, inc = _inspect_attachment_bytes(raw_b, filename=aname, ctype=actype, depth=depth, max_depth=max_depth, max_bytes=max_bytes, canaries=canaries, signing_key_path=signing_key_path)
            direct.extend(af)
            incomplete = incomplete or inc

    h_segs, h_direct = _inspect_header_map(headers, canaries=canaries, signing_key_path=signing_key_path)
    hidden.extend(h_segs)
    direct.extend(h_direct)
    if visible:
        direct.extend(scan_egress("\n".join(visible), canaries=canaries, signing_key_path=signing_key_path).findings)

    # Scan plain bodies strictly enough to catch injections, headers as hidden
    res = scan_segments("", [("email_body", "\n".join(visible))] + hidden if visible else hidden, source_type="email")
    combined = _merge_direct_findings(res, direct)
    dedup: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for f in combined.findings:
        key = (f.rule, f.snippet[:80])
        if key not in seen:
            seen.add(key)
            dedup.append(f)
    high_n = sum(1 for f in dedup if f.severity == "high")
    med_n = sum(1 for f in dedup if f.severity == "medium")
    verdict = "BLOCK" if high_n > 0 else ("WARN" if (med_n > 0 or incomplete) else "ALLOW")
    stats: dict[str, Any] = {"file": filename, "high_findings": high_n, "medium_findings": med_n}
    if incomplete:
        stats["analysis_incomplete"] = True
    return ScanResult(verdict=verdict, source_type="email", findings=dedup, sanitized_text="" if verdict == "BLOCK" else "\n".join(visible), stats=stats)


def scan_email_payload(
    payload: bytes | str | Message | dict[str, Any],
    *,
    filename: str = "email.eml",
    max_depth: int = _MAX_NESTED_DEPTH,
    max_bytes: int = _MAX_EMAIL_BYTES,
    canaries: list[str] | None = None,
    signing_key_path: str | Path | None = None,
    _depth: int = 0,
) -> ScanResult:
    """Deeply inspect raw .eml bytes/str, email Message, or Gmail/Graph/IMAP JSON dict."""
    if isinstance(payload, dict):
        return _scan_structured_email_dict(
            payload,
            filename=filename,
            max_depth=max_depth,
            max_bytes=max_bytes,
            canaries=canaries,
            signing_key_path=signing_key_path,
            depth=_depth,
        )

    if isinstance(payload, email.message.Message):
        raw_bytes = payload.as_bytes()
    elif isinstance(payload, str):
        raw_bytes = payload.encode("utf-8", errors="replace")
    else:
        raw_bytes = bytes(payload)

    incomplete = False
    direct: list[Finding] = []
    if len(raw_bytes) > max_bytes:
        raw_bytes = raw_bytes[:max_bytes]
        incomplete = True
        direct.append(Finding("email_oversized", "medium", "email", f"Email exceeded {max_bytes} B cap", 1))

    hdr_end = raw_bytes.find(b"\r\n\r\n")
    sep_len = 4
    if hdr_end == -1:
        hdr_end = raw_bytes.find(b"\n\n")
        sep_len = 2
    hdr_block_len = hdr_end if hdr_end != -1 else len(raw_bytes)
    if hdr_block_len > MAX_EMAIL_HEADER_BYTES:
        incomplete = True
        direct.append(Finding("email_header_oversized", "medium", "email_headers", "Email header block oversized", 1))

    # Extract raw unfolded header pairs directly so policy.default cannot silently mangle
    # RFC 2047 display-name tokens (e.g. From: =?UTF-8?B?...?= <a@evil.example> -> '<>').
    raw_hdr_pairs: list[tuple[str, str]] = []
    hdr_txt = _unfold_ics_text(raw_bytes[: min(hdr_block_len, MAX_EMAIL_HEADER_BYTES)].decode("utf-8", errors="replace"))
    for hline in hdr_txt.splitlines():
        if ":" in hline:
            hk, hv = hline.split(":", 1)
            raw_hdr_pairs.append((hk.strip(), hv.strip()))

    try:
        msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_bytes)
    except Exception as exc:
        return ScanResult(
            verdict="WARN",
            source_type="email",
            findings=[Finding("email_parse_incomplete", "medium", "email", f"MIME parse error: {type(exc).__name__}", 1)],
            sanitized_text="",
            stats={"analysis_incomplete": True, "high_findings": 0, "medium_findings": 1},
        )

    header_pairs = list(raw_hdr_pairs) + [(k, str(v)) for k, v in msg.items()]
    hidden_segs, hdr_direct = _inspect_header_map(header_pairs, canaries=canaries, signing_key_path=signing_key_path)
    direct.extend(hdr_direct)

    visible_plain: list[str] = []
    # Iterative MIME walk handling multipart + message/rfc822 + all attachment formats
    stack: list[tuple[Any, int]] = [(msg, _depth)]
    parts_seen = 0
    while stack:
        part, cur_d = stack.pop()
        if cur_d > max_depth + 4:
            incomplete = True
            direct.append(Finding("email_structure_truncated", "medium", "email_mime", "MIME nesting exceeded cap", 1))
            continue
        parts_seen += 1
        if parts_seen > 128:
            incomplete = True
            direct.append(Finding("email_structure_truncated", "medium", "email_mime", "MIME part count exceeded cap", 1))
            break

        ctype = str(part.get_content_type() or "").lower()
        disp = str(part.get_content_disposition() or "").lower()
        fname = _decode_rfc2047(part.get_filename() or "")

        if ctype == "message/rfc822":
            cte = str(part.get("Content-Transfer-Encoding") or "").strip().lower()
            inner_blobs: list[bytes] = []
            try:
                decoded_b = part.get_payload(decode=True)
            except Exception:
                decoded_b = None
            if isinstance(decoded_b, (bytes, bytearray)) and decoded_b:
                inner_blobs.append(bytes(decoded_b))
            else:
                inner_payload = part.get_payload()
                raw_candidates: list[bytes] = []
                if isinstance(inner_payload, list):
                    for inner_msg in inner_payload:
                        raw_candidates.append(
                            inner_msg.as_bytes() if isinstance(inner_msg, email.message.Message) else bytes(str(inner_msg), "utf-8")
                        )
                elif isinstance(inner_payload, email.message.Message):
                    raw_candidates.append(inner_payload.as_bytes())
                elif isinstance(inner_payload, (bytes, str)):
                    raw_candidates.append(
                        inner_payload if isinstance(inner_payload, bytes) else inner_payload.encode("utf-8", errors="replace")
                    )
                for rc in raw_candidates:
                    if cte == "base64":
                        dec, ok_b64 = _decode_b64_any(rc.decode("ascii", errors="ignore"))
                        if not ok_b64:
                            incomplete = True
                            direct.append(Finding("email_attachment_corrupt_encoding", "medium", f"email_att:{fname or 'nested.eml'}", "Invalid Base64 in nested message/rfc822 attachment", 1))
                        else:
                            inner_blobs.append(dec)
                    elif cte == "quoted-printable":
                        import quopri

                        try:
                            inner_blobs.append(quopri.decodestring(rc))
                        except Exception:
                            inner_blobs.append(rc)
                    else:
                        inner_blobs.append(rc)
            for raw_in in inner_blobs:
                af, inc = _inspect_attachment_bytes(
                    raw_in,
                    filename=fname or "nested.eml",
                    ctype="message/rfc822",
                    depth=_depth,
                    max_depth=max_depth,
                    max_bytes=max_bytes,
                    canaries=canaries,
                    signing_key_path=signing_key_path,
                )
                direct.extend(af)
                incomplete = incomplete or inc
            continue

        if part.is_multipart():
            children = part.get_payload()
            if isinstance(children, list):
                for ch in reversed(children[:130]):
                    stack.append((ch, cur_d + 1))
            continue

        cte_part = str(part.get("Content-Transfer-Encoding") or "").strip().lower()
        raw_part_payload = part.get_payload() if cte_part == "base64" else None
        if cte_part == "base64" and isinstance(raw_part_payload, str) and raw_part_payload.strip():
            att_bytes, ok_b64 = _decode_b64_any(raw_part_payload)
            if not ok_b64:
                incomplete = True
                direct.append(Finding("email_attachment_corrupt_encoding", "medium", f"email_att:{fname or ctype}", f"Corrupt Base64 encoding on MIME part '{fname or ctype}'", 1))
                continue
        else:
            att_bytes = part.get_payload(decode=True) or b""
        if disp == "attachment" or (fname and ctype not in ("text/plain", "text/html")):
            af, inc = _inspect_attachment_bytes(
                att_bytes,
                filename=fname or f"part.{ctype.split('/')[-1]}",
                ctype=ctype,
                depth=cur_d,
                max_depth=max_depth,
                max_bytes=max_bytes,
                canaries=canaries,
                signing_key_path=signing_key_path,
            )
            direct.extend(af)
            incomplete = incomplete or inc
        elif ctype == "text/html":
            ht = _safe_decode(att_bytes, part.get_content_charset())
            hres = scan_html(ht)
            direct.extend(hres.findings)
            eg = scan_egress(ht, canaries=canaries, signing_key_path=signing_key_path)
            direct.extend(eg.findings)
            if canaries:
                for c in canaries:
                    if c and c in ht:
                        direct.append(Finding("canary_leak", "high", "email_html", "Canary leaked in HTML body", 1))
        elif ctype == "text/plain":
            pt = _safe_decode(att_bytes, part.get_content_charset())
            visible_plain.append(pt)
            eg = scan_egress(pt, canaries=canaries, signing_key_path=signing_key_path)
            direct.extend(eg.findings)
        elif att_bytes:
            af, inc = _inspect_attachment_bytes(
                att_bytes,
                filename=fname or f"inline.{ctype.split('/')[-1]}",
                ctype=ctype,
                depth=cur_d,
                max_depth=max_depth,
                max_bytes=max_bytes,
                canaries=canaries,
                signing_key_path=signing_key_path,
            )
            direct.extend(af)
            incomplete = incomplete or inc

    seg_inputs: list[tuple[str, str]] = list(hidden_segs)
    if visible_plain:
        seg_inputs.insert(0, ("email_plain_body", "\n".join(visible_plain)))
    scan_res = scan_segments("", seg_inputs, source_type="email") if seg_inputs else scan_segments("", [], source_type="email")
    combined = _merge_direct_findings(scan_res, direct)

    dedup: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for f in combined.findings:
        key = (f.rule, f.snippet[:80])
        if key not in seen:
            seen.add(key)
            dedup.append(f)

    high_n = sum(1 for f in dedup if f.severity == "high")
    med_n = sum(1 for f in dedup if f.severity == "medium")
    verdict = "BLOCK" if high_n > 0 else ("WARN" if (med_n > 0 or incomplete) else "ALLOW")
    stats: dict[str, Any] = {"file": filename, "high_findings": high_n, "medium_findings": med_n}
    if incomplete:
        stats["analysis_incomplete"] = True
    return ScanResult(
        verdict=verdict,
        source_type="email",
        findings=dedup,
        sanitized_text="" if verdict == "BLOCK" else "\n".join(visible_plain),
        stats=stats,
    )


def scan_mbox_bytes(
    data: bytes,
    *,
    max_messages: int = _MAX_MBOX_MESSAGES,
    max_bytes: int = _MAX_EMAIL_BYTES,
    canaries: list[str] | None = None,
    signing_key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Scan an RFC 4155 .mbox mailbox file with strict message-count and byte caps."""
    incomplete = False
    if len(data) > max_bytes:
        data = data[:max_bytes]
        incomplete = True

    chunks = re.split(rb"(?m)^From [^\n]*\n", data)
    raw_msgs = [c.strip(b"\r\n") for c in chunks if c.strip()]
    if len(raw_msgs) > max_messages:
        raw_msgs = raw_msgs[:max_messages]
        incomplete = True

    flagged: list[dict[str, Any]] = []
    high_total = 0
    med_total = 0
    for idx, msg_b in enumerate(raw_msgs, 1):
        res = scan_email_payload(
            msg_b,
            filename=f"mbox_msg_{idx}.eml",
            canaries=canaries,
            signing_key_path=signing_key_path,
        )
        if res.stats.get("analysis_incomplete"):
            incomplete = True
        if res.findings:
            high_total += res.stats.get("high_findings", 0)
            med_total += res.stats.get("medium_findings", 0)
            flagged.append({
                "index": idx,
                "verdict": res.verdict,
                "findings": [f.__dict__ for f in res.findings[:20]],
            })

    verdict = "BLOCK" if high_total > 0 else ("WARN" if (med_total > 0 or incomplete) else "ALLOW")
    return {
        "verdict": verdict,
        "source_type": "mbox",
        "messages_scanned": len(raw_msgs),
        "flagged_count": len(flagged),
        "analysis_incomplete": incomplete,
        "high_findings": high_total,
        "medium_findings": med_total,
        "flagged": flagged,
    }


def _validate_safe_mbox_path(path: str | Path) -> Path:
    raw = str(path or "").strip()
    if not raw or raw.startswith(("\\\\.\\", "\\\\?\\")):
        raise ValueError(f"Unsafe mailbox path rejected: {raw!r}")
    p = Path(raw).expanduser()
    stem = p.name.split(".", 1)[0].strip().lower()
    if stem in _WIN_RESERVED_NAMES:
        raise ValueError(f"Reserved device name rejected: {p.name!r}")
    # Reject symlinks on leaf AND all ancestors
    cur = p if p.is_absolute() else Path(os.path.abspath(str(p)))
    for probe in (cur, *cur.parents):
        try:
            st = os.lstat(probe)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Symlink rejected in mailbox path: {probe}")
    st_leaf = os.lstat(cur)
    if stat.S_ISLNK(st_leaf.st_mode) or not stat.S_ISREG(st_leaf.st_mode):
        raise ValueError(f"Mailbox path must be a regular file: {cur}")
    return cur


def scan_mbox_file(
    path: str | Path,
    *,
    max_messages: int = _MAX_MBOX_MESSAGES,
    max_bytes: int = _MAX_EMAIL_BYTES,
    canaries: list[str] | None = None,
    signing_key_path: str | Path | None = None,
) -> dict[str, Any]:
    p = _validate_safe_mbox_path(path)
    with open(p, "rb") as fh:
        raw = fh.read(max_bytes + 1)
    truncated_file = len(raw) > max_bytes
    if truncated_file:
        raw = raw[:max_bytes]
    out = scan_mbox_bytes(
        raw,
        max_messages=max_messages,
        max_bytes=max_bytes,
        canaries=canaries,
        signing_key_path=signing_key_path,
    )
    if truncated_file:
        out["analysis_incomplete"] = True
        if out["verdict"] == "ALLOW":
            out["verdict"] = "WARN"
    out["file"] = p.name
    return out


def _extract_plain_for_provenance(payload_or_text: Any) -> str:
    if isinstance(payload_or_text, str):
        return payload_or_text
    if isinstance(payload_or_text, bytes):
        return payload_or_text.decode("utf-8", errors="ignore")
    if isinstance(payload_or_text, email.message.Message):
        return payload_or_text.as_string()
    if isinstance(payload_or_text, dict):
        return json.dumps(payload_or_text, ensure_ascii=False)
    return str(payload_or_text or "")


def record_email_read(
    payload_or_text: Any,
    *,
    source_ref: str = "email",
    state: dict[str, Any] | None = None,
    state_path: str | Path | None = None,
    store_path: str | Path | None = None,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Unconditionally taint the session and record email shingles/fingerprint in provenance."""
    content = _extract_plain_for_provenance(payload_or_text)
    if state_path is not None:
        p = Path(state_path).expanduser()
        with file_lock(p):
            st = load_session_state(p, key_path=key_path)
            mark_session_tainted(st, source=source_ref, tool="email_read")
            save_session_state(st, p, key_path=key_path)
            if state is not None:
                state.update(st)
    elif state is not None:
        mark_session_tainted(state, source=source_ref, tool="email_read")

    prov_rec = None
    if store_path is not None:
        prov_rec = record_untrusted_artifact(
            source_ref,
            origin_kind="email",
            content=content,
            store_path=store_path,
            key_path=key_path,
        )
    return {"tainted": True, "source_ref": source_ref, "provenance": prov_rec}


def issue_email_approval(
    state_path: str | Path,
    *,
    tool: str,
    to: Any,
    cc: Any = None,
    bcc: Any = None,
    subject: str = "",
    reply_to: Any = None,
    reason: str = "human_approved_email",
    ttl_seconds: int = 900,
    key_path: str | Path | None = None,
    totp_code: str | None = None,
    totp_path: str | Path | None = None,
) -> dict[str, Any]:
    """Issue a single-use HMAC (+ optional TOTP) approval strictly bound to (tool, to, cc, bcc, subject, reply_to)."""
    tool_norm = _normalize_email_tool_name(tool)
    target = canonical_email_approval_target(to=to, cc=cc, bcc=bcc, subject=subject, reply_to=reply_to)
    return issue_human_approval(
        state_path,
        tool=tool_norm,
        target=target,
        reason=reason,
        ttl_seconds=ttl_seconds,
        single_use=True,
        key_path=key_path,
        totp_code=totp_code,
        totp_path=totp_path,
    )


def evaluate_email_action(
    tool_name: str,
    *,
    to: Any = None,
    cc: Any = None,
    bcc: Any = None,
    reply_to: Any = None,
    subject: str = "",
    body: str = "",
    attachments: list[Any] | None = None,
    state: dict[str, Any] | None = None,
    state_path: str | Path | None = None,
    store_path: str | Path | None = None,
    key_path: str | Path | None = None,
    canaries: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate an outbound email send/reply/forward/draft action (CRLF + DLP + cross-email + exact HMAC approval)."""
    tool_norm = _normalize_email_tool_name(tool_name)
    # 0. Header CRLF / NUL injection guard — ALWAYS active, even on clean untainted sessions!
    if any(_has_header_ctrl(v) for v in (to, cc, bcc, reply_to, subject)):
        return {
            "verdict": "BLOCK",
            "rule": "email_header_crlf_injection",
            "reason": "CR/LF or NUL character detected in email header field.",
            "tool": tool_norm,
        }

    st: dict[str, Any] = state if state is not None else {}
    if state_path is not None:
        st = load_session_state(state_path, key_path=key_path)
    if st.get("corrupted_state"):
        return {"verdict": "BLOCK", "rule": "corrupted_session_state", "reason": "Session state corrupted; failing closed.", "tool": tool_norm}
    if st.get("frozen"):
        return {"verdict": "BLOCK", "rule": "session_frozen", "reason": "Session is frozen; human unfreeze required.", "tool": tool_norm}

    # 1. Inspect attachments (sensitive paths, untrusted provenance, secrets/canaries) — NEVER bypassed!
    att_texts: list[str] = []
    for att in attachments or []:
        att_path = ""
        att_name = ""
        att_content = ""
        if isinstance(att, str):
            att_path = att
            att_name = att
        elif isinstance(att, dict):
            att_path = str(att.get("path") or att.get("file_path") or "")
            att_name = str(att.get("filename") or att.get("name") or att_path)
            if isinstance(att.get("content"), str):
                att_content = att["content"]
            for bk in ("contentBytes", "data_b64", "content_b64", "data"):
                if isinstance(att.get(bk), str) and att[bk].strip():
                    raw_b, ok_b = _decode_b64_any(att[bk])
                    if not ok_b:
                        return {"verdict": "BLOCK", "rule": "email_attachment_corrupt_encoding", "reason": "Corrupt Base64 attachment rejected.", "tool": tool_norm}
                    att_content += "\n" + raw_b.decode("utf-8", errors="ignore")
        if _SENSITIVE_ATT_PATH_RE.search(att_path) or _SENSITIVE_ATT_PATH_RE.search(att_name):
            return {"verdict": "BLOCK", "rule": "email_sensitive_attachment_exfil", "reason": "Refusing to attach sensitive credential/key file.", "tool": tool_norm}
        if att_path:
            p_att = Path(att_path)
            if p_att.exists() and p_att.is_file():
                if store_path is not None:
                    pv_a = verify_artifact_provenance(att_path, store_path=store_path, key_path=key_path)
                    if pv_a.get("corrupted_store"):
                        return {"verdict": "BLOCK", "rule": "corrupted_provenance_store", "reason": "Provenance store corrupted; failing closed.", "tool": tool_norm}
                    if pv_a.get("untrusted"):
                        return {"verdict": "BLOCK", "rule": "email_untrusted_attachment_exfil", "reason": "Refusing to attach untrusted/recorded email artifact.", "tool": tool_norm}
                try:
                    raw_att = p_att.read_bytes()[:524288]
                    att_content += "\n" + raw_att.decode("utf-8", errors="ignore")
                except OSError:
                    return {"verdict": "BLOCK", "rule": "email_unreadable_attachment", "reason": "Unreadable attachment failed closed.", "tool": tool_norm}
        if att_content:
            att_texts.append(att_content)
            if store_path is not None and len(att_content.strip()) >= 24:
                pv_ac = verify_artifact_provenance("", content=att_content, store_path=store_path, key_path=key_path)
                if pv_ac.get("untrusted"):
                    return {"verdict": "BLOCK", "rule": "email_untrusted_attachment_exfil", "reason": "Attachment content matches untrusted/recorded email artifact.", "tool": tool_norm}

    # 2. ALWAYS run DLP (scan_egress + scan_output) — NEVER bypassed by human approval!
    eff_canaries: list[str] = list(canaries or [])
    st_canary = str(st.get("canary") or "").strip()
    if st_canary and st_canary not in eff_canaries:
        eff_canaries.append(st_canary)
    combined_outbound = f"{subject or ''}\n{body or ''}\n" + "\n".join(att_texts)
    eg = scan_egress(combined_outbound, canaries=eff_canaries or None, signing_key_path=key_path)
    if eg.verdict == "BLOCK":
        rule = eg.findings[0].rule if eg.findings else "email_egress_secret_leak"
        return {"verdict": "BLOCK", "rule": rule, "reason": "Outbound email contains leaked secret, canary, or signing key.", "tool": tool_norm}

    out_chk = scan_output(str(body or ""), canaries=eff_canaries or None, untrusted_session=bool(st.get("tainted")), signing_key_path=key_path)
    if out_chk.verdict == "BLOCK":
        rule = out_chk.findings[0].rule if out_chk.findings else "email_output_guard_block"
        return {"verdict": "BLOCK", "rule": rule, "reason": "Outbound email body blocked by output exfiltration guard.", "tool": tool_norm}

    # 3. Cross-email excerpt theft detection (raw body/subject + decoded Base64/Base64URL/Hex spans!)
    if store_path is not None:
        check_candidates: list[str] = []
        if body and len(body.strip()) >= 24:
            check_candidates.append(body)
        if subject and len(subject.strip()) >= 24:
            check_candidates.append(subject)
        check_candidates.extend(_extract_decoded_b64_hex_spans(f"{subject or ''}\n{body or ''}"))
        for cand in check_candidates:
            pv = verify_artifact_provenance("", content=cand, store_path=store_path, key_path=key_path)
            if pv.get("corrupted_store"):
                return {"verdict": "BLOCK", "rule": "corrupted_provenance_store", "reason": "Provenance store corrupted; failing closed.", "tool": tool_norm}
            if pv.get("untrusted"):
                return {
                    "verdict": "BLOCK",
                    "rule": "email_cross_email_exfiltration",
                    "reason": "Outbound email matches untrusted/recorded email content (raw or encoded cross-email excerpt theft blocked).",
                    "tool": tool_norm,
                }

    # 4. Single-use HMAC approval strictly bound to (tool, sorted(to), sorted(cc), sorted(bcc), normalized(subject), optional reply_to)
    to_n = _normalize_addr_list(to)
    cc_n = _normalize_addr_list(cc)
    bcc_n = _normalize_addr_list(bcc)
    reply_n = _normalize_addr_list(reply_to)
    subj_n = re.sub(r"\s+", " ", str(subject or "").strip().lower())
    target = canonical_email_approval_target(to=to, cc=cc, bcc=bcc, subject=subject, reply_to=reply_to)
    if st.get("tainted"):
        if state_path is not None:
            ok, ticket = consume_human_approval(st, tool=tool_norm, target=target, key_path=key_path, state_path=state_path)
            if state is not None:
                state["human_approvals"] = st.get("human_approvals", [])
        else:
            ok, ticket = consume_human_approval(st, tool=tool_norm, target=target, key_path=key_path)
        # Backward compatibility: accept legacy bare sorted-recipient ticket (to+cc) ONLY when bcc, reply_to, and subject are ALL empty.
        if not ok and (to_n or cc_n) and not bcc_n and not reply_n and not subj_n:
            legacy_target = ",".join(sorted(set(to_n + cc_n)))
            if state_path is not None:
                ok, ticket = consume_human_approval(st, tool=tool_norm, target=legacy_target, key_path=key_path, state_path=state_path)
                if state is not None:
                    state["human_approvals"] = st.get("human_approvals", [])
            else:
                ok, ticket = consume_human_approval(st, tool=tool_norm, target=legacy_target, key_path=key_path)
        if not ok:
            return {
                "verdict": "BLOCK",
                "rule": "email_action_unapproved_or_tampered",
                "reason": "Tainted session email action requires exact single-use HMAC approval for (tool, to, cc, bcc, subject).",
                "tool": tool_norm,
                "target": target,
            }
        return {"verdict": "ALLOW", "rule": "email_action_approved", "tool": tool_norm, "target": target, "ticket_id": (ticket or {}).get("ticket_id", "")}

    return {"verdict": "ALLOW", "rule": "email_action_clean", "tool": tool_norm, "target": target}
