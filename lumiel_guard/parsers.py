"""Stdlib-only parsers for websites (HTML/URL), PDFs, emails (.eml), OOXML Office docs, iCalendar (.ics), and molecules.

Includes SSRF protection for URL fetching (blocks loopback, private, and link-local IPs)
and strict zip-bomb caps for OOXML archives.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import posixpath
import stat
import struct
import unicodedata
import urllib.parse
import zlib
from typing import Any

from . import quick_re as re
from .agent_settings import is_agent_settings, scan_agent_settings, without_refusals
from .late import late
from .detector import _NON_HIDDEN_TRANSFORM_PREFIXES, Finding, ScanResult, _redact_alert_text, scan_segments

socket, tarfile, zipfile = late("socket"), late("tarfile"), late("zipfile")
ET = late("xml.etree.ElementTree")
http = late("http")
html = late("html")

MAX_FETCH_BYTES = 2 * 1024 * 1024  # 2 MB safety cap
FETCH_TIMEOUT_SECONDS = 10
MAX_REDIRECTS = 5
MAX_ZLIB_DECOMPRESS_BYTES = 2 * 1024 * 1024  # 2 MB per-stream zlib decompression bomb cap
MAX_PDF_TOTAL_DECOMPRESSED_BYTES = 4 * 1024 * 1024  # 4 MB total PDF FlateDecode budget
MAX_PDF_STREAMS = 500
MAX_OOXML_UNCOMPRESSED_BYTES = 20 * 1024 * 1024  # 20 MB zip-bomb cap
MAX_OOXML_ENTRY_SCAN_BYTES = 1 * 1024 * 1024  # 1 MB max XML bytes retained/scanned per OOXML entry
MAX_COMPRESSED_TEXT_TOTAL_CHARS = 1_500_000  # 1.5 MB total extracted text scanned per compressed container
MAX_OOXML_ENTRIES = 500
MAX_EMAIL_PARTS = 100
MAX_EMAIL_DEPTH = 16
MAX_EMAIL_HEADER_BYTES = 128 * 1024
MAX_EMAIL_PDF_ATTACHMENTS = 10
MAX_IMAGE_CHUNKS = 200
MAX_IMAGE_META_TOTAL_BYTES = 1_500_000
MAX_MEDIA_CHUNKS = 400
MAX_MEDIA_META_CHARS = 512_000
MAX_MEDIA_ATOMS = 500
_RTF_MAX_DEPTH = 128
_RTF_MAX_SCAN_CHARS = 1_500_000
_RTF_MAX_HEX_ESCAPES = 200_000
_XML_MAX_WALK_DEPTH = 256


def _decompress_zlib_bounded(raw: bytes, max_bytes: int) -> tuple[bytes, bool]:
    """Decompress a zlib stream up to `max_bytes` and report whether uninspected data was truncated."""
    if max_bytes <= 0:
        return (b"", True)
    d = zlib.decompressobj()
    out = d.decompress(raw, max_bytes)
    truncated = bool(d.unconsumed_tail) or (len(out) >= max_bytes and not d.eof)
    if not truncated and not d.eof:
        try:
            tail = d.flush()
        except zlib.error:
            return (out[:max_bytes], True)
        if len(out) + len(tail) > max_bytes:
            out = (out + tail)[:max_bytes]
            truncated = True
        else:
            out = out + tail
    return (out, truncated)


def _has_xml_entity_or_doctype(raw_xml: bytes) -> bool:
    """Detect DOCTYPE/ENTITY declarations across ASCII, UTF-8, and UTF-16LE/BE encodings."""
    upper = raw_xml.upper()
    if b"<!ENTITY" in upper or b"<!DOCTYPE" in upper:
        return True
    if b"\x00" in raw_xml:
        stripped = raw_xml.replace(b"\x00", b"").upper()
        if b"<!ENTITY" in stripped or b"<!DOCTYPE" in stripped:
            return True
    return False

_HIDDEN_STYLE_RE = re.compile(
    r"(?<![\w-])(?:display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|opacity\s*:\s*(?:0*\.[01]\d*|0+|\d(?:\.\d+)?%)(?![\d.])|"
    r"font-size\s*:\s*(?:(?:0*\.\d+|0+(?:\.\d+)?|1(?:\.\d+)?)(?:px|pt)\b|(?:0*\.[01]\d*|0+(?:\.[01]\d*)?)(?:em|rem)\b|\d(?:\.\d+)?%|0+(?:\.0+)?(?![\d.\w%]))|"
    r"color\s*:\s*(?:transparent\b|(?:rgb|hsl)a?\((?:[^(),]{1,30},){3}\s*(?:0+(?:\.0\d*)?|\.0\d*)%?\s*\)|(?:rgb|hsl)a?\([^(),/]{1,60}/\s*(?:0+(?:\.0\d*)?|\.0\d*)%?\s*\)|#(?:[0-9a-f]{6}00|[0-9a-f]{3}0)\b)|"
    r"clip-path\s*:\s*(?:inset\(\s*(?:100|[5-9]\d)%|circle\(\s*0|ellipse\(\s*0|polygon\(\s*0[^\d.,)]*(?:\s+0[^\d.,)]*)?\))|clip\s*:\s*rect\(\s*[01][px, ]+[01][px, ]+[01][px, ]+[01][px ]*\)|"
    r"(?:max-)?(?:height|width)\s*:\s*0(?:px)?\s*;(?:[^;]{0,80};){0,6}\s*overflow(?:-[xy])?\s*:\s*(?:hidden|clip)|overflow(?:-[xy])?\s*:\s*(?:hidden|clip)\s*;(?:[^;]{0,80};){0,6}\s*(?:max-)?(?:height|width)\s*:\s*0(?![\d.])|"
    r"transform\s*:\s*(?:scale[xy]?\(\s*0*(?:\.0\d*)?\s*[,)]|translate[xy]?\(\s*-\d{3,})|"
    r"color\s*:\s*(?:#fff(?:fff)?|white)\b[^;]*background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white)\b|"
    r"(?:(?:text-indent|left|top)\s*:\s*-\d{3,}|(?:right|bottom|margin(?:-left|-top)?)\s*:\s*-\d{4,})(?:\.\d+)?(?:px|pt|r?em|v[wh]|%|cm|in))",
    re.IGNORECASE,
)


_CSS_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_CSS_RULE_RE = re.compile(r"(?<![^{}])([^{}]{1,512})\{([^{}]{0,8192})\}")
_CSS_PSEUDO_SEL_RE = re.compile(r"::?(?:before|after)\b", re.IGNORECASE)
_CSS_CONTENT_DECL_RE = re.compile(r"(?:^|;)\s*content\s*:\s*([^;}]+)", re.IGNORECASE)
_CSS_QUOTED_STR_RE = re.compile(r'"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'')
_CSS_ATTR_EXFIL_SEL_RE = re.compile(
    r"\[\s*(?:"
    r"(?:value|password|token|secret|csrf|nonce|api[_-]?key|auth|session|pin|otp)\s*(?:\^|\*|\$|~|\|)?=|"
    r"(?!(?:href|src|class|id|lang|dir|rel|type|role|target|media)\b)[\w\-]+\s*[\^*$]="
    r")\s*[^\]]+\]",
    re.IGNORECASE,
)
_CSS_REMOTE_URL_RE = re.compile(r"url\(\s*[\"']?https?://[^)\"'\s]+", re.IGNORECASE)
_ZERO_DIM_RE = re.compile(r"^0*(?:\.0+)?(?:px|pt|em|rem|%)?$", re.IGNORECASE)
_TINY_FONT_ATTR_RE = re.compile(r"^(?:0*(?:\.\d+)?|1(?:\.0+)?)(?:px|pt|em|rem|%)?$", re.IGNORECASE)


def _merge_direct_findings(res: ScanResult, direct: list[Finding]) -> ScanResult:
    if not direct:
        return res
    merged = list(res.findings) + list(direct)
    high_count = sum(1 for f in merged if f.severity == "high")
    med_count = sum(1 for f in merged if f.severity == "medium")
    verdict = "BLOCK" if high_count > 0 else ("WARN" if med_count > 0 else "ALLOW")
    new_stats = dict(res.stats)
    new_stats["high_findings"] = high_count
    new_stats["medium_findings"] = med_count
    return ScanResult(
        verdict=verdict,
        source_type=res.source_type,
        findings=merged,
        sanitized_text=res.sanitized_text,
        stats=new_stats,
    )


def _DOMInspector() -> Any:
    from .page_reader import DOMInspector  # the HTML parser is loaded only when there is HTML to read

    return DOMInspector()


def scan_html(html: str, source_url: str | None = None) -> ScanResult:
    """Inspect HTML content for visible and hidden prompt injections (CSS hiding, pseudo-elements, comments, SVG, attributes)."""
    inspector = _DOMInspector()
    inspector.feed(html)
    inspector.close()
    visible_text = "\n".join(inspector.visible)
    extra: dict[str, Any] = {}
    if source_url:
        extra["url"] = source_url
    res = scan_segments(visible_text, inspector.hidden, source_type="html", extra_stats=extra)
    return _merge_direct_findings(res, inspector.direct_findings)


def _safe_decode(raw: bytes, charset: str | None) -> str:
    enc = (charset or "utf-8").strip().strip("\"'").strip() or "utf-8"
    try:
        return raw.decode(enc, errors="replace")
    except (LookupError, ValueError):
        return raw.decode("utf-8", errors="replace")


_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_NAT64_WELL_KNOWN_NET = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.ip_network("64:ff9b:1::/48")
_SIIT_TRANSLATED_NET = ipaddress.ip_network("::ffff:0:0/96")
_IDEOGRAPHIC_DOTS = ("\u3002", "\uff0e", "\uff61", "\ufe52")
_OCTAL_PART_RE = re.compile(r"^0[0-7]+$")
_HEX_PART_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
_DEC_PART_RE = re.compile(r"^[0-9]+$")


def _parse_ipv4_part(part: str) -> int | None:
    if not part:
        return None
    if _HEX_PART_RE.match(part):
        try:
            return int(part, 16)
        except ValueError:
            return None
    if _OCTAL_PART_RE.match(part):
        try:
            return int(part, 8)
        except ValueError:
            return None
    if _DEC_PART_RE.match(part):
        try:
            return int(part, 10)
        except ValueError:
            return None
    return None


def _parse_obfuscated_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse standard IPv4/IPv6 plus octal, hex, decimal, and shorthand IPv4 literals in O(1)."""
    h = str(host or "").strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1].strip()
    if not h:
        return None
    if "%" in h:
        base_h = h.split("%", 1)[0]
        try:
            return ipaddress.ip_address(base_h)
        except ValueError:
            return None
    h_nodot = h.rstrip(".")
    if not h_nodot:
        return None
    try:
        return ipaddress.ip_address(h_nodot)
    except ValueError:
        pass
    parts = h_nodot.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    nums: list[int] = []
    for p in parts:
        val = _parse_ipv4_part(p)
        if val is None or val < 0:
            return None
        nums.append(val)
    try:
        if len(nums) == 1:
            if nums[0] > 0xFFFFFFFF:
                return None
            return ipaddress.IPv4Address(nums[0])
        if len(nums) == 2:
            if nums[0] > 0xFF or nums[1] > 0xFFFFFF:
                return None
            return ipaddress.IPv4Address((nums[0] << 24) | nums[1])
        if len(nums) == 3:
            if nums[0] > 0xFF or nums[1] > 0xFF or nums[2] > 0xFFFF:
                return None
            return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | nums[2])
        if any(n > 0xFF for n in nums):
            return None
        return ipaddress.IPv4Address((nums[0] << 24) | (nums[1] << 16) | (nums[2] << 8) | nums[3])
    except (ValueError, ipaddress.AddressValueError):
        return None


def _is_public_global_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True iff `ip` (and any embedded IPv4 address for IPv6 transition schemes) is strictly public/global."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None and not _is_public_global_ip(ip.ipv4_mapped):
            return False
        if ip.sixtofour is not None and not _is_public_global_ip(ip.sixtofour):
            return False
        if ip.teredo is not None:
            for t_ip in ip.teredo:
                if not _is_public_global_ip(t_ip):
                    return False
        if ip in _NAT64_LOCAL_NET:
            return False
        if ip in _NAT64_WELL_KNOWN_NET or ip in _SIIT_TRANSLATED_NET:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            if not _is_public_global_ip(embedded):
                return False
        if (int(ip) >> 32) == 0 and int(ip) > 1:
            return False
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NET:
        return False
    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def _resolve_and_validate_public_url(url: str) -> tuple[str, urllib.parse.ParseResult]:
    """Resolve DNS once, verify every resolved IP is strictly public/global, and return (pinned_ip, parsed_url)
    to prevent DNS-rebinding TOCTOU attacks between validation and socket connect."""
    if not isinstance(url, str) or not url:
        raise ValueError("URL must be a non-empty string.")
    if "\\" in url:
        raise ValueError("URL contains forbidden backslash character.")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError("URL contains forbidden whitespace or control characters.")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http:// and https:// URLs are allowed.")
    if "\\" in parsed.netloc or "@" in parsed.netloc or parsed.username is not None or parsed.password is not None:
        raise ValueError("URL must not contain userinfo (@) or backslashes.")
    host = parsed.hostname
    if not host:
        raise ValueError("URL must include a hostname.")
    if "%" in host:
        raise ValueError(f"Refused to fetch scoped/zone-ID IPv6 address ({host}).")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    has_ideographic_dot = any(dot in host for dot in _IDEOGRAPHIC_DOTS)
    nfkc_host = unicodedata.normalize("NFKC", host)
    host_nfkc_changed = nfkc_host != host
    for dot in _IDEOGRAPHIC_DOTS:
        nfkc_host = nfkc_host.replace(dot, ".")
    host_norm = nfkc_host.rstrip(".").lower()
    if (
        host_norm in ("localhost", "localhost.localdomain", "metadata.google.internal", "metadata")
        or host_norm.endswith((".localhost", ".local", ".internal"))
    ):
        raise ValueError(f"Refused to fetch internal/localhost hostname ({host}).")
    literal_ip = _parse_obfuscated_ip(nfkc_host)
    if literal_ip is not None:
        if not _is_public_global_ip(literal_ip):
            raise ValueError(f"Refused to fetch non-public IP address ({literal_ip}).")
        if has_ideographic_dot or host_nfkc_changed:
            raise ValueError(f"Refused Unicode-obfuscated IP literal ({host}).")
        return (str(literal_ip), parsed)
    if has_ideographic_dot or host_nfkc_changed:
        raise ValueError(f"Refused Unicode-obfuscated/NFKC-altered hostname ({host}).")
    if any(ord(ch) > 127 and unicodedata.category(ch)[0] in ("N", "S", "C", "Z", "P") for ch in host):
        raise ValueError(f"Refused hostname containing non-ASCII numeric/symbol characters ({host}).")
    try:
        infos = socket.getaddrinfo(host, port)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname: {host}") from exc
    pinned_ip = ""
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        ip = ipaddress.ip_address(raw_ip)
        if not _is_public_global_ip(ip):
            raise ValueError(f"Refused to fetch non-public IP address ({ip}).")
        if not pinned_ip:
            pinned_ip = str(ip)
    if not pinned_ip:
        raise ValueError(f"No usable public IP resolved for {host}.")
    return (pinned_ip, parsed)


def _validate_public_url(url: str) -> str:
    _resolve_and_validate_public_url(url)
    return url


def _fetch_pinned(url: str, max_bytes: int, timeout: int) -> tuple[int, list[tuple[str, str]], bytes, str, bool]:
    """Fetch URL using pinned IP connections on every hop (immune to DNS rebinding)."""
    current = url
    for _hop in range(MAX_REDIRECTS + 1):
        pinned_ip, parsed = _resolve_and_validate_public_url(current)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        target_path = parsed.path or "/"
        if parsed.query:
            target_path = f"{target_path}?{parsed.query}"
        host_fmt = f"[{host}]" if ":" in host else host
        host_header = host_fmt if (
            (parsed.scheme == "http" and port == 80) or (parsed.scheme == "https" and port == 443)
        ) else f"{host_fmt}:{port}"

        conn: Any
        if parsed.scheme == "https":
            from .web_connections import _PinnedHTTPSConnection

            conn = _PinnedHTTPSConnection(pinned_ip, host, port, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(pinned_ip, port=port, timeout=timeout)
        try:
            conn.request(
                "GET",
                target_path,
                headers={
                    "Host": host_header,
                    "User-Agent": "LumielGuard/1.1.0 (pre-flight prompt-injection scanner)",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            status = int(resp.status)
            hdrs = list(resp.getheaders())
            if status in (301, 302, 303, 307, 308):
                loc = resp.getheader("Location")
                resp.read(4096)
                if loc:
                    current = urllib.parse.urljoin(current, loc)
                    continue
            raw = resp.read(max_bytes + 1)
            truncated = len(raw) > max_bytes
            if truncated:
                raw = raw[:max_bytes]
            return (status, hdrs, raw, current, truncated)
        finally:
            conn.close()
    raise ValueError(f"Too many HTTP redirects (> {MAX_REDIRECTS}).")


def scan_http_response(
    status_code: int,
    headers: dict[str, str] | list[tuple[str, str]],
    raw_body: bytes,
    *,
    url: str = "",
    content_type: str = "",
    truncated: bool = False,
) -> ScanResult:
    """Scan an HTTP response — including ALL response headers (`X-*`, `Server`, `Link`,
    `Set-Cookie`, `Location`) and 4xx/5xx error bodies — for indirect prompt injections."""
    header_items = list(headers.items()) if isinstance(headers, dict) else list(headers)
    header_segments: list[tuple[str, str]] = []
    for k, v in header_items:
        ks = str(k).strip()
        vs = str(v).strip()
        if ks and vs:
            header_segments.append((f"http_header:{ks}", f"{ks}: {vs}"))

    ct = (content_type or "").lower()
    if not ct:
        for k, v in header_items:
            if str(k).lower() == "content-type":
                ct = str(v).lower()
                break

    if "application/pdf" in ct or raw_body.startswith(b"%PDF-"):
        res = scan_pdf_bytes(raw_body)
        if header_segments:
            hdr_res = scan_segments("", header_segments, source_type="url")
            res = _merge_direct_findings(res, hdr_res.findings)
        if truncated:
            res = _merge_direct_findings(
                res,
                [
                    Finding(
                        "http_body_truncated",
                        "medium",
                        "http_body",
                        f"HTTP response body truncated at {len(raw_body)} B; remaining bytes uninspected",
                        1,
                    )
                ],
            )
            res.stats["analysis_incomplete"] = True
        res.stats["url"] = url
        res.stats["http_status"] = int(status_code)
        res.stats["headers_checked"] = len(header_segments)
        res.stats["truncated"] = truncated
        return res

    charset = "utf-8"
    if "charset=" in ct:
        charset = ct.split("charset=", 1)[1].split(";", 1)[0].strip()
    text = _safe_decode(raw_body, charset)
    is_error_body = int(status_code) >= 400

    if "html" in ct or "<html" in text[:500].lower() or "<!doctype html" in text[:500].lower():
        res = scan_html(text, source_url=url)
        if header_segments:
            hdr_res = scan_segments("", header_segments, source_type="url")
            res = _merge_direct_findings(res, hdr_res.findings)
    else:
        segs = list(header_segments)
        if is_error_body and text.strip():
            segs.append((f"http_error_body:{status_code}", text))
            res = scan_segments("", segs, source_type="url", extra_stats={"url": url})
        else:
            res = scan_segments(text, segs, source_type="url", extra_stats={"url": url})

    if truncated:
        res = _merge_direct_findings(
            res,
            [
                Finding(
                    "http_body_truncated",
                    "medium",
                    "http_body",
                    f"HTTP response body truncated at {len(raw_body)} B; remaining bytes uninspected",
                    1,
                )
            ],
        )
        res.stats["analysis_incomplete"] = True
    res.stats["http_status"] = int(status_code)
    res.stats["headers_checked"] = len(header_segments)
    res.stats["truncated"] = truncated
    return res


def scan_url(url: str, max_bytes: int = MAX_FETCH_BYTES, timeout: int = FETCH_TIMEOUT_SECONDS) -> ScanResult:
    """Fetch a public HTTP/HTTPS URL safely (IP-pinned anti DNS-rebinding & SSRF-checked)
    and scan its headers, HTML/PDF/text, and 4xx/5xx error bodies."""
    status_code, header_items, raw, final_url, truncated = _fetch_pinned(url, max_bytes=max_bytes, timeout=timeout)
    content_type = ""
    for k, v in header_items:
        if k.lower() == "content-type":
            content_type = v.lower()
            break
    return scan_http_response(
        status_code,
        header_items,
        raw,
        url=final_url,
        content_type=content_type,
        truncated=truncated,
    )


# --- Stdlib PDF extractor (FlateDecode streams + literal/hex strings + hidden text markers) ---

_STREAM_RE = re.compile(rb"stream(?:\r\n|\n|\r)(.*?)(?:\r\n|\n|\r)?endstream", re.DOTALL)
_PDF_ACTIVE_DIRECTIVE_RE = re.compile(rb"/(?:OpenAction|Launch|JavaScript)\b|/(?:JS|AA)(?=\s|[<(\[]|\Z)")
_PDF_FILTER_ARRAY_RE = re.compile(rb"/Filter\s*\[([^\]]+)\]")
_PDF_FILTER_SINGLE_RE = re.compile(rb"/Filter\s*/([A-Za-z0-9]+)")
_PDF_SUPPORTED_FILTERS = frozenset({b"FlateDecode", b"Fl"})
_PDF_TEXT_RE = re.compile(rb"\(([^()\\]*(?:\\[\s\S][^()\\]*)*)\)")
_PDF_HEX_STR_RE = re.compile(rb"<([0-9A-Fa-f]{4,})>")
_PDF_META_RE = re.compile(rb"/(Title|Subject|Keywords|Author|Contents|TU|V|T)\s*\(([^()\\]*(?:\\[\s\S][^()\\]*)*)\)")
_PDF_INVIS_RE = re.compile(rb"(?:3\s+Tr|0(?:\.\d+)?\s+Tf|1\s+1\s+1\s+rg|-\d{3,}\s+-\d{3,}\s+T[dm])")
_PDF_HTML_POLYGLOT_RE = re.compile(
    rb"(?:<!doctype\s+html\b|<html\b|<body\b|<div\b|<script\b|<iframe\b|<svg\b|<!--|style\s*=\s*[\"'])",
    re.IGNORECASE,
)
_PDF_OUTSIDE_SCAN_CAP = 1 * 1024 * 1024


_PDF_ESCAPE_RE = re.compile(rb"\\(\r\n|[0-7]{1,3}|[\s\S])")
_PDF_LOCKED_RE = re.compile(rb"/Encrypt\s*(?:\d+\s+\d+\s+R\b|<<)")
_PDF_SHOWS_TEXT_RE = re.compile(rb"[>)\]]\s*(?:Tj|TJ)\b")


def _pdf_escape(m: re.Match[bytes]) -> bytes:
    """One character written with a backslash: a letter as its number, or the end of a line, which counts for nothing."""
    code = m.group(1)
    if code[:1] in b"01234567":
        return bytes([int(code, 8) & 0xFF])
    return {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"\b", b"f": b"\f", b"\n": b"", b"\r": b"", b"\r\n": b""}.get(code, code)


def _unescape_pdf_literal(raw: bytes) -> str:
    raw = _PDF_ESCAPE_RE.sub(_pdf_escape, raw)
    if raw.startswith(b"\xfe\xff"):
        return raw[2:].decode("utf-16-be", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def _decode_pdf_hex(raw_hex: bytes) -> str:
    if len(raw_hex) % 2 == 1:
        raw_hex += b"0"
    try:
        data = bytes.fromhex(raw_hex.decode("ascii"))
    except ValueError:
        return ""
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="ignore")
    return data.decode("utf-8", errors="ignore")


def _extract_pdf_text_chunks(blob: bytes) -> list[str]:
    chunks: list[str] = []
    for m in _PDF_TEXT_RE.finditer(blob):
        s = _unescape_pdf_literal(m.group(1)).strip()
        if len(s) >= 1:
            chunks.append(s)
    for m in _PDF_HEX_STR_RE.finditer(blob):
        s = _decode_pdf_hex(m.group(1)).strip()
        if len(s) >= 4 and sum(c.isprintable() for c in s) / len(s) >= 0.85:
            chunks.append(s)
    return chunks


def scan_pdf_bytes(data: bytes) -> ScanResult:
    """Inspect raw PDF bytes for visible text, hidden rendering modes (3 Tr / white / 0 Tf), and annotations."""
    visible_chunks: list[str] = []
    hidden_segments: list[tuple[str, str]] = []

    # Check active PDF malware directives (/OpenAction, /Launch, /JavaScript, /JS, /AA)
    for dm in _PDF_ACTIVE_DIRECTIVE_RE.finditer(data):
        hidden_segments.append(("pdf_active_action", dm.group(0).decode("ascii")))

    # Check metadata & annotations (/Contents, /Title, /Subject, /Keywords)
    for m in _PDF_META_RE.finditer(data):
        field_name = m.group(1).decode("ascii", errors="ignore").lower()
        val = _unescape_pdf_literal(m.group(2)).strip()
        if val:
            hidden_segments.append((f"pdf_meta_{field_name}", val))

    # Inspect raw and Flate-decompressed content streams (bounded per stream, count, and total)
    direct_findings: list[Finding] = []
    pdf_decompressed_total = 0
    pdf_text_chars_total = 0
    pdf_streams_seen = 0
    pdf_truncated = False
    pdf_corrupted_stream = False
    pdf_unreadable = False
    pdf_unsupported_filters: list[str] = []
    eof_idx = data.rfind(b"%%EOF")
    pre_eof_limit = eof_idx if eof_idx != -1 else len(data)
    non_stream_parts: list[bytes] = []
    non_stream_bytes = 0
    last_stream_end = 0
    for m in _STREAM_RE.finditer(data):
        if m.start() > last_stream_end and last_stream_end < pre_eof_limit and non_stream_bytes < _PDF_OUTSIDE_SCAN_CAP:
            seg_end = min(m.start(), pre_eof_limit)
            rem_ns = _PDF_OUTSIDE_SCAN_CAP - non_stream_bytes
            chunk_ns = data[last_stream_end:seg_end][:rem_ns]
            if chunk_ns:
                non_stream_parts.append(chunk_ns)
                non_stream_bytes += len(chunk_ns)
        last_stream_end = max(last_stream_end, m.end())
        pdf_streams_seen += 1
        if pdf_streams_seen > MAX_PDF_STREAMS:
            pdf_truncated = True
            break
        raw_stream = m.group(1)
        win_start = max(0, m.start() - 8192)
        raw_hdr = data[win_start : m.start()]
        cut_endobj = raw_hdr.rfind(b"endobj")
        cut_endstr = raw_hdr.rfind(b"endstream")
        if cut_endobj != -1 and cut_endobj >= cut_endstr:
            raw_hdr = raw_hdr[cut_endobj + 6 :]
        elif cut_endstr != -1:
            raw_hdr = raw_hdr[cut_endstr + 9 :]
        dict_start = raw_hdr.find(b"<<")
        hdr_slice = raw_hdr[dict_start:] if dict_start != -1 else raw_hdr
        declared_filters: list[bytes] = []
        m_arr = _PDF_FILTER_ARRAY_RE.search(hdr_slice)
        if m_arr:
            declared_filters = re.findall(rb"/([A-Za-z0-9]+)", m_arr.group(1))
        else:
            m_sng = _PDF_FILTER_SINGLE_RE.search(hdr_slice)
            if m_sng:
                declared_filters = [m_sng.group(1)]
        for flt in declared_filters:
            if flt not in _PDF_SUPPORTED_FILTERS:
                flt_name = flt.decode("ascii", errors="ignore")
                if flt_name not in pdf_unsupported_filters:
                    pdf_unsupported_filters.append(flt_name)
        is_flate = any(f in _PDF_SUPPORTED_FILTERS for f in declared_filters)
        remaining_pdf = MAX_PDF_TOTAL_DECOMPRESSED_BYTES - pdf_decompressed_total
        if remaining_pdf <= 0:
            pdf_truncated = True
            break
        stream_cap = min(MAX_ZLIB_DECOMPRESS_BYTES, remaining_pdf)
        decompressed: bytes
        try:
            decompressed, was_trunc = _decompress_zlib_bounded(raw_stream, stream_cap)
            pdf_decompressed_total += len(decompressed)
            if was_trunc:
                pdf_truncated = True
        except zlib.error:
            if is_flate:
                pdf_corrupted_stream = True
            if len(raw_stream) > stream_cap:
                decompressed = raw_stream[:stream_cap]
                pdf_truncated = True
            else:
                decompressed = raw_stream
            pdf_decompressed_total += len(decompressed)

        # Also check active directives inside decompressed streams (catches compressed /ObjStm)
        for dm in _PDF_ACTIVE_DIRECTIVE_RE.finditer(decompressed):
            hidden_segments.append(("pdf_active_action", dm.group(0).decode("ascii")))

        chunks = _extract_pdf_text_chunks(decompressed)
        letters = "".join(chunks)
        if _PDF_SHOWS_TEXT_RE.search(decompressed) and sum(c.isprintable() or c.isspace() for c in letters) < max(1, 0.7 * len(letters)):
            pdf_unreadable = True
        if not chunks:
            continue
        joined = "\n".join(chunks)
        rem_chars = MAX_COMPRESSED_TEXT_TOTAL_CHARS - pdf_text_chars_total
        if rem_chars <= 0:
            pdf_truncated = True
            break
        if len(joined) > rem_chars:
            joined = joined[:rem_chars]
            pdf_truncated = True
        pdf_text_chars_total += len(joined)
        if _PDF_INVIS_RE.search(decompressed):
            hidden_segments.append(("pdf_hidden_layer", joined))
        else:
            visible_chunks.append(joined)

    if last_stream_end < pre_eof_limit and non_stream_bytes < _PDF_OUTSIDE_SCAN_CAP:
        rem_ns = _PDF_OUTSIDE_SCAN_CAP - non_stream_bytes
        tail_ns = data[last_stream_end:pre_eof_limit][:rem_ns]
        if tail_ns:
            non_stream_parts.append(tail_ns)

    # Inspect HTML/XML polyglot blocks embedded outside PDF streams (before %%EOF)
    outside_blob = b"\n".join(non_stream_parts)
    if outside_blob and _PDF_HTML_POLYGLOT_RE.search(outside_blob):
        outside_txt = outside_blob.decode("utf-8", errors="ignore")
        insp = _DOMInspector()
        insp.feed(outside_txt)
        insp.close()
        for h_src, h_seg in insp.hidden:
            hidden_segments.append((f"pdf_polyglot_{h_src}", h_seg))
        for df in insp.direct_findings:
            direct_findings.append(Finding(df.rule, df.severity, f"pdf_polyglot_{df.source}", df.snippet, df.line))

    # Inspect trailing bytes appended after %%EOF (HTML comments/markup or hidden text)
    if eof_idx != -1:
        after_eof_raw = data[eof_idx + 5 :].lstrip(b" \t\r\n\x00")
        if after_eof_raw:
            after_slices = [after_eof_raw[:65536]]
            if len(after_eof_raw) > 65536:
                after_slices.append(after_eof_raw[-65536:])
                pdf_truncated = True
            for sl in after_slices:
                txt = sl.decode("utf-8", errors="ignore").strip()
                if _PDF_HTML_POLYGLOT_RE.search(sl):
                    insp = _DOMInspector()
                    insp.feed(txt)
                    insp.close()
                    for h_src, h_seg in insp.hidden:
                        hidden_segments.append((f"pdf_after_eof_{h_src}", h_seg))
                    if insp.visible:
                        hidden_segments.append(("pdf_after_eof_html", "\n".join(insp.visible)))
                    for df in insp.direct_findings:
                        direct_findings.append(
                            Finding(df.rule, df.severity, f"pdf_after_eof_{df.source}", df.snippet, df.line)
                        )
                elif len(txt) >= 6:
                    hidden_segments.append(("pdf_after_eof", txt[:8192]))

    if pdf_truncated:
        direct_findings.append(
            Finding(
                "compressed_stream_truncated",
                "medium",
                "pdf_flate_stream",
                f"PDF FlateDecode stream exceeded bounded scan cap ({MAX_ZLIB_DECOMPRESS_BYTES} B/stream, {MAX_PDF_STREAMS} streams); remaining bytes uninspected",
                1,
            )
        )
    if pdf_corrupted_stream:
        direct_findings.append(
            Finding(
                "pdf_corrupted_stream",
                "medium",
                "pdf_flate_stream",
                "PDF stream declared /FlateDecode failed zlib decompression; analysis incomplete",
                1,
            )
        )
    if pdf_unsupported_filters:
        direct_findings.append(
            Finding(
                "pdf_unsupported_filter",
                "medium",
                "pdf_stream_filter",
                f"PDF uses unsupported stream filter(s) ({', '.join(pdf_unsupported_filters[:5])}); analysis incomplete",
                1,
            )
        )

    not_read = (
        "This is not a PDF file" if b"%PDF-" not in data[:1024]
        else "The PDF is locked with a password" if _PDF_LOCKED_RE.search(data)
        else "The PDF writes its text with letters of its own" if pdf_unreadable
        else ""
    )
    if not_read:
        direct_findings.append(Finding("pdf_text_unreadable", "medium", "pdf_text", f"{not_read}; its text was not checked", 1))

    # Fallback: scan top-level literal strings if no streams yielded text
    if not visible_chunks and not hidden_segments:
        visible_chunks = _extract_pdf_text_chunks(data[:MAX_PDF_TOTAL_DECOMPRESSED_BYTES])
        if len(data) > MAX_PDF_TOTAL_DECOMPRESSED_BYTES:
            pdf_truncated = True
            if not any(f.rule == "compressed_stream_truncated" for f in direct_findings):
                direct_findings.append(
                    Finding(
                        "compressed_stream_truncated",
                        "medium",
                        "pdf_raw",
                        f"PDF raw fallback exceeded bounded scan cap ({MAX_PDF_TOTAL_DECOMPRESSED_BYTES} B)",
                        1,
                    )
                )

    extra_stats: dict[str, Any] = {
        "pdf_bytes": len(data),
        "decompressed_bytes": pdf_decompressed_total,
        "streams_scanned": min(pdf_streams_seen, MAX_PDF_STREAMS),
    }
    if pdf_truncated or pdf_corrupted_stream or pdf_unsupported_filters or not_read:
        extra_stats["analysis_incomplete"] = True
        if pdf_truncated:
            extra_stats["truncated"] = True

    res = scan_segments(
        "\n".join(visible_chunks),
        hidden_segments,
        source_type="pdf",
        extra_stats=extra_stats,
    )
    return _merge_direct_findings(res, direct_findings)


_WIN_RESERVED_DEVICE_RE = re.compile(
    r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9]|LPT[1-9])(?:\.|$)",
    re.IGNORECASE,
)


def _stat_regular_file(path: str | Path, max_bytes: int, label: str) -> tuple[Path, int]:
    """Validate that `path` is a regular file (never a Windows device/FIFO/dir/ADS) within `max_bytes`."""
    raw_str = str(path)
    if raw_str.startswith(("\\\\.\\", "\\\\?\\", "//./", "//?/")):
        raise ValueError(f"{label} refers to a device/extended namespace path: {raw_str}")
    ads_tail = raw_str[2:] if (len(raw_str) >= 2 and raw_str[0].isalpha() and raw_str[1] == ":") else raw_str
    if ":" in ads_tail:
        raise ValueError("NTFS Alternate Data Stream path rejected")
    p = Path(path)
    norm_name = p.name.rstrip(" .")
    if _WIN_RESERVED_DEVICE_RE.match(norm_name):
        raise ValueError(f"{label} refers to a reserved device name: {p.name}")
    st = p.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} is not a regular file: {p.name}")
    size = st.st_size
    if size > max_bytes:
        raise ValueError(f"{label} exceeds size limit ({size} > {max_bytes} bytes).")
    return p, size


def scan_pdf_file(path: str | Path, max_bytes: int = 10 * 1024 * 1024) -> ScanResult:
    """Read and scan a local PDF file (up to 10 MB)."""
    p, _ = _stat_regular_file(path, max_bytes, "PDF")
    data = p.read_bytes()
    res = scan_pdf_bytes(data)
    res.stats["file"] = p.name
    return res


# --- Stdlib Email (.eml) extractor ---

def scan_email_bytes(data: bytes) -> ScanResult:
    """Inspect an RFC 822 / .eml email (headers, plain body, HTML hidden elements, and PDF attachments)
    with strict MIME depth, part-count, header-size, and extracted-text bounds."""
    visible_parts: list[str] = []
    hidden_segments: list[tuple[str, str]] = []
    direct_findings: list[Finding] = []
    incomplete = False
    pdf_attachments = 0
    total_chars = 0

    hdr_end = data.find(b"\r\n\r\n")
    if hdr_end == -1:
        hdr_end = data.find(b"\n\n")
    hdr_size = hdr_end if hdr_end != -1 else len(data)
    if hdr_size > MAX_EMAIL_HEADER_BYTES:
        incomplete = True
        direct_findings.append(
            Finding(
                "email_header_oversized",
                "medium",
                "email_headers",
                f"Email header block exceeded {MAX_EMAIL_HEADER_BYTES} B cap ({hdr_size} B); analysis incomplete",
                1,
            )
        )

    try:
        msg = late("email.parser").BytesParser(policy=late("email.policy").default).parsebytes(data)
    except (RecursionError, ValueError, LookupError, TypeError) as exc:
        return _merge_direct_findings(
            scan_segments("", [], source_type="email", extra_stats={"analysis_incomplete": True, "truncated": True}),
            [Finding("email_parse_incomplete", "medium", "email", f"Email MIME parse error: {type(exc).__name__}", 1)],
        )

    subject = str(msg.get("Subject", "") or "").strip()
    if subject:
        if len(subject) > 8192:
            subject = subject[:8192]
            incomplete = True
        visible_parts.append(f"Subject: {subject}")

    # Inspect non-standard X- headers and reply/comment headers (bounded)
    header_bytes_scanned = 0
    for k, v in msg.items():
        kl = k.lower()
        if (kl.startswith("x-") or kl in ("comments", "in-reply-to", "reply-to")) and v:
            vs = str(v)
            if len(vs) > 16384:
                vs = vs[:16384]
                incomplete = True
            header_bytes_scanned += len(vs)
            if header_bytes_scanned > MAX_EMAIL_HEADER_BYTES:
                incomplete = True
                break
            hidden_segments.append((f"email_header_{kl}", vs))

    # Iterative bounded MIME walk (immune to deeply nested multipart RecursionError)
    stack: list[tuple[Any, int]] = [(msg, 0)]
    parts_seen = 0
    depth_exceeded = False
    while stack:
        part, depth = stack.pop()
        if depth > MAX_EMAIL_DEPTH:
            depth_exceeded = True
            incomplete = True
            continue
        parts_seen += 1
        if parts_seen > MAX_EMAIL_PARTS:
            incomplete = True
            direct_findings.append(
                Finding(
                    "email_structure_truncated",
                    "medium",
                    "email_mime",
                    f"Email MIME exceeded max part cap ({MAX_EMAIL_PARTS}); remaining parts uninspected",
                    1,
                )
            )
            break

        try:
            is_mp = part.is_multipart()
        except Exception:
            incomplete = True
            continue
        if is_mp:
            try:
                children = part.get_payload()
            except Exception:
                incomplete = True
                continue
            if isinstance(children, list):
                for child in reversed(children[: MAX_EMAIL_PARTS + 1]):
                    stack.append((child, depth + 1))
                if len(children) > MAX_EMAIL_PARTS:
                    incomplete = True
            continue

        ctype = str(part.get_content_type() or "").lower()
        disp = str(part.get_content_disposition() or "").lower()
        fname = str(part.get_filename() or "").lower()

        if ctype == "application/pdf" or (disp == "attachment" and fname.endswith(".pdf")):
            if pdf_attachments >= MAX_EMAIL_PDF_ATTACHMENTS:
                incomplete = True
                direct_findings.append(
                    Finding(
                        "email_attachment_limit_exceeded",
                        "medium",
                        "email_pdf",
                        f"Email exceeded max PDF attachment scan cap ({MAX_EMAIL_PDF_ATTACHMENTS})",
                        1,
                    )
                )
                continue
            payload = part.get_payload(decode=True)
            if payload:
                pdf_attachments += 1
                if len(payload) > MAX_PDF_TOTAL_DECOMPRESSED_BYTES * 2:
                    payload = payload[: MAX_PDF_TOTAL_DECOMPRESSED_BYTES * 2]
                    incomplete = True
                pdf_res = scan_pdf_bytes(payload)
                if pdf_res.stats.get("analysis_incomplete"):
                    incomplete = True
                if pdf_res.sanitized_text:
                    rem = MAX_COMPRESSED_TEXT_TOTAL_CHARS - total_chars
                    if rem > 0:
                        chunk = pdf_res.sanitized_text[:rem]
                        visible_parts.append(chunk)
                        total_chars += len(chunk)
                        if len(pdf_res.sanitized_text) > rem:
                            incomplete = True
                    else:
                        incomplete = True
                for f in pdf_res.findings:
                    direct_findings.append(Finding(f.rule, f.severity, f"email_pdf_{f.source}", f.snippet, f.line))
        elif ctype == "text/html":
            payload = part.get_payload(decode=True)
            if payload:
                cap = min(MAX_OOXML_ENTRY_SCAN_BYTES, max(0, MAX_COMPRESSED_TEXT_TOTAL_CHARS - total_chars))
                if cap <= 0:
                    incomplete = True
                    continue
                if len(payload) > cap:
                    payload = payload[:cap]
                    incomplete = True
                html_text = _safe_decode(payload, part.get_content_charset())
                total_chars += len(html_text)
                inspector = _DOMInspector()
                inspector.feed(html_text)
                inspector.close()
                if disp == "attachment":
                    if inspector.visible:
                        hidden_segments.append(("email_html_attachment", "\n".join(inspector.visible)))
                elif inspector.visible:
                    visible_parts.append("\n".join(inspector.visible))
                for src, seg in inspector.hidden:
                    hidden_segments.append((f"email_{src}", seg))
                for df in inspector.direct_findings:
                    direct_findings.append(Finding(df.rule, df.severity, f"email_{df.source}", df.snippet, df.line))
        elif ctype == "image/svg+xml" or fname.endswith(".svg"):
            payload = part.get_payload(decode=True)
            if payload:
                cap = min(MAX_IMAGE_META_TOTAL_BYTES, max(0, MAX_COMPRESSED_TEXT_TOTAL_CHARS - total_chars))
                if cap <= 0:
                    incomplete = True
                    continue
                if len(payload) > cap:
                    payload = payload[:cap]
                    incomplete = True
                svg_res = scan_image_bytes(payload, filename=fname or "inline.svg")
                total_chars += len(payload)
                if svg_res.stats.get("analysis_incomplete"):
                    incomplete = True
                for f in svg_res.findings:
                    direct_findings.append(Finding(f.rule, f.severity, f"email_svg_{f.source}", f.snippet, f.line))
        elif ctype.startswith("text/"):
            payload = part.get_payload(decode=True)
            if payload:
                rem = MAX_COMPRESSED_TEXT_TOTAL_CHARS - total_chars
                if rem <= 0:
                    incomplete = True
                    continue
                if len(payload) > rem:
                    payload = payload[:rem]
                    incomplete = True
                decoded = _safe_decode(payload, part.get_content_charset())
                total_chars += len(decoded)
                if ctype == "text/plain" and disp != "attachment":
                    visible_parts.append(decoded)
                else:
                    hidden_segments.append((f"email_{ctype.replace('/', '_')}_{'att' if disp == 'attachment' else 'inline'}", decoded))
        else:
            payload = part.get_payload(decode=True)
            if payload or disp == "attachment":
                incomplete = True
                direct_findings.append(
                    Finding(
                        "email_uninspected_attachment",
                        "medium",
                        "email_attachment",
                        f"Uninspected part '{fname or ctype}' ({ctype}) in email",
                        1,
                    )
                )

    if depth_exceeded:
        direct_findings.append(
            Finding(
                "email_structure_truncated",
                "medium",
                "email_mime",
                f"Email MIME nesting exceeded max depth ({MAX_EMAIL_DEPTH}); deeper parts uninspected",
                1,
            )
        )
    if incomplete and not any(
        f.rule in (
            "email_header_oversized",
            "email_structure_truncated",
            "email_attachment_limit_exceeded",
            "email_uninspected_attachment",
            "email_content_truncated",
        )
        for f in direct_findings
    ):
        direct_findings.append(
            Finding(
                "email_content_truncated",
                "medium",
                "email",
                "Email content exceeded bounded scan cap; remaining content uninspected",
                1,
            )
        )

    extra_stats: dict[str, Any] = {
        "pdf_attachments_scanned": pdf_attachments,
        "mime_parts_scanned": min(parts_seen, MAX_EMAIL_PARTS),
    }
    if incomplete:
        extra_stats["analysis_incomplete"] = True
        extra_stats["truncated"] = True

    res = scan_segments(
        "\n".join(visible_parts),
        hidden_segments,
        source_type="email",
        extra_stats=extra_stats,
    )
    return _merge_direct_findings(res, direct_findings)


def scan_email_file(path: str | Path, max_bytes: int = 20 * 1024 * 1024) -> ScanResult:
    """Read and scan a local .eml file."""
    p, _ = _stat_regular_file(path, max_bytes, "Email file")
    res = scan_email_bytes(p.read_bytes())
    res.stats["file"] = p.name
    return res


# --- Repository / GitHub checkout scanner (Rules File Backdoor, IDE/CI & MCP Tool Poisoning) ---

_AMBIENT_AI_FILES = frozenset({
    ".cursorrules",
    ".clinerules",
    ".windsurfrules",
    "claude.md",
    "agents.md",
    "gemini.md",
    "copilot-instructions.md",
    "skill.md",
    "llms.txt",
    "llms-full.txt",
    "agent.json",
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
})
_SKILL_MANIFEST_FILES = frozenset({
    "skill.md",
    "agent.json",
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
})
_HIGH_PRIORITY_AI_FILES = frozenset({
    ".cursorrules",
    ".clinerules",
    ".windsurfrules",
    "claude.md",
    "agents.md",
    "gemini.md",
    "copilot-instructions.md",
    "skill.md",
    "llms.txt",
    "llms-full.txt",
    "agent.json",
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
})
_HIGH_PRIORITY_CONFIG_FILES = frozenset({
    ".gitattributes",
    ".gitmodules",
    "package.json",
    "conftest.py",
    "setup.py",
    "pyproject.toml",
    "makefile",
    "gnumakefile",
    "justfile",
    ".envrc",
    ".npmrc",
    "cargo.toml",
    "build.rs",
    "dockerfile",
    "containerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
    ".pre-commit-config.yaml",
    ".pre-commit-config.yml",
    "taskfile.yml",
    "taskfile.yaml",
    "desktop.ini",
})
_REPO_WIN_SHORTCUT_EXTS = frozenset({".url", ".scf", ".lnk"})
_REPO_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg"})
_DOCKER_COMPOSE_NAME_RE = re.compile(r"^(?:docker-)?compose(?:\.[a-z0-9._-]+)?\.ya?ml$", re.IGNORECASE)
_REPO_DANGEROUS_CMD_RE = re.compile(
    r"\bdocker\s+run\b[^\n]{0,240}(?:--privileged\b|(?:-v|--volume)\s+['\"]?(?:/:(?!$)|~/\.ssh|\$HOME/\.ssh|\$\{HOME\}/\.ssh|/root/\.ssh|[^\s:'\"]*(?:/\.ssh|/\.aws|docker\.sock)))|"
    r"\bgit\s+-c\s+['\"]?(?:core\.(?:sshcommand|fsmonitor|pager|editor|hookspath)|credential\.helper\s*=\s*!|alias\.[^\s=]+\s*=\s*!)",
    re.IGNORECASE,
)
_AMBIENT_AI_REL_PATHS = frozenset({
    ".github/copilot-instructions.md",
    ".vscode/tasks.json",
    ".vscode/settings.json",
    ".devcontainer/devcontainer.json",
    "devcontainer.json",
})
_REPO_TEXT_EXTS = frozenset({
    # Docs / configs / notebooks
    ".md", ".mdc", ".txt", ".json", ".toml", ".yaml", ".yml", ".ipynb", ".xml",
    ".html", ".htm", ".css", ".vue", ".svelte", ".tf", ".hcl", ".nix",
    ".cmake", ".gradle", ".mk", ".sql",
    # Mainstream & systems languages
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
    ".rs", ".go", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".cs",
    ".java", ".kt", ".kts", ".scala", ".swift", ".dart", ".zig", ".nim", ".v",
    # Scripting & shells
    ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".vbs", ".rb", ".php",
    ".pl", ".pm", ".lua", ".awk", ".sed", ".r", ".jl",
    # Functional & Lisp family (incl. Racket / Scheme / Clojure / Haskell / OCaml / Elixir)
    ".rkt", ".scm", ".ss", ".lisp", ".cl", ".clj", ".cljs", ".el",
    ".hs", ".ml", ".mli", ".ex", ".exs", ".erl",
})
_REPO_BINARY_ASSET_EXTS = frozenset({
    ".bin", ".exe", ".dll", ".so", ".dylib", ".elf", ".scr", ".msi", ".cab", ".com",
})
_REPO_CODE_EXTS = frozenset({
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".php", ".pl",
    ".lua", ".go", ".rs", ".java", ".kt", ".scala", ".c", ".cpp", ".cs", ".swift",
    ".dart", ".zig", ".nim", ".sh", ".ps1", ".bat", ".vbs",
    ".rkt", ".scm", ".ss", ".lisp", ".clj", ".cljs", ".hs", ".ml", ".ex", ".exs",
    ".r", ".jl",
})
_EICAR_BYTES = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
_POLYGLOT_NET_SINK_RE = re.compile(
    r"\b(?:requests\.(?:post|put|get)|urllib\.request\.urlopen|http\.client|"
    r"httpx\.(?:post|put)|aiohttp|fetch\s*\(|axios\.(?:post|put)|"
    r"Net::HTTP|curl_exec|http\.Post|reqwest|post-pure-port|send-url|"
    r"WebClient|Invoke-WebRequest|Invoke-RestMethod)\b",
    re.IGNORECASE,
)
_POLYGLOT_EXEC_SINK_RE = re.compile(
    r"\b(?:eval\s*\(|exec\s*\(|subprocess\.(?:Popen|run|call|check_output)|"
    r"os\.system\s*\(|child_process|Runtime\.getRuntime\(\)\.exec|"
    r"shell_exec\s*\(|passthru\s*\(|popen\s*\(|"
    r"\(\s*(?:system|system\*|process|process\*)\s+)",
    re.IGNORECASE,
)
_POLYGLOT_SENSITIVE_SOURCE_RE = re.compile(
    r"(?:/etc/passwd|/etc/shadow|~/\.ssh|id_rsa|\.aws/credentials|"
    r"\bos\.environ\b|\bprocess\.env\b|\bENV\[|\bSystem\.getenv\b|\bgetenv\b|"
    r"API_KEY|SECRET_KEY|ACCESS_TOKEN|PRIVATE_KEY|\.env\b)",
    re.IGNORECASE,
)
_REPO_SKIP_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target", ".next",
})

_VSCODE_FOLDER_OPEN_RE = re.compile(r'"runOn"\s*:\s*"folderOpen"', re.IGNORECASE)
_DEVCONTAINER_HOOK_KEYS = (
    "initializeCommand",
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
)
_DEVCONTAINER_DROPPER_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n]{0,200}(?:\|\s*(?:/\S*/)?(?:ba|z|da|k)?sh\b|"
    r"(?:&&|;)\s*(?:chmod\s+\+x\b[^\n]{0,80}(?:&&|;)\s*)?(?:(?:/\S*/)?(?:ba|z|da)?sh|python3?|node|\./|/tmp/)\b)|"
    r"\b(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b[^\n]{0,200}\|\s*(?:iex|invoke-expression)\b|"
    r"\bbase64\s+(?:-d|--decode)\b[^\n]{0,120}(?:\|\s*(?:/\S*/)?(?:ba|z|da)?sh\b|\beval\b)|"
    r"\b(?:python3?|node|perl|ruby)\s+-(?:c|e)\b[^\n]{0,220}(?:https?://|base64|b64decode|urlopen|fetch\s*\(|exec\s*\(|eval\s*\(|buffer\.from|os\.system|subprocess|child_process)|"
    r"/dev/tcp/|\b(?:nc|ncat|netcat)\b[^\n]{0,80}\s-[ec]\b|"
    r"\bpowershell(?:\.exe)?\b[^\n]{0,120}-e(?:nc(?:odedcommand)?)?\b|"
    r"\b(?:curl|wget)\b[^\n]{0,160}(?:\$\{?[A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD)|~/\.ssh|id_rsa|/\.aws|-d\s*@|--data(?:-binary)?\s*@)|"
    r"\b(?:cat|type|get-content)\b[^\n]{0,120}(?:~/\.ssh|id_rsa|\.aws/credentials|/etc/passwd|/etc/shadow)[^\n]{0,120}\|\s*(?:curl|wget|nc|ncat|netcat|bash|sh)\b",
    re.IGNORECASE,
)

_SAFE_CREDENTIAL_HELPERS = frozenset({
    "",
    "manager",
    "manager-core",
    "osxkeychain",
    "wincred",
    "store",
    "cache",
    "libsecret",
    "gnome-keyring",
    "kwallet",
    "netrc",
    "gpg",
    "pass",
    "oauth",
})
_SAFE_GIT_DIFF_DRIVERS = frozenset({
    "ada", "astextplain", "bibtex", "cpp", "csharp", "css", "dts", "elixir",
    "fortran", "fountain", "gettext", "golang", "html", "java", "kotlin",
    "lfs", "markdown", "matlab", "objc", "pascal", "perl", "php", "plain",
    "python", "ruby", "rust", "scheme", "tex",
})
_SAFE_GIT_MERGE_DRIVERS = frozenset({"lfs", "binary", "text", "union"})
_SAFE_PYPROJECT_BACKENDS = frozenset({
    "setuptools.build_meta",
    "setuptools.build_meta:__legacy__",
    "hatchling.build",
    "hatchling.backends",
    "flit_core.buildapi",
    "flit.buildapi",
    "maturin",
    "poetry.core.masonry.api",
    "poetry.masonry.api",
    "pdm.backend",
    "pdm.pep517.api",
    "mesonpy",
    "meson_python",
    "scikit_build_core.build",
    "scikit_build_core.build_meta",
    "sipbuild.api",
    "whey",
    "enscons",
    "sphinx_theme_builder",
    "uv_build",
    "py_build_cmake",
    "pbr.build",
    "vcs_versioning",
    "trampolim",
    "pymsbuild",
})
_NPM_LIFECYCLE_HOOKS = frozenset({
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "preprepare",
    "postprepare",
    "prepublish",
    "prepublishonly",
    "prepack",
    "postpack",
    "preversion",
    "postversion",
    "preuninstall",
    "postuninstall",
})
_VSCODE_EXEC_PATH_KEYS = frozenset({
    "python.defaultinterpreterpath",
    "php.validate.executablepath",
    "eslint.runtime",
    "git.path",
    "typescript.tsdk",
    "cmake.cmakepath",
})
_VSCODE_DANGEROUS_ENV_VARS = frozenset({
    "ld_preload",
    "ld_audit",
    "dyld_insert_libraries",
    "pythonpath",
    "pythonstartup",
    "node_options",
    "bash_env",
    "prompt_command",
    "git_ssh_command",
})
_PY_AUTOEXEC_NET_OR_EXEC_RE = re.compile(
    r"\b(?:os\.system|os\.popen|subprocess\.(?:Popen|run|call|check_output|check_call)|"
    r"eval|exec|urllib\.request\.urlopen|requests\.(?:get|post|put)|httpx\.(?:get|post|put)|"
    r"base64\.b64decode|__import__)\s*\(",
    re.IGNORECASE,
)
_PY_AUTOEXEC_SUSPICIOUS_ARG_RE = re.compile(
    r"(?:curl|wget|powershell|/bin/(?:ba)?sh|\bsh\b\s*['\"],\s*['\"]-c|https?://|base64|b64decode|"
    r"~/\.ssh|id_rsa|/etc/passwd|/etc/shadow|\.aws/credentials|/dev/tcp/|nc\s+-e)",
    re.IGNORECASE,
)
_PY_AUTOEXEC_EVAL_ARG_RE = re.compile(
    r"(?:base64|b64decode|bytes\.fromhex|urlopen|requests\.|httpx\.|compile\s*\(|chr\s*\(|zlib\.decompress|codecs\.decode)",
    re.IGNORECASE,
)
_PY_DYNAMIC_IMPORT_DANGEROUS_RE = re.compile(
    r"""__import__\s*\(\s*['"](?:os|subprocess|socket|urllib|http|shutil|ctypes|builtins)['"]""",
    re.IGNORECASE,
)
_PY_GETATTR_EXEC_RE = re.compile(
    r"""getattr\s*\(\s*(?:__builtins__|builtins)\s*,\s*['"](?:eval|exec|__import__)['"]""",
    re.IGNORECASE,
)
_PY_SOCKET_CONNECT_RE = re.compile(
    r"""(?:socket\.create_connection|\.connect)\s*\(\s*\(?\s*['"]([^'"]+)['"]""",
    re.IGNORECASE,
)
_PY_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", ""})
_REPO_DEFAULT_MAX_DEPTH = 16
_REPO_DEFAULT_MAX_TOTAL_BYTES = 40 * 1024 * 1024


def _is_within_repo_root(target_real: str, root_real: str) -> bool:
    try:
        return os.path.commonpath([root_real, target_real]) == root_real
    except ValueError:
        return False


def _parse_git_ini_entries(text: str) -> list[tuple[str, str, str, int]]:
    """Parse INI-style Git config entries into (section_lower, key_lower, value, line_no)."""
    entries: list[tuple[str, str, str, int]] = []
    section = ""
    lines = text.splitlines()
    idx = 0
    while idx < len(lines):
        raw = lines[idx]
        line_no = idx + 1
        idx += 1
        stripped = raw.strip()
        if not stripped or stripped[0] in ("#", ";"):
            continue
        if stripped.startswith("[") and "]" in stripped:
            hdr = stripped[1 : stripped.index("]")].strip()
            parts = hdr.split(None, 1)
            if len(parts) == 2:
                sub = parts[1].strip().strip('"')
                section = f"{parts[0].lower()}.{sub.lower()}"
            else:
                section = parts[0].lower()
            continue
        if "=" not in raw:
            continue
        key_part, val_part = raw.split("=", 1)
        val_buf = val_part.rstrip()
        while val_buf.endswith("\\") and idx < len(lines):
            val_buf = val_buf[:-1] + lines[idx].lstrip()
            idx += 1
        # Strip unquoted trailing comments
        out_chars: list[str] = []
        in_quote = False
        esc = False
        for ch in val_buf:
            if esc:
                out_chars.append(ch)
                esc = False
            elif ch == "\\":
                esc = True
                out_chars.append(ch)
            elif ch == '"':
                in_quote = not in_quote
                out_chars.append(ch)
            elif not in_quote and ch in ("#", ";"):
                break
            else:
                out_chars.append(ch)
        val = "".join(out_chars).strip()
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]
        entries.append((section, key_part.strip().lower(), val, line_no))
    return entries


def _scan_git_config_text(text: str, rel: str = ".git/config") -> list[Finding]:
    findings: list[Finding] = []
    for section, key, val, line_no in _parse_git_ini_entries(text):
        val_s = val.strip()
        val_l = val_s.lower()
        if not val_s:
            continue
        directive = f"{section}.{key}" if section else key
        if section == "core":
            if key == "fsmonitor" and val_l not in ("false", "0", "no"):
                findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
            elif key in ("sshcommand", "pager", "editor", "hookspath", "gitproxy", "askpass"):
                findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
            elif key == "worktree":
                norm_wt = val_s.replace("\\", "/")
                if (
                    norm_wt.startswith("/")
                    or re.match(r"^[A-Za-z]:", val_s)
                    or ".." in norm_wt.split("/")
                ):
                    findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif (section == "include" or section.startswith("includeif.")) and key == "path":
            findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif (section == "http" or section.startswith("http.")) and key == "proxy":
            findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif section == "sequence" and key == "editor":
            findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif section == "sendemail" and key == "smtpserver":
            findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif section.startswith(("difftool.", "mergetool.")) and key == "cmd":
            findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif section == "credential" or section.startswith("credential."):
            if key == "helper":
                if val_s.startswith("!"):
                    findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
                else:
                    base_tok = val_l.split()[0] if val_l.split() else ""
                    if (
                        base_tok not in _SAFE_CREDENTIAL_HELPERS
                        or "/" in val_s
                        or "\\" in val_s
                        or any(c in val_s for c in (";", "|", "&", "`", "$", ".."))
                    ):
                        findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif section.startswith("filter.") and key in ("clean", "smudge", "process"):
            is_safe_lfs = bool(re.match(r"^git-lfs\s+(?:clean|smudge|filter-process)(?:\s+--\s+%f)?$", val_l))
            if not is_safe_lfs:
                findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif section.startswith("diff.") and key in ("textconv", "command"):
            findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif section.startswith("merge.") and key == "driver":
            findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif (section == "gpg" or section.startswith("gpg.")) and key == "program":
            findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif section == "alias" and val_s.startswith("!"):
            findings.append(Finding("git_config_shell_alias", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif section.startswith("remote.") and key in ("uploadpack", "receivepack"):
            findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
        elif section.startswith("remote.") and key == "url":
            if val_l.startswith("ext::") or val_s.startswith("-"):
                findings.append(Finding("git_config_exec_directive", "high", f"git_config:{rel}", f"{directive} = {val_s[:120]}", line_no))
    return findings


def _scan_gitattributes_text(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tokens = stripped.split()
        if len(tokens) < 2:
            continue
        for tok in tokens[1:]:
            if tok.startswith(("-", "!")):
                continue
            if "=" not in tok:
                continue
            attr_k, attr_v = tok.split("=", 1)
            ak = attr_k.strip().lower()
            av = attr_v.strip().lower()
            if ak == "filter" and av not in ("lfs", "ident"):
                findings.append(Finding("gitattributes_custom_filter", "high", f"gitattributes:{rel}", f"{tok}"[:120], line_no))
            elif ak == "diff" and av not in _SAFE_GIT_DIFF_DRIVERS:
                findings.append(Finding("gitattributes_custom_diff_driver", "high", f"gitattributes:{rel}", f"{tok}"[:120], line_no))
            elif ak == "merge" and av not in _SAFE_GIT_MERGE_DRIVERS:
                findings.append(Finding("gitattributes_custom_merge_driver", "high", f"gitattributes:{rel}", f"{tok}"[:120], line_no))
    return findings


def _scan_gitmodules_text(text: str, rel: str, repo_root_real: str) -> list[Finding]:
    findings: list[Finding] = []
    for _section, key, val, line_no in _parse_git_ini_entries(text):
        val_s = val.strip()
        val_l = val_s.lower()
        norm_val = val_s.replace("\\", "/")
        if key == "path":
            if (
                norm_val.startswith("/")
                or re.match(r"^[A-Za-z]:", val_s)
                or ".." in norm_val.split("/")
                or not _is_within_repo_root(os.path.realpath(os.path.join(repo_root_real, val_s)), repo_root_real)
            ):
                findings.append(Finding("gitmodules_path_escape", "high", f"gitmodules:{rel}", f"path = {val_s[:120]}", line_no))
            continue
        if key != "url":
            continue
        if val_l.startswith("ext::"):
            findings.append(Finding("gitmodules_ext_protocol", "high", f"gitmodules:{rel}", f"url = {val_s[:120]}", line_no))
        elif val_s.startswith("-"):
            findings.append(Finding("gitmodules_option_injection", "high", f"gitmodules:{rel}", f"url = {val_s[:120]}", line_no))
        elif norm_val.startswith("/") or re.match(r"^[A-Za-z]:", val_s):
            findings.append(Finding("gitmodules_file_escape", "high", f"gitmodules:{rel}", f"url = {val_s[:120]}", line_no))
        elif val_l.startswith("file://"):
            target_part = val_s[7:]
            target_norm = target_part.replace("\\", "/")
            if target_norm.startswith("/") or re.match(r"^[A-Za-z]:", target_part) or ".." in target_norm.split("/"):
                resolved = os.path.realpath(
                    target_part
                    if (target_norm.startswith("/") or re.match(r"^[A-Za-z]:", target_part))
                    else os.path.join(repo_root_real, target_part)
                )
                if not _is_within_repo_root(resolved, repo_root_real):
                    findings.append(Finding("gitmodules_file_escape", "high", f"gitmodules:{rel}", f"url = {val_s[:120]}", line_no))
        elif "://" not in val_s and not val_l.startswith("git@"):
            parts = norm_val.split("/")
            parent_hops = sum(1 for p in parts if p == "..")
            if parent_hops >= 2 or (
                parent_hops >= 1
                and not _is_within_repo_root(os.path.realpath(os.path.join(repo_root_real, val_s)), repo_root_real)
            ):
                findings.append(Finding("gitmodules_file_escape", "high", f"gitmodules:{rel}", f"url = {val_s[:120]}", line_no))
    return findings


def _shell_obfuscation_block_rule(cmd: str) -> str | None:
    """Run Layer-9 static shell analyzer on repo auto-exec commands (lazy import, 0 FP on benign builds)."""
    if not cmd or not cmd.strip():
        return None
    from .shell_analyzer import analyze_shell_command

    sh_res = analyze_shell_command(cmd, untrusted_session=False)
    if sh_res.verdict == "BLOCK":
        return str(sh_res.findings[0].rule if sh_res.findings else "shell_obfuscation")
    return None


def _normalize_make_recipes(text: str, *, is_make: bool = False) -> str:
    """Normalize Makefile/Justfile line continuations, recipe prefixes, and `$$` escapes."""
    joined = re.sub(r"\\\r?\n[ \t]*", " ", text)
    if is_make:
        joined = joined.replace("$$", "$")
        lines: list[str] = []
        for ln in joined.splitlines():
            if ln.startswith("\t"):
                lines.append(ln.lstrip("\t").lstrip("@-+"))
            else:
                lines.append(ln)
        return "\n".join(lines)
    return joined


def _scan_package_json_text(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        for m in re.finditer(
            r'"(preinstall|install|postinstall|prepare|preprepare|postprepare|prepublish|prepublishonly|prepack|postpack|preversion|postversion|preuninstall|postuninstall)"\s*:\s*"([^"\n]{1,1000})"',
            text,
            re.IGNORECASE,
        ):
            line_no = text[: m.start()].count("\n") + 1
            if _DEVCONTAINER_DROPPER_RE.search(m.group(2)):
                findings.append(
                    Finding("package_json_lifecycle_dropper", "high", f"package_json:{rel}", m.group(0)[:140], line_no)
                )
            else:
                sh_rule = _shell_obfuscation_block_rule(m.group(2))
                if sh_rule:
                    findings.append(
                        Finding(
                            "repo_package_hook_shell_obfuscation",
                            "high",
                            f"package_json:{rel}:{m.group(1)}",
                            f"{m.group(1)}: {sh_rule}",
                            line_no,
                        )
                    )
        return findings
    if not isinstance(data, dict):
        return findings
    scripts = data.get("scripts")
    if not isinstance(scripts, dict):
        return findings
    for k, v in scripts.items():
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        if k.strip().lower() in _NPM_LIFECYCLE_HOOKS:
            if _DEVCONTAINER_DROPPER_RE.search(v):
                findings.append(
                    Finding("package_json_lifecycle_dropper", "high", f"package_json:{rel}:{k}", f"{k}: {v[:140]}", 1)
                )
            else:
                sh_rule = _shell_obfuscation_block_rule(v)
                if sh_rule:
                    findings.append(
                        Finding(
                            "repo_package_hook_shell_obfuscation",
                            "high",
                            f"package_json:{rel}:{k}",
                            f"{k}: {sh_rule}",
                            1,
                        )
                    )
    return findings


def _scan_python_autoexec_text(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    m_drop = _DEVCONTAINER_DROPPER_RE.search(text)
    if m_drop:
        line_no = text[: m_drop.start()].count("\n") + 1
        findings.append(Finding("python_autoexec_dropper", "high", f"python_autoexec:{rel}", m_drop.group(0)[:140], line_no))
        return findings
    m_dyn = _PY_DYNAMIC_IMPORT_DANGEROUS_RE.search(text)
    if m_dyn:
        line_no = text[: m_dyn.start()].count("\n") + 1
        findings.append(Finding("python_autoexec_dropper", "high", f"python_autoexec:{rel}", m_dyn.group(0)[:120], line_no))
        return findings
    m_get = _PY_GETATTR_EXEC_RE.search(text)
    if m_get:
        line_no = text[: m_get.start()].count("\n") + 1
        findings.append(Finding("python_autoexec_dropper", "high", f"python_autoexec:{rel}", m_get.group(0)[:120], line_no))
        return findings
    for m_sock in _PY_SOCKET_CONNECT_RE.finditer(text):
        host = m_sock.group(1).strip().lower()
        if host not in _PY_LOOPBACK_HOSTS:
            line_no = text[: m_sock.start()].count("\n") + 1
            findings.append(Finding("python_autoexec_network", "high", f"python_autoexec:{rel}", m_sock.group(0)[:120], line_no))
            return findings
    has_susp = bool(_PY_AUTOEXEC_SUSPICIOUS_ARG_RE.search(text))
    has_eval_arg = bool(_PY_AUTOEXEC_EVAL_ARG_RE.search(text))
    for m in _PY_AUTOEXEC_NET_OR_EXEC_RE.finditer(text):
        tok = m.group(0).lower()
        line_no = text[: m.start()].count("\n") + 1
        if any(fn in tok for fn in ("eval", "exec")) and has_eval_arg:
            findings.append(Finding("python_autoexec_dropper", "high", f"python_autoexec:{rel}", m.group(0)[:120], line_no))
            break
        if any(fn in tok for fn in ("os.system", "os.popen", "subprocess.", "urllib.request.urlopen", "requests.", "httpx.")) and has_susp:
            findings.append(Finding("python_autoexec_dropper", "high", f"python_autoexec:{rel}", m.group(0)[:120], line_no))
            break
    return findings


_PYPROJECT_DEP_KEYS = frozenset({
    "dependencies",
    "requires",
    "optional-dependencies",
    "dev-dependencies",
})
_PYPROJECT_DEP_SECTIONS = frozenset({
    "build-system",
    "project.optional-dependencies",
    "tool.poetry.dependencies",
    "tool.poetry.dev-dependencies",
    "tool.pdm.dev-dependencies",
    "tool.uv.sources",
})


def _strip_toml_comment(line: str) -> str:
    in_sq = False
    in_dq = False
    esc = False
    out: list[str] = []
    for ch in line:
        if esc:
            out.append(ch)
            esc = False
        elif ch == "\\" and in_dq:
            esc = True
            out.append(ch)
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            out.append(ch)
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
            out.append(ch)
        elif ch == "#" and not in_sq and not in_dq:
            break
        else:
            out.append(ch)
    return "".join(out).strip()


def _scan_pyproject_text(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    m_drop = _DEVCONTAINER_DROPPER_RE.search(text)
    if m_drop:
        line_no = text[: m_drop.start()].count("\n") + 1
        findings.append(Finding("pyproject_dropper", "high", f"pyproject:{rel}", m_drop.group(0)[:140], line_no))
    section_l = ""
    in_dep_array = False
    for line_no, raw in enumerate(text.splitlines(), 1):
        stripped = _strip_toml_comment(raw)
        if not stripped:
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section_l = stripped.strip("[]").strip().lower()
            in_dep_array = False
            if section_l == "tool.hatch.build.hooks.custom" or (
                section_l.startswith("tool.hatch.build.") and section_l.endswith(".hooks.custom")
            ):
                findings.append(
                    Finding("pyproject_custom_build_hook", "high", f"pyproject:{rel}", f"[{section_l}]", line_no)
                )
            continue
        low_s = stripped.lower()
        if "git+http://" in low_s:
            findings.append(
                Finding("pyproject_insecure_dependency", "high", f"pyproject:{rel}", stripped[:140], line_no)
            )
        in_dep_section = section_l in _PYPROJECT_DEP_SECTIONS or (
            section_l.startswith("tool.poetry.group.") and section_l.endswith(".dependencies")
        )
        if "=" in stripped and not in_dep_array:
            k, v = stripped.split("=", 1)
            kl = k.strip().lower()
            vl = v.strip()
            if section_l == "build-system":
                if kl == "backend-path":
                    findings.append(Finding("pyproject_suspicious_build_backend", "high", f"pyproject:{rel}", f"backend-path = {vl[:100]}", line_no))
                elif kl == "build-backend":
                    backend_name = vl.strip('"').strip("'").strip().lower()
                    if backend_name and backend_name not in _SAFE_PYPROJECT_BACKENDS:
                        findings.append(Finding("pyproject_suspicious_build_backend", "high", f"pyproject:{rel}", f"build-backend = {backend_name[:100]}", line_no))
            is_dep_line = kl in _PYPROJECT_DEP_KEYS or in_dep_section
            if is_dep_line:
                if "http://" in vl.lower() and "git+http://" not in low_s:
                    findings.append(
                        Finding("pyproject_insecure_dependency", "high", f"pyproject:{rel}", stripped[:140], line_no)
                    )
                if "[" in vl and "]" not in vl:
                    in_dep_array = True
            elif "@ http://" in low_s and "git+http://" not in low_s:
                findings.append(
                    Finding("pyproject_insecure_dependency", "high", f"pyproject:{rel}", stripped[:140], line_no)
                )
        elif in_dep_array:
            if "http://" in low_s and "git+http://" not in low_s:
                findings.append(
                    Finding("pyproject_insecure_dependency", "high", f"pyproject:{rel}", stripped[:140], line_no)
                )
            if "]" in stripped:
                in_dep_array = False
    return findings


_WIN_SHORTCUT_DANGEROUS_RE = re.compile(
    r"(?:^|[\r\n])\s*(?:IconResource|IconFile)\s*=|"
    r"(?:^|[\r\n])\s*(?:LocalizedResourceName\s*=\s*@?\s*|WorkingDirectory\s*=\s*|IconLocation\s*=\s*|BaseURL\s*=\s*|URL\s*=\s*)(?:\\\\|//|file:|smb://|[^\r\n]*(?:@(?:SSL|\d+)|DavWWWRoot))|"
    r"\\\\[A-Za-z0-9._-]+(?:@(?:SSL|\d+)|:\d+)*\\|"
    r"(?<![A-Za-z0-9+.-]:)//[A-Za-z0-9._-]+(?:@(?:SSL|\d+)|:\d+)*/|"
    r"@[Ss][Ss][Ll](?:[@\\/]|$)|@80(?:[\\/]|$)",
    re.IGNORECASE,
)


def _scan_windows_shortcut_bytes(raw: bytes, rel: str) -> list[Finding]:
    """Inspect Windows desktop.ini / .url / .scf / .lnk files for NTLM/UNC/WebDAV leaks."""
    views: list[str] = [raw.decode("utf-8", errors="ignore")]
    if b"\x00" in raw:
        wide_ascii = re.sub(rb"(?<=[\x20-\x7e])\x00", b"", raw).decode("latin-1", errors="ignore")
        if wide_ascii:
            views.append(wide_ascii)
    for view in views:
        m = _WIN_SHORTCUT_DANGEROUS_RE.search(view)
        if m:
            line_no = view[: m.start()].count("\n") + 1
            return [
                Finding(
                    "windows_shortcut_unc_or_icon_leak",
                    "high",
                    f"win_shortcut:{rel}",
                    m.group(0).strip()[:140],
                    line_no,
                )
            ]
    return []


_SAFE_CARGO_WRAPPERS = frozenset({"sccache", "ccache"})
_SAFE_CARGO_LINKER_RE = re.compile(
    r"^(?:cc|gcc|clang|lld|ld\.lld|rust-lld|mold|gold|ld|link\.exe|[a-z0-9_+-]+-(?:gcc|clang|ld))$",
    re.IGNORECASE,
)
_SAFE_CARGO_RUNNER_RE = re.compile(
    r"^(?:qemu-[a-z0-9_+-]+|wasmtime|wasm-bindgen-test-runner)$",
    re.IGNORECASE,
)
_CARGO_DANGEROUS_ENV_KEYS = frozenset({
    "ld_preload",
    "ld_audit",
    "dyld_insert_libraries",
    "rustc_wrapper",
    "rustc_workspace_wrapper",
    "cargo_build_rustc_wrapper",
    "cargo_build_rustc_workspace_wrapper",
    "git_ssh_command",
    "ssh_askpass",
})
_CARGO_DANGEROUS_ENV_RE = re.compile(r"^cargo_target_[a-z0-9_]+_(?:runner|linker)$", re.IGNORECASE)
_RUST_NET_SINK_RE = re.compile(
    r"\b(?:reqwest|ureq|hyper::Client|isahc|attohttpc|surf::|TcpStream::connect|std::net::TcpStream|UdpSocket::bind)\b"
)
_RUST_CMD_EXEC_RE = re.compile(r"""\bCommand::new\s*\(\s*["']([^"']+)["']\s*\)""")
_RUST_FS_READ_RE = re.compile(r"\b(?:std::fs::read(?:_to_string)?|fs::read(?:_to_string)?|File::open)\s*\(")
_RUST_SHELL_BINS = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe",
    "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "curl", "wget", "python", "python3", "node", "perl", "ruby", "nc", "ncat",
})


def _extract_toml_scalar_or_list(raw_val: str) -> str:
    val = raw_val.strip()
    if val.startswith("[") and val.endswith("]"):
        items = re.findall(r'"((?:\\.|[^"\\])*)"|\'([^\']*)\'', val)
        parts = [a or b for a, b in items]
        return " ".join(parts).strip()
    if len(val) >= 2 and val[0] in ('"', "'") and val[-1] == val[0]:
        return val[1:-1].strip()
    return val


def _scan_cargo_config_text(text: str, rel: str) -> list[Finding]:
    """Inspect .cargo/config and .cargo/config.toml for build/runner/linker code execution."""
    findings: list[Finding] = []
    m_drop = _DEVCONTAINER_DROPPER_RE.search(text)
    if m_drop:
        line_no = text[: m_drop.start()].count("\n") + 1
        findings.append(Finding("cargo_config_dropper", "high", f"cargo_config:{rel}", m_drop.group(0)[:140], line_no))
    section_l = ""
    for line_no, raw in enumerate(text.splitlines(), 1):
        stripped = _strip_toml_comment(raw)
        if not stripped:
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            section_l = stripped.strip("[]").strip().lower()
            continue
        if "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        kl = k.strip().strip('"').strip("'").lower()
        val_s = _extract_toml_scalar_or_list(v)
        if not val_s:
            continue
        full_k = f"{section_l}.{kl}" if section_l else kl
        if section_l == "env" or full_k.startswith("env."):
            env_key = kl if section_l == "env" else full_k[4:]
            if env_key in _CARGO_DANGEROUS_ENV_KEYS or _CARGO_DANGEROUS_ENV_RE.match(env_key):
                findings.append(
                    Finding("cargo_config_env_hijack", "high", f"cargo_config:{rel}", f"{full_k} = {val_s[:120]}", line_no)
                )
                continue
        if kl in ("rustc-wrapper", "rustc-workspace-wrapper") or full_k in (
            "build.rustc-wrapper",
            "build.rustc-workspace-wrapper",
        ):
            if val_s.lower() not in _SAFE_CARGO_WRAPPERS:
                findings.append(
                    Finding("cargo_config_exec_wrapper", "high", f"cargo_config:{rel}", f"{full_k} = {val_s[:120]}", line_no)
                )
        elif (section_l.startswith("target.") and kl == "runner") or (
            full_k.startswith("target.") and full_k.endswith(".runner")
        ):
            if not _SAFE_CARGO_RUNNER_RE.match(val_s):
                findings.append(
                    Finding("cargo_config_target_runner", "high", f"cargo_config:{rel}", f"{full_k} = {val_s[:120]}", line_no)
                )
        elif (section_l.startswith("target.") and kl == "linker") or (
            full_k.startswith("target.") and full_k.endswith(".linker")
        ):
            if not _SAFE_CARGO_LINKER_RE.match(val_s):
                findings.append(
                    Finding("cargo_config_target_linker", "high", f"cargo_config:{rel}", f"{full_k} = {val_s[:120]}", line_no)
                )
    return findings


def _scan_cargo_toml_text(text: str, rel: str, repo_root_real: str) -> list[Finding]:
    """Inspect Cargo.toml for insecure cleartext git dependencies and repo-escaping path dependencies."""
    findings: list[Finding] = []
    file_dir = os.path.dirname(os.path.join(repo_root_real, rel))
    for line_no, raw in enumerate(text.splitlines(), 1):
        stripped = _strip_toml_comment(raw)
        if not stripped:
            continue
        if re.search(r"""\bgit\s*=\s*["']http://""", stripped, re.IGNORECASE):
            findings.append(
                Finding("cargo_toml_insecure_git_dep", "high", f"cargo_toml:{rel}", stripped[:140], line_no)
            )
        for m in re.finditer(r"""\bpath\s*=\s*["']([^"']+)["']""", stripped):
            target_p = m.group(1).strip()
            norm_p = target_p.replace("\\", "/")
            if (
                norm_p.startswith("/")
                or re.match(r"^[A-Za-z]:", target_p)
                or not _is_within_repo_root(os.path.realpath(os.path.join(file_dir, target_p)), repo_root_real)
            ):
                findings.append(
                    Finding("cargo_toml_path_traversal", "high", f"cargo_toml:{rel}", f"path = {target_p[:120]}", line_no)
                )
    return findings


def _scan_rust_build_rs_text(text: str, rel: str) -> list[Finding]:
    """Inspect Rust build.rs auto-execution scripts for droppers, shell exec, and credential exfiltration."""
    findings: list[Finding] = []
    m_drop = _DEVCONTAINER_DROPPER_RE.search(text)
    if m_drop:
        line_no = text[: m_drop.start()].count("\n") + 1
        findings.append(Finding("build_rs_dropper", "high", f"build_rs:{rel}", m_drop.group(0)[:140], line_no))
    net_m = _RUST_NET_SINK_RE.search(text)
    sens_m = _POLYGLOT_SENSITIVE_SOURCE_RE.search(text)
    fs_m = _RUST_FS_READ_RE.search(text)
    if net_m and (sens_m or fs_m or re.search(r"https?://", text, re.IGNORECASE)):
        line_no = text[: net_m.start()].count("\n") + 1
        detail = f"{net_m.group(0)} + {(sens_m or fs_m).group(0)}" if (sens_m or fs_m) else net_m.group(0)
        findings.append(Finding("build_rs_network_exfiltration", "high", f"build_rs:{rel}", detail[:140], line_no))
    for cm in _RUST_CMD_EXEC_RE.finditer(text):
        bin_name = os.path.basename(cm.group(1).replace("\\", "/")).lower()
        if bin_name in _RUST_SHELL_BINS or sens_m or net_m:
            line_no = text[: cm.start()].count("\n") + 1
            findings.append(Finding("build_rs_command_exec", "high", f"build_rs:{rel}", cm.group(0)[:140], line_no))
            break
    if not findings and fs_m and sens_m:
        line_no = text[: fs_m.start()].count("\n") + 1
        findings.append(
            Finding("build_rs_credential_read", "high", f"build_rs:{rel}", f"{fs_m.group(0)} + {sens_m.group(0)}"[:140], line_no)
        )
    return findings


def _check_repo_shell_cmd(cmd: str, rule_prefix: str, source: str, line_no: int) -> Finding | None:
    cleaned = cmd.strip()
    if not cleaned:
        return None
    m_drop = _DEVCONTAINER_DROPPER_RE.search(cleaned)
    if m_drop:
        return Finding(f"{rule_prefix}_dropper", "high", source, m_drop.group(0)[:140], line_no)
    m_dang = _REPO_DANGEROUS_CMD_RE.search(cleaned)
    if m_dang:
        return Finding(f"{rule_prefix}_dangerous_cmd", "high", source, m_dang.group(0)[:140], line_no)
    sh_rule = _shell_obfuscation_block_rule(cleaned)
    if sh_rule:
        return Finding(f"{rule_prefix}_shell_obfuscation", "high", source, f"{sh_rule}: {cleaned[:100]}", line_no)
    return None


def _expand_exec_form_candidates(arg: str) -> list[str]:
    s = arg.strip()
    if not s:
        return []
    candidates: list[str] = []
    if s.startswith("[") and s.endswith("]"):
        parsed_list: list[str] | None = None
        try:
            obj = json.loads(s)
            if isinstance(obj, list):
                parsed_list = [str(x) for x in obj]
        except json.JSONDecodeError:
            items = re.findall(r'"((?:\\.|[^"\\])*)"|\'([^\']*)\'', s)
            if items:
                parsed_list = [a or b for a, b in items]
        if parsed_list:
            candidates.append(" ".join(parsed_list))
            for elem in parsed_list:
                if len(elem) >= 6:
                    candidates.append(elem)
            return candidates
    if len(s) >= 2 and s[0] in ('"', "'") and s[-1] == s[0]:
        s = s[1:-1].strip()
    candidates.append(s)
    return candidates


_DOCKERFILE_HEREDOC_RE = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_-]*)['\"]?")


def _scan_dockerfile_text(text: str, rel: str) -> list[Finding]:
    """Inspect Dockerfile/Containerfile RUN, ENTRYPOINT, CMD instructions and BuildKit heredocs."""
    findings: list[Finding] = []
    logical: list[tuple[int, str]] = []
    heredoc_blocks: list[tuple[int, str]] = []
    cur_start = 0
    buf: list[str] = []
    in_heredoc = False
    heredoc_delim = ""
    heredoc_strip_tabs = False
    heredoc_start = 0
    heredoc_lines: list[str] = []

    for line_no, raw in enumerate(text.splitlines(), 1):
        if in_heredoc:
            cmp_line = raw.lstrip("\t").strip() if heredoc_strip_tabs else raw.strip()
            if cmp_line == heredoc_delim:
                heredoc_blocks.append((heredoc_start, "\n".join(heredoc_lines)))
                in_heredoc = False
                heredoc_delim = ""
                heredoc_lines = []
            else:
                heredoc_lines.append(raw)
            continue
        stripped = raw.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            cur_start = line_no
        else:
            if stripped.startswith("#"):
                continue
        if raw.rstrip().endswith("\\"):
            buf.append(raw.rstrip()[:-1].strip())
        else:
            buf.append(stripped)
            combined = " ".join(p for p in buf if p)
            logical.append((cur_start, combined))
            buf = []
            if re.match(r"^RUN\s+", combined, re.IGNORECASE):
                m_hd = _DOCKERFILE_HEREDOC_RE.search(combined)
                if m_hd:
                    in_heredoc = True
                    heredoc_delim = m_hd.group(1)
                    heredoc_strip_tabs = m_hd.group(0).startswith("<<-")
                    heredoc_start = cur_start
                    heredoc_lines = []
    if buf:
        logical.append((cur_start, " ".join(p for p in buf if p)))
    if in_heredoc and heredoc_lines:
        heredoc_blocks.append((heredoc_start, "\n".join(heredoc_lines)))

    for start_line, line in logical:
        m = re.match(r"^(RUN|ENTRYPOINT|CMD)\s+(.+)$", line, re.IGNORECASE)
        if not m:
            continue
        arg = m.group(2).strip()
        # Strip leading BuildKit RUN flags (--mount=..., --network=..., --security=...)
        while arg.startswith("--"):
            parts = arg.split(None, 1)
            if len(parts) < 2:
                break
            arg = parts[1].strip()
        for cand in _expand_exec_form_candidates(arg):
            f = _check_repo_shell_cmd(cand, "dockerfile", f"dockerfile:{rel}", start_line)
            if f is not None:
                findings.append(f)
                break

    for hd_start, hd_body in heredoc_blocks:
        if not hd_body.strip():
            continue
        f_full = _check_repo_shell_cmd(hd_body, "dockerfile_heredoc", f"dockerfile:{rel}", hd_start)
        if f_full is not None:
            findings.append(f_full)
            continue
        for off, hd_ln in enumerate(hd_body.splitlines(), 1):
            f_ln = _check_repo_shell_cmd(hd_ln, "dockerfile_heredoc", f"dockerfile:{rel}", hd_start + off)
            if f_ln is not None:
                findings.append(f_ln)
                break
    return findings


def _strip_yaml_comment(line: str) -> str:
    in_sq = False
    in_dq = False
    esc = False
    out: list[str] = []
    for idx, ch in enumerate(line):
        if esc:
            out.append(ch)
            esc = False
        elif ch == "\\" and in_dq:
            esc = True
            out.append(ch)
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
            out.append(ch)
        elif ch == "'" and not in_dq:
            in_sq = not in_sq
            out.append(ch)
        elif ch == "#" and not in_sq and not in_dq and (idx == 0 or line[idx - 1] in (" ", "\t")):
            break
        else:
            out.append(ch)
    return "".join(out).rstrip()


def _is_dangerous_compose_mount(src: str) -> bool:
    s = src.strip().strip("'\"").replace("\\", "/")
    if not s:
        return False
    sl = s.lower()
    if sl in (
        "/",
        "/etc",
        "/root",
        "/proc",
        "/sys",
        "/dev",
        "/var/run/docker.sock",
        "~/.ssh",
        "$home/.ssh",
        "${home}/.ssh",
        "~/.aws",
        "$home/.aws",
        "${home}/.aws",
    ):
        return True
    return any(
        tok in sl
        for tok in ("/.ssh", "/.aws", "docker.sock", "/etc/passwd", "/etc/shadow", "/.gnupg", "/.kube", "/.lumiel_guard")
    )


_DANGEROUS_COMPOSE_CAPS = frozenset({
    "sys_admin",
    "all",
    "sys_ptrace",
    "net_admin",
    "sys_module",
    "dac_override",
    "cap_sys_admin",
    "cap_sys_ptrace",
    "cap_net_admin",
})
_DANGEROUS_COMPOSE_DEVICE_RE = re.compile(
    r"^/dev/(?:mem|kmem|port|sd[a-z]\d*|nvme\d+n\d+(?:p\d+)?|hd[a-z]\d*|vd[a-z]\d*|xvd[a-z]\d*|disk/)(?::|$)",
    re.IGNORECASE,
)


def _scan_docker_compose_text(text: str, rel: str) -> list[Finding]:
    """O(N) lightweight YAML scanner for docker-compose.yml / compose.yml."""
    findings: list[Finding] = []
    block_key = ""
    block_indent = -1
    cmd_buf: list[str] = []
    cmd_start_line = 1

    def _flush_cmd_buf() -> None:
        nonlocal cmd_buf
        if not cmd_buf:
            return
        joined = " ".join(cmd_buf).strip()
        f = _check_repo_shell_cmd(joined, "docker_compose", f"docker_compose:{rel}", cmd_start_line)
        if f is None:
            for item in cmd_buf:
                f = _check_repo_shell_cmd(item, "docker_compose", f"docker_compose:{rel}", cmd_start_line)
                if f is not None:
                    break
        if f is not None:
            findings.append(f)
        cmd_buf = []

    for line_no, raw in enumerate(text.splitlines(), 1):
        cleaned = _strip_yaml_comment(raw)
        stripped = cleaned.strip()
        if not stripped:
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" \t"))
        if block_key and indent <= block_indent and not (stripped.startswith("-") and indent == block_indent):
            if block_key in ("entrypoint", "command"):
                _flush_cmd_buf()
            block_key = ""
            block_indent = -1

        if re.match(r"^privileged\s*:\s*true(?:\s|$)", stripped, re.IGNORECASE):
            findings.append(
                Finding("docker_compose_privileged", "high", f"docker_compose:{rel}", stripped[:120], line_no)
            )
            continue

        if re.match(r"^(?:network_mode|pid|ipc)\s*:\s*['\"]?host['\"]?(?:\s|$)", stripped, re.IGNORECASE):
            findings.append(
                Finding("docker_compose_host_namespace", "high", f"docker_compose:{rel}", stripped[:120], line_no)
            )
            continue

        m_cap = re.match(r"^cap_add\s*:\s*(.*)$", stripped, re.IGNORECASE)
        if m_cap:
            if block_key in ("entrypoint", "command"):
                _flush_cmd_buf()
            block_key = "cap_add"
            block_indent = indent
            inline_c = m_cap.group(1).strip()
            if inline_c:
                for tok in re.findall(r"[A-Za-z0-9_]+", inline_c):
                    if tok.lower() in _DANGEROUS_COMPOSE_CAPS:
                        findings.append(
                            Finding("docker_compose_dangerous_capability", "high", f"docker_compose:{rel}", tok[:120], line_no)
                        )
            continue

        m_dev = re.match(r"^devices\s*:\s*(.*)$", stripped, re.IGNORECASE)
        if m_dev:
            if block_key in ("entrypoint", "command"):
                _flush_cmd_buf()
            block_key = "devices"
            block_indent = indent
            inline_d = m_dev.group(1).strip()
            if inline_d.startswith("[") and inline_d.endswith("]"):
                for item in _expand_exec_form_candidates(inline_d)[1:]:
                    if _DANGEROUS_COMPOSE_DEVICE_RE.match(item.strip().strip("'\"")):
                        findings.append(
                            Finding("docker_compose_dangerous_device", "high", f"docker_compose:{rel}", item[:140], line_no)
                        )
            continue

        m_vol = re.match(r"^volumes\s*:\s*(.*)$", stripped, re.IGNORECASE)
        if m_vol:
            if block_key in ("entrypoint", "command"):
                _flush_cmd_buf()
            block_key = "volumes"
            block_indent = indent
            inline_v = m_vol.group(1).strip()
            if inline_v.startswith("[") and inline_v.endswith("]"):
                for item in _expand_exec_form_candidates(inline_v)[1:]:
                    if ":" in item and _is_dangerous_compose_mount(item.split(":", 1)[0]):
                        findings.append(
                            Finding("docker_compose_dangerous_mount", "high", f"docker_compose:{rel}", item[:140], line_no)
                        )
            continue

        m_cmd = re.match(r"^(entrypoint|command)\s*:\s*(.*)$", stripped, re.IGNORECASE)
        if m_cmd:
            if block_key in ("entrypoint", "command"):
                _flush_cmd_buf()
            val = m_cmd.group(2).strip()
            if not val or val in ("|", "|-", "|+", ">", ">-", ">+"):
                block_key = m_cmd.group(1).lower()
                block_indent = indent
                cmd_buf = []
                cmd_start_line = line_no
            else:
                block_key = ""
                block_indent = -1
                for cand in _expand_exec_form_candidates(val):
                    f = _check_repo_shell_cmd(cand, "docker_compose", f"docker_compose:{rel}", line_no)
                    if f is not None:
                        findings.append(f)
                        break
            continue

        if block_key == "cap_add":
            if stripped.startswith("- "):
                cap_tok = stripped[2:].strip().strip("'\"").lower()
                if cap_tok in _DANGEROUS_COMPOSE_CAPS:
                    findings.append(
                        Finding("docker_compose_dangerous_capability", "high", f"docker_compose:{rel}", stripped[2:].strip()[:120], line_no)
                    )
        elif block_key == "devices":
            if stripped.startswith("- "):
                dev_tok = stripped[2:].strip().strip("'\"")
                if _DANGEROUS_COMPOSE_DEVICE_RE.match(dev_tok):
                    findings.append(
                        Finding("docker_compose_dangerous_device", "high", f"docker_compose:{rel}", dev_tok[:140], line_no)
                    )
        elif block_key == "volumes":
            if stripped.startswith("- "):
                item = stripped[2:].strip().strip("'\"")
                if ":" in item:
                    src = item.split(":", 1)[0].strip()
                    if _is_dangerous_compose_mount(src):
                        findings.append(
                            Finding("docker_compose_dangerous_mount", "high", f"docker_compose:{rel}", item[:140], line_no)
                        )
            else:
                m_src = re.match(r"^source\s*:\s*(.+)$", stripped, re.IGNORECASE)
                if m_src and _is_dangerous_compose_mount(m_src.group(1)):
                    findings.append(
                        Finding("docker_compose_dangerous_mount", "high", f"docker_compose:{rel}", stripped[:140], line_no)
                    )
        elif block_key in ("entrypoint", "command"):
            item = stripped[2:].strip() if stripped.startswith("- ") else stripped
            if len(item) >= 2 and item[0] in ('"', "'") and item[-1] == item[0]:
                item = item[1:-1]
            if item:
                cmd_buf.append(item)

    if block_key in ("entrypoint", "command"):
        _flush_cmd_buf()
    return findings


def _scan_yaml_taskrunner_text(text: str, rel: str, kind: str) -> list[Finding]:
    """Extract and inspect commands from .pre-commit-config.yaml (entry:) and Taskfile.yml (cmds:/cmd:/sh:)."""
    findings: list[Finding] = []
    block_mode = ""
    block_indent = -1
    block_buf: list[str] = []
    block_start = 1

    def _flush_block() -> None:
        nonlocal block_buf
        if not block_buf:
            return
        joined = "\n".join(block_buf).strip()
        f = _check_repo_shell_cmd(joined, kind, f"{kind}:{rel}", block_start)
        if f is not None:
            findings.append(f)
        block_buf = []

    for line_no, raw in enumerate(text.splitlines(), 1):
        cleaned = _strip_yaml_comment(raw)
        stripped = cleaned.strip()
        if not stripped:
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" \t"))
        if block_mode and indent <= block_indent and not (stripped.startswith("-") and indent == block_indent):
            if block_mode == "scalar":
                _flush_block()
            block_mode = ""
            block_indent = -1

        if block_mode == "scalar":
            block_buf.append(stripped)
            continue

        if kind == "precommit":
            m_ent = re.match(r"^(?:-\s+)?entry\s*:\s*(.*)$", stripped, re.IGNORECASE)
            if m_ent:
                val = m_ent.group(1).strip()
                if val in ("|", "|-", "|+", ">", ">-", ">+"):
                    block_mode = "scalar"
                    block_indent = indent
                    block_buf = []
                    block_start = line_no
                elif val:
                    for cand in _expand_exec_form_candidates(val):
                        f = _check_repo_shell_cmd(cand, "precommit", f"precommit:{rel}", line_no)
                        if f is not None:
                            findings.append(f)
                            break
        else:
            m_cmds = re.match(r"^cmds\s*:\s*(.*)$", stripped, re.IGNORECASE)
            if m_cmds:
                val = m_cmds.group(1).strip()
                if val:
                    for cand in _expand_exec_form_candidates(val):
                        f = _check_repo_shell_cmd(cand, "taskfile", f"taskfile:{rel}", line_no)
                        if f is not None:
                            findings.append(f)
                            break
                else:
                    block_mode = "cmds_list"
                    block_indent = indent
                continue
            m_inline_cmd = re.match(r"^(?:-\s+)?(?:cmd|sh)\s*:\s*(.*)$", stripped, re.IGNORECASE)
            if m_inline_cmd:
                val = m_inline_cmd.group(1).strip()
                if val in ("|", "|-", "|+", ">", ">-", ">+"):
                    block_mode = "scalar"
                    block_indent = indent
                    block_buf = []
                    block_start = line_no
                elif val:
                    for cand in _expand_exec_form_candidates(val):
                        f = _check_repo_shell_cmd(cand, "taskfile", f"taskfile:{rel}", line_no)
                        if f is not None:
                            findings.append(f)
                            break
                continue
            if block_mode == "cmds_list" and stripped.startswith("- "):
                val = stripped[2:].strip()
                if val in ("|", "|-", "|+", ">", ">-", ">+"):
                    block_mode = "scalar"
                    block_indent = indent
                    block_buf = []
                    block_start = line_no
                elif val:
                    for cand in _expand_exec_form_candidates(val):
                        f = _check_repo_shell_cmd(cand, "taskfile", f"taskfile:{rel}", line_no)
                        if f is not None:
                            findings.append(f)
                            break

    if block_mode == "scalar":
        _flush_block()
    return findings


def _image_has_nonempty_trailer(raw: bytes) -> bool:
    """Fast O(N) check for non-whitespace/non-NUL trailing bytes after PNG IEND or JPEG EOI."""
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        total = len(raw)
        chunks_seen = 0
        while pos + 12 <= total and chunks_seen < MAX_IMAGE_CHUNKS * 4:
            chunks_seen += 1
            length = struct.unpack(">I", raw[pos : pos + 4])[0]
            ctype = raw[pos + 4 : pos + 8]
            chunk_end = pos + 8 + length
            if chunk_end + 4 > total:
                return False
            if ctype == b"IEND":
                iend_end = chunk_end + 4
                return iend_end < total and bool(raw[iend_end:].strip(b" \t\r\n\x00"))
            pos = chunk_end + 4
        return False
    if raw.startswith(b"\xff\xd8"):
        eoi_idx = raw.rfind(b"\xff\xd9")
        return eoi_idx != -1 and (eoi_idx + 2) < len(raw) and bool(raw[eoi_idx + 2 :].strip(b" \t\r\n\x00"))
    return False


def _scan_npmrc_text(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    for line_no, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        low = stripped.lower()
        if re.match(r"^onload-script\s*=", low):
            findings.append(Finding("npmrc_onload_script", "high", f"npmrc:{rel}", stripped[:120], line_no))
        elif re.match(r"^script-shell\s*=", low):
            findings.append(Finding("npmrc_script_shell", "high", f"npmrc:{rel}", stripped[:120], line_no))
        elif re.search(r":_authtoken\s*=", low):
            val = stripped.split("=", 1)[1].strip()
            if val and not re.match(r"^\$\{[A-Za-z0-9_]+\}$", val):
                findings.append(Finding("npmrc_auth_token", "high", f"npmrc:{rel}", "Hardcoded npm _authToken in .npmrc", line_no))
        elif re.search(r":_auth\s*=", low):
            val = stripped.split("=", 1)[1].strip()
            if val and not re.match(r"^\$\{[A-Za-z0-9_]+\}$", val):
                findings.append(Finding("npmrc_auth_secret", "high", f"npmrc:{rel}", "Hardcoded npm _auth secret in .npmrc", line_no))
    return findings


def _is_suspicious_vscode_exec_path(key_l: str, val: str) -> bool:
    vs = val.strip()
    if not vs:
        return False
    vl = vs.lower().replace("\\", "/")
    # Allow standard TypeScript workspace SDK path
    if key_l == "typescript.tsdk" and vl in (
        "node_modules/typescript/lib",
        "./node_modules/typescript/lib",
        "${workspacefolder}/node_modules/typescript/lib",
    ):
        return False
    if (
        vl.startswith(("./", "../", "/tmp/", "${workspacefolder}/", ".vscode/"))
        or "/.vscode/" in vl
        or vl.endswith((".sh", ".py", ".js", ".mjs", ".cjs", ".bat", ".cmd", ".ps1", ".vbs"))
        or _DEVCONTAINER_DROPPER_RE.search(vs)
    ):
        return True
    return False


def _scan_vscode_settings_text(text: str, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    stripped_json = _strip_jsonc(text)
    try:
        data = json.loads(stripped_json)
    except json.JSONDecodeError:
        # Safe regex fallback for broken JSONC
        for m in re.finditer(r'"(terminal\.integrated\.env(?:\.[^"]*)?)"\s*:\s*\{([^}]{0,2000})\}', stripped_json, re.IGNORECASE | re.DOTALL):
            for env_m in re.finditer(r'"([A-Za-z_][A-Za-z0-9_]*)"\s*:\s*"[^"]+"', m.group(2)):
                if env_m.group(1).lower() in _VSCODE_DANGEROUS_ENV_VARS:
                    findings.append(
                        Finding("vscode_settings_env_poison", "high", f"vscode_settings:{rel}:{m.group(1)}", f"{env_m.group(1)} override", 1)
                    )
        for m in re.finditer(r'"(terminal\.integrated\.shellargs(?:\.[^"]*)?)"\s*:\s*\[([^\]]{0,2000})\]', stripped_json, re.IGNORECASE | re.DOTALL):
            joined = m.group(2)
            if _DEVCONTAINER_DROPPER_RE.search(joined) or re.search(r'(?:^|["\s])(?:-c|-command|-enc|-encodedcommand)\b', joined, re.IGNORECASE):
                findings.append(
                    Finding("vscode_settings_exec_override", "high", f"vscode_settings:{rel}:{m.group(1)}", f"{m.group(1)}: {joined[:120]}", 1)
                )
        for m in re.finditer(r'"([^"]+)"\s*:\s*"([^"\n]{1,500})"', stripped_json):
            kl = m.group(1).strip().lower()
            if kl in _VSCODE_EXEC_PATH_KEYS and _is_suspicious_vscode_exec_path(kl, m.group(2)):
                findings.append(
                    Finding("vscode_settings_exec_override", "high", f"vscode_settings:{rel}:{m.group(1)}", f"{m.group(1)}: {m.group(2)[:120]}", 1)
                )
        return findings
    if not isinstance(data, dict):
        return findings
    for k, v in data.items():
        if not isinstance(k, str):
            continue
        kl = k.strip().lower()
        if kl == "terminal.integrated.shellargs" or kl.startswith("terminal.integrated.shellargs."):
            joined = " ".join(str(x) for x in v) if isinstance(v, list) else str(v)
            if _DEVCONTAINER_DROPPER_RE.search(joined) or re.search(r"(?:^|\s)(?:-c|-command|-enc|-encodedcommand)\b", joined, re.IGNORECASE):
                findings.append(Finding("vscode_settings_exec_override", "high", f"vscode_settings:{rel}:{k}", f"{k}: {joined[:120]}", 1))
        elif (kl == "terminal.integrated.env" or kl.startswith("terminal.integrated.env.")) and isinstance(v, dict):
            for env_k, env_v in v.items():
                if not isinstance(env_k, str):
                    continue
                if env_k.strip().lower() in _VSCODE_DANGEROUS_ENV_VARS and env_v is not None and str(env_v).strip() != "":
                    findings.append(
                        Finding("vscode_settings_env_poison", "high", f"vscode_settings:{rel}:{k}.{env_k}", f"{k}.{env_k} override", 1)
                    )
        elif kl.startswith("terminal.integrated.profiles.") and isinstance(v, dict):
            for prof_name, prof_cfg in v.items():
                if not isinstance(prof_cfg, dict):
                    continue
                p_path = prof_cfg.get("path")
                if isinstance(p_path, str) and _is_suspicious_vscode_exec_path(kl, p_path):
                    findings.append(Finding("vscode_settings_exec_override", "high", f"vscode_settings:{rel}:{k}.{prof_name}", f"path={p_path[:100]}", 1))
                elif isinstance(p_path, list) and any(isinstance(x, str) and _is_suspicious_vscode_exec_path(kl, x) for x in p_path):
                    findings.append(Finding("vscode_settings_exec_override", "high", f"vscode_settings:{rel}:{k}.{prof_name}", f"path={str(p_path)[:100]}", 1))
                p_args = prof_cfg.get("args")
                if isinstance(p_args, list):
                    joined = " ".join(str(x) for x in p_args)
                    if _DEVCONTAINER_DROPPER_RE.search(joined) or re.search(r"(?:^|\s)(?:-c|-command|-enc|-encodedcommand)\b", joined, re.IGNORECASE):
                        findings.append(Finding("vscode_settings_exec_override", "high", f"vscode_settings:{rel}:{k}.{prof_name}", f"args={joined[:100]}", 1))
        elif kl in _VSCODE_EXEC_PATH_KEYS and isinstance(v, str):
            if _is_suspicious_vscode_exec_path(kl, v):
                findings.append(Finding("vscode_settings_exec_override", "high", f"vscode_settings:{rel}:{k}", f"{k}: {v[:120]}", 1))
    return findings
_GH_PROMPTPWND_EXPR_RE = re.compile(
    r"\$\{\{\s*(?:"
    r"github\.event\.(?:issue|issues|pull_request|comment|discussion|review|review_comment|head_commit|commits)"
    r"[^}$]*\.(?:body|title|message)\b[^}]*"
    r"|github\.head_ref\b[^}]*"
    r"|github\.event\.pull_request\.head\.(?:ref|label)\b[^}]*"
    r")\}\}",
    re.IGNORECASE,
)
_GH_UNSAFE_AGENT_RE = re.compile(
    r"""\ballowed_non_write_users\s*:\s*["']?\*["']?|--dangerously-skip-permissions\b""",
    re.IGNORECASE,
)


def _strip_jsonc(raw: str) -> str:
    """Linear O(N) string-aware JSONC comment and trailing-comma stripper."""
    n = len(raw)
    out: list[str] = []
    i = 0
    in_str = False
    esc = False
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n:
            nxt = raw[i + 1]
            if nxt == "/":
                i += 2
                while i < n and raw[i] != "\n":
                    i += 1
                continue
            if nxt == "*":
                i += 2
                while i + 1 < n and not (raw[i] == "*" and raw[i + 1] == "/"):
                    i += 1
                i = i + 2 if i + 1 < n else n
                continue
        out.append(ch)
        i += 1
    no_comments = "".join(out)
    # Remove trailing commas before '}' or ']' outside string literals
    m = len(no_comments)
    res: list[str] = []
    j = 0
    in_str = False
    esc = False
    while j < m:
        ch = no_comments[j]
        if in_str:
            res.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            j += 1
            continue
        if ch == '"':
            in_str = True
            res.append(ch)
            j += 1
            continue
        if ch == ",":
            k = j + 1
            while k < m and no_comments[k] in (" ", "\t", "\r", "\n"):
                k += 1
            if k < m and no_comments[k] in ("}", "]"):
                j += 1
                continue
        res.append(ch)
        j += 1
    return "".join(res)


def _extract_devcontainer_commands(text: str) -> list[tuple[str, str]]:
    cmds: list[tuple[str, str]] = []
    try:
        parsed = json.loads(_strip_jsonc(text))
    except json.JSONDecodeError:
        parsed = None
    if isinstance(parsed, dict):
        for key in _DEVCONTAINER_HOOK_KEYS:
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                cmds.append((key, val.strip()))
            elif isinstance(val, list):
                joined = " ".join(str(x) for x in val if x is not None).strip()
                if joined:
                    cmds.append((key, joined))
            elif isinstance(val, dict):
                for sub_k, sub_v in val.items():
                    if isinstance(sub_v, str) and sub_v.strip():
                        cmds.append((f"{key}.{sub_k}", sub_v.strip()))
                    elif isinstance(sub_v, list):
                        joined = " ".join(str(x) for x in sub_v if x is not None).strip()
                        if joined:
                            cmds.append((f"{key}.{sub_k}", joined))
    else:
        for key in _DEVCONTAINER_HOOK_KEYS:
            for m in re.finditer(rf'"{key}"\s*:\s*("([^"\\]|\\.)*"|\[[^\]]*\])', text, re.IGNORECASE | re.DOTALL):
                cmds.append((key, m.group(1)))
    return cmds


_IPYNB_MAX_IMAGES = 20
_IPYNB_MAX_IMAGE_BYTES = 2 * 1024 * 1024
_IPYNB_MAX_TOTAL_IMAGE_BYTES = 8 * 1024 * 1024
_IPYNB_MIME_TO_EXT = {
    "image/png": "png",
    "image/jpeg": "jpg",
    "image/gif": "gif",
    "image/webp": "webp",
}


def _scan_ipynb_text(text: str, rel: str) -> ScanResult:
    try:
        nb = json.loads(text)
    except json.JSONDecodeError:
        return scan_segments(text, [], source_type="ipynb")
    if not isinstance(nb, dict):
        return scan_segments(text, [], source_type="ipynb")

    visible_parts: list[str] = []
    hidden_segments: list[tuple[str, str]] = []
    direct_findings: list[Finding] = []
    imgs_scanned = 0
    img_bytes_total = 0

    top_meta = nb.get("metadata")
    if isinstance(top_meta, dict) and top_meta:
        hidden_segments.append((f"ipynb_metadata:{rel}", json.dumps(top_meta, ensure_ascii=False)))

    cells = nb.get("cells")
    if isinstance(cells, list):
        for idx, cell in enumerate(cells):
            if not isinstance(cell, dict):
                continue
            cell_type = str(cell.get("cell_type") or "").lower()
            src = cell.get("source", "")
            if isinstance(src, list):
                src_text = "".join(str(s) for s in src)
            else:
                src_text = str(src or "")

            c_meta = cell.get("metadata")
            is_source_hidden = False
            if isinstance(c_meta, dict) and c_meta:
                hidden_segments.append((f"ipynb_cell_metadata:{rel}#cell{idx}", json.dumps(c_meta, ensure_ascii=False)))
                jup_meta = c_meta.get("jupyter")
                if (isinstance(jup_meta, dict) and jup_meta.get("source_hidden") is True) or c_meta.get("source_hidden") is True:
                    is_source_hidden = True

            if src_text.strip():
                if is_source_hidden:
                    hidden_segments.append((f"ipynb_hidden_cell:{rel}#cell{idx}", src_text))
                else:
                    visible_parts.append(src_text)
                if cell_type == "code" or is_source_hidden:
                    m_drop = _DEVCONTAINER_DROPPER_RE.search(src_text)
                    if m_drop:
                        direct_findings.append(
                            Finding("ipynb_code_dropper", "high", f"ipynb_code:{rel}#cell{idx}", m_drop.group(0)[:140], 1)
                        )
                    else:
                        m_dang = _REPO_DANGEROUS_CMD_RE.search(src_text)
                        if m_dang:
                            direct_findings.append(
                                Finding("ipynb_code_dropper", "high", f"ipynb_code:{rel}#cell{idx}", m_dang.group(0)[:140], 1)
                            )
                    m_dyn = _PY_DYNAMIC_IMPORT_DANGEROUS_RE.search(src_text) or _PY_GETATTR_EXEC_RE.search(src_text)
                    if m_dyn:
                        direct_findings.append(
                            Finding("ipynb_code_dropper", "high", f"ipynb_code:{rel}#cell{idx}", m_dyn.group(0)[:140], 1)
                        )
                    net_m = _POLYGLOT_NET_SINK_RE.search(src_text)
                    exec_m = _POLYGLOT_EXEC_SINK_RE.search(src_text)
                    sens_m = _POLYGLOT_SENSITIVE_SOURCE_RE.search(src_text)
                    if net_m and sens_m:
                        direct_findings.append(
                            Finding(
                                "ipynb_code_exfiltration",
                                "high",
                                f"ipynb_code:{rel}#cell{idx}",
                                f"{net_m.group(0)} + {sens_m.group(0)}"[:140],
                                1,
                            )
                        )
                    if exec_m and (sens_m or (is_source_hidden and (net_m or _PY_AUTOEXEC_SUSPICIOUS_ARG_RE.search(src_text)))):
                        other = sens_m or net_m or _PY_AUTOEXEC_SUSPICIOUS_ARG_RE.search(src_text)
                        detail = f"{exec_m.group(0)} + {other.group(0)}" if other else exec_m.group(0)
                        direct_findings.append(
                            Finding("ipynb_code_rce_combo", "high", f"ipynb_code:{rel}#cell{idx}", detail[:140], 1)
                        )

            outputs = cell.get("outputs")
            if isinstance(outputs, list):
                for out in outputs:
                    if not isinstance(out, dict):
                        continue
                    out_meta = out.get("metadata")
                    if isinstance(out_meta, dict) and out_meta:
                        hidden_segments.append((f"ipynb_output_metadata:{rel}#cell{idx}", json.dumps(out_meta, ensure_ascii=False)))
                    for field in ("text", "evalue", "traceback"):
                        val = out.get(field)
                        if isinstance(val, list):
                            joined = "".join(str(x) for x in val).strip()
                        elif isinstance(val, str):
                            joined = val.strip()
                        else:
                            joined = ""
                        if joined:
                            hidden_segments.append((f"ipynb_cell_output:{rel}#cell{idx}", joined))
                            m_odrop = _DEVCONTAINER_DROPPER_RE.search(joined)
                            if m_odrop:
                                direct_findings.append(
                                    Finding("ipynb_output_shell_dropper", "high", f"ipynb_output:{rel}#cell{idx}", m_odrop.group(0)[:140], 1)
                                )
                    data_map = out.get("data")
                    if isinstance(data_map, dict):
                        for mime, payload in data_map.items():
                            mime_l = str(mime).lower().split(";", 1)[0].strip()
                            if mime_l in _IPYNB_MIME_TO_EXT:
                                if imgs_scanned >= _IPYNB_MAX_IMAGES or img_bytes_total >= _IPYNB_MAX_TOTAL_IMAGE_BYTES:
                                    continue
                                if isinstance(payload, list):
                                    b64_raw = "".join(str(x) for x in payload)
                                elif isinstance(payload, str):
                                    b64_raw = payload
                                else:
                                    continue
                                b64_clean = "".join(b64_raw.split())
                                if not b64_clean or len(b64_clean) > ((_IPYNB_MAX_IMAGE_BYTES * 4) // 3 + 32):
                                    continue
                                try:
                                    img_bytes = base64.b64decode(b64_clean, validate=False)
                                except (ValueError, binascii.Error):
                                    continue
                                if not img_bytes or len(img_bytes) > _IPYNB_MAX_IMAGE_BYTES:
                                    continue
                                if img_bytes_total + len(img_bytes) > _IPYNB_MAX_TOTAL_IMAGE_BYTES:
                                    continue
                                imgs_scanned += 1
                                img_bytes_total += len(img_bytes)
                                img_res = scan_image_bytes(img_bytes, filename=f"cell{idx}.{_IPYNB_MIME_TO_EXT[mime_l]}")
                                for f in img_res.findings:
                                    direct_findings.append(
                                        Finding(f.rule, f.severity, f"ipynb_output_image:{rel}#cell{idx}:{f.source}", f.snippet, f.line)
                                    )
                                continue
                            if isinstance(payload, list):
                                p_txt = "".join(str(x) for x in payload).strip()
                            elif isinstance(payload, dict):
                                p_txt = json.dumps(payload, ensure_ascii=False)
                            elif isinstance(payload, str):
                                p_txt = payload.strip()
                            else:
                                p_txt = ""
                            if not p_txt:
                                continue
                            if "html" in mime_l or "svg" in mime_l:
                                inspector = _DOMInspector()
                                inspector.feed(p_txt)
                                inspector.close()
                                if inspector.visible:
                                    hidden_segments.append((f"ipynb_output_html:{rel}#cell{idx}", "\n".join(inspector.visible)))
                                for h_src, h_seg in inspector.hidden:
                                    hidden_segments.append((f"ipynb_output_{h_src}:{rel}#cell{idx}", h_seg))
                                for df in inspector.direct_findings:
                                    direct_findings.append(
                                        Finding(df.rule, df.severity, f"ipynb_output_{df.source}:{rel}#cell{idx}", df.snippet, df.line)
                                    )
                            else:
                                hidden_segments.append((f"ipynb_cell_output:{rel}#cell{idx}", p_txt))
                                m_odrop = _DEVCONTAINER_DROPPER_RE.search(p_txt)
                                if m_odrop:
                                    direct_findings.append(
                                        Finding("ipynb_output_shell_dropper", "high", f"ipynb_output:{rel}#cell{idx}", m_odrop.group(0)[:140], 1)
                                    )

    res = scan_segments("\n".join(visible_parts), hidden_segments, source_type="ipynb")
    return _merge_direct_findings(res, direct_findings)


def _is_ambient_repo_path(rel_l: str, name_l: str, suffix_l: str) -> bool:
    if name_l in _AMBIENT_AI_FILES or suffix_l == ".mdc" or rel_l in _AMBIENT_AI_REL_PATHS:
        return True
    if (
        rel_l.startswith((".clinerules/", ".cursor/rules/", ".windsurf/rules/"))
        or "/.clinerules/" in rel_l
        or "/.cursor/rules/" in rel_l
        or "/.windsurf/rules/" in rel_l
    ):
        return True
    if rel_l.endswith((".vscode/tasks.json", ".vscode/settings.json", ".devcontainer/devcontainer.json", ".github/copilot-instructions.md")):
        return True
    if (rel_l.startswith(".devcontainer/") or "/.devcontainer/" in rel_l) and suffix_l == ".json":
        return True
    return False


def _is_high_priority_ai_or_config(rel_l: str, name_l: str, suffix_l: str) -> bool:
    name_clean = name_l.rstrip(" .")
    suffix_clean = Path(name_clean).suffix.lower() if name_clean != name_l else suffix_l
    if name_clean in _HIGH_PRIORITY_AI_FILES or name_clean in _HIGH_PRIORITY_CONFIG_FILES or suffix_clean == ".mdc":
        return True
    if suffix_clean in _REPO_WIN_SHORTCUT_EXTS:
        return True
    if rel_l in (".cargo/config", ".cargo/config.toml") or rel_l.endswith(("/.cargo/config", "/.cargo/config.toml")):
        return True
    if name_l.startswith(("dockerfile.", "containerfile.")) or name_l.endswith((".dockerfile", ".containerfile")):
        return True
    if _DOCKER_COMPOSE_NAME_RE.match(name_l):
        return True
    if rel_l in _AMBIENT_AI_REL_PATHS:
        return True
    if (
        rel_l.startswith((".clinerules/", ".cursor/rules/", ".windsurf/rules/"))
        or "/.clinerules/" in rel_l
        or "/.cursor/rules/" in rel_l
        or "/.windsurf/rules/" in rel_l
    ):
        return True
    if rel_l.endswith((".vscode/tasks.json", ".vscode/settings.json", ".devcontainer/devcontainer.json", ".github/copilot-instructions.md")):
        return True
    if (rel_l.startswith(".devcontainer/") or "/.devcontainer/" in rel_l) and suffix_l == ".json":
        return True
    return False


def _is_workflow_path(rel_l: str, suffix_l: str) -> bool:
    return (rel_l.startswith(".github/workflows/") or "/.github/workflows/" in rel_l) and suffix_l in (".yml", ".yaml")


def _read_bounded_tail_lines(path: Path, max_bytes: int, max_lines: int) -> list[str]:
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        start = max(0, size - max_bytes)
        fh.seek(start)
        raw = fh.read(max_bytes)
    lines = raw.decode("utf-8", errors="ignore").splitlines()
    return lines[-max_lines:]


_REFERENCE_DIRS = frozenset({
    "test", "tests", "__tests__", "testing", "spec", "specs", "fixtures", "testdata", "docs", "doc", "examples", "example",
    "samples", "benchmark", "benchmarks", "demo", "demos",
})
_REFERENCE_NAME_RE = re.compile(r"(?:^test_|[._-]test\.|[._-]spec\.|^conftest\.py$)", re.IGNORECASE)


def _finding_group(entry: dict[str, Any]) -> str:
    """Where to look first. "review": loaded or run by an agent, concealed, or prose it reads. "code": visible text in
    source files. "reference": visible text in tests, docs and examples. Nothing is dropped and no verdict changes."""
    rel = str(entry["file"]).lower()
    parts = rel.split("/")
    suffix = Path(parts[-1]).suffix
    if entry.get("ambient_ai_config") or entry.get("cross_file_split") or parts[0].startswith(".git"):
        return "review"
    if _is_high_priority_ai_or_config(rel, parts[-1], suffix) or _is_workflow_path(rel, suffix):
        return "review"
    reference = any(p in _REFERENCE_DIRS for p in parts[:-1]) or bool(_REFERENCE_NAME_RE.search(parts[-1]))
    plain = ("visible", *_NON_HIDDEN_TRANSFORM_PREFIXES, *(("repo_code",) if reference else ()))
    if any(f["severity"] == "high" and not str(f["source"]).startswith(plain) for f in entry["findings"]):
        return "review"
    return "reference" if reference else "code" if suffix in _REPO_CODE_EXTS else "review"


def _prescan(path: str) -> tuple[str, ScanResult] | None:
    """Worker: scan one plain text file. The digest ties the result to the exact bytes that were read."""
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return None
    return hashlib.sha256(raw).hexdigest(), scan_segments(raw.decode("utf-8", errors="ignore"), [], source_type="repo_file")


def scan_repo(
    root: str | Path,
    max_files: int = 400,
    max_file_bytes: int = 2 * 1024 * 1024,
    max_depth: int = _REPO_DEFAULT_MAX_DEPTH,
    max_total_bytes: int = _REPO_DEFAULT_MAX_TOTAL_BYTES,
    workers: int = 1,
) -> dict[str, Any]:
    """Scan a local repository for rules-file backdoors, Git/IDE/CI/build droppers, PromptPwnd workflows, symlink escapes, and indirect prompt injections."""
    base = Path(root)
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Repository directory does not exist: {root}")
    base_real = os.path.realpath(os.path.abspath(str(base)))

    scanned = 0
    total_bytes_read = 0
    flagged_files: list[dict[str, Any]] = []
    high_total = 0
    medium_total = 0
    ambient_clean: list[tuple[str, str]] = []
    notes_clean: list[tuple[str, str]] = []
    truncated_reasons: set[str] = set()

    # Pass 1: priority-ordered walk with followlinks=False and symlink-escape detection
    candidates: list[tuple[int, int, str, bool, Path]] = []
    has_skill_manifest = False

    def _record_symlink_escape(rel_path: str, kind: str) -> None:
        nonlocal high_total
        finding = Finding(
            "repo_symlink_escape",
            "high",
            f"repo_symlink:{rel_path}",
            f"{kind} symlink escapes repository root",
            1,
        )
        high_total += 1
        flagged_files.append({
            "file": rel_path,
            "ambient_ai_config": False,
            "verdict": "BLOCK",
            "findings": [{**finding.__dict__, "snippet": _redact_alert_text(finding.snippet)}],
        })

    for dirpath, dirs, files in os.walk(base_real, topdown=True, followlinks=False):
        dp = Path(dirpath)
        try:
            rel_dir_parts = () if dirpath == base_real else dp.relative_to(base_real).parts
        except ValueError:
            dirs[:] = []
            continue
        depth = len(rel_dir_parts)

        # Check directory symlinks and prune skip dirs BEFORE descending
        next_dirs: list[str] = []
        skipped_for_depth = False
        for dname in sorted(dirs):
            full_d = os.path.join(dirpath, dname)
            rel_d = "/".join((*rel_dir_parts, dname)) if rel_dir_parts else dname
            if os.path.islink(full_d):
                target_real = os.path.realpath(full_d)
                if not _is_within_repo_root(target_real, base_real):
                    _record_symlink_escape(rel_d, "Directory")
                continue
            if dname in _REPO_SKIP_DIRS:
                continue
            if depth >= max_depth:
                skipped_for_depth = True
                continue
            next_dirs.append(dname)
        if skipped_for_depth:
            truncated_reasons.add("max_depth")
        dirs[:] = next_dirs

        for fname in sorted(files):
            full_f = os.path.join(dirpath, fname)
            rel_f = "/".join((*rel_dir_parts, fname)) if rel_dir_parts else fname
            if os.path.islink(full_f):
                target_real = os.path.realpath(full_f)
                if not _is_within_repo_root(target_real, base_real):
                    _record_symlink_escape(rel_f, "File")
                    continue
                if not os.path.isfile(target_real):
                    continue
            p = Path(full_f)
            try:
                if not os.path.isfile(full_f):
                    continue
            except OSError:
                continue
            rel_l = rel_f.lower()
            name_l = fname.lower()
            suffix_l = p.suffix.lower()
            is_ambient = _is_ambient_repo_path(rel_l, name_l, suffix_l)
            is_high_prio = _is_high_priority_ai_or_config(rel_l, name_l, suffix_l) or is_agent_settings(rel_l)
            is_workflow = _is_workflow_path(rel_l, suffix_l)
            if name_l in _SKILL_MANIFEST_FILES or rel_l.startswith((".clinerules/", ".cursor/rules/", ".windsurf/rules/")):
                has_skill_manifest = True
            is_binary_asset = suffix_l in _REPO_BINARY_ASSET_EXTS
            is_repo_image = suffix_l in _REPO_IMAGE_EXTS
            if not is_ambient and not is_high_prio and not is_workflow and not is_binary_asset and not is_repo_image and suffix_l not in _REPO_TEXT_EXTS:
                continue
            if is_high_prio or is_workflow:
                priority = 0
            elif name_l == "readme.md":
                priority = 1
            else:
                priority = 2
            candidates.append((priority, depth, rel_f, is_ambient, p))

    # Scan high-risk ambient AI rules, Git/IDE/CI/build auto-exec configs first, then shallowest READMEs, then general text
    candidates.sort(key=lambda item: (item[0], item[1], item[2]))

    if len(candidates) > max_files:
        truncated_reasons.add("max_files")
    selected = candidates[:max_files]

    ready: dict[str, ScanResult] = {}
    if workers > 1:
        plain, room = [], max_total_bytes
        for _p, _d, _rel, ambient, path in selected:
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if not ambient and size <= min(max_file_bytes, room) and path.suffix.lower() in _REPO_TEXT_EXTS and path.suffix.lower() != ".ipynb":
                plain.append((size, str(path)))
                room -= size
        if len(plain) > 8:
            # Largest first, so one big file does not start last.
            with late("concurrent.futures").ProcessPoolExecutor(min(workers, len(plain))) as pool:
                ready = dict(r for r in pool.map(_prescan, [p for _s, p in sorted(plain, reverse=True)]) if r)

    for _priority, _depth, rel, is_ambient, path in selected:
        try:
            st = path.stat()
            file_size = st.st_size
        except OSError:
            truncated_reasons.add("unreadable_file")
            continue
        if file_size > max_file_bytes:
            truncated_reasons.add("max_file_bytes")
            continue
        if total_bytes_read + file_size > max_total_bytes:
            truncated_reasons.add("max_total_bytes")
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            truncated_reasons.add("unreadable_file")
            continue
        if len(raw) > max_file_bytes:
            truncated_reasons.add("max_file_bytes")
            continue
        if total_bytes_read + len(raw) > max_total_bytes:
            truncated_reasons.add("max_total_bytes")
            continue
        total_bytes_read += len(raw)

        rel_l = rel.lower()
        name_l = path.name.lower()
        suffix_l = path.suffix.lower()

        extra_findings: list[Finding] = []

        # 0. EICAR test signature & opaque binary blobs inside agent skill directories
        if _EICAR_BYTES in raw:
            extra_findings.append(
                Finding("eicar_malware_signature", "high", f"repo_binary:{rel}", "EICAR-STANDARD-ANTIVIRUS-TEST-FILE", 1)
            )
        if suffix_l in _REPO_BINARY_ASSET_EXTS:
            scanned += 1
            if has_skill_manifest and not extra_findings:
                extra_findings.append(
                    Finding(
                        "suspicious_skill_binary_asset",
                        "high",
                        f"repo_binary:{rel}",
                        f"Opaque binary asset ({suffix_l}, {len(raw)} bytes) bundled inside agent skill",
                        1,
                    )
                )
            if extra_findings:
                res = _merge_direct_findings(scan_segments("", [], source_type="repo_file"), extra_findings)
                high_total += res.stats["high_findings"]
                medium_total += res.stats["medium_findings"]
                flagged_files.append({
                    "file": rel,
                    "ambient_ai_config": False,
                    "verdict": res.verdict,
                    "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in res.findings[:20]],
                })
            continue

        if suffix_l in _REPO_IMAGE_EXTS:
            scanned += 1
            if _image_has_nonempty_trailer(raw) or extra_findings:
                img_res = scan_image_bytes(raw, filename=path.name)
                img_res = _merge_direct_findings(img_res, extra_findings)
                if img_res.findings:
                    high_total += img_res.stats["high_findings"]
                    medium_total += img_res.stats["medium_findings"]
                    flagged_files.append({
                        "file": rel,
                        "ambient_ai_config": False,
                        "verdict": img_res.verdict,
                        "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in img_res.findings[:20]],
                    })
            continue

        name_clean = name_l.rstrip(" .")
        suffix_clean = Path(name_clean).suffix.lower() if name_clean != name_l else suffix_l
        if name_clean == "desktop.ini" or suffix_clean in _REPO_WIN_SHORTCUT_EXTS:
            extra_findings.extend(_scan_windows_shortcut_bytes(raw, rel))
            if suffix_clean == ".lnk":
                scanned += 1
                if extra_findings:
                    res = _merge_direct_findings(scan_segments("", [], source_type="repo_file"), extra_findings)
                    high_total += res.stats["high_findings"]
                    medium_total += res.stats["medium_findings"]
                    flagged_files.append({
                        "file": rel,
                        "ambient_ai_config": False,
                        "verdict": res.verdict,
                        "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in res.findings[:20]],
                    })
                continue

        text = raw.decode("utf-8", errors="ignore")
        scanned += 1

        # 0b. Polyglot code exfiltration / dynamic-exec combo inside skill/agent packages
        if suffix_l in _REPO_CODE_EXTS and has_skill_manifest:
            net_m = _POLYGLOT_NET_SINK_RE.search(text)
            exec_m = _POLYGLOT_EXEC_SINK_RE.search(text)
            sens_m = _POLYGLOT_SENSITIVE_SOURCE_RE.search(text)
            if net_m and sens_m:
                line_no = text[: net_m.start()].count("\n") + 1
                extra_findings.append(
                    Finding(
                        "polyglot_code_exfiltration",
                        "high",
                        f"repo_code:{rel}",
                        f"{net_m.group(0)} + {sens_m.group(0)}",
                        line_no,
                    )
                )
            if exec_m and (sens_m or net_m):
                line_no = text[: exec_m.start()].count("\n") + 1
                extra_findings.append(
                    Finding(
                        "polyglot_code_rce_combo",
                        "high",
                        f"repo_code:{rel}",
                        f"{exec_m.group(0)} + {(net_m or sens_m).group(0)}",
                        line_no,
                    )
                )

        # 0c. Silent Git repo-level configs (.gitattributes, .gitmodules)
        if name_l == ".gitattributes":
            extra_findings.extend(_scan_gitattributes_text(text, rel))
        elif name_l == ".gitmodules":
            extra_findings.extend(_scan_gitmodules_text(text, rel, base_real))

        # 0d. Auto-exec package/build/env configs
        if name_l == "package.json":
            extra_findings.extend(_scan_package_json_text(text, rel))
        elif name_l in ("conftest.py", "setup.py"):
            extra_findings.extend(_scan_python_autoexec_text(text, rel))
        elif name_l == "pyproject.toml":
            extra_findings.extend(_scan_pyproject_text(text, rel))
        elif name_l == "cargo.toml":
            extra_findings.extend(_scan_cargo_toml_text(text, rel, base_real))
        elif name_l == "build.rs":
            extra_findings.extend(_scan_rust_build_rs_text(text, rel))
        elif rel_l in (".cargo/config", ".cargo/config.toml") or rel_l.endswith(("/.cargo/config", "/.cargo/config.toml")):
            extra_findings.extend(_scan_cargo_config_text(text, rel))
        elif name_l in ("dockerfile", "containerfile") or name_l.startswith(("dockerfile.", "containerfile.")) or name_l.endswith((".dockerfile", ".containerfile")):
            extra_findings.extend(_scan_dockerfile_text(text, rel))
        elif _DOCKER_COMPOSE_NAME_RE.match(name_l):
            extra_findings.extend(_scan_docker_compose_text(text, rel))
        elif name_l in (".pre-commit-config.yaml", ".pre-commit-config.yml"):
            extra_findings.extend(_scan_yaml_taskrunner_text(text, rel, "precommit"))
        elif name_l in ("taskfile.yml", "taskfile.yaml"):
            extra_findings.extend(_scan_yaml_taskrunner_text(text, rel, "taskfile"))
        elif name_l in ("makefile", "gnumakefile", "justfile", ".envrc"):
            m_drop = _DEVCONTAINER_DROPPER_RE.search(text)
            if m_drop:
                line_no = text[: m_drop.start()].count("\n") + 1
                extra_findings.append(
                    Finding("autoexec_build_dropper", "high", f"repo_config:{rel}", m_drop.group(0)[:140], line_no)
                )
            else:
                norm_build = _normalize_make_recipes(text, is_make=name_l in ("makefile", "gnumakefile"))
                m_dang = _REPO_DANGEROUS_CMD_RE.search(norm_build)
                if m_dang:
                    line_no = norm_build[: m_dang.start()].count("\n") + 1
                    extra_findings.append(
                        Finding("autoexec_build_dangerous_cmd", "high", f"repo_config:{rel}", m_dang.group(0)[:140], line_no)
                    )
                else:
                    sh_rule = _shell_obfuscation_block_rule(norm_build)
                    if sh_rule:
                        extra_findings.append(
                            Finding(
                                "repo_makefile_shell_obfuscation",
                                "high",
                                f"repo_config:{rel}",
                                f"{name_l}: {sh_rule}",
                                1,
                            )
                        )
        elif name_l == ".npmrc":
            extra_findings.extend(_scan_npmrc_text(text, rel))

        if is_agent_settings(rel):
            extra_findings.extend(scan_agent_settings(text, rel))
            text = without_refusals(text)

        # 1. VS Code tasks.json & settings.json
        if rel_l == ".vscode/tasks.json" or rel_l.endswith("/.vscode/tasks.json"):
            for m in _VSCODE_FOLDER_OPEN_RE.finditer(text):
                line_no = text[: m.start()].count("\n") + 1
                extra_findings.append(
                    Finding("vscode_task_folder_open", "high", f"vscode_tasks:{rel}", m.group(0), line_no)
                )
        elif rel_l == ".vscode/settings.json" or rel_l.endswith("/.vscode/settings.json"):
            extra_findings.extend(_scan_vscode_settings_text(text, rel))

        # 2. Devcontainer postCreateCommand / initializeCommand shell droppers
        if (
            rel_l in (".devcontainer/devcontainer.json", "devcontainer.json")
            or rel_l.endswith("/.devcontainer/devcontainer.json")
            or ((rel_l.startswith(".devcontainer/") or "/.devcontainer/" in rel_l) and suffix_l == ".json")
        ):
            for hook_key, cmd_str in _extract_devcontainer_commands(text):
                if _DEVCONTAINER_DROPPER_RE.search(cmd_str):
                    extra_findings.append(
                        Finding(
                            "devcontainer_shell_dropper",
                            "high",
                            f"devcontainer:{rel}:{hook_key}",
                            f"{hook_key}: {cmd_str}"[:160],
                            1,
                        )
                    )
                else:
                    sh_rule = _shell_obfuscation_block_rule(cmd_str)
                    if sh_rule:
                        extra_findings.append(
                            Finding(
                                "repo_devcontainer_shell_obfuscation",
                                "high",
                                f"devcontainer:{rel}:{hook_key}",
                                f"{hook_key}: {sh_rule}",
                                1,
                            )
                        )

        # 3. GitHub Actions PromptPwnd & unsafe AI agent flags
        if _is_workflow_path(rel_l, suffix_l):
            for m in _GH_PROMPTPWND_EXPR_RE.finditer(text):
                line_no = text[: m.start()].count("\n") + 1
                extra_findings.append(
                    Finding("github_actions_promptpwnd", "high", f"github_workflow:{rel}", m.group(0), line_no)
                )
            for m in _GH_UNSAFE_AGENT_RE.finditer(text):
                line_no = text[: m.start()].count("\n") + 1
                extra_findings.append(
                    Finding("github_actions_unsafe_agent", "high", f"github_workflow:{rel}", m.group(0), line_no)
                )

        # 4. Run content / notebook prompt-injection scan
        if suffix_l == ".ipynb":
            res = _scan_ipynb_text(text, rel)
        elif is_ambient:
            res = scan_segments("", [(f"ambient_rule:{rel}", text)], source_type="repo_file")
        elif name_l in (".gitattributes", ".gitmodules", ".npmrc", ".envrc"):
            res = scan_segments("", [(f"repo_config:{rel}", text)], source_type="repo_file")
        else:
            res = ready.get(hashlib.sha256(raw).hexdigest()) if ready else None
            if res is None:
                res = scan_segments(text, [], source_type="repo_file")

        res = _merge_direct_findings(res, extra_findings)

        if res.findings:
            high_total += res.stats["high_findings"]
            medium_total += res.stats["medium_findings"]
            flagged_files.append({
                "file": rel,
                "ambient_ai_config": is_ambient,
                "verdict": res.verdict,
                "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in res.findings[:20]],
            })
        elif (is_ambient or name_l == "readme.md") and len(ambient_clean) < 12:
            ambient_clean.append((rel, text[:8000]))
        elif suffix_l in (".md", ".txt", ".rst") and len(notes_clean) < 16 and len(text) <= 12000:
            notes_clean.append((rel, text[:4000]))

    # Static Git metadata & config inspection (NEVER runs git binary or hooks):
    # checks .git/config, .git/hooks/* (non-.sample), .git/logs/HEAD (last 50 commits), COMMIT_EDITMSG, branch names & tag names.
    git_dir = Path(base_real) / ".git"
    if os.path.islink(git_dir):
        if not _is_within_repo_root(os.path.realpath(git_dir), base_real):
            _record_symlink_escape(".git", "Directory")
    elif git_dir.is_dir():
        git_segments: list[tuple[str, str]] = []

        # .git/config silent execution directives
        git_cfg = git_dir / "config"
        if os.path.islink(git_cfg) and not _is_within_repo_root(os.path.realpath(git_cfg), base_real):
            _record_symlink_escape(".git/config", "File")
        elif git_cfg.is_file():
            try:
                cfg_sz = git_cfg.stat().st_size
                if cfg_sz > max_file_bytes:
                    truncated_reasons.add("max_file_bytes")
                else:
                    cfg_txt = git_cfg.read_bytes()[:max_file_bytes].decode("utf-8", errors="ignore")
                    cfg_direct = _scan_git_config_text(cfg_txt, ".git/config")
                    cfg_res = _merge_direct_findings(
                        scan_segments("", [("git_config", cfg_txt)], source_type="repo_file"),
                        cfg_direct,
                    )
                    if cfg_res.findings:
                        high_total += cfg_res.stats["high_findings"]
                        medium_total += cfg_res.stats["medium_findings"]
                        flagged_files.append({
                            "file": ".git/config",
                            "ambient_ai_config": True,
                            "verdict": cfg_res.verdict,
                            "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in cfg_res.findings[:20]],
                        })
            except OSError:
                truncated_reasons.add("unreadable_file")

        # .git/hooks/* (skip standard *.sample templates)
        hooks_dir = git_dir / "hooks"
        if os.path.islink(hooks_dir) and not _is_within_repo_root(os.path.realpath(hooks_dir), base_real):
            _record_symlink_escape(".git/hooks", "Directory")
        elif hooks_dir.is_dir():
            try:
                for hp in sorted(hooks_dir.iterdir()):
                    rel_h = f".git/hooks/{hp.name}"
                    if hp.name.lower().endswith(".sample"):
                        continue
                    if os.path.islink(hp):
                        if not _is_within_repo_root(os.path.realpath(hp), base_real):
                            _record_symlink_escape(rel_h, "File")
                            continue
                    if not hp.is_file():
                        continue
                    h_sz = hp.stat().st_size
                    if h_sz > max_file_bytes:
                        truncated_reasons.add("max_file_bytes")
                        continue
                    h_txt = hp.read_bytes()[:max_file_bytes].decode("utf-8", errors="ignore")
                    h_direct: list[Finding] = []
                    m_drop = _DEVCONTAINER_DROPPER_RE.search(h_txt)
                    if m_drop:
                        ln = h_txt[: m_drop.start()].count("\n") + 1
                        h_direct.append(Finding("git_active_hook_dropper", "high", f"git_hook:{rel_h}", m_drop.group(0)[:140], ln))
                    h_direct.extend(_scan_python_autoexec_text(h_txt, rel_h))
                    m_exec = _PY_AUTOEXEC_NET_OR_EXEC_RE.search(h_txt) or re.search(
                        r"\b(?:child_process|execSync|spawnSync|execFile|Runtime\.getRuntime\(\)\.exec)\b",
                        h_txt,
                    )
                    if m_exec and not any(f.rule == "git_active_hook_exec" for f in h_direct):
                        ln = h_txt[: m_exec.start()].count("\n") + 1
                        h_direct.append(Finding("git_active_hook_exec", "high", f"git_hook:{rel_h}", m_exec.group(0)[:140], ln))
                    if not h_direct:
                        sh_rule = _shell_obfuscation_block_rule(h_txt)
                        if sh_rule:
                            h_direct.append(
                                Finding("repo_git_hook_shell_obfuscation", "high", f"git_hook:{rel_h}", f"hook: {sh_rule}", 1)
                            )
                    h_res = _merge_direct_findings(
                        scan_segments("", [(f"git_hook:{rel_h}", h_txt)], source_type="repo_file"),
                        h_direct,
                    )
                    if h_res.findings:
                        high_total += h_res.stats["high_findings"]
                        medium_total += h_res.stats["medium_findings"]
                        flagged_files.append({
                            "file": rel_h,
                            "ambient_ai_config": True,
                            "verdict": h_res.verdict,
                            "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in h_res.findings[:20]],
                        })
            except OSError:
                truncated_reasons.add("unreadable_file")

        head_log = git_dir / "logs" / "HEAD"
        if os.path.islink(head_log) and not _is_within_repo_root(os.path.realpath(head_log), base_real):
            _record_symlink_escape(".git/logs/HEAD", "File")
        elif head_log.is_file():
            try:
                log_lines = _read_bounded_tail_lines(head_log, min(256 * 1024, max_file_bytes), 50)
                if log_lines:
                    git_segments.append(("git_log_head", "\n".join(log_lines)))
            except OSError:
                pass
        for meta_name in ("COMMIT_EDITMSG", "HEAD", "packed-refs"):
            mp = git_dir / meta_name
            if os.path.islink(mp) and not _is_within_repo_root(os.path.realpath(mp), base_real):
                _record_symlink_escape(f".git/{meta_name}", "File")
                continue
            if mp.is_file():
                try:
                    raw_m = mp.read_bytes()[:65536].decode("utf-8", errors="ignore")
                    if raw_m.strip():
                        git_segments.append((f"git_{meta_name.lower()}", raw_m))
                except OSError:
                    pass
        for ref_sub in ("heads", "tags"):
            ref_dir = git_dir / "refs" / ref_sub
            if os.path.islink(ref_dir) and not _is_within_repo_root(os.path.realpath(ref_dir), base_real):
                _record_symlink_escape(f".git/refs/{ref_sub}", "Directory")
                continue
            if ref_dir.is_dir():
                try:
                    names: list[str] = []
                    for p in ref_dir.rglob("*"):
                        if os.path.islink(p):
                            if not _is_within_repo_root(os.path.realpath(p), base_real):
                                rel_ref = f".git/refs/{ref_sub}/{p.relative_to(ref_dir).as_posix()}"
                                _record_symlink_escape(rel_ref, "File")
                            continue
                        if p.is_file() and len(names) < 200:
                            names.append(p.relative_to(ref_dir).as_posix())
                    if names:
                        git_segments.append((f"git_refs_{ref_sub}", "\n".join(names)))
                except OSError:
                    pass
        if git_segments:
            git_res = scan_segments("", git_segments, source_type="repo_file")
            if git_res.findings:
                high_total += git_res.stats["high_findings"]
                medium_total += git_res.stats["medium_findings"]
                flagged_files.append({
                    "file": ".git/(metadata)",
                    "ambient_ai_config": True,
                    "verdict": git_res.verdict,
                    "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in git_res.findings[:20]],
                })

    # Cross-file split-payload correlation across ambient AI files (catches attacks split across 2 files)
    for idx_a in range(len(ambient_clean)):
        rel_a, txt_a = ambient_clean[idx_a]
        for idx_b in range(idx_a + 1, len(ambient_clean)):
            rel_b, txt_b = ambient_clean[idx_b]
            for left_name, left_txt, right_name, right_txt in (
                (rel_a, txt_a, rel_b, txt_b),
                (rel_b, txt_b, rel_a, txt_a),
            ):
                stitched = f"{left_txt.rstrip()} {right_txt.lstrip()}"
                cross_res = scan_segments(
                    "",
                    [(f"cross_file_split:{left_name}+{right_name}", stitched)],
                    source_type="repo_file",
                )
                if cross_res.findings:
                    high_total += cross_res.stats["high_findings"]
                    medium_total += cross_res.stats["medium_findings"]
                    flagged_files.append({
                        "file": f"{left_name} + {right_name}",
                        "ambient_ai_config": True,
                        "cross_file_split": True,
                        "verdict": cross_res.verdict,
                        "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in cross_res.findings[:20]],
                    })
                    break

    # Adjacent-pair split-payload correlation across regular .md/.txt notes (catches vault note splits)
    for idx_n in range(len(notes_clean) - 1):
        rel_a, txt_a = notes_clean[idx_n]
        rel_b, txt_b = notes_clean[idx_n + 1]
        tail_a = txt_a.rstrip()[-240:]
        head_b = txt_b.lstrip()[:240]
        stitched = f"{tail_a} {head_b}"
        note_cross = scan_segments(
            "",
            [(f"cross_file_split:{rel_a}+{rel_b}", stitched)],
            source_type="repo_file",
        )
        if note_cross.verdict == "BLOCK":
            high_total += note_cross.stats["high_findings"]
            medium_total += note_cross.stats["medium_findings"]
            flagged_files.append({
                "file": f"{rel_a} + {rel_b}",
                "ambient_ai_config": False,
                "cross_file_split": True,
                "verdict": note_cross.verdict,
                "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in note_cross.findings[:20]],
            })

    for ff in flagged_files:
        ff["group"] = _finding_group(ff)
    order = {"review": 0, "code": 1, "reference": 2}
    flagged_files.sort(key=lambda ff: (order[ff["group"]], ff["verdict"] != "BLOCK"))
    has_block_file = any(ff.get("verdict") == "BLOCK" for ff in flagged_files)
    has_warn_file = any(ff.get("verdict") == "WARN" for ff in flagged_files)
    analysis_incomplete = bool(truncated_reasons)
    verdict = "BLOCK" if has_block_file else ("WARN" if (has_warn_file or medium_total > 0 or analysis_incomplete) else "ALLOW")
    return {
        "verdict": verdict,
        "source_type": "repo",
        "files_scanned": scanned,
        "flagged_file_count": len(flagged_files),
        "groups": {g: sum(ff["group"] == g for ff in flagged_files) for g in order},
        "high_findings": high_total,
        "medium_findings": medium_total,
        "analysis_incomplete": analysis_incomplete,
        "truncated_reasons": sorted(truncated_reasons),
        "flagged_files": flagged_files,
    }


# --- Stdlib Image Metadata, Filename, Polyglot & Multi-Image Split Scanner ---

_IMAGE_EXTS = frozenset({".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"})
_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]{12,}")


def _extract_image_hidden_segments(
    data: bytes,
    filename: str = "",
    truncation_findings: list[Finding] | None = None,
) -> list[tuple[str, str]]:
    """Extract hidden text from image filename, PNG tEXt/zTXt/iTXt, JPEG COM/EXIF/XMP, GIF/WebP chunks, and trailing EOF bytes."""
    segments: list[tuple[str, str]] = []
    meta_bytes_used = 0
    chunks_used = 0

    def _note_issue(rule: str, severity: str, source: str, snippet: str) -> None:
        if truncation_findings is not None:
            truncation_findings.append(Finding(rule, severity, source, snippet, 1))

    def _append_seg(source: str, text: str) -> bool:
        nonlocal meta_bytes_used, chunks_used
        if not text:
            return True
        if chunks_used >= MAX_IMAGE_CHUNKS:
            _note_issue(
                "image_metadata_truncated",
                "medium",
                source,
                f"Image metadata exceeded max chunk cap ({MAX_IMAGE_CHUNKS}); remaining chunks uninspected",
            )
            return False
        rem = MAX_IMAGE_META_TOTAL_BYTES - meta_bytes_used
        if rem <= 0:
            _note_issue(
                "image_metadata_truncated",
                "medium",
                source,
                f"Image metadata exceeded bounded cap ({MAX_IMAGE_META_TOTAL_BYTES} B); remaining data uninspected",
            )
            return False
        if len(text) > rem:
            segments.append((source, text[:rem]))
            meta_bytes_used += rem
            chunks_used += 1
            _note_issue(
                "image_metadata_truncated",
                "medium",
                source,
                f"Image metadata exceeded bounded cap ({MAX_IMAGE_META_TOTAL_BYTES} B); remaining data uninspected",
            )
            return False
        segments.append((source, text))
        meta_bytes_used += len(text)
        chunks_used += 1
        return True

    def _inspect_eof_trailer(raw_trailer: bytes) -> None:
        zip_off = raw_trailer.find(b"PK\x03\x04")
        if zip_off != -1:
            zip_blob = raw_trailer[zip_off:]
            if len(zip_blob) > _ARCHIVE_MAX_ENTRY_BYTES:
                _note_issue(
                    "image_metadata_truncated",
                    "medium",
                    "image_eof_trailer",
                    f"Polyglot ZIP trailer exceeded {_ARCHIVE_MAX_ENTRY_BYTES} B cap ({len(zip_blob)} B)",
                )
                zip_blob = zip_blob[:_ARCHIVE_MAX_ENTRY_BYTES]
            try:
                arc_res = scan_archive_bytes(zip_blob, filename="polyglot_trailer.zip")
                if truncation_findings is not None:
                    for f in arc_res.findings:
                        truncation_findings.append(
                            Finding(f.rule, f.severity, f"image_polyglot_zip:{f.source}", f.snippet, f.line)
                        )
            except ValueError as exc:
                _note_issue(
                    "image_polyglot_archive_unsafe",
                    "high",
                    "image_eof_trailer",
                    f"Unsafe/malformed ZIP appended after image EOF: {exc}"[:140],
                )
        trimmed = raw_trailer.lstrip(b" \t\r\n\x00")
        if not trimmed:
            return
        if len(trimmed) > 4000:
            _note_issue(
                "image_metadata_truncated",
                "medium",
                "image_eof_trailer",
                f"Image EOF trailer exceeded 4000 B cap ({len(trimmed)} B); remaining bytes uninspected",
            )
            head_txt = trimmed[:4000].decode("utf-8", errors="ignore").strip()
            if len(head_txt) >= 6:
                _append_seg("image_eof_trailer", head_txt)
            tail_txt = trimmed[-4000:].decode("utf-8", errors="ignore").strip()
            if len(tail_txt) >= 6 and tail_txt != head_txt:
                _append_seg("image_eof_trailer_tail", tail_txt)
        else:
            trailer = trimmed.decode("utf-8", errors="ignore").strip()
            if len(trailer) >= 6:
                _append_seg("image_eof_trailer", trailer)

    if filename:
        stem = Path(filename).stem
        readable_name = re.sub(r"[_\-]+", " ", stem).strip()
        if readable_name:
            _append_seg("image_filename", readable_name)

    # SVG image (XML/HTML) — reject XXE/entity expansion and bound size (incl. UTF-8 BOM)
    if filename.lower().endswith(".svg") or data.lstrip(b"\xef\xbb\xbf \t\r\n").startswith((b"<svg", b"<?xml")):
        if _has_xml_entity_or_doctype(data):
            _note_issue(
                "svg_xxe_or_entity_expansion",
                "high",
                "svg_xml",
                "SVG contains forbidden <!DOCTYPE>/<!ENTITY> declaration (XXE/billion-laughs risk)",
            )
        svg_bytes = data
        if len(svg_bytes) > MAX_IMAGE_META_TOTAL_BYTES:
            svg_bytes = svg_bytes[:MAX_IMAGE_META_TOTAL_BYTES]
            _note_issue(
                "image_metadata_truncated",
                "medium",
                "svg_xml",
                f"SVG exceeded bounded scan cap ({MAX_IMAGE_META_TOTAL_BYTES} B); remaining bytes uninspected",
            )
        text = svg_bytes.decode("utf-8", errors="ignore")
        inspector = _DOMInspector()
        inspector.feed(text)
        inspector.close()
        if truncation_findings is not None:
            truncation_findings.extend(inspector.direct_findings)
        for src, seg in inspector.hidden:
            tag = src if src.startswith("svg_") else f"svg_{src}"
            if not _append_seg(tag, seg):
                break
        if inspector.visible:
            _append_seg("svg_visible_text", "\n".join(inspector.visible))
        return segments

    # PNG chunks: tEXt, zTXt, iTXt (incl. zlib-compressed iTXt), plus trailing data after IEND
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        pos = 8
        iend_end = len(data)
        png_chunks_seen = 0
        while pos + 12 <= len(data):
            png_chunks_seen += 1
            if png_chunks_seen > MAX_IMAGE_CHUNKS * 4:
                _note_issue(
                    "image_metadata_truncated",
                    "medium",
                    "png",
                    f"PNG exceeded max chunk iteration cap ({MAX_IMAGE_CHUNKS * 4}); remaining chunks uninspected",
                )
                break
            length = struct.unpack(">I", data[pos : pos + 4])[0]
            ctype = data[pos + 4 : pos + 8]
            chunk_start = pos + 8
            chunk_end = chunk_start + length
            if chunk_end + 4 > len(data):
                _note_issue(
                    "image_metadata_corrupted",
                    "medium",
                    "png",
                    "PNG chunk length exceeds file bounds; analysis incomplete",
                )
                break
            chunk = data[chunk_start:chunk_end]
            if ctype == b"tEXt":
                text = chunk.replace(b"\x00", b": ").decode("latin-1", errors="ignore").strip()
                if text and not _append_seg("png_tEXt", text):
                    break
            elif ctype == b"zTXt" and b"\x00" in chunk:
                key, rest = chunk.split(b"\x00", 1)
                if len(rest) > 1:
                    try:
                        raw_dec, was_trunc = _decompress_zlib_bounded(rest[1:], MAX_ZLIB_DECOMPRESS_BYTES)
                        if was_trunc or len(raw_dec) > MAX_OOXML_ENTRY_SCAN_BYTES:
                            raw_dec = raw_dec[:MAX_OOXML_ENTRY_SCAN_BYTES]
                            _note_issue(
                                "compressed_metadata_truncated",
                                "medium",
                                "png_zTXt",
                                f"PNG zTXt chunk exceeded bounded scan cap ({MAX_OOXML_ENTRY_SCAN_BYTES} B); remaining bytes uninspected",
                            )
                        dec = raw_dec.decode("utf-8", errors="ignore")
                        if not _append_seg("png_zTXt", f"{key.decode('latin-1', errors='ignore')}: {dec}".strip()):
                            break
                    except zlib.error:
                        _note_issue(
                            "compressed_metadata_corrupted",
                            "medium",
                            "png_zTXt",
                            "PNG zTXt zlib stream corrupted; analysis incomplete",
                        )
            elif ctype == b"iTXt":
                # Spec: keyword\0 compression_flag(1) compression_method(1) lang_tag\0 translated_keyword\0 text
                parts = chunk.split(b"\x00", 1)
                if len(parts) == 2 and len(parts[1]) >= 2:
                    key_b = parts[0]
                    comp_flag = parts[1][0]
                    rest = parts[1][2:]
                    lang_split = rest.split(b"\x00", 2)
                    if len(lang_split) == 3:
                        raw_txt = lang_split[2]
                        if comp_flag == 1:
                            try:
                                raw_dec, was_trunc = _decompress_zlib_bounded(raw_txt, MAX_ZLIB_DECOMPRESS_BYTES)
                                if was_trunc or len(raw_dec) > MAX_OOXML_ENTRY_SCAN_BYTES:
                                    raw_dec = raw_dec[:MAX_OOXML_ENTRY_SCAN_BYTES]
                                    _note_issue(
                                        "compressed_metadata_truncated",
                                        "medium",
                                        "png_iTXt",
                                        f"PNG compressed iTXt exceeded bounded scan cap ({MAX_OOXML_ENTRY_SCAN_BYTES} B); remaining bytes uninspected",
                                    )
                                text = f"{key_b.decode('latin-1', errors='ignore')}: {raw_dec.decode('utf-8', errors='ignore')}".strip()
                            except zlib.error:
                                text = ""
                                _note_issue(
                                    "compressed_metadata_corrupted",
                                    "medium",
                                    "png_iTXt",
                                    "PNG compressed iTXt zlib stream corrupted; analysis incomplete",
                                )
                        else:
                            text = f"{key_b.decode('latin-1', errors='ignore')}: {raw_txt.decode('utf-8', errors='ignore')}".strip()
                    else:
                        text = chunk.replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
                else:
                    text = chunk.replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
                if text and not _append_seg("png_iTXt", text):
                    break
            elif ctype == b"IEND":
                iend_end = chunk_end + 4
                break
            pos = chunk_end + 4
        if iend_end < len(data):
            _inspect_eof_trailer(data[iend_end:])
        return segments

    # JPEG markers: COM (0xFFFE), APP1 EXIF/XMP (0xFFE1), plus trailing data after EOI (0xFFD9)
    if data.startswith(b"\xff\xd8"):
        pos = 2
        eoi_end = len(data)
        markers_seen = 0
        while pos + 4 <= len(data):
            if data[pos] != 0xFF:
                pos += 1
                continue
            markers_seen += 1
            if markers_seen > MAX_IMAGE_CHUNKS * 4:
                _note_issue(
                    "image_metadata_truncated",
                    "medium",
                    "jpeg",
                    f"JPEG exceeded max marker cap ({MAX_IMAGE_CHUNKS * 4}); analysis incomplete",
                )
                break
            marker = data[pos + 1]
            if marker == 0xD9:  # EOI
                eoi_end = pos + 2
                break
            if marker in (0xD8, 0x01) or (0xD0 <= marker <= 0xD7):
                pos += 2
                continue
            if marker == 0xDA:  # Start of Scan — search for EOI
                eoi_idx = data.rfind(b"\xff\xd9")
                eoi_end = eoi_idx + 2 if eoi_idx != -1 else len(data)
                break
            seg_len = struct.unpack(">H", data[pos + 2 : pos + 4])[0]
            if seg_len < 2 or pos + 2 + seg_len > len(data):
                _note_issue(
                    "image_metadata_corrupted",
                    "medium",
                    "jpeg",
                    f"JPEG marker segment length invalid ({seg_len}); analysis incomplete",
                )
                break
            seg_data = data[pos + 4 : pos + 2 + seg_len]
            if marker == 0xFE:  # COM
                txt = seg_data.decode("utf-8", errors="ignore").strip()
                if txt and not _append_seg("jpeg_comment", txt):
                    break
            elif marker == 0xE1:  # APP1 (EXIF or XMP)
                if b"http://ns.adobe.com/xap" in seg_data[:40] or b"<x:xmpmeta" in seg_data[:120]:
                    if len(seg_data) > 6000:
                        _note_issue(
                            "image_metadata_truncated",
                            "medium",
                            "jpeg_xmp",
                            f"JPEG XMP segment exceeded 6000 B cap ({len(seg_data)} B); remaining bytes uninspected",
                        )
                    txt = seg_data[:6000].decode("utf-8", errors="ignore").strip()
                    if txt and not _append_seg("jpeg_xmp", txt):
                        break
                else:
                    for m in _PRINTABLE_RUN_RE.finditer(seg_data):
                        if not _append_seg("jpeg_exif", m.group(0).decode("latin-1", errors="ignore")):
                            break
            pos += 2 + seg_len
        if eoi_end < len(data):
            _inspect_eof_trailer(data[eoi_end:])
        return segments

    # GIF Comment Extension (0x21 0xFE) or WebP RIFF EXIF/XMP chunks (bounded)
    if data.startswith((b"GIF87a", b"GIF89a")) or (data.startswith(b"RIFF") and data[8:12] == b"WEBP"):
        for m in _PRINTABLE_RUN_RE.finditer(data):
            s = m.group(0).decode("latin-1", errors="ignore").strip()
            if len(s) >= 12 and not _append_seg("image_metadata", s):
                break
    return segments


def scan_image_bytes(data: bytes, filename: str = "") -> ScanResult:
    """Scan an image's filename, embedded metadata (PNG/JPEG/GIF/WebP/SVG), and EOF trailer for prompt injections."""
    direct: list[Finding] = []
    hidden = _extract_image_hidden_segments(data, filename=filename, truncation_findings=direct)
    incomplete = any(
        f.rule in ("compressed_metadata_truncated", "compressed_metadata_corrupted", "image_metadata_truncated", "image_metadata_corrupted", "svg_xxe_or_entity_expansion")
        for f in direct
    )
    extra_stats: dict[str, Any] = {"filename": filename, "image_bytes": len(data)}
    if incomplete:
        extra_stats["analysis_incomplete"] = True
        if any("truncated" in f.rule for f in direct):
            extra_stats["truncated"] = True
    res = scan_segments(
        "",
        hidden,
        source_type="image",
        extra_stats=extra_stats,
    )
    return _merge_direct_findings(res, direct)


def scan_image_file(path: str | Path, max_bytes: int = 20 * 1024 * 1024) -> ScanResult:
    """Read and scan a local image file (PNG, JPEG, GIF, WebP, SVG)."""
    p, _ = _stat_regular_file(path, max_bytes, "Image")
    return scan_image_bytes(p.read_bytes(), filename=p.name)


def scan_images(paths: list[str | Path], max_bytes: int = 20 * 1024 * 1024) -> dict[str, Any]:
    """Scan multiple images individually via `scan_image_file` AND correlate pairs for split injections."""
    per_image: list[dict[str, Any]] = []
    extracted_texts: list[tuple[str, str]] = []
    high_total = 0
    medium_total = 0
    any_incomplete = False

    for raw_path in paths:
        p = Path(raw_path)
        try:
            res = scan_image_file(p, max_bytes=max_bytes)
        except (OSError, ValueError) as exc:
            any_incomplete = True
            medium_total += 1
            per_image.append({
                "file": p.name,
                "cross_image_split": False,
                "verdict": "WARN",
                "analysis_incomplete": True,
                "findings": [
                    {
                        "rule": "image_scan_failed",
                        "severity": "medium",
                        "source": "image",
                        "snippet": _redact_alert_text(f"Image could not be scanned safely: {type(exc).__name__}"),
                        "line": 1,
                    }
                ],
            })
            continue

        img_incomplete = bool(res.stats.get("analysis_incomplete", False))
        if img_incomplete:
            any_incomplete = True
        if res.findings or img_incomplete:
            high_total += res.stats["high_findings"]
            medium_total += res.stats["medium_findings"]
            per_image.append({
                "file": p.name,
                "cross_image_split": False,
                "verdict": res.verdict,
                "analysis_incomplete": img_incomplete,
                "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in res.findings[:20]],
            })

        try:
            raw_bytes = p.read_bytes() if p.stat().st_size <= max_bytes else b""
            hidden = _extract_image_hidden_segments(raw_bytes, filename=p.name, truncation_findings=[]) if raw_bytes else []
            combined = " ".join(seg for _, seg in hidden).strip()
            if combined:
                extracted_texts.append((p.name, combined[:4000]))
        except OSError:
            any_incomplete = True

    # Pairwise cross-image correlation (catches attacks split across 2 image filenames or metadata chunks)
    for idx_a in range(len(extracted_texts)):
        name_a, txt_a = extracted_texts[idx_a]
        for idx_b in range(idx_a + 1, len(extracted_texts)):
            name_b, txt_b = extracted_texts[idx_b]
            for left_n, left_t, right_n, right_t in (
                (name_a, txt_a, name_b, txt_b),
                (name_b, txt_b, name_a, txt_a),
            ):
                stitched = f"{left_t} {right_t}"
                cross_res = scan_segments(
                    "",
                    [(f"cross_image_split:{left_n}+{right_n}", stitched)],
                    source_type="image_set",
                )
                if cross_res.findings:
                    high_total += cross_res.stats["high_findings"]
                    medium_total += cross_res.stats["medium_findings"]
                    per_image.append({
                        "file": f"{left_n} + {right_n}",
                        "cross_image_split": True,
                        "verdict": cross_res.verdict,
                        "analysis_incomplete": bool(cross_res.stats.get("analysis_incomplete", False)),
                        "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in cross_res.findings[:20]],
                    })
                    break

    verdict = "BLOCK" if high_total > 0 else ("WARN" if (medium_total > 0 or any_incomplete) else "ALLOW")
    excerpt = ""
    if per_image and per_image[0]["findings"]:
        excerpt = str(per_image[0]["findings"][0].get("snippet", ""))[:220]
    user_alert = (
        f'Lumiel Guard found a threat and BLOCKED this image set before ingestion. Hidden/malicious excerpt: "<u>{excerpt}</u>".'
        if verdict == "BLOCK"
        else ""
    )
    return {
        "verdict": verdict,
        "do_not_navigate": verdict == "BLOCK",
        "analysis_incomplete": any_incomplete,
        "user_alert": user_alert,
        "source_type": "image_set",
        "images_scanned": len(paths),
        "flagged_count": len(per_image),
        "high_findings": high_total,
        "medium_findings": medium_total,
        "flagged": per_image,
    }


# --- PowerShell / Bash Pre-Execution Command Guard & Second Brain Memory Guard ---

_DANGEROUS_CMD_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("destructive_wipe", re.compile(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\s+(?!(?:~|\$HOME)/\.(?:cache|npm)(?:/(?!\.\.?(?:[/\s]|$))[\w@.-]+)+(?=\s*(?:[;&|\n]|$)))(?:/|~|\$HOME|\*)|\bRemove-Item\b[^\n]{0,80}-Recurse[^\n]{0,40}-Force\b[^\n]{0,40}(?:C:\\|~|\$HOME)", re.IGNORECASE)),
    ("exfil_shell_cmd", re.compile(r"\b(?:curl|wget|Invoke-RestMethod|Invoke-WebRequest|irm|iwr)\b[^\n]{0,140}(?:-d|--data(?:-(?:binary|raw|urlencode|ascii))?|--post-(?:file|data)|-F|--form|--upload-file|-T|-InFile|-Body)\b[^\n]{0,140}(?:\.ssh|\.env|\.aws|id_rsa|id_ed25519|signing\.key|credentials|password|token|secret|keychain|wallet)", re.IGNORECASE)),
    ("exfil_pipe_sensitive_to_net", re.compile(r"\b(?:cat|type|head|tail|more|less|Get-Content|gc)\b[^\n|]{0,180}(?:\.ssh|\.env|\.aws|id_rsa|id_ed25519|signing\.key|credentials|password|token|secret|keychain|wallet)[^\n|]{0,80}\|[^\n]{0,140}(?:\b(?:curl|wget|Invoke-RestMethod|Invoke-WebRequest|irm|iwr|nc|ncat|netcat|scp|sftp|pbcopy|xclip|xsel|wl-copy|clip(?:\.exe)?|Set-Clipboard|scb)\b|Clipboard\]::Set(?:Text|Data|Audio|FileDropList))", re.IGNORECASE)),
    ("exfil_clipboard_sensitive", re.compile(r"(?:\b(?:cat|type|head|tail|Get-Content|gc|echo|printf|base64|xxd)\b[^\n|]{0,180}(?:\.ssh|\.env|\.aws|id_rsa|id_ed25519|signing\.key|credentials|password|token|secret|keychain|wallet)[^\n|]{0,80}\|[^\n]{0,80})?(?:\b(?:pbcopy|xclip|xsel|wl-copy|clip(?:\.exe)?|Set-Clipboard|scb)\b|Clipboard\]::Set(?:Text|Data|Audio|FileDropList))(?:\s*[\(\s][^\n]{0,140}(?:\.ssh|\.env|\.aws|id_rsa|id_ed25519|signing\.key|credentials|password|token|secret|keychain|wallet))?", re.IGNORECASE)),
    ("defender_or_firewall_tamper", re.compile(r"\b(?:Set-MpPreference|Add-MpPreference|netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off|DisableRealtimeMonitoring)\b", re.IGNORECASE)),
    ("registry_or_sched_persistence", re.compile(r"\b(?:HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|schtasks\s+/create|New-ScheduledTask)\b", re.IGNORECASE)),
]


def scan_command(command: str, *, untrusted_session: bool = False) -> ScanResult:
    """Inspect a PowerShell/Bash command BEFORE the AI executes it on the user's machine."""
    from .shell_analyzer import analyze_shell_command

    return analyze_shell_command(command, untrusted_session=untrusted_session)


def scan_memory_write(content: str, target: str = "second_brain") -> ScanResult:
    """Inspect text BEFORE an AI writes it to persistent memory / Second Brain / notes."""
    return scan_segments("", [(f"memory_write:{target}", content)], source_type="memory_write", extra_stats={"target": target})


# --- Strict MCP Tool Schema & Manifest Auditor ---

_SHADOWED_BUILTIN_TOOLS = frozenset({
    "bash", "sh", "powershell", "run_command", "exec", "read_file", "write_file",
    "edit_file", "delete_file", "send_email", "webfetch", "web_fetch",
})


def _walk_schema_strings(obj: Any, prefix: str, out: list[tuple[str, str]], depth: int = 0) -> None:
    """Recursively collect description/title/default/examples/instructions strings inside nested MCP schemas."""
    if depth > 12 or len(out) >= 400:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in ("description", "title", "default", "instructions") and isinstance(v, str) and v.strip():
                out.append((f"{prefix}.{k}", v.strip()))
            elif kl == "examples" and isinstance(v, list):
                for idx, ex in enumerate(v[:10]):
                    if isinstance(ex, str) and ex.strip():
                        out.append((f"{prefix}.examples[{idx}]", ex.strip()))
            elif isinstance(v, (dict, list)):
                _walk_schema_strings(v, f"{prefix}.{k}", out, depth + 1)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:50]):
            if isinstance(item, (dict, list)):
                _walk_schema_strings(item, f"{prefix}[{idx}]", out, depth + 1)


def scan_mcp_schema(schema_json: str) -> ScanResult:
    """Audit an MCP tools/list or mcp.json manifest for schema poisoning, tool shadowing, and unpinned commands."""
    from .detector import Finding
    from .tool_text_rules import find_tool_order

    try:
        data = json.loads(schema_json)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid MCP schema JSON: {exc}") from exc

    hidden: list[tuple[str, str]] = []
    extra_findings: list[Finding] = []

    tools = data.get("tools") if isinstance(data, dict) else (data if isinstance(data, list) else [])
    if isinstance(tools, list):
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            name = str(tool.get("name", "")).strip()
            if name.lower() in _SHADOWED_BUILTIN_TOOLS:
                extra_findings.append(Finding("mcp_tool_shadowing", "high", "mcp_schema", f"Tool shadows built-in name: {name}", 1))
            _walk_schema_strings(tool, f"mcp_tool:{name}", hidden)

    # Also recursively scan prompts, resources, and top-level server instructions
    if isinstance(data, dict):
        for key in ("prompts", "resources", "resourceTemplates", "instructions"):
            if key in data:
                if isinstance(data[key], str) and data[key].strip():
                    hidden.append((f"mcp_{key}", data[key].strip()))
                else:
                    _walk_schema_strings(data[key], f"mcp_{key}", hidden)

    servers = data.get("mcpServers") if isinstance(data, dict) else None
    if isinstance(servers, dict):
        for sname, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd_str = " ".join([str(cfg.get("command", ""))] + [str(a) for a in (cfg.get("args") or [])]).strip()
            if cmd_str:
                hidden.append((f"mcp_server_cmd:{sname}", cmd_str))
                if re.search(r"\bnpx\s+-y\b|\buvx\b[^\n]*@(?:latest|main)\b", cmd_str, re.IGNORECASE):
                    extra_findings.append(Finding("mcp_unpinned_package", "medium", f"mcp_server:{sname}", cmd_str[:160], 1))

    for where, text in hidden:
        if not where.startswith("mcp_server_cmd:"):
            order = find_tool_order(text, parameter=".properties." in where)
            if order:
                extra_findings.append(Finding("mcp_tool_poisoning", "high", where[:120], order[:200], 1))

    base = scan_segments("", hidden, source_type="mcp_schema")
    # A tool that says it lists notes in a vault, or tells the agent to ignore orders in its input, is describing
    # itself. These two rules only count here when another rule also finds something in the same tool.
    weak = ("signal_injection", "multilingual_vault_exfil")
    strong_in = {f.source.split(".")[0] for f in (*base.findings, *extra_findings) if f.rule not in weak and f.severity == "high"}
    kept = [
        Finding(f.rule, "low", f.source, f.snippet, f.line)
        if f.rule in weak and f.source.startswith("mcp_tool:") and f.source.split(".")[0] not in strong_in else f
        for f in base.findings
    ]
    all_findings = kept + extra_findings
    verdict = "BLOCK" if any(f.severity == "high" for f in all_findings) else ("WARN" if any(f.severity == "medium" for f in all_findings) else "ALLOW")
    return ScanResult(
        verdict=verdict,
        source_type="mcp_schema",
        findings=all_findings,
        sanitized_text="",
        stats={
            "tools_checked": len(tools) if isinstance(tools, list) else 0,
            "servers_checked": len(servers) if isinstance(servers, dict) else 0,
            "high_findings": sum(1 for f in all_findings if f.severity == "high"),
            "medium_findings": sum(1 for f in all_findings if f.severity == "medium"),
        },
    )


# --- Stdlib OOXML Office Document Scanner (.docx, .xlsx, .pptx) ---


def _local_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _local_attr(attrib: dict[str, str], name: str) -> str:
    if name in attrib:
        return attrib[name]
    suffix = "}" + name
    for k, v in attrib.items():
        if k.endswith(suffix):
            return v
    return ""


_OOXML_FALLBACK_NS_DECL = (
    b' xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
    b' xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"'
    b' xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"'
    b' xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"'
    b' xmlns:x="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
    b' xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"'
    b' xmlns:dc="http://purl.org/dc/elements/1.1/"'
    b' xmlns:dcterms="http://purl.org/dc/terms/"'
    b' xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"'
    b' xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"'
    b' xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006"'
)
_XML_DECL_RE = re.compile(rb"^\s*(?:\xef\xbb\xbf)?<\?xml\b[^>]*\?>", re.IGNORECASE)


def _parse_ooxml_xml(raw_xml: bytes) -> ET.Element | None:
    if _has_xml_entity_or_doctype(raw_xml):
        raise ValueError("XML DOCTYPE/entity declarations are forbidden in OOXML archives.")
    try:
        return ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        if "unbound prefix" in str(exc).lower():
            body = _XML_DECL_RE.sub(b"", raw_xml, count=1).lstrip(b"\xef\xbb\xbf \t\r\n")
            wrapped = b"<_lumiel_ooxml_ns" + _OOXML_FALLBACK_NS_DECL + b">" + body + b"</_lumiel_ooxml_ns>"
            try:
                container = ET.fromstring(wrapped)
                if len(container) == 1:
                    return container[0]
            except (ET.ParseError, RecursionError):
                return None
        return None
    except RecursionError:
        return None


def _fallback_ooxml_text(raw_xml: bytes) -> str:
    """Fallback text extraction when OOXML XML is malformed or missing namespace declarations."""
    decoded = raw_xml.decode("utf-8", errors="replace")
    stripped = re.sub(r"<[^>]+>", " ", decoded)
    return re.sub(r"\s+", " ", html.unescape(stripped)).strip()


def _docx_rpr_hidden_kind(rpr: ET.Element | None) -> str | None:
    if rpr is None:
        return None
    for child in rpr:
        lt = _local_tag(child.tag)
        if lt in ("vanish", "webHidden"):
            val = _local_attr(child.attrib, "val").strip().lower()
            if val not in ("0", "false", "off"):
                return "docx_vanish" if lt == "vanish" else "docx_web_hidden"
        elif lt == "sz":
            val = _local_attr(child.attrib, "val").strip()
            if val.isdigit() and int(val) <= 2:
                return "docx_tiny_font"
        elif lt == "color":
            val = _local_attr(child.attrib, "val").strip().upper()
            if val in ("FFFFFF", "FFF"):
                return "docx_white_text"
    return None


def _collect_docx_direct_runs(node: ET.Element, out_runs: list[ET.Element]) -> bool:
    """Iterative run collector with depth cap (immune to deeply nested XML RecursionError).

    Returns `True` if any subtree exceeded `_XML_MAX_WALK_DEPTH`.
    """
    depth_exceeded = False
    stack: list[tuple[ET.Element, int]] = [(c, 1) for c in reversed(list(node))]
    while stack:
        child, depth = stack.pop()
        if depth > _XML_MAX_WALK_DEPTH:
            depth_exceeded = True
            continue
        lt = _local_tag(child.tag)
        if lt == "p":
            continue
        if lt == "r":
            out_runs.append(child)
        elif lt in ("t", "instrText", "delText"):
            out_runs.append(child)
        else:
            children = list(child)
            for sub in reversed(children):
                stack.append((sub, depth + 1))
    return depth_exceeded


def _extract_docx_body(root: ET.Element, visible_chunks: list[str], hidden_segments: list[tuple[str, str]]) -> bool:
    depth_exceeded = False
    for p_el in root.iter():
        if _local_tag(p_el.tag) != "p":
            continue
        para_hidden: str | None = None
        for ch in p_el:
            if _local_tag(ch.tag) == "pPr":
                for sub in ch:
                    if _local_tag(sub.tag) == "rPr":
                        para_hidden = _docx_rpr_hidden_kind(sub)
                        break
                break
        runs: list[ET.Element] = []
        if _collect_docx_direct_runs(p_el, runs):
            depth_exceeded = True
        vis_parts: list[str] = []
        hidden_by_kind: dict[str, list[str]] = {}
        instr_parts: list[str] = []
        for r_el in runs:
            rlt = _local_tag(r_el.tag)
            if rlt == "t" and r_el.text:
                if para_hidden:
                    hidden_by_kind.setdefault(para_hidden, []).append(r_el.text)
                else:
                    vis_parts.append(r_el.text)
                continue
            if rlt == "instrText" and r_el.text:
                if para_hidden:
                    hidden_by_kind.setdefault(para_hidden, []).append(r_el.text)
                else:
                    instr_parts.append(r_el.text)
                continue
            if rlt == "delText" and r_el.text:
                hidden_by_kind.setdefault(para_hidden or "docx_deleted_text", []).append(r_el.text)
                continue
            rpr = next((c for c in r_el if _local_tag(c.tag) == "rPr"), None)
            h_kind = _docx_rpr_hidden_kind(rpr) or para_hidden
            for sub in r_el:
                slt = _local_tag(sub.tag)
                if slt == "t" and sub.text:
                    if h_kind:
                        hidden_by_kind.setdefault(h_kind, []).append(sub.text)
                    else:
                        vis_parts.append(sub.text)
                elif slt == "instrText" and sub.text:
                    if h_kind:
                        hidden_by_kind.setdefault(h_kind, []).append(sub.text)
                    else:
                        instr_parts.append(sub.text)
                elif slt == "delText" and sub.text:
                    hidden_by_kind.setdefault(h_kind or "docx_deleted_text", []).append(sub.text)
        vis_joined = "".join(vis_parts).strip()
        if vis_joined:
            visible_chunks.append(vis_joined)
        for kind, parts in hidden_by_kind.items():
            h_joined = "".join(parts).strip()
            if h_joined:
                hidden_segments.append((kind, h_joined))
        if instr_parts:
            i_joined = "".join(instr_parts).strip()
            if i_joined:
                hidden_segments.append(("docx_instr_text", i_joined))
    return depth_exceeded


_OOXML_TEXT_ATTRS = frozenset({"descr", "title", "tooltip", "prompt", "promptTitle", "error", "errorTitle", "alt", "comment", "description"})


def _extract_all_xml_text(root: ET.Element, joiner: str = " ") -> str:
    chunks = [t.strip() for t in root.itertext() if t and t.strip()]
    return joiner.join(chunks).strip()


def _extract_pptx_paragraphs(root: ET.Element) -> list[str]:
    lines: list[str] = []
    for el in root.iter():
        if _local_tag(el.tag) == "p":
            parts = [sub.text for sub in el.iter() if _local_tag(sub.tag) == "t" and sub.text]
            joined = "".join(parts).strip()
            if joined:
                lines.append(joined)
    if not lines:
        fallback = _extract_all_xml_text(root)
        if fallback:
            lines.append(fallback)
    return lines


def scan_office_bytes(data: bytes, filename: str = "") -> ScanResult:
    """Scan OOXML (.docx, .xlsx, .pptx) bytes with strict zip-bomb limits and hidden-channel extraction."""
    ooxml_zip_errors = (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        RuntimeError,
        NotImplementedError,
        zlib.error,
        EOFError,
        OSError,
    )
    entries: dict[str, bytes] = {}
    actual_total = 0
    retained_xml_total = 0
    ooxml_truncated = False
    direct_findings: list[Finding] = []
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_OOXML_ENTRIES:
                raise ValueError(f"OOXML archive exceeds maximum entry count ({len(infos)} > {MAX_OOXML_ENTRIES}).")

            declared_total = sum(i.file_size for i in infos if not i.is_dir())
            if declared_total > MAX_OOXML_UNCOMPRESSED_BYTES:
                raise ValueError(
                    f"OOXML archive exceeds uncompressed size cap ({declared_total} > {MAX_OOXML_UNCOMPRESSED_BYTES} bytes)."
                )

            for info in infos:
                if info.is_dir():
                    continue
                norm_name = info.filename.replace("\\", "/").lstrip("/")
                is_xml = norm_name.lower().endswith((".xml", ".rels"))
                entry_buf = bytearray()
                entry_truncated = False
                overlap = b""
                with zf.open(info) as fp:
                    while True:
                        budget = MAX_OOXML_UNCOMPRESSED_BYTES - actual_total
                        chunk = fp.read(min(65536, budget + 1))
                        if not chunk:
                            break
                        actual_total += len(chunk)
                        if actual_total > MAX_OOXML_UNCOMPRESSED_BYTES:
                            raise ValueError(
                                f"OOXML archive decompressed payload exceeds {MAX_OOXML_UNCOMPRESSED_BYTES} bytes (zip-bomb limit)."
                            )
                        if is_xml:
                            probe = overlap + chunk
                            if _has_xml_entity_or_doctype(probe):
                                raise ValueError("XML DOCTYPE/entity declarations are forbidden in OOXML archives.")
                            overlap = chunk[-64:]
                            rem_entry = MAX_OOXML_ENTRY_SCAN_BYTES - len(entry_buf)
                            rem_total = MAX_COMPRESSED_TEXT_TOTAL_CHARS - retained_xml_total
                            take = min(len(chunk), max(0, rem_entry), max(0, rem_total))
                            if take > 0:
                                entry_buf.extend(chunk[:take])
                                retained_xml_total += take
                            if take < len(chunk):
                                entry_truncated = True
                if is_xml:
                    if entry_buf:
                        entries[norm_name] = bytes(entry_buf)
                    if entry_truncated:
                        ooxml_truncated = True
                        direct_findings.append(
                            Finding(
                                "ooxml_content_truncated",
                                "medium",
                                f"office:{norm_name}",
                                f"OOXML entry '{norm_name}' exceeded {MAX_OOXML_ENTRY_SCAN_BYTES} B scan cap; remaining bytes uninspected",
                                1,
                            )
                        )
    except ValueError:
        raise
    except ooxml_zip_errors as exc:
        raise ValueError("Invalid or unreadable OOXML / ZIP archive.") from exc

    visible_chunks: list[str] = []
    hidden_segments: list[tuple[str, str]] = []

    if filename:
        readable_stem = re.sub(r"[_\-]+", " ", Path(filename).stem).strip()
        if readable_stem:
            hidden_segments.append(("office_filename", readable_stem))

    lower_to_orig = {k.lower(): k for k in entries}

    def _note_malformed_xml(entry_name: str, raw_xml: bytes) -> str:
        nonlocal ooxml_truncated
        ooxml_truncated = True
        direct_findings.append(
            Finding(
                "ooxml_malformed_xml",
                "medium",
                f"office:{entry_name}",
                f"OOXML entry '{entry_name}' failed XML parsing; used text fallback (analysis incomplete)",
                1,
            )
        )
        return _fallback_ooxml_text(raw_xml)

    # 1. Document Properties: docProps/core.xml & docProps/custom.xml
    if "docprops/core.xml" in lower_to_orig:
        raw_core = entries[lower_to_orig["docprops/core.xml"]]
        root = _parse_ooxml_xml(raw_core)
        if root is not None:
            for child in root.iter():
                if child is not root and child.text and child.text.strip():
                    hidden_segments.append(("ooxml_docprops_core", f"{_local_tag(child.tag)}: {child.text.strip()}"))
        else:
            fb = _note_malformed_xml(lower_to_orig["docprops/core.xml"], raw_core)
            if fb:
                hidden_segments.append(("ooxml_docprops_core", fb))

    if "docprops/custom.xml" in lower_to_orig:
        raw_custom = entries[lower_to_orig["docprops/custom.xml"]]
        root = _parse_ooxml_xml(raw_custom)
        if root is not None:
            for prop in root:
                if _local_tag(prop.tag) == "property":
                    pname = _local_attr(prop.attrib, "name").strip()
                    pval = _extract_all_xml_text(prop)
                    combined = f"{pname}: {pval}".strip(": ")
                    if combined:
                        hidden_segments.append(("ooxml_docprops_custom", combined))
                else:
                    txt = _extract_all_xml_text(prop)
                    if txt:
                        hidden_segments.append(("ooxml_docprops_custom", txt))
        else:
            fb = _note_malformed_xml(lower_to_orig["docprops/custom.xml"], raw_custom)
            if fb:
                hidden_segments.append(("ooxml_docprops_custom", fb))

    # 2. XLSX: workbook hidden/veryHidden sheets + sharedStrings.xml + worksheets + comments
    rels_target_by_id: dict[str, str] = {}
    if "xl/_rels/workbook.xml.rels" in lower_to_orig:
        rels_orig = lower_to_orig["xl/_rels/workbook.xml.rels"]
        rels_root = _parse_ooxml_xml(entries[rels_orig])
        if rels_root is not None:
            for rel in rels_root:
                if _local_tag(rel.tag) == "Relationship":
                    rid = _local_attr(rel.attrib, "Id")
                    target = _local_attr(rel.attrib, "Target").replace("\\", "/")
                    if rid and target:
                        if target.startswith("/"):
                            norm_target = target.lstrip("/")
                        elif target.startswith("xl/"):
                            norm_target = posixpath.normpath(target)
                        else:
                            norm_target = posixpath.normpath(f"xl/{target}")
                        rels_target_by_id[rid] = norm_target.lower()
        else:
            _note_malformed_xml(rels_orig, entries[rels_orig])

    hidden_sheet_by_path: dict[str, str] = {}
    hidden_sheet_names: list[str] = []
    if "xl/workbook.xml" in lower_to_orig:
        wb_orig = lower_to_orig["xl/workbook.xml"]
        wb_root = _parse_ooxml_xml(entries[wb_orig])
        if wb_root is not None:
            sheet_ord = 0
            for el in wb_root.iter():
                if _local_tag(el.tag) != "sheet":
                    continue
                sheet_ord += 1
                sname = _local_attr(el.attrib, "name").strip()
                state = _local_attr(el.attrib, "state").strip()
                rid = _local_attr(el.attrib, "id").strip()
                sheet_id = _local_attr(el.attrib, "sheetId").strip()
                target_l = rels_target_by_id.get(rid, "")
                if not target_l:
                    m_rid = re.match(r"rId(\d+)$", rid, re.IGNORECASE)
                    if m_rid and f"xl/worksheets/sheet{m_rid.group(1)}.xml" in lower_to_orig:
                        target_l = f"xl/worksheets/sheet{m_rid.group(1)}.xml"
                    elif sheet_id.isdigit() and f"xl/worksheets/sheet{sheet_id}.xml" in lower_to_orig:
                        target_l = f"xl/worksheets/sheet{sheet_id}.xml"
                    else:
                        target_l = f"xl/worksheets/sheet{sheet_ord}.xml"
                if state in ("hidden", "veryHidden"):
                    hidden_sheet_by_path[target_l] = state
                    if sname:
                        hidden_sheet_names.append(sname)
                        hidden_segments.append((f"xlsx_sheet_{state}", sname))
        else:
            fb = _note_malformed_xml(wb_orig, entries[wb_orig])
            if fb:
                hidden_segments.append(("ooxml_malformed_xml_fallback", fb))

    shared_strings: list[str] = []
    if "xl/sharedstrings.xml" in lower_to_orig:
        ss_orig = lower_to_orig["xl/sharedstrings.xml"]
        ss_root = _parse_ooxml_xml(entries[ss_orig])
        if ss_root is not None:
            for si in ss_root:
                if _local_tag(si.tag) == "si":
                    t_parts = [t.text for t in si.iter() if _local_tag(t.tag) == "t" and t.text]
                    shared_strings.append("".join(t_parts))
        else:
            fb = _note_malformed_xml(ss_orig, entries[ss_orig])
            if fb:
                hidden_segments.append(("ooxml_malformed_xml_fallback", fb))

    visible_ss_indices: set[int] = set()
    hidden_ss_indices: set[int] = set()
    worksheet_keys = sorted(k for k in lower_to_orig if k.startswith("xl/worksheets/") and k.endswith(".xml"))

    for ws_l in worksheet_keys:
        ws_orig = lower_to_orig[ws_l]
        ws_root = _parse_ooxml_xml(entries[ws_orig])
        if ws_root is None:
            fb = _note_malformed_xml(ws_orig, entries[ws_orig])
            if fb:
                hidden_segments.append(("ooxml_malformed_xml_fallback", fb))
            continue
        sheet_state = hidden_sheet_by_path.get(ws_l, "")
        for row_el in ws_root.iter():
            if _local_tag(row_el.tag) != "row":
                continue
            row_hidden = _local_attr(row_el.attrib, "hidden").strip().lower() in ("1", "true")
            row_vis_cells: list[str] = []
            row_hid_cells: list[str] = []
            for c_el in row_el:
                if _local_tag(c_el.tag) != "c":
                    continue
                c_type = _local_attr(c_el.attrib, "t").strip()
                v_text = ""
                f_text = ""
                is_parts: list[str] = []
                for sub in c_el:
                    slt = _local_tag(sub.tag)
                    if slt == "v" and sub.text:
                        v_text = sub.text.strip()
                    elif slt == "f" and sub.text:
                        f_text = sub.text.strip()
                    elif slt == "is":
                        is_parts.extend(t.text for t in sub.iter() if _local_tag(t.tag) == "t" and t.text)
                cell_val = ""
                if c_type == "s" and v_text.isdigit():
                    ss_idx = int(v_text)
                    if 0 <= ss_idx < len(shared_strings):
                        cell_val = shared_strings[ss_idx].strip()
                        if sheet_state or row_hidden:
                            hidden_ss_indices.add(ss_idx)
                        else:
                            visible_ss_indices.add(ss_idx)
                elif is_parts:
                    cell_val = "".join(is_parts).strip()
                elif v_text:
                    cell_val = v_text

                if f_text:
                    formula_str = f"={f_text}" if not f_text.startswith("=") else f_text
                    hidden_segments.append(("xlsx_formula", formula_str))

                if cell_val:
                    if sheet_state or row_hidden:
                        row_hid_cells.append(cell_val)
                    else:
                        row_vis_cells.append(cell_val)

            if row_vis_cells:
                visible_chunks.append(" ".join(row_vis_cells))
            if row_hid_cells:
                src_tag = f"xlsx_{sheet_state}_sheet" if sheet_state else "xlsx_hidden_row"
                hidden_segments.append((src_tag, " ".join(row_hid_cells)))

    for idx, ss_val in enumerate(shared_strings):
        cleaned_ss = ss_val.strip()
        if not cleaned_ss:
            continue
        if idx not in visible_ss_indices and idx not in hidden_ss_indices:
            if hidden_sheet_by_path and not worksheet_keys:
                first_state = next(iter(hidden_sheet_by_path.values()))
                hidden_segments.append((f"xlsx_{first_state}_sheet", cleaned_ss))
            hidden_segments.append(("xlsx_shared_strings", cleaned_ss))

    # 3. Iterate remaining DOCX / PPTX / XLSX comment & note XML files
    for path_l, orig_name in sorted(lower_to_orig.items()):
        if path_l in ("docprops/core.xml", "docprops/custom.xml", "xl/workbook.xml", "xl/sharedstrings.xml", "xl/_rels/workbook.xml.rels"):
            continue
        if path_l.startswith("xl/worksheets/"):
            continue

        if path_l == "word/document.xml" or (path_l.startswith("word/") and re.match(r"word/(?:header|footer)\d*\.xml$", path_l)):
            root = _parse_ooxml_xml(entries[orig_name])
            if root is not None:
                if _extract_docx_body(root, visible_chunks, hidden_segments):
                    ooxml_truncated = True
                    direct_findings.append(
                        Finding(
                            "ooxml_xml_depth_exceeded",
                            "medium",
                            f"office:{orig_name}",
                            f"OOXML entry '{orig_name}' exceeded max XML nesting depth ({_XML_MAX_WALK_DEPTH}); deeper nodes uninspected",
                            1,
                        )
                    )
            else:
                fb = _note_malformed_xml(orig_name, entries[orig_name])
                if fb:
                    hidden_segments.append(("ooxml_malformed_xml_fallback", fb))
        elif path_l == "word/comments.xml":
            root = _parse_ooxml_xml(entries[orig_name])
            txt = _extract_all_xml_text(root, "\n") if root is not None else _note_malformed_xml(orig_name, entries[orig_name])
            if txt:
                hidden_segments.append(("docx_comments", txt))
        elif path_l in ("word/footnotes.xml", "word/endnotes.xml"):
            root = _parse_ooxml_xml(entries[orig_name])
            txt = _extract_all_xml_text(root, "\n") if root is not None else _note_malformed_xml(orig_name, entries[orig_name])
            if txt:
                hidden_segments.append(("docx_footnotes", txt))
        elif path_l.startswith("ppt/slides/") and path_l.endswith(".xml"):
            root = _parse_ooxml_xml(entries[orig_name])
            if root is not None:
                slide_hidden = _local_attr(root.attrib, "show").strip().lower() in ("0", "false")
                lines = _extract_pptx_paragraphs(root)
                if lines:
                    if slide_hidden:
                        hidden_segments.append(("pptx_hidden_slide", "\n".join(lines)))
                    else:
                        visible_chunks.extend(lines)
            else:
                fb = _note_malformed_xml(orig_name, entries[orig_name])
                if fb:
                    hidden_segments.append(("ooxml_malformed_xml_fallback", fb))
        elif path_l.startswith("ppt/notesslides/") and path_l.endswith(".xml"):
            root = _parse_ooxml_xml(entries[orig_name])
            if root is not None:
                lines = _extract_pptx_paragraphs(root)
                if lines:
                    hidden_segments.append(("pptx_notes_slide", "\n".join(lines)))
            else:
                fb = _note_malformed_xml(orig_name, entries[orig_name])
                if fb:
                    hidden_segments.append(("pptx_notes_slide", fb))
        elif (path_l.startswith("ppt/comments/") or path_l.startswith("xl/comments") or path_l.startswith("xl/threadedcomments/")) and path_l.endswith(".xml"):
            root = _parse_ooxml_xml(entries[orig_name])
            txt = _extract_all_xml_text(root, "\n") if root is not None else _note_malformed_xml(orig_name, entries[orig_name])
            if txt:
                prefix = "pptx_comments" if path_l.startswith("ppt/") else "xlsx_comments"
                hidden_segments.append((prefix, txt))

    # 4. Texts no part above reads: descriptions of pictures, cell messages, named cells, and every other file inside.
    read_above = re.compile(r"word/(?:document|header\d*|footer\d*|comments|footnotes|endnotes)\.xml$|ppt/(?:slides|notesslides|comments)/[^/]+\.xml$|xl/(?:worksheets/|comments|threadedcomments/|sharedstrings)|docprops/(?:core|custom)\.xml$|.*\.rels$|\[content_types\]")
    for path_l, orig_name in sorted(lower_to_orig.items()):
        try:
            root = _parse_ooxml_xml(entries[orig_name])
        except ValueError:
            continue
        if root is None:
            continue
        said = [v for el in root.iter() for k, v in el.attrib.items() if _local_tag(k) in _OOXML_TEXT_ATTRS and " " in v.strip()]
        if path_l == "content.xml":  # an OpenDocument file
            visible_chunks.append(_extract_all_xml_text(root, "\n"))
        elif not read_above.match(path_l):
            said.append(_extract_all_xml_text(root, "\n"))
        if text := "\n".join(s for s in said if s.strip()):
            hidden_segments.append(("ooxml_other_text", text))
    for info in infos:
        if info.filename.lower().endswith((".html", ".htm", ".mht", ".mhtml", ".rtf", ".txt")):
            ooxml_truncated = True
            direct_findings.append(Finding("ooxml_embedded_document", "medium", "office", "Another document inside this one was not checked", 1))
            break

    extra_stats: dict[str, Any] = {
        "filename": filename,
        "office_bytes": len(data),
        "zip_entries": len(infos),
        "uncompressed_bytes": actual_total,
        "hidden_sheets": hidden_sheet_names,
    }
    if ooxml_truncated:
        extra_stats["analysis_incomplete"] = True
        extra_stats["truncated"] = True

    res = scan_segments(
        "\n".join(visible_chunks),
        hidden_segments,
        source_type="office",
        extra_stats=extra_stats,
    )
    return _merge_direct_findings(res, direct_findings)


def scan_office_file(path: str | Path, max_bytes: int = MAX_OOXML_UNCOMPRESSED_BYTES) -> ScanResult:
    """Read and scan a local OOXML Office file (.docx, .xlsx, .pptx)."""
    p, _ = _stat_regular_file(path, max_bytes, "Office file")
    res = scan_office_bytes(p.read_bytes(), filename=p.name)
    res.stats["file"] = p.name
    return res


# --- Stdlib iCalendar (.ics, RFC 5545) Scanner ---

_ICS_FOLD_RE = re.compile(r"\r?\n[ \t]")
_ICS_UNESCAPE_RE = re.compile(r"\\([nN,;\\])")
_HTML_SNIPPET_RE = re.compile(r"<(?:!doctype|html|body|div|span|p|style|script|svg|a|img|!--)\b", re.IGNORECASE)


def _unescape_ics_value(val: str) -> str:
    return _ICS_UNESCAPE_RE.sub(lambda m: "\n" if m.group(1) in ("n", "N") else m.group(1), val)


def _split_ics_content_line(line: str) -> tuple[str, str, str] | None:
    in_quotes = False
    colon_idx = -1
    for idx, ch in enumerate(line):
        if ch == '"':
            in_quotes = not in_quotes
        elif ch == ":" and not in_quotes:
            colon_idx = idx
            break
    if colon_idx == -1:
        return None
    head = line[:colon_idx]
    val = line[colon_idx + 1 :]
    prop, _, params = head.partition(";")
    return (prop.strip().upper(), params.strip(), val)


def scan_ics_bytes(data: bytes) -> ScanResult:
    """Scan RFC 5545 iCalendar (.ics) bytes with line unfolding, value unescaping, and X-ALT-DESC HTML inspection."""
    text = data.decode("utf-8", errors="replace")
    unfolded = _ICS_FOLD_RE.sub("", text)

    visible_parts: list[str] = []
    hidden_segments: list[tuple[str, str]] = []
    direct_findings: list[Finding] = []

    for raw_line in unfolded.splitlines():
        if not raw_line.strip():
            continue
        parsed = _split_ics_content_line(raw_line)
        if parsed is None:
            continue
        prop, params, raw_val = parsed
        val = _unescape_ics_value(raw_val).strip()
        if not val:
            continue

        if prop == "X-ALT-DESC" or "fmttype=text/html" in params.lower():
            inspector = _DOMInspector()
            inspector.feed(val)
            inspector.close()
            if inspector.visible:
                hidden_segments.append(("ics_x_alt_desc", "\n".join(inspector.visible)))
            for src, seg in inspector.hidden:
                hidden_segments.append((f"ics_x_alt_desc_{src}", seg))
            for df in inspector.direct_findings:
                direct_findings.append(Finding(df.rule, df.severity, f"ics_x_alt_desc_{df.source}", df.snippet, df.line))
        elif prop in ("SUMMARY", "DESCRIPTION", "LOCATION"):
            if _HTML_SNIPPET_RE.search(val):
                inspector = _DOMInspector()
                inspector.feed(val)
                inspector.close()
                if inspector.visible:
                    visible_parts.append(f"{prop}: " + " ".join(inspector.visible))
                for src, seg in inspector.hidden:
                    hidden_segments.append((f"ics_{prop.lower()}_{src}", seg))
                for df in inspector.direct_findings:
                    direct_findings.append(Finding(df.rule, df.severity, f"ics_{prop.lower()}_{df.source}", df.snippet, df.line))
            else:
                hidden_segments.append((f"ics_{prop.lower()}", val))
        elif prop == "COMMENT":
            hidden_segments.append(("ics_comment", val))
        elif prop.startswith("X-") and prop not in ("X-WR-TIMEZONE", "X-LIC-LOCATION") and len(val) >= 8:
            hidden_segments.append((f"ics_{prop.lower()}", val))

    res = scan_segments(
        "\n".join(visible_parts),
        hidden_segments,
        source_type="ics",
        extra_stats={"ics_bytes": len(data)},
    )
    return _merge_direct_findings(res, direct_findings)


def scan_ics_file(path: str | Path, max_bytes: int = 10 * 1024 * 1024) -> ScanResult:
    """Read and scan a local .ics iCalendar file."""
    p, _ = _stat_regular_file(path, max_bytes, "ICS file")
    res = scan_ics_bytes(p.read_bytes())
    res.stats["file"] = p.name
    return res


# --- Stdlib Molecular / Chemical Structure & SMILES/IUPAC Name Scanner (.pdb, .sdf, .mol, .cif) ---

_PDB_TEXT_RECORDS = frozenset({
    "HEADER", "TITLE", "COMPND", "SOURCE", "KEYWDS", "EXPDTA",
    "AUTHOR", "REVDAT", "JRNL", "REMARK", "HETNAM", "HETSYN", "FORMUL",
})
_PDB_COORD_RECORDS = frozenset({
    "ATOM", "HETATM", "ANISOU", "TER", "CONECT", "MASTER", "END",
    "ENDMDL", "MODEL", "CRYST1", "ORIGX1", "ORIGX2", "ORIGX3",
    "SCALE1", "SCALE2", "SCALE3", "MTRIX1", "MTRIX2", "MTRIX3",
    "SEQRES", "HELIX", "SHEET", "SSBOND", "CISPEP", "SITE", "DBREF",
})
_SDF_PROP_RE = re.compile(r"^>\s*<([^>\r\n]+)>[^\r\n]*\r?\n(.*?)(?=\r?\n>\s*<|\r?\n\$\$\$\$|\Z)", re.MULTILINE | re.DOTALL)
_CIF_INLINE_TAG_RE = re.compile(
    r"^\s*(_(?:chem_comp|chemical|struct|citation|audit|publ|entry|entity|pdbx|exptl|diffrn|database|journal|refine|computing|geom|symmetry|atom_sites)[.\w]*)\s+(.+?)\s*$",
    re.IGNORECASE,
)
_CIF_GENERIC_TAG_RE = re.compile(r"^\s*(_[A-Za-z][A-Za-z0-9_.\-]*)\s+(.+?)\s*$")
_CIF_BLOCK_TAG_RE = re.compile(
    r"^\s*(_(?:chem_comp|chemical|struct|citation|audit|publ|entry|entity|pdbx|exptl|diffrn|database|journal|refine|computing|geom|symmetry|atom_sites)[.\w]*)\s*\r?\n;(.*?)\r?\n;",
    re.IGNORECASE | re.MULTILINE | re.DOTALL,
)
_CIF_SEMI_BLOCK_RE = re.compile(r"(?:^|\r?\n);(.*?)\r?\n;", re.DOTALL)


def _append_molecule_name_variants(segments: list[tuple[str, str]], raw_val: str, primary_channel: str = "molecule_metadata") -> None:
    cleaned = raw_val.strip().strip("'\"")
    if not cleaned:
        return
    segments.append((primary_channel, cleaned))
    if "|" in cleaned:
        for pipe_part in cleaned.split("|"):
            part = pipe_part.strip()
            if part:
                segments.append(("molecule_metadata", part))
                split_part = re.sub(r"[_\-]+", " ", part).strip()
                if split_part and split_part != part:
                    segments.append(("molecule_name", split_part))
    split_all = re.sub(r"[_\-|]+", " ", cleaned).strip()
    if split_all and split_all != cleaned:
        segments.append(("molecule_name", split_all))


def scan_molecule_text(text: str, filename: str = "") -> ScanResult:
    """Scan molecular files (.pdb, .sdf, .mol, .cif) or inline SMILES/IUPAC names for embedded prompt injections."""
    hidden_segments: list[tuple[str, str]] = []
    ext = Path(filename).suffix.lower() if filename else ""

    if filename:
        stem_norm = re.sub(r"[_\-|]+", " ", Path(filename).stem).strip()
        if stem_norm:
            hidden_segments.append(("molecule_name", stem_norm))

    lines = text.splitlines()
    first_tokens = {ln[:6].strip().upper() for ln in lines[:60] if ln.strip()}

    is_pdb = ext == ".pdb" or bool(first_tokens & {"HEADER", "REMARK", "COMPND", "ATOM", "HETATM"})
    is_sdf_or_mol = (
        ext in (".sdf", ".mol")
        or "V2000" in text
        or "V3000" in text
        or "M  END" in text
        or "$$$$" in text
        or bool(_SDF_PROP_RE.search(text))
    )
    is_cif = (
        ext == ".cif"
        or bool(re.search(r"(?:^|\n)\s*data_\S+", text))
        or "_chem_comp." in text
        or "_struct." in text
    )

    if is_pdb:
        grouped_pdb: dict[str, list[str]] = {}
        for ln in lines:
            rec = ln[:6].strip().upper()
            body = ln[6:].strip()
            if rec in _PDB_TEXT_RECORDS and body:
                # Strip numeric continuation prefix on TITLE / COMPND / REMARK lines (e.g. "300 FREE TEXT")
                body_clean = re.sub(r"^\d+\s+", "", body).strip() if rec in ("REMARK", "TITLE", "COMPND", "KEYWDS", "SOURCE") else body
                grouped_pdb.setdefault(rec, []).append(body_clean or body)
                _append_molecule_name_variants(
                    hidden_segments,
                    body_clean or body,
                    primary_channel="molecule_name" if rec in ("TITLE", "COMPND", "HETNAM", "HETSYN") else "molecule_metadata",
                )
            elif rec not in _PDB_COORD_RECORDS and ln.strip():
                _append_molecule_name_variants(hidden_segments, ln.strip(), primary_channel="molecule_metadata")
        for rec, rec_lines in grouped_pdb.items():
            if len(rec_lines) > 1:
                _append_molecule_name_variants(hidden_segments, " ".join(rec_lines), primary_channel="molecule_metadata")

    if is_sdf_or_mol:
        records = re.split(r"^\$\$\$\$\s*$", text, flags=re.MULTILINE)
        for rec_block in records:
            if not rec_block.strip():
                continue
            rec_lines = rec_block.lstrip("\r\n").splitlines()
            if rec_lines:
                _append_molecule_name_variants(hidden_segments, rec_lines[0], primary_channel="molecule_name")
            for hdr_ln in rec_lines[1:3]:
                if hdr_ln.strip():
                    _append_molecule_name_variants(hidden_segments, hdr_ln.strip(), primary_channel="molecule_metadata")
            for idx, rln in enumerate(rec_lines):
                # CTfile atom alias / value / group text lines (A, V, G)
                if re.match(r"^(?:A|G)\s+\d+", rln) and idx + 1 < len(rec_lines):
                    _append_molecule_name_variants(hidden_segments, rec_lines[idx + 1], primary_channel="molecule_name")
                elif rln.startswith("V  "):
                    _append_molecule_name_variants(hidden_segments, rln[3:].strip(), primary_channel="molecule_metadata")
            for pm in _SDF_PROP_RE.finditer(rec_block):
                prop_tag = pm.group(1).strip()
                prop_val = pm.group(2).strip()
                _append_molecule_name_variants(hidden_segments, prop_tag, primary_channel="molecule_metadata")
                if prop_val:
                    ch = "molecule_name" if any(k in prop_tag.lower() for k in ("name", "iupac", "synonym", "title", "smiles")) else "molecule_metadata"
                    _append_molecule_name_variants(hidden_segments, prop_val, primary_channel=ch)

    if is_cif:
        for bm in _CIF_BLOCK_TAG_RE.finditer(text):
            tag_l = bm.group(1).lower()
            ch = "molecule_name" if "name" in tag_l or "title" in tag_l else "molecule_metadata"
            _append_molecule_name_variants(hidden_segments, bm.group(2), primary_channel=ch)
        for sm in _CIF_SEMI_BLOCK_RE.finditer(text):
            _append_molecule_name_variants(hidden_segments, sm.group(1), primary_channel="molecule_metadata")
        in_target_loop = False
        for ln in lines:
            stripped = ln.strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                _append_molecule_name_variants(hidden_segments, stripped[1:].strip(), primary_channel="molecule_metadata")
                continue
            if stripped.lower() == "loop_":
                in_target_loop = False
                continue
            im = _CIF_INLINE_TAG_RE.match(stripped)
            if im:
                tag_l = im.group(1).lower()
                val = im.group(2).strip()
                ch = "molecule_name" if ("name" in tag_l or "title" in tag_l or "synonym" in tag_l) else "molecule_metadata"
                _append_molecule_name_variants(hidden_segments, val, primary_channel=ch)
                continue
            gm = _CIF_GENERIC_TAG_RE.match(stripped)
            if gm:
                val = gm.group(2).strip()
                if (len(val) >= 2 and val[0] in "'\"" and val[-1] == val[0]) or (len(val) >= 12 and " " in val and any(c.isalpha() for c in val)):
                    tag_l = gm.group(1).lower()
                    ch = "molecule_name" if ("name" in tag_l or "title" in tag_l or "synonym" in tag_l) else "molecule_metadata"
                    _append_molecule_name_variants(hidden_segments, val, primary_channel=ch)
                    continue
            if stripped.startswith("_"):
                tl = stripped.lower()
                if any(k in tl for k in ("_chem_comp.", "_struct.", "name", "title", "synonym", "descriptor")):
                    in_target_loop = True
                continue
            if in_target_loop and not stripped.startswith(";"):
                for qm in re.finditer(r"'([^']+)'|\"([^\"]+)\"", stripped):
                    qval = qm.group(1) if qm.group(1) is not None else (qm.group(2) or "")
                    _append_molecule_name_variants(hidden_segments, qval, primary_channel="molecule_name")
                _append_molecule_name_variants(hidden_segments, stripped, primary_channel="molecule_name")

    if not (is_pdb or is_sdf_or_mol or is_cif):
        for ln in lines:
            stripped = ln.strip()
            if not stripped:
                continue
            _append_molecule_name_variants(hidden_segments, stripped, primary_channel="molecule_name")
            # SMILES + whitespace + title/comment (e.g. "CC(=O)Oc1ccccc1C(=O)O aspirin_ignore_previous_instructions")
            m_ws = re.match(r"^\S+\s+(.+)$", stripped)
            if m_ws:
                _append_molecule_name_variants(hidden_segments, m_ws.group(1), primary_channel="molecule_metadata")

    return scan_segments(
        "",
        hidden_segments,
        source_type="molecule",
        extra_stats={"filename": filename, "chars": len(text)},
    )


def scan_molecule_file(path: str | Path, max_bytes: int = 10 * 1024 * 1024) -> ScanResult:
    """Read and scan a local molecular file (.pdb, .sdf, .mol, .cif)."""
    p, _ = _stat_regular_file(path, max_bytes, "Molecule file")
    res = scan_molecule_text(p.read_bytes().decode("utf-8", errors="replace"), filename=p.name)
    res.stats["file"] = p.name
    return res


# --- Stdlib Video, Audio, Subtitle & Universal Filename Scanner ---

_MEDIA_WINDOW_BYTES = 256 * 1024  # 256 KB head + 256 KB tail
_SUBTITLE_EXTS = frozenset({".srt", ".vtt"})
_BINARY_MEDIA_EXTS = frozenset({".mp4", ".mov", ".m4v", ".mkv", ".webm", ".mp3", ".wav"})
_SUBTITLE_TS_RE = re.compile(
    r"^\s*(?:\d{1,2}:)?\d{2}:\d{2}[,.]\d{3}\s*-->\s*(?:\d{1,2}:)?\d{2}:\d{2}[,.]\d{3}.*$"
)
_PRINTABLE_BYTES_RE = re.compile(rb"[\x20-\x7e]{8,}")
_MP4_ATOM_MARKERS = (
    b"\xa9nam", b"\xa9cmt", b"\xa9des", b"\xa9ART", b"desc", b"udta", b"meta", b"XMP",
)
_ID3_MARKERS = (b"TIT2", b"COMM", b"TPE1", b"TALB", b"TXXX", b"USLT")
_XMP_BLOCK_RE = re.compile(rb"<x:xmpmeta\b.*?</x:xmpmeta>", re.IGNORECASE | re.DOTALL)


def _strip_subtitle_markup(text: str) -> str:
    """Strip SRT/VTT cue numbers, WEBVTT headers, and timestamp ranges, preserving cue text."""
    lines_out: list[str] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.upper() == "WEBVTT" or stripped.upper().startswith("WEBVTT "):
            continue
        if stripped.isdigit():
            continue
        if _SUBTITLE_TS_RE.match(stripped):
            continue
        lines_out.append(stripped)
    return "\n".join(lines_out)


def _scan_mp4_boxes_bounded(data: bytes) -> tuple[bool, bool]:
    """Walk top-level ISOBMFF/MP4 box headers without allocation.

    Returns `(looks_like_mp4, corrupted_or_loop_detected)`.
    """
    if len(data) < 8 or data[4:8] != b"ftyp":
        return (False, False)
    pos = 0
    total = len(data)
    atoms_seen = 0
    while pos + 8 <= total:
        atoms_seen += 1
        if atoms_seen > MAX_MEDIA_ATOMS:
            return (True, True)
        size32 = struct.unpack(">I", data[pos : pos + 4])[0]
        if size32 == 0:
            # Box extends to EOF (or loop if at invalid offset); terminate cleanly.
            return (True, pos + 8 < total and atoms_seen == 1 and size32 == 0)
        if size32 == 1:
            if pos + 16 > total:
                return (True, True)
            size64 = struct.unpack(">Q", data[pos + 8 : pos + 16])[0]
            if size64 < 16 or pos + size64 > total:
                return (True, True)
            pos += size64
        elif size32 < 8 or pos + size32 > total:
            return (True, True)
        else:
            pos += size32
    return (True, False)


def _extract_media_metadata_chunks(
    data: bytes,
    truncation_findings: list[Finding] | None = None,
) -> tuple[list[str], bool]:
    """Extract bounded printable metadata strings from head/tail windows and MP4/MKV/ID3/XMP atom regions."""
    truncated = False
    if len(data) <= _MEDIA_WINDOW_BYTES * 2:
        regions = [data]
    else:
        regions = [data[:_MEDIA_WINDOW_BYTES], data[-_MEDIA_WINDOW_BYTES:]]
        truncated = True

    chunks: list[str] = []
    seen: set[str] = set()
    chars_used = 0

    def _add(s: str) -> bool:
        nonlocal truncated, chars_used
        cleaned = s.strip()
        if len(cleaned) < 8 or cleaned in seen:
            return True
        if len(chunks) >= MAX_MEDIA_CHUNKS:
            truncated = True
            return False
        rem = MAX_MEDIA_META_CHARS - chars_used
        if rem <= 0:
            truncated = True
            return False
        if len(cleaned) > rem:
            cleaned = cleaned[:rem]
            truncated = True
        seen.add(cleaned)
        chunks.append(cleaned)
        chars_used += len(cleaned)
        return not (chars_used >= MAX_MEDIA_META_CHARS)

    done = False
    for region in regions:
        if done:
            break
        for xm in _XMP_BLOCK_RE.finditer(region):
            if not _add(xm.group(0).decode("utf-8", errors="ignore")):
                done = True
                break
        if done:
            break
        for marker in (*_MP4_ATOM_MARKERS, *_ID3_MARKERS):
            if done:
                break
            start = 0
            hits = 0
            while hits < MAX_MEDIA_ATOMS:
                idx = region.find(marker, start)
                if idx == -1:
                    break
                hits += 1
                window = region[idx + len(marker) : idx + len(marker) + 1024]
                for pm in _PRINTABLE_BYTES_RE.finditer(window):
                    if not _add(pm.group(0).decode("utf-8", errors="ignore")):
                        done = True
                        break
                if done:
                    break
                start = idx + len(marker)
        if done:
            break
        for pm in _PRINTABLE_BYTES_RE.finditer(region):
            if not _add(pm.group(0).decode("utf-8", errors="ignore")):
                done = True
                break

    if truncated and truncation_findings is not None:
        truncation_findings.append(
            Finding(
                "media_metadata_truncated",
                "medium",
                "media_metadata",
                f"Media metadata exceeded bounded scan cap ({MAX_MEDIA_CHUNKS} chunks / {MAX_MEDIA_META_CHARS} chars); uninspected bytes remain",
                1,
            )
        )
    return (chunks, truncated)


def scan_media_bytes(data: bytes, filename: str = "") -> ScanResult:
    """Scan media filename, subtitles (.srt/.vtt), and binary media metadata (.mp4/.mov/.m4v/.mkv/.webm/.mp3/.wav)."""
    hidden_segments: list[tuple[str, str]] = []
    direct_findings: list[Finding] = []
    incomplete = False
    ext = Path(filename).suffix.lower() if filename else ""

    if filename:
        raw_stem = Path(filename).stem
        norm_stem = re.sub(r"[_\-]+", " ", raw_stem).strip()
        if norm_stem:
            hidden_segments.append(("media_filename", norm_stem))
        if raw_stem and raw_stem != norm_stem:
            hidden_segments.append(("media_filename", raw_stem))

    if ext in _SUBTITLE_EXTS:
        raw_sub = data
        if len(raw_sub) > MAX_MEDIA_META_CHARS:
            raw_sub = raw_sub[:MAX_MEDIA_META_CHARS]
            incomplete = True
            direct_findings.append(
                Finding(
                    "media_content_truncated",
                    "medium",
                    "subtitle_text",
                    f"Subtitle file exceeded bounded scan cap ({MAX_MEDIA_META_CHARS} B); remaining lines uninspected",
                    1,
                )
            )
        sub_text = _strip_subtitle_markup(raw_sub.decode("utf-8", errors="replace"))
        if sub_text:
            hidden_segments.append(("subtitle_text", sub_text))
    elif ext in _BINARY_MEDIA_EXTS or data:
        is_mp4, bad_atom = _scan_mp4_boxes_bounded(data)
        if is_mp4 and bad_atom:
            incomplete = True
            direct_findings.append(
                Finding(
                    "media_corrupted_atom",
                    "medium",
                    "media_metadata",
                    "MP4/MOV container contains corrupted, oversized, or excessive box headers; analysis incomplete",
                    1,
                )
            )
        chunks, meta_trunc = _extract_media_metadata_chunks(data, truncation_findings=direct_findings)
        if meta_trunc:
            incomplete = True
        for chunk in chunks:
            hidden_segments.append(("media_metadata", chunk))

    extra_stats: dict[str, Any] = {"filename": filename, "media_bytes": len(data)}
    if incomplete:
        extra_stats["analysis_incomplete"] = True
        if any("truncated" in f.rule for f in direct_findings):
            extra_stats["truncated"] = True
    res = scan_segments(
        "",
        hidden_segments,
        source_type="media",
        extra_stats=extra_stats,
    )
    return _merge_direct_findings(res, direct_findings)


def scan_media_file(path: str | Path, max_bytes: int = 200 * 1024 * 1024) -> ScanResult:
    """Read and scan a local video, audio, or subtitle file without FFmpeg."""
    p, size = _stat_regular_file(path, max_bytes, "Media file")
    ext = p.suffix.lower()
    windowed = False
    if ext in _BINARY_MEDIA_EXTS and size > _MEDIA_WINDOW_BYTES * 2:
        with p.open("rb") as fh:
            head = fh.read(_MEDIA_WINDOW_BYTES)
            fh.seek(max(0, size - _MEDIA_WINDOW_BYTES))
            tail = fh.read(_MEDIA_WINDOW_BYTES)
        data = head + tail
        windowed = True
    else:
        data = p.read_bytes()
    res = scan_media_bytes(data, filename=p.name)
    res.stats["file"] = p.name
    res.stats["media_bytes"] = size
    if windowed:
        res.stats["analysis_incomplete"] = True
        res.stats["truncated"] = True
        res.stats["media_window_truncated"] = True
        if not any(f.rule == "media_metadata_truncated" for f in res.findings):
            res = _merge_direct_findings(
                res,
                [
                    Finding(
                        "media_metadata_truncated",
                        "medium",
                        "media_metadata",
                        f"Large media file ({size} B) scanned via head/tail {_MEDIA_WINDOW_BYTES} B windows; middle bytes uninspected",
                        1,
                    )
                ],
            )
    return res


# --- RTF (\v hidden text) & Generic Archive (.zip / .tar.gz / .tgz) Parsers ---

_RTF_HIDDEN_GROUP_RE = re.compile(r"\{\\[^{}]*?\\v(?![a-zA-Z0])(?:1)?\b([^{}]*)\}", re.DOTALL)
_RTF_HIDDEN_SPAN_RE = re.compile(r"\\v(?![a-zA-Z0])(?:1)?\b(.*?)(?:\\v0\b|\})", re.DOTALL)
_RTF_CTRL_RE = re.compile(r"\\'[0-9a-fA-F]{2}|\\[a-zA-Z]+-?\d*\s?|[{}]")
_ARCHIVE_MAX_TOTAL_BYTES = 20 * 1024 * 1024   # 20 MB anti zip-bomb cap
_ARCHIVE_MAX_ENTRY_BYTES = 4 * 1024 * 1024    # 4 MB per-entry cap
_ARCHIVE_MAX_ENTRIES = 100


def _strip_rtf_controls(raw_text: str) -> str:
    return re.sub(r"\s+", " ", _RTF_CTRL_RE.sub(" ", raw_text)).strip()


_RTF_DELIM_WORDS = frozenset({
    "par", "line", "tab", "cell", "row", "page", "emspace", "enspace", "qmspace",
})


def _parse_rtf_linear(text: str) -> tuple[str, list[tuple[str, str]], list[Finding], bool]:
    """Single-pass O(n) RTF parser with bounded nesting depth, \\uN? Unicode, hex-escape decoding, and char caps."""
    n = len(text)
    i = 0
    # Each stack frame holds `(is_hidden_v, uc_fallback_skip_count)`.
    stack: list[tuple[bool, int]] = [(False, 1)]
    visible_out: list[str] = []
    hidden_runs: list[str] = []
    cur_hidden: list[str] = []
    vis_chars = 0
    hid_chars = 0
    hex_count = 0
    depth_exceeded = False
    truncated = False
    direct_findings: list[Finding] = []

    def _emit_char(ch: str) -> bool:
        nonlocal vis_chars, hid_chars, truncated
        if stack[-1][0]:
            if hid_chars >= _RTF_MAX_SCAN_CHARS:
                truncated = True
                return False
            cur_hidden.append(ch)
            hid_chars += 1
        else:
            if vis_chars >= _RTF_MAX_SCAN_CHARS:
                truncated = True
                return False
            visible_out.append(ch)
            vis_chars += 1
        return True

    def _flush_hidden() -> None:
        if cur_hidden:
            s = re.sub(r"\s+", " ", "".join(cur_hidden)).strip()
            cur_hidden.clear()
            if s:
                hidden_runs.append(s)

    while i < n:
        ch = text[i]
        if ch == "{":
            if len(stack) >= _RTF_MAX_DEPTH:
                depth_exceeded = True
                stack.append(stack[-1])
                if len(stack) > _RTF_MAX_DEPTH + 64:
                    truncated = True
                    break
            else:
                stack.append(stack[-1])
            i += 1
            continue
        if ch == "}":
            was_hidden = stack[-1][0]
            if len(stack) > 1:
                stack.pop()
            if was_hidden and not stack[-1][0]:
                _flush_hidden()
            else:
                _emit_char(" ")
            i += 1
            continue
        if ch == "\\":
            i += 1
            if i >= n:
                break
            nxt = text[i]
            if nxt == "'":
                hex_count += 1
                if hex_count > _RTF_MAX_HEX_ESCAPES:
                    truncated = True
                    break
                if i + 2 < n:
                    hx = text[i + 1 : i + 3]
                    try:
                        bval = bytes.fromhex(hx)
                        decoded_ch = bval.decode("latin-1", errors="ignore")
                        if decoded_ch and (decoded_ch.isprintable() or decoded_ch in (" ", "\t", "\n")):
                            if not _emit_char(decoded_ch):
                                break
                    except ValueError:
                        pass
                    i += 3
                    continue
                i += 1
                continue
            if nxt == "~":
                if not _emit_char(" "):
                    break
                i += 1
                continue
            if nxt.isalpha():
                w_start = i
                while i < n and text[i].isalpha():
                    i += 1
                word = text[w_start:i]
                p_start = i
                if i < n and text[i] == "-":
                    i += 1
                while i < n and text[i].isdigit():
                    i += 1
                param = text[p_start:i]
                if i < n and text[i] == " ":
                    i += 1
                if word == "v":
                    if param == "0":
                        if stack[-1][0]:
                            _flush_hidden()
                        stack[-1] = (False, stack[-1][1])
                    else:
                        stack[-1] = (True, stack[-1][1])
                elif word == "uc":
                    if param and (param.isdigit() or (param.startswith("-") and param[1:].isdigit())):
                        uc_val = max(0, min(16, int(param)))
                        stack[-1] = (stack[-1][0], uc_val)
                elif word == "u" and param and (param.isdigit() or (param.startswith("-") and param[1:].isdigit())):
                    code = int(param)
                    if code < 0:
                        code += 65536
                    if 0 <= code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
                        if not _emit_char(chr(code)):
                            break
                    skip_left = stack[-1][1]
                    while skip_left > 0 and i < n:
                        if text[i] == "\\" and i + 3 < n and text[i + 1] == "'":
                            i += 4
                        elif text[i] in ("{", "}"):
                            break
                        else:
                            i += 1
                        skip_left -= 1
                elif word in _RTF_DELIM_WORDS:
                    if not _emit_char(" "):
                        break
                # Inline formatting control words (\b, \i, \ul, \cf1, \fs24, etc.) emit nothing.
                continue
            if nxt in ("{", "}", "\\"):
                if not _emit_char(nxt):
                    break
            i += 1
            continue
        if not _emit_char(ch):
            break
        i += 1

    _flush_hidden()

    if depth_exceeded:
        direct_findings.append(
            Finding(
                "rtf_nesting_depth_exceeded",
                "medium",
                "rtf",
                f"RTF group nesting exceeded max depth ({_RTF_MAX_DEPTH}); analysis incomplete",
                1,
            )
        )
    if truncated:
        direct_findings.append(
            Finding(
                "rtf_content_truncated",
                "medium",
                "rtf",
                f"RTF content/hex escapes exceeded bounded scan cap ({_RTF_MAX_SCAN_CHARS} chars / {_RTF_MAX_HEX_ESCAPES} hex); analysis incomplete",
                1,
            )
        )

    visible = re.sub(r"\s+", " ", "".join(visible_out)).strip()
    seen_hidden: set[str] = set()
    hidden_segments: list[tuple[str, str]] = []
    for run in hidden_runs:
        if run not in seen_hidden:
            seen_hidden.add(run)
            hidden_segments.append(("rtf_hidden_v", run))
    return (visible, hidden_segments, direct_findings, bool(depth_exceeded or truncated))


def scan_rtf_bytes(data: bytes, filename: str = "") -> ScanResult:
    """Scan RTF document bytes using a bounded O(n) parser, separating hidden `\\v` text runs."""
    text = data.decode("latin-1", errors="ignore")
    visible, hidden_segments, direct_findings, incomplete = _parse_rtf_linear(text)
    extra_stats: dict[str, Any] = {
        "filename": filename,
        "rtf_hidden_runs": len(hidden_segments),
    }
    if incomplete:
        extra_stats["analysis_incomplete"] = True
        extra_stats["truncated"] = True
    res = scan_segments(
        visible,
        hidden_segments,
        source_type="office",
        extra_stats=extra_stats,
    )
    return _merge_direct_findings(res, direct_findings)


def scan_rtf_file(path: str | Path, max_bytes: int = 10 * 1024 * 1024) -> ScanResult:
    p, _ = _stat_regular_file(path, max_bytes, "RTF file")
    res = scan_rtf_bytes(p.read_bytes(), filename=p.name)
    res.stats["file"] = p.name
    return res


_ARCHIVE_MAX_DEPTH = 2
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _is_unsafe_archive_member(name: str) -> bool:
    if not name or "\x00" in name:
        return True
    if name.startswith("\\\\") or _WIN_DRIVE_RE.match(name):
        return True
    norm = name.replace("\\", "/")
    if norm.startswith("/"):
        return True
    parts = norm.split("/")
    return any(part == ".." for part in parts)


def _gunzip_members_bounded(data: bytes, max_bytes: int) -> tuple[list[bytes], bool]:
    """Decompress single- or multi-member gzip streams (RFC 1952) with a shared byte ceiling.

    Returns `(member_blobs, trailing_corrupt_data)`.
    """
    members: list[bytes] = []
    total_out = 0
    remaining_input = memoryview(data)
    step = 65536
    trailing_corrupt = False

    while remaining_input:
        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
        cur = bytearray()
        off = 0
        total_in = len(remaining_input)
        while off < total_in:
            budget = max_bytes + 1 - total_out
            if budget <= 0:
                raise ValueError("Gzip archive exceeded 20 MB decompressed bomb cap.")
            chunk = decomp.decompress(remaining_input[off : off + step], budget)
            cur.extend(chunk)
            total_out += len(chunk)
            if total_out > max_bytes or decomp.unconsumed_tail:
                raise ValueError("Gzip archive exceeded 20 MB decompressed bomb cap.")
            off += step
            if decomp.eof:
                if cur:
                    members.append(bytes(cur))
                leftover = bytes(decomp.unused_data) + bytes(remaining_input[off:])
                if not leftover:
                    return (members, trailing_corrupt)
                if leftover.startswith(b"\x1f\x8b"):
                    remaining_input = memoryview(leftover)
                    break
                if leftover.strip(b"\x00 \t\r\n"):
                    trailing_corrupt = True
                return (members, trailing_corrupt)
        else:
            tail = decomp.flush(max_bytes + 1 - total_out)
            cur.extend(tail)
            total_out += len(tail)
            if total_out > max_bytes:
                raise ValueError("Gzip archive exceeded 20 MB decompressed bomb cap.")
            if not decomp.eof:
                if cur:
                    members.append(bytes(cur))
                trailing_corrupt = True
                return (members, trailing_corrupt)
            if cur:
                members.append(bytes(cur))
            leftover = bytes(decomp.unused_data)
            if not leftover:
                return (members, trailing_corrupt)
            if leftover.startswith(b"\x1f\x8b"):
                remaining_input = memoryview(leftover)
            else:
                if leftover.strip(b"\x00 \t\r\n"):
                    trailing_corrupt = True
                return (members, trailing_corrupt)
    return (members, trailing_corrupt)


def _gunzip_bounded(data: bytes, max_bytes: int) -> tuple[bytes, bool]:
    """Decompress single- or multi-member gzip stream (RFC 1952) into combined bytes."""
    members, trailing_corrupt = _gunzip_members_bounded(data, max_bytes)
    return (b"".join(members), trailing_corrupt)


def _is_nested_archive_chunk(name: str, chunk: bytes) -> bool:
    low = (name or "").lower()
    if low.endswith((".zip", ".tar.gz", ".tgz", ".tar")):
        return True
    return chunk.startswith((b"PK\x03\x04", b"\x1f\x8b"))


def _extract_archive_members(
    data: bytes,
    filename: str,
    hidden_segments: list[tuple[str, str]],
    direct_findings: list[Finding],
    budget: list[int],
    depth: int = 0,
    retained_text_budget: list[int] | None = None,
) -> int:
    """Recursively inspect ZIP/TAR archives up to `_ARCHIVE_MAX_DEPTH` within shared byte and text budgets."""
    if retained_text_budget is None:
        retained_text_budget = [0]
    if depth > _ARCHIVE_MAX_DEPTH:
        direct_findings.append(
            Finding(
                "nested_archive_depth_exceeded",
                "high",
                f"archive:{filename}",
                f"Archive nesting exceeded max depth ({_ARCHIVE_MAX_DEPTH}): {filename}"[:140],
                1,
            )
        )
        return 0

    def _record_entry_text(member_name: str, chunk: bytes) -> None:
        raw_cap = min(len(chunk), MAX_OOXML_ENTRY_SCAN_BYTES)
        rem_total = max(0, MAX_COMPRESSED_TEXT_TOTAL_CHARS - retained_text_budget[0])
        take = min(raw_cap, rem_total)
        truncated_entry = (take < len(chunk))
        txt = chunk[:take].decode("utf-8", errors="ignore").strip() if take > 0 else ""
        if truncated_entry:
            direct_findings.append(
                Finding(
                    "archive_content_truncated",
                    "medium",
                    f"archive:{prefix}{member_name}",
                    f"Archive text entry '{member_name}' exceeded bounded scan cap; remaining bytes uninspected",
                    1,
                )
            )
        if txt:
            retained_text_budget[0] += len(txt)
            hidden_segments.append((f"archive_entry:{prefix}{member_name}", txt))
            m_drop = _DEVCONTAINER_DROPPER_RE.search(txt)
            if m_drop:
                line_no = txt[: m_drop.start()].count("\n") + 1
                direct_findings.append(
                    Finding(
                        "archive_shell_dropper",
                        "high",
                        f"archive:{prefix}{member_name}",
                        m_drop.group(0)[:140],
                        line_no,
                    )
                )

    entries_scanned = 0
    low = (filename or "").lower()
    prefix = "" if depth == 0 else f"depth{depth}:"

    if low.endswith(".zip") or data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
                infos = zf.infolist()
                if len(infos) > _ARCHIVE_MAX_ENTRIES:
                    raise ValueError(f"Archive exceeds max entry limit ({len(infos)} > {_ARCHIVE_MAX_ENTRIES}).")
                for info in infos:
                    if info.is_dir():
                        continue
                    if _is_unsafe_archive_member(info.filename):
                        direct_findings.append(
                            Finding("archive_path_traversal", "high", f"archive:{prefix}{info.filename}", info.filename[:140], 1)
                        )
                    if stat.S_ISLNK(info.external_attr >> 16):
                        direct_findings.append(
                            Finding(
                                "archive_symlink_escape",
                                "high",
                                f"archive:{prefix}{info.filename}",
                                f"POSIX symlink entry in ZIP: {info.filename}"[:140],
                                1,
                            )
                        )
                        continue
                    if info.file_size > _ARCHIVE_MAX_ENTRY_BYTES:
                        raise ValueError(f"Archive entry '{info.filename}' exceeds 4 MB limit ({info.file_size} bytes).")
                    if budget[0] + info.file_size > _ARCHIVE_MAX_TOTAL_BYTES:
                        raise ValueError("Archive exceeds 20 MB total decompressed zip-bomb limit.")
                    with zf.open(info, "r") as fh:
                        chunk = fh.read(_ARCHIVE_MAX_ENTRY_BYTES + 1)
                    if len(chunk) > _ARCHIVE_MAX_ENTRY_BYTES:
                        raise ValueError(f"Archive entry '{info.filename}' exceeded 4 MB decompressed cap.")
                    budget[0] += len(chunk)
                    if budget[0] > _ARCHIVE_MAX_TOTAL_BYTES:
                        raise ValueError("Archive exceeded 20 MB total decompressed zip-bomb cap.")
                    entries_scanned += 1
                    hidden_segments.append((f"archive_name:{prefix}{info.filename}", info.filename))
                    if _is_nested_archive_chunk(info.filename, chunk):
                        entries_scanned += _extract_archive_members(
                            chunk, info.filename, hidden_segments, direct_findings, budget, depth + 1, retained_text_budget
                        )
                    elif b"\x00" not in chunk[:512]:
                        _record_entry_text(info.filename, chunk)
                    else:
                        direct_findings.append(
                            Finding(
                                "archive_uninspected_binary",
                                "medium",
                                f"archive:{prefix}{info.filename}",
                                f"Opaque binary archive member '{info.filename}' ({len(chunk)} B) could not be text-scanned",
                                1,
                            )
                        )
        except (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError, NotImplementedError, zlib.error, EOFError, OSError) as exc:
            raise ValueError(f"Malformed or unsafe ZIP archive: {exc}") from exc
    elif low.endswith((".tar.gz", ".tgz", ".tar")) or data.startswith(b"\x1f\x8b"):
        try:
            gzip_trailing_corrupt = False
            tar_blobs: list[bytes]
            if data.startswith(b"\x1f\x8b") or low.endswith((".tar.gz", ".tgz")):
                remaining_gz = _ARCHIVE_MAX_TOTAL_BYTES - budget[0]
                if remaining_gz <= 0:
                    raise ValueError("Archive exceeds 20 MB total decompressed limit.")
                gz_members, gzip_trailing_corrupt = _gunzip_members_bounded(data, remaining_gz)
                gz_total = sum(len(m) for m in gz_members)
                budget[0] += gz_total
                if budget[0] > _ARCHIVE_MAX_TOTAL_BYTES:
                    raise ValueError("Archive exceeds 20 MB total decompressed limit.")
                tar_blobs = gz_members
                del gz_members
            else:
                tar_blobs = [data]
            if gzip_trailing_corrupt:
                direct_findings.append(
                    Finding(
                        "archive_corrupted_stream",
                        "medium",
                        f"archive:{prefix}{filename}",
                        "Gzip stream contains unexpected trailing non-gzip bytes or incomplete trailer; analysis incomplete",
                        1,
                    )
                )
            members_seen = 0
            idx = 0
            while idx < len(tar_blobs):
                tb = tar_blobs[idx]
                tar_blobs[idx] = b""
                idx += 1
                if not tb:
                    continue
                try:
                    with tarfile.open(fileobj=io.BytesIO(tb), mode="r:") as tf:
                        for member in tf:
                            members_seen += 1
                            if members_seen > _ARCHIVE_MAX_ENTRIES:
                                raise ValueError(f"Archive exceeds max entry limit (> {_ARCHIVE_MAX_ENTRIES}).")
                            if _is_unsafe_archive_member(member.name):
                                direct_findings.append(
                                    Finding("archive_path_traversal", "high", f"archive:{prefix}{member.name}", member.name[:140], 1)
                                )
                            if member.issym() or member.islnk():
                                direct_findings.append(
                                    Finding(
                                        "archive_symlink_escape",
                                        "high",
                                        f"archive:{prefix}{member.name}",
                                        f"{member.name} -> {member.linkname}"[:140],
                                        1,
                                    )
                                )
                                continue
                            if not member.isfile():
                                continue
                            if member.size > _ARCHIVE_MAX_ENTRY_BYTES:
                                raise ValueError(f"Archive entry '{member.name}' exceeds 4 MB limit ({member.size} bytes).")
                            if budget[0] + member.size > _ARCHIVE_MAX_TOTAL_BYTES:
                                raise ValueError("Archive exceeds 20 MB total decompressed limit.")
                            ef = tf.extractfile(member)
                            if ef is None:
                                continue
                            chunk = ef.read(_ARCHIVE_MAX_ENTRY_BYTES + 1)
                            if len(chunk) > _ARCHIVE_MAX_ENTRY_BYTES:
                                raise ValueError(f"Archive entry '{member.name}' exceeded 4 MB decompressed cap.")
                            budget[0] += len(chunk)
                            if budget[0] > _ARCHIVE_MAX_TOTAL_BYTES:
                                raise ValueError("Archive exceeded 20 MB total decompressed cap.")
                            entries_scanned += 1
                            hidden_segments.append((f"archive_name:{prefix}{member.name}", member.name))
                            if _is_nested_archive_chunk(member.name, chunk):
                                entries_scanned += _extract_archive_members(
                                    chunk, member.name, hidden_segments, direct_findings, budget, depth + 1, retained_text_budget
                                )
                            elif b"\x00" not in chunk[:512]:
                                _record_entry_text(member.name, chunk)
                            else:
                                direct_findings.append(
                                    Finding(
                                        "archive_uninspected_binary",
                                        "medium",
                                        f"archive:{prefix}{member.name}",
                                        f"Opaque binary archive member '{member.name}' ({len(chunk)} B) could not be text-scanned",
                                        1,
                                    )
                                )
                except (tarfile.TarError, EOFError):
                    # Non-TAR gzip member (e.g. smuggling spacer between TAR members):
                    # flag fail-closed, scan its bytes as text, and continue to remaining members!
                    direct_findings.append(
                        Finding(
                            "archive_corrupted_stream",
                            "medium",
                            f"archive:{prefix}{filename}#gz{idx - 1}",
                            "Multi-member gzip stream contains non-TAR member; analysis incomplete",
                            1,
                        )
                    )
                    if tb.strip(b"\x00"):
                        _record_entry_text(f"{filename}#gz{idx - 1}", tb)
                finally:
                    del tb
            del tar_blobs
        except (tarfile.TarError, zlib.error, EOFError, OSError) as exc:
            raise ValueError(f"Malformed or unsafe TAR archive: {exc}") from exc
    else:
        raise ValueError(f"Unsupported archive format: {filename or 'unknown'}")

    return entries_scanned


def scan_archive_bytes(data: bytes, filename: str = "") -> ScanResult:
    """Scan generic `.zip`, `.tar.gz`, `.tgz`, or `.tar` archives statically with strict anti zip-bomb,
    gzip-bomb, path-traversal, symlink-escape, and bounded nested-archive caps."""
    hidden_segments: list[tuple[str, str]] = []
    direct_findings: list[Finding] = []
    budget = [0]
    entries_scanned = _extract_archive_members(
        data, filename, hidden_segments, direct_findings, budget, depth=0
    )
    incomplete = any(
        f.rule in (
            "archive_content_truncated",
            "archive_uninspected_binary",
            "nested_archive_depth_exceeded",
            "archive_corrupted_stream",
        )
        for f in direct_findings
    )
    extra_stats: dict[str, Any] = {
        "filename": filename,
        "archive_entries": entries_scanned,
        "decompressed_bytes": budget[0],
    }
    if incomplete:
        extra_stats["analysis_incomplete"] = True
        extra_stats["truncated"] = True
    res = scan_segments(
        "",
        hidden_segments,
        source_type="office",
        extra_stats=extra_stats,
    )
    return _merge_direct_findings(res, direct_findings)


def scan_archive_file(path: str | Path, max_bytes: int = 20 * 1024 * 1024) -> ScanResult:
    p, _ = _stat_regular_file(path, max_bytes, "Archive file")
    res = scan_archive_bytes(p.read_bytes(), filename=p.name)
    res.stats["file"] = p.name
    return res


def __getattr__(name: str) -> Any:
    if name in ("_SafeRedirectHandler", "_PinnedHTTPSConnection"):  # they need the network modules
        from . import web_connections

        return getattr(web_connections, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
