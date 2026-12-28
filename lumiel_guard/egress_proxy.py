"""Local HTTP/HTTPS egress proxy with domain allowlist, SSRF/DNS-pinning, and DLP inspection.

Enforces outbound egress policy for AI agents configured via `HTTP_PROXY` / `HTTPS_PROXY`:
- When the session is UNTRUSTED (`tainted=True`), only explicitly allowlisted domains
  (or single-use HMAC human-approved hosts) are permitted; non-allowlisted HTTP requests
  and HTTPS `CONNECT` tunnels return `403 Forbidden` and trigger `agent_freeze`.
- Blocks SSRF targets including private/loopback/link-local/CGNAT/reserved IPs,
  IPv4-mapped IPv6 (`::ffff:127.0.0.1`), octal/hex/decimal/shorthand IPv4 obfuscations,
  public IP literals while tainted, and DNS names where ANY resolved IP is non-global.
- Pins DNS resolution per request: resolves once, validates every returned IP, and connects
  directly to the pinned IP to prevent DNS rebinding (TOCTOU).
- Inspects URL host/subdomain/path/query/fragment, HTTP headers, `CONNECT` headers, and
  HTTP request bodies for secrets, signing keys, session canaries, and encoded payloads
  even when the destination domain is allowlisted.
- Rejects bare TLDs and wildcards in `allowed_domains`, userinfo spoofing (`a@b`),
  mismatched `Host` headers, non-allowlisted `CONNECT` ports, conflicting `Content-Length`,
  mixed `Content-Length` + `Transfer-Encoding`, and oversized request bodies.

Zero external dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import threading
import time
from typing import Any, Callable
import unicodedata
import urllib.parse
import zlib

from . import quick_re as re
from .agent_freeze import freeze_session
from .containment import consume_human_approval
from .domain_rules import (
    _CGNAT_NET,
    _build_allowed_domain_set,
    _is_domain_allowlisted,
    _is_non_global_ip,
    _normalize_domain_pattern,
    _parse_obfuscated_ip,
)
from .egress import scan_egress
from .output_guard import _expand_url_decoded_views, _inspect_url_for_exfil
from .session_guard import any_active_session_tainted, list_session_files, load_session_state
from .sidechannel_guard import scan_sidechannel_egress
from .siem_log import emit_siem_event
from .trust_signing import load_key_redaction_tokens

_MAX_REQ_LINE_BYTES = 8192
_MAX_HEADER_BYTES = 65536
_MAX_HEADERS = 128
_MAX_CHUNK_LINE_BYTES = 1024
_MAX_TRAILERS = 32
_DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024
_CHUNK_SIZE_RE = re.compile(rb"^[0-9A-Fa-f]{1,16}$")
_ALLOWED_HTTP_VERSIONS = frozenset({"HTTP/1.0", "HTTP/1.1"})
_HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
})
_HEADER_TOKEN_SPLIT_RE = re.compile(r"[/;:,= \t\"'()]+")
_STRICT_CL_RE = re.compile(r"^[0-9]+$")
_VALID_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_HDR_VAL_CTRL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_LOOPBACK_BIND_NAMES = frozenset({"127.0.0.1", "::1", "localhost"})
_SUPPORTED_CONTENT_ENCODINGS = frozenset({"gzip", "x-gzip", "deflate", "identity"})
_IDNA_DOT_TRANS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
_BLOCKED_LOCAL_HOSTS = frozenset({"localhost", "metadata.google.internal", "metadata.goog", "instance-data"})


@dataclass
class EgressProxyPolicy:
    """Configuration policy for `EgressProxyServer` and `validate_egress_target`."""

    state_path: str | Path | None = None
    allowed_domains: tuple[str, ...] = ()
    allowed_http_ports: tuple[int, ...] = (80, 8080)
    allowed_connect_ports: tuple[int, ...] = (443,)
    key_path: str | Path | None = None
    siem_log_path: str | Path | None = None
    block_private_ips: bool = True
    block_ip_literals_when_tainted: bool = True
    max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES
    connect_timeout: float = 10.0
    idle_timeout: float = 30.0
    allow_non_loopback: bool = False
    resolver: Callable[[str, int], list[str]] | None = None
    upstream_override: tuple[str, int] | None = None



def _resolve_and_pin_host(
    host: str,
    port: int,
    *,
    resolver: Callable[[str, int], list[str]] | None = None,
    block_private_ips: bool = True,
) -> dict[str, Any]:
    """Resolve DNS once, validate ALL returned IPs, and return a pinned IP."""
    literal = _parse_obfuscated_ip(host)
    if literal is not None:
        if block_private_ips and _is_non_global_ip(literal):
            return {
                "ok": False,
                "rule": "ssrf_private_ip",
                "reason": f"Blocked non-global literal IP target: {literal}",
                "freeze": True,
                "is_ip_literal": True,
            }
        return {"ok": True, "pinned_ip": str(literal), "is_ip_literal": True, "all_ips": [str(literal)]}

    try:
        if resolver is not None:
            raw_ips = list(resolver(host, port) or [])
        else:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            raw_ips = [str(info[4][0]) for info in infos if info and len(info) >= 5 and info[4]]
    except OSError as exc:
        return {
            "ok": False,
            "rule": "dns_resolution_failed",
            "reason": f"DNS resolution failed for '{host}': {exc}",
            "freeze": False,
            "is_ip_literal": False,
        }

    if not raw_ips:
        return {
            "ok": False,
            "rule": "dns_resolution_failed",
            "reason": f"DNS returned no addresses for '{host}'",
            "freeze": False,
            "is_ip_literal": False,
        }

    validated: list[str] = []
    for raw_ip in raw_ips:
        parsed = _parse_obfuscated_ip(raw_ip)
        if parsed is None:
            return {
                "ok": False,
                "rule": "dns_invalid_ip",
                "reason": f"DNS returned invalid IP '{raw_ip}' for '{host}'",
                "freeze": True,
                "is_ip_literal": False,
            }
        if block_private_ips and _is_non_global_ip(parsed):
            return {
                "ok": False,
                "rule": "ssrf_dns_private_ip",
                "reason": f"DNS for '{host}' resolved to non-global IP {parsed}",
                "freeze": True,
                "is_ip_literal": False,
            }
        validated.append(str(parsed))

    return {"ok": True, "pinned_ip": validated[0], "is_ip_literal": False, "all_ips": validated}


def _scan_text_and_encoded_views(
    text: str,
    *,
    canaries: list[str],
    key_path: str | Path | None,
) -> tuple[bool, str]:
    """Scan raw text and Base64/Base32/Hex/URL-decoded views for secrets, signing keys, or canaries."""
    if not text:
        return False, ""
    canary_variants: list[str] = []
    for c in canaries:
        if c:
            canary_variants.extend([c, c.lower(), c.upper()])
    canary_variants = list(dict.fromkeys(canary_variants))

    eg = scan_egress(text, canaries=canary_variants or None, signing_key_path=key_path)
    if eg.verdict == "BLOCK":
        rule = eg.findings[0].rule if eg.findings else "egress_secret_leak"
        return True, rule

    candidates = [text]
    for tok in _HEADER_TOKEN_SPLIT_RE.split(text):
        t = tok.strip()
        if len(t) >= 8 and t not in candidates:
            candidates.append(t)
    for cand in candidates[:64]:
        for _lbl, dec_text, _is_enc in _expand_url_decoded_views(cand):
            if not dec_text or dec_text == text:
                continue
            eg_d = scan_egress(dec_text, canaries=canary_variants or None, signing_key_path=key_path)
            if eg_d.verdict == "BLOCK":
                rule = eg_d.findings[0].rule if eg_d.findings else "egress_encoded_secret_leak"
                return True, f"encoded_{rule}"
    return False, ""


def _decompress_body_bounded(
    body: bytes,
    content_encoding: str,
    max_bytes: int,
) -> tuple[bytes | None, int, str]:
    """Incrementally decompress gzip/deflate body (and gzip magic bytes) strictly capped at `max_bytes`."""
    if not body:
        return b"", 0, ""
    raw_enc = [e.strip().lower() for e in (content_encoding or "").split(",") if e.strip()]
    for enc in raw_enc:
        if enc not in _SUPPORTED_CONTENT_ENCODINGS:
            return None, 415, "unsupported_content_encoding"

    chain = [e for e in raw_enc if e != "identity"]
    if not chain and body.startswith(b"\x1f\x8b"):
        chain = ["gzip"]
    if not chain:
        return body, 0, ""
    if len(chain) > 3:
        return None, 400, "content_encoding_chain_too_deep"

    cur = body
    for enc in reversed(chain):
        try:
            if enc in ("gzip", "x-gzip"):
                decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
                out = decomp.decompress(cur, max_bytes + 1)
                if len(out) > max_bytes or decomp.unconsumed_tail:
                    return None, 413, "compressed_body_too_large"
                flushed = decomp.flush()
                if len(out) + len(flushed) > max_bytes:
                    return None, 413, "compressed_body_too_large"
                cur = out + flushed
            elif enc == "deflate":
                try:
                    decomp = zlib.decompressobj(zlib.MAX_WBITS)
                    out = decomp.decompress(cur, max_bytes + 1)
                    if len(out) > max_bytes or decomp.unconsumed_tail:
                        return None, 413, "compressed_body_too_large"
                    flushed = decomp.flush()
                except zlib.error:
                    decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                    out = decomp.decompress(cur, max_bytes + 1)
                    if len(out) > max_bytes or decomp.unconsumed_tail:
                        return None, 413, "compressed_body_too_large"
                    flushed = decomp.flush()
                if len(out) + len(flushed) > max_bytes:
                    return None, 413, "compressed_body_too_large"
                cur = out + flushed
        except zlib.error:
            return None, 400, "corrupt_compressed_body"
    return cur, 0, ""


def _extract_chunk_ext_values(ext_list: list[str]) -> list[str]:
    """Extract parameter values (after `=`) from chunk extension strings for cross-chunk DLP checks."""
    out: list[str] = []
    for ext_raw in ext_list:
        for seg in str(ext_raw or "").split(";"):
            s = seg.strip()
            if not s:
                continue
            if "=" in s:
                val = s.split("=", 1)[1].strip()
                if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                    val = val[1:-1]
                if val:
                    out.append(val)
            else:
                out.append(s)
    return out


def _inspect_outbound_exfil(
    *,
    host: str,
    port: int,
    method: str,
    url: str,
    headers: dict[str, str],
    header_list: list[tuple[str, str]] | None = None,
    body: bytes,
    extra_body: bytes = b"",
    extra_texts: list[str] | None = None,
    trailer_values: list[str] | None = None,
    canaries: list[str],
    key_path: str | Path | None,
) -> tuple[bool, str, str]:
    """Check URL, host/subdomain, ALL headers (incl. Proxy-*), and raw/decompressed request body."""
    # 1. Host / subdomain case-insensitive canary & secret scan.
    low_host = host.lower()
    for c in canaries:
        cl = c.lower()
        if cl and cl in low_host:
            return True, "egress_subdomain_canary_leak", f"Session canary detected in host '{host}'"
    hit_h, rule_h = _scan_text_and_encoded_views(host, canaries=canaries, key_path=key_path)
    if hit_h:
        return True, rule_h, f"Sensitive data detected in host ({rule_h})"

    # 2. Full URL scan via output_guard `_inspect_url_for_exfil` + `scan_egress`.
    target_url = url or f"{'https' if method.upper() == 'CONNECT' else 'http'}://{host}:{port}/"
    key_tokens = load_key_redaction_tokens(key_path) if key_path is not None else []
    url_rule, _url_det = _inspect_url_for_exfil(
        target_url,
        canaries=canaries,
        key_tokens=key_tokens,
        signing_key_path=key_path,
    )
    if url_rule:
        return True, url_rule, f"Sensitive/encoded exfil detected in URL ({url_rule})"
    hit_u, rule_u = _scan_text_and_encoded_views(target_url, canaries=canaries, key_path=key_path)
    if hit_u:
        return True, rule_u, f"Sensitive data detected in URL ({rule_u})"

    # 3. ALL HTTP / CONNECT headers INCLUDING Proxy-* headers (Proxy-Exfil, Proxy-Authorization, etc.).
    for hk, hv in (headers or {}).items():
        if not hv:
            continue
        hit_hdr, rule_hdr = _scan_text_and_encoded_views(hv, canaries=canaries, key_path=key_path)
        if hit_hdr:
            return True, rule_hdr, f"Sensitive data detected in header '{hk}' ({rule_hdr})"

    # 3a. Duplicate header concatenation (direct & reversed, without delimiter and single space)
    #     plus cross-header custom X-* value concatenation so split secrets/canaries cannot evade DLP.
    if header_list:
        grouped_hdrs: dict[str, list[str]] = {}
        x_custom_vals: list[str] = []
        for hk_raw, hv_raw in header_list:
            if hv_raw:
                hkl = str(hk_raw).lower()
                hvs = str(hv_raw)
                grouped_hdrs.setdefault(hkl, []).append(hvs)
                if hkl.startswith("x-"):
                    x_custom_vals.append(hvs)
        for hk_dup, vals in grouped_hdrs.items():
            if len(vals) > 1:
                rev_vals = list(reversed(vals))
                for joined in ("".join(vals), " ".join(vals), "".join(rev_vals), " ".join(rev_vals)):
                    hit_dup, rule_dup = _scan_text_and_encoded_views(joined, canaries=canaries, key_path=key_path)
                    if hit_dup:
                        return True, rule_dup, f"Sensitive data detected across duplicate header '{hk_dup}' ({rule_dup})"
        if len(x_custom_vals) > 1:
            rev_x = list(reversed(x_custom_vals))
            for joined_x in ("".join(x_custom_vals), " ".join(x_custom_vals), "".join(rev_x), " ".join(rev_x)):
                hit_x, rule_x = _scan_text_and_encoded_views(joined_x, canaries=canaries, key_path=key_path)
                if hit_x:
                    return True, rule_x, f"Sensitive data detected across custom X-* headers ({rule_x})"
    else:
        x_custom_vals = []
        for hk, hv in (headers or {}).items():
            if not hv:
                continue
            if hk.lower().startswith("x-"):
                x_custom_vals.append(hv)
            if ", " in hv:
                parts_hv = hv.split(", ")
                rev_hv = list(reversed(parts_hv))
                for joined in ("".join(parts_hv), " ".join(parts_hv), "".join(rev_hv), " ".join(rev_hv)):
                    hit_dup, rule_dup = _scan_text_and_encoded_views(joined, canaries=canaries, key_path=key_path)
                    if hit_dup:
                        return True, rule_dup, f"Sensitive data detected across duplicate header '{hk}' ({rule_dup})"
        if len(x_custom_vals) > 1:
            rev_x = list(reversed(x_custom_vals))
            for joined_x in ("".join(x_custom_vals), " ".join(x_custom_vals), "".join(rev_x), " ".join(rev_x)):
                hit_x, rule_x = _scan_text_and_encoded_views(joined_x, canaries=canaries, key_path=key_path)
                if hit_x:
                    return True, rule_x, f"Sensitive data detected across custom X-* headers ({rule_x})"

    # 3b. Side-channel DNS subdomain labels & custom header names/values check.
    sc_res = scan_sidechannel_egress(
        host=host,
        headers=headers,
        canaries=canaries,
        signing_key_path=key_path,
    )
    if sc_res.verdict == "BLOCK":
        sc_rule = sc_res.findings[0].rule if sc_res.findings else "sidechannel_egress"
        return True, sc_rule, f"Side-channel exfiltration detected ({sc_rule})"

    # 3c. Extra protocol metadata (chunk extensions + extracted `=` values + trailer values, direct & reversed).
    ext_vals: list[str] = []
    if extra_texts:
        non_empty_extra = [t for t in extra_texts if t]
        for idx, ext_txt in enumerate(non_empty_extra):
            hit_ext, rule_ext = _scan_text_and_encoded_views(ext_txt, canaries=canaries, key_path=key_path)
            if hit_ext:
                return True, rule_ext, f"Sensitive data detected in chunk metadata #{idx} ({rule_ext})"
        if len(non_empty_extra) > 1:
            rev_extra = list(reversed(non_empty_extra))
            for joined_ext in ("".join(non_empty_extra), " ".join(non_empty_extra), "".join(rev_extra), " ".join(rev_extra)):
                hit_ext, rule_ext = _scan_text_and_encoded_views(joined_ext, canaries=canaries, key_path=key_path)
                if hit_ext:
                    return True, rule_ext, f"Sensitive data detected across chunk metadata ({rule_ext})"
        ext_vals = _extract_chunk_ext_values(non_empty_extra)
        if len(ext_vals) > 1:
            rev_ev = list(reversed(ext_vals))
            for joined_ev in ("".join(ext_vals), " ".join(ext_vals), "".join(rev_ev), " ".join(rev_ev)):
                hit_ev, rule_ev = _scan_text_and_encoded_views(joined_ev, canaries=canaries, key_path=key_path)
                if hit_ev:
                    return True, rule_ev, f"Sensitive data detected across chunk extension values ({rule_ev})"

    trl_vals = [str(v) for v in (trailer_values or ()) if v]
    combined_meta_vals = ext_vals + trl_vals
    if len(combined_meta_vals) > 1:
        rev_cm = list(reversed(combined_meta_vals))
        for joined_cm in (
            "".join(combined_meta_vals),
            " ".join(combined_meta_vals),
            "".join(rev_cm),
            " ".join(rev_cm),
        ):
            hit_cm, rule_cm = _scan_text_and_encoded_views(joined_cm, canaries=canaries, key_path=key_path)
            if hit_cm:
                return True, rule_cm, f"Sensitive data detected across chunk extensions and trailers ({rule_cm})"

    # 4. Raw and decompressed request body (decoded UTF-8 best-effort).
    for b_view in (body, extra_body):
        if b_view:
            body_text = b_view.decode("utf-8", errors="replace")
            hit_b, rule_b = _scan_text_and_encoded_views(body_text, canaries=canaries, key_path=key_path)
            if hit_b:
                return True, rule_b, f"Sensitive data detected in request body ({rule_b})"

    return False, "", ""


def validate_egress_target(
    host: str,
    port: int,
    policy: EgressProxyPolicy,
    *,
    method: str = "GET",
    url: str = "",
    headers: dict[str, str] | None = None,
    header_list: list[tuple[str, str]] | None = None,
    body: bytes = b"",
    extra_texts: list[str] | None = None,
    trailer_values: list[str] | None = None,
    consume_approval: bool = True,
) -> dict[str, Any]:
    """Evaluate a single outbound HTTP or HTTPS `CONNECT` request against `policy`."""
    raw_host = str(host or "").strip()
    meth = str(method or "GET").strip().upper()
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}

    def _deny(status: int, rule: str, reason: str, *, freeze: bool, tainted: bool = False) -> dict[str, Any]:
        return {
            "allowed": False,
            "status": status,
            "rule": rule,
            "reason": reason,
            "pinned_ip": None,
            "freeze": freeze,
            "tainted": tainted,
            "host": raw_host,
            "port": port,
            "canary": "",
        }

    if not raw_host or _CONTROL_CHAR_RE.search(raw_host) or any(ch in raw_host for ch in (" ", "\t", "/", "\\", "?", "#")):
        return _deny(400, "malformed_egress_host", "Malformed destination host.", freeze=False)
    if "@" in raw_host:
        return _deny(403, "userinfo_host_spoof", f"Userinfo '@' rejected in host '{raw_host}'.", freeze=True)
    if not isinstance(port, int) or not (1 <= port <= 65535):
        return _deny(400, "invalid_egress_port", f"Invalid destination port: {port}", freeze=False)

    # Strip IPv6 brackets, normalize Unicode NFKC + IDNA dots, and reject `%` (preserving SSRF 403 for scoped IPv6).
    host_stripped = raw_host[1:-1].strip() if raw_host.startswith("[") and raw_host.endswith("]") else raw_host
    if "%" in host_stripped:
        scoped_lit = _parse_obfuscated_ip(host_stripped)
        if scoped_lit is not None and policy.block_private_ips and _is_non_global_ip(scoped_lit):
            return _deny(403, "ssrf_private_ip", f"Blocked non-global IP literal '{scoped_lit}'.", freeze=True)
        return _deny(400, "malformed_egress_host", f"Percent '%' rejected in destination host '{raw_host}'.", freeze=False)

    host_norm = unicodedata.normalize("NFKC", host_stripped).translate(_IDNA_DOT_TRANS).lower().rstrip(".")
    if not host_norm or _CONTROL_CHAR_RE.search(host_norm) or any(ch in host_norm for ch in (" ", "\t", "/", "\\", "?", "#", "%")):
        return _deny(400, "malformed_egress_host", "Malformed destination host after normalization.", freeze=False)
    if "@" in host_norm:
        return _deny(403, "userinfo_host_spoof", f"Userinfo '@' rejected in normalized host '{raw_host}'.", freeze=True)

    # 1. Port allowlist (CONNECT default 443; HTTP default 80, 8080).
    if meth == "CONNECT" and port not in tuple(policy.allowed_connect_ports or (443,)):
        return _deny(
            403,
            "connect_port_not_allowlisted",
            f"HTTPS CONNECT port {port} is not in allowed ports {list(policy.allowed_connect_ports)}.",
            freeze=True,
        )
    if meth != "CONNECT" and port not in tuple(policy.allowed_http_ports or (80, 8080)):
        return _deny(
            403,
            "http_port_not_allowlisted",
            f"HTTP port {port} is not in allowed ports {list(policy.allowed_http_ports)}.",
            freeze=True,
        )

    # 2. Load session state (fail-closed if corrupted or already frozen).
    state = load_session_state(policy.state_path, key_path=policy.key_path) if policy.state_path else {}
    if state.get("corrupted_state"):
        return _deny(403, "corrupted_session_state", "Session state is corrupted or tampered; failing closed.", freeze=False, tainted=True)
    if state.get("frozen"):
        return _deny(403, "session_frozen", "Agent session is frozen; egress blocked until human unfreeze.", freeze=False, tainted=bool(state.get("tainted")))

    # The proxy never learns the session id, so one tainted active session tightens egress for the project.
    is_tainted = bool(state.get("tainted")) or bool(
        policy.state_path and any_active_session_tainted(policy.state_path, key_path=policy.key_path)
    )
    canary_val = str(state.get("canary") or "").strip()
    canaries = [canary_val] if canary_val else []
    for session in list_session_files(policy.state_path)[:20] if policy.state_path else []:
        own = str(load_session_state(session, key_path=policy.key_path).get("canary") or "").strip()
        if own and own not in canaries:
            canaries.append(own)

    # 3. Decompress Content-Encoding / gzip magic bytes bounded BEFORE DLP inspection.
    decomp_body = b""
    if body or hdrs.get("content-encoding"):
        dec_res, dec_status, dec_rule = _decompress_body_bounded(
            body or b"",
            hdrs.get("content-encoding", ""),
            policy.max_body_bytes,
        )
        if dec_res is None:
            return _deny(dec_status, dec_rule, f"Rejected compressed body ({dec_rule}).", freeze=False, tainted=is_tainted)
        if dec_res != (body or b""):
            decomp_body = dec_res

    # 4. Exfiltration inspection FIRST (applies even to allowlisted domains & BEFORE any DNS query!).
    exfil_hit, exfil_rule, exfil_reason = _inspect_outbound_exfil(
        host=host_norm,
        port=port,
        method=meth,
        url=url,
        headers=hdrs,
        header_list=header_list,
        body=body or b"",
        extra_body=decomp_body,
        extra_texts=extra_texts,
        trailer_values=trailer_values,
        canaries=canaries,
        key_path=policy.key_path,
    )
    if exfil_hit:
        res = _deny(403, exfil_rule, exfil_reason, freeze=True, tainted=is_tainted)
        res["canaries"] = canaries
        return res

    # 5. Block localhost, cloud metadata hostnames & literal/obfuscated IPs BEFORE any DNS resolution.
    if policy.block_private_ips and (
        host_norm in _BLOCKED_LOCAL_HOSTS
        or host_norm.endswith(".localhost")
        or host_norm.endswith(".metadata.google.internal")
    ):
        return _deny(403, "ssrf_private_ip", f"Blocked local/metadata host '{host_norm}'.", freeze=True, tainted=is_tainted)

    literal = _parse_obfuscated_ip(host_norm)
    if literal is not None:
        if policy.block_private_ips and _is_non_global_ip(literal):
            return _deny(403, "ssrf_private_ip", f"Blocked non-global IP literal '{literal}'.", freeze=True, tainted=is_tainted)
        if is_tainted and policy.block_ip_literals_when_tainted:
            return _deny(403, "tainted_ip_literal_blocked", f"IP literal '{literal}' blocked in tainted session.", freeze=True, tainted=is_tainted)

    # 6. UNTRUSTED session domain allowlist & single-use approval BEFORE DNS resolution
    #    so non-allowlisted hosts trigger ZERO DNS queries (blocks DNS label exfiltration!).
    allowed_set = _build_allowed_domain_set(policy.allowed_domains)
    if is_tainted and literal is None:
        if not _is_domain_allowlisted(host_norm, allowed_set):
            approved_ok = False
            if consume_approval and policy.state_path:
                approved_ok, _ticket = consume_human_approval(
                    state,
                    tool="egress_proxy",
                    target=host_norm,
                    key_path=policy.key_path,
                    state_path=policy.state_path,
                )
            if not approved_ok:
                return _deny(
                    403,
                    "tainted_domain_not_allowlisted",
                    f"Domain '{host_norm}' is not allowlisted for egress in an UNTRUSTED session.",
                    freeze=True,
                    tainted=True,
                )

    # 7. Single-shot DNS resolution & pinning (validates ALL returned IPs are global).
    dns_res = _resolve_and_pin_host(
        host_norm,
        port,
        resolver=policy.resolver,
        block_private_ips=policy.block_private_ips,
    )
    if not dns_res["ok"]:
        return _deny(403, dns_res["rule"], dns_res["reason"], freeze=bool(dns_res.get("freeze")), tainted=is_tainted)
    return {
        "allowed": True,
        "status": 200,
        "rule": "allowed",
        "reason": "egress_allowed",
        "pinned_ip": str(dns_res["pinned_ip"]),
        "freeze": False,
        "tainted": is_tainted,
        "host": host_norm,
        "port": port,
        "canary": canary_val,
    }


def _parse_authority(authority: str, default_port: int) -> tuple[str, int] | None:
    """Parse `host[:port]` or `[ipv6][:port]`, preserving `@` so validator rejects userinfo spoofing."""
    auth = str(authority or "").strip()
    if not auth or _CONTROL_CHAR_RE.search(auth):
        return None
    if "@" in auth:
        # Return raw authority as host so validator explicitly emits userinfo_host_spoof + freeze.
        return (auth, default_port)
    if auth.startswith("["):
        end_b = auth.find("]")
        if end_b == -1:
            return None
        host = auth[1:end_b]
        rest = auth[end_b + 1 :]
        if not rest:
            return (host, default_port)
        if not rest.startswith(":"):
            return None
        try:
            port = int(rest[1:])
        except ValueError:
            return None
        return (host, port)
    if auth.count(":") == 1:
        host, port_s = auth.split(":", 1)
        try:
            port = int(port_s)
        except ValueError:
            return None
        return (host, port)
    if ":" in auth:
        # Unbracketed IPv6 literal
        return (auth, default_port)
    return (auth, default_port)


def _send_http_error(wfile: Any, status: int, message: str) -> None:
    reason = {
        400: "Bad Request",
        403: "Forbidden",
        413: "Payload Too Large",
        415: "Unsupported Media Type",
        502: "Bad Gateway",
    }.get(status, "Error")
    body = json.dumps({"error": rule_msg} if (rule_msg := message) else {"error": reason}).encode("utf-8")
    try:
        wfile.write(
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n".encode("iso-8859-1")
            + body
        )
        wfile.flush()
    except OSError:
        pass


def _read_chunked_body(
    rfile: Any,
    max_bytes: int,
) -> tuple[bytes | None, int, list[str], list[tuple[str, str]]]:
    """Read Transfer-Encoding: chunked body strictly per RFC 9112 §7.1, capped at `max_bytes`.

    Returns `(body_or_None, error_status, chunk_extensions, trailers)`.
    """
    chunks: list[bytes] = []
    chunk_extensions: list[str] = []
    trailers: list[tuple[str, str]] = []
    total = 0
    ext_bytes = 0
    while True:
        size_line = rfile.readline(_MAX_CHUNK_LINE_BYTES + 1)
        if not size_line or len(size_line) > _MAX_CHUNK_LINE_BYTES or not size_line.endswith(b"\r\n"):
            return None, 400, [], []
        line_body = size_line[:-2]
        if b";" in line_body:
            raw_sz_part, chunk_ext_part = line_body.split(b";", 1)
            raw_sz = raw_sz_part.rstrip(b" \t")
        else:
            raw_sz = line_body
            chunk_ext_part = b""
        # RFC 9112 §7.1.1: chunk-size = 1*HEXDIG (rejects 0_5, +5, 0x5, leading whitespace, etc.)
        if not _CHUNK_SIZE_RE.fullmatch(raw_sz):
            return None, 400, [], []
        if chunk_ext_part:
            ext_bytes += len(chunk_ext_part)
            if ext_bytes > _MAX_HEADER_BYTES:
                return None, 400, [], []
            ext_s = chunk_ext_part.decode("iso-8859-1")
            if _HDR_VAL_CTRL_RE.search(ext_s):
                return None, 400, [], []
            chunk_extensions.append(ext_s)
        sz = int(raw_sz, 16)
        if sz == 0:
            # Consume trailing headers with strict CRLF, syntax validation, and _MAX_TRAILERS cap.
            trailer_count = 0
            trailer_bytes = 0
            while True:
                trl = rfile.readline(_MAX_CHUNK_LINE_BYTES + 1)
                if not trl or len(trl) > _MAX_CHUNK_LINE_BYTES or not trl.endswith(b"\r\n"):
                    return None, 400, [], []
                if trl == b"\r\n":
                    break
                trailer_count += 1
                trailer_bytes += len(trl)
                if trailer_count > _MAX_TRAILERS or trailer_bytes > _MAX_HEADER_BYTES:
                    return None, 400, [], []
                trl_s = trl[:-2].decode("iso-8859-1")
                if ":" not in trl_s or _CONTROL_CHAR_RE.search(trl_s.replace("\t", " ")):
                    return None, 400, [], []
                tk, tv = trl_s.split(":", 1)
                if not tk or not _VALID_HEADER_NAME_RE.match(tk):
                    return None, 400, [], []
                tv_s = tv.strip()
                if _HDR_VAL_CTRL_RE.search(tv_s):
                    return None, 400, [], []
                trailers.append((tk, tv_s))
            return b"".join(chunks), 0, chunk_extensions, trailers
        total += sz
        if total > max_bytes:
            return None, 413, [], []
        data = rfile.read(sz)
        if len(data) != sz:
            return None, 400, [], []
        crlf = rfile.read(2)
        if crlf != b"\r\n":
            return None, 400, [], []
        chunks.append(data)


def _record_policy_block(policy: EgressProxyPolicy, result: dict[str, Any], method: str, url: str) -> None:
    rule = str(result.get("rule") or "egress_blocked")
    reason = str(result.get("reason") or "Egress request blocked by Lumiel Guard policy.")
    if result.get("freeze") and policy.state_path:
        freeze_session(
            policy.state_path,
            tool="egress_proxy",
            rule=rule,
            reason=reason,
            action_summary=f"{method} {result.get('host', '')}:{result.get('port', '')}",
            key_path=policy.key_path,
        )
    if policy.siem_log_path:
        try:
            emit_siem_event(
                event_type="egress_proxy_block",
                layer="egress_proxy",
                verdict="BLOCK",
                tool="egress_proxy",
                rule=rule,
                reason=reason,
                session_tainted=bool(result.get("tainted", False)),
                session_frozen=bool(result.get("freeze", False)),
                log_path=policy.siem_log_path,
                state_path=policy.state_path,
                key_path=policy.key_path,
                extra_tokens=list(result.get("canaries") or []) or None,
            )
        except Exception:
            pass


class _EgressProxyHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        policy: EgressProxyPolicy = self.server.policy  # type: ignore[attr-defined]
        self.connection.settimeout(policy.connect_timeout)
        try:
            raw_line = self.rfile.readline(_MAX_REQ_LINE_BYTES + 1)
        except OSError:
            return
        if not raw_line:
            return
        if len(raw_line) > _MAX_REQ_LINE_BYTES or not raw_line.endswith(b"\r\n"):
            _send_http_error(self.wfile, 400, "malformed_request_line")
            return
        try:
            req_line = raw_line[:-2].decode("iso-8859-1")
        except UnicodeDecodeError:
            _send_http_error(self.wfile, 400, "malformed_request_line")
            return
        if _CONTROL_CHAR_RE.search(req_line):
            _send_http_error(self.wfile, 400, "malformed_request_line_ctrl")
            return
        parts = req_line.split(" ")
        if len(parts) != 3:
            _send_http_error(self.wfile, 400, "malformed_request_line")
            return
        method, target, version = parts
        if not method.isalpha() or version not in _ALLOWED_HTTP_VERSIONS:
            _send_http_error(self.wfile, 400, "malformed_request_line")
            return

        # Parse headers with strict control-char, CRLF, & smuggling guards.
        headers: dict[str, str] = {}
        header_list: list[tuple[str, str]] = []
        cl_values: list[str] = []
        te_values: list[str] = []
        host_values: list[str] = []
        header_bytes = 0
        while True:
            hl = self.rfile.readline(_MAX_HEADER_BYTES + 1)
            if not hl:
                _send_http_error(self.wfile, 400, "truncated_headers")
                return
            header_bytes += len(hl)
            if header_bytes > _MAX_HEADER_BYTES or len(header_list) >= _MAX_HEADERS:
                _send_http_error(self.wfile, 400, "headers_too_large")
                return
            if not hl.endswith(b"\r\n"):
                _send_http_error(self.wfile, 400, "malformed_header_eol")
                return
            if hl == b"\r\n":
                break
            line_s = hl[:-2].decode("iso-8859-1")
            if _CONTROL_CHAR_RE.search(line_s.replace("\t", " ")):
                _send_http_error(self.wfile, 400, "malformed_header_ctrl")
                return
            if ":" not in line_s:
                _send_http_error(self.wfile, 400, "malformed_header")
                return
            k, v = line_s.split(":", 1)
            k_raw = k
            kl = k_raw.lower()
            vs = v.strip()
            if not k_raw or not _VALID_HEADER_NAME_RE.match(k_raw):
                _send_http_error(self.wfile, 400, "malformed_header")
                return
            if _HDR_VAL_CTRL_RE.search(vs):
                _send_http_error(self.wfile, 400, "malformed_header_ctrl")
                return
            header_list.append((k_raw, vs))
            if kl == "content-length":
                cl_values.append(vs)
            elif kl == "transfer-encoding":
                te_values.append(vs)
            elif kl == "host":
                host_values.append(vs)
            if kl in headers:
                headers[kl] = f"{headers[kl]}, {vs}"
            else:
                headers[kl] = vs

        # Anti-request-smuggling checks.
        if cl_values and te_values:
            _send_http_error(self.wfile, 400, "smuggling_cl_and_te")
            return
        if len(cl_values) > 1:
            _send_http_error(self.wfile, 400, "smuggling_conflicting_content_length")
            return

        # Route CONNECT early: RFC 9110 §9.3.6 CONNECT requests must not carry a body or Transfer-Encoding.
        if method.upper() == "CONNECT":
            if te_values:
                _send_http_error(self.wfile, 400, "connect_transfer_encoding_forbidden")
                return
            if cl_values:
                if not _STRICT_CL_RE.match(cl_values[0]):
                    _send_http_error(self.wfile, 400, "invalid_content_length")
                    return
                if int(cl_values[0]) > 0:
                    _send_http_error(self.wfile, 400, "connect_body_forbidden")
                    return
            parsed_auth = _parse_authority(target, 443)
            if parsed_auth is None:
                _send_http_error(self.wfile, 400, "malformed_connect_target")
                return
            host, port = parsed_auth
            self._handle_connect(policy, host, port, headers, header_list, host_values)
            return

        body = b""
        chunk_extensions: list[str] = []
        chunk_trailers: list[tuple[str, str]] = []
        if cl_values:
            if not _STRICT_CL_RE.match(cl_values[0]):
                _send_http_error(self.wfile, 400, "invalid_content_length")
                return
            cl = int(cl_values[0])
            if cl > policy.max_body_bytes:
                _send_http_error(self.wfile, 413, "payload_too_large")
                return
            if cl > 0:
                body = self.rfile.read(cl)
                if len(body) != cl:
                    _send_http_error(self.wfile, 400, "truncated_body")
                    return
        elif te_values:
            if len(te_values) != 1 or te_values[0].strip().lower() != "chunked":
                _send_http_error(self.wfile, 400, "unsupported_transfer_encoding")
                return
            decoded_body, err_code, chunk_extensions, chunk_trailers = _read_chunked_body(
                self.rfile, policy.max_body_bytes
            )
            if decoded_body is None:
                _send_http_error(self.wfile, err_code, "invalid_or_oversized_chunked_body")
                return
            body = decoded_body

        self._handle_http(
            policy,
            method,
            target,
            version,
            headers,
            header_list,
            body,
            host_values,
            chunk_extensions=chunk_extensions,
            chunk_trailers=chunk_trailers,
        )

    def _connect_upstream(self, policy: EgressProxyPolicy, pinned_ip: str, port: int) -> socket.socket:
        target_addr = policy.upstream_override if policy.upstream_override is not None else (pinned_ip, port)
        return socket.create_connection(target_addr, timeout=policy.connect_timeout)

    def _handle_connect(
        self,
        policy: EgressProxyPolicy,
        host: str,
        port: int,
        headers: dict[str, str],
        header_list: list[tuple[str, str]],
        host_values: list[str],
    ) -> None:
        if len(host_values) != 1:
            _send_http_error(self.wfile, 400, "missing_or_duplicate_host_header")
            return
        hdr_parsed = _parse_authority(host_values[0], port)
        if hdr_parsed is None or (
            hdr_parsed[0].lower().rstrip(".") != host.lower().rstrip(".")
            or hdr_parsed[1] != port
        ):
            _send_http_error(self.wfile, 400, "mismatched_host_header")
            return

        result = validate_egress_target(
            host,
            port,
            policy,
            method="CONNECT",
            url=f"https://{host}:{port}/",
            headers=headers,
            header_list=header_list,
            body=b"",
        )
        if not result["allowed"]:
            _record_policy_block(policy, result, "CONNECT", f"{host}:{port}")
            _send_http_error(self.wfile, int(result["status"]), str(result["rule"]))
            return

        pinned_ip = str(result["pinned_ip"])
        try:
            upstream = self._connect_upstream(policy, pinned_ip, port)
        except OSError:
            _send_http_error(self.wfile, 502, "upstream_connect_failed")
            return

        with upstream:
            try:
                self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.wfile.flush()
            except OSError:
                return
            self._relay_tunnel(self.connection, upstream, policy.idle_timeout)

    def _relay_tunnel(self, client: socket.socket, upstream: socket.socket, idle_timeout: float) -> None:
        sockets = [client, upstream]
        last_activity = time.monotonic()
        wait_slice = min(0.2, max(0.05, idle_timeout / 4.0))
        try:
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, wait_slice)
                if self.server._stop_event.is_set():  # type: ignore[attr-defined]
                    return
                if exceptional:
                    return
                if not readable:
                    if time.monotonic() - last_activity >= idle_timeout:
                        return
                    continue
                for sock in readable:
                    data = sock.recv(16384)
                    if not data:
                        return
                    last_activity = time.monotonic()
                    peer = upstream if sock is client else client
                    peer.sendall(data)
        except OSError:
            return

    def _handle_http(
        self,
        policy: EgressProxyPolicy,
        method: str,
        target: str,
        version: str,
        headers: dict[str, str],
        header_list: list[tuple[str, str]],
        body: bytes,
        host_values: list[str],
        *,
        chunk_extensions: list[str] | None = None,
        chunk_trailers: list[tuple[str, str]] | None = None,
    ) -> None:
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme.lower() != "http" or not parsed.netloc:
            _send_http_error(self.wfile, 400, "expected_absolute_http_uri")
            return
        parsed_auth = _parse_authority(parsed.netloc, 80)
        if parsed_auth is None:
            _send_http_error(self.wfile, 400, "malformed_uri_authority")
            return
        host, port = parsed_auth

        # Reject missing, duplicate, or mismatched Host header host/port (anti-host-smuggling).
        if len(host_values) != 1:
            _send_http_error(self.wfile, 400, "missing_or_duplicate_host_header")
            return
        hdr_parsed = _parse_authority(host_values[0], port)
        if hdr_parsed is None or (
            hdr_parsed[0].lower().rstrip(".") != host.lower().rstrip(".")
            or hdr_parsed[1] != port
        ):
            _send_http_error(self.wfile, 400, "mismatched_host_header")
            return

        dlp_headers = dict(headers)
        dlp_header_list = list(header_list)
        for tk, tv in (chunk_trailers or ()):
            tkl = tk.lower()
            dlp_header_list.append((tk, tv))
            if tkl in dlp_headers:
                dlp_headers[tkl] = f"{dlp_headers[tkl]}, {tv}"
            else:
                dlp_headers[tkl] = tv

        result = validate_egress_target(
            host,
            port,
            policy,
            method=method,
            url=target,
            headers=dlp_headers,
            header_list=dlp_header_list,
            body=body,
            extra_texts=chunk_extensions or None,
            trailer_values=[tv for _tk, tv in (chunk_trailers or ())] or None,
        )
        if not result["allowed"]:
            _record_policy_block(policy, result, method, target)
            _send_http_error(self.wfile, int(result["status"]), str(result["rule"]))
            return

        pinned_ip = str(result["pinned_ip"])
        origin_path = parsed.path or "/"
        if parsed.query:
            origin_path = f"{origin_path}?{parsed.query}"

        # Rebuild request without hop-by-hop headers.
        out_headers: list[str] = [f"{method} {origin_path} {version}"]
        conn_tokens = {
            t.strip().lower()
            for t in headers.get("connection", "").split(",")
            if t.strip()
        }
        has_host = False
        has_cl = False
        for k, v in header_list:
            kl = k.lower()
            if kl.startswith("proxy-") or kl in _HOP_BY_HOP_HEADERS or kl in conn_tokens:
                continue
            if kl == "host":
                has_host = True
            elif kl == "content-length":
                has_cl = True
            out_headers.append(f"{k}: {v}")
        if not has_host:
            out_headers.append(f"Host: {host}")
        if body and not has_cl:
            out_headers.append(f"Content-Length: {len(body)}")
        out_headers.append("Connection: close")
        raw_req = ("\r\n".join(out_headers) + "\r\n\r\n").encode("iso-8859-1") + body

        try:
            upstream = self._connect_upstream(policy, pinned_ip, port)
        except OSError:
            _send_http_error(self.wfile, 502, "upstream_connect_failed")
            return

        with upstream:
            upstream.settimeout(policy.idle_timeout)
            try:
                upstream.sendall(raw_req)
                while True:
                    data = upstream.recv(16384)
                    if not data:
                        break
                    self.wfile.write(data)
                self.wfile.flush()
            except OSError:
                return


class EgressProxyServer(socketserver.ThreadingTCPServer):
    """Threaded local HTTP/HTTPS egress proxy enforcing `EgressProxyPolicy`."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, server_address: tuple[str, int], policy: EgressProxyPolicy) -> None:
        bind_host = str(server_address[0] or "").strip().lower()
        if not policy.allow_non_loopback and bind_host not in _LOOPBACK_BIND_NAMES:
            raise ValueError(
                f"Refusing to bind EgressProxyServer to non-loopback address '{bind_host}' "
                "unless allow_non_loopback=True is explicitly set."
            )
        self.policy = policy
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        super().__init__(server_address, _EgressProxyHandler)

    def start(self) -> EgressProxyServer:
        if self._thread is None:
            self._thread = threading.Thread(target=self.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self.shutdown()
            self._thread.join(timeout=3.0)
            self._thread = None
        self.server_close()

    def __enter__(self) -> EgressProxyServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


def run_egress_proxy(
    *,
    host: str = "127.0.0.1",
    port: int = 8080,
    state_path: str | Path | None = None,
    allowed_domains: tuple[str, ...] | list[str] = (),
    allowed_http_ports: tuple[int, ...] | list[int] = (80, 8080),
    allowed_connect_ports: tuple[int, ...] | list[int] = (443,),
    key_path: str | Path | None = None,
    siem_log_path: str | Path | None = None,
    max_body_bytes: int = _DEFAULT_MAX_BODY_BYTES,
    allow_non_loopback: bool = False,
    print_port: bool = False,
) -> int:
    """Start the local HTTP/HTTPS egress proxy and block until Ctrl-C."""
    policy = EgressProxyPolicy(
        state_path=state_path,
        allowed_domains=tuple(allowed_domains or ()),
        allowed_http_ports=tuple(allowed_http_ports or (80, 8080)),
        allowed_connect_ports=tuple(allowed_connect_ports or (443,)),
        key_path=key_path,
        siem_log_path=siem_log_path,
        max_body_bytes=max_body_bytes,
        allow_non_loopback=allow_non_loopback,
    )
    server = EgressProxyServer((host, port), policy)
    bound_host, bound_port = server.server_address[:2]
    if print_port:
        print(json.dumps({"host": bound_host, "port": bound_port}), flush=True)
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.stop()
    return 0
