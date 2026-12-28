"""Which hosts are allowed and which addresses are inside the user's own network.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import ipaddress
from typing import Any

from . import quick_re as re

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_OCTAL_PART_RE = re.compile(r"^0[0-7]+$")
_HEX_PART_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
_DEC_PART_RE = re.compile(r"^[0-9]+$")


def _normalize_domain_pattern(raw: str) -> str | None:
    """Normalize an allowlist domain entry, rejecting wildcards and bare TLDs."""
    s = str(raw or "").strip().lower().rstrip(".")
    if s.startswith("*."):
        s = s[2:]
    if not s or "*" in s or "@" in s or "/" in s or " " in s:
        return None
    # Reject bare TLDs (e.g. "com", "org", "net") and raw IP literals.
    if "." not in s or _parse_obfuscated_ip(s) is not None:
        return None
    return s


def _build_allowed_domain_set(entries: tuple[str, ...] | list[str]) -> set[str]:
    out: set[str] = set()
    for item in entries or ():
        norm = _normalize_domain_pattern(item)
        if norm:
            out.add(norm)
    return out


def _is_domain_allowlisted(host: str, allowed_domains: set[str]) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h or not allowed_domains:
        return False
    for dom in allowed_domains:
        if h == dom or h.endswith("." + dom):
            return True
    return False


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
    """Parse standard IPv4/IPv6 plus octal, hex, decimal, and shorthand IPv4 forms."""
    h = str(host or "").strip()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1].strip()
    if not h:
        return None
    # Standard IPv4 / IPv6 first.
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass

    # Shorthand / octal / hex / integer IPv4 forms (e.g. 0177.0.0.1, 0x7f000001, 2130706433, 127.1).
    parts = h.split(".")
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


def _is_non_global_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP is loopback, private, link-local, CGNAT, reserved, multicast, or unspecified."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return _is_non_global_ip(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None and _is_non_global_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            srv, cli = ip_obj.teredo
            if _is_non_global_ip(srv) or _is_non_global_ip(cli):
                return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True
    return bool(
        not ip_obj.is_global
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )
