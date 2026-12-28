# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Lumiel-Commercial
# Author: badoncadonks
"""Cross-OS path canonicalization & Windows/WSL2/NTFS normalization helpers.

Zero external dependencies (Python 3.10+ standard library only).

Capabilities:
- Preserves non-file URLs (`http://`, `https://`, `ftp://`, `ssh://`, `git://`, `ws://`, `wss://`)
  without calling `os.path.abspath()`.
- Strips Windows extended-length & device prefixes (`\\\\?\\UNC\\`, `//?/UNC/`, `\\\\?\\`,
  `\\\\.\\`, `//?/`, `//./`, `\\\\?\\GLOBALROOT\\`).
- Translates bidirectionally between WSL2 `/mnt/<drive>/...` and Windows `<drive>:/...`.
- Detects and strips NTFS Alternate Data Streams (`:<stream>`, `::$DATA`) after drive letters.
- Strips NTFS trailing dots and spaces (`rstrip(" .")`) per path segment cross-platform.
- Expands Windows 8.3 short paths via `GetLongPathNameW` (fail-safe `ctypes`) and matches
  synthetic/offline 8.3 short filenames (`SIGNIN~1.KEY`, `TOTP~1.JSO`, `PRETOO~1.PY`,
  `SETTIN~1.JSO`, `.CLAUDE~1`, `CLAUDE~1.MD`) against protected target sets.
"""

from __future__ import annotations

import os
from pathlib import Path
import posixpath
from typing import Any, Iterable

from . import quick_re as re

_NON_FILE_URL_RE = re.compile(r"^(?:https?|ftp|ssh|git|wss?)://", re.IGNORECASE)
_EXTENDED_UNC_RE = re.compile(r"^//(?:\?{1,2}|\.)/unc/(.*)$", re.IGNORECASE)
_GLOBALROOT_RE = re.compile(r"^//(?:\?{1,2}|\.)/globalroot/(.*)$", re.IGNORECASE)
_DEVICE_UNC_REDIR_RE = re.compile(
    r"^/device/(?:mup|lanmanredirector|webdavredirector)(?:;[^/]*)?/(.+)$",
    re.IGNORECASE,
)
_EXTENDED_DEV_RE = re.compile(r"^//(?:\?{1,2}|\.)/(.*)$")
_WSL_UNC_MNT_RE = re.compile(r"^/[^/]+(/mnt/[A-Za-z](?:/.*)?)$", re.IGNORECASE)
_WIN_DRIVE_RE = re.compile(r"^([A-Za-z]):(.*)$")
_WSL_MNT_RE = re.compile(r"^/mnt/([A-Za-z])(?:/(.*))?$", re.IGNORECASE)
_SHORT_8DOT3_RE = re.compile(
    r"^(\.?[A-Za-z0-9!#$%&'()\-@^_`{}]{1,6})~([1-9]\d*)(?:\.([A-Za-z0-9!#$%&'()\-@^_`{}]{1,3}))?$",
    re.IGNORECASE,
)

_DEFAULT_8DOT3_PROTECTED: tuple[str, ...] = (
    "signing.key",
    "totp.json",
    "pretool_hook.py",
    "posttool_hook.py",
    "tamper_guard.py",
    "trust_signing.py",
    "containment.py",
    "session_guard.py",
    "agent_freeze.py",
    "sidechannel_guard.py",
    "shell_analyzer.py",
    "guard_daemon.py",
    "mcp_proxy.py",
    "mcp_pinning.py",
    "egress_proxy.py",
    "lumiel_trust_manifest.json",
    "lumiel_mcp_pins.json",
    "settings.json",
    "mcp_config.json",
    ".claude",
    ".cursor",
    ".windsurf",
    ".lumiel_guard",
    "claude.md",
    "agents.md",
    "gemini.md",
    ".bashrc",
    ".zshrc",
    "authorized_keys",
    "onedrive",
    "desktop.ini",
)


def is_url_path(raw: str | Path) -> bool:
    """Return True if `raw` is a network URL that must never be passed to `os.path.abspath()`."""
    return bool(_NON_FILE_URL_RE.match(str(raw or "").strip()))


def try_get_long_path_name(path_str: str) -> str:
    """Resolve Windows 8.3 short paths via kernel32 `GetLongPathNameW` (fail-safe no-op elsewhere)."""
    if os.name != "nt" or not path_str or is_url_path(path_str):
        return path_str
    try:
        import _winapi

        return _winapi.GetLongPathName(path_str) or path_str  # the same Windows call, without loading ctypes
    except OSError:
        return path_str
    except (ImportError, AttributeError, TypeError, ValueError):
        pass  # Python before 3.13
    try:
        import ctypes

        k32 = ctypes.windll.kernel32
        needed = k32.GetLongPathNameW(path_str, None, 0)
        if needed <= 0 or needed > 32768:
            return path_str
        buf = ctypes.create_unicode_buffer(needed + 1)
        written = k32.GetLongPathNameW(path_str, buf, len(buf))
        if written > 0 and buf.value:
            return buf.value
    except Exception:
        pass
    return path_str


def wsl_to_win_drive(norm_slash: str) -> str | None:
    """Translate `/mnt/<letter>/...` to `<letter>:/...`, or return None."""
    m = _WSL_MNT_RE.match(norm_slash)
    if not m:
        return None
    drv = m.group(1).lower()
    rest = (m.group(2) or "").lstrip("/")
    return f"{drv}:/{rest}"


def win_drive_to_wsl(norm_slash: str) -> str | None:
    """Translate `<letter>:/...` to `/mnt/<letter>/...`, or return None."""
    m = _WIN_DRIVE_RE.match(norm_slash)
    if not m:
        return None
    drv = m.group(1).lower()
    rest = m.group(2)
    if rest and not rest.startswith("/"):
        return None
    rest_clean = rest.lstrip("/")
    return f"/mnt/{drv}/{rest_clean}" if rest_clean else f"/mnt/{drv}"


def _clean_segment(seg: str) -> tuple[str, bool, str, bool]:
    """Strip NTFS ADS (`:<stream>`) and trailing dots/spaces (`rstrip(' .')`) from a single segment."""
    if not seg or seg in (".", ".."):
        return seg, False, "", False
    has_ads = False
    ads_stream = ""
    if ":" in seg:
        base, stream = seg.split(":", 1)
        has_ads = True
        ads_stream = stream
        seg = base
    had_trailing = False
    if seg and seg not in (".", ".."):
        stripped = seg.rstrip(" .")
        if stripped and stripped != seg:
            had_trailing = True
            seg = stripped
    return seg, has_ads, ads_stream, had_trailing


def _clean_segments_and_normpath(subpath: str, *, absolute: bool) -> tuple[str, bool, str, bool]:
    """Clean each path segment and resolve `.` / `..` segments cross-platform."""
    has_ads = False
    ads_stream = ""
    had_trailing = False
    cleaned_parts: list[str] = []
    for part in subpath.split("/"):
        if not part:
            continue
        c_part, seg_ads, seg_stream, seg_trail = _clean_segment(part)
        if seg_ads and not has_ads:
            has_ads = True
            ads_stream = seg_stream
        if seg_trail:
            had_trailing = True
        if c_part:
            cleaned_parts.append(c_part)
    joined = ("/" if absolute else "") + "/".join(cleaned_parts)
    if not joined:
        return ("/" if absolute else ""), has_ads, ads_stream, had_trailing
    normed = posixpath.normpath(joined)
    if normed == "." and not absolute and not cleaned_parts:
        normed = ""
    return normed, has_ads, ads_stream, had_trailing


def normalize_cross_os_path(raw: str | Path) -> dict[str, Any]:
    """Normalize a Windows, WSL2, POSIX, UNC, WebDAV, extended-length, or ADS path cross-platform."""
    raw_s = str(raw or "").strip()
    if not raw_s:
        return {
            "raw": "",
            "is_url": False,
            "is_unc": False,
            "is_webdav": False,
            "had_extended_prefix": False,
            "has_ads": False,
            "ads_stream": "",
            "had_trailing_dot_space": False,
            "normalized": "",
            "win_path": "",
            "wsl_path": "",
            "basename": "",
            "segments": [],
        }

    if is_url_path(raw_s):
        return {
            "raw": raw_s,
            "is_url": True,
            "is_unc": False,
            "is_webdav": False,
            "had_extended_prefix": False,
            "has_ads": False,
            "ads_stream": "",
            "had_trailing_dot_space": False,
            "normalized": raw_s,
            "win_path": "",
            "wsl_path": "",
            "basename": "",
            "segments": [],
        }

    slash = raw_s.replace("\\", "/")
    is_unc = False
    is_webdav = False
    had_ext = False
    has_ads = False
    ads_stream = ""
    had_trailing = False

    # Preserve file:// URIs without treating `file:` as an NTFS ADS
    if slash.lower().startswith("file://"):
        after_scheme = slash[7:]
        is_local_triple = after_scheme.startswith("/")
        if is_local_triple:
            body = after_scheme.lstrip("/")
            # file:///C:/... or file:///etc/...
            drv_m = _WIN_DRIVE_RE.match(body)
            if drv_m:
                drv = drv_m.group(1)
                rest_norm, has_ads, ads_stream, had_trailing = _clean_segments_and_normpath(
                    drv_m.group(2), absolute=drv_m.group(2).startswith("/")
                )
                norm = f"file:///{drv}:{rest_norm}"
            else:
                rest_norm, has_ads, ads_stream, had_trailing = _clean_segments_and_normpath(body, absolute=True)
                norm = f"file://{rest_norm}"
        else:
            host_part, _, rest_part = after_scheme.partition("/")
            is_webdav = "@" in host_part
            rest_norm, has_ads, ads_stream, had_trailing = _clean_segments_and_normpath(rest_part, absolute=True)
            norm = f"file://{host_part}{rest_norm}"
        segs = [p for p in norm[7:].split("/") if p]
        return {
            "raw": raw_s,
            "is_url": False,
            "is_unc": not is_local_triple,
            "is_webdav": is_webdav,
            "had_extended_prefix": False,
            "has_ads": has_ads,
            "ads_stream": ads_stream,
            "had_trailing_dot_space": had_trailing,
            "normalized": norm,
            "win_path": "",
            "wsl_path": "",
            "basename": segs[-1] if segs else "",
            "segments": segs,
        }

    # 1. Extended UNC: \\?\UNC\host\share\..., //?/UNC/..., \\??\UNC\..., \\.\UNC\...
    m_ext_unc = _EXTENDED_UNC_RE.match(slash)
    if m_ext_unc:
        is_unc = True
        had_ext = True
        slash = "//" + m_ext_unc.group(1).lstrip("/")
    else:
        # 2. GLOBALROOT device namespace: \\?\GLOBALROOT\Device\...
        m_glob = _GLOBALROOT_RE.match(slash)
        if m_glob:
            had_ext = True
            slash = "/" + m_glob.group(1).lstrip("/")
            m_redir = _DEVICE_UNC_REDIR_RE.match(slash)
            if m_redir:
                is_unc = True
                if "/webdavredirector" in slash.lower():
                    is_webdav = True
                slash = "//" + m_redir.group(1).lstrip("/")
        else:
            # 3. Extended/device prefix: \\?\, \\??\, \\.\, //?/, //??/, //./
            m_ext = _EXTENDED_DEV_RE.match(slash)
            if m_ext:
                had_ext = True
                slash = m_ext.group(1)

    # 4. Plain UNC share: \\host\share\... or //host/share/... (exclude /// POSIX root)
    if not is_unc and slash.startswith("//") and not slash.startswith("///"):
        first_seg = slash[2:].split("/", 1)[0]
        if first_seg and first_seg not in (".", "?", "??"):
            is_unc = True

    if is_unc:
        body = slash[2:].lstrip("/")
        host, _, rest = body.partition("/")
        host_clean, h_ads, h_stream, h_trail = _clean_segment(host)
        if "@" in host_clean:
            is_webdav = True
        rest_norm, r_ads, r_stream, r_trail = _clean_segments_and_normpath(rest, absolute=bool(rest))
        has_ads = h_ads or r_ads
        ads_stream = h_stream or r_stream
        had_trailing = h_trail or r_trail
        if host_clean.lower() in ("wsl.localhost", "wsl$") and rest_norm:
            m_wsl_unc = _WSL_UNC_MNT_RE.match(rest_norm)
            if m_wsl_unc:
                wsl_sub = m_wsl_unc.group(1)
                win_p = wsl_to_win_drive(wsl_sub) or ""
                segs = [p for p in wsl_sub.split("/") if p]
                return {
                    "raw": raw_s,
                    "is_url": False,
                    "is_unc": False,
                    "is_webdav": False,
                    "had_extended_prefix": had_ext,
                    "has_ads": has_ads,
                    "ads_stream": ads_stream,
                    "had_trailing_dot_space": had_trailing,
                    "normalized": wsl_sub,
                    "win_path": win_p,
                    "wsl_path": wsl_sub,
                    "basename": segs[-1] if segs else "",
                    "segments": segs,
                }
        norm = f"//{host_clean}{rest_norm}" if rest_norm else f"//{host_clean}"
        segs = [p for p in norm[2:].split("/") if p]
        return {
            "raw": raw_s,
            "is_url": False,
            "is_unc": True,
            "is_webdav": is_webdav,
            "had_extended_prefix": had_ext,
            "has_ads": has_ads,
            "ads_stream": ads_stream,
            "had_trailing_dot_space": had_trailing,
            "normalized": norm,
            "win_path": "",
            "wsl_path": "",
            "basename": segs[-1] if segs else "",
            "segments": segs,
        }

    # 5. Windows drive path (<letter>:/... or <letter>:rel)
    m_drv = _WIN_DRIVE_RE.match(slash)
    if m_drv:
        drv = m_drv.group(1)
        rest = m_drv.group(2)
        is_abs_drv = rest.startswith("/")
        rest_norm, has_ads, ads_stream, had_trailing = _clean_segments_and_normpath(rest, absolute=is_abs_drv)
        norm = f"{drv}:{rest_norm}" if rest_norm else f"{drv}:/"
        win_p = f"{drv.lower()}:{rest_norm}" if is_abs_drv else ""
        wsl_p = win_drive_to_wsl(win_p) or "" if win_p else ""
        segs = [p for p in rest_norm.split("/") if p]
        return {
            "raw": raw_s,
            "is_url": False,
            "is_unc": False,
            "is_webdav": False,
            "had_extended_prefix": had_ext,
            "has_ads": has_ads,
            "ads_stream": ads_stream,
            "had_trailing_dot_space": had_trailing,
            "normalized": norm,
            "win_path": win_p,
            "wsl_path": wsl_p,
            "basename": segs[-1] if segs else "",
            "segments": segs,
        }

    # 6. POSIX / WSL / relative path
    is_abs = slash.startswith("/")
    norm, has_ads, ads_stream, had_trailing = _clean_segments_and_normpath(slash, absolute=is_abs)
    if not norm and slash:
        norm = slash
    win_p = wsl_to_win_drive(norm) or ""
    wsl_p = norm if win_p else ""
    segs = [p for p in norm.split("/") if p]
    return {
        "raw": raw_s,
        "is_url": False,
        "is_unc": False,
        "is_webdav": False,
        "had_extended_prefix": had_ext,
        "has_ads": has_ads,
        "ads_stream": ads_stream,
        "had_trailing_dot_space": had_trailing,
        "normalized": norm,
        "win_path": win_p,
        "wsl_path": wsl_p,
        "basename": segs[-1] if segs else "",
        "segments": segs,
    }


def canonical_cross_os_path(file_path: str | Path) -> str:
    """Return a canonical, symlink-resolved, cross-OS path key (Windows drive <-> WSL `/mnt/<drv>/`)."""
    raw_s = str(file_path or "").strip()
    if not raw_s:
        return ""
    if is_url_path(raw_s):
        return raw_s

    info = normalize_cross_os_path(raw_s)
    norm = info["normalized"]
    if norm.startswith("~"):
        norm = os.path.expanduser(norm)
        info = normalize_cross_os_path(norm)
        norm = info["normalized"]

    if info["is_unc"]:
        return norm.lower()

    if os.name == "nt":
        target = info["win_path"] or norm
        try:
            target_long = try_get_long_path_name(target)
            resolved = os.path.realpath(target_long)
            resolved_long = try_get_long_path_name(resolved)
            norm2 = normalize_cross_os_path(resolved_long)["normalized"]
            return os.path.normcase(os.path.normpath(norm2)).replace("\\", "/")
        except OSError:
            return os.path.normcase(os.path.normpath(target)).replace("\\", "/")

    # POSIX / Linux / WSL2
    if info["win_path"]:
        wsl_cand = info["wsl_path"]
        if wsl_cand:
            try:
                if os.path.lexists(wsl_cand) or os.path.exists(wsl_cand):
                    real_wsl = os.path.realpath(wsl_cand)
                    real_info = normalize_cross_os_path(real_wsl)
                    if real_info["win_path"]:
                        return real_info["win_path"].lower()
                    return real_info["normalized"]
            except OSError:
                pass
        return info["win_path"].lower()

    try:
        resolved = os.path.realpath(norm)
        real_info = normalize_cross_os_path(resolved)
        if real_info["win_path"]:
            return real_info["win_path"].lower()
        return os.path.normcase(os.path.normpath(real_info["normalized"])).replace("\\", "/")
    except OSError:
        return norm


def expand_path_candidates(raw: str | Path) -> list[str]:
    """Generate deduplicated normalized path candidates across raw, extended, ADS, trailing-dot,
    8.3 long-path, WSL/Windows drive, and symlink-resolved views. Preserves URLs untouched."""
    raw_s = str(raw or "").strip()
    if not raw_s:
        return []
    if is_url_path(raw_s):
        return [raw_s]

    out: list[str] = []
    seen: set[str] = set()

    def _add(val: str) -> None:
        v = str(val or "").strip()
        if v and v not in seen:
            seen.add(v)
            out.append(v)

    info = normalize_cross_os_path(raw_s)
    _add(info["normalized"])
    _add(raw_s.replace("\\", "/"))
    if info["win_path"]:
        _add(info["win_path"])
    if info["wsl_path"]:
        _add(info["wsl_path"])

    if info["is_unc"] or raw_s.startswith(("\\\\", "//")):
        # For \\?\C:\... (not UNC), still resolve filesystem realpath below
        if info["is_unc"]:
            return out

    try:
        expanded_raw = os.path.expanduser(info["normalized"])
        if expanded_raw != info["normalized"]:
            exp_info = normalize_cross_os_path(expanded_raw)
            _add(exp_info["normalized"])
            if exp_info["win_path"]:
                _add(exp_info["win_path"])
            if exp_info["wsl_path"]:
                _add(exp_info["wsl_path"])
        else:
            exp_info = info

        if os.name == "nt":
            for probe in (raw_s, exp_info["win_path"] or exp_info["normalized"]):
                if not probe:
                    continue
                long_p = try_get_long_path_name(probe)
                if long_p and long_p != probe:
                    li = normalize_cross_os_path(long_p)
                    _add(li["normalized"])
                    if li["win_path"]:
                        _add(li["win_path"])
                real_p = os.path.realpath(os.path.abspath(long_p or probe))
                real_long = try_get_long_path_name(real_p)
                ri = normalize_cross_os_path(real_long)
                _add(ri["normalized"])
                if ri["win_path"]:
                    _add(ri["win_path"])
                if ri["wsl_path"]:
                    _add(ri["wsl_path"])
        else:
            if exp_info["wsl_path"]:
                if os.path.lexists(exp_info["wsl_path"]) or os.path.exists(exp_info["wsl_path"]):
                    real_p = os.path.realpath(exp_info["wsl_path"])
                    ri = normalize_cross_os_path(real_p)
                    _add(ri["normalized"])
                    if ri["win_path"]:
                        _add(ri["win_path"])
                    if ri["wsl_path"]:
                        _add(ri["wsl_path"])
            elif not exp_info["win_path"]:
                real_p = os.path.realpath(os.path.abspath(exp_info["normalized"]))
                ri = normalize_cross_os_path(real_p)
                _add(ri["normalized"])
                if ri["win_path"]:
                    _add(ri["win_path"])
                if ri["wsl_path"]:
                    _add(ri["wsl_path"])
    except OSError:
        pass

    return out


def matches_8dot3_protected(
    name: str,
    targets: Iterable[str] | None = None,
) -> str | None:
    """Return the matched protected long name if `name` is its Windows 8.3 short form, else None.

    Handles both standard `STEM~1.EXT` (`SIGNIN~1.KEY`, `TOTP~1.JSO`, `PRETOO~1.PY`,
    `SETTIN~1.JSO`, `CLAUDE~1.MD`) and dot-prefixed short names (`.CLAUDE~1`, `.BASHRC~1`).
    """
    raw_name = str(name or "").strip()
    if not raw_name or "~" not in raw_name:
        return None
    # Strip ADS or trailing dots/spaces first
    clean_name, _, _, _ = _clean_segment(raw_name)
    m = _SHORT_8DOT3_RE.match(clean_name)
    if not m:
        return None
    short_stem = m.group(1).lower()
    short_stem_nodot = short_stem.lstrip(".")
    short_ext = (m.group(3) or "").lower()

    target_list = _DEFAULT_8DOT3_PROTECTED if targets is None else targets
    for target in target_list:
        t = str(target or "").strip().lower()
        if not t:
            continue
        # Pure dotfile/dotdir (e.g. ".claude", ".bashrc", ".lumiel_guard")
        if t.startswith(".") and "." not in t[1:]:
            t_stem = re.sub(r"[\s.]", "", t[1:])
            expected = t_stem[:6]
            if short_ext == "" and expected and short_stem in (expected, f".{expected}"):
                return t
            continue
        if "." in t:
            raw_stem, raw_ext = t.rsplit(".", 1)
        else:
            raw_stem, raw_ext = t, ""
        leading_dot = raw_stem.startswith(".")
        clean_stem = re.sub(r"[\s.]", "", raw_stem)
        clean_ext = re.sub(r"[\s.]", "", raw_ext)[:3]
        if not clean_stem:
            continue
        expected = clean_stem[:6]
        if short_ext != clean_ext:
            continue
        if leading_dot:
            if short_stem_nodot == expected:
                return t
        else:
            if short_stem == expected:
                return t
    return None
