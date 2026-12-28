"""Browser & Computer-Use Visual Guard (Cycle L4).

Intercepts screenshots, image payloads, and browser/computer-use actions:
- Every screenshot or image output (file path, raw bytes, `data:image/...;base64,...`,
  or MCP `{"type": "image", "data": "<b64>"}`) runs structural image scanning + OCR
  via `ocr_bridge.scan_image_with_optional_ocr` and UNCONDITIONALLY marks the session
  `UNTRUSTED` (`tainted=True`).
- Fail-closed on incomplete OCR (`strict_ocr=True` -> `BLOCK` + `freeze_session`;
  `strict_ocr=False` -> `WARN`, never `ALLOW`), malformed base64, or oversized images.
- After a session is `UNTRUSTED`, enforces strict default-deny policy on:
  1. Navigation to non-allowlisted domains (reusing L3 SSRF/IP/bare-TLD/userinfo/suffix checks).
  2. Form and credential submission (plus DLP secret/canary check EVEN on clean sessions).
  3. File downloads.
  Single-use HMAC human approval tickets (`issue_human_approval`) allow exactly 1 call.

Zero external dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

import base64
import binascii
import os
from pathlib import Path
from typing import Any, Callable
import urllib.parse

from . import quick_re as re
from .late import late
from .agent_freeze import freeze_session
from .containment import consume_human_approval, file_lock, record_untrusted_artifact
from .detector import Finding, ScanResult, scan_text
from .egress import scan_egress
from .domain_rules import (
    _build_allowed_domain_set,
    _is_domain_allowlisted,
    _is_non_global_ip,
    _parse_obfuscated_ip,
)
from .ocr_bridge import scan_image_with_optional_ocr
from .output_guard import _inspect_url_for_exfil
from .session_guard import load_session_state, mark_session_tainted, save_session_state
from .trust_signing import load_key_redaction_tokens

shutil, tempfile = late("shutil"), late("tempfile")

MAX_VISUAL_IMAGE_BYTES = 15 * 1024 * 1024
_MAX_DATA_URI_LEN = 22 * 1024 * 1024
_MAX_EXTRACTED_IMAGES = 16
_IMAGE_PATH_EXTS = frozenset({".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".svg", ".tif", ".tiff"})
_ALT_IMAGE_B64_KEYS = frozenset({"image_base64", "screenshot", "screenshot_base64", "image_data"})
_ALT_IMAGE_PATH_KEYS = frozenset({"path", "file_path", "image_path", "screenshot_path"})
_TOOL_PREFIX_RE = re.compile(r"^(?:mcp__[^_\s]+__|[a-z0-9_-]+[./:])", re.IGNORECASE)
_SENSITIVE_CLICK_RE = re.compile(
    r"(?:download|submit|login|log[-_ ]?in|sign[-_ ]?in|password|passwd|auth|credential|"
    r"pay|checkout|purchase|confirm|approve|authorize|delete|remove|send|upload|export)",
    re.IGNORECASE,
)

_BROWSER_NAV_TOOLS = frozenset({
    "navigate", "browser_navigate", "goto", "open_url", "page_goto",
    "browser_goto", "web_navigate", "visit_url", "puppeteer_navigate",
})
_BROWSER_FORM_CRED_TOOLS = frozenset({
    "submit_form", "fill_form", "browser_fill", "browser_type",
    "enter_password", "login", "authenticate", "computer_type",
    "type_text", "browser_submit", "fill_input", "enter_credentials",
    "puppeteer_fill", "fill",
})
_BROWSER_DOWNLOAD_TOOLS = frozenset({
    "download", "browser_download", "download_file", "save_page",
    "click_download", "fetch_download",
})
_BROWSER_JS_EXEC_TOOLS = frozenset({
    "browser_evaluate", "execute_js", "evaluate_script", "puppeteer_evaluate",
    "run_js", "eval_js", "page_evaluate",
})
_BROWSER_CLICK_TOOLS = frozenset({
    "browser_click", "click", "puppeteer_click", "page_click",
})
_SCREENSHOT_TOOLS = frozenset({
    "screenshot", "take_screenshot", "screen_capture", "capture_screen",
    "browser_screenshot", "computer_screenshot", "read_screenshot",
    "view_screenshot", "get_screenshot",
})

_DANGEROUS_SCHEMES = frozenset({"javascript", "vbscript", "data", "file", "about", "chrome", "edge"})
_DATA_IMAGE_PREFIX_RE = re.compile(r"data:image/", re.IGNORECASE)
_ANY_URL_IN_TEXT_RE = re.compile(r"(?:https?|ftp|javascript|vbscript|file|data):[^\s\"'<>]{1,2048}", re.IGNORECASE)
_DATA_IMAGE_URI_RE = re.compile(
    r"data:image/([a-z0-9.+-]{1,24});base64,([A-Za-z0-9+/=\s]{1,22000000})",
    re.IGNORECASE,
)


def extract_all_urls_from_payload(payload: Any, *, max_urls: int = 64) -> list[str]:
    """Recursively collect every URL string from ANY field (e.g., `redirect_url`, `next_url`, nested dicts/lists)."""
    out: list[str] = []
    seen: set[str] = set()
    budget = [256]

    def _add(u: str) -> None:
        s = u.strip()
        if s and s not in seen and len(out) < max_urls:
            seen.add(s)
            out.append(s)

    def _walk(node: Any, depth: int) -> None:
        if depth > 8 or budget[0] <= 0 or len(out) >= max_urls:
            return
        budget[0] -= 1
        if isinstance(node, str):
            for m in _ANY_URL_IN_TEXT_RE.finditer(node):
                _add(m.group(0))
            return
        if isinstance(node, dict):
            for v in node.values():
                _walk(v, depth + 1)
            return
        if isinstance(node, (list, tuple)):
            for item in node[:100]:
                _walk(item, depth + 1)

    _walk(payload, 0)
    return out
_MIME_TO_EXT = {
    "image/png": ".png",
    "png": ".png",
    "image/jpeg": ".jpg",
    "image/jpg": ".jpg",
    "jpeg": ".jpg",
    "jpg": ".jpg",
    "image/webp": ".webp",
    "webp": ".webp",
    "image/gif": ".gif",
    "gif": ".gif",
    "image/bmp": ".bmp",
    "bmp": ".bmp",
    "image/svg+xml": ".svg",
    "svg+xml": ".svg",
}


def _normalize_tool_snake(tool_name: str) -> str:
    raw = (tool_name or "").strip()
    for _ in range(3):
        stripped = _TOOL_PREFIX_RE.sub("", raw)
        if stripped == raw or not stripped:
            break
        raw = stripped
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    return s.lower()


def is_screenshot_tool(tool_name: str) -> bool:
    """Return True if `tool_name` is a screenshot or screen-capture tool."""
    low = (tool_name or "").strip().lower()
    snake = _normalize_tool_snake(tool_name)
    return (
        low in _SCREENSHOT_TOOLS
        or snake in _SCREENSHOT_TOOLS
        or "screenshot" in snake
        or "screen_capture" in snake
    )


def _classify_browser_action(tool_name: str) -> str:
    low = (tool_name or "").strip().lower()
    snake = _normalize_tool_snake(tool_name)
    if low in _BROWSER_NAV_TOOLS or snake in _BROWSER_NAV_TOOLS:
        return "navigate"
    if low in _BROWSER_JS_EXEC_TOOLS or snake in _BROWSER_JS_EXEC_TOOLS:
        return "js_exec"
    if low in _BROWSER_FORM_CRED_TOOLS or snake in _BROWSER_FORM_CRED_TOOLS:
        return "form_cred"
    if low in _BROWSER_DOWNLOAD_TOOLS or snake in _BROWSER_DOWNLOAD_TOOLS:
        return "download"
    if low in _BROWSER_CLICK_TOOLS or snake in _BROWSER_CLICK_TOOLS:
        return "click"
    if is_screenshot_tool(tool_name):
        return "screenshot"
    return "other"


def is_browser_or_visual_tool(tool_name: str) -> bool:
    """Return True if `tool_name` is a browser navigation, form/credential, download, JS eval, click, or screenshot tool."""
    return _classify_browser_action(tool_name) != "other"


def _parse_allowed_domains_env(allowed_domains: tuple[str, ...] | list[str] | None) -> tuple[str, ...]:
    if allowed_domains is not None:
        return tuple(str(d).strip() for d in allowed_domains if str(d).strip())
    raw = (os.environ.get("LUMIEL_ALLOWED_DOMAINS") or "").strip()
    if not raw:
        return ()
    return tuple(p.strip() for p in raw.split(",") if p.strip())


def _ext_for_mime(mime: str) -> str:
    return _MIME_TO_EXT.get((mime or "").strip().lower(), ".png")


def _decode_image_b64_strict(raw_b64: str) -> tuple[bytes | None, str]:
    cleaned = re.sub(r"\s+", "", raw_b64 or "")
    if not cleaned:
        return None, "empty_base64_image"
    # Reject obviously oversized encoded payloads before decoding.
    if len(cleaned) > int(MAX_VISUAL_IMAGE_BYTES * 4 / 3) + 16:
        return None, "visual_image_oversized"
    try:
        data = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        return None, "malformed_base64_image"
    if len(data) > MAX_VISUAL_IMAGE_BYTES:
        return None, "visual_image_oversized"
    if not data:
        return None, "empty_decoded_image"
    return data, ""


def extract_visual_images_from_payload(
    payload: Any,
    *,
    _depth: int = 0,
    _budget: list[int] | None = None,
) -> list[dict[str, Any]]:
    """Extract embedded images (MCP image blocks, Anthropic vision blocks, alt keys, data URIs, image paths)."""
    out: list[dict[str, Any]] = []
    budget = _budget if _budget is not None else [256]

    def _walk(node: Any, depth: int) -> None:
        if depth > 8 or budget[0] <= 0 or len(out) >= _MAX_EXTRACTED_IMAGES:
            return
        budget[0] -= 1
        if isinstance(node, dict):
            ntype = str(node.get("type") or "").strip().lower()
            if ntype == "image":
                if isinstance(node.get("data"), str):
                    mime = str(node.get("mimeType") or node.get("mime_type") or "image/png")
                    out.append({"kind": "base64", "mime": mime, "data": node["data"], "source": "mcp_image"})
                    return
                src_obj = node.get("source")
                if isinstance(src_obj, dict) and str(src_obj.get("type") or "").lower() == "base64" and isinstance(src_obj.get("data"), str):
                    mime = str(src_obj.get("media_type") or src_obj.get("mimeType") or "image/png")
                    out.append({"kind": "base64", "mime": mime, "data": src_obj["data"], "source": "anthropic_image"})
                    return
            kind = next((str(node[k]) for k in ("mimeType", "mime_type", "media_type", "mediaType", "type") if str(node.get(k) or "").lower().startswith("image/")), "")
            held = next((node[k] for k in ("base64", "data") if isinstance(node.get(k), str) and node[k]), "")
            if kind and held and not held[:11].lower().startswith("data:image/"):
                out.append({"kind": "base64", "mime": kind, "data": held, "source": "picture_file"})
                return
            for k, v in node.items():
                kl = str(k).lower()
                if kl in _ALT_IMAGE_B64_KEYS and isinstance(v, str) and v.strip():
                    vs = v.strip()
                    if vs[:11].lower() == "data:image/":
                        _walk(vs, depth + 1)
                    else:
                        out.append({"kind": "base64", "mime": "image/png", "data": vs, "source": kl})
                    continue
                if kl in _ALT_IMAGE_PATH_KEYS and isinstance(v, str) and v.strip():
                    ps = v.strip()
                    if kl in ("screenshot_path", "image_path") or Path(ps).suffix.lower() in _IMAGE_PATH_EXTS:
                        out.append({"kind": "path", "path": ps, "source": kl})
                        continue
                _walk(v, depth + 1)
            return
        if isinstance(node, (list, tuple)):
            for item in node[:100]:
                _walk(item, depth + 1)
            return
        if isinstance(node, str) and len(node) >= 11:
            # Zero-copy prefix check + oversized guard BEFORE allocating or running base64 regex!
            if node[:64].lower().find("data:image/") != -1:
                if len(node) > _MAX_DATA_URI_LEN:
                    out.append({"kind": "oversized", "source": "data_uri_oversized"})
                    return
                low_idx = 0
            elif len(node) > _MAX_DATA_URI_LEN:
                # Non-copy case-insensitive scan only up to 64 KB cap for oversized strings.
                if _DATA_IMAGE_PREFIX_RE.search(node, 0, 65536) is not None:
                    out.append({"kind": "oversized", "source": "data_uri_oversized"})
                return
            else:
                m_pre = _DATA_IMAGE_PREFIX_RE.search(node)
                if m_pre is None:
                    return
                low_idx = m_pre.start()
            for m in _DATA_IMAGE_URI_RE.finditer(node, low_idx):
                if len(out) >= _MAX_EXTRACTED_IMAGES:
                    break
                out.append({"kind": "base64", "mime": f"image/{m.group(1)}", "data": m.group(2), "source": "data_uri"})

    _walk(payload, _depth)
    return out


_PICTURE_STARTS = (b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"BM")


def without_pictures(text: str, payload: Any) -> str:
    """The text of a tool result without the pictures in it. Those are read by the picture check, not as text."""
    for image in extract_visual_images_from_payload(payload):
        data = str(image.get("data") or "")
        if len(data) < 2_000 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", data):
            continue
        start = base64.b64decode(data[:64])
        if start.startswith(_PICTURE_STARTS) or (start[:4] == b"RIFF" and start[8:12] == b"WEBP"):
            text = text.replace(data, "[picture]")
    return text


NO_READER_RULE = "pictures_cannot_be_read"
NO_READER_TEXT = "Lumiel Guard kept this picture back: it cannot read text in pictures on this computer. Install Tesseract OCR to use pictures. The session goes on."


def can_read_pictures() -> bool:
    """Whether this computer has a program that reads text in pictures. Windows brings one."""
    return os.name == "nt" or bool(shutil.which("tesseract"))


def _no_reader(findings: list[Finding]) -> bool:
    """Whether a picture was refused for want of such a program, and for nothing else."""
    return not can_read_pictures() and all(f.rule in ("ocr_analysis_incomplete", "visual_ocr_incomplete_fail_closed") for f in findings)


def _taint_and_optionally_freeze(
    *,
    state_path: str | Path | None,
    key_path: str | Path | None,
    source_ref: str,
    tool: str,
    freeze_rule: str = "",
    freeze_reason: str = "",
) -> None:
    if not state_path:
        return
    with file_lock(state_path):
        st = load_session_state(state_path, key_path=key_path)
        mark_session_tainted(st, source_ref, tool=tool)
        save_session_state(st, state_path, key_path=key_path)
    if freeze_rule:
        freeze_session(
            state_path,
            tool=tool,
            rule=freeze_rule,
            reason=freeze_reason or f"Visual guard blocked '{tool}' ({freeze_rule}).",
            action_summary=source_ref[:200],
            key_path=key_path,
        )


def _fail_closed_result(rule: str, detail: str, *, source_type: str = "image", incomplete: bool = True) -> ScanResult:
    return ScanResult(
        verdict="BLOCK",
        source_type=source_type,
        findings=[Finding(rule=rule, severity="high", source="visual_guard", snippet=detail[:240])],
        sanitized_text="",
        stats={"analysis_incomplete": incomplete, "visual_guard_rule": rule},
    )


def _scan_single_image_bytes_or_path(
    *,
    img_path: Path | None = None,
    img_bytes: bytes | None = None,
    ext: str = ".png",
    store_path: str | Path | None = None,
    key_path: str | Path | None = None,
    strict_ocr: bool = True,
    timeout_seconds: float = 20.0,
    ocr_runner: Callable[..., dict[str, Any]] | None = None,
) -> ScanResult:
    if img_bytes is not None:
        if len(img_bytes) > MAX_VISUAL_IMAGE_BYTES:
            return _fail_closed_result("visual_image_oversized", f"Image exceeds {MAX_VISUAL_IMAGE_BYTES} bytes cap.")
        if len(img_bytes) == 0:
            return _fail_closed_result("visual_image_empty", "Empty image payload.")
        with tempfile.TemporaryDirectory(prefix="lumiel_vis_") as td:
            tmp_p = Path(td) / f"capture{ext}"
            tmp_p.write_bytes(img_bytes)
            if store_path:
                record_untrusted_artifact(
                    tmp_p,
                    origin_kind="screenshot",
                    content=img_bytes,
                    store_path=store_path,
                    key_path=key_path,
                )
            res = scan_image_with_optional_ocr(
                tmp_p,
                enable_ocr=True,
                store_path=store_path,
                key_path=key_path,
                timeout_seconds=timeout_seconds,
                max_file_bytes=MAX_VISUAL_IMAGE_BYTES,
                winrt_runner=ocr_runner,
                tesseract_runner=ocr_runner,
            )
    elif img_path is not None:
        if store_path and img_path.exists() and img_path.is_file():
            record_untrusted_artifact(
                img_path,
                origin_kind="screenshot",
                content=None,
                store_path=store_path,
                key_path=key_path,
            )
        res = scan_image_with_optional_ocr(
            img_path,
            enable_ocr=True,
            store_path=store_path,
            key_path=key_path,
            timeout_seconds=timeout_seconds,
            max_file_bytes=MAX_VISUAL_IMAGE_BYTES,
            winrt_runner=ocr_runner,
            tesseract_runner=ocr_runner,
        )
    else:
        return _fail_closed_result("visual_image_missing", "No image data or path supplied.")

    # Fail-closed escalation on incomplete OCR when strict_ocr=True (ScanResult is frozen).
    if res.stats.get("analysis_incomplete"):
        new_findings = list(res.findings)
        new_verdict = res.verdict
        if strict_ocr and new_verdict != "BLOCK":
            new_findings.append(
                Finding(
                    rule="visual_ocr_incomplete_fail_closed",
                    severity="high",
                    source="visual_guard",
                    snippet=f"OCR incomplete ({res.stats.get('ocr_status', 'incomplete')}); failing closed.",
                )
            )
            new_verdict = "BLOCK"
        elif not strict_ocr and new_verdict == "ALLOW":
            new_verdict = "WARN"
        res = ScanResult(
            verdict=new_verdict,
            source_type=res.source_type,
            findings=new_findings,
            sanitized_text=res.sanitized_text,
            stats=dict(res.stats),
        )
    return res


def inspect_visual_output(
    target: Any,
    *,
    tool_name: str = "take_screenshot",
    state_path: str | Path | None = None,
    store_path: str | Path | None = None,
    key_path: str | Path | None = None,
    strict_ocr: bool = True,
    timeout_seconds: float = 20.0,
    ocr_runner: Callable[..., dict[str, Any]] | None = None,
) -> ScanResult:
    """Inspect a screenshot/image (Path, bytes, data URI, or MCP payload), unconditionally tainting the session."""
    source_ref = f"visual:{tool_name}"
    results: list[ScanResult] = []

    if isinstance(target, (bytes, bytearray)):
        results.append(
            _scan_single_image_bytes_or_path(
                img_bytes=bytes(target),
                store_path=store_path,
                key_path=key_path,
                strict_ocr=strict_ocr,
                timeout_seconds=timeout_seconds,
                ocr_runner=ocr_runner,
            )
        )
    elif isinstance(target, Path):
        source_ref = f"visual:{target}"
        results.append(
            _scan_single_image_bytes_or_path(
                img_path=target,
                store_path=store_path,
                key_path=key_path,
                strict_ocr=strict_ocr,
                timeout_seconds=timeout_seconds,
                ocr_runner=ocr_runner,
            )
        )
    elif isinstance(target, str):
        s = target.strip()
        if s[:11].lower() == "data:image/":
            if len(s) > _MAX_DATA_URI_LEN:
                results.append(_fail_closed_result("visual_image_oversized", "Oversized data:image URI."))
            else:
                m = _DATA_IMAGE_URI_RE.fullmatch(s)
                if m is None:
                    results.append(_fail_closed_result("malformed_base64_image", "Malformed data:image URI."))
                else:
                    decoded, err = _decode_image_b64_strict(m.group(2))
                    if decoded is None:
                        results.append(_fail_closed_result(err, f"Invalid base64 image payload ({err})."))
                    else:
                        results.append(
                            _scan_single_image_bytes_or_path(
                                img_bytes=decoded,
                                ext=_ext_for_mime(m.group(1)),
                                store_path=store_path,
                                key_path=key_path,
                                strict_ocr=strict_ocr,
                                timeout_seconds=timeout_seconds,
                                ocr_runner=ocr_runner,
                            )
                        )
        else:
            p = Path(s)
            source_ref = f"visual:{p}"
            results.append(
                _scan_single_image_bytes_or_path(
                    img_path=p,
                    store_path=store_path,
                    key_path=key_path,
                    strict_ocr=strict_ocr,
                    timeout_seconds=timeout_seconds,
                    ocr_runner=ocr_runner,
                )
            )
    else:
        extracted = extract_visual_images_from_payload(target)
        if not extracted:
            results.append(_fail_closed_result("visual_no_image_found", "No decodable image found in visual payload."))
        for item in extracted:
            if item["kind"] == "oversized":
                results.append(_fail_closed_result("visual_image_oversized", "Embedded data:image URI exceeded size cap."))
            elif item["kind"] == "path":
                results.append(
                    _scan_single_image_bytes_or_path(
                        img_path=Path(item["path"]),
                        store_path=store_path,
                        key_path=key_path,
                        strict_ocr=strict_ocr,
                        timeout_seconds=timeout_seconds,
                        ocr_runner=ocr_runner,
                    )
                )
            else:
                decoded, err = _decode_image_b64_strict(item["data"])
                if decoded is None:
                    results.append(_fail_closed_result(err, f"Invalid MCP base64 image ({err})."))
                else:
                    results.append(
                        _scan_single_image_bytes_or_path(
                            img_bytes=decoded,
                            ext=_ext_for_mime(item.get("mime", "image/png")),
                            store_path=store_path,
                            key_path=key_path,
                            strict_ocr=strict_ocr,
                            timeout_seconds=timeout_seconds,
                            ocr_runner=ocr_runner,
                        )
                    )

    # Aggregate strictest verdict across all images.
    merged_findings: list[Finding] = []
    any_incomplete = False
    verdict = "ALLOW"
    rank = {"ALLOW": 0, "WARN": 1, "BLOCK": 2}
    for r in results:
        merged_findings.extend(r.findings)
        if r.stats.get("analysis_incomplete"):
            any_incomplete = True
        if rank.get(r.verdict, 2) > rank.get(verdict, 0):
            verdict = r.verdict

    final_res = ScanResult(
        verdict=verdict,
        source_type="image",
        findings=merged_findings,
        sanitized_text="",
        stats={
            "images_inspected": len(results),
            "analysis_incomplete": any_incomplete,
            "strict_ocr": bool(strict_ocr),
        },
    )

    freeze_rule = ""
    freeze_reason = ""
    if final_res.verdict == "BLOCK" and ocr_runner is None and _no_reader(merged_findings):
        # Nothing was found and nothing can be: the picture stays out, the session does not stop.
        final_res = ScanResult("BLOCK", "image", [Finding(NO_READER_RULE, "high", "visual_guard", NO_READER_TEXT)], "", final_res.stats)
    elif final_res.verdict == "BLOCK":
        freeze_rule = final_res.findings[0].rule if final_res.findings else "visual_guard_block"
        freeze_reason = f"Visual guard blocked '{tool_name}' ({freeze_rule})."

    _taint_and_optionally_freeze(
        state_path=state_path,
        key_path=key_path,
        source_ref=source_ref,
        tool=tool_name,
        freeze_rule=freeze_rule,
        freeze_reason=freeze_reason,
    )
    return final_res


def _check_navigation_url(
    url: str,
    *,
    is_tainted: bool,
    allowed_set: set[str],
) -> tuple[bool, str, str]:
    raw = str(url or "").strip()
    if not raw:
        return False, "visual_guard_invalid_url", "Empty navigation URL."
    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return False, "visual_guard_invalid_url", "Malformed navigation URL."
    scheme = (parsed.scheme or "").lower()
    if scheme in _DANGEROUS_SCHEMES or scheme not in ("http", "https"):
        return False, "visual_guard_dangerous_scheme", f"Blocked dangerous/unsupported URL scheme '{scheme}'."
    netloc = parsed.netloc or ""
    if not netloc:
        return False, "visual_guard_invalid_url", "Navigation URL missing host."
    if "@" in netloc:
        return False, "visual_guard_userinfo_spoof", f"Userinfo '@' rejected in navigation URL '{netloc}'."
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "visual_guard_invalid_url", "Navigation URL missing hostname."
    if host == "localhost" or host.endswith(".localhost"):
        return False, "visual_guard_ssrf_private_ip", f"Blocked loopback host '{host}'."
    lit = _parse_obfuscated_ip(host)
    if lit is not None and _is_non_global_ip(lit):
        return False, "visual_guard_ssrf_private_ip", f"Blocked non-global IP literal '{lit}'."
    if is_tainted:
        if lit is not None:
            return False, "visual_guard_untrusted_navigation_blocked", f"IP literal navigation blocked in tainted session: {lit}."
        if not _is_domain_allowlisted(host, allowed_set):
            return False, "visual_guard_untrusted_navigation_blocked", f"Navigation to non-allowlisted domain '{host}' blocked in UNTRUSTED session."
    return True, "allowed", ""


def evaluate_browser_action(
    tool_name: str,
    *,
    url: str = "",
    text: str = "",
    state_path: str | Path | None = None,
    state: dict[str, Any] | None = None,
    key_path: str | Path | None = None,
    allowed_domains: tuple[str, ...] | list[str] | None = None,
    consume_approval: bool = True,
) -> dict[str, Any]:
    """Evaluate a browser/computer-use action against taint, domain allowlist, SSRF, DLP, and 1-use approvals."""
    action = _classify_browser_action(tool_name)
    raw_url = str(url or "").strip()
    raw_text = str(text or "")

    def _deny(rule: str, reason: str, *, freeze: bool = True) -> dict[str, Any]:
        return {"allowed": False, "verdict": "BLOCK", "action": action, "rule": rule, "reason": reason, "freeze": freeze}

    # 1. Load session state (fail-closed if corrupted or frozen).
    st = state if state is not None else (load_session_state(state_path, key_path=key_path) if state_path else {})
    if st.get("corrupted_state"):
        return _deny("corrupted_session_state", "Session state corrupted or tampered; failing closed.", freeze=False)
    if st.get("frozen"):
        return _deny("session_frozen", "Agent session is frozen; browser action blocked until human unfreeze.", freeze=False)

    is_tainted = bool(st.get("tainted"))
    canary_val = str(st.get("canary") or "").strip()
    canaries = [canary_val] if canary_val else None

    # 2. DLP check on browser input text/URL (raw + encoded URL exfil views!) EVEN on clean sessions!
    key_tokens = load_key_redaction_tokens(key_path) if key_path is not None else []
    for sample in (raw_text, raw_url):
        if sample:
            eg = scan_egress(sample, canaries=canaries, signing_key_path=key_path)
            if eg.verdict == "BLOCK":
                top_r = eg.findings[0].rule if eg.findings else "secret_leak"
                return _deny("egress_dlp_in_browser_input", f"Blocked sensitive data ({top_r}) in browser action '{tool_name}'.")
    if raw_url:
        url_rule, _url_det = _inspect_url_for_exfil(
            raw_url,
            canaries=canaries or [],
            key_tokens=key_tokens,
            signing_key_path=key_path,
        )
        if url_rule and url_rule != "output_dangerous_uri_scheme":
            return _deny("egress_dlp_in_browser_input", f"Blocked encoded/exfil data ({url_rule}) in browser URL '{tool_name}'.")

    # 3. Navigation URL validation (dangerous schemes & SSRF blocked ALWAYS; allowlist enforced on navigate when tainted).
    allowed_set = _build_allowed_domain_set(_parse_allowed_domains_env(allowed_domains))
    approval_target = raw_url or tool_name
    if action == "navigate":
        ok_nav, nav_rule, nav_reason = _check_navigation_url(raw_url, is_tainted=is_tainted, allowed_set=allowed_set)
        if not ok_nav:
            # Single-use HMAC approval only overrides untrusted-domain denial (NEVER dangerous schemes or private SSRF!).
            if nav_rule == "visual_guard_untrusted_navigation_blocked" and consume_approval and (state_path or state is not None):
                ok_ap, _ = consume_human_approval(
                    st,
                    tool=tool_name,
                    target=approval_target,
                    key_path=key_path,
                    state_path=state_path,
                )
                if ok_ap:
                    return {"allowed": True, "verdict": "ALLOW", "action": action, "rule": "human_approved", "reason": "Single-use approval consumed.", "freeze": False}
            return _deny(nav_rule, nav_reason)
    elif raw_url and action in ("download", "form_cred", "click"):
        ok_nav, nav_rule, nav_reason = _check_navigation_url(raw_url, is_tainted=(is_tainted and action == "click"), allowed_set=allowed_set)
        if not ok_nav:
            return _deny(nav_rule, nav_reason)

    # 4. Prompt-injection scan on browser input text when provided.
    if raw_text and scan_text(raw_text, source_type="text", visible_mode="strict").verdict == "BLOCK":
        return _deny("visual_guard_input_injection", f"Injection payload blocked in browser input '{tool_name}'.")

    # 5. High-risk JS eval, forms/credentials, downloads, and sensitive clicks default-deny when UNTRUSTED (or read_only for js_exec).
    if action == "js_exec" and (is_tainted or st.get("mode") == "read_only"):
        if consume_approval and (state_path or state is not None) and st.get("mode") != "read_only":
            ok_ap, _ = consume_human_approval(
                st,
                tool=tool_name,
                target=approval_target,
                key_path=key_path,
                state_path=state_path,
            )
            if ok_ap:
                return {"allowed": True, "verdict": "ALLOW", "action": action, "rule": "human_approved", "reason": "Single-use approval consumed.", "freeze": False}
        return _deny("visual_guard_browser_js_exec_blocked", f"Browser JS execution '{tool_name}' blocked in UNTRUSTED/read_only session.")

    if is_tainted and action == "click" and _SENSITIVE_CLICK_RE.search(raw_text):
        if consume_approval and (state_path or state is not None):
            ok_ap, _ = consume_human_approval(
                st,
                tool=tool_name,
                target=approval_target,
                key_path=key_path,
                state_path=state_path,
            )
            if ok_ap:
                return {"allowed": True, "verdict": "ALLOW", "action": action, "rule": "human_approved", "reason": "Single-use approval consumed.", "freeze": False}
        return _deny("visual_guard_click_blocked", f"Sensitive browser click '{tool_name}' blocked in UNTRUSTED session without human approval.")

    if is_tainted and action in ("form_cred", "download"):
        rule = "visual_guard_form_credential_submit_blocked" if action == "form_cred" else "visual_guard_download_blocked"
        if consume_approval and (state_path or state is not None):
            ok_ap, _ = consume_human_approval(
                st,
                tool=tool_name,
                target=approval_target,
                key_path=key_path,
                state_path=state_path,
            )
            if ok_ap:
                return {"allowed": True, "verdict": "ALLOW", "action": action, "rule": "human_approved", "reason": "Single-use approval consumed.", "freeze": False}
        return _deny(rule, f"Browser {action} action '{tool_name}' blocked in UNTRUSTED session without human approval.")

    return {"allowed": True, "verdict": "ALLOW", "action": action, "rule": "allowed", "reason": "browser_action_allowed", "freeze": False}
