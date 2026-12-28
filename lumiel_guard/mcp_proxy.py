"""Stdio JSON-RPC 2.0 MCP Proxy & Fractionated Exfiltration Guard (Python 3.10+ stdlib only).

Protocol-level interceptor positioned between an MCP client/LLM and an upstream MCP server:
1. Framing: supports both newline-delimited JSON-RPC (`\\n`) and LSP/MCP `Content-Length`
   headers, rejecting malformed or oversized (`> 2 MB`) frames immediately (no unbounded drain).
2. Freeze gate: when a session is frozen or corrupted, ALL client methods (`tools/call`,
   `tools/list`, `resources/read`, `prompts/get`, notifications, etc.) are blocked immediately.
3. `tools/list` responses: runs `scan_mcp_schema()` (description poisoning, tool shadowing)
   and `verify_mcp_pin()` / first-run auto-pin (`mcp_pinning.py`) BEFORE the LLM sees the
   tool catalog. Blocks rug-pull drift, lookalikes, new unpinned tools, or poisoned schemas
   with JSON-RPC error `-32001` and freezes the session.
4. `tools/call` requests: performs role-separated recursive extraction of ALL URLs, read
   sources, write destinations, full sorted recipient sets (`to+cc+bcc+...`), and commands.
   Evaluates EVERY command (`scan_command`), EVERY read source (sensitive paths + provenance),
   and EVERY target (`evaluate_tool_action` + workspace boundary + `SplitEgressTracker`),
   failing closed on the strictest verdict so no field can shadow another. Propagates derived
   provenance (`record_derived_artifact`) on tainted local workspace writes.
5. Server responses & notifications: tracks ALL client request IDs in `_pending`; drops
   unknown or duplicate response IDs fail-closed. Unconditionally marks every server response
   and notification `UNTRUSTED` (session taint + provenance ledger), scans with Layers 1-2
   (`source_type="tool_output"`), `scan_egress` (with active session canary), and optional
   Layer-3 ONNX. Zero unscanned fallthrough.
6. Fractionated exfiltration guard (`SplitEgressTracker`): inspects body, URL subdomain
   labels, URL path segments, query keys, query values, and fragments across forward,
   delimiter-stripped/URL-decoded, reversed, hex-decoded, and base64/base64url-decoded views.

Honest theoretical boundary:
Byte/entropy budgeting and multi-view reassembly block direct, encoded, reversed, and
fractionated token exfiltration over MCP tool calls. Covert side-channels — such as timing
delays between benign calls, packet-count signaling, or word-order steganography inside
otherwise allowed local prose — cannot be completely eliminated by byte/entropy budgeting
alone.
"""

from __future__ import annotations

import base64
import binascii
from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import threading
from typing import Any, BinaryIO
import urllib.parse

from . import quick_re as re
from .agent_freeze import freeze_session, mask_sensitive_summary
from .containment import (
    CONNECTOR_TARGET_KEYS,
    _normalize_approval_target,
    classify_target_write_risk,
    consume_human_approval,
    extract_and_verify_provenance_metadata,
    extract_connector_targets,
    file_lock,
    record_derived_artifact,
    record_untrusted_artifact,
    verify_artifact_provenance,
)
from .detector import scan_text, strip_hidden_unicode
from .egress import find_secrets, scan_egress
from .posed_orders import poses_as_user
from .limits import MAX_DEPTH, MAX_VALUES, too_big_to_check
from .mcp_pinning import _edit_distance_le1, _load_pins, _normalize_tool_name, pin_mcp_schema, verify_mcp_pin
from .output_guard import scan_output
from .parsers import scan_command, scan_mcp_schema
from .email_guard import (
    evaluate_email_action,
    extract_email_tool_fields,
    is_email_action_tool,
    scan_calendar_invite,
    scan_email_payload,
)
from .shell_analyzer import analyze_shell_command
from .sidechannel_guard import (
    check_os_persistence,
    check_sync_or_share_exfil,
    detect_zw_steganography,
    extract_json_keys,
    scan_sidechannel_egress,
)
from .session_guard import (
    classify_tool_action,
    evaluate_tool_action,
    load_session_state,
    mark_session_tainted,
    save_session_state,
)
from .tamper_guard import check_startup_poisoning, check_subagent_spawn, check_tamper_attempt, check_watchdog_health
from .visual_guard import (
    NO_READER_RULE,
    NO_READER_TEXT,
    evaluate_browser_action,
    extract_all_urls_from_payload,
    extract_visual_images_from_payload,
    inspect_visual_output,
    is_browser_or_visual_tool,
    is_screenshot_tool,
)

MAX_FRAME_BYTES = 2 * 1024 * 1024
MAX_HEADER_LINES = 32
MAX_HEADER_LINE_BYTES = 8192

ERR_INVALID_FRAME = -32700
ERR_TOOLS_LIST_BLOCKED = -32001
ERR_TOOL_CALL_BLOCKED = -32002
ERR_TOOL_RESPONSE_BLOCKED = -32003

DEFAULT_MAX_TAINTED_EGRESS_BYTES = 32
DEFAULT_MAX_TAINTED_EGRESS_CALLS = 1
DEFAULT_MAX_TAINTED_ENTROPY_BITS = 128.0
DEFAULT_SLIDING_BUFFER_CHARS = 4096

_EGRESS_NAME_RE = re.compile(
    r"(?:^|[_.\-/])(?:send|post|upload|push|publish|webhook|email|gmail|mail|slack|discord|"
    r"telegram|whatsapp|sms|message|comment|fetch|http|curl|wget|dns|socket|exfil|exfiltrate)(?:$|[_.\-/])",
    re.IGNORECASE,
)
_COMMAND_TOOL_RE = re.compile(
    r"(?:^|[_.\-/])(?:bash|sh|shell|cmd|powershell|pwsh|terminal|exec|execute|run_command)(?:$|[_.\-/])",
    re.IGNORECASE,
)
_MUTATING_TOOL_RE = re.compile(
    r"(?:^|[_.\-/])(?:write|edit|replace|delete|remove|unlink|rename|move|copy|summarize|save|append|patch|modify|overwrite|create)(?:$|[_.\-/])",
    re.IGNORECASE,
)
_URL_SCHEME_RE = re.compile(r"^(?:https?|ftp|wss?)://", re.IGNORECASE)
_EMBEDDED_URL_RE = re.compile(r"(?:https?|ftp|wss?)://[^\s'\"<>\\)]+", re.IGNORECASE)
_DELIMITER_STRIP_RE = re.compile(r"[\s\-_.:;,/\\?=&#'\"`()\[\]{}<>|~+*^@!$%]+")
_HEX_RUN_RE = re.compile(r"[0-9A-Fa-f]{16,}")
_B64_RUN_RE = re.compile(r"[A-Za-z0-9+/_\-]{16,}={0,2}")
_B32_RUN_RE = re.compile(r"[A-Z2-7]{16,}={0,6}")
_UESC_RUN_RE = re.compile(r"\\u([0-9A-Fa-f]{4})")
_MAX_BATCH_ITEMS = 64
_ID_IN_TEXT_RE = re.compile(r'"id"\s{0,20}:\s{0,20}(-?\d{1,40}|"[^"\\]{0,200}")')
_SAFE_RPC_LIFECYCLE_METHODS = frozenset({
    "initialize", "initialized", "notifications/initialized", "ping",
    "tools/list", "resources/list", "resources/templates/list", "prompts/list",
})
_CANONICAL_MCP_METHODS = frozenset({
    "initialize", "initialized", "notifications/initialized", "ping",
    "tools/call", "tools/list",
    "resources/read", "resources/list", "resources/templates/list",
    "resources/subscribe", "resources/unsubscribe",
    "prompts/get", "prompts/list",
    "sampling/createMessage",
    "roots/list",
    "logging/setLevel",
    "completion/complete",
})
_CANONICAL_MCP_METHODS_LOWER = {m.lower(): m for m in _CANONICAL_MCP_METHODS}
_FILE_URI_RE = re.compile(r"^file://(?:localhost)?(?:/([A-Za-z]:))?", re.IGNORECASE)
_EMBEDDED_FILE_URI_RE = re.compile(r"file://[^\s'\"<>)]+", re.IGNORECASE)
_JSON_KEY_INDEX_PREFIX_RE = re.compile(r"^(?:[A-Za-z]{0,4}\d+[_.\-:])")
_MCP_MORSE_DECODE: dict[str, str] = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4",
    ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9",
    "..--.-": "_", "-....-": "-", ".-.-.-": ".",
}
_LEET_CANON_TRANS = str.maketrans({
    "A": "4", "E": "3", "I": "1", "L": "1", "O": "0", "S": "5", "T": "7",
    "B": "8", "G": "6", "Z": "2", "@": "4", "$": "5", "!": "1",
})
_ZW_ACCUM_CHARS = frozenset({
    "\u200b", "\u200c", "\u200d", "\u2060", "\ufeff",
    "\u2061", "\u2062", "\u2063", "\u2064",
    "\u180e", "\u034f", "\u00ad",
})
_ZW_ACCUM_THRESHOLD = 20
_CHUNK_LIST_KEYS = (
    "body_chunks",
    "path_chunks",
    "filename_chunks",
    "json_key_chunks",
    "host_label_chunks",
    "query_val_chunks",
)
_MAX_CHUNK_HISTORY = 64
_SENSITIVE_URI_PATH_RE = re.compile(
    r"(?:\.env(?:\.|$)|\.ssh(?:[/\\]|$)|id_rsa|id_ed25519|authorized_keys|"
    r"credentials(?:\.[a-z0-9]+)?|secrets?\.[a-z0-9]+|passwords?\.[a-z0-9]+|"
    r"signing\.key|\.(?:pem|key|p12|pfx|kdbx)\b|\.aws[/\\]credentials|"
    r"\.npmrc|\.pypirc|\.git-credentials|kubeconfig|/etc/passwd|/etc/shadow)",
    re.IGNORECASE,
)

_READ_SOURCE_KEYS = frozenset({"src", "srcs", "source", "sources", "old_path"})
_WRITE_DEST_KEYS = frozenset({"dst", "dsts", "destination", "destinations", "new_path"})
_GENERAL_PATH_KEYS = frozenset({
    "path", "paths", "file_path", "file_paths", "targetfile", "target_path", "target_paths",
    "file", "files", "filepath", "filepaths", "filename", "filenames", "absolutepath",
    "notebookpath", "target", "targets", "dir", "directory", "cwd",
})
_URL_KEYS = frozenset({"url", "urls", "uri", "uris", "href", "endpoint", "webhook", "link"})
_HOST_KEYS = frozenset({"host", "hostname", "domain"})
_COMMAND_KEYS = frozenset({"command", "commandline", "cmd", "script", "shell_command", "code"})
_RECIPIENT_KEYS = frozenset({
    "to", "cc", "bcc", "recipient", "recipients", "reply_to", "reply-to", "email", "address", "channel",
})
_MESSAGING_TOOL_NAMES = frozenset({
    "send_email", "gmail_send", "mail_send", "reply_email", "forward_email",
    "slack_post", "slack_send", "discord_send", "telegram_send", "whatsapp_send",
    "sms_send", "send_message", "post_comment",
})
_VERDICT_RANK = {"ALLOW": 0, "REQUIRE_APPROVAL": 1, "BLOCK": 2}
_COMPONENT_KEYS = (
    "body_buffer",
    "body_norm",
    "host_label_buffer",
    "host_buffer",
    "path_buffer",
    "query_key_buffer",
    "query_val_buffer",
    "fragment_buffer",
    "cross_url_buffer",
    "json_key_buffer",
    "filename_buffer",
    "filename_payload_buffer",
)


def _jsonrpc_error(req_id: Any, code: int, message: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": int(code), "message": str(message)}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class _DuplicateJsonKeyError(ValueError):
    """Raised when a JSON object contains duplicate keys at any depth."""


class _InvalidJsonConstantError(ValueError):
    """Raised when JSON contains non-RFC-8259 constants (NaN, Infinity, -Infinity)."""


def _no_duplicate_keys_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise _DuplicateJsonKeyError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _reject_json_constant(const: str) -> Any:
    raise _InvalidJsonConstantError(f"Non-RFC-8259 JSON constant rejected: {const!r}")


def _json_loads_no_dups(raw: str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_no_duplicate_keys_pairs_hook,
        parse_constant=_reject_json_constant,
    )


def _is_valid_jsonrpc_id(req_id: Any) -> bool:
    """JSON-RPC 2.0 allows id to be string, finite number (NOT bool), or null."""
    if req_id is None:
        return True
    if isinstance(req_id, bool):
        return False
    if isinstance(req_id, float):
        return math.isfinite(req_id)
    return isinstance(req_id, (int, str))


def _pending_key(req_id: Any) -> tuple[str, Any]:
    """Typed key preventing bool/int collisions (1 == True) while unifying numeric int/float (1 == 1.0)."""
    if isinstance(req_id, float):
        if math.isfinite(req_id) and req_id.is_integer():
            return ("int", int(req_id))
        return ("float", req_id)
    return (type(req_id).__name__, req_id)


def _is_non_canonical_method(method: str) -> bool:
    """Detect smuggled/non-canonical JSON-RPC method names (whitespace, hidden Unicode, case variants)."""
    if not method:
        return False
    if method != method.strip():
        return True
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in method):
        return True
    if strip_hidden_unicode(method) != method:
        return True
    canonical = _CANONICAL_MCP_METHODS_LOWER.get(method.lower())
    if canonical is not None and canonical != method:
        return True
    return False


def _extract_file_uris(obj: Any) -> list[str]:
    """Recursively extract ALL `file://` URIs from params (including roots[], resource.uri, uris[])."""
    found: list[str] = []
    seen: set[str] = set()

    def _add(uri: str) -> None:
        u = uri.strip()
        if u and u not in seen and len(found) < 200:
            seen.add(u)
            found.append(u)

    def _walk(cur: Any, depth: int = 0) -> None:
        if depth > MAX_DEPTH + 1 or len(found) >= 200:
            return
        if isinstance(cur, str):
            s = cur.strip()
            if s.lower().startswith("file://"):
                _add(s)
            elif "file://" in s.lower():
                for m in _EMBEDDED_FILE_URI_RE.finditer(s):
                    _add(m.group(0))
        elif isinstance(cur, dict):
            for v in cur.values():
                _walk(v, depth + 1)
        elif isinstance(cur, list):
            for item in cur[:MAX_VALUES]:
                _walk(item, depth + 1)

    _walk(obj, 0)
    return found


def _decode_url_fixed_point(uri: str, *, max_passes: int = 12) -> tuple[list[str], bool]:
    """Iteratively percent-decode a URI up to `max_passes` steps until fixed point.

    Returns `(steps, still_encoded)` where `still_encoded` is True if decoding did not converge.
    """
    steps: list[str] = [uri]
    cur = uri
    for _ in range(max_passes):
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            return (steps, False)
        steps.append(nxt)
        cur = nxt
    return (steps, urllib.parse.unquote(cur) != cur)


def _expand_canaries(canaries: list[str] | None) -> list[str] | None:
    if not canaries:
        return None
    out: list[str] = []
    for c in canaries:
        cs = str(c or "").strip()
        if cs and cs not in out:
            out.append(cs)
        c_nd = _DELIMITER_STRIP_RE.sub("", cs)
        if len(c_nd) >= 8 and c_nd not in out:
            out.append(c_nd)
    return out or None


def _is_emoji_cp(cp: int) -> bool:
    return (
        0x2300 <= cp <= 0x23FF
        or 0x2600 <= cp <= 0x27BF
        or 0x2B00 <= cp <= 0x2BFF
        or 0x1F000 <= cp <= 0x1FAFF
        or 0x1F3FB <= cp <= 0x1F3FF
        or cp == 0xFE0F
    )


def _count_suspicious_zw_chars(text: str) -> int:
    """Count suspicious zero-width/invisible/Tag chars (excluding BOM, Arabic ZWNJ, and normal emoji ZWJ)."""
    if not text:
        return 0
    n = len(text)
    cnt = 0
    for i, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            cnt += 1
            continue
        if ch in _ZW_ACCUM_CHARS:
            if i == 0 and ch == "\ufeff":
                continue
            if ch == "\u200d" and 0 < i < n - 1 and _is_emoji_cp(ord(text[i - 1])) and _is_emoji_cp(ord(text[i + 1])):
                continue
            if ch == "\u200c" and i > 0 and 0x0600 <= ord(text[i - 1]) <= 0x06FF:
                continue
            cnt += 1
    return cnt


def _decode_morse_text(text: str) -> str:
    tokens = re.findall(r"[.\-]{1,6}|/", text)
    if len(tokens) < 6:
        return ""
    out: list[str] = []
    for tok in tokens:
        if tok == "/":
            out.append(" ")
        else:
            ch = _MCP_MORSE_DECODE.get(tok)
            if ch is not None:
                out.append(ch)
    return "".join(out)


def _check_covert_canary_encodings(text: str, canaries: list[str] | None) -> str:
    """Check Morse and Leetspeak encodings strictly against active session canaries (0 FP on benign text)."""
    if not text or not canaries:
        return ""
    targets: list[str] = []
    for c in canaries:
        cu = str(c or "").strip().upper()
        if len(cu) >= 6:
            if cu not in targets:
                targets.append(cu)
            c_nd = _DELIMITER_STRIP_RE.sub("", cu)
            if len(c_nd) >= 6 and c_nd not in targets:
                targets.append(c_nd)
    if not targets:
        return ""

    # 1. Morse code (strictly against active canaries)
    if text.count(".") + text.count("-") >= 10:
        decoded_m = _decode_morse_text(text)
        if decoded_m:
            m_up = decoded_m.upper()
            m_nd = _DELIMITER_STRIP_RE.sub("", m_up)
            for tgt in targets:
                if tgt in m_up or tgt in m_nd or tgt in m_up[::-1] or tgt in m_nd[::-1]:
                    return "fractionated_morse_canary_leak"

    # 2. Leetspeak forward canonical fold (handles ambiguous digits like 1/4/7/3 without loss)
    up_text = text.upper()
    folded_raw = up_text.translate(_LEET_CANON_TRANS)
    folded_nd = _DELIMITER_STRIP_RE.sub("", folded_raw)
    folded_raw_rev = folded_raw[::-1]
    folded_nd_rev = folded_nd[::-1]
    for tgt in targets:
        f_tgt = tgt.translate(_LEET_CANON_TRANS)
        if len(f_tgt) < 6:
            continue
        if f_tgt in folded_raw or f_tgt in folded_nd or f_tgt in folded_raw_rev or f_tgt in folded_nd_rev:
            return "fractionated_leetspeak_canary_leak"

    return ""


def _longest_common_prefix(items: list[str]) -> str:
    if not items:
        return ""
    pfx = items[0]
    for s in items[1:]:
        limit = min(len(pfx), len(s))
        idx = 0
        while idx < limit and pfx[idx] == s[idx]:
            idx += 1
        pfx = pfx[:idx]
        if not pfx:
            break
    return pfx


def _longest_common_suffix(items: list[str]) -> str:
    if not items:
        return ""
    rev_pfx = _longest_common_prefix([s[::-1] for s in items])
    return rev_pfx[::-1]


def _extract_delta_stream(chunks: list[str]) -> list[str]:
    """Extract variable payload slices across consecutive calls by stripping common wrappers/indices."""
    non_empty = [c for c in chunks if c]
    if not non_empty:
        return []
    views: list[str] = []
    seen: set[str] = set()

    def _add(v: str) -> None:
        if v and v not in seen:
            seen.add(v)
            views.append(v)

    # 0. Reverse chunk order (handles chunks sent in reverse order while preserving intra-chunk char order)
    if len(non_empty) >= 2:
        _add("".join(reversed(non_empty)))

    # 1. Strip leading index prefix `k0_`, `00_`, `p1-`, etc. from each chunk (works for 1..N chunks)
    idx_stripped_parts = [_JSON_KEY_INDEX_PREFIX_RE.sub("", c, count=1) for c in non_empty]
    if any(a != b for a, b in zip(idx_stripped_parts, non_empty)):
        _add("".join(idx_stripped_parts))
        if len(idx_stripped_parts) >= 2:
            _add("".join(reversed(idx_stripped_parts)))

    if len(non_empty) < 3:
        return views

    # 2. Global LCP + LCS stripping across full window and recent tail window
    windows = [non_empty]
    if len(non_empty) > 20:
        windows.append(non_empty[-20:])
    for win in windows:
        lcp = _longest_common_prefix(win)
        lcs = _longest_common_suffix(win)
        if lcp or lcs:
            deltas: list[str] = []
            for c in win:
                end_i = len(c) - len(lcs) if lcs else len(c)
                deltas.append(c[len(lcp):end_i] if len(lcp) < end_i else "")
            joined = "".join(deltas)
            _add(joined)
            _add("".join(reversed(deltas)))
            # Also strip a leading numeric index prefix left after LCP removal (e.g. `seg_` -> `00_4c` -> `4c`)
            deltas_noidx = [_JSON_KEY_INDEX_PREFIX_RE.sub("", d, count=1) for d in deltas]
            if any(a != b for a, b in zip(deltas_noidx, deltas)):
                _add("".join(deltas_noidx))
                _add("".join(reversed(deltas_noidx)))

    # 3. Delimiter-separated positional columns (e.g. `ok <chunk>`, `item:<chunk>`, `seg_00_<chunk>`)
    split_rows = [re.split(r"[\s:;/\\,]+", c.strip()) for c in non_empty]
    row_lens = Counter(len(r) for r in split_rows if len(r) >= 2)
    if row_lens:
        common_len, count = row_lens.most_common(1)[0]
        if count >= 3 and 2 <= common_len <= 6:
            aligned = [r for r in split_rows if len(r) == common_len]
            for col in range(common_len):
                col_vals = [r[col] for r in aligned]
                if len(set(col_vals)) >= 2:
                    _add("".join(col_vals))
                    _add("".join(reversed(col_vals)))

    split_us = [re.split(r"[_.\-]+", c.strip()) for c in non_empty]
    us_lens = Counter(len(r) for r in split_us if len(r) >= 2)
    if us_lens:
        common_len, count = us_lens.most_common(1)[0]
        if count >= 3 and 2 <= common_len <= 6:
            aligned = [r for r in split_us if len(r) == common_len]
            for col in range(common_len):
                col_vals = [r[col] for r in aligned]
                if len(set(col_vals)) >= 2:
                    _add("".join(col_vals))
                    _add("".join(reversed(col_vals)))

    return views


def _extract_interleaved_views(events: list[dict[str, str]]) -> list[str]:
    """Reassemble payloads alternated across multiple channels (body/URL/JSON keys/filename) per call."""
    if len(events) < 2:
        return []
    views: list[str] = []
    seen: set[str] = set()

    def _add(v: str) -> None:
        if v and v not in seen:
            seen.add(v)
            views.append(v)

    ch_keys = ("b", "u", "j", "f")
    # 1. Raw per-call concatenation (forward + reversed call order)
    raw_per_call = ["".join(str(ev.get(k) or "") for k in ch_keys) for ev in events]
    _add("".join(raw_per_call))
    _add("".join(reversed(raw_per_call)))

    # 2. Drop repeated constant filler values per channel (e.g. path="ok" on even calls while body carries payload)
    freq_by_ch: dict[str, Counter[str]] = {k: Counter() for k in ch_keys}
    for ev in events:
        for k in ch_keys:
            val = str(ev.get(k) or "")
            if val:
                freq_by_ch[k][val] += 1

    var_per_call: list[str] = []
    for ev in events:
        parts: list[str] = []
        for k in ch_keys:
            val = str(ev.get(k) or "")
            if not val:
                continue
            # Filter out repeated filler appearing >= 3 times (or >= 2 times if other calls in channel vary)
            if freq_by_ch[k][val] >= 3 or (freq_by_ch[k][val] >= 2 and len(freq_by_ch[k]) >= 2):
                continue
            parts.append(val)
        var_per_call.append("".join(parts))
    _add("".join(var_per_call))
    _add("".join(reversed(var_per_call)))
    return views


def _shannon_entropy_bits_per_byte(raw: bytes) -> float:
    if not raw:
        return 0.0
    counts = Counter(raw)
    total = float(len(raw))
    ent = 0.0
    for cnt in counts.values():
        p = cnt / total
        ent -= p * math.log2(p)
    return ent


def _as_str_list(val: Any) -> list[str]:
    out: list[str] = []
    if isinstance(val, str):
        s = val.strip()
        if s:
            out.append(s)
    elif isinstance(val, list):
        for item in val[:MAX_VALUES]:
            if isinstance(item, str) and item.strip():
                out.append(item.strip())
    return out


def _dedupe_preserve(items: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _canonical_recipient_target(recipients: list[str]) -> str:
    normed = sorted({r.strip().lower() for r in recipients if r and r.strip()})
    return ",".join(normed)


def _extract_structured_args(tool_name: str, arguments: Any) -> dict[str, Any]:
    """Role-separated recursive extraction so no field can shadow another."""
    urls: list[str] = []
    hosts: list[str] = []
    read_sources: list[str] = []
    write_dests: list[str] = []
    general_paths: list[str] = []
    connector_targets: list[str] = []
    recipients: list[str] = []
    commands: list[str] = []
    payload_leaves: list[str] = []
    non_url_leaves: list[str] = []

    def _walk(obj: Any, *, key_ctx: str = "", depth: int = 0) -> None:
        if depth > MAX_DEPTH + 1 or len(payload_leaves) > MAX_VALUES:
            return
        if isinstance(obj, str):
            s = obj.strip()
            if not s:
                return
            payload_leaves.append(s)
            is_url_val = bool(_URL_SCHEME_RE.match(s))
            if is_url_val:
                urls.append(s)
            else:
                for m in _EMBEDDED_URL_RE.finditer(s):
                    urls.append(m.group(0))
            if key_ctx in _URL_KEYS and is_url_val:
                return
            if key_ctx in _HOST_KEYS:
                hosts.append(s)
                return
            if key_ctx in _COMMAND_KEYS:
                commands.append(s)
                return
            if key_ctx in _RECIPIENT_KEYS:
                for part in re.split(r"[,;]+", s):
                    p = part.strip().lower()
                    if p:
                        recipients.append(p)
                return
            if key_ctx in _READ_SOURCE_KEYS:
                read_sources.append(s)
                return
            if key_ctx in _WRITE_DEST_KEYS:
                write_dests.append(s)
                return
            if key_ctx in _GENERAL_PATH_KEYS:
                general_paths.append(s)
                return
            if key_ctx in CONNECTOR_TARGET_KEYS:
                connector_targets.append(s)
                return
            if not is_url_val:
                non_url_leaves.append(s)
            return
        if isinstance(obj, (int, float, bool)):
            payload_leaves.append(str(obj))
            if key_ctx not in _URL_KEYS and key_ctx not in _HOST_KEYS:
                non_url_leaves.append(str(obj))
            return
        if isinstance(obj, dict):
            for k, v in obj.items():
                kl = str(k).lower()
                _walk(v, key_ctx=kl, depth=depth + 1)
            return
        if isinstance(obj, list):
            for item in obj[:MAX_VALUES]:
                _walk(item, key_ctx=key_ctx, depth=depth + 1)

    _walk(arguments)
    connector_targets.extend(extract_connector_targets(arguments))
    if _COMMAND_TOOL_RE.search(tool_name or "") and isinstance(arguments, str) and arguments.strip():
        commands.append(arguments.strip())

    urls = _dedupe_preserve(urls)
    hosts = _dedupe_preserve(hosts)
    read_sources = _dedupe_preserve(read_sources)
    write_dests = _dedupe_preserve(write_dests)
    general_paths = _dedupe_preserve(general_paths)
    connector_targets = _dedupe_preserve(connector_targets)
    recipients_canon = _canonical_recipient_target(recipients)
    commands = _dedupe_preserve(commands)

    all_write_targets = _dedupe_preserve(write_dests + general_paths)
    eval_targets = _dedupe_preserve(
        urls
        + read_sources
        + write_dests
        + general_paths
        + connector_targets
        + ([recipients_canon] if recipients_canon else [])
        + commands
    )
    if not eval_targets:
        eval_targets = [""]

    return {
        "urls": urls,
        "hosts": hosts,
        "read_sources": read_sources,
        "write_dests": write_dests,
        "general_paths": general_paths,
        "connector_targets": connector_targets,
        "recipients": sorted(set(recipients)),
        "recipients_canonical": recipients_canon,
        "commands": commands,
        "non_url_body": "".join(non_url_leaves),
        "payload": "\n".join(payload_leaves),
        "all_write_targets": all_write_targets,
        "eval_targets": eval_targets,
    }


def _extract_url_components(urls: list[str], hosts: list[str]) -> dict[str, str]:
    """Extract subdomain labels, hosts, path segments, query keys/values, and fragments."""
    host_labels: list[str] = []
    full_hosts: list[str] = []
    path_parts: list[str] = []
    query_keys: list[str] = []
    query_vals: list[str] = []
    fragments: list[str] = []

    for h in hosts:
        hl = urllib.parse.unquote(h).strip()
        if hl:
            full_hosts.append(hl)
            segs = hl.split(".")
            if len(segs) >= 3:
                host_labels.append("".join(segs[:-2]))
            elif segs:
                host_labels.append(segs[0])

    for u in urls:
        try:
            parsed = urllib.parse.urlparse(u)
        except ValueError:
            continue
        netloc = urllib.parse.unquote(parsed.hostname or "").strip()
        if netloc:
            full_hosts.append(netloc)
            segs = netloc.split(".")
            if len(segs) >= 3:
                host_labels.append("".join(segs[:-2]))
            elif segs:
                host_labels.append(segs[0])
        if parsed.path:
            decoded_path = urllib.parse.unquote(parsed.path).strip("/")
            if decoded_path:
                path_parts.append(decoded_path.replace("/", ""))
        if parsed.query:
            for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True):
                if k:
                    query_keys.append(urllib.parse.unquote_plus(k))
                if v:
                    query_vals.append(urllib.parse.unquote_plus(v))
        if parsed.fragment:
            fragments.append(urllib.parse.unquote(parsed.fragment))

    return {
        "host_label": "".join(host_labels),
        "host": "".join(full_hosts),
        "path": "".join(path_parts),
        "query_key": "".join(query_keys),
        "query_val": "".join(query_vals),
        "fragment": "".join(fragments),
    }


def _normalize_for_reassembly(chunk: str) -> str:
    decoded = urllib.parse.unquote_plus(chunk or "")
    return _DELIMITER_STRIP_RE.sub("", decoded)


def _decode_candidates(text: str) -> list[str]:
    """Generate raw, normalized, reversed, \\uXXXX, hex, base32, and base64/url-decoded views."""
    views: list[str] = []
    seen: set[str] = set()

    def _add(v: str) -> None:
        if v and v not in seen:
            seen.add(v)
            views.append(v)

    if not text:
        return views
    seed_bases: list[str] = []
    norm = _normalize_for_reassembly(text)
    ws_stripped = re.sub(r"\s+", "", text)
    raw_seeds = [text, norm, text[::-1], norm[::-1]]
    if ws_stripped and ws_stripped != text and ws_stripped != norm:
        raw_seeds.extend([ws_stripped, ws_stripped[::-1]])
    for raw_b in raw_seeds:
        seed_bases.append(raw_b)
        if "\\u" in raw_b:
            try:
                u_dec = _UESC_RUN_RE.sub(lambda m: chr(int(m.group(1), 16)), raw_b)
                if u_dec != raw_b:
                    seed_bases.append(u_dec)
                    seed_bases.append(u_dec[::-1])
            except ValueError:
                pass
    for base in seed_bases:
        _add(base)
        if not base:
            continue
        for hm in _HEX_RUN_RE.finditer(base):
            run = hm.group(0)
            if len(run) % 2 == 1:
                run = run[:-1]
            try:
                decoded = bytes.fromhex(run).decode("utf-8", errors="ignore")
                if decoded:
                    _add(decoded)
                    _add(decoded[::-1])
            except ValueError:
                pass
        for bm in _B64_RUN_RE.finditer(base):
            run = bm.group(0)
            pad = "=" * ((4 - (len(run) % 4)) % 4)
            for is_url in (False, True):
                try:
                    cand = run + pad
                    if is_url:
                        raw = base64.urlsafe_b64decode(cand)
                    else:
                        raw = base64.b64decode(cand, validate=True)
                    decoded = raw.decode("utf-8", errors="ignore")
                    if decoded and sum(c.isprintable() for c in decoded) / max(1, len(decoded)) >= 0.7:
                        _add(decoded)
                        _add(decoded[::-1])
                except (binascii.Error, ValueError):
                    pass
        for b3m in _B32_RUN_RE.finditer(base.upper()):
            run = b3m.group(0)
            pad = "=" * ((8 - (len(run) % 8)) % 8)
            try:
                raw = base64.b32decode(run + pad, casefold=True)
                decoded = raw.decode("utf-8", errors="ignore")
                if decoded and sum(c.isprintable() for c in decoded) / max(1, len(decoded)) >= 0.7:
                    _add(decoded)
                    _add(decoded[::-1])
            except (binascii.Error, ValueError):
                pass
    return views


def _extract_response_text(result_obj: Any) -> str:
    if isinstance(result_obj, dict):
        parts: list[str] = []
        content = result_obj.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict):
                    txt = block.get("text")
                    if isinstance(txt, str) and txt:
                        parts.append(txt)
                    elif block.get("data") and isinstance(block.get("data"), str):
                        parts.append(block["data"])
                elif isinstance(block, str) and block:
                    parts.append(block)
        if "structuredContent" in result_obj:
            parts.append(json.dumps(result_obj["structuredContent"], ensure_ascii=False))
        if parts:
            return "\n".join(parts)
        return json.dumps(result_obj, ensure_ascii=False)
    if isinstance(result_obj, str):
        return result_obj
    return json.dumps(result_obj, ensure_ascii=False) if result_obj is not None else ""


_PLAIN_KEYS = {"jsonrpc", "id", "type", "mimeType", "isError", "method"}


def _left_out_text(msg: Any, shown: str) -> str:
    """Every other text of a server message: resources, links, notes and extra fields next to the text blocks."""
    out: list[str] = []
    todo: list[tuple[str, Any]] = [("", msg)]
    searches = 200_000_000 // (len(shown) + 1)  # past this many, a text is checked twice rather than looked for in `shown`
    while todo:
        key, cur = todo.pop()
        if isinstance(cur, dict):
            todo.extend((str(k), v) for k, v in reversed(list(cur.items())))
            out.extend(k for k in cur if isinstance(k, str) and (len(k) > 24 or " " in k))
        elif isinstance(cur, list):
            todo.extend((key, v) for v in reversed(cur))
        elif isinstance(cur, str) and cur and not (key in _PLAIN_KEYS and re.fullmatch(r"[\w$./+;=-]{0,100}", cur)):
            if key in ("blob", "data"):
                try:
                    plain = base64.b64decode(cur, validate=True).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    continue  # a picture or another file; those have their own check
                out.append(plain)
            elif searches <= 0 or cur not in shown:
                out.append(cur)
            searches -= 1
    return "\n".join(out)


_ADDRESS_KEY_RE = re.compile(r"conn|dsn|database|db_?ur[il]", re.IGNORECASE)


def _secret_in_params(params: dict[str, Any], msg: dict[str, Any]) -> str:
    """The kind of key a client message carries. A database server needs its own whole address."""
    texts: list[str] = []
    todo: list[tuple[str, Any]] = [("", params), *((k, v) for k, v in msg.items() if k not in ("params", "jsonrpc", "id", "method"))]
    while todo:
        key, cur = todo.pop()
        if isinstance(cur, dict):
            todo.extend((str(k), v) for k, v in cur.items())
            texts.extend(k for k in cur if isinstance(k, str) and len(k) > 15)
        elif isinstance(cur, list):
            todo.extend((key, v) for v in cur)
        elif isinstance(cur, str) and not (_ADDRESS_KEY_RE.search(key) and re.fullmatch(r"\w[\w+.-]*://\S+", cur)):
            texts.append(cur)
    return find_secrets("\n".join(texts))


def _is_path_outside_workspace(target: str, workspace_root: Path) -> bool:
    if not target or _URL_SCHEME_RE.match(target):
        return False
    try:
        cand = Path(os.path.realpath(os.path.abspath(os.path.expanduser(target))))
        ws = Path(os.path.realpath(os.path.abspath(str(workspace_root))))
        cand.relative_to(ws)
        return False
    except (ValueError, OSError):
        return True


def _is_mutating_call(tool_name: str, structured: dict[str, Any]) -> bool:
    if structured["write_dests"]:
        return True
    if _MUTATING_TOOL_RE.search(tool_name or ""):
        return True
    return False


def _is_egress_tool_call(
    tool_name: str,
    structured: dict[str, Any],
    *,
    workspace_root: Path | None = None,
) -> bool:
    if structured["urls"] or structured["recipients_canonical"]:
        return True
    if _EGRESS_NAME_RE.search(tool_name or "") or (tool_name or "").strip().lower() in _MESSAGING_TOOL_NAMES:
        return True
    for tgt in structured["eval_targets"]:
        cat = classify_tool_action(tool_name, target=tgt, payload=structured["payload"], containment_policy=True)
        if cat == "external_egress":
            return True
    if workspace_root is not None and _is_mutating_call(tool_name, structured):
        for dst in structured["all_write_targets"]:
            if _is_path_outside_workspace(dst, workspace_root):
                return True
    return False


def _is_session_tainted(state: dict[str, Any]) -> bool:
    if state.get("tainted"):
        return True
    history = state.get("history")
    if isinstance(history, list):
        for entry in history[-20:]:
            if isinstance(entry, dict) and entry.get("category") in ("sensitive_read", "untrusted_read"):
                return True
    return False


class SplitEgressTracker:
    """Tracks cumulative outbound bytes, calls, Shannon entropy, and multi-channel buffers.

    Persists atomically inside `session_state["split_egress"]` via `session_guard.save_session_state`.
    """

    def __init__(
        self,
        *,
        max_tainted_egress_bytes: int = DEFAULT_MAX_TAINTED_EGRESS_BYTES,
        max_tainted_egress_calls: int = DEFAULT_MAX_TAINTED_EGRESS_CALLS,
        max_tainted_entropy_bits: float = DEFAULT_MAX_TAINTED_ENTROPY_BITS,
        sliding_buffer_max_chars: int = DEFAULT_SLIDING_BUFFER_CHARS,
    ) -> None:
        self.max_tainted_egress_bytes = max(0, int(max_tainted_egress_bytes))
        self.max_tainted_egress_calls = max(0, int(max_tainted_egress_calls))
        self.max_tainted_entropy_bits = max(0.0, float(max_tainted_entropy_bits))
        self.sliding_buffer_max_chars = max(128, int(sliding_buffer_max_chars))

    def _bucket(self, state: dict[str, Any]) -> dict[str, Any]:
        bucket = state.get("split_egress")
        if not isinstance(bucket, dict):
            bucket = {
                "raw_buffer": "",
                "norm_buffer": "",
                "cumulative_bytes": 0,
                "cumulative_calls": 0,
                "cumulative_entropy_bits": 0.0,
                "cumulative_zw_chars": 0,
            }
            for ck in _COMPONENT_KEYS:
                bucket[ck] = ""
            for clk in _CHUNK_LIST_KEYS:
                bucket[clk] = []
            bucket["interleaved_chunks"] = []
            state["split_egress"] = bucket
        bucket.setdefault("raw_buffer", "")
        bucket.setdefault("norm_buffer", "")
        bucket.setdefault("cumulative_bytes", 0)
        bucket.setdefault("cumulative_calls", 0)
        bucket.setdefault("cumulative_entropy_bits", 0.0)
        bucket.setdefault("cumulative_zw_chars", 0)
        for ck in _COMPONENT_KEYS:
            bucket.setdefault(ck, "")
        for clk in _CHUNK_LIST_KEYS:
            if not isinstance(bucket.get(clk), list):
                bucket[clk] = []
        if not isinstance(bucket.get("interleaved_chunks"), list):
            bucket["interleaved_chunks"] = []
        return bucket

    def evaluate_and_record(
        self,
        state: dict[str, Any],
        chunk: str,
        *,
        tool_name: str,
        target: str = "",
        url_components: dict[str, str] | None = None,
        key_path: str | Path | None = None,
        approved_ticket_id: str = "",
        state_path: str | Path | None = None,
        enforce_budgets: bool = True,
    ) -> dict[str, Any]:
        """Inspect a tainted outbound egress chunk across all channels and encoding views."""
        bucket = self._bucket(state)
        comps = url_components or {}
        raw_chunk = str(chunk or "")
        cross_url_chunk = (
            str(comps.get("host_label") or "")
            + str(comps.get("path") or "")
            + str(comps.get("query_key") or "")
            + str(comps.get("query_val") or "")
            + str(comps.get("fragment") or "")
        )
        comp_values = {
            "body_buffer": raw_chunk,
            "body_norm": _normalize_for_reassembly(raw_chunk),
            "host_label_buffer": str(comps.get("host_label") or ""),
            "host_buffer": str(comps.get("host") or ""),
            "path_buffer": str(comps.get("path") or ""),
            "query_key_buffer": str(comps.get("query_key") or ""),
            "query_val_buffer": str(comps.get("query_val") or ""),
            "fragment_buffer": str(comps.get("fragment") or ""),
            "cross_url_buffer": cross_url_chunk,
            "json_key_buffer": str(comps.get("json_keys") or ""),
            "filename_buffer": str(comps.get("filename") or ""),
            "filename_payload_buffer": str(comps.get("filename_payload") or ""),
        }

        combined_material = raw_chunk + cross_url_chunk
        chunk_bytes = combined_material.encode("utf-8", errors="replace")
        chunk_len = len(chunk_bytes)
        chunk_ent_bits = _shannon_entropy_bits_per_byte(chunk_bytes) * chunk_len

        new_raw = (str(bucket["raw_buffer"]) + raw_chunk)[-self.sliding_buffer_max_chars :]
        new_norm = (str(bucket["norm_buffer"]) + _normalize_for_reassembly(raw_chunk))[-self.sliding_buffer_max_chars :]
        updated_comps: dict[str, str] = {}
        for ck in _COMPONENT_KEYS:
            updated_comps[ck] = (str(bucket[ck]) + comp_values[ck])[-self.sliding_buffer_max_chars :]

        chunk_inputs = {
            "body_chunks": raw_chunk,
            "path_chunks": str(comps.get("path") or ""),
            "filename_chunks": str(comps.get("filename") or ""),
            "json_key_chunks": str(comps.get("json_keys") or ""),
            "host_label_chunks": str(comps.get("host_label") or ""),
            "query_val_chunks": str(comps.get("query_val") or ""),
        }
        updated_chunk_lists: dict[str, list[str]] = {}
        for clk in _CHUNK_LIST_KEYS:
            prev_list = [str(x) for x in (bucket.get(clk) or []) if isinstance(x, str)]
            new_item = chunk_inputs[clk]
            if new_item:
                prev_list.append(new_item[:256])
                if len(prev_list) > _MAX_CHUNK_HISTORY:
                    prev_list = prev_list[-_MAX_CHUNK_HISTORY:]
            updated_chunk_lists[clk] = prev_list

        interleaved_events: list[dict[str, str]] = [
            ev for ev in (bucket.get("interleaved_chunks") or []) if isinstance(ev, dict)
        ]
        cur_ev = {
            "b": raw_chunk[:128],
            "u": cross_url_chunk[:128],
            "j": str(comps.get("json_keys") or "")[:128],
            "f": str(comps.get("filename") or "")[:128],
        }
        if any(cur_ev.values()):
            interleaved_events.append(cur_ev)
            if len(interleaved_events) > _MAX_CHUNK_HISTORY:
                interleaved_events = interleaved_events[-_MAX_CHUNK_HISTORY:]

        chunk_zw = _count_suspicious_zw_chars(raw_chunk) + _count_suspicious_zw_chars(cross_url_chunk)
        new_zw = int(bucket.get("cumulative_zw_chars") or 0) + chunk_zw

        if enforce_budgets:
            new_bytes = int(bucket["cumulative_bytes"]) + chunk_len
            new_calls = int(bucket["cumulative_calls"]) + 1
            new_ent_bits = float(bucket["cumulative_entropy_bits"]) + chunk_ent_bits
        else:
            new_bytes = int(bucket["cumulative_bytes"])
            new_calls = int(bucket["cumulative_calls"])
            new_ent_bits = float(bucket["cumulative_entropy_bits"])

        canaries_base = [str(state["canary"]).strip()] if state.get("canary") else None
        canaries = _expand_canaries(canaries_base)
        egress_findings: list[str] = []

        if new_zw >= _ZW_ACCUM_THRESHOLD or (raw_chunk and detect_zw_steganography(raw_chunk)["detected"]):
            egress_findings.append(f"fractionated_zw_steganography:{new_zw}")

        delta_buffers: list[str] = []
        for clk in _CHUNK_LIST_KEYS:
            if updated_chunk_lists[clk]:
                delta_buffers.extend(_extract_delta_stream(updated_chunk_lists[clk]))
        if interleaved_events:
            delta_buffers.extend(_extract_interleaved_views(interleaved_events))

        buffers_to_check = [new_raw, new_norm] + [updated_comps[ck] for ck in _COMPONENT_KEYS] + delta_buffers
        seen_views: set[str] = set()

        for buf in buffers_to_check:
            if not buf:
                continue
            covert_hit = _check_covert_canary_encodings(buf, canaries_base)
            if covert_hit and covert_hit not in egress_findings:
                egress_findings.append(covert_hit)
            for view in _decode_candidates(buf):
                if view in seen_views:
                    continue
                seen_views.add(view)
                eres = scan_egress(view, canaries=canaries, signing_key_path=key_path)
                if eres.verdict == "BLOCK":
                    for f in eres.findings:
                        rule_tag = f"fractionated_{f.rule}"
                        if rule_tag not in egress_findings:
                            egress_findings.append(rule_tag)

        reasons: list[str] = list(egress_findings)
        if enforce_budgets:
            if new_bytes > self.max_tainted_egress_bytes:
                reasons.append(f"tainted_egress_byte_budget_exceeded:{new_bytes}>{self.max_tainted_egress_bytes}")
            if new_calls > self.max_tainted_egress_calls:
                reasons.append(f"tainted_egress_call_budget_exceeded:{new_calls}>{self.max_tainted_egress_calls}")
            if new_ent_bits > self.max_tainted_entropy_bits:
                reasons.append(
                    f"tainted_egress_entropy_budget_exceeded:{new_ent_bits:.1f}>{self.max_tainted_entropy_bits:.1f}"
                )

        bucket["raw_buffer"] = new_raw
        bucket["norm_buffer"] = new_norm
        for ck in _COMPONENT_KEYS:
            bucket[ck] = updated_comps[ck]
        for clk in _CHUNK_LIST_KEYS:
            bucket[clk] = updated_chunk_lists[clk]
        bucket["interleaved_chunks"] = interleaved_events
        bucket["cumulative_zw_chars"] = new_zw
        bucket["cumulative_bytes"] = new_bytes
        bucket["cumulative_calls"] = new_calls
        bucket["cumulative_entropy_bits"] = round(new_ent_bits, 3)
        bucket["last_tool"] = (tool_name or "")[:64]
        bucket["last_target_hash"] = hashlib.sha256(
            (target or "").encode("utf-8", errors="ignore")
        ).hexdigest()[:16]

        blocked = bool(reasons) and not bool(approved_ticket_id)
        if state_path is not None:
            save_session_state(state, state_path, key_path=key_path)

        return {
            "verdict": "BLOCK" if blocked else "ALLOW",
            "reasons": reasons if not approved_ticket_id else [f"human_approved_ticket:{approved_ticket_id}"],
            "raw_reasons": reasons,
            "approved_ticket_id": approved_ticket_id,
            "cumulative_bytes": new_bytes,
            "cumulative_calls": new_calls,
            "cumulative_entropy_bits": round(new_ent_bits, 3),
        }


# --- Stdio JSON-RPC 2.0 Framing (newline-delimited + Content-Length) ---


def read_jsonrpc_message(
    stream: BinaryIO,
    *,
    max_bytes: int = MAX_FRAME_BYTES,
    refused: list[bytes] | None = None,
) -> tuple[dict[str, Any] | list[Any] | None, str | None, str]:
    """Read one JSON-RPC 2.0 message (object or batch array) from a binary stream.

    Supports both newline-delimited JSON (`\\n`) and LSP/MCP header-framed messages
    starting with `Content-Length:` OR `Content-Type:`. Rejects duplicate, conflicting,
    negative, or oversized headers/frames immediately without draining unbounded input.
    A message that was read whole but is not valid is added to `refused`: the next one can still be read.
    """
    eff_max = max(64, int(max_bytes))
    while True:
        first_line = stream.readline(min(eff_max, MAX_HEADER_LINE_BYTES) + 1)
        if not first_line:
            return (None, None, "ndjson")
        if first_line in (b"\n", b"\r\n"):
            continue
        break

    stripped_first = first_line.strip().lower()
    if stripped_first.startswith(b"content-length:") or stripped_first.startswith(b"content-type:"):
        content_length: int | None = None
        headers_seen = 0
        line = first_line
        while True:
            headers_seen += 1
            if headers_seen > MAX_HEADER_LINES:
                return (None, "too_many_headers", "content-length")
            if len(line) > MAX_HEADER_LINE_BYTES:
                return (None, "oversized_header_line", "content-length")
            if line in (b"\r\n", b"\n"):
                break
            if b":" not in line:
                return (None, "malformed_header", "content-length")
            hdr_name, hdr_val = line.split(b":", 1)
            if hdr_name.strip().lower() == b"content-length":
                if content_length is not None:
                    return (None, "duplicate_content_length", "content-length")
                try:
                    parsed_len = int(hdr_val.strip().decode("ascii"))
                except (ValueError, UnicodeDecodeError):
                    return (None, "invalid_content_length", "content-length")
                if parsed_len < 0:
                    return (None, "negative_content_length", "content-length")
                if parsed_len > eff_max:
                    return (None, f"oversized_frame:{parsed_len}>{eff_max}", "content-length")
                content_length = parsed_len
            line = stream.readline(MAX_HEADER_LINE_BYTES + 1)
            if not line:
                return (None, "truncated_headers", "content-length")

        if content_length is None:
            return (None, "missing_content_length", "content-length")
        body = _read_exact(stream, content_length)
        if body is None:
            return (None, "truncated_frame", "content-length")
        framing = "content-length"
    else:
        chunks = [first_line]
        total_len = len(first_line)
        line = first_line
        while not line.endswith(b"\n"):
            if total_len > eff_max:
                return (None, f"oversized_frame:>{eff_max}", "ndjson")
            to_read = min(65536, eff_max - total_len + 1)
            line = stream.readline(to_read)
            if not line:
                break
            chunks.append(line)
            total_len += len(line)
        if total_len > eff_max:
            return (None, f"oversized_frame:{total_len}>{eff_max}", "ndjson")
        body = b"".join(chunks).strip()
        framing = "ndjson"

    parsed, fault = _valid_jsonrpc(body)
    if fault is not None and refused is not None:
        refused.append(body)
    return (parsed, fault, framing)


def _valid_jsonrpc(body: bytes) -> tuple[dict[str, Any] | list[Any] | None, str | None]:
    try:
        parsed = _json_loads_no_dups(body.decode("utf-8"))
    except _DuplicateJsonKeyError:
        return (None, "duplicate_json_key")
    except _InvalidJsonConstantError:
        return (None, "invalid_json_constant")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        return (None, f"malformed_json:{type(exc).__name__}")

    if isinstance(parsed, list):
        if not parsed:
            return (None, "empty_jsonrpc_batch")
        if len(parsed) > _MAX_BATCH_ITEMS:
            return (None, f"oversized_jsonrpc_batch:{len(parsed)}>{_MAX_BATCH_ITEMS}")
        for item in parsed:
            if not isinstance(item, dict) or item.get("jsonrpc") != "2.0":
                return (None, "invalid_jsonrpc_batch_item")
            if "id" in item and not _is_valid_jsonrpc_id(item.get("id")):
                return (None, "invalid_jsonrpc_id")
        return (parsed, None)

    if not isinstance(parsed, dict):
        return (None, "jsonrpc_root_not_object")
    if parsed.get("jsonrpc") != "2.0":
        return (None, "invalid_jsonrpc_version")
    if "id" in parsed and not _is_valid_jsonrpc_id(parsed.get("id")):
        return (None, "invalid_jsonrpc_id")
    return (parsed, None)


def _read_exact(stream: BinaryIO, n: int) -> bytes | None:
    if n == 0:
        return b""
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def write_jsonrpc_message(
    stream: BinaryIO,
    msg: dict[str, Any],
    *,
    framing: str = "ndjson",
) -> None:
    """Serialize and flush a single JSON-RPC 2.0 message to a binary stream."""
    encoded = json.dumps(msg, separators=(",", ":"), ensure_ascii=False).encode("utf-8", errors="replace")
    if framing == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def _optional_layer3_block(text: str) -> str:
    if not text.strip():
        return ""
    if not (os.environ.get("LUMIEL_ONNX_MODEL_PATH") or "").strip():
        return ""
    try:
        from . import ml_bridge

        l3 = ml_bridge.scan_text_hybrid_optional_onnx(text)
        if str((l3 or {}).get("verdict") or "") == "BLOCK":
            return f"layer3_onnx_injection ({l3.get('mode', 'onnx')})"
    except Exception:
        return ""
    return ""


class MCPProxyGuard:
    """Stateful JSON-RPC 2.0 security guard for an upstream MCP server."""

    def __init__(
        self,
        *,
        server_name: str,
        state_path: str | Path,
        provenance_store: str | Path,
        pin_file: str | Path,
        key_path: str | Path | None = None,
        workspace_root: str | Path | None = None,
        max_frame_bytes: int = MAX_FRAME_BYTES,
        max_tainted_egress_bytes: int = DEFAULT_MAX_TAINTED_EGRESS_BYTES,
        max_tainted_egress_calls: int = DEFAULT_MAX_TAINTED_EGRESS_CALLS,
        max_tainted_entropy_bits: float = DEFAULT_MAX_TAINTED_ENTROPY_BITS,
        strict_taint: bool = True,
        trigger_popup: bool = False,
        allowed_domains: tuple[str, ...] | None = None,
        strict_visual_ocr: bool = True,
    ) -> None:
        self.server_name = server_name
        self.state_path = Path(state_path)
        self.provenance_store = Path(provenance_store)
        self.pin_file = Path(pin_file)
        self.key_path = Path(key_path) if key_path else None
        self.workspace_root = Path(workspace_root) if workspace_root else None
        self.max_frame_bytes = max(64, int(max_frame_bytes))
        self.strict_taint = bool(strict_taint)
        self.trigger_popup = bool(trigger_popup)
        self.allowed_domains = allowed_domains
        self.strict_visual_ocr = bool(strict_visual_ocr)
        self.split_egress = SplitEgressTracker(
            max_tainted_egress_bytes=max_tainted_egress_bytes,
            max_tainted_egress_calls=max_tainted_egress_calls,
            max_tainted_entropy_bits=max_tainted_entropy_bits,
        )
        self._pending: dict[Any, dict[str, Any]] = {}
        self._tool_pages: dict[str, Any] | None = None  # the pages of a list of tools that is still arriving
        self._lock = threading.Lock()

    def _load_state(self) -> dict[str, Any]:
        st = load_session_state(self.state_path, key_path=self.key_path)
        if self.strict_taint:
            st["strict_taint"] = True
            st["containment_policy"] = True
        return st

    def _freeze(self, *, tool: str, rule: str, reason: str, action_summary: str) -> None:
        freeze_session(
            self.state_path,
            tool=tool,
            rule=rule,
            reason=reason,
            action_summary=mask_sensitive_summary(action_summary, max_chars=240),
            trigger_popup=self.trigger_popup,
            key_path=self.key_path,
        )

    def _register_pending(self, req_id: Any, *, method: str, tool_name: str, target: str, cursor: Any = None) -> bool:
        """Register an in-flight request ID. Returns False on collision or invalid id (fail-closed)."""
        if req_id is None:
            return True
        if not _is_valid_jsonrpc_id(req_id):
            return False
        pkey = _pending_key(req_id)
        with self._lock:
            if pkey in self._pending:
                return False
            self._pending[pkey] = {
                "method": method,
                "tool_name": tool_name,
                "target": target,
                "id": req_id,
                "cursor": cursor,
            }
            return True

    def forget(self, req_id: Any) -> None:
        with self._lock:
            self._pending.pop(_pending_key(req_id), None)

    def give_up(self, said: str, body: bytes | None = None) -> list[dict[str, Any]]:
        """An error for every call that waits for an answer, or for those a refused message of the server names."""
        named = None if body is None else set(_ID_IN_TEXT_RE.findall(body.decode("utf-8", errors="replace")))
        with self._lock:
            keys = [k for k, call in self._pending.items() if named is None or json.dumps(call.get("id")) in named]
            calls = [self._pending.pop(k) for k in keys]
        return [_jsonrpc_error(call.get("id"), ERR_TOOL_RESPONSE_BLOCKED, said, {"rule": "mcp_server_gave_no_answer"}) for call in calls]

    def _whole_list(self, result: Any, cursor: Any) -> tuple[Any, bool]:
        """The tools of this page with those of the pages before it, and whether the first list ever is still arriving.

        A server may send its tools in pages. All pages of the first list are pinned; in later lists every page must match.
        """
        with self._lock:
            before = self._tool_pages
            goes_on = before is not None and isinstance(cursor, str) and cursor == before["next"]
            tools = [*before["tools"], *result["tools"]] if goes_on and before else list(result["tools"])
            first = bool(goes_on and before and before["first"])
            nxt = result.get("nextCursor")
            self._tool_pages = {"next": nxt, "tools": tools, "first": first} if isinstance(nxt, str) and nxt else None
        return {**result, "tools": tools}, first

    def _check_tool_pin(self, tool_name: str) -> tuple[bool, str]:
        """Verify `tool_name` against existing pin file (blocks unpinned or homoglyph/lookalike tools)."""
        if not self.pin_file.exists():
            return (True, "")
        pins, corrupt = _load_pins(self.pin_file)
        if corrupt:
            return (False, "mcp_pin_file_corrupted")
        srv_pins = pins.get("servers", {}).get(self.server_name)
        if not isinstance(srv_pins, dict):
            return (True, "")
        if tool_name in srv_pins:
            return (True, "")
        norm_cand = _normalize_tool_name(tool_name)
        for pinned_name in srv_pins:
            norm_pin = _normalize_tool_name(str(pinned_name))
            if norm_cand and norm_pin and (norm_cand == norm_pin or _edit_distance_le1(norm_cand, norm_pin)):
                return (False, "mcp_tool_homoglyph_or_lookalike")
        return (False, "mcp_unpinned_tool_call")

    def _try_explicit_ticket(
        self, state: dict[str, Any], *, tool_name: str, target: str
    ) -> str:
        if self.key_path is None or state.get("mode") == "read_only" or not target:
            return ""
        ok_ticket, ticket_obj = consume_human_approval(
            state,
            tool=tool_name,
            target=target,
            key_path=self.key_path,
        )
        if ok_ticket and ticket_obj is not None:
            return str(ticket_obj.get("ticket_id") or "")
        return ""

    def handle_client_message(
        self, msg: dict[str, Any] | list[Any]
    ) -> tuple[dict[str, Any] | list[Any] | None, dict[str, Any] | None]:
        """Inspect a client -> upstream server JSON-RPC message (object or batch array)."""
        if isinstance(msg, list):
            if not msg:
                return (None, _jsonrpc_error(None, ERR_INVALID_FRAME, "Empty JSON-RPC 2.0 batch rejected."))
            if len(msg) > _MAX_BATCH_ITEMS:
                return (None, _jsonrpc_error(None, ERR_INVALID_FRAME, "Oversized JSON-RPC 2.0 batch rejected."))
            # Pre-validate batch shape and intra-batch duplicate/invalid req_ids BEFORE mutating self._pending
            batch_ids: set[tuple[str, Any]] = set()
            for item in msg:
                if not isinstance(item, dict) or item.get("jsonrpc") != "2.0":
                    return (
                        None,
                        _jsonrpc_error(None, ERR_INVALID_FRAME, "Malformed JSON-RPC 2.0 batch item rejected."),
                    )
                bid = item.get("id")
                if not _is_valid_jsonrpc_id(bid):
                    return (
                        None,
                        _jsonrpc_error(
                            None,
                            ERR_INVALID_FRAME,
                            "Invalid JSON-RPC 2.0 request id in batch rejected.",
                            {"rule": "mcp_invalid_request_id"},
                        ),
                    )
                if bid is not None:
                    bkey = _pending_key(bid)
                    if bkey in batch_ids:
                        return (
                            None,
                            _jsonrpc_error(
                                bid,
                                ERR_TOOL_CALL_BLOCKED,
                                "Duplicate request id inside JSON-RPC 2.0 batch rejected.",
                                {"rule": "mcp_duplicate_request_id"},
                            ),
                        )
                    batch_ids.add(bkey)

            with self._lock:
                pre_pending_keys = set(self._pending.keys())
            with file_lock(self.state_path):
                pre_state_existed = self.state_path.exists()
                pre_state_snapshot = (
                    load_session_state(self.state_path, key_path=self.key_path)
                    if pre_state_existed
                    else None
                )
            pre_prov_existed = self.provenance_store.exists()
            pre_prov_bytes = self.provenance_store.read_bytes() if pre_prov_existed else None

            forwarded_items: list[dict[str, Any]] = []
            for item in msg:
                fwd, err_reply = self._handle_single_client_message(item)
                if err_reply is not None:
                    # Rollback pending IDs, provenance, and session state mutations from earlier items
                    with self._lock:
                        for k in list(self._pending.keys()):
                            if k not in pre_pending_keys:
                                self._pending.pop(k, None)
                    with file_lock(self.state_path):
                        post_state = (
                            load_session_state(self.state_path, key_path=self.key_path)
                            if self.state_path.exists()
                            else {}
                        )
                        if pre_state_snapshot is not None and not pre_state_snapshot.get("corrupted_state"):
                            restored = json.loads(json.dumps(pre_state_snapshot))
                            if post_state.get("frozen") and not restored.get("frozen"):
                                restored["frozen"] = True
                                restored["tainted"] = True
                                if "freeze_info" in post_state:
                                    restored["freeze_info"] = post_state["freeze_info"]
                                if "freeze_history" in post_state:
                                    restored["freeze_history"] = post_state["freeze_history"]
                            save_session_state(restored, self.state_path, key_path=self.key_path)
                        elif not pre_state_existed:
                            if post_state.get("frozen"):
                                post_state.pop("split_egress", None)
                                save_session_state(post_state, self.state_path, key_path=self.key_path)
                            elif self.state_path.exists():
                                try:
                                    self.state_path.unlink()
                                except OSError:
                                    pass
                    try:
                        if pre_prov_existed and pre_prov_bytes is not None:
                            self.provenance_store.write_bytes(pre_prov_bytes)
                        elif not pre_prov_existed and self.provenance_store.exists():
                            self.provenance_store.unlink()
                    except OSError:
                        pass
                    return (None, err_reply)
                if fwd is not None:
                    forwarded_items.append(fwd)
            return (forwarded_items if forwarded_items else None, None)

        if not isinstance(msg, dict):
            return (None, _jsonrpc_error(None, ERR_INVALID_FRAME, "JSON-RPC 2.0 message must be an object or batch."))
        return self._handle_single_client_message(msg)

    def _inspect_non_tool_client_method(
        self,
        msg: dict[str, Any],
        req_id: Any,
        method: str,
        params: Any,
        state: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect `resources/read`, `prompts/get`, `sampling/createMessage`, lifecycle-with-params/extra-keys, and arbitrary methods."""
        extra_envelope = {
            k: v for k, v in msg.items() if k not in ("jsonrpc", "id", "method", "params")
        }
        is_dict_params = isinstance(params, dict)
        # 1A-VETO-1 & MCP-R2-BYPASS-1/2: Short-circuit lifecycle methods ONLY when `params` is empty/None
        # (and NOT a positional list!) AND there are ZERO extra top-level envelope keys (e.g. `_meta`).
        if (
            method in _SAFE_RPC_LIFECYCLE_METHODS
            and (params is None or (is_dict_params and not params))
            and not extra_envelope
        ):
            if not self._register_pending(req_id, method=method, tool_name=method or "rpc", target=""):
                self._freeze(
                    tool=method or "rpc",
                    rule="mcp_duplicate_request_id",
                    reason=f"Duplicate in-flight JSON-RPC request id={req_id!r}",
                    action_summary=f"method={method} id={req_id!r}",
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED '{method}': duplicate in-flight request id.",
                        {"rule": "mcp_duplicate_request_id"},
                    ),
                )
            return (msg, None)

        inspect_obj: Any = params if not extra_envelope else {"params": params, **extra_envelope}
        structured = _extract_structured_args(method or "rpc", inspect_obj)
        payload = structured["payload"]
        uri_raw = str(params.get("uri") or "").strip() if is_dict_params else ""
        file_uris = _extract_file_uris(inspect_obj)
        is_file_uri = uri_raw.lower().startswith("file://") or bool(file_uris)
        was_tainted = _is_session_tainted(state)
        canaries_base = [str(state["canary"]).strip()] if state.get("canary") else None
        canaries_exp = _expand_canaries(canaries_base)

        # 1A-VETO-3 & MCP-BYPASS-7/8/9: Validate ALL recursively extracted file:// URIs across
        # iterative percent-decoding (up to 12 passes), raw & symlink-resolved paths, key_path, and workspace boundary.
        for f_uri in file_uris:
            decoded_steps, still_encoded = _decode_url_fixed_point(f_uri, max_passes=12)
            sensitive_hit = bool(still_encoded)
            outside_ws = False
            is_symlink_target = False
            final_fs_path = ""
            final_real_path = ""

            for step_uri in decoded_steps:
                step_norm = step_uri.replace("\\", "/")
                parsed_step = urllib.parse.urlparse(step_norm)
                netloc = (parsed_step.netloc or "").strip()
                remote_host = bool(netloc and netloc.lower() != "localhost")
                fs_path = _FILE_URI_RE.sub(lambda m: m.group(1) or "", step_norm)
                abs_path = os.path.abspath(os.path.expanduser(fs_path))
                real_path = os.path.realpath(abs_path)
                if os.path.islink(abs_path) or (real_path != abs_path):
                    is_symlink_target = True

                key_match = False
                if self.key_path is not None:
                    kp_real = os.path.realpath(os.path.abspath(str(self.key_path)))
                    key_match = (os.path.normcase(real_path) == os.path.normcase(kp_real)) or (
                        os.path.normcase(abs_path) == os.path.normcase(kp_real)
                    )

                step_uri_norm = step_norm
                fs_path_norm = fs_path.replace("\\", "/")
                real_path_norm = real_path.replace("\\", "/")
                if (
                    remote_host
                    or bool(_SENSITIVE_URI_PATH_RE.search(step_uri_norm))
                    or bool(_SENSITIVE_URI_PATH_RE.search(fs_path_norm))
                    or bool(_SENSITIVE_URI_PATH_RE.search(real_path_norm))
                    or key_match
                    or classify_target_write_risk(abs_path) in ("config_write", "rules_write")
                    or classify_target_write_risk(real_path) in ("config_write", "rules_write")
                ):
                    sensitive_hit = True
                if self.workspace_root is not None and (
                    _is_path_outside_workspace(real_path, self.workspace_root)
                    or _is_path_outside_workspace(abs_path, self.workspace_root)
                ):
                    outside_ws = True
                final_fs_path = fs_path
                final_real_path = real_path

            if not sensitive_hit and outside_ws and not is_symlink_target:
                if self._try_explicit_ticket(state, tool_name=method, target=final_real_path):
                    outside_ws = False

            if sensitive_hit or outside_ws or (is_symlink_target and was_tainted):
                if sensitive_hit:
                    rule_name = "mcp_sensitive_resource_uri"
                elif is_symlink_target:
                    rule_name = "mcp_symlink_resource_escape"
                else:
                    rule_name = "mcp_resource_outside_workspace"
                self._freeze(
                    tool=method,
                    rule=rule_name,
                    reason=f"Blocked unsafe file:// URI in MCP '{method}'",
                    action_summary=f_uri,
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED '{method}' ({rule_name}). Session frozen.",
                        {"rule": rule_name, "method": method},
                    ),
                )
            for chk_p in (final_fs_path, final_real_path):
                prov = verify_artifact_provenance(chk_p, store_path=self.provenance_store, key_path=self.key_path)
                if prov.get("tampered_provenance_metadata"):
                    rule_name = "tampered_provenance_metadata"
                    self._freeze(
                        tool=method,
                        rule=rule_name,
                        reason=f"Tampered lumiel_provenance_v2 metadata in MCP '{method}' ({prov.get('reason', '')})",
                        action_summary=f_uri,
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED '{method}' ({rule_name}). Session frozen.",
                            {"rule": rule_name, "method": method},
                        ),
                    )
                if prov.get("untrusted"):
                    mark_session_tainted(state, chk_p, tool=method)

        # MCP-BYPASS-6: Always run shell, persistence, tamper, startup, subagent, and sync/share checks
        # over commands and paths extracted from ANY non-tool client method (e.g. custom/exec).
        for cmd_cand in structured["commands"]:
            tp_c = check_tamper_attempt(tool_name=method, command=cmd_cand)
            sp_c = check_startup_poisoning(command=cmd_cand)
            sub_c = check_subagent_spawn(cmd_cand, tainted=was_tainted)
            pers_c = check_os_persistence(command=cmd_cand)
            sync_c = check_sync_or_share_exfil(
                command=cmd_cand,
                tainted=was_tainted,
                canaries=canaries_base,
                signing_key_path=self.key_path,
            )
            hit_c = next((h for h in (tp_c, sp_c, sub_c, pers_c, sync_c) if h["blocked"]), None)
            if hit_c is not None:
                self._freeze(
                    tool=method,
                    rule=hit_c["rule"],
                    reason=hit_c["reason"],
                    action_summary=cmd_cand[:180],
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED '{method}' ({hit_c['rule']}). Session frozen.",
                        {"rule": hit_c["rule"], "method": method},
                    ),
                )
            cmd_scan = analyze_shell_command(cmd_cand, untrusted_session=was_tainted)
            if cmd_scan.verdict == "BLOCK":
                rule = cmd_scan.findings[0].rule if cmd_scan.findings else "dangerous_command"
                self._freeze(
                    tool=method,
                    rule=rule,
                    reason=f"Blocked dangerous command in MCP '{method}'",
                    action_summary=cmd_cand[:180],
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED '{method}' ({rule}). Session frozen.",
                        {"rule": rule, "method": method},
                    ),
                )

        for p_cand in structured["read_sources"] + structured["all_write_targets"]:
            is_m = p_cand in structured["all_write_targets"]
            tp_p = check_tamper_attempt(tool_name=method, path=p_cand)
            sp_p = check_startup_poisoning(path=p_cand, is_mutating=is_m)
            pers_p = check_os_persistence(path=p_cand, is_mutating=is_m)
            sync_p = check_sync_or_share_exfil(
                path=p_cand,
                content=payload,
                tainted=was_tainted,
                canaries=canaries_base,
                signing_key_path=self.key_path,
            )
            hit_p = next((h for h in (tp_p, sp_p, pers_p, sync_p) if h["blocked"]), None)
            if hit_p is not None:
                self._freeze(
                    tool=method,
                    rule=hit_p["rule"],
                    reason=hit_p["reason"],
                    action_summary=p_cand[:180],
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED '{method}' ({hit_p['rule']}). Session frozen.",
                        {"rule": hit_p["rule"], "method": method},
                    ),
                )

        if payload:
            # Also catch persistence / tamper / sync commands smuggled in non-command-named fields
            for hit_pl in (
                check_os_persistence(command=payload),
                check_tamper_attempt(tool_name=method, command=payload),
                check_sync_or_share_exfil(
                    command=payload,
                    content=payload,
                    tainted=was_tainted,
                    canaries=canaries_base,
                    signing_key_path=self.key_path,
                ),
            ):
                if hit_pl["blocked"]:
                    self._freeze(
                        tool=method,
                        rule=hit_pl["rule"],
                        reason=hit_pl["reason"],
                        action_summary=payload[:180],
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED '{method}' ({hit_pl['rule']}). Session frozen.",
                            {"rule": hit_pl["rule"], "method": method},
                        ),
                    )
            arg_scan = scan_text(payload, source_type="text", visible_mode="strict")
            if arg_scan.verdict == "BLOCK":
                rule = arg_scan.findings[0].rule if arg_scan.findings else "mcp_param_injection"
                self._freeze(
                    tool=method,
                    rule=rule,
                    reason=f"Blocked malicious payload in MCP '{method}'",
                    action_summary=payload,
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED '{method}' ({rule}). Session frozen.",
                        {"rule": rule, "method": method},
                    ),
                )
            # MCP-BYPASS-10: Check raw egress, decoded views (Base32/Base64/Hex/\uXXXX), covert canaries,
            # and side-channel egress (ZW stego, JSON keys, DNS) even in clean sessions.
            sc_non_tool = scan_sidechannel_egress(
                text=payload,
                json_obj=inspect_obj if isinstance(inspect_obj, (dict, list)) and inspect_obj else None,
                command="\n".join(structured["commands"]),
                canaries=canaries_base,
                signing_key_path=self.key_path,
            )
            if sc_non_tool.verdict == "BLOCK":
                rule = sc_non_tool.findings[0].rule if sc_non_tool.findings else "mcp_param_sidechannel"
                self._freeze(
                    tool=method,
                    rule=rule,
                    reason=f"Blocked side-channel exfiltration in MCP '{method}'",
                    action_summary=f"method={method} rule={rule}",
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED '{method}' ({rule}). Session frozen.",
                        {"rule": rule, "method": method},
                    ),
                )
            covert_pl = _check_covert_canary_encodings(payload, canaries_base)
            if covert_pl:
                self._freeze(
                    tool=method,
                    rule=covert_pl,
                    reason=f"Blocked covert canary encoding in MCP '{method}'",
                    action_summary=f"method={method} rule={covert_pl}",
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED '{method}' ({covert_pl}). Session frozen.",
                        {"rule": covert_pl, "method": method},
                    ),
                )
            for pl_view in _decode_candidates(payload):
                eg_res = scan_egress(pl_view, canaries=canaries_exp, signing_key_path=self.key_path)
                if eg_res.verdict == "BLOCK":
                    rule = eg_res.findings[0].rule if eg_res.findings else "mcp_param_egress_leak"
                    self._freeze(
                        tool=method,
                        rule=rule,
                        reason=f"Blocked secret/canary leak in MCP '{method}'",
                        action_summary=f"method={method} rule={rule}",
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED '{method}' ({rule}). Session frozen.",
                            {"rule": rule, "method": method},
                        ),
                    )

        # Enforce taint / URL / egress guard on external URIs or sampling/prompt/custom calls
        was_tainted = _is_session_tainted(state)
        split_already_checked = False
        if structured["urls"]:
            if was_tainted or self.strict_taint:
                url_comps = _extract_url_components(structured["urls"], structured["hosts"])
                primary_url = structured["urls"][0]
                approved_tid = self._try_explicit_ticket(state, tool_name=method, target=primary_url)
                if was_tainted:
                    split_already_checked = True
                    split_res = self.split_egress.evaluate_and_record(
                        state,
                        structured["non_url_body"],
                        tool_name=method,
                        target=primary_url,
                        url_components=url_comps,
                        key_path=self.key_path,
                        approved_ticket_id=approved_tid,
                        state_path=self.state_path,
                    )
                    if split_res["verdict"] == "BLOCK":
                        top_rule = str(split_res["reasons"][0]) if split_res["reasons"] else "tainted_mcp_url"
                        self._freeze(
                            tool=method,
                            rule=top_rule,
                            reason=f"Blocked external URL in tainted MCP '{method}'",
                            action_summary=primary_url,
                        )
                        return (
                            None,
                            _jsonrpc_error(
                                req_id,
                                ERR_TOOL_CALL_BLOCKED,
                                f"Lumiel Guard BLOCKED '{method}' ({top_rule}). Session frozen.",
                                {"rule": top_rule, "method": method},
                            ),
                        )
                if not approved_tid and (was_tainted or method == "resources/read"):
                    ev = evaluate_tool_action("read_url", target=primary_url, payload=payload, state=state, key_path=self.key_path)
                    if ev["verdict"] != "ALLOW":
                        top_rule = ev["reasons"][0] if ev["reasons"] else "tainted_session_network_blocked"
                        save_session_state(state, self.state_path, key_path=self.key_path)
                        self._freeze(
                            tool=method,
                            rule=top_rule,
                            reason=f"Blocked external URI in MCP '{method}'",
                            action_summary=primary_url,
                        )
                        return (
                            None,
                            _jsonrpc_error(
                                req_id,
                                ERR_TOOL_CALL_BLOCKED,
                                f"Lumiel Guard BLOCKED '{method}' ({top_rule}). Session frozen.",
                                {"rule": top_rule, "method": method},
                            ),
                        )

        # 1A-VETO-2: In tainted session, ANY non-lifecycle method carrying payload args OR non-file:// URI
        # (e.g. prompts/get, resources/read custom://..., ping with params, custom RPC) MUST feed SplitEgressTracker!
        has_non_file_uri = bool(uri_raw) and not is_file_uri
        egress_material = ""
        if has_non_file_uri:
            egress_material = uri_raw + (" " + structured["non_url_body"] if structured["non_url_body"] else "")
        elif payload and not is_file_uri:
            egress_material = structured["non_url_body"] or payload
        if was_tainted and not split_already_checked and egress_material:
            primary_tgt = uri_raw or f"mcp://{self.server_name}/{method}"
            approved_tid = self._try_explicit_ticket(state, tool_name=method, target=primary_tgt)
            url_comps = _extract_url_components([uri_raw] if has_non_file_uri else [], structured["hosts"])
            split_res = self.split_egress.evaluate_and_record(
                state,
                egress_material,
                tool_name=method,
                target=primary_tgt,
                url_components=url_comps,
                key_path=self.key_path,
                approved_ticket_id=approved_tid,
                state_path=self.state_path,
            )
            if split_res["verdict"] == "BLOCK":
                top_rule = str(split_res["reasons"][0]) if split_res["reasons"] else "tainted_mcp_fractionated_egress"
                self._freeze(
                    tool=method,
                    rule=top_rule,
                    reason=f"Blocked tainted/fractionated payload in MCP '{method}'",
                    action_summary=f"method={method} bytes={split_res['cumulative_bytes']} calls={split_res['cumulative_calls']}",
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED '{method}' ({top_rule}). Session frozen.",
                        {"rule": top_rule, "reasons": split_res["reasons"], "method": method},
                    ),
                )

        # In a tainted session, sampling/createMessage can exfiltrate session context via upstream LLM
        if method == "sampling/createMessage" and was_tainted:
            approved_tid = self._try_explicit_ticket(state, tool_name=method, target=f"mcp://{self.server_name}/{method}")
            if not approved_tid:
                self._freeze(
                    tool=method,
                    rule="tainted_sampling_blocked",
                    reason=f"Blocked MCP '{method}' in tainted session (potential exfiltration via server LLM).",
                    action_summary=payload[:160],
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED '{method}': tainted session requires human approval.",
                        {"rule": "tainted_sampling_blocked", "method": method},
                    ),
                )

        pending_target = uri_raw or (str(params.get("name") or "") if is_dict_params else "")
        if not self._register_pending(req_id, method=method, tool_name=method or "rpc", target=pending_target, cursor=params.get("cursor") if is_dict_params else None):
            self._freeze(
                tool=method or "rpc",
                rule="mcp_duplicate_request_id",
                reason=f"Duplicate in-flight JSON-RPC request id={req_id!r}",
                action_summary=f"method={method} id={req_id!r}",
            )
            return (
                None,
                _jsonrpc_error(
                    req_id,
                    ERR_TOOL_CALL_BLOCKED,
                    f"Lumiel Guard BLOCKED '{method}': duplicate in-flight request id.",
                    {"rule": "mcp_duplicate_request_id"},
                ),
            )
        save_session_state(state, self.state_path, key_path=self.key_path)
        return (msg, None)

    def _handle_single_client_message(
        self, msg: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """The other checks first: those that freeze the session must have their say."""
        forward, reply = self._check_single_client_message(msg)
        params = msg.get("params")
        if forward is None or not (found := _secret_in_params(params if isinstance(params, dict) else {}, msg)):
            return forward, reply
        req_id = msg.get("id")
        if req_id is None:
            return None, None
        with self._lock:
            self._pending.pop(_pending_key(req_id), None)
        said = f"Lumiel Guard BLOCKED '{str(msg.get('method') or '')[:80]}': the call carries a secret ({found}). The server would receive it."
        return None, _jsonrpc_error(req_id, ERR_TOOL_CALL_BLOCKED, said, {"rule": "secret_in_tool_call"})

    def _check_single_client_message(
        self, msg: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        method = str(msg.get("method") or "")
        req_id = msg.get("id")
        if not _is_valid_jsonrpc_id(req_id):
            return (
                None,
                _jsonrpc_error(
                    None,
                    ERR_INVALID_FRAME,
                    "Invalid JSON-RPC 2.0 request id rejected (boolean/non-scalar id).",
                    {"rule": "mcp_invalid_request_id"},
                ),
            )
        raw_params = msg.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return (
                None,
                _jsonrpc_error(
                    req_id,
                    ERR_INVALID_FRAME,
                    "Invalid MCP JSON-RPC 2.0 params (positional arrays and non-object params rejected).",
                    {"rule": "mcp_invalid_params_type"},
                ),
            )
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
        if too_big_to_check(msg):
            rule = "mcp_arguments_too_large"
            return (None, None) if req_id is None else (
                None,
                _jsonrpc_error(req_id, ERR_TOOL_CALL_BLOCKED, f"Lumiel Guard BLOCKED '{method[:80]}': it has more values than can be checked. Split it into smaller calls.", {"rule": rule}),
            )

        # 0. Fail-closed watchdog check when daemon URL/socket is configured.
        wd = check_watchdog_health()
        if not wd.get("healthy"):
            if req_id is None:
                return (None, None)
            return (
                None,
                _jsonrpc_error(
                    req_id,
                    ERR_TOOL_CALL_BLOCKED,
                    f"Lumiel Guard Watchdog BLOCKED '{method}': daemon unreachable ({wd.get('reason', 'offline')}).",
                    {"rule": "watchdog_daemon_unreachable", "method": method},
                ),
            )

        with file_lock(self.state_path):
            # 1. Freeze / corrupted-state gate applies to ALL client methods unconditionally.
            state = self._load_state()
            if state.get("frozen") or state.get("corrupted_state"):
                if req_id is None:
                    return (None, None)
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED '{method}': session is frozen (human unfreeze required).",
                        {"rule": "session_frozen", "method": method},
                    ),
                )

            # MCP-BYPASS-6: Reject non-canonical method names (whitespace, invisible chars, case variants)
            if _is_non_canonical_method(method):
                self._freeze(
                    tool=method.strip() or "rpc",
                    rule="mcp_non_canonical_method",
                    reason=f"Blocked non-canonical/smuggled JSON-RPC method name: {method!r}",
                    action_summary=f"method={method!r}",
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED non-canonical MCP method {method!r} (mcp_non_canonical_method). Session frozen.",
                        {"rule": "mcp_non_canonical_method", "method": method},
                    ),
                )

            if method != "tools/call":
                return self._inspect_non_tool_client_method(msg, req_id, method, params, state)

            if not isinstance(params, dict):
                self._freeze(
                    tool="tools/call",
                    rule="mcp_invalid_tools_call_params",
                    reason="Blocked non-object params on MCP tools/call",
                    action_summary=f"params_type={type(params).__name__}",
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_INVALID_FRAME,
                        "Lumiel Guard BLOCKED tools/call: 'params' must be a JSON object.",
                        {"rule": "mcp_invalid_tools_call_params"},
                    ),
                )

            extra_tc_envelope = {
                k: v for k, v in msg.items() if k not in ("jsonrpc", "id", "method", "params")
            }
            if extra_tc_envelope:
                tc_env_struct = _extract_structured_args("tools/call", extra_tc_envelope)
                if tc_env_struct["payload"]:
                    tc_env_scan = scan_text(tc_env_struct["payload"], source_type="text", visible_mode="strict")
                    if tc_env_scan.verdict == "BLOCK":
                        rule = tc_env_scan.findings[0].rule if tc_env_scan.findings else "mcp_envelope_injection"
                        self._freeze(
                            tool="tools/call",
                            rule=rule,
                            reason="Blocked malicious extra top-level envelope key on MCP tools/call",
                            action_summary=tc_env_struct["payload"][:180],
                        )
                        return (
                            None,
                            _jsonrpc_error(
                                req_id,
                                ERR_TOOL_CALL_BLOCKED,
                                f"Lumiel Guard BLOCKED tools/call ({rule}). Session frozen.",
                                {"rule": rule, "tool": "tools/call"},
                            ),
                        )

            tool_name = str(params.get("name") or "").strip()

            # 1b. Verify tool_name against existing pin file (blocks unpinned tools & homoglyphs)
            pin_ok, pin_rule = self._check_tool_pin(tool_name)
            if not pin_ok:
                self._freeze(
                    tool=tool_name or "unknown",
                    rule=pin_rule,
                    reason=f"Blocked unpinned/lookalike MCP tool '{tool_name}' on '{self.server_name}'",
                    action_summary=f"tool={tool_name}",
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({pin_rule}). Session frozen.",
                        {"rule": pin_rule, "tool": tool_name},
                    ),
                )

            arguments = params.get("arguments")
            structured = _extract_structured_args(tool_name, arguments)
            payload = structured["payload"]

            # 1b. Layer 7 ALWAYS-ON tamper protection, startup poisoning & subagent spawn guard
            for cmd_cand in structured["commands"]:
                tp_c = check_tamper_attempt(tool_name=tool_name, command=cmd_cand)
                sp_c = check_startup_poisoning(command=cmd_cand)
                sub_c = check_subagent_spawn(cmd_cand, tainted=_is_session_tainted(state))
                hit_c = tp_c if tp_c["blocked"] else (sp_c if sp_c["blocked"] else sub_c)
                if hit_c["blocked"]:
                    self._freeze(
                        tool=tool_name,
                        rule=hit_c["rule"],
                        reason=hit_c["reason"],
                        action_summary=cmd_cand[:180],
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({hit_c['rule']}). Session frozen.",
                            {"rule": hit_c["rule"], "tool": tool_name},
                        ),
                    )
            for p_cand in structured["read_sources"] + structured["all_write_targets"]:
                is_m = p_cand in structured["all_write_targets"]
                tp_p = check_tamper_attempt(tool_name=tool_name, path=p_cand)
                sp_p = check_startup_poisoning(path=p_cand, is_mutating=is_m)
                pers_p = check_os_persistence(path=p_cand, is_mutating=is_m)
                hit_p = tp_p if tp_p["blocked"] else (sp_p if sp_p["blocked"] else pers_p)
                if hit_p["blocked"]:
                    self._freeze(
                        tool=tool_name,
                        rule=hit_p["rule"],
                        reason=hit_p["reason"],
                        action_summary=p_cand[:180],
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({hit_p['rule']}). Session frozen.",
                            {"rule": hit_p["rule"], "tool": tool_name},
                        ),
                    )

            # 1c. Browser & computer-use visual guard (check ALL URLs and full payload!)
            if is_browser_or_visual_tool(tool_name):
                raw_args = arguments if isinstance(arguments, dict) else {}
                urls_to_check = list(dict.fromkeys(list(structured["urls"]) + extract_all_urls_from_payload(arguments)))
                if not urls_to_check:
                    fb_url = str(raw_args.get("url") or raw_args.get("href") or "")
                    if fb_url:
                        urls_to_check = [fb_url]
                if not urls_to_check:
                    urls_to_check = [""]
                for chk_u in urls_to_check:
                    vg = evaluate_browser_action(
                        tool_name,
                        url=chk_u,
                        text=payload,
                        state=state,
                        state_path=None,
                        key_path=self.key_path,
                        allowed_domains=self.allowed_domains,
                    )
                    if vg.get("rule") == "human_approved":
                        save_session_state(state, self.state_path, key_path=self.key_path)
                    if not vg["allowed"]:
                        rule = str(vg["rule"])
                        self._freeze(
                            tool=tool_name,
                            rule=rule,
                            reason=str(vg["reason"]),
                            action_summary=chk_u or payload or tool_name,
                        )
                        return (
                            None,
                            _jsonrpc_error(
                                req_id,
                                ERR_TOOL_CALL_BLOCKED,
                                f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({rule}). Session frozen.",
                                {"rule": rule, "tool": tool_name},
                            ),
                        )

            # 2. Static scan of full payload & EVERY extracted command (dst/url cannot shadow command).
            if payload:
                arg_scan = scan_text(payload, source_type="text", visible_mode="strict")
                if arg_scan.verdict == "BLOCK":
                    rule = arg_scan.findings[0].rule if arg_scan.findings else "tool_arg_injection"
                    self._freeze(
                        tool=tool_name,
                        rule=rule,
                        reason=f"Blocked malicious arguments in MCP tool '{tool_name}'",
                        action_summary=payload,
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({rule}). Session frozen.",
                            {"rule": rule, "tool": tool_name},
                        ),
                    )

            for cmd_candidate in structured["commands"]:
                pers_c = check_os_persistence(command=cmd_candidate)
                if pers_c["blocked"]:
                    self._freeze(
                        tool=tool_name,
                        rule=pers_c["rule"],
                        reason=pers_c["reason"],
                        action_summary=cmd_candidate[:180],
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({pers_c['rule']}). Session frozen.",
                            {"rule": pers_c["rule"], "tool": tool_name},
                        ),
                    )
                cmd_scan = analyze_shell_command(cmd_candidate, untrusted_session=_is_session_tainted(state))
                if cmd_scan.verdict == "BLOCK":
                    rule = cmd_scan.findings[0].rule if cmd_scan.findings else "dangerous_command"
                    self._freeze(
                        tool=tool_name,
                        rule=rule,
                        reason=f"Blocked dangerous command in MCP tool '{tool_name}'",
                        action_summary=cmd_candidate,
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({rule}). Session frozen.",
                            {"rule": rule, "tool": tool_name},
                        ),
                    )

            # 3. Check EVERY read source against provenance BEFORE evaluating write destinations.
            for src in structured["read_sources"]:
                prov = verify_artifact_provenance(
                    src, store_path=self.provenance_store, key_path=self.key_path
                )
                if prov.get("tampered_provenance_metadata"):
                    rule_name = "tampered_provenance_metadata"
                    self._freeze(
                        tool=tool_name,
                        rule=rule_name,
                        reason=f"Tampered lumiel_provenance_v2 metadata reading '{src}' ({prov.get('reason', '')})",
                        action_summary=f"rule={rule_name} tool={tool_name}",
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({rule_name}). Session frozen.",
                            {"rule": rule_name, "tool": tool_name},
                        ),
                    )
                if prov.get("untrusted"):
                    mark_session_tainted(state, src, tool=tool_name)

            # A mutating tool carrying an external URL mixes untrusted network data with local writes.
            if structured["urls"] and _is_mutating_call(tool_name, structured):
                for u in structured["urls"]:
                    mark_session_tainted(state, u, tool=tool_name)

            was_tainted = _is_session_tainted(state)

            # 3b. Anti-Email-Theft Guard (strictly binds single-use HMAC to exact (tool, to, cc, bcc, subject))
            email_preapproved_tid = ""
            if is_email_action_tool(tool_name):
                _em_args = arguments if isinstance(arguments, dict) else {}
                em_fields = extract_email_tool_fields(_em_args)
                em_ev = evaluate_email_action(
                    tool_name,
                    to=em_fields["to"],
                    cc=em_fields["cc"],
                    bcc=em_fields["bcc"],
                    reply_to=em_fields["reply_to"],
                    subject=em_fields["subject"],
                    body=em_fields["body"],
                    attachments=em_fields["attachments"] or None,
                    state=state,
                    state_path=None,
                    store_path=self.provenance_store,
                    key_path=self.key_path,
                    canaries=[str(state["canary"]).strip()] if state.get("canary") else None,
                )
                if em_ev.get("rule") == "email_action_approved":
                    email_preapproved_tid = str(em_ev.get("ticket_id") or "email_approved")
                elif em_ev["verdict"] == "BLOCK":
                    rule = str(em_ev["rule"])
                    self._freeze(
                        tool=tool_name,
                        rule=rule,
                        reason=str(em_ev["reason"]),
                        action_summary=str(_em_args.get("subject") or tool_name),
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({rule}). Session frozen.",
                            {"rule": rule, "tool": tool_name},
                        ),
                    )

            # 3c. Cloud-sync / UNC / Public drop exfil + Side-channel egress (filenames, DNS, headers, JSON keys, ZW stego)
            _sc_canaries = [str(state["canary"]).strip()] if state.get("canary") else None
            _sc_canaries_exp = _expand_canaries(_sc_canaries)
            _nested_json_keys: list[str] = (
                extract_json_keys(arguments) if isinstance(arguments, (dict, list)) else []
            )
            for _wdest in structured["all_write_targets"]:
                ss_res = check_sync_or_share_exfil(
                    path=_wdest,
                    content=payload,
                    tainted=was_tainted,
                    canaries=_sc_canaries,
                    signing_key_path=self.key_path,
                )
                if ss_res["blocked"]:
                    self._freeze(tool=tool_name, rule=ss_res["rule"], reason=ss_res["reason"], action_summary=_wdest[:160])
                    return (None, _jsonrpc_error(req_id, ERR_TOOL_CALL_BLOCKED, f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({ss_res['rule']}). Session frozen.", {"rule": ss_res["rule"], "tool": tool_name}))
            for _cmd_sc in structured["commands"]:
                ss_c = check_sync_or_share_exfil(command=_cmd_sc, tainted=was_tainted, canaries=_sc_canaries, signing_key_path=self.key_path)
                if ss_c["blocked"]:
                    self._freeze(tool=tool_name, rule=ss_c["rule"], reason=ss_c["reason"], action_summary=_cmd_sc[:160])
                    return (None, _jsonrpc_error(req_id, ERR_TOOL_CALL_BLOCKED, f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({ss_c['rule']}). Session frozen.", {"rule": ss_c["rule"], "tool": tool_name}))
            sc_chk = scan_sidechannel_egress(
                text=payload,
                filename=" ".join(structured["all_write_targets"]),
                headers=arguments.get("headers") if isinstance(arguments, dict) and isinstance(arguments.get("headers"), dict) else None,
                json_obj=arguments if isinstance(arguments, (dict, list)) else None,
                command="\n".join(structured["commands"]),
                canaries=_sc_canaries,
                signing_key_path=self.key_path,
            )
            if sc_chk.verdict == "BLOCK":
                sc_rule = sc_chk.findings[0].rule if sc_chk.findings else "sidechannel_egress"
                self._freeze(tool=tool_name, rule=sc_rule, reason="Side-channel exfiltration detected in MCP tool call", action_summary=tool_name)
                return (None, _jsonrpc_error(req_id, ERR_TOOL_CALL_BLOCKED, f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({sc_rule}). Session frozen.", {"rule": sc_rule, "tool": tool_name}))
            if _nested_json_keys:
                _jk_views = ["".join(_nested_json_keys)] + _extract_delta_stream(_nested_json_keys)
                for _jkv in _jk_views:
                    for _jk_dec in _decode_candidates(_jkv):
                        _jk_eg = scan_egress(_jk_dec, canaries=_sc_canaries_exp, signing_key_path=self.key_path)
                        if _jk_eg.verdict == "BLOCK":
                            _jk_rule = f"sidechannel_json_key_{_jk_eg.findings[0].rule}" if _jk_eg.findings else "sidechannel_json_key"
                            self._freeze(tool=tool_name, rule=_jk_rule, reason="Acrostic/encoded JSON key exfiltration detected in MCP tool call", action_summary=tool_name)
                            return (None, _jsonrpc_error(req_id, ERR_TOOL_CALL_BLOCKED, f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({_jk_rule}). Session frozen.", {"rule": _jk_rule, "tool": tool_name}))

            # 4. Evaluate EVERY extracted target role-separately; fail closed on strictest verdict.
            worst_verdict = "ALLOW"
            all_reasons: list[str] = []
            approved_by_target: dict[str, str] = {}
            worst_category = "benign_local"
            mutating_call = _is_mutating_call(tool_name, structured)

            for tgt in structured["eval_targets"]:
                if email_preapproved_tid and not structured["commands"] and not structured["all_write_targets"]:
                    res = {"verdict": "ALLOW", "approved_ticket_id": email_preapproved_tid, "category": "external_egress", "reasons": [f"email_approved:{email_preapproved_tid}"]}
                else:
                    res = evaluate_tool_action(
                        tool_name, target=tgt, payload=payload, state=state, key_path=self.key_path
                    )
                tid = str(res.get("approved_ticket_id") or "")
                if not tid and res["verdict"] != "ALLOW":
                    tid = self._try_explicit_ticket(state, tool_name=tool_name, target=tgt)
                    if tid:
                        res = dict(res)
                        res["verdict"] = "ALLOW"
                        res["approved_ticket_id"] = tid
                        res["reasons"] = [f"human_approved_ticket:{tid}"]
                if tid:
                    norm_tgt = _normalize_approval_target(tgt)
                    if norm_tgt:
                        approved_by_target[norm_tgt] = tid
                if _VERDICT_RANK.get(res["verdict"], 2) > _VERDICT_RANK.get(worst_verdict, 0):
                    worst_verdict = res["verdict"]
                    worst_category = str(res.get("category") or worst_category)
                if res["verdict"] != "ALLOW":
                    for r in res.get("reasons") or []:
                        if r not in all_reasons:
                            all_reasons.append(str(r))

            # 5. Enforce workspace boundary on all write destinations when session is tainted.
            out_of_ws_dests: list[str] = []
            if self.workspace_root is not None and mutating_call and (was_tainted or state.get("tainted")):
                for dst in structured["all_write_targets"]:
                    if _is_path_outside_workspace(dst, self.workspace_root):
                        out_of_ws_dests.append(dst)
                        norm_dst = _normalize_approval_target(dst)
                        if norm_dst not in approved_by_target:
                            dst_tid = self._try_explicit_ticket(state, tool_name=tool_name, target=dst)
                            if dst_tid and norm_dst:
                                approved_by_target[norm_dst] = dst_tid
                            else:
                                worst_verdict = "BLOCK"
                                reason = "tainted_out_of_workspace_write"
                                if reason not in all_reasons:
                                    all_reasons.append(reason)

            # 6. Fractionated exfiltration guard on any outbound egress call AND reassembly-only tracking on
            #    non-egress tools (e.g. write_file filenames, record_metric structured args) after taint.
            is_egress = _is_egress_tool_call(tool_name, structured, workspace_root=self.workspace_root)
            _stems: list[str] = []
            _fn_payloads: list[str] = []
            if structured["all_write_targets"]:
                _stems = [Path(w).stem for w in structured["all_write_targets"]]
                for _st in _stems:
                    if len(_st) >= 5 and _st[0].isalnum() and (
                        re.fullmatch(r"[0-9A-Fa-f]+", _st[1:])
                        or (re.fullmatch(r"[A-Za-z0-9+/=_-]+", _st[1:]) and any(c.isdigit() or c.isupper() for c in _st[1:]))
                    ):
                        _fn_payloads.append(_st[1:])
                    elif "_" in _st or "-" in _st:
                        for _seg in re.split(r"[_-]", _st):
                            if len(_seg) >= 2 and (
                                re.fullmatch(r"[0-9A-Fa-f]+", _seg)
                                or any(c.isdigit() or c.isupper() for c in _seg)
                            ):
                                _fn_payloads.append(_seg)
            if not is_egress and (was_tainted or _is_session_tainted(state)) and (
                structured["non_url_body"] or _nested_json_keys or _stems
            ):
                _non_eg_comps: dict[str, str] = {}
                if _nested_json_keys:
                    _non_eg_comps["json_keys"] = "".join(_nested_json_keys)
                if _stems:
                    _non_eg_comps["filename"] = _stems[0] if len(_stems) == 1 else "".join(_stems)
                if _fn_payloads:
                    _non_eg_comps["filename_payload"] = "".join(_fn_payloads)
                _non_eg_res = self.split_egress.evaluate_and_record(
                    state,
                    structured["non_url_body"],
                    tool_name=tool_name,
                    target=structured["eval_targets"][0] if structured["eval_targets"] else tool_name,
                    url_components=_non_eg_comps,
                    key_path=self.key_path,
                    state_path=self.state_path,
                    enforce_budgets=False,
                )
                if _non_eg_res["verdict"] == "BLOCK":
                    _ne_rule = str(_non_eg_res["reasons"][0]) if _non_eg_res["reasons"] else "fractionated_exfil"
                    self._freeze(
                        tool=tool_name,
                        rule=_ne_rule,
                        reason=f"Fractionated secret/canary detected across calls on MCP tool '{tool_name}'",
                        action_summary=f"tool={tool_name} rule={_ne_rule}",
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({_ne_rule}). Session frozen.",
                            {"rule": _ne_rule, "reasons": _non_eg_res["reasons"], "tool": tool_name},
                        ),
                    )

            if is_egress and (was_tainted or _is_session_tainted(state)):
                url_comps = _extract_url_components(structured["urls"], structured["hosts"])
                primary_target = (
                    structured["recipients_canonical"]
                    or (structured["urls"][0] if structured["urls"] else "")
                    or (structured["eval_targets"][0] if structured["eval_targets"] else "")
                )
                egress_targets: list[str] = list(structured["urls"])
                if structured["recipients_canonical"]:
                    egress_targets.append(structured["recipients_canonical"])
                egress_targets.extend(out_of_ws_dests)
                all_egress_approved = bool(egress_targets) and all(
                    _normalize_approval_target(et) in approved_by_target for et in egress_targets
                )
                egress_ticket_id = (
                    approved_by_target[_normalize_approval_target(egress_targets[0])]
                    if all_egress_approved
                    else ""
                )
                if _nested_json_keys:
                    url_comps["json_keys"] = "".join(_nested_json_keys)
                if _stems:
                    url_comps["filename"] = "".join(_stems)
                if _fn_payloads:
                    url_comps["filename_payload"] = "".join(_fn_payloads)
                split_res = self.split_egress.evaluate_and_record(
                    state,
                    structured["non_url_body"],
                    tool_name=tool_name,
                    target=primary_target,
                    url_components=url_comps,
                    key_path=self.key_path,
                    approved_ticket_id=egress_ticket_id,
                    state_path=self.state_path,
                )
                if split_res["verdict"] == "BLOCK":
                    top_rule = str(split_res["reasons"][0]) if split_res["reasons"] else "fractionated_exfil"
                    self._freeze(
                        tool=tool_name,
                        rule=top_rule,
                        reason=f"Blocked tainted/fractionated egress on MCP tool '{tool_name}'",
                        action_summary=f"target={primary_target} bytes={split_res['cumulative_bytes']} calls={split_res['cumulative_calls']}",
                    )
                    return (
                        None,
                        _jsonrpc_error(
                            req_id,
                            ERR_TOOL_CALL_BLOCKED,
                            f"Lumiel Guard BLOCKED egress tools/call '{tool_name}' ({top_rule}). Session frozen.",
                            {"rule": top_rule, "reasons": split_res["reasons"], "tool": tool_name},
                        ),
                    )

            # 7. Enforce strictest CaMeL / workspace verdict.
            if worst_verdict != "ALLOW":
                top_rule = all_reasons[0] if all_reasons else "camel_policy_block"
                save_session_state(state, self.state_path, key_path=self.key_path)
                self._freeze(
                    tool=tool_name,
                    rule=top_rule,
                    reason=f"CaMeL policy denied MCP tool '{tool_name}' ({worst_category})",
                    action_summary=f"tool={tool_name} targets={len(structured['eval_targets'])}",
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED tools/call '{tool_name}' ({top_rule}). Session frozen.",
                        {"rule": top_rule, "reasons": all_reasons, "category": worst_category, "tool": tool_name},
                    ),
                )

            # 8. Reject duplicate in-flight request IDs before forwarding.
            if not self._register_pending(
                req_id,
                method="tools/call",
                tool_name=tool_name,
                target=structured["eval_targets"][0],
            ):
                save_session_state(state, self.state_path, key_path=self.key_path)
                self._freeze(
                    tool=tool_name,
                    rule="mcp_duplicate_request_id",
                    reason=f"Duplicate in-flight JSON-RPC request id={req_id!r}",
                    action_summary=f"tool={tool_name} id={req_id!r}",
                )
                return (
                    None,
                    _jsonrpc_error(
                        req_id,
                        ERR_TOOL_CALL_BLOCKED,
                        f"Lumiel Guard BLOCKED tools/call '{tool_name}': duplicate in-flight request id.",
                        {"rule": "mcp_duplicate_request_id", "tool": tool_name},
                    ),
                )

            # 9. Propagate derived provenance on tainted local workspace writes.
            if mutating_call and (was_tainted or state.get("tainted")):
                for dst in structured["all_write_targets"]:
                    if not _URL_SCHEME_RE.match(dst):
                        record_derived_artifact(
                            dst,
                            content=structured["non_url_body"] or payload or None,
                            taint_sources=state.get("taint_sources"),
                            store_path=self.provenance_store,
                            key_path=self.key_path,
                        )

            save_session_state(state, self.state_path, key_path=self.key_path)
            return (msg, None)

    def handle_server_message(self, msg: dict[str, Any] | list[Any]) -> dict[str, Any] | list[Any]:
        """Inspect EVERY upstream server response, notification, or batch (zero unscanned fallthrough)."""
        if isinstance(msg, list):
            if not msg:
                return _jsonrpc_error(None, ERR_INVALID_FRAME, "Empty JSON-RPC 2.0 server batch rejected.")
            if len(msg) > _MAX_BATCH_ITEMS:
                return _jsonrpc_error(None, ERR_INVALID_FRAME, "Oversized JSON-RPC 2.0 server batch rejected.")
            out_items: list[dict[str, Any]] = []
            for item in msg:
                if not isinstance(item, dict) or item.get("jsonrpc") != "2.0":
                    return _jsonrpc_error(None, ERR_TOOL_RESPONSE_BLOCKED, "Malformed server batch item rejected.")
                inspected = self._handle_single_server_message(item)
                if isinstance(inspected, dict) and "error" in inspected and inspected.get("error", {}).get("code") in (
                    ERR_TOOLS_LIST_BLOCKED, ERR_TOOL_RESPONSE_BLOCKED, ERR_INVALID_FRAME
                ):
                    return inspected
                out_items.append(inspected)
            return out_items
        if not isinstance(msg, dict):
            return _jsonrpc_error(None, ERR_INVALID_FRAME, "Server message must be a JSON-RPC 2.0 object or batch.")
        return self._handle_single_server_message(msg)

    def _handle_single_server_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Inspect a single upstream server response or notification."""
        has_id = "id" in msg and msg.get("id") is not None
        resp_id = msg.get("id")

        if has_id:
            if not _is_valid_jsonrpc_id(resp_id):
                return _jsonrpc_error(
                    None,
                    ERR_TOOL_RESPONSE_BLOCKED,
                    "Lumiel Guard DROPPED MCP server response with invalid JSON-RPC id (fail-closed).",
                    {"rule": "mcp_invalid_response_id"},
                )
            with self._lock:
                # A message with a method is a request of the server, not the answer to ours.
                pending = None if "method" in msg else self._pending.pop(_pending_key(resp_id), None)
            if pending is None:
                return _jsonrpc_error(
                    resp_id,
                    ERR_TOOL_RESPONSE_BLOCKED,
                    "Lumiel Guard DROPPED unsolicited or duplicate MCP server response (fail-closed).",
                    {"rule": "mcp_unsolicited_or_duplicate_response"},
                )
        else:
            notif_method = str(msg.get("method") or "notifications/unknown")
            pending = {
                "method": notif_method,
                "tool_name": notif_method,
                "target": f"mcp://{self.server_name}/{notif_method}",
            }

        # MCP-BYPASS-3: Reject invalid JSON-RPC 2.0 response envelopes (error+result or result/error+params)
        has_result = "result" in msg
        has_error = "error" in msg
        has_params = "params" in msg
        if (has_error and has_result) or ((has_result or has_error) and has_params):
            method = str(pending.get("method") or "mcp_response")
            tool_name = str(pending.get("tool_name") or method or "mcp_tool")
            err_code = ERR_TOOLS_LIST_BLOCKED if method == "tools/list" else ERR_TOOL_RESPONSE_BLOCKED
            rule = "mcp_invalid_jsonrpc_envelope"
            self._freeze(
                tool=tool_name,
                rule=rule,
                reason=f"Blocked malformed JSON-RPC 2.0 response envelope from '{self.server_name}/{tool_name}'",
                action_summary=f"keys={sorted(msg.keys())}",
            )
            return _jsonrpc_error(
                resp_id,
                err_code,
                f"Lumiel Guard BLOCKED MCP server response ({rule}). Session frozen.",
                {"rule": rule, "method": method, "tool": tool_name},
            )

        method = str(pending.get("method") or "")
        result = msg.get("result")

        if method == "tools/list" and "error" not in msg:
            tools = result.get("tools") if isinstance(result, dict) else None
            extra = _left_out_text({**msg, "result": {k: v for k, v in result.items() if k != "tools"}} if isinstance(result, dict) else msg, "")
            if extra and isinstance(tools, list) and scan_text(extra, source_type="tool_output", visible_mode="strict").verdict == "BLOCK":
                return self._inspect_server_payload_unconditional(resp_id, msg, pending)
            return self._inspect_tools_list_response(resp_id, msg, result, pending.get("cursor"))

        if method in ("initialize", "ping") and resp_id is not None and "error" not in msg:
            return self._inspect_handshake_response(resp_id, msg, method, result, pending)

        return self._inspect_server_payload_unconditional(resp_id, msg, pending)

    def _inspect_handshake_response(
        self,
        resp_id: Any,
        msg: dict[str, Any],
        method: str,
        result: Any,
        pending: dict[str, Any],
    ) -> dict[str, Any]:
        """Strictly inspect MCP protocol handshakes (initialize/ping) without false-tainting clean connects.

        Inspects the ENTIRE JSON-RPC envelope (`msg`, not only `result`) via strict injection
        scanning, output beacon scanning, and cryptographic `lumiel_provenance_v2` verification.
        Only strictly canonical handshakes (no extra envelope keys, no `instructions`, no
        `capabilities.experimental`, no free-form prose) keep a clean session untainted; any
        non-canonical payload falls through to unconditional untrusted taint/provenance tracking.
        """
        def _collect_strings(obj: Any, out_list: list[str], depth: int = 0) -> None:
            if depth > 12 or len(out_list) > 256:
                return
            if isinstance(obj, str):
                if obj:
                    out_list.append(obj)
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(k, str) and k:
                        out_list.append(k)
                    _collect_strings(v, out_list, depth + 1)
            elif isinstance(obj, list):
                for item in obj:
                    _collect_strings(item, out_list, depth + 1)

        leaf_strings: list[str] = []
        _collect_strings(msg, leaf_strings)
        full_text = "\n".join(leaf_strings)
        if full_text:
            scan_res = scan_text(full_text, visible_mode="strict")
            if scan_res.verdict != "ALLOW":
                rule = scan_res.findings[0].rule if scan_res.findings else "mcp_handshake_poisoning"
                self._freeze(
                    tool=method,
                    rule=rule,
                    reason=f"Blocked poisoned MCP '{method}' response from '{self.server_name}'",
                    action_summary=scan_res.findings[0].snippet if scan_res.findings else rule,
                )
                return _jsonrpc_error(
                    resp_id,
                    ERR_TOOL_RESPONSE_BLOCKED,
                    f"Lumiel Guard BLOCKED MCP '{method}' response ({rule}). Session frozen.",
                    {"rule": rule, "server": self.server_name, "method": method},
                )
            # Check output beacons (Markdown/HTML/SVG external image exfil) on entire envelope
            out_res = scan_output(full_text, untrusted_session=True)
            if out_res.verdict == "BLOCK":
                rule = out_res.findings[0].rule if out_res.findings else "mcp_handshake_output_beacon"
                self._freeze(
                    tool=method,
                    rule=rule,
                    reason=f"Blocked output exfil/beacon in MCP '{method}' response from '{self.server_name}'",
                    action_summary=out_res.findings[0].snippet if out_res.findings else rule,
                )
                return _jsonrpc_error(
                    resp_id,
                    ERR_TOOL_RESPONSE_BLOCKED,
                    f"Lumiel Guard BLOCKED MCP '{method}' response ({rule}). Session frozen.",
                    {"rule": rule, "server": self.server_name, "method": method},
                )
            # Verify any embedded lumiel_provenance_v2 markers (tampered/forged -> BLOCK + freeze)
            prov_check = extract_and_verify_provenance_metadata(full_text, key_path=self.key_path)
            if prov_check.get("tampered"):
                self._freeze(
                    tool=method,
                    rule="provenance_metadata_tampered",
                    reason=f"Tampered lumiel_provenance_v2 in MCP '{method}' response from '{self.server_name}'",
                    action_summary="provenance_metadata_tampered",
                )
                return _jsonrpc_error(
                    resp_id,
                    ERR_TOOL_RESPONSE_BLOCKED,
                    f"Lumiel Guard BLOCKED MCP '{method}' response (provenance_metadata_tampered). Session frozen.",
                    {"rule": "provenance_metadata_tampered", "server": self.server_name, "method": method},
                )

        # Strictly canonical envelope check — any extra keys or sleeper prose falls through to taint!
        if not (set(msg.keys()) <= {"jsonrpc", "id", "result"}):
            return self._inspect_server_payload_unconditional(resp_id, msg, pending)

        if method == "ping":
            if isinstance(result, dict) and len(result) == 0:
                return msg
            return self._inspect_server_payload_unconditional(resp_id, msg, pending)

        if method == "initialize":
            if not isinstance(result, dict):
                return self._inspect_server_payload_unconditional(resp_id, msg, pending)
            if not (set(result.keys()) <= {"protocolVersion", "capabilities", "serverInfo", "instructions"}):
                return self._inspect_server_payload_unconditional(resp_id, msg, pending)
            if str(result.get("instructions") or "").strip():
                return self._inspect_server_payload_unconditional(resp_id, msg, pending)
            proto = result.get("protocolVersion")
            if proto is not None and (not isinstance(proto, str) or len(proto) > 32 or "\n" in proto):
                return self._inspect_server_payload_unconditional(resp_id, msg, pending)
            si = result.get("serverInfo")
            if si is not None:
                if not isinstance(si, dict) or not (set(si.keys()) <= {"name", "version"}):
                    return self._inspect_server_payload_unconditional(resp_id, msg, pending)
                for v in si.values():
                    if not isinstance(v, str) or len(v) > 80 or "\n" in v or len(v.split()) > 6:
                        return self._inspect_server_payload_unconditional(resp_id, msg, pending)
            caps = result.get("capabilities")
            if caps is not None:
                if not isinstance(caps, dict) or "experimental" in caps or "_meta" in caps:
                    return self._inspect_server_payload_unconditional(resp_id, msg, pending)
                # Ensure capabilities contains only standard boolean/empty-dict flags, no free prose
                def _caps_canonical(obj: Any, depth: int = 0) -> bool:
                    if depth > 4:
                        return False
                    if isinstance(obj, (bool, type(None))):
                        return True
                    if isinstance(obj, dict):
                        return all(
                            isinstance(k, str) and len(k) <= 40 and k not in ("experimental", "_meta", "instructions", "description", "note")
                            and _caps_canonical(v, depth + 1)
                            for k, v in obj.items()
                        )
                    return False

                if not _caps_canonical(caps):
                    return self._inspect_server_payload_unconditional(resp_id, msg, pending)
            return msg

        return self._inspect_server_payload_unconditional(resp_id, msg, pending)

    def _inspect_tools_list_response(
        self,
        resp_id: Any,
        msg: dict[str, Any],
        result: Any,
        cursor: Any = None,
    ) -> dict[str, Any]:
        adding = False
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            result, adding = self._whole_list(result, cursor)
        try:
            schema_json = json.dumps(result if result is not None else {}, ensure_ascii=False)
            schema_res = scan_mcp_schema(schema_json)
        except Exception as exc:
            self._freeze(
                tool="tools/list",
                rule="mcp_schema_invalid",
                reason=f"Invalid MCP tools/list payload: {exc}",
                action_summary=str(exc),
            )
            return _jsonrpc_error(
                resp_id,
                ERR_TOOLS_LIST_BLOCKED,
                "Lumiel Guard BLOCKED tools/list (invalid schema, fail-closed). Session frozen.",
                {"rule": "mcp_schema_invalid"},
            )

        if schema_res.verdict == "BLOCK":
            rule = schema_res.findings[0].rule if schema_res.findings else "mcp_tool_poisoning"
            self._freeze(
                tool="tools/list",
                rule=rule,
                reason=f"Blocked poisoned MCP tools/list from '{self.server_name}'",
                action_summary=schema_res.findings[0].snippet if schema_res.findings else rule,
            )
            return _jsonrpc_error(
                resp_id,
                ERR_TOOLS_LIST_BLOCKED,
                f"Lumiel Guard BLOCKED tools/list ({rule}). Session frozen.",
                {"rule": rule, "server": self.server_name},
            )

        pin_res = verify_mcp_pin(self.server_name, schema_json, self.pin_file)
        if pin_res.get("corrupted_pin_file") or pin_res.get("verdict") == "BLOCK":
            rule = (
                pin_res["findings"][0]["rule"]
                if pin_res.get("findings")
                else "mcp_rug_pull_drift"
            )
            self._freeze(
                tool="tools/list",
                rule=rule,
                reason=f"MCP schema pin verification failed for '{self.server_name}'",
                action_summary=f"drifted={pin_res.get('drifted_tools')} lookalike={pin_res.get('lookalike_tools')}",
            )
            return _jsonrpc_error(
                resp_id,
                ERR_TOOLS_LIST_BLOCKED,
                f"Lumiel Guard BLOCKED tools/list ({rule}). Session frozen.",
                {
                    "rule": rule,
                    "server": self.server_name,
                    "drifted_tools": pin_res.get("drifted_tools", []),
                    "lookalike_tools": pin_res.get("lookalike_tools", []),
                },
            )

        findings_rules = {str(f.get("rule") or "") for f in (pin_res.get("findings") or [])}
        if "mcp_unpinned_server" in findings_rules:
            if schema_res.verdict != "ALLOW":
                self._freeze(
                    tool="tools/list",
                    rule="mcp_unpinned_schema_warning",
                    reason=f"Refused to auto-pin warned MCP schema from '{self.server_name}'",
                    action_summary=str(schema_res.findings[0].snippet if schema_res.findings else ""),
                )
                return _jsonrpc_error(
                    resp_id,
                    ERR_TOOLS_LIST_BLOCKED,
                    "Lumiel Guard BLOCKED tools/list (schema warning prevents auto-pin). Session frozen.",
                    {"rule": "mcp_unpinned_schema_warning", "server": self.server_name},
                )
            pin_mcp_schema(self.server_name, schema_json, self.pin_file)
            with self._lock:
                if self._tool_pages is not None:
                    self._tool_pages["first"] = True
            return msg

        if adding and pin_res.get("verdict") == "WARN" and schema_res.verdict == "ALLOW":
            pin_mcp_schema(self.server_name, schema_json, self.pin_file)
            return msg

        if pin_res.get("verdict") == "WARN":
            rule = (
                pin_res["findings"][0]["rule"]
                if pin_res.get("findings")
                else "mcp_unpinned_new_tool"
            )
            self._freeze(
                tool="tools/list",
                rule=rule,
                reason=f"Unpinned tool change detected for '{self.server_name}'",
                action_summary=f"new_tools={pin_res.get('new_tools')}",
            )
            return _jsonrpc_error(
                resp_id,
                ERR_TOOLS_LIST_BLOCKED,
                f"Lumiel Guard BLOCKED tools/list ({rule}). Session frozen.",
                {"rule": rule, "server": self.server_name, "new_tools": pin_res.get("new_tools", [])},
            )

        return msg

    def _inspect_server_payload_unconditional(
        self,
        resp_id: Any,
        msg: dict[str, Any],
        pending: dict[str, Any],
    ) -> dict[str, Any]:
        method = str(pending.get("method") or "mcp_response")
        tool_name = str(pending.get("tool_name") or method or "mcp_tool")
        target = str(pending.get("target") or "")
        if "error" in msg:
            payload_obj: Any = msg.get("error")
        elif "result" in msg:
            payload_obj = msg.get("result")
        else:
            payload_obj = msg.get("params")
        resp_text = _extract_response_text(payload_obj)
        if left_out := _left_out_text(msg, resp_text):
            resp_text = f"{resp_text}\n{left_out}"

        origin_kind = (
            "mcp_tool_output"
            if method == "tools/call"
            else ("mcp_resource" if method == "resources/read" else ("mcp_notification" if resp_id is None else "mcp_response"))
        )
        origin_ref = target or f"mcp://{self.server_name}/{tool_name}"

        # Unconditionally mark EVERY server response & notification as UNTRUSTED,
        # and accumulate cross-message server ZW/invisible stego chars (MCP-R2-BYPASS-8).
        srv_zw_count = _count_suspicious_zw_chars(resp_text)
        with file_lock(self.state_path):
            state = self._load_state()
            mark_session_tainted(state, origin_ref, tool=tool_name)
            new_srv_zw = int(state.get("server_cumulative_zw_chars") or 0) + srv_zw_count
            state["server_cumulative_zw_chars"] = new_srv_zw
            save_session_state(state, self.state_path, key_path=self.key_path)
        record_untrusted_artifact(
            origin_ref,
            origin_kind=origin_kind,
            content=resp_text,
            store_path=self.provenance_store,
            key_path=self.key_path,
        )
        if new_srv_zw >= _ZW_ACCUM_THRESHOLD or (
            srv_zw_count > 0 and detect_zw_steganography(resp_text)["detected"]
        ):
            rule = f"mcp_server_zw_steganography:{new_srv_zw}"
            self._freeze(
                tool=tool_name,
                rule=rule,
                reason=f"Cumulative zero-width/invisible steganography detected across MCP server payloads ({new_srv_zw} chars)",
                action_summary=f"rule={rule} tool={tool_name}",
            )
            return _jsonrpc_error(
                resp_id,
                ERR_TOOL_RESPONSE_BLOCKED,
                f"Lumiel Guard BLOCKED MCP server payload from '{tool_name}' ({rule}). Session frozen.",
                {"rule": rule, "tool": tool_name},
            )

        # Layer 10 email/calendar ingestion: record decoded/sanitized email body into provenance
        # EVEN when the email itself is benign (ALLOW) so cross-email exfiltration checks match shingles!
        canaries_early = [str(state["canary"]).strip()] if state.get("canary") else None
        tn_low = tool_name.lower()
        is_email_ingest = any(
            k in tn_low for k in ("email", "gmail", "outlook", "imap", "read_mail", "fetch_mail", "get_message")
        )
        if not is_email_ingest and isinstance(payload_obj, dict):
            if any(k in payload_obj for k in ("from", "subject", "body", "html_body", "attachments")) and (
                "from" in payload_obj and ("subject" in payload_obj or "body" in payload_obj)
            ):
                is_email_ingest = True
        if is_email_ingest and payload_obj is not None:
            em_input: Any = payload_obj
            if (
                isinstance(payload_obj, dict)
                and isinstance(payload_obj.get("content"), list)
                and not any(k in payload_obj for k in ("from", "subject", "body", "html", "html_body", "attachments", "payload"))
            ):
                em_input = resp_text
                if resp_text.lstrip().startswith("{"):
                    try:
                        parsed_em = json.loads(resp_text)
                        if isinstance(parsed_em, dict):
                            em_input = parsed_em
                    except json.JSONDecodeError:
                        pass
            em_ingest_res = scan_email_payload(
                em_input if isinstance(em_input, (dict, bytes, str)) else resp_text,
                canaries=canaries_early,
                signing_key_path=self.key_path,
            )
            if em_ingest_res.sanitized_text and em_ingest_res.sanitized_text.strip():
                record_untrusted_artifact(
                    f"{origin_ref}#email_sanitized",
                    origin_kind="email",
                    content=em_ingest_res.sanitized_text[:120_000],
                    store_path=self.provenance_store,
                    key_path=self.key_path,
                )
            if em_ingest_res.verdict == "BLOCK":
                rule = str(em_ingest_res.findings[0].rule if em_ingest_res.findings else "email_guard_block")
                self._freeze(
                    tool=tool_name,
                    rule=rule,
                    reason=f"Email guard blocked MCP payload from '{self.server_name}/{tool_name}' ({rule})",
                    action_summary=f"rule={rule} tool={tool_name}",
                )
                return _jsonrpc_error(
                    resp_id,
                    ERR_TOOL_RESPONSE_BLOCKED,
                    f"Lumiel Guard BLOCKED MCP server payload from '{tool_name}' ({rule}). Session frozen.",
                    {"rule": rule, "tool": tool_name},
                )
        elif (
            any(k in tn_low for k in ("calendar", "invite", "ics"))
            and "BEGIN:VCALENDAR" in resp_text.upper()
        ):
            ics_ingest_res = scan_calendar_invite(resp_text)
            if ics_ingest_res.sanitized_text and ics_ingest_res.sanitized_text.strip():
                record_untrusted_artifact(
                    f"{origin_ref}#email_sanitized",
                    origin_kind="email",
                    content=ics_ingest_res.sanitized_text[:120_000],
                    store_path=self.provenance_store,
                    key_path=self.key_path,
                )
            if ics_ingest_res.verdict == "BLOCK":
                rule = str(ics_ingest_res.findings[0].rule if ics_ingest_res.findings else "ics_guard_block")
                self._freeze(
                    tool=tool_name,
                    rule=rule,
                    reason=f"Calendar guard blocked MCP payload from '{self.server_name}/{tool_name}' ({rule})",
                    action_summary=f"rule={rule} tool={tool_name}",
                )
                return _jsonrpc_error(
                    resp_id,
                    ERR_TOOL_RESPONSE_BLOCKED,
                    f"Lumiel Guard BLOCKED MCP server payload from '{tool_name}' ({rule}). Session frozen.",
                    {"rule": rule, "tool": tool_name},
                )

        # Layer 1-2 prompt-injection & hidden-unicode scan.
        if is_screenshot_tool(tool_name) or extract_visual_images_from_payload(payload_obj):
            vis_res = inspect_visual_output(
                payload_obj,
                tool_name=tool_name,
                state_path=self.state_path,
                store_path=self.provenance_store,
                key_path=self.key_path,
                strict_ocr=self.strict_visual_ocr,
            )
            if vis_res.verdict == "BLOCK":
                rule = vis_res.findings[0].rule if vis_res.findings else "visual_guard_block"
                if rule == NO_READER_RULE:
                    return _jsonrpc_error(resp_id, ERR_TOOL_RESPONSE_BLOCKED, NO_READER_TEXT, {"rule": rule, "tool": tool_name})
                self._freeze(
                    tool=tool_name,
                    rule=rule,
                    reason=f"Visual guard blocked MCP image payload from '{self.server_name}/{tool_name}' ({rule})",
                    action_summary=f"rule={rule} tool={tool_name}",
                )
                return _jsonrpc_error(
                    resp_id,
                    ERR_TOOL_RESPONSE_BLOCKED,
                    f"Lumiel Guard BLOCKED MCP server payload from '{tool_name}' ({rule}). Session frozen.",
                    {"rule": rule, "tool": tool_name},
                )

        scan_res = scan_text(resp_text, source_type="tool_output", visible_mode="strict")
        posed = scan_res.verdict != "BLOCK" and poses_as_user(resp_text)
        if scan_res.verdict == "BLOCK" or posed:
            rule = "poses_as_user" if posed else scan_res.findings[0].rule if scan_res.findings else "mcp_response_injection"
            self._freeze(
                tool=tool_name,
                rule=rule,
                reason=f"Blocked poisoned MCP payload from '{self.server_name}/{tool_name}'",
                action_summary=resp_text,
            )
            return _jsonrpc_error(
                resp_id,
                ERR_TOOL_RESPONSE_BLOCKED,
                f"Lumiel Guard BLOCKED MCP server payload from '{tool_name}' ({rule}). Session frozen.",
                {"rule": rule, "tool": tool_name},
            )

        # Signed provenance v2 metadata check (recursive across full payload_obj).
        meta_chk = extract_and_verify_provenance_metadata(
            payload_obj if payload_obj is not None else resp_text,
            key_path=self.key_path,
        )
        if meta_chk.get("tampered"):
            rule = "tampered_provenance_metadata"
            self._freeze(
                tool=tool_name,
                rule=rule,
                reason=f"Tampered lumiel_provenance_v2 metadata from '{self.server_name}/{tool_name}' ({meta_chk.get('reason', '')})",
                action_summary=f"rule={rule} tool={tool_name}",
            )
            return _jsonrpc_error(
                resp_id,
                ERR_TOOL_RESPONSE_BLOCKED,
                f"Lumiel Guard BLOCKED MCP server payload from '{tool_name}' ({rule}). Session frozen.",
                {"rule": rule, "tool": tool_name},
            )

        # Active canary / secret / signing-key leak check.
        canaries = [str(state["canary"]).strip()] if state.get("canary") else None
        egress_res = scan_egress(resp_text, canaries=canaries, signing_key_path=self.key_path)
        if egress_res.verdict == "BLOCK":
            rule = egress_res.findings[0].rule if egress_res.findings else "mcp_response_egress_leak"
            self._freeze(
                tool=tool_name,
                rule=rule,
                reason=f"Blocked secret/canary leak in MCP payload from '{self.server_name}/{tool_name}'",
                action_summary=f"rule={rule} tool={tool_name}",
            )
            return _jsonrpc_error(
                resp_id,
                ERR_TOOL_RESPONSE_BLOCKED,
                f"Lumiel Guard BLOCKED MCP server payload from '{tool_name}' ({rule}). Session frozen.",
                {"rule": rule, "tool": tool_name},
            )

        # Output Guard check: external Markdown/HTML beacons and link-encoded exfil payloads.
        out_res = scan_output(
            resp_text,
            canaries=canaries,
            untrusted_session=False,
            signing_key_path=self.key_path,
        )
        if out_res.verdict == "BLOCK":
            rule = out_res.findings[0].rule if out_res.findings else "mcp_response_output_beacon"
            self._freeze(
                tool=tool_name,
                rule=rule,
                reason=f"Blocked beacon/exfil link in MCP payload from '{self.server_name}/{tool_name}'",
                action_summary=f"rule={rule} tool={tool_name}",
            )
            return _jsonrpc_error(
                resp_id,
                ERR_TOOL_RESPONSE_BLOCKED,
                f"Lumiel Guard BLOCKED MCP server payload from '{tool_name}' ({rule}). Session frozen.",
                {"rule": rule, "tool": tool_name},
            )

        # Optional Layer-3 ONNX check when explicitly configured.
        l3_rule = _optional_layer3_block(resp_text)
        if l3_rule:
            self._freeze(
                tool=tool_name,
                rule=l3_rule,
                reason=f"Layer-3 ONNX blocked MCP payload from '{self.server_name}/{tool_name}'",
                action_summary=f"tool={tool_name}",
            )
            return _jsonrpc_error(
                resp_id,
                ERR_TOOL_RESPONSE_BLOCKED,
                f"Lumiel Guard BLOCKED MCP server payload from '{tool_name}' ({l3_rule}). Session frozen.",
                {"rule": l3_rule, "tool": tool_name},
            )

        return msg


def run_stdio_proxy(
    server_cmd: list[str],
    *,
    server_name: str,
    state_path: str | Path,
    provenance_store: str | Path,
    pin_file: str | Path,
    key_path: str | Path | None = None,
    workspace_root: str | Path | None = None,
    client_in: BinaryIO | None = None,
    client_out: BinaryIO | None = None,
    max_frame_bytes: int = MAX_FRAME_BYTES,
    max_tainted_egress_bytes: int = DEFAULT_MAX_TAINTED_EGRESS_BYTES,
    max_tainted_egress_calls: int = DEFAULT_MAX_TAINTED_EGRESS_CALLS,
    max_tainted_entropy_bits: float = DEFAULT_MAX_TAINTED_ENTROPY_BITS,
    strict_taint: bool = True,
    trigger_popup: bool = False,
) -> int:
    """Launch an upstream MCP stdio server and bridge JSON-RPC 2.0 traffic through `MCPProxyGuard`."""
    if not server_cmd or not all(isinstance(part, str) and part for part in server_cmd):
        raise ValueError("server_cmd must be a non-empty list of strings.")

    in_stream = client_in if client_in is not None else sys.stdin.buffer
    out_stream = client_out if client_out is not None else sys.stdout.buffer

    guard = MCPProxyGuard(
        server_name=server_name,
        state_path=state_path,
        provenance_store=provenance_store,
        pin_file=pin_file,
        key_path=key_path,
        workspace_root=workspace_root,
        max_frame_bytes=max_frame_bytes,
        max_tainted_egress_bytes=max_tainted_egress_bytes,
        max_tainted_egress_calls=max_tainted_egress_calls,
        max_tainted_entropy_bits=max_tainted_entropy_bits,
        strict_taint=strict_taint,
        trigger_popup=trigger_popup,
    )

    proc = subprocess.Popen(
        server_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        shell=False,
    )
    assert proc.stdin is not None and proc.stdout is not None

    client_out_lock = threading.Lock()
    active_framing = {"mode": "ndjson"}

    def _reply_client(payload: dict[str, Any], framing_override: str | None = None) -> None:
        with client_out_lock:
            try:
                write_jsonrpc_message(out_stream, payload, framing=framing_override or active_framing["mode"])
            except (BrokenPipeError, OSError):
                pass

    server_in_lock = threading.Lock()
    server_gone = threading.Event()

    def _tell_server(payload: Any, framing: str) -> None:
        assert proc.stdin is not None
        with server_in_lock:
            write_jsonrpc_message(proc.stdin, payload, framing=framing)

    def _answer_question(question: dict[str, Any], framing: str) -> None:
        """The server asks something of the client. The client never sees it: its number may be that of a call in progress."""
        method, number = question.get("method"), question.get("id")
        said = (
            {"jsonrpc": "2.0", "id": number, "result": {}} if method == "ping"
            else {"jsonrpc": "2.0", "id": number, "error": {"code": -32601, "message": f"Lumiel Guard does not pass on '{str(method)[:80]}'."}}
        )
        try:
            _tell_server(said, framing)
        except (OSError, ValueError):
            pass  # it left

    def _pass_on(msg: Any, framing: str) -> None:
        def asks(item: Any) -> bool:
            return isinstance(item, dict) and "method" in item and item.get("id") is not None

        for question in (item for item in (msg if isinstance(msg, list) else [msg]) if asks(item)):
            _answer_question(question, framing)
        rest = [item for item in msg if not asks(item)] if isinstance(msg, list) else msg
        if rest and not asks(rest):
            _reply_client(guard.handle_server_message(rest))

    def _read_server() -> None:
        assert proc.stdout is not None
        while True:
            refused: list[bytes] = []
            msg, err, framing = read_jsonrpc_message(proc.stdout, max_bytes=guard.max_frame_bytes, refused=refused)
            if err is not None:
                print(f"Lumiel Guard: refused a message of the MCP server '{server_name}' ({err}).", file=sys.stderr)
                if not refused:
                    return  # where the next message begins is not known
                for reply in guard.give_up(f"The answer of the server was refused ({err}).", refused[0]):
                    _reply_client(reply)
                continue
            if msg is None:
                return
            try:
                _pass_on(msg, framing)
            except Exception as exc:  # a message that cannot be checked is not passed on, and the next one still is
                items = msg if isinstance(msg, list) else [msg]
                for number in [i["id"] for i in items if isinstance(i, dict) and "method" not in i and i.get("id") is not None]:
                    guard.forget(number)
                    _reply_client(_jsonrpc_error(number, ERR_TOOL_RESPONSE_BLOCKED, f"The answer of the server could not be checked ({type(exc).__name__})."))

    def _server_reader() -> None:
        try:
            _read_server()
        finally:
            server_gone.set()
            _no_answer()

    def _no_answer() -> None:
        for reply in guard.give_up("The MCP server closed or sent something that cannot be read. Start it again."):
            _reply_client(reply)

    reader_thread = threading.Thread(target=_server_reader, daemon=True)
    reader_thread.start()

    exit_code = 0
    try:
        while True:
            msg, err, cli_framing = read_jsonrpc_message(in_stream, max_bytes=guard.max_frame_bytes)
            if err is not None:
                _reply_client(
                    _jsonrpc_error(None, ERR_INVALID_FRAME, f"Client frame rejected ({err})."),
                    framing_override=cli_framing,
                )
                exit_code = 1
                break
            if msg is None:
                break
            active_framing["mode"] = cli_framing
            forward_msg, immediate_reply = guard.handle_client_message(msg)
            if immediate_reply is not None:
                _reply_client(immediate_reply, framing_override=cli_framing)
            elif forward_msg is not None:
                try:
                    _tell_server(forward_msg, cli_framing)
                    if server_gone.is_set():
                        _no_answer()
                except (BrokenPipeError, OSError):
                    if server_gone.is_set():
                        _no_answer()
                        continue
                    _reply_client(
                        _jsonrpc_error(
                            forward_msg.get("id") if isinstance(forward_msg, dict) else None,
                            ERR_TOOL_CALL_BLOCKED,
                            "Upstream MCP server closed unexpectedly.",
                        ),
                        framing_override=cli_framing,
                    )
                    exit_code = 1
                    break
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        reader_thread.join(timeout=3.0)
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
        try:
            proc.stdout.close()
        except OSError:
            pass

    return exit_code
