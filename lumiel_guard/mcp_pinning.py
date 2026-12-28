"""MCP tool schema pinning and rug-pull drift detection (Python 3.10+ stdlib only)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import threading
import time
from typing import Any
import unicodedata

_PIN_IO_LOCK = threading.Lock()
_REPLACE_MAX_RETRIES = 10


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


def _atomic_replace_with_retry(src: str, dst: Path) -> None:
    for attempt in range(_REPLACE_MAX_RETRIES):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt + 1 >= _REPLACE_MAX_RETRIES:
                raise
            time.sleep(0.005 * (attempt + 1))
        except OSError as exc:
            if getattr(exc, "winerror", None) in (5, 32) and attempt + 1 < _REPLACE_MAX_RETRIES:
                time.sleep(0.005 * (attempt + 1))
                continue
            raise

from . import quick_re as re
from .late import late
from .detector import _CONFUSABLES, strip_hidden_unicode

tempfile = late("tempfile")


def _normalize_tool_name(name: str) -> str:
    """Fold NFKC compatibility forms, homoglyphs, hidden Unicode, case, and separators for lookalike checks."""
    cleaned = unicodedata.normalize("NFKC", strip_hidden_unicode(name or "")).translate(_CONFUSABLES).lower()
    return re.sub(r"[^a-z0-9]", "", cleaned)


def _find_duplicate_tool_names(tools: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """Return `(exact_duplicates, normalized_duplicates)` within a single `tools/list`."""
    seen_exact: set[str] = set()
    seen_norm: dict[str, str] = {}
    exact_dups: list[str] = []
    norm_dups: list[str] = []
    for item in tools:
        name = str(item.get("name", ""))
        norm = _normalize_tool_name(name)
        if name in seen_exact:
            if name not in exact_dups:
                exact_dups.append(name)
            continue
        if norm and norm in seen_norm:
            if name not in norm_dups:
                norm_dups.append(name)
            continue
        seen_exact.add(name)
        if norm:
            seen_norm[norm] = name
    return (exact_dups, norm_dups)


def _edit_distance_le1(a: str, b: str) -> bool:
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1 or min(la, lb) < 4:
        return False
    if la == lb:
        return sum(1 for x, y in zip(a, b) if x != y) == 1
    if la > lb:
        a, b = b, a
    i = j = diffs = 0
    while i < len(a) and j < len(b):
        if a[i] == b[j]:
            i += 1
            j += 1
        else:
            diffs += 1
            if diffs > 1:
                return False
            j += 1
    return True


def _extract_tools(schema_json: str) -> list[dict[str, Any]]:
    try:
        data = _json_loads_no_dups(schema_json)
    except (_DuplicateJsonKeyError, _InvalidJsonConstantError):
        raise
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid MCP schema JSON: {exc}") from exc
    if isinstance(data, list):
        raw_tools = data
    elif isinstance(data, dict):
        raw_tools = data.get("tools")
        if raw_tools is None:
            raw_tools = []
    else:
        raise ValueError("MCP schema JSON must be an object with 'tools' or a list of tool definitions.")
    if not isinstance(raw_tools, list):
        raise ValueError("MCP schema 'tools' field must be a list of tool definitions.")
    tools: list[dict[str, Any]] = []
    for item in raw_tools:
        if isinstance(item, dict) and item.get("name"):
            tools.append(item)
    return tools


def _canonical_tool_hash(tool: dict[str, Any]) -> str:
    canonical_obj = {
        "name": str(tool.get("name", "")),
        "description": str(tool.get("description", "")),
        "inputSchema": tool.get("inputSchema") if tool.get("inputSchema") is not None else {},
    }
    encoded = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _load_pins(pin_file: str | Path) -> tuple[dict[str, Any], bool]:
    p = Path(pin_file)
    if not p.exists():
        return ({"version": 1, "servers": {}}, False)
    try:
        raw = _json_loads_no_dups(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError, ValueError):
        return ({"version": 1, "servers": {}}, True)
    if not isinstance(raw, dict):
        return ({"version": 1, "servers": {}}, True)
    servers = raw.get("servers")
    if not isinstance(servers, dict):
        return ({"version": 1, "servers": {}}, True)
    return (raw, False)


def pin_mcp_schema(server_name: str, schema_json: str, pin_file: str | Path) -> dict[str, Any]:
    """Compute and store canonical sorted-key JSON SHA-256 hashes per tool for an MCP server."""
    tools = _extract_tools(schema_json)
    exact_dups, norm_dups = _find_duplicate_tool_names(tools)
    all_dups = exact_dups + [d for d in norm_dups if d not in exact_dups]
    if all_dups:
        raise ValueError(
            f"MCP schema for '{server_name}' contains duplicate or colliding tool name(s) "
            f"(mcp_duplicate_tool_name): {', '.join(all_dups[:5])}"
        )
    tool_hashes = {str(t["name"]): _canonical_tool_hash(t) for t in tools}

    pins, corrupt = _load_pins(pin_file)
    if corrupt:
        raise ValueError(f"MCP pin file '{pin_file}' is corrupted or malformed; refusing to overwrite silently.")
    pins["servers"][server_name] = tool_hashes

    p = Path(pin_file)
    with _PIN_IO_LOCK:
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=str(p.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(pins, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
            _atomic_replace_with_retry(tmp_name, p)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    return {
        "server_name": server_name,
        "pin_file": str(p),
        "pinned_tools": len(tool_hashes),
        "tool_hashes": tool_hashes,
    }


def verify_mcp_pin(server_name: str, schema_json: str, pin_file: str | Path) -> dict[str, Any]:
    """Verify live MCP tool definitions against pinned SHA-256 hashes.

    Returns BLOCK (`mcp_rug_pull_drift`) if a pinned tool's description/inputSchema mutated,
    or WARN (`mcp_unpinned_new_tool`) if an unapproved tool appears.
    """
    pins, corrupt = _load_pins(pin_file)
    if corrupt:
        return {
            "verdict": "BLOCK",
            "corrupted_pin_file": True,
            "do_not_navigate": True,
            "fail_closed": True,
            "user_alert": (
                f"Lumiel Guard BLOCKED MCP server '{server_name}' (mcp_pin_file_corrupted, fail-closed). "
                "Existing pin file is corrupted or tampered; re-verify and re-pin before trusting tools."
            ),
            "source_type": "mcp_pin",
            "server_name": server_name,
            "finding_count": 1,
            "findings": [
                {
                    "rule": "mcp_pin_file_corrupted",
                    "severity": "high",
                    "source": "mcp_pin",
                    "snippet": f"pin file for server '{server_name}' is corrupted/unparseable",
                    "line": 1,
                }
            ],
            "drifted_tools": [],
            "lookalike_tools": [],
            "new_tools": [],
            "removed_tools": [],
        }

    try:
        tools = _extract_tools(schema_json)
    except (_DuplicateJsonKeyError, _InvalidJsonConstantError) as exc:
        err_rule = "mcp_duplicate_json_key" if isinstance(exc, _DuplicateJsonKeyError) else "mcp_invalid_json_constant"
        return {
            "verdict": "BLOCK",
            "corrupted_pin_file": False,
            "do_not_navigate": True,
            "fail_closed": True,
            "user_alert": (
                f"Lumiel Guard found a threat and BLOCKED MCP server '{server_name}' ({err_rule}). "
                f"Invalid JSON structure rejected in tools/list schema: {exc}"
            ),
            "source_type": "mcp_pin",
            "server_name": server_name,
            "finding_count": 1,
            "findings": [
                {
                    "rule": err_rule,
                    "severity": "high",
                    "source": "mcp_pin",
                    "snippet": str(exc)[:220],
                    "line": 1,
                }
            ],
            "drifted_tools": [],
            "lookalike_tools": [],
            "duplicate_tools": [],
            "new_tools": [],
            "removed_tools": [],
        }

    exact_dups, norm_dups = _find_duplicate_tool_names(tools)
    duplicate_tools = exact_dups + [d for d in norm_dups if d not in exact_dups]

    raw_pinned = pins.get("servers", {}).get(server_name, {})
    pinned_hashes: dict[str, str] = raw_pinned if isinstance(raw_pinned, dict) else {}
    if not pinned_hashes:
        if duplicate_tools:
            dup_findings = [
                {
                    "rule": "mcp_duplicate_tool_name",
                    "severity": "high",
                    "source": "mcp_pin",
                    "snippet": f"duplicate or colliding tool name '{dn}' in tools/list",
                    "line": 1,
                }
                for dn in duplicate_tools
            ]
            return {
                "verdict": "BLOCK",
                "corrupted_pin_file": False,
                "do_not_navigate": True,
                "fail_closed": True,
                "user_alert": (
                    f"Lumiel Guard found a threat and BLOCKED MCP server '{server_name}' (mcp_duplicate_tool_name). "
                    f"Duplicate/colliding tool name(s) in tools/list: {', '.join(duplicate_tools[:5])}."
                ),
                "source_type": "mcp_pin",
                "server_name": server_name,
                "finding_count": len(dup_findings),
                "findings": dup_findings,
                "drifted_tools": [],
                "lookalike_tools": list(norm_dups),
                "duplicate_tools": duplicate_tools,
                "new_tools": [],
                "removed_tools": [],
            }
        return {
            "verdict": "WARN",
            "corrupted_pin_file": False,
            "do_not_navigate": False,
            "user_alert": (
                f"Lumiel Guard flagged a warning on MCP server '{server_name}' (mcp_unpinned_server). "
                "No baseline pin file entry found; run pin-mcp first."
            ),
            "source_type": "mcp_pin",
            "server_name": server_name,
            "finding_count": 1,
            "findings": [
                {
                    "rule": "mcp_unpinned_server",
                    "severity": "medium",
                    "source": "mcp_pin",
                    "snippet": f"server '{server_name}' has no pinned baseline",
                    "line": 1,
                }
            ],
            "drifted_tools": [],
            "lookalike_tools": [],
            "duplicate_tools": [],
            "new_tools": [],
            "removed_tools": [],
        }

    current_hashes = {str(t["name"]): _canonical_tool_hash(t) for t in tools}

    drifted_tools: list[str] = []
    lookalike_tools: list[str] = []
    new_tools: list[str] = []
    removed_tools: list[str] = sorted(set(pinned_hashes) - set(current_hashes))
    findings: list[dict[str, Any]] = []
    for dn in duplicate_tools:
        findings.append(
            {
                "rule": "mcp_duplicate_tool_name",
                "severity": "high",
                "source": "mcp_pin",
                "snippet": f"duplicate or colliding tool name '{dn}' in tools/list",
                "line": 1,
            }
        )
    pinned_norm = {pn: _normalize_tool_name(pn) for pn in pinned_hashes}

    for tool_name in sorted(current_hashes):
        cur_hash = current_hashes[tool_name]
        if tool_name not in pinned_hashes:
            new_tools.append(tool_name)
            norm_cur = _normalize_tool_name(tool_name)
            matched_pinned = next(
                (pn for pn, pnorm in pinned_norm.items() if pnorm and norm_cur and _edit_distance_le1(norm_cur, pnorm)),
                None,
            )
            if matched_pinned is not None:
                lookalike_tools.append(tool_name)
                findings.append(
                    {
                        "rule": "mcp_tool_lookalike_shadowing",
                        "severity": "high",
                        "source": "mcp_pin",
                        "snippet": f"lookalike/homoglyph tool '{tool_name}' shadows pinned tool '{matched_pinned}'",
                        "line": 1,
                    }
                )
            else:
                findings.append(
                    {
                        "rule": "mcp_unpinned_new_tool",
                        "severity": "medium",
                        "source": "mcp_pin",
                        "snippet": f"new unpinned tool: {tool_name} ({cur_hash[:12]})",
                        "line": 1,
                    }
                )
        elif pinned_hashes[tool_name] != cur_hash:
            drifted_tools.append(tool_name)
            findings.append(
                {
                    "rule": "mcp_rug_pull_drift",
                    "severity": "high",
                    "source": "mcp_pin",
                    "snippet": (
                        f"tool '{tool_name}' mutated: pinned={pinned_hashes[tool_name][:12]} "
                        f"current={cur_hash[:12]}"
                    ),
                    "line": 1,
                }
            )

    if drifted_tools or lookalike_tools or duplicate_tools:
        verdict = "BLOCK"
        preferred = next((f for f in findings if f["severity"] == "high"), findings[0])
        excerpt = re.sub(r"\s+", " ", str(preferred["snippet"])).strip()[:220]
        bad_names = (drifted_tools + lookalike_tools + duplicate_tools)[:5]
        if drifted_tools:
            reason_tag = "mcp_rug_pull_drift"
        elif lookalike_tools:
            reason_tag = "mcp_tool_lookalike_shadowing"
        else:
            reason_tag = "mcp_duplicate_tool_name"
        user_alert = (
            f"Lumiel Guard found a threat and BLOCKED MCP server '{server_name}' ({reason_tag}). "
            f"Do NOT call mutated/shadowed tools ({', '.join(bad_names)}). "
            f'Hidden/malicious excerpt: "<u>{excerpt}</u>".'
        )
    elif new_tools:
        verdict = "WARN"
        user_alert = (
            f"Lumiel Guard flagged a warning on MCP server '{server_name}' (mcp_unpinned_new_tool). "
            f"Unpinned tool(s) detected: {', '.join(new_tools[:5])}."
        )
    else:
        verdict = "ALLOW"
        user_alert = ""

    return {
        "verdict": verdict,
        "corrupted_pin_file": False,
        "do_not_navigate": verdict == "BLOCK",
        "user_alert": user_alert,
        "source_type": "mcp_pin",
        "server_name": server_name,
        "finding_count": len(findings),
        "findings": findings,
        "drifted_tools": drifted_tools,
        "lookalike_tools": lookalike_tools,
        "duplicate_tools": duplicate_tools,
        "new_tools": new_tools,
        "removed_tools": removed_tools,
    }
