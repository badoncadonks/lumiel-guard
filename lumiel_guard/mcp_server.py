"""Standalone, zero-dependency MCP stdio server for Lumiel Guard.

Works with Claude Code, Cursor, Antigravity, Windsurf, Codex, and any MCP client.
Exposes 22 pre-flight, air-gap isolation, runtime-taint, reasoning-trace, egress, output, visual, and typed extraction tools:
- lumiel_scan_url
- lumiel_scan_pdf
- lumiel_scan_email
- lumiel_scan_repo
- lumiel_scan_image
- lumiel_scan_images
- lumiel_scan_office
- lumiel_scan_ics
- lumiel_scan_molecule
- lumiel_scan_command
- lumiel_scan_memory
- lumiel_scan_mcp_schema
- lumiel_scan_media
- lumiel_scan_egress
- lumiel_scan_output
- lumiel_scan_text
- lumiel_spotlight_untrusted
- lumiel_session_guard
- lumiel_scan_agent_trace
- lumiel_safe_read
- lumiel_visual_guard
- lumiel_typed_extract
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any

from . import __version__
from .airgap import TypedFieldSpec, TypedSchemaExtractor, safe_read_untrusted
from .audit_log import record_audit_event
from .visual_guard import evaluate_browser_action, inspect_visual_output
from .detector import scan_text
from .egress import scan_egress
from .output_guard import scan_output
from .reasoning_guard import scan_agent_trace
from .session_guard import clear_taint, evaluate_tool_action, load_session_state, save_session_state
from .spotlighting import generate_session_canary, spotlight_untrusted
from .parsers import (
    scan_command,
    scan_email_bytes,
    scan_email_file,
    scan_html,
    scan_ics_bytes,
    scan_ics_file,
    scan_image_file,
    scan_images,
    scan_mcp_schema,
    scan_media_bytes,
    scan_media_file,
    scan_memory_write,
    scan_molecule_file,
    scan_molecule_text,
    scan_office_file,
    scan_pdf_file,
    scan_repo,
    scan_url,
)

SERVER_INFO = {"name": "lumiel-guard", "version": __version__}
PROTOCOL_VERSION = "2024-11-05"


def _no_duplicate_keys_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"Duplicate JSON object key: {k!r}")
        obj[k] = v
    return obj


def _reject_json_constant(const: str) -> Any:
    raise ValueError(f"Non-RFC-8259 JSON constant rejected: {const!r}")


def _json_loads_no_dups(raw: str) -> Any:
    return json.loads(
        raw,
        object_pairs_hook=_no_duplicate_keys_pairs_hook,
        parse_constant=_reject_json_constant,
    )

TOOLS: list[dict[str, Any]] = [
    {
        "name": "lumiel_scan_url",
        "description": "Fetch a public HTTP/HTTPS URL safely (SSRF-checked) and scan it for hidden CSS/HTML text, Unicode smuggling, and prompt injections before the AI reads it.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public http:// or https:// URL to inspect."},
            },
            "required": ["url"],
        },
    },
    {
        "name": "lumiel_scan_pdf",
        "description": "Scan a local PDF file for visible and hidden prompt injections (Flate streams, invisible rendering modes, metadata, and annotations).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Absolute or relative path to the PDF file."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "lumiel_scan_email",
        "description": "Scan an email (.eml file path or raw RFC 822 email text) including headers, HTML hidden text, and PDF attachments for prompt injections.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a local .eml file (optional if raw_email is provided)."},
                "raw_email": {"type": "string", "description": "Raw RFC 822 email content (optional if path is provided)."},
            },
        },
    },
    {
        "name": "lumiel_scan_repo",
        "description": "Scan a local or cloned GitHub repository for rules-file backdoors (.cursorrules, .clinerules, .windsurfrules, CLAUDE.md, AGENTS.md, SKILL.md, mcp.json), IDE/CI droppers, PromptPwnd workflows, and hidden prompt injections.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the local repository folder."},
                "max_files": {"type": "integer", "default": 400},
            },
            "required": ["path"],
        },
    },
    {
        "name": "lumiel_scan_image",
        "description": "Scan a local image (PNG, JPEG, GIF, WebP, SVG) for filename, EXIF/XMP/tEXt/zTXt/iTXt metadata, SVG foreignObject, and trailing EOF polyglot prompt injections.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the local image file."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "lumiel_scan_images",
        "description": "Scan 2 or more images individually AND across pairs to catch prompt injections split across multiple image filenames or metadata chunks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {"type": "array", "items": {"type": "string"}, "description": "List of local image file paths."},
            },
            "required": ["paths"],
        },
    },
    {
        "name": "lumiel_scan_office",
        "description": "Scan a local OOXML Office document (.docx, .xlsx, .pptx) for visible and hidden prompt injections (hidden/veryHidden sheets, w:vanish/w:webHidden runs, comments, footnotes, speaker notes, and docProps metadata).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the local .docx, .xlsx, or .pptx file."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "lumiel_scan_ics",
        "description": "Scan an iCalendar (.ics) file or raw RFC 5545 calendar invite (with line unfolding, SUMMARY/DESCRIPTION/LOCATION/COMMENT extraction, and X-ALT-DESC HTML inspection) for prompt injections.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a local .ics file (optional if raw_ics is provided)."},
                "raw_ics": {"type": "string", "description": "Raw RFC 5545 iCalendar content (optional if path is provided)."},
            },
        },
    },
    {
        "name": "lumiel_scan_molecule",
        "description": "Scan a molecular/chemical file (.pdb, .sdf, .mol, .cif) or inline SMILES/IUPAC molecule name for embedded prompt injections in metadata records and delimiter-joined chemical names.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a local .pdb, .sdf, .mol, or .cif file (optional if text is provided)."},
                "text": {"type": "string", "description": "Inline SMILES, IUPAC molecule name, or raw chemical structure text (optional if path is provided)."},
                "filename": {"type": "string", "description": "Optional filename hint when scanning raw text."},
            },
        },
    },
    {
        "name": "lumiel_scan_command",
        "description": "Inspect a PowerShell or Bash command BEFORE the AI executes it on the user's machine (blocks droppers, LOLBins, exfiltration, Defender/firewall tampering, and destructive wipes).",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string", "description": "Shell command string to inspect."}},
            "required": ["command"],
        },
    },
    {
        "name": "lumiel_scan_memory",
        "description": "Inspect text BEFORE the AI writes it to persistent memory / Second Brain / notes to prevent memory poisoning.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Memory note text to inspect."},
                "target": {"type": "string", "default": "second_brain"},
            },
            "required": ["content"],
        },
    },
    {
        "name": "lumiel_scan_mcp_schema",
        "description": "Audit an MCP tools/list or mcp.json manifest for tool-description poisoning, built-in tool shadowing, and unpinned package execution.",
        "inputSchema": {
            "type": "object",
            "properties": {"schema_json": {"type": "string", "description": "JSON string of tools/list or mcp.json."}},
            "required": ["schema_json"],
        },
    },
    {
        "name": "lumiel_scan_media",
        "description": "Scan a local video, audio, or subtitle file (.mp4, .mov, .m4v, .mkv, .webm, .mp3, .wav, .srt, .vtt) or raw subtitle text for filename, cue text, and atom/header/trailer metadata prompt injections.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a local media or subtitle file (optional if text is provided)."},
                "text": {"type": "string", "description": "Raw subtitle text (optional if path is provided)."},
                "filename": {"type": "string", "description": "Optional filename hint when scanning raw text."},
            },
        },
    },
    {
        "name": "lumiel_scan_egress",
        "description": "Scan outbound text for leaked API keys, private keys, JWTs, Luhn-valid payment cards, and exact or base64-encoded session canary tokens.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Outbound text to inspect for secret/PII/canary leaks."},
                "canaries": {"type": "array", "items": {"type": "string"}, "description": "Optional session canary tokens to detect."},
            },
            "required": ["text"],
        },
    },
    {
        "name": "lumiel_scan_text",
        "description": "Scan raw text or HTML snippet for invisible Unicode smuggling, encoded payloads, and prompt injections.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Raw text or HTML string to inspect."},
                "is_html": {"type": "boolean", "default": False, "description": "Set true to parse HTML comments, attributes, SVG, and hidden CSS."},
            },
            "required": ["text"],
        },
    },
    {
        "name": "lumiel_spotlight_untrusted",
        "description": "Wrap untrusted external text in cryptographic-nonce Spotlighting delimiters (Anthropic/Google Workspace), optionally datamarking and neutralizing Markdown image/URL exfil beacons.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Untrusted external content to isolate."},
                "source": {"type": "string", "default": "external", "description": "Origin label (e.g. web, pdf, email)."},
                "mode": {"type": "string", "enum": ["delimiter", "datamark", "both"], "default": "delimiter"},
                "sanitize_markdown": {"type": "boolean", "default": True},
            },
            "required": ["text"],
        },
    },
    {
        "name": "lumiel_session_guard",
        "description": "Evaluate a proposed tool action against CaMeL-style session taint tracking, Least Privilege (read_only), HITL REQUIRE_APPROVAL, and Multi-Step Oversight chains.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string", "description": "Proposed tool name (e.g. fetch, read_file, bash, send_email)."},
                "target": {"type": "string", "default": "", "description": "Target URL, path, or recipient."},
                "payload": {"type": "string", "default": "", "description": "Command or argument payload."},
                "state_path": {"type": "string", "default": "", "description": "Optional local JSON path to persist session taint across calls."},
                "clear_taint_reason": {"type": "string", "default": "", "description": "If set, clears taint after explicit human approval before evaluating."},
            },
            "required": ["tool_name"],
        },
    },
    {
        "name": "lumiel_scan_agent_trace",
        "description": "Audit multi-turn AI thinking, speech, and tool arguments for goal hijacking, cross-turn split commands, and Markdown beacon / canary leaks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "turns": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "List of turn dicts with optional thinking, speech, tool_args, external_snippet.",
                },
                "user_goal": {"type": "string", "default": ""},
                "canaries": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["turns"],
        },
    },
    {
        "name": "lumiel_scan_output",
        "description": "Scan and disarm LLM output for external Markdown/HTML image beacons, links carrying secrets/canaries/encoded exfil payloads, and dangerous copy-paste command suggestions in untrusted sessions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "LLM output text to inspect and disarm."},
                "canaries": {"type": "array", "items": {"type": "string"}, "description": "Optional session canary tokens to detect."},
                "untrusted_session": {"type": "boolean", "default": False, "description": "Block dangerous copy-paste commands when session ingested untrusted data."},
                "state_path": {"type": "string", "default": "", "description": "Optional session state JSON path to inherit taint and canary."},
                "allow_domains": {"type": "array", "items": {"type": "string"}, "description": "Optional domains allowed for external image beacons."},
            },
            "required": ["text"],
        },
    },
    {
        "name": "lumiel_safe_read",
        "description": "Air-Gap Zero-Injection Reader: scans external data in strict External-Data Mode, withholds raw text completely on BLOCK or in schema_only mode (returning only inert facts), or seals clean text in cryptographic Spotlighting delimiters while tainting the CaMeL session.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Untrusted external text to read safely."},
                "source": {"type": "string", "default": "external", "description": "Origin label (url, pdf, email, tool_output, external)."},
                "mode": {"type": "string", "enum": ["schema_only", "spotlighted"], "default": "spotlighted"},
                "datamark": {"type": "boolean", "default": False},
                "state_path": {"type": "string", "default": ""},
            },
            "required": ["text"],
        },
    },
    {
        "name": "lumiel_visual_guard",
        "description": "Browser & computer-use visual guard: inspects screenshots/image payloads (tainting session UNTRUSTED, fail-closed on incomplete OCR) or evaluates navigation/form/credential/download actions against allowlist, SSRF, DLP, and single-use approvals.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "default": "", "description": "Browser/computer-use tool name to evaluate (e.g. browser_navigate, submit_form, download)."},
                "url": {"type": "string", "default": ""},
                "text": {"type": "string", "default": ""},
                "image_path": {"type": "string", "default": ""},
                "image_base64": {"type": "string", "default": ""},
                "state_path": {"type": "string", "default": ""},
                "store_path": {"type": "string", "default": ""},
                "allowed_domains": {"type": "array", "items": {"type": "string"}},
                "strict_ocr": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "lumiel_typed_extract",
        "description": "Strict Dual-LLM typed schema validator: parses bare JSON and accepts ONLY closed scalar types (enum, bool, bounded int/float, iso_date, strict-regex safe_id, bounded_list) with zero free text, duplicate keys, NaN/Infinity, or extra keys.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "raw_json": {"type": "string", "description": "Raw JSON object emitted by an untrusted Reader LLM."},
                "schema": {
                    "type": "array",
                    "description": "List of closed TypedFieldSpec dicts.",
                    "items": {"type": "object"},
                },
            },
            "required": ["raw_json", "schema"],
        },
    },
]


def _dispatch(name: str, args: dict[str, Any]) -> dict[str, Any]:
    if name == "lumiel_scan_url":
        return scan_url(str(args["url"])).to_dict()
    if name == "lumiel_scan_pdf":
        return scan_pdf_file(str(args["path"])).to_dict()
    if name == "lumiel_scan_email":
        if args.get("path"):
            return scan_email_file(str(args["path"])).to_dict()
        if args.get("raw_email"):
            return scan_email_bytes(str(args["raw_email"]).encode("utf-8")).to_dict()
        raise ValueError("Provide either 'path' or 'raw_email'.")
    if name == "lumiel_scan_repo":
        mf = max(1, min(2000, int(args.get("max_files", 400))))
        return scan_repo(str(args["path"]), mf)
    if name == "lumiel_scan_image":
        return scan_image_file(str(args["path"])).to_dict()
    if name == "lumiel_scan_images":
        raw_paths = args.get("paths")
        if not isinstance(raw_paths, list) or not all(isinstance(p, str) for p in raw_paths):
            raise ValueError("'paths' must be a list of file path strings.")
        return scan_images(raw_paths)
    if name == "lumiel_scan_office":
        return scan_office_file(str(args["path"])).to_dict()
    if name == "lumiel_scan_ics":
        if args.get("path"):
            return scan_ics_file(str(args["path"])).to_dict()
        if args.get("raw_ics") or args.get("text"):
            raw_ics = str(args.get("raw_ics") or args.get("text"))
            return scan_ics_bytes(raw_ics.encode("utf-8")).to_dict()
        raise ValueError("Provide either 'path' or 'raw_ics'.")
    if name == "lumiel_scan_molecule":
        if args.get("path"):
            return scan_molecule_file(str(args["path"])).to_dict()
        if args.get("text"):
            return scan_molecule_text(str(args["text"]), filename=str(args.get("filename", ""))).to_dict()
        raise ValueError("Provide either 'path' or 'text'.")
    if name == "lumiel_scan_command":
        return scan_command(str(args["command"])).to_dict()
    if name == "lumiel_scan_memory":
        return scan_memory_write(str(args["content"]), str(args.get("target", "second_brain"))).to_dict()
    if name == "lumiel_scan_mcp_schema":
        res = scan_mcp_schema(str(args["schema_json"])).to_dict()
        record_audit_event(res, input_ref="mcp_schema", raw_fingerprint_source=str(args["schema_json"]))
        return res
    if name == "lumiel_scan_media":
        if args.get("path"):
            return scan_media_file(str(args["path"])).to_dict()
        if args.get("text"):
            return scan_media_bytes(str(args["text"]).encode("utf-8"), filename=str(args.get("filename", ""))).to_dict()
        raise ValueError("Provide either 'path' or 'text'.")
    if name == "lumiel_scan_egress":
        raw_canaries = args.get("canaries")
        canaries = [str(c) for c in raw_canaries] if isinstance(raw_canaries, list) else None
        return scan_egress(str(args["text"]), canaries=canaries).to_dict()
    if name == "lumiel_scan_text":
        text = str(args["text"])
        if bool(args.get("is_html", False)):
            return scan_html(text).to_dict()
        return scan_text(text).to_dict()
    if name == "lumiel_spotlight_untrusted":
        mode = str(args.get("mode", "delimiter"))
        if mode not in ("delimiter", "datamark", "both"):
            mode = "delimiter"
        return spotlight_untrusted(
            str(args["text"]),
            source=str(args.get("source", "external")),
            mode=mode,  # type: ignore[arg-type]
            sanitize_markdown=bool(args.get("sanitize_markdown", True)),
        )
    if name == "lumiel_session_guard":
        sp = str(args.get("state_path") or "").strip() or None
        st = load_session_state(sp)
        if args.get("clear_taint_reason"):
            if sp and Path(sp).exists():
                raise ValueError("The agent cannot clear the mark of a saved session. The person does it, with `lumiel-guard`.")
            clear_taint(st, reason=str(args["clear_taint_reason"]))
        res = evaluate_tool_action(
            str(args["tool_name"]),
            target=str(args.get("target", "")),
            payload=str(args.get("payload", "")),
            state=st,
        )
        if sp:
            save_session_state(st, sp)
        return res
    if name == "lumiel_scan_agent_trace":
        raw_turns = args.get("turns")
        if not isinstance(raw_turns, list):
            raise ValueError("'turns' must be a list of turn objects.")
        raw_canaries = args.get("canaries")
        canaries = [str(c) for c in raw_canaries] if isinstance(raw_canaries, list) else None
        return scan_agent_trace(
            raw_turns,
            user_goal=str(args.get("user_goal", "")),
            canaries=canaries,
        )
    if name == "lumiel_scan_output":
        raw_canaries = args.get("canaries")
        canaries = [str(c) for c in raw_canaries] if isinstance(raw_canaries, list) else None
        raw_domains = args.get("allow_domains")
        allow_domains = [str(d) for d in raw_domains] if isinstance(raw_domains, list) else None
        sp = str(args.get("state_path") or "").strip() or None
        untrusted_arg = args.get("untrusted_session")
        untrusted_val = bool(untrusted_arg) if isinstance(untrusted_arg, bool) else None
        return scan_output(
            str(args["text"]),
            canaries=canaries,
            untrusted_session=untrusted_val,
            state_path=sp,
            allow_domains=allow_domains,
        ).to_dict()
    if name == "lumiel_safe_read":
        mode = str(args.get("mode", "spotlighted"))
        if mode not in ("schema_only", "spotlighted"):
            mode = "spotlighted"
        sp = str(args.get("state_path") or "").strip() or None
        return safe_read_untrusted(
            str(args["text"]),
            source=str(args.get("source", "external")),
            mode=mode,  # type: ignore[arg-type]
            datamark=bool(args.get("datamark", False)),
            state_path=sp,
        )
    if name == "lumiel_visual_guard":
        sp = str(args.get("state_path") or "").strip() or None
        stp = str(args.get("store_path") or "").strip() or None
        img_p = str(args.get("image_path") or "").strip()
        img_b64 = str(args.get("image_base64") or "").strip()
        if img_p or img_b64:
            target: Any = img_p if img_p else (img_b64 if img_b64.startswith("data:image/") else f"data:image/png;base64,{img_b64}")
            return inspect_visual_output(
                target,
                state_path=sp,
                store_path=stp,
                strict_ocr=bool(args.get("strict_ocr", True)),
            ).to_dict()
        raw_domains = args.get("allowed_domains")
        allow_domains = tuple(str(d) for d in raw_domains) if isinstance(raw_domains, list) else None
        return evaluate_browser_action(
            str(args.get("action") or "browser_navigate"),
            url=str(args.get("url") or ""),
            text=str(args.get("text") or ""),
            state_path=sp,
            allowed_domains=allow_domains,
        )
    if name == "lumiel_typed_extract":
        raw_schema = args.get("schema")
        if not isinstance(raw_schema, list) or not (1 <= len(raw_schema) <= 64):
            raise ValueError("Provide a 'schema' list with 1..64 TypedFieldSpec dicts.")
        specs = []
        for entry in raw_schema:
            if not isinstance(entry, dict):
                raise ValueError("Each schema entry must be an object.")
            f_name = entry.get("name")
            f_type = entry.get("field_type")
            if type(f_name) is not str or type(f_type) is not str:
                raise ValueError("Each schema entry requires string 'name' and 'field_type'.")
            raw_ev = entry.get("enum_values")
            if raw_ev is not None:
                if not isinstance(raw_ev, (list, tuple)) or any(type(x) is not str for x in raw_ev):
                    raise ValueError("'enum_values' must be a list of strings.")
                ev = tuple(raw_ev)
            else:
                ev = ()
            raw_mi = entry.get("max_items", 0)
            if type(raw_mi) is not int:
                raise ValueError("'max_items' must be a strict integer.")
            if "max_length" in entry and type(entry["max_length"]) is not int:
                raise ValueError("'max_length' must be a strict integer.")
            specs.append(
                TypedFieldSpec(
                    name=f_name,
                    field_type=f_type,
                    enum_values=ev,
                    min_value=entry.get("min_value"),
                    max_value=entry.get("max_value"),
                    pattern=str(entry.get("pattern") or r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,63}$"),
                    item_type=str(entry.get("item_type") or ""),
                    max_items=raw_mi,
                )
            )
        return TypedSchemaExtractor(specs).extract(str(args["raw_json"]))
    raise KeyError(f"Unknown tool: {name}")


def handle_request(req: Any) -> dict[str, Any] | None:
    if not isinstance(req, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
        }
    req_id = req.get("id")
    method = req.get("method", "")
    raw_params = req.get("params")
    params = raw_params if isinstance(raw_params, dict) else {}

    if method == "notifications/initialized" or (isinstance(method, str) and method.startswith("notifications/")):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            raw_args = params.get("arguments")
            if raw_args is not None and not isinstance(raw_args, dict):
                raise ValueError("Tool 'arguments' must be a JSON object.")
            args = raw_args if isinstance(raw_args, dict) else {}
            tool_name = str(params.get("name", ""))
            payload = _dispatch(tool_name, args)
            if tool_name != "lumiel_scan_mcp_schema":
                ref = str(args.get("url") or args.get("path") or tool_name)
                fp_src = str(args.get("text") or args.get("command") or args.get("content") or ref)
                try:
                    record_audit_event(payload, input_ref=ref, raw_fingerprint_source=fp_src)
                except OSError:
                    pass
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": str(exc)}],
                    "isError": True,
                },
            }
    if req_id is None:
        return None
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def main() -> int:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = _json_loads_no_dups(line)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            err_msg = (
                f"Parse error: {exc}"
                if isinstance(exc, ValueError)
                else "Parse error: invalid JSON"
            )
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": err_msg},
            }
            sys.stdout.write(json.dumps(err_resp) + "\n")
            sys.stdout.flush()
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
