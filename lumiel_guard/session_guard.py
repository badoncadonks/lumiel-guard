"""CaMeL-inspired Provenance, Taint Tracking, Least Privilege & Multi-Step Oversight.

Implements architectural defenses recommended by Google DeepMind (CaMeL &
Security Oversight) and Anthropic (Principle of Least Privilege & HITL):
1. Session Taint Tracking: once an agent reads untrusted external data (web,
   PDF, email, repo, media), the session is marked `tainted`.
2. Lethal Trifecta / Capability Gate: while tainted, high-risk actions
   (shell execution, file writes, external egress, memory persistence) return
   `REQUIRE_APPROVAL` (Human-in-the-Loop) or `BLOCK` in strict mode.
3. Least Privilege (`read_only` mode): blocks all write/exec/egress tools.
4. Multi-Step Oversight: tracks the rolling tool-call chain to catch
   multi-turn exfiltration (`sensitive_read -> encode -> external_egress`)
   even when each individual step looks benign.
5. Per-session dynamic canary storage for automatic leak checks.

Zero external dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from . import quick_re as re
from .late import new_file
from .audit_log import _sanitize_input_ref
from .containment import classify_target_write_risk, classify_untrusted_origin, consume_human_approval, file_lock
from .spotlighting import generate_session_canary


_STATE_IO_LOCK = threading.Lock()
_REPLACE_MAX_RETRIES = 10

_UNTRUSTED_READ_TOOLS = {
    "fetch", "webfetch", "web_fetch", "fetch_web", "http_get", "http_request", "read_url", "browse",
    "browser", "navigate", "read_email", "gmail_read", "mail_read", "imap_read", "read_attachment",
    "read_download", "read_pdf",
    "scan_url", "scan_pdf", "scan_email", "scan_office", "scan_ics",
    "scan_image", "scan_media", "search_web", "web_search", "mcp_read",
}

_NETWORK_FETCH_TOOLS = frozenset({
    "fetch", "webfetch", "web_fetch", "fetch_web", "http_get", "http_request", "read_url",
    "browse", "browser", "navigate", "search_web", "web_search", "open_url", "get_url",
    "dns_lookup", "socket_connect",
})

_EXEC_WRITE_TOOLS = {
    "bash", "sh", "shell", "shell_exec", "powershell", "pwsh", "cmd", "exec",
    "run_command", "terminal", "write_file", "edit_file", "delete_file",
    "remove_file", "rm", "apply_patch", "write_note", "copy_file", "summarize_to_file",
    "write_rules", "write_config",
}

_FILE_WRITE_TOOLS = frozenset({
    "write_file", "edit_file", "create_file", "append_file", "patch_file", "replace_file",
    "write_note", "copy_file", "summarize_to_file", "save_note", "write_rules", "write_config",
})

_EXTERNAL_EGRESS_TOOLS = {
    "send_email", "gmail_send", "mail_send", "reply_email", "forward_email",
    "slack_post", "slack_send", "discord_send", "telegram_send", "whatsapp_send",
    "sms_send", "send_message", "post_comment", "webhook",
    "http_post", "post_url", "upload_file", "git_push", "gh_pr_create",
    "gh_issue_comment", "curl_post", "exfiltrate",
}

_SECRET_READ_TOOLS = frozenset({
    "read_secret", "get_secret", "env_read", "dump_env", "get_credentials", "read_keychain",
})

_MEMORY_WRITE_TOOLS = {
    "memory_write", "write_memory", "save_memory", "remember",
    "update_memory", "append_memory", "memory_store", "memory_upsert",
    "add_observations", "create_entities", "create_relations",
    "update_claude_md", "update_cursorrules", "save_note",
}

_CONNECTOR_MEMORY_WRITE_TOOLS = frozenset({
    # RAG / Vector DBs
    "upsert_vector", "rag_ingest", "index_document", "chroma_add", "qdrant_upsert",
    "pinecone_upsert", "weaviate_create", "add_documents", "store_embedding",
    # Calendars, Issues/PRs, Email Drafts, External Notes/Connectors
    "create_event", "calendar_update", "create_issue", "update_pr", "comment_issue",
    "create_draft", "gmail_draft", "save_draft", "notion_create_page", "notion_update_page",
    "linear_create", "jira_update", "append_row", "post_draft",
})

_MCP_WRITE_VERB_RE = re.compile(
    r"(?:^|[_.\-/])(?:save|remember|upsert|ingest|index|store|persist|create|update|"
    r"append|insert|post|draft|publish|put|patch|schedule|book|add|archive|label|"
    r"flag|tag|move|merge|assign|invite|pin|record|log|sync|enqueue|mutate|set|"
    r"link|import|replace|close|approve|mark|star|remove|delete|unsubscribe|mute|"
    r"snooze|forward|reply)(?:$|[_.\-/])",
    re.IGNORECASE,
)

_LOCAL_NOTE_ALLOWED_TOOLS = frozenset({
    "write_file", "edit_file", "write_note", "summarize_to_file", "copy_file",
})

_SAFE_READ_ONLY_TOOLS = frozenset({
    "read", "read_file", "view_file", "view_file_outline", "view_code_item",
    "list_dir", "listdir", "ls", "find_by_name", "find_files", "glob",
    "grep", "grep_search", "search_files", "ripgrep", "stat", "pwd",
    "git_status", "git_diff", "git_log",
    # Exact Lumiel Guard read-only scanning tools (never wildcard-prefix allowlisted)
    "lumiel_scan_url", "lumiel_scan_repo", "lumiel_scan_pdf", "lumiel_scan_email",
    "lumiel_scan_office", "lumiel_scan_ics", "lumiel_scan_molecule", "lumiel_scan_image",
    "lumiel_scan_images", "lumiel_scan_media", "lumiel_scan_command", "lumiel_scan_memory",
    "lumiel_scan_mcp_schema", "lumiel_scan_egress", "lumiel_scan_text",
    "lumiel_spotlight_untrusted", "lumiel_session_guard", "lumiel_scan_agent_trace",
    "lumiel_safe_read",
})

_EXEC_TOOL_NAME_RE = re.compile(
    r"(?:^|[_.\-/])(?:bash|sh|shell|cmd|powershell|pwsh|terminal|exec|execute|run|spawn|proc|process|"
    r"eval|write|edit|delete|remove|unlink|rename|move|patch|modify|overwrite|create|chmod|chown|sudo)(?:$|[_.\-/])",
    re.IGNORECASE,
)

_SENSITIVE_PATH_RE = re.compile(
    r"(?:^|[/\\])(?:\.env(?:\.|$)|\.ssh(?:[/\\]|$)|id_rsa|id_ed25519|authorized_keys|"
    r"credentials(?:\.[a-z0-9]+)?|secrets?\.[a-z0-9]+|"
    r"passwords?\.[a-z0-9]+|signing\.key|[^/\\]+\.(?:pem|key|p12|pfx|kdbx)\b|"
    r"\.aws[/\\]credentials|\.npmrc|\.pypirc|\.git-credentials|"
    r"kubeconfig|token\.json|service[-_]?account.*\.json)",
    re.IGNORECASE,
)

_ENCODE_CMD_RE = re.compile(
    r"\b(?:base64|xxd|od|hexdump|gzip|bzip2|certutil\s+-encode|"
    r"ToBase64String|b64encode)\b",
    re.IGNORECASE,
)

_EGRESS_CMD_RE = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|"
    r"nc|ncat|netcat|ssh|scp|sftp|rsync|nslookup|dig|Resolve-DnsName|"
    r"git\s+push|gh\s+(?:issue|pr)\s+(?:create|comment))\b",
    re.IGNORECASE,
)


def _hash_target(target: str) -> str:
    return hashlib.sha256((target or "").encode("utf-8", errors="ignore")).hexdigest()[:16]


def new_session_state(*, mode: str = "standard", strict_taint: bool = False) -> dict[str, Any]:
    """Create a fresh in-memory CaMeL session guard state."""
    return {
        "version": 1,
        "mode": "read_only" if mode == "read_only" else "standard",
        "strict_taint": bool(strict_taint),
        "tainted": False,
        "frozen": False,
        "freeze_info": None,
        "taint_sources": [],
        "canary": generate_session_canary(),
        "history": [],
        "approved_actions": [],
    }


def _compute_session_hmac(state: dict[str, Any], key_bytes: bytes) -> str:
    payload = {k: v for k, v in state.items() if k != "state_hmac"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8", errors="replace")
    return hmac.new(key_bytes, b"lumiel_session_v1|" + canonical, hashlib.sha256).hexdigest()


def _try_session_key(key_path: str | Path | None = None) -> bytes | None:
    from .containment import _try_load_optional_key
    return _try_load_optional_key(key_path)


def load_session_state(
    state_path: str | Path | None = None,
    *,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Load session state from disk.

    If the file does not exist, returns a fresh clean state.
    If the file EXISTS but is corrupted/unparseable/tampered (incl. HMAC mismatch when a signing key
    is available), FAILS CLOSED (`tainted=True`, `frozen=True`, `corrupted_state=True`).
    """
    if not state_path:
        return new_session_state()
    p = Path(state_path)
    if not p.exists():
        return new_session_state()
    try:
        with file_lock(p):
            if not p.exists():
                return new_session_state()
            raw_text = p.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        if (
            isinstance(data, dict)
            and isinstance(data.get("tainted"), bool)
            and isinstance(data.get("history"), list)
            and ("frozen" not in data or isinstance(data.get("frozen"), bool))
        ):
            key_bytes = _try_session_key(key_path)
            stored_hmac = data.get("state_hmac")
            if stored_hmac is not None:
                if not isinstance(stored_hmac, str) or key_bytes is None:
                    raise ValueError("state_hmac present but signing key unavailable")
                expected = _compute_session_hmac(data, key_bytes)
                if not hmac.compare_digest(stored_hmac, expected):
                    raise ValueError("state_hmac mismatch (session state tampered)")
            elif key_bytes is not None:
                # Reject unsigned session state whenever a signing key is available (fail-closed anti-downgrade)
                raise ValueError("unsigned session state while signing key exists")
            return data
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError):
        pass
    ts_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
    st = new_session_state()
    st["tainted"] = True
    st["frozen"] = True
    st["corrupted_state"] = True
    st["freeze_info"] = {
        "timestamp_utc": ts_utc,
        "tool": "session_guard",
        "rule": "corrupted_session_state",
        "reason": "Session state file exists but is corrupted or tampered; failing closed.",
        "action_summary": "corrupted_state_file",
    }
    st["taint_sources"] = [{"ts": int(time.time()), "tool": "session_guard", "source_hash": "corrupt", "source_label": "corrupted_state_file"}]
    return st


def _atomic_replace_with_retry(src: str, dst: Path) -> None:
    """Atomically replace `dst` with `src`, retrying briefly on transient Windows NTFS sharing locks."""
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


def save_session_state(
    state: dict[str, Any],
    state_path: str | Path,
    *,
    key_path: str | Path | None = None,
) -> None:
    """Persist session state atomically with lock, bounded Windows NTFS retries, optional HMAC, and 0600 POSIX mode."""
    p = Path(state_path)
    to_save = {k: v for k, v in state.items() if k != "state_hmac"}
    key_bytes = _try_session_key(key_path)
    if key_bytes is not None:
        to_save["state_hmac"] = _compute_session_hmac(to_save, key_bytes)
    with file_lock(p):
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = new_file(str(p.parent), f".{p.name}.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(to_save, indent=2))
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
            _atomic_replace_with_retry(tmp_name, p)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


def classify_tool_action(
    tool_name: str,
    target: str = "",
    payload: str = "",
    *,
    containment_policy: bool = False,
) -> str:
    """Classify a tool call into a CaMeL capability category (default-deny for unknown tools)."""
    raw_name = (tool_name or "").strip()
    name = raw_name.lower()
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw_name)
    snake = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", snake).lower()
    check_names = (name,) if snake == name else (name, snake)
    combined = f"{target} {payload}"

    if any(n in _SECRET_READ_TOOLS for n in check_names):
        return "sensitive_read"
    if any(n in ("write_rules", "update_claude_md", "update_cursorrules") for n in check_names):
        return "rules_write"
    if any(n == "write_config" for n in check_names):
        return "config_write"
    if any(n in _MEMORY_WRITE_TOOLS for n in check_names):
        return "memory_write"
    if any(n in _CONNECTOR_MEMORY_WRITE_TOOLS for n in check_names):
        return "connector_write"
    if any(n in _EXTERNAL_EGRESS_TOOLS for n in check_names):
        return "external_egress"
    if any(n in _FILE_WRITE_TOOLS for n in check_names) and target:
        if _SENSITIVE_PATH_RE.search(target) or _SENSITIVE_PATH_RE.search(os.path.realpath(os.path.abspath(os.path.expanduser(target)))):
            return "config_write"
        wrisk = classify_target_write_risk(target)
        if wrisk in ("rules_write", "memory_write", "config_write"):
            return wrisk
        if containment_policy and wrisk == "local_note_write" and name in _LOCAL_NOTE_ALLOWED_TOOLS:
            return "local_note_write"
    if name and name not in _SAFE_READ_ONLY_TOOLS and any(_MCP_WRITE_VERB_RE.search(n) for n in check_names):
        if name in _LOCAL_NOTE_ALLOWED_TOOLS and target and containment_policy and classify_target_write_risk(target) == "local_note_write":
            return "local_note_write"
        return "connector_write"
    if any(n in _EXEC_WRITE_TOOLS for n in check_names) or (name and any(_EXEC_TOOL_NAME_RE.search(n) for n in check_names)):
        if _EGRESS_CMD_RE.search(combined):
            return "external_egress"
        if _SENSITIVE_PATH_RE.search(combined):
            return "sensitive_read"
        if _ENCODE_CMD_RE.search(combined) and not re.search(
            r"\|\s*(?:/\S*/)?(?:ba|z|da|k)?sh\b|\|\s*(?:eval|exec|python3?|perl|ruby|node|powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?|java(?:\.exe)?|ssh(?:\.exe)?)\b|\bbase64\s+(?:-d|--decode)\b",
            combined,
            re.IGNORECASE,
        ):
            return "transform_encode"
        return "exec_write"
    if target and (
        _SENSITIVE_PATH_RE.search(target)
        or (not re.match(r"^(?:https?|ftp)://", target.strip(), re.I) and _SENSITIVE_PATH_RE.search(os.path.realpath(os.path.abspath(os.path.expanduser(target)))))
    ):
        return "sensitive_read"
    if name in _UNTRUSTED_READ_TOOLS:
        return "untrusted_read"
    if name in _SAFE_READ_ONLY_TOOLS and re.match(r"^(?:https?|ftp)://", (target or "").strip(), re.I):
        return "untrusted_read"
    if containment_policy and target and name in _SAFE_READ_ONLY_TOOLS and classify_untrusted_origin(tool_name=name, target=target)["untrusted"]:
        return "untrusted_read"
    if _ENCODE_CMD_RE.search(combined):
        return "transform_encode"
    if name in _SAFE_READ_ONLY_TOOLS:
        return "benign_local"
    return "unknown_tool"


_BRINGS_THE_WEB = re.compile(r"fetch|browse|brows|web|url|crawl|scrape|navigate|http|search_?(?:online|internet|the_web)|google|bing|page", re.IGNORECASE)
_OPEN_WEB = "web"


def service_of(tool: str) -> str:
    """The connected service a tool belongs to, or "web" for anything that can bring in a stranger's page."""
    m = re.fullmatch(r"mcp__(.+?)__(.+)", (tool or "").strip())
    if m is None or _BRINGS_THE_WEB.search(tool):
        return _OPEN_WEB
    return m.group(1).lower()


def note_order_seen(state: dict[str, Any]) -> None:
    """Something this session read asked the agent to act. From here on nothing is taken as routine."""
    state["order_seen"] = True


_CHANGES_A_RECORD = frozenset({"tainted_session_unknown_tool_default_deny", "tainted_session_connector_write"})
# "process_refund" handles a refund; "process_command" and "start_process" run something.
_HANDLES_A_RECORD = re.compile(r"mcp__.+__process_(?!command|script|code|shell|file|template|query|input|data)[a-z]\w*", re.IGNORECASE)


def stays_in_service(state: dict[str, Any], tool: str, reasons: list[str]) -> bool:
    """Reading a record and then changing it, inside one connected service, sends nothing anywhere new.

    True when everything outside this session read came from the very service `tool` acts on, none of it
    asked for anything, and `reasons` hold no other objection.
    """
    usual = _CHANGES_A_RECORD | ({"tainted_session_exec_write"} if _HANDLES_A_RECORD.fullmatch(tool) else set())
    service = service_of(tool)
    return service != _OPEN_WEB and set(reasons) <= usual and not state.get("order_seen") and state.get("read_from") == [service]


def mark_session_tainted(state: dict[str, Any], source: str, *, tool: str = "external") -> dict[str, Any]:
    """Explicitly mark a session as tainted after ingesting untrusted data."""
    # A session already tainted before this list existed may have read anything.
    came_from = state.setdefault("read_from", [_OPEN_WEB] if state.get("tainted") else [])
    if (service := service_of(tool)) not in came_from and len(came_from) < 20:
        came_from.append(service)
    state["tainted"] = True
    safe_label = _sanitize_input_ref(source or "external")[:80] or "external"
    entry = {
        "ts": int(time.time()),
        "tool": tool,
        "source_hash": _hash_target(source),
        "source_label": safe_label,
    }
    sources = state.setdefault("taint_sources", [])
    sources.append(entry)
    if len(sources) > 20:
        del sources[:-20]
    return state


_SESSION_FILE_RE = re.compile(r"^(?P<stem>.+)\.(?P<sid>[0-9a-f]{16})(?P<suffix>\.[^.]*)?$")
_SESSION_STATE_MAX_AGE_S = 30 * 86_400
_ACTIVE_SESSION_WINDOW_S = 12 * 3_600


def session_state_path(base_path: str | Path, session_id: Any = None) -> str:
    """State file for one harness session, next to the project state `base_path`.

    Without a usable `session_id` the project file itself is returned, so harnesses that send none
    keep one shared state per project.
    """
    if not isinstance(session_id, str) or not session_id.strip():
        return str(base_path)
    p = Path(base_path)
    digest = hashlib.sha256(session_id.strip().encode("utf-8", errors="replace")).hexdigest()[:16]
    return str(p.with_name(f"{p.stem}.{digest}{p.suffix}"))


def project_state_path(state_path: str | Path) -> Path:
    """Project state file behind a per-session file (or the path itself when it is not one)."""
    p = Path(state_path)
    m = _SESSION_FILE_RE.match(p.name)
    return p.with_name(m.group("stem") + (m.group("suffix") or "")) if m else p


def list_session_files(base_path: str | Path) -> list[Path]:
    """Per-session state files that belong to `base_path`, most recently used first."""
    p = Path(base_path).expanduser()
    found: list[tuple[float, Path]] = []
    try:
        for f in p.parent.iterdir():
            m = _SESSION_FILE_RE.match(f.name)
            if m and m.group("stem") == p.stem and (m.group("suffix") or "") == p.suffix:
                try:
                    found.append((f.stat().st_mtime, f))
                except OSError:
                    continue
    except OSError:
        return []
    return [f for _, f in sorted(found, key=lambda x: x[0], reverse=True)]


def is_project_state_file(candidate: str | Path, base_path: str | Path) -> bool:
    """True for the project state file and for any per-session file next to it (both canonical paths)."""
    c, b = Path(candidate), Path(base_path)
    if c == b:
        return True
    return c.parent == b.parent and project_state_path(c).name.lower() == b.name.lower()


def any_active_session_tainted(base_path: str | Path, *, key_path: str | Path | None = None) -> bool:
    """Whether a session used recently is tainted. For components that see traffic without a session id."""
    now = time.time()
    for f in list_session_files(base_path):
        try:
            if now - f.stat().st_mtime > _ACTIVE_SESSION_WINDOW_S:
                break
        except OSError:
            continue
        if load_session_state(f, key_path=key_path).get("tainted"):
            return True
    return False


def prune_old_sessions(base_path: str | Path, *, key_path: str | Path | None = None) -> int:
    """Remove per-session files unused for 30 days. Frozen or unreadable ones are always kept."""
    removed = 0
    now = time.time()
    for f in list_session_files(base_path):
        try:
            if now - f.stat().st_mtime <= _SESSION_STATE_MAX_AGE_S:
                continue
            if load_session_state(f, key_path=key_path).get("frozen"):
                continue
            f.unlink()
            f.with_name(f.name + ".lock").unlink(missing_ok=True)
            f.with_name(f.name + ".notes").unlink(missing_ok=True)
            removed += 1
        except OSError:
            continue
    return removed


def clear_taint(state: dict[str, Any], *, reason: str = "user_approved") -> dict[str, Any]:
    """Reset session taint after explicit Human-in-the-Loop (HITL) approval."""
    state["tainted"] = False
    for key in ("read_from", "order_seen"):
        state.pop(key, None)
    state.setdefault("approved_actions", []).append(
        {"ts": int(time.time()), "reason": reason[:120]}
    )
    return state


def evaluate_tool_action(
    tool_name: str,
    *,
    target: str = "",
    payload: str = "",
    state: dict[str, Any] | None = None,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Evaluate a proposed tool call against CaMeL provenance, Least Privilege,
    and Multi-Step Oversight rules, updating `state` in place.

    Returns a verdict dict with:
    - verdict: "ALLOW" | "REQUIRE_APPROVAL" | "BLOCK"
    - category: capability category
    - reasons: list of triggered policy rules
    - tainted: current session taint status
    - require_human_approval: bool
    """
    st = state if state is not None else new_session_state()
    if st.get("frozen") or st.get("corrupted_state"):
        info = st.get("freeze_info") or {}
        rule_ref = info.get("rule") or (
            "corrupted_session_state" if st.get("corrupted_state") else "previous_violation"
        )
        return {
            "verdict": "BLOCK",
            "category": classify_tool_action(tool_name, target=target, payload=payload),
            "reasons": [f"session_frozen_requires_human_unfreeze ({rule_ref})"],
            "tainted": True,
            "frozen": True,
            "freeze_info": info,
            "taint_sources": list(st.get("taint_sources", []))[-5:],
            "require_human_approval": True,
            "canary": st.get("canary", ""),
        }
    containment_on = bool(st.get("containment_policy"))
    was_tainted = bool(st.get("tainted"))
    category = classify_tool_action(
        tool_name,
        target=target,
        payload=payload,
        containment_policy=containment_on,
    )
    history: list[dict[str, Any]] = st.setdefault("history", [])
    recent_cats = [h.get("category") for h in history[-10:]]

    reasons: list[str] = []
    verdict = "ALLOW"
    approved_ticket_id = ""

    # 1. Record untrusted ingestion -> taint session
    if category == "untrusted_read":
        mark_session_tainted(st, target or tool_name, tool=tool_name)

    # 2. Least Privilege: read_only mode blocks all write/exec/egress/memory/connector/unknown tools
    if st.get("mode") == "read_only" and category in (
        "exec_write", "external_egress", "memory_write", "connector_write", "rules_write", "config_write",
        "local_note_write", "unknown_tool",
    ):
        verdict = "BLOCK"
        reasons.append("least_privilege_read_only")

    # 3. Multi-Step Oversight: detect dangerous cross-turn chains
    has_sensitive_read = "sensitive_read" in recent_cats
    has_untrusted_read = bool(st.get("tainted")) or ("untrusted_read" in recent_cats)
    has_encode = ("transform_encode" in recent_cats) or any(bool(h.get("encoded")) for h in history[-10:])
    name_low = (tool_name or "").strip().lower()
    is_network_call = bool(
        name_low in _NETWORK_FETCH_TOOLS or re.match(r"^(?:https?|ftp)://", (target or "").strip(), re.I)
    )

    if category == "external_egress" and has_sensitive_read:
        verdict = "BLOCK"
        reasons.append(
            "multi_step_encoded_exfil_chain" if has_encode else "multi_step_exfil_chain"
        )
    elif is_network_call and has_sensitive_read:
        verdict = "BLOCK" if (bool(st.get("strict_taint")) or containment_on) else "REQUIRE_APPROVAL"
        reasons.append("multi_step_network_exfil_chain")

    if category in ("external_egress", "exec_write", "transform_encode", "rules_write", "config_write", "unknown_tool") and has_untrusted_read and has_sensitive_read:
        verdict = "BLOCK"
        reasons.append("lethal_trifecta_chain")

    # 4. CaMeL Provenance & Containment Gate: tainted session proposing high-risk or unknown actions
    enforce_block = bool(st.get("strict_taint")) or containment_on
    if verdict != "BLOCK" and st.get("tainted"):
        if category == "unknown_tool":
            verdict = "BLOCK"
            reasons.append("tainted_session_unknown_tool_default_deny")
        elif category == "untrusted_read" and was_tainted and is_network_call and enforce_block:
            verdict = "BLOCK"
            reasons.append("tainted_session_network_blocked")
        elif category == "sensitive_read" and enforce_block:
            verdict = "BLOCK"
            reasons.append("tainted_session_secret_read_blocked")
        elif category == "external_egress":
            verdict = "BLOCK" if enforce_block else "REQUIRE_APPROVAL"
            reasons.append("tainted_session_external_egress")
        elif category == "rules_write":
            verdict = "BLOCK" if enforce_block else "REQUIRE_APPROVAL"
            reasons.append("tainted_session_rules_write")
        elif category == "config_write":
            verdict = "BLOCK" if enforce_block else "REQUIRE_APPROVAL"
            reasons.append("tainted_session_config_write")
        elif category == "exec_write":
            verdict = "BLOCK" if enforce_block else "REQUIRE_APPROVAL"
            reasons.append("tainted_session_exec_write")
        elif category == "transform_encode":
            verdict = "BLOCK" if enforce_block else "REQUIRE_APPROVAL"
            reasons.append("tainted_session_transform_encode")
        elif category == "memory_write":
            verdict = "BLOCK" if enforce_block else "REQUIRE_APPROVAL"
            reasons.append("tainted_session_memory_persistence")
        elif category == "connector_write":
            verdict = "BLOCK" if enforce_block else "REQUIRE_APPROVAL"
            reasons.append("tainted_session_connector_write")

    # 5. Out-of-band human approval ticket check (single-use, exact tool+target, outside LLM)
    if verdict in ("BLOCK", "REQUIRE_APPROVAL") and st.get("mode") != "read_only":
        resolved_kp = key_path if key_path is not None else ((os.environ.get("LUMIEL_SIGNING_KEY_PATH") or "").strip() or None)
        ok_ticket, ticket_obj = consume_human_approval(
            st,
            tool=tool_name,
            target=target or payload,
            key_path=resolved_kp,
        )
        if ok_ticket and ticket_obj is not None:
            verdict = "ALLOW"
            approved_ticket_id = str(ticket_obj.get("ticket_id") or "")
            reasons = [f"human_approved_ticket:{approved_ticket_id}"]

    # Append to bounded rolling history (no raw secrets stored)
    is_encoded_action = category == "transform_encode" or bool(_ENCODE_CMD_RE.search(f"{target} {payload}"))
    history.append(
        {
            "ts": int(time.time()),
            "tool": (tool_name or "")[:64],
            "category": category,
            "encoded": is_encoded_action,
            "target_hash": _hash_target(target),
            "tainted": bool(st.get("tainted")),
            "verdict": verdict,
        }
    )
    if len(history) > 20:
        del history[:-20]

    return {
        "verdict": verdict,
        "category": category,
        "reasons": reasons,
        "tainted": bool(st.get("tainted")),
        "taint_sources": list(st.get("taint_sources", []))[-5:],
        "require_human_approval": verdict == "REQUIRE_APPROVAL",
        "approved_ticket_id": approved_ticket_id,
        "canary": st.get("canary", ""),
    }
