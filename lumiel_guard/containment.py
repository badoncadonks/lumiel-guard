"""Persistent Untrusted Provenance, Containment Policy, Human Approvals & Non-Destructive Quarantine.

Core principle:
Everything originating from emails, attachments, downloaded files, and web pages is
marked UNTRUSTED (`não fiável`) by default — even when the scanner reports ALLOW
("nothing found"). Only the human user, outside the LLM's reach, can explicitly
clear that mark (bound to exact file SHA-256) or issue a single-use, tool+target-bound
approval ticket for a specific useful action.

Provenance tracking scope (honest boundaries):
- TRACKED automatically:
  1. Direct reads of emails, attachments, downloads, and web URLs through hooks/API.
  2. Exact file copies anywhere on disk (matched by SHA-256 hash in new sessions).
  3. Notes, summaries, and derived files written while a session is tainted (path + lineage).
  4. Partial copies/excerpts/summaries read in a NEW session containing overlapping
     6-word normalized shingles (>= 2 matching shingles, or >= 1 for short <= 12-word texts).
- NOT TRACKABLE by Lumiel Guard alone (documented explicitly):
  1. Out-of-band OS copies/edits performed outside the harness hooks with completely
     paraphrased text (zero 6-word overlap) and a different filename/path.
  2. External cloud memory / SaaS notes that never pass through local hooks.
  3. Manual human re-typing of untrusted content into a clean trusted prompt/file.

Zero external dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Iterator

if os.name == "nt":
    import msvcrt
else:
    import fcntl

from . import quick_re as re
from .late import late, new_file
from .audit_log import _sanitize_input_ref
from .path_norm import (
    expand_path_candidates,
    is_url_path,
    matches_8dot3_protected,
    normalize_cross_os_path,
)
from .trust_signing import _canonical_path, _load_signing_key, resolve_key_path

shutil, secrets = late("shutil"), late("secrets")

_PROVENANCE_LOCK = threading.Lock()
_LOCKS_MAP_LOCK = threading.Lock()
_PATH_RLOCKS: dict[str, threading.RLock] = {}
_LOCK_TLS = threading.local()
_REPLACE_MAX_RETRIES = 10


def _get_path_rlock(canon_lock: str) -> threading.RLock:
    with _LOCKS_MAP_LOCK:
        lk = _PATH_RLOCKS.get(canon_lock)
        if lk is None:
            lk = threading.RLock()
            _PATH_RLOCKS[canon_lock] = lk
        return lk


@contextmanager
def file_lock(target_path: str | Path, *, timeout: float = 15.0) -> Iterator[None]:
    """Cross-platform re-entrant file lock (per-path RLock + POSIX flock / Windows msvcrt.locking).

    Uses a persistent `<target>.lock` sidecar so atomic `os.replace()` on `<target>` never
    breaks inode-based locking. Safe for concurrent threads AND concurrent processes.
    """
    p = Path(target_path).expanduser()
    p.parent.mkdir(parents=True, exist_ok=True)
    lock_path = Path(f"{os.path.abspath(str(p))}.lock")
    canon_key = _canonical_path(lock_path)
    rlock = _get_path_rlock(canon_key)
    with rlock:
        depths = getattr(_LOCK_TLS, "depths", None)
        if depths is None:
            depths = {}
            _LOCK_TLS.depths = depths
        cur_depth = depths.get(canon_key, 0)
        if cur_depth > 0:
            depths[canon_key] = cur_depth + 1
            try:
                yield
            finally:
                depths[canon_key] = cur_depth
            return

        fh = open(lock_path, "a+b")
        locked = False
        try:
            deadline = time.monotonic() + max(0.5, float(timeout))
            if os.name == "nt":
                fh.seek(0, os.SEEK_END)
                if fh.tell() == 0:
                    fh.write(b"\x00")
                    fh.flush()
                while True:
                    fh.seek(0)
                    try:
                        msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out acquiring file lock: {lock_path}")
                        time.sleep(0.005)
            else:
                while True:
                    try:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        locked = True
                        break
                    except BlockingIOError:
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out acquiring file lock: {lock_path}")
                        time.sleep(0.005)
            depths[canon_key] = 1
            yield
        finally:
            depths.pop(canon_key, None)
            if locked:
                try:
                    if os.name == "nt":
                        fh.seek(0)
                        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
            try:
                fh.close()
            except OSError:
                pass
_MAX_PATHS = 2000
_MAX_HASHES = 2000
_MAX_SHINGLES_PER_DOC = 400
_MAX_TOTAL_SHINGLES = 8000
_SHINGLE_WINDOW = 6

_UNTRUSTED_EMAIL_TOOLS = frozenset({
    "read_email", "gmail_read", "mail_read", "imap_read", "outlook_read",
    "scan_email", "lumiel_scan_email", "fetch_email", "get_email", "open_email",
})
_UNTRUSTED_ATTACHMENT_TOOLS = frozenset({
    "read_attachment", "open_attachment", "download_attachment", "extract_attachment",
})
_UNTRUSTED_DOWNLOAD_TOOLS = frozenset({
    "read_download", "open_download", "download_file",
})
_UNTRUSTED_WEB_TOOLS = frozenset({
    "fetch", "webfetch", "web_fetch", "fetch_web", "http_get", "http_request",
    "read_url", "browse", "browser", "navigate", "search_web", "web_search",
    "scan_url", "lumiel_scan_url", "open_url", "get_url",
})

_EMAIL_PATH_SEGMENTS = frozenset({"inbox", "mail", "emails", "email", "maildir", "cur", "new", "eml"})
_ATTACHMENT_PATH_SEGMENTS = frozenset({"attachments", "attachment", "anexos", "anexo"})
_DOWNLOAD_PATH_SEGMENTS = frozenset({"downloads", "download", "incoming", "received", "quarantine", "quarentena"})
_UNTRUSTED_EMAIL_EXTS = frozenset({".eml", ".msg"})
_UNTRUSTED_EXTERNAL_SOURCES = frozenset({
    "email", "url", "html", "pdf", "office", "ics", "image", "media", "archive",
    "external", "untrusted", "download", "attachment", "web",
})

_URL_SCHEME_RE = re.compile(r"^(?:https?|ftp|wss?)://", re.IGNORECASE)
_WORD_RE = re.compile(r"[^\W_]+", re.UNICODE)

_AI_RULES_NAMES = frozenset({
    "claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules",
    ".clinerules", "skill.md", "mcp.json", ".mcp.json", "mcp_config.json",
    "copilot-instructions.md", "llms.txt", "llms-full.txt",
})
_CONFIG_FILE_NAMES = frozenset({
    ".bashrc", ".zshrc", ".profile", ".bash_profile", ".gitconfig", ".npmrc",
    ".pypirc", "settings.json", "tasks.json", "devcontainer.json",
    "pyproject.toml", "package.json", "makefile", "dockerfile",
    "config.json", "config.yaml", "config.yml", "config.toml",
    "desktop.ini",
})
_CONFIG_DIR_PARTS = frozenset({
    ".vscode", ".claude", ".cursor", ".github", ".devcontainer", ".ssh",
    ".git", ".hg", ".svn", ".aws", ".gnupg",
})
_MEMORY_DIR_PARTS = frozenset({
    "memory", "memories", "second_brain", "second-brain",
    ".chromadb", "chromadb", "chroma", "vector_store", "vectorstore", "vectors",
    "vector_db", "vectordb", "rag_index", "rag_store", "rag", "knowledge_base", "kb",
    "embeddings", ".obsidian", "obsidian", "obsidian_vault", "obsidian-vault", "vault",
    "lancedb", ".lancedb", "qdrant", "weaviate", "milvus", "pinecone",
    "drafts", "calendar", "calendars",
})
_MEMORY_FILE_NAMES = frozenset({"memory.md", "memories.md", "memory.json", "second_brain.md"})
_MEMORY_STORE_EXTS = frozenset({
    ".faiss", ".sqlite", ".sqlite3", ".db", ".index", ".chroma",
    ".lance", ".parquet", ".duckdb", ".vec", ".npy", ".pkl",
})
_PROVENANCE_SCHEMA_V2 = "lumiel_provenance_v2"
_PROVENANCE_V2_MARKER = "LUMIEL_PROVENANCE_V2"
_PROVENANCE_V2_PREFIX = "<!-- LUMIEL_PROVENANCE_V2 "
_PROVENANCE_V2_HEADER_MAX_CHARS = 16384
_PROVENANCE_V2_FILE_HEAD_BYTES = 20 * 1024
_PROVENANCE_V2_MAX_DEPTH = 8
_PROVENANCE_V2_MAX_NODES = 512
_PROVENANCE_BODY_KEYS = frozenset({
    "content", "text", "body", "document", "page_content",
    "chunk", "value", "markdown", "html", "data",
})
CONNECTOR_TARGET_KEYS = frozenset({
    "collection", "collections", "index", "namespace", "namespaces",
    "calendar_id", "repo", "issue_id", "issue_number", "pr_number",
    "draft_id", "page_id", "database_id", "key", "memory_id",
    "entity", "entities", "table", "tables", "bucket", "folder",
    "folder_id", "channel_id", "board_id", "project_id", "workspace_id",
    "sheet_id", "space_id", "dataset", "vault", "graph", "store",
    "owner", "branch",
})
_NON_READ_MUTATING_TOOL_RE = re.compile(
    r"(?:^|[_.\-/])(?:save|remember|upsert|ingest|index|store|persist|create|update|"
    r"append|insert|post|draft|publish|put|patch|schedule|book|add|archive|label|"
    r"flag|tag|move|merge|assign|invite|pin|record|log|sync|enqueue|mutate|set|"
    r"link|import|replace|close|approve|mark|star|remove|delete|unsubscribe|mute|"
    r"snooze|forward|reply|send|write|edit)(?:$|[_.\-/])",
    re.IGNORECASE,
)


def extract_connector_targets(
    obj: Any,
    *,
    max_depth: int = 12,
    max_items: int = 300,
) -> list[str]:
    """Recursively collect string targets under any key in `CONNECTOR_TARGET_KEYS`."""
    out: list[str] = []
    seen: set[str] = set()
    budget = [max_items]

    def _add(val: str) -> None:
        s = val.strip()
        if s and s not in seen and budget[0] > 0:
            seen.add(s)
            out.append(s)
            budget[0] -= 1

    def _walk(node: Any, *, under_target_key: bool = False, depth: int = 0) -> None:
        if depth > max_depth or budget[0] <= 0:
            return
        if isinstance(node, str):
            if under_target_key:
                _add(node)
            return
        if isinstance(node, (int, float)) and not isinstance(node, bool):
            if under_target_key:
                _add(str(node))
            return
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower()
                _walk(v, under_target_key=(under_target_key or kl in CONNECTOR_TARGET_KEYS), depth=depth + 1)
            return
        if isinstance(node, (list, tuple)):
            for item in node[:100]:
                _walk(item, under_target_key=under_target_key, depth=depth + 1)

    _walk(obj)
    return out
_PROTECTED_SECURITY_FILE_NAMES = frozenset({
    "pretool_hook.py", "posttool_hook.py", "agent_freeze.py",
    "session_guard.py", "containment.py", "trust_signing.py",
})
_SENSITIVE_TARGET_RE = re.compile(
    r"(?:^|[/\\])(?:\.env(?:\.|$)|\.ssh(?:[/\\]|$)|id_rsa|id_ed25519|authorized_keys|"
    r"credentials(?:\.[a-z0-9]+)?|secrets?\.[a-z0-9]+|"
    r"passwords?\.[a-z0-9]+|signing\.key|[^/\\]+\.(?:pem|key|p12|pfx|kdbx)\b|"
    r"\.aws[/\\]credentials|\.npmrc|\.pypirc|\.git-credentials|"
    r"kubeconfig|token\.json|service[-_]?account.*\.json)",
    re.IGNORECASE,
)
_EXECUTABLE_OR_CODE_EXTS = frozenset({
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".vbs",
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".php",
    ".pl", ".go", ".rs", ".c", ".cpp", ".h", ".java", ".cs", ".exe", ".dll",
    ".lnk", ".url", ".scf",
})
_SAFE_LOCAL_NOTE_EXTS = frozenset({".md", ".txt", ".rst", ".csv", ".tsv", ".log", ".org"})


def _resolve_raw_and_real(path: str | Path) -> tuple[Path, Path]:
    """Return `(abs_raw_path, symlink_resolved_real_path)` so neither CWD nor symlinks can evade checks."""
    raw_str = os.path.expanduser(str(path))
    abs_p = Path(os.path.abspath(raw_str))
    real_p = Path(os.path.realpath(str(abs_p)))
    return (abs_p, real_p)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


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


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path, max_bytes: int = 20 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    read_total = 0
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            read_total += len(chunk)
            if read_total > max_bytes:
                h.update(chunk[: max(0, max_bytes - (read_total - len(chunk)))])
                break
            h.update(chunk)
    return h.hexdigest()


_INVISIBLE_FORMAT_RE = re.compile(
    r"[\u00ad\u034f\u061c\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufeff\ufe00-\ufe0f\uffa0\U000e0000-\U000e007f]+"
)


def _strip_invisible_chars(text: str) -> str:
    """Remove zero-width/format/invisible/tag/variation-selector characters in O(N)."""
    if not text or not _INVISIBLE_FORMAT_RE.search(text):
        return text
    return _INVISIBLE_FORMAT_RE.sub("", text)


def _extract_shingles(text: str, window: int = _SHINGLE_WINDOW) -> list[str]:
    """Extract normalized rolling word-window fingerprints (16-hex SHA-256 prefixes)."""
    cleaned = _strip_invisible_chars(text or "")
    tokens = [w.lower() for w in _WORD_RE.findall(cleaned)]
    if not tokens:
        return []
    out: list[str] = []
    seen: set[str] = set()
    if len(tokens) < window:
        if len(tokens) >= 4:
            sig = hashlib.sha256(" ".join(tokens).encode("utf-8", errors="replace")).hexdigest()[:16]
            out.append(sig)
        return out
    for i in range(len(tokens) - window + 1):
        gram = " ".join(tokens[i : i + window])
        sig = hashlib.sha256(gram.encode("utf-8", errors="replace")).hexdigest()[:16]
        if sig not in seen:
            seen.add(sig)
            out.append(sig)
            if len(out) >= _MAX_SHINGLES_PER_DOC:
                break
    return out


def _try_load_optional_key(key_path: str | Path | None = None) -> bytes | None:
    try:
        resolved = resolve_key_path(key_path)
    except (OSError, RuntimeError):
        return None
    if not resolved.exists() or not resolved.is_file():
        return None
    try:
        return _load_signing_key(resolved)
    except (OSError, ValueError):
        return None


def _compute_store_hmac(store: dict[str, Any], key_bytes: bytes) -> str:
    payload = {k: v for k, v in store.items() if k != "store_hmac"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8", errors="replace")
    return hmac.new(key_bytes, b"lumiel_provenance_v1|" + canonical, hashlib.sha256).hexdigest()


def classify_untrusted_origin(
    *,
    tool_name: str = "",
    target: str = "",
    source_type: str = "",
    provenance_hit: bool = False,
) -> dict[str, Any]:
    """Determine whether an input originates from an ALWAYS-UNTRUSTED channel.

    Emails, attachments, downloaded files, web pages, and derived untrusted artifacts
    are ALWAYS untrusted even when the scanner verdict is ALLOW ("nothing found").
    """
    tname = (tool_name or "").strip().lower()
    tgt = (target or "").strip()
    stype = (source_type or "").strip().lower()

    if provenance_hit:
        return {"untrusted": True, "origin_kind": "derived_untrusted", "reason": "matched_provenance_ledger"}

    if _URL_SCHEME_RE.match(tgt) or tname in _UNTRUSTED_WEB_TOOLS:
        return {"untrusted": True, "origin_kind": "web", "reason": "web_origin_untrusted_by_default"}

    if tname in _UNTRUSTED_EMAIL_TOOLS or (
        ("email" in tname or "gmail" in tname or "mail_read" in tname)
        and not _NON_READ_MUTATING_TOOL_RE.search(tname)
    ):
        return {"untrusted": True, "origin_kind": "email", "reason": "email_origin_untrusted_by_default"}

    if tname in _UNTRUSTED_ATTACHMENT_TOOLS or "attachment" in tname or "anexo" in tname:
        return {"untrusted": True, "origin_kind": "attachment", "reason": "attachment_origin_untrusted_by_default"}

    if tname in _UNTRUSTED_DOWNLOAD_TOOLS:
        return {"untrusted": True, "origin_kind": "download", "reason": "download_origin_untrusted_by_default"}

    if tgt and not is_url_path(tgt):
        for cand_str in expand_path_candidates(tgt):
            info = normalize_cross_os_path(cand_str)
            segs_low = [s.lower() for s in info["segments"]]
            parts_low = set(segs_low)
            name_low = info["basename"].lower()
            ext = f".{name_low.rsplit('.', 1)[1]}" if "." in name_low and not name_low.startswith(".") else ""
            if ext in _UNTRUSTED_EMAIL_EXTS or bool(parts_low & _EMAIL_PATH_SEGMENTS):
                return {"untrusted": True, "origin_kind": "email", "reason": "email_path_or_ext_untrusted_by_default"}
            if bool(parts_low & _ATTACHMENT_PATH_SEGMENTS):
                return {"untrusted": True, "origin_kind": "attachment", "reason": "attachment_path_untrusted_by_default"}
            if bool(parts_low & _DOWNLOAD_PATH_SEGMENTS):
                return {"untrusted": True, "origin_kind": "download", "reason": "download_path_untrusted_by_default"}

    if stype in _UNTRUSTED_EXTERNAL_SOURCES:
        return {"untrusted": True, "origin_kind": stype, "reason": f"source_type_{stype}_untrusted_by_default"}

    return {"untrusted": False, "origin_kind": "local_workspace", "reason": "not_external_origin"}


def _compute_provenance_v2_hmac(envelope: dict[str, Any], key_bytes: bytes) -> str:
    fields = {
        "schema": envelope.get("schema"),
        "trust_level": envelope.get("trust_level"),
        "content_sha256": envelope.get("content_sha256"),
        "origin_kind": envelope.get("origin_kind"),
        "source_ref": envelope.get("source_ref"),
        "derived_from": envelope.get("derived_from", []),
        "ts_utc": envelope.get("ts_utc"),
    }
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8", errors="replace")
    return hmac.new(key_bytes, b"lumiel_provenance_v2|" + canonical, hashlib.sha256).hexdigest()


def wrap_with_provenance_metadata(
    content: str | bytes,
    *,
    origin_kind: str = "external",
    source_ref: str = "",
    derived_from: list[str] | None = None,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Wrap content in a signed `lumiel_provenance_v2` UNTRUSTED metadata envelope."""
    raw_bytes = content.encode("utf-8", errors="replace") if isinstance(content, str) else bytes(content)
    content_sha = _sha256_bytes(raw_bytes)
    safe_ref = _sanitize_input_ref(str(source_ref or origin_kind))[:160]
    env: dict[str, Any] = {
        "schema": _PROVENANCE_SCHEMA_V2,
        "trust_level": "UNTRUSTED",
        "content_sha256": content_sha,
        "origin_kind": str(origin_kind or "external")[:64],
        "source_ref": safe_ref,
        "derived_from": [str(x)[:120] for x in (derived_from or [])[:10]],
        "ts_utc": _utc_now(),
    }
    key_bytes = _try_load_optional_key(key_path)
    if key_bytes is not None:
        env["provenance_hmac"] = _compute_provenance_v2_hmac(env, key_bytes)
    return env


def embed_provenance_envelope(
    text: str,
    *,
    origin_kind: str = "external",
    source_ref: str = "",
    derived_from: list[str] | None = None,
    key_path: str | Path | None = None,
) -> str:
    """Prepend a signed `<!-- LUMIEL_PROVENANCE_V2 {...} -->` header to stored text/RAG chunks."""
    body = str(text or "")
    env = wrap_with_provenance_metadata(
        body,
        origin_kind=origin_kind,
        source_ref=source_ref,
        derived_from=derived_from,
        key_path=key_path,
    )
    payload_json = json.dumps(env, sort_keys=True, separators=(",", ":"), ensure_ascii=False).replace("-->", r"--\u003e")
    header = f"{_PROVENANCE_V2_PREFIX}{payload_json} -->\n"
    return header + body


def _sha256_matches_with_crlf(body_text: str, expected_sha: str) -> bool:
    raw = body_text.encode("utf-8", errors="replace")
    if hmac.compare_digest(_sha256_bytes(raw), expected_sha):
        return True
    if "\r\n" in body_text:
        lf_raw = body_text.replace("\r\n", "\n").encode("utf-8", errors="replace")
        if hmac.compare_digest(_sha256_bytes(lf_raw), expected_sha):
            return True
    return False


def _parse_provenance_header_linear(text: str) -> dict[str, Any]:
    """Strictly O(N) `str.find` parser anchored at offset 0 (after optional UTF-8 BOM)."""
    if _PROVENANCE_V2_MARKER not in text:
        return {"has_metadata": False}
    start_text = text[1:] if text.startswith("\ufeff") else text
    if not start_text.startswith(_PROVENANCE_V2_PREFIX):
        return {
            "has_metadata": True,
            "untrusted": True,
            "tampered": True,
            "reason": "provenance_header_misplaced_or_duplicated",
        }
    p_len = len(_PROVENANCE_V2_PREFIX)
    search_end = min(len(start_text), p_len + _PROVENANCE_V2_HEADER_MAX_CHARS)
    end_idx = start_text.find("-->", p_len, search_end)
    if end_idx == -1:
        return {
            "has_metadata": True,
            "untrusted": True,
            "tampered": True,
            "reason": "malformed_provenance_v2_header",
        }
    after_idx = end_idx + 3
    if start_text.find(_PROVENANCE_V2_MARKER, after_idx) != -1:
        return {
            "has_metadata": True,
            "untrusted": True,
            "tampered": True,
            "reason": "provenance_header_misplaced_or_duplicated",
        }
    json_blob = start_text[p_len:end_idx].strip()
    try:
        parsed = json.loads(json_blob)
    except json.JSONDecodeError:
        return {
            "has_metadata": True,
            "untrusted": True,
            "tampered": True,
            "reason": "invalid_provenance_v2_json",
        }
    if not isinstance(parsed, dict) or parsed.get("schema") != _PROVENANCE_SCHEMA_V2:
        return {
            "has_metadata": True,
            "untrusted": True,
            "tampered": True,
            "reason": "invalid_provenance_v2_schema",
        }
    after = start_text[after_idx:]
    if after.startswith("\r\n"):
        after = after[2:]
    elif after.startswith("\n"):
        after = after[1:]
    return {"has_metadata": True, "tampered": False, "env": parsed, "body_text": after}


def _verify_single_provenance_env(
    env: dict[str, Any],
    body_candidates: list[str],
    key_bytes: bytes | None,
    *,
    body_sha_override_ok: bool = False,
) -> dict[str, Any]:
    # Check trust_level strictly
    if str(env.get("trust_level") or "") != "UNTRUSTED":
        return {
            "has_metadata": True,
            "untrusted": True,
            "tampered": True,
            "origin_kind": str(env.get("origin_kind") or "external"),
            "source_ref": str(env.get("source_ref") or ""),
            "reason": "provenance_trust_level_tampered",
        }

    # Check content SHA-256 against ALL candidate body strings
    expected_sha = str(env.get("content_sha256") or "")
    if expected_sha and not body_sha_override_ok:
        for body_text in body_candidates:
            if not _sha256_matches_with_crlf(body_text, expected_sha):
                return {
                    "has_metadata": True,
                    "untrusted": True,
                    "tampered": True,
                    "origin_kind": str(env.get("origin_kind") or "external"),
                    "source_ref": str(env.get("source_ref") or ""),
                    "reason": "provenance_content_sha256_mismatch",
                }

    # Check HMAC whenever present OR whenever signing key is available
    stored_hmac = env.get("provenance_hmac")
    if stored_hmac is not None:
        if not isinstance(stored_hmac, str) or key_bytes is None:
            return {
                "has_metadata": True,
                "untrusted": True,
                "tampered": True,
                "origin_kind": str(env.get("origin_kind") or "external"),
                "source_ref": str(env.get("source_ref") or ""),
                "reason": "provenance_hmac_key_unavailable",
            }
        expected_hmac = _compute_provenance_v2_hmac(env, key_bytes)
        if not hmac.compare_digest(stored_hmac, expected_hmac):
            return {
                "has_metadata": True,
                "untrusted": True,
                "tampered": True,
                "origin_kind": str(env.get("origin_kind") or "external"),
                "source_ref": str(env.get("source_ref") or ""),
                "reason": "provenance_hmac_mismatch",
            }
    elif key_bytes is not None:
        return {
            "has_metadata": True,
            "untrusted": True,
            "tampered": True,
            "origin_kind": str(env.get("origin_kind") or "external"),
            "source_ref": str(env.get("source_ref") or ""),
            "reason": "provenance_hmac_stripped",
        }

    return {
        "has_metadata": True,
        "untrusted": True,
        "tampered": False,
        "origin_kind": str(env.get("origin_kind") or "external"),
        "source_ref": str(env.get("source_ref") or ""),
        "derived_from": list(env.get("derived_from") or []),
        "content_sha256": expected_sha,
    }


def extract_and_verify_provenance_metadata(
    payload: Any,
    *,
    key_path: str | Path | None = None,
    _depth: int = 0,
    _budget: list[int] | None = None,
) -> dict[str, Any]:
    """Recursively extract and cryptographically verify `lumiel_provenance_v2` metadata.

    Walks nested dicts/lists (bounded depth <= 8, nodes <= 512) and string headers
    anchored strictly at position 0 (allowing only optional UTF-8 BOM).
    Fails closed (`tampered=True`, `untrusted=True`) on any misplaced/duplicate marker,
    modified `trust_level`/`origin_kind`/fields, body SHA-256 mismatch, or stripped HMAC.
    """
    key_bytes = _try_load_optional_key(key_path)
    budget = _budget if _budget is not None else [_PROVENANCE_V2_MAX_NODES]
    first_valid: list[dict[str, Any] | None] = [None]

    def _record(res: dict[str, Any]) -> dict[str, Any] | None:
        if not res.get("has_metadata"):
            return None
        if res.get("tampered"):
            return res
        if first_valid[0] is None:
            first_valid[0] = res
        return None

    def _walk(node: Any, *, inherited_bodies: list[str], depth: int) -> dict[str, Any] | None:
        if depth > _PROVENANCE_V2_MAX_DEPTH or budget[0] <= 0:
            return None
        budget[0] -= 1

        if isinstance(node, str):
            if _PROVENANCE_V2_MARKER not in node:
                return None
            parsed = _parse_provenance_header_linear(node)
            if not parsed.get("has_metadata"):
                return None
            if parsed.get("tampered"):
                return parsed
            ver = _verify_single_provenance_env(parsed["env"], [parsed["body_text"]], key_bytes)
            return _record(ver)

        if isinstance(node, dict):
            own_bodies = [
                v for k, v in node.items()
                if str(k).lower() in _PROVENANCE_BODY_KEYS and isinstance(v, str)
            ]
            effective_bodies = own_bodies if own_bodies else inherited_bodies

            if node.get("schema") == _PROVENANCE_SCHEMA_V2:
                tampered_hit = _record(_verify_single_provenance_env(node, effective_bodies, key_bytes))
                if tampered_hit is not None:
                    return tampered_hit
                return None

            meta_keys = ("provenance_metadata", "lumiel_provenance_v2", "provenance", "metadata")
            for k, v in node.items():
                kl = str(k).lower()
                if kl in meta_keys and isinstance(v, dict):
                    hit = _walk(v, inherited_bodies=effective_bodies, depth=depth + 1)
                else:
                    hit = _walk(v, inherited_bodies=[], depth=depth + 1)
                if hit is not None:
                    return hit
            return None

        if isinstance(node, (list, tuple)):
            for item in node:
                if budget[0] <= 0:
                    break
                hit = _walk(item, inherited_bodies=[], depth=depth + 1)
                if hit is not None:
                    return hit
            return None

        return None

    tampered = _walk(payload, inherited_bodies=[], depth=_depth)
    if tampered is not None:
        return tampered
    if first_valid[0] is not None:
        return first_valid[0]
    return {"has_metadata": False, "untrusted": False, "tampered": False}


def _verify_file_provenance_header_streaming(
    path: Path,
    *,
    key_path: str | Path | None = None,
    max_body_bytes: int = 20 * 1024 * 1024,
) -> dict[str, Any] | None:
    """Stream-verify an embedded `lumiel_provenance_v2` header on disk without 512 KB truncation.

    Supports files > 512 KB (up to `max_body_bytes`), checks duplicate markers across
    chunk boundaries, and accepts exact or CRLF->LF-normalized SHA-256 digests.
    """
    marker_b = _PROVENANCE_V2_MARKER.encode("ascii")
    prefix_b = _PROVENANCE_V2_PREFIX.encode("ascii")
    bom_b = b"\xef\xbb\xbf"
    try:
        with path.open("rb") as fh:
            head_b = fh.read(_PROVENANCE_V2_FILE_HEAD_BYTES)
            if not head_b:
                return None
            off = len(bom_b) if head_b.startswith(bom_b) else 0
            if not head_b[off:].startswith(prefix_b):
                if marker_b in head_b:
                    return {
                        "has_metadata": True,
                        "untrusted": True,
                        "tampered": True,
                        "reason": "provenance_header_misplaced_or_duplicated",
                    }
                return None

            p_start = off + len(prefix_b)
            search_end = min(len(head_b), p_start + _PROVENANCE_V2_HEADER_MAX_CHARS)
            end_idx = head_b.find(b"-->", p_start, search_end)
            if end_idx == -1:
                return {
                    "has_metadata": True,
                    "untrusted": True,
                    "tampered": True,
                    "reason": "malformed_provenance_v2_header",
                }
            json_raw = head_b[p_start:end_idx].strip()
            try:
                parsed = json.loads(json_raw.decode("utf-8", errors="strict"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return {
                    "has_metadata": True,
                    "untrusted": True,
                    "tampered": True,
                    "reason": "invalid_provenance_v2_json",
                }
            if not isinstance(parsed, dict) or parsed.get("schema") != _PROVENANCE_SCHEMA_V2:
                return {
                    "has_metadata": True,
                    "untrusted": True,
                    "tampered": True,
                    "reason": "invalid_provenance_v2_schema",
                }

            after_idx = end_idx + 3
            if head_b[after_idx : after_idx + 2] == b"\r\n":
                after_idx += 2
            elif head_b[after_idx : after_idx + 1] == b"\n":
                after_idx += 1

            h_exact = hashlib.sha256()
            h_lf = hashlib.sha256()
            carry_cr = False
            overlap = b""
            total_body = 0
            tail_len = len(marker_b) - 1

            def _feed(chunk: bytes) -> bool:
                nonlocal carry_cr, overlap, total_body
                if not chunk:
                    return True
                scan_buf = overlap + chunk
                if marker_b in scan_buf:
                    return False
                overlap = scan_buf[-tail_len:] if len(scan_buf) >= tail_len else scan_buf
                if total_body + len(chunk) > max_body_bytes:
                    chunk = chunk[: max(0, max_body_bytes - total_body)]
                total_body += len(chunk)
                h_exact.update(chunk)
                buf = (b"\r" + chunk) if carry_cr else chunk
                if buf.endswith(b"\r"):
                    carry_cr = True
                    buf = buf[:-1]
                else:
                    carry_cr = False
                if b"\r\n" in buf:
                    h_lf.update(buf.replace(b"\r\n", b"\n"))
                else:
                    h_lf.update(buf)
                return total_body <= max_body_bytes

            if not _feed(head_b[after_idx:]):
                return {
                    "has_metadata": True,
                    "untrusted": True,
                    "tampered": True,
                    "reason": "provenance_header_misplaced_or_duplicated",
                }
            while True:
                blk = fh.read(65536)
                if not blk:
                    break
                if not _feed(blk):
                    return {
                        "has_metadata": True,
                        "untrusted": True,
                        "tampered": True,
                        "reason": "provenance_header_misplaced_or_duplicated",
                    }
                if total_body >= max_body_bytes:
                    # Still scan remaining chunks for duplicate header markers up to EOF?
                    # Only fail on SHA-256 mismatch below if file exceeded max_body_bytes.
                    break
            if carry_cr:
                h_lf.update(b"\r")
    except OSError:
        return None

    key_bytes = _try_load_optional_key(key_path)
    expected_sha = str(parsed.get("content_sha256") or "")
    sha_ok = True
    if expected_sha:
        sha_exact = h_exact.hexdigest()
        sha_lf = h_lf.hexdigest()
        sha_ok = hmac.compare_digest(sha_exact, expected_sha) or hmac.compare_digest(sha_lf, expected_sha)
    if not sha_ok:
        return {
            "has_metadata": True,
            "untrusted": True,
            "tampered": True,
            "origin_kind": str(parsed.get("origin_kind") or "external"),
            "source_ref": str(parsed.get("source_ref") or ""),
            "reason": "provenance_content_sha256_mismatch",
        }
    return _verify_single_provenance_env(parsed, [], key_bytes, body_sha_override_ok=True)


def classify_target_write_risk(path: str | Path) -> str:
    """Classify a filesystem write target as `rules_write`, `memory_write`, `config_write`,
    `code_write`, or `local_note_write`, checking raw, cross-OS normalized (ADS/trailing-dot/8.3),
    and symlink-resolved absolute paths."""
    norm_candidates = expand_path_candidates(path)
    raw_p, real_p = _resolve_raw_and_real(path)
    for extra in (str(raw_p), str(real_p)):
        norm_extra = normalize_cross_os_path(extra)["normalized"]
        if norm_extra and norm_extra not in norm_candidates:
            norm_candidates.append(norm_extra)

    parsed_candidates: list[tuple[str, str, set[str], str]] = []
    for cand in norm_candidates:
        info = normalize_cross_os_path(cand)
        p_str = info["normalized"] or cand
        segs_low = [s.lower() for s in info["segments"]]
        name_low = info["basename"].lower() if info["basename"] else (segs_low[-1] if segs_low else "")
        parts_low = set(segs_low)
        ext = f".{name_low.rsplit('.', 1)[1]}" if ("." in name_low and name_low != "." and not name_low.endswith(".")) else ""
        if name_low.startswith(".") and name_low.count(".") == 1:
            ext = ""
        parsed_candidates.append((p_str, name_low, parts_low, ext))

    # Check highest-risk categories across ALL normalized & symlink-resolved targets first
    for p_str, name_low, parts_low, ext in parsed_candidates:
        cursor_dir = ".cursor" in parts_low or any(matches_8dot3_protected(s, (".cursor",)) for s in parts_low)
        if (
            name_low in _AI_RULES_NAMES
            or matches_8dot3_protected(name_low, _AI_RULES_NAMES) is not None
            or ext == ".mdc"
            or (cursor_dir and "rules" in parts_low)
        ):
            return "rules_write"
        if name_low in _PROTECTED_SECURITY_FILE_NAMES or matches_8dot3_protected(name_low, _PROTECTED_SECURITY_FILE_NAMES) is not None:
            return "config_write"
        if _SENSITIVE_TARGET_RE.search(p_str):
            return "config_write"
        if (
            name_low in _MEMORY_FILE_NAMES
            or matches_8dot3_protected(name_low, _MEMORY_FILE_NAMES) is not None
            or ext in _MEMORY_STORE_EXTS
            or bool(parts_low & _MEMORY_DIR_PARTS)
        ):
            return "memory_write"
        if (
            name_low in _CONFIG_FILE_NAMES
            or matches_8dot3_protected(name_low, _CONFIG_FILE_NAMES) is not None
            or bool(parts_low & _CONFIG_DIR_PARTS)
            or any(matches_8dot3_protected(s, _CONFIG_DIR_PARTS) is not None for s in parts_low)
            or name_low.startswith(".")
        ):
            return "config_write"

    for _, _, _, ext in parsed_candidates:
        if not ext or ext in _EXECUTABLE_OR_CODE_EXTS:
            return "code_write"
        if ext not in _SAFE_LOCAL_NOTE_EXTS:
            return "code_write"

    return "local_note_write"


def new_provenance_store() -> dict[str, Any]:
    return {
        "version": 1,
        "untrusted_paths": {},
        "untrusted_hashes": {},
        "untrusted_shingles": {},
        "cleared_paths": {},
        "corrupted": False,
    }


def load_provenance_store(
    store_path: str | Path | None = None,
    *,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Load the persistent provenance ledger. Fails closed (`corrupted=True`) if tampered or invalid."""
    if not store_path:
        return new_provenance_store()
    p = Path(store_path)
    if not p.exists():
        return new_provenance_store()
    try:
        with _PROVENANCE_LOCK:
            raw = p.read_text(encoding="utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Store root must be a dict")
        if not isinstance(data.get("untrusted_paths"), dict) or not isinstance(data.get("untrusted_hashes"), dict):
            raise ValueError("Store missing required dicts")
        if not isinstance(data.get("untrusted_shingles"), dict) or not isinstance(data.get("cleared_paths"), dict):
            raise ValueError("Store missing required shingle/clearance dicts")
        key_bytes = _try_load_optional_key(key_path)
        stored_hmac = data.get("store_hmac")
        if stored_hmac is not None:
            if not isinstance(stored_hmac, str) or key_bytes is None:
                raise ValueError("Store HMAC present but signing key unavailable or invalid HMAC type")
            expected = _compute_store_hmac(data, key_bytes)
            if not hmac.compare_digest(stored_hmac, expected):
                raise ValueError("Store HMAC mismatch (possible tampering)")
        elif key_bytes is not None:
            raise ValueError("Signing key available but provenance store lacks store_hmac")
        data["corrupted"] = False
        return data
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError):
        st = new_provenance_store()
        st["corrupted"] = True
        return st


def save_provenance_store(
    store: dict[str, Any],
    store_path: str | Path,
    *,
    key_path: str | Path | None = None,
) -> None:
    """Persist provenance ledger atomically (NTFS-safe retries + optional HMAC + 0600 POSIX)."""
    p = Path(store_path)
    to_save = {k: v for k, v in store.items() if k not in ("corrupted", "store_hmac")}
    # Bound sizes deterministically (keep newest entries)
    for field, cap in (
        ("untrusted_paths", _MAX_PATHS),
        ("untrusted_hashes", _MAX_HASHES),
        ("untrusted_shingles", _MAX_TOTAL_SHINGLES),
    ):
        d = to_save.get(field)
        if isinstance(d, dict) and len(d) > cap:
            keys = list(d.keys())[-cap:]
            to_save[field] = {k: d[k] for k in keys}

    key_bytes = _try_load_optional_key(key_path)
    if key_bytes is not None:
        to_save["store_hmac"] = _compute_store_hmac(to_save, key_bytes)

    with file_lock(p):
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = new_file(str(p.parent), f".{p.name}.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(to_save, indent=2, ensure_ascii=False))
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


def record_untrusted_artifact(
    target: str | Path,
    *,
    origin_kind: str = "external",
    content: str | bytes | None = None,
    store_path: str | Path | None = None,
    key_path: str | Path | None = None,
    derived_from: list[str] | None = None,
) -> dict[str, Any]:
    """Record an untrusted file, URL, or text blob into the persistent provenance ledger (lock-protected)."""
    if not store_path:
        return {"recorded": False, "reason": "no_store_path"}
    with file_lock(store_path):
        store = load_provenance_store(store_path, key_path=key_path)
        if store.get("corrupted"):
            raise ValueError("Provenance store is corrupted or tampered; refusing to overwrite.")

        ts = _utc_now()
        tgt_str = str(target or "").strip()
        is_url = bool(_URL_SCHEME_RE.match(tgt_str))
        canon = tgt_str if is_url else (_canonical_path(tgt_str) if tgt_str else "")
        sha = ""
        text_for_shingles = ""

        if content is not None:
            raw_bytes = content.encode("utf-8", errors="replace") if isinstance(content, str) else bytes(content)
            sha = _sha256_bytes(raw_bytes)
            text_for_shingles = content if isinstance(content, str) else raw_bytes.decode("utf-8", errors="ignore")
        elif canon and not is_url:
            p_obj = Path(tgt_str)
            if p_obj.exists() and p_obj.is_file():
                sha = _sha256_file(p_obj)
                try:
                    raw_sample = p_obj.read_bytes()[:512_000]
                    if b"\x00" not in raw_sample[:512]:
                        text_for_shingles = raw_sample.decode("utf-8", errors="ignore")
                except OSError:
                    pass

        label = _sanitize_input_ref(tgt_str or origin_kind)[:120]
        lineage = list(derived_from or [])[:10]
        if canon:
            store["untrusted_paths"][canon] = {
                "origin_kind": origin_kind,
                "sha256": sha,
                "label": label,
                "derived_from": lineage,
                "ts_utc": ts,
            }
            # Any re-recording invalidates a prior clearance on the same path
            store["cleared_paths"].pop(canon, None)
        if sha:
            store["untrusted_hashes"][sha] = {
                "origin_kind": origin_kind,
                "label": label,
                "derived_from": lineage,
                "ts_utc": ts,
            }
        shingles = _extract_shingles(text_for_shingles)
        for sig in shingles:
            store["untrusted_shingles"][sig] = origin_kind

        save_provenance_store(store, store_path, key_path=key_path)
    return {
        "recorded": True,
        "canonical_path": canon,
        "sha256": sha,
        "shingles_recorded": len(shingles),
        "origin_kind": origin_kind,
    }


def record_derived_artifact(
    dest_path: str | Path,
    *,
    content: str | bytes | None = None,
    taint_sources: list[dict[str, Any]] | list[str] | None = None,
    store_path: str | Path | None = None,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Propagate untrusted provenance to a copy, note, or summary created while a session is tainted."""
    parents: list[str] = []
    for src in (taint_sources or [])[-5:]:
        if isinstance(src, dict):
            parents.append(str(src.get("source_label") or src.get("tool") or "untrusted"))
        else:
            parents.append(str(src))
    return record_untrusted_artifact(
        dest_path,
        origin_kind="derived_untrusted",
        content=content,
        store_path=store_path,
        key_path=key_path,
        derived_from=parents or ["tainted_session"],
    )


def verify_artifact_provenance(
    target: str | Path,
    *,
    content: str | bytes | None = None,
    store_path: str | Path | None = None,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Check whether a file, copy, note, summary, or URL carries the UNTRUSTED mark."""
    tgt_str = str(target or "").strip()
    is_url = bool(_URL_SCHEME_RE.match(tgt_str))
    canon = tgt_str if is_url else (_canonical_path(tgt_str) if tgt_str else "")

    store = load_provenance_store(store_path, key_path=key_path) if store_path else new_provenance_store()
    if store.get("corrupted"):
        return {
            "untrusted": True,
            "corrupted_store": True,
            "match_type": "corrupted_provenance_store",
            "reason": "Provenance store exists but is corrupted or tampered; failing closed.",
        }

    sha = ""
    text_sample = ""
    file_meta_chk: dict[str, Any] | None = None
    if content is not None:
        raw_b = content.encode("utf-8", errors="replace") if isinstance(content, str) else bytes(content)
        sha = _sha256_bytes(raw_b)
        text_sample = content if isinstance(content, str) else raw_b.decode("utf-8", errors="ignore")
    elif canon and not is_url:
        p_obj = Path(tgt_str)
        if p_obj.exists() and p_obj.is_file():
            sha = _sha256_file(p_obj)
            file_meta_chk = _verify_file_provenance_header_streaming(p_obj, key_path=key_path)
            if file_meta_chk is None:
                try:
                    raw_b = p_obj.read_bytes()[:512_000]
                    if b"\x00" not in raw_b[:512]:
                        text_sample = raw_b.decode("utf-8", errors="ignore")
                except OSError:
                    pass

    # 0. Embedded signed `lumiel_provenance_v2` metadata check (cross-session anti-laundering!)
    if file_meta_chk is not None and file_meta_chk.get("has_metadata"):
        meta_chk = file_meta_chk
    elif text_sample and _PROVENANCE_V2_MARKER in text_sample:
        meta_chk = extract_and_verify_provenance_metadata(text_sample, key_path=key_path)
    else:
        meta_chk = None
    if meta_chk is not None and meta_chk.get("has_metadata"):
        if meta_chk.get("tampered"):
            return {
                "untrusted": True,
                "tampered_provenance_metadata": True,
                "match_type": "tampered_provenance_metadata",
                "origin_kind": meta_chk.get("origin_kind", "external"),
                "reason": meta_chk.get("reason", "provenance_metadata_tampered"),
                "sha256": sha,
            }
        return {
            "untrusted": True,
            "tampered_provenance_metadata": False,
            "match_type": "signed_provenance_metadata",
            "origin_kind": meta_chk.get("origin_kind", "external"),
            "derived_from": meta_chk.get("derived_from", []),
            "sha256": sha,
        }

    # 1. Explicit human clearance (valid ONLY if current SHA-256 still matches cleared SHA-256!)
    cleared_rec = store.get("cleared_paths", {}).get(canon) if canon else None
    if isinstance(cleared_rec, dict):
        cleared_sha = str(cleared_rec.get("sha256") or "")
        if cleared_sha and sha and hmac.compare_digest(cleared_sha, sha):
            return {
                "untrusted": False,
                "cleared": True,
                "match_type": "human_trust_cleared",
                "reason": str(cleared_rec.get("reason") or "human_verified"),
                "sha256": sha,
            }
        return {
            "untrusted": True,
            "cleared": False,
            "match_type": "cleared_file_modified",
            "reason": "Previously human-cleared file was modified; untrusted mark restored.",
            "sha256": sha,
        }

    # 2. Direct path match in provenance ledger (incl. derived notes/summaries/copies)
    if canon and canon in store.get("untrusted_paths", {}):
        rec = store["untrusted_paths"][canon]
        return {
            "untrusted": True,
            "match_type": "path",
            "origin_kind": rec.get("origin_kind", "untrusted"),
            "derived_from": rec.get("derived_from", []),
            "sha256": sha,
        }

    # 3. Exact copy match by SHA-256 anywhere on disk
    if sha and sha in store.get("untrusted_hashes", {}):
        rec = store["untrusted_hashes"][sha]
        return {
            "untrusted": True,
            "match_type": "sha256_copy",
            "origin_kind": rec.get("origin_kind", "untrusted"),
            "derived_from": rec.get("derived_from", []),
            "sha256": sha,
        }

    # 4. Partial excerpt / summary match via rolling 6-word shingles
    shingle_map = store.get("untrusted_shingles", {})
    if shingle_map and text_sample:
        cand_shingles = _extract_shingles(text_sample)
        hits = [s for s in cand_shingles if s in shingle_map]
        word_count = len(_WORD_RE.findall(_strip_invisible_chars(text_sample)))
        min_hits = 1 if word_count <= 12 else 2
        if len(hits) >= min_hits:
            return {
                "untrusted": True,
                "match_type": "shingle_excerpt",
                "origin_kind": shingle_map[hits[0]],
                "shingle_hits": len(hits),
                "sha256": sha,
            }

    # 5. Origin-based untrusted classification (email, attachment, download, web — checks raw + realpath)
    orig = classify_untrusted_origin(target=canon or tgt_str)
    if not orig["untrusted"] and tgt_str and tgt_str != canon:
        orig = classify_untrusted_origin(target=tgt_str)
    if orig["untrusted"]:
        return {
            "untrusted": True,
            "match_type": "origin_rule",
            "origin_kind": orig["origin_kind"],
            "reason": orig["reason"],
            "sha256": sha,
        }

    return {"untrusted": False, "match_type": "none", "origin_kind": "local_workspace", "sha256": sha}


def clear_untrusted_mark(
    target: str | Path,
    *,
    store_path: str | Path,
    key_path: str | Path | None = None,
    reason: str = "human_verified",
) -> dict[str, Any]:
    """Explicit HUMAN-ONLY removal of the UNTRUSTED mark for a local file, bound to its exact SHA-256."""
    p = Path(target).expanduser()
    if not p.exists() or not p.is_file():
        raise FileNotFoundError(f"Cannot clear untrusted mark for non-existent file: {p}")
    with file_lock(store_path):
        store = load_provenance_store(store_path, key_path=key_path)
        if store.get("corrupted"):
            raise ValueError("Provenance store is corrupted or tampered; refusing to modify.")
        canon = _canonical_path(p)
        sha = _sha256_file(p)
        ts = _utc_now()
        store["untrusted_paths"].pop(canon, None)
        store["cleared_paths"][canon] = {
            "sha256": sha,
            "reason": str(reason or "human_verified")[:160],
            "cleared_at_utc": ts,
        }
        save_provenance_store(store, store_path, key_path=key_path)
    return {
        "status": "TRUST_CLEARED_FOR_EXACT_HASH",
        "path": canon,
        "sha256": sha,
        "cleared_at_utc": ts,
        "reason": str(reason or "human_verified")[:160],
    }


def _normalize_approval_target(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    if _URL_SCHEME_RE.match(raw) or "@" in raw:
        return raw.lower()
    if "/" in raw or "\\" in raw or Path(raw).exists():
        return _canonical_path(raw)
    return raw.lower()


def _compute_ticket_hmac(ticket: dict[str, Any], key_bytes: bytes) -> str:
    msg = (
        f"lumiel_approval_v1|{ticket['ticket_id']}|{ticket['tool']}|"
        f"{ticket['target_norm']}|{ticket['expires_at_epoch']}|{int(bool(ticket.get('single_use', True)))}"
    ).encode("utf-8", errors="replace")
    return hmac.new(key_bytes, msg, hashlib.sha256).hexdigest()


def issue_human_approval(
    state_path: str | Path,
    *,
    tool: str,
    target: str,
    reason: str = "human_approved_action",
    ttl_seconds: int = 900,
    single_use: bool = True,
    key_path: str | Path | None = None,
    totp_code: str | None = None,
    totp_path: str | Path | None = None,
) -> dict[str, Any]:
    """Issue an out-of-band human approval ticket (tool + target bound, single-use) outside the LLM."""
    from .session_guard import load_session_state, save_session_state
    from .totp_auth import enforce_totp_if_configured

    enforce_totp_if_configured(totp_code, totp_path=totp_path, action="issue_human_approval")
    p = Path(state_path).expanduser()
    tool_norm = (tool or "").strip().lower()
    target_norm = _normalize_approval_target(target)
    if not tool_norm or not target_norm:
        raise ValueError("Human approval requires both non-empty `tool` and `target`.")
    with file_lock(p):
        st = load_session_state(p, key_path=key_path)
        if st.get("corrupted_state"):
            raise ValueError("Refusing to issue approval into a corrupted session state.")
        now = int(time.time())
        ticket: dict[str, Any] = {
            "ticket_id": secrets.token_hex(12),
            "tool": tool_norm,
            "target": target.strip(),
            "target_norm": target_norm,
            "single_use": bool(single_use),
            "used": False,
            "created_at_utc": _utc_now(),
            "expires_at_epoch": now + max(30, int(ttl_seconds)),
            "reason": str(reason or "human_approved_action")[:160],
        }
        key_bytes = _try_load_optional_key(key_path)
        if key_bytes is not None:
            ticket["ticket_hmac"] = _compute_ticket_hmac(ticket, key_bytes)

        approvals = st.setdefault("human_approvals", [])
        approvals.append(ticket)
        if len(approvals) > 50:
            del approvals[:-50]
        save_session_state(st, p, key_path=key_path)
    return {
        "status": "APPROVED_OUT_OF_BAND",
        "ticket_id": ticket["ticket_id"],
        "tool": tool_norm,
        "target": ticket["target"],
        "single_use": ticket["single_use"],
        "hmac_protected": "ticket_hmac" in ticket,
        "expires_at_epoch": ticket["expires_at_epoch"],
    }


def consume_human_approval(
    state: dict[str, Any],
    *,
    tool: str,
    target: str,
    key_path: str | Path | None = None,
    state_path: str | Path | None = None,
) -> tuple[bool, dict[str, Any] | None]:
    """Verify and consume a matching human approval ticket (exact tool + target, unexpired, HMAC-checked).

    When `state_path` is provided, performs an atomic lock-protected load->consume->save transaction
    on disk so concurrent callers can never double-spend a single-use ticket.
    """
    if state_path is not None:
        from .session_guard import load_session_state, save_session_state

        with file_lock(state_path):
            disk_state = load_session_state(state_path, key_path=key_path)
            if disk_state.get("corrupted_state"):
                return (False, None)
            ok, ticket = consume_human_approval(
                disk_state, tool=tool, target=target, key_path=key_path, state_path=None
            )
            if ok:
                save_session_state(disk_state, state_path, key_path=key_path)
                state["human_approvals"] = disk_state.get("human_approvals", [])
            return (ok, ticket)

    approvals = state.get("human_approvals")
    if not isinstance(approvals, list) or not approvals:
        return (False, None)
    tool_norm = (tool or "").strip().lower()
    target_norm = _normalize_approval_target(target)
    if not tool_norm or not target_norm:
        return (False, None)

    now = int(time.time())
    key_bytes = _try_load_optional_key(key_path)
    require_hmac = bool(key_bytes is not None)

    for ticket in approvals:
        if not isinstance(ticket, dict):
            continue
        if ticket.get("used"):
            continue
        if int(ticket.get("expires_at_epoch", 0)) < now:
            continue
        if str(ticket.get("tool", "")).lower() != tool_norm:
            continue
        if str(ticket.get("target_norm", "")) != target_norm:
            continue
        stored_hmac = ticket.get("ticket_hmac")
        if stored_hmac is not None:
            if not isinstance(stored_hmac, str) or key_bytes is None:
                continue
            expected = _compute_ticket_hmac(ticket, key_bytes)
            if not hmac.compare_digest(stored_hmac, expected):
                continue
        elif require_hmac:
            continue
        if ticket.get("single_use", True):
            ticket["used"] = True
            ticket["used_at_utc"] = _utc_now()
        return (True, ticket)
    return (False, None)


def quarantine_copy(
    src_path: str | Path,
    quarantine_dir: str | Path,
    scan_dict: dict[str, Any],
    *,
    store_path: str | Path | None = None,
    key_path: str | Path | None = None,
) -> dict[str, Any]:
    """Quarantine a suspicious email or file WITHOUT deleting or modifying the original."""
    src = Path(src_path)
    if not src.exists() or not src.is_file():
        raise FileNotFoundError(f"Cannot quarantine missing file: {src}")
    qdir = Path(quarantine_dir)
    qdir.mkdir(parents=True, exist_ok=True)

    orig_sha = _sha256_file(src)
    dest = qdir / src.name
    if dest.exists() and dest.resolve() != src.resolve():
        dest = qdir / f"{src.stem}_{orig_sha[:8]}{src.suffix}"
    if src.resolve() != dest.resolve():
        shutil.copy2(str(src), str(dest))

    try:
        src_bytes = src.read_bytes()[:20 * 1024 * 1024]
    except OSError:
        src_bytes = b""
    prov_meta = wrap_with_provenance_metadata(
        src_bytes,
        origin_kind=str(scan_dict.get("source_type") or "quarantined"),
        source_ref=_canonical_path(src),
        derived_from=[src.name],
        key_path=key_path,
    )

    alert_file = qdir / f"{dest.name}.lumiel_alert.json"
    alert_payload = {
        "file": src.name,
        "original_path": _canonical_path(src),
        "original_sha256": orig_sha,
        "original_preserved": True,
        "quarantined_copy_path": str(dest),
        "timestamp_utc": _utc_now(),
        "verdict": scan_dict.get("verdict", "BLOCK"),
        "status": scan_dict.get("status", "quarantined"),
        "analysis_incomplete": bool(scan_dict.get("analysis_incomplete") or (scan_dict.get("stats") or {}).get("analysis_incomplete")),
        "source_type": scan_dict.get("source_type", "external"),
        "finding_count": scan_dict.get("finding_count", len(scan_dict.get("findings", []))),
        "user_alert": scan_dict.get("user_alert", ""),
        "findings": scan_dict.get("findings", []),
        "provenance_metadata": prov_meta,
    }
    alert_file.write_text(json.dumps(alert_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if store_path:
        record_untrusted_artifact(src, origin_kind="quarantined", store_path=store_path, key_path=key_path)
        record_untrusted_artifact(dest, origin_kind="quarantined", store_path=store_path, key_path=key_path)

    return {
        "action": "QUARANTINED_COPY",
        "original_preserved": src.exists(),
        "original_path": str(src),
        "original_sha256": orig_sha,
        "quarantined_path": str(dest),
        "alert_file": str(alert_file),
        "verdict": alert_payload["verdict"],
        "finding_count": alert_payload["finding_count"],
        "provenance_metadata": prov_meta,
    }
