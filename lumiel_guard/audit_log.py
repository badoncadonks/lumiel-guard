"""Privacy-safe local JSONL forensic audit log for Lumiel Guard.

Opt-in via `LUMIEL_AUDIT_LOG=/path/to/lumiel_audit.jsonl` or explicit `log_path`.
Records timestamp, verdict, source_type, rule names, sanitized input_ref (URL
credentials/query params stripped), and SHA-256 input hash — never raw secrets.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import threading
import urllib.parse
from typing import Any

from .detector import _redact_alert_text

_AUDIT_LOCK = threading.Lock()


def _sanitize_input_ref(ref: str) -> str:
    """Strip control chars/newlines, URL credentials/query params, and secrets before logging."""
    s = (ref or "").replace("\r", " ").replace("\n", " ").replace("\x00", "").strip()
    if not s:
        return ""
    if s.lower().startswith(("http://", "https://", "ftp://")):
        try:
            p = urllib.parse.urlparse(s)
            host = p.hostname or ""
            port = f":{p.port}" if p.port else ""
            path = p.path or ""
            return f"{p.scheme}://{host}{port}{path}"[:160]
        except ValueError:
            return "[URL_REDACTED]"
    return _redact_alert_text(s)[:160]


def record_audit_event(
    result: dict[str, Any],
    input_ref: str = "",
    raw_fingerprint_source: str = "",
    log_path: str | Path | None = None,
) -> Path | None:
    """Append a privacy-safe JSONL audit entry when auditing is enabled."""
    target = log_path or os.environ.get("LUMIEL_AUDIT_LOG", "").strip()
    if not target:
        return None
    dest = Path(target)
    if not isinstance(result, dict):
        result = {}
    raw_findings = result.get("findings")
    findings = raw_findings if isinstance(raw_findings, list) else []
    rules = sorted({str(f.get("rule", "")) for f in findings if isinstance(f, dict) and f.get("rule")})
    raw_count = result.get("finding_count")
    try:
        finding_count = int(raw_count) if raw_count is not None else len(findings)
    except (TypeError, ValueError):
        finding_count = len(findings)
    entry = {
        "ts_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "verdict": result.get("verdict", "UNKNOWN"),
        "source_type": result.get("source_type", "unknown"),
        "finding_count": finding_count,
        "rules": rules,
        "input_ref": _sanitize_input_ref(input_ref),
        "sha256": hashlib.sha256(raw_fingerprint_source.encode("utf-8", errors="ignore")).hexdigest()[:16],
    }
    try:
        with _AUDIT_LOCK:
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except OSError:
        return None
    return dest
