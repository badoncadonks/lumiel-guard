"""Local SIEM-ready structured JSONL telemetry for Lumiel Guard.

Pure Python 3.10+ standard library only.

Features:
- Fixed schema version ``"1.0"`` with UTC timestamp, UUID event ID, layer, verdict,
  tool, rule, reason, provenance SHA-256, session taint/freeze flags, and host OS.
- Mandatory secret redaction: API keys (``ghp_*``, ``sk-*``, ``AKIA*``, ``AIza*``,
  ``xox*``), JWTs, credential URIs, active session canaries, and local HMAC signing
  key tokens (``load_key_redaction_tokens()``).
- Anti-log-injection: neutralizes ``\\r``, ``\\n``, NUL, ASCII control characters, and
  Unicode line separators so every event is strictly one valid JSONL record.
- Size-based atomic rotation (``.1``, ``.2``, ...) protected by ``threading.Lock()``
  with bounded Windows NTFS sharing-lock retries and ``0o600`` POSIX permissions.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import sys
import threading
import time
from typing import Any, Iterable, Iterator
import urllib.parse

from . import quick_re as re
from .agent_freeze import _load_active_session_canaries
from .detector import _redact_alert_text
from .late import late, new_id
from .secret_formats import SERVICE_KEY_RE
from .totp_auth import load_totp_redaction_tokens
from .trust_signing import load_key_redaction_tokens


platform = late("platform")

SCHEMA_VERSION = "1.0"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_BACKUPS = 5
_IO_MAX_RETRIES = 12

_SIEM_LOCK = threading.Lock()

# Replace CR/LF, Unicode line/paragraph separators, and control chars with spaces.
_LINE_BREAK_AND_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+")
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_MULTI_SPACE_RE = re.compile(r"\s+")

_SECRET_PATTERNS_RE = re.compile(
    r"(?:"
    r"gh[pousr]_[A-Za-z0-9_]{16,}|"
    r"github_pat_[A-Za-z0-9_]{16,}|"
    r"sk-(?:proj-|ant-api\d+-)?[A-Za-z0-9_\-]{16,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z\-_]{35}|"
    r"xox[baprs]-[0-9A-Za-z\-]{10,}|"
    r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}|"
    r"LUMIEL-CANARY-[A-Za-z0-9_\-]{6,}"
    r")",
    re.IGNORECASE,
)

_BEARER_TOKEN_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{16,}", re.IGNORECASE)

_CREDENTIAL_URI_RE = re.compile(
    r"((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|https?|ftps?)://[^/\s:@]{1,80}:)([^/\s@]{1,160})(@)",
    re.IGNORECASE,
)

_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*)",
    re.IGNORECASE | re.DOTALL,
)

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{1,64}$")
_OTPAUTH_SECRET_RE = re.compile(r"otpauth://totp/[^\s\"'<>]*[?&]secret=[A-Za-z2-7=]{16,}", re.IGNORECASE)
_DAEMON_TOKEN_ENV_VARS = (
    "LUMIEL_DAEMON_ADMIN_TOKEN",
    "LUMIEL_DAEMON_CLIENT_TOKEN",
    "LUMIEL_GUARD_DAEMON_TOKEN",
)


def _utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _host_os_label() -> str:
    if sys.platform == "win32":  # platform.release() asks WMI, which costs every hook call 40 ms or more
        version = sys.getwindowsversion()
        raw = f"Windows-{11 if version.build >= 22000 else version.major}"
    else:
        raw = f"{platform.system()}-{platform.release()}"
    return _strip_control_chars(raw)[:64] or "unknown"


def _strip_control_chars(value: Any) -> str:
    text = str(value if value is not None else "")
    if not text:
        return ""
    text = _ANSI_ESCAPE_RE.sub(" ", text)
    text = _SURROGATE_RE.sub("\ufffd", text)
    text = text.replace("\x00", "")
    text = _LINE_BREAK_AND_CTRL_RE.sub(" ", text)
    text = _MULTI_SPACE_RE.sub(" ", text).strip()
    return text


def _collect_redaction_tokens(
    *,
    state_path: str | Path | None = None,
    key_path: str | Path | None = None,
    extra_tokens: Iterable[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Return ``(signing_key_tokens, canary_and_extra_tokens)`` strictly for in-memory redaction."""
    key_tokens: list[str] = []
    for tok in load_key_redaction_tokens(key_path):
        if tok and tok not in key_tokens:
            key_tokens.append(tok)
    if key_path is not None:
        # Also include env/default key tokens in case the event mentions them.
        for tok in load_key_redaction_tokens(None):
            if tok and tok not in key_tokens:
                key_tokens.append(tok)

    for tok in load_totp_redaction_tokens(None):
        if tok and tok not in key_tokens:
            key_tokens.append(tok)

    for env_var in _DAEMON_TOKEN_ENV_VARS:
        raw_env_tok = (os.environ.get(env_var) or "").strip()
        if len(raw_env_tok) >= 6 and raw_env_tok not in key_tokens:
            key_tokens.append(raw_env_tok)

    other_tokens: list[str] = []
    for tok in _load_active_session_canaries(state_path, key_path=key_path):
        if tok and tok not in other_tokens:
            other_tokens.append(tok)
    if extra_tokens:
        for raw_tok in extra_tokens:
            tok = str(raw_tok or "").strip()
            if tok and tok not in other_tokens:
                other_tokens.append(tok)
    return (key_tokens, other_tokens)


def sanitize_siem_field(
    value: Any,
    *,
    max_chars: int = 512,
    key_tokens: Iterable[str] = (),
    extra_tokens: Iterable[str] = (),
) -> str:
    """Neutralize log-injection control characters and redact secrets, canaries, and signing keys."""
    raw = str(value if value is not None else "")
    if not raw:
        return ""
    cleaned = _PEM_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", raw)
    cleaned = _strip_control_chars(cleaned)
    cleaned = _CREDENTIAL_URI_RE.sub(r"\1[REDACTED_SECRET]\3", cleaned)
    cleaned = _BEARER_TOKEN_RE.sub(r"\1[REDACTED_SECRET]", cleaned)
    cleaned = _OTPAUTH_SECRET_RE.sub("[REDACTED_TOTP_URI]", cleaned)
    if "%" in cleaned and "otpauth" in cleaned.lower():
        unq = urllib.parse.unquote(cleaned)
        if _OTPAUTH_SECRET_RE.search(unq):
            cleaned = _OTPAUTH_SECRET_RE.sub("[REDACTED_TOTP_URI]", unq)
    cleaned = _redact_alert_text(cleaned)
    cleaned = SERVICE_KEY_RE.sub("[REDACTED_SECRET]", _SECRET_PATTERNS_RE.sub("[REDACTED_SECRET]", cleaned))
    for tok in key_tokens:
        if tok and tok.lower() in cleaned.lower():
            cleaned = re.sub(re.escape(tok), "[REDACTED_SIGNING_KEY]", cleaned, flags=re.IGNORECASE)
    for tok in extra_tokens:
        if tok and tok.lower() in cleaned.lower():
            cleaned = re.sub(re.escape(tok), "[REDACTED_CANARY]", cleaned, flags=re.IGNORECASE)
    if len(cleaned) > max_chars:
        if max_chars <= 3:
            cleaned = cleaned[:max_chars]
        else:
            cleaned = cleaned[: max_chars - 3].rstrip() + "..."
    return cleaned


def _atomic_replace_with_retry(src: Path, dst: Path) -> None:
    """Rename ``src`` to ``dst`` with bounded retries for transient Windows NTFS sharing locks."""
    for attempt in range(_IO_MAX_RETRIES):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt + 1 >= _IO_MAX_RETRIES:
                raise
            time.sleep(0.005 * (attempt + 1))
        except OSError as exc:
            if getattr(exc, "winerror", None) in (5, 32) and attempt + 1 < _IO_MAX_RETRIES:
                time.sleep(0.005 * (attempt + 1))
                continue
            raise


def _unlink_with_retry(target: Path) -> None:
    for attempt in range(_IO_MAX_RETRIES):
        try:
            target.unlink()
            return
        except FileNotFoundError:
            return
        except PermissionError:
            if attempt + 1 >= _IO_MAX_RETRIES:
                raise
            time.sleep(0.005 * (attempt + 1))
        except OSError as exc:
            if getattr(exc, "winerror", None) in (5, 32) and attempt + 1 < _IO_MAX_RETRIES:
                time.sleep(0.005 * (attempt + 1))
                continue
            raise


def _backup_path(base: Path, index: int) -> Path:
    return base.parent / f"{base.name}.{index}"


def _reject_symlink_paths(log_path: Path, max_backups: int) -> None:
    """Fail-closed check rejecting symlinks on log_path, any ancestor dir, or rotated backups (.1..N)."""
    abs_log = Path(os.path.abspath(str(log_path)))
    cur = abs_log
    while True:
        try:
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing symlink in SIEM log path chain: {cur}")
        except FileNotFoundError:
            pass
        if os.path.islink(cur):
            raise ValueError(f"Refusing symlink in SIEM log path chain: {cur}")
        if cur.parent == cur:
            break
        cur = cur.parent
    if log_path.is_symlink():
        raise ValueError(f"Refusing to write to symlinked SIEM log path: {log_path}")
    for idx in range(1, max_backups + 1):
        bp = _backup_path(log_path, idx)
        if bp.is_symlink() or os.path.islink(bp):
            raise ValueError(f"Refusing to rotate through symlinked SIEM backup path: {bp}")
        try:
            bst = os.lstat(bp)
            if stat.S_ISLNK(bst.st_mode):
                raise ValueError(f"Refusing to rotate through symlinked SIEM backup path: {bp}")
        except FileNotFoundError:
            pass


def _rotate_logs_unlocked(log_path: Path, max_backups: int) -> None:
    """Rotate active log file to ``.1``, ``.2``, ..., ``.<max_backups>``. Caller holds ``_SIEM_LOCK``."""
    _reject_symlink_paths(log_path, max_backups)
    if not log_path.exists():
        return
    if max_backups <= 0:
        _unlink_with_retry(log_path)
        return
    oldest = _backup_path(log_path, max_backups)
    if oldest.exists():
        _unlink_with_retry(oldest)
    for idx in range(max_backups - 1, 0, -1):
        src = _backup_path(log_path, idx)
        if src.exists():
            dst = _backup_path(log_path, idx + 1)
            _atomic_replace_with_retry(src, dst)
    _atomic_replace_with_retry(log_path, _backup_path(log_path, 1))


def _append_bytes_with_retry(log_path: Path, payload: bytes) -> None:
    """Append ``payload`` creating the file with ``0o600`` POSIX mode, ``O_NOFOLLOW``, and NTFS retries."""
    _reject_symlink_paths(log_path, 0)
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_APPEND
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    for attempt in range(_IO_MAX_RETRIES):
        try:
            fd = os.open(str(log_path), flags, 0o600)
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
            try:
                os.chmod(log_path, 0o600)
            except OSError:
                pass
            return
        except PermissionError:
            if attempt + 1 >= _IO_MAX_RETRIES:
                raise
            time.sleep(0.005 * (attempt + 1))
        except OSError as exc:
            if exc.errno == getattr(errno, "ELOOP", -1):
                raise ValueError(f"Refusing symlinked SIEM log path (ELOOP): {log_path}") from exc
            if getattr(exc, "winerror", None) in (5, 32) and attempt + 1 < _IO_MAX_RETRIES:
                time.sleep(0.005 * (attempt + 1))
                continue
            raise


@contextmanager
def _one_writer(log_path: Path) -> Iterator[None]:
    """Hooks run as separate processes, and on Windows two appends at once can write over each other.

    When the lock is not available the line is still written: a rare lost line is better than none at all.
    """
    from .containment import file_lock

    try:
        lock = file_lock(log_path, timeout=5.0)
        lock.__enter__()
    except OSError:
        lock = None
    try:
        yield
    finally:
        if lock is not None:
            lock.__exit__(None, None, None)


_STOP_ID_RE = re.compile(r"[0-9a-f]{16}")
_ACTION_ID = ""


def set_current_action(session_id: Any, tool: Any, tool_input: Any) -> None:
    """Name the call being checked. The session id is the key, so the name says nothing about the call itself."""
    global _ACTION_ID
    _ACTION_ID = ""
    if isinstance(session_id, str) and session_id:
        call = json.dumps([tool, tool_input], sort_keys=True, default=str)
        _ACTION_ID = hmac.new(session_id.encode("utf-8", "replace"), call.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]


class SIEMLogger:
    """Thread-safe, rotating, secret-redacting local JSONL SIEM logger."""

    def __init__(
        self,
        log_path: str | Path,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_backups: int = DEFAULT_MAX_BACKUPS,
        state_path: str | Path | None = None,
        key_path: str | Path | None = None,
    ) -> None:
        if not str(log_path or "").strip():
            raise ValueError("log_path must not be empty")
        if max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        if max_backups < 0:
            raise ValueError("max_backups must be >= 0")
        self.log_path = Path(log_path).expanduser()
        self.max_bytes = int(max_bytes)
        self.max_backups = int(max_backups)
        self.state_path = Path(state_path).expanduser() if state_path else None
        self.key_path = Path(key_path).expanduser() if key_path else None
        self._host_os = _host_os_label()

    def build_event(
        self,
        *,
        event_type: str,
        layer: str,
        verdict: str,
        tool: str = "",
        rule: str = "",
        reason: str = "",
        provenance_sha256: str = "",
        session_tainted: bool = False,
        session_frozen: bool = False,
        extra_tokens: Iterable[str] | None = None,
        stop_id: str = "",
        event_id: str | None = None,
        timestamp_utc: str | None = None,
    ) -> dict[str, Any]:
        """Build a schema v1.0 SIEM event dictionary with full secret redaction and sanitization."""
        key_tokens, other_tokens = _collect_redaction_tokens(
            state_path=self.state_path,
            key_path=self.key_path,
            extra_tokens=extra_tokens,
        )
        safe_sha = sanitize_siem_field(
            provenance_sha256,
            max_chars=64,
            key_tokens=key_tokens,
            extra_tokens=other_tokens,
        )
        if safe_sha and safe_sha not in ("[REDACTED_SIGNING_KEY]", "[REDACTED_CANARY]", "[REDACTED_SECRET]"):
            if not _HEX64_RE.match(safe_sha):
                safe_sha = ""
            else:
                safe_sha = safe_sha.lower()

        safe_verdict = sanitize_siem_field(
            verdict or "INFO",
            max_chars=32,
            key_tokens=key_tokens,
            extra_tokens=other_tokens,
        ).upper() or "INFO"

        raw_eid = event_id if event_id else new_id()
        raw_ts = timestamp_utc if timestamp_utc else _utc_timestamp()
        eid = sanitize_siem_field(raw_eid, max_chars=64, key_tokens=key_tokens, extra_tokens=other_tokens)
        ts = sanitize_siem_field(raw_ts, max_chars=64, key_tokens=key_tokens, extra_tokens=other_tokens)

        # Shared by every attempt at the same blocked action, so a viewer can count them in one line.
        stop = stop_id or (_ACTION_ID if safe_verdict == "BLOCK" else "")
        return {
            "schema_version": SCHEMA_VERSION,
            "timestamp_utc": ts,
            "event_id": eid,
            "event_type": sanitize_siem_field(event_type or "security_event", max_chars=64, key_tokens=key_tokens, extra_tokens=other_tokens),
            "layer": sanitize_siem_field(layer or "lumiel_guard", max_chars=64, key_tokens=key_tokens, extra_tokens=other_tokens),
            "verdict": safe_verdict,
            "tool": sanitize_siem_field(tool, max_chars=80, key_tokens=key_tokens, extra_tokens=other_tokens),
            "rule": sanitize_siem_field(rule, max_chars=120, key_tokens=key_tokens, extra_tokens=other_tokens),
            "reason": sanitize_siem_field(reason, max_chars=480, key_tokens=key_tokens, extra_tokens=other_tokens),
            "provenance_sha256": safe_sha,
            "session_tainted": bool(session_tainted),
            "session_frozen": bool(session_frozen),
            "host_os": self._host_os,
            **({"stop_id": stop} if _STOP_ID_RE.fullmatch(stop) else {}),
        }

    def emit(
        self,
        *,
        event_type: str,
        layer: str,
        verdict: str,
        tool: str = "",
        rule: str = "",
        reason: str = "",
        provenance_sha256: str = "",
        session_tainted: bool = False,
        session_frozen: bool = False,
        extra_tokens: Iterable[str] | None = None,
        stop_id: str = "",
    ) -> dict[str, Any]:
        """Serialize, rotate if needed, and atomically append a single-line JSONL event."""
        event = self.build_event(
            event_type=event_type,
            layer=layer,
            verdict=verdict,
            tool=tool,
            rule=rule,
            reason=reason,
            provenance_sha256=provenance_sha256,
            session_tainted=session_tainted,
            session_frozen=session_frozen,
            extra_tokens=extra_tokens,
            stop_id=stop_id,
        )
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n"
        payload = line.encode("utf-8", errors="replace")

        with _SIEM_LOCK, _one_writer(self.log_path):
            _reject_symlink_paths(self.log_path, self.max_backups)
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            if self.log_path.exists():
                try:
                    current_size = self.log_path.stat().st_size
                except OSError:
                    current_size = 0
                if current_size > 0 and (current_size + len(payload) > self.max_bytes):
                    _rotate_logs_unlocked(self.log_path, self.max_backups)
            _append_bytes_with_retry(self.log_path, payload)
        return event


def emit_siem_event(
    *,
    event_type: str,
    layer: str,
    verdict: str,
    tool: str = "",
    rule: str = "",
    reason: str = "",
    provenance_sha256: str = "",
    session_tainted: bool = False,
    session_frozen: bool = False,
    log_path: str | Path | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_backups: int = DEFAULT_MAX_BACKUPS,
    state_path: str | Path | None = None,
    key_path: str | Path | None = None,
    extra_tokens: Iterable[str] | None = None,
    stop_id: str = "",
) -> dict[str, Any] | None:
    """Append a structured SIEM JSONL event when ``log_path`` or ``LUMIEL_SIEM_LOG`` is set."""
    target = log_path if log_path is not None else os.environ.get("LUMIEL_SIEM_LOG", "").strip()
    if not target:
        return None
    try:
        logger = SIEMLogger(
            target,
            max_bytes=max_bytes,
            max_backups=max_backups,
            state_path=state_path,
            key_path=key_path,
        )
        return logger.emit(
            event_type=event_type,
            layer=layer,
            verdict=verdict,
            tool=tool,
            rule=rule,
            reason=reason,
            provenance_sha256=provenance_sha256,
            session_tainted=session_tainted,
            session_frozen=session_frozen,
            extra_tokens=extra_tokens,
            stop_id=stop_id,
        )
    except OSError:
        return None
