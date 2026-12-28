"""RFC 6238 TOTP 2FA (HMAC-SHA1, 6-digit, 30s step) with anti-replay and lockout.

Zero external dependencies (Python 3.10+ standard library only).
Protects sensitive administrative actions (`unfreeze`, `approve`, `config`, `allowlist`,
`disable`, `uninstall`, and Guard Daemon `/v1/admin/*`) when configured via `totp_path`
or `LUMIEL_TOTP_SECRET_PATH`.

Guarantees:
- Atomic `0o600` POSIX persistence under cross-platform `file_lock`.
- Anti-replay: tracks `last_used_step` so reusing a code in the same 30s window fails
  even under concurrent multi-threaded races.
- 3-strike lockout: 3 consecutive wrong codes lock verification for `lockout_seconds`
  (even if a valid code is supplied during the lockout window).
- Fail-closed if `totp_path` / `LUMIEL_TOTP_SECRET_PATH` is missing or corrupted.
- Never exposes `secret_base32` via status or verify calls.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
import struct
import time
from typing import Any, Callable
import urllib.parse

from . import quick_re as re
from .late import late
from .containment import _atomic_replace_with_retry, file_lock

tempfile, secrets = late("tempfile"), late("secrets")

_DEFAULT_STEP_SECONDS = 30
_DEFAULT_DIGITS = 6
_DEFAULT_LOCKOUT_SECONDS = 300
_MAX_FAILURES_BEFORE_LOCKOUT = 3
_CODE_RE = re.compile(r"^[0-9]{6,8}$")


def resolve_totp_path(totp_path: str | Path | None = None) -> Path | None:
    """Return resolved TOTP secret file path if explicitly provided or set via `LUMIEL_TOTP_SECRET_PATH`."""
    raw = str(totp_path).strip() if totp_path is not None else (os.environ.get("LUMIEL_TOTP_SECRET_PATH") or "").strip()
    if not raw:
        return None
    return Path(raw).expanduser()


def is_totp_configured(totp_path: str | Path | None = None) -> bool:
    """Return True when TOTP is explicitly configured (via arg or `LUMIEL_TOTP_SECRET_PATH`)."""
    return resolve_totp_path(totp_path) is not None


def _decode_base32_secret(secret_b32: str) -> bytes:
    cleaned = re.sub(r"\s+", "", str(secret_b32 or "")).upper()
    if not cleaned:
        raise ValueError("Empty TOTP secret.")
    pad_len = (-len(cleaned)) % 8
    return base64.b32decode(cleaned + ("=" * pad_len), casefold=True)


def generate_totp_code(
    secret_b32: str,
    *,
    timestamp: int | float | None = None,
    step_seconds: int = _DEFAULT_STEP_SECONDS,
    digits: int = _DEFAULT_DIGITS,
) -> str:
    """Compute an RFC 6238 HMAC-SHA1 TOTP code for `secret_b32` at `timestamp`."""
    key = _decode_base32_secret(secret_b32)
    t_val = int(time.time() if timestamp is None else timestamp)
    counter = t_val // int(step_seconds)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** int(digits))).zfill(int(digits))


def _reject_symlink_and_ancestors(path: Path) -> None:
    cur = path
    seen: set[str] = set()
    while True:
        sc = str(cur)
        if sc in seen:
            break
        seen.add(sc)
        try:
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Symlink rejected for TOTP path: {cur}")
        except FileNotFoundError:
            pass
        if cur.parent == cur:
            break
        cur = cur.parent


def _atomic_write_json_0600(path: Path, data: dict[str, Any]) -> None:
    _reject_symlink_and_ancestors(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        _atomic_replace_with_retry(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_totp_record(path: Path) -> tuple[dict[str, Any] | None, str]:
    try:
        _reject_symlink_and_ancestors(path)
    except ValueError:
        return None, "totp_symlink_rejected"
    if not path.exists() or not path.is_file():
        return None, "totp_file_missing"
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None, "totp_file_corrupted"
    if not isinstance(raw, dict):
        return None, "totp_file_corrupted"
    sec = raw.get("secret_base32")
    if type(sec) is not str or len(sec.strip()) < 16:
        return None, "totp_file_corrupted"
    try:
        _decode_base32_secret(sec)
    except (ValueError, Exception):
        return None, "totp_file_corrupted"
    step_s = raw.get("step_seconds", _DEFAULT_STEP_SECONDS)
    if type(step_s) is not int or not (10 <= step_s <= 300):
        return None, "totp_file_corrupted"
    dig = raw.get("digits", _DEFAULT_DIGITS)
    if type(dig) is not int or not (6 <= dig <= 8):
        return None, "totp_file_corrupted"
    last_step = raw.get("last_used_step", -1)
    if last_step is not None and type(last_step) is not int:
        return None, "totp_file_corrupted"
    fails = raw.get("consecutive_failures", 0)
    if type(fails) is not int or fails < 0:
        return None, "totp_file_corrupted"
    locked = raw.get("locked_until_epoch", 0)
    if type(locked) is not int or locked < 0:
        return None, "totp_file_corrupted"
    return raw, ""


def setup_uri(secret_b32: str, account: str = "operator") -> str:
    """What the QR code holds. Everything left out has the value that authenticator apps assume."""
    acct = re.sub(r"[^A-Za-z0-9._@\-]", "_", str(account or "operator"))[:64] or "operator"
    return f"otpauth://totp/LumielGuard:{urllib.parse.quote(acct)}?secret={secret_b32}&issuer=LumielGuard"


def _clock_error(typed: str, secret_b32: str, now_step: int) -> str:
    """Only for a key that is being set up. The code is refused all the same."""
    if _CODE_RE.fullmatch(typed) is None:
        return ""
    for away in range(1, 6 * 3600 // _DEFAULT_STEP_SECONDS):  # the nearest one first, up to six hours
        for step in (now_step - away, now_step + away):
            if step >= 0 and hmac.compare_digest(typed, generate_totp_code(secret_b32, timestamp=step * _DEFAULT_STEP_SECONDS)):
                if away == 1:
                    return "That code had just changed, or a clock is a few seconds wrong. Type the newest code."
                minutes = max(1, round(away * _DEFAULT_STEP_SECONDS / 60))
                return (f"This computer's clock is about {minutes} minute{'s' * (minutes > 1)} {'behind' if step > now_step else 'ahead of'} your phone's. "
                        "Set both to automatic time, then type the newest code.")
    return ""


def init_totp(
    totp_path: str | Path,
    *,
    account: str = "operator",
    issuer: str = "LumielGuard",
    overwrite: bool = False,
    confirm: Callable[[str], str | None] | None = None,
    notice: Callable[[str], None] | None = None,
) -> dict[str, Any] | None:
    """Initialize a 160-bit Base32 RFC 6238 TOTP secret stored atomically with `0o600` permissions.

    With `confirm`, the secret is saved only after a code made from it: `confirm(secret)` returns what the
    person typed and is called again after a wrong code. None gives up: nothing is saved and None is returned.
    `notice` is told when the code would be right at another time, which means that a clock is wrong.
    """
    p = Path(totp_path).expanduser()
    _reject_symlink_and_ancestors(p)
    raw_secret = secrets.token_bytes(20)  # 160-bit RFC 6238 recommended length
    secret_b32 = base64.b32encode(raw_secret).decode("ascii").rstrip("=")
    used_step = -1
    while confirm is not None and used_step < 0:
        typed = confirm(secret_b32)
        if typed is None:
            return None
        step = int(time.time()) // _DEFAULT_STEP_SECONDS  # as strict as every later check
        if hmac.compare_digest(typed.encode("utf-8"), generate_totp_code(secret_b32, timestamp=step * _DEFAULT_STEP_SECONDS).encode("ascii")):
            used_step = step
        elif notice is not None and (said := _clock_error(typed, secret_b32, step)):
            notice(said)
    with file_lock(p):
        if p.exists() and not overwrite:
            raise FileExistsError(f"TOTP file already exists (pass overwrite=True to replace): {p}")
        acct = re.sub(r"[^A-Za-z0-9._@\-]", "_", str(account or "operator"))[:64] or "operator"
        iss = re.sub(r"[^A-Za-z0-9._\-]", "_", str(issuer or "LumielGuard"))[:32] or "LumielGuard"
        label = f"{urllib.parse.quote(iss)}:{urllib.parse.quote(acct)}"
        uri = (
            f"otpauth://totp/{label}"
            f"?secret={secret_b32}&issuer={urllib.parse.quote(iss)}"
            f"&algorithm=SHA1&digits={_DEFAULT_DIGITS}&period={_DEFAULT_STEP_SECONDS}"
        )
        now_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
        record = {
            "version": 1,
            "algorithm": "SHA1",
            "digits": _DEFAULT_DIGITS,
            "step_seconds": _DEFAULT_STEP_SECONDS,
            "issuer": iss,
            "account": acct,
            "secret_base32": secret_b32,
            "created_at_utc": now_utc,
            "last_used_step": used_step,
            "consecutive_failures": 0,
            "locked_until_epoch": 0,
        }
        _atomic_write_json_0600(p, record)
    # Returned once on initial enrollment so operator can scan/enter into authenticator app.
    return {
        "initialized": True,
        "totp_path": str(p),
        "account": acct,
        "issuer": iss,
        "digits": _DEFAULT_DIGITS,
        "step_seconds": _DEFAULT_STEP_SECONDS,
        "secret_base32": secret_b32,
        "otpauth_uri": uri,
        "created_at_utc": now_utc,
    }


def get_totp_status(totp_path: str | Path | None = None) -> dict[str, Any]:
    """Return non-secret TOTP configuration/lockout metadata (NEVER returns `secret_base32`)."""
    p = resolve_totp_path(totp_path)
    if p is None:
        return {"configured": False}
    with file_lock(p):
        rec, err = _load_totp_record(p)
    if rec is None:
        return {"configured": True, "corrupted": (err == "totp_file_corrupted"), "missing": (err == "totp_file_missing"), "reason": err}
    now = int(time.time())
    locked_until = int(rec.get("locked_until_epoch") or 0)
    return {
        "configured": True,
        "corrupted": False,
        "account": str(rec.get("account") or "operator"),
        "issuer": str(rec.get("issuer") or "LumielGuard"),
        "consecutive_failures": int(rec.get("consecutive_failures") or 0),
        "locked_out": locked_until > now,
        "locked_until_epoch": locked_until,
    }


def load_totp_redaction_tokens(totp_path: str | Path | None = None) -> list[str]:
    """Return Base32 TOTP secret variants strictly for DLP redaction (never logged or returned)."""
    p = resolve_totp_path(totp_path)
    if p is None or not p.exists():
        return []
    rec, _ = _load_totp_record(p)
    if rec is None:
        return []
    sec = str(rec.get("secret_base32") or "").strip()
    if not sec:
        return []
    tokens = [sec, sec.upper(), sec.lower()]
    try:
        raw = _decode_base32_secret(sec)
        hx = raw.hex()
        tokens.extend([
            hx,
            hx.upper(),
            base64.b32encode(raw).decode("ascii"),
            base64.b64encode(raw).decode("ascii"),
            base64.urlsafe_b64encode(raw).decode("ascii"),
            base64.b64encode(sec.encode("ascii")).decode("ascii"),
        ])
    except Exception:
        pass
    return list(dict.fromkeys(t for t in tokens if len(t) >= 12))


def verify_totp_code(
    code: Any,
    *,
    totp_path: str | Path | None = None,
    timestamp: int | float | None = None,
    window: int = 0,
    lockout_seconds: int = _DEFAULT_LOCKOUT_SECONDS,
) -> dict[str, Any]:
    """Verify a 6-digit RFC 6238 code atomically with anti-replay and 3-strike lockout."""
    p = resolve_totp_path(totp_path)
    if p is None:
        return {"ok": False, "configured": False, "reason": "totp_not_configured"}

    now_val = int(time.time() if timestamp is None else timestamp)
    strict_code_ok = (type(code) is str and bool(_CODE_RE.fullmatch(code)))
    cleaned_code = code if strict_code_ok else ""

    with file_lock(p):
        rec, err = _load_totp_record(p)
        if rec is None:
            return {
                "ok": False,
                "configured": True,
                "corrupted": err in ("totp_file_corrupted", "totp_symlink_rejected"),
                "missing": (err == "totp_file_missing"),
                "reason": err,
            }

        locked_until = int(rec.get("locked_until_epoch") or 0)
        if locked_until > now_val:
            return {
                "ok": False,
                "configured": True,
                "locked_out": True,
                "locked_until_epoch": locked_until,
                "reason": "totp_locked_out",
            }

        step = int(rec.get("step_seconds") or _DEFAULT_STEP_SECONDS)
        digits = int(rec.get("digits") or _DEFAULT_DIGITS)
        cur_step = now_val // step
        secret_b32 = str(rec["secret_base32"])
        last_used = int(rec.get("last_used_step") if rec.get("last_used_step") is not None else -1)

        matched_step: int | None = None
        if _CODE_RE.fullmatch(cleaned_code) and len(cleaned_code) == digits:
            for offset in range(-max(0, int(window)), max(0, int(window)) + 1):
                cand_step = cur_step + offset
                if cand_step < 0:
                    continue
                expected = generate_totp_code(
                    secret_b32,
                    timestamp=cand_step * step,
                    step_seconds=step,
                    digits=digits,
                )
                if hmac.compare_digest(cleaned_code, expected):
                    matched_step = cand_step
                    break

        if matched_step is not None:
            if matched_step <= last_used:
                return {
                    "ok": False,
                    "configured": True,
                    "replay": True,
                    "reason": "totp_code_replay_blocked",
                }
            rec["last_used_step"] = matched_step
            rec["consecutive_failures"] = 0
            rec["locked_until_epoch"] = 0
            _atomic_write_json_0600(p, rec)
            return {"ok": True, "configured": True, "reason": "totp_verified", "step": matched_step}

        fails = int(rec.get("consecutive_failures") or 0) + 1
        rec["consecutive_failures"] = fails
        locked_now = False
        if fails >= _MAX_FAILURES_BEFORE_LOCKOUT:
            rec["locked_until_epoch"] = now_val + max(30, int(lockout_seconds))
            locked_now = True
        _atomic_write_json_0600(p, rec)
        return {
            "ok": False,
            "configured": True,
            "locked_out": locked_now,
            "consecutive_failures": fails,
            "reason": "totp_locked_out" if locked_now else "totp_invalid_code",
        }


def enforce_totp_if_configured(
    totp_code: str | None = None,
    *,
    totp_path: str | Path | None = None,
    action: str = "admin_action",
) -> None:
    """Enforce TOTP verification when configured; no-op when unconfigured; fail-closed on missing/corrupt."""
    p = resolve_totp_path(totp_path)
    if p is None:
        return
    if not str(totp_code or "").strip():
        raise PermissionError(f"TOTP 2FA code required for '{action}' (TOTP is active).")
    res = verify_totp_code(totp_code, totp_path=p)
    if not res.get("ok"):
        raise PermissionError(f"TOTP 2FA rejected for '{action}': {res.get('reason', 'invalid')}")
