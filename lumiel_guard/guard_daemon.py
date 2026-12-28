"""Out-of-process Guard Daemon and testable OS sandbox profile generator (Cycle L6).

Provides privilege separation between an untrusted AI agent process and Lumiel Guard's
HMAC signing key, trust manifest, session state, single-use approvals, and kill-switch:
- Binds strictly to loopback (`127.0.0.1` / `::1`) or POSIX `AF_UNIX` socket with `0o600`
  permissions (refuses non-loopback bind unless `allow_non_loopback=True`).
- Dual-role constant-time token auth (`client_token` vs `admin_token`, strictly distinct):
  - `client_token`: `/v1/health`, `/v1/status`, `/v1/verify-file`, `/v1/verify-manifest`,
    `/v1/evaluate-action`, `/v1/freeze`.
  - `admin_token`: all client routes plus `/v1/admin/sign`, `/v1/admin/approve`,
    `/v1/admin/unfreeze`.
  - Rejects tokens passed via query string (`?token=...`), rate-limits repeated auth failures.
- Never returns the raw signing key, tokens, session canary, or tracebacks in responses.
- `GuardDaemonClient` fails closed (`verdict="BLOCK"`, `daemon_unreachable=True`) on error.
- `generate_sandbox_profile` builds safe, secret-free sandbox specs for `windows-job`,
  `linux-bwrap`, and `linux-container`.

Zero external dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

from dataclasses import dataclass
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import stat
import threading
import time
from typing import Any
import urllib.parse

from . import quick_re as re
from .agent_freeze import freeze_session, get_session_freeze_status, unfreeze_session
from .containment import file_lock, issue_human_approval
from .egress import scan_egress
from .email_guard import evaluate_email_action, extract_email_tool_fields, is_email_action_tool
from .session_guard import evaluate_tool_action, load_session_state, save_session_state
from .shell_analyzer import analyze_shell_command
from .sidechannel_guard import check_os_persistence, check_sync_or_share_exfil, scan_sidechannel_egress
from .tamper_guard import check_startup_poisoning, check_subagent_spawn, check_tamper_attempt
from .totp_auth import enforce_totp_if_configured, load_totp_redaction_tokens
from .trust_signing import load_key_redaction_tokens, sign_file, verify_file, verify_manifest

_DAEMON_SHELL_TOOL_NAMES = frozenset({
    "bash", "shell", "sh", "zsh", "dash", "powershell", "pwsh", "cmd",
    "exec", "run_command", "execute_command", "run_shell_command", "terminal",
})
_DAEMON_READ_ONLY_TOOLS = frozenset({
    "read_file", "read", "view_file", "list_dir", "list_files", "ls",
    "glob", "grep", "search", "find_by_name", "stat", "cat",
})

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
_ALLOWED_HTTP_VERSIONS = frozenset({"HTTP/1.0", "HTTP/1.1"})
_SENSITIVE_QUERY_KEYS = frozenset({"token", "api_key", "auth", "x-lumiel-token", "x_lumiel_token"})
_MAX_REQ_LINE_BYTES = 8192
_MAX_HEADER_BYTES = 32768
_MAX_HEADERS = 64
_STRICT_CL_RE = re.compile(r"^[0-9]+$")
_VALID_HDR_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SAFE_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-\\]{0,63}$")
_SANDBOX_FORBIDDEN_CHARS = frozenset("\"'(){}<>*?%!`$;|&\r\n\x00")
_REDACTED_RESPONSE_KEYS = frozenset({
    "canary", "state_hmac", "ticket_hmac",
    "state_path", "key_path", "manifest_path", "provenance_store",
})
_ROUTE_METHODS: dict[str, tuple[str, ...]] = {
    "/v1/health": ("GET",),
    "/v1/status": ("GET", "POST"),
    "/v1/verify-file": ("POST",),
    "/v1/verify-manifest": ("POST",),
    "/v1/evaluate-action": ("POST",),
    "/v1/freeze": ("POST",),
    "/v1/admin/sign": ("POST",),
    "/v1/admin/approve": ("POST",),
    "/v1/admin/unfreeze": ("POST",),
}
_CLIENT_ROUTES_POST = frozenset({
    "/v1/health",
    "/v1/status",
    "/v1/verify-file",
    "/v1/verify-manifest",
    "/v1/evaluate-action",
    "/v1/freeze",
})
_ADMIN_ROUTES_POST = frozenset({
    "/v1/admin/sign",
    "/v1/admin/approve",
    "/v1/admin/unfreeze",
})


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key rejected: {k!r}")
        out[k] = v
    return out


def _reject_json_constant(val: str) -> Any:
    raise ValueError(f"Non-standard JSON constant rejected: {val!r}")


def _validate_daemon_token(tok: Any, label: str) -> str:
    if type(tok) is not str or len(tok) < 24:
        raise ValueError(f"{label} must be a string of at least 24 printable ASCII characters.")
    if not tok.isascii() or _CTRL_RE.search(tok) or any(ch.isspace() for ch in tok):
        raise ValueError(f"{label} must be printable ASCII with no whitespace or control characters.")
    return tok


def _check_no_symlink_ancestors(target: Path) -> None:
    cur = target
    checked: set[str] = set()
    while True:
        s_cur = str(cur)
        if s_cur in checked:
            break
        checked.add(s_cur)
        try:
            lst = os.lstat(cur)
            if stat.S_ISLNK(lst.st_mode):
                raise ValueError("Refusing to bind AF_UNIX socket inside or at a symlink path.")
        except FileNotFoundError:
            pass
        if cur.parent == cur:
            break
        cur = cur.parent


def _require_str(body: dict[str, Any], key: str, *, required: bool = False, default: str = "") -> str:
    if key not in body or body[key] is None:
        if required:
            raise ValueError(f"Missing required string field '{key}'.")
        return default
    val = body[key]
    if type(val) is not str:
        raise ValueError(f"Field '{key}' must be a strict string.")
    out = val.strip() if required else val
    if required and not out:
        raise ValueError(f"Field '{key}' must be non-empty.")
    return out


def _require_int(body: dict[str, Any], key: str, *, default: int, min_val: int, max_val: int) -> int:
    if key not in body or body[key] is None:
        return default
    val = body[key]
    if type(val) is not int or not (min_val <= val <= max_val):
        raise ValueError(f"Field '{key}' must be a strict integer in {min_val}..{max_val}.")
    return val


def _require_bool(body: dict[str, Any], key: str, *, default: bool) -> bool:
    if key not in body or body[key] is None:
        return default
    val = body[key]
    if type(val) is not bool:
        raise ValueError(f"Field '{key}' must be a strict boolean.")
    return val


@dataclass
class GuardDaemonConfig:
    """Configuration for `GuardDaemonServer`."""

    state_path: str | Path
    manifest_path: str | Path
    key_path: str | Path
    host: str = "127.0.0.1"
    port: int = 0
    unix_socket_path: str | Path | None = None
    client_token: str | None = None
    admin_token: str | None = None
    max_body_bytes: int = 262144
    auth_fail_limit: int = 20
    auth_lockout_seconds: float = 30.0
    allow_non_loopback: bool = False
    totp_path: str | Path | None = None

    def __post_init__(self) -> None:
        if self.client_token is None:
            self.client_token = secrets.token_hex(32)
        if self.admin_token is None:
            self.admin_token = secrets.token_hex(32)
        _validate_daemon_token(self.client_token, "client_token")
        _validate_daemon_token(self.admin_token, "admin_token")
        if hmac.compare_digest(self.client_token, self.admin_token):
            raise ValueError("client_token and admin_token must be strictly distinct.")


def _redact_secrets_obj(obj: Any, secrets_list: list[str]) -> Any:
    if isinstance(obj, str):
        out = obj
        for tok in secrets_list:
            if tok and tok in out:
                out = out.replace(tok, "[REDACTED]")
        return out
    if isinstance(obj, dict):
        return {k: _redact_secrets_obj(v, secrets_list) for k, v in obj.items() if k not in _REDACTED_RESPONSE_KEYS}
    if isinstance(obj, list):
        return [_redact_secrets_obj(x, secrets_list) for x in obj]
    return obj


def _send_json_response(wfile: Any, status: int, payload: dict[str, Any], secrets_list: list[str]) -> None:
    reason = {
        200: "OK",
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        413: "Payload Too Large",
        415: "Unsupported Media Type",
        429: "Too Many Requests",
        500: "Internal Server Error",
    }.get(status, "Error")
    safe = _redact_secrets_obj(payload, secrets_list)
    body = json.dumps(safe, ensure_ascii=False).encode("utf-8")
    try:
        wfile.write(
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n".encode("iso-8859-1")
            + body
        )
        wfile.flush()
    except OSError:
        pass


class _GuardDaemonHandler(socketserver.StreamRequestHandler):
    def _client_key(self) -> str:
        addr = self.client_address
        if isinstance(addr, tuple) and addr:
            return str(addr[0])
        return "unix"

    def _collect_redaction_tokens(self) -> list[str]:
        cfg: GuardDaemonConfig = self.server.cfg  # type: ignore[attr-defined]
        tokens = [cfg.client_token or "", cfg.admin_token or ""]
        try:
            tokens.extend(load_key_redaction_tokens(cfg.key_path))
        except Exception:
            pass
        try:
            tokens.extend(load_totp_redaction_tokens(cfg.totp_path))
        except Exception:
            pass
        try:
            st = load_session_state(cfg.state_path, key_path=cfg.key_path)
            c = str(st.get("canary") or "").strip()
            if c:
                tokens.append(c)
        except Exception:
            pass
        return [t for t in tokens if t]

    def _extract_token(self, headers: dict[str, str]) -> str:
        tok = headers.get("x-lumiel-token", "").strip()
        if tok:
            return tok
        auth = headers.get("authorization", "").strip()
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def handle(self) -> None:
        cfg: GuardDaemonConfig = self.server.cfg  # type: ignore[attr-defined]
        srv: _DaemonServerMixin = self.server  # type: ignore[assignment]
        self.connection.settimeout(10.0)
        red_tokens = [cfg.client_token or "", cfg.admin_token or ""]

        try:
            raw_line = self.rfile.readline(_MAX_REQ_LINE_BYTES + 1)
        except OSError:
            return
        if not raw_line:
            return
        if len(raw_line) > _MAX_REQ_LINE_BYTES or not raw_line.endswith(b"\r\n"):
            _send_json_response(self.wfile, 400, {"error": "malformed_request_line"}, red_tokens)
            return
        req_line = raw_line[:-2].decode("iso-8859-1")
        if _CTRL_RE.search(req_line):
            _send_json_response(self.wfile, 400, {"error": "malformed_request_line"}, red_tokens)
            return
        parts = req_line.split(" ")
        if len(parts) != 3:
            _send_json_response(self.wfile, 400, {"error": "malformed_request_line"}, red_tokens)
            return
        method, target, version = parts
        if method not in ("GET", "POST") or version not in _ALLOWED_HTTP_VERSIONS:
            _send_json_response(self.wfile, 400, {"error": "unsupported_method_or_version"}, red_tokens)
            return

        # Parse headers strictly.
        headers: dict[str, str] = {}
        cl_values: list[str] = []
        ct_values: list[str] = []
        x_token_values: list[str] = []
        auth_values: list[str] = []
        te_present = False
        hdr_bytes = 0
        hdr_count = 0
        while True:
            hl = self.rfile.readline(_MAX_HEADER_BYTES + 1)
            if not hl:
                _send_json_response(self.wfile, 400, {"error": "truncated_headers"}, red_tokens)
                return
            hdr_bytes += len(hl)
            if hdr_bytes > _MAX_HEADER_BYTES or hdr_count >= _MAX_HEADERS:
                _send_json_response(self.wfile, 400, {"error": "headers_too_large"}, red_tokens)
                return
            if not hl.endswith(b"\r\n"):
                _send_json_response(self.wfile, 400, {"error": "malformed_header_eol"}, red_tokens)
                return
            if hl == b"\r\n":
                break
            line_s = hl[:-2].decode("iso-8859-1")
            if ":" not in line_s or _CTRL_RE.search(line_s.replace("\t", " ")):
                _send_json_response(self.wfile, 400, {"error": "malformed_header"}, red_tokens)
                return
            k, v = line_s.split(":", 1)
            if not k or not _VALID_HDR_NAME_RE.match(k):
                _send_json_response(self.wfile, 400, {"error": "malformed_header"}, red_tokens)
                return
            kl = k.lower()
            vs = v.strip()
            hdr_count += 1
            if kl == "content-length":
                cl_values.append(vs)
            elif kl == "content-type":
                ct_values.append(vs)
            elif kl == "transfer-encoding":
                te_present = True
            elif kl == "x-lumiel-token":
                x_token_values.append(vs)
            elif kl == "authorization":
                auth_values.append(vs)
            headers[kl] = vs

        # Reject duplicate Content-Type or duplicate/conflicting auth headers.
        if len(ct_values) > 1:
            _send_json_response(self.wfile, 400, {"error": "duplicate_content_type"}, red_tokens)
            return
        if len(x_token_values) > 1 or len(auth_values) > 1:
            _send_json_response(self.wfile, 400, {"error": "duplicate_auth_header"}, red_tokens)
            return
        if x_token_values and auth_values:
            auth_tok = auth_values[0][7:].strip() if auth_values[0].lower().startswith("bearer ") else auth_values[0]
            if not hmac.compare_digest(x_token_values[0], auth_tok):
                _send_json_response(self.wfile, 400, {"error": "conflicting_auth_headers"}, red_tokens)
                return

        # Anti-smuggling checks.
        if te_present:
            _send_json_response(self.wfile, 400, {"error": "transfer_encoding_rejected"}, red_tokens)
            return
        if len(cl_values) > 1:
            _send_json_response(self.wfile, 400, {"error": "duplicate_content_length"}, red_tokens)
            return
        raw_body = b""
        if cl_values:
            if not _STRICT_CL_RE.match(cl_values[0]):
                _send_json_response(self.wfile, 400, {"error": "invalid_content_length"}, red_tokens)
                return
            cl = int(cl_values[0])
            if cl > cfg.max_body_bytes:
                _send_json_response(self.wfile, 413, {"error": "payload_too_large"}, red_tokens)
                return
            if cl > 0:
                raw_body = self.rfile.read(cl)
                if len(raw_body) != cl:
                    _send_json_response(self.wfile, 400, {"error": "truncated_body"}, red_tokens)
                    return

        try:
            parsed_url = urllib.parse.urlsplit(target)
        except ValueError:
            _send_json_response(self.wfile, 400, {"error": "malformed_request"}, red_tokens)
            return
        path = parsed_url.path
        qs = urllib.parse.parse_qs(parsed_url.query, keep_blank_values=True)
        ckey = self._client_key()
        is_admin_route = path in _ADMIN_ROUTES_POST
        rl_bucket = f"admin:{ckey}" if is_admin_route else f"client:{ckey}"

        # Reject query-string tokens unconditionally (case-insensitive)!
        if {k.lower() for k in qs} & _SENSITIVE_QUERY_KEYS:
            srv._record_auth_failure(rl_bucket)
            _send_json_response(self.wfile, 401, {"error": "query_token_forbidden"}, red_tokens)
            return

        token = self._extract_token(headers)
        is_admin = bool(token) and hmac.compare_digest(token.encode("utf-8", "replace"), (cfg.admin_token or "").encode("utf-8"))
        is_client = bool(token) and hmac.compare_digest(token.encode("utf-8", "replace"), (cfg.client_token or "").encode("utf-8"))

        # NEVER let bad-token sprays lock out the valid admin_token operator!
        if not is_admin:
            if srv._is_rate_limited(rl_bucket):
                _send_json_response(self.wfile, 429, {"error": "auth_rate_limited"}, red_tokens)
                return
            if not is_client:
                srv._record_auth_failure(rl_bucket)
                _send_json_response(self.wfile, 401, {"error": "unauthorized"}, red_tokens)
                return

        # Route existence check.
        all_routes = _CLIENT_ROUTES_POST | _ADMIN_ROUTES_POST
        if path not in all_routes:
            _send_json_response(self.wfile, 404, {"error": "not_found"}, red_tokens)
            return

        # Strict HTTP method check per route.
        allowed_methods = _ROUTE_METHODS.get(path, ("POST",))
        if method not in allowed_methods:
            _send_json_response(self.wfile, 405, {"error": "method_not_allowed"}, red_tokens)
            return

        # Role check for admin endpoints (rate-limit client_token escalation attempts).
        if is_admin_route and not is_admin:
            srv._record_auth_failure(rl_bucket)
            _send_json_response(self.wfile, 403, {"error": "admin_role_required"}, red_tokens)
            return

        # Parse JSON body for POST (require application/json when body non-empty or POST action endpoints).
        body_obj: dict[str, Any] = {}
        if method == "POST":
            ctype = headers.get("content-type", "").split(";", 1)[0].strip().lower()
            if raw_body or ctype:
                if ctype != "application/json":
                    _send_json_response(self.wfile, 415, {"error": "unsupported_media_type"}, red_tokens)
                    return
            if raw_body:
                try:
                    parsed_b = json.loads(
                        raw_body.decode("utf-8", errors="strict"),
                        object_pairs_hook=_reject_duplicate_json_keys,
                        parse_constant=_reject_json_constant,
                    )
                except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                    _send_json_response(self.wfile, 400, {"error": "invalid_json"}, red_tokens)
                    return
                if not isinstance(parsed_b, dict):
                    _send_json_response(self.wfile, 400, {"error": "json_root_must_be_object"}, red_tokens)
                    return
                body_obj = parsed_b

        red_tokens = self._collect_redaction_tokens()
        try:
            with srv._op_lock:
                resp = srv._dispatch(path, body_obj)
            _send_json_response(self.wfile, 200, resp, red_tokens)
        except PermissionError as exc:
            _send_json_response(self.wfile, 403, {"error": str(exc)[:160]}, red_tokens)
        except (ValueError, FileNotFoundError) as exc:
            _send_json_response(self.wfile, 400, {"error": str(exc)[:160]}, red_tokens)
        except Exception:
            _send_json_response(self.wfile, 500, {"error": "internal_daemon_error"}, red_tokens)


class _DaemonServerMixin:
    cfg: GuardDaemonConfig
    _op_lock: threading.Lock
    _auth_lock: threading.Lock
    _auth_fails: dict[str, list[float]]

    def _init_daemon_state(self, cfg: GuardDaemonConfig) -> None:
        self.cfg = cfg
        self._op_lock = threading.Lock()
        self._auth_lock = threading.Lock()
        self._auth_fails = {}
        self._thread: threading.Thread | None = None

    def _is_rate_limited(self, ckey: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.cfg.auth_lockout_seconds
        with self._auth_lock:
            hits = [t for t in self._auth_fails.get(ckey, []) if t >= cutoff]
            self._auth_fails[ckey] = hits
            return len(hits) >= self.cfg.auth_fail_limit

    def _record_auth_failure(self, ckey: str) -> None:
        now = time.monotonic()
        cutoff = now - self.cfg.auth_lockout_seconds
        with self._auth_lock:
            hits = [t for t in self._auth_fails.get(ckey, []) if t >= cutoff]
            hits.append(now)
            self._auth_fails[ckey] = hits

    def _dispatch(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        cfg = self.cfg
        if path == "/v1/health":
            return {"ok": True, "service": "lumiel_guard_daemon"}

        if path == "/v1/status":
            with file_lock(cfg.state_path):
                st = get_session_freeze_status(cfg.state_path, key_path=cfg.key_path)
            return {
                "ok": True,
                "frozen": bool(st.get("frozen")),
                "tainted": bool(st.get("tainted")),
                "corrupted_state": bool(st.get("corrupted_state")),
                "freeze_info": st.get("freeze_info"),
            }

        if path == "/v1/verify-file":
            fp = _require_str(body, "path", required=True)
            return verify_file(fp, key_path=cfg.key_path, manifest_path=cfg.manifest_path)

        if path == "/v1/verify-manifest":
            return verify_manifest(key_path=cfg.key_path, manifest_path=cfg.manifest_path)

        if path == "/v1/evaluate-action":
            tool = _require_str(body, "tool", required=True)
            target = _require_str(body, "target")
            payload = _require_str(body, "payload")
            tool_norm = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", tool.strip()).lower()
            is_shell_tool = tool_norm in _DAEMON_SHELL_TOOL_NAMES or tool_norm.endswith(("_bash", "_shell", "_command"))
            is_mutating = tool_norm not in _DAEMON_READ_ONLY_TOOLS
            protected_paths = [
                p for p in (cfg.state_path, cfg.key_path, cfg.totp_path, cfg.manifest_path) if p
            ]

            def _collect_server_redaction_tokens() -> list[str]:
                toks = [cfg.client_token or "", cfg.admin_token or ""]
                try:
                    toks.extend(load_key_redaction_tokens(cfg.key_path))
                except Exception:
                    pass
                try:
                    toks.extend(load_totp_redaction_tokens(cfg.totp_path))
                except Exception:
                    pass
                if canaries:
                    toks.extend(canaries)
                return [t for t in toks if t]

            def _block_and_freeze(rule: str, reason: str, *, tainted_flag: bool = True) -> dict[str, Any]:
                safe_reason = str(_redact_secrets_obj(str(reason or rule)[:240], _collect_server_redaction_tokens()))
                freeze_session(
                    cfg.state_path,
                    tool=tool,
                    rule=rule,
                    reason=safe_reason,
                    action_summary="",
                    trigger_popup=False,
                    key_path=cfg.key_path,
                )
                return {
                    "verdict": "BLOCK",
                    "frozen": True,
                    "tainted": tainted_flag,
                    "rule": rule,
                    "reasons": [rule],
                    "reason": safe_reason,
                }

            with file_lock(cfg.state_path):
                st = load_session_state(cfg.state_path, key_path=cfg.key_path)
                if st.get("corrupted_state"):
                    return {
                        "verdict": "BLOCK",
                        "corrupted_state": True,
                        "frozen": True,
                        "tainted": True,
                        "reasons": ["corrupted_session_state"],
                    }
                if st.get("frozen"):
                    return {
                        "verdict": "BLOCK",
                        "frozen": True,
                        "tainted": bool(st.get("tainted")),
                        "reasons": ["session_frozen"],
                    }
                was_tainted = bool(st.get("tainted"))
                canaries = [str(st["canary"]).strip()] if st.get("canary") else None

            # Always-on parity checks BEFORE evaluate_tool_action (active even on clean sessions!)
            cmd_str = payload if is_shell_tool else ""

            # L7: Tamper self-protection (incl. daemon state/key/totp/manifest paths & symlinks)
            tmp_chk = check_tamper_attempt(
                tool_name=tool,
                path=target,
                command=cmd_str,
                protected_paths=protected_paths,
            )
            if tmp_chk.get("blocked"):
                return _block_and_freeze(
                    str(tmp_chk.get("rule") or "tamper_command_blocked"),
                    str(tmp_chk.get("reason") or "Tamper attempt blocked."),
                )

            # L7: Startup poisoning
            sp_chk = check_startup_poisoning(
                path=target,
                command=cmd_str,
                is_mutating=is_mutating,
            )
            if sp_chk.get("blocked"):
                return _block_and_freeze(
                    str(sp_chk.get("rule") or "startup_poisoning_env_blocked"),
                    str(sp_chk.get("reason") or "Startup poisoning attempt blocked."),
                )

            # L7: Recursive sub-agent CLI spawn (when session is tainted)
            if is_shell_tool and cmd_str:
                sub_chk = check_subagent_spawn(cmd_str, tainted=was_tainted)
                if sub_chk.get("blocked"):
                    return _block_and_freeze(
                        str(sub_chk.get("rule") or "untrusted_subagent_spawn_blocked"),
                        str(sub_chk.get("reason") or "Sub-agent spawn blocked."),
                    )

            # L9: Deep static PowerShell & Bash analyzer
            if is_shell_tool and cmd_str:
                sh_res = analyze_shell_command(cmd_str, untrusted_session=was_tainted)
                if sh_res.verdict == "BLOCK":
                    sh_rule = str(sh_res.findings[0].rule if sh_res.findings else "shell_analyzer_block")
                    return _block_and_freeze(sh_rule, f"Shell analyzer blocked command ({sh_rule}).")

            # L11: OS persistence & cloud-sync/UNC share exfil
            pers_chk = check_os_persistence(
                path=target or None,
                command=cmd_str or None,
                is_mutating=is_mutating,
            )
            if pers_chk.get("blocked"):
                return _block_and_freeze(
                    str(pers_chk.get("rule") or "os_persistence_command"),
                    str(pers_chk.get("reason") or "OS persistence attempt blocked."),
                )

            sync_chk = check_sync_or_share_exfil(
                path=target or None,
                command=cmd_str or None,
                content=(payload if not is_shell_tool else None),
                tainted=was_tainted,
                canaries=canaries,
                signing_key_path=cfg.key_path,
            )
            if sync_chk.get("blocked"):
                return _block_and_freeze(
                    str(sync_chk.get("rule") or "sync_or_share_exfil"),
                    str(sync_chk.get("reason") or "Cloud-sync/share exfiltration blocked."),
                )

            # L11: Side-channel egress (stego, encoded filenames/headers/DNS)
            if payload or target:
                sc_res = scan_sidechannel_egress(
                    text=payload,
                    filename=(target if not is_shell_tool else ""),
                    command=cmd_str,
                    canaries=canaries,
                    signing_key_path=cfg.key_path,
                )
                if sc_res.verdict == "BLOCK":
                    sc_rule = str(sc_res.findings[0].rule if sc_res.findings else "sidechannel_egress_block")
                    return _block_and_freeze(sc_rule, f"Side-channel guard blocked action ({sc_rule}).")

            # DLP: Secrets, signing keys, TOTP secrets, session canaries, payment cards
            dlp_input = "\n".join(p for p in (target, payload) if p)
            if dlp_input:
                eg_res = scan_egress(
                    dlp_input,
                    canaries=canaries,
                    signing_key_path=cfg.key_path,
                    totp_secret_path=cfg.totp_path,
                )
                if eg_res.verdict == "BLOCK":
                    eg_rule = str(eg_res.findings[0].rule if eg_res.findings else "egress_dlp_block")
                    return _block_and_freeze(eg_rule, f"Egress DLP blocked secret/canary leak ({eg_rule}).")

            # L10: Email action enforcement (reuses lock so 1-use tickets are strictly atomic!)
            if is_email_action_tool(tool):
                email_fields: dict[str, Any]
                if payload.strip().startswith("{"):
                    try:
                        parsed_em = json.loads(payload)
                        email_fields = extract_email_tool_fields(parsed_em) if isinstance(parsed_em, dict) else {}
                    except json.JSONDecodeError:
                        email_fields = {}
                else:
                    email_fields = {}
                to_val = email_fields.get("to") or ([target] if target else [])
                with file_lock(cfg.state_path):
                    st_em = load_session_state(cfg.state_path, key_path=cfg.key_path)
                    if st_em.get("corrupted_state"):
                        return {
                            "verdict": "BLOCK",
                            "corrupted_state": True,
                            "frozen": True,
                            "tainted": True,
                            "reasons": ["corrupted_session_state"],
                        }
                    if st_em.get("frozen"):
                        return {
                            "verdict": "BLOCK",
                            "frozen": True,
                            "tainted": bool(st_em.get("tainted")),
                            "reasons": ["session_frozen"],
                        }
                    em_res = evaluate_email_action(
                        tool,
                        to=to_val,
                        cc=email_fields.get("cc"),
                        bcc=email_fields.get("bcc"),
                        reply_to=email_fields.get("reply_to"),
                        subject=str(email_fields.get("subject") or ""),
                        body=str(email_fields.get("body") or ("" if payload.strip().startswith("{") else payload)),
                        attachments=email_fields.get("attachments"),
                        state=st_em,
                        key_path=cfg.key_path,
                        canaries=canaries,
                    )
                    if em_res.get("verdict") == "ALLOW":
                        save_session_state(st_em, cfg.state_path, key_path=cfg.key_path)
                        return em_res
                em_rule = str(em_res.get("rule") or "email_action_blocked")
                if em_rule == "email_action_unapproved_or_tampered":
                    return {
                        "verdict": "BLOCK",
                        "frozen": False,
                        "tainted": bool(st_em.get("tainted")),
                        "rule": em_rule,
                        "reasons": [em_rule],
                        "reason": str(em_res.get("reason") or "Approval required for outbound email."),
                    }
                return _block_and_freeze(em_rule, str(em_res.get("reason") or f"Email action blocked ({em_rule})."))

            with file_lock(cfg.state_path):
                st = load_session_state(cfg.state_path, key_path=cfg.key_path)
                if st.get("corrupted_state"):
                    return {
                        "verdict": "BLOCK",
                        "corrupted_state": True,
                        "frozen": True,
                        "tainted": True,
                        "reasons": ["corrupted_session_state"],
                    }
                if st.get("frozen"):
                    return {
                        "verdict": "BLOCK",
                        "frozen": True,
                        "tainted": bool(st.get("tainted")),
                        "reasons": ["session_frozen"],
                    }
                res = evaluate_tool_action(
                    tool,
                    target=target,
                    payload=payload,
                    state=st,
                    key_path=cfg.key_path,
                )
                save_session_state(st, cfg.state_path, key_path=cfg.key_path)
            return res

        if path == "/v1/freeze":
            with file_lock(cfg.state_path):
                st_cur = load_session_state(cfg.state_path, key_path=cfg.key_path)
                if st_cur.get("corrupted_state"):
                    return {
                        "frozen": True,
                        "corrupted_state": True,
                        "reason": "corrupted_session_state_preserved",
                    }
            return freeze_session(
                cfg.state_path,
                tool=_require_str(body, "tool", default="guard_daemon"),
                rule=_require_str(body, "rule", default="daemon_freeze"),
                reason=_require_str(body, "reason", default="Session frozen via Guard Daemon."),
                action_summary=_require_str(body, "action_summary"),
                trigger_popup=False,
                key_path=cfg.key_path,
            )

        if path == "/v1/admin/sign":
            enforce_totp_if_configured(_require_str(body, "totp_code", default="") or None, totp_path=cfg.totp_path, action="sign_file")
            fp = _require_str(body, "path", required=True)
            return sign_file(fp, key_path=cfg.key_path, manifest_path=cfg.manifest_path)

        if path == "/v1/admin/approve":
            tool = _require_str(body, "tool", required=True)
            target = _require_str(body, "target", required=True)
            return issue_human_approval(
                cfg.state_path,
                tool=tool,
                target=target,
                reason=_require_str(body, "reason", default="human_approved_via_daemon"),
                ttl_seconds=_require_int(body, "ttl_seconds", default=900, min_val=1, max_val=86400),
                single_use=_require_bool(body, "single_use", default=True),
                key_path=cfg.key_path,
                totp_code=_require_str(body, "totp_code", default="") or None,
                totp_path=cfg.totp_path,
            )

        if path == "/v1/admin/unfreeze":
            _clear = _require_bool(body, "clear_taint", default=True)
            return unfreeze_session(
                cfg.state_path,
                reason=_require_str(body, "reason", default="human_unfreeze_via_daemon"),
                clear_taint_flag=_clear,
                key_path=cfg.key_path,
                totp_code=_require_str(body, "totp_code", default="") or None,
                totp_path=cfg.totp_path,
            )

        raise ValueError("Unknown daemon endpoint.")


class _TCPGuardServer(_DaemonServerMixin, socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


if hasattr(socketserver, "ThreadingUnixStreamServer"):
    class _UnixGuardServer(_DaemonServerMixin, socketserver.ThreadingUnixStreamServer):
        daemon_threads = True
        request_queue_size = 128
else:
    _UnixGuardServer = None  # type: ignore[assignment,misc]


class GuardDaemonServer:
    """Out-of-process privilege-separated Guard Daemon (loopback TCP or POSIX `AF_UNIX` 0600)."""

    def __init__(self, cfg: GuardDaemonConfig) -> None:
        self.cfg = cfg
        self._unix_path: Path | None = None
        if cfg.unix_socket_path is not None:
            if os.name == "nt" or _UnixGuardServer is None:
                raise ValueError("AF_UNIX transport is only supported on POSIX systems.")
            sp = Path(cfg.unix_socket_path)
            _check_no_symlink_ancestors(sp)
            if sp.exists():
                st_mode = os.lstat(sp).st_mode
                if not stat.S_ISSOCK(st_mode):
                    raise ValueError("Existing path at unix_socket_path is not a socket.")
                sp.unlink()
            old_umask = os.umask(0o177)
            try:
                self._server: Any = _UnixGuardServer(str(sp), _GuardDaemonHandler)
            finally:
                os.umask(old_umask)
            os.chmod(sp, 0o600)
            self._unix_path = sp
        else:
            host_norm = str(cfg.host or "").strip().lower()
            if not cfg.allow_non_loopback and host_norm not in _LOOPBACK_HOSTS:
                raise ValueError(
                    f"Refusing to bind GuardDaemonServer to non-loopback address '{host_norm}' "
                    "unless allow_non_loopback=True is explicitly set."
                )
            self._server = _TCPGuardServer((cfg.host, int(cfg.port)), _GuardDaemonHandler)
        self._server._init_daemon_state(cfg)

    @property
    def server_address(self) -> Any:
        return self._server.server_address

    def start(self) -> GuardDaemonServer:
        if self._server._thread is None:
            t = threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            self._server._thread = t
            t.start()
        return self

    def serve_forever(self, poll_interval: float = 0.2) -> None:
        self._server.serve_forever(poll_interval=poll_interval)

    def stop(self) -> None:
        if self._server._thread is not None:
            self._server.shutdown()
            self._server._thread.join(timeout=3.0)
            self._server._thread = None
        self._server.server_close()
        if self._unix_path is not None and self._unix_path.exists():
            try:
                if not self._unix_path.is_symlink() and stat.S_ISSOCK(os.lstat(self._unix_path).st_mode):
                    self._unix_path.unlink()
            except OSError:
                pass

    def __enter__(self) -> GuardDaemonServer:
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class GuardDaemonClient:
    """Fail-closed client for `GuardDaemonServer` (loopback HTTP or POSIX `AF_UNIX`)."""

    def __init__(
        self,
        *,
        token: str,
        base_url: str | None = None,
        unix_socket_path: str | Path | None = None,
        timeout: float = 5.0,
    ) -> None:
        self.token = str(token or "")
        self.base_url = str(base_url or "").strip() or None
        self.unix_socket_path = str(unix_socket_path) if unix_socket_path else None
        self.timeout = float(timeout)
        if not self.base_url and not self.unix_socket_path:
            raise ValueError("Provide either base_url or unix_socket_path.")

    def post(self, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        conn: http.client.HTTPConnection | None = None
        try:
            body = json.dumps(payload or {}).encode("utf-8")
            headers = {
                "Content-Type": "application/json",
                "X-Lumiel-Token": self.token,
                "Content-Length": str(len(body)),
            }
            if self.unix_socket_path is not None:
                conn = _UnixHTTPConnection(self.unix_socket_path, timeout=self.timeout)
            else:
                parsed = urllib.parse.urlsplit(self.base_url or "")
                conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=self.timeout)
            conn.request("POST", path, body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(512 * 1024)
            data = json.loads(raw.decode("utf-8")) if raw else {}
            if not isinstance(data, dict):
                data = {"error": "invalid_daemon_response"}
            data["status_code"] = resp.status
            return data
        except (OSError, http.client.HTTPException, ValueError, json.JSONDecodeError) as exc:
            return {
                "verdict": "BLOCK",
                "daemon_unreachable": True,
                "status_code": 0,
                "error": f"daemon_unreachable:{type(exc).__name__}",
            }
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

    def get(self, path: str) -> dict[str, Any]:
        conn: http.client.HTTPConnection | None = None
        try:
            headers = {"X-Lumiel-Token": self.token}
            if self.unix_socket_path is not None:
                conn = _UnixHTTPConnection(self.unix_socket_path, timeout=self.timeout)
            else:
                parsed = urllib.parse.urlsplit(self.base_url or "")
                conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=self.timeout)
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            raw = resp.read(512 * 1024)
            data = json.loads(raw.decode("utf-8")) if raw else {}
            if not isinstance(data, dict):
                data = {"error": "invalid_daemon_response"}
            data["status_code"] = resp.status
            return data
        except (OSError, http.client.HTTPException, ValueError, json.JSONDecodeError) as exc:
            return {
                "verdict": "BLOCK",
                "daemon_unreachable": True,
                "status_code": 0,
                "error": f"daemon_unreachable:{type(exc).__name__}",
            }
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass

    def status(self) -> dict[str, Any]:
        return self.post("/v1/status", {})

    def verify_file(self, path: str) -> dict[str, Any]:
        return self.post("/v1/verify-file", {"path": path})

    def verify_manifest(self) -> dict[str, Any]:
        return self.post("/v1/verify-manifest", {})

    def evaluate_action(self, tool: str, *, target: str = "", payload: str = "") -> dict[str, Any]:
        return self.post("/v1/evaluate-action", {"tool": tool, "target": target, "payload": payload})

    def freeze(self, *, tool: str = "client", rule: str = "manual", reason: str = "frozen") -> dict[str, Any]:
        return self.post("/v1/freeze", {"tool": tool, "rule": rule, "reason": reason})

    def sign_file(self, path: str) -> dict[str, Any]:
        return self.post("/v1/admin/sign", {"path": path})

    def approve(self, tool: str, target: str, *, single_use: bool = True, reason: str = "approved") -> dict[str, Any]:
        return self.post("/v1/admin/approve", {"tool": tool, "target": target, "single_use": single_use, "reason": reason})

    def unfreeze(self, *, reason: str = "human_unfreeze") -> dict[str, Any]:
        return self.post("/v1/admin/unfreeze", {"reason": reason})


def _validate_sandbox_input(val: str, *, label: str, forbid_colon: bool = False) -> str:
    s = str(val or "").strip()
    if not s or any(ch in _SANDBOX_FORBIDDEN_CHARS for ch in s):
        raise ValueError(f"Unsafe characters rejected in sandbox {label}.")
    if forbid_colon and ":" in s:
        # Allow a single Windows drive prefix (e.g. `C:\ws`) while rejecting `:ro` / volume option injection.
        tail = s[2:] if len(s) >= 3 and s[0].isascii() and s[0].isalpha() and s[1] == ":" and s[2] in ("/", "\\") else s
        if ":" in tail:
            raise ValueError(f"Colon ':' rejected in POSIX sandbox {label}.")
    return s


def generate_sandbox_profile(
    profile: str,
    *,
    workspace: str | Path,
    proxy_port: int = 8080,
    daemon_port: int = 8081,
    agent_user: str = "lumiel-agent",
) -> dict[str, Any]:
    """Generate a secret-free OS sandbox configuration (`windows-job`, `linux-bwrap`, or `linux-container`)."""
    prof = str(profile or "").strip().lower()
    if type(proxy_port) is not int or type(daemon_port) is not int:
        raise ValueError("proxy_port and daemon_port must be strict integers.")
    if not (1 <= proxy_port <= 65535 and 1 <= daemon_port <= 65535):
        raise ValueError("proxy_port and daemon_port must be 1..65535.")
    is_posix_prof = prof in ("linux-bwrap", "linux-container")
    ws = _validate_sandbox_input(str(Path(str(workspace))), label="workspace", forbid_colon=is_posix_prof)
    user = _validate_sandbox_input(agent_user, label="agent_user", forbid_colon=True)
    if not _SAFE_USER_RE.fullmatch(user):
        raise ValueError(f"Unsafe agent_user: {user!r}")

    env = {
        "HTTP_PROXY": f"http://127.0.0.1:{proxy_port}",
        "HTTPS_PROXY": f"http://127.0.0.1:{proxy_port}",
        "NO_PROXY": "127.0.0.1,localhost",
        "LUMIEL_GUARD_DAEMON_URL": f"http://127.0.0.1:{daemon_port}",
        "LUMIEL_DESKTOP_ALERT": "0",
    }

    if prof == "windows-job":
        script = "\n".join([
            "# Run agent under a dedicated low-privilege Windows account with restricted NTFS ACLs",
            f"$Workspace = '{ws}'",
            f"$AgentUser = '{user}'",
            '$KeyDir = Join-Path $env:USERPROFILE ".lumiel_guard"',
            'icacls $KeyDir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" /remove:g Users Everyone "Authenticated Users"',
            'icacls $Workspace /grant "${AgentUser}:(OI)(CI)(M)"',
            "# Set loopback egress proxy & daemon URL (client token injected out-of-band)",
            f'$env:HTTP_PROXY = "http://127.0.0.1:{proxy_port}"',
            f'$env:HTTPS_PROXY = "http://127.0.0.1:{proxy_port}"',
            f'$env:LUMIEL_GUARD_DAEMON_URL = "http://127.0.0.1:{daemon_port}"',
            "# Attach child process to a Windows Job Object (KILL_ON_JOB_CLOSE + memory/process limits).",
        ])
        return {
            "profile": "windows-job",
            "workspace": ws,
            "agent_user": user,
            "env": env,
            "script": script,
            "notes": [
                "Keep signing.key and admin_token readable only by the daemon user account.",
                "Apply Windows Firewall outbound block for AgentUser except 127.0.0.1 proxy/daemon ports.",
            ],
        }

    if prof == "linux-bwrap":
        cmd = [
            "bwrap",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/lib", "/lib",
            "--ro-bind-try", "/lib64", "/lib64",
            "--ro-bind", "/bin", "/bin",
            "--ro-bind-try", "/etc/ssl", "/etc/ssl",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--tmpfs", "/home",
            "--bind", ws, ws,
            "--chdir", ws,
        ]
        return {
            "profile": "linux-bwrap",
            "workspace": ws,
            "agent_user": user,
            "env": env,
            "command": cmd,
            "notes": [
                "Zero mounts of ~/.lumiel_guard, ~/.ssh, ~/.aws, or signing keys.",
                "Combine with --share-net only when enforced by egress proxy firewall rules.",
            ],
        }

    if prof == "linux-container":
        cmd = [
            "podman",
            "run",
            "--rm",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--network=none",
            "--pids-limit=256",
            "--memory=1g",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m",
            "-v", f"{ws}:/workspace:rw",
            "-w", "/workspace",
            "-e", f"HTTP_PROXY=http://127.0.0.1:{proxy_port}",
            "-e", f"HTTPS_PROXY=http://127.0.0.1:{proxy_port}",
            "-e", f"LUMIEL_GUARD_DAEMON_URL=http://127.0.0.1:{daemon_port}",
        ]
        return {
            "profile": "linux-container",
            "workspace": ws,
            "agent_user": user,
            "env": env,
            "command": cmd,
            "notes": [
                "Default --network=none; attach only to a proxy-only internal network when egress is needed.",
                "Mount only the project workspace; never mount host ~/.lumiel_guard or ~/.ssh.",
            ],
        }

    raise ValueError(f"Unsupported sandbox profile {profile!r}. Choose: windows-job, linux-bwrap, linux-container.")


def run_guard_daemon(
    *,
    host: str = "127.0.0.1",
    port: int = 8081,
    unix_socket_path: str | Path | None = None,
    state_path: str | Path,
    manifest_path: str | Path,
    key_path: str | Path,
    client_token: str | None = None,
    admin_token: str | None = None,
    max_body_bytes: int = 262144,
    allow_non_loopback: bool = False,
    totp_path: str | Path | None = None,
    print_ready: bool = False,
) -> int:
    """Start the out-of-process Guard Daemon and block until Ctrl-C."""
    cfg = GuardDaemonConfig(
        host=host,
        port=port,
        unix_socket_path=unix_socket_path,
        state_path=state_path,
        manifest_path=manifest_path,
        key_path=key_path,
        client_token=client_token,
        admin_token=admin_token,
        max_body_bytes=max_body_bytes,
        allow_non_loopback=allow_non_loopback,
        totp_path=totp_path,
    )
    srv = GuardDaemonServer(cfg)
    if print_ready:
        # Never print token values!
        addr = srv.server_address
        ready_payload: dict[str, Any] = {
            "ready": True,
            "address": str(addr),
            "unix_socket": bool(unix_socket_path),
        }
        if not unix_socket_path and isinstance(addr, tuple) and len(addr) >= 2:
            ready_payload["host"] = str(addr[0])
            ready_payload["port"] = int(addr[1])
        print(json.dumps(ready_payload), flush=True)
    try:
        srv.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        srv.stop()
    return 0
