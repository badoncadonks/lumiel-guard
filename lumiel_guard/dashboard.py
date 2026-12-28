"""Local web console: live session state, event feed, layer status and TOTP-protected operator actions.

Pure Python 3.10+ standard library, no outside requests, no third-party assets.

Security properties:
- Binds to 127.0.0.1 only. There is no option to change that, and the Host header is checked so a
  rebound DNS name cannot reach it.
- A random token is made at every start. It travels in the URL fragment, which browsers never send,
  and every API call must carry it in a header. That also stops cross-site requests.
- Changes additionally need a same-origin request and a valid one-time TOTP code.
- Log content is data: the page inserts it with ``textContent`` only, under a CSP without inline code.
- Responses are stripped of signing-key, TOTP and canary material before they leave the process.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import sys
import threading
import time
from typing import Any
import webbrowser

from . import quick_re as re
from . import __version__
from .admin_store import (
    allowlist_change,
    allowlist_view,
    audit,
    config_reset,
    config_set,
    config_view,
    default_siem_path,
    disable_status,
    enable_protection,
    home_dir,
)
from .agent_freeze import get_session_freeze_status, unfreeze_session
from .containment import load_provenance_store
from .dashboard_page import render_page
from .onboarding import read_env_block, run_doctor
from .session_guard import list_session_files, load_session_state
from .siem_log import sanitize_siem_field
from .tamper_guard import check_watchdog_health
from .totp_auth import get_totp_status, load_totp_redaction_tokens, resolve_totp_path
from .trust_signing import load_key_redaction_tokens

HOST = "127.0.0.1"
DEFAULT_PORT = 8765
_MAX_BODY = 8 * 1024
_MAX_EVENTS = 250
_TAIL_BYTES = 512 * 1024
_MAX_STREAMS = 8
_POLL_S = 0.3
_HEARTBEAT_S = 15.0
_DOCTOR_TTL_S = 10.0

_EVENT_TEXT = {
    "timestamp_utc": 64, "event_id": 64, "event_type": 64, "layer": 64, "verdict": 32, "tool": 80, "rule": 160,
    "reason": 480, "provenance_sha256": 64, "host_os": 64, "stop_id": 16,
}
_HOUR_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:")
_FREEZE_TYPES = frozenset({"agent_freeze", "posttool_freeze"})

_LAYERS = (
    ("L1", "Output filter", "Stops data hidden in links, images and replies"),
    ("L2", "Containment", "Tracks untrusted input and blocks risky actions after it"),
    ("L3", "Egress proxy", "Limits which domains a tainted session can reach"),
    ("L4", "Browser guard", "Checks screenshots, clicks and navigation"),
    ("L5", "Typed extraction", "Turns untrusted text into fixed, typed fields"),
    ("L6", "Guard daemon", "Runs checks outside the agent process"),
    ("L7", "Tamper protection", "Protects keys, hooks and settings, with TOTP"),
    ("L8", "Repo scanner", "Finds traps in repositories before you open them"),
    ("L9", "Shell analyzer", "Decodes and inspects PowerShell and Bash"),
    ("L10", "Email shield", "Checks mail, invites and attachments"),
    ("L11", "Persistence guard", "Blocks startup entries and side channels"),
    ("L12", "Cross-layer checks", "Attack chains replayed against every release"),
)
_RULE_LAYERS = (
    (re.compile(r"^(output_|markdown_(?:image|ref)|css_|api_secret|aws_|github_token|google_api|jwt_|payment_|private_key|"
                r"slack_|canary_|egress_dlp)"), "L1"),
    (re.compile(r"^(visual_|malformed_base64_image|screenshot)"), "L4"),
    (re.compile(r"^(tamper_|human_only|lumiel_env|hook_self|session_state_|provenance_store_|trust_|startup_|totp_|"
                r"signing_key|untrusted_subagent)"), "L7"),
    (re.compile(r"^(email_|ics_)"), "L10"),
    (re.compile(r"^(sidechannel_|sync_or_share|os_persistence|windows_shortcut)"), "L11"),
    (re.compile(r"^(git_|repo_|npmrc|vscode_|devcontainer)"), "L8"),
    (re.compile(r"^(bash_|ps_|powershell_|dev_binary_|interpreter_|exfil_|destructive_|defender_|decoded_|cmd_|"
                r"command_|lolbin|dns_or_subshell|env_or_keychain)"), "L9"),
    (re.compile(r"^(tainted_|session_frozen|corrupted_|camel_|read_only|tampered_provenance)"), "L2"),
)


def layer_for_rule(rule: str) -> str:
    """Layer that owns a rule name, or an empty string for general content detection."""
    first = str(rule or "").split(",")[0].strip().lower()
    return next((layer for pattern, layer in _RULE_LAYERS if pattern.match(first)), "")


def event_kind(ev: dict[str, Any]) -> str:
    if ev.get("event_type") in _FREEZE_TYPES:
        return "FREEZE"
    verdict = str(ev.get("verdict") or "").upper()
    return verdict if verdict in ("ALLOW", "WARN", "BLOCK") else "INFO"


def _clean_event(raw: Any) -> dict[str, Any] | None:
    """Keep only known fields with bounded, redacted text. The log may hold lines nobody here wrote."""
    if not isinstance(raw, dict):
        return None
    ev: dict[str, Any] = {}
    for name, limit in _EVENT_TEXT.items():
        value = raw.get(name)
        ev[name] = sanitize_siem_field(value, max_chars=limit) if isinstance(value, (str, int, float)) else ""
    for flag in ("session_tainted", "session_frozen"):
        ev[flag] = raw.get(flag) is True
    ev["kind"] = event_kind(ev)
    ev["attempts"] = 1
    ev["guard_layer"] = layer_for_rule(ev["rule"]) if ev["kind"] in ("BLOCK", "FREEZE") else ""
    return ev


class EventLog:
    """Follows the JSONL log. Counts the whole current file and keeps the most recent events."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._reset(None)

    def _reset(self, path: Path | None) -> None:
        self._path = path
        self._offset = 0
        self._inode = None
        self._partial = b""
        self.counts = {"ALLOW": 0, "WARN": 0, "BLOCK": 0, "FREEZE": 0, "INFO": 0}
        self.layers: dict[str, int] = {}
        self.hours: dict[str, list[int]] = {}  # UTC hour -> [passed, stopped]
        self.events: list[dict[str, Any]] = []

    def read(self, path: Path) -> dict[str, Any]:
        with self._lock:
            try:
                st = path.stat()
                if path != self._path or st.st_size < self._offset or st.st_ino != self._inode:
                    self._reset(path)
                    self._inode = st.st_ino
                if st.st_size > self._offset and path.is_file() and not path.is_symlink():
                    with open(path, "rb") as fh:
                        fh.seek(self._offset)
                        while chunk := fh.read(_TAIL_BYTES):
                            self._offset += len(chunk)
                            self._feed(chunk)
            except OSError:
                if not path.exists():
                    self._reset(path)
            return {
                "counts": {**self.counts, "TOTAL": sum(self.counts.values())},
                "layers": dict(self.layers),
                "hours": {k: list(v) for k, v in self.hours.items()},
                "events": list(reversed(self.events)),
            }

    def _feed(self, chunk: bytes) -> None:
        *lines, self._partial = (self._partial + chunk).split(b"\n")
        if len(self._partial) > _TAIL_BYTES:
            self._partial = b""
        for line in lines:
            if not line.strip() or len(line) > 65_536:
                continue
            try:
                ev = _clean_event(json.loads(line))
            except (ValueError, RecursionError):
                continue
            if ev is None:
                continue
            self.counts[ev["kind"]] += 1
            if ev["guard_layer"]:
                self.layers[ev["guard_layer"]] = self.layers.get(ev["guard_layer"], 0) + 1
            if ev["kind"] != "INFO" and _HOUR_RE.match(ev["timestamp_utc"]):
                hour = self.hours.setdefault(ev["timestamp_utc"][:13], [0, 0])
                hour[ev["kind"] in ("BLOCK", "FREEZE")] += 1
                if len(self.hours) > 48:
                    del self.hours[min(self.hours)]
            self._add(ev)
        del self.events[:-_MAX_EVENTS]


    def _add(self, ev: dict[str, Any]) -> None:
        """Attempts at the same blocked action are one line, moved to the top, with their number."""
        same = next((e for e in self.events if e["stop_id"] == ev["stop_id"]), None) if ev["stop_id"] else None
        if same is None:
            self.events.append(ev)
            return
        self.events.remove(same)
        first = ev if ev["kind"] == "FREEZE" != same["kind"] else same
        self.events.append({**first, "event_id": same["event_id"], "attempts": same["attempts"] + 1, "timestamp_utc": ev["timestamp_utc"]})


class Console:
    """Reads the live state of one project and carries out operator actions on it."""

    def __init__(self, project_dir: str | Path = ".") -> None:
        self.project = Path(project_dir).expanduser().resolve(strict=False)
        self.log = EventLog()
        self._doctor: tuple[float, Any, dict[str, Any]] = (0.0, None, {})
        self._doctor_lock = threading.Lock()

    def env(self, name: str) -> str:
        """Explicit variable first, then what `init` wrote into the project (hooks see the same)."""
        value = (os.environ.get(name) or "").strip()
        return value or read_env_block(self.project / ".claude" / "settings.json").get(name, "")

    @property
    def key_path(self) -> str | None:
        return self.env("LUMIEL_SIGNING_KEY_PATH") or None

    def log_path(self) -> Path:
        raw = self.env("LUMIEL_SIEM_LOG_PATH")
        return Path(raw).expanduser() if raw else default_siem_path()

    def totp_path(self) -> Path | None:
        configured = resolve_totp_path(self.env("LUMIEL_TOTP_SECRET_PATH") or None)
        default = home_dir() / "totp.json"
        return configured or (default if default.exists() else None)

    def totp_fault(self) -> str:
        """Why no code can work, when the secret file is there in name only."""
        status = get_totp_status(self.totp_path())
        if not (status.get("corrupted") or status.get("missing") or status.get("reason")):
            return ""
        return "The authenticator file is damaged or missing. Restore it, or remove it from .lumiel_guard in your user folder and set up a new authenticator."

    needs_target = False  # one project: what is shown and what is opened are always the same

    @staticmethod
    def _target(state: str, session: dict[str, Any]) -> str:
        """Names one freeze of one project, so that a code never opens another one than the page showed."""
        info = session.get("freeze_info") if isinstance(session.get("freeze_info"), dict) else {}
        return hashlib.sha256(f"{state}|{info.get('stop_id') or ''}|{info.get('timestamp_utc') or ''}".encode("utf-8")).hexdigest()[:32]

    def fingerprint(self) -> tuple[Any, ...]:
        """Cheap signature of everything the page shows. A change triggers a push."""
        paths = [self.log_path(), self.project / ".claude" / "settings.json"]
        paths += [home_dir() / n for n in ("config.json", "disabled.json", "totp.json")]
        for name in ("LUMIEL_SESSION_STATE", "LUMIEL_PROVENANCE_STORE"):
            if self.env(name):
                paths.append(Path(self.env(name)).expanduser())
        if self.env("LUMIEL_SESSION_STATE"):
            paths += list_session_files(self.env("LUMIEL_SESSION_STATE"))[:20]
        sig: list[Any] = [disable_status()["disabled"]]
        for p in paths:
            try:
                st = p.stat()
                sig.append((str(p), st.st_mtime_ns, st.st_size))
            except OSError:
                sig.append((str(p), 0, 0))
        return tuple(sig)

    def doctor(self, situation: Any = None) -> dict[str, Any]:
        """Setup checks, cached because some are slow. A new `situation` (state, setup) runs them again."""
        with self._doctor_lock:
            age, seen, cached = self._doctor
            if cached and seen == situation and time.monotonic() - age < _DOCTOR_TTL_S:
                return cached
            rep = run_doctor(
                project_dir=self.project,
                state_path=self.env("LUMIEL_SESSION_STATE") or None,
                provenance_store=self.env("LUMIEL_PROVENANCE_STORE") or None,
                key_path=self.key_path,
            )
            res = {
                "status": rep["status"],
                "checks": [{k: str(c[k])[:400] for k in ("name", "status", "detail")} for c in rep["checks"]],
            }
            self._doctor = (time.monotonic(), situation, res)
            return res

    def _hooked(self, doctor: dict[str, Any], settings: dict[str, str]) -> tuple[bool, bool]:
        """Whether the hooks run, and whether anything was set up at all."""
        hooks = any(c["name"] == "hooks" and c["status"] == "pass" for c in doctor["checks"])
        return hooks, hooks or bool(settings)

    def _layers(self, hits: dict[str, int], hooks: bool, state: str, daemon: dict[str, Any]) -> list[dict[str, Any]]:
        hooked = ("on", "Active in the hooks") if hooks else ("off", "Hooks are not installed")
        store = bool(self.env("LUMIEL_PROVENANCE_STORE"))
        l2 = hooked
        if hooks and not (state and store):
            l2 = ("partial", "Session state is not configured")
        l6 = ("idle", "Not running, optional")
        if daemon.get("enabled"):
            l6 = ("on", "Running") if daemon.get("healthy") else ("off", "Not reachable, calls are blocked")
        l7 = hooked
        if hooks and self.totp_path() is None:
            l7 = ("partial", "Authenticator is not set up")
        status = {
            "L1": hooked, "L2": l2, "L3": ("idle", "Starts with the egress-proxy command"), "L4": hooked,
            "L5": ("idle", "Used through the MCP server"), "L6": l6, "L7": l7,
            "L8": hooked, "L9": hooked, "L10": hooked, "L11": hooked, "L12": ("idle", "Runs in the test suite"),
        }
        return [
            {"id": lid, "name": name, "about": about, "status": status[lid][0], "note": status[lid][1],
             "blocks": hits.get(lid, 0)}
            for lid, name, about in _LAYERS
        ]

    def _provenance(self) -> dict[str, Any]:
        store = self.env("LUMIEL_PROVENANCE_STORE")
        if not store:
            return {"configured": False, "problem": "", "total": 0, "items": []}
        data = load_provenance_store(Path(store).expanduser(), key_path=self.key_path)
        paths = data.get("untrusted_paths", {})
        items = [
            {
                "label": sanitize_siem_field(rec.get("label") or key, max_chars=160),
                "origin": sanitize_siem_field(rec.get("origin_kind"), max_chars=40),
                "seen": sanitize_siem_field(rec.get("ts_utc"), max_chars=40),
                "sha256": sanitize_siem_field(rec.get("sha256"), max_chars=64),
            }
            for key, rec in paths.items() if isinstance(rec, dict)
        ]
        items.sort(key=lambda r: r["seen"], reverse=True)
        problem = "The ledger is corrupted or was edited" if data.get("corrupted") else ""
        return {"configured": True, "problem": problem, "total": len(items), "items": items[:100]}

    def snapshot(self) -> dict[str, Any]:
        log = self.log.read(self.log_path())
        state = self.env("LUMIEL_SESSION_STATE")
        session = get_session_freeze_status(state, key_path=self.key_path) if state else {}
        settings = read_env_block(self.project / ".claude" / "settings.json")
        off = disable_status()
        doctor = self.doctor((session.get("frozen"), session.get("tainted"), off["disabled"], settings, str(self.totp_path())))
        hooks, wired = self._hooked(doctor, settings)
        daemon = check_watchdog_health(self.env("LUMIEL_GUARD_DAEMON_URL") or None)
        if session.get("frozen") or session.get("corrupted_state"):
            mode = "FROZEN"
        elif off["disabled"]:
            mode = "OFF"
        elif not wired:
            mode = "NOT_SET_UP"
        elif session.get("tainted"):
            mode = "TAINTED"
        else:
            mode = "PROTECTED"
        info = session.get("freeze_info") if isinstance(session.get("freeze_info"), dict) else None
        freeze = None
        if info:
            freeze = {k: sanitize_siem_field(info.get(k), max_chars=400) for k in ("rule", "tool", "reason", "timestamp_utc")}
            freeze["layer"] = layer_for_rule(freeze["rule"])
        totp = get_totp_status(self.totp_path())
        cfg = config_view()
        return {
            "version": __version__,
            "project": self.project.name,
            "mode": mode,
            "freeze": freeze,
            "target": self._target(state, session),
            "sessions": session.get("sessions", 0),
            "disabled": {"seconds_left": off["seconds_left"], "reason": sanitize_siem_field(off["reason"], max_chars=160)},
            "daemon": "running" if daemon.get("enabled") and daemon.get("healthy") else
                      "unreachable" if daemon.get("enabled") else "not used",
            "totp": bool(totp.get("configured")) and not totp.get("missing") and not totp.get("corrupted"),
            "counts": log["counts"],
            "events": log["events"],
            "hours": log["hours"],
            "layers": self._layers(log["layers"], hooks, state, daemon),
            "doctor": doctor,
            "provenance": self._provenance(),
            "allowlist": allowlist_view(),
            "config": {"problem": cfg["problem"], "settings": cfg["settings"]},
        }

    def act(self, action: str, body: dict[str, Any]) -> dict[str, Any]:
        """Run one operator action. Every one of them needs TOTP to be set up and a valid code."""
        code = body.get("totp_code")
        if self.totp_path() is None:
            raise PermissionError("Set up TOTP first: run `lumiel-guard totp-init` in a terminal.")
        if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6,8}", code):
            raise PermissionError("Enter the 6-digit code from your authenticator app.")
        if self.totp_fault():
            raise PermissionError(self.totp_fault())
        totp = str(self.totp_path())

        def text(name: str) -> str:
            value = body.get(name)
            if not isinstance(value, str) or not value.strip() or len(value) > 400:
                raise ValueError(f"Missing or invalid field: {name}")
            return value

        if action == "unfreeze":
            state = self.env("LUMIEL_SESSION_STATE")
            if not state:
                raise ValueError("This project has no session state. Run `lumiel-guard init` first.")
            target = body.get("target")
            if (self.needs_target or target is not None) and target != self._target(state, get_session_freeze_status(state, key_path=self.key_path)):
                raise ValueError("What is frozen has changed. Read it again, then enter the code. It was not used.")
            res = unfreeze_session(
                state, reason="reviewed in the console", key_path=self.key_path, totp_code=code, totp_path=totp
            )
            audit("unfreeze", "session unfrozen in the console")
            return {"ok": True, "was_frozen": res["was_frozen"]}
        if action in ("allowlist/add", "allowlist/remove"):
            return allowlist_change(action.split("/")[1], text("domain"), totp_code=code, totp_path=totp)
        if action == "config/set":
            name = text("name")
            if name == "totp_secret_path":
                raise ValueError("Change the TOTP secret file from a terminal.")
            return config_set(name, text("value"), totp_code=code, totp_path=totp)
        if action == "config/reset":
            return config_reset(text("name"), totp_code=code, totp_path=totp)
        if action == "enable":
            from .admin_store import require_totp

            require_totp(code, totp_path=totp, action="enable")
            return enable_protection(reason="console")
        raise LookupError(action)

    def redact(self, payload: str) -> str:
        """Last line of defense: no key, TOTP secret or canary leaves, whatever field it ended up in."""
        tokens = [*load_key_redaction_tokens(self.key_path), *load_totp_redaction_tokens(self.totp_path())]
        state = self.env("LUMIEL_SESSION_STATE")
        if state:
            for p in [Path(state).expanduser(), *list_session_files(state)[:20]]:
                if p.exists():
                    tokens.append(str(load_session_state(p, key_path=self.key_path).get("canary") or ""))
        for tok in tokens:
            if len(tok) >= 8:
                payload = payload.replace(tok, "[redacted]")
        return payload


class _Handler(BaseHTTPRequestHandler):
    server: "ConsoleServer"
    protocol_version = "HTTP/1.1"
    server_version = "LumielGuard"
    sys_version = ""
    timeout = 20

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        """Requests are not logged: stderr belongs to the operator."""

    def _headers(self, status: int, ctype: str, length: int | None, csp: str = "default-src 'none'") -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        if length is not None:
            self.send_header("Content-Length", str(length))
        self.send_header("Content-Security-Policy", csp + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cache-Control", "no-store")
        if status >= 400:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        data = self.server.console.redact(json.dumps(payload, ensure_ascii=True)).encode("ascii")
        self._headers(status, "application/json; charset=utf-8", len(data))
        if self.command != "HEAD":
            self.wfile.write(data)

    def _host_ok(self) -> bool:
        hosts = self.headers.get_all("Host") or []
        return len(hosts) == 1 and hosts[0].lower() in self.server.allowed_hosts

    def _token_ok(self) -> bool:
        given = (self.headers.get("X-Lumiel-Token") or "").encode("utf-8", "replace")
        return hmac.compare_digest(given, self.server.token.encode("ascii"))

    def _same_origin(self, *, required: bool) -> bool:
        if (self.headers.get("Sec-Fetch-Site") or "same-origin").lower() not in ("same-origin", "none"):
            return False
        origin = self.headers.get("Origin")
        if origin is None:
            return not required
        return origin.lower() in {f"http://{h}" for h in self.server.allowed_hosts}

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            return self._json(421, {"error": "Unknown host"})
        if self.path == "/":
            nonce = secrets.token_urlsafe(18)
            page = render_page(nonce).encode("utf-8")
            csp = f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; img-src data:"
            self._headers(200, "text/html; charset=utf-8", len(page), csp)
            self.wfile.write(page)
            return None
        if self.path not in ("/api/state", "/api/stream"):
            return self._json(404, {"error": "Not found"})
        if not self._token_ok() or not self._same_origin(required=False):
            return self._json(401, {"error": "Open the address printed in the terminal"})
        if self.path == "/api/state":
            return self._json(200, self.server.console.snapshot())
        return self._stream()

    def _stream(self) -> None:
        if not self.server.streams.acquire(blocking=False):
            return self._json(503, {"error": "Too many open consoles"})
        self.server.count_stream(1)
        try:
            self.close_connection = True
            self._headers(200, "text/event-stream; charset=utf-8", None)
            last: tuple[Any, ...] | None = None
            sent = time.monotonic()
            while not self.server.stopping.is_set():
                mark = self.server.console.fingerprint()
                if mark != last:
                    last = mark
                    data = self.server.console.redact(json.dumps(self.server.console.snapshot(), ensure_ascii=True))
                    self.wfile.write(b"data: " + data.encode("ascii") + b"\n\n")
                    self.wfile.flush()
                    sent = time.monotonic()
                elif time.monotonic() - sent > _HEARTBEAT_S:
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    sent = time.monotonic()
                self.server.stopping.wait(_POLL_S)
        except OSError:
            pass
        finally:
            self.server.count_stream(-1)
            self.server.streams.release()
        return None

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_ok():
            return self._json(421, {"error": "Unknown host"})
        if not self._token_ok():
            return self._json(401, {"error": "Open the address printed in the terminal"})
        if not self._same_origin(required=True):
            return self._json(403, {"error": "Cross-site request refused"})
        if (self.headers.get("Content-Type") or "").split(";")[0].strip().lower() != "application/json":
            return self._json(415, {"error": "Expected JSON"})
        length = self.headers.get("Content-Length") or ""
        if self.headers.get("Transfer-Encoding") or not re.fullmatch(r"[0-9]{1,6}", length):
            return self._json(411, {"error": "Content-Length required"})
        if int(length) > _MAX_BODY:
            return self._json(413, {"error": "Request too large"})
        try:
            body = json.loads(self.rfile.read(int(length)).decode("utf-8"))
            if not isinstance(body, dict):
                raise ValueError("Expected a JSON object")
            if not self.path.startswith("/api/"):
                raise LookupError(self.path)
            if self.path.startswith("/api/app/"):
                return self._json(200, self.server.app_action(self.path[len("/api/app/"):], body))
            return self._json(200, self.server.console.act(self.path[len("/api/"):], body))
        except LookupError:
            return self._json(404, {"error": "Not found"})
        except PermissionError as exc:
            return self._json(403, {"error": _friendly(str(exc))})
        except RecursionError:
            return self._json(400, {"error": "Invalid JSON"})
        except ValueError as exc:
            return self._json(400, {"error": sanitize_siem_field(exc, max_chars=300)})
        except OSError as exc:
            return self._json(500, {"error": f"Could not save the change ({type(exc).__name__})"})


def _friendly(message: str) -> str:
    if "replay" in message:
        return "That code was already used. Wait for the next one."
    if "lock" in message:
        return "Too many wrong codes. Try again in 5 minutes."
    if "invalid" in message or "rejected" in message:
        return "Wrong code. Check the time on your phone and try again."
    return sanitize_siem_field(message, max_chars=300)


class ConsoleServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR would let another local process take over the same port.
    allow_reuse_address = os.name != "nt"

    def __init__(self, project_dir: str | Path = ".", port: int = 0) -> None:
        self.console = Console(project_dir)
        self.token = secrets.token_urlsafe(32)
        self.open_streams = 0
        self._count_lock = threading.Lock()
        self.streams = threading.BoundedSemaphore(_MAX_STREAMS)
        self.stopping = threading.Event()
        super().__init__((HOST, port), _Handler)
        self.allowed_hosts = frozenset({f"{HOST}:{self.port}", f"localhost:{self.port}"})

    def count_stream(self, change: int) -> None:
        with self._count_lock:
            self.open_streams += change

    def app_action(self, action: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        """Actions of the desktop window. The plain console has none."""
        raise LookupError(action)

    @property
    def port(self) -> int:
        return int(self.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.port}/#{self.token}"

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A browser closing a connection is not worth a traceback."""

    def shutdown(self) -> None:
        self.stopping.set()
        super().shutdown()


def run_dashboard(*, project_dir: str | Path = ".", port: int | None = None, open_browser: bool = True) -> int:
    """Serve the console until Ctrl+C."""
    wanted = port if port is not None else int((os.environ.get("LUMIEL_UI_PORT") or "").strip() or DEFAULT_PORT)
    if wanted != 0 and not 1024 <= wanted <= 65535:
        raise ValueError("--port must be 0 or between 1024 and 65535")
    try:
        server = ConsoleServer(project_dir, wanted)
    except OSError as exc:
        raise OSError(f"Port {wanted} is in use. Try --port 0 to pick a free one.") from exc
    sys.stdout.write(f"Lumiel Guard console: {server.url}\nPress Ctrl+C to stop.\n")
    sys.stdout.flush()
    if open_browser:
        threading.Thread(target=webbrowser.open, args=(server.url,), daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.stopping.set()
        server.server_close()
    return 0
