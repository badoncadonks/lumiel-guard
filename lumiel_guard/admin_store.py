"""Persistent operator settings: configuration, egress allowlist, timed disable and uninstall.

Everything lives in ``~/.lumiel_guard`` (outside every workspace, and denied to agents by
``tamper_guard``). Pure Python 3.10+ standard library.

Security properties:
- Files are written atomically with mode 0600 and carry an HMAC when a signing key exists. A file that
  is unreadable, unsigned while a key exists, or edited by hand is ignored, so protection stays on.
- Every change needs a TOTP code once TOTP is set up, and is written to the SIEM log first. When the
  change cannot be logged it does not happen.
- ``disable`` always expires, never lifts a freeze and never lifts self-protection.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
import time
from typing import Any, Callable

from . import quick_re as re
from .containment import _try_load_optional_key, file_lock
from .domain_rules import _normalize_domain_pattern
from .onboarding import (
    _atomic_write_json,
    _create_timestamped_backup,
    _default_state_env,
    _ensure_within_root,
    _reject_unsafe_raw_path,
    hook_script,
    is_our_script,
)
from .session_guard import project_state_path
from .siem_log import SIEMLogger, sanitize_siem_field
from .tamper_guard import check_tamper_attempt
from .totp_auth import (
    _reject_symlink_and_ancestors,
    enforce_totp_if_configured,
    resolve_totp_path,
)
from .trust_signing import generate_signing_key, resolve_key_path

MAX_DISABLE_MINUTES = 480
DEFAULT_DISABLE_MINUTES = 15
_MAX_ALLOWLIST = 500
_CLOCK_SKEW_S = 120

_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off"})
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")
_LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".intranet", ".lan", ".home", ".corp", ".onion", ".arpa")
# Anyone can publish under these names, so allowing one allows every stranger hosted there.
_SHARED_HOSTS = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.br", "com.au", "co.jp", "co.in", "com.pt", "co.nz", "com.mx",
    "co.za", "com.cn", "com.tr", "com.ar", "co.kr", "com.sg", "com.hk", "com.tw", "github.io", "gitlab.io",
    "vercel.app", "netlify.app", "herokuapp.com", "pages.dev", "workers.dev", "web.app", "firebaseapp.com",
    "appspot.com", "run.app", "onrender.com", "fly.dev", "glitch.me", "repl.co", "replit.app", "surge.sh",
    "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com", "loca.lt", "serveo.net", "amazonaws.com",
    "s3.amazonaws.com", "cloudfront.net", "azurewebsites.net", "windows.net", "blob.core.windows.net",
    "googleusercontent.com", "storage.googleapis.com", "blogspot.com", "wordpress.com", "webhook.site",
    "requestbin.net", "pipedream.net", "pastebin.com", "transfer.sh", "file.io", "oast.fun", "oast.pro",
    "interact.sh", "burpcollaborator.net", "duckdns.org", "nip.io", "sslip.io",
})


def home_dir() -> Path:
    return Path.home() / ".lumiel_guard"


def config_path() -> Path:
    return home_dir() / "config.json"


def disable_path() -> Path:
    return home_dir() / "disabled.json"


def default_siem_path() -> Path:
    return home_dir() / "siem.jsonl"


def siem_path() -> Path:
    raw = (os.environ.get("LUMIEL_SIEM_LOG_PATH") or "").strip()
    return Path(raw).expanduser() if raw else default_siem_path()


# --- settings -------------------------------------------------------------------------------------------


def _bool_value(raw: str) -> str:
    low = raw.strip().lower()
    if low in _TRUE:
        return "1"
    if low in _FALSE:
        return "0"
    raise ValueError("expected on or off")


def _choice(*allowed: str) -> Callable[[str], str]:
    def check(raw: str) -> str:
        low = raw.strip().lower()
        if low not in allowed:
            raise ValueError(f"expected one of: {', '.join(allowed)}")
        return low

    return check


def _file_value(raw: str) -> str:
    text = _reject_unsafe_raw_path(raw.strip(), "path")
    p = Path(str(text)).expanduser()
    if not p.is_absolute():
        raise ValueError("expected an absolute path")
    if p.is_dir():
        raise ValueError("expected a file, not a folder")
    _reject_symlink_and_ancestors(p)
    return str(p)


def _port_value(raw: str) -> str:
    text = raw.strip()
    if not re.fullmatch(r"[0-9]{1,5}", text) or not 1024 <= int(text) <= 65535:
        raise ValueError("expected a port between 1024 and 65535")
    return str(int(text))


# name -> (environment variable, validator, default, description)
SETTINGS: dict[str, tuple[str, Callable[[str], str], str, str]] = {
    "strict_taint": ("LUMIEL_STRICT_TAINT", _bool_value, "1", "Block risky actions after untrusted input"),
    "outside_content": ("LUMIEL_OUTSIDE_CONTENT", _choice("work", "strict"), "work", "After an agent reads a web page or email"),
    "visible_mode": ("LUMIEL_VISIBLE_MODE", _choice("warn", "strict"), "warn", "Visible suspicious text: warn or block"),
    "strict_visual_ocr": ("LUMIEL_STRICT_VISUAL_OCR", _bool_value, "1", "Block images that OCR cannot read"),
    "desktop_alert": ("LUMIEL_DESKTOP_ALERT", _bool_value, "1", "Show a desktop alert on freeze"),
    "read_only": ("LUMIEL_READ_ONLY", _bool_value, "0", "Refuse every action that writes"),
    "siem_log_path": ("LUMIEL_SIEM_LOG_PATH", _file_value, "", "Event log file"),
    "totp_secret_path": ("LUMIEL_TOTP_SECRET_PATH", _file_value, "", "TOTP secret file"),
    "ui_port": ("LUMIEL_UI_PORT", _port_value, "8765", "Port for the local console"),
}
_PATH_SETTINGS = frozenset({"siem_log_path", "totp_secret_path"})


# --- signed storage -------------------------------------------------------------------------------------


def _doc_hmac(doc: dict[str, Any], key: bytes) -> str:
    body = {k: v for k, v in doc.items() if k != "hmac"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace")
    return hmac.new(key, b"lumiel_admin_v1|" + canonical, hashlib.sha256).hexdigest()


def _read_doc(path: Path) -> tuple[dict[str, Any] | None, str]:
    """Return ``(doc, problem)``: ``(None, "")`` when absent, ``(None, reason)`` when it cannot be trusted."""
    try:
        _reject_symlink_and_ancestors(path)
        if not path.exists():
            return None, ""
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, f"unreadable ({type(exc).__name__})"
    if not isinstance(doc, dict) or doc.get("version") != 1:
        return None, "not a Lumiel Guard file"
    key = _try_load_optional_key(None)
    mac = doc.get("hmac")
    if key is not None:
        if not isinstance(mac, str) or not hmac.compare_digest(mac, _doc_hmac(doc, key)):
            return None, "signature missing or invalid"
    elif mac is not None:
        return None, "signed, but the signing key is missing"
    return doc, ""


def _write_doc(path: Path, doc: dict[str, Any]) -> None:
    _reject_symlink_and_ancestors(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    doc = {k: v for k, v in doc.items() if k != "hmac"}
    doc["version"] = 1
    key = _try_load_optional_key(None)
    if key is not None:
        doc["hmac"] = _doc_hmac(doc, key)
    _atomic_write_json(path, doc, mode=0o600)


def load_config() -> tuple[dict[str, Any], str]:
    """Return ``({"settings", "allowed_domains"}, problem)`` with every entry validated again."""
    doc, problem = _read_doc(config_path())
    out: dict[str, Any] = {"settings": {}, "allowed_domains": []}
    if doc is None:
        return out, problem
    raw = doc.get("settings")
    for name, value in (raw if isinstance(raw, dict) else {}).items():
        spec = SETTINGS.get(name)
        if spec is None or not isinstance(value, str):
            continue
        try:
            out["settings"][name] = spec[1](value)
        except (OSError, ValueError):
            continue
    domains = doc.get("allowed_domains")
    for d in (domains if isinstance(domains, list) else [])[:_MAX_ALLOWLIST]:
        try:
            out["allowed_domains"].append(validate_domain(d))
        except ValueError:
            continue
    return out, problem


# Values that only make the checks stricter. They count even in a file whose signature is not valid.
_TIGHTER = {"strict_taint": "1", "outside_content": "strict", "visible_mode": "strict", "strict_visual_ocr": "1", "read_only": "1"}


def _tighter_settings() -> dict[str, str]:
    """What an untrusted settings file may still do: tighten, never relax."""
    try:
        raw = json.loads(config_path().read_text(encoding="utf-8"))["settings"]
        return {name: value for name, value in _TIGHTER.items() if raw.get(name) == value}
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return {}


def apply_config_env() -> list[str]:
    """Export stored settings as defaults. A variable that is already set always wins."""
    applied: list[str] = []
    cfg, problem = load_config()
    if problem:
        cfg["settings"] = _tighter_settings()
    values = {SETTINGS[name][0]: value for name, value in cfg["settings"].items()}
    default_totp = home_dir() / "totp.json"
    if "LUMIEL_TOTP_SECRET_PATH" not in values and default_totp.exists():
        values["LUMIEL_TOTP_SECRET_PATH"] = str(default_totp)
    if cfg["allowed_domains"]:
        values["LUMIEL_ALLOWED_DOMAINS"] = ",".join(cfg["allowed_domains"])
    for env, value in values.items():
        if not (os.environ.get(env) or "").strip():
            os.environ[env] = value
            applied.append(env)
    return applied


# --- authorization and audit ----------------------------------------------------------------------------


def totp_in_use(totp_path: str | Path | None = None, *, action: str) -> Path | None:
    """The TOTP secret file every command checks against. Raises when the settings that name it cannot be trusted.

    A path given by the caller can never replace the one already set up.
    """
    configured = resolve_totp_path(None)
    if configured is None and (home_dir() / "totp.json").exists():
        configured = home_dir() / "totp.json"
    if configured is None:
        cfg, problem = load_config()
        if problem:
            raise PermissionError(f"{config_path()} is {problem}, so the TOTP setting is unknown. Review and delete that file.")
        configured = resolve_totp_path(cfg["settings"].get("totp_secret_path") or None)
    given = resolve_totp_path(totp_path) if totp_path is not None else None
    if configured is not None and given is not None:
        if os.path.abspath(given) != os.path.abspath(configured):
            raise PermissionError(f"TOTP 2FA rejected for '{action}': --totp-path is not the secret in use.")
    return configured or given


def require_totp(totp_code: str | None, *, totp_path: str | Path | None = None, action: str) -> None:
    """Check the TOTP code, when an authenticator is set up."""
    enforce_totp_if_configured(totp_code, totp_path=totp_in_use(totp_path, action=action), action=action)


def new_signing_key(key_path: str | Path | None = None, *, overwrite: bool = False) -> dict[str, Any]:
    """Create the signing key and sign the stored settings with it, so that they stay in use."""
    cfg, problem = load_config()
    made = generate_signing_key(key_path, overwrite=overwrite)
    if not problem and os.path.abspath(resolve_key_path(key_path)) == os.path.abspath(resolve_key_path(None)):
        resign_config(cfg)
    return made


def audit(action: str, reason: str, *, verdict: str = "INFO") -> None:
    """Record an operator action. Raises when the event cannot be written."""
    SIEMLogger(siem_path()).emit(
        event_type=f"admin_{action}", layer="operator", verdict=verdict, tool="lumiel-guard", rule=action, reason=reason
    )


def _update_config(change: Callable[[dict[str, Any]], str], action: str) -> None:
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(path):
        cfg, problem = load_config()
        if problem:
            raise ValueError(f"{path} is {problem}. Review it, then run `lumiel-guard config reset`.")
        summary = change(cfg)
        audit(action, summary)
        _write_doc(path, cfg)


def resign_config(cfg: dict[str, Any]) -> None:
    """Sign settings that were stored before the signing key existed, so they stay in use."""
    if config_path().exists():
        with file_lock(config_path()):
            _write_doc(config_path(), cfg)


def config_view() -> dict[str, Any]:
    """Settings with their source. Paths to secrets are reported as set or not set, never shown."""
    cfg, problem = load_config()
    rows = []
    for name, (env, _check, default, desc) in SETTINGS.items():
        env_value = (os.environ.get(env) or "").strip()
        stored = cfg["settings"].get(name)
        if stored is not None and env_value in ("", stored):
            value, source = stored, "config"
        elif env_value:
            value, source = env_value, "environment"
        else:
            value, source = default, "default"
        if name == "totp_secret_path":
            value = "configured" if value else ""
        rows.append({
            "name": name,
            "value": sanitize_siem_field(value, max_chars=260),
            "source": source,
            "description": desc,
        })
    return {"config_path": str(config_path()), "problem": problem, "settings": rows}


def config_set(
    name: str, value: str, *, totp_code: str | None = None, totp_path: str | None = None, new_totp_code: str | None = None
) -> dict[str, Any]:
    key = str(name or "").strip().lower()
    if key not in SETTINGS:
        raise ValueError(f"Unknown setting '{key[:60]}'. Valid names: {', '.join(SETTINGS)}")
    try:
        clean = SETTINGS[key][1](str(value))
    except ValueError as exc:
        raise ValueError(f"Invalid value for {key}: {exc}") from exc
    if key == "totp_secret_path" and not Path(clean).exists():
        raise ValueError("Invalid value for totp_secret_path: file not found")
    in_use = totp_in_use(totp_path, action="config")
    if key == "totp_secret_path" and (in_use is None or os.path.abspath(in_use) != os.path.abspath(clean)):
        # From here on every change needs a code from the new file, so the owner shows one first.
        fresh = new_totp_code or (totp_code if in_use is None else None)
        if not fresh:
            option = "--totp-code" if in_use is None else "--new-totp-code"
            raise PermissionError(f"Pass a current code of the new secret file with {option}. It has to work before it is used.")
        enforce_totp_if_configured(totp_code, totp_path=in_use, action="config")
        enforce_totp_if_configured(fresh, totp_path=clean, action="config (new secret file)")
    else:
        enforce_totp_if_configured(totp_code, totp_path=in_use, action="config")

    def change(cfg: dict[str, Any]) -> str:
        cfg["settings"][key] = clean
        return f"set {key}" + ("" if key in _PATH_SETTINGS else f" to {clean}")

    _update_config(change, "config_set")
    return {"ok": True, "command": "config", "action": "set", "name": key}


def config_reset(name: str | None = None, *, totp_code: str | None = None, totp_path: str | None = None) -> dict[str, Any]:
    key = str(name or "").strip().lower() or None
    if key is not None and key not in SETTINGS:
        raise ValueError(f"Unknown setting '{key[:60]}'. Valid names: {', '.join(SETTINGS)}")
    require_totp(totp_code, totp_path=totp_path, action="config")
    if key is None:
        # Whole reset also repairs an untrusted file, so it does not go through `_update_config`.
        path = config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(path):
            cfg, _problem = load_config()
            audit("config_reset", "all settings back to defaults")
            _write_doc(path, {"settings": {}, "allowed_domains": cfg["allowed_domains"]})
        return {"ok": True, "command": "config", "action": "reset", "name": "all"}

    def change(cfg: dict[str, Any]) -> str:
        cfg["settings"].pop(key, None)
        return f"reset {key}"

    _update_config(change, "config_reset")
    return {"ok": True, "command": "config", "action": "reset", "name": key}


# --- allowlist ------------------------------------------------------------------------------------------


def validate_domain(raw: Any) -> str:
    """Accept one plain registrable domain or host. Everything that could widen the list is refused."""
    if not isinstance(raw, str) or raw != raw.strip() or not raw:
        raise ValueError("Invalid domain: empty or padded with spaces")
    if not raw.isascii():
        raise ValueError("Invalid domain: use the ASCII (xn--) form, look-alike letters are refused")
    if "*" in raw:
        raise ValueError("Invalid domain: wildcards are refused, subdomains are already covered")
    if any(c in raw for c in ":/\\@?#%"):
        raise ValueError("Invalid domain: give the host only, without scheme, port, user or path")
    norm = _normalize_domain_pattern(raw)
    if norm is None or not _DOMAIN_RE.match(norm):
        raise ValueError("Invalid domain: expected something like api.example.com")
    if norm.endswith(_LOCAL_SUFFIXES):
        raise ValueError("Invalid domain: local and internal names are refused")
    if norm in _SHARED_HOSTS:
        raise ValueError(f"Invalid domain: anyone can publish under {norm}, add the exact host instead")
    return norm


def allowlist_view() -> dict[str, Any]:
    cfg, problem = load_config()
    return {"allowed_domains": sorted(cfg["allowed_domains"]), "count": len(cfg["allowed_domains"]), "problem": problem}


def allowlist_change(
    action: str, domain: str, *, totp_code: str | None = None, totp_path: str | None = None
) -> dict[str, Any]:
    if action not in ("add", "remove"):
        raise ValueError("Allowlist action must be add or remove")
    dom = validate_domain(domain)
    require_totp(totp_code, totp_path=totp_path, action="allowlist")
    changed = False

    def change(cfg: dict[str, Any]) -> str:
        nonlocal changed
        items: list[str] = cfg["allowed_domains"]
        changed = (dom in items) == (action == "remove")
        if changed and action == "add":
            if len(items) >= _MAX_ALLOWLIST:
                raise ValueError(f"The allowlist is full ({_MAX_ALLOWLIST} entries)")
            items.append(dom)
        elif changed:
            items.remove(dom)
        return f"{action} {dom}" + ("" if changed else " (no change)")

    _update_config(change, f"allowlist_{action}")
    return {"ok": True, "command": "allowlist", "action": action, "domain": dom, "changed": changed}


# --- timed disable --------------------------------------------------------------------------------------


def disable_status(now: float | None = None) -> dict[str, Any]:
    """Current timed disable. Anything doubtful means protection is on."""
    off = {"disabled": False, "until_epoch": 0, "seconds_left": 0, "reason": ""}
    doc, problem = _read_doc(disable_path())
    if doc is None:
        return {**off, "problem": problem}
    t = time.time() if now is None else now
    start, until = doc.get("since_epoch"), doc.get("until_epoch")
    if type(start) is not int or type(until) is not int:
        return {**off, "problem": "invalid times"}
    if not (start - _CLOCK_SKEW_S <= t < until and 0 < until - start <= MAX_DISABLE_MINUTES * 60):
        return {**off, "problem": ""}
    return {
        "disabled": True,
        "until_epoch": until,
        "seconds_left": int(until - t),
        "reason": str(doc.get("reason") or "")[:160],
        "problem": "",
    }


def disable_protection(
    minutes: int = DEFAULT_DISABLE_MINUTES,
    *,
    reason: str,
    totp_code: str | None = None,
    totp_path: str | None = None,
) -> dict[str, Any]:
    if type(minutes) is not int or not 1 <= minutes <= MAX_DISABLE_MINUTES:
        raise ValueError(f"--minutes must be between 1 and {MAX_DISABLE_MINUTES}")
    why = sanitize_siem_field(reason, max_chars=160)
    if not why:
        raise ValueError("A reason is required: it goes to the event log")
    require_totp(totp_code, totp_path=totp_path, action="disable")
    now = int(time.time())
    path = disable_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(path):
        audit("disable", f"protection off for {minutes} min: {why}", verdict="WARN")
        _write_doc(path, {"since_epoch": now, "until_epoch": now + minutes * 60, "reason": why})
    return {"ok": True, "command": "disable", "action": "disable", **disable_status()}


def enable_protection(*, reason: str = "operator") -> dict[str, Any]:
    """End a timed disable. Turning protection back on never needs a code."""
    path = disable_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(path):
        was = disable_status()["disabled"]
        _reject_symlink_and_ancestors(path)
        path.unlink(missing_ok=True)
        audit("enable", f"protection on: {sanitize_siem_field(reason, max_chars=120)}")
    return {"ok": True, "command": "disable", "action": "enable", "was_disabled": was, "disabled": False}


def bypass_while_disabled(event: Any) -> bool:
    """Whether a hook may let ``event`` through because the operator turned protection off for now.

    Self-protection stays on: a call that touches Lumiel Guard itself is still inspected in full.
    """
    if not isinstance(event, dict) or not disable_status()["disabled"]:
        return False
    stack: list[Any] = [event.get("tool_input")]
    seen = 0
    while stack:
        cur = stack.pop()
        seen += 1
        if seen > 5_000:
            return False
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
        elif isinstance(cur, str) and cur:
            if len(cur) > 65_536 and "lumiel" in cur.lower():
                return False
            text = cur[:65_536]
            if check_tamper_attempt(command=text)["blocked"]:
                return False
            if len(text) < 4_096 and "\n" not in text and check_tamper_attempt(path=text)["blocked"]:
                return False
    return True


# --- uninstall ------------------------------------------------------------------------------------------

_PURGE_NAMES = ("config.json", "disabled.json", "signing.key", "totp.json")


def _strip_claude_settings(settings: dict[str, Any], defaults: dict[str, str], root: Path) -> bool:
    """Remove only what ``init`` adds. Returns whether anything changed."""
    changed = False

    def _is_our_hook(entry: Any) -> bool:
        script = hook_script(entry, root)
        return script is not None and (is_our_script(script) or not script.exists())

    hooks = settings.get("hooks")
    if isinstance(hooks, dict):
        for stage in list(hooks):
            entries = hooks[stage]
            if not isinstance(entries, list):
                continue
            kept = []
            for entry in entries:
                subs = entry.get("hooks") if isinstance(entry, dict) else None
                if isinstance(subs, list) and any(_is_our_hook(h) for h in subs):
                    changed = True
                    rest = [h for h in subs if not _is_our_hook(h)]
                    if rest:
                        kept.append({**entry, "hooks": rest})
                else:
                    kept.append(entry)
            if kept:
                hooks[stage] = kept
            else:
                del hooks[stage]
        if not hooks:
            del settings["hooks"]
    env = settings.get("env")
    if isinstance(env, dict):
        for name, value in {"LUMIEL_CONTAINMENT_POLICY": "default", **defaults}.items():
            if env.get(name) == value:  # another value was chosen by the owner
                del env[name]
                changed = True
        if not env:
            del settings["env"]
    return changed


def _used_elsewhere(state_dir: Path) -> bool:
    """Whether another project or a connected agent still depends on the shared files."""
    from .universal import agents_view

    others = [d for d in (home_dir() / "sessions").glob("*/") if d.name != "roots" and d != state_dir]
    return any(any(d.glob("session*.json")) for d in others) or any(a["status"] not in ("missing", "off") for a in agents_view())


def uninstall(
    target_dir: str | Path = ".",
    *,
    purge: bool = False,
    dry_run: bool = False,
    totp_code: str | None = None,
    totp_path: str | None = None,
) -> dict[str, Any]:
    """Undo ``init`` in one project. Backups are kept; keys, logs and state stay unless ``purge`` is set."""
    root = Path(_reject_unsafe_raw_path(target_dir, "target_dir")).expanduser().resolve(strict=False)
    if not root.is_dir():
        raise ValueError(f"Folder not found: {root}")
    if not dry_run:
        require_totp(totp_code, totp_path=totp_path, action="uninstall")
    defaults = _default_state_env(root)
    claude = root / ".claude" / "settings.json"
    cursor = root / ".cursor" / "lumiel_guard_config.json"
    proxy = root / "lumiel_mcp_proxy_example.json"
    plan: list[tuple[str, Path, dict[str, Any] | None]] = []

    if claude.exists():
        _ensure_within_root(root, claude)
        try:
            settings = json.loads(claude.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"{claude} could not be read safely ({type(exc).__name__}); nothing was changed.") from exc
        if not isinstance(settings, dict):
            raise ValueError(f"{claude} is not a JSON object; nothing was changed.")
        if _strip_claude_settings(settings, defaults, root):
            plan.append(("update" if settings else "remove", claude, settings or None))
    for path in (cursor, proxy):
        if path.exists():
            _ensure_within_root(root, path)
            plan.append(("remove", path, None))

    # Purge touches only names this product creates, never a whole folder.
    purge_files: list[Path] = []
    state_dir = project_state_path(defaults["LUMIEL_SESSION_STATE"]).parent
    # The key, the authenticator, the settings and the log belong to every project. The last one takes them along.
    shared = purge and _used_elsewhere(state_dir)
    if purge:
        if not shared:
            for base in {home_dir(), siem_path().parent}:
                purge_files += [p for p in base.glob(siem_path().name + "*") if p.is_file()]
            purge_files += [home_dir() / n for n in _PURGE_NAMES if (home_dir() / n).is_file()]
        if state_dir.is_dir() and not state_dir.is_symlink():
            purge_files += [p for p in state_dir.iterdir() if p.is_file()]
        purge_files = list(dict.fromkeys(purge_files))

    result: dict[str, Any] = {
        "ok": True,
        "command": "uninstall",
        "dry_run": bool(dry_run),
        "target_dir": str(root),
        "changes": [f"{what} {p.relative_to(root).as_posix()}" for what, p, _ in plan],
        "backups_created": [],
        "purged": [str(p) for p in purge_files],
        "kept": [] if purge and not shared else [str(p) for p in (resolve_key_path(None), siem_path()) if p.exists()],
    }
    if dry_run:
        return result
    audit("uninstall", f"{len(plan)} project files, purge={'yes' if purge else 'no'}", verdict="WARN")
    for what, path, payload in plan:
        result["backups_created"].append(str(_create_timestamped_backup(path, root)))
        if what == "update" and payload is not None:
            _atomic_write_json(path, payload, mode=0o600)
        else:
            path.unlink()
    # The line above may just have created the log, so it is listed again here.
    for path in [*purge_files, *([siem_path()] if purge and not shared else [])]:
        path.unlink(missing_ok=True)
    return result
