"""One-command diagnostics (``run_doctor``) and safe project onboarding (``run_init``).

Pure Python 3.10+ standard library only.

Security guarantees:
- NEVER reads, hashes, prints, or returns raw HMAC signing key material.
- ``run_init`` enforces strict canonical path validation, rejects NUL bytes,
  explicit ``..`` traversal segments, and symlink escapes outside ``target_dir``.
- Creates timestamped backups (``<file>.lumiel.bak.<timestamp>``) before modifying
  any existing configuration file, preserving unrelated user keys.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

from . import linear_model
from . import quick_re as re
from .agent_freeze import get_session_freeze_status
from .containment import load_provenance_store
from .late import late
from .path_norm import try_get_long_path_name
from .trust_signing import (
    TRUSTED_SIGNED,
    generate_signing_key,
    resolve_key_path,
    resolve_manifest_path,
    verify_manifest,
)

subprocess, shutil, tempfile = late("subprocess"), late("shutil"), late("tempfile")

platform = late("platform")

_ALLOWED_TARGETS = frozenset({"claude", "cursor", "mcp-proxy"})
_MIN_FREE_DISK_GB = 2.0
_REPLACE_MAX_RETRIES = 10


def _make_check(
    name: str,
    status: str,
    detail: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "status": status,
        "detail": detail,
        "data": data if data is not None else {},
    }


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _is_windows() -> bool:
    return os.name == "nt"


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


def _atomic_write_json(dest: Path, payload: dict[str, Any], *, mode: int = 0o600) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        try:
            os.chmod(tmp_name, mode)
        except OSError:
            pass
        _atomic_replace_with_retry(tmp_name, dest)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _check_signing_key_permissions(kp: Path) -> dict[str, Any]:
    """Verify signing key existence and owner-only permissions without reading key bytes."""
    if not kp.exists() or not kp.is_file():
        return _make_check(
            "signing_key",
            "warn",
            f"Signing key not found at {kp}. Run init or keygen to create one outside the LLM context.",
            {"exists": False, "key_path": str(kp)},
        )
    try:
        st = os.stat(kp)
    except OSError as exc:
        return _make_check(
            "signing_key",
            "fail",
            f"Cannot stat signing key at {kp} ({type(exc).__name__}).",
            {"exists": True, "key_path": str(kp)},
        )
    if st.st_size <= 0:
        return _make_check(
            "signing_key",
            "fail",
            f"Signing key file is empty: {kp}.",
            {"exists": True, "key_path": str(kp), "size_bytes": 0},
        )
    if _is_windows():
        icacls_bin = shutil.which("icacls")
        if not icacls_bin:
            return _make_check(
                "signing_key",
                "warn",
                "Signing key exists, but icacls is unavailable to verify NTFS ACL.",
                {"exists": True, "key_path": str(kp), "size_bytes": st.st_size, "acl_checked": False},
            )
        user = (os.environ.get("USERNAME") or "").strip().lower()
        try:
            chk = subprocess.run(
                [icacls_bin, str(kp)],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return _make_check(
                "signing_key",
                "warn",
                f"Signing key exists, but icacls check failed ({type(exc).__name__}).",
                {"exists": True, "key_path": str(kp), "size_bytes": st.st_size, "acl_checked": False},
            )
        out_low = (chk.stdout or "").lower()
        broad_groups = ("everyone:", "builtin\\users:", "nt authority\\authenticated users:")
        has_broad = any(g in out_low for g in broad_groups)
        has_user = (not user) or (user in out_low)
        if chk.returncode == 0 and has_user and not has_broad:
            return _make_check(
                "signing_key",
                "pass",
                "Signing key exists with owner-only Windows NTFS ACL.",
                {"exists": True, "key_path": str(kp), "size_bytes": st.st_size, "acl_owner_only": True},
            )
        return _make_check(
            "signing_key",
            "warn",
            "Signing key ACL may allow broad local access (Users/Everyone/Authenticated Users).",
            {"exists": True, "key_path": str(kp), "size_bytes": st.st_size, "acl_owner_only": False},
        )

    mode_bits = st.st_mode & 0o777
    if mode_bits == 0o600:
        return _make_check(
            "signing_key",
            "pass",
            "Signing key exists with POSIX mode 0o600.",
            {"exists": True, "key_path": str(kp), "size_bytes": st.st_size, "mode": oct(mode_bits)},
        )
    if mode_bits & 0o004:
        return _make_check(
            "signing_key",
            "fail",
            f"Signing key is world-readable (mode {oct(mode_bits)}); run chmod 600.",
            {"exists": True, "key_path": str(kp), "size_bytes": st.st_size, "mode": oct(mode_bits)},
        )
    return _make_check(
        "signing_key",
        "warn",
        f"Signing key permissions are {oct(mode_bits)}; expected 0o600.",
        {"exists": True, "key_path": str(kp), "size_bytes": st.st_size, "mode": oct(mode_bits)},
    )


def _find_existing_ancestor(path: Path) -> Path:
    cur = path.expanduser().resolve(strict=False)
    while not cur.exists() and cur != cur.parent:
        cur = cur.parent
    return cur if cur.exists() else Path.cwd()


def _default_state_env(target_root: Path) -> dict[str, str]:
    """Per-project session state and provenance ledger plus the shared event log, kept outside the workspace the agent can write to."""
    digest = hashlib.sha256(os.path.normcase(str(target_root)).encode("utf-8")).hexdigest()[:16]
    base = Path.home() / ".lumiel_guard" / "sessions" / digest
    return {
        "LUMIEL_SESSION_STATE": str(base / "session.json"),
        "LUMIEL_PROVENANCE_STORE": str(base / "provenance.json"),
        "LUMIEL_SIEM_LOG_PATH": str(base.parent.parent / "siem.jsonl"),
    }


_HOOK_SCRIPT_RE = re.compile(r"""["']([^"']*integrations/(?:pre|post)tool_hook\.py)["']|(\S*integrations/(?:pre|post)tool_hook\.py)""")


def hook_script(entry: Any, project: Path) -> Path | None:
    """The hook script a Claude Code entry starts, when it is named like ours."""
    command = str(entry.get("command") or "").replace("\\", "/") if isinstance(entry, dict) else ""
    found = _HOOK_SCRIPT_RE.search(command)
    if found is None:
        return None
    path = re.sub(r"\$\{?CLAUDE_PROJECT_DIR\}?|%CLAUDE_PROJECT_DIR%", lambda _: project.as_posix(), found.group(1) or found.group(2))
    return project / Path(path).expanduser()


def is_our_script(script: Path) -> bool:
    """Whether the script exists and belongs to a copy of Lumiel Guard, not to another product with the same file name."""
    return script.is_file() and (script.parent.parent / "lumiel_guard" / "__init__.py").is_file()


def _runs_our_hook(settings: Any, stage: str, name: str, project: Path) -> bool:
    try:
        entries = settings["hooks"][stage]
        scripts = [hook_script(h, project) for entry in entries for h in entry["hooks"]]
    except (KeyError, TypeError):
        return False
    return any(s is not None and s.name == name and is_our_script(s) for s in scripts)


def read_env_block(path: Path, *keys: str) -> dict[str, str]:
    """Non-empty string values of the `env` object found under `keys` in a JSON config ({} when unreadable)."""
    try:
        cur: Any = json.loads(path.read_text(encoding="utf-8"))
        for k in (*keys, "env"):
            cur = cur[k]
        return {k: v for k, v in cur.items() if isinstance(v, str) and v.strip()}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


def run_doctor(
    *,
    project_dir: str | Path | None = None,
    state_path: str | Path | None = None,
    manifest_path: str | Path | None = None,
    key_path: str | Path | None = None,
    provenance_store: str | Path | None = None,
) -> dict[str, Any]:
    """Run local readiness and security posture diagnostics for Lumiel Guard."""
    checks: list[dict[str, Any]] = []
    root = _repo_root()
    proj = Path(project_dir).expanduser().resolve(strict=False) if project_dir else root

    # a) Python version & OS platform
    py_ver = sys.version_info[:3]
    py_ok = sys.version_info >= (3, 10)
    plat_str = f"{platform.system()} {platform.release()} ({platform.machine()})"
    checks.append(
        _make_check(
            "python_platform",
            "pass" if py_ok else "fail",
            f"Python {py_ver[0]}.{py_ver[1]}.{py_ver[2]} on {plat_str}"
            + ("" if py_ok else " (requires Python >= 3.10)"),
            {
                "python_version": f"{py_ver[0]}.{py_ver[1]}.{py_ver[2]}",
                "platform": plat_str,
                "os_name": os.name,
            },
        )
    )

    # b) Zero-dependency core weights
    weights_path = Path(linear_model.__file__).with_name("model_weights.json")
    weights_size = weights_path.stat().st_size if weights_path.exists() and weights_path.is_file() else 0
    try:
        loaded = bool(linear_model.is_loaded())
    except Exception:
        loaded = False
    if loaded and weights_size > 0:
        checks.append(
            _make_check(
                "core_weights",
                "pass",
                f"Core zero-dep linear model loaded ({weights_size:,} bytes).",
                {"loaded": True, "weights_path": str(weights_path), "size_bytes": weights_size},
            )
        )
    else:
        checks.append(
            _make_check(
                "core_weights",
                "fail",
                "Core model_weights.json missing or failed to load.",
                {"loaded": loaded, "weights_path": str(weights_path), "size_bytes": weights_size},
            )
        )

    # c) HMAC signing key existence & permissions (NEVER reads key bytes)
    kp = resolve_key_path(key_path)
    checks.append(_check_signing_key_permissions(kp))

    # d) HMAC trust manifest integrity
    mp = resolve_manifest_path(manifest_path)
    if mp.exists() and mp.is_file():
        mres = verify_manifest(key_path=kp, manifest_path=mp)
        if mres.get("status") == TRUSTED_SIGNED:
            checks.append(
                _make_check(
                    "trust_manifest",
                    "pass",
                    f"Trust manifest valid ({mres.get('file_count', 0)} signed files).",
                    {"exists": True, "manifest_path": str(mp), "status": mres.get("status"), "file_count": mres.get("file_count", 0)},
                )
            )
        else:
            checks.append(
                _make_check(
                    "trust_manifest",
                    "fail",
                    str(mres.get("reason") or "Trust manifest verification failed."),
                    {"exists": True, "manifest_path": str(mp), "status": mres.get("status")},
                )
            )
    else:
        checks.append(
            _make_check(
                "trust_manifest",
                "warn",
                f"Trust manifest not present at {mp} (optional until files are signed).",
                {"exists": False, "manifest_path": str(mp)},
            )
        )

    # e) agent_freeze session state status
    # Hooks get their env from .claude/settings.json, which a plain shell running `doctor` does not have.
    settings_env = read_env_block(proj / ".claude" / "settings.json")
    eff_state = (
        state_path
        if state_path is not None
        else (os.environ.get("LUMIEL_SESSION_STATE") or "").strip() or settings_env.get("LUMIEL_SESSION_STATE")
    )
    if eff_state:
        sp = Path(eff_state).expanduser()
        if sp.exists():
            fstatus = get_session_freeze_status(sp, key_path=key_path)
            if fstatus.get("corrupted_state"):
                checks.append(
                    _make_check(
                        "agent_freeze_state",
                        "fail",
                        f"Session state is corrupted/tampered (fail-closed): {sp}.",
                        fstatus,
                    )
                )
            elif fstatus.get("frozen"):
                checks.append(
                    _make_check(
                        "agent_freeze_state",
                        "fail",
                        f"Session is FROZEN ({sp}). Review and run `lumiel-guard unfreeze` to unlock.",
                        fstatus,
                    )
                )
            elif fstatus.get("tainted"):
                checks.append(
                    _make_check(
                        "agent_freeze_state",
                        "warn",
                        f"Session state is active and currently TAINTED ({sp}).",
                        fstatus,
                    )
                )
            else:
                checks.append(
                    _make_check(
                        "agent_freeze_state",
                        "pass",
                        f"Session state is clean and unfrozen ({sp}).",
                        fstatus,
                    )
                )
        else:
            checks.append(
                _make_check(
                    "agent_freeze_state",
                    "pass",
                    f"Session state path configured (not created yet): {sp}.",
                    {"exists": False, "state_path": str(sp), "frozen": False, "tainted": False},
                )
            )
    else:
        checks.append(
            _make_check(
                "agent_freeze_state",
                "warn",
                "LUMIEL_SESSION_STATE is not configured: taint and freeze do not persist between tool calls. "
                "Run `lumiel-guard init` to set it.",
                {"exists": False, "state_path": "", "frozen": False, "tainted": False},
            )
        )

    from .admin_store import config_path, disable_status, load_config

    off = disable_status()
    if off["disabled"]:
        checks.append(
            _make_check("protection", "warn", f"Protection is off for {off['seconds_left'] // 60 + 1} more minutes.", off)
        )
    _cfg, cfg_problem = load_config()
    if cfg_problem:
        checks.append(
            _make_check("operator_config", "fail", f"{config_path()} is {cfg_problem}, so it is ignored.", {})
        )

    # Optional provenance ledger check when configured
    eff_prov = (
        provenance_store
        if provenance_store is not None
        else (os.environ.get("LUMIEL_PROVENANCE_STORE") or "").strip() or settings_env.get("LUMIEL_PROVENANCE_STORE")
    )
    if eff_prov:
        pp = Path(eff_prov).expanduser()
        if pp.exists():
            pdata = load_provenance_store(pp, key_path=kp if kp.exists() else None)
            if pdata.get("corrupted"):
                checks.append(
                    _make_check(
                        "provenance_store",
                        "fail",
                        f"Provenance ledger is corrupted or tampered: {pp}.",
                        {"exists": True, "provenance_store": str(pp), "corrupted": True},
                    )
                )
            else:
                checks.append(
                    _make_check(
                        "provenance_store",
                        "pass",
                        f"Provenance ledger intact ({len(pdata.get('untrusted_paths', {}))} tracked paths).",
                        {
                            "exists": True,
                            "provenance_store": str(pp),
                            "corrupted": False,
                            "tracked_paths": len(pdata.get("untrusted_paths", {})),
                        },
                    )
                )
        else:
            checks.append(
                _make_check(
                    "provenance_store",
                    "pass",
                    f"Provenance ledger path configured (not created yet): {pp}.",
                    {"exists": False, "provenance_store": str(pp), "corrupted": False},
                )
            )

    # f) Active hook files & .claude/settings.json
    hook_base = proj if (proj / "integrations").is_dir() else root
    pre_hook = hook_base / "integrations" / "pretool_hook.py"
    post_hook = hook_base / "integrations" / "posttool_hook.py"
    claude_settings = proj / ".claude" / "settings.json"
    pre_ok = pre_hook.exists() and pre_hook.is_file()
    post_ok = post_hook.exists() and post_hook.is_file()
    claude_wired = False
    if claude_settings.exists() and claude_settings.is_file():
        try:
            cfg_raw = json.loads(claude_settings.read_text(encoding="utf-8"))
            claude_wired = _runs_our_hook(cfg_raw, "PreToolUse", "pretool_hook.py", proj) and _runs_our_hook(
                cfg_raw, "PostToolUse", "posttool_hook.py", proj
            )
        except (OSError, ValueError, RecursionError):
            claude_wired = False
    hook_data = {
        "pretool_hook": str(pre_hook),
        "pretool_hook_exists": pre_ok,
        "posttool_hook": str(post_hook),
        "posttool_hook_exists": post_ok,
        "claude_settings_path": str(claude_settings),
        "claude_settings_exists": claude_settings.exists(),
        "claude_hooks_wired": claude_wired,
    }
    if not (pre_ok and post_ok):
        checks.append(
            _make_check(
                "hooks",
                "fail",
                "One or more hook scripts (pretool_hook.py / posttool_hook.py) are missing.",
                hook_data,
            )
        )
    elif claude_wired:
        checks.append(
            _make_check(
                "hooks",
                "pass",
                "Hook scripts present and wired in .claude/settings.json.",
                hook_data,
            )
        )
    else:
        checks.append(
            _make_check(
                "hooks",
                "warn",
                "Hook scripts present, but .claude/settings.json does not wire both hooks yet.",
                hook_data,
            )
        )

    # g) Optional OCR backends
    ocr_found: dict[str, str | None] = {
        "tesseract": shutil.which("tesseract"),
        "pdftoppm": shutil.which("pdftoppm"),
    }
    if _is_windows():
        ocr_found["powershell"] = shutil.which("powershell.exe") or shutil.which("powershell")
    available_ocr = [name for name, path in ocr_found.items() if path]
    if available_ocr:
        checks.append(
            _make_check(
                "ocr_backends",
                "pass",
                f"Optional OCR backend(s) detected: {', '.join(available_ocr)}.",
                {"available": available_ocr, "paths": ocr_found},
            )
        )
    else:
        checks.append(
            _make_check(
                "ocr_backends",
                "warn",
                "No optional OCR backends (tesseract/pdftoppm/powershell.exe) found; core text scanning unaffected.",
                {"available": [], "paths": ocr_found},
            )
        )

    # h) Optional ONNX Layer-3
    has_ort = importlib.util.find_spec("onnxruntime") is not None
    has_tok = importlib.util.find_spec("tokenizers") is not None
    onnx_model_env = (os.environ.get("LUMIEL_ONNX_MODEL_PATH") or "").strip()
    onnx_model_exists = bool(onnx_model_env) and Path(onnx_model_env).expanduser().is_file()
    onnx_data = {
        "onnxruntime_installed": has_ort,
        "tokenizers_installed": has_tok,
        "model_path_configured": bool(onnx_model_env),
        "model_path_exists": onnx_model_exists,
    }
    if onnx_model_env:
        if has_ort and has_tok and onnx_model_exists:
            checks.append(_make_check("onnx_layer", "pass", "Optional ONNX Layer-3 ready.", onnx_data))
        else:
            checks.append(
                _make_check(
                    "onnx_layer",
                    "warn",
                    "LUMIEL_ONNX_MODEL_PATH is set, but dependencies or model file are missing.",
                    onnx_data,
                )
            )
    else:
        checks.append(
            _make_check(
                "onnx_layer",
                "pass",
                "Optional ONNX Layer-3 not configured (zero-dep stdlib core active).",
                onnx_data,
            )
        )

    # i) Free disk space
    disk_probe = _find_existing_ancestor(proj)
    try:
        usage = shutil.disk_usage(disk_probe)
        free_gb = round(usage.free / (1024**3), 2)
        total_gb = round(usage.total / (1024**3), 2)
        disk_status = "pass" if free_gb >= _MIN_FREE_DISK_GB else "warn"
        disk_detail = (
            f"Free disk space on {disk_probe}: {free_gb:.2f} GB / {total_gb:.2f} GB."
            + ("" if disk_status == "pass" else f" (below {_MIN_FREE_DISK_GB:.1f} GB threshold)")
        )
        checks.append(
            _make_check(
                "disk_space",
                disk_status,
                disk_detail,
                {"probe_path": str(disk_probe), "free_bytes": usage.free, "free_gb": free_gb, "total_gb": total_gb},
            )
        )
    except OSError as exc:
        checks.append(
            _make_check(
                "disk_space",
                "warn",
                f"Unable to query disk space for {disk_probe} ({type(exc).__name__}).",
                {"probe_path": str(disk_probe)},
            )
        )

    n_pass = sum(1 for c in checks if c["status"] == "pass")
    n_warn = sum(1 for c in checks if c["status"] == "warn")
    n_fail = sum(1 for c in checks if c["status"] == "fail")
    overall = "FAIL" if n_fail > 0 else ("WARN" if n_warn > 0 else "OK")
    return {
        "status": overall,
        "checks": checks,
        "summary": {
            "pass": n_pass,
            "warn": n_warn,
            "fail": n_fail,
            "total": len(checks),
        },
    }


def _reject_unsafe_raw_path(raw: str | Path, label: str) -> str:
    text = str(raw if raw is not None else "")
    if not text.strip():
        raise ValueError(f"{label} must not be empty")
    if "\x00" in text:
        raise ValueError(f"{label} contains NUL byte")
    # Check both forward and backslash separators to block traversal across OS styles.
    parts = [p for p in text.replace("\\", "/").split("/") if p]
    if ".." in parts:
        raise ValueError(f"{label} contains disallowed path traversal segment '..'")
    return text


def _ensure_within_root(target_root: Path, candidate: Path) -> None:
    """Fail-closed check blocking symlink escapes or paths resolving outside ``target_root``."""
    try:
        rel = candidate.relative_to(target_root)
    except ValueError as exc:
        raise ValueError(f"Path escapes target_dir: {candidate}") from exc

    cur = target_root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            resolved_sym = cur.resolve(strict=False)
            try:
                resolved_sym.relative_to(target_root)
            except ValueError as exc:
                raise ValueError(f"Symlink escapes target_dir: {cur} -> {resolved_sym}") from exc

    resolved_cand = candidate.resolve(strict=False)
    try:
        resolved_cand.relative_to(target_root)
    except ValueError as exc:
        raise ValueError(f"Resolved path escapes target_dir: {resolved_cand}") from exc


def _assert_no_symlinks_in_key_chain(kp: Path) -> None:
    """Fail-closed check rejecting any symlink on the signing key path or its ancestor chain."""
    abs_kp = Path(os.path.abspath(str(kp.expanduser())))
    cur = abs_kp
    deepest_existing_parent: Path | None = None
    while True:
        if cur.is_symlink():
            raise ValueError(f"Refusing symlink in signing key path chain: {cur}")
        if deepest_existing_parent is None and cur != abs_kp and cur.exists():
            deepest_existing_parent = cur
        if cur.parent == cur:
            break
        cur = cur.parent
    if deepest_existing_parent is not None:
        real_parent = os.path.normcase(os.path.realpath(str(deepest_existing_parent)))
        # RUNNER~1 is a second name of the same folder, not a link. Only names are expanded here: a junction still differs.
        abs_parent = os.path.normcase(try_get_long_path_name(os.path.abspath(str(deepest_existing_parent))))
        if real_parent != abs_parent:
            raise ValueError(
                f"Signing key ancestor directory resolves through a symlink or junction: {deepest_existing_parent}"
            )


def _create_timestamped_backup(dest: Path, target_root: Path) -> Path:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    backup = dest.parent / f"{dest.name}.lumiel.bak.{ts}"
    counter = 1
    while backup.exists():
        backup = dest.parent / f"{dest.name}.lumiel.bak.{ts}_{counter}"
        counter += 1
    _ensure_within_root(target_root, backup)
    shutil.copy2(dest, backup)
    return backup


def _merge_claude_hook_entry(
    existing_list: Any,
    hook_script_path: Path,
    python_exe: str,
    project: Path,
) -> list[dict[str, Any]]:
    items: list[Any] = []
    already_present = False
    for entry in existing_list if isinstance(existing_list, list) else []:
        hooks_sub = entry.get("hooks") if isinstance(entry, dict) else None
        if not isinstance(hooks_sub, list):
            items.append(entry)
            continue
        kept = []
        for h in hooks_sub:
            script = hook_script(h, project)
            if script is not None and script.name == hook_script_path.name:
                if not script.exists():
                    continue  # left behind by an installation that was moved: it would stop every call
                already_present = already_present or is_our_script(script)
            kept.append(h)
        if kept or not hooks_sub:
            items.append({**entry, "hooks": kept})
    if not already_present:
        items.append(
            {
                "matcher": ".*",
                "hooks": [
                    {
                        "type": "command",
                        "command": f'"{python_exe}" "{hook_script_path}"',
                    }
                ],
            }
        )
    return items


def run_init(
    target_dir: str | Path,
    *,
    targets: tuple[str, ...] = ("claude", "cursor", "mcp-proxy"),
    key_path: str | Path | None = None,
    generate_key: bool = True,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Generate safe, ready-to-use Lumiel Guard configs inside ``target_dir`` with backups."""
    raw_target = _reject_unsafe_raw_path(target_dir, "target_dir")
    if key_path is not None:
        _reject_unsafe_raw_path(key_path, "key_path")

    norm_targets = tuple(t.strip().lower() for t in targets)
    unknown = [t for t in norm_targets if t not in _ALLOWED_TARGETS]
    if unknown:
        raise ValueError(f"Unsupported init target(s): {', '.join(unknown)}")

    target_root = Path(raw_target).expanduser().resolve(strict=False)
    root = _repo_root()
    pre_hook = root / "integrations" / "pretool_hook.py"
    post_hook = root / "integrations" / "posttool_hook.py"
    python_exe = sys.executable or "python"

    state_env = _default_state_env(target_root)

    files_written: list[str] = []
    backups_created: list[str] = []
    planned_actions: list[str] = []

    def _write_cfg(dest: Path, payload: dict[str, Any], label: str) -> None:
        _ensure_within_root(target_root, dest)
        if dry_run:
            action = f"would_update:{label}" if dest.exists() else f"would_create:{label}"
            planned_actions.append(action)
            return
        if dest.exists():
            if dest.is_symlink():
                _ensure_within_root(target_root, dest)
            bak = _create_timestamped_backup(dest, target_root)
            backups_created.append(str(bak))
        _atomic_write_json(dest, payload, mode=0o600)
        files_written.append(str(dest))
        planned_actions.append(f"wrote:{label}")

    if "claude" in norm_targets:
        claude_dest = target_root / ".claude" / "settings.json"
        _ensure_within_root(target_root, claude_dest)
        merged: dict[str, Any] = {}
        if claude_dest.exists():
            try:
                existing = json.loads(claude_dest.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ValueError(
                    f"Existing .claude/settings.json could not be parsed safely ({type(exc).__name__}); aborting without overwrite."
                ) from exc
            if not isinstance(existing, dict):
                raise ValueError("Existing .claude/settings.json root must be a JSON object.")
            merged = dict(existing)

        env_cfg = dict(merged["env"]) if isinstance(merged.get("env"), dict) else {}
        env_cfg.setdefault("LUMIEL_CONTAINMENT_POLICY", "default")
        for k, v in state_env.items():
            env_cfg.setdefault(k, v)
        merged["env"] = env_cfg

        hooks_cfg = dict(merged["hooks"]) if isinstance(merged.get("hooks"), dict) else {}
        hooks_cfg["PreToolUse"] = _merge_claude_hook_entry(hooks_cfg.get("PreToolUse"), pre_hook, python_exe, target_root)
        hooks_cfg["PostToolUse"] = _merge_claude_hook_entry(hooks_cfg.get("PostToolUse"), post_hook, python_exe, target_root)
        merged["hooks"] = hooks_cfg

        _write_cfg(claude_dest, merged, ".claude/settings.json")

    if "cursor" in norm_targets:
        cursor_dest = target_root / ".cursor" / "lumiel_guard_config.json"
        cursor_payload: dict[str, Any] = {
            "version": 1,
            "env": {
                "LUMIEL_CONTAINMENT_POLICY": "default",
                **state_env,
                **{k: v for k, v in read_env_block(cursor_dest).items() if k in state_env},
            },
            "hooks": {
                "PreToolUse": {
                    "command": python_exe,
                    "args": [str(pre_hook)],
                },
                "PostToolUse": {
                    "command": python_exe,
                    "args": [str(post_hook)],
                },
            },
            "mcpServers": {
                "lumiel-guard": {
                    "command": python_exe,
                    "args": ["-m", "lumiel_guard.mcp_server"],
                }
            },
        }
        _write_cfg(cursor_dest, cursor_payload, ".cursor/lumiel_guard_config.json")

    if "mcp-proxy" in norm_targets:
        proxy_dest = target_root / "lumiel_mcp_proxy_example.json"
        proxy_payload: dict[str, Any] = {
            "mcpServers": {
                "example-wrapped-server": {
                    "command": "lumiel-guard",
                    "args": ["mcp-proxy", "--", "<server_cmd>", "<server_arg1>"],
                    "env": {
                        "LUMIEL_CONTAINMENT_POLICY": "default",
                        **state_env,
                        **{
                            k: v
                            for k, v in read_env_block(proxy_dest, "mcpServers", "example-wrapped-server").items()
                            if k in state_env
                        },
                    },
                }
            }
        }
        _write_cfg(proxy_dest, proxy_payload, "lumiel_mcp_proxy_example.json")

    key_result: dict[str, Any]
    if generate_key:
        kp = resolve_key_path(key_path)
        _assert_no_symlinks_in_key_chain(kp)
        if dry_run:
            key_result = {
                "created": False,
                "would_create": not kp.exists(),
                "exists": kp.exists(),
                "key_path": str(kp),
            }
        elif kp.exists():
            key_result = {
                "created": False,
                "exists": True,
                "key_path": str(kp),
            }
        else:
            key_result = generate_signing_key(kp, overwrite=False)
    else:
        key_result = {"created": False, "skipped": True}

    return {
        "status": "OK",
        "dry_run": bool(dry_run),
        "target_dir": str(target_root),
        "targets": list(norm_targets),
        "files_written": files_written,
        "backups_created": backups_created,
        "signing_key": key_result,
        "planned_actions": planned_actions,
    }
