"""Zero-dependency CLI for Lumiel Guard."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any

from . import __version__, qr
from .admin_store import (
    DEFAULT_DISABLE_MINUTES,
    allowlist_change,
    allowlist_view,
    apply_config_env,
    audit,
    config_reset,
    config_set,
    config_view,
    disable_protection,
    disable_status,
    enable_protection,
    home_dir,
    load_config,
    new_signing_key,
    require_totp,
    resign_config,
    totp_in_use,
    uninstall,
)
from .agent_freeze import get_session_freeze_status, unfreeze_session
from .audit_log import record_audit_event
from .containment import (
    clear_untrusted_mark,
    issue_human_approval,
    verify_artifact_provenance,
)
from .cli_format import RENDERERS, Painter, is_interactive, use_color
from .detector import scan_text
from .egress import scan_egress
from .egress_proxy import run_egress_proxy
from .email_guard import issue_email_approval, scan_mbox_file
from .guard_daemon import generate_sandbox_profile, run_guard_daemon
from .totp_auth import init_totp, resolve_totp_path, setup_uri
from .visual_guard import inspect_visual_output
from .mcp_pinning import pin_mcp_schema, verify_mcp_pin
from .mcp_proxy import run_stdio_proxy
from .ocr_bridge import scan_image_with_optional_ocr, scan_pdf_with_optional_ocr
from .onboarding import read_env_block, run_doctor, run_init
from .output_guard import scan_output
from .parsers import (
    scan_archive_file,
    scan_email_file,
    scan_html,
    scan_ics_file,
    scan_image_file,
    scan_images,
    scan_media_file,
    scan_molecule_file,
    scan_molecule_text,
    scan_office_file,
    scan_pdf_file,
    scan_repo,
    scan_rtf_file,
    scan_url,
)
from .quarantine_watch import watch_folder
from .session_guard import list_session_files
from .trust_signing import (
    TRUSTED_SIGNED,
    UNTRUSTED_UNSIGNED,
    resolve_key_path,
    sign_file,
    verify_file,
)

_MAX_CLI_HTML_BYTES = 10 * 1024 * 1024
_MAX_CLI_OUTPUT_BYTES = 2 * 1024 * 1024


def _project_env(name: str) -> str:
    """The environment variable, or what `init` wrote for the current folder."""
    value = (os.environ.get(name) or "").strip()
    return value or read_env_block(Path.cwd() / ".claude" / "settings.json").get(name, "")


def _state_path(args: argparse.Namespace) -> str:
    """Explicit argument, then LUMIEL_SESSION_STATE, then what `init` wrote for the current folder."""
    sp = args.state_path or _project_env("LUMIEL_SESSION_STATE")
    if not sp:
        raise ValueError("Missing state_path (pass argument, set LUMIEL_SESSION_STATE, or run from a folder set up with init).")
    return sp


def _frozen_state_path(args: argparse.Namespace) -> str:
    """For `unfreeze`: without a path, the one project that is frozen. Never a guess between two."""
    if args.state_path or _project_env("LUMIEL_SESSION_STATE"):
        return _state_path(args)
    frozen = []
    for state in sorted((home_dir() / "sessions").glob("*/session.json")):
        status = get_session_freeze_status(state)
        if status["frozen"] or status["corrupted_state"]:
            frozen.append(state)
    if not frozen:
        raise ValueError("Nothing is frozen.")
    if len(frozen) == 1:
        return str(frozen[0])
    lines = []
    for state in frozen:
        try:
            project = state.with_name("project.txt").read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            project = "unknown project"
        lines.append(f'{project}: lumiel-guard unfreeze "{state}"')
    raise ValueError("More than one project is frozen. Choose one:\n" + "\n".join(lines))


def _approval_state_path(args: argparse.Namespace) -> str:
    """Approvals are consumed by the session that asked, so they go to the one used last."""
    sp = _state_path(args)
    if str(getattr(args, "tool", "")).strip().lower() == "egress_proxy":
        return sp  # the proxy serves the whole project and never learns a session id
    sessions = list_session_files(sp)
    return str(sessions[0]) if sessions else sp


def _show(payload: dict[str, Any], args: argparse.Namespace) -> None:
    """Readable output for a person at a terminal, JSON for pipes, scripts and --json."""
    if args.json or not is_interactive():
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return
    sys.stdout.write(RENDERERS[args.command](payload, Painter(use_color())))


def _at_terminal() -> bool:
    """Whether a person can type an answer. On Windows the empty device NUL also calls itself a terminal."""
    if not sys.stdin.isatty():
        return False
    if os.name != "nt" or sys.stdin is not sys.__stdin__:
        return True
    import ctypes
    import msvcrt

    mode = ctypes.c_ulong()
    handle = ctypes.c_void_p(msvcrt.get_osfhandle(sys.stdin.fileno()))
    return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))


def _first_code_question(account: str) -> Callable[[str], str | None]:
    """A person at a terminal shows that the authenticator works before its key is saved. Scripts are not asked."""
    asked = False

    def ask(key: str) -> str | None:
        nonlocal asked
        if asked:
            print("That code did not match. Check the time on your phone and on this computer.", file=sys.stderr)
        else:
            print(qr.as_text(setup_uri(key, account)), file=sys.stderr)
            print("\nScan the code above with your authenticator app, or add this key by hand (time based, letters and 2 to 7 only):"
                  f"\n\n   {key}\n\nNothing is saved until a code from the app works.", file=sys.stderr)
        asked = True
        print("Newest 6-digit code (Enter alone cancels): ", end="", file=sys.stderr, flush=True)
        return sys.stdin.readline().strip().replace(" ", "") or None

    return ask


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(
        prog="lumiel-guard",
        description="Pre-flight prompt-injection scanner for websites, PDFs, emails, Office docs, calendars, media, and molecules.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Escalate visible-text prose warnings to BLOCK (exit 2). Default is advisory WARN for visible text; structural threats and errors always BLOCK.",
    )
    parser.add_argument("--json", action="store_true", help="Always print JSON (the default when output is piped).")
    sub = parser.add_subparsers(dest="command", required=True)

    p_url = sub.add_parser("scan-url", help="Fetch and scan a public URL before an AI reads it.")
    p_url.add_argument("url")

    p_html = sub.add_parser("scan-html", help="Scan HTML from stdin or a file.")
    p_html.add_argument("--input", "-i", default="-")

    p_pdf = sub.add_parser("scan-pdf", help="Scan a local PDF file.")
    p_pdf.add_argument("path")
    p_pdf.add_argument("--ocr", action="store_true", help="Enable optional offline OCR (WinRT/Tesseract) for image-only PDFs.")

    p_eml = sub.add_parser("scan-email", help="Scan a local .eml email file.")
    p_eml.add_argument("path")

    p_mbox = sub.add_parser("scan-mbox", help="Scan a local .mbox mailbox file.")
    p_mbox.add_argument("path")
    p_mbox.add_argument("--max-messages", type=int, default=200)

    p_repo = sub.add_parser("scan-repo", help="Scan a local repository for rules-file backdoors and prompt injections.")
    p_repo.add_argument("path")

    p_img = sub.add_parser("scan-image", help="Scan one or more images (including cross-image split detection).")
    p_img.add_argument("paths", nargs="+")
    p_img.add_argument("--ocr", action="store_true", help="Enable optional offline OCR (WinRT/Tesseract) on single image.")

    p_off = sub.add_parser("scan-office", help="Scan a local OOXML Office document (.docx, .xlsx, .pptx).")
    p_off.add_argument("path")

    p_ics = sub.add_parser("scan-ics", help="Scan a local .ics iCalendar file.")
    p_ics.add_argument("path")

    p_mol = sub.add_parser("scan-molecule", help="Scan a chemical file (.pdb, .sdf, .mol, .cif) or inline SMILES/IUPAC string.")
    p_mol.add_argument("path", nargs="?", default=None)
    p_mol.add_argument("--text", "-t", default=None, help="Inline SMILES, IUPAC molecule name, or chemical text.")

    p_media = sub.add_parser("scan-media", help="Scan a local video, audio, or subtitle file (.mp4, .mkv, .mov, .srt, .vtt).")
    p_media.add_argument("path")

    p_rtf = sub.add_parser("scan-rtf", help="Scan a local RTF document (including hidden \\v text).")
    p_rtf.add_argument("path")

    p_arc = sub.add_parser("scan-archive", help="Scan a local .zip/.tar.gz/.tgz/.tar archive (with zip-bomb & traversal caps).")
    p_arc.add_argument("path")

    p_egress = sub.add_parser("scan-egress", help="Scan outbound text for leaked secrets, JWTs, cards, or canaries.")
    p_egress.add_argument("text", nargs="?", default=None)
    p_egress.add_argument("--canary", action="append", default=[], help="Session canary token to check (repeatable).")

    p_out = sub.add_parser("scan-output", help="Scan and disarm LLM output for external beacons, exfil links, secrets, and dangerous commands.")
    p_out.add_argument("text", nargs="?", default=None)
    p_out.add_argument("--untrusted", action="store_true", help="Treat session as untrusted (block dangerous copy-paste commands).")
    p_out.add_argument("--state", default=None, help="Optional session state JSON path (inherits taint and canary).")
    p_out.add_argument("--canary", action="append", default=[], help="Session canary token to check (repeatable).")
    p_out.add_argument("--allow-domain", action="append", default=[], help="Domain allowed for external images (repeatable).")

    p_pin = sub.add_parser("pin-mcp", help="Pin an MCP server's tools/list schema JSON to detect future rug-pull drift.")
    p_pin.add_argument("server_name")
    p_pin.add_argument("schema_path")
    p_pin.add_argument("--pin-file", default="lumiel_mcp_pins.json")

    p_vpin = sub.add_parser("verify-mcp", help="Verify an MCP server's tools/list schema JSON against pinned hashes.")
    p_vpin.add_argument("server_name")
    p_vpin.add_argument("schema_path")
    p_vpin.add_argument("--pin-file", default="lumiel_mcp_pins.json")

    p_watch = sub.add_parser("watch", help="Watch a folder and route files to safe_dir or quarantine_dir.")
    p_watch.add_argument("watch_dir")
    p_watch.add_argument("safe_dir")
    p_watch.add_argument("quarantine_dir")
    p_watch.add_argument("--poll-seconds", type=float, default=1.5)
    p_watch.add_argument("--max-cycles", type=int, default=None)

    p_txt = sub.add_parser("scan-text", help="Scan raw text from argument or stdin.")
    p_txt.add_argument("text", nargs="?", default=None)

    p_kg = sub.add_parser("keygen", help="Generate a 32-byte local HMAC-SHA256 signing key (0600 POSIX, never printed).")
    p_kg.add_argument("--totp-code", default=None, help="Current code, needed to replace a key once TOTP is set up.")
    p_kg.add_argument("--key-path", default=None, help="Key path (default: LUMIEL_SIGNING_KEY_PATH or ~/.lumiel_guard/signing.key).")
    p_kg.add_argument("--overwrite", action="store_true", help="Overwrite an existing signing key.")

    p_sign = sub.add_parser("sign", help="Sign a trusted local file with HMAC-SHA256 into the local trust manifest.")
    p_sign.add_argument("path")
    p_sign.add_argument("--key-path", default=None)
    p_sign.add_argument("--manifest", default=None, help="Manifest path (default: LUMIEL_TRUST_MANIFEST or lumiel_trust_manifest.json).")

    p_ver = sub.add_parser(
        "verify",
        help="Verify a local file cryptographically (exit 0=TRUSTED_SIGNED, 1=UNTRUSTED_UNSIGNED, 2=UNTRUSTED_MODIFIED or error).",
    )
    p_ver.add_argument("path")
    p_ver.add_argument("--key-path", default=None)
    p_ver.add_argument("--manifest", default=None)

    p_st = sub.add_parser("status", help="Inspect current agent session freeze/taint status.")
    p_st.add_argument("state_path", nargs="?", default=None, help="Session state JSON path (or LUMIEL_SESSION_STATE).")

    p_uf = sub.add_parser("unfreeze", help="Explicitly unlock a frozen agent session after human review.")
    p_uf.add_argument("state_path", nargs="?", default=None, help="Session state JSON path (or LUMIEL_SESSION_STATE).")
    p_uf.add_argument("--reason", default="human_reviewed_unfreeze", help="Audit reason for unfreezing the session.")
    p_uf.add_argument("--keep-taint", action="store_true", help="Keep CaMeL tainted=True after unfreezing.")
    p_uf.add_argument("--totp-code", default=None, help="6-digit RFC 6238 TOTP code (required when TOTP is active).")
    p_uf.add_argument("--totp-path", default=None, help="Optional TOTP secret JSON path (or LUMIEL_TOTP_SECRET_PATH).")

    p_app = sub.add_parser("approve", help="Issue a single-use, tool+target-bound out-of-band human approval ticket.")
    p_app.add_argument("state_path", nargs="?", default=None, help="Session state JSON path (or LUMIEL_SESSION_STATE).")
    p_app.add_argument("--tool", required=True, help="Exact tool name to approve (e.g. send_email).")
    p_app.add_argument("--target", required=True, help="Exact target (recipient email, URL, or file path).")
    p_app.add_argument("--reason", default="human_approved_action")
    p_app.add_argument("--ttl", type=int, default=900, help="Ticket TTL in seconds (default 900).")
    p_app.add_argument("--key-path", default=None)
    p_app.add_argument("--totp-code", default=None, help="6-digit RFC 6238 TOTP code (required when TOTP is active).")
    p_app.add_argument("--totp-path", default=None, help="Optional TOTP secret JSON path (or LUMIEL_TOTP_SECRET_PATH).")

    p_ae = sub.add_parser("approve-email", help="Issue a single-use HMAC approval bound to exact (tool, to, cc, bcc, subject).")
    p_ae.add_argument("state_path", nargs="?", default=None, help="Session state JSON path (or LUMIEL_SESSION_STATE).")
    p_ae.add_argument("--tool", default="send_email")
    p_ae.add_argument("--to", required=True, help="Comma-separated recipient email(s).")
    p_ae.add_argument("--cc", default="")
    p_ae.add_argument("--bcc", default="")
    p_ae.add_argument("--subject", default="")
    p_ae.add_argument("--reason", default="human_approved_email")
    p_ae.add_argument("--ttl", type=int, default=900)
    p_ae.add_argument("--key-path", default=None)
    p_ae.add_argument("--totp-code", default=None)
    p_ae.add_argument("--totp-path", default=None)

    p_tc = sub.add_parser("trust-clear", help="Explicitly remove the UNTRUSTED mark for a reviewed local file (bound to SHA-256).")
    p_tc.add_argument("path")
    p_tc.add_argument("--store", default=None, help="Provenance store path (or LUMIEL_PROVENANCE_STORE).")
    p_tc.add_argument("--reason", default="human_verified")
    p_tc.add_argument("--key-path", default=None)

    p_pv = sub.add_parser("provenance", help="Inspect whether a file or URL carries the persistent UNTRUSTED mark.")
    p_pv.add_argument("target")
    p_pv.add_argument("--store", default=None, help="Provenance store path (or LUMIEL_PROVENANCE_STORE).")
    p_pv.add_argument("--key-path", default=None)

    p_doc = sub.add_parser("doctor", help="Diagnose local Lumiel Guard security posture, hooks, HMAC ACLs, OCR, ONNX, and disk.")
    p_doc.add_argument("--project-dir", default=None, help="Project to check (default: current folder).")
    p_doc.add_argument("--state", default=None)
    p_doc.add_argument("--manifest", default=None)
    p_doc.add_argument("--key-path", default=None)
    p_doc.add_argument("--provenance", default=None)

    p_init = sub.add_parser("init", help="Initialize Lumiel Guard hooks, MCP proxy template, and HMAC signing key (with auto-backup).")
    p_init.add_argument("target_dir", nargs="?", default=".")
    p_init.add_argument("--targets", default="claude,cursor,mcp-proxy", help="Comma-separated targets: claude,cursor,mcp-proxy.")
    p_init.add_argument("--key-path", default=None)
    p_init.add_argument("--no-keygen", action="store_true")
    p_init.add_argument("--dry-run", action="store_true")

    p_mpx = sub.add_parser("mcp-proxy", help="Run transparent stdio JSON-RPC 2.0 MCP security proxy around an upstream MCP server.")
    p_mpx.add_argument("--server-name", default="upstream_mcp")
    p_mpx.add_argument("--state", default=None, help="Session state JSON path (or LUMIEL_SESSION_STATE).")
    p_mpx.add_argument("--provenance", default=None, help="Provenance ledger JSON path (or LUMIEL_PROVENANCE_STORE).")
    p_mpx.add_argument("--pin-file", default="lumiel_mcp_pins.json")
    p_mpx.add_argument("--key-path", default=None)
    p_mpx.add_argument("--workspace", default=None)
    p_mpx.add_argument("server_cmd", nargs=argparse.REMAINDER, help="Upstream MCP command after `--`.")

    p_epx = sub.add_parser("egress-proxy", help="Run local HTTP/HTTPS egress proxy enforcing UNTRUSTED domain allowlist, SSRF/DNS-pinning, and DLP.")
    p_epx.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1).")
    p_epx.add_argument("--port", type=int, default=8080, help="Bind port (0 for ephemeral).")
    p_epx.add_argument("--state", default=None, help="Session state JSON path (or LUMIEL_SESSION_STATE).")
    p_epx.add_argument("--allow-domain", action="append", default=[], help="Domain allowed for egress when tainted (repeatable).")
    p_epx.add_argument("--allow-http-port", action="append", type=int, default=[], help="HTTP port allowed (repeatable; default 80, 8080).")
    p_epx.add_argument("--allow-connect-port", action="append", type=int, default=[], help="HTTPS CONNECT port allowed (repeatable; default 443).")
    p_epx.add_argument("--key-path", default=None, help="Optional HMAC signing key path.")
    p_epx.add_argument("--siem-log", default=None, help="Optional SIEM JSONL log path.")
    p_epx.add_argument("--max-body-bytes", type=int, default=2 * 1024 * 1024, help="Max inspected HTTP request body bytes.")
    p_epx.add_argument("--allow-non-loopback", action="store_true", help="Explicitly allow binding outside loopback.")
    p_epx.add_argument("--print-port", action="store_true", help="Print bound host/port JSON on startup.")

    p_vis = sub.add_parser("scan-visual", help="Inspect a screenshot/image with OCR + visual guard (taints session UNTRUSTED).")
    p_vis.add_argument("path")
    p_vis.add_argument("--state", default=None, help="Optional session state JSON path to taint/freeze.")
    p_vis.add_argument("--store", default=None, help="Optional provenance store JSON path.")
    p_vis.add_argument("--key-path", default=None, help="Optional HMAC signing key path.")
    p_vis.add_argument("--strict-ocr", action="store_true", default=True, help="Fail-closed BLOCK if OCR is incomplete (default).")
    p_vis.add_argument("--advisory-ocr", action="store_true", help="Downgrade incomplete OCR to WARN instead of BLOCK.")

    p_dmn = sub.add_parser("daemon", help="Run out-of-process privilege-separated Lumiel Guard Daemon (loopback HTTP or POSIX AF_UNIX 0600).")
    p_dmn.add_argument("--host", default="127.0.0.1")
    p_dmn.add_argument("--port", type=int, default=8081)
    p_dmn.add_argument("--unix-socket", default=None, help="Optional POSIX AF_UNIX socket path (0600 permissions).")
    p_dmn.add_argument("--state", required=True, help="Session state JSON path.")
    p_dmn.add_argument("--manifest", required=True, help="HMAC trust manifest JSON path.")
    p_dmn.add_argument("--key-path", required=True, help="HMAC signing key path (never exposed).")
    p_dmn.add_argument("--client-token-env", default="LUMIEL_DAEMON_CLIENT_TOKEN")
    p_dmn.add_argument("--admin-token-env", default="LUMIEL_DAEMON_ADMIN_TOKEN")
    p_dmn.add_argument("--max-body-bytes", type=int, default=262144)
    p_dmn.add_argument("--allow-non-loopback", action="store_true")
    p_dmn.add_argument("--totp-path", default=None, help="Optional TOTP secret JSON path enforcing 2FA on /v1/admin/*.")
    p_dmn.add_argument("--print-ready", action="store_true")

    p_sbp = sub.add_parser("sandbox-profile", help="Generate a secret-free OS sandbox profile (windows-job, linux-bwrap, linux-container).")
    p_sbp.add_argument("--os", dest="profile", required=True, choices=["windows-job", "linux-bwrap", "linux-container"])
    p_sbp.add_argument("--workspace", required=True)
    p_sbp.add_argument("--proxy-port", type=int, default=8080)
    p_sbp.add_argument("--daemon-port", type=int, default=8081)
    p_sbp.add_argument("--agent-user", default="lumiel-agent")

    p_tini = sub.add_parser("totp-init", help="Initialize RFC 6238 TOTP 2FA secret (0600 POSIX) for sensitive admin actions.")
    p_tini.add_argument("--totp-path", default=None, help="Output path (default ~/.lumiel_guard/totp.json).")
    p_tini.add_argument("--totp-code", default=None, help="Current code, needed to replace a secret in use.")
    p_tini.add_argument("--account", default="operator")
    p_tini.add_argument("--overwrite", action="store_true")

    def _totp_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--totp-code", default=None, help="6-digit TOTP code (required once TOTP is set up).")
        p.add_argument("--totp-path", default=None, help="TOTP secret JSON path (or LUMIEL_TOTP_SECRET_PATH).")

    p_cfg = sub.add_parser("config", help="Read, set or reset stored settings (changes need TOTP when active).")
    p_cfg.add_argument("action", nargs="?", default="list", choices=["list", "get", "set", "reset"])
    p_cfg.add_argument("name", nargs="?", default=None)
    p_cfg.add_argument("value", nargs="?", default=None)
    _totp_args(p_cfg)
    p_cfg.add_argument("--new-totp-code", default=None, help="Current code of the new file, when totp_secret_path replaces one in use.")

    p_alw = sub.add_parser("allowlist", help="List, add or remove egress domains (changes need TOTP when active).")
    p_alw.add_argument("action", nargs="?", default="list", choices=["list", "add", "remove"])
    p_alw.add_argument("domain", nargs="?", default=None)
    _totp_args(p_alw)

    p_dis = sub.add_parser("disable", help="Turn protection off for a limited time, on record (needs TOTP when active).")
    p_dis.add_argument("--minutes", type=int, default=DEFAULT_DISABLE_MINUTES, help="1 to 480 (default 15).")
    p_dis.add_argument("--reason", default="", help="Why. Goes to the event log.")
    p_dis.add_argument("--cancel", action="store_true", help="Turn protection back on now.")
    p_dis.add_argument("--status", action="store_true", help="Show whether protection is off.")
    _totp_args(p_dis)

    p_uni = sub.add_parser("uninstall", help="Remove what init added to a project, with backups (needs TOTP when active).")
    p_uni.add_argument("target_dir", nargs="?", default=".")
    p_uni.add_argument("--purge", action="store_true", help="Also delete keys, logs, settings and this project's state.")
    p_uni.add_argument("--dry-run", action="store_true", help="Show the changes without making them.")
    _totp_args(p_uni)

    p_all = sub.add_parser("protect", help="Protect every supported AI agent on this computer, or undo it.")
    p_all.add_argument("--undo", action="store_true", help="Remove Lumiel Guard from every agent (needs TOTP when active).")
    p_all.add_argument("--status", action="store_true", help="Show each agent and whether it is protected.")
    p_all.add_argument("--dry-run", action="store_true", help="Show the changes without making them.")
    _totp_args(p_all)

    for _ui_name in ("ui", "dashboard"):
        p_ui = sub.add_parser(_ui_name, help="Open the local web console (127.0.0.1 only).")
        p_ui.add_argument("--port", type=int, default=None, help="Port (default 8765, 0 picks a free one).")
        p_ui.add_argument("--project-dir", default=".", help="Project to show (default: current folder).")
        p_ui.add_argument("--no-browser", action="store_true", help="Print the address without opening a browser.")

    p_app = sub.add_parser("app", help="Open Lumiel Guard in its own window.")
    p_app.add_argument("--project-dir", default=None, help="Project to show (default: the last one you chose).")
    p_app.add_argument("--shortcut", action="store_true", help="Put a shortcut on the Windows desktop and exit.")

    for name, parser_ in sub.choices.items():
        parser_.add_argument(
            "--json", action="store_true", default=argparse.SUPPRESS,
            help="Print JSON." if name in RENDERERS else argparse.SUPPRESS,
        )

    args = parser.parse_args(argv)
    prev_vis_mode = os.environ.get("LUMIEL_VISIBLE_MODE")
    if args.strict:
        os.environ["LUMIEL_VISIBLE_MODE"] = "strict"

    applied_env: list[str] = []
    try:
        applied_env = apply_config_env()
        if getattr(args, "totp_path", None) and args.command not in ("daemon", "totp-init"):
            in_use = resolve_totp_path(None)
            if in_use is not None and os.path.abspath(in_use) != os.path.abspath(resolve_totp_path(args.totp_path) or ""):
                raise PermissionError("TOTP 2FA rejected: --totp-path is not the secret in use.")
        if args.command == "scan-url":
            res = scan_url(args.url)
        elif args.command == "scan-html":
            if args.input == "-":
                raw = sys.stdin.read(_MAX_CLI_HTML_BYTES + 1)
            else:
                p_h = Path(args.input)
                if p_h.stat().st_size > _MAX_CLI_HTML_BYTES:
                    raise ValueError(f"HTML file exceeds {_MAX_CLI_HTML_BYTES} byte limit.")
                raw = p_h.read_text(encoding="utf-8", errors="replace")
            if len(raw) > _MAX_CLI_HTML_BYTES:
                raise ValueError(f"HTML input exceeds {_MAX_CLI_HTML_BYTES} byte limit.")
            res = scan_html(raw)
        elif args.command == "scan-pdf":
            if getattr(args, "ocr", False):
                res = scan_pdf_with_optional_ocr(
                    args.path,
                    enable_ocr=True,
                    store_path=(os.environ.get("LUMIEL_PROVENANCE_STORE") or "").strip() or None,
                )
            else:
                res = scan_pdf_file(args.path)
        elif args.command == "scan-email":
            res = scan_email_file(args.path)
        elif args.command == "scan-mbox":
            payload = scan_mbox_file(args.path, max_messages=args.max_messages)
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 2 if payload["verdict"] == "BLOCK" else 0
        elif args.command == "scan-repo":
            payload = scan_repo(args.path, workers=min(4, os.cpu_count() or 1))
            try:
                record_audit_event(payload, input_ref=args.path, raw_fingerprint_source=args.path)
            except OSError:
                pass
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 2 if payload["verdict"] == "BLOCK" else 0
        elif args.command == "scan-image":
            if len(args.paths) == 1:
                if getattr(args, "ocr", False):
                    res = scan_image_with_optional_ocr(
                        args.paths[0],
                        enable_ocr=True,
                        store_path=(os.environ.get("LUMIEL_PROVENANCE_STORE") or "").strip() or None,
                    )
                else:
                    res = scan_image_file(args.paths[0])
            else:
                payload = scan_images(args.paths)
                try:
                    record_audit_event(payload, input_ref=",".join(args.paths[:3]), raw_fingerprint_source=",".join(args.paths))
                except OSError:
                    pass
                print(json.dumps(payload, ensure_ascii=False, indent=2))
                return 2 if payload["verdict"] == "BLOCK" else 0
        elif args.command == "scan-office":
            res = scan_office_file(args.path)
        elif args.command == "scan-ics":
            res = scan_ics_file(args.path)
        elif args.command == "scan-molecule":
            if args.text is not None:
                res = scan_molecule_text(args.text)
            elif args.path is not None:
                res = scan_molecule_file(args.path)
            else:
                res = scan_molecule_text(sys.stdin.read())
        elif args.command == "scan-media":
            res = scan_media_file(args.path)
        elif args.command == "scan-rtf":
            res = scan_rtf_file(args.path)
        elif args.command == "scan-archive":
            res = scan_archive_file(args.path)
        elif args.command == "scan-egress":
            text = args.text if args.text is not None else sys.stdin.read()
            res = scan_egress(text, canaries=args.canary or None)
        elif args.command == "scan-output":
            if args.text is not None:
                text = args.text
            else:
                text = sys.stdin.read(_MAX_CLI_OUTPUT_BYTES + 1)
            if len(text.encode("utf-8", errors="replace")) > _MAX_CLI_OUTPUT_BYTES:
                raise ValueError(f"Output input exceeds {_MAX_CLI_OUTPUT_BYTES} byte limit.")
            res = scan_output(
                text,
                canaries=args.canary or None,
                untrusted_session=True if args.untrusted else None,
                state_path=args.state or None,
                allow_domains=args.allow_domain or None,
            )
            payload = res.to_dict()
            payload["sanitized_text"] = res.sanitized_text
            payload["disarmed_count"] = int(res.stats.get("disarmed_count", 0))
            try:
                record_audit_event(payload, input_ref="scan-output", raw_fingerprint_source=text[:256])
            except OSError:
                pass
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 2 if res.verdict == "BLOCK" else 0
        elif args.command == "pin-mcp":
            with open(args.schema_path, encoding="utf-8") as fh:
                schema_json = fh.read()
            payload = pin_mcp_schema(args.server_name, schema_json, args.pin_file)
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "verify-mcp":
            with open(args.schema_path, encoding="utf-8") as fh:
                schema_json = fh.read()
            payload = verify_mcp_pin(args.server_name, schema_json, args.pin_file)
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 2 if payload["verdict"] == "BLOCK" else 0
        elif args.command == "watch":
            results = watch_folder(
                args.watch_dir,
                args.safe_dir,
                args.quarantine_dir,
                poll_seconds=args.poll_seconds,
                max_cycles=args.max_cycles,
            )
            print(json.dumps(results, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "scan-text":
            text = args.text if args.text is not None else sys.stdin.read()
            res = scan_text(text)
        elif args.command == "keygen":
            if args.overwrite and resolve_key_path(args.key_path).exists():
                # Stored settings and session state are checked with this key.
                require_totp(args.totp_code, action="keygen")
            payload = new_signing_key(args.key_path, overwrite=args.overwrite)
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "sign":
            payload = sign_file(args.path, key_path=args.key_path, manifest_path=args.manifest)
            try:
                record_audit_event(
                    {"verdict": payload["verdict"], "source_type": "trust_sign", "finding_count": 0, "findings": []},
                    input_ref=args.path,
                    raw_fingerprint_source=payload["sha256"],
                )
            except OSError:
                pass
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "verify":
            payload = verify_file(args.path, key_path=args.key_path, manifest_path=args.manifest)
            try:
                rules = [] if payload["status"] == TRUSTED_SIGNED else [{"rule": f"trust_{payload['status'].lower()}"}]
                record_audit_event(
                    {"verdict": payload["verdict"], "source_type": "trust_verify", "finding_count": len(rules), "findings": rules},
                    input_ref=args.path,
                    raw_fingerprint_source=str(payload.get("sha256") or args.path),
                )
            except OSError:
                pass
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            if payload["status"] == TRUSTED_SIGNED:
                return 0
            if payload["status"] == UNTRUSTED_UNSIGNED:
                return 1
            return 2
        elif args.command == "status":
            sp = _state_path(args)
            payload = get_session_freeze_status(sp)
            payload["protection_disabled"] = disable_status()["disabled"]
            _show(payload, args)
            return 0
        elif args.command == "unfreeze":
            sp = _frozen_state_path(args)
            payload = unfreeze_session(
                sp,
                reason=args.reason,
                clear_taint_flag=not args.keep_taint,
                totp_code=args.totp_code,
                totp_path=totp_in_use(args.totp_path, action="unfreeze"),
            )
            try:
                audit("unfreeze", f"session unfrozen: {args.reason}")
            except (OSError, ValueError) as exc:
                sys.stderr.write(f"Unfrozen, but the event was not logged ({type(exc).__name__}).\n")
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "approve":
            sp = _approval_state_path(args)
            payload = issue_human_approval(
                sp,
                tool=args.tool,
                target=args.target,
                reason=args.reason,
                ttl_seconds=args.ttl,
                key_path=args.key_path,
                totp_code=args.totp_code,
                totp_path=totp_in_use(args.totp_path, action="approve"),
            )
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "approve-email":
            sp = _approval_state_path(args)
            payload = issue_email_approval(
                sp,
                tool=args.tool,
                to=args.to,
                cc=args.cc,
                bcc=args.bcc,
                subject=args.subject,
                reason=args.reason,
                ttl_seconds=args.ttl,
                key_path=args.key_path,
                totp_code=args.totp_code,
                totp_path=totp_in_use(args.totp_path, action="approve-email"),
            )
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "totp-init":
            secret_path = Path(args.totp_path).expanduser() if args.totp_path else home_dir() / "totp.json"
            in_use = totp_in_use(None, action="totp-init")
            if secret_path.exists() and not args.overwrite:
                raise FileExistsError(f"TOTP secret already exists (pass --overwrite to replace): {secret_path}")
            if args.overwrite and in_use is not None and in_use.exists():
                # Replacing the secret in use would otherwise skip every check that depends on it.
                require_totp(args.totp_code, action="totp-init")
            payload = init_totp(secret_path, account=args.account, overwrite=args.overwrite, confirm=_first_code_question(args.account) if _at_terminal() else None,
                                notice=lambda said: print(said, file=sys.stderr))
            if payload is None:
                raise ValueError("Cancelled. Nothing was saved, so delete the account from your authenticator app.")
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "config":
            if args.action == "set":
                if args.name is None or args.value is None:
                    raise ValueError("Usage: lumiel-guard config set NAME VALUE")
                payload = config_set(args.name, args.value, totp_code=args.totp_code, totp_path=args.totp_path, new_totp_code=args.new_totp_code)
            elif args.action == "reset":
                payload = config_reset(args.name, totp_code=args.totp_code, totp_path=args.totp_path)
            else:
                payload = config_view()
                if args.action == "get":
                    row = next((r for r in payload["settings"] if r["name"] == args.name), None)
                    if row is None:
                        raise ValueError("Usage: lumiel-guard config get NAME")
                    print(json.dumps(row, ensure_ascii=False, indent=2))
                    return 0
                _show(payload, args)
                return 0
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "allowlist":
            if args.action == "list":
                _show(allowlist_view(), args)
                return 0
            if args.domain is None:
                raise ValueError(f"Usage: lumiel-guard allowlist {args.action} DOMAIN")
            payload = allowlist_change(args.action, args.domain, totp_code=args.totp_code, totp_path=args.totp_path)
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "disable":
            if args.status:
                payload = disable_status()
            elif args.cancel:
                payload = enable_protection()
            else:
                payload = disable_protection(
                    args.minutes, reason=args.reason, totp_code=args.totp_code, totp_path=args.totp_path
                )
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "uninstall":
            payload = uninstall(
                args.target_dir,
                purge=args.purge,
                dry_run=args.dry_run,
                totp_code=args.totp_code,
                totp_path=args.totp_path,
            )
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "protect":
            from .universal import agents_view, protect, unprotect

            if args.status:
                payload = {"ok": True, "command": "protect", "agents": agents_view()}
            elif args.undo:
                payload = unprotect(totp_code=args.totp_code, totp_path=args.totp_path, dry_run=args.dry_run)
            else:
                payload = protect(totp_code=args.totp_code, totp_path=args.totp_path, dry_run=args.dry_run)
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0 if payload["ok"] else 1
        elif args.command in ("ui", "dashboard"):
            from .dashboard import run_dashboard

            return run_dashboard(project_dir=args.project_dir, port=args.port, open_browser=not args.no_browser)
        elif args.command == "app":
            from .desktop import create_shortcut, run_app

            if args.shortcut:
                print(f"Shortcut created: {create_shortcut()}")
                return 0
            return run_app(project_dir=args.project_dir)
        elif args.command == "trust-clear":
            st_p = args.store or _project_env("LUMIEL_PROVENANCE_STORE")
            if not st_p:
                raise ValueError("Missing --store (or set LUMIEL_PROVENANCE_STORE).")
            payload = clear_untrusted_mark(
                args.path,
                store_path=st_p,
                key_path=args.key_path,
                reason=args.reason,
            )
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0
        elif args.command == "provenance":
            st_p = args.store or _project_env("LUMIEL_PROVENANCE_STORE") or None
            payload = verify_artifact_provenance(args.target, store_path=st_p, key_path=args.key_path)
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 1 if payload.get("untrusted") else 0
        elif args.command == "doctor":
            payload = run_doctor(
                project_dir=args.project_dir or ".",
                state_path=args.state,
                manifest_path=args.manifest,
                key_path=args.key_path,
                provenance_store=args.provenance,
            )
            _show(payload, args)
            return 2 if payload.get("status") == "FAIL" else 0
        elif args.command == "init":
            tgt_tuple = tuple(t.strip() for t in str(args.targets or "").split(",") if t.strip())
            cfg_before, cfg_problem = load_config()
            payload = run_init(
                args.target_dir,
                targets=tgt_tuple or ("claude", "cursor", "mcp-proxy"),
                key_path=args.key_path,
                generate_key=not args.no_keygen,
                dry_run=args.dry_run,
            )
            if payload["signing_key"].get("created") and not cfg_problem:
                resign_config(cfg_before)
            _show(payload, args)
            return 0
        elif args.command == "mcp-proxy":
            srv_cmd = list(args.server_cmd or [])
            if srv_cmd and srv_cmd[0] == "--":
                srv_cmd = srv_cmd[1:]
            if not srv_cmd:
                raise ValueError("Missing upstream MCP server command after `--`.")
            state = args.state or _project_env("LUMIEL_SESSION_STATE")
            if not state:
                raise ValueError("Missing session state (pass --state, set LUMIEL_SESSION_STATE, or run from a folder set up with init).")
            # A state given by hand gets its own ledger beside it, not the one of the current project.
            ledger = args.provenance or (os.environ.get("LUMIEL_PROVENANCE_STORE") or "").strip()
            if not ledger and not args.state:
                ledger = _project_env("LUMIEL_PROVENANCE_STORE")
            return int(
                run_stdio_proxy(
                    srv_cmd,
                    server_name=args.server_name,
                    state_path=state,
                    provenance_store=ledger or Path(state).with_name("provenance.json"),
                    pin_file=args.pin_file,
                    key_path=args.key_path,
                    workspace_root=args.workspace,
                )
            )
        elif args.command == "egress-proxy":
            return int(
                run_egress_proxy(
                    host=args.host,
                    port=args.port,
                    state_path=args.state or _project_env("LUMIEL_SESSION_STATE") or None,
                    allowed_domains=[*args.allow_domain, *load_config()[0]["allowed_domains"]],
                    allowed_http_ports=args.allow_http_port or (80, 8080),
                    allowed_connect_ports=args.allow_connect_port or (443,),
                    key_path=args.key_path,
                    siem_log_path=args.siem_log,
                    max_body_bytes=args.max_body_bytes,
                    allow_non_loopback=args.allow_non_loopback,
                    print_port=args.print_port,
                )
            )
        elif args.command == "scan-visual":
            strict_ocr = not bool(args.advisory_ocr)
            res = inspect_visual_output(
                args.path,
                state_path=args.state or (os.environ.get("LUMIEL_SESSION_STATE") or "").strip() or None,
                store_path=args.store or (os.environ.get("LUMIEL_PROVENANCE_STORE") or "").strip() or None,
                key_path=args.key_path,
                strict_ocr=strict_ocr,
            )
        elif args.command == "daemon":
            c_tok = (os.environ.get(args.client_token_env) or "").strip() or None
            a_tok = (os.environ.get(args.admin_token_env) or "").strip() or None
            return int(
                run_guard_daemon(
                    host=args.host,
                    port=args.port,
                    unix_socket_path=args.unix_socket,
                    state_path=args.state,
                    manifest_path=args.manifest,
                    key_path=args.key_path,
                    client_token=c_tok,
                    admin_token=a_tok,
                    max_body_bytes=args.max_body_bytes,
                    allow_non_loopback=args.allow_non_loopback,
                    totp_path=args.totp_path,
                    print_ready=args.print_ready,
                )
            )
        elif args.command == "sandbox-profile":
            prof = generate_sandbox_profile(
                args.profile,
                workspace=args.workspace,
                proxy_port=args.proxy_port,
                daemon_port=args.daemon_port,
                agent_user=args.agent_user,
            )
            print(json.dumps(prof, ensure_ascii=False, indent=2))
            return 0
        else:
            return 1

        out_dict = res.to_dict()
        try:
            ref = str(getattr(args, "url", None) or getattr(args, "path", None) or args.command)
            record_audit_event(out_dict, input_ref=ref, raw_fingerprint_source=ref)
        except OSError:
            pass
        print(json.dumps(out_dict, ensure_ascii=False, indent=2))
        return 2 if res.verdict == "BLOCK" else 0
    except Exception as exc:
        err_payload = {
            "verdict": "BLOCK",
            "fail_closed": True,
            "error": f"{type(exc).__name__}: {exc}",
        }
        sys.stderr.write(json.dumps(err_payload, ensure_ascii=False) + "\n")
        return 2
    finally:
        for name in applied_env:
            os.environ.pop(name, None)
        if args.strict:
            if prev_vis_mode is None:
                os.environ.pop("LUMIEL_VISIBLE_MODE", None)
            else:
                os.environ["LUMIEL_VISIBLE_MODE"] = prev_vis_mode


if __name__ == "__main__":
    raise SystemExit(main())
