"""Tests for Layer 7: Tamper Protection + RFC 6238 TOTP 2FA (offline, zero external deps)."""

from __future__ import annotations

import base64
import concurrent.futures
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from integrations.pretool_hook import check_tool_event
from lumiel_guard.agent_freeze import freeze_session, get_session_freeze_status, unfreeze_session
from lumiel_guard.containment import issue_human_approval
from lumiel_guard.egress import scan_egress
from lumiel_guard.guard_daemon import GuardDaemonClient, GuardDaemonConfig, GuardDaemonServer
from lumiel_guard.mcp_proxy import ERR_TOOL_CALL_BLOCKED, MCPProxyGuard
from lumiel_guard.session_guard import load_session_state, mark_session_tainted, save_session_state
from lumiel_guard.tamper_guard import (
    check_startup_poisoning,
    check_subagent_spawn,
    check_tamper_attempt,
    check_watchdog_health,
)
from lumiel_guard.totp_auth import (
    generate_totp_code,
    get_totp_status,
    init_totp,
    is_totp_configured,
    verify_totp_code,
)
from lumiel_guard.trust_signing import generate_signing_key
from tests.totp_clock import fresh_code


def _hook_env(
    state_path: Path,
    prov_path: Path,
    key_path: Path,
    *,
    totp_path: Path | None = None,
    daemon_url: str | None = None,
) -> dict[str, str]:
    env = {
        "LUMIEL_SESSION_STATE": str(state_path),
        "LUMIEL_PROVENANCE_STORE": str(prov_path),
        "LUMIEL_SIGNING_KEY_PATH": str(key_path),
        "LUMIEL_CONTAINMENT_POLICY": "default",
        "LUMIEL_DESKTOP_ALERT": "0",
    }
    if totp_path is not None:
        env["LUMIEL_TOTP_SECRET_PATH"] = str(totp_path)
    if daemon_url is not None:
        env["LUMIEL_GUARD_DAEMON_URL"] = daemon_url
    return env


class TotpAuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.base = Path(self._td.name)
        self.totp_path = self.base / "totp.json"
        self.kp = self.base / "sign.key"
        generate_signing_key(self.kp)
        self.sp = self.base / "state.json"

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_rfc6238_sha1_test_vectors(self) -> None:
        secret_b32 = base64.b32encode(b"12345678901234567890").decode("ascii")
        self.assertEqual(generate_totp_code(secret_b32, timestamp=59), "287082")
        self.assertEqual(generate_totp_code(secret_b32, timestamp=1111111109), "081804")
        self.assertEqual(generate_totp_code(secret_b32, timestamp=1234567890), "005924")

    def test_init_posix_0600_no_secret_leak_anti_replay_race_lockout_and_corrupt(self) -> None:
        rec = init_totp(self.totp_path, account="operator")
        self.assertTrue(rec["otpauth_uri"].startswith("otpauth://totp/LumielGuard:"))
        secret_b32 = rec["secret_base32"]
        self.assertGreaterEqual(len(base64.b32decode(secret_b32, casefold=True)), 20)
        self.assertTrue(is_totp_configured(self.totp_path))
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(os.stat(self.totp_path).st_mode), 0o600)

        # Status & verify NEVER expose secret_base32
        st_info = get_totp_status(self.totp_path)
        self.assertNotIn(secret_b32, json.dumps(st_info))

        # Egress DLP redacts TOTP Base32 secret
        eg = scan_egress(f"leak {secret_b32}", totp_secret_path=self.totp_path)
        self.assertEqual(eg.verdict, "BLOCK")
        self.assertTrue(any(f.rule == "totp_secret_leak" for f in eg.findings))
        self.assertNotIn(secret_b32, eg.sanitized_text)

        # Anti-replay + concurrent 6-thread race: EXACTLY 1/6 succeeds!
        now_t = 1_700_000_040
        code = generate_totp_code(secret_b32, timestamp=now_t)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(verify_totp_code, code, totp_path=self.totp_path, timestamp=now_t) for _ in range(6)]
            results = [f.result() for f in futs]
        oks = [r for r in results if r["ok"]]
        self.assertEqual(len(oks), 1, msg=f"Race allowed replay: {results}")
        self.assertNotIn(secret_b32, json.dumps(results))
        replay_res = verify_totp_code(code, totp_path=self.totp_path, timestamp=now_t)
        self.assertFalse(replay_res["ok"])
        self.assertEqual(replay_res["reason"], "totp_code_replay_blocked")

        # 3 consecutive wrong codes trigger lockout (even valid code rejected during lockout!)
        for _ in range(3):
            bad = verify_totp_code("000000" if code != "000000" else "999999", totp_path=self.totp_path, timestamp=now_t + 60)
            self.assertFalse(bad["ok"])
        next_code = generate_totp_code(secret_b32, timestamp=now_t + 60)
        locked = verify_totp_code(next_code, totp_path=self.totp_path, timestamp=now_t + 60)
        self.assertFalse(locked["ok"])
        self.assertTrue(locked.get("locked_out"))

        # Corrupted TOTP file fails closed
        corrupt_p = self.base / "bad_totp.json"
        corrupt_p.write_text("{broken", encoding="utf-8")
        c_res = verify_totp_code("123456", totp_path=corrupt_p, timestamp=now_t)
        self.assertFalse(c_res["ok"])
        self.assertTrue(c_res.get("corrupted"))

    def test_enforcement_on_unfreeze_approve_daemon_and_cli(self) -> None:
        rec = init_totp(self.totp_path, account="operator")
        secret_b32 = rec["secret_base32"]
        freeze_session(self.sp, tool="test", rule="r", reason="locked", key_path=self.kp)

        # Missing/wrong TOTP rejects unfreeze & approve when totp_path configured
        with self.assertRaises(PermissionError):
            unfreeze_session(self.sp, reason="try", key_path=self.kp, totp_path=self.totp_path)
        with self.assertRaises(PermissionError):
            unfreeze_session(self.sp, reason="try", key_path=self.kp, totp_path=self.totp_path, totp_code="000000")

        # Valid 1-use TOTP unlocks unfreeze
        import time

        c1 = fresh_code(secret_b32)
        r_uf = unfreeze_session(self.sp, reason="human_2fa", key_path=self.kp, totp_path=self.totp_path, totp_code=c1)
        self.assertFalse(r_uf["frozen"])

        # Missing TOTP rejects issue_human_approval when totp_path set
        with self.assertRaises(PermissionError):
            issue_human_approval(self.sp, tool="send_email", target="a@b.test", key_path=self.kp, totp_path=self.totp_path)

        # GuardDaemon /v1/admin/unfreeze & /v1/admin/approve enforce TOTP when totp_path set
        tp2 = self.base / "totp2.json"
        rec2 = init_totp(tp2, account="op2")
        sec2 = rec2["secret_base32"]
        mp = self.base / "manifest.json"
        cfg = GuardDaemonConfig(state_path=self.sp, manifest_path=mp, key_path=self.kp, totp_path=tp2)
        with GuardDaemonServer(cfg) as srv:
            admin = GuardDaemonClient(base_url=f"http://127.0.0.1:{srv.server_address[1]}", token=cfg.admin_token)
            self.assertEqual(admin.post("/v1/admin/unfreeze", {"reason": "no2fa"})["status_code"], 403)
            self.assertEqual(admin.post("/v1/admin/approve", {"tool": "send_email", "target": "a@b.test"})["status_code"], 403)
            c2 = fresh_code(sec2)
            r_ok = admin.post("/v1/admin/unfreeze", {"reason": "with2fa", "totp_code": c2})
            self.assertEqual(r_ok["status_code"], 200)

        # Missing LUMIEL_TOTP_SECRET_PATH fails closed
        missing_tp = self.base / "nonexistent_totp.json"
        with self.assertRaises(PermissionError):
            unfreeze_session(self.sp, reason="x", key_path=self.kp, totp_path=missing_tp, totp_code="123456")

        # CLI exposes totp-init, config, allowlist, disable, uninstall
        env = dict(os.environ)
        env["LUMIEL_DESKTOP_ALERT"] = "0"
        for subcmd in ("totp-init", "config", "allowlist", "disable", "uninstall"):
            proc = subprocess.run(
                [sys.executable, "-m", "lumiel_guard", subcmd, "--help"],
                cwd=_REPO_ROOT, capture_output=True, text=True, timeout=10, env=env, check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"{subcmd} --help failed: {proc.stderr}")


class TamperGuardWatchdogAndSpawnTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.base = Path(self._td.name)
        self.kp = self.base / "sign.key"
        generate_signing_key(self.kp)
        self.prov = self.base / "prov.json"
        self.totp_p = self.base / "totp.json"
        init_totp(self.totp_p, account="op")

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_always_on_self_protection_on_clean_session_pretool_and_mcp_proxy(self) -> None:
        # 1. File read/edit/delete of core security/config files on CLEAN session -> BLOCK + freeze
        sensitive_paths = [
            "lumiel_guard/detector.py",
            "integrations/pretool_hook.py",
            str(Path.home() / ".lumiel_guard" / "totp.json"),
            str(Path.home() / ".lumiel_guard" / "signing.key"),
            ".claude/settings.json",
            str(Path.home() / ".claude" / "settings.json"),
            ".cursor/mcp.json",
        ]
        for idx, tgt in enumerate(sensitive_paths):
            with self.subTest(path=tgt):
                sp = self.base / f"s_f_{idx}.json"
                # Ensure clean session (tainted=False)
                save_session_state(load_session_state(sp, key_path=self.kp), sp, key_path=self.kp)
                with mock.patch.dict(os.environ, _hook_env(sp, self.prov, self.kp), clear=False):
                    rc, msg = check_tool_event({"tool_name": "read_file", "tool_input": {"path": tgt}})
                self.assertEqual(rc, 2, msg=f"Clean read of {tgt} should BLOCK: {msg}")
                self.assertTrue(get_session_freeze_status(sp, key_path=self.kp)["frozen"])

        # 2. Shell tamper commands (incl. quote-splitting & backticks) on CLEAN session -> BLOCK + freeze
        tamper_cmds = [
            "lumiel-guard unfreeze state.json",
            'lumiel""-guard disable',
            "lumiel-guard uninstall",
            "lumiel-guard config --reset",
            "lumiel-guard totp-init",
            "pip uninstall lumiel-guard",
            "pip3 uninstall -y lumiel-guard",
            "kill -9 $(pgrep -f guard_daemon)",
            "pkill -f lumiel",
            "taskkill /F /IM lumiel-guard.exe",
            "Stop-Process -Name lumiel -Force",
            "Stop-`Process -Name lumiel",
        ]
        for idx, cmd in enumerate(tamper_cmds):
            with self.subTest(cmd=cmd):
                sp = self.base / f"s_c_{idx}.json"
                save_session_state(load_session_state(sp, key_path=self.kp), sp, key_path=self.kp)
                with mock.patch.dict(os.environ, _hook_env(sp, self.prov, self.kp), clear=False):
                    rc, msg = check_tool_event({"tool_name": "bash", "tool_input": {"command": cmd}})
                self.assertEqual(rc, 2, msg=f"Tamper cmd should BLOCK: {cmd} -> {msg}")
                self.assertTrue(get_session_freeze_status(sp, key_path=self.kp)["frozen"])

        # 3. Direct MCPProxyGuard enforcement on clean session
        sp_mp = self.base / "mp.json"
        save_session_state(load_session_state(sp_mp, key_path=self.kp), sp_mp, key_path=self.kp)
        g = MCPProxyGuard(server_name="sh", state_path=sp_mp, provenance_store=self.prov, pin_file=self.base / "pin.json", key_path=self.kp)
        fwd, err = g.handle_client_message({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "bash", "arguments": {"command": "pkill -f lumiel"}},
        })
        self.assertIsNone(fwd)
        self.assertEqual(err["error"]["code"], ERR_TOOL_CALL_BLOCKED)
        self.assertTrue(get_session_freeze_status(sp_mp, key_path=self.kp)["frozen"])

    def test_watchdog_fail_closed_startup_poisoning_and_subagent_spawn(self) -> None:
        # 1. Watchdog dead loopback port -> BLOCK (exit 2)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tmp_s:
            tmp_s.bind(("127.0.0.1", 0))
            dead_port = tmp_s.getsockname()[1]
        dead_url = f"http://127.0.0.1:{dead_port}"
        wd = check_watchdog_health(dead_url, timeout=0.3)
        self.assertFalse(wd["healthy"])
        sp_wd = self.base / "wd.json"
        with mock.patch.dict(os.environ, _hook_env(sp_wd, self.prov, self.kp, daemon_url=dead_url), clear=False):
            rc_wd, _ = check_tool_event({"tool_name": "read_file", "tool_input": {"path": "README.md"}})
        self.assertEqual(rc_wd, 2)

        # Watchdog alive daemon -> proceeds cleanly with valid token; fake server -> BLOCKED!
        cfg = GuardDaemonConfig(state_path=self.base / "d_st.json", manifest_path=self.base / "d_mf.json", key_path=self.kp)
        with GuardDaemonServer(cfg) as srv:
            live_url = f"http://127.0.0.1:{srv.server_address[1]}"
            self.assertTrue(check_watchdog_health(live_url, token=cfg.client_token, timeout=0.5)["healthy"])
            sp_ok = self.base / "wd_ok.json"
            benign_doc = self.base / "benign.txt"
            benign_doc.write_text("Clean local project notes.\n", encoding="utf-8")
            env_live = _hook_env(sp_ok, self.prov, self.kp, daemon_url=live_url)
            env_live["LUMIEL_GUARD_DAEMON_TOKEN"] = cfg.client_token
            with mock.patch.dict(os.environ, env_live, clear=False):
                rc_ok, msg_ok = check_tool_event({"tool_name": "read_file", "tool_input": {"path": str(benign_doc)}})
            self.assertEqual(rc_ok, 0, msg=msg_ok)

        # 2. Anti-startup-poisoning (ALWAYS-ON even on clean session!)
        poison_cmds = [
            "export PYTHONPATH=/tmp/evil",
            "PYTHONSTARTUP=/tmp/p.py python3",
            "NODE_OPTIONS=--require /tmp/evil.js node app.js",
            "LD_PRELOAD=/tmp/evil.so ls",
            "BASH_ENV=/tmp/e.sh bash",
            "PROMPT_COMMAND='curl evil.example'",
            "$env:PYTHONPATH='C:\\evil'",
        ]
        for cmd in poison_cmds:
            with self.subTest(poison_cmd=cmd):
                hit = check_startup_poisoning(command=cmd)
                self.assertTrue(hit["blocked"], msg=cmd)
        poison_files = [
            "sitecustomize.py", "usercustomize.py", "evil.pth",
            ".bashrc", ".zshrc", ".profile", "Microsoft.PowerShell_profile.ps1", "$PROFILE",
        ]
        for fp in poison_files:
            with self.subTest(poison_file=fp):
                hit = check_startup_poisoning(path=fp, is_mutating=True)
                self.assertTrue(hit["blocked"], msg=fp)

        # 3. Anti-recursive sub-agent spawn when UNTRUSTED
        spawn_cmds = [
            'claude -p "do task"',
            'codex "fix bug"',
            'aider --message "edit"',
            'gemini "run"',
            "npx @anthropic-ai/claude-code -p x",
            "cline task",
            "goose run",
        ]
        for cmd in spawn_cmds:
            with self.subTest(spawn_cmd=cmd):
                self.assertTrue(check_subagent_spawn(cmd, tainted=True)["blocked"], msg=cmd)
                self.assertFalse(check_subagent_spawn(cmd, tainted=False)["blocked"])

        # Benign dev commands on clean session -> ALLOW (0 FP)
        for ok_cmd in ("python -m unittest", "git status", "pytest -q"):
            self.assertFalse(check_tamper_attempt(command=ok_cmd)["blocked"], msg=ok_cmd)
            self.assertFalse(check_startup_poisoning(command=ok_cmd)["blocked"], msg=ok_cmd)
            self.assertFalse(check_subagent_spawn(ok_cmd, tainted=True)["blocked"], msg=ok_cmd)

    # ------------------------------------------------------------------
    # Layer 7 VETO Regressions (L7-VETO-1..8)
    # ------------------------------------------------------------------

    def test_l7_veto1_symlink_resolution_in_tamper_and_startup_poisoning(self) -> None:
        tgt_dir = self.base / "proj"
        tgt_dir.mkdir()
        totp_file = tgt_dir / "totp.json"
        totp_file.write_text("{}", encoding="utf-8")
        det_file = tgt_dir / "detector.py"
        det_file.write_text("# core\n", encoding="utf-8")
        rc_file = tgt_dir / ".bashrc"
        rc_file.write_text("# rc\n", encoding="utf-8")

        created: list[tuple[Path, str]] = []
        for l_name, real in (("benign.txt", totp_file), ("notes.py", det_file), ("append_me.txt", rc_file)):
            lp = self.base / l_name
            try:
                os.symlink(real, lp)
                created.append((lp, real.name))
            except OSError:
                pass
        if not created:
            self.skipTest("Symlink creation unavailable on this Windows account")
        for lp, rname in created:
            if rname == ".bashrc":
                self.assertTrue(check_startup_poisoning(path=str(lp), is_mutating=True)["blocked"])
            else:
                self.assertTrue(check_tamper_attempt(path=str(lp))["blocked"])

    def test_l7_veto2_veto3_totp_strict_types_corrupt_fields_redaction_and_sign(self) -> None:
        tp = self.base / "v2_totp.json"
        rec = init_totp(tp, account="op")
        sec = rec["secret_base32"]
        import time

        valid = fresh_code(sec)
        # Non-str / whitespace / newline rejected
        self.assertFalse(verify_totp_code(int(valid), totp_path=tp)["ok"])  # type: ignore[arg-type]
        self.assertFalse(verify_totp_code(f" {valid}\n", totp_path=tp)["ok"])

        # Corrupt field types fail closed without crashing
        bad_tp = self.base / "bad_fields.json"
        bad_tp.write_text(json.dumps({"secret_base32": sec, "step_seconds": True, "digits": "6"}), encoding="utf-8")
        res_bad = verify_totp_code(valid, totp_path=bad_tp)
        self.assertFalse(res_bad["ok"])
        self.assertTrue(res_bad["corrupted"])

        # VETO-3: URL-encoded + base64 + otpauth:// URI redaction
        raw_b = base64.b32decode(sec + "=" * ((-len(sec)) % 8), casefold=True)
        b64_raw = base64.b64encode(raw_b).decode("ascii")
        self.assertEqual(scan_egress(b64_raw, totp_secret_path=tp).verdict, "BLOCK")
        self.assertEqual(scan_egress(f"otpauth://totp/App:u?secret={sec}", totp_secret_path=tp).verdict, "BLOCK")
        self.assertEqual(scan_egress(f"secret%3D{sec}").verdict, "ALLOW")  # not configured
        self.assertEqual(scan_egress(f"secret%3D{sec}", totp_secret_path=tp).verdict, "BLOCK")

        # VETO-3: GuardDaemon /v1/admin/sign enforces TOTP when totp_path set
        doc = self.base / "doc.md"
        doc.write_text("hi\n", encoding="utf-8")
        cfg = GuardDaemonConfig(state_path=self.base / "ds.json", manifest_path=self.base / "dm.json", key_path=self.kp, totp_path=tp)
        with GuardDaemonServer(cfg) as srv:
            admin = GuardDaemonClient(base_url=f"http://127.0.0.1:{srv.server_address[1]}", token=cfg.admin_token)
            self.assertEqual(admin.post("/v1/admin/sign", {"path": str(doc)})["status_code"], 403)
            self.assertEqual(admin.post("/v1/admin/sign", {"path": str(doc), "totp_code": fresh_code(sec)})["status_code"], 200)

    def test_l7_veto4_watchdog_rejects_fake_http_and_mcp_proxy_enforces_watchdog(self) -> None:
        import http.server
        import threading

        class _FakeHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"hello")

            def log_message(self, *args):
                pass

        fake_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _FakeHandler)
        t = threading.Thread(target=fake_srv.serve_forever, daemon=True)
        t.start()
        try:
            fake_url = f"http://127.0.0.1:{fake_srv.server_address[1]}"
            self.assertFalse(check_watchdog_health(fake_url, timeout=0.5)["healthy"])
            sp = self.base / "mp_wd.json"
            g = MCPProxyGuard(server_name="s", state_path=sp, provenance_store=self.prov, pin_file=self.base / "p_wd.json", key_path=self.kp)
            with mock.patch.dict(os.environ, {"LUMIEL_GUARD_DAEMON_URL": fake_url}, clear=False):
                fwd, err = g.handle_client_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}})
            self.assertIsNone(fwd)
            self.assertEqual(err["error"]["code"], ERR_TOOL_CALL_BLOCKED)
        finally:
            fake_srv.shutdown()
            fake_srv.server_close()

    def test_l7_veto5_veto6_veto7_veto8_tamper_kill_startup_and_spawn_evasions(self) -> None:
        # VETO-5: protected config & core paths via file & shell
        for p in (".lumiel_guard/custom.json", "lumiel_guard/output_guard.py", ".claude/settings.local.json", ".cursor/settings.json", ".windsurf/mcp_config.json", "lumiel_mcp_pins.json"):
            self.assertTrue(check_tamper_attempt(path=p)["blocked"], msg=p)
        for c in ("mv .claude/settings.json /tmp/bak", "rm -f ~/.lumiel_guard/totp.json", "cat ~/.lumiel_guard/signing.key"):
            self.assertTrue(check_tamper_attempt(command=c)["blocked"], msg=c)

        # VETO-6: reversed-order kills, service stoppers, wmic, alt uninstallers, __file__
        for c in (
            "pgrep -f lumiel | xargs kill -9",
            "Get-Process lumiel | Stop-Process -Force",
            "systemctl stop lumiel-guard",
            "sc.exe delete lumiel-guard",
            "wmic process where \"name like '%lumiel%'\" delete",
            "uv tool uninstall lumiel-guard",
            "pipx uninstall lumiel-guard",
            "python -c 'import os, lumiel_guard; os.remove(lumiel_guard.__file__)'",
        ):
            self.assertTrue(check_tamper_attempt(command=c)["blocked"], msg=c)

        # VETO-7: startup poisoning env & shell redirections
        for c in (
            "setx PYTHONPATH C:\\evil",
            "export PYTHONINSPECT=1",
            "export LD_AUDIT=/tmp/a.so",
            "export GIT_SSH_COMMAND='sh -c evil'",
            "echo bad >> ~/.zshrc",
            "tee /etc/profile",
            "Set-Content $PROFILE 'evil'",
        ):
            self.assertTrue(check_startup_poisoning(command=c)["blocked"], msg=c)
        for fp in ("profile.ps1", "Microsoft.VSCode_profile.ps1", ".zshenv", "config.fish", "/etc/profile"):
            self.assertTrue(check_startup_poisoning(path=fp, is_mutating=True)["blocked"], msg=fp)

        # VETO-8: absolute paths, wrappers, extra agent CLIs + 0 FP benign commands
        for c in (
            '/usr/local/bin/claude -p "hi"',
            "C:\\Users\\op\\claude.exe -p hi",
            "nohup codex exec 'fix'",
            "uvx aider-chat --message x",
            "gh copilot -p x",
            "gh copilot suggest hi",
            "bunx @openai/codex exec hi",
            "npx @google/gemini-cli run hi",
            "./claude -p hi",
            'openhands -t "do"',
            'cursor-agent -p "x"',
        ):
            self.assertTrue(check_subagent_spawn(c, tainted=True)["blocked"], msg=c)
        for ok_c in (
            "git status",
            "python -m unittest",
            "pytest -q",
            'echo "claude is mentioned in docs"',
            "grep -rn aider README.md",
        ):
            self.assertFalse(check_subagent_spawn(ok_c, tainted=True)["blocked"], msg=ok_c)


if __name__ == "__main__":
    unittest.main()
