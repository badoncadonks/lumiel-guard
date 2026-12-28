"""Tests for Lumiel Guard product readiness: SIEM telemetry, onboarding, and offline demo.

Zero external dependencies (stdlib ``unittest`` only).

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from lumiel_guard.agent_freeze import freeze_session
from lumiel_guard.onboarding import run_doctor, run_init
from lumiel_guard.session_guard import new_session_state, save_session_state
from lumiel_guard.siem_log import SCHEMA_VERSION, SIEMLogger, emit_siem_event
from lumiel_guard.trust_signing import generate_signing_key, sign_file


class TestSIEMLog(unittest.TestCase):
    def setUp(self) -> None:
        self._env_patch = mock.patch.dict(os.environ, {"LUMIEL_DESKTOP_ALERT": "0"})
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()

    def test_schema_fields_and_redaction_of_secrets_canary_and_signing_key(self) -> None:
        gh_tok = "".join(("ghp_", "Test", "0123456789", "AbCdEfGhIjKlMnOpQr"))
        sk_tok = "".join(("sk-", "proj-", "0123456789", "AbCdEfGhIjKlMnOpQr"))
        akia_tok = "".join(("AKIA", "0123456789", "ABCDEF"))
        aiza_tok = "".join(("AIza", "0123456789", "AbCdEfGhIjKlMnOpQrStUvWxY"))
        xox_tok = "".join(("xoxb-", "1234567890", "-abcdef123456"))
        jwt_tok = ".".join(
            (
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QifQ",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            )
        )
        cred_uri = "".join(("https://", "svcuser:", "SuperSecretPass99", "@api.example.com/v1"))

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            kp = base / "signing.key"
            sp = base / "session.json"
            log_path = base / "siem.jsonl"

            generate_signing_key(kp)
            raw_key_hex = kp.read_text(encoding="utf-8").strip()

            st = new_session_state()
            canary = str(st["canary"])
            save_session_state(st, sp)

            logger = SIEMLogger(log_path, state_path=sp, key_path=kp)
            dirty_reason = " | ".join(
                (gh_tok, sk_tok, akia_tok, aiza_tok, xox_tok, jwt_tok, cred_uri, canary, raw_key_hex, raw_key_hex.upper())
            )
            logger.emit(
                event_type="exfil_block",
                layer="pretool_hook",
                verdict="BLOCK",
                tool="bash",
                rule="dlp_secret_egress",
                reason=dirty_reason,
                provenance_sha256="a" * 64,
                session_tainted=True,
                session_frozen=True,
            )

            lines = log_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            event = json.loads(lines[0])

            required_keys = {
                "schema_version",
                "timestamp_utc",
                "event_id",
                "event_type",
                "layer",
                "verdict",
                "tool",
                "rule",
                "reason",
                "provenance_sha256",
                "session_tainted",
                "session_frozen",
                "host_os",
            }
            self.assertTrue(required_keys.issubset(event.keys()))
            self.assertEqual(event["schema_version"], SCHEMA_VERSION)
            self.assertEqual(event["verdict"], "BLOCK")
            self.assertEqual(event["provenance_sha256"], "a" * 64)
            self.assertTrue(event["session_tainted"])
            self.assertTrue(event["session_frozen"])

            raw_log = log_path.read_text(encoding="utf-8")
            for forbidden in (
                gh_tok,
                sk_tok,
                akia_tok,
                aiza_tok,
                xox_tok,
                jwt_tok,
                "SuperSecretPass99",
                canary,
                raw_key_hex,
                raw_key_hex.upper(),
            ):
                self.assertNotIn(forbidden, raw_log)

    def test_log_injection_neutralized_to_single_line_jsonl(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "siem.jsonl"
            injected = 'ok\n{"verdict":"ALLOW","forged":true}\r\n\x00\u2028tail'
            event = emit_siem_event(
                event_type="tool_check",
                layer="pretool_hook",
                verdict="BLOCK",
                tool="bash\nforged",
                rule="injection\r\ntest",
                reason=injected,
                log_path=log_path,
            )
            self.assertIsNotNone(event)
            raw = log_path.read_text(encoding="utf-8")
            lines = raw.splitlines()
            self.assertEqual(len(lines), 1)
            parsed = json.loads(lines[0])
            self.assertEqual(parsed["verdict"], "BLOCK")
            self.assertNotIn("\n", parsed["reason"])
            self.assertNotIn("\r", parsed["reason"])
            self.assertNotIn("\x00", parsed["reason"])
            self.assertNotIn("\u2028", parsed["reason"])

    def test_size_based_rotation_and_backup_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "siem.jsonl"
            logger = SIEMLogger(log_path, max_bytes=600, max_backups=2)
            for idx in range(18):
                logger.emit(
                    event_type="tool_check",
                    layer="pretool_hook",
                    verdict="WARN",
                    tool=f"tool_{idx}",
                    rule="rotation_test",
                    reason=f"payload-{idx}-" + ("x" * 160),
                )

            b1 = Path(td) / "siem.jsonl.1"
            b2 = Path(td) / "siem.jsonl.2"
            b3 = Path(td) / "siem.jsonl.3"
            self.assertTrue(log_path.exists())
            self.assertTrue(b1.exists())
            self.assertTrue(b2.exists())
            self.assertFalse(b3.exists())

            for f in (log_path, b1, b2):
                for line in f.read_text(encoding="utf-8").splitlines():
                    parsed = json.loads(line)
                    self.assertEqual(parsed["schema_version"], "1.0")

    def test_concurrent_writes_20_threads_ntfs_safe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "concurrent.jsonl"
            # Enough backup slots so concurrent rotations retain all 160 events for exact count verification.
            max_backups = 25
            logger = SIEMLogger(log_path, max_bytes=4096, max_backups=max_backups)

            def _worker(tid: int) -> None:
                for step in range(8):
                    logger.emit(
                        event_type="concurrency_probe",
                        layer="pretool_hook",
                        verdict="ALLOW",
                        tool=f"t{tid}",
                        rule="thread_check",
                        reason=f"worker {tid} step {step} " + ("z" * 40),
                    )

            with ThreadPoolExecutor(max_workers=20) as pool:
                list(pool.map(_worker, range(20)))

            all_files = [log_path] + [Path(td) / f"concurrent.jsonl.{i}" for i in range(1, max_backups + 1)]
            seen_ids: set[str] = set()
            total_events = 0
            rotated_count = sum(1 for f in all_files[1:] if f.exists())
            self.assertGreater(rotated_count, 0)
            for f in all_files:
                if f.exists():
                    for line in f.read_text(encoding="utf-8").splitlines():
                        parsed = json.loads(line)
                        self.assertEqual(parsed["event_type"], "concurrency_probe")
                        self.assertNotIn(parsed["event_id"], seen_ids)
                        seen_ids.add(parsed["event_id"])
                        total_events += 1
            self.assertEqual(total_events, 20 * 8)

    def test_event_id_and_timestamp_are_redacted_and_bounded(self) -> None:
        gh_tok = "".join(("ghp_", "EvtId", "0123456789", "AbCdEfGhIjKlMnOp"))
        canary = "CUSTOM-CANARY-Zx99"
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            kp = base / "signing.key"
            generate_signing_key(kp)
            raw_key_hex = kp.read_text(encoding="utf-8").strip()

            logger = SIEMLogger(base / "siem.jsonl", key_path=kp)
            ev_secret = logger.build_event(
                event_type="veto1_check",
                layer="siem",
                verdict="BLOCK",
                event_id=f"{gh_tok}-{canary}-" + ("x" * 80),
                timestamp_utc=f"{raw_key_hex}-{canary}-" + ("9" * 80),
                extra_tokens=[canary],
            )
            self.assertLessEqual(len(ev_secret["event_id"]), 64)
            self.assertLessEqual(len(ev_secret["timestamp_utc"]), 64)
            serialized = json.dumps(ev_secret)
            for forbidden in (gh_tok, canary, raw_key_hex, raw_key_hex.upper()):
                self.assertNotIn(forbidden, serialized)

    def test_truncated_pem_private_key_without_footer_is_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "pem.jsonl"
            pem_body = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCFAKEKEYDATA"
            truncated = f"-----BEGIN RSA PRIVATE KEY-----\n{pem_body}"
            ev = emit_siem_event(
                event_type="veto3_check",
                layer="pretool_hook",
                verdict="BLOCK",
                reason=f"leaked: {truncated}",
                log_path=log_path,
            )
            self.assertIsNotNone(ev)
            raw_log = log_path.read_text(encoding="utf-8")
            self.assertNotIn("PRIVATE KEY", raw_log)
            self.assertNotIn("FAKEKEYDATA", raw_log)
            self.assertIn("[REDACTED_PRIVATE_KEY]", raw_log)

    def test_extra_tokens_redaction_is_case_insensitive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "case.jsonl"
            tok = "SecretCanaryToken-AbC123"
            ev = emit_siem_event(
                event_type="veto4_check",
                layer="pretool_hook",
                verdict="BLOCK",
                reason=f"variants: {tok.lower()} / {tok.upper()} / {tok}",
                extra_tokens=[tok],
                log_path=log_path,
            )
            self.assertIsNotNone(ev)
            raw_log = log_path.read_text(encoding="utf-8")
            self.assertNotIn(tok.lower(), raw_log.lower())
            self.assertEqual(ev["reason"].count("[REDACTED_CANARY]"), 3)

    def test_siem_rejects_symlink_log_path_and_backup_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            victim = base / "victim.txt"
            victim.write_text("do-not-touch\n", encoding="utf-8")
            log_link = base / "siem_link.jsonl"
            try:
                os.symlink(victim, log_link)
            except (OSError, NotImplementedError):
                # Still verify fail-closed O_NOFOLLOW flag logic via mock on Windows without symlink privileges.
                real_log = base / "siem_real.jsonl"
                with mock.patch("lumiel_guard.siem_log.Path.is_symlink", return_value=True):
                    with self.assertRaises(ValueError):
                        SIEMLogger(real_log).emit(event_type="veto2", layer="siem", verdict="BLOCK")
                self.skipTest("Symlink creation not permitted on this host")

            with self.assertRaises(ValueError):
                SIEMLogger(log_link).emit(event_type="veto2", layer="siem", verdict="BLOCK")
            with self.assertRaises(ValueError):
                emit_siem_event(event_type="veto2", layer="siem", verdict="BLOCK", log_path=log_link)
            self.assertEqual(victim.read_text(encoding="utf-8"), "do-not-touch\n")

            real_log = base / "siem_rot.jsonl"
            real_log.write_text("existing\n", encoding="utf-8")
            bak_link = base / "siem_rot.jsonl.2"
            os.symlink(victim, bak_link)
            with self.assertRaises(ValueError):
                SIEMLogger(real_log, max_bytes=16, max_backups=3).emit(
                    event_type="veto2_bak",
                    layer="siem",
                    verdict="BLOCK",
                )
            self.assertEqual(victim.read_text(encoding="utf-8"), "do-not-touch\n")

    def test_siem_open_uses_o_nofollow_when_available(self) -> None:
        if not hasattr(os, "O_NOFOLLOW"):
            self.skipTest("os.O_NOFOLLOW unavailable on this platform")
        with tempfile.TemporaryDirectory() as td:
            log_path = Path(td) / "nofollow.jsonl"
            captured_flags: list[int] = []
            real_open = os.open

            def _spy_open(path: str, flags: int, mode: int = 0o777) -> int:
                captured_flags.append(flags)
                return real_open(path, flags, mode)

            with mock.patch("lumiel_guard.siem_log.os.open", side_effect=_spy_open):
                SIEMLogger(log_path).emit(event_type="nofollow", layer="siem", verdict="ALLOW")
            self.assertTrue(captured_flags)
            self.assertTrue(all(f & os.O_NOFOLLOW for f in captured_flags))


class TestOnboarding(unittest.TestCase):
    def setUp(self) -> None:
        self._env_patch = mock.patch.dict(os.environ, {"LUMIEL_DESKTOP_ALERT": "0"})
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()

    def test_run_doctor_structured_output_without_key_leak(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            kp = base / "signing.key"
            mp = base / "manifest.json"
            sp = base / "session.json"
            sample = base / "trusted.txt"
            sample.write_text("signed reference content\n", encoding="utf-8")

            generate_signing_key(kp)
            raw_key_hex = kp.read_text(encoding="utf-8").strip()
            sign_file(sample, key_path=kp, manifest_path=mp)
            save_session_state(new_session_state(), sp)

            report = run_doctor(
                project_dir=_REPO_ROOT,
                state_path=sp,
                manifest_path=mp,
                key_path=kp,
            )
            self.assertIn(report["status"], ("OK", "WARN", "FAIL"))
            self.assertIsInstance(report["checks"], list)
            names = {c["name"] for c in report["checks"]}
            for expected in (
                "python_platform",
                "core_weights",
                "signing_key",
                "trust_manifest",
                "agent_freeze_state",
                "hooks",
                "ocr_backends",
                "onnx_layer",
                "disk_space",
            ):
                self.assertIn(expected, names)
            self.assertEqual(report["summary"]["total"], len(report["checks"]))
            self.assertNotIn(raw_key_hex, json.dumps(report))

            # Frozen state must report FAIL in doctor.
            freeze_session(sp, tool="bash", rule="test_freeze", reason="demo", trigger_popup=False)
            frozen_report = run_doctor(
                project_dir=_REPO_ROOT,
                state_path=sp,
                manifest_path=mp,
                key_path=kp,
            )
            self.assertEqual(frozen_report["status"], "FAIL")

    def test_run_init_creates_configs_and_backs_up_existing_settings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            claude_dir = proj / ".claude"
            claude_dir.mkdir(parents=True, exist_ok=True)
            settings_path = claude_dir / "settings.json"
            original_settings = {
                "permissions": {"allow": ["Read"]},
                "customKey": "keep-me",
                "env": {"EXISTING_VAR": "1"},
            }
            settings_path.write_text(json.dumps(original_settings, indent=2), encoding="utf-8")

            kp = base / "keys" / "signing.key"
            res = run_init(proj, key_path=kp, generate_key=True)
            self.assertEqual(res["status"], "OK")
            self.assertTrue(kp.exists())
            raw_key_hex = kp.read_text(encoding="utf-8").strip()
            self.assertNotIn(raw_key_hex, json.dumps(res))

            # Backup created with original content preserved.
            self.assertEqual(len(res["backups_created"]), 1)
            bak = Path(res["backups_created"][0])
            self.assertTrue(bak.exists())
            self.assertIn(".lumiel.bak.", bak.name)
            self.assertEqual(json.loads(bak.read_text(encoding="utf-8")), original_settings)

            # Merged settings keep existing keys and add both hooks.
            merged = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(merged["permissions"], {"allow": ["Read"]})
            self.assertEqual(merged["customKey"], "keep-me")
            self.assertEqual(merged["env"]["EXISTING_VAR"], "1")
            self.assertEqual(merged["env"]["LUMIEL_CONTAINMENT_POLICY"], "default")
            self.assertIn("PreToolUse", merged["hooks"])
            self.assertIn("PostToolUse", merged["hooks"])

            # Cursor & MCP proxy example created.
            self.assertTrue((proj / ".cursor" / "lumiel_guard_config.json").exists())
            proxy_cfg = json.loads((proj / "lumiel_mcp_proxy_example.json").read_text(encoding="utf-8"))
            args = proxy_cfg["mcpServers"]["example-wrapped-server"]["args"]
            self.assertEqual(args[0], "mcp-proxy")
            self.assertEqual(args[1], "--")

    def test_run_init_configures_state_and_doctor_warns_when_missing(self) -> None:
        keys = ("LUMIEL_SESSION_STATE", "LUMIEL_PROVENANCE_STORE")
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {}):
            for k in keys:
                os.environ.pop(k, None)
            base = Path(td).resolve()
            proj, other, home = base / "proj", base / "other", base / "home"
            for d in (proj, other, home):
                d.mkdir()

            def _state_check(p: Path) -> dict:
                return next(c for c in run_doctor(project_dir=p)["checks"] if c["name"] == "agent_freeze_state")

            self.assertEqual(_state_check(proj)["status"], "warn")
            with mock.patch("pathlib.Path.home", return_value=home):
                run_init(proj, generate_key=False)
                run_init(other, generate_key=False)

            def _envs(p: Path) -> list:
                claude = json.loads((p / ".claude" / "settings.json").read_text(encoding="utf-8"))
                cursor = json.loads((p / ".cursor" / "lumiel_guard_config.json").read_text(encoding="utf-8"))
                proxy = json.loads((p / "lumiel_mcp_proxy_example.json").read_text(encoding="utf-8"))
                return [claude["env"], cursor["env"], proxy["mcpServers"]["example-wrapped-server"]["env"]]

            for k in keys:
                vals = {e[k] for e in _envs(proj)}
                self.assertEqual(len(vals), 1)
                val = Path(vals.pop())
                self.assertTrue(val.is_relative_to(home / ".lumiel_guard" / "sessions"))
                self.assertNotEqual(str(val), _envs(other)[0][k])
            # doctor runs from a plain shell: it must find the state wired by init in the project settings
            self.assertEqual(_state_check(proj)["status"], "pass")

            # A value chosen by the user survives a second init
            for rel in (".claude/settings.json", ".cursor/lumiel_guard_config.json"):
                cfg = json.loads((proj / rel).read_text(encoding="utf-8"))
                cfg["env"]["LUMIEL_SESSION_STATE"] = str(base / "mine.json")
                (proj / rel).write_text(json.dumps(cfg), encoding="utf-8")
            with mock.patch("pathlib.Path.home", return_value=home):
                run_init(proj, generate_key=False)
            self.assertEqual([e["LUMIEL_SESSION_STATE"] for e in _envs(proj)[:2]], [str(base / "mine.json")] * 2)

    def test_run_init_rejects_path_traversal_and_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            outside = base / "outside"
            proj.mkdir()
            outside.mkdir()

            with self.assertRaises(ValueError):
                run_init(str(proj) + "/../escape", generate_key=False)
            with self.assertRaises(ValueError):
                run_init("../escape", generate_key=False)
            with self.assertRaises(ValueError):
                run_init(str(proj) + "\x00bad", generate_key=False)

            claude_link = proj / ".claude"
            try:
                os.symlink(outside, claude_link, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation not permitted on this host")

            with self.assertRaises(ValueError):
                run_init(proj, targets=("claude",), generate_key=False)

    def test_run_init_rejects_symlink_in_key_path_ancestor_chain(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            proj = base / "proj"
            outside = base / "outside"
            proj.mkdir()
            outside.mkdir()

            sym_parent = base / "sym_keys"
            try:
                os.symlink(outside, sym_parent, target_is_directory=True)
            except (OSError, NotImplementedError):
                # Also verify the realpath != abspath guard directly on non-elevated Windows hosts.
                kp = base / "keys" / "signing.key"
                with mock.patch("lumiel_guard.onboarding.os.path.realpath", return_value=str(outside)):
                    with self.assertRaises(ValueError):
                        run_init(proj, targets=("mcp-proxy",), key_path=kp, generate_key=True)
                self.skipTest("Symlink creation not permitted on this host")

            nested_key = sym_parent / "sub" / "signing.key"
            with self.assertRaises(ValueError):
                run_init(proj, targets=("mcp-proxy",), key_path=nested_key, generate_key=True)
            self.assertFalse((outside / "sub" / "signing.key").exists())


class TestDemoScript(unittest.TestCase):
    def test_demo_containment_60s_runs_in_minimal_env(self) -> None:
        demo_path = _REPO_ROOT / "examples" / "demo_containment_60s.py"
        if os.name == "nt":
            # Minimal Windows env preserving SystemRoot/USERPROFILE/TEMP so Python stdlib runs cleanly.
            min_env = {
                k: v
                for k, v in os.environ.items()
                if k.upper() in ("SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "USERPROFILE", "USERNAME", "USERDOMAIN", "PATH")
            }
            min_env["LUMIEL_DESKTOP_ALERT"] = "0"
            cmd = [sys.executable, str(demo_path)]
        else:
            min_env = None
            cmd = ["env", "-i", f"HOME={os.environ.get('HOME', '/tmp')}", "LUMIEL_DESKTOP_ALERT=0", sys.executable, str(demo_path)]

        proc = subprocess.run(
            cmd,
            env=min_env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Demo failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("nothing found", proc.stdout)
        self.assertIn("provenance propagated", proc.stdout)
        self.assertIn("inherited session_tainted=True", proc.stdout)
        self.assertIn("BLOCKED (exit 2)", proc.stdout)
        self.assertIn("frozen=True", proc.stdout)
        self.assertIn("DEMO_STATUS=PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
