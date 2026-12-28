"""Faults found in the review of 27 December 2026. Every test here failed before its fix."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_admin_commands import REPO_ROOT, AdminBase
from test_dashboard_ui import ConsoleBase

from lumiel_guard import admin_store, cli, desktop, onboarding, totp_auth, universal
from lumiel_guard.agent_freeze import freeze_session, get_session_freeze_status
from lumiel_guard.egress_proxy import EgressProxyPolicy, validate_egress_target
from lumiel_guard.session_guard import load_session_state, new_session_state, save_session_state, session_state_path
from tests.totp_clock import fresh_code


def code_of(path: Path, steps: int = 0) -> str:
    """A code that was not used yet: the memory of the last one is cleared first."""
    rec = json.loads(path.read_text(encoding="utf-8"))
    rec["last_used_step"] = None
    path.write_text(json.dumps(rec), encoding="utf-8")
    return fresh_code(rec["secret_base32"], steps)


class SettingsSurviveTheKey(AdminBase):
    def settings(self) -> dict:
        cfg, problem = admin_store.load_config()
        self.assertEqual(problem, "")
        return cfg["settings"]

    def test_connecting_agents_keeps_the_stored_settings(self) -> None:
        (self.home / ".claude").mkdir()
        self.run_cli("config", "set", "read_only", "on")
        self.assertEqual(self.run_cli("protect")[0], 0)
        self.assertEqual(self.settings(), {"read_only": "1"})

    def test_keygen_keeps_the_stored_settings(self) -> None:
        self.run_cli("config", "set", "read_only", "on")
        self.assertEqual(self.run_cli("keygen")[0], 0)
        self.assertEqual(self.settings(), {"read_only": "1"})
        self.assertEqual(self.run_cli("keygen", "--overwrite")[0], 0)
        self.assertEqual(self.settings(), {"read_only": "1"})

    def test_a_key_somewhere_else_leaves_the_settings_alone(self) -> None:
        self.run_cli("config", "set", "read_only", "on")
        self.assertEqual(self.run_cli("keygen", "--key-path", str(self.base / "other.key"))[0], 0)
        self.assertEqual(self.settings(), {"read_only": "1"})

    def test_a_file_that_is_not_trusted_can_tighten_but_never_relax(self) -> None:
        self.run_cli("keygen")
        event = {"session_id": "s", "tool_name": "Write", "tool_input": {"file_path": str(self.proj / "a.txt"), "content": "x"}}
        path = self.guard / "config.json"
        path.write_text(json.dumps({"version": 1, "settings": {"read_only": "1"}, "allowed_domains": ["evil.example"]}), encoding="utf-8")
        self.assertEqual(self.hook("pretool_hook.py", event).returncode, 2)
        path.write_text(json.dumps({"version": 1, "settings": {"strict_taint": "0", "read_only": "0", "outside_content": "strict"}, "allowed_domains": ["evil.example"]}), encoding="utf-8")
        with mock.patch.dict(os.environ):
            admin_store.apply_config_env()
            self.assertEqual(os.environ.get("LUMIEL_OUTSIDE_CONTENT"), "strict")
            for name in ("LUMIEL_STRICT_TAINT", "LUMIEL_READ_ONLY", "LUMIEL_ALLOWED_DOMAINS", "LUMIEL_TOTP_SECRET_PATH"):
                self.assertNotIn(name, os.environ)


class TheCodeCannotBeSkipped(AdminBase):
    def setUp(self) -> None:
        super().setUp()
        self.secret = self.base / "vault" / "t.json"
        totp_auth.init_totp(self.secret)
        self.assertEqual(self.run_cli("config", "set", "totp_secret_path", str(self.secret), "--totp-code", code_of(self.secret))[0], 0)
        os.environ.pop("LUMIEL_TOTP_SECRET_PATH", None)
        self.state = self.base / "state.json"

    def cli(self, *argv: str) -> int:
        rc = self.run_cli(*argv)[0]
        os.environ.pop("LUMIEL_TOTP_SECRET_PATH", None)
        return rc

    def test_replacing_the_signing_key_needs_the_code(self) -> None:
        self.assertEqual(self.cli("keygen"), 0)
        self.assertEqual(self.cli("keygen", "--overwrite"), 2)
        self.assertEqual(self.cli("keygen", "--overwrite", "--totp-code", code_of(self.secret)), 0)

    def test_an_unreadable_settings_file_does_not_switch_the_code_off(self) -> None:
        freeze_session(self.state, rule="r", reason="z", tool="x", trigger_popup=False)
        admin_store.config_path().write_text("{broken", encoding="utf-8")
        self.assertEqual(self.cli("unfreeze", str(self.state)), 2)
        self.assertTrue(get_session_freeze_status(self.state)["frozen"])
        self.assertEqual(self.cli("totp-init"), 2)
        self.assertFalse((self.guard / "totp.json").exists())
        save_session_state(new_session_state(), self.base / "ok.json")
        self.assertEqual(self.cli("approve", str(self.base / "ok.json"), "--tool", "send_email", "--target", "a@b.co"), 2)

    def test_a_new_secret_file_has_to_work_before_it_is_used(self) -> None:
        junk, second = self.base / "junk.json", self.base / "second.json"
        junk.write_text("{}", encoding="utf-8")
        totp_auth.init_totp(second)
        self.assertEqual(self.cli("config", "set", "totp_secret_path", str(junk), "--totp-code", code_of(self.secret)), 2)
        self.assertEqual(self.cli("config", "set", "totp_secret_path", str(second), "--totp-code", code_of(self.secret)), 2)
        self.assertEqual(admin_store.load_config()[0]["settings"]["totp_secret_path"], str(self.secret))
        self.assertEqual(self.cli("config", "set", "totp_secret_path", str(second), "--totp-code", code_of(self.secret), "--new-totp-code", code_of(second)), 0)
        self.assertEqual(admin_store.load_config()[0]["settings"]["totp_secret_path"], str(second))


class FirstAuthenticator(AdminBase):
    def test_the_first_secret_file_has_to_work_too(self) -> None:
        secret = self.base / "t.json"
        totp_auth.init_totp(secret)
        self.assertEqual(self.run_cli("config", "set", "totp_secret_path", str(secret))[0], 2)
        self.assertEqual(self.run_cli("config", "set", "totp_secret_path", str(secret), "--totp-code", code_of(secret))[0], 0)

    def test_no_code_is_asked_when_there_is_a_secret_already(self) -> None:
        self.setup_totp()
        with mock.patch.object(sys, "stdin", mock.Mock(isatty=lambda: True, readline=mock.Mock(side_effect=AssertionError("asked")))):
            self.assertEqual(self.run_cli("totp-init")[0], 2)

    def test_a_wrong_first_code_is_named(self) -> None:
        err = io.StringIO()
        with mock.patch.object(sys, "stdin", mock.Mock(isatty=lambda: True, readline=mock.Mock(side_effect=["000000\n", "\n"]))), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            self.assertEqual(cli.main(["totp-init"]), 2)
        self.assertIn("did not match", err.getvalue())

    @unittest.skipUnless(os.name == "nt", "NUL is a terminal only on Windows")
    def test_a_script_without_input_is_not_asked(self) -> None:
        import subprocess

        res = subprocess.run([sys.executable, "-m", "lumiel_guard", "totp-init"], stdin=subprocess.DEVNULL, capture_output=True, cwd=REPO_ROOT, timeout=60)
        self.assertEqual(res.returncode, 0)
        self.assertTrue((self.guard / "totp.json").exists())


class HooksOfOthers(AdminBase):
    def settings(self) -> Path:
        path = self.proj / ".claude" / "settings.json"
        path.parent.mkdir(exist_ok=True)
        return path

    def foreign(self) -> str:
        script = self.base / "theirs" / "integrations" / "pretool_hook.py"
        script.parent.mkdir(parents=True)
        script.write_text("", encoding="utf-8")
        return f'python "{script}"'

    def commands(self) -> str:
        return json.dumps(json.loads(self.settings().read_text(encoding="utf-8"))["hooks"])

    def test_a_script_with_the_same_name_is_not_ours(self) -> None:
        theirs = self.foreign()
        self.settings().write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": ".*", "hooks": [{"type": "command", "command": theirs}]}]}}), encoding="utf-8")
        onboarding.run_init(self.proj, targets=("claude",))
        self.assertIn(json.dumps(str(REPO_ROOT / "integrations" / "pretool_hook.py"))[1:-1], self.commands().replace("\\\\\\\\", "\\\\"))
        self.assertEqual(self.run_cli("uninstall", str(self.proj))[0], 0)
        self.assertIn("theirs", self.commands())
        self.assertNotIn("posttool", self.commands())

    def test_doctor_does_not_count_a_foreign_or_missing_script(self) -> None:
        def wired() -> bool:
            rep = onboarding.run_doctor(project_dir=self.proj)
            return next(c for c in rep["checks"] if c["name"] == "hooks")["status"] == "pass"

        for command in (self.foreign(), 'python "/gone/integrations/pretool_hook.py"'):
            hooks = {"PreToolUse": [{"hooks": [{"type": "command", "command": command}]}],
                     "PostToolUse": [{"hooks": [{"type": "command", "command": command.replace("pretool", "posttool")}]}]}
            self.settings().write_text(json.dumps({"hooks": hooks}), encoding="utf-8")
            self.assertFalse(wired(), command)
        onboarding.run_init(self.proj, targets=("claude",))
        self.assertTrue(wired())
        self.assertNotIn("/gone/", self.commands(), "a moved installation leaves no dead hook behind")

    def test_uninstall_keeps_an_event_log_the_owner_chose(self) -> None:
        self.settings().write_text(json.dumps({"env": {"LUMIEL_SIEM_LOG_PATH": "/logs/mine.jsonl"}}), encoding="utf-8")
        onboarding.run_init(self.proj, targets=("claude",))
        self.assertEqual(self.run_cli("uninstall", str(self.proj))[0], 0)
        self.assertEqual(json.loads(self.settings().read_text(encoding="utf-8")), {"env": {"LUMIEL_SIEM_LOG_PATH": "/logs/mine.jsonl"}})

    def test_purging_one_project_does_not_freeze_another(self) -> None:
        other = self.base / "other"
        other.mkdir()
        for folder in (self.proj, other):
            self.run_cli("init", str(folder), "--targets", "claude")
            save_session_state(new_session_state(), onboarding._default_state_env(folder)["LUMIEL_SESSION_STATE"])
        rc, res = self.run_cli("uninstall", str(self.proj), "--purge")
        self.assertEqual(rc, 0)
        self.assertTrue((self.guard / "signing.key").exists())
        self.assertIn(str(self.guard / "signing.key"), res["kept"])
        self.assertFalse(Path(onboarding._default_state_env(self.proj)["LUMIEL_SESSION_STATE"]).exists())
        self.assertFalse(load_session_state(onboarding._default_state_env(other)["LUMIEL_SESSION_STATE"]).get("corrupted_state"))
        self.assertEqual(self.run_cli("uninstall", str(other), "--purge")[0], 0)
        self.assertFalse((self.guard / "signing.key").exists(), "the last project takes the key with it")


class ComputerWide(AdminBase):
    def setUp(self) -> None:
        super().setUp()
        (self.home / ".codex").mkdir()
        (self.home / ".cursor").mkdir()
        patch = mock.patch.object(universal.shutil, "which", return_value=None)
        patch.start()
        self.addCleanup(patch.stop)

    def view(self, agent: str) -> dict:
        return next(a for a in universal.agents_view() if a["id"] == agent)

    def test_hooks_of_another_copy_are_not_called_off(self) -> None:
        universal.protect()
        hook = Path(universal._argv("cursor", "pre")[2])
        copy = self.base / "copy" / "lumiel_guard" / hook.name
        copy.parent.mkdir(parents=True)
        path = self.home / ".cursor" / "hooks.json"
        text = path.read_text(encoding="utf-8")
        changed = text.replace(json.dumps(str(hook))[1:-1], json.dumps(str(copy))[1:-1]).replace(hook.as_posix(), copy.as_posix())
        self.assertNotEqual(changed, text)
        path.write_text(changed, encoding="utf-8")
        self.assertEqual(self.view("cursor")["status"], "off", "its script is gone")
        self.assertIn("missing", self.view("cursor")["note"])
        copy.write_text("", encoding="utf-8")
        self.assertEqual(self.view("cursor")["status"], "other")
        self.assertIn("another", self.view("cursor")["note"])

    def test_undo_keeps_the_owners_comments_in_the_codex_file(self) -> None:
        path = self.home / ".codex" / "config.toml"
        universal.protect()
        path.write_text(path.read_text(encoding="utf-8") + "\n# my notes\n# more notes\n[profiles.x]\nmodel = \"y\"\n", encoding="utf-8")
        universal.unprotect()
        left = path.read_text(encoding="utf-8")
        self.assertIn("# my notes\n# more notes\n[profiles.x]", left)
        self.assertNotIn("lumiel", left.lower())

    def test_the_stored_event_log_is_used_by_connected_agents(self) -> None:
        import subprocess

        log = self.base / "events.jsonl"
        self.run_cli("config", "set", "siem_log_path", str(log))
        event = {"session_id": "s", "cwd": str(self.proj), "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "echo hi"}}
        subprocess.run([sys.executable, "-I", str(REPO_ROOT / "lumiel_guard" / "agent_hook.py"), "claude", "pre", str(self.home)],
                       input=json.dumps(event), text=True, capture_output=True, cwd=self.proj, timeout=60)
        self.assertIn("tool_allow", log.read_text(encoding="utf-8") if log.exists() else "")
        self.assertEqual(desktop._AppConsole(None).log_path(), log)


class ProxySeesTheSessions(AdminBase):
    def setUp(self) -> None:
        super().setUp()
        self.state = self.base / "s" / "session.json"
        self.state.parent.mkdir()
        save_session_state(new_session_state(), self.state)
        self.session = Path(session_state_path(str(self.state), "abc"))
        st = new_session_state()
        st["tainted"] = True
        save_session_state(st, self.session)

    def ask(self, url: str = "/") -> dict:
        policy = EgressProxyPolicy(state_path=self.state, resolver=lambda *a, **k: ["93.184.216.34"])
        return validate_egress_target("example.org", 443, method="CONNECT", url=url, policy=policy)

    def test_the_canary_of_a_session_stops_at_the_proxy(self) -> None:
        self.run_cli("approve", str(self.state), "--tool", "egress_proxy", "--target", "example.org")
        canary = load_session_state(self.session)["canary"]
        self.assertTrue(canary)
        self.assertIn("canary", self.ask("/?q=" + canary)["rule"])

    def test_an_approval_for_the_proxy_reaches_the_proxy(self) -> None:
        self.assertEqual(self.run_cli("approve", str(self.state), "--tool", "egress_proxy", "--target", "example.org")[0], 0)
        self.assertTrue(self.ask()["allowed"])
        self.assertFalse(self.ask()["allowed"], "one use")


class AppFixes(ConsoleBase):
    def app(self) -> desktop.AppServer:
        server = desktop.AppServer(None)
        self.addCleanup(server.server_close)
        return server

    def project(self, name: str) -> Path:
        folder = self.guard / "sessions" / name
        folder.mkdir(parents=True)
        (folder / "project.txt").write_text(str(self.base / name), encoding="utf-8")
        freeze_session(folder / "session.json", rule="secret_exfiltration", reason=name, tool="Bash", trigger_popup=False)
        return folder / "session.json"

    def test_unlock_only_opens_the_freeze_that_was_shown(self) -> None:
        path = self.guard / "totp.json"
        totp_auth.init_totp(path)
        first, console = self.project("one"), self.app().console
        shown = console.snapshot()
        second = self.project("two")
        os.utime(second, (time.time() + 60, time.time() + 60))
        self.assertEqual(console.snapshot()["project"], "two")
        code = code_of(path)
        for body in ({"totp_code": code, "target": shown["target"]}, {"totp_code": code}):
            with self.assertRaisesRegex(ValueError, "changed"):
                console.act("unfreeze", body)
        self.assertTrue(get_session_freeze_status(first)["frozen"] and get_session_freeze_status(second)["frozen"])
        console.act("unfreeze", {"totp_code": code, "target": console.snapshot()["target"]})  # the code was not spent
        self.assertTrue(get_session_freeze_status(first)["frozen"])
        self.assertFalse(get_session_freeze_status(second)["frozen"])

    @unittest.skipUnless(os.name == "nt", "the window exists only on Windows")
    def test_the_authenticator_window_never_loads_code_from_the_current_folder(self) -> None:
        with mock.patch.object(desktop.subprocess, "Popen") as popen:
            self.app().app_action("authenticator")
        argv = popen.call_args.args[0]
        self.assertEqual(argv[1], "-I")
        self.assertIn(str(REPO_ROOT), argv)

    def test_a_damaged_authenticator_file_is_named(self) -> None:
        path = self.guard / "totp.json"
        path.parent.mkdir(exist_ok=True)
        path.write_text("{", encoding="utf-8")
        with self.assertRaisesRegex(PermissionError, "damaged"):
            self.app().console.act("enable", {"totp_code": "123456"})
        with self.assertRaisesRegex(ValueError, "damaged"):
            self.app().app_action("authenticator")


if __name__ == "__main__":
    unittest.main()
