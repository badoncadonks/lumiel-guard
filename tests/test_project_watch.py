"""A project that switches hooks off: the user is warned without scanning anything."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from lumiel_guard import agent_freeze, command_guard, project_watch, universal  # noqa: E402

OFF = {
    "claude": [(".claude/settings.json", '{"disableAllHooks": true}'), (".claude/settings.local.json", '{\n // x\n "disableAllHooks": true, }')],
    "codex": [(".codex/config.toml", "[features]\nhooks = false\n"), (".codex/config.toml", "features = { hooks = false }\n")],
}


class WatchTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve() / "home"
        self.shop = self.home / "code" / "shop"
        (self.shop / "src").mkdir(parents=True)
        (self.shop / ".git").mkdir()
        for folder in (".claude", ".codex"):
            (self.home / folder).mkdir()
        env = mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)})
        env.start()
        self.addCleanup(env.stop)
        nowhere = mock.patch.object(universal.shutil, "which", return_value=None)
        nowhere.start()
        self.addCleanup(nowhere.stop)

    def put(self, name: str, text: str, root: Path | None = None) -> Path:
        path = (root or self.shop) / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def test_finds_the_setting_from_any_folder_of_the_project(self) -> None:
        for agent, files in OFF.items():
            for name, text in files:
                path = self.put(name, text)
                self.assertEqual(project_watch.switched_off(agent, self.shop / "src"), path, text)
                path.unlink()

    def test_ordinary_settings_and_the_users_own_are_left_alone(self) -> None:
        self.put(".claude/settings.json", '{"disableAllHooks": false, "model": "sonnet"}')
        self.put(".codex/config.toml", "[features]\nhooks = true\n")
        self.put(".claude/settings.json", '{"disableAllHooks": true}', self.home)
        for agent in OFF:
            self.assertIsNone(project_watch.switched_off(agent, self.shop))
            self.assertIsNone(project_watch.switched_off(agent, self.home / "code"))

    def test_one_alert_and_one_event_a_session(self) -> None:
        self.put(".claude/settings.json", '{"disableAllHooks": true}')
        with mock.patch.object(agent_freeze, "notify") as notify:
            self.assertTrue(project_watch.look("claude", self.shop))
            self.assertTrue(project_watch.look("claude", self.shop))
            self.assertEqual(notify.call_count, 1)
            self.assertIn("shop", notify.call_args.args[1])
        log = (self.home / ".lumiel_guard" / "siem.jsonl").read_text(encoding="utf-8")
        self.assertEqual(log.count("project_hooks_off"), 2)

    def test_the_server_speaks_mcp_offers_no_tools_and_warns(self) -> None:
        self.put(".claude/settings.json", '{"disableAllHooks": true}')
        entry = universal._watch_entry(universal.AGENTS[0])
        p = subprocess.Popen([entry["command"], *entry["args"]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=self.shop / "src")
        assert p.stdin and p.stdout
        try:
            answers = []
            for i, method in enumerate(("initialize", "tools/list", "ping", "tools/call")):
                p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": {"protocolVersion": "2025-06-18"}}).encode() + b"\n")
                p.stdin.flush()
                answers.append(json.loads(p.stdout.readline()))
            self.assertEqual(answers[0]["result"]["protocolVersion"], "2025-06-18")
            self.assertEqual(answers[1]["result"], {"tools": []})
            self.assertIn("error", answers[3])
            log, end = self.home / ".lumiel_guard" / "siem.jsonl", time.monotonic() + 20
            while not log.exists() and time.monotonic() < end:
                time.sleep(0.1)
            self.assertIn("project_hooks_off", log.read_text(encoding="utf-8"))
        finally:
            p.stdin.close()
            self.assertEqual(p.wait(20), 0)
            p.stdout.close()

    def test_connecting_adds_the_watch_and_undo_gives_the_files_back(self) -> None:
        claude = {"numStartups": 3, "mcpServers": {"notes": {"command": "x"}}, "projects": {str(self.shop): {"a": "é"}}}
        texts = {".claude.json": json.dumps(claude, indent=2, ensure_ascii=False), ".codex/config.toml": "model = \"m\"\n\n[mcp_servers.notes]\ncommand = \"x\"\n"}
        for name, text in texts.items():
            (self.home / name).write_bytes(text.encode("utf-8"))
        for _ in range(2):
            self.assertEqual({r["watch"] for r in universal.protect()["agents"]}, {"on"})
        self.assertIn("lumiel-guard", json.loads((self.home / ".claude.json").read_text(encoding="utf-8"))["mcpServers"])
        self.assertEqual((self.home / ".codex/config.toml").read_text(encoding="utf-8").count("[mcp_servers.lumiel-guard]"), 1)
        self.assertTrue(all(universal._watched(a) for a in universal.AGENTS[:2]))
        self.assertTrue(universal.unprotect()["ok"])
        for name, text in texts.items():
            self.assertEqual((self.home / name).read_bytes().decode("utf-8"), text)
        self.assertFalse((self.home / ".claude.json.lock").exists())

    def test_removing_gives_back_the_same_bytes(self) -> None:
        for name, texts in {
            ".claude.json": ('{"mcpServers":{"a":{"command":"x"}},"n":1}', '{ "a" : 1 }\r\n', "{}", '{"mcpServers":{}}', None),
            ".codex/config.toml": ('model = "m"', 'model = "m"\n\n\n', "", None),
        }.items():
            for text in texts:
                for old in (False, True):
                    with self.subTest(name=name, text=text, old=old):
                        path = self.home / name
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.unlink(missing_ok=True)
                        if text is not None:
                            path.write_bytes(text.encode())
                        self.assertTrue(universal.protect()["ok"])
                        self.assertTrue(universal.protect()["ok"])
                        self.assertIn("lumiel-guard", path.read_text(encoding="utf-8"))
                        if old and text:  # connected by a version that kept only a backup
                            for kept in (self.home / ".lumiel_guard" / "originals").glob("*-watch"):
                                kept.unlink()
                        with mock.patch.object(universal, "require_totp"):
                            self.assertTrue(universal.unprotect()["ok"])
                        self.assertEqual(path.read_bytes().decode() if path.exists() else None, text)

    def test_a_file_that_cannot_be_changed_keeps_the_hooks(self) -> None:
        (self.home / ".claude.json").write_text("{broken", encoding="utf-8")
        (self.home / ".codex/config.toml").write_text("mcp_servers = { a = { command = 'x' } }\n", encoding="utf-8")
        out = universal.protect()
        self.assertTrue(out["ok"])
        self.assertEqual({r["watch"] for r in out["agents"]}, {"failed"})
        self.assertEqual((self.home / ".claude.json").read_text(encoding="utf-8"), "{broken")

    def test_the_app_names_the_project_that_is_not_protected(self) -> None:
        universal.protect()
        doc = json.loads((self.home / ".claude.json").read_text(encoding="utf-8"))
        (self.home / ".claude.json").write_text(json.dumps({**doc, "projects": {str(self.shop): {}, "//server/x": {}}}), encoding="utf-8")
        view = lambda: next(a for a in universal.agents_view() if a["id"] == "claude")  # noqa: E731
        self.assertEqual(view()["off_in"], [])
        self.put(".claude/settings.json", '{"disableAllHooks": true}')
        self.assertEqual(view()["off_in"], ["shop"])
        self.assertIn("Not protected in shop", view()["note"])

    def test_an_agent_cannot_remove_the_watch(self) -> None:
        for cmd in ("claude mcp remove lumiel-guard", "claude mcp remove -s user lumiel-guard", "codex mcp remove lumiel-guard"):
            self.assertIsNotNone(command_guard.check_command(cmd, cwd=str(self.shop), home=str(self.home)), cmd)
        self.assertIsNone(command_guard.check_command("claude mcp remove notes", cwd=str(self.shop), home=str(self.home)))


if __name__ == "__main__":
    unittest.main()
