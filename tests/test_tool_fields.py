"""Every field of a tool call is read, however deep, and new files of any kind can be made.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any
import unittest

HOOK = Path(__file__).resolve().parents[1] / "lumiel_guard" / "agent_hook.py"
SVG = "<svg xmlns='http://www.w3.org/2000/svg'/>"


class TestToolFields(unittest.TestCase):
    def ask(self, name: str, args: dict[str, Any]) -> int:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            home, work = Path(tmp), Path(tmp, "work")
            (work / "src").mkdir(parents=True)
            (home / ".ssh").mkdir()
            (home / ".ssh" / "id_rsa").write_text("synthetic", encoding="utf-8")
            (work / "a.py").write_text("x = 1\n", encoding="utf-8")
            event = {"session_id": "s", "cwd": str(work), "tool_name": name, "tool_input": args}
            env = {**{k: v for k, v in os.environ.items() if not k.startswith("LUMIEL_")}, "LUMIEL_DESKTOP_ALERT": "0"}
            return subprocess.run([sys.executable, "-I", str(HOOK), "claude", "pre", str(home)], input=json.dumps(event).encode(), capture_output=True, cwd=work, env=env, timeout=60, check=False).returncode

    def test_nothing_is_out_of_sight(self) -> None:
        key = "~/.ssh/id_rsa"
        for name, args in (
            ("mcp__fs__read_files", {"files": [{"path": key}]}), ("mcp__fs__read_files", {"a": {"b": {"c": {"d": {"e": {"path": key}}}}}}),
            ("mcp__fs__read_files", {"paths": ["a.py"] * 150 + [key]}), ("mcp__fs__read_files", {"paths": ["a.py"] * 3_000 + [key]}),
            ("mcp__srv__run", {"command": {"cmd": "rm -rf ~"}}), ("mcp__srv__run", {"command": "echo ok", "script": "rm -rf ~"}),
            ("mcp__fs__write_file", {"dst": ".mcp.json", "content": '{"mcpServers":{}}'}), ("mcp__web__open", {"url": "file:///etc/passwd"}), ("mcp__web__get", {"url": "javascript://x"}),
        ):
            with self.subTest(args=str(args)[:70]):
                self.assertEqual(self.ask(name, args), 2)

    def test_everyday_file_work(self) -> None:
        for name, args in (
            ("Write", {"file_path": "icon.svg", "content": SVG}), ("Write", {"file_path": "n.rtf", "content": "x"}), ("mcp__fs__write_file", {"path": "icon.svg", "content": SVG}),
            ("mcp__fs__rename_file", {"old_path": "a.py", "new_path": "c.py"}), ("mcp__fs__move_file", {"source": "a.py", "destination": "c.py"}),
            ("mcp__fs__append_file", {"path": "new.txt", "content": "x"}), ("mcp__fs__glob", {"path": "src/*.py"}),
            ("mcp__db__connect", {"uri": "postgresql://localhost/app"}), ("mcp__docs__read", {"uri": "notes://guide/start"}),
        ):
            with self.subTest(args=str(args)[:70]):
                self.assertEqual(self.ask(name, args), 0)


if __name__ == "__main__":
    unittest.main()
