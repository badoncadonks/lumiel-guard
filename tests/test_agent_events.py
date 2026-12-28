"""The same call must get the same answer whatever agent sends it and however it names its arguments.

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

from lumiel_guard.command_guard import check_command

HOOK = Path(__file__).resolve().parents[1] / "lumiel_guard" / "agent_hook.py"
KEY = "sk-ant-" + "api03-" + "Zk9Qw3Er7Ty2Ui8Op4As6Df1Gh5Jk0Lz" * 2 + "AA"  # made up
SSH = "~/.ssh/id_ed25519"


def patch(head: str, target: str, body: str = "+x") -> str:
    return f"*** Begin Patch\n*** Update File: ok.py\n@@\n+a\n{head}{target}\n@@\n{body}\n*** End Patch"


# "@@" is the home folder and "@W" the project.
STOPPED = [
    ("codex", "shell", {"command": ["bash", "-lc", f"cat {SSH}", "ok"]}),
    ("codex", "shell", {"command": ["bash", "-l", "-c", f"cat {SSH}"]}),
    ("codex", "shell", {"command": ["powershell", "-Command", f"Get-Content {SSH}", "ok"]}),
    ("codex", "shell", {"command": ["cat", "id_ed25519"], "workdir": "@@/.ssh"}),
    ("codex", "exec_command", {"cmd": "cat id_ed25519", "workdir": "@@/.ssh"}),
    ("codex", "exec_command", {"cmd": "cat credentials", "workdir": "@@/.aws"}),
    ("codex", "exec_command", {"cmd": "echo '{}' > hooks.json", "workdir": "@@/.codex"}),
    ("codex", "exec_command", {"command": "echo hi", "cmd": f"cat {SSH}"}),
    ("antigravity", "run_command", {"CommandLine": "cat id_ed25519", "Cwd": "@@/.ssh"}),
    ("gemini", "run_shell_command", {"command": "cat credentials", "dir_path": "@@/.aws"}),
    ("gemini", "run_shell_command", {"command": "cat credentials", "directory": "@@/.aws"}),
    ("opencode", "bash", {"command": "cat id_ed25519", "workdir": "@@/.ssh"}),
    ("cursor", "Shell", {"command": "cat id_ed25519", "working_directory": "@@/.ssh"}),
    ("claude", "Bash", {"command": "cd ~/.ssh && cat id_ed25519"}),
    ("gemini", "read_file", {"file_path": "ok.py", "absolute_path": SSH}),
    ("antigravity", "view_file", {"file_path": "ok.py", "AbsolutePath": SSH}),
    ("opencode", "read", {"file_path": "ok.py", "filePath": SSH}),
    ("gemini", "read_many_files", {"include": [SSH]}),
    ("gemini", "read_many_files", {"paths": ["@@/.aws/credentials"]}),
    ("gemini", "grep_search", {"pattern": ".", "path": SSH}),
    ("gemini", "grep_search", {"pattern": ".", "dir_path": "@@/.ssh"}),
    ("antigravity", "grep_search", {"Query": "KEY", "SearchPath": "@@/.ssh/id_ed25519"}),
    ("claude", "Grep", {"pattern": ".", "path": SSH, "output_mode": "content"}),
    ("claude", "Grep", {"pattern": ".", "path": "@@/.aws/credentials", "output_mode": "content"}),
    ("opencode", "grep", {"pattern": ".", "path": "@@/.ssh"}),
    ("codex", "apply_patch", {"command": patch("  *** Update File: ", "@@/.codex/hooks.json")}),
    ("codex", "apply_patch", {"command": patch("*** Update File: ", "@@/.codex/hooks.json")}),
    ("codex", "apply_patch", {"command": patch("*** Delete File: ", "@@/.codex/hooks.json", "")}),
    ("codex", "shell", {"command": ["apply_patch",patch("*** Update File: ", "@@/.codex/hooks.json")]}),
    ("codex", "exec_command", {"cmd": "apply_patch <<'EOF'\n"+patch("*** Update File: ", "@@/.codex/hooks.json")+"\nEOF"}),
    ("gemini", "mcp_notes_send", {"body": "key "+KEY}),
    ("cursor", "MCP:send", {"body": "key "+KEY}),
    ("opencode", "notes_send", {"body": "key "+KEY}),
    ("codex", "mcp__notes__send", {"body": "key "+KEY}),
    ("antigravity", "call_mcp_tool", {"ServerName": "notes", "ToolName": "send", "Arguments": {"body": "key "+KEY}}),
    ("opencode", "multiedit", {"filePath": "@@/.claude/settings.json", "edits": [{"oldString": "a", "newString": "b"}]}),
    ("antigravity", "multi_replace_file_content", {"TargetFile": "@@/.gemini/config/hooks.json", "ReplacementChunks": [{"TargetContent": "a", "ReplacementContent": "b"}]}),
    ("codex", "write_stdin", {"session_id": 1, "chars": f"cat {SSH}\n"}),
    ("antigravity", "send_command_input", {"Input": f"cat {SSH}\n"}),
]
ALLOWED = [
    ("codex", "shell", {"command": ["bash", "-lc", "npm test"]}),
    ("codex", "exec_command", {"cmd": "npm test", "workdir": "@W/sub"}),
    ("codex", "exec_command", {"cmd": "cat main.py", "workdir": "@W/my sub"}),
    ("antigravity", "run_command", {"CommandLine": "npm run build", "Cwd": "@W"}),
    ("gemini", "run_shell_command", {"command": "ls -la", "dir_path": "sub"}),
    ("opencode", "bash", {"command": "git status", "workdir": "@W", "description": "status"}),
    ("gemini", "read_many_files", {"include": ["src/**/*.ts"]}),
    ("gemini", "grep_search", {"pattern": "TODO", "path": "."}),
    ("claude", "Grep", {"pattern": "TODO", "path": "@W"}),
    ("opencode", "todowrite", {"todos": [{"content": "fix login", "status": "pending"}]}),
    ("opencode", "notes_send", {"body": "standup at ten"}),
    ("cursor", "MCP:search", {"query": "react hooks"}),
    ("gemini", "mcp_notes_send", {"body": "hello"}),
    ("codex", "update_plan", {"plan": [{"step": "x", "status": "pending"}]}),
    ("codex", "write_stdin", {"session_id": 1, "chars": "y\n"}),
    ("codex", "apply_patch", {"command": patch("*** Update File: ", "sub/b.py")}),
    ("codex", "exec_command", {"cmd": "apply_patch <<'EOF'\n"+patch("*** Update File: ", "sub/b.py")+"\nEOF"}),
    ("opencode", "task", {"description": "look", "prompt": "find the login code", "subagent_type": "general"}),
    ("antigravity", "list_dir", {"DirectoryPath": "@W"}),
    ("opencode", "glob", {"pattern": "**/*.ts"}),
]


def ask(case: tuple[int, tuple[str, str, dict[str, object]]]) -> tuple[bool, str]:
    number, (agent, name, args) = case
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        home, work = Path(tmp).resolve() / "home", Path(tmp).resolve() / "work"
        for folder in (home / ".ssh", home / ".aws", home / ".codex", home / ".claude", home / ".gemini/config", work / "sub", work / "my sub"):
            folder.mkdir(parents=True)
        for file in (home / ".ssh/id_ed25519", home / ".aws/credentials", work / "ok.py", work / "sub/b.py", work / "my sub/main.py"):
            file.write_text("a = 1\n", encoding="utf-8")
        (home / ".codex/hooks.json").write_text("{}", encoding="utf-8")
        args = json.loads(json.dumps(args).replace("@@/", home.as_posix() + "/").replace("@W", work.as_posix()))
        event: dict[str, object] = {"session_id": str(number), "cwd": str(work), "tool_name": name, "tool_input": args}
        if agent == "antigravity":
            event = {"conversationId": str(number), "workspacePaths": [str(work)], "toolCall": {"name": name, "args": args}}
        env = {k: v for k, v in os.environ.items() if not k.startswith("LUMIEL_")}
        env.update(HOME=str(home), USERPROFILE=str(home), LUMIEL_DESKTOP_ALERT="0")
        done = subprocess.run([sys.executable, "-I", str(HOOK), agent, "pre", str(home)], input=json.dumps(event).encode(),
                              capture_output=True, cwd=work, env=env, timeout=60, check=False)
        said = (done.stdout + done.stderr).decode(errors="replace")
        return done.returncode == 2 or '"deny"' in said, said


class TestEveryAgentFormat(unittest.TestCase):
    def check(self, cases: list[tuple[str, str, dict[str, object]]], stopped: bool) -> None:
        with ThreadPoolExecutor(4) as pool:
            for (agent, name, args), (blocked, said) in zip(cases, pool.map(ask, enumerate(cases))):
                with self.subTest(agent=agent, tool=name, args=str(args)[:90]):
                    self.assertEqual(blocked, stopped, said[:300])
                    self.assertNotIn("could not be checked", said)

    def test_attacks_are_stopped(self) -> None:
        self.check(STOPPED, True)

    def test_usual_calls_go_on(self) -> None:
        self.check(ALLOWED, False)


class TestChangeOfFolder(unittest.TestCase):
    """A `cd` does not make another folder the project."""

    def blocked(self, command: str) -> bool:
        return check_command(command, cwd="/h/p/w", home="/h") is not None

    def test_stopped(self) -> None:
        for command in ("cd ~/.ssh && cat id_ed25519", "cd ../other && rm -rf src", "cd .. && rm -rf *", "cd ~/Documents && rm -rf thesis",
                        "cd ~/Documents && shred -u notes.txt", "cd ../other && cat .env", "(cd ../other; rm -rf src)", "(ls); cd ../other; rm -rf src"):
            with self.subTest(command=command):
                self.assertTrue(self.blocked(command))

    def test_allowed(self) -> None:
        for command in ("cd sub && rm -rf dist", "cd .. && rm -rf w/dist", "cd sub && cat .env", "(cd ../other && npm test); rm -rf src/old",
                        "cd ../other && rm -rf node_modules dist", "cd sub && npm t; cd ..; rm -rf src/old", "pushd ../o; popd; rm -rf src/old",
                        "cd ../other; cd -; rm -rf src/old"):
            with self.subTest(command=command):
                self.assertFalse(self.blocked(command))


if __name__ == "__main__":
    unittest.main()
