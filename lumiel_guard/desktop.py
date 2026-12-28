"""Desktop app: the console of the whole computer in a window of its own, with a desktop shortcut.

The window is Microsoft Edge or Chrome in app mode, with its own profile. No extra package is needed.
Everything `dashboard` enforces applies here too: loopback only, token per start, TOTP for every change.

Protecting the computer only adds hooks. Disconnecting needs the authenticator code or, without one, a system dialog that a
person has to answer. The folder scan is separate: it reads one chosen folder and changes nothing.
The authenticator is set up once, in a terminal window, and never replaced from here.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from typing import Any

from . import qr
from .admin_store import home_dir, load_config
from .agent_freeze import get_session_freeze_status
from .dashboard import Console, ConsoleServer
from .session_guard import list_session_files
from .siem_log import sanitize_siem_field
from .totp_auth import init_totp, resolve_totp_path, setup_uri
from .universal import agents_view, protect, unprotect

_CLOSE_AFTER_S = 6.0
_SCAN_ITEMS = 200
_PROJECTS = 40
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_PICKER = (
    "import sys,tkinter as t;from tkinter import filedialog as f;r=t.Tk();r.withdraw();r.attributes('-topmost',True);"
    "p=f.askdirectory(title='Choose a folder to scan',mustexist=True);sys.stdout.buffer.write(str(p or '').encode('utf-8'))"
)
_CONFIRM = (
    "import tkinter as t;from tkinter import messagebox as m;r=t.Tk();r.withdraw();r.attributes('-topmost',True);"
    "print('yes' if m.askyesno('Lumiel Guard','Disconnect Lumiel Guard from every agent on this computer?\\n\\n'"
    "'Their tool calls will no longer be checked.',icon='warning',default='no') else 'no')"
)
_SCANNER = (
    "import sys,os,json;sys.path.insert(0,sys.argv[1]);from lumiel_guard.parsers import scan_repo;"
    "sys.stdout.write(json.dumps(scan_repo(sys.argv[2],workers=min(4,os.cpu_count() or 1))))"
)
_AUTHENTICATOR = "import sys;sys.path.insert(0,sys.argv[1]);from lumiel_guard.desktop import authenticator_window as w;w()"


def _python() -> str:
    """python.exe even when the shortcut started pythonw.exe: hooks need a console interpreter."""
    exe = Path(sys.executable)
    console = exe.with_name("python.exe")
    return str(console if exe.name.lower() == "pythonw.exe" and console.exists() else exe)


def _memory() -> Path:
    return home_dir() / "app.json"


def last_project() -> Path | None:
    try:
        raw = json.loads(_memory().read_text(encoding="utf-8")).get("project")
        path = Path(raw) if isinstance(raw, str) and raw else None
        return path if path and path.is_absolute() and path.is_dir() else None
    except (OSError, ValueError, AttributeError):
        return None


def _remember(project: Path) -> None:
    _memory().parent.mkdir(parents=True, exist_ok=True)
    _memory().write_text(json.dumps({"project": str(project)}), encoding="utf-8")


class _AppConsole(Console):
    """The console of the whole computer: every connected agent and every project they work in."""

    def __init__(self, folder: Path | None) -> None:
        self.folder = folder  # what the scan page reads
        self.scan: dict[str, Any] = {"state": "idle"}
        super().__init__(home_dir() / "no-project")

    def _states(self) -> list[Path]:
        """State files of the projects used last, newest first."""
        found = []
        for state in (d / "session.json" for d in (home_dir() / "sessions").glob("*/") if d.name != "roots"):
            newest = [f.stat().st_mtime for f in (state, *list_session_files(state)[:1]) if f.exists()]
            if newest:
                found.append((max(newest), state))
        return [state for _, state in sorted(found, reverse=True)[:_PROJECTS]]

    def _focus(self) -> Path | None:
        """The project to show: a frozen one first, then the one used last."""
        states = self._states()
        for state in states:
            status = get_session_freeze_status(state, key_path=self.key_path)
            if status["frozen"] or status["corrupted_state"]:
                return state
        return states[0] if states else None

    def env(self, name: str) -> str:
        if name in ("LUMIEL_SESSION_STATE", "LUMIEL_PROVENANCE_STORE"):
            state = self._pinned or home_dir() / "sessions" / "none" / "session.json"
            return str(state if name == "LUMIEL_SESSION_STATE" else state.with_name("provenance.json"))
        if name == "LUMIEL_SIEM_LOG_PATH":  # what the connected agents write to
            return str(load_config()[0]["settings"].get("siem_log_path") or "")
        return super().env(name)

    _pinned: Path | None = None
    needs_target = True

    def fingerprint(self) -> tuple[Any, ...]:
        self._pinned = self._focus()
        return (*super().fingerprint(), id(self), self.scan["state"], self.scan.get("at"), json.dumps(agents_view()))

    def _hooked(self, doctor: dict[str, Any], settings: dict[str, str]) -> tuple[bool, bool]:
        on = any(a["status"] in ("on", "waiting", "other") for a in agents_view())
        return on, on

    def snapshot(self) -> dict[str, Any]:
        self._pinned = self._focus()
        snap, agents = super().snapshot(), agents_view()
        off = [a["name"] for a in agents if a["status"] in ("off", "approve")]
        off += [f"{a['name']} in {p}" for a in agents for p in a["off_in"][:3]]
        if snap["mode"] == "PROTECTED" and off:
            snap["mode"] = "PARTIAL"
        frozen = ""
        if snap["mode"] == "FROZEN" and self._pinned:
            try:
                frozen = Path(self._pinned.with_name("project.txt").read_text(encoding="utf-8")).name
            except (OSError, UnicodeDecodeError):
                pass
        checks = [c for c in snap["doctor"]["checks"] if c["name"] not in ("hooks", "agent_freeze_state", "trust_manifest")]
        found = [a for a in agents if a["status"] != "missing"]
        checks.insert(0, {
            "name": "agents", "status": "pass" if found and not off else "warn",
            "detail": "Not checked yet: " + ", ".join(off) if off else f"{len(found)} connected" if found else "No supported agent was found.",
        })
        return {**snap, "app": True, "scan": self.scan, "agents": agents, "project": sanitize_siem_field(frozen, max_chars=80),
                "folder": self.folder.name if self.folder else "", "doctor": {**snap["doctor"], "checks": checks}}


class AppServer(ConsoleServer):
    def __init__(self, folder: Path | None) -> None:
        super().__init__(folder or ".", 0)
        self.console: _AppConsole = _AppConsole(folder)
        self._dialog = threading.Lock()
        self._scan_lock = threading.Lock()
        self._scanner: subprocess.Popen[bytes] | None = None

    def app_action(self, action: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        if action not in ("choose", "protect", "unprotect", "authenticator", "scan", "scan-stop"):
            raise LookupError(action)
        if action == "scan":
            return self._scan()
        if action == "scan-stop":
            self.stop_scan()
            return {"ok": True}
        if action == "authenticator":
            return self._authenticator()
        if not self._dialog.acquire(blocking=False):
            raise ValueError("Finish the open dialog first.")
        try:
            if action == "choose":
                return self._choose()
            code = (body or {}).get("totp_code")
            return self._protect(code) if action == "protect" else self._unprotect(code)
        finally:
            self._dialog.release()

    @staticmethod
    def _report(done: dict[str, Any], verb: str) -> dict[str, Any]:
        names = {a["id"]: a["name"] for a in agents_view()}
        failed = [f"{names[r['agent']]} ({r['result'].removeprefix('failed: ')})" for r in done["agents"] if r["result"].startswith("failed")]
        if failed:
            raise ValueError(f"Could not {verb}: " + "; ".join(failed) + ".")
        return {"ok": True}

    def _protect(self, code: Any) -> dict[str, Any]:
        """With an authenticator set up, disconnecting needs its code. So connecting asks for one first."""
        if self.console.totp_path() is not None and (not isinstance(code, str) or not code.isdigit()):
            raise PermissionError("Enter the 6-digit code from your authenticator app. You need one to disconnect later, so it has to work first.")
        done = protect(totp_code=code)
        if not done["agents"]:
            raise ValueError("No supported agent was found on this computer.")
        return self._report(done, "connect")

    def _unprotect(self, code: Any) -> dict[str, Any]:
        """A person confirms this: with the authenticator code or, without one, in a system dialog."""
        if self.console.totp_path() is None:
            res = subprocess.run([_python(), "-I", "-c", _CONFIRM], capture_output=True, creationflags=_NO_WINDOW)
            if res.returncode != 0:
                raise ValueError("The confirmation dialog could not open.")
            if res.stdout.strip() != b"yes":
                return {"ok": True, "changed": False}
        elif not isinstance(code, str) or not code.isdigit():
            raise PermissionError("Enter the 6-digit code from your authenticator app.")
        return self._report(unprotect(totp_code=code), "disconnect")

    def _choose(self) -> dict[str, Any]:
        res = subprocess.run([_python(), "-I", "-c", _PICKER], capture_output=True, creationflags=_NO_WINDOW)
        if res.returncode != 0:
            raise ValueError("The folder dialog could not open.")
        picked = res.stdout.decode("utf-8", "replace").strip()
        if picked:
            self.use(Path(picked))
        return {"ok": True, "changed": bool(picked)}

    def use(self, folder: Path) -> None:
        folder = folder.resolve()
        if not folder.is_dir():
            raise ValueError("That folder does not exist.")
        if folder in (Path.home().resolve(), Path(folder.anchor)):
            raise ValueError("Choose one folder to scan, not your whole home folder or drive.")
        _remember(folder)
        self.stop_scan()
        self.console = _AppConsole(folder)

    def _scan(self) -> dict[str, Any]:
        """Run the repository scanner in its own process. Results stay in memory, without file contents."""
        with self._scan_lock:
            console = self.console
            if console.folder is None:
                raise ValueError("Choose a folder first.")
            if self._scanner is not None:
                raise ValueError("A scan is already running.")
            self._scanner = subprocess.Popen(
                [_python(), "-I", "-c", _SCANNER, str(Path(__file__).resolve().parents[1]), str(console.folder)],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=_NO_WINDOW,
            )
            console.scan = {"state": "running"}
            threading.Thread(target=self._collect, args=(console, self._scanner), daemon=True).start()
        return {"ok": True}

    def _collect(self, console: _AppConsole, process: subprocess.Popen[bytes]) -> None:
        out, _ = process.communicate()
        with self._scan_lock:
            if self._scanner is not process:
                return  # stopped
            self._scanner = None
            try:
                console.scan = _scan_view(json.loads(out))
            except (ValueError, TypeError, KeyError, AttributeError):
                console.scan = {"state": "failed"}

    def stop_scan(self) -> None:
        with self._scan_lock:
            process, self._scanner = self._scanner, None
            if process is not None:
                process.terminate()
                self.console.scan = {"state": "idle"}

    def _authenticator(self) -> dict[str, Any]:
        """First-time TOTP setup in a terminal window, so the key never goes through the page."""
        if self.console.totp_path() is not None:
            raise ValueError(self.console.totp_fault() or "An authenticator is already set up.")
        if os.name != "nt":
            raise ValueError("Run lumiel-guard totp-init in a terminal.")
        subprocess.Popen(
            [_python(), "-I", "-c", _AUTHENTICATOR, str(Path(__file__).resolve().parents[1])],
            creationflags=subprocess.CREATE_NEW_CONSOLE,
        )
        return {"ok": True}


def _scan_view(raw: dict[str, Any]) -> dict[str, Any]:
    """What the page needs from a scan: names, rules and lines. Never the text that matched."""
    items = []
    for f in raw["flagged_files"][:_SCAN_ITEMS]:
        rules = list(dict.fromkeys((str(r.get("rule")), r.get("line")) for r in f["findings"]))
        items.append({
            "file": sanitize_siem_field(f["file"], max_chars=240),
            "verdict": "BLOCK" if f["verdict"] == "BLOCK" else "WARN",
            "matches": len(rules), "group": "review" if f["group"] == "review" else "other",
            "rules": [{"rule": sanitize_siem_field(r, max_chars=80), "line": n if isinstance(n, int) else 0} for r, n in rules[:20]],
        })
    return {
        "state": "done", "at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "files": int(raw["files_scanned"]),
        "flagged": int(raw["groups"]["review"]), "other": int(raw["flagged_file_count"]) - int(raw["groups"]["review"]), "partial": bool(raw["analysis_incomplete"]), "items": items,
    }


def authenticator_window() -> None:
    """Runs in its own terminal: create the first TOTP secret and show the key once."""
    if resolve_totp_path(None) is not None or (home_dir() / "totp.json").exists():
        print("An authenticator is already set up.")
    else:
        shown = False

        def ask(key: str) -> str | None:
            nonlocal shown
            if shown:
                print("That code did not match. Check the time on your phone and on this computer, then type the newest code.")
            else:
                print("Lumiel Guard\n")
                try:
                    print(qr.as_text(setup_uri(key)))
                except UnicodeEncodeError:
                    pass  # an old terminal: the key below is enough
                print("\n1. Open your authenticator app, add an account and scan the code above.")
                print("2. If you cannot scan it, enter this key. Account: Lumiel Guard. Type: time based. Letters and 2 to 7 only:\n")
                print("   " + " ".join(key[i:i + 4] for i in range(0, len(key), 4)))
                print("\nThis key is shown once. Do not share it.")
                print("\n3. Type the 6-digit code the app shows now. Nothing is saved until it works.")
            shown = True
            return input("\nCode (Enter alone cancels): ").replace(" ", "") or None

        try:
            done = init_totp(home_dir() / "totp.json", confirm=ask, notice=print)
        except FileExistsError:
            print("An authenticator is already set up. Delete the account you just added.")
        except (EOFError, KeyboardInterrupt):
            return
        else:
            print("Your authenticator works and is set up. Wait for its next code before you use one in Lumiel Guard." if done
                  else "Cancelled. Nothing was saved, so delete the account from your authenticator app.")
    try:
        input("\nPress Enter to close this window.")
    except (EOFError, KeyboardInterrupt):
        pass


def find_browser() -> str | None:
    if os.name == "nt":
        roots = [os.environ.get(n) for n in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
        for rel in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
            for root in roots:
                if root and (Path(root) / rel).is_file():
                    return str(Path(root) / rel)
        return None
    names = ("microsoft-edge", "google-chrome", "chromium", "chromium-browser")
    return next((p for n in names if (p := shutil.which(n))), None)


def run_app(*, project_dir: str | Path | None = None) -> int:
    """Open the window and serve it until it is closed."""
    browser = find_browser()
    if browser is None:
        raise OSError("Microsoft Edge or Chrome is needed for the window. Use `lumiel-guard ui` instead.")
    server = AppServer(Path(project_dir).expanduser().resolve() if project_dir else last_project())
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True).start()
    try:
        subprocess.Popen(
            [browser, f"--app={server.url}", f"--user-data-dir={home_dir() / 'window'}", "--window-size=1240,840",
             "--no-first-run", "--no-default-browser-check", "--disable-sync", "--disable-extensions"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        # The page keeps one stream open for as long as the window exists.
        until = time.monotonic() + 60
        while time.monotonic() < until:
            time.sleep(0.5)
            if server.open_streams:
                until = time.monotonic() + _CLOSE_AFTER_S
    except KeyboardInterrupt:
        pass
    finally:
        server.stop_scan()
        server.shutdown()
        server.server_close()
    return 0


def create_shortcut() -> Path:
    """Put "Lumiel Guard" with its star icon on the Windows desktop."""
    if os.name != "nt":
        raise OSError("Shortcuts are only made on Windows. Run `lumiel-guard app`.")
    icon = home_dir() / "star.ico"
    icon.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(Path(__file__).with_name("lumiel.ico"), icon)
    windowed = Path(sys.executable).with_name("pythonw.exe")
    script = (
        "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        "$p=Join-Path ([Environment]::GetFolderPath('Desktop')) 'Lumiel Guard.lnk';"
        "$l=(New-Object -ComObject WScript.Shell).CreateShortcut($p);$l.TargetPath=$env:LG_TARGET;"
        "$l.Arguments='-m lumiel_guard app';$l.WorkingDirectory=$env:LG_DIR;$l.IconLocation=$env:LG_ICON+',0';"
        "$l.Description='Lumiel Guard';$l.Save();$p"
    )
    res = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, encoding="utf-8",
        env={**os.environ, "LG_TARGET": str(windowed if windowed.exists() else sys.executable), "LG_ICON": str(icon),
             "LG_DIR": str(home_dir())}, creationflags=_NO_WINDOW, timeout=60,
    )
    if res.returncode != 0:
        raise OSError("The shortcut could not be created.")
    return Path(res.stdout.strip())
