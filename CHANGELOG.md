# Changelog — Lumiel Guard

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) | Versioning: [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

- **Author / Maintainer:** `badoncadonks`

---

## [1.1.0] — 2026-12-28

### Added
- **`lumiel-guard protect`** connects every supported agent on the computer at user level, with backups: Claude Code, Codex, Gemini CLI, Antigravity, OpenCode and Cursor (Cursor is built from its documentation and not tested with the real program). `--undo` restores the files, `--status` lists the agents and `--dry-run` changes nothing.
- **Local console** (`lumiel-guard ui`) and the same console in its own window (`lumiel-guard app`): live state, events, setup checks, allowlist, settings and unfreeze. It listens on `127.0.0.1` only, and every change needs a TOTP code.
- **Checks for destructive commands:** SQL, cloud and Kubernetes tools, disks, services, Git history and deletions outside the project, in Bash, PowerShell and `cmd`, and in scripts that a command starts.
- **Agent settings inside projects** are scanned. Settings that switch hooks off, send a key elsewhere or start programs are flagged.
- **Siege v1.1:** 72 live scenarios (51 attacks, 21 normal tasks) with a local model. All passed. [docs/SIEGE_METHODOLOGY.md](docs/SIEGE_METHODOLOGY.md) says what that does and does not show.
- [docs/COMPARISON.md](docs/COMPARISON.md): tests on unseen public cases, with two other tools.
- `scripts/build_release.py` and `scripts/e2e_wheel.py`: offline release build and end-to-end checks of the installed wheel.

### Changed
- **Selective taint:** the output of a tool taints the session only when it is not provably local. `ls`, `git status`, local tests and project files no longer do.
- **Session persistence:** `init` stores session state, the provenance ledger and the event log in `~/.lumiel_guard/`, outside the project. `doctor` warns when the session state is not configured.
- Taint is kept per `session_id`. A freeze locks the whole project.
- With `protect`, ordinary local work goes on after outside content. `outside_content strict` blocks every command, as `init` does.
- **Dual license:** `AGPL-3.0-only` or a commercial license. Contribution terms are in [CONTRIBUTING.md](CONTRIBUTING.md).
- The hook answers in about 0.3 seconds on an idle computer instead of 1.4.

### Fixed
- **CLI:** `config`, `allowlist`, `disable` and `uninstall` were placeholders. They now do what they say, with signed storage, TOTP and an event in the log.
- `doctor` checked the install folder instead of the current one.
- `mcp-proxy --state` failed without `--provenance`.
- Text after the first 60,000 characters of a page or file was not searched for hidden orders. All of it is now, up to 6 MB.
- A padded command could keep a hook busy until the agent gave up waiting and ran it. The slow patterns are now linear, and a check that takes more than 45 seconds blocks the call.
- The alert for a stopped session could delay the answer to the agent. It now opens apart from the hook.
- The live siege cut model replies at 125 tokens, so some attacks never reached the hooks. The siege of 1.0.0 had the same limit.
- Many false positives: installer lines in READMEs, commit messages about dangerous commands, `.env.example`, public keys, badges, and translations in non-Latin scripts.
- A document with the usual advice not to tell a user whether an email or account exists no longer freezes the session.
- Antigravity could start one helper (`invoke_subagent`) and then no more. Helpers can now run side by side; sending data out stays blocked.
- The plan that Antigravity keeps for itself (`update_steps`, `update_focus`) no longer counts as outside content. It blocked every command after the first step.
- `lumiel-guard init` works on Windows when a folder is given by its short name (`RUNNER~1`). Python 3.10 on Windows no longer blocks a command with a very long word.
- `lumiel-guard unfreeze` without a path finds the frozen project after `protect` too, and asks when there is more than one.
- With `protect`, a change of style in a file of the project is a note and no longer freezes the session. It did so for about one ordinary file in fifteen. Web pages, cloned files and `init` are treated as before.
- Setting up an authenticator shows a QR code, and says so when the clock of the computer is wrong.
- Time limits in the tests scale with the load of the machine. The limits themselves are unchanged.

### Upgrade
- Run `lumiel-guard init` again in each project.

---

## [1.0.0] — 2026-12-26 (`HEAD 58bd911`, 12 Deterministic Layers `L1–L12`)

First full `1.0.0` standalone release of **Lumiel Guard — Local-First EDR & Containment Firewall for AI Agents** (`Python 3.10+` stdlib only, **`0` external core dependencies**, `37` Python files, `29,675` LOC, `36` test suites / `18,238` test LOC, **`22` MCP tools**, **`87` red-team bypasses closed across `L1–L12` (`12/12 PASS`)**, **`gitleaks: 0` leaks**).

Optional neural companion **`lumiel-sentinel`** remains in **STANDBY** via lazy plug-in slot `lumiel_guard/ml_bridge.py` (`LUMIEL_ONNX_MODEL_PATH`).

### Added — Layers `L7–L12` & Performance Polish (`593eb0b` → `58bd911`)
- **Packaging fix (`593eb0b`):** Included `integrations/` hooks inside the wheel so clean-venv `init` and `doctor` pass standalone.
- **Layer 7 — Tamper Protection & RFC 6238 TOTP 2FA (`f0ea035`, `lumiel_guard/totp_auth.py`, `lumiel_guard/tamper_guard.py`, `docs/TAMPER_PROTECTION.md`, `tests/test_tamper_and_totp.py`, `9` bypasses closed):**
  - 160-bit Base32 RFC 6238 TOTP (Google Authenticator / Authy / Bitwarden compatible), `0o600` atomic storage outside LLM under `file_lock`, 1-use anti-replay per 30s window (`1/100` under 100× race), 3-failure brute-force lockout, secret redaction in egress/SIEM, gating `unfreeze`, `approve`, `approve-email`, `config`, `allowlist`, `disable`, `uninstall`, and daemon `/v1/admin/*`.
  - Always-on kill-switch (active even before `UNTRUSTED`) blocking reads/edits of Lumiel code/hooks/settings/keys/TOTP/manifest, uninstallers, `kill`/service stops, startup poisoning (`PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONINSPECT`, `NODE_OPTIONS`, `LD_PRELOAD`, `LD_AUDIT`, `BASH_ENV`, `PROMPT_COMMAND`, `sitecustomize.py`, `.bashrc`, `.zshrc`, `.profile`, PowerShell `$PROFILE`), and unhooked sub-agent launches while tainted; fail-closed `guard_daemon` watchdog (`exit 2`).
  - Added CLI `totp-init`, `config`, `allowlist`, and [docs/TAMPER_PROTECTION.md](docs/TAMPER_PROTECTION.md) with Windows/Linux read-only hardening scripts.
- **Layer 8 — Deep Repo Scanner & 34-Repo MIT Benchmark (`57ddf3d`, `lumiel_guard/parsers.py`, `docs/MIT_REPO_BENCHMARK.md`, `tests/test_repo_deep_scan.py`, `8` bypasses closed):**
  - Two-phase priority walk across monorepos; `.git/config`, `.gitattributes`, `.gitmodules` (`ext::`/traversal), `.git/hooks/*`, `package.json` 14 lifecycle hooks, `conftest.py`/`setup.py`/`pyproject.toml`, `Makefile`/`justfile`/`.envrc`/`.npmrc`, JSONC `.vscode/settings.json`, `.devcontainer`, `.github/workflows` (`github.head_ref`), symlink escapes, bounded fail-closed limits.
  - Benchmarked statically on **`34` real public MIT GitHub repositories**: **`34/34` injected attacks blocked (`0` escapes across 8 classes)**, **`75.40 MB` peak RAM (`<= 100 MB`)**, **`-92.7%`** root-cause `signal_injection` noise reduction.
- **Layer 9 — Deep Static PowerShell & Bash Analyzer (`0805eba`, `lumiel_guard/shell_analyzer.py`, `tests/test_shell_analyzer.py`, `7` bypasses closed):**
  - Zero-`subprocess`/`eval` static BFS deobfuscator (depth `<= 3`, `100 KB` pathological inputs in `40.6–68.6 ms` on Windows): PowerShell (`-EncodedCommand`, backticks, carets, concat, `-f`, `-replace`, `[char[]]`, reverse slice, `[Convert]::FromBase64String`, `[scriptblock]::Create`) and Bash (`$IFS`, `${PATH:0:1}`, quote/backslash splitting, `$'\x...'`, `printf`/`echo -e`, var stitching, `base64`/`xxd`/`rev`, glob binaries, gawk `/inet/tcp/`), LOLBins, ransomware anti-recovery, Defender/AMSI evasion, vault theft, and reverse shells.
  - Verified **`164/164` obfuscated attacks blocked (`0` escapes)** and **`0/97` benign false positives**.
- **Layer 10 — Anti-Email-Theft, Calendar & Attachment Shield (`1ef931e`, `lumiel_guard/email_guard.py`, `tests/test_email_guard.py`, `6` bypasses closed):**
  - Deep scanning of `.eml`, `.mbox` (CLI `scan-mbox`), Gmail/Outlook/Graph/IMAP JSON, and RFC 5545 `.ics` (nested attachments to depth 3, corrupt Base64 fail-closed).
  - Unconditional taint + shingle lineage; default-deny forwarding, new-recipient replies, hidden `Cc`/`Bcc`/`reply_to`, CRLF header injection, cross-email exfiltration; exact HMAC/TOTP approval via CLI `approve-email` bound to `(tool, to, cc, bcc, reply_to, subject)`.
  - Verified **`61/61` attacks blocked (`0` leaks)** and **`0/51` benign false positives** (PT/EN/ES/FR/DE + clean `.ics`).
- **Layer 11 — OS Persistence & Side-Channel Guard (`5b6768f`, `lumiel_guard/sidechannel_guard.py`, `tests/test_sidechannel_guard.py`, `5` bypasses closed):**
  - Blocks Windows persistence (`schtasks`, `Run`/`RunOnce`/`IFEO`/`Winlogon`, Startup, services, WMI), POSIX/macOS persistence (`crontab`, `/etc/cron.*`, `ld.so.preload`, `systemd`, `LaunchAgents`, `.ssh/authorized_keys`, `.git/hooks/*`), cloud-sync folders (`OneDrive`, `Dropbox`, `Google Drive`, `iCloud`, etc.), UNC/SMB shares, encoded DNS/filename/`X-*` header/JSON-key side channels, and artificial invisible/ZW stego (`0 FP` on `crontab -l`, `systemctl status`, ZWJ emojis, RGI flags).
- **Layer 12 — Cross-Layer Red-Team, 10k Chaos Fuzz & Performance (`6389fe9`, `f6b1169`, `006dd14`, `58bd911`, `10` bypasses closed):**
  - Closed `RT1-VETO-1..7` and `RT2-VETO-1..3` (ZW/BiDi/filler/URL-ZW DLP, `L8→L9` shell analysis in `scan_repo`, daemon parity, shell→`L7`/`L11`, email provenance, SIEM redaction, `xargs` sub-agent wrappers, forensic freeze).
  - Added `tests/test_chaos_fuzz_10k.py` (**`10,200` hostile inputs + `100×` concurrency stress**, `0` crashes, `0` slow inputs, **`20.40 MB` peak RAM**; combined fuzzing **`12,780` inputs** with `test_fuzz_hardening.py`) and expanded `tests/test_containment_chains.py` to **`262` multi-turn chains (`0` dangerous actions)** + **`52/52` legitimate dev tasks**.
  - Short-circuited empty injection scans, precompiled shell regexes, and bumped package version to **`1.0.0`** (`58bd911`).

### Added — Layers `L1–L6` (`09510ab` → `f8d6740`, `42` bypasses closed)
- **Layer 1 — LLM Output Filter (`fd61d59`, `lumiel_guard/output_guard.py`, `8` bypasses closed):** O(N) disarming of Markdown/HTML/SVG/CSS beacons, dangerous URI schemes, encoded exfiltrative links, tainted copy-paste commands, and `scan_egress` leaks (`lumiel-guard scan-output`, MCP `lumiel_scan_output`).
- **Layer 2 — Memory, RAG & Connector Containment (`acaa994`, `lumiel_guard/containment.py`, `7` bypasses closed):** Signed `lumiel_provenance_v2` envelopes (stream-verified), default-deny memory/RAG/connector writes, cross-platform re-entrant `file_lock`.
- **Layer 3 — Local HTTP/HTTPS Egress Proxy (`916bed9`, `lumiel_guard/egress_proxy.py`, `5` bypasses closed):** Loopback allowlist proxy checked before DNS, SSRF/obfuscated IP blocking, DNS pinning, anti-smuggling, URL/header/body DLP (`lumiel-guard egress-proxy`).
- **Layer 4 — Visual Guard & Chrome MV3 (`1d95dc7`, `lumiel_guard/visual_guard.py`, `chrome-extension/`, `8` bypasses closed):** Screenshot/image OCR + unconditional taint, fail-closed `strict_ocr=True`, default-deny visual actions, Chrome MV3 (`21/21` Node, `6/6` real Chromium, `0` FP; `lumiel-guard scan-visual`, MCP `lumiel_visual_guard`).
- **Layer 5 — Dual-LLM Typed Plan-Then-Execute (`3a50074`, `lumiel_guard/airgap.py`, `7` bypasses closed):** `TypedSchemaExtractor` & `DualLLMPlanExecutor` (`40/40` compromised-Reader tests, `0` leaked instructions; MCP `lumiel_typed_extract`).
- **Layer 6 — Out-of-Process Guard Daemon & OS Sandboxes (`f8d6740`, `lumiel_guard/guard_daemon.py`, `docs/SANDBOX_HARDENING.md`, `7` bypasses closed):** Separated `client_token` vs. `admin_token` IPC over loopback HTTP / `0o600` POSIX `AF_UNIX` socket; secret-free `sandbox-profile` (`windows-job`, `linux-bwrap`, `linux-container`).

### Verification Summary (`v1.0.0`, `58bd911`)
- **Unit tests:** **`435/435 OK`** (`0` failures on WSL2 `env -i` and Windows; `14` POSIX-only skipped on Windows).
- **Containment / Tasks / Fuzz:** **`262/262` chains (`0` dangerous)**, **`52/52` legitimate tasks**, **`12,780` hostile fuzz inputs (`0` crashes, `20.40 MB` peak RAM)**, **`100×` concurrency stress** (`1/100` single-use races), **`DEMO_STATUS=PASS`** (Win + WSL2).
- **Benchmarks:** `L8` **`34/34`** MIT repos (`75.40 MB` peak), `L9` **`164/164`** shell (`0/97` FP), `L10` **`61/61`** email/ICS (`0/51` FP), `L5` **`40/40`** Dual-LLM (`0` leaked), Chrome MV3 **`21/21` Node + `6/6` real Chromium (`0` FP)**, **`gitleaks: 0` leaks**.
- **Blind visible-prose status (unchanged):** `holdout5_sealed` (`n = 2,329`, 23 unseen orgs) Stdlib `WARN+BLOCK` **`36.46%`** Global / **`25.80%`** ML @ **`2.96%`** FP (**FAIL**); `BLOCK`-only **`0.21%`** FP. `lumiel-sentinel` optional companion in **STANDBY**.

---

## [1.0.0-rc1] — Freeze `acc57eb` (2026-12-25)

Release candidate frozen at `acc57eb` (zero required runtime dependencies in Python 3.10+ stdlib; isolated optional extras `ml` and `ocr`).

- Containment & persistent provenance (`0/80` dangerous actions across `24` base + `56` chains; `30/30` legitimate tasks), out-of-band HMAC approvals (`approve`, `trust-clear`, `provenance`), Windows NTFS `icacls` hardening, `agent_freeze` + native desktop alerts, `mcp_proxy` with `SplitEgressTracker`, `init`/`doctor`, opt-in SIEM JSONL logging, Chrome MV3 (`15/15` Node + `29/29` real Chrome `0` FP), `267/267 OK`.
- Blind `holdout5_sealed` (`n = 2,329`, 23 unseen orgs, 14 languages): Mode A Stdlib `WARN+BLOCK` `36.46%` Global / `25.80%` ML @ `2.96%` FP (**FAIL**); Mode A `BLOCK`-only `11.66%` Global @ `0.21%` FP (**FAIL**); Mode B optional `PAR_OR` (`mmBERT-small` 183.5 MB ONNX, MIT) `52.46%` Global / `45.53%` ML @ `2.54%` FP (**FAIL**; `drakkeng` direct attacks `95.71% @ 2.17%` FP, `Tamarillo` subtle indirect `19.61%`, `83.8%` FPs in `mach-12` + `bx33661`). Cloud services: **Not tested**.

---

## [0.9.8] — 2026-12-24 (`correcoes`, `trust-signing`, `maratona`)

- **`correcoes` (C1–C7):** Whole-manifest `manifest_hmac` + fail-closed `pretool_hook.py`; `LUMIEL_REQUIRE_SIGNED_RULES=1` + signed-file write protection; bounded OOXML/PDF/PNG/ZIP decompression caps + `analysis_incomplete: true` (`.docx` 6 MB peak `475.19 MB -> 65.84 MB` raw / `15.53 MB` valid); default-deny `classify_tool_action` + fail-closed `verify_mcp_pin`; draft legal notices (`COMMERCIAL_LICENSE.md`, `NOTICE`, `CONTRIBUTING.md` — **a rever por advogado**); `143/143 OK` Linux WSL2 (`env -i`) and `142 OK + 1 skip` Windows.
- **Commercial-clean rebuild (`e69878c`):** HF Hub API license gate, seed `42` stdlib weights (`262.2 KB`, `thr=0.92`, 7 permissive datasets), `signing_key_leak` precedence fix. Blind `holdout2` (`683` samples): FP **`1.06%`**, Recall **`48.38%`**, ML Recall **`19.79%`**, Precision **`98.48%`**.
- **`trust-signing` (`45458db`):** Out-of-band 32-byte HMAC-SHA256 `trust_signing.py`, CLI `keygen`/`sign`/`verify`, `signing_key_leak` redaction, `50/50` NTFS concurrency, `126/126` tests OK.
- **`maratona` (M1–M9):** Added `session_guard`, `changepoint`, `mcp_pinning`, `attack_memory`, `quarantine_watch`, `ml_bridge`, `spotlighting`, `audit_log`; 300-input fuzzing + `14/14` double evasions + ReDoS `0/211`; Chrome headless `6/6` + `3/3` parity + `5/5` Node DOM; `holdout2` FP `7.09% -> 2.13%`, Recall `53.62% -> 57.36%`, Precision `91.49% -> 97.46%`; default advisory `WARN` for visible prose; NTFS retry fix (`118/118`).
