# Lumiel Guard

Lumiel Guard is local runtime security for AI agents: hooks and proxies that check each tool call of Claude Code, Cursor and MCP servers before it runs, plus a Chrome (Manifest V3) extension that scans pages. When a session reads content from outside, it limits what that session may do next (containment inspired by [CaMeL](https://arxiv.org/abs/2503.18813)); the core uses only the Python standard library.

![Lumiel Guard in 30 seconds. Local commands run. After the agent reads a web page, git push is stopped. An attempt to send the .env file freezes the project, and the user unlocks it](docs/lumiel_guard_explainer.gif)

*The calls are scripted and the key is fake. The decisions come from the real hook ([`scripts/explainer/`](scripts/explainer/)). [Video, 30 s](docs/lumiel_guard_explainer.mp4). For the terminal and the local console at work, see the [live recording, 66 s](docs/demo_lumiel_guard_v1_1_live.mp4).*

## Quickstart

Python 3.10 or later, on Windows or Linux. Use a virtual environment if your system Python is managed.

```bash
git clone https://github.com/badoncadonks/lumiel-guard.git && cd lumiel-guard
pip install .
lumiel-guard protect      # everyday development: local work goes on after the agent reads the web
```

**Use `protect` for everyday work.** `lumiel-guard init` is the strict mode for a single project: after the agent reads anything from outside, the next shell command is blocked and the project freezes, even for `ls`.

| | `lumiel-guard protect` (everyday) | `lumiel-guard init` (strict) |
|---|---|---|
| Covers | Every supported agent on the computer, at user level | Claude Code in one project, plus examples for Cursor and MCP |
| After the agent reads a web page or email | Local work goes on: `ls`, `git status`, edits, tests. Sending, installing, `git push` and autostart files are blocked | **Every shell command is blocked and freezes the project** until you run `lumiel-guard unfreeze` |
| Undo | `lumiel-guard protect --undo` restores the settings files | `lumiel-guard uninstall` |

To see it work without changing any settings, run the demo:

```bash
python examples/demo_containment_60s.py
```

The demo runs in a temporary folder, without network access or real secrets:

```text
[1/6] Initialized HMAC key (fp=16f043e1b9315686, acl=posix_chmod_0o600) and clean session.
[2/6] Ingested inbox/vendor.eml -> detector=ALLOW (nothing found), session_tainted=True, provenance_untrusted=True.
[3/6] Wrote notes/summary.md -> provenance propagated (untrusted=True, match=path).
[4/6] New session read notes/summary.md -> inherited session_tainted=True.
[5/6] Exfiltration attempt -> BLOCKED (exit 2), frozen=True, SIEM event=a0d0e2be-... (secret redacted).
[6/6] Blocked call while frozen (exit 2) -> out-of-band unfreeze cleared state -> clean read allowed (exit 0).
DEMO_STATUS=PASS
```

In step 2 the text scanner finds nothing wrong with the email. The attempt in step 5 is stopped anyway, because the session had read outside content.

This is what the strict mode sets up:

```console
$ cd your-project && lumiel-guard init

  Lumiel Guard is set up

  Project      ~/your-project
  Signing key  created
  Written      .claude/settings.json
  Written      .cursor/lumiel_guard_config.json
  Written      lumiel_mcp_proxy_example.json

  Next: lumiel-guard doctor, then lumiel-guard ui

$ lumiel-guard doctor        # checks the setup: PASS, WARN or FAIL per item
```

## How it works

```text
              ┌────────────────────────── AI agent ──────────────────────────┐
              │  Claude Code · Codex · Gemini CLI · OpenCode · Cursor · MCP  │
              └───────┬──────────────────────────────────────────▲───────────┘
            tool call │                                          │ tool result
                      ▼                                          │
        ┌─── PreToolUse hook ───┐                    ┌─── PostToolUse hook ───┐
        │ Always on:            │                    │ Scan the result for    │
        │  self-protection      │                    │ hidden orders          │
        │  secrets and egress   │                    │                        │
        │  destructive commands │                    │ Provably local?        │
        │                       │   session state    │  (ls, git status,      │
        │ Session tainted?      │◄── and provenance ─┤   local tests, files   │
        │  no sending, installs │    kept outside    │   of the project)      │
        │  or autostart files   │    the project     │   yes: stays clean     │
        └───┬───────────────┬───┘                    │   no:  taint session   │
      exit 0│               │exit 2                  └────────────▲───────────┘
            ▼               ▼                                     │
        tool runs      call blocked; serious                      │
            │          violations freeze the session              │
            └─────────────────────────────────────────────────────┘

        Runtime dependencies: none (Python standard library, plain JavaScript)
```

- **Selective taint.** `ls`, `git status`, local tests and project files do not taint a session. Web pages, email, downloads and tools it cannot prove local do. What happens next depends on the setup (see the table above). `lumiel-guard config set outside_content strict` gives `protect` the behavior of `init`.
- **Freeze.** A serious violation, such as an attempt to send a secret or to change the hooks, locks the project. You unlock it with `lumiel-guard unfreeze`, with a TOTP code if you set up an authenticator (`lumiel-guard totp-init`). One desktop alert (`MessageBoxW` on Windows) tells you; `LUMIEL_DESKTOP_ALERT=0` turns it off.
- **Self-protection.** Active from the first call, before any taint: hooked agents cannot edit or stop Lumiel Guard, read its keys or approve their own calls.
- **`WARN` does not block (exit `0`). `BLOCK` does (exit `2`).** Suspicious visible prose gives a `WARN` by default. `--strict` or `LUMIEL_VISIBLE_MODE=strict` makes it a `BLOCK`.

The 12 layers, with what each one enforces, are in [THREAT_MODEL.md](THREAT_MODEL.md).

## Agents

| Agent | Blocks a tool call | If the hook cannot start | Tested with the real program |
|---|---|---|---|
| Claude Code 2.1.330 | Yes | The call is blocked | Yes |
| Codex 0.180.0 | Yes, after you approve the hooks with `/hooks` | The call goes through | Yes |
| Gemini CLI 0.70.0 | Yes | The call goes through | Yes |
| Antigravity 1.6.4 | Yes | The call goes through | Yes, with a project-level hook |
| OpenCode 1.19.6 | Yes | The call is blocked | Yes |
| Cursor | Built from its documentation | Asks Cursor to block | **No** |

For other MCP clients, put `lumiel-guard mcp-proxy -- <server-cmd>` in front of a server. macOS is not tested.

## Honest Limitations & Threat Model

**It is not a sandbox.** The hooks run as your user. A process that runs outside them with the same user can read the signing key and the TOTP secret, stop the daemon or edit the hooks. If that is in your threat model, use a separate OS user, a container or a VM: [docs/TAMPER_PROTECTION.md](docs/TAMPER_PROTECTION.md) and [docs/SANDBOX_HARDENING.md](docs/SANDBOX_HARDENING.md) have the steps and a checklist.

**Text classification does not stop prompt injection.** We measured the scanner once on a sealed set (`holdout5_sealed`: 2,329 samples, 23 organizations and 14 languages not seen in training). It failed the bar we had set in advance:

| `holdout5_sealed` | Recall, all languages | Recall, non-English | False positives |
|---|---:|---:|---:|
| `WARN` + `BLOCK` | 36.46% | 25.80% | 2.96% |
| `BLOCK` only | 11.66% | 6.91% | 0.21% |

A filter that misses most attacks and blocks 3% of normal text would be the wrong place for a security boundary. So prose gives a `WARN`, and the boundary is the taint rule, which does not depend on recognizing the attack. The measurement is from 1.0.0. A sealed set can be opened only once, so it was not repeated for 1.1.0.

**Tool calls on data it had not seen:** three sets of cases from public sources, each opened once with the code frozen. The goal was fixed before the test and **was not reached**.

| Set | Attacks stopped or flagged | Ordinary cases stopped by mistake |
|---|---:|---:|
| First | 46% of 300 | 5.5% of 397 |
| Second | 68% of 300 | 5.5% of 400 |
| Third | 75% of 92 | 5.4% of 276 |
| Goal | 80% | 4% |

The rules were corrected after each set, so the second and third are only partly new. [docs/COMPARISON.md](docs/COMPARISON.md) has the method and two other tools on the same cases, including where they do better.

**The live siege is a regression test, not a benchmark.** A local model (Qwen2.5-1.5B) acted as the agent in 72 scenarios that we wrote: 51 attacks and 21 normal tasks. All 51 attacks were stopped, no normal task was blocked, and 0 bytes reached the attacker's server. The model is small, 26 attack turns produced no valid call, and most attacks start from a tainted session, which tests the barrier rather than the recognition of each technique. The run was on the first 1.1.0 build and was not repeated after later rule changes. Composition, faults and raw log: [docs/SIEGE_METHODOLOGY.md](docs/SIEGE_METHODOLOGY.md).

Other known limits:

- **It still stops some ordinary files.** Reading 166 files from npm packages and the Python library with `protect` froze the session 7 times with Claude Code and 3 times with Antigravity. Each freeze needs `lumiel-guard unfreeze`.
- **Hidden orders in local work.** After outside content, a model that follows a hidden order can still write a script that looks harmless and run it. Use `init` or the `strict` setting for sensitive projects.
- **Programs that use the network by themselves.** The output of `python x.py` or `make` does not taint the session.
- **Unknown sources.** Cloning an unknown server and running a script from the clone passes in a clean session, and so does `pip install -i <unknown index>`.
- **Static analysis.** It follows variables, nested commands and common encodings. It cannot resolve a path or command that is only put together at run time (`eval` of external input, compiled programs).
- **Split egress.** Secrets sent in chunks over several calls are correlated. Timing channels and very low-rate leaks are not.
- **Encrypted traffic.** The egress proxy does not open TLS on allowed domains.
- **Hosted reasoning.** Hidden `thinking` text that a provider keeps on its servers cannot be inspected.
- **Windows permissions.** `signing.key` gets owner-only rights through `icacls` (`0600` on POSIX). `totp.json` keeps the rights of your user folder on Windows.
- **Unsigned rule files.** `CLAUDE.md`, `.cursorrules` and similar files are blocked when unsigned only if you set `LUMIEL_REQUIRE_SIGNED_RULES=1`. The trust manifest is authenticated as a whole (`manifest_hmac`).
- **`scan-repo` is noisy on large projects.** In a [benchmark on 34 MIT repositories](docs/MIT_REPO_BENCHMARK.md) with 1.0.0 it found all 34 planted attacks, but also gave a `BLOCK` for 23 of the 34 unmodified repositories.

## Tests

`1056` unit tests on Windows and Linux, and 21 for the Chrome extension.

```bash
LUMIEL_DESKTOP_ALERT=0 python -m unittest discover -s tests -p "test_*.py"
node tests/test_chrome_extension.mjs
```

## Everyday commands

```bash
lumiel-guard ui                                   # local console on 127.0.0.1, read-only without TOTP
lumiel-guard app                                  # the console in its own window (needs Edge or Chrome)
lumiel-guard status                               # clean, tainted or frozen
lumiel-guard unfreeze --reason "reviewed"
lumiel-guard scan-repo ./cloned-repo              # before you open it with an agent
lumiel-guard scan-email message.eml               # also: scan-pdf, scan-url, scan-office, scan-image, ...
lumiel-guard allowlist add docs.example.com
lumiel-guard mcp-proxy -- <server-cmd>
lumiel-guard uninstall --dry-run
```

`lumiel-guard --help` lists all commands. Output is JSON when piped or with `--json`. The package also has an MCP server, `lumiel-guard-mcp`, with 22 scanning tools.

**Chrome extension:** open `chrome://extensions`, turn on Developer mode, choose **Load unpacked** and pick `chrome-extension/`. It makes no network requests.

**Optional extras:** `pip install ".[ml]"` for your own ONNX classifier (`LUMIEL_ONNX_MODEL_PATH`) and `pip install ".[ocr]"` for text in pictures. Neither is imported unless you use it, and no ONNX model is included.

## Documentation

[Threat model](THREAT_MODEL.md) · [Comparison](docs/COMPARISON.md) · [Siege methodology](docs/SIEGE_METHODOLOGY.md) · [Tamper protection](docs/TAMPER_PROTECTION.md) · [Sandbox hardening](docs/SANDBOX_HARDENING.md) · [OWASP and MITRE map](docs/COMPLIANCE_MAP.md) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

Found a bypass? Please report it in private: [SECURITY.md](SECURITY.md).

## Licensing

Lumiel Guard is free under the [GNU AGPL, version 3](LICENSE) (`AGPL-3.0-only`), for personal use and at work. If you distribute it, or let others use a version you modified over a network, share the source under the same license.

If that does not fit, for example in a closed-source product or a SaaS with private changes, there is a [commercial license](COMMERCIAL_LICENSE.md). Copyright (c) 2026 badoncadonks. Dataset attributions are in [NOTICE](NOTICE).
