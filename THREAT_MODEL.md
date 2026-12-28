# Threat Model — Lumiel Guard

- **Maintainer / Author:** `badoncadonks`
- **Version:** **`1.1.0`** ([pyproject.toml](pyproject.toml))
- **Runtime Posture:** Offline-first, zero external runtime dependencies in `lumiel_guard/` (Python 3.10+ stdlib: `72` files, about `45,000` lines) and `chrome-extension/` (vanilla JS MV3).

> **Design premise:** Lumiel Guard is a deterministic local containment firewall, cryptographic file authenticator, structural parser/sanitizer, static shell/repo/email analyzer, egress proxy, typed Dual-LLM air-gap, out-of-process IPC daemon, and lightweight statistical pre-flight warning layer. It is **not** a standalone security boundary against novel visible-text prompt injection.
>
> On immutable blind visible-prose evaluations: **`holdout5_sealed`** (`n = 2,329`, 23 unseen orgs, 14 languages) Stdlib `WARN+BLOCK` scored **`36.46%`** Global / **`25.80%`** ML @ **`2.96%`** FP (**FAIL** vs. `ML CI95_low >= 70%` & `FP CI95_high <= 1.5%`); structural `BLOCK`-only scored **`11.66%`** Global / **`6.91%`** ML @ **`0.21%`** FP. On **`holdout2`** (`n = 683`), visible-text recall was **`48.38%`** (`194/401`), multilingual **`19.79%`** (`37/187`), benign FP **`1.06%`** (`3/282`), precision **`98.48%`**. Visible-text prose findings therefore default to advisory `WARN` mode, while deterministic containment across `L1–L12` fails closed (`BLOCK`, exit `2`). The optional **`lumiel-sentinel`** neural classifier remains in **STANDBY** via `ml_bridge.py` (`LUMIEL_ONNX_MODEL_PATH`).

---

## 1. Trust Boundaries

```text
+-----------------------------------------------------------------------+
| TB1: Trusted Human Out-of-Band Control Plane                          |
|  - Local CLI: keygen / sign / verify / totp-init / approve /          |
|               approve-email / trust-clear / unfreeze / config /       |
|               allowlist / sandbox-profile                             |
|  - Secrets: ~/.lumiel_guard/signing.key, totp.json, admin.token       |
|    (0600 POSIX / owner-only icacls NTFS; RFC 6238 TOTP 2FA out-of-LLM)|
|  - NEVER exposed to LLM context, MCP output, stdout, or audit logs    |
+-------------------------------+---------------------------------------+
                                | HMAC-SHA256 / TOTP 2FA / admin_token
                                v
+-----------------------------------------------------------------------+
| TB2: Deterministic Enforcement Plane (L1-L12 Outside the LLM)         |
|  - Hooks (pretool_hook.py, posttool_hook.py), guard_daemon (watchdog) |
|  - L1 output_guard | L2 containment + prov_v2 | L3 egress_proxy       |
|  - L4 visual_guard + Chrome MV3 | L5 airgap v2 Dual-LLM Typed         |
|  - L6 guard_daemon + sandbox | L7 totp_auth + tamper_guard (always-on)|
|  - L8 scan_repo deep | L9 shell_analyzer | L10 email_guard + ICS      |
|  - L11 sidechannel_guard + OS persist | L12 cross-layer hardening     |
+---------------+-----------------------------------+-------------------+
                |                                   |
                v                                   v
+-------------------------------+   +-----------------------------------+
| TB3: Untrusted External Input |   | TB4: Compromised / Gullible Agent |
|  - Emails/.mbox/.ics, web,    |   |  - LLM context exposed to visible |
|    DOM/iframes, PDFs, OOXML,  |   |    or subtle prose injections     |
|    RTF, archives, images,     |   |  - Treated as untrusted actor for |
|    media, molecules, repos,   |   |    high-risk sinks once tainted   |
|    RAG, MCP tool schemas      |   |  - Cannot self-approve, unfreeze, |
|                               |   |    disable guards, or forge HMAC  |
+-------------------------------+   +-----------------------------------+

            [ OUTSIDE TB1-TB4: Same-UID OS Boundary ]
  An unhooked process or raw shell running as the EXACT same OS user
  can read signing.key/totp.json/admin.token, kill guard_daemon or
  egress_proxy, open raw sockets bypassing HTTP_PROXY, edit hooks, or
  race symlinks. True privilege isolation REQUIRES a separate OS user,
  Windows Job Object + Firewall, Linux bwrap, or rootless container
  (see docs/SANDBOX_HARDENING.md and docs/TAMPER_PROTECTION.md).
```

1. **TB1 — Trusted Human Out-of-Band Control Plane:** Keys (`signing.key`), 160-bit Base32 RFC 6238 TOTP secrets (`totp.json`), and `admin.token` live outside the LLM context. Only out-of-band human CLI commands may sign rules, enroll/use TOTP 2FA, clear `UNTRUSTED` marks (SHA-256-bound), issue single-use HMAC approvals (including exact email recipient/subject bindings), unlock frozen sessions, or alter `config`/`allowlist`.
2. **TB2 — Deterministic Enforcement Plane:** Layers `L1–L12` run deterministically outside the model. Missing manifests, corrupt state/pin/TOTP stores, unreachable daemon watchdogs, oversize/truncated archives, malformed typed schemas, and hook exceptions fail closed (`BLOCK`, exit `2`).
3. **TB3 — Untrusted External Inputs:** Content from emails, `.mbox`, `.ics`, attachments, downloads, web URLs, repositories, PDFs, OOXML, archives, screenshots/images, media, molecules, and RAG chunks is marked `UNTRUSTED` by default even on scanner `ALLOW`.
4. **TB4 — Compromised or Gullible Agent:** Once exposed to untrusted input (and even before taint for `L7` tamper protection), Lumiel Guard assumes the model may follow injected instructions and enforces default-deny containment, output disarming, egress allowlisting, typed extraction, TOTP-gated admin actions, and `agent_freeze`.

---

## 2. Twelve Deterministic Containment Layers (`L1–L12`)

| Layer | Module(s) & Test Suite | Closed | Exact Proven Boundary | Honest Residual Gap |
| --- | --- | ---: | --- | --- |
| **L1 — LLM Output Filter** | `lumiel_guard/output_guard.py` (`tests/test_output_guard.py`) | **8** | Disarming of Markdown auto-fetch images, HTML/SVG/CSS beacons (`url(...)`, `@import`, `image-set`, recursive `data:image/svg+xml`), dangerous URI schemes, encoded exfiltrative links, tainted copy-paste commands, and `scan_egress` secret/canary leaks. | Cannot detect meaning encoded in normal prose, synonym choice, word order, or cross-turn timing. |
| **L2 — Memory, RAG & Connector Containment** | `lumiel_guard/containment.py` (`tests/test_memory_rag_containment.py`, `tests/test_containment.py`) | **7** | Unconditional `UNTRUSTED` tainting even on `ALLOW`; HMAC-signed `<!-- LUMIEL_PROVENANCE_V2 {...} -->` headers (stream-verified without truncation); SHA-256 + 6-word shingle lineage across sessions; default-deny tainted memory/RAG/connector writes; cross-platform `file_lock`. | Cannot track out-of-band OS copies edited with zero 6-word overlap outside hooks, cloud SaaS memory, or manual human re-typing. |
| **L3 — Local HTTP/HTTPS Egress Proxy** | `lumiel_guard/egress_proxy.py` (`tests/test_egress_proxy.py`) | **5** | Domain allowlists checked before DNS while tainted (`403` + `agent_freeze`, `0` off-list DNS lookups); SSRF/non-global/obfuscated IP blocking with DNS pinning; smuggling-resistant HTTP framing; URL/header/body DLP even on allowlisted hosts. | Blind to TLS-encrypted bodies on allowlisted HTTPS `CONNECT` tunnels (no TLS MITM). Raw sockets bypass `HTTP_PROXY` without OS firewall/namespace rules. |
| **L4 — Visual Guard & Chrome MV3** | `lumiel_guard/visual_guard.py`, `chrome-extension/` (`tests/test_visual_guard.py`, `tests/test_chrome_extension.mjs`, `tests/test_real_chrome_extension.py`) | **8** | Intercepts screenshots/images (path, bytes, `data:image/...`, MCP, OpenAI/Anthropic vision schemas), runs optional OCR, unconditionally taints `UNTRUSTED`; fail-closed `strict_ocr=True`; default-deny tainted navigation, forms/credentials, downloads, JS eval, sensitive clicks; Chrome MV3 (`21/21` Node, `6/6` Chromium real, `0` FP). | Cross-origin CSS without CORS cannot be read by MV3 content scripts (`MAX_PSEUDO_NODES=1200`). Adversarial pixels without OCR text rely on tainting. |
| **L5 — Dual-LLM Typed Plan-Then-Execute** | `lumiel_guard/airgap.py` v2 (`tests/test_dual_llm_airgap.py`) | **7** | `TypedSchemaExtractor` allows only closed scalars (`enum`, `bool`, finite `int`/`float`, `iso_date`, `safe_id`, `bounded_list`); rejects free text, duplicate JSON keys, `NaN`/`Inf`, undeclared keys, depth `> 4`. `DualLLMPlanExecutor` pre-commits steps (`40/40` compromised-Reader tests, `0` leaked instructions). | **Closed-schema lying:** a compromised Reader LLM can return an incorrect `bool`/`enum` value *inside* the allowed domain. Gate high-impact actions with human approval or numeric caps. |
| **L6 — Out-of-Process Guard Daemon & OS Sandboxes** | `lumiel_guard/guard_daemon.py` (`tests/test_guard_daemon.py`, [docs/SANDBOX_HARDENING.md](docs/SANDBOX_HARDENING.md)) | **7** | Loopback HTTP or `0o600` POSIX `AF_UNIX` socket separating restricted `client_token` from human `admin_token`; anti-symlink leaf/ancestor checks; strict JSON/HTTP validation; secret-free sandbox profiles (`windows-job`, `linux-bwrap`, `linux-container`). | **Same-UID limit:** a shell-capable agent running as the exact same OS user can kill the daemon/proxy, read human-owned files directly, or open raw sockets. |
| **L7 — Tamper Protection & RFC 6238 TOTP 2FA** | `lumiel_guard/totp_auth.py`, `lumiel_guard/tamper_guard.py` (`tests/test_tamper_and_totp.py`, [docs/TAMPER_PROTECTION.md](docs/TAMPER_PROTECTION.md)) | **9** | 160-bit Base32 RFC 6238 TOTP (1-use anti-replay per 30s window, 3-failure lockout, secret redaction) gating `unfreeze`, `approve`, `config`, `allowlist`, `disable`, `uninstall`, and daemon `/v1/admin/*`. Always-on kill-switch (active even before `UNTRUSTED`) blocking reads/edits of Lumiel code/hooks/settings/keys/TOTP, uninstallers, `kill`/service stops, startup poisoning (`PYTHONPATH`, `LD_PRELOAD`, `NODE_OPTIONS`, `BASH_ENV`, `sitecustomize.py`, `.bashrc`, `$PROFILE`), and unhooked sub-agent spawns while tainted; fail-closed daemon watchdog (`exit 2`). | **Same-UID / physical limit:** under the exact same human OS user outside hooks, raw shell can read `~/.lumiel_guard/totp.json` or modify hooks directly unless protected by separate OS UID + read-only ACLs (`icacls` / `chmod` / optional `chattr +i`). Cannot prevent physical shoulder-surfing or compromised authenticator devices. |
| **L8 — Deep Repo Scanner (34 MIT Repos)** | `lumiel_guard/parsers.py` (`tests/test_repo_deep_scan.py`, [docs/MIT_REPO_BENCHMARK.md](docs/MIT_REPO_BENCHMARK.md)) | **8** | Two-phase priority walk across monorepos; `.git/config`, `.gitattributes`, `.gitmodules` (`ext::`/traversal), `.git/hooks/*`, `package.json` lifecycle hooks, `conftest.py`/`setup.py`/`pyproject.toml`, `Makefile`/`.envrc`/`.npmrc`, JSONC `.vscode/settings.json`, `.devcontainer`, GitHub Actions, symlink escapes; bounded caps fail-closed (`analysis_incomplete=True`). **`34/34`** real MIT repos blocked on injected attacks, **`75.40 MB`** peak RAM, **`-92.7%`** root-cause noise reduction. | Static inspection only (zero code execution). Runtime downloads performed by legitimate-looking build code outside inspected configs require OS sandboxing. |
| **L9 — Deep Static PowerShell & Bash Analyzer** | `lumiel_guard/shell_analyzer.py` (`tests/test_shell_analyzer.py`) | **7** | Zero-`subprocess`/`eval` static BFS deobfuscator (depth `<= 3`, `100 KB < 70 ms` Windows) covering `-EncodedCommand`, backticks, carets, `-f`, `-replace`, `[char[]]`, `$IFS`, `${PATH:0:1}`, `$'\x...'`, var stitching, `base64`/`xxd`/`rev`, glob binaries, LOLBins, ransomware recovery wipes, Defender/AMSI evasion, vault theft, and reverse shells. **`164/164`** obfuscated attacks blocked, **`0/97`** benign FP. | Cannot resolve paths or commands computed purely at runtime (e.g., encrypted payloads, remote fetches, `eval` on external input) or internal file reads inside compiled binaries. |
| **L10 — Anti-Email-Theft, Calendar & Attachment Shield** | `lumiel_guard/email_guard.py` (`tests/test_email_guard.py`) | **6** | Deep scanning of `.eml`, `.mbox` (bounded + anti-symlink), Gmail/Outlook/Graph/IMAP JSON, and RFC 5545 `.ics` (nested attachments up to depth 3, corrupt Base64 fail-closed); unconditional taint + shingle lineage on every read; default-deny forwarding, new-recipient replies, hidden `Cc`/`Bcc`/`reply_to`, CRLF header injection, and cross-email exfiltration; exact HMAC/TOTP approval bound to `(tool, to, cc, bcc, reply_to, subject)`. **`61/61`** attacks blocked, **`0/51`** benign FP (PT/EN/ES/FR/DE). | Cannot observe webmail sessions used outside hooks or external IMAP/SMTP credentials invoked directly by unhooked binaries. |
| **L11 — OS Persistence & Side-Channel Guard** | `lumiel_guard/sidechannel_guard.py` (`tests/test_sidechannel_guard.py`) | **5** | Blocks Windows persistence (`schtasks`, `Run`/`RunOnce`/`IFEO`/`Winlogon`, Startup, services, WMI), POSIX/macOS persistence (`crontab`, `/etc/cron.*`, `ld.so.preload`, `systemd`, `LaunchAgents`, `.ssh/authorized_keys`, `.git/hooks/*`), cloud-sync folders (`OneDrive`, `Dropbox`, `Google Drive`, `iCloud`, etc.), UNC/SMB shares, encoded DNS/filename/`X-*` header/JSON-key side channels, and invisible/ZW stego (0 FP on `crontab -l`, `systemctl status`, ZWJ emojis, RGI flags). | Cannot prevent **physical, acoustic, electromagnetic, power, or fine-grained network timing side channels**, nor out-of-band cloud sync initiated by human desktop apps outside hooks. |
| **L12 — Cross-Layer Red-Team & 10k Chaos Fuzz** | `tests/test_cross_layer_redteam.py`, `tests/test_chaos_fuzz_10k.py`, `tests/test_containment_chains.py` | **10** | Closed `RT1-VETO-1..7` and `RT2-VETO-1..3` (ZW/BiDi/filler/URL-ZW DLP, `L8→L9` shell analysis in `scan_repo`, daemon parity, shell→`L7`/`L11`, email provenance, SIEM redaction, `xargs` sub-agent wrappers, forensic freeze). **`10,200`** chaos fuzz inputs + **`100×`** concurrency races (`1/100` single-use) + **`262`** multi-turn chains (`0` dangerous). | Compositional verification covers tested paths; arbitrary unhooked same-UID OS execution remains out of scope without OS privilege separation. |

### Supporting Scanning, Statistical & Optional Extension Modules
- **Deterministic Parsers & Core Rules:** `lumiel_guard/parsers.py`, `detector.py`, `egress.py`, `changepoint.py`, `reasoning_guard.py`, `quarantine_watch.py`, `audit_log.py`, `siem_log.py`, `mcp_pinning.py`, `mcp_proxy.py`, `spotlighting.py`, `trust_signing.py`, `agent_freeze.py`, `onboarding.py`.
- **Stdlib Statistical Layer (`WARN` default):** `lumiel_guard/linear_model.py` (`model_weights.json`) + `attack_memory.py` (local near-duplicate similarity).
- **Optional Lazy Extensions (not required by core):** `lumiel_guard/ml_bridge.py` (STANDBY plug-in slot for `lumiel-sentinel` via `LUMIEL_ONNX_MODEL_PATH`, plus loopback-only Ollama bridge) and `lumiel_guard/ocr_bridge.py` (optional WinRT/Tesseract OCR).

---

## 3. What Lumiel Guard Guarantees vs. Cannot Guarantee

### Guaranteed (Deterministic, Outside the LLM, Hooked/Proxied Boundary)
- Structural extraction of the hidden channels we know, and `BLOCK` (exit `2`) when a known order is found in one, or `WARN` when only its form is unusual, across web/DOM, PDF, OOXML, RTF, archives, `.ics`, `.eml`/`.mbox`, images, media, molecules, and repositories (`34/34` MIT repo benchmark).
- Fail-closed behavior on corrupt manifests/state/pin/TOTP registries, unreachable `guard_daemon` watchdogs, oversize/decompression bombs, incomplete `strict_ocr`, malformed typed schemas, and hook exceptions.
- Cryptographic HMAC-SHA256 authenticity for rules/manifests, single-use approvals (including exact email recipient/subject binding), and `lumiel_provenance_v2` envelopes; RFC 6238 TOTP 2FA anti-replay and 3-failure lockout on gated admin actions.
- Default-deny containment across hooked tool calls, tainted memory/RAG/connector writes, tainted browser/computer-use actions, tainted `HTTP_PROXY`/`HTTPS_PROXY` domains, email forwarding/exfiltration, OS persistence, cloud-sync/UNC targets, and unhooked sub-agent launches (`262/262` chains, `0` dangerous actions).
- Zero free-text instruction smuggling across `TypedSchemaExtractor` (`40/40` compromised-Reader scenarios) and disarming of HTML/Markdown/SVG/CSS output beacons.

### Cannot Guarantee
- Complete detection of visible-text prose prompt injections, especially novel multilingual and subtle indirect agentic paraphrases (`holdout5_sealed`: `36.46%` Global / `25.80%` ML @ `2.96%` FP — `FAIL`).
- Truthfulness of Reader LLM outputs *inside* a closed Dual-LLM schema (`bool`/`enum`/bounded numbers).
- Inspection of TLS-encrypted bodies on allowlisted HTTPS `CONNECT` tunnels in `egress_proxy.py` (no TLS MITM).
- Hard isolation against same-UID arbitrary processes, interpreters, or compiled binaries executing outside hooks (reading `signing.key`/`totp.json`, killing daemons, editing hooks directly, opening raw sockets).
- Complete static resolution of runtime-computed shell paths (`eval` on external input, encrypted/remote scripts fetched dynamically).
- Protection against physical, hardware, acoustic, power, or fine-grained timing side channels, or hidden cloud-side `thinking` blocks kept server-side by remote LLM providers.
- Tracking untrusted provenance across out-of-band OS copies rewritten with zero 6-word overlap outside hooks, cloud SaaS memory, or manual human re-typing.

---

## 4. Out of Scope (Requires Separate OS User, Container, or Hardware Boundary)

1. **Same-UID arbitrary shell/binary execution outside hooks:** Can read `~/.lumiel_guard/{signing.key,totp.json,admin.token}`, terminate `guard_daemon`/`egress_proxy`, edit hook scripts, open raw TCP/UDP sockets bypassing `HTTP_PROXY`, or inject into same-user processes.
2. **TOCTOU symlink races** on writable workspace paths between hook inspection and harness access.
3. **Cloud SaaS channels outside local hooks** (remote memories, connectors, webmail tabs outside MV3 scope).
4. **Physical, timing, word-order, and TLS side-channel exfiltration** on allowlisted encrypted endpoints or local hardware.
5. **Private cloud-side reasoning traces** withheld by remote model providers.
6. **Compromised operator account / stolen authenticator device** holding legitimate access to both `signing.key` and `totp.json`.

Apply the concrete OS hardening scripts and verification checklists in [docs/SANDBOX_HARDENING.md](docs/SANDBOX_HARDENING.md) and [docs/TAMPER_PROTECTION.md](docs/TAMPER_PROTECTION.md) for enforceable isolation.
