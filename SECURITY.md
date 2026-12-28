# Security Policy — Lumiel Guard

- **Maintainer:** `badoncadonks`
- **Repository:** `badoncadonks/lumiel-guard`

Lumiel Guard is local runtime security for AI agents: it checks tool calls in hooks and proxies, and limits a session that has read outside content.

## Threat Model Summary

- **Protects against:** an AI agent that follows hidden orders in outside content (web pages, email, documents, MCP results), and agent mistakes that destroy work or expose secrets, as long as the tool call goes through a hook or proxy.
- **Trusted:** you, your operating system, the Python interpreter, the installed package and the files in `~/.lumiel_guard/`.
- **Not trusted:** outside content, the output of the model, MCP servers and cloned repositories.
- **Does not protect against:** a process that runs as the same OS user outside the hooks. It can read the keys and edit the hooks. Use a separate user, a container or a VM; see [docs/TAMPER_PROTECTION.md](docs/TAMPER_PROTECTION.md).
- **Does not rely on:** recognizing injections in prose. That detection is advisory and misses most attacks.

[THREAT_MODEL.md](THREAT_MODEL.md) has the details and the full list of limits.

---

## Supported Versions

| Version | Status | Notes |
| --- | --- | --- |
| `1.1.0` | Supported | Current release. |
| `< 1.1.0` | Unsupported | Upgrade to `1.1.0`. |

---

## Reporting a Vulnerability (Private)

**Do not open a public GitHub issue or pull request for exploitable security vulnerabilities** (such as hook fail-open bugs, containment bypasses, HMAC/manifest forgery, parser DoS/SSRF/XXE, or secret/key leakage).

Please report vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

1. Navigate to the `Security` tab of `badoncadonks/lumiel-guard`.
2. Select **Report a vulnerability** to open a private Security Advisory.

Include in your report:
- Affected version / commit hash and OS + Python version.
- Minimal, anonymized reproduction steps or payload (never submit real API keys, private credentials, or personal data).
- The exact module, CLI command, hook, or MCP tool involved and its observed vs. expected verdict/exit code.
- Whether strict mode (`LUMIEL_VISIBLE_MODE=strict`), `LUMIEL_REQUIRE_SIGNED_RULES=1`, or `LUMIEL_TRUST_MANIFEST` was enabled.

---

## Response and Disclosure Timeline

These are targets of a project with one maintainer, not guarantees.

- **Acknowledgment:** Within **48 hours** of receipt.
- **Triage & Severity Assessment:** Within **7 days**, including confirmation of whether the report is in-scope and a reproduction check.
- **Remediation Target:**
  - **Critical / High** (hook fail-open, containment bypass, HMAC forgery, signing-key leak, parser RCE/XXE/SSRF): target patch within **30 days** (sooner where feasible).
  - **Medium / Low** (bounded parser edge case, structural channel gap, false-negative regression): target patch within **60 days**.
- **Coordinated Public Disclosure:** Up to **90 days** from initial report, or earlier by mutual agreement once a fix is released. Reporters who request attribution will be credited in the advisory and [CHANGELOG.md](CHANGELOG.md).

---

## Scope

### In-Scope Vulnerabilities
- **Hook fail-open behavior:** Any condition where `integrations/pretool_hook.py` or `integrations/posttool_hook.py` returns exit `0` instead of `2` on an error, corrupt JSON/state, missing configured manifest, or unreadable file.
- **Containment / CaMeL default-deny bypass:** Allowing an untrusted or tainted session to execute shell commands, write rules/memory/config files, read secrets, perform network/message egress, or invoke unknown tools without a valid single-use, tool+target-bound human approval ticket.
- **Provenance evasion inside hooks:** Bypassing `UNTRUSTED` propagation across supported file reads, copies, derived writes, or overlapping 6-word shingles handled directly by hooks.
- **Cryptographic / manifest integrity flaws:** HMAC-SHA256 forgery, downgrade (`algorithm="none"`, stripped `manifest_hmac`, removed entry returning `UNTRUSTED_UNSIGNED`), path-swap acceptance, approval-ticket replay, or non-constant-time digest comparison in `lumiel_guard/trust_signing.py` or `lumiel_guard/containment.py`.
- **Parser & network safety bugs:** Unbounded memory/CPU exhaustion (ReDoS, zip bombs, PDF FlateDecode expansion, OOXML blow-up), XXE, path traversal, symlink escape in archive extraction, or SSRF / DNS-rebinding bypass in `scan_url`.
- **MCP pinning bypass:** Corrupt pin registry failing open, schema drift accepted silently, or lookalike tool shadowing bypassing `lumiel_guard/mcp_pinning.py`.
- **Secret, key, or canary leakage:** Any path where `signing.key`, raw credentials, JWTs, API keys, or session canaries appear in stdout/stderr, MCP JSON responses, `LUMIEL_AUDIT_LOG`, or `agent_freeze` desktop alerts.
- **Agent freeze bypass:** Continuing tool execution through hooks after `"frozen": true` is persisted without explicit `lumiel-guard unfreeze`.
- **Chrome extension security bugs:** Network egress from `chrome-extension/` or unexpected XSS/script injection in `popup.html` / `popup.js`.

### Out-of-Scope Issues
- **Novel visible-text prose paraphrases bypassing stdlib heuristics or Layer 2 alone:** Lumiel Guard explicitly documents that visible-text prose detection defaults to advisory `WARN` mode and misses many novel paraphrases (on the sealed set `holdout5_sealed`: `36.46%` recall overall and `25.80%` in languages other than English, with `2.96%` false positives). Feel free to submit anonymized bypass samples as normal public Issues to expand regression tests, not as critical security advisories.
- **Same-UID local compromise or unsandboxed execution:** Attacks executed by an arbitrary binary, interpreter, or local root/same-user process outside Lumiel Guard hooks (including direct reads of `signing.key` or modifications to state JSON). Hard isolation requires a separate OS user, container, or VM.
- **Static shell indirection:** Dynamically constructed paths (`eval`, runtime variable concatenation, subshell cwd changes, compiled binaries) inside shell commands; see [THREAT_MODEL.md](THREAT_MODEL.md).
- **TOCTOU symlink races** between a hook check and harness filesystem access without OS sandboxing.
- **Cloud-side channels and private reasoning:** External SaaS notes/memory outside hooks and server-side `thinking` blocks withheld by remote LLM providers.
- **Covert timing, word-order, or low-bandwidth chunked side channels** across multiple turns.
- **Windows NTFS key ACLs not manually restricted on legacy keys:** `lumiel-guard keygen` applies owner-only `icacls` rules on Windows; pre-existing or user-relaxed ACLs on shared hosts are an operator configuration issue.
- **Dataset licensing questions:** open a normal issue. The attributions are in [NOTICE](NOTICE).

---

## Operational Hardening Baseline

- Keep `lumiel_guard/` and `chrome-extension/` free of unverified third-party runtime dependencies.
- Enable `LUMIEL_TRUST_MANIFEST` and `LUMIEL_REQUIRE_SIGNED_RULES=1` when protecting AI rule files (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, `SKILL.md`, `mcp.json`).
- Configure `LUMIEL_SESSION_STATE`, `LUMIEL_PROVENANCE_STORE`, and opt-in `LUMIEL_AUDIT_LOG` on paths writable only by the intended operator account.
- On multi-user Windows hosts, verify owner-only ACLs on `signing.key` via `icacls`.
- Never run high-risk untrusted autonomous workflows solely behind prompt-level rules; pair Lumiel Guard with OS-level least privilege and human approval.
