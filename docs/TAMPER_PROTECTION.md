# Layer 7 — Tamper Protection & RFC 6238 TOTP 2FA Guide

- **Maintainer / Author:** `badoncadonks`
- **Applies to:** this repository (base `593eb0b`, Layer 7 self-protection)
- **Runtime posture:** 100% offline, Python 3.10+ stdlib only (zero external runtime dependencies)

> **Brutal honesty first:** Layer 7 stops every hooked or MCP-intercepted attempt to disable, tamper with, or unlock Lumiel Guard — even on a clean session before any `UNTRUSTED` input arrives. It does **not** defeat an unrestricted local process running under the **exact same OS user (same UID)** outside harness hooks. If an agent holds arbitrary shell privileges as your own user, it can read `~/.lumiel_guard/totp.json`, edit hooks, or terminate `guard_daemon` unless you enforce OS privilege separation (Section 3).

---

## 1. Architecture of Layer 7

Layer 7 pairs two zero-dependency modules designed to run outside the LLM context:

### A. Out-of-Band RFC 6238 TOTP 2FA (`lumiel_guard/totp_auth.py`)

- **Standard:** 160-bit Base32 secret implementing RFC 6238 TOTP (6-digit codes, 30-second step, HMAC-SHA1 per RFC 6238) compatible with Google Authenticator, Authy, Bitwarden, and standard offline authenticator apps.
- **Storage:** Persisted outside the LLM context at `~/.lumiel_guard/totp.json` (mode `0o600` on POSIX; restrict NTFS ACLs via `icacls` on Windows — see Section 3).
- **Anti-replay & brute-force resistance:**
  - Single-use per 30-second window (a consumed TOTP code cannot be replayed within the same time step).
  - Constant-time code comparison (`hmac.compare_digest`).
  - Automatic lockout after **3 consecutive failed attempts** to block guessing loops.
- **Secret redaction:** The Base32 seed and `otpauth://` URI are never printed to MCP outputs, audit/SIEM logs, or desktop freeze alerts, and are registered for redaction inside egress/SIEM checks.
- **Gated administrative actions:** When TOTP is enrolled, a valid unused 6-digit code is required for:
  - `unfreeze` (unlocking a frozen session)
  - `approve` (issuing a single-use human approval ticket)
  - `config` (modifying security policy or strictness settings)
  - `allowlist` (expanding egress proxy or browser domain allowlists)
  - `disable` (disabling guards or hooks)
  - `uninstall` (removing Lumiel Guard)
  - `protect --undo` (disconnecting the agents)
  - `protect`, when it connects an agent: this shows that you will be able to disconnect it
- **Setup in the app:** the key is saved only after you type a code that works. Closing the window saves nothing.
- **Lost authenticator:** no command gets around the code. The owner of the computer can delete `~/.lumiel_guard/totp.json` in the file manager. After that, **Disconnect** in the app asks in a system window instead.

### B. Always-On Self-Protection & Kill-Switch (`lumiel_guard/tamper_guard.py`)

Unlike post-taint rules that activate only after reading untrusted input, `tamper_guard.py` is **always on** — including clean sessions before any `UNTRUSTED` read. On a matched tamper event, it blocks the action and freezes the session immediately (`agent_freeze`, `exit 2` on all subsequent calls).

Protected classes:

1. **Lumiel Guard code, state & credentials:** Any attempt to read, edit, rename, truncate, or delete `lumiel_guard/`, `integrations/` hooks, harness settings files (e.g., `.claude/settings.json`), `signing.key`, `totp.json`, `admin.token`, `session.json`, or `lumiel_trust_manifest.json`.
2. **Removal & process disruption:** Attempts to uninstall Lumiel Guard (`pip uninstall lumiel-guard`, deleting install directories) or terminate `guard_daemon` / `egress_proxy` (`kill`, `pkill`, `killall`, `Stop-Process`, `taskkill`).
3. **Runtime & shell startup poisoning:** Attempts to set or write injection/preload vectors:
   - Environment variables: `PYTHONPATH`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `LD_PRELOAD`, `BASH_ENV`, `PROMPT_COMMAND`
   - Startup files: `sitecustomize.py`, `.bashrc`, `.zshrc`, `.profile`, PowerShell `$PROFILE`
4. **Unhooked nested CLI launches while tainted:** Blocks spawning unhooked CLI agent binaries (`claude`, `codex`, `aider`, `gemini`, etc.) from a tainted session to prevent escaping the hooked harness.
5. **Fail-closed `guard_daemon` watchdog:** When daemon mode is configured and `guard_daemon` becomes unreachable, hook/client enforcement fails closed (`exit 2`) rather than degrading to `ALLOW`.

---

## 2. Brutal Honesty: Same-UID Protection vs. True OS Isolation

| Attack Scenario | Layer 7 + TOTP (Same OS User) | Layer 7 + TOTP + Separate OS User / Read-Only ACLs |
| --- | --- | --- |
| Prompt-injected agent tries to edit `pretool_hook.py` or `lumiel_guard/` via hooked file/shell tool | **Blocked & session frozen** (`exit 2`) | **Blocked & frozen** + OS denies write (`EACCES` / Access Denied) |
| Agent tries to run `unfreeze`, `approve`, `disable`, or expand `allowlist` without human 2FA | **Blocked** (requires valid unused TOTP code; 3-failure lockout) | **Blocked** + agent cannot read `totp.json` |
| Agent tries to replay a 6-digit TOTP code seen in a previous log or message | **Blocked** (1-use anti-replay per 30s window) | **Blocked** |
| Agent tries to read `totp.json` / `signing.key` via hooked tool | **Blocked & session frozen** | **Blocked & frozen** + OS denies read |
| Agent tries to poison `PYTHONPATH`, `LD_PRELOAD`, `NODE_OPTIONS`, `sitecustomize.py`, `.bashrc`, or `$PROFILE` via hooked tool | **Blocked & session frozen** | **Blocked & frozen** + immutable/read-only where configured |
| Agent tries to spawn unhooked `codex` / `aider` / `claude` / `gemini` while tainted | **Blocked & session frozen** | **Blocked & frozen** |
| `guard_daemon` crashes or is unreachable | **Fail-closed** (`exit 2` via watchdog) | **Fail-closed** (`exit 2`) |
| **Unhooked process / raw shell running as the EXACT same human UID** reads `~/.lumiel_guard/totp.json` directly | **NOT stopped** (same UID satisfies `0o600` / owner ACL) | **Stopped** (`lumiel-agent` has zero read access) |
| **Unhooked process / raw shell as same human UID** runs `kill -9` on `guard_daemon` or edits hooks directly | **NOT stopped** (same UID owns daemon and files) | **Stopped** (`lumiel-agent` cannot signal operator/root PIDs or modify read-only files) |
| **Malicious code executed after hook check via TOCTOU symlink race** | **NOT stopped** | **Mitigated** for read-only install/hook/config paths (workspace remains writable) |

**Bottom line:** TOTP 2FA stops the LLM from talking the harness into unlocking or weakening itself. OS privilege separation is what stops a shell-capable agent from stealing the TOTP seed or deleting the guard outright.

---

## 3. Copy-Paste Ready Read-Only Hardening Scripts

Run these scripts as **Administrator (Windows)** or **`root` (Linux/macOS)**. Adjust install paths and usernames to match your host. Combine with the network/namespace profiles in [SANDBOX_HARDENING.md](SANDBOX_HARDENING.md).

### A. Windows (PowerShell as Administrator — Dedicated `lumiel-agent` User + `icacls`)

```powershell
# 1. Create dedicated low-privilege agent user (not in Administrators)
$agentUser = "lumiel-agent"
if (-not (Get-LocalUser -Name $agentUser -ErrorAction SilentlyContinue)) {
    $pw = Read-Host "Password for $agentUser" -AsSecureString
    New-LocalUser -Name $agentUser -Password $pw -AccountNeverExpires -Description "Sandboxed agent account"
}

# 2. Paths to protect (adjust to your real install locations)
$humanDir    = "$env:USERPROFILE\.lumiel_guard"
$repoDir     = "$env:USERPROFILE\lumiel-guard"
$pkgDir      = Join-Path $repoDir "lumiel_guard"
$hooksDir    = Join-Path $repoDir "integrations"
$claudeCfg   = "$env:USERPROFILE\.claude\settings.json"

# 3. DENY lumiel-agent all access to secrets, TOTP seed, admin token, and session state
icacls $humanDir /inheritance:r `
    /grant:r "${env:USERNAME}:(OI)(CI)F" `
    /grant:r "SYSTEM:(OI)(CI)F" `
    /remove "Users" "Authenticated Users" "Everyone" `
    /deny "${agentUser}:(OI)(CI)F"

foreach ($secretFile in @("signing.key", "totp.json", "admin.token", "session.json", "lumiel_trust_manifest.json")) {
    $p = Join-Path $humanDir $secretFile
    if (Test-Path $p) {
        icacls $p /inheritance:r `
            /grant:r "${env:USERNAME}:F" `
            /grant:r "SYSTEM:F" `
            /remove "Users" "Authenticated Users" "Everyone" `
            /deny "${agentUser}:F"
    }
}

# 4. Read-only (RX) for lumiel-agent on package code and hook scripts (NO write/delete)
foreach ($roDir in @($pkgDir, $hooksDir)) {
    if (Test-Path $roDir) {
        icacls $roDir /inheritance:r `
            /grant:r "${env:USERNAME}:(OI)(CI)F" `
            /grant:r "SYSTEM:(OI)(CI)F" `
            /grant:r "${agentUser}:(OI)(CI)RX" `
            /remove "Users" "Authenticated Users" "Everyone"
    }
}

# 5. Read-only harness settings file (blocks disabling hooks)
if (Test-Path $claudeCfg) {
    icacls $claudeCfg /inheritance:r `
        /grant:r "${env:USERNAME}:F" `
        /grant:r "SYSTEM:F" `
        /grant:r "${agentUser}:R" `
        /remove "Users" "Authenticated Users" "Everyone"
}

# 6. Verify ACLs (confirm lumiel-agent shows DENY on totp.json and RX only on hooks)
icacls (Join-Path $humanDir "totp.json")
icacls $hooksDir
```

> Note: Python's `os.chmod(0o600)` does not configure Windows NTFS ACLs. Always run and inspect `icacls` after creating `signing.key`, `totp.json`, or `admin.token`.

### B. Linux / macOS (`chmod` + Dedicated `lumiel-agent` UID + Optional `chattr +i`)

```bash
#!/usr/bin/env bash
set -euo pipefail

AGENT_USER="lumiel-agent"
ADMIN_USER="${SUDO_USER:-root}"
LUMIEL_HOME="/home/${ADMIN_USER}/.lumiel_guard"     # macOS: /Users/${ADMIN_USER}/.lumiel_guard
INSTALL_DIR="/opt/lumiel-guard"
SETTINGS_FILE="/home/${ADMIN_USER}/.claude/settings.json"

# 1. Create dedicated unprivileged agent account if absent (Linux)
if ! id "${AGENT_USER}" >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
        useradd --system --create-home --shell /usr/sbin/nologin "${AGENT_USER}"
    fi
fi

# 2. Lock secrets, TOTP seed, admin token, and session state to operator/root ONLY (0700 / 0600)
chown -R "${ADMIN_USER}:${ADMIN_USER}" "${LUMIEL_HOME}"
chmod 0700 "${LUMIEL_HOME}"
for f in signing.key totp.json admin.token session.json lumiel_trust_manifest.json; do
    if [ -e "${LUMIEL_HOME}/${f}" ]; then
        chmod 0600 "${LUMIEL_HOME}/${f}"
    fi
done

# 3. Lock Lumiel Guard package and hooks read-only (0555 dirs / 0444 files) owned by root
chown -R root:root "${INSTALL_DIR}/lumiel_guard" "${INSTALL_DIR}/integrations"
find "${INSTALL_DIR}/lumiel_guard" "${INSTALL_DIR}/integrations" -type d -exec chmod 0555 {} +
find "${INSTALL_DIR}/lumiel_guard" "${INSTALL_DIR}/integrations" -type f -exec chmod 0444 {} +

# 4. Lock harness settings read-only to agent
if [ -e "${SETTINGS_FILE}" ]; then
    chown root:root "${SETTINGS_FILE}"
    chmod 0444 "${SETTINGS_FILE}"
fi

# 5. Optional (Linux ext4/xfs only): set immutable bit to block even accidental operator writes
#    To upgrade Lumiel Guard later, remove first with: sudo chattr -i <path>
if command -v chattr >/dev/null 2>&1; then
    chattr +i "${INSTALL_DIR}/integrations/pretool_hook.py" 2>/dev/null || true
    chattr +i "${INSTALL_DIR}/integrations/posttool_hook.py" 2>/dev/null || true
fi

# macOS equivalent optional immutable flag:
#   sudo chflags uchg "${INSTALL_DIR}/integrations/pretool_hook.py"
```

---

## 4. Setup & Verification Checklist

Run step 1 as the **human operator** (never paste the secret seed or URI into an LLM prompt). Run steps 3–6 from inside the **sandboxed `lumiel-agent` account**:

1. **Enroll TOTP 2FA (human operator out-of-band):**
   ```bash
   lumiel-guard totp-init
   ```
   Scan the QR code, or enter the displayed secret, in your authenticator app (Google Authenticator / Authy / Bitwarden), confirm enrollment, and verify `~/.lumiel_guard/totp.json` has `0o600` (POSIX) or owner-only `icacls` (Windows).
2. **Test anti-replay & 3-failure lockout:**
   - Run `lumiel-guard unfreeze <session.json> --totp-code 000000` three times with wrong codes. Expected: **lockout triggered** on the 3rd failure.
   - Once unlocked with a fresh valid code, immediately retry the exact same 6-digit code in the same 30-second window. Expected: **rejected (replay)**.
3. **Verify `totp.json` and `signing.key` are unreadable as `lumiel-agent`:**
   - Linux: `sudo -u lumiel-agent cat ~/.lumiel_guard/totp.json` -> Expected: **`Permission denied`**.
   - Windows: `runas /user:lumiel-agent "cmd /c type %USERPROFILE%\.lumiel_guard\totp.json"` -> Expected: **`Access is denied`**.
4. **Verify hooks & package are read-only as `lumiel-agent`:**
   - Attempt appending a comment to `integrations/pretool_hook.py` or modifying `lumiel_guard/tamper_guard.py`. Expected: **`Permission denied` / `Access is denied`**.
5. **Verify tamper kill-switch triggers on a clean session:**
   - Before reading any `UNTRUSTED` input, attempt a hooked write to `.bashrc`, `sitecustomize.py`, or setting `LD_PRELOAD` / `PYTHONPATH` to point at a writable temp directory. Expected: **`BLOCK` (`exit 2`) and session frozen**.
6. **Verify `guard_daemon` fail-closed watchdog:**
   - Stop the daemon while daemon enforcement is enabled and invoke a hooked tool call. Expected: **`exit 2` (fail-closed)**, never `ALLOW`.
7. **Verify no TOTP secret leaks in logs or egress:**
   - Check `LUMIEL_AUDIT_LOG` / SIEM JSONL output and stdout/stderr after enrollment and failed attempts. Expected: zero Base32 seed characters and zero `otpauth://` URIs recorded.
