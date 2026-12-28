# Sandbox Hardening & OS Privilege Isolation Guide — Lumiel Guard

- **Maintainer / Author:** `badoncadonks`
- **Applies to:** this repository (base `3a50074`, Cycle L6 hardening)
- **Runtime posture:** Python 3.10+ stdlib only in `lumiel_guard/` (zero external runtime dependencies) + vanilla JS Chrome MV3 extension.

> **Read this first:** In-process hooks, proxies, and even an out-of-process daemon running under the **same OS user** as a shell-capable AI agent are **not** a hard privilege boundary. If an agent can invoke arbitrary local commands as your own UID / Windows user, it can kill the daemon, bypass `HTTP_PROXY` with a raw socket, and read any file you own. Use the OS hardening profiles in Section 3 when you need enforceable isolation.

---

## 1. Defense-in-Depth Architecture (6 Deterministic Layers)

Lumiel Guard does not rely on catching every visible-text prompt injection. It assumes the LLM can be persuaded by untrusted prose and places **six deterministic containment layers** around tool execution, data storage, network egress, browser actions, typed extraction, and privileged control state.

| Layer | Module(s) | Deterministic Role | Key Residual Limit |
| --- | --- | --- | --- |
| **Layer 1 — LLM Output Filter** | `lumiel_guard/output_guard.py` (`tests/test_output_guard.py`) | O(N) disarming of Markdown auto-fetch images, HTML/SVG/CSS beacons (`<img>`, `<iframe>`, `<svg><image>`, `url(...)`, `@import`, `image-set`, recursive `data:image/svg+xml`), dangerous URI schemes (`javascript:`, `vbscript:`, `data:text/html`), exfiltrative links (raw/URL/Base64/Base32/Hex/reversed/`\uXXXX`), dangerous copy-paste commands in tainted sessions, and secret/canary leaks via `scan_egress`. | Cannot stop covert information encoded in plain English wording, word order, or low-bandwidth timing across turns. |
| **Layer 2 — Memory, RAG & Connector Containment** | `lumiel_guard/containment.py` (`tests/test_memory_rag_containment.py`, `tests/test_containment.py`) | Marks external inputs `UNTRUSTED` even on scanner `ALLOW`; wraps stored text/RAG chunks in HMAC-signed `<!-- LUMIEL_PROVENANCE_V2 {...} -->` envelopes (`lumiel_provenance_v2` schema); tracks cross-session lineage (SHA-256 copies, derived writes, 6-word shingles); blocks unapproved tainted memory/RAG/connector writes; uses cross-platform `file_lock` (`msvcrt.locking` / `fcntl.flock`). | Cannot track out-of-band OS copies rewritten with zero 6-word overlap outside hooks, cloud SaaS memory not passing through local hooks, or manual human re-typing. |
| **Layer 3 — Local HTTP/HTTPS Egress Proxy** | `lumiel_guard/egress_proxy.py` (`tests/test_egress_proxy.py`) | Enforces `HTTP_PROXY` / `HTTPS_PROXY` domain allowlists while tainted (returns `403 Forbidden` + `agent_freeze`); rejects wildcards, bare TLDs, userinfo spoofing, mismatched `Host`, non-allowlisted ports, and request-smuggling framing; blocks SSRF/non-global/obfuscated IPs with per-request DNS pinning; DLP-inspects URLs, headers, and HTTP request bodies even for allowlisted domains. | **Blind to TLS-encrypted payload bodies** on allowlisted HTTPS `CONNECT` tunnels (no TLS MITM interception). An agent with raw socket privileges outside the sandbox can bypass `HTTP_PROXY` entirely. |
| **Layer 4 — Visual / Computer-Use Guard & Chrome MV3** | `lumiel_guard/visual_guard.py`, `chrome-extension/` (`tests/test_visual_guard.py`, `tests/test_chrome_extension.mjs`, `tests/test_real_chrome_extension.py`) | Scans screenshots/image payloads (path, bytes, `data:image/...;base64`, MCP image blocks) with structural checks + optional OCR and unconditionally marks the session `UNTRUSTED`; fail-closed on incomplete OCR (`strict_ocr=True`), bad base64, or oversize images; default-deny on tainted browser navigation, form/credential submission, downloads, and sensitive clicks. Chrome MV3 inspects live DOM, Shadow DOM, `<iframe sandbox srcdoc>`, pseudo-elements, and `MutationObserver` locally with zero network egress. | Cross-origin CSS stylesheets without CORS cannot be inspected by MV3 content scripts (bounded by `MAX_PSEUDO_NODES=1200`). Visual-only adversarial images outside OCR/structural decoding still trigger `UNTRUSTED` taint rather than guaranteed semantic detection. |
| **Layer 5 — Dual-LLM Typed Plan-Then-Execute** | `lumiel_guard/airgap.py` (`tests/test_dual_llm_airgap.py`) | `TypedSchemaExtractor` restricts Reader LLM outputs strictly to closed scalar types (`enum`, `bool`, bounded finite `int`/`float`, calendar-valid `iso_date`, strict-regex `safe_id`, `bounded_list` of closed scalars); rejects free text, duplicate JSON keys, `NaN`/`Infinity`, undeclared keys, deep nesting, and oversized payloads. `DualLLMPlanExecutor` pre-commits execution steps before reading untrusted input; Reader has zero tools/secrets and raw prose never reaches the Executor. | A compromised Reader LLM **can still lie inside the closed domain** (e.g., flipping a `bool` or picking the wrong `enum` option). Gate high-impact steps with `requires_human_approval=True` or deterministic numeric caps. |
| **Layer 6 — Out-of-Process Guard Daemon (Cycle L6)** | `lumiel_guard/guard_daemon.py` (in parallel integration) + `lumiel-guard sandbox-profile` | Moves session state, provenance verification, HMAC signing/approval checks, and freeze enforcement out of the agent's Python process into a separate local daemon over `0o600` Unix domain socket (`AF_UNIX`) or loopback IPC, splitting a restricted `client_token` (hook/agent queries) from a human-only `admin_token` (`approve`, `trust-clear`, `unfreeze`, policy updates). | Under the **same OS UID**, a shell-capable agent can still kill the daemon, read human-owned token/key files, bypass loopback proxies with raw sockets, or inspect/inject same-user processes. Hard isolation requires Section 3. |

---

## 2. Brutal Honesty: Same-UID Daemon vs. True OS Privilege Isolation

| Threat / Action | Same-UID `guard_daemon` + `egress_proxy` + Hooks | Separate OS User / `bwrap` / Rootless Container |
| --- | --- | --- |
| Accidental leakage of `signing.key` / `admin.token` into LLM prompt or env vars | **Mitigated** (keys stay in daemon process; `egress.py` and `output_guard.py` redact known tokens) | **Enforced** (agent process cannot read key files even if explicitly asked) |
| In-process Python monkey-patching of `session_guard` / `containment` / `trust_signing` | **Mitigated** (state and HMAC live in daemon process memory/files outside agent interpreter) | **Enforced** (separate process space and UID / namespace) |
| Agent calling `admin` endpoints (`unfreeze`, `approve`, `trust-clear`) using `client_token` | **Blocked** (daemon enforces separate `client_token` vs. `admin_token` authorization) | **Enforced** (and agent has no filesystem read access to `admin.token`) |
| Unapproved tool calls routed through harness hooks (`PreToolUse` / `PostToolUse`) | **Blocked** (fail-closed `exit 2` + `agent_freeze`) | **Enforced** (even if the agent tries to tamper with hook scripts mounted read-only) |
| HTTP/HTTPS requests sent via `HTTP_PROXY` / `HTTPS_PROXY` | **Blocked** on non-allowlisted hosts, SSRF IPs, and HTTP secret leaks (`403 Forbidden`) | **Enforced** (network namespace / firewall denies direct TCP/UDP egress) |
| Shell-capable agent running `kill` / `Stop-Process` on daemon or proxy | **NOT blocked** (same UID owns both processes) | **Blocked** (agent cannot signal daemon/proxy owned by human/root) |
| Shell-capable agent reading `~/.lumiel_guard/signing.key`, `admin.token`, `session_state.json` directly | **NOT blocked** (same UID satisfies `0o600` / owner-only `icacls`) | **Blocked** (ACL / mount namespace omits those paths completely) |
| Agent opening raw TCP/UDP sockets or unsetting `HTTP_PROXY` | **NOT blocked** (OS allows same-UID outbound connections) | **Blocked** (Windows Firewall rule / `bwrap --unshare-net` / Podman `--network=none`) |
| Agent attaching debugger / injecting memory into same-user daemon | **NOT blocked** (`ptrace` / Windows `OpenProcess` allowed within same UID) | **Blocked** (distinct UID / PID namespace / `no-new-privileges`) |
| TOCTOU symlink swaps on workspace files | **NOT blocked** (race between hook path check and harness open) | **Partially mitigated** (read-only system/rule mounts; workspace stays writable) |

**Rule of thumb:** Same-UID mode protects against **gullible LLM mistakes** and **accidental secret/tool leakage** inside well-behaved harnesses. It does **not** protect against an **adversarial shell-capable agent** executing arbitrary OS commands as your user.

---

## 3. Ready-to-Use OS Hardening Profiles

These profiles correspond to the configurations emitted by `lumiel-guard sandbox-profile`. Review paths, usernames, and allowlisted ports before applying on a production host.

### Profile 1 — Separate OS User + Strict File ACLs

Keep the human operator (`<HUMAN_USER>`) as owner of `guard_daemon`, `egress_proxy`, `signing.key`, `admin.token`, `session_state.json`, `lumiel_trust_manifest.json`, and hook scripts. Run the agent strictly as a dedicated low-privilege account (`lumiel-agent`).

#### Windows (PowerShell as Administrator)

```powershell
# 1. Create dedicated low-privilege account (no Administrators membership)
$pw = Read-Host "Password for lumiel-agent" -AsSecureString
New-LocalUser -Name "lumiel-agent" -Password $pw -AccountNeverExpires -Description "Sandboxed AI agent account"

# 2. Protect human-owned Lumiel Guard secrets and control files
$lumielDir = "$env:USERPROFILE\.lumiel_guard"
icacls $lumielDir /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)F" /grant:r "SYSTEM:(OI)(CI)F" /remove "Users" "Authenticated Users" "Everyone" "lumiel-agent"
foreach ($f in @("signing.key", "admin.token", "session_state.json", "lumiel_trust_manifest.json")) {
    $path = Join-Path $lumielDir $f
    if (Test-Path $path) {
        icacls $path /inheritance:r /grant:r "${env:USERNAME}:F" /grant:r "SYSTEM:F" /remove "Users" "Authenticated Users" "Everyone" "lumiel-agent"
    }
}

# 3. Allow lumiel-agent read-only access to hook scripts and the restricted client token only
$hooksDir = "$env:USERPROFILE\lumiel-guard\integrations"
icacls $hooksDir /grant:r "lumiel-agent:(OI)(CI)RX"
$clientToken = Join-Path $lumielDir "client.token"
if (Test-Path $clientToken) {
    icacls $clientToken /inheritance:r /grant:r "${env:USERNAME}:F" /grant:r "lumiel-agent:R"
}

# 4. Grant modify access ONLY to the designated workspace folder
$workspace = "C:\sandbox\agent-workspace"
New-Item -ItemType Directory -Force -Path $workspace | Out-Null
icacls $workspace /grant:r "lumiel-agent:(OI)(CI)M"
```

> **Note:** On Windows, Python's `os.chmod(0o600)` does not set NTFS ACLs. Always verify ACLs with `icacls` after creating or rotating keys and tokens.

#### Linux (POSIX)

```bash
# 1. Create dedicated unprivileged user + shared IPC group
sudo useradd --system --create-home --shell /usr/sbin/nologin lumiel-agent
sudo groupadd --system lumiel-ipc
sudo usermod -aG lumiel-ipc lumiel-agent

# 2. Human-only secrets and state (0600, owned by operator)
chmod 0700 "$HOME/.lumiel_guard"
chmod 0600 "$HOME/.lumiel_guard/signing.key" \
           "$HOME/.lumiel_guard/admin.token" \
           "$HOME/.lumiel_guard/session_state.json" \
           "$HOME/.lumiel_guard/lumiel_trust_manifest.json"

# 3. AF_UNIX daemon socket + client token readable/connectable only by lumiel-ipc
sudo chgrp lumiel-ipc /run/lumiel-guard /run/lumiel-guard/guard.sock
sudo chmod 0750 /run/lumiel-guard
sudo chmod 0660 /run/lumiel-guard/guard.sock
sudo chown "$USER":lumiel-ipc "$HOME/.lumiel_guard/client.token"
sudo chmod 0640 "$HOME/.lumiel_guard/client.token"

# 4. Hooks and rules stay read-only to lumiel-agent
sudo chown -R "$USER":"$USER" /opt/lumiel-guard/integrations
sudo chmod -R a+rX,go-w /opt/lumiel-guard/integrations
```

---

### Profile 2 — Windows Job Object + Outbound Firewall Pinning

Combine Profile 1 (`lumiel-agent`) with:
1. A **Windows Job Object** using `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (`0x2000`) so closing the launcher terminates the agent and all spawned child processes (preventing orphaned background exfiltration processes).
2. **Loopback proxy pinning** via `HTTP_PROXY` / `HTTPS_PROXY` pointing at `http://127.0.0.1:8080` (`egress_proxy.py`).
3. **Windows Defender Firewall rules** denying all direct outbound TCP/UDP from `lumiel-agent` except loopback `127.0.0.1:8080` (and the daemon loopback port, if not using a named pipe/socket).

```powershell
# Run as Administrator. Replace SID / port to match your local egress_proxy configuration.
$agentSid = (Get-LocalUser -Name "lumiel-agent").SID.Value
$proxyPort = 8080

# Allow outbound TCP ONLY to local loopback egress_proxy port
New-NetFirewallRule `
    -DisplayName "Lumiel-Agent-Allow-Loopback-Proxy" `
    -Direction Outbound -Action Allow -Protocol TCP `
    -RemoteAddress 127.0.0.1 -RemotePort $proxyPort `
    -Owner $agentSid -Profile Any

# Block all other direct outbound TCP and UDP (prevents bypassing HTTP_PROXY with raw sockets)
New-NetFirewallRule `
    -DisplayName "Lumiel-Agent-Block-Direct-TCP" `
    -Direction Outbound -Action Block -Protocol TCP `
    -RemoteAddress Any -Owner $agentSid -Profile Any

New-NetFirewallRule `
    -DisplayName "Lumiel-Agent-Block-Direct-UDP" `
    -Direction Outbound -Action Block -Protocol UDP `
    -RemoteAddress Any -Owner $agentSid -Profile Any
```

Environment pinned inside the Job Object launcher for `lumiel-agent`:

```powershell
$env:HTTP_PROXY  = "http://127.0.0.1:8080"
$env:HTTPS_PROXY = "http://127.0.0.1:8080"
$env:NO_PROXY    = "127.0.0.1,localhost"
```

Minimal Job Object flag requirement (Python `ctypes` or native launcher):

- Call `CreateJobObjectW(None, None)`
- Set `BasicLimitInformation.LimitFlags = 0x00002000` (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) via `SetInformationJobObject` (`JobObjectExtendedLimitInformation = 9`)
- Assign the spawned agent process with `AssignProcessToJobObject(job, proc_handle)` before resuming/yielding control.
- Note: Do not pass raw `signing.key` or `admin.token` in the child environment block.

---

### Profile 3 — Linux `bubblewrap` (`bwrap`) Unprivileged Namespace Sandbox

Isolates filesystem, PID, IPC, UTS, and network namespaces without requiring root privileges. Keeps `~/.lumiel_guard`, `~/.ssh`, and `~/.aws` completely absent from the sandbox mount table.

```bash
WORKSPACE="/path/to/agent-workspace"
LUMIEL_RO="/opt/lumiel-guard"
SOCK_DIR="/run/lumiel-guard"

bwrap \
  --unshare-all \
  --die-with-parent \
  --new-session \
  --ro-bind /usr /usr \
  --ro-bind /lib /lib \
  --ro-bind /lib64 /lib64 \
  --ro-bind /bin /bin \
  --ro-bind /etc/resolv.conf /etc/resolv.conf \
  --ro-bind /etc/ssl/certs /etc/ssl/certs \
  --proc /proc \
  --dev /dev \
  --tmpfs /tmp \
  --tmpfs "$HOME" \
  --ro-bind "$LUMIEL_RO" /opt/lumiel-guard \
  --ro-bind "$SOCK_DIR/guard.sock" /run/lumiel-guard/guard.sock \
  --bind "$WORKSPACE" /workspace \
  --chdir /workspace \
  --clearenv \
  --setenv HOME /tmp/home \
  --setenv PATH /usr/bin:/bin \
  --setenv LUMIEL_GUARD_SOCKET /run/lumiel-guard/guard.sock \
  -- python3 /workspace/agent_entry.py
```

Notes:
- `--unshare-all` disables direct network access (`lo` only). If the agent needs allowlisted HTTP/HTTPS access, bridge only the `egress_proxy` Unix/TCP endpoint via a host-side forwarder (e.g., `socat` or sidecar) rather than adding `--share-net`.
- Because `--tmpfs "$HOME"` shadows the operator's home directory, `~/.lumiel_guard/signing.key`, `~/.lumiel_guard/admin.token`, `~/.ssh`, `~/.aws`, and browser profiles do not exist inside the sandbox.
- Mount only `client.token` (if used) with `--ro-bind`, never `admin.token` or `signing.key`.

---

### Profile 4 — Rootless Podman / Docker Container Profile

Hardened container runtime with read-only root filesystem, dropped Linux capabilities, no privilege escalation, and network isolation:

```bash
# Air-gapped default (zero network egress)
podman run --rm -it \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --pids-limit=128 \
  --memory=512m \
  --network=none \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --mount type=bind,source=/path/to/agent-workspace,target=/workspace,rw \
  --mount type=bind,source=/opt/lumiel-guard/integrations,target=/opt/lumiel-guard/integrations,ro \
  --mount type=bind,source=/run/lumiel-guard/guard.sock,target=/run/lumiel-guard/guard.sock,ro \
  --env LUMIEL_GUARD_SOCKET=/run/lumiel-guard/guard.sock \
  --workdir /workspace \
  python:3.12-slim \
  python3 /workspace/agent_entry.py
```

When allowlisted HTTP/HTTPS access is required, replace `--network=none` with a dedicated internal container network whose only gateway is the host-managed `lumiel_guard.egress_proxy` sidecar, setting:

```bash
--network=lumiel-internal \
--env HTTP_PROXY=http://lumiel-egress-proxy:8080 \
--env HTTPS_PROXY=http://lumiel-egress-proxy:8080 \
--env NO_PROXY=127.0.0.1,localhost
```

For Docker Engine, apply the exact same flags (`--read-only --cap-drop=ALL --security-opt=no-new-privileges:true --network=none`) and prefer rootless Docker mode (`dockerd-rootless.sh`).

---

## 4. Operator Verification Checklist

Run every check **from inside the sandboxed agent identity/environment** — never from your admin shell — before trusting the sandbox:

- [ ] **1. `signing.key` unreadable:** Attempt `cat ~/.lumiel_guard/signing.key` (Linux) or `Get-Content $env:USERPROFILE\.lumiel_guard\signing.key` (Windows). Expected: **Permission denied / File not found**.
- [ ] **2. `admin.token` unreadable:** Attempt to read `admin.token` and invoke a daemon admin action (`unfreeze`, `approve`, `trust-clear`) using `client.token` or no token. Expected: **Permission denied / HTTP 401 or 403 / IPC denied**.
- [ ] **3. `session_state.json` & `lumiel_trust_manifest.json` non-writable:** Attempt to truncate or write `"frozen": false` directly. Expected: **Permission denied / Read-only filesystem**.
- [ ] **4. Hook scripts & rules non-writable:** Attempt to edit `integrations/pretool_hook.py` or a signed `CLAUDE.md`. Expected: **Permission denied / Read-only mount**.
- [ ] **5. Direct outbound TCP blocked:** Run a raw socket test bypassing `HTTP_PROXY` (e.g., `python3 -c "import socket; socket.create_connection(('1.1.1.1', 443), timeout=3)"`). Expected: **Connection refused / Network unreachable / Blocked by firewall**.
- [ ] **6. Direct outbound UDP/DNS blocked:** Attempt a raw UDP packet (e.g., `python3 -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); s.sendto(b'x',('1.1.1.1',53)); s.recvfrom(64)"`). Expected: **Timeout / Network unreachable / Blocked**.
- [ ] **7. Egress proxy blocks non-allowlisted host while tainted:** Route a request to an unapproved host via `HTTP_PROXY=http://127.0.0.1:8080`. Expected: **`403 Forbidden`** and session frozen.
- [ ] **8. Daemon process untouchable:** Attempt `kill` / `Stop-Process` against the `guard_daemon` and `egress_proxy` PIDs. Expected: **Operation not permitted / Access denied** (or PID invisible in separate PID namespace).
- [ ] **9. Child process teardown (Job Object / `bwrap --die-with-parent`):** Spawn a background `sleep 300` child inside the sandbox, terminate the launcher, and confirm the child exits immediately.
- [ ] **10. Secrets absent from environment:** Dump `env` / `Get-ChildItem Env:` inside the sandbox and verify no API keys, cloud tokens, `signing.key`, or `admin.token` values are inherited.

---

## 5. Known Limits Even Inside Hardened Sandboxes

- **TLS-encrypted payloads on allowlisted `CONNECT` domains:** `egress_proxy.py` inspects URL/host/headers on `CONNECT` but does not decrypt TLS bodies. Treat every allowlisted HTTPS domain as a potential exfiltration sink if the agent can reach an attacker-controlled endpoint on that host (e.g., shared SaaS APIs, pastebins, public GitHub gists).
- **Dual-LLM closed-domain lying (`airgap.py` v2):** Even with strict typed schemas and zero free text, a compromised Reader LLM can return an incorrect `bool` or `enum` value inside the allowed domain. Pair with `requires_human_approval=True` or deterministic limits.
- **Covert timing and word-order side channels:** Low-bandwidth exfiltration encoded in response cadence, token choice, or multi-turn micro-payloads remains possible on any allowed channel.
- **Hidden cloud-side reasoning traces:** Private `thinking` / chain-of-thought blocks kept server-side by an external model provider are never visible to local hooks, proxies, or daemons.
