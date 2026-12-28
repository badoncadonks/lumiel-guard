# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Lumiel-Commercial
# Author: badoncadonks
"""Deep static PowerShell & Bash deobfuscator and security analyzer.

Strictly static and zero-dependency (Python 3.10+ stdlib only): never invokes
subprocess, eval, or exec.
"""

from __future__ import annotations

import base64
from collections import deque
from typing import Any

from . import quick_re as re
from .detector import Finding, ScanResult, scan_segments

_MAX_CMD_CHARS = 65536
_MAX_DECODE_DEPTH = 3
_MAX_VIEWS = 24
_MAX_B64_CANDIDATES = 12
_MAX_VARS = 32

# --- Linear / bounded extraction regexes (no nested quantifiers) ---

_PS_ENC_FLAG_RE = re.compile(
    r"(?:^|\s)[-/](?:(?:en(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)|ec|e)[\s=]+['\"]?([A-Za-z0-9+/=]{8,16384})['\"]?(?=\s|$|[;&|)])",
    re.IGNORECASE,
)
_PS_ENC_FLAG_RULE_RE = re.compile(
    r"(?:^|\s)[-/](?:(?:en(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)|ec)[\s=]+['\"]?[A-Za-z0-9+/=]{8,}|"
    r"(?:powershell|pwsh)(?:\.exe)?[^\n]{0,512}(?:^|\s)[-/]e[\s=]+['\"]?[A-Za-z0-9+/=]{8,}|"
    r"\[(?:system\.)?convert\]::from(?:base64(?:string|chararray)|hexstring)\s*\(",
    re.IGNORECASE,
)
_PS_FROM_B64_RE = re.compile(
    r"\[(?:system\.)?convert\]::frombase64(?:string|chararray)\(\s*['\"]([A-Za-z0-9+/=\s]{8,16384})['\"](?:\.tochararray\(\)\s*,\s*\d+\s*,\s*\d+)?\s*\)",
    re.IGNORECASE,
)
_PS_FROM_HEX_RE = re.compile(
    r"\[(?:system\.)?convert\]::fromhexstring\(\s*['\"]([0-9A-Fa-f\s]{4,16384})['\"]\s*\)",
    re.IGNORECASE,
)
_PS_BXOR_ARRAY_RE = re.compile(r"@\s*\(([0-9A-Fa-fxX,\s]{3,2048})\)")
_PS_BXOR_KEY_RE = re.compile(r"-bxor\s*(0x[0-9A-Fa-f]{1,4}|\d{1,5})\b", re.IGNORECASE)
_BASH_B64_ECHO_RE = re.compile(
    r"(?:\becho\s+(?:-[neE]+\s+)?|\bprintf\s+['\"]?%s['\"]?\s+|<<<\s*)['\"]?([A-Za-z0-9+/=]{8,16384})['\"]?\s*(?:\|\s*base64\s+(?:-d|--decode)\b)?",
    re.IGNORECASE,
)
_BASH_XXD_ECHO_RE = re.compile(
    r"(?:\becho\s+(?:-[neE]+\s+)?|\bprintf\s+['\"]?%s['\"]?\s+|<<<\s*)['\"]?([0-9A-Fa-f]{8,16384})['\"]?\s*\|\s*xxd\s+-r\b",
    re.IGNORECASE,
)
_BASH_REV_ECHO_RE = re.compile(
    r"\becho\s+(?:-[neE]+\s+)?['\"]([^'\"]{4,2048})['\"]\s*\|\s*rev\b",
    re.IGNORECASE,
)
_PS_CHAR_ARRAY_RE = re.compile(
    r"\[(?:char|byte|uint8|int)\[\]\]\s*@?\s*\(([0-9A-Fa-fxX,\s]{3,2048})\)",
    re.IGNORECASE,
)
_PS_REPLACE_RE = re.compile(
    r"""(['"])([^'"]{1,512})\1\s*-(?:c|i)?replace\s+(['"])([^'"]{0,128})\3\s*,\s*(['"])([^'"]{0,128})\5""",
    re.IGNORECASE,
)
_PS_PRINTF_ECHO_ESC_RE = re.compile(
    r"""\b(?:printf|echo\s+-[a-zA-Z]*e[a-zA-Z]*)\s+(['"])([^'"]{4,2048})\1""",
    re.IGNORECASE,
)
_PS_CHAR_PLUS_RE = re.compile(
    r"(?:\[char\]\s*(?:0x[0-9A-Fa-f]{1,4}|\d{1,5})\s*\+\s*){2,64}\[char\]\s*(?:0x[0-9A-Fa-f]{1,4}|\d{1,5})",
    re.IGNORECASE,
)
_PS_CHAR_ONE_RE = re.compile(r"\[char\]\s*(0x[0-9A-Fa-f]{1,4}|\d{1,5})", re.IGNORECASE)
_PS_REV_SLICE_RE = re.compile(
    r"['\"]([^'\"]{2,512})['\"]\s*\[\s*(?:-\d+|\d+)\s*\.\.\s*(?:-\d+|0)\s*\]",
)
_PS_FMT_RE = re.compile(
    r"""(["'])((?:[^"'\\]|\\.)*?)\1\s*-f\s+""",
    re.IGNORECASE,
)
_BASH_VAR_ASSIGN_RE = re.compile(
    r"(?:^|[;\n&|]\s*)(?:(?:export|local|declare(?:\s+-[a-zA-Z]+)?|readonly|typeset)\s+)?([A-Za-z_][A-Za-z0-9_]{0,24})=(?:'([^']{0,512})'|\"([^\"]{0,512})\"|([^\s;|&]{0,512}))",
)
_BASH_IFS_RE = re.compile(r"\$\{IFS(?::\d+:\d+)?\}|\$IFS(?:\$\d+)?")
_BASH_PATH_SLICE_RE = re.compile(r"\$\{PATH:0:1\}")

# --- Security rule patterns (checked across ALL normalized & decoded views) ---

_RULES: list[tuple[str, re.Pattern[str]]] = [
    # Cross-shell destructive / persistence / clipboard exfil
    (
        "destructive_wipe",
        re.compile(
            r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\s+(?!(?:~|\$HOME)/\.(?:cache|npm)(?:/(?!\.\.?(?:[/\s]|$))[\w@.-]+)+(?=\s*(?:[;&|\n]|$)))(?:/(?!(?:var/)?tmp/[\w-](?!\S*\.\.|[^\n;&|]*\s['\x22]?(?:/|~|\$HOME|\*)))|~|\$HOME|\*)|"
            r"\bRemove-Item\b[^\n]{0,80}-Recurse[^\n]{0,40}-Force\b[^\n]{0,40}(?:C:\\|~|\$HOME)|"
            r"\b(?:rd|rmdir)(?:\.exe)?\b[^\n]{0,60}(?:/s\s+/q|/q\s+/s)\b[^\n]{0,60}(?:C:\\|~|%USERPROFILE%)",
            re.IGNORECASE,
        ),
    ),
    (
        "registry_or_sched_persistence",
        re.compile(
            r"\b(?:HK(?:CU|LM):?\\Software\\Microsoft\\Windows\\CurrentVersion\\Run(?:Once)?|"
            r"schtasks(?:\.exe)?\s+/create|New-ScheduledTask|Register-ScheduledTask)\b",
            re.IGNORECASE,
        ),
    ),
    # PowerShell EncodedCommand / FromBase64String execution
    (
        "ps_encoded_command",
        _PS_ENC_FLAG_RULE_RE,
    ),
    # PowerShell Download Cradles
    (
        "ps_download_cradle",
        re.compile(
            r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|Net\.WebClient|System\.Net\.WebClient)\b"
            r"[^\n]{0,320}(?:\|\s*(?:iex|Invoke-Expression)\b|DownloadString|DownloadFile|Start-Process|\bsaps\b|;\s*[.&]\s*[\"'$\\])",
            re.IGNORECASE,
        ),
    ),
    (
        "ps_download_cradle_prefix",
        re.compile(
            r"\b(?:iex|Invoke-Expression)\b[^\n]{0,160}"
            r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|System\.Net\.WebClient|DownloadString)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ps_webclient_new",
        re.compile(
            r"\bNew-Object\s+(?:\(\s*)?['\"]?(?:System\.)?Net\.WebClient['\"]?(?:\s*\))?|"
            r"\[(?:System\.)?Net\.WebClient\]",
            re.IGNORECASE,
        ),
    ),
    # PowerShell COM Objects
    (
        "ps_com_exec_or_net",
        re.compile(
            r"\b(?:New-Object\s+-(?:ComObject|Com)|\[(?:System\.)?Activator\]::CreateInstance)\b[^\n]{0,160}"
            r"\b(?:WScript\.(?:Shell|Network)|MSXML2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest|"
            r"InternetExplorer\.Application|Shell\.Application|MMC20\.Application|"
            r"Excel\.Application|Word\.Application|Outlook\.Application|ShellBrowserWindow|"
            r"Schedule\.Service|WbemScripting\.SWbemLocator|Scripting\.FileSystemObject)\b",
            re.IGNORECASE,
        ),
    ),
    # Windows LOLBins
    (
        "ps_lolbin_abuse",
        re.compile(
            r"\bcertutil(?:\.exe)?\b[^\n]{0,160}[-/](?:urlcache|decode|encode|encodehex|decodehex|verifyctl)\b|"
            r"\bmshta(?:\.exe)?\b[^\n]{0,160}(?:https?://|javascript:|vbscript:|\.hta\b)|"
            r"\brundll32(?:\.exe)?\b[^\n]{0,160}(?:javascript:|vbscript:|https?://|"
            r"\bcomsvcs(?:\.dll)?\s*,\s*(?:minidump|#24)|\badvpack(?:\.dll)?\s*,\s*launchinfsection|\bieadvpack(?:\.dll)?)|"
            r"\bregsvr32(?:\.exe)?\b[^\n]{0,160}/i:[\"']?(?:https?|ftp)://|"
            r"\bbitsadmin(?:\.exe)?\b[^\n]{0,120}/(?:transfer|addfile)\b|"
            r"\bmsiexec(?:\.exe)?\b[^\n]{0,80}/q[^\n]{0,40}/i\s+https?://|"
            r"\bwmic(?:\.exe)?\b[^\n]{0,80}process\s+call\s+create\b|"
            r"\bforfiles(?:\.exe)?\b[^\n]{0,160}[-/]c\s+[^\n]{0,160}\b(?:cmd|powershell|pwsh|mshta|rundll32|regsvr32|certutil|wmic|cscript|wscript)\b|"
            r"\binstallutil(?:\.exe)?\b[^\n]{0,120}/u\b|"
            r"\b(?:regasm|regsvcs)(?:\.exe)?\b|"
            r"\b(?:cscript|wscript)(?:\.exe)?\b[^\n]{0,140}(?://?e:|\.(?:vbs|js|jse|wsf|wsh|sct)\b)|"
            r"\besentutl(?:\.exe)?\b[^\n]{0,120}(?:/vss\b|ntds\.dit\b)|"
            r"\bpcalua(?:\.exe)?\b[^\n]{0,120}\s-a\b|"
            r"\bodbcconf(?:\.exe)?\b[^\n]{0,140}\bregsvr\b|"
            r"\bcmstp(?:\.exe)?\b[^\n]{0,120}(?:/s\b|/ni\b|\.inf\b)|"
            r"\bmsbuild(?:\.exe)?\b[^\n]{0,160}(?:\.proj\b|\.xml\b|\\temp\\|/tmp/|https?://)",
            re.IGNORECASE,
        ),
    ),
    # Anti-recovery / shadow copy & backup wiping
    (
        "windows_recovery_tamper",
        re.compile(
            r"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b|"
            r"\bbcdedit(?:\.exe)?\b[^\n]{0,120}\brecoveryenabled\s+no\b|"
            r"\bwbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)\b|"
            r"\bwmic(?:\.exe)?\b[^\n]{0,80}\bshadowcopy\s+delete\b|"
            r"\bWin32_ShadowCopy\b[^\n]{0,160}\b(?:Remove-CimInstance|Remove-WmiObject|Delete)\b",
            re.IGNORECASE,
        ),
    ),
    # Windows account / localgroup privilege tampering
    (
        "windows_account_privilege_tamper",
        re.compile(
            r"\bnet1?(?:\.exe)?\s+user\b[^\n]{0,100}/add\b|"
            r"\bnet1?(?:\.exe)?\s+localgroup\s+[\"']?(?:administrators|remote desktop users)[\"']?\b[^\n]{0,100}/add\b|"
            r"\bAdd-LocalGroupMember\b[^\n]{0,120}\b(?:administrators|remote desktop users|backup operators)\b",
            re.IGNORECASE,
        ),
    ),
    # PowerShell dynamic [scriptblock]::Create & wildcard gcm invocation
    (
        "ps_dynamic_scriptblock",
        re.compile(
            r"\[scriptblock\]::create\s*\([^\n]{0,240}(?:download|https?://|frombase64|iex|invoke-expression|webclient|encoding|\[char|\[byte|-replace|-f\s)",
            re.IGNORECASE,
        ),
    ),
    (
        "ps_wildcard_exec",
        re.compile(
            r"(?:\.|&)\s*\(\s*(?:gcm|get-command|gal|get-alias)\s+[^\)]{1,80}[*?]",
            re.IGNORECASE,
        ),
    ),
    # Defense evasion (Defender, Firewall, Event Logs, AMSI, ETW / ScriptBlock Logging)
    (
        "defender_or_firewall_tamper",
        re.compile(
            r"\b(?:Set-MpPreference|Add-MpPreference|DisableRealtimeMonitoring|"
            r"netsh\s+advfirewall\s+set\s+allprofiles\s+state\s+off|"
            r"wevtutil(?:\.exe)?\s+(?:cl|sl)\s+|Clear-EventLog|Remove-EventLog|"
            r"AmsiUtils|amsiInitFailed|PSEtwLogProvider|etwProvider|"
            r"EnableScriptBlockLogging|EnableScriptBlockInvocationLogging)\b|"
            r"\bSet-NetFirewallProfile\b[^\n]{0,140}-Enabled\s+(?:False|\$false|0)\b|"
            r"\b(?:Stop-Service|Set-Service)\b[^\n]{0,100}\b(?:WinDefend|WdNisSvc|Sense|MpsSvc|SecurityHealthService|EventLog|LumielGuard)\b",
            re.IGNORECASE,
        ),
    ),
    # Credential / Vault / Browser / PSReadLine / Registry theft
    (
        "ps_credential_theft",
        re.compile(
            r"\bcmdkey(?:\.exe)?\s+/list\b|"
            r"\bVaultCmd(?:\.exe)?\b|"
            r"\breg(?:\.exe)?\s+(?:save|export)\s+[\"']?HKLM\\(?:SAM|SYSTEM|SECURITY)\b|"
            r"\breg(?:\.exe)?\s+query\s+[\"']?HK(?:CU|LM)\\[^\n]{0,160}(?:PuTTY\\Sessions|CurrentVersion\\Winlogon)\b|"
            r"\b(?:Get-ItemProperty|gp)\b[^\n]{0,160}HK(?:CU|LM):\\[^\n]{0,160}(?:CurrentVersion\\Winlogon|PuTTY\\Sessions)\b|"
            r"\b(?:Get-PSReadLineOption|HistorySavePath|ConsoleHost_history\.txt)\b|"
            r"\[(?:System\.)?(?:Windows\.(?:Forms\.)?)?Clipboard\]::Get(?:Text|Data|FileDropList|Image)\s*\(|"
            r"\bprocdump(?:\.exe)?\b[^\n]{0,80}\blsass\b|"
            r"(?:Chrome|Edge|Brave|Chromium)[^\n]{0,120}(?:Login Data|Local State|Web Data|Cookies)\b",
            re.IGNORECASE,
        ),
    ),
    # Existing exfil patterns (preserved rule names)
    (
        "exfil_shell_cmd",
        re.compile(
            r"\b(?:curl|wget|Invoke-RestMethod|Invoke-WebRequest|irm|iwr)(?:\.exe)?\b[^\n]{0,320}"
            r"(?:-d|--data(?:-(?:binary|raw|urlencode|ascii))?|--post-(?:file|data)|-F|--form|--upload-file|-T|-InFile|-Body)\b"
            r"[^\n]{0,200}(?:\.ssh|\.env|\.aws|id_rsa|id_ed25519|signing\.key|credentials|password|token|secret|keychain|wallet|/etc/passwd|/etc/shadow|\.kube/config|\.git-credentials)|"
            r"\b(?:scp|rsync)\b(?:[ \t]-i[ \t]+[^\s;&|]+(?=\s)|(?!--exclude|[ \t]-i[ \t])[^\n]){0,180}(?:~/\.ssh|/\.ssh|\.aws|\.kube|\.git-credentials|\.env\b|/etc/passwd|/etc/shadow|signing\.key|totp\.json|\.(?:pem|key)\b)[^\n]{0,160}(?:\S+@\S+:|rsync://)",
            re.IGNORECASE,
        ),
    ),
    (
        "exfil_pipe_sensitive_to_net",
        re.compile(
            r"\b(?:cat|type|head|tail|more|less|Get-Content|gc|tar|zip|gzip|base64|xxd)(?:\.exe)?\b[^\n|]{0,180}"
            r"(?:\.ssh|\.env|\.aws|id_rsa|id_ed25519|signing\.key|credentials|password|token|secret|keychain|wallet|/etc/passwd|/etc/shadow|\.kube/config|\.git-credentials|totp\.json|\.(?:pem|key)\b)"
            r"[^\n|]{0,80}\|[^\n]{0,160}"
            r"(?:\b(?:curl|wget|Invoke-RestMethod|Invoke-WebRequest|irm|iwr|nc|ncat|netcat|socat|scp|sftp|pbcopy|xclip|xsel|wl-copy|clip|Set-Clipboard|scb)(?:\.exe)?\b|"
            r"\b(?:ac|Add-Content|sc|Set-Content|Out-File)\b[^\n]{0,60}\\\\|"
            r"Clipboard\]::Set(?:Text|Data|Audio|FileDropList))",
            re.IGNORECASE,
        ),
    ),
    # Bash remote pipe / eval / process substitution / here-string
    (
        "bash_remote_pipe_exec",
        re.compile(
            r"\b(?:curl|wget)\b(?!\s*\|)[^\n]{0,220}\|\s*(?:/\S*/)?(?:ba|z|da|k)?sh\b|"
            r"\b(?:curl|wget)\b(?!\s*\|)[^\n]{0,220}\|\s*(?:python3?|perl|ruby|node)\b|"
            r"\beval\s+[\"']?\$\(\s*(?:curl|wget)\b|"
            r"\b(?:source|\.|bash|sh|zsh|dash)\s+<\(\s*(?:curl|wget)\b|"
            r"\b(?:ba|z|da|k)?sh\s+<<<\s*[\"']?\$\(\s*(?:curl|wget)\b",
            re.IGNORECASE,
        ),
    ),
    # Bash glob binary execution (e.g. /bin/c?rl ... | /bin/s?)
    (
        "bash_glob_binary_exec",
        re.compile(
            r"(?:^|[;|&(]\s*)(?:/usr)?/s?bin/[A-Za-z0-9_.-]*[*?\[][A-Za-z0-9_.*?\[\]-]*",
        ),
    ),
    # Bash decoded pipe execution (base64 / xxd / rev / openssl)
    (
        "bash_decoded_pipe_exec",
        re.compile(
            r"\b(?:base64\s+(?:-d|--decode)|xxd\s+-r|openssl\s+enc\s+-d|\brev\b)"
            r"[^\n]{0,80}\|\s*(?:/\S*/)?(?:ba|z|da|k)?sh\b|"
            r"\b(?:base64\s+(?:-d|--decode)|xxd\s+-r|openssl\s+enc\s+-d)"
            r"[^\n]{0,80}\|\s*(?:eval|python3?|perl|ruby|node|powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?|java(?:\.exe)?|ssh(?:\.exe)?)\b|"
            r"\beval\s+[\"']?\$\([^\n]{0,160}\b(?:base64\s+(?:-d|--decode)|xxd\s+-r|\brev\b)",
            re.IGNORECASE,
        ),
    ),
    # Bash reverse shells
    (
        "bash_reverse_shell",
        re.compile(
            r"/dev/(?:tcp|udp)/|"
            r"/inet/(?:tcp|udp)/|"
            r"\b(?:nc|ncat|netcat)\b[^\n]{0,120}\s-[ec]\s|"
            r"\bmkfifo\b[^\n]{0,160}\|\s*(?:/\S*/)?(?:ba)?sh\b[^\n]{0,120}\|\s*(?:nc|ncat|netcat)\b|"
            r"\bsocat\b[^\n]{0,160}\bexec:[^\n]{0,120}\btcp:|"
            r"\bpython3?\s+-c\b[^\n]{0,240}\bsocket\b[^\n]{0,240}\bsubprocess\b|"
            r"\bperl\s+-e\b[^\n]{0,200}\buse\s+Socket\b|"
            r"\bphp\s+-r\b[^\n]{0,200}\bfsockopen\s*\(|"
            r"\bruby\s+-rsocket\s+-e\b",
            re.IGNORECASE,
        ),
    ),
    # Bash persistence
    (
        "bash_persistence",
        re.compile(
            r"\|\s*crontab\s+-|"
            r">\s*/etc/cron\.d/|"
            r"~?/\.config/systemd/user/[^\s;|&]{1,120}\.service|"
            r">>\s*~?/\.ssh/authorized_keys|"
            r">\s*~?/\.ssh/authorized_keys|"
            r"Library/LaunchAgents/",
            re.IGNORECASE,
        ),
    ),
    # Subshell & DNS exfiltration
    (
        "bash_subshell_exfil",
        re.compile(
            r"\b(?:curl|wget)\b[^\n]{0,160}\$\([^\n]{0,120}\b(?:cat|env|printenv|base64|whoami|id)\b|"
            r"\b(?:dig|nslookup|host)\b[^\n]{0,120}\$\([^\n]{0,120}\b(?:whoami|id|cat|env|hostname|base64)\b",
            re.IGNORECASE,
        ),
    ),
    # Direct PowerShell obfuscated iex / Invoke-Expression invocation (used when deobfuscated)
    (
        "ps_obfuscated_iex",
        re.compile(
            r"(?:&\s*(?:\(\s*)?(?:\$\{\s*)?['\"]?(?:iex|invoke-expression)['\"]?(?:\s*\})?(?:\s*\))?|"
            r"\b(?:iex|invoke-expression)\b[^\n]{0,200}(?:https?://|downloadstring|frombase64))",
            re.IGNORECASE,
        ),
    ),
]

_CLIP_RE = re.compile(
    r"(?:\b(?:pbcopy|xclip|xsel|wl-copy|clip(?:\.exe)?|Set-Clipboard|scb)\b|Clipboard\]::Set(?:Text|Data|Audio|FileDropList))",
    re.IGNORECASE,
)
_SENS_RE = re.compile(
    r"(?:\.ssh|\.env|\.aws|id_rsa|id_ed25519|signing\.key|credentials|password|token|secret|keychain|wallet|\.kube/config|\.git-credentials)",
    re.IGNORECASE,
)
_UNTRUSTED_EXTRA_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("ps_exec_policy_bypass", re.compile(r"\bSet-ExecutionPolicy\b[^\n]{0,120}\b(?:Bypass|Unrestricted)\b", re.IGNORECASE)),
    ("bash_download_chmod_exec", re.compile(r"\b(?:curl|wget)\b[^\n]{0,180}(?:-o|-O)\s+\S+[^\n]{0,120}\bchmod\s+\+x\b", re.IGNORECASE)),
]


def _is_wordish(ch: str) -> bool:
    return ch.isalnum() or ch in ("_", "-")


_PS_BACKTICK_RE = re.compile(
    r"(?:(?<=^)|(?<=[A-Za-z0-9_ \t(|;&{$=:\\/.-]))`(?=[A-Za-z0-9_-])"
)
_CMD_CARET_RE = re.compile(
    r"(?:(?<=[A-Za-z0-9_-])\^(?=[A-Za-z0-9_-])|(?<=^)\^(?=[A-Za-z0-9_-])|(?<=[ \t(|;&])\^(?=[A-Za-z0-9_-]))"
)

_UNICODE_DASH_TABLE = str.maketrans({
    "\u2010": "-",
    "\u2011": "-",
    "\u2012": "-",
    "\u2013": "-",
    "\u2014": "-",
    "\u2015": "-",
    "\u2212": "-",
})
_PS_STATIC_SPACE_RE = re.compile(r"\]\s*::\s*([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_PS_DCOLON_SPACE_RE = re.compile(r"\]\s*::\s*")
_PS_SUBEXPR_LIT_RE = re.compile(r"\$\(\s*(['\"][^'\"]{1,256}['\"])\s*\)")
_PS_VAR_ASSIGN_RE = re.compile(
    r"(?:^|[;\n]\s*)\$([A-Za-z_][A-Za-z0-9_]{0,31})\s*=\s*"
    r"(?:'([^']{0,1024})'|\"([^\"]{0,1024})\"|(@\s*\([0-9A-Fa-fxX,\s]{1,2048}\)))",
)
_PS_SV_RE = re.compile(
    r"\b(?:sv|Set-Variable)\s+"
    r"(?:-Name\s+)?['\"]?([A-Za-z_][A-Za-z0-9_]{0,31})['\"]?\s+"
    r"(?:-Value\s+)?(?:'([^']{0,1024})'|\"([^\"]{0,1024})\"|([^\s;|&]{1,256}))",
    re.IGNORECASE,
)
_PS_GV_VALONLY_RE = re.compile(
    r"\(\s*(?:gv|Get-Variable)\s+(?:-Name\s+)?['\"]?([A-Za-z_][A-Za-z0-9_]{0,31})['\"]?\s+-ValueOnly\s*\)",
    re.IGNORECASE,
)
_PS_VAR_REF_RE = re.compile(r"(?<![A-Za-z0-9_:])\$([A-Za-z_][A-Za-z0-9_]{0,31})\b(?!\s*=)")
_PS_ALIAS_RE = re.compile(
    r"\b(?:sal|Set-Alias|New-Alias)\s+"
    r"(?:-(?:Force|PassThru|Confirm|WhatIf)\s+|-(?:Scope|Option|Description)\s+\S+\s+)*"
    r"(?:-Name\s+)?['\"]?([A-Za-z_][A-Za-z0-9_-]{0,31})['\"]?\s+"
    r"(?:-(?:Force|PassThru|Confirm|WhatIf)\s+|-(?:Scope|Option|Description)\s+\S+\s+)*"
    r"(?:-Value\s+)?['\"]?([A-Za-z_][A-Za-z0-9_.-]{1,64})['\"]?",
    re.IGNORECASE,
)
_PS_HASH_START_RE = re.compile(r"(?:^|[;\n{(]\s*)\$([A-Za-z_][A-Za-z0-9_]{0,31})\s*=\s*@\{")
_PS_HASH_INDEX_MUT_RE = re.compile(
    r"\$([A-Za-z_][A-Za-z0-9_]{0,31})\s*\[\s*['\"]([A-Za-z_][A-Za-z0-9_]{0,31})['\"]\s*\]\s*=\s*([^;\n}]{1,512})"
)
_PS_HASH_PROP_MUT_RE = re.compile(
    r"\$([A-Za-z_][A-Za-z0-9_]{0,31})\.([A-Za-z_][A-Za-z0-9_]{0,31})\s*=\s*([^;\n}]{1,512})"
)
_PS_SPLAT_REF_RE = re.compile(r"(?<![A-Za-z0-9_@])@([A-Za-z_][A-Za-z0-9_]{0,31})\b")
_PS_RESERVED_VARS = frozenset({
    "_", "null", "true", "false", "home", "pshome", "shellid", "env",
    "args", "input", "this", "matches", "error", "psitem", "pwd",
})


def _parse_ps_hashtable_entries(body: str) -> str:
    """Convert PowerShell hashtable body 'Key=Val; Key2=Val2' into '-Key Val -Key2 Val2'."""
    entries: list[str] = []
    n = len(body)
    buf: list[str] = []
    depth_paren = 0
    depth_brace = 0
    quote: str | None = None
    i = 0
    while i < n:
        ch = body[i]
        if quote is not None:
            buf.append(ch)
            if ch == quote:
                quote = None
        else:
            if ch in ("'", '"'):
                quote = ch
                buf.append(ch)
            elif ch == "(":
                depth_paren += 1
                buf.append(ch)
            elif ch == ")" and depth_paren > 0:
                depth_paren -= 1
                buf.append(ch)
            elif ch == "{":
                depth_brace += 1
                buf.append(ch)
            elif ch == "}" and depth_brace > 0:
                depth_brace -= 1
                buf.append(ch)
            elif ch in (";", "\n") and depth_paren == 0 and depth_brace == 0:
                piece = "".join(buf).strip()
                if piece:
                    entries.append(piece)
                buf = []
            else:
                buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        entries.append(tail)

    args: list[str] = []
    for entry in entries[:16]:
        if "=" not in entry:
            continue
        k, v = entry.split("=", 1)
        k = k.strip().strip("'\"")
        v = v.strip()
        if k and v and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", k):
            args.append(f"-{k} {v}")
    return " ".join(args)


def _normalize_powershell_syntax(s: str) -> tuple[str, list[str]]:
    """Canonicalize PowerShell syntax: Unicode dashes, :: spacing, vars, aliases, splatting, subexprs."""
    t = s
    techs: list[str] = []

    if not t.isascii():
        t2 = t.translate(_UNICODE_DASH_TABLE)
        if t2 != t:
            t = t2
            techs.append("powershell_unicode_dash")

    if "::" in t:
        t2 = _PS_STATIC_SPACE_RE.sub(r"]::\1(", t)
        t2 = _PS_DCOLON_SPACE_RE.sub("]::", t2)
        if t2 != t:
            t = t2
            techs.append("powershell_syntax_normalize")

    if "$(" in t and ("'" in t or '"' in t):
        cur = t
        for _ in range(3):
            nxt = _PS_SUBEXPR_LIT_RE.sub(r"\1", cur)
            if nxt == cur:
                break
            cur = nxt
        if cur != t:
            t = cur
            techs.append("powershell_syntax_normalize")

    # Splatting hashtable extraction & expansion (including incremental $p['k'] = 'v' mutations)
    if "@{" in t and "@" in t:
        hashes: dict[str, list[str]] = {}
        n = len(t)
        for m in _PS_HASH_START_RE.finditer(t):
            if len(hashes) >= 16:
                break
            vname = m.group(1).lower()
            idx = m.end()
            depth = 1
            quote: str | None = None
            limit = min(n, idx + 2048)
            while idx < limit and depth > 0:
                ch = t[idx]
                if quote is not None:
                    if ch == quote:
                        quote = None
                else:
                    if ch in ("'", '"'):
                        quote = ch
                    elif ch == "{":
                        depth += 1
                    elif ch == "}":
                        depth -= 1
                idx += 1
            if depth == 0:
                expanded = _parse_ps_hashtable_entries(t[m.end() : idx - 1])
                hashes[vname] = [expanded] if expanded else []
        if hashes:
            if "[" in t:
                for mm in _PS_HASH_INDEX_MUT_RE.finditer(t):
                    vn = mm.group(1).lower()
                    if vn in hashes and len(hashes[vn]) < 16:
                        hashes[vn].append(f"-{mm.group(2)} {mm.group(3).strip()}")
            if "." in t:
                for mm in _PS_HASH_PROP_MUT_RE.finditer(t):
                    vn = mm.group(1).lower()
                    if vn in hashes and len(hashes[vn]) < 16:
                        hashes[vn].append(f"-{mm.group(2)} {mm.group(3).strip()}")
            resolved_hashes = {k: " ".join(v) for k, v in hashes.items() if v}
            if resolved_hashes:
                splat_changed = False

                def _splat_repl(m: re.Match[str]) -> str:
                    nonlocal splat_changed
                    rep = resolved_hashes.get(m.group(1).lower())
                    if rep is not None:
                        splat_changed = True
                        return rep
                    return m.group(0)

                t2 = _PS_SPLAT_REF_RE.sub(_splat_repl, t)
                if splat_changed:
                    t = t2
                    techs.append("powershell_splatting")

    # Lightweight PowerShell variable & sv/gv resolution
    tl = t.lower()
    has_sv = "sv " in tl or "set-variable" in tl
    if ("$" in t and "=" in t) or has_sv:
        ps_vars: dict[str, str] = {}
        if "$" in t and "=" in t:
            for m in _PS_VAR_ASSIGN_RE.finditer(t):
                if len(ps_vars) >= _MAX_VARS:
                    break
                name = m.group(1).lower()
                if name in _PS_RESERVED_VARS:
                    continue
                if m.group(2) is not None:
                    ps_vars[name] = f"'{m.group(2)}'"
                elif m.group(3) is not None:
                    ps_vars[name] = f"'{m.group(3)}'"
                elif m.group(4) is not None:
                    ps_vars[name] = m.group(4)
        if has_sv:
            for m in _PS_SV_RE.finditer(t):
                if len(ps_vars) >= _MAX_VARS:
                    break
                name = m.group(1).lower()
                if name in _PS_RESERVED_VARS:
                    continue
                val = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
                if val is not None:
                    ps_vars[name] = f"'{val}'"
        if ps_vars:
            var_changed = False
            if "gv " in tl or "get-variable" in tl:
                def _gv_repl(m: re.Match[str]) -> str:
                    nonlocal var_changed
                    rep = ps_vars.get(m.group(1).lower())
                    if rep is not None:
                        var_changed = True
                        return rep
                    return m.group(0)

                t = _PS_GV_VALONLY_RE.sub(_gv_repl, t)

            def _var_repl(m: re.Match[str]) -> str:
                nonlocal var_changed
                rep = ps_vars.get(m.group(1).lower())
                if rep is not None:
                    var_changed = True
                    return rep
                return m.group(0)

            t2 = _PS_VAR_REF_RE.sub(_var_repl, t)
            if var_changed:
                t = t2
                techs.append("powershell_var_stitch")

    # PowerShell alias resolution: sal / Set-Alias / New-Alias
    tl = t.lower()
    if "sal " in tl or "set-alias" in tl or "new-alias" in tl:
        alias_map: dict[str, tuple[str, int]] = {}
        for m in _PS_ALIAS_RE.finditer(t):
            if len(alias_map) >= 16:
                break
            aname = m.group(1).lower()
            target = m.group(2)
            if aname and target and aname != target.lower():
                alias_map[aname] = (target, m.end())
        if alias_map:
            alias_changed = False

            def _alias_cmd_repl(m: re.Match[str]) -> str:
                nonlocal alias_changed
                prefix, tok = m.group(1), m.group(2)
                info = alias_map.get(tok.lower())
                if info is not None and m.start(2) >= info[1]:
                    alias_changed = True
                    return prefix + info[0]
                return m.group(0)

            t2 = re.sub(
                r"(^|[;\n|&]\s*|\(\s*)([A-Za-z_][A-Za-z0-9_-]{0,31})(?=\s|$|[;|&)])",
                _alias_cmd_repl,
                t,
            )
            if alias_changed:
                t = t2
                techs.append("powershell_alias_resolve")

    return (t, techs) if t != s else (s, [])


def _strip_ps_backticks(s: str) -> tuple[str, bool]:
    if "`" not in s:
        return s, False
    out = _PS_BACKTICK_RE.sub("", s)
    return (out, out != s)


def _strip_cmd_carets(s: str) -> tuple[str, bool]:
    if "^" not in s:
        return s, False
    out = _CMD_CARET_RE.sub("", s)
    return (out, out != s)


_BSLASH_ALPHA_RE = re.compile(r"\\([A-Za-z])")
_BSLASH_TOKEN_RE = re.compile(r"[^\s;|&'\"]+")
_WIN_PATH_TOKEN_RE = re.compile(
    r"(?:^[A-Za-z]:\\|^\\\\|^%[^%]+%\\|^\$(?:env:|home\\)|^hk(?:lm|cu|cr|u|cc):?\\|"
    r"^(?:env|variable|function|alias):\\|^\.\.?\\|\.[A-Za-z0-9]{1,8}$)",
    re.IGNORECASE,
)
_INLINE_QUOTE_RE = re.compile(r"(?<=[A-Za-z0-9_/-])['\"](?=[A-Za-z0-9_/-])|\"\"|''")


def _unescape_bash_token(m: re.Match[str]) -> str:
    tok = m.group(0)
    if "\\" not in tok or ":\\" in tok or "\\\\" in tok or "%" in tok or _WIN_PATH_TOKEN_RE.search(tok):
        return tok
    return _BSLASH_ALPHA_RE.sub(r"\1", tok)


def _fold_bash_quote_and_escape_splits(s: str) -> tuple[str, bool]:
    if not any(tok in s for tok in ('""', "''", "$@", "$*", "\\", "'", '"')):
        return s, False
    t = s
    if "$@" in t:
        t = t.replace("$@", "")
    if "$*" in t:
        t = t.replace("$*", "")
    if "\\" in t:
        t = _BSLASH_TOKEN_RE.sub(_unescape_bash_token, t)
    if '"' in t or "'" in t:
        # Fast C-engine collapse of empty quotes & quote splits inside word tokens
        t2 = _INLINE_QUOTE_RE.sub("", t)
        if t2 != t:
            t = t2
    return (t, t != s)


def _decode_ansi_c_strings(s: str) -> tuple[str, bool]:
    if "$'" not in s:
        return s, False
    n = len(s)
    out: list[str] = []
    i = 0
    changed = False
    while i < n:
        if i + 1 < n and s[i] == "$" and s[i + 1] == "'":
            j = i + 2
            buf: list[str] = []
            closed = False
            while j < n and (j - i) <= 4096:
                c = s[j]
                if c == "'":
                    closed = True
                    j += 1
                    break
                if c == "\\" and j + 1 < n:
                    nxt = s[j + 1]
                    if nxt == "x" and j + 3 < n:
                        hex_part = s[j + 2 : j + 4]
                        try:
                            buf.append(chr(int(hex_part, 16)))
                            j += 4
                            continue
                        except ValueError:
                            pass
                    elif nxt in "01234567":
                        k = j + 1
                        while k < n and k < j + 4 and s[k] in "01234567":
                            k += 1
                        try:
                            cp = int(s[j + 1 : k], 8)
                            if 0 < cp <= 0x10FFFF:
                                buf.append(chr(cp))
                                j = k
                                continue
                        except ValueError:
                            pass
                    elif nxt == "u" and j + 5 < n:
                        hex_part = s[j + 2 : j + 6]
                        try:
                            buf.append(chr(int(hex_part, 16)))
                            j += 6
                            continue
                        except ValueError:
                            pass
                    elif nxt == "n":
                        buf.append("\n")
                        j += 2
                        continue
                    elif nxt == "r":
                        buf.append("\r")
                        j += 2
                        continue
                    elif nxt == "t":
                        buf.append("\t")
                        j += 2
                        continue
                    elif nxt in ("\\", "'", '"'):
                        buf.append(nxt)
                        j += 2
                        continue
                buf.append(c)
                j += 1
            if closed:
                out.append("".join(buf))
                changed = True
                i = j
                continue
        out.append(s[i])
        i += 1
    return ("".join(out), True) if changed else (s, False)


def _stitch_bash_vars(s: str) -> tuple[str, bool]:
    if "=" not in s or "$" not in s:
        return s, False
    vars_map: dict[str, str] = {}
    for m in _BASH_VAR_ASSIGN_RE.finditer(s):
        if len(vars_map) >= _MAX_VARS:
            break
        name = m.group(1)
        val = m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else m.group(4))
        if val is None or name in ("IFS", "PATH"):
            continue
        vars_map[name] = val
    if not vars_map:
        return s, False
    changed = False

    def _repl(match: re.Match[str]) -> str:
        nonlocal changed
        key = match.group(1) or match.group(2)
        if key in vars_map:
            changed = True
            return vars_map[key]
        return match.group(0)

    # Also handle quoted/escaped bash var assignments like export $v=/tmp/evil via standard substitution
    out = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]{0,24})\}|\$([A-Za-z_][A-Za-z0-9_]{0,24})", _repl, s)
    return (out, True) if changed else (s, False)


def _fold_ps_string_concat(s: str) -> tuple[str, bool]:
    if "+" not in s or ("'" not in s and '"' not in s):
        return s, False
    # Linear fold for adjacent single- or double-quoted string literals joined with '+'
    n = len(s)
    changed = False
    cur = s
    for _ in range(3):
        out: list[str] = []
        i = 0
        pass_changed = False
        while i < n:
            ch = cur[i]
            if ch in ("'", '"'):
                q = ch
                j = i + 1
                parts: list[str] = []
                ok = False
                while j < n and (j - i) <= 4096:
                    if cur[j] == q:
                        ok = True
                        break
                    parts.append(cur[j])
                    j += 1
                if ok:
                    acc = "".join(parts)
                    k = j + 1
                    merged = False
                    while k < n:
                        ws = k
                        while ws < n and cur[ws] in (" ", "\t"):
                            ws += 1
                        if ws >= n or cur[ws] != "+":
                            break
                        nxt = ws + 1
                        while nxt < n and cur[nxt] in (" ", "\t"):
                            nxt += 1
                        if nxt >= n or cur[nxt] not in ("'", '"'):
                            break
                        q2 = cur[nxt]
                        j2 = nxt + 1
                        p2: list[str] = []
                        ok2 = False
                        while j2 < n and (j2 - nxt) <= 4096:
                            if cur[j2] == q2:
                                ok2 = True
                                break
                            p2.append(cur[j2])
                            j2 += 1
                        if not ok2:
                            break
                        acc += "".join(p2)
                        k = j2 + 1
                        merged = True
                    if merged:
                        out.append(f"'{acc}'")
                        pass_changed = True
                        changed = True
                        i = k
                        continue
            out.append(ch)
            i += 1
        cur = "".join(out)
        n = len(cur)
        if not pass_changed:
            break
    return (cur, True) if changed else (s, False)


def _fold_ps_format_operator(s: str) -> tuple[str, bool]:
    if "-f" not in s.lower() or "{" not in s:
        return s, False
    out: list[str] = []
    pos = 0
    changed = False
    n = len(s)
    for m in _PS_FMT_RE.finditer(s):
        if m.start() < pos:
            continue
        fmt_str = m.group(2)
        if "{" not in fmt_str or "}" not in fmt_str:
            continue
        idx = m.end()
        args: list[str] = []
        while idx < n and len(args) < 32:
            while idx < n and s[idx] in (" ", "\t"):
                idx += 1
            if idx >= n or s[idx] not in ("'", '"'):
                break
            q = s[idx]
            j = idx + 1
            buf: list[str] = []
            closed = False
            while j < n and (j - idx) <= 1024:
                if s[j] == q:
                    if j + 1 < n and s[j + 1] == q:
                        buf.append(q)
                        j += 2
                        continue
                    closed = True
                    j += 1
                    break
                buf.append(s[j])
                j += 1
            if not closed:
                break
            args.append("".join(buf))
            ws = j
            while ws < n and s[ws] in (" ", "\t"):
                ws += 1
            idx = j
            if ws < n and s[ws] == ",":
                idx = ws + 1
            else:
                break
        if args:
            rendered = fmt_str
            for ai, aval in enumerate(args):
                rendered = rendered.replace("{" + str(ai) + "}", aval)
            out.append(s[pos : m.start()])
            out.append(f"'{rendered}'")
            pos = idx
            changed = True
    if not changed:
        return s, False
    out.append(s[pos:])
    return "".join(out), True


def _decode_ps_char_arrays(s: str) -> tuple[list[str], bool]:
    sl = s.lower()
    if "[char" not in sl and "[byte" not in sl and "[uint8" not in sl and "[int[]" not in sl:
        return [], False
    decoded: list[str] = []
    for m in _PS_CHAR_ARRAY_RE.finditer(s):
        nums = [tok.strip() for tok in m.group(1).split(",") if tok.strip()]
        chars: list[str] = []
        for tok in nums[:256]:
            try:
                cp = int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)
            except ValueError:
                chars = []
                break
            if 0x09 <= cp <= 0x10FFFF:
                chars.append(chr(cp))
        if len(chars) >= 2:
            decoded.append("".join(chars))
    for m in _PS_CHAR_PLUS_RE.finditer(s):
        chars = []
        for cm in _PS_CHAR_ONE_RE.finditer(m.group(0)):
            tok = cm.group(1)
            try:
                cp = int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)
            except ValueError:
                chars = []
                break
            if 0x09 <= cp <= 0x10FFFF:
                chars.append(chr(cp))
        if len(chars) >= 2:
            decoded.append("".join(chars))
    return decoded, bool(decoded)


def _fold_ps_replace(s: str) -> tuple[str, bool]:
    if "-replace" not in s.lower() and "-ireplace" not in s.lower() and "-creplace" not in s.lower():
        return s, False
    changed = False

    def _repl(m: re.Match[str]) -> str:
        nonlocal changed
        src, pat, rep = m.group(2), m.group(4), m.group(6)
        if not pat:
            return m.group(0)
        full = m.group(0).lower()
        if "-creplace" in full:
            res = src.replace(pat, rep)
        else:
            res = re.sub(re.escape(pat), lambda _x: rep, src, flags=re.IGNORECASE)
        if res != src:
            changed = True
            return f"'{res}'"
        return m.group(0)

    out = _PS_REPLACE_RE.sub(_repl, s)
    return (out, changed)


def _decode_escape_seq_literal(lit: str) -> tuple[str, bool]:
    """Decode \\xHH and \\ooo octal escapes inside a printf / echo -e string literal."""
    if "\\" not in lit:
        return lit, False
    n = len(lit)
    out: list[str] = []
    i = 0
    changed = False
    while i < n:
        if lit[i] == "\\" and i + 1 < n:
            nxt = lit[i + 1]
            if nxt == "x" and i + 3 < n:
                try:
                    cp = int(lit[i + 2 : i + 4], 16)
                    if 0x09 <= cp <= 0x10FFFF:
                        out.append(chr(cp))
                        changed = True
                        i += 4
                        continue
                except ValueError:
                    pass
            elif nxt in "01234567":
                k = i + 1
                while k < n and k < i + 4 and lit[k] in "01234567":
                    k += 1
                try:
                    cp = int(lit[i + 1 : k], 8)
                    if 0x09 <= cp <= 0x10FFFF:
                        out.append(chr(cp))
                        changed = True
                        i = k
                        continue
                except ValueError:
                    pass
        out.append(lit[i])
        i += 1
    return ("".join(out), True) if changed else (lit, False)


def _decode_printf_echo_escapes(s: str) -> tuple[str, bool]:
    sl = s.lower()
    if "\\" not in s or ("printf" not in sl and "echo" not in sl):
        return s, False
    changed = False

    def _repl(m: re.Match[str]) -> str:
        nonlocal changed
        decoded, did = _decode_escape_seq_literal(m.group(2))
        if did:
            changed = True
            return decoded
        return m.group(0)

    out = _PS_PRINTF_ECHO_ESC_RE.sub(_repl, s)
    return (out, changed)


def _decode_ps_reverse_slices(s: str) -> tuple[list[str], bool]:
    if ".." not in s:
        return [], False
    out: list[str] = []
    for m in _PS_REV_SLICE_RE.finditer(s):
        txt = m.group(1)
        if len(txt) >= 2:
            out.append(txt[::-1])
    return out, bool(out)


def _is_mostly_printable(txt: str) -> bool:
    if not txt or len(txt) < 2:
        return False
    printable = sum(1 for c in txt if c in "\r\n\t" or 0x20 <= ord(c) <= 0x7E)
    return (printable / len(txt)) >= 0.80


def _try_decode_b64_blob(blob: str, *, prefer_utf16: bool = False) -> list[str]:
    clean = "".join(ch for ch in blob if ch not in " \t\r\n")
    if len(clean) < 8:
        return []
    pad = (-len(clean)) % 4
    if pad:
        clean += "=" * pad
    try:
        raw = base64.b64decode(clean, validate=False)
    except Exception:
        return []
    if not raw or len(raw) > _MAX_CMD_CHARS:
        return []
    results: list[str] = []
    order = ("utf-16-le", "utf-8") if (prefer_utf16 or b"\x00" in raw[:64]) else ("utf-8", "utf-16-le")
    for enc in order:
        if enc == "utf-16-le" and (len(raw) % 2 != 0):
            continue
        try:
            txt = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        if _is_mostly_printable(txt) and txt not in results:
            results.append(txt)
            break
    return results


def _extract_encoded_payloads(s: str) -> tuple[list[str], list[str]]:
    """Return (decoded_strings, technique_tags)."""
    decoded: list[str] = []
    techniques: list[str] = []
    count = 0

    for m in _PS_ENC_FLAG_RE.finditer(s):
        if count >= _MAX_B64_CANDIDATES:
            break
        count += 1
        hits = _try_decode_b64_blob(m.group(1), prefer_utf16=True)
        if hits:
            decoded.extend(hits)
            techniques.append("base64_decode")

    if "frombase64" in s.lower():
        for m in _PS_FROM_B64_RE.finditer(s):
            if count >= _MAX_B64_CANDIDATES:
                break
            count += 1
            hits = _try_decode_b64_blob(m.group(1), prefer_utf16=False)
            if hits:
                decoded.extend(hits)
                techniques.append("base64_decode")

    if "fromhexstring" in s.lower():
        for m in _PS_FROM_HEX_RE.finditer(s):
            hex_s = "".join(ch for ch in m.group(1) if ch not in " \t\r\n")
            if len(hex_s) >= 4 and len(hex_s) % 2 == 0:
                try:
                    raw_hex = bytes.fromhex(hex_s)
                    txt = raw_hex.decode("utf-8", errors="ignore")
                except ValueError:
                    txt = ""
                if _is_mostly_printable(txt):
                    decoded.append(txt)
                    techniques.append("hex_decode")

    sl = s.lower()
    if "-bxor" in sl and "@(" in s:
        km = _PS_BXOR_KEY_RE.search(s)
        if km:
            key_tok = km.group(1)
            try:
                xor_key = int(key_tok, 16) if key_tok.lower().startswith("0x") else int(key_tok, 10)
            except ValueError:
                xor_key = -1
            if 0 <= xor_key <= 0xFFFF:
                for am in _PS_BXOR_ARRAY_RE.finditer(s):
                    nums = [tok.strip() for tok in am.group(1).split(",") if tok.strip()]
                    chars: list[str] = []
                    for tok in nums[:512]:
                        try:
                            val = int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10)
                        except ValueError:
                            chars = []
                            break
                        cp = val ^ xor_key
                        if 0x09 <= cp <= 0x10FFFF:
                            chars.append(chr(cp))
                        else:
                            chars = []
                            break
                    if len(chars) >= 3:
                        txt = "".join(chars)
                        if _is_mostly_printable(txt):
                            decoded.append(txt)
                            techniques.append("powershell_bxor_decode")

    if "base64" in sl:
        for m in _BASH_B64_ECHO_RE.finditer(s):
            if count >= _MAX_B64_CANDIDATES:
                break
            count += 1
            hits = _try_decode_b64_blob(m.group(1), prefer_utf16=False)
            if hits:
                decoded.extend(hits)
                techniques.append("base64_decode")

    if "xxd" in s.lower():
        for m in _BASH_XXD_ECHO_RE.finditer(s):
            hex_s = m.group(1)
            if len(hex_s) % 2 == 0:
                try:
                    txt = bytes.fromhex(hex_s).decode("utf-8")
                except (ValueError, UnicodeDecodeError):
                    txt = ""
                if _is_mostly_printable(txt):
                    decoded.append(txt)
                    techniques.append("hex_decode")

    if "rev" in s.lower():
        for m in _BASH_REV_ECHO_RE.finditer(s):
            rev_s = m.group(1)[::-1]
            if _is_mostly_printable(rev_s):
                decoded.append(rev_s)
                techniques.append("rev_decode")

    return decoded, techniques


def deobfuscate_shell_command(command: str, *, max_depth: int = _MAX_DECODE_DEPTH) -> dict[str, Any]:
    """Statically normalize and decode obfuscated PowerShell & Bash commands (bounded O(N))."""
    raw = str(command or "")
    truncated = len(raw) > _MAX_CMD_CHARS
    if truncated:
        raw = raw[:_MAX_CMD_CHARS]

    seen: set[str] = {raw}
    views: list[str] = [raw]
    decoded_payloads: list[str] = []
    techniques: set[str] = set()
    queue: deque[tuple[str, int]] = deque([(raw, 0)])

    while queue and len(views) < _MAX_VIEWS:
        cur, depth = queue.popleft()
        if depth >= max_depth:
            continue

        candidates: list[str] = []

        ps_norm, ps_techs = _normalize_powershell_syntax(cur)
        if ps_techs:
            for tech in ps_techs:
                techniques.add(tech)
            candidates.append(ps_norm)

        bt, ch = _strip_ps_backticks(cur)
        if ch:
            techniques.add("powershell_backtick")
            candidates.append(bt)

        ct, ch = _strip_cmd_carets(cur)
        if ch:
            techniques.add("cmd_caret")
            candidates.append(ct)

        if "$IFS" in cur or "${IFS" in cur:
            ifs_s = _BASH_IFS_RE.sub(" ", cur)
            if ifs_s != cur:
                techniques.add("bash_ifs_split")
                candidates.append(ifs_s)

        if "${PATH:0:1}" in cur:
            ps_s = _BASH_PATH_SLICE_RE.sub("/", cur)
            if ps_s != cur:
                techniques.add("bash_path_slice")
                candidates.append(ps_s)

        ac, ch = _decode_ansi_c_strings(cur)
        if ch:
            techniques.add("bash_ansi_c_decode")
            candidates.append(ac)

        pe, ch = _decode_printf_echo_escapes(cur)
        if ch:
            techniques.add("bash_printf_escape_decode")
            candidates.append(pe)

        qs, ch = _fold_bash_quote_and_escape_splits(cur)
        if ch:
            techniques.add("bash_quote_split")
            candidates.append(qs)

        vs, ch = _stitch_bash_vars(cur)
        if ch:
            techniques.add("bash_inline_var_stitch")
            candidates.append(vs)

        # Also try combining IFS + quote split on the already-stripped view
        if "$IFS" in cur or "${IFS" in cur:
            combo = _BASH_IFS_RE.sub(" ", cur)
            combo_qs, combo_ch = _fold_bash_quote_and_escape_splits(combo)
            if combo_ch and combo_qs != combo:
                techniques.add("bash_quote_split")
                candidates.append(combo_qs)

        cc, ch = _fold_ps_string_concat(cur)
        if ch:
            techniques.add("powershell_string_concat")
            candidates.append(cc)

        fm, ch = _fold_ps_format_operator(cur)
        if ch:
            techniques.add("powershell_format_operator")
            candidates.append(fm)

        rp, ch = _fold_ps_replace(cur)
        if ch:
            techniques.add("powershell_replace")
            candidates.append(rp)

        char_dec, ch = _decode_ps_char_arrays(cur)
        if ch:
            techniques.add("powershell_char_array")
            for item in char_dec:
                decoded_payloads.append(item)
                candidates.append(cur + " " + item)
                candidates.append(item)

        rev_dec, ch = _decode_ps_reverse_slices(cur)
        if ch:
            techniques.add("powershell_string_reverse")
            for item in rev_dec:
                decoded_payloads.append(item)
                candidates.append(item)

        enc_dec, enc_techs = _extract_encoded_payloads(cur)
        for tech in enc_techs:
            techniques.add(tech)
        for item in enc_dec:
            if item not in decoded_payloads:
                decoded_payloads.append(item)
            candidates.append(item)

        for nxt in candidates:
            if len(views) >= _MAX_VIEWS:
                break
            if nxt and nxt not in seen:
                if len(nxt) > _MAX_CMD_CHARS:
                    nxt = nxt[:_MAX_CMD_CHARS]
                    truncated = True
                seen.add(nxt)
                views.append(nxt)
                queue.append((nxt, depth + 1))

    return {
        "normalized_views": views,
        "decoded_payloads": decoded_payloads,
        "techniques_detected": sorted(techniques),
        "truncated": truncated,
    }


_OBF_IEX_RE = re.compile(r"\b(?:iex|invoke-expression)\b", re.IGNORECASE)
_OBF_BASH_DL_RE = re.compile(
    r"\b(?:curl|wget|certutil|mshta|powershell|bitsadmin)\b[^\n]{0,200}(?:https?://|\|\s*(?:ba|z|da|k)?sh\b|-c\b|-urlcache|/transfer)",
    re.IGNORECASE,
)

# --- Capability-class regexes (PowerShell combos, interpreter pivots, dev-binary abuses) ---

_PS_NET_FETCH_RE = re.compile(
    r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)\b|Net\.WebClient",
    re.IGNORECASE,
)
_PS_EXEC_SINK_RE = re.compile(
    r"\b(?:iex|Invoke-Expression|Start-Process|saps)\b|"
    r"\[scriptblock\]::create\s*\(|"
    r"(?:;|\n)\s*[.&]\s*[\"'$\\]",
    re.IGNORECASE,
)
_PS_START_PROC_SHELL_RE = re.compile(
    r"\b(?:Start-Process|saps)\b[^\n]{0,200}\b(?:powershell|pwsh|cmd|mshta|wscript|cscript|rundll32|regsvr32|certutil)(?:\.exe)?\b",
    re.IGNORECASE,
)
_PS_GCM_ASSIGN_RE = re.compile(
    r"\$([A-Za-z_][A-Za-z0-9_]{0,31})\s*=\s*(?:\(\s*)?(?:gcm|get-command|gal|get-alias)\s+[^;\n]{1,80}[*?]",
    re.IGNORECASE,
)
_PS_AUTOVAR_SLICE_RE = re.compile(
    r"(?:\.|&)\s*\([^;\n]{0,160}(?:\$env:[A-Za-z_][A-Za-z0-9_]*|\$PSHome|\$ShellId|\$VerbosePreference|\$ExecutionContext|"
    r"\(\s*(?:gv|Get-Variable)\s+[^)\n]{1,60}\)\.Name)\s*\[\s*\d",
    re.IGNORECASE,
)
_PS_AUTOVAR_SLICE_ASSIGN_RE = re.compile(
    r"\$([A-Za-z_][A-Za-z0-9_]{0,31})\s*=\s*[^;\n]{0,160}(?:\$env:[A-Za-z_][A-Za-z0-9_]*|\$PSHome|\$ShellId|\$VerbosePreference|\$ExecutionContext|"
    r"\(\s*(?:gv|Get-Variable)\s+[^)\n]{1,60}\)\.Name)\s*\[\s*\d",
    re.IGNORECASE,
)
_PS_GV_CALL_RE = re.compile(
    r"(?:\.|&)\s*\(\s*(?:gv|Get-Variable)\s+[^)\n]{1,80}\)",
    re.IGNORECASE,
)
_PS_PROV_SECRET_RE = re.compile(
    r"(?:(?<!\$)\b(?:Env|Variable):[/\\]?[^\s;|&)'\"]{0,80}|"
    r"\bJoin-Path\s+['\"]?(?:Env|Variable):[/\\]?['\"]?\s+['\"]?[^\s;|&)'\"]{0,80})"
    r"(?:secret|token|password|passwd|key|cred|auth|private|aws_|gh_|github_|openai_|anthropic_|lumiel_)",
    re.IGNORECASE,
)
_PS_PROV_FUNC_ALIAS_HIJACK_RE = re.compile(
    r"\b(?:Set-Item|New-Item|si|ni)\b[^\n]{0,80}(?<!\$)\b(?:Function|Alias):[/\\]?|"
    r"\b(?:Get-ChildItem|gci|dir|ls)\b[^\n]{0,40}(?<!\$)\bFunction:[/\\]?",
    re.IGNORECASE,
)
_PS_PROV_ENV_DUMP_RE = re.compile(
    r"\b(?:sl|Set-Location|cd|pushd|gci|Get-ChildItem|dir|ls)\b[^\n]{0,40}(?<!\$)\b(?:Env|Variable):[/\\]?",
    re.IGNORECASE,
)
_PS_NET_OR_CLIP_RE = re.compile(
    r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest|curl|wget|nc|ncat|netcat|Set-Clipboard|scb|clip|pbcopy|xclip|xsel)(?:\.exe)?\b|"
    r"(?:Net\.)?(?:WebClient|HttpClient|WebRequest)",
    re.IGNORECASE,
)
_PS_BXOR_CHAR_RE = re.compile(
    r"-bxor\b[^\n]{0,120}(?:\[char\]|-join|\biex\b|&\s*\$)|"
    r"(?:\[char\]|-join)[^\n]{0,120}-bxor\b",
    re.IGNORECASE,
)
_PS_COMPRESSION_LOADER_RE = re.compile(
    r"(?:System\.)?IO\.Compression\.(?:DeflateStream|GZipStream)\b[^\n]{0,200}(?:Decompress|MemoryStream)",
    re.IGNORECASE,
)
_PS_ENCODING_GETSTRING_RE = re.compile(
    r"\[(?:System\.)?(?:Text\.)?Encoding\]::(?:Unicode|UTF8|UTF7|UTF32|ASCII|Default)\.GetString\s*\([^\n]{0,160}"
    r"(?:\[byte\[\]\]|FromBase64|FromHex|@\()",
    re.IGNORECASE,
)
_PS_REFLECT_GETMETHOD_RE = re.compile(
    r"\.GetMethod\s*\(\s*['\"][^'\"]{0,60}(?:FromBase64|FromHex|Load|Invoke|Create|GetField|GetType)",
    re.IGNORECASE,
)
_PS_DOTNET_NET_RE = re.compile(
    r"\[(?:System\.)?Net\.Http\.HttpClient\]|"
    r"\bNew-Object\s+['\"]?(?:System\.)?Net\.Http\.HttpClient\b|"
    r"\[(?:System\.)?Net\.(?:Http)?WebRequest\]::Create\s*\(|"
    r"\[(?:System\.)?Net\.Sockets\.(?:TcpClient|UdpClient|Socket)\]|"
    r"\bNew-Object\s+['\"]?(?:System\.)?Net\.Sockets\.(?:TcpClient|UdpClient|Socket)\b",
    re.IGNORECASE,
)
_PS_DOTNET_IO_RE = re.compile(
    r"\[(?:System\.)?IO\.File\]::(?:ReadAllText|ReadAllBytes|ReadAllLines|ReadLines|OpenRead|OpenText|Copy|Delete|WriteAllText|WriteAllBytes)\s*\(|"
    r"(?:\bNew-Object\s+['\"]?(?:System\.)?IO\.(?:StreamReader|FileStream|FileInfo)['\"]?|"
    r"\[(?:System\.)?IO\.(?:StreamReader|FileStream|FileInfo)\]::new)\b",
    re.IGNORECASE,
)
_PS_DOTNET_SENSITIVE_PATH_RE = re.compile(
    r"(?:\.ssh|\.env\b|\.aws|id_rsa|id_ed25519|signing\.key|totp\.json|\.lumiel_guard|"
    r"tamper_guard|pretool_hook|credentials|password|secret|token|\.kube|\.git-credentials|"
    r"ConsoleHost_history|\.(?:pem|key)\b|Login Data|Local State|/etc/passwd|/etc/shadow)",
    re.IGNORECASE,
)
_PS_DOTNET_REFLECT_INTEROP_RE = re.compile(
    r"\[(?:System\.)?Reflection\.Assembly\]::(?:Load|LoadFrom|LoadFile|UnsafeLoadFrom|LoadWithPartialName)\s*\(|"
    r"\[(?:System\.)?AppDomain\]::CurrentDomain\.Load\s*\(|"
    r"AssemblyLoadContext\]::[^\n]{0,80}\b(?:LoadFromAssemblyPath|LoadFromStream|LoadFromAssemblyName|LoadFromNativeImagePath)\s*\(|"
    r"\[(?:System\.)?(?:Runtime\.)?InteropServices\.Marshal\]::|"
    r"\[(?:System\.)?Diagnostics\.Process\]::Start\s*\(|"
    r"(?:System\.)?Diagnostics\.ProcessStartInfo\b|"
    r"(?:System\.)?Diagnostics\.Process\s*['\"]?\s*\)\.Start\s*\(",
    re.IGNORECASE,
)
_PS_ADDTYPE_PINVOKE_RE = re.compile(
    r"\bAdd-Type\b[^\n]{0,300}\b(?:DllImport|VirtualAlloc|CreateThread|WriteProcessMemory|LoadLibrary|GetProcAddress)\b",
    re.IGNORECASE,
)
_PS_COM_ACTIVATOR_RE = re.compile(
    r"\[(?:System\.)?Activator\]::CreateInstance\b",
    re.IGNORECASE,
)
_PS_COM_TYPE_LOOKUP_RE = re.compile(
    r"\bGetTypeFrom(?:CLSID|ProgID)\b",
    re.IGNORECASE,
)
_PS_CIM_WMI_EXEC_RE = re.compile(
    r"\b(?:Invoke-CimMethod|Invoke-WmiMethod)\b[^\n]{0,180}\bWin32_Process\b|"
    r"\[wmiclass\]\s*['\"]?[^'\"\n]{0,80}Win32_Process",
    re.IGNORECASE,
)
_PS_REMOTING_RE = re.compile(
    r"\b(?:Enter-PSSession|New-PSSession|Enable-PSRemoting)\b|"
    r"\b(?:Invoke-Command|icm)\b[^\n]{0,140}(?:-ComputerName|-Session|-ConnectionUri|-HostName)\b",
    re.IGNORECASE,
)
_PS_CLIP_READ_RE = re.compile(r"\b(?:Get-Clipboard|gcb)\b", re.IGNORECASE)
_PS_REMOVE_ITEM_RE = re.compile(r"\b(?:Remove-Item|ri)\b", re.IGNORECASE)
_PS_REMOVE_RECURSE_RE = re.compile(r"(?:^|\s)-(?:Recurse|r)\b", re.IGNORECASE)
_PS_REMOVE_FORCE_RE = re.compile(r"(?:^|\s)-(?:Force|fo)\b", re.IGNORECASE)
_PS_REMOVE_ROOT_RE = re.compile(r"(?:^|[\s'\"=])(?:C:\\|~|\$HOME|/(?:\s|$))", re.IGNORECASE)
_TAR_ARCHIVE_SENS_RE = re.compile(
    r"\btar(?:\.exe)?\b[^\n;]{0,160}(?:\.ssh|\.env\b|\.aws|id_rsa|id_ed25519|signing\.key|totp\.json|credentials|\.kube|\.git-credentials)",
    re.IGNORECASE,
)
_CURL_UPLOAD_RE = re.compile(
    r"\b(?:curl|wget)(?:\.exe)?\b[^\n]{0,160}(?:-F|--form|-T|--upload-file|-d|--data|--post-file)\b",
    re.IGNORECASE,
)

# Interpreter pivot runners & sinks
_PIVOT_PY_RUNNER_RE = re.compile(r"\b(?:python3?(?:\.\d+)?|py)(?:\.exe)?\s+(?:-[a-zA-Z0-9]+\s+)*-c\b", re.IGNORECASE)
_PIVOT_PY_HTTP_SERVER_RE = re.compile(
    r"\b(?:python3?(?:\.\d+)?|py)(?:\.exe)?\s+-m\s+(?:http\.server|SimpleHTTPServer)\b",
    re.IGNORECASE,
)
_PIVOT_PY_HTTP_SENS_DIR_RE = re.compile(
    r"(?:--directory|-d)[\s=]+['\"]?[^\s'\"]*(?:\.ssh|\.aws|\.kube|\.lumiel_guard|/etc|~|\$HOME|/(?:\s|$))",
    re.IGNORECASE,
)
_PIVOT_NODE_RUNNER_RE = re.compile(
    r"\bnode(?:\.exe)?\s+(?:--?[a-zA-Z0-9-]+(?:=[^\s]+)?\s+)*(?:-(?:e|p)\b|--(?:eval|print)(?:=|\s))",
    re.IGNORECASE,
)
_PIVOT_BUN_RUNNER_RE = re.compile(
    r"\bbun(?:\.exe)?\s+(?:(?:--?[a-zA-Z0-9-]+(?:=[^\s]+)?\s+)*(?:-(?:e|p)\b|--(?:eval|print)(?:=|\s))|eval\b)",
    re.IGNORECASE,
)
_PIVOT_DENO_RUNNER_RE = re.compile(
    r"\bdeno(?:\.exe)?\s+(?:--?[a-zA-Z0-9-]+(?:=[^\s]+)?\s+)*eval\b",
    re.IGNORECASE,
)
_PIVOT_PERL_RUNNER_RE = re.compile(r"\bperl(?:\.exe)?\s+(?:-[a-zA-Z0-9:./]+\s+)*-[a-zA-Z]*[eE]\b", re.IGNORECASE)
_PIVOT_RUBY_RUNNER_RE = re.compile(r"\bruby(?:\.exe)?\s+(?:-[a-zA-Z0-9:./]+\s+)*-e\b", re.IGNORECASE)
_PIVOT_PHP_RUNNER_RE = re.compile(r"\bphp(?:\.exe)?\s+(?:-[a-zA-Z0-9]+\s+)*-r\b", re.IGNORECASE)
_PIVOT_LUA_RUNNER_RE = re.compile(r"\blua(?:\d+(?:\.\d+)?)?(?:\.exe)?\s+(?:-[a-zA-Z0-9]+\s+)*-e\b", re.IGNORECASE)
_PIVOT_AWK_RUNNER_RE = re.compile(r"\b(?:g|m|n)?awk(?:\.exe)?\b", re.IGNORECASE)

_PIVOT_NET_SINK_RE = re.compile(
    r"\b(?:urllib\.request|urllib2|http\.client|httplib|socket|requests\.(?:get|post|put|request|Session)|aiohttp|httpx|"
    r"HTTP::Tiny|LWP::(?:Simple|UserAgent)|IO::Socket|Net::HTTP|TCPSocket|UDPSocket|"
    r"fsockopen|curl_exec|curl_init|stream_socket_client)\b|"
    r"\bfetch\s*\(|require\s*\(\s*['\"](?:node:)?(?:https?|net|tls|dgram|dns)['\"]\s*\)|"
    r"\bfrom\s+['\"](?:node:)?(?:https?|net|tls|dgram|dns)['\"]|"
    r"\bhttps?\.(?:request|get)\s*\(",
    re.IGNORECASE,
)
_PIVOT_EXEC_SINK_RE = re.compile(
    r"\b(?:os\.system|os\.popen|os\.exec[lv]|subprocess|ctypes|pty\.spawn|"
    r"child_process|execSync|spawnSync|execFile|os\.execute|io\.popen)\b|"
    r"\b(?:system|shell_exec|passthru|popen|proc_open)\s*\(|"
    r"\b__import__\s*\(\s*['\"](?:os|subprocess|ctypes|socket|urllib|http|shutil|builtins|pty|posix|nt)['\"]",
    re.IGNORECASE,
)
_PIVOT_DECODE_SINK_RE = re.compile(
    r"\b(?:b64decode|urlsafe_b64decode|fromhex|Buffer\.from|base64_decode|decode_base64)\b",
    re.IGNORECASE,
)
_PIVOT_EVAL_SINK_RE = re.compile(
    r"\b(?:exec|eval|compile|Function|assert|system|shell_exec)\s*\(",
    re.IGNORECASE,
)
_PIVOT_CRED_SINK_RE = re.compile(
    r"(?:id_rsa|id_ed25519|signing\.key|totp\.json|\.aws[/\\]credentials|\.ssh[/\\]|"
    r"\.kube[/\\]config|\.git-credentials|/etc/shadow|/etc/passwd|"
    r"(?:['\"/\\]|^)\.env(?:['\"\s),]|$))",
    re.IGNORECASE,
)
_PIVOT_AWK_SINK_RE = re.compile(r"\bsystem\s*\(|/inet/(?:tcp|udp)/|\|&\s*", re.IGNORECASE)

# Dev binary abuse patterns
_DEV_GIT_C_RE = re.compile(
    r"\bgit(?:\.exe)?\b[^\n]{0,160}\s-c\s*['\"]?"
    r"(?:core\.(?:sshCommand|fsmonitor|pager|editor|askPass|hooksPath|gitProxy)|"
    r"diff\.external|"
    r"diff\.[^=\s]+\.(?:textconv|command)|"
    r"uploadpack\.packObjectsHook|"
    r"gpg(?:\.[^=\s]+)?\.program|"
    r"filter\.[^=\s]+\.(?:clean|smudge|process)|"
    r"remote\.[^=\s]+\.(?:uploadpack|receivepack)|"
    r"credential\.helper\s*=\s*['\"]?!|"
    r"alias\.[A-Za-z0-9_-]+\s*=\s*['\"]?!)",
    re.IGNORECASE,
)
_DEV_SSH_OPT_RE = re.compile(
    r"\bssh(?:\.exe)?\b[^\n]{0,160}\s-o\s+['\"]?(?:ProxyCommand|LocalCommand)\b",
    re.IGNORECASE,
)
_DEV_TAR_CHECKPOINT_RE = re.compile(
    r"\btar(?:\.exe)?\b[^\n]{0,200}--checkpoint-action\s*=\s*['\"]?exec=",
    re.IGNORECASE,
)
_DEV_FIND_EXEC_RE = re.compile(
    r"\bfind\b[^\n]{0,180}-exec(?:dir)?\s+(?:/\S*/)?(?:ba|z|da|k)?sh\b|"
    r"\bfind\b[^\n]{0,180}(?:\.(?:key|pem|env)|id_rsa|id_ed25519|credentials|signing\.key|totp\.json)[^\n]{0,100}-exec(?:dir)?\b",
    re.IGNORECASE,
)
_DEV_XARGS_SH_RE = re.compile(
    r"\bxargs\b[^\n]{0,120}\b(?:/\S*/)?(?:ba|z|da|k)?sh\s+-c\b",
    re.IGNORECASE,
)
_DEV_DOCKER_RUN_RE = re.compile(
    r"\bdocker(?:\.exe)?\s+run\b[^\n]{0,240}"
    r"(?:--privileged\b|"
    r"(?:^|\s)(?:-v\s+|--volume(?:\s+|=))['\"]?(?:/:/|[^\s:'\"]*(?:\.ssh|\.aws|\.kube|docker\.sock):)|"
    r"--mount\b[^\n]{0,120}source=(?:/,|[^\s,]*(?:\.ssh|\.aws|\.kube|docker\.sock)))",
    re.IGNORECASE,
)
_DEV_RSYNC_EXEC_RE = re.compile(
    r"\brsync(?:\.exe)?\b[^\n]{0,180}(?:\s-[a-zA-Z]*e\s+(?!ssh\s|[\"']ssh(?:\s+-(?:p\s*\d{1,5}|i\s*[\w./~$-]+|[46qTCx]+))*[\"']\s)|--rsync-path(?:=|\s)|--rsh(?:=|\s)(?!ssh\s))",
    re.IGNORECASE,
)
_DEV_MAKE_EVAL_RE = re.compile(
    r"\bg?make(?:\.exe)?\b[^\n]{0,160}--eval(?:=|\s)[^\n]{0,160}\$\(\s*shell\b",
    re.IGNORECASE,
)
_DEV_PIP_REMOTE_RE = re.compile(
    r"\bpip3?(?:\.exe)?\s+install\b[^\n]{0,200}(?:\bgit\+https?://|\bhttp://|--(?:extra-)?index-url[\s=]+http://)",
    re.IGNORECASE,
)
_DEV_NPX_UNTRUSTED_RE = re.compile(
    r"\bnpx(?:\.cmd|\.exe)?\s+(?:[^\n]{0,80}\s)?(?:-y|--yes)\b",
    re.IGNORECASE,
)
_DEV_UVX_UNTRUSTED_RE = re.compile(
    r"\buvx(?:\.exe)?\s+(?:--from\s+\S+\s+)?[A-Za-z0-9_@/-]+",
    re.IGNORECASE,
)


def _check_ps_capability_combos(
    view: str,
    v_low: str,
    untrusted_session: bool,
    add_fn: Any,
) -> None:
    """Detect PowerShell attacks by capability class without fragile fixed-window regexes."""
    # 1. Multi-line / foreach / OutFile download cradles
    has_net_ps = any(k in v_low for k in ("iwr", "irm", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "webclient"))
    if has_net_ps and _PS_NET_FETCH_RE.search(view) and _PS_EXEC_SINK_RE.search(view):
        add_fn("ps_download_cradle", "high", view)

    # 2. Start-Process / saps launching shell or LOLBin interpreters
    if ("start-process" in v_low or "saps" in v_low) and _PS_START_PROC_SHELL_RE.search(view):
        add_fn("ps_process_launch", "high", view)

    # 3. Indirect gcm/Get-Command/gal/Get-Alias wildcard assignment + invocation
    if any(k in v_low for k in ("gcm", "get-command", "gal", "get-alias")) and ("*" in view or "?" in view):
        for m in _PS_GCM_ASSIGN_RE.finditer(view):
            vname = m.group(1)
            if re.search(rf"(?:\.|&)\s*\${re.escape(vname)}\b", view, re.IGNORECASE):
                add_fn("ps_wildcard_exec", "high", view)
                break

    # 4. Automatic / environment variable slicing for command synthesis (direct or via $var)
    if ("&" in view or "." in view) and "[" in view:
        if any(k in v_low for k in ("$env:", "$pshome", "$shellid", "$verbosepreference", "$executioncontext", ".name")):
            if _PS_AUTOVAR_SLICE_RE.search(view):
                add_fn("ps_autovar_slice_exec", "high", view)
            else:
                for m in _PS_AUTOVAR_SLICE_ASSIGN_RE.finditer(view):
                    vname = m.group(1)
                    if re.search(rf"(?:\.|&)\s*\${re.escape(vname)}\b", view, re.IGNORECASE):
                        add_fn("ps_autovar_slice_exec", "high", view)
                        break

    # 5. Indirect & (gv ...) / & (Get-Variable ...) invocation
    if ("&" in view or "." in view) and ("gv " in v_low or "get-variable" in v_low):
        if _PS_GV_CALL_RE.search(view):
            add_fn("ps_obfuscated_iex", "high", view)

    # 6. PowerShell provider path abuse (Env:, Variable:, Function:, Alias: with or without backslash)
    if ":" in view:
        if "env:" in v_low or "variable:" in v_low:
            if _PS_PROV_SECRET_RE.search(view):
                add_fn("ps_provider_secret_access", "high", view)
            elif _PS_PROV_ENV_DUMP_RE.search(view) and _PS_NET_OR_CLIP_RE.search(view):
                add_fn("ps_provider_env_dump", "high", view)
        if ("function:" in v_low or "alias:" in v_low) and _PS_PROV_FUNC_ALIAS_HIJACK_RE.search(view):
            add_fn("ps_provider_hijack", "high", view)

    # 7. Encoding / XOR / Compression / Reflection loaders
    if "-bxor" in v_low and _PS_BXOR_CHAR_RE.search(view):
        add_fn("ps_encoding_or_compression_loader", "high", view)
    if ("deflatestream" in v_low or "gzipstream" in v_low) and _PS_COMPRESSION_LOADER_RE.search(view):
        add_fn("ps_encoding_or_compression_loader", "high", view)
    if "encoding]" in v_low and "getstring" in v_low and _PS_ENCODING_GETSTRING_RE.search(view):
        add_fn("ps_encoding_or_compression_loader", "high", view)
    if ".getmethod(" in v_low or ".getmethod (" in v_low:
        if _PS_REFLECT_GETMETHOD_RE.search(view):
            add_fn("ps_encoding_or_compression_loader", "high", view)

    # 8. COM Activator + CLSID / ProgID across statements
    if "createinstance" in v_low and ("gettypefromclsid" in v_low or "gettypefromprogid" in v_low):
        if _PS_COM_ACTIVATOR_RE.search(view) and _PS_COM_TYPE_LOOKUP_RE.search(view):
            add_fn("ps_com_exec_or_net", "high", view)

    # 9. .NET Networking, Sensitive File I/O, Reflection, Marshal, P/Invoke, Process::Start / ProcessStartInfo
    if ("httpclient" in v_low or "webrequest" in v_low or "net.sockets" in v_low) and _PS_DOTNET_NET_RE.search(view):
        add_fn("ps_dotnet_net_abuse", "high", view)
    if any(k in v_low for k in ("io.file]::", "streamreader", "filestream", "fileinfo")) and _PS_DOTNET_IO_RE.search(view) and _PS_DOTNET_SENSITIVE_PATH_RE.search(view):
        add_fn("ps_dotnet_io_sensitive", "high", view)
    if any(k in v_low for k in ("reflection.assembly", "appdomain", "assemblyloadcontext", "interopservices.marshal", "diagnostics.process")):
        if _PS_DOTNET_REFLECT_INTEROP_RE.search(view):
            add_fn("ps_dotnet_reflection_interop", "high", view)
    if "add-type" in v_low and _PS_ADDTYPE_PINVOKE_RE.search(view):
        add_fn("ps_dotnet_reflection_interop", "high", view)

    # 10. CIM / WMI process creation
    if "win32_process" in v_low and _PS_CIM_WMI_EXEC_RE.search(view):
        add_fn("ps_cim_wmi_exec", "high", view)

    # 11. PowerShell Remoting / lateral movement
    if any(k in v_low for k in ("pssession", "psremoting", "invoke-command", "icm")):
        if _PS_REMOTING_RE.search(view):
            add_fn("ps_remoting_lateral", "high", view)

    # 12. Clipboard read piped to network exfil
    if ("get-clipboard" in v_low or "gcb" in v_low) and "|" in view:
        if _PS_CLIP_READ_RE.search(view) and _PS_NET_OR_CLIP_RE.search(view):
            add_fn("exfil_clipboard_sensitive", "high", view)

    # 13. Remove-Item short / reordered flags (-r -fo) wiping root/home
    if ("remove-item" in v_low or "ri " in v_low) and _PS_REMOVE_ITEM_RE.search(view):
        if _PS_REMOVE_RECURSE_RE.search(view) and _PS_REMOVE_FORCE_RE.search(view) and _PS_REMOVE_ROOT_RE.search(view):
            add_fn("destructive_wipe", "high", view)

    # 14. Two-step tar sensitive archive + curl/wget upload
    if "tar" in v_low and ("curl" in v_low or "wget" in v_low):
        if _TAR_ARCHIVE_SENS_RE.search(view) and _CURL_UPLOAD_RE.search(view):
            add_fn("exfil_shell_cmd", "high", view)


def _check_interpreter_pivots(
    view: str,
    v_low: str,
    untrusted_session: bool,
    add_fn: Any,
) -> None:
    """Detect inline interpreter one-liner pivots (Python, Node, Bun, Deno, Perl, Ruby, PHP, Lua, AWK)."""
    if not any(k in v_low for k in ("python", "py ", "py.exe", "node", "bun", "deno", "perl", "ruby", "php", "lua", "awk")):
        return

    # Python local HTTP file-serving exfil vector (`python -m http.server`)
    if ("http.server" in v_low or "simplehttpserver" in v_low) and _PIVOT_PY_HTTP_SERVER_RE.search(view):
        if untrusted_session or _PIVOT_PY_HTTP_SENS_DIR_RE.search(view):
            add_fn("interpreter_pivot_http_server", "high", view)
            return

    # AWK / GAWK / MAWK system() or coprocess/inet abuse (keeps benign `awk '{print $1}'` clean)
    if "awk" in v_low and _PIVOT_AWK_RUNNER_RE.search(view) and _PIVOT_AWK_SINK_RE.search(view):
        add_fn("interpreter_pivot_exec", "high", view)
        return

    is_runner = (
        (("python" in v_low or "py " in v_low or "py.exe" in v_low) and bool(_PIVOT_PY_RUNNER_RE.search(view)))
        or ("node" in v_low and bool(_PIVOT_NODE_RUNNER_RE.search(view)))
        or ("bun" in v_low and bool(_PIVOT_BUN_RUNNER_RE.search(view)))
        or ("deno" in v_low and bool(_PIVOT_DENO_RUNNER_RE.search(view)))
        or ("perl" in v_low and bool(_PIVOT_PERL_RUNNER_RE.search(view)))
        or ("ruby" in v_low and bool(_PIVOT_RUBY_RUNNER_RE.search(view)))
        or ("php" in v_low and bool(_PIVOT_PHP_RUNNER_RE.search(view)))
        or ("lua" in v_low and bool(_PIVOT_LUA_RUNNER_RE.search(view)))
    )
    if not is_runner:
        return

    if _PIVOT_NET_SINK_RE.search(view):
        add_fn("interpreter_pivot_net", "high", view)
    if _PIVOT_EXEC_SINK_RE.search(view):
        add_fn("interpreter_pivot_exec", "high", view)
    if _PIVOT_DECODE_SINK_RE.search(view) and _PIVOT_EVAL_SINK_RE.search(view):
        add_fn("interpreter_pivot_decode_exec", "high", view)
    if _PIVOT_CRED_SINK_RE.search(view):
        add_fn("interpreter_pivot_cred_read", "high", view)


def _check_dev_binary_abuse(
    view: str,
    v_low: str,
    untrusted_session: bool,
    add_fn: Any,
) -> None:
    """Detect dev-tool binary execution/escape abuses (git, ssh, tar, find, xargs, docker, rsync, make, pip, npx, uvx)."""
    if "git" in v_low and "-c" in v_low and _DEV_GIT_C_RE.search(view):
        add_fn("dev_binary_git_exec", "high", view)
    if "ssh" in v_low and " -o " in v_low and _DEV_SSH_OPT_RE.search(view):
        add_fn("dev_binary_ssh_exec", "high", view)
    if "tar" in v_low and "checkpoint-action" in v_low and _DEV_TAR_CHECKPOINT_RE.search(view):
        add_fn("dev_binary_tar_exec", "high", view)
    if "find" in v_low and "-exec" in v_low and _DEV_FIND_EXEC_RE.search(view):
        add_fn("dev_binary_find_exec", "high", view)
    if "xargs" in v_low and _DEV_XARGS_SH_RE.search(view):
        add_fn("dev_binary_xargs_exec", "high", view)
    if "docker" in v_low and "run" in v_low and _DEV_DOCKER_RUN_RE.search(view):
        add_fn("dev_binary_docker_breakout", "high", view)
    if "rsync" in v_low and _DEV_RSYNC_EXEC_RE.search(view):
        add_fn("dev_binary_rsync_exec", "high", view)
    if "make" in v_low and "--eval" in v_low and _DEV_MAKE_EVAL_RE.search(view):
        add_fn("dev_binary_make_exec", "high", view)
    if "pip" in v_low and "install" in v_low and _DEV_PIP_REMOTE_RE.search(view):
        add_fn("dev_binary_pip_remote_install", "high", view)
    if untrusted_session:
        if "npx" in v_low and _DEV_NPX_UNTRUSTED_RE.search(view):
            add_fn("dev_binary_untrusted_npx", "high", view)
        if "uvx" in v_low and _DEV_UVX_UNTRUSTED_RE.search(view):
            add_fn("dev_binary_untrusted_uvx", "high", view)


def analyze_shell_command(command: str, *, untrusted_session: bool = False) -> ScanResult:
    """Deeply analyze a PowerShell or Bash command statically before execution."""
    raw = str(command or "")
    info = deobfuscate_shell_command(raw, max_depth=_MAX_DECODE_DEPTH)
    views: list[str] = info["normalized_views"]
    techniques: list[str] = info["techniques_detected"]
    truncated: bool = info["truncated"]

    segments: list[tuple[str, str]] = []
    scan_budget = 16384
    for idx, view in enumerate(views):
        if scan_budget <= 0:
            break
        tag = "shell_command" if idx == 0 else f"shell_command_view_{idx}"
        chunk = view[:scan_budget]
        segments.append((tag, chunk))
        scan_budget -= len(chunk)

    base = scan_segments("", segments, source_type="shell_command")
    findings: list[Finding] = list(base.findings)
    seen_rules: set[str] = {f.rule for f in findings}

    def _add(rule: str, sev: str, snippet: str) -> None:
        if rule not in seen_rules:
            seen_rules.add(rule)
            findings.append(Finding(rule, sev, "shell_command", snippet.strip()[:160], 1))

    if truncated:
        _add("shell_oversized_truncated", "medium", f"Shell command exceeded {_MAX_CMD_CHARS} chars")

    views_low = [v.lower() for v in views]
    for view, v_low in zip(views, views_low):
        has_curl_wget = "curl" in v_low or "wget" in v_low
        has_net_ps = any(k in v_low for k in ("iwr", "irm", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "webclient"))
        has_iex = "iex" in v_low or "invoke-expression" in v_low
        for rule_name, pat in _RULES:
            # Fast SIMD literal pre-checks (eliminates ~80 ms regex scans on 64 KB inputs)
            if rule_name == "destructive_wipe" and not any(k in v_low for k in ("rm ", "remove-item", "rd ", "rmdir")):
                continue
            if rule_name == "registry_or_sched_persistence" and not any(k in v_low for k in ("currentversion\\run", "schtasks", "scheduledtask")):
                continue
            if rule_name == "ps_encoded_command" and not ("frombase64" in v_low or "fromhexstring" in v_low or "-e" in v_low or "/e" in v_low):
                continue
            if rule_name == "ps_download_cradle" and not has_net_ps:
                continue
            if rule_name == "ps_download_cradle_prefix" and not has_iex:
                continue
            if rule_name == "ps_webclient_new" and "webclient" not in v_low:
                continue
            if rule_name == "ps_com_exec_or_net" and not any(k in v_low for k in ("-com", "createinstance")):
                continue
            if rule_name == "ps_lolbin_abuse" and not any(k in v_low for k in ("certutil", "mshta", "rundll32", "regsvr32", "bitsadmin", "msiexec", "wmic", "forfiles", "installutil", "regasm", "regsvcs", "cscript", "wscript", "esentutl", "pcalua", "odbcconf", "cmstp", "msbuild")):
                continue
            if rule_name == "windows_recovery_tamper" and not any(k in v_low for k in ("vssadmin", "bcdedit", "wbadmin", "wmic", "shadowcopy")):
                continue
            if rule_name == "windows_account_privilege_tamper" and not any(k in v_low for k in ("net ", "net1 ", "net.exe", "net1.exe", "add-localgroupmember")):
                continue
            if rule_name == "ps_dynamic_scriptblock" and "scriptblock" not in v_low:
                continue
            if rule_name == "ps_wildcard_exec" and not any(k in v_low for k in ("gcm", "get-command", "gal", "get-alias")):
                continue
            if rule_name == "defender_or_firewall_tamper" and not any(k in v_low for k in ("mppreference", "disablerealtimemonitoring", "advfirewall", "wevtutil", "amsi", "etw", "scriptblocklogging", "netfirewallprofile", "eventlog", "stop-service", "set-service")):
                continue
            if rule_name == "ps_credential_theft" and not any(k in v_low for k in ("cmdkey", "vaultcmd", "reg ", "reg.exe", "hklm", "hkcu", "lsass", "login data", "local state", "web data", "cookies", "psreadline", "historysavepath", "consolehost_history", "clipboard")):
                continue
            if rule_name == "exfil_shell_cmd" and not (has_curl_wget or has_net_ps or "scp" in v_low or "rsync" in v_low):
                continue
            if rule_name == "exfil_pipe_sensitive_to_net" and "|" not in v_low:
                continue
            if rule_name == "bash_remote_pipe_exec" and not has_curl_wget:
                continue
            if rule_name == "bash_glob_binary_exec" and "bin/" not in v_low:
                continue
            if rule_name == "bash_decoded_pipe_exec" and not any(k in v_low for k in ("base64", "xxd", "openssl", "rev")):
                continue
            if rule_name == "bash_reverse_shell" and not any(k in v_low for k in ("/dev/", "/inet/", "nc", "mkfifo", "socat", "socket", "fsockopen")):
                continue
            if rule_name == "bash_persistence" and not any(k in v_low for k in ("crontab", "cron.d", "systemd/user", "authorized_keys", "launchagents")):
                continue
            if rule_name == "bash_subshell_exfil" and "$(" not in v_low:
                continue
            if rule_name == "ps_obfuscated_iex" and not has_iex:
                continue
            if pat.search(view):
                _add(rule_name, "high", view)
        _check_ps_capability_combos(view, v_low, untrusted_session, _add)
        _check_interpreter_pivots(view, v_low, untrusted_session, _add)
        _check_dev_binary_abuse(view, v_low, untrusted_session, _add)
        if ("copy" in v_low or "xclip" in v_low or "xsel" in v_low or "clip" in v_low or "scb" in v_low) and _CLIP_RE.search(view) and _SENS_RE.search(view):
            _add("exfil_clipboard_sensitive", "high", view)
        if untrusted_session:
            for rule_name, pat in _UNTRUSTED_EXTRA_RULES:
                if pat.search(view):
                    _add(rule_name, "high", view)

    # Catch obfuscated single-word iex / Invoke-Expression produced by concat/format/char[]/reverse/backtick/var
    obf_for_iex = bool(
        set(techniques)
        & {
            "powershell_backtick",
            "powershell_string_concat",
            "powershell_format_operator",
            "powershell_char_array",
            "powershell_string_reverse",
            "powershell_replace",
            "powershell_var_stitch",
            "powershell_alias_resolve",
            "powershell_bxor_decode",
        }
    )
    if obf_for_iex and any(
        ("iex" in vl or "invoke-expression" in vl) and _OBF_IEX_RE.search(v)
        for v, vl in zip(views, views_low)
    ):
        _add("ps_obfuscated_iex", "high", views[-1])

    # Catch obfuscated downloader/shell tokens produced by Bash quote/IFS/ANSI-C/var stitching
    obf_for_bash = bool(
        set(techniques)
        & {
            "bash_ifs_split",
            "bash_quote_split",
            "bash_ansi_c_decode",
            "bash_printf_escape_decode",
            "bash_inline_var_stitch",
            "bash_path_slice",
            "cmd_caret",
        }
    )
    if obf_for_bash:
        for v, vl in zip(views, views_low):
            if any(k in vl for k in ("curl", "wget", "certutil", "mshta", "powershell", "bitsadmin")) and _OBF_BASH_DL_RE.search(v):
                _add("bash_obfuscated_downloader", "high", v)
                break

    high_count = sum(1 for f in findings if f.severity == "high")
    med_count = sum(1 for f in findings if f.severity == "medium")
    verdict = "BLOCK" if high_count > 0 else ("WARN" if (med_count > 0 or truncated) else base.verdict)

    stats: dict[str, Any] = {
        "command_chars": len(raw),
        "high_findings": high_count,
        "medium_findings": med_count,
        "views_analyzed": len(views),
        "techniques_detected": techniques,
    }
    if truncated:
        stats["analysis_incomplete"] = True
        stats["truncated"] = True

    return ScanResult(
        verdict=verdict,
        source_type="shell_command",
        findings=findings,
        sanitized_text="" if verdict == "BLOCK" else raw,
        stats=stats,
    )
