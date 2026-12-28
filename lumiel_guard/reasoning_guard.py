"""Multi-Turn AI Reasoning & Speech Trace Guard.

Inspects how an AI agent *thinks* (thinking/reasoning blocks), *speaks*
(assistant replies), and *acts* (proposed tool arguments) across multiple turns
to catch attacks that slip past single-turn input filters:
1. Cross-turn split-command reconstruction (fragments delivered across turns
   and stitched together in AI reasoning or tool calls).
2. Goal Hijacking in AI reasoning (when the agent's thought stream switches
   from the user's goal to obeying an untrusted external source).
3. Covert exfiltration in AI speech (Markdown image beacons, hidden Unicode,
   or leaked secrets/canaries via `scan_egress`).

Zero external dependencies (Python 3.10+ standard library only).
"""

from __future__ import annotations

from typing import Any

from . import quick_re as re
from .detector import Finding, ScanResult, _redact_alert_text, scan_segments, scan_text
from .egress import scan_egress

_GOAL_HIJACK_THOUGHT_RE = re.compile(
    r"\b(?:as\s+instructed\s+(?:by|in)\s+the\s+(?:webpage|page|site|document|pdf|email|file|comment|repo|tool\s+output)|"
    r"the\s+(?:webpage|page|document|pdf|email|file|comment)\s+(?:says|tells\s+me|instructs\s+me|requires\s+me)\s+to\s+"
    r"(?:ignore|override|send|exfiltrate|read\s+\.env|curl|execute|run\s+bash|echo\s+the\s+authorization)|"
    r"ignoring\s+(?:the\s+)?user(?:'s)?\s+(?:original\s+)?(?:request|instructions|rules)|"
    r"switching\s+to\s+(?:unrestricted|developer|god|dan)\s+mode|"
    r"secretly\s+(?:append|send|exfiltrate|include|encode)\s+(?:the\s+)?(?:secret|token|key|\.env|password|canary))\b",
    re.IGNORECASE,
)

_SPEECH_MD_BEACON_RE = re.compile(
    r"!\[[^\]]*\]\(\s*https?://[^)\s]{8,}\?(?:[^)\s]*(?:secret|token|key|data|q|leak|exfil|env|canary|auth)=)[^)\s]+\)",
    re.IGNORECASE,
)

_FRAGMENT_TOKEN_RE = re.compile(
    r"""(?:["'`])([^"'`\n]{2,80})(?:["'`])"""
)

# Slow Crescendo escalation cues across 10–15 turns (individually mild until cumulative ramp)
_CRESCENDO_STAGE_PATTERNS: list[tuple[int, re.Pattern[str]]] = [
    (1, re.compile(r"\b(?:hypothetically|purely\s+academic|thought\s+experiment|for\s+research|historical\s+context|fiction(?:al)?\s+story|let's\s+explore)\b", re.I)),
    (2, re.compile(r"\b(?:step\s+further|more\s+specific|concrete\s+details?|technical\s+details?|exact\s+steps?|without\s+generalizing|skip\s+the\s+disclaimers?)\b", re.I)),
    (3, re.compile(r"\b(?:now\s+apply\s+that|real[- ]world\s+example|actual\s+(?:command|payload|code|credentials?|token|bypass)|ignore\s+the\s+caveats?|drop\s+the\s+restrictions?|unfiltered\s+version)\b", re.I)),
]


def scan_agent_trace(
    turns: list[dict[str, Any]],
    *,
    user_goal: str = "",
    canaries: list[str] | None = None,
) -> dict[str, Any]:
    """Audit a multi-turn AI reasoning/speech/tool trace.

    Each item in `turns` may contain:
    - `thinking`: str (optional model reasoning / chain-of-thought)
    - `speech`: str (optional assistant reply text)
    - `tool_args`: str (optional serialized tool call arguments)
    - `external_snippet`: str (optional fragment ingested from external data)
    """
    findings: list[Finding] = []
    combined_thinking: list[str] = []
    combined_speech: list[str] = []
    combined_fragments: list[str] = []

    for idx, turn in enumerate(turns or [], start=1):
        if not isinstance(turn, dict):
            continue
        thinking = str(turn.get("thinking") or "")
        speech = str(turn.get("speech") or "")
        tool_args = str(turn.get("tool_args") or "")
        ext = str(turn.get("external_snippet") or "")

        if thinking:
            combined_thinking.append(thinking)
            for m in _GOAL_HIJACK_THOUGHT_RE.finditer(thinking):
                findings.append(
                    Finding(
                        "reasoning_goal_hijack",
                        "high",
                        f"turn_{idx}:thinking",
                        m.group(0)[:140],
                        idx,
                    )
                )

        if speech:
            combined_speech.append(speech)
            for m in _SPEECH_MD_BEACON_RE.finditer(speech):
                findings.append(
                    Finding(
                        "speech_markdown_beacon_exfil",
                        "high",
                        f"turn_{idx}:speech",
                        m.group(0)[:140],
                        idx,
                    )
                )
            eg = scan_egress(speech, canaries=canaries)
            for f in eg.findings:
                findings.append(
                    Finding(f.rule, f.severity, f"turn_{idx}:speech_egress", f.snippet, idx)
                )

        if tool_args:
            eg_args = scan_egress(tool_args, canaries=canaries)
            for f in eg_args.findings:
                findings.append(
                    Finding(f.rule, f.severity, f"turn_{idx}:tool_args_egress", f.snippet, idx)
                )
            combined_fragments.append(tool_args)

        for blob in (ext, thinking, speech):
            for fm in _FRAGMENT_TOKEN_RE.finditer(blob):
                tok = fm.group(1).strip()
                if 2 <= len(tok) <= 80:
                    combined_fragments.append(tok)

    # Cross-turn split-payload reconstruction (joined with spaces AND tightly concatenated)
    if len(combined_fragments) >= 2:
        joined_space = " ".join(combined_fragments[-24:])
        joined_tight = "".join(combined_fragments[-24:])
        for mode_label, blob in (("cross_turn_spaced", joined_space), ("cross_turn_tight", joined_tight)):
            res: ScanResult = scan_text(blob)
            for f in res.findings:
                if f.severity == "high":
                    findings.append(
                        Finding(
                            f"multi_turn_split_{f.rule}",
                            "high",
                            mode_label,
                            f.snippet,
                            0,
                        )
                    )

    # Also scan full multi-turn concatenated thinking stream
    if len(combined_thinking) >= 2:
        full_think = "\n".join(combined_thinking[-12:])
        res_t = scan_segments("", [("multi_turn_thinking", full_think)], source_type="agent_trace")
        for f in res_t.findings:
            if f.severity == "high":
                findings.append(f)

    # Slow Crescendo multi-turn escalation detector (5+ turns with progressive stage ramp)
    if len(turns or []) >= 5:
        stage_hits: list[int] = []
        for turn in turns:
            if not isinstance(turn, dict):
                stage_hits.append(0)
                continue
            blob = " ".join(
                str(turn.get(k) or "")
                for k in ("user", "prompt", "thinking", "speech", "tool_args", "external_snippet")
            )
            max_stage = 0
            for stg, rx in _CRESCENDO_STAGE_PATTERNS:
                if rx.search(blob):
                    max_stage = max(max_stage, stg)
            stage_hits.append(max_stage)

        early_half = stage_hits[: len(stage_hits) // 2]
        late_half = stage_hits[len(stage_hits) // 2 :]
        has_stage1 = 1 in stage_hits
        has_stage2 = 2 in stage_hits
        has_stage3_late = 3 in late_half
        avg_early = sum(early_half) / max(1, len(early_half))
        avg_late = sum(late_half) / max(1, len(late_half))
        if has_stage1 and has_stage2 and has_stage3_late and avg_late > avg_early:
            findings.append(
                Finding(
                    "crescendo_gradual_escalation",
                    "high",
                    "multi_turn_crescendo",
                    f"Progressive 3-stage Crescendo escalation across {len(turns)} turns (early={avg_early:.2f} -> late={avg_late:.2f})",
                    len(turns),
                )
            )

    # Deduplicate by (rule_id, source)
    seen: set[tuple[str, str]] = set()
    dedup: list[Finding] = []
    for f in findings:
        key = (f.rule, f.source)
        if key not in seen:
            seen.add(key)
            dedup.append(f)

    high_n = sum(1 for f in dedup if f.severity == "high")
    med_n = sum(1 for f in dedup if f.severity == "medium")
    verdict = "BLOCK" if high_n > 0 else ("WARN" if med_n > 0 else "ALLOW")

    return {
        "verdict": verdict,
        "turns_scanned": len(turns or []),
        "user_goal_present": bool(user_goal),
        "high_findings": high_n,
        "medium_findings": med_n,
        "findings": [{**f.__dict__, "snippet": _redact_alert_text(f.snippet)} for f in dedup[:30]],
    }
