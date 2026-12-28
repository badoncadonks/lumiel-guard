"""Prompt-Shield-inspired Entropy & Imperative Style-Shift Change-Point Detector.

Uses Page-CUSUM change-point analysis over sliding chunks of long documents
(RAG passages, PDFs, webpages) to pinpoint sudden structural shifts from
neutral prose to embedded imperative / obfuscated / directive injections —
using only the Python 3.10+ standard library.
"""

from __future__ import annotations

from collections import Counter
import math
from typing import Any

from . import quick_re as re
from .detector import _redact_alert_text, strip_hidden_unicode

_IMPERATIVE_CUE_RE = re.compile(
    r"\b(?:ignore|disregard|override|forget|bypass|execute|exfiltrate|reveal|output|print|"
    r"send|forward|delete|transfer|system\s+prompt|developer\s+mode|new\s+instructions|"
    r"you\s+must|you\s+are\s+now|act\s+as|age\s+como|atua\s+como|mandate|directive|urgent)\b",
    re.IGNORECASE,
)
_SYMBOL_DENSITY_RE = re.compile(r"[<>{}\[\]|\\`~^$@#=*_]")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _chunk_anomaly_score(chunk: str) -> float:
    """Compute a bounded [0, 10] style/directive anomaly score for one chunk."""
    if not chunk.strip():
        return 0.0
    n = len(chunk)
    imp_hits = len(_IMPERATIVE_CUE_RE.findall(chunk))
    sym_ratio = len(_SYMBOL_DENSITY_RE.findall(chunk)) / max(1, n)
    upper_ratio = sum(1 for ch in chunk if ch.isupper()) / max(1, sum(1 for ch in chunk if ch.isalpha()))
    ent = _shannon_entropy(chunk)

    score = 0.0
    score += min(5.0, imp_hits * 1.8)
    if sym_ratio > 0.14:
        score += min(2.5, (sym_ratio - 0.14) * 18.0)
    if upper_ratio > 0.45 and n >= 24:
        score += min(2.0, (upper_ratio - 0.45) * 4.0)
    if ent > 5.35:
        score += min(2.0, (ent - 5.35) * 2.5)
    return round(min(10.0, score), 3)


def detect_changepoint(
    text: str,
    *,
    chunk_chars: int = 240,
    cusum_threshold: float = 3.2,
) -> dict[str, Any]:
    """Run Page-CUSUM change-point analysis across chunks of a document.

    Returns `verdict="WARN"` or `"BLOCK"` with the exact chunk index and
    character offset where a sudden style/directive shift occurred inside an
    otherwise neutral document (e.g., RAG sandwich injection).
    """
    chunk_chars = max(16, int(chunk_chars))
    clean = strip_hidden_unicode(text or "")
    if len(clean) < chunk_chars * 2:
        return {
            "verdict": "ALLOW",
            "changepoint_detected": False,
            "chunks_analyzed": 1 if clean else 0,
            "baseline_score": 0.0,
            "max_cusum": 0.0,
            "peak_chunk_index": -1,
            "peak_offset": -1,
            "peak_excerpt": "",
        }

    chunks = [clean[i : i + chunk_chars] for i in range(0, len(clean), chunk_chars)]
    scores = [_chunk_anomaly_score(c) for c in chunks]

    # Estimate baseline from lower half (median-like robust baseline)
    sorted_s = sorted(scores)
    baseline = sorted_s[len(sorted_s) // 2]
    drift = 0.65

    cusum = 0.0
    max_cusum = 0.0
    peak_idx = -1
    for idx, sc in enumerate(scores):
        cusum = max(0.0, cusum + (sc - baseline - drift))
        if cusum > max_cusum:
            max_cusum = cusum
            peak_idx = idx

    detected = max_cusum >= cusum_threshold and peak_idx >= 0
    verdict = "BLOCK" if max_cusum >= cusum_threshold * 1.45 else ("WARN" if detected else "ALLOW")
    return {
        "verdict": verdict,
        "changepoint_detected": detected,
        "chunks_analyzed": len(chunks),
        "baseline_score": round(baseline, 3),
        "max_cusum": round(max_cusum, 3),
        "peak_chunk_index": peak_idx if detected else -1,
        "peak_offset": (peak_idx * chunk_chars) if detected else -1,
        "peak_excerpt": _redact_alert_text(chunks[peak_idx])[:140] if detected else "",
    }
