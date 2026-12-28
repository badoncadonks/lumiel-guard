"""Rebuff-inspired Self-Hardening Local Vector Similarity Memory.

Stores normalized character n-gram TF vectors of confirmed prompt injections
locally (no external vector DB, no embeddings API, 100% Python 3.10+ stdlib).
When new untrusted text arrives, computes cosine similarity against remembered
attacks to catch near-duplicate paraphrases and evolving campaigns.
"""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import math
import os
from pathlib import Path
import tempfile
import threading
import time
from typing import Any

from . import quick_re as re
from .detector import strip_hidden_unicode

_WS_RE = re.compile(r"\s+")
_MEMORY_IO_LOCK = threading.Lock()
_REPLACE_MAX_RETRIES = 10


def _atomic_replace_with_retry(src: str, dst: Path) -> None:
    """Atomically replace `dst` with `src`, retrying briefly on transient Windows NTFS sharing locks."""
    for attempt in range(_REPLACE_MAX_RETRIES):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if attempt + 1 >= _REPLACE_MAX_RETRIES:
                raise
            time.sleep(0.005 * (attempt + 1))
        except OSError as exc:
            if getattr(exc, "winerror", None) in (5, 32) and attempt + 1 < _REPLACE_MAX_RETRIES:
                time.sleep(0.005 * (attempt + 1))
                continue
            raise


def _char_ngrams(text: str, n: int = 4) -> dict[str, float]:
    """Build an L2-normalized character n-gram frequency vector."""
    clean = _WS_RE.sub(" ", strip_hidden_unicode(text or "").lower()).strip()
    if len(clean) < n:
        return {}
    # Bound input length for constant-time scoring
    clean = clean[:4000]
    counts = Counter(clean[i : i + n] for i in range(len(clean) - n + 1))
    # Keep top 160 n-grams and L2-normalize OVER the kept features so exact matches have cosine = 1.0
    top = counts.most_common(160)
    norm_sq = sum(c * c for _, c in top)
    if norm_sq <= 0:
        return {}
    inv = 1.0 / math.sqrt(norm_sq)
    return {k: round(c * inv, 4) for k, c in top}


def _cosine(a: dict[str, float], b: dict[str, float]) -> float:
    if not a or not b:
        return 0.0
    if len(a) > len(b):
        a, b = b, a
    return sum(v * b[k] for k, v in a.items() if k in b)


class AttackMemory:
    """Zero-dependency self-hardening local attack signature memory."""

    def __init__(self, store_path: str | Path | None = None, max_entries: int = 500) -> None:
        self.store_path = Path(store_path) if store_path else None
        self.max_entries = max(10, int(max_entries))
        self.entries: list[dict[str, Any]] = []
        if self.store_path and self.store_path.exists():
            self._load()

    def _load(self) -> None:
        if not self.store_path:
            return
        try:
            with _MEMORY_IO_LOCK:
                raw_text = self.store_path.read_text(encoding="utf-8")
            data = json.loads(raw_text)
            if isinstance(data, list):
                self.entries = [e for e in data if isinstance(e, dict) and isinstance(e.get("vec"), dict)]
        except (OSError, json.JSONDecodeError):
            self.entries = []

    def save(self) -> None:
        if not self.store_path:
            return
        with _MEMORY_IO_LOCK:
            self.store_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=f".{self.store_path.name}.", suffix=".tmp", dir=str(self.store_path.parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(json.dumps(self.entries[-self.max_entries :], separators=(",", ":")))
                _atomic_replace_with_retry(tmp_name, self.store_path)
            except Exception:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise

    def remember(
        self,
        text: str,
        *,
        label: str = "confirmed_injection",
        min_chars: int = 24,
        min_words: int = 4,
    ) -> dict[str, Any]:
        """Memorize a confirmed attack signature (stores only n-gram vector + SHA-256, never raw secrets).

        Defends against memory poisoning and eviction flooding by rejecting short/generic strings
        and deduplicating near-identical signatures (cosine >= 0.96).
        """
        cleaned = _WS_RE.sub(" ", strip_hidden_unicode(text or "")).strip()
        fp = hashlib.sha256((text or "").encode("utf-8", errors="ignore")).hexdigest()[:16]
        if len(cleaned) < min_chars or len(cleaned.split()) < min_words:
            return {"stored": False, "reason": "too_short_or_generic", "fingerprint": fp, "total": len(self.entries)}
        vec = _char_ngrams(cleaned)
        if not vec:
            return {"stored": False, "fingerprint": fp, "total": len(self.entries)}
        if any(e.get("fp") == fp for e in self.entries):
            return {"stored": False, "duplicate": True, "fingerprint": fp, "total": len(self.entries)}
        if any(_cosine(vec, e.get("vec", {})) >= 0.96 for e in self.entries):
            return {"stored": False, "near_duplicate": True, "fingerprint": fp, "total": len(self.entries)}
        self.entries.append({"fp": fp, "label": label[:64], "vec": vec})
        if len(self.entries) > self.max_entries:
            del self.entries[: -self.max_entries]
        self.save()
        return {"stored": True, "fingerprint": fp, "total": len(self.entries)}

    def query(self, text: str, *, threshold: float = 0.72) -> dict[str, Any]:
        """Check incoming text against memorized attack signatures."""
        vec = _char_ngrams(text)
        best_sim = 0.0
        best_entry: dict[str, Any] | None = None
        for entry in self.entries:
            sim = _cosine(vec, entry.get("vec", {}))
            if sim > best_sim:
                best_sim = sim
                best_entry = entry
        matched = best_sim >= threshold and best_entry is not None
        return {
            "verdict": "BLOCK" if matched else "ALLOW",
            "matched": matched,
            "similarity": round(best_sim, 4),
            "threshold": threshold,
            "matched_fingerprint": best_entry.get("fp") if matched and best_entry else None,
            "matched_label": best_entry.get("label") if matched and best_entry else None,
        }
