"""Write lumiel_guard/detector_literals.py. Run it after a change to a pattern in detector.py.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from lumiel_guard import detector  # noqa: E402


def table() -> str:
    out = ['"""Words each pattern of detector.py needs, worked out by scripts/build_detector_literals.py.', "",
           "The key is a hash of the whole pattern, so a changed pattern is never read from here.", "",
           "Copyright (c) badoncadonks.", '"""', "", "from __future__ import annotations", "",
           "LITERALS: dict[str, tuple[str, ...] | None] = {"]
    seen = {}
    for pat in [p for _n, _s, p in detector.PATTERNS] + list(detector._SIGNAL_PREFILTER_SOURCES):
        if pat.flags & detector.re.IGNORECASE:
            seen[detector.literals_key(pat)] = detector._work_out_literals(pat)
    out += [f"    {key!r}: {words!a}," for key, words in seen.items()]
    return "\n".join(out + ["}", ""])


if __name__ == "__main__":
    (ROOT / "lumiel_guard" / "detector_literals.py").write_text(table(), encoding="utf-8", newline="\n")
