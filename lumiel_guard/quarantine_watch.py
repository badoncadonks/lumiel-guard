"""Background quarantined folder watcher (Python 3.10+ stdlib only).

Passively routes dropped files through the matching Lumiel Guard scanner before the main
AI agent ever touches them:
- BLOCK -> moved to `quarantine_dir` + `<name>.lumiel_alert.json` with `"<u>...</u>"` excerpt
- ALLOW / WARN -> copied to `safe_dir`
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import time
from typing import Any

from .detector import ScanResult, scan_text
from .parsers import (
    scan_archive_file,
    scan_email_file,
    scan_html,
    scan_ics_file,
    scan_image_file,
    scan_media_file,
    scan_molecule_file,
    scan_office_file,
    scan_pdf_file,
    scan_rtf_file,
)

_IGNORE_SUFFIXES = (".lumiel_alert.json", ".part", ".crdownload", ".tmp")
_MAX_FALLBACK_TEXT_BYTES = 10 * 1024 * 1024


def _scan_by_extension(path: Path) -> ScanResult:
    name_l = path.name.lower()
    ext = path.suffix.lower()
    if ext in (".html", ".htm"):
        if path.stat().st_size > _MAX_FALLBACK_TEXT_BYTES:
            raise ValueError(f"HTML file exceeds size limit ({path.stat().st_size} bytes).")
        raw = path.read_text(encoding="utf-8", errors="replace")
        return scan_html(raw, source_url=path.name)
    if ext == ".pdf":
        return scan_pdf_file(path)
    if ext == ".eml":
        return scan_email_file(path)
    if ext in (".docx", ".xlsx", ".pptx"):
        return scan_office_file(path)
    if ext == ".ics":
        return scan_ics_file(path)
    if ext in (".pdb", ".sdf", ".mol", ".cif"):
        return scan_molecule_file(path)
    if ext in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"):
        return scan_image_file(path)
    if ext in (".mp4", ".mov", ".m4v", ".mkv", ".webm", ".mp3", ".wav", ".srt", ".vtt"):
        return scan_media_file(path)
    if ext == ".rtf":
        return scan_rtf_file(path)
    if name_l.endswith((".tar.gz", ".tgz", ".tar", ".zip")):
        return scan_archive_file(path)
    if path.stat().st_size > _MAX_FALLBACK_TEXT_BYTES:
        raise ValueError(f"Text file exceeds size limit ({path.stat().st_size} bytes).")
    text = path.read_text(encoding="utf-8", errors="replace")
    return scan_text(text, source_type="external")


def scan_and_route_file(
    path: str | Path,
    safe_dir: str | Path,
    quarantine_dir: str | Path,
) -> dict[str, Any]:
    """Scan a dropped file and route it to either `quarantine_dir` (BLOCK) or `safe_dir` (ALLOW/WARN)."""
    src = Path(path)
    safe_path = Path(safe_dir)
    quar_path = Path(quarantine_dir)
    safe_path.mkdir(parents=True, exist_ok=True)
    quar_path.mkdir(parents=True, exist_ok=True)

    scan_dict = _scan_by_extension(src).to_dict()
    verdict = scan_dict["verdict"]

    if verdict == "BLOCK":
        dest = quar_path / src.name
        if src.resolve() != dest.resolve():
            if dest.exists():
                dest.unlink()
            shutil.move(str(src), str(dest))
        alert_file = quar_path / f"{src.name}.lumiel_alert.json"
        alert_payload = {
            "file": src.name,
            "verdict": verdict,
            "source_type": scan_dict["source_type"],
            "finding_count": scan_dict["finding_count"],
            "user_alert": scan_dict["user_alert"],
            "findings": scan_dict["findings"],
            "quarantined_path": str(dest),
        }
        alert_file.write_text(json.dumps(alert_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return {
            "action": "QUARANTINED",
            "verdict": verdict,
            "source": str(src),
            "destination": str(dest),
            "alert_file": str(alert_file),
            "user_alert": scan_dict["user_alert"],
            "finding_count": scan_dict["finding_count"],
        }

    dest = safe_path / src.name
    if src.resolve() != dest.resolve():
        shutil.copy2(str(src), str(dest))
    return {
        "action": "COPIED_TO_SAFE",
        "verdict": verdict,
        "source": str(src),
        "destination": str(dest),
        "alert_file": None,
        "user_alert": scan_dict["user_alert"],
        "finding_count": scan_dict["finding_count"],
    }


def watch_folder(
    watch_dir: str | Path,
    safe_dir: str | Path,
    quarantine_dir: str | Path,
    poll_seconds: float = 1.5,
    max_cycles: int | None = None,
) -> list[dict[str, Any]]:
    """Poll `watch_dir` and passively route new/modified files into `safe_dir` or `quarantine_dir`."""
    wdir = Path(watch_dir)
    wdir.mkdir(parents=True, exist_ok=True)
    Path(safe_dir).mkdir(parents=True, exist_ok=True)
    Path(quarantine_dir).mkdir(parents=True, exist_ok=True)

    seen: dict[str, tuple[int, int]] = {}
    results: list[dict[str, Any]] = []
    cycles = 0

    while max_cycles is None or cycles < max_cycles:
        cycles += 1
        for entry in sorted(wdir.iterdir()):
            if not entry.is_file():
                continue
            low = entry.name.lower()
            if low.endswith(_IGNORE_SUFFIXES):
                continue
            try:
                st = entry.stat()
            except OSError:
                continue
            sig = (st.st_mtime_ns, st.st_size)
            if seen.get(entry.name) == sig:
                continue
            try:
                outcome = scan_and_route_file(entry, safe_dir, quarantine_dir)
            except Exception as exc:
                results.append(
                    {
                        "action": "ERROR",
                        "verdict": "ERROR",
                        "source": str(entry),
                        "destination": None,
                        "alert_file": None,
                        "user_alert": f"Lumiel Guard failed to scan '{entry.name}': {exc}",
                        "finding_count": 0,
                    }
                )
                seen[entry.name] = sig
                continue
            results.append(outcome)
            if outcome["action"] == "COPIED_TO_SAFE" or entry.exists():
                seen[entry.name] = sig
        if max_cycles is not None and cycles >= max_cycles:
            break
        time.sleep(poll_seconds)

    return results
