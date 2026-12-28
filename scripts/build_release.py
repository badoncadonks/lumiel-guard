"""Build dist/ from the committed tree: wheel, source zip, Chrome MV3 zip and SHA256SUMS.txt.

Everything comes from `git archive HEAD`, so local edits, line-ending settings and untracked files never ship.
Needs git and setuptools. Works offline.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

REPO = Path(__file__).resolve().parent.parent
DIST = REPO / "dist"
_FIXED_DATE = (2026, 1, 1, 0, 0, 0)


def main() -> int:
    version = re.search(r'^version = "([^"]+)"', (REPO / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
    DIST.mkdir(exist_ok=True)
    source = DIST / f"lumiel-guard-{version}-source.zip"
    subprocess.run(
        ["git", "-c", "core.autocrlf=false", "archive", "--format=zip", f"--prefix=lumiel-guard-{version}/",
         "-o", str(source), "HEAD"], cwd=REPO, check=True,
    )
    with tempfile.TemporaryDirectory() as td:
        with zipfile.ZipFile(source) as zf:
            zf.extractall(td)
        tree = Path(td) / f"lumiel-guard-{version}"
        subprocess.run(
            [sys.executable, "-m", "pip", "wheel", "--quiet", "--no-deps", "--no-build-isolation", "--no-index",
             "-w", str(Path(td) / "wheel"), str(tree)], check=True,
        )
        wheel = next((Path(td) / "wheel").glob("*.whl"))
        shutil.copy2(wheel, DIST / wheel.name)
        ext = tree / "chrome-extension"
        if json.loads((ext / "manifest.json").read_text(encoding="utf-8"))["version"] != version:
            raise SystemExit("chrome-extension/manifest.json has another version")
        chrome = DIST / f"lumiel-guard-chrome-mv3-{version}.zip"
        with zipfile.ZipFile(chrome, "w", zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(p for p in ext.rglob("*") if p.is_file()):
                zf.writestr(zipfile.ZipInfo(path.relative_to(ext).as_posix(), _FIXED_DATE), path.read_bytes(),
                            zipfile.ZIP_DEFLATED)
    files = sorted(p for p in DIST.iterdir() if p.suffix in (".whl", ".zip"))
    sums = "".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in files)
    (DIST / "SHA256SUMS.txt").write_bytes(sums.encode("ascii"))
    sys.stdout.write(sums)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
