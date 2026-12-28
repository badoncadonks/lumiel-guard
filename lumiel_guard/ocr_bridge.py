"""Optional offline OCR bridge for images and image-only PDFs (Python 3.10+ stdlib only).

Backends (all optional, invoked lazily via safe subprocess calls with `shell=False`):
1. Windows WinRT OCR (`Windows.Media.Ocr` via `powershell.exe` in single-process batch mode).
   File paths are NEVER interpolated into PowerShell `-Command`; a static constant script
   reads the validated JSON list of regular-file paths strictly from `stdin`.
2. Tesseract CLI (`tesseract -- <path> stdout`).
3. `pdftoppm` for rendering PDF pages to PNG, with a stdlib embedded-JPEG fallback when
   `pdftoppm` is not installed.

Security invariants:
- Fail-closed: if OCR is disabled, unavailable, missing language packs, truncated, or times
  out, `ocr_analysis_incomplete` (medium) is added and `stats["analysis_incomplete"] = True`,
  ensuring the verdict is never silently `ALLOW` (always `WARN`, or `BLOCK` if already blocked).
- All OCR-extracted text is unconditionally tagged `UNTRUSTED` in the provenance ledger when
  `store_path` is provided and scanned through Lumiel Layers 1-2 (plus optional Layer-3 ONNX
  when `LUMIEL_ONNX_MODEL_PATH` is set).
- Bounded resources: strict page cap (`max_pages`), per-file byte limit (`max_file_bytes`),
  subprocess timeout (`timeout_seconds`), and stdout cap (`MAX_OCR_OUTPUT_BYTES`).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import time
from typing import Any, Callable

from . import quick_re as re
from .late import late
from .containment import record_untrusted_artifact
from .detector import Finding, ScanResult, _decide_verdict, scan_segments
from .parsers import _extract_image_hidden_segments, scan_image_file, scan_pdf_file

subprocess, shutil, tempfile = late("subprocess"), late("shutil"), late("tempfile")

DEFAULT_MAX_PAGES = 10
DEFAULT_MAX_FILE_BYTES = 15 * 1024 * 1024
DEFAULT_TIMEOUT_SECONDS = 20.0
MAX_OCR_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_PDF_SCAN_BYTES = 20 * 1024 * 1024
MAX_JPEG_BYTES_PER_PAGE = 5 * 1024 * 1024
MAX_TOTAL_EXTRACTED_JPEG_BYTES = 15 * 1024 * 1024

_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_PDF_PAGE_OBJ_RE = re.compile(rb"/Type\s*/Page(?![A-Za-z0-9_])")
_PDF_IMAGE_XOBJ_RE = re.compile(rb"/Subtype\s*/Image(?![A-Za-z0-9_])")
_PDF_NON_JPEG_IMAGE_FILTER_RE = re.compile(rb"/(?:FlateDecode|JBIG2Decode|CCITTFaxDecode|JPXDecode)(?![A-Za-z0-9_])")
_JPEG_SOI_RE = re.compile(rb"\xff\xd8\xff")

# Static constant PowerShell scripts — ZERO external input is ever interpolated here.
_STATIC_WINRT_DETECT_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime | Out-Null
    $null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
    $langs = @([Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages | ForEach-Object { $_.LanguageTag })
    @{
        available = ($langs.Count -gt 0)
        languages = $langs
        error = $(if ($langs.Count -eq 0) { 'winrt_no_language_packs' } else { '' })
    } | ConvertTo-Json -Compress
} catch {
    @{
        available = $false
        languages = @()
        error = $_.Exception.Message
    } | ConvertTo-Json -Compress
}
""".strip()

_STATIC_WINRT_BATCH_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [System.Text.Encoding]::UTF8
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Wait-WinRtOp {
    param(
        [Parameter(Mandatory=$true)]$Op,
        [Parameter(Mandatory=$true)][Type]$ResultType
    )
    $asTaskMethod = [System.WindowsRuntimeSystemExtensions].GetMethods() |
        Where-Object {
            $_.Name -eq 'AsTask' -and
            $_.IsGenericMethod -and
            $_.GetParameters().Count -eq 1 -and
            $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
        } |
        Select-Object -First 1
    $task = $asTaskMethod.MakeGenericMethod($ResultType).Invoke($null, @($Op))
    $task.Wait() | Out-Null
    return $task.Result
}

try {
    $rawInput = [Console]::In.ReadToEnd()
    $parsedJson = $rawInput | ConvertFrom-Json
    if ($parsedJson -is [System.Array]) {
        $paths = $parsedJson
    } elseif ($null -ne $parsedJson) {
        $paths = @($parsedJson)
    } else {
        $paths = @()
    }
} catch {
    @{
        available = $false
        languages = @()
        results = @()
        errors = @("invalid_stdin_json: $($_.Exception.Message)")
    } | ConvertTo-Json -Depth 5 -Compress
    exit 2
}

try {
    Add-Type -AssemblyName System.Runtime.WindowsRuntime | Out-Null
    $null = [Windows.Storage.StorageFile, Windows.Storage, ContentType=WindowsRuntime]
    $null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics, ContentType=WindowsRuntime]
    $null = [Windows.Graphics.Imaging.BitmapTransform, Windows.Graphics, ContentType=WindowsRuntime]
    $null = [Windows.Graphics.Imaging.BitmapRotation, Windows.Graphics, ContentType=WindowsRuntime]
    $null = [Windows.Graphics.Imaging.BitmapPixelFormat, Windows.Graphics, ContentType=WindowsRuntime]
    $null = [Windows.Graphics.Imaging.BitmapAlphaMode, Windows.Graphics, ContentType=WindowsRuntime]
    $null = [Windows.Graphics.Imaging.ExifOrientationMode, Windows.Graphics, ContentType=WindowsRuntime]
    $null = [Windows.Graphics.Imaging.ColorManagementMode, Windows.Graphics, ContentType=WindowsRuntime]
    $null = [Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics, ContentType=WindowsRuntime]
    $null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
    $null = [Windows.Media.Ocr.OcrResult, Windows.Foundation, ContentType=WindowsRuntime]
    $null = [Windows.Storage.Streams.IRandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime]
    $null = [Windows.Storage.Streams.DataWriter, Windows.Storage.Streams, ContentType=WindowsRuntime]
    $null = [System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions]
} catch {
    @{
        available = $false
        languages = @()
        results = @()
        errors = @("winrt_load_failed: $($_.Exception.Message)")
    } | ConvertTo-Json -Depth 5 -Compress
    exit 3
}

$langObjs = @([Windows.Media.Ocr.OcrEngine]::AvailableRecognizerLanguages)
$langTags = @($langObjs | ForEach-Object { $_.LanguageTag })
if ($langTags.Count -eq 0) {
    @{
        available = $false
        languages = @()
        results = @()
        errors = @('winrt_no_language_packs')
    } | ConvertTo-Json -Depth 5 -Compress
    exit 4
}

$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if ($null -eq $engine) {
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($langObjs[0])
}
if ($null -eq $engine) {
    @{
        available = $false
        languages = $langTags
        results = @()
        errors = @('winrt_engine_create_failed')
    } | ConvertTo-Json -Depth 5 -Compress
    exit 5
}

function Boost-BitmapContrast {
    param([Parameter(Mandatory=$true)][Windows.Graphics.Imaging.SoftwareBitmap]$SourceBmp)
    $bgra = [Windows.Graphics.Imaging.SoftwareBitmap]::Convert(
        $SourceBmp,
        [Windows.Graphics.Imaging.BitmapPixelFormat]::Bgra8,
        [Windows.Graphics.Imaging.BitmapAlphaMode]::Premultiplied
    )
    $w = [int]$bgra.PixelWidth
    $h = [int]$bgra.PixelHeight
    $byteLen = $w * $h * 4
    if ($byteLen -le 0 -or $byteLen -gt 64000000) { return $bgra }
    $bytes = New-Object byte[] $byteLen
    $buf = [System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions]::AsBuffer($bytes)
    $bgra.CopyToBuffer($buf)
    $minL = 255
    $maxL = 0
    for ($i = 0; $i -lt $byteLen; $i += 4) {
        $lum = [int]((0.299 * $bytes[$i + 2]) + (0.587 * $bytes[$i + 1]) + (0.114 * $bytes[$i]))
        if ($lum -lt $minL) { $minL = $lum }
        if ($lum -gt $maxL) { $maxL = $lum }
    }
    $span = $maxL - $minL
    if ($span -le 4) { return $bgra }
    $scale = 255.0 / [double]$span
    for ($i = 0; $i -lt $byteLen; $i += 4) {
        for ($c = 0; $c -lt 3; $c++) {
            $v = [int][Math]::Round(($bytes[$i + $c] - $minL) * $scale)
            if ($v -lt 0) { $v = 0 } elseif ($v -gt 255) { $v = 255 }
            $bytes[$i + $c] = [byte]$v
        }
        $bytes[$i + 3] = 255
    }
    $outBuf = [System.Runtime.InteropServices.WindowsRuntime.WindowsRuntimeBufferExtensions]::AsBuffer($bytes)
    $outBmp = [Windows.Graphics.Imaging.SoftwareBitmap]::CreateCopyFromBuffer(
        $outBuf,
        [Windows.Graphics.Imaging.BitmapPixelFormat]::Bgra8,
        $w,
        $h,
        [Windows.Graphics.Imaging.BitmapAlphaMode]::Premultiplied
    )
    return $outBmp
}

function Run-OcrBest {
    param(
        [Parameter(Mandatory=$true)][Windows.Graphics.Imaging.BitmapDecoder]$Decoder,
        [Parameter(Mandatory=$true)][Windows.Media.Ocr.OcrEngine]$Engine
    )
    $bestText = ''
    $bestLen = 0
    $rotUsed = 0
    $contrastUsed = $false

    $bmpOp = $Decoder.GetSoftwareBitmapAsync()
    $bitmap = Wait-WinRtOp -Op $bmpOp -ResultType ([Windows.Graphics.Imaging.SoftwareBitmap])
    $ocrOp = $Engine.RecognizeAsync($bitmap)
    $ocrRes = Wait-WinRtOp -Op $ocrOp -ResultType ([Windows.Media.Ocr.OcrResult])
    $bestText = [string]$ocrRes.Text
    $bestLen = ($bestText -replace '\s+', '').Length

    if ($bestLen -lt 8) {
        $rotCases = @(
            @{ deg = 90;  val = [Windows.Graphics.Imaging.BitmapRotation]::Clockwise90Degrees },
            @{ deg = 180; val = [Windows.Graphics.Imaging.BitmapRotation]::Clockwise180Degrees },
            @{ deg = 270; val = [Windows.Graphics.Imaging.BitmapRotation]::Clockwise270Degrees }
        )
        foreach ($rc in $rotCases) {
            try {
                $tf = New-Object Windows.Graphics.Imaging.BitmapTransform
                $tf.Rotation = $rc.val
                $rBmpOp = $Decoder.GetSoftwareBitmapAsync(
                    [Windows.Graphics.Imaging.BitmapPixelFormat]::Bgra8,
                    [Windows.Graphics.Imaging.BitmapAlphaMode]::Premultiplied,
                    $tf,
                    [Windows.Graphics.Imaging.ExifOrientationMode]::RespectExifOrientation,
                    [Windows.Graphics.Imaging.ColorManagementMode]::DoNotColorManage
                )
                $rBmp = Wait-WinRtOp -Op $rBmpOp -ResultType ([Windows.Graphics.Imaging.SoftwareBitmap])
                $rOcrOp = $Engine.RecognizeAsync($rBmp)
                $rOcrRes = Wait-WinRtOp -Op $rOcrOp -ResultType ([Windows.Media.Ocr.OcrResult])
                $candText = [string]$rOcrRes.Text
                $candLen = ($candText -replace '\s+', '').Length
                if ($candLen -gt $bestLen) {
                    $bestText = $candText
                    $bestLen = $candLen
                    $rotUsed = $rc.deg
                }
                if ($bestLen -ge 8) { break }
            } catch {
                continue
            }
        }
    }

    if ($bestLen -lt 8) {
        try {
            $boosted = Boost-BitmapContrast -SourceBmp $bitmap
            $bOcrOp = $Engine.RecognizeAsync($boosted)
            $bOcrRes = Wait-WinRtOp -Op $bOcrOp -ResultType ([Windows.Media.Ocr.OcrResult])
            $candText = [string]$bOcrRes.Text
            $candLen = ($candText -replace '\s+', '').Length
            if ($candLen -gt $bestLen) {
                $bestText = $candText
                $bestLen = $candLen
                $contrastUsed = $true
            }
        } catch {
        }
    }

    return @{ text = $bestText; rotation = $rotUsed; contrast_boosted = $contrastUsed }
}

$results = @()
$errors = @()
foreach ($imgPath in $paths) {
    try {
        $fileOp = [Windows.Storage.StorageFile]::GetFileFromPathAsync([string]$imgPath)
        $storageFile = Wait-WinRtOp -Op $fileOp -ResultType ([Windows.Storage.StorageFile])
        $streamOp = $storageFile.OpenAsync([Windows.Storage.FileAccessMode]::Read)
        $stream = Wait-WinRtOp -Op $streamOp -ResultType ([Windows.Storage.Streams.IRandomAccessStream])
        try {
            $decOp = [Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)
            $decoder = Wait-WinRtOp -Op $decOp -ResultType ([Windows.Graphics.Imaging.BitmapDecoder])
            $best = Run-OcrBest -Decoder $decoder -Engine $engine
            $results += @{
                path = [string]$imgPath
                ok = $true
                text = [string]$best.text
                rotation = [int]$best.rotation
                contrast_boosted = [bool]$best.contrast_boosted
                error = ''
            }
        } finally {
            if ($null -ne $stream) { $stream.Dispose() }
        }
    } catch {
        $msg = $_.Exception.Message
        $errors += "$($imgPath): $msg"
        $results += @{
            path = [string]$imgPath
            ok = $false
            text = ''
            error = $msg
        }
    }
}

@{
    available = $true
    languages = $langTags
    results = $results
    errors = $errors
} | ConvertTo-Json -Depth 5 -Compress
""".strip()

OcrRunner = Callable[..., dict[str, Any]]


def _find_powershell_exe() -> str | None:
    if os.name != "nt":
        return None
    return shutil.which("powershell.exe") or shutil.which("powershell")


def _validate_regular_file(path: str | Path, *, max_file_bytes: int) -> tuple[Path | None, str]:
    """Validate that `path` points to an existing regular file with no symlink leaf or ancestor."""
    try:
        p = Path(os.path.abspath(os.path.expanduser(str(path))))
        lst = os.lstat(str(p))
    except OSError as exc:
        return (None, f"stat_failed:{type(exc).__name__}")
    if stat.S_ISLNK(lst.st_mode):
        return (None, "symlink_rejected")
    cur = p.parent
    while True:
        try:
            anc_st = os.lstat(str(cur))
        except OSError as exc:
            return (None, f"ancestor_stat_failed:{type(exc).__name__}")
        if stat.S_ISLNK(anc_st.st_mode):
            return (None, "ancestor_symlink_rejected")
        if cur.parent == cur:
            break
        cur = cur.parent
    if not stat.S_ISREG(lst.st_mode):
        return (None, "not_regular_file")
    if lst.st_size > max_file_bytes:
        return (None, f"file_too_large:{lst.st_size}>{max_file_bytes}")
    return (p, "")


def _validate_image_batch(
    image_paths: list[Path],
    *,
    max_pages: int,
    max_file_bytes: int,
) -> tuple[list[Path], list[str], bool]:
    """Validate and cap a batch of image paths. Returns `(valid_paths, errors, truncated)`."""
    eff_max_pages = max(0, int(max_pages))
    truncated = len(image_paths) > eff_max_pages
    errors: list[str] = []
    if truncated:
        errors.append(f"page_cap_exceeded:{len(image_paths)}>{eff_max_pages}")
    valid: list[Path] = []
    for raw_p in image_paths[:eff_max_pages]:
        validated, err = _validate_regular_file(raw_p, max_file_bytes=max_file_bytes)
        if validated is None:
            errors.append(f"{Path(raw_p).name}:{err}")
        else:
            valid.append(validated)
    return (valid, errors, truncated)


def _incomplete_ocr_response(
    *,
    backend: str,
    status: str,
    available: bool,
    languages: list[str] | None = None,
    results: list[dict[str, Any]] | None = None,
    text: str = "",
    pages_requested: int = 0,
    truncated: bool = False,
    errors: list[str] | None = None,
) -> dict[str, Any]:
    res_list = list(results or [])
    return {
        "backend": backend,
        "status": status,
        "available": bool(available),
        "languages": list(languages or []),
        "results": res_list,
        "text": text,
        "pages_processed": sum(1 for r in res_list if r.get("ok")),
        "pages_requested": int(pages_requested),
        "truncated": bool(truncated),
        "analysis_incomplete": True,
        "errors": list(errors or []),
    }


def detect_ocr_backends() -> dict[str, Any]:
    """Detect availability of WinRT OCR, Tesseract CLI, and `pdftoppm`. Never raises."""
    winrt_info: dict[str, Any] = {"available": False, "executable": None, "languages": [], "error": ""}
    ps_exe = _find_powershell_exe()
    if ps_exe:
        winrt_info["executable"] = ps_exe
        try:
            proc = subprocess.run(
                [ps_exe, "-NoProfile", "-NonInteractive", "-Command", _STATIC_WINRT_DETECT_SCRIPT],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8.0,
                shell=False,
                check=False,
            )
            stdout = (proc.stdout or "").strip()
            if stdout:
                data = json.loads(stdout.splitlines()[-1])
                if isinstance(data, dict):
                    winrt_info["available"] = bool(data.get("available"))
                    winrt_info["languages"] = [str(x) for x in (data.get("languages") or [])]
                    winrt_info["error"] = str(data.get("error") or "")
            else:
                winrt_info["error"] = (proc.stderr or "empty_output").strip()[:200]
        except Exception as exc:
            winrt_info["error"] = f"{type(exc).__name__}: {exc}"[:200]
    else:
        winrt_info["error"] = "non_windows" if os.name != "nt" else "powershell_not_found"

    tess_info: dict[str, Any] = {"available": False, "executable": None, "languages": [], "error": ""}
    tess_exe = shutil.which("tesseract")
    if tess_exe:
        tess_info["executable"] = tess_exe
        tess_info["available"] = True
        try:
            proc = subprocess.run(
                [tess_exe, "--list-langs"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=5.0,
                shell=False,
                check=False,
            )
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}"
            langs: list[str] = []
            for line in combined.splitlines():
                tok = line.strip()
                if not tok or tok.lower().startswith("list of available languages"):
                    continue
                if re.fullmatch(r"[A-Za-z0-9_.\-]{2,32}", tok):
                    langs.append(tok)
            tess_info["languages"] = langs
            if not langs and proc.returncode != 0:
                tess_info["error"] = f"exit_{proc.returncode}"
        except Exception as exc:
            tess_info["error"] = f"{type(exc).__name__}: {exc}"[:200]
    else:
        tess_info["error"] = "tesseract_not_found"

    pdftoppm_exe = shutil.which("pdftoppm")
    pdftoppm_info: dict[str, Any] = {
        "available": bool(pdftoppm_exe),
        "executable": pdftoppm_exe,
    }

    return {
        "winrt": winrt_info,
        "tesseract": tess_info,
        "pdftoppm": pdftoppm_info,
        "any_ocr_available": bool(winrt_info["available"] or tess_info["available"]),
    }


def extract_text_via_winrt_batch(
    image_paths: list[Path],
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Run offline Windows WinRT OCR on a batch of images in a SINGLE PowerShell process.

    File paths are serialized to JSON and passed strictly via `stdin`; they are never
    interpolated into PowerShell `-Command`.
    """
    valid_paths, val_errors, truncated = _validate_image_batch(
        image_paths, max_pages=max_pages, max_file_bytes=max_file_bytes
    )
    ps_exe = _find_powershell_exe()
    if not ps_exe:
        return _incomplete_ocr_response(
            backend="winrt",
            status="unavailable",
            available=False,
            pages_requested=len(image_paths),
            truncated=truncated,
            errors=val_errors + (["non_windows"] if os.name != "nt" else ["powershell_not_found"]),
        )
    if not valid_paths:
        return _incomplete_ocr_response(
            backend="winrt",
            status="incomplete",
            available=True,
            pages_requested=len(image_paths),
            truncated=truncated,
            errors=val_errors or ["no_valid_images"],
        )

    stdin_payload = json.dumps([str(p) for p in valid_paths], ensure_ascii=False)
    try:
        proc = subprocess.run(
            [ps_exe, "-NoProfile", "-NonInteractive", "-Command", _STATIC_WINRT_BATCH_SCRIPT],
            input=stdin_payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(0.5, float(timeout_seconds)),
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return _incomplete_ocr_response(
            backend="winrt",
            status="incomplete",
            available=True,
            pages_requested=len(image_paths),
            truncated=truncated,
            errors=val_errors + [f"winrt_timeout_after_{timeout_seconds}s"],
        )
    except OSError as exc:
        return _incomplete_ocr_response(
            backend="winrt",
            status="unavailable",
            available=False,
            pages_requested=len(image_paths),
            truncated=truncated,
            errors=val_errors + [f"winrt_exec_error:{type(exc).__name__}"],
        )

    raw_stdout = proc.stdout or ""
    output_truncated = len(raw_stdout.encode("utf-8", errors="replace")) > MAX_OCR_OUTPUT_BYTES
    if output_truncated:
        return _incomplete_ocr_response(
            backend="winrt",
            status="incomplete",
            available=True,
            pages_requested=len(image_paths),
            truncated=True,
            errors=val_errors + ["winrt_output_exceeded_cap"],
        )

    lines = [ln.strip() for ln in raw_stdout.splitlines() if ln.strip()]
    if not lines:
        stderr_note = (proc.stderr or "").strip()[:200]
        return _incomplete_ocr_response(
            backend="winrt",
            status="incomplete",
            available=False,
            pages_requested=len(image_paths),
            truncated=truncated,
            errors=val_errors + [f"winrt_empty_output:{stderr_note or proc.returncode}"],
        )

    try:
        parsed = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        return _incomplete_ocr_response(
            backend="winrt",
            status="incomplete",
            available=False,
            pages_requested=len(image_paths),
            truncated=truncated,
            errors=val_errors + [f"winrt_invalid_json:{exc}"],
        )

    if not isinstance(parsed, dict):
        return _incomplete_ocr_response(
            backend="winrt",
            status="incomplete",
            available=False,
            pages_requested=len(image_paths),
            truncated=truncated,
            errors=val_errors + ["winrt_non_object_json"],
        )

    languages = [str(x) for x in (parsed.get("languages") or [])]
    available = bool(parsed.get("available"))
    raw_results = parsed.get("results") or []
    results: list[dict[str, Any]] = []
    texts: list[str] = []
    errors = list(val_errors) + [str(e) for e in (parsed.get("errors") or []) if str(e).strip()]

    if isinstance(raw_results, list):
        for item in raw_results:
            if not isinstance(item, dict):
                continue
            ok = bool(item.get("ok"))
            txt = str(item.get("text") or "")
            err = str(item.get("error") or "")
            results.append({"path": str(item.get("path") or ""), "ok": ok, "text": txt, "error": err})
            if txt.strip():
                texts.append(txt.strip())
            if not ok and err and f"{item.get('path')}: {err}" not in errors:
                errors.append(f"{Path(str(item.get('path') or '')).name}: {err}")

    if not languages and "winrt_no_language_packs" not in errors:
        errors.append("winrt_no_language_packs")
    if proc.returncode != 0 and not errors:
        errors.append(f"winrt_exit_{proc.returncode}")

    joined_text = "\n".join(texts)
    if len(joined_text.encode("utf-8", errors="replace")) > MAX_OCR_OUTPUT_BYTES:
        joined_text = joined_text[: MAX_OCR_OUTPUT_BYTES // 2]
        truncated = True
        errors.append("ocr_text_truncated")

    page_failed = any(not r.get("ok") for r in results) or len(results) < len(valid_paths)
    incomplete = bool(
        (not available)
        or (not languages)
        or truncated
        or page_failed
        or (proc.returncode != 0)
        or bool(errors)
    )
    status = "incomplete" if incomplete else "ok"
    if not available and not results and not languages:
        status = "incomplete" if "winrt_no_language_packs" in errors else "unavailable"

    return {
        "backend": "winrt",
        "status": status,
        "available": available,
        "languages": languages,
        "results": results,
        "text": joined_text,
        "pages_processed": sum(1 for r in results if r.get("ok")),
        "pages_requested": len(image_paths),
        "truncated": truncated,
        "analysis_incomplete": incomplete,
        "errors": errors,
    }


def extract_text_via_tesseract_batch(
    image_paths: list[Path],
    *,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> dict[str, Any]:
    """Run offline Tesseract OCR across a bounded batch of images (`shell=False`)."""
    valid_paths, val_errors, truncated = _validate_image_batch(
        image_paths, max_pages=max_pages, max_file_bytes=max_file_bytes
    )
    tess_exe = shutil.which("tesseract")
    if not tess_exe:
        return _incomplete_ocr_response(
            backend="tesseract",
            status="unavailable",
            available=False,
            pages_requested=len(image_paths),
            truncated=truncated,
            errors=val_errors + ["tesseract_not_found"],
        )
    if not valid_paths:
        return _incomplete_ocr_response(
            backend="tesseract",
            status="incomplete",
            available=True,
            pages_requested=len(image_paths),
            truncated=truncated,
            errors=val_errors or ["no_valid_images"],
        )

    deadline = time.monotonic() + max(0.5, float(timeout_seconds))
    results: list[dict[str, Any]] = []
    texts: list[str] = []
    errors = list(val_errors)
    total_bytes = 0
    timed_out = False

    for p in valid_paths:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            errors.append(f"tesseract_timeout_after_{timeout_seconds}s")
            results.append({"path": str(p), "ok": False, "text": "", "error": "timeout"})
            break
        try:
            abs_p = os.path.abspath(str(p))
            proc = subprocess.run(
                [tess_exe, abs_p, "stdout"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=remaining,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired:
            timed_out = True
            errors.append(f"{p.name}:timeout")
            results.append({"path": str(p), "ok": False, "text": "", "error": "timeout"})
            break
        except OSError as exc:
            errors.append(f"{p.name}:{type(exc).__name__}")
            results.append({"path": str(p), "ok": False, "text": "", "error": str(exc)})
            continue

        out_text = proc.stdout or ""
        out_bytes = len(out_text.encode("utf-8", errors="replace"))
        if total_bytes + out_bytes > MAX_OCR_OUTPUT_BYTES:
            keep = max(0, MAX_OCR_OUTPUT_BYTES - total_bytes)
            out_text = out_text[:keep]
            total_bytes = MAX_OCR_OUTPUT_BYTES
            truncated = True
            errors.append("tesseract_output_exceeded_cap")
            results.append({"path": str(p), "ok": True, "text": out_text, "error": "output_truncated"})
            if out_text.strip():
                texts.append(out_text.strip())
            break

        total_bytes += out_bytes
        if proc.returncode == 0:
            results.append({"path": str(p), "ok": True, "text": out_text, "error": ""})
            if out_text.strip():
                texts.append(out_text.strip())
        else:
            err_msg = (proc.stderr or f"exit_{proc.returncode}").strip()[:200]
            errors.append(f"{p.name}:{err_msg}")
            results.append({"path": str(p), "ok": False, "text": "", "error": err_msg})

    incomplete = bool(
        truncated
        or timed_out
        or bool(errors)
        or any(not r.get("ok") for r in results)
        or len(results) < len(valid_paths)
    )
    return {
        "backend": "tesseract",
        "status": "incomplete" if incomplete else "ok",
        "available": True,
        "languages": [],
        "results": results,
        "text": "\n".join(texts),
        "pages_processed": sum(1 for r in results if r.get("ok")),
        "pages_requested": len(image_paths),
        "truncated": truncated,
        "analysis_incomplete": incomplete,
        "errors": errors,
    }


def _count_pdf_pages_approx(data: bytes) -> int:
    return len(_PDF_PAGE_OBJ_RE.findall(data))


def _extract_embedded_jpegs_from_bytes(data: bytes, out_dir: Path, *, max_pages: int) -> tuple[list[Path], bool]:
    """Stdlib fallback extractor for embedded JPEG streams inside raw PDF bytes."""
    jpegs: list[bytes] = []
    truncated = False
    total_jpeg_bytes = 0

    def _scan_region(blob: bytes) -> None:
        nonlocal truncated, total_jpeg_bytes
        pos = 0
        while pos < len(blob):
            m = _JPEG_SOI_RE.search(blob, pos)
            if m is None:
                break
            start = m.start()
            end_idx = blob.find(b"\xff\xd9", start + 3)
            if end_idx == -1:
                break
            cand_len = (end_idx + 2) - start
            if cand_len >= 6:
                if len(jpegs) >= max_pages:
                    truncated = True
                    return
                if cand_len > MAX_JPEG_BYTES_PER_PAGE or total_jpeg_bytes + cand_len > MAX_TOTAL_EXTRACTED_JPEG_BYTES:
                    truncated = True
                    pos = end_idx + 2
                    continue
                jpegs.append(blob[start : end_idx + 2])
                total_jpeg_bytes += cand_len
            pos = end_idx + 2

    # Prefer PDF stream bodies first to avoid matching incidental header/trailer bytes.
    for sm in _PDF_STREAM_RE.finditer(data):
        if truncated:
            break
        _scan_region(sm.group(1))
    if not jpegs and not truncated:
        _scan_region(data)

    out_paths: list[Path] = []
    for idx, jpg in enumerate(jpegs, start=1):
        out_path = out_dir / f"embedded_{idx:03d}.jpg"
        out_path.write_bytes(jpg)
        out_paths.append(out_path)

    return (out_paths, truncated)


def extract_pdf_embedded_images_bounded(
    pdf_path: Path,
    out_dir: Path,
    *,
    max_pages: int = DEFAULT_MAX_PAGES,
    max_file_bytes: int = MAX_PDF_SCAN_BYTES,
) -> tuple[list[Path], bool]:
    """Extract bounded page images from a PDF using `pdftoppm` or stdlib JPEG fallback.

    Returns `(extracted_image_paths, truncated_or_incomplete)`.
    """
    eff_max_pages = max(0, int(max_pages))
    if eff_max_pages == 0:
        return ([], True)

    eff_max_bytes = min(max(0, int(max_file_bytes)), MAX_PDF_SCAN_BYTES)
    valid_pdf, err = _validate_regular_file(pdf_path, max_file_bytes=eff_max_bytes)
    if valid_pdf is None:
        return ([], True)

    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        raw_pdf = valid_pdf.read_bytes()
    except OSError:
        return ([], True)

    approx_pages = _count_pdf_pages_approx(raw_pdf)
    truncated_or_incomplete = False

    pdftoppm_exe = shutil.which("pdftoppm")
    if pdftoppm_exe:
        prefix = out_dir / "page"
        try:
            proc = subprocess.run(
                [pdftoppm_exe, "-png", "-f", "1", "-l", str(eff_max_pages), "--", str(valid_pdf), str(prefix)],
                capture_output=True,
                text=True,
                timeout=DEFAULT_TIMEOUT_SECONDS,
                shell=False,
                check=False,
            )
            rendered = sorted(out_dir.glob("page-*.png"))
            if len(rendered) > eff_max_pages:
                rendered = rendered[:eff_max_pages]
                truncated_or_incomplete = True
            if approx_pages > eff_max_pages:
                truncated_or_incomplete = True
            if proc.returncode != 0:
                truncated_or_incomplete = True
            if rendered:
                return (rendered, truncated_or_incomplete)
        except (subprocess.TimeoutExpired, OSError):
            truncated_or_incomplete = True

    embedded, emb_truncated = _extract_embedded_jpegs_from_bytes(raw_pdf, out_dir, max_pages=eff_max_pages)
    if emb_truncated or approx_pages > eff_max_pages or not embedded:
        truncated_or_incomplete = True
    return (embedded, truncated_or_incomplete)


def _is_ocr_enabled(enable_ocr: bool | None) -> bool:
    if enable_ocr is not None:
        return bool(enable_ocr)
    return os.environ.get("LUMIEL_ENABLE_OCR", "").strip().lower() in ("1", "true", "yes", "on")


def _run_batch_ocr_with_fallback(
    image_paths: list[Path],
    *,
    timeout_seconds: float,
    max_pages: int,
    max_file_bytes: int,
    winrt_runner: OcrRunner | None,
    tesseract_runner: OcrRunner | None,
) -> dict[str, Any]:
    winrt_res: dict[str, Any] | None = None
    if winrt_runner is not None or os.name == "nt":
        fn = winrt_runner or extract_text_via_winrt_batch
        winrt_res = fn(
            image_paths,
            timeout_seconds=timeout_seconds,
            max_pages=max_pages,
            max_file_bytes=max_file_bytes,
        )
        if winrt_res.get("status") == "ok" and not winrt_res.get("analysis_incomplete"):
            return winrt_res

    tess_fn = tesseract_runner or extract_text_via_tesseract_batch
    tess_res = tess_fn(
        image_paths,
        timeout_seconds=timeout_seconds,
        max_pages=max_pages,
        max_file_bytes=max_file_bytes,
    )
    if tess_res.get("status") == "ok" and not tess_res.get("analysis_incomplete"):
        if winrt_res is not None:
            merged = dict(tess_res)
            merged["fallback_from"] = "winrt"
            merged["primary_errors"] = list(winrt_res.get("errors") or [])
            return merged
        return tess_res

    # Combine errors & preserve any partial text when both backends fail or are incomplete.
    if winrt_res is not None:
        combined_errors = list(winrt_res.get("errors") or []) + [
            f"fallback_tesseract:{e}" for e in (tess_res.get("errors") or [])
        ]
        chosen_text = str(winrt_res.get("text") or "") or str(tess_res.get("text") or "")
        chosen_results = list(winrt_res.get("results") or []) or list(tess_res.get("results") or [])
        both_unavail = (
            winrt_res.get("status") == "unavailable" and tess_res.get("status") == "unavailable"
        )
        return {
            "backend": f"{winrt_res.get('backend', 'winrt')}+{tess_res.get('backend', 'tesseract')}",
            "status": "unavailable" if both_unavail else "incomplete",
            "available": bool(winrt_res.get("available") or tess_res.get("available")),
            "languages": list(winrt_res.get("languages") or []) + list(tess_res.get("languages") or []),
            "results": chosen_results,
            "text": chosen_text,
            "pages_processed": max(
                int(winrt_res.get("pages_processed") or 0),
                int(tess_res.get("pages_processed") or 0),
            ),
            "pages_requested": len(image_paths),
            "truncated": bool(winrt_res.get("truncated") or tess_res.get("truncated")),
            "analysis_incomplete": True,
            "errors": combined_errors,
            "fallback_from": "winrt",
        }

    return tess_res


def _optional_layer3_findings(ocr_text: str) -> list[Finding]:
    """Run optional Layer-3 ONNX scoring strictly when `LUMIEL_ONNX_MODEL_PATH` is configured."""
    if not ocr_text.strip():
        return []
    if not (os.environ.get("LUMIEL_ONNX_MODEL_PATH") or "").strip():
        return []
    try:
        from . import ml_bridge

        l3 = ml_bridge.scan_text_hybrid_optional_onnx(ocr_text)
    except Exception:
        return []
    verdict = str((l3 or {}).get("verdict") or "SKIP")
    if verdict == "BLOCK":
        return [
            Finding(
                "ocr_layer3_onnx_injection",
                "high",
                "image_ocr_onnx",
                f"Layer-3 ONNX flagged OCR text (mode={l3.get('mode', 'onnx')})",
                1,
            )
        ]
    if verdict == "WARN":
        return [
            Finding(
                "ocr_layer3_onnx_warn",
                "medium",
                "image_ocr_onnx",
                f"Layer-3 ONNX warning on OCR text (mode={l3.get('mode', 'onnx')})",
                1,
            )
        ]
    return []


def _rejected_input_result(
    path: Path,
    *,
    source_type: str,
    ocr_enabled: bool,
    error_reason: str,
) -> ScanResult:
    """Fail-closed WARN result returned when input fails pre-read validation."""
    finding = Finding(
        "ocr_analysis_incomplete",
        "medium",
        "ocr",
        f"Input rejected before scan ({error_reason})",
        1,
    )
    return ScanResult(
        verdict="WARN",
        source_type=source_type,
        findings=[finding],
        sanitized_text="",
        stats={
            "file": path.name,
            "ocr_enabled": ocr_enabled,
            "ocr_status": "invalid_input",
            "ocr_backend": "none",
            "ocr_languages": [],
            "ocr_pages_processed": 0,
            "ocr_truncated": False,
            "ocr_errors": [error_reason],
            "ocr_text_chars": 0,
            "analysis_incomplete": True,
            "high_findings": 0,
            "medium_findings": 1,
        },
    )


def _pdf_image_xobject_status(raw_pdf: bytes) -> tuple[bool, bool]:
    """Return `(has_image_xobject, has_non_jpeg_image_filter)` on raw PDF bytes.

    Uses a 4096 B object-dictionary window bounded by `<<`/`endobj`/`stream` and flags
    any `/Subtype /Image` that lacks `/DCTDecode` (covers non-JPEG filters at >512 B
    as well as uncompressed raw bitmaps with no `/Filter`).
    """
    has_img = False
    has_non_jpeg = False
    for m in _PDF_IMAGE_XOBJ_RE.finditer(raw_pdf):
        has_img = True
        search_start = max(0, m.start() - 4096)
        search_end = min(len(raw_pdf), m.end() + 4096)
        obj_start = raw_pdf.rfind(b"<<", search_start, m.start())
        endobj_before = raw_pdf.rfind(b"endobj", search_start, m.start())
        win_start = obj_start if (obj_start != -1 and obj_start > endobj_before) else (endobj_before + 6 if endobj_before != -1 else search_start)
        stream_after = raw_pdf.find(b"stream", m.end(), search_end)
        endobj_after = raw_pdf.find(b"endobj", m.end(), search_end)
        ends = [e for e in (stream_after, endobj_after) if e != -1]
        win_end = min(ends) if ends else search_end
        obj_dict = raw_pdf[win_start:win_end]
        if _PDF_NON_JPEG_IMAGE_FILTER_RE.search(obj_dict) or (b"/DCTDecode" not in obj_dict):
            has_non_jpeg = True
            break
    return (has_img, has_non_jpeg)


def _merge_with_ocr_result(
    base_res: ScanResult,
    *,
    target_path: Path,
    source_type: str,
    store_path: str | Path | None,
    key_path: str | Path | None = None,
    ocr_enabled: bool,
    ocr_res: dict[str, Any],
    force_incomplete: bool = False,
    extra_errors: list[str] | None = None,
    meta_text: str = "",
    extra_findings: list[Finding] | None = None,
) -> ScanResult:
    ocr_text = str(ocr_res.get("text") or "")
    ocr_status = str(ocr_res.get("status") or "unavailable")
    ocr_backend = str(ocr_res.get("backend") or "none")
    ocr_languages = [str(x) for x in (ocr_res.get("languages") or [])]
    ocr_truncated = bool(ocr_res.get("truncated", False))
    ocr_pages_processed = int(ocr_res.get("pages_processed") or 0)
    ocr_errors = list(ocr_res.get("errors") or []) + list(extra_errors or [])
    ocr_incomplete = bool(force_incomplete or ocr_res.get("analysis_incomplete", False))

    findings = list(base_res.findings)
    if extra_findings:
        findings.extend(extra_findings)

    # Always record the actual file bytes SHA-256 even when OCR fails or returns empty text.
    if store_path:
        file_origin = "pdf" if source_type == "pdf" else "image"
        record_untrusted_artifact(
            target_path,
            origin_kind=file_origin,
            content=None,
            store_path=store_path,
            key_path=key_path,
        )
        # Store OCR text shingles under a distinct `#ocr` key so file byte SHA-256 is never overwritten.
        if ocr_text.strip():
            record_untrusted_artifact(
                f"{target_path}#ocr",
                origin_kind="image_ocr",
                content=ocr_text,
                store_path=store_path,
                key_path=key_path,
                derived_from=[str(target_path)],
            )

    if ocr_text.strip():
        ocr_scan = scan_segments("", [("image_ocr", ocr_text)], source_type=source_type)
        findings.extend(ocr_scan.findings)
        findings.extend(_optional_layer3_findings(ocr_text))

        # Cross-channel split detection (forward AND reversed orders: filename/meta/OCR)
        filename_clean = re.sub(r"[_.\-]+", " ", target_path.stem).strip()
        meta_clean = meta_text.strip()
        ocr_clean = ocr_text.strip()
        seen_split: set[str] = set()
        cross_candidates: list[tuple[str, str]] = []
        if filename_clean:
            cross_candidates.append(("ocr_cross_filename", f"{filename_clean} {ocr_clean}"))
            cross_candidates.append(("ocr_cross_filename_rev", f"{ocr_clean} {filename_clean}"))
        if meta_clean:
            cross_candidates.append(("ocr_cross_metadata", f"{meta_clean} {ocr_clean}"))
            cross_candidates.append(("ocr_cross_metadata_rev", f"{ocr_clean} {meta_clean}"))
        if filename_clean and meta_clean:
            cross_candidates.append(("ocr_cross_all", f"{filename_clean} {meta_clean} {ocr_clean}"))
            cross_candidates.append(("ocr_cross_all_rev", f"{ocr_clean} {meta_clean} {filename_clean}"))
        existing_rules = {(f.rule, f.severity) for f in findings}
        for label, stitched in cross_candidates:
            if stitched in seen_split:
                continue
            seen_split.add(stitched)
            split_scan = scan_segments("", [(label, stitched)], source_type=source_type)
            for sf in split_scan.findings:
                key = (sf.rule, sf.severity)
                if key not in existing_rules:
                    existing_rules.add(key)
                    findings.append(sf)

    if ocr_incomplete:
        detail_parts = [f"status={ocr_status}", f"backend={ocr_backend}"]
        if ocr_truncated:
            detail_parts.append("truncated=true")
        if ocr_errors:
            detail_parts.append("errors=" + "; ".join(str(e)[:80] for e in ocr_errors[:3]))
        findings.append(
            Finding(
                "ocr_analysis_incomplete",
                "medium",
                "ocr",
                "OCR analysis incomplete (" + ", ".join(detail_parts) + ")",
                1,
            )
        )

    verdict = _decide_verdict(findings)
    if base_res.verdict == "BLOCK":
        verdict = "BLOCK"
    elif ocr_incomplete and verdict == "ALLOW":
        verdict = "WARN"

    stats = dict(base_res.stats)
    stats.update(
        {
            "ocr_enabled": ocr_enabled,
            "ocr_status": ocr_status,
            "ocr_backend": ocr_backend,
            "ocr_languages": ocr_languages,
            "ocr_pages_processed": ocr_pages_processed,
            "ocr_truncated": ocr_truncated,
            "ocr_errors": ocr_errors[:10],
            "ocr_text_chars": len(ocr_text),
            "analysis_incomplete": bool(base_res.stats.get("analysis_incomplete", False) or ocr_incomplete),
            "high_findings": sum(1 for f in findings if f.severity == "high"),
            "medium_findings": sum(1 for f in findings if f.severity == "medium"),
        }
    )
    if ocr_res.get("fallback_from"):
        stats["ocr_fallback_from"] = str(ocr_res["fallback_from"])

    return ScanResult(
        verdict=verdict,
        source_type=base_res.source_type,
        findings=findings,
        sanitized_text=base_res.sanitized_text,
        stats=stats,
    )


def scan_image_with_optional_ocr(
    path: str | Path,
    *,
    enable_ocr: bool | None = None,
    store_path: str | Path | None = None,
    key_path: str | Path | None = None,
    max_pages: int = DEFAULT_MAX_PAGES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    winrt_runner: OcrRunner | None = None,
    tesseract_runner: OcrRunner | None = None,
) -> ScanResult:
    """Scan an image's metadata/EOF plus optional offline OCR (WinRT with Tesseract fallback)."""
    p = Path(path)
    ocr_on = _is_ocr_enabled(enable_ocr)
    valid_p, val_err = _validate_regular_file(p, max_file_bytes=max_file_bytes)
    if valid_p is None:
        return _rejected_input_result(p, source_type="image", ocr_enabled=ocr_on, error_reason=val_err)
    try:
        base_res = scan_image_file(valid_p, max_bytes=max_file_bytes)
        raw_img = valid_p.read_bytes()
        img_meta_segs = _extract_image_hidden_segments(raw_img, filename=valid_p.name, truncation_findings=[])
        img_meta_text = " ".join(
            seg for src, seg in img_meta_segs if seg and not src.startswith("image_filename")
        )[:8000]
    except (OSError, ValueError) as exc:
        return _rejected_input_result(p, source_type="image", ocr_enabled=ocr_on, error_reason=f"read_error:{type(exc).__name__}")
    if not ocr_on:
        disabled_res = _incomplete_ocr_response(
            backend="none",
            status="disabled",
            available=False,
            pages_requested=1,
            errors=["ocr_disabled"],
        )
        return _merge_with_ocr_result(
            base_res,
            target_path=valid_p,
            source_type="image",
            store_path=store_path,
            key_path=key_path,
            ocr_enabled=False,
            ocr_res=disabled_res,
            force_incomplete=True,
            meta_text=img_meta_text,
        )

    ocr_res = _run_batch_ocr_with_fallback(
        [valid_p],
        timeout_seconds=timeout_seconds,
        max_pages=max_pages,
        max_file_bytes=max_file_bytes,
        winrt_runner=winrt_runner,
        tesseract_runner=tesseract_runner,
    )
    return _merge_with_ocr_result(
        base_res,
        target_path=valid_p,
        source_type="image",
        store_path=store_path,
        key_path=key_path,
        ocr_enabled=True,
        ocr_res=ocr_res,
        meta_text=img_meta_text,
    )


def scan_pdf_with_optional_ocr(
    path: str | Path,
    *,
    enable_ocr: bool | None = None,
    store_path: str | Path | None = None,
    key_path: str | Path | None = None,
    max_pages: int = DEFAULT_MAX_PAGES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    winrt_runner: OcrRunner | None = None,
    tesseract_runner: OcrRunner | None = None,
) -> ScanResult:
    """Scan a PDF plus optional bounded batch OCR on image-only PDFs or embedded page images."""
    p = Path(path)
    ocr_on = _is_ocr_enabled(enable_ocr)
    eff_pdf_max = min(max(0, int(max_file_bytes)), MAX_PDF_SCAN_BYTES)
    valid_p, val_err = _validate_regular_file(p, max_file_bytes=eff_pdf_max)
    if valid_p is None:
        return _rejected_input_result(p, source_type="pdf", ocr_enabled=ocr_on, error_reason=val_err)
    try:
        base_res = scan_pdf_file(valid_p, max_bytes=eff_pdf_max)
        raw_pdf_bytes = valid_p.read_bytes()[:eff_pdf_max]
    except (OSError, ValueError) as exc:
        return _rejected_input_result(p, source_type="pdf", ocr_enabled=ocr_on, error_reason=f"read_error:{type(exc).__name__}")
    has_image_xobj, has_non_jpeg_img_filter = _pdf_image_xobject_status(raw_pdf_bytes)
    is_image_only = (
        int(base_res.stats.get("visible_chars", 0)) == 0
        and int(base_res.stats.get("hidden_segments_checked", 0)) == 0
        and not base_res.sanitized_text.strip()
    )

    if not ocr_on:
        if is_image_only or has_image_xobj:
            disabled_res = _incomplete_ocr_response(
                backend="none",
                status="disabled",
                available=False,
                pages_requested=0,
                errors=["pdf_uninspected_embedded_image" if has_image_xobj else "image_only_pdf_ocr_disabled"],
            )
            extra_f = (
                [
                    Finding(
                        "pdf_uninspected_embedded_image",
                        "medium",
                        "pdf_ocr",
                        "PDF contains embedded /Subtype /Image object(s) not inspected with OCR.",
                        1,
                    )
                ]
                if has_image_xobj
                else []
            )
            return _merge_with_ocr_result(
                base_res,
                target_path=valid_p,
                source_type="pdf",
                store_path=store_path,
                key_path=key_path,
                ocr_enabled=False,
                ocr_res=disabled_res,
                force_incomplete=True,
                extra_findings=extra_f,
            )
        if store_path:
            record_untrusted_artifact(
                valid_p,
                origin_kind="pdf",
                content=None,
                store_path=store_path,
                key_path=key_path,
            )
        stats = dict(base_res.stats)
        stats["ocr_enabled"] = False
        stats["ocr_status"] = "skipped_text_pdf"
        return ScanResult(
            verdict=base_res.verdict,
            source_type=base_res.source_type,
            findings=list(base_res.findings),
            sanitized_text=base_res.sanitized_text,
            stats=stats,
        )

    pdftoppm_available = bool(shutil.which("pdftoppm"))
    extra_pdf_findings: list[Finding] = []
    non_jpeg_incomplete = bool(has_non_jpeg_img_filter and not pdftoppm_available)
    if non_jpeg_incomplete:
        extra_pdf_findings.append(
            Finding(
                "pdf_uninspected_embedded_image",
                "medium",
                "pdf_ocr",
                "PDF contains non-JPEG embedded image filter(s) (FlateDecode/JBIG2Decode/CCITTFaxDecode/JPXDecode) without pdftoppm.",
                1,
            )
        )

    with tempfile.TemporaryDirectory(prefix="lumiel_pdf_ocr_") as tmp_dir:
        extracted_imgs, extract_incomplete = extract_pdf_embedded_images_bounded(
            valid_p, Path(tmp_dir), max_pages=max_pages, max_file_bytes=eff_pdf_max
        )
        if not extracted_imgs:
            no_img_res = _incomplete_ocr_response(
                backend="none",
                status="no_images_extracted",
                available=False,
                pages_requested=0,
                truncated=extract_incomplete,
                errors=["pdf_no_images_extracted"],
            )
            return _merge_with_ocr_result(
                base_res,
                target_path=valid_p,
                source_type="pdf",
                store_path=store_path,
                key_path=key_path,
                ocr_enabled=True,
                ocr_res=no_img_res,
                force_incomplete=True,
                extra_findings=extra_pdf_findings,
            )

        # Process ALL extracted pages/images in ONE batch call.
        ocr_res = _run_batch_ocr_with_fallback(
            extracted_imgs,
            timeout_seconds=timeout_seconds,
            max_pages=max_pages,
            max_file_bytes=max_file_bytes,
            winrt_runner=winrt_runner,
            tesseract_runner=tesseract_runner,
        )
        extra_errs = []
        if extract_incomplete:
            extra_errs.append("pdf_image_extraction_incomplete_or_truncated")
        if non_jpeg_incomplete:
            extra_errs.append("pdf_non_jpeg_embedded_image_uninspected")
        return _merge_with_ocr_result(
            base_res,
            target_path=valid_p,
            source_type="pdf",
            store_path=store_path,
            key_path=key_path,
            ocr_enabled=True,
            ocr_res=ocr_res,
            force_incomplete=bool(extract_incomplete or non_jpeg_incomplete),
            extra_errors=extra_errs,
            extra_findings=extra_pdf_findings,
        )
