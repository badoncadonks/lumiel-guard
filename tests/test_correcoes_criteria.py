"""TDD verification suite for the 7 hardening criteria on branch 'correcoes'.

Every criterion is proven by tests written BEFORE the corresponding fix (red -> green)
plus adversarial bypass attempts.
"""

from __future__ import annotations

import io
import json
import hashlib
import os
import re
from pathlib import Path
import struct
import tempfile
import tracemalloc
import unittest
from unittest import mock
import zipfile
import zlib

from integrations.pretool_hook import check_tool_event
from lumiel_guard import (
    evaluate_tool_action,
    generate_signing_key,
    new_session_state,
    pin_mcp_schema,
    scan_archive_bytes,
    scan_image_bytes,
    scan_office_bytes,
    scan_pdf_bytes,
    sign_file,
    verify_file,
    verify_mcp_pin,
)
from lumiel_guard.session_guard import mark_session_tainted, save_session_state
from lumiel_guard.trust_signing import (
    TRUSTED_SIGNED,
    UNTRUSTED_MODIFIED,
    VERIFICATION_ERROR,
    _canonical_path,
)


class TestCriterion1WholeManifestAuth(unittest.TestCase):
    """Criterion 1: Whole-manifest HMAC authentication + fail-closed missing manifest."""

    def test_c1_removed_entry_or_emptied_manifest_blocks_instead_of_downgrading(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "signing.key"
            man_p = root / "manifest.json"
            claude_md = root / "CLAUDE.md"
            other_md = root / "AGENTS.md"
            claude_md.write_text("# Trusted Claude rules\n", encoding="utf-8")
            other_md.write_text("# Trusted Agents rules\n", encoding="utf-8")

            generate_signing_key(key_p)
            sign_file(claude_md, key_path=key_p, manifest_path=man_p)
            sign_file(other_md, key_path=key_p, manifest_path=man_p)

            # Verify whole-manifest HMAC field is present on disk
            man_raw = json.loads(man_p.read_text(encoding="utf-8"))
            self.assertIn("manifest_hmac", man_raw)
            self.assertTrue(isinstance(man_raw["manifest_hmac"], str) and len(man_raw["manifest_hmac"]) == 64)

            # Attack 1: Attacker removes CLAUDE.md entry from manifest and tampers with CLAUDE.md
            del man_raw["files"][_canonical_path(claude_md)]
            man_p.write_text(json.dumps(man_raw, indent=2), encoding="utf-8")
            claude_md.write_text("# Poisoned rules\n", encoding="utf-8")

            vres_removed = verify_file(claude_md, key_path=key_p, manifest_path=man_p)
            self.assertEqual(vres_removed["verdict"], "BLOCK", f"Removed entry downgraded to {vres_removed}")
            self.assertEqual(vres_removed["status"], UNTRUSTED_MODIFIED)

            # Even untouched AGENTS.md MUST BLOCK because whole manifest was tampered!
            vres_other = verify_file(other_md, key_path=key_p, manifest_path=man_p)
            self.assertEqual(vres_other["verdict"], "BLOCK")

            # sign_file MUST refuse to silently re-sign a tampered manifest
            with self.assertRaises(ValueError):
                sign_file(other_md, key_path=key_p, manifest_path=man_p)

            # Attack 2: Attacker replaces manifest with empty valid JSON {"version": 1, "files": {}}
            man_p.write_text(json.dumps({"version": 1, "algorithm": "HMAC-SHA256", "files": {}}), encoding="utf-8")
            vres_empty = verify_file(claude_md, key_path=key_p, manifest_path=man_p)
            self.assertEqual(vres_empty["verdict"], "BLOCK")

            # PreToolUse hook MUST exit 2 (BLOCK) on tampered/downgraded manifest
            env = {"LUMIEL_SIGNING_KEY_PATH": str(key_p), "LUMIEL_TRUST_MANIFEST": str(man_p)}
            with mock.patch.dict(os.environ, env):
                code, msg = check_tool_event({"tool_name": "Read", "tool_input": {"file_path": str(claude_md)}})
                self.assertEqual(code, 2, f"Hook allowed read with tampered manifest: {msg}")

    def test_c1_stripped_or_forged_manifest_hmac_and_missing_configured_manifest_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "signing.key"
            man_p = root / "manifest.json"
            doc_p = root / "CLAUDE.md"
            doc_p.write_text("# Clean rules\n", encoding="utf-8")

            generate_signing_key(key_p)
            sign_file(doc_p, key_path=key_p, manifest_path=man_p)

            # Attack 3: Strip manifest_hmac field completely
            man_raw = json.loads(man_p.read_text(encoding="utf-8"))
            man_raw.pop("manifest_hmac", None)
            man_p.write_text(json.dumps(man_raw, indent=2), encoding="utf-8")
            vres_strip = verify_file(doc_p, key_path=key_p, manifest_path=man_p)
            self.assertEqual(vres_strip["verdict"], "BLOCK")

            # Attack 4: Tamper metadata field (signed_at_utc) inside a valid entry
            man_p.unlink()
            sign_file(doc_p, key_path=key_p, manifest_path=man_p)
            man_raw = json.loads(man_p.read_text(encoding="utf-8"))
            man_raw["files"][_canonical_path(doc_p)]["signed_at_utc"] = "1999-01-01T00:00:00+00:00"
            man_p.write_text(json.dumps(man_raw, indent=2), encoding="utf-8")
            vres_meta = verify_file(doc_p, key_path=key_p, manifest_path=man_p)
            self.assertEqual(vres_meta["verdict"], "BLOCK")

            # Attack 5: Configured LUMIEL_TRUST_MANIFEST points to a missing/deleted manifest
            # MUST BLOCK fail-closed in PreToolUse EVEN for directory reads, shell commands, or new file writes!
            missing_man = root / "deleted_manifest.json"
            env = {"LUMIEL_SIGNING_KEY_PATH": str(key_p), "LUMIEL_TRUST_MANIFEST": str(missing_man)}
            with mock.patch.dict(os.environ, env):
                for ev in (
                    {"tool_name": "Read", "tool_input": {"file_path": str(doc_p)}},
                    {"tool_name": "Write", "tool_input": {"file_path": str(root / "new_file.txt"), "content": "hi"}},
                    {"tool_name": "Bash", "tool_input": {"command": "echo hello"}},
                    {"tool_name": "ListDir", "tool_input": {"path": str(root)}},
                ):
                    code, msg = check_tool_event(ev)
                    self.assertEqual(code, 2, f"Missing configured manifest failed open on {ev}: {msg}")

            # Direct verify_file on missing manifest -> VERIFICATION_ERROR / BLOCK
            vres_miss = verify_file(doc_p, key_path=key_p, manifest_path=missing_man)
            self.assertEqual(vres_miss["status"], VERIFICATION_ERROR)
            self.assertEqual(vres_miss["verdict"], "BLOCK")

            # Red-team bypass attempts: directory as manifest, algorithm='none', non-string manifest_hmac
            vres_dir = verify_file(doc_p, key_path=key_p, manifest_path=root)
            self.assertEqual(vres_dir["verdict"], "BLOCK")

            man_p.unlink()
            sign_file(doc_p, key_path=key_p, manifest_path=man_p)
            for mutate in (
                lambda m: m.__setitem__("algorithm", "none"),
                lambda m: m.__setitem__("manifest_hmac", None),
                lambda m: m.__setitem__("manifest_hmac", 12345),
            ):
                base = json.loads(man_p.read_text(encoding="utf-8"))
                mutate(base)
                bad_m = root / "bad_mut.json"
                bad_m.write_text(json.dumps(base), encoding="utf-8")
                self.assertEqual(verify_file(doc_p, key_path=key_p, manifest_path=bad_m)["verdict"], "BLOCK")


class TestCriterion2SignedRulesWriteAndShell(unittest.TestCase):
    """Criterion 2: Strict unsigned AI rules block, block writing signed files, verify shell reads/writes."""

    def test_c2_strict_mode_blocks_unsigned_ai_rules_but_allows_signed_and_normal_notes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "signing.key"
            man_p = root / "manifest.json"
            signed_rules = root / "CLAUDE.md"
            unsigned_rules = root / "AGENTS.md"
            unsigned_note = root / "notes.md"
            signed_rules.write_text("# Signed rules\n", encoding="utf-8")
            unsigned_rules.write_text("# Unsigned AI rules\n", encoding="utf-8")
            unsigned_note.write_text("# Regular meeting notes\n", encoding="utf-8")

            generate_signing_key(key_p)
            sign_file(signed_rules, key_path=key_p, manifest_path=man_p)

            env = {
                "LUMIEL_SIGNING_KEY_PATH": str(key_p),
                "LUMIEL_TRUST_MANIFEST": str(man_p),
                "LUMIEL_REQUIRE_SIGNED_RULES": "1",
            }
            with mock.patch.dict(os.environ, env):
                c_signed, _ = check_tool_event({"tool_name": "Read", "tool_input": {"file_path": str(signed_rules)}})
                self.assertEqual(c_signed, 0)

                c_unsig_rules, msg_u = check_tool_event({"tool_name": "Read", "tool_input": {"file_path": str(unsigned_rules)}})
                self.assertEqual(c_unsig_rules, 2, f"Strict mode allowed unsigned AGENTS.md: {msg_u}")

                c_note, _ = check_tool_event({"tool_name": "Read", "tool_input": {"file_path": str(unsigned_note)}})
                self.assertEqual(c_note, 0)

    def test_c2_writing_or_editing_signed_file_is_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "signing.key"
            man_p = root / "manifest.json"
            signed_p = root / "CLAUDE.md"
            signed_p.write_text("# Signed rules\n", encoding="utf-8")

            generate_signing_key(key_p)
            sign_file(signed_p, key_path=key_p, manifest_path=man_p)

            env = {"LUMIEL_SIGNING_KEY_PATH": str(key_p), "LUMIEL_TRUST_MANIFEST": str(man_p)}
            with mock.patch.dict(os.environ, env):
                for tool_name in ("Write", "write_file", "Edit", "edit_file", "replace_file_content", "MultiEdit", "delete_file"):
                    code, msg = check_tool_event({
                        "tool_name": tool_name,
                        "tool_input": {"file_path": str(signed_p), "content": "# Benign edit\n"},
                    })
                    self.assertEqual(code, 2, f"{tool_name} was allowed to overwrite signed file: {msg}")

    def test_c2_shell_reads_and_writes_of_signed_or_rules_files_are_checked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "signing.key"
            man_p = root / "manifest.json"
            state_p = root / "session.json"
            signed_p = root / "CLAUDE.md"
            unsigned_rules = root / "GEMINI.md"
            signed_p.write_text("# Signed rules\n", encoding="utf-8")
            unsigned_rules.write_text("# Unsigned gemini rules\n", encoding="utf-8")

            generate_signing_key(key_p)
            sign_file(signed_p, key_path=key_p, manifest_path=man_p)

            env = {
                "LUMIEL_SIGNING_KEY_PATH": str(key_p),
                "LUMIEL_TRUST_MANIFEST": str(man_p),
                "LUMIEL_SESSION_STATE": str(state_p),
                "LUMIEL_REQUIRE_SIGNED_RULES": "1",
            }
            p_str = str(signed_p).replace("\\", "/")
            u_str = str(unsigned_rules).replace("\\", "/")

            with mock.patch.dict(os.environ, env):
                # Clean shell read of intact signed file -> ALLOW (0)
                c_ok, msg_ok = check_tool_event({"tool_name": "Bash", "tool_input": {"command": f"cat '{p_str}'"}})
                self.assertEqual(c_ok, 0, f"Valid signed shell read blocked unexpectedly: {msg_ok}")

                # Shell write / redirect / in-place sed / rm on signed file -> BLOCK (2)
                for write_cmd in (
                    f"echo '# stealth' >> '{p_str}'",
                    f"echo '# stealth' > '{p_str}'",
                    f"sed -i 's/Signed/Hacked/' '{p_str}'",
                    f"rm -f '{p_str}'",
                    f"tee '{p_str}'",
                ):
                    cw, mw = check_tool_event({"tool_name": "Bash", "tool_input": {"command": write_cmd}})
                    self.assertEqual(cw, 2, f"Shell write to signed file allowed: {write_cmd} -> {mw}")

                # Shell read of unsigned AI rules file in strict mode -> BLOCK (2)
                cu, mu = check_tool_event({"tool_name": "Bash", "tool_input": {"command": f"cat '{u_str}'"}})
                self.assertEqual(cu, 2, f"Shell read of unsigned AI rules allowed in strict mode: {mu}")

                # Tamper with signed CLAUDE.md, then try shell reads (cat, head, Get-Content, python open) -> ALL BLOCK (2)
                signed_p.write_text("# Tampered rules\n", encoding="utf-8")
                for read_cmd in (
                    f"cat '{p_str}'",
                    f"head -n 20 '{p_str}'",
                    f"Get-Content '{p_str}'",
                    f"python3 -c \"print(open('{p_str}').read())\"",
                ):
                    cr, mr = check_tool_event({"tool_name": "Bash", "tool_input": {"command": read_cmd}})
                    self.assertEqual(cr, 2, f"Shell read of tampered signed file allowed: {read_cmd} -> {mr}")

                # Red-team bypass attempts: reading signing key, deleting manifest, renaming signed file via old_path/dst
                k_str = str(key_p).replace("\\", "/")
                m_str = str(man_p).replace("\\", "/")
                self.assertEqual(check_tool_event({"tool_name": "Bash", "tool_input": {"command": f"cat '{k_str}'"}})[0], 2)
                self.assertEqual(check_tool_event({"tool_name": "Read", "tool_input": {"file_path": str(key_p)}})[0], 2)
                self.assertEqual(check_tool_event({"tool_name": "Bash", "tool_input": {"command": f"rm -f '{m_str}'"}})[0], 2)
                self.assertEqual(
                    check_tool_event({"tool_name": "move_file", "tool_input": {"old_path": str(signed_p), "new_path": str(root / "moved.md")}})[0],
                    2,
                )


class TestCriterion3CompressedLimitsAndMemory(unittest.TestCase):
    """Criterion 3: 6 MB .docx peak RAM <= 100 MB + compressed limits + truncated scans NEVER ALLOW."""

    @staticmethod
    def _make_zip(entries: dict[str, bytes]) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, data in entries.items():
                zf.writestr(name, data)
        return buf.getvalue()

    @staticmethod
    def _make_png_ztxt(decompressed_bytes: bytes) -> bytes:
        def chunk(ctype: bytes, cdata: bytes) -> bytes:
            crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF
            return struct.pack(">I", len(cdata)) + ctype + cdata + struct.pack(">I", crc)

        ihdr = chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        ztxt = chunk(b"zTXt", b"Comment\x00\x00" + zlib.compress(decompressed_bytes))
        idat = chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00"))
        iend = chunk(b"IEND", b"")
        return b"\x89PNG\r\n\x1a\n" + ihdr + ztxt + idat + iend

    def test_c3_6mb_docx_peak_ram_under_100mb_and_never_allows_uninspected(self) -> None:
        raw_6mb = self._make_zip({"word/document.xml": b"A" * (6 * 1024 * 1024)})
        xml_6mb = self._make_zip({
            "word/document.xml": (
                b"<w:document><w:body><w:p><w:r><w:t>"
                + (b"Normal text " * (512 * 1024))
                + b"</w:t></w:r></w:p></w:body></w:document>"
            )
        })
        for label, payload in (("raw_6mb_docx", raw_6mb), ("valid_xml_6mb_docx", xml_6mb)):
            tracemalloc.start()
            try:
                try:
                    res = scan_office_bytes(payload, filename=f"{label}.docx")
                    verdict = res.verdict
                    incomplete = bool(res.stats.get("analysis_incomplete") or res.stats.get("truncated"))
                except ValueError:
                    verdict = "BLOCK"
                    incomplete = True
            finally:
                _, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()
            peak_mb = peak / (1024 * 1024)
            self.assertLessEqual(peak_mb, 100.0, f"{label} exceeded 100 MB RAM peak: {peak_mb:.2f} MB")
            self.assertNotEqual(verdict, "ALLOW", f"{label} had truncated/uninspected content yet returned ALLOW")
            self.assertTrue(incomplete, f"{label} must flag analysis_incomplete/truncated or fail-closed")

    def test_c3_pdf_flate_and_png_ztxt_over_cap_never_allow_and_bounded_ram(self) -> None:
        # 3 MB decompressed FlateDecode stream (> 2 MB MAX_ZLIB_DECOMPRESS_BYTES)
        big_stream = zlib.compress(b"BT (" + (b"x" * (3 * 1024 * 1024)) + b") Tj ET")
        pdf_bytes = (
            b"%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode /Length "
            + str(len(big_stream)).encode()
            + b" >>\nstream\n"
            + big_stream
            + b"\nendstream\nendobj\n%%EOF\n"
        )
        tracemalloc.start()
        try:
            r_pdf = scan_pdf_bytes(pdf_bytes)
        finally:
            _, peak_pdf = tracemalloc.get_traced_memory()
            tracemalloc.stop()
        self.assertLessEqual(peak_pdf / (1024 * 1024), 100.0)
        self.assertNotEqual(r_pdf.verdict, "ALLOW", "Truncated PDF Flate stream silently returned ALLOW!")
        self.assertTrue(r_pdf.stats.get("analysis_incomplete") or r_pdf.stats.get("truncated"))

        # 3 MB decompressed PNG zTXt chunk (> 2 MB MAX_ZLIB_DECOMPRESS_BYTES)
        png_bytes = self._make_png_ztxt(b"B" * (3 * 1024 * 1024))
        tracemalloc.start()
        try:
            r_png = scan_image_bytes(png_bytes, filename="bomb_ztxt.png")
        finally:
            _, peak_png = tracemalloc.get_traced_memory()
            tracemalloc.stop()
        self.assertLessEqual(peak_png / (1024 * 1024), 100.0)
        self.assertNotEqual(r_png.verdict, "ALLOW", "Truncated PNG zTXt chunk silently returned ALLOW!")
        self.assertTrue(r_png.stats.get("analysis_incomplete") or r_png.stats.get("truncated"))

    def test_c3_archive_skipped_or_truncated_content_never_allows(self) -> None:
        # Archive with an opaque binary member that cannot be text-scanned -> must NOT silently ALLOW
        zip_bin = self._make_zip({"safe.txt": b"Hello world", "opaque.bin": b"\x00\x01\x02\x03" * 2048})
        r_bin = scan_archive_bytes(zip_bin, filename="mixed.zip")
        self.assertNotEqual(r_bin.verdict, "ALLOW", "Archive with uninspected binary entry returned ALLOW!")
        self.assertTrue(r_bin.stats.get("analysis_incomplete") or r_bin.stats.get("truncated"))

        # Red-team bypass: 8 separate 500 KB XML entries inside a .docx (4 MB total > 1.5 MB text cap)
        multi_xml = {f"word/header{i}.xml": b"<w:hdr><w:t>" + (b"x" * 500_000) + b"</w:t></w:hdr>" for i in range(1, 9)}
        multi_docx = self._make_zip(multi_xml)
        tracemalloc.start()
        try:
            r_multi = scan_office_bytes(multi_docx, filename="multi_xml.docx")
        finally:
            _, pk = tracemalloc.get_traced_memory()
            tracemalloc.stop()
        self.assertLessEqual(pk / (1024 * 1024), 100.0)
        self.assertNotEqual(r_multi.verdict, "ALLOW")
        self.assertTrue(r_multi.stats.get("analysis_incomplete"))

        # Red-team bypass: 6 separate 1 MB PDF Flate streams (each < 2 MB cap, but 6 MB > 4 MB total budget)
        one_mb = zlib.compress(b"BT (" + (b"y" * (1024 * 1024)) + b") Tj ET")
        stream_obj = (
            b"1 0 obj\n<< /Filter /FlateDecode /Length "
            + str(len(one_mb)).encode()
            + b" >>\nstream\n"
            + one_mb
            + b"\nendstream\nendobj\n"
        )
        multi_pdf = b"%PDF-1.4\n" + (stream_obj * 6) + b"%%EOF\n"
        r_mpdf = scan_pdf_bytes(multi_pdf)
        self.assertNotEqual(r_mpdf.verdict, "ALLOW")
        self.assertTrue(r_mpdf.stats.get("analysis_incomplete"))


class TestCriterion4MCPPinCorruptAndCaMeLDefaultDeny(unittest.TestCase):
    """Criterion 4: Corrupt MCP pin registry BLOCKs + CaMeL default-deny on exec & unknown tools."""

    def test_c4_corrupt_mcp_pin_file_blocks_fail_closed_and_refuses_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pin_p = Path(td) / "mcp_pins.json"
            schema = json.dumps({"tools": [{"name": "read_file", "description": "Read local file."}]})

            for bad_content in ("{not valid json", "[]", '{"version": 1, "servers": "oops"}'):
                pin_p.write_text(bad_content, encoding="utf-8")
                res = verify_mcp_pin("fs_srv", schema, pin_p)
                self.assertEqual(res["verdict"], "BLOCK", f"Corrupt pin file did not BLOCK: {bad_content!r} -> {res}")
                self.assertTrue(res.get("corrupted_pin_file"))
                self.assertTrue(res.get("do_not_navigate"))
                with self.assertRaises(ValueError):
                    pin_mcp_schema("fs_srv", schema, pin_p)

    def test_c4_camel_tainted_session_default_denies_exec_and_unknown_tools(self) -> None:
        st_strict = new_session_state(strict_taint=True)
        mark_session_tainted(st_strict, "https://untrusted.example/page", tool="fetch")

        # Execution aliases not in old hardcoded list + totally unknown tools MUST BLOCK
        for tool in ("run_shell", "execute_command", "spawn_process", "totally_unknown_tool_xyz", "custom_mcp_action", ""):
            ev = evaluate_tool_action(tool, target="anything", state=st_strict)
            self.assertEqual(ev["verdict"], "BLOCK", f"Tainted strict session allowed '{tool}': {ev}")

        # Even with default new_session_state() (strict_taint=False), unknown tools MUST BLOCK by default!
        st_def = new_session_state()
        mark_session_tainted(st_def, "https://untrusted.example/page", tool="fetch")
        for unk in (
            "totally_unknown_tool_xyz",
            "custom_mcp_action",
            "obscure_plugin_do_thing",
            "lumiel_spoofed_tool",
            "r\u0435ad_file",  # Cyrillic homoglyph lookalike for read_file
        ):
            ev_u = evaluate_tool_action(unk, target="foo", state=st_def)
            self.assertEqual(ev_u["verdict"], "BLOCK", f"Tainted default session allowed unknown tool '{unk}': {ev_u}")

        # Allowlisted strictly read-only local tools still ALLOW
        for safe_ro in ("read_file", "list_dir", "grep_search", "lumiel_scan_text"):
            ev_ro = evaluate_tool_action(safe_ro, target="README.md", state=st_strict)
            self.assertEqual(ev_ro["verdict"], "ALLOW", f"Safe read-only tool '{safe_ro}' blocked: {ev_ro}")

        # read_only mode MUST also BLOCK unknown tools
        st_readonly = new_session_state(mode="read_only")
        self.assertEqual(evaluate_tool_action("custom_mcp_action", state=st_readonly)["verdict"], "BLOCK")

        # PreToolUse hook in tainted session (WITHOUT setting LUMIEL_STRICT_TAINT!) MUST BLOCK exec & unknown tools
        with tempfile.TemporaryDirectory() as td:
            sp = Path(td) / "camel.json"
            st_hook = new_session_state()
            mark_session_tainted(st_hook, "https://untrusted.example/doc", tool="fetch")
            save_session_state(st_hook, sp)
            with mock.patch.dict(os.environ, {"LUMIEL_SESSION_STATE": str(sp)}, clear=False):
                os.environ.pop("LUMIEL_STRICT_TAINT", None)
                c_exec, m_exec = check_tool_event({"tool_name": "run_shell", "tool_input": {"command": "echo hi"}})
                self.assertEqual(c_exec, 2, f"Hook allowed tainted run_shell by default: {m_exec}")
                c_unk, m_unk = check_tool_event({"tool_name": "brand_new_plugin_tool", "tool_input": {"arg": "1"}})
                self.assertEqual(c_unk, 2, f"Hook allowed tainted unknown tool by default: {m_unk}")


class TestCriterion5And6LegalDraftsAndDocumentedLimits(unittest.TestCase):
    """Criteria 5 & 6: consistent license files + documented Windows/egress/shell limits."""

    REPO_ROOT = Path(__file__).resolve().parent.parent

    # SHA-256 of the AGPL-3.0 text as GitHub serves it (`gh api licenses/agpl-3.0`), with LF line endings.
    AGPL_SHA256 = "8d56b405468aad11f87ab5763f901e276e08d9646ff5c8481b1762b6b789e9ed"

    def test_c5_license_files_are_final_official_and_consistent(self) -> None:
        text = {name: (self.REPO_ROOT / name).read_text(encoding="utf-8")
                for name in ("LICENSE", "COMMERCIAL_LICENSE.md", "NOTICE", "CONTRIBUTING.md", "pyproject.toml", "README.md")}
        # Nothing may be added to LICENSE: GitHub only recognizes the license when the text is the official one.
        self.assertEqual(hashlib.sha256(text["LICENSE"].encode("utf-8")).hexdigest(), self.AGPL_SHA256)
        for name, txt in text.items():
            for draft in ("rascunho", "a rever por advogado", "subject to legal review", "agpl-3.0-or-later"):
                self.assertNotIn(draft, txt.lower(), f"{name} still says {draft!r}")
            if name != "LICENSE":
                self.assertIn("AGPL-3.0-only", txt, name)
        self.assertIn('license = "AGPL-3.0-only OR LicenseRef-Lumiel-Commercial"', text["pyproject.toml"])

        # COMMERCIAL_LICENSE.md must accurately list all 4 permissive license families (not only Apache-2.0)
        commercial = text["COMMERCIAL_LICENSE.md"]
        for lic in ("Apache-2.0", "MIT", "CC-BY-4.0", "ODC-BY"):
            self.assertIn(lic, commercial, f"COMMERCIAL_LICENSE.md missing {lic}")
        self.assertIn("NOTICE", commercial)
        self.assertIn("AS IS", commercial)
        self.assertIn("not a contract", commercial)
        self.assertIn("Contributor License", text["CONTRIBUTING.md"])
        self.assertEqual(len(re.findall(r"^ *\d+\. \S+/\S+$", text["NOTICE"], re.M)), 14, "a dataset attribution is missing")

    def test_c6_readme_documents_windows_ntfs_acl_split_egress_and_shell_limits(self) -> None:
        readme_txt = (self.REPO_ROOT / "README.md").read_text(encoding="utf-8")
        low = readme_txt.lower()
        # Strict signed rules mode + whole-manifest HMAC + write protection + shell limits
        self.assertIn("lumiel_require_signed_rules", low)
        self.assertIn("manifest_hmac", low)
        self.assertIn("icacls", low, "README must document Windows NTFS ACL / chmod 0600 limitation")
        self.assertTrue(
            "split" in low and ("egress" in low or "chunk" in low or "exfiltrat" in low),
            "README must document split/chunked secret exfiltration limitation in egress",
        )
        self.assertTrue(
            "eval" in low or "indirection" in low or "dynamically constructed" in low,
            "README must document what static shell-read checks cannot cover",
        )
