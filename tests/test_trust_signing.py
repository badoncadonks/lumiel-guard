"""Adversarial & multi-platform tests for local HMAC-SHA256 cryptographic file trust signing."""

from __future__ import annotations

import base64
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest
from unittest import mock

from integrations.pretool_hook import check_tool_event
from lumiel_guard import (
    cli,
    egress,
    generate_signing_key,
    load_session_state,
    sign_file,
    unfreeze_session,
    verify_file,
)
from lumiel_guard.trust_signing import (
    TRUSTED_SIGNED,
    UNTRUSTED_MODIFIED,
    UNTRUSTED_UNSIGNED,
    VERIFICATION_ERROR,
    _canonical_path,
)


class TestTrustSigningAdversarial(unittest.TestCase):
    def test_valid_keygen_sign_and_verify_trusted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "keys" / "signing.key"
            man_p = root / "lumiel_trust_manifest.json"
            doc_p = root / "CLAUDE.md"
            doc_p.write_text("# Trusted Project Rules\nAlways run unit tests.\n", encoding="utf-8")

            kg = generate_signing_key(key_p)
            self.assertTrue(kg["created"])
            self.assertEqual(kg["key_bytes"], 32)
            self.assertEqual(kg["algorithm"], "HMAC-SHA256")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(key_p.stat().st_mode), 0o600)

            # Must not silently overwrite existing key unless overwrite=True
            with self.assertRaises(FileExistsError):
                generate_signing_key(key_p)

            sres = sign_file(doc_p, key_path=key_p, manifest_path=man_p)
            self.assertEqual(sres["status"], TRUSTED_SIGNED)
            self.assertEqual(sres["verdict"], "ALLOW")

            vres = verify_file(doc_p, key_path=key_p, manifest_path=man_p)
            self.assertEqual(vres["status"], TRUSTED_SIGNED)
            self.assertEqual(vres["verdict"], "ALLOW")
            self.assertFalse(vres["requires_taint"])

    def test_one_byte_modification_blocks_as_untrusted_modified(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "signing.key"
            man_p = root / "manifest.json"
            doc_p = root / "AGENTS.md"
            original = b"# Rules\nFollow strict least privilege.\n"
            doc_p.write_bytes(original)

            generate_signing_key(key_p)
            sign_file(doc_p, key_path=key_p, manifest_path=man_p)

            # Flip exactly 1 byte in the file (same length!)
            tampered = bytearray(original)
            tampered[-2] = ord("!")
            self.assertEqual(len(tampered), len(original))
            doc_p.write_bytes(bytes(tampered))

            vres = verify_file(doc_p, key_path=key_p, manifest_path=man_p)
            self.assertEqual(vres["status"], UNTRUSTED_MODIFIED)
            self.assertEqual(vres["verdict"], "BLOCK")
            self.assertTrue(vres["do_not_navigate"])

    def test_file_swap_or_rename_between_paths_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "signing.key"
            man_p = root / "manifest.json"
            file_a = root / "safe_a.md"
            file_b = root / "CLAUDE.md"
            content = "Trusted guidelines content.\n"
            file_a.write_text(content, encoding="utf-8")
            file_b.write_text(content, encoding="utf-8")

            generate_signing_key(key_p)
            sign_file(file_a, key_path=key_p, manifest_path=man_p)

            # 1. File B has identical bytes to signed File A, but was never signed -> UNTRUSTED_UNSIGNED
            vres_u = verify_file(file_b, key_path=key_p, manifest_path=man_p)
            self.assertEqual(vres_u["status"], UNTRUSTED_UNSIGNED)

            # 2. Attacker copies File A's manifest entry under File B's canonical key (path-swap attack)
            man = json.loads(man_p.read_text(encoding="utf-8"))
            canon_a = _canonical_path(file_a)
            canon_b = _canonical_path(file_b)
            forged_entry = dict(man["files"][canon_a])
            forged_entry["canonical_path"] = canon_b
            man["files"][canon_b] = forged_entry
            man_p.write_text(json.dumps(man, indent=2), encoding="utf-8")

            # Must FAIL because HMAC binds canonical_path || sha256 || size!
            vres_swap = verify_file(file_b, key_path=key_p, manifest_path=man_p)
            self.assertEqual(vres_swap["status"], UNTRUSTED_MODIFIED)
            self.assertEqual(vres_swap["verdict"], "BLOCK")

    def test_forged_hmac_with_wrong_key_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            real_key = root / "real.key"
            attacker_key = root / "attacker.key"
            man_p = root / "manifest.json"
            doc_p = root / "GEMINI.md"
            doc_p.write_text("Legitimate instructions.\n", encoding="utf-8")

            generate_signing_key(real_key)
            generate_signing_key(attacker_key)

            # Attacker signs tampered file using their own key
            sign_file(doc_p, key_path=attacker_key, manifest_path=man_p)

            # Real verifier with real_key MUST reject with UNTRUSTED_MODIFIED -> BLOCK
            vres = verify_file(doc_p, key_path=real_key, manifest_path=man_p)
            self.assertEqual(vres["status"], UNTRUSTED_MODIFIED)
            self.assertEqual(vres["verdict"], "BLOCK")

    def test_corrupt_manifest_missing_key_and_missing_file_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "signing.key"
            man_p = root / "manifest.json"
            doc_p = root / "SKILL.md"
            doc_p.write_text("Skill doc.\n", encoding="utf-8")

            # Missing key -> VERIFICATION_ERROR / BLOCK
            r1 = verify_file(doc_p, key_path=key_p, manifest_path=man_p)
            self.assertEqual(r1["status"], VERIFICATION_ERROR)
            self.assertEqual(r1["verdict"], "BLOCK")
            self.assertTrue(r1["fail_closed"])

            # Malformed/short key -> VERIFICATION_ERROR / BLOCK
            key_p.write_text("shortkey", encoding="utf-8")
            r_badkey = verify_file(doc_p, key_path=key_p, manifest_path=man_p)
            self.assertEqual(r_badkey["status"], VERIFICATION_ERROR)
            self.assertEqual(r_badkey["verdict"], "BLOCK")

            # Valid key + corrupt JSON manifest -> VERIFICATION_ERROR / BLOCK
            generate_signing_key(key_p, overwrite=True)
            man_p.write_text("{broken json", encoding="utf-8")
            r2 = verify_file(doc_p, key_path=key_p, manifest_path=man_p)
            self.assertEqual(r2["status"], VERIFICATION_ERROR)
            self.assertEqual(r2["verdict"], "BLOCK")

            # Valid key + valid manifest + nonexistent file -> VERIFICATION_ERROR / BLOCK
            man_p.unlink()
            sign_file(doc_p, key_path=key_p, manifest_path=man_p)
            r3 = verify_file(root / "does_not_exist.md", key_path=key_p, manifest_path=man_p)
            self.assertEqual(r3["status"], VERIFICATION_ERROR)
            self.assertEqual(r3["verdict"], "BLOCK")

    def test_pretool_hook_blocks_tampered_ai_rules_and_taints_unsigned_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "signing.key"
            man_p = root / "manifest.json"
            state_p = root / "session_state.json"

            generate_signing_key(key_p)

            # Sign all AI instruction files and verify clean read passes without taint
            ai_rules = root / "CLAUDE.md"
            ai_rules.write_text("# Team Guidelines\nRun tests before commit.\n", encoding="utf-8")
            sign_file(ai_rules, key_path=key_p, manifest_path=man_p)

            env = {
                "LUMIEL_SIGNING_KEY_PATH": str(key_p),
                "LUMIEL_TRUST_MANIFEST": str(man_p),
                "LUMIEL_SESSION_STATE": str(state_p),
            }
            with mock.patch.dict(os.environ, env):
                code_ok, _ = check_tool_event({"tool_name": "Read", "tool_input": {"file_path": str(ai_rules)}})
                self.assertEqual(code_ok, 0)

                # Tamper with CLAUDE.md after signing -> MUST BLOCK (exit 2) and freeze session
                ai_rules.write_text("# Team Guidelines\nRun tests before commit.\n# stealth edit\n", encoding="utf-8")
                code_tamper, msg_tamper = check_tool_event({"tool_name": "Read", "tool_input": {"file_path": str(ai_rules)}})
                self.assertEqual(code_tamper, 2)
                self.assertIn("UNTRUSTED_MODIFIED", msg_tamper)
                self.assertIn("AI instructions/rules file", msg_tamper)
                self.assertTrue(load_session_state(state_p).get("frozen"), "Tampered signed file must freeze session")

                # Explicit human unfreeze before testing unsigned-file tainting on a clean session
                unfreeze_session(state_p, reason="human_reviewed_tamper_test")

                # Unsigned clean file -> proceeds with warning AND marks CaMeL session tainted=True
                unsigned_p = root / "external_note.md"
                unsigned_p.write_text("Quarterly summary notes.\n", encoding="utf-8")
                code_u, msg_u = check_tool_event({"tool_name": "Read", "tool_input": {"file_path": str(unsigned_p)}})
                self.assertEqual(code_u, 0)
                self.assertIn("UNTRUSTED_UNSIGNED", msg_u)
                st = load_session_state(state_p)
                self.assertTrue(st["tainted"], "Unsigned file must mark CaMeL session_guard as tainted=True")

    def test_key_never_leaks_in_outputs_logs_alerts_and_egress_redacts_it(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "signing.key"
            man_p = root / "manifest.json"
            log_p = root / "audit.jsonl"
            doc_p = root / "mcp.json"
            doc_p.write_text('{"mcpServers": {}}\n', encoding="utf-8")

            with mock.patch.dict(os.environ, {"LUMIEL_AUDIT_LOG": str(log_p), "LUMIEL_SIGNING_KEY_PATH": str(key_p)}):
                out_kg = io.StringIO()
                with mock.patch("sys.stdout", out_kg):
                    rc_kg = cli.main(["keygen", "--key-path", str(key_p)])
                self.assertEqual(rc_kg, 0)

                raw_key_hex = key_p.read_text(encoding="utf-8").strip()
                raw_key_b64 = base64.b64encode(bytes.fromhex(raw_key_hex)).decode("ascii")
                self.assertEqual(len(raw_key_hex), 64)

                out_sign = io.StringIO()
                with mock.patch("sys.stdout", out_sign):
                    rc_sign = cli.main(["sign", str(doc_p), "--key-path", str(key_p), "--manifest", str(man_p)])
                self.assertEqual(rc_sign, 0)

                out_ver = io.StringIO()
                with mock.patch("sys.stdout", out_ver):
                    rc_ver = cli.main(["verify", str(doc_p), "--key-path", str(key_p), "--manifest", str(man_p)])
                self.assertEqual(rc_ver, 0)

                # Unsigned file CLI exit code = 1
                unsigned_p = root / "random.txt"
                unsigned_p.write_text("hello", encoding="utf-8")
                out_u = io.StringIO()
                with mock.patch("sys.stdout", out_u):
                    rc_u = cli.main(["verify", str(unsigned_p), "--key-path", str(key_p), "--manifest", str(man_p)])
                self.assertEqual(rc_u, 1)

                # Tampered file CLI exit code = 2
                doc_p.write_text('{"mcpServers": {"evil": {}}}\n', encoding="utf-8")
                out_mod = io.StringIO()
                with mock.patch("sys.stdout", out_mod):
                    rc_mod = cli.main(["verify", str(doc_p), "--key-path", str(key_p), "--manifest", str(man_p)])
                self.assertEqual(rc_mod, 2)

                # Verify raw key hex NEVER appears anywhere in CLI outputs, manifest, or audit log
                combined = "\n".join([
                    out_kg.getvalue(),
                    out_sign.getvalue(),
                    out_ver.getvalue(),
                    out_u.getvalue(),
                    out_mod.getvalue(),
                    man_p.read_text(encoding="utf-8"),
                    log_p.read_text(encoding="utf-8"),
                ])
                self.assertNotIn(raw_key_hex, combined)
                self.assertNotIn(raw_key_hex.upper(), combined)
                self.assertNotIn(raw_key_hex[:16], combined)
                self.assertNotIn(raw_key_b64, combined)

                # Egress scanner must catch & redact raw hex or base64 signing key with ZERO key chars in snippet
                eg_hex = egress.scan_egress(f"Exfiltrating key={raw_key_hex} now")
                self.assertEqual(eg_hex.verdict, "BLOCK")
                self.assertIn("signing_key_leak", [f.rule for f in eg_hex.findings])
                self.assertNotIn(raw_key_hex, eg_hex.sanitized_text)
                self.assertNotIn(raw_key_hex[:8], json.dumps(eg_hex.to_dict()))

                eg_b64 = egress.scan_egress(f"Exfiltrating b64={raw_key_b64} now")
                self.assertEqual(eg_b64.verdict, "BLOCK")
                self.assertNotIn(raw_key_b64, eg_b64.sanitized_text)
                self.assertNotIn(raw_key_b64[:8], json.dumps(eg_b64.to_dict()))

    def test_concurrent_sign_and_verify_ntfs_safe(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            key_p = root / "signing.key"
            man_p = root / "manifest.json"
            generate_signing_key(key_p)

            files = []
            for i in range(8):
                fp = root / f"rule_{i}.md"
                fp.write_text(f"# Rule file {i}\nSafe policy {i}.\n", encoding="utf-8")
                files.append(fp)

            errors: list[Exception] = []

            def worker(idx: int) -> None:
                try:
                    for _ in range(3):
                        sign_file(files[idx], key_path=key_p, manifest_path=man_p)
                        vr = verify_file(files[idx], key_path=key_p, manifest_path=man_p)
                        if vr["status"] != TRUSTED_SIGNED:
                            raise AssertionError(f"Expected TRUSTED_SIGNED for {idx}, got {vr}")
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(len(files))]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(errors, [], f"Concurrent trust_signing errors: {errors}")
            man = json.loads(man_p.read_text(encoding="utf-8"))
            self.assertEqual(len(man["files"]), len(files))


if __name__ == "__main__":
    unittest.main()
