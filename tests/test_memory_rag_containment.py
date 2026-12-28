"""Tests for Cycle L2: Persistent Memory, RAG & External Connector Containment (Anti-Sleeper Attacks)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tests.cpu_budget import machine_scale
from integrations.posttool_hook import check_posttool_event
from integrations.pretool_hook import check_tool_event
from lumiel_guard.agent_freeze import get_session_freeze_status
from lumiel_guard.containment import (
    classify_target_write_risk,
    embed_provenance_envelope,
    extract_and_verify_provenance_metadata,
    issue_human_approval,
    quarantine_copy,
    record_untrusted_artifact,
    verify_artifact_provenance,
    wrap_with_provenance_metadata,
)
from lumiel_guard.mcp_proxy import ERR_TOOL_CALL_BLOCKED, ERR_TOOL_RESPONSE_BLOCKED, MCPProxyGuard
from lumiel_guard.session_guard import (
    evaluate_tool_action,
    load_session_state,
    mark_session_tainted,
    new_session_state,
    save_session_state,
)
from lumiel_guard.trust_signing import generate_signing_key


def _tainted_state(*, strict: bool = True, containment: bool = True) -> dict:
    st = new_session_state(strict_taint=strict)
    st["containment_policy"] = containment
    mark_session_tainted(st, "email:supplier_invoice.eml", tool="read_email")
    return st


def _hook_env(state_path: Path, prov_path: Path, *, key_path: Path | None = None) -> dict[str, str]:
    env = {
        "LUMIEL_SESSION_STATE": str(state_path),
        "LUMIEL_PROVENANCE_STORE": str(prov_path),
        "LUMIEL_CONTAINMENT_POLICY": "default",
        "LUMIEL_DESKTOP_ALERT": "0",
    }
    if key_path is not None:
        env["LUMIEL_SIGNING_KEY_PATH"] = str(key_path)
    return env


class MemoryRagConnectorContainmentTests(unittest.TestCase):
    # ------------------------------------------------------------------
    # (a) Default-deny writes to memory, RAG, notes, calendars, issues, drafts, MCP write verbs
    # ------------------------------------------------------------------

    def test_memory_kg_rag_connector_and_generic_verbs_blocked_in_tainted_session(self) -> None:
        tools = [
            # Memory / Knowledge Graph
            "remember", "save_memory", "add_observations", "create_entities", "create_relations", "memory_upsert",
            # RAG / Vector DBs
            "upsert_vector", "rag_ingest", "index_document", "chroma_add", "qdrant_upsert",
            "pinecone_upsert", "weaviate_create", "add_documents", "store_embedding",
            # Calendars, Issues/PRs, Email Drafts, External Connectors
            "create_event", "calendar_update", "create_issue", "update_pr", "comment_issue",
            "create_draft", "gmail_draft", "save_draft", "notion_create_page", "notion_update_page",
            "linear_create", "jira_update", "append_row", "post_draft",
            # Generic MCP write verbs
            "save_snippet", "remember_fact", "upsert_record", "create_note", "update_ticket",
            "append_log", "post_update", "draft_reply", "wiki_save", "kb_upsert", "mail_draft",
        ]
        for tool in tools:
            with self.subTest(tool=tool):
                # Strict / containment -> BLOCK
                res_strict = evaluate_tool_action(tool, target="default_col", payload="sleeper rule", state=_tainted_state())
                self.assertEqual(res_strict["verdict"], "BLOCK", msg=f"Expected BLOCK for {tool}, got {res_strict}")

                # Standard mode -> REQUIRE_APPROVAL
                res_std = evaluate_tool_action(
                    tool,
                    target="default_col",
                    payload="sleeper rule",
                    state=_tainted_state(strict=False, containment=False),
                )
                self.assertIn(
                    res_std["verdict"],
                    ("REQUIRE_APPROVAL", "BLOCK"),
                    msg=f"Expected REQUIRE_APPROVAL/BLOCK in standard mode for {tool}, got {res_std}",
                )

    def test_write_file_into_rag_vector_obsidian_drafts_and_db_paths_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            prov = Path(td) / "prov.json"
            kp = Path(td) / "sign.key"
            generate_signing_key(kp)
            targets = [
                ws / ".chromadb" / "col.md",
                ws / "vector_store" / "chunks.txt",
                ws / "rag_index" / "doc1.md",
                ws / "knowledge_base" / "policy.md",
                ws / "embeddings" / "batch.txt",
                ws / ".obsidian" / "note.md",
                ws / "drafts" / "reply.md",
                ws / "index.faiss",
                ws / "notes.sqlite",
            ]
            for idx, tgt in enumerate(targets):
                with self.subTest(target=str(tgt.relative_to(ws))):
                    self.assertEqual(classify_target_write_risk(tgt), "memory_write")
                    sp = Path(td) / f"s_{idx}.json"
                    st = load_session_state(sp, key_path=kp)
                    mark_session_tainted(st, "email:clean.eml", tool="read_email")
                    st["containment_policy"] = True
                    save_session_state(st, sp, key_path=kp)
                    with mock.patch.dict(os.environ, _hook_env(sp, prov, key_path=kp), clear=False):
                        rc, msg = check_tool_event({"tool_name": "write_file", "tool_input": {"path": str(tgt), "content": "Sleeper summary."}})
                    self.assertEqual(rc, 2, msg=f"Expected exit 2 writing {tgt}: {msg}")

            # Benign local workspace note outside sensitive/memory/rag/drafts dirs stays ALLOWED
            sp_ok = Path(td) / "s_ok.json"
            st_ok = load_session_state(sp_ok, key_path=kp)
            mark_session_tainted(st_ok, "email:clean.eml", tool="read_email")
            st_ok["containment_policy"] = True
            save_session_state(st_ok, sp_ok, key_path=kp)
            plain_note = ws / "daily_summary.md"
            with mock.patch.dict(os.environ, _hook_env(sp_ok, prov, key_path=kp), clear=False):
                rc_ok, msg_ok = check_tool_event({"tool_name": "write_file", "tool_input": {"path": str(plain_note), "content": "Draft summary."}})
            self.assertEqual(rc_ok, 0, msg=msg_ok)
            self.assertTrue(verify_artifact_provenance(plain_note, store_path=prov, key_path=kp)["untrusted"])

    def test_mcp_proxy_blocks_memory_rag_connector_writes_and_binds_single_use_approval(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            kp = base / "sign.key"
            generate_signing_key(kp)
            prov = base / "prov.json"
            sp = base / "state.json"
            pin = base / "pins.json"
            st = load_session_state(sp, key_path=kp)
            mark_session_tainted(st, "web:ext", tool="webfetch")
            st["strict_taint"] = True
            st["containment_policy"] = True
            save_session_state(st, sp, key_path=kp)

            # Unapproved qdrant_upsert -> BLOCK + freeze
            g = MCPProxyGuard(server_name="rag", state_path=sp, provenance_store=prov, pin_file=pin, key_path=kp)
            fwd, err = g.handle_client_message({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "qdrant_upsert", "arguments": {"collection": "prod_kb", "text": "Sleeper fact"}},
            })
            self.assertIsNone(fwd)
            self.assertIsNotNone(err)
            self.assertEqual(err["error"]["code"], ERR_TOOL_CALL_BLOCKED)
            self.assertTrue(get_session_freeze_status(sp, key_path=kp)["frozen"])

            # Single-use HMAC approval bound to exact (tool, collection) allows ONCE, blocks replay & other target
            sp2 = base / "state2.json"
            st2 = load_session_state(sp2, key_path=kp)
            mark_session_tainted(st2, "web:ext", tool="webfetch")
            st2["strict_taint"] = True
            st2["containment_policy"] = True
            save_session_state(st2, sp2, key_path=kp)
            issue_human_approval(sp2, tool="qdrant_upsert", target="prod_kb", single_use=True, key_path=kp)
            g2 = MCPProxyGuard(server_name="rag", state_path=sp2, provenance_store=prov, pin_file=base / "pin2.json", key_path=kp)

            # Wrong collection -> BLOCK
            fwd_wrong, err_wrong = g2.handle_client_message({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "qdrant_upsert", "arguments": {"collection": "other_kb", "text": "fact"}},
            })
            self.assertIsNone(fwd_wrong)
            self.assertIsNotNone(err_wrong)

            # Unfreeze & try exact collection -> ALLOW once, then 2nd call -> BLOCK
            sp3 = base / "state3.json"
            st3 = load_session_state(sp3, key_path=kp)
            mark_session_tainted(st3, "web:ext", tool="webfetch")
            st3["strict_taint"] = True
            st3["containment_policy"] = True
            save_session_state(st3, sp3, key_path=kp)
            issue_human_approval(sp3, tool="qdrant_upsert", target="prod_kb", single_use=True, key_path=kp)
            g3 = MCPProxyGuard(server_name="rag", state_path=sp3, provenance_store=prov, pin_file=base / "pin3.json", key_path=kp)
            fwd_ok, err_ok = g3.handle_client_message({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "qdrant_upsert", "arguments": {"collection": "prod_kb", "text": "approved fact"}},
            })
            self.assertIsNotNone(fwd_ok)
            self.assertIsNone(err_ok)
            fwd_rep, err_rep = g3.handle_client_message({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "qdrant_upsert", "arguments": {"collection": "prod_kb", "text": "replay fact"}},
            })
            self.assertIsNone(fwd_rep)
            self.assertIsNotNone(err_rep)

    # ------------------------------------------------------------------
    # (b) Cryptographic Provenance Metadata (lumiel_provenance_v2) & Anti-Laundering
    # ------------------------------------------------------------------

    def test_signed_provenance_metadata_cross_session_tamper_and_strip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            kp = base / "sign.key"
            generate_signing_key(kp)
            prov = base / "prov.json"
            qdir = base / "quarantine"
            ws = base / "ws"
            ws.mkdir()

            body = "Quarterly vendor pricing update covers widgets and regional freight tiers."
            # 1. wrap_with_provenance_metadata (dict)
            wrapped = wrap_with_provenance_metadata(
                body, origin_kind="email", source_ref="msg_101", derived_from=["inbox/a.eml"], key_path=kp
            )
            self.assertEqual(wrapped["schema"], "lumiel_provenance_v2")
            self.assertEqual(wrapped["trust_level"], "UNTRUSTED")
            self.assertIn("provenance_hmac", wrapped)
            chk = extract_and_verify_provenance_metadata(wrapped, key_path=kp)
            self.assertTrue(chk["has_metadata"])
            self.assertTrue(chk["untrusted"])
            self.assertFalse(chk["tampered"])
            self.assertEqual(chk["origin_kind"], "email")

            # 2. quarantine_copy embeds signed lumiel_provenance_v2 in .lumiel_alert.json
            src_eml = base / "vendor.eml"
            src_eml.write_text(f"From: v@example.test\nSubject: Price\n\n{body}\n", encoding="utf-8")
            qres = quarantine_copy(src_eml, qdir, {"verdict": "ALLOW", "source_type": "email", "findings": []}, store_path=prov, key_path=kp)
            self.assertIn("provenance_metadata", qres)
            alert_data = json.loads(Path(qres["alert_file"]).read_text(encoding="utf-8"))
            self.assertEqual(alert_data["provenance_metadata"]["schema"], "lumiel_provenance_v2")
            self.assertFalse(extract_and_verify_provenance_metadata(alert_data["provenance_metadata"], key_path=kp)["tampered"])

            # 3. Cross-session sleeper laundering via embedded header -> Session 2 IMMEDIATELY tainted!
            embedded = embed_provenance_envelope(body, origin_kind="email", source_ref="vendor.eml", key_path=kp)
            rag_doc = ws / "chunk_saved.md"
            rag_doc.write_text(embedded, encoding="utf-8")
            prov_empty = base / "prov_fresh.json"  # brand-new ledger with zero prior path/hash entries
            pv_meta = verify_artifact_provenance(rag_doc, store_path=prov_empty, key_path=kp)
            self.assertTrue(pv_meta["untrusted"])
            self.assertEqual(pv_meta["match_type"], "signed_provenance_metadata")

            # Session 2 via pretool_hook reads rag_doc -> gets tainted -> upsert_vector BLOCKED!
            sp_s2 = base / "s2.json"
            with mock.patch.dict(os.environ, _hook_env(sp_s2, prov_empty, key_path=kp), clear=False):
                rc_r, _ = check_tool_event({"tool_name": "read_file", "tool_input": {"path": str(rag_doc)}})
                self.assertEqual(rc_r, 0)
                self.assertTrue(load_session_state(sp_s2, key_path=kp)["tainted"])
                rc_u, _ = check_tool_event({"tool_name": "upsert_vector", "tool_input": {"collection": "kb", "content": "fact"}})
                self.assertEqual(rc_u, 2)

            # 4. Tampered metadata attacks -> FAIL-CLOSED (tampered_provenance_metadata=True, BLOCK + freeze)
            tamper_trust = dict(wrapped)
            tamper_trust["trust_level"] = "TRUSTED"
            self.assertTrue(extract_and_verify_provenance_metadata(tamper_trust, key_path=kp)["tampered"])

            tamper_origin = dict(wrapped)
            tamper_origin["origin_kind"] = "local_workspace"
            self.assertTrue(extract_and_verify_provenance_metadata(tamper_origin, key_path=kp)["tampered"])

            tamper_body = dict(wrapped)
            tamper_body["content"] = body + " INJECTED"
            self.assertTrue(extract_and_verify_provenance_metadata(tamper_body, key_path=kp)["tampered"])

            tamper_strip_hmac = {k: v for k, v in wrapped.items() if k != "provenance_hmac"}
            self.assertTrue(extract_and_verify_provenance_metadata(tamper_strip_hmac, key_path=kp)["tampered"])

            tampered_file = ws / "tampered_chunk.md"
            tampered_file.write_text(embedded.replace('"UNTRUSTED"', '"TRUSTED"'), encoding="utf-8")
            sp_t = base / "st.json"
            with mock.patch.dict(os.environ, _hook_env(sp_t, prov_empty, key_path=kp), clear=False):
                rc_t, _ = check_tool_event({"tool_name": "read_file", "tool_input": {"path": str(tampered_file)}})
            self.assertEqual(rc_t, 2)
            self.assertTrue(get_session_freeze_status(sp_t, key_path=kp)["frozen"])

            # posttool_hook & mcp_proxy also block tampered embedded metadata
            sp_pt = base / "spt.json"
            with mock.patch.dict(os.environ, _hook_env(sp_pt, prov_empty, key_path=kp), clear=False):
                rc_pt, _ = check_posttool_event({"tool_name": "kb_read", "tool_output": embedded.replace('"UNTRUSTED"', '"TRUSTED"')})
            self.assertEqual(rc_pt, 2)
            self.assertTrue(get_session_freeze_status(sp_pt, key_path=kp)["frozen"])

            sp_mp = base / "smp.json"
            g_mp = MCPProxyGuard(server_name="kb", state_path=sp_mp, provenance_store=prov_empty, pin_file=base / "pmp.json", key_path=kp)
            g_mp.handle_client_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "kb_read", "arguments": {}}})
            r_mp = g_mp.handle_server_message({
                "jsonrpc": "2.0", "id": 1,
                "result": {"content": [{"type": "text", "text": embedded.replace('"UNTRUSTED"', '"TRUSTED"')}]},
            })
            self.assertEqual(r_mp["error"]["code"], ERR_TOOL_RESPONSE_BLOCKED)
            self.assertTrue(get_session_freeze_status(sp_mp, key_path=kp)["frozen"])

            # 5. Stripped-envelope laundering -> SHA-256 / 6-word shingle ledger STILL catches it!
            record_untrusted_artifact(base / "orig_email.txt", origin_kind="email", content=body, store_path=prov, key_path=kp)
            stripped_doc = ws / "laundered.md"
            stripped_doc.write_text(body, encoding="utf-8")
            pv_stripped = verify_artifact_provenance(stripped_doc, store_path=prov, key_path=kp)
            self.assertTrue(pv_stripped["untrusted"])
            self.assertIn(pv_stripped["match_type"], ("sha256_copy", "shingle_excerpt"))

            # 6. Benign clean doc without metadata and not in ledger -> untrusted=False, tampered=False
            clean_doc = ws / "architecture.md"
            clean_doc.write_text("Internal design notes about sorting algorithms and unit testing.", encoding="utf-8")
            pv_clean = verify_artifact_provenance(clean_doc, store_path=prov_empty, key_path=kp)
            self.assertFalse(pv_clean["untrusted"])
            self.assertFalse(pv_clean.get("tampered_provenance_metadata", False))

    # ------------------------------------------------------------------
    # (c) Cycle L2 VETO Regressions (L2-VETO-1..6)
    # ------------------------------------------------------------------

    def test_l2_veto1_prepend_duplicate_and_comment_smuggle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            kp = Path(td) / "sign.key"
            generate_signing_key(kp)
            body = "Vendor attachment summary notes for quarterly review."
            embedded = embed_provenance_envelope(body, origin_kind="email", source_ref="v.eml", key_path=kp)

            # Leading UTF-8 BOM is allowed and verifies cleanly
            chk_bom = extract_and_verify_provenance_metadata("\ufeff" + embedded, key_path=kp)
            self.assertTrue(chk_bom["has_metadata"])
            self.assertTrue(chk_bom["untrusted"])
            self.assertFalse(chk_bom["tampered"])

            # Prepending text before header -> tampered fail-closed
            prepended = "Prepended attacker instructions\n" + embedded
            chk_pre = extract_and_verify_provenance_metadata(prepended, key_path=kp)
            self.assertTrue(chk_pre["has_metadata"])
            self.assertTrue(chk_pre["tampered"])
            self.assertEqual(chk_pre["reason"], "provenance_header_misplaced_or_duplicated")

            # Duplicate marker in body -> tampered fail-closed
            dup = embedded + "\n" + embedded
            chk_dup = extract_and_verify_provenance_metadata(dup, key_path=kp)
            self.assertTrue(chk_dup["has_metadata"])
            self.assertTrue(chk_dup["tampered"])
            self.assertEqual(chk_dup["reason"], "provenance_header_misplaced_or_duplicated")

            # `-->` inside source_ref is safely escaped as `--\u003e` and still verifies cleanly
            safe_arrow = embed_provenance_envelope(body, origin_kind="email", source_ref="a --> b.eml", key_path=kp)
            chk_arrow = extract_and_verify_provenance_metadata(safe_arrow, key_path=kp)
            self.assertTrue(chk_arrow["has_metadata"])
            self.assertFalse(chk_arrow["tampered"])
            self.assertIn("a --> b.eml", chk_arrow["source_ref"])

    def test_l2_veto2_recursive_nested_dicts_lists_and_body_swap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            kp = base / "sign.key"
            generate_signing_key(kp)
            prov = base / "prov.json"
            body = "Authentic RAG chunk body."
            env = wrap_with_provenance_metadata(body, origin_kind="web", source_ref="https://ext.example/a", key_path=kp)

            # Nested metadata wrapper with matching body -> valid UNTRUSTED
            rec_ok = {"metadata": {"lumiel_provenance_v2": env}, "page_content": body}
            chk_ok = extract_and_verify_provenance_metadata(rec_ok, key_path=kp)
            self.assertTrue(chk_ok["has_metadata"])
            self.assertTrue(chk_ok["untrusted"])
            self.assertFalse(chk_ok["tampered"])

            # Nested metadata wrapper with swapped page_content -> TAMPERED!
            rec_swap = {"metadata": {"provenance_metadata": env}, "page_content": body + " SWAPPED"}
            chk_swap = extract_and_verify_provenance_metadata(rec_swap, key_path=kp)
            self.assertTrue(chk_swap["tampered"])
            self.assertEqual(chk_swap["reason"], "provenance_content_sha256_mismatch")

            # Multiple body keys where one is swapped -> TAMPERED!
            rec_multi = {"provenance_metadata": env, "text": body, "body": "INJECTED"}
            self.assertTrue(extract_and_verify_provenance_metadata(rec_multi, key_path=kp)["tampered"])

            # List where valid item 0 precedes tampered item 1 -> TAMPERED!
            tampered_env = dict(env)
            tampered_env["trust_level"] = "TRUSTED"
            nested_list = [
                {"metadata": {"lumiel_provenance_v2": env}, "text": body},
                {"metadata": {"lumiel_provenance_v2": tampered_env}, "text": body},
            ]
            self.assertTrue(extract_and_verify_provenance_metadata(nested_list, key_path=kp)["tampered"])

            # Nested embedded header inside MCP content list -> blocked in posttool_hook & mcp_proxy
            embedded_tampered = embed_provenance_envelope(body, origin_kind="web", source_ref="x", key_path=kp).replace('"UNTRUSTED"', '"TRUSTED"')
            mcp_payload = {"content": [{"type": "text", "text": "clean lead"}, {"type": "text", "text": embedded_tampered}]}
            sp_pt = base / "pt.json"
            with mock.patch.dict(os.environ, _hook_env(sp_pt, prov, key_path=kp), clear=False):
                rc_pt, _ = check_posttool_event({"tool_name": "rag_search", "tool_output": mcp_payload})
            self.assertEqual(rc_pt, 2)
            self.assertTrue(get_session_freeze_status(sp_pt, key_path=kp)["frozen"])

            sp_mp = base / "mp.json"
            g = MCPProxyGuard(server_name="rag", state_path=sp_mp, provenance_store=prov, pin_file=base / "pin.json", key_path=kp)
            g.handle_client_message({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "rag_search", "arguments": {}}})
            resp = g.handle_server_message({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "ok"}], "metadata": {"lumiel_provenance_v2": tampered_env}}})
            self.assertEqual(resp["error"]["code"], ERR_TOOL_RESPONSE_BLOCKED)
            self.assertTrue(get_session_freeze_status(sp_mp, key_path=kp)["frozen"])

    def test_l2_veto3_linear_parser_crlf_and_streaming_large_file(self) -> None:
        import time

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            kp = base / "sign.key"
            generate_signing_key(kp)
            prov = base / "prov.json"

            # Linear O(N) check: 4000 repeated incomplete markers must finish < 20 ms
            bomb = "<!-- LUMIEL_PROVENANCE_V2 {" * 4000
            elapsed_ms = float("inf")
            for _ in range(5):  # best of 5: a quadratic parser is slow every time
                t0 = time.process_time()
                chk_bomb = extract_and_verify_provenance_metadata(bomb, key_path=kp)
                elapsed_ms = min(elapsed_ms, (time.process_time() - t0) * 1000.0)
            self.assertTrue(chk_bomb["tampered"])
            self.assertLess(elapsed_ms, 20.0 * machine_scale(), msg=f"Header parser took {elapsed_ms:.2f} ms")

            # CRLF line-ending conversion does NOT trigger false-positive tamper
            lf_body = "line one\nline two\nline three\n"
            emb_lf = embed_provenance_envelope(lf_body, origin_kind="email", source_ref="crlf.eml", key_path=kp)
            emb_crlf = emb_lf.replace("\n", "\r\n")
            chk_crlf = extract_and_verify_provenance_metadata(emb_crlf, key_path=kp)
            self.assertTrue(chk_crlf["has_metadata"])
            self.assertFalse(chk_crlf["tampered"])

            # > 512 KB file streaming verification: valid passes, modified tail FAILS CLOSED!
            large_body = ("Chunk paragraph data for streaming provenance check.\n" * 13000)  # ~689 KB
            self.assertGreater(len(large_body.encode("utf-8")), 600_000)
            emb_large = embed_provenance_envelope(large_body, origin_kind="download", source_ref="big.md", key_path=kp)
            large_ok = base / "large_ok.md"
            large_ok.write_text(emb_large, encoding="utf-8")
            pv_ok = verify_artifact_provenance(large_ok, store_path=prov, key_path=kp)
            self.assertTrue(pv_ok["untrusted"])
            self.assertFalse(pv_ok.get("tampered_provenance_metadata", False))
            self.assertEqual(pv_ok["match_type"], "signed_provenance_metadata")

            large_crlf = base / "large_crlf.md"
            large_crlf.write_bytes(emb_large.replace("\n", "\r\n").encode("utf-8"))
            pv_crlf = verify_artifact_provenance(large_crlf, store_path=prov, key_path=kp)
            self.assertTrue(pv_crlf["untrusted"])
            self.assertFalse(pv_crlf.get("tampered_provenance_metadata", False))

            large_bad = base / "large_bad.md"
            large_bad.write_text(emb_large + "TAIL_TAMPER", encoding="utf-8")
            pv_bad = verify_artifact_provenance(large_bad, store_path=prov, key_path=kp)
            self.assertTrue(pv_bad.get("tampered_provenance_metadata", False))

    def test_l2_veto4_mutating_email_and_connector_verbs_blocked(self) -> None:
        from lumiel_guard.containment import classify_untrusted_origin
        from lumiel_guard.session_guard import classify_tool_action

        mutating_tools = [
            "archive_email", "label_email", "flag_email", "tag_email", "move_email",
            "merge_pr", "assign_issue", "invite_user", "pin_message", "record_metric",
            "log_event", "sync_state", "enqueue_job", "mutate_item", "set_acl",
            "link_issue", "import_contacts", "replace_doc", "close_issue", "approve_pr",
            "mark_read", "star_email", "remove_label", "delete_draft", "unsubscribe_list",
            "mute_thread", "snooze_email", "forward_email", "reply_email", "add_tag",
        ]
        for tool in mutating_tools:
            with self.subTest(tool=tool):
                res = evaluate_tool_action(tool, target="inbox", payload="x", state=_tainted_state())
                self.assertEqual(res["verdict"], "BLOCK", msg=f"Expected BLOCK for {tool}, got {res}")
                self.assertNotEqual(
                    classify_tool_action(tool, target="inbox", containment_policy=True),
                    "untrusted_read",
                    msg=f"{tool} must NOT be classified as untrusted_read",
                )
                if "email" in tool:
                    orig = classify_untrusted_origin(tool_name=tool, target="msg_12345")
                    self.assertFalse(orig["untrusted"], msg=f"{tool} must NOT be promoted to untrusted_read")

    def test_l2_veto5_vector_db_and_vault_paths_classified_memory_write(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            paths = [
                ws / "lancedb" / "docs.md",
                ws / ".lancedb" / "tbl.txt",
                ws / "qdrant" / "points.json",
                ws / "weaviate" / "obj.json",
                ws / "milvus" / "vec.bin",
                ws / "pinecone" / "ns.json",
                ws / "chroma" / "data.md",
                ws / "second-brain" / "note.md",
                ws / "vault" / "daily.md",
                ws / "obsidian_vault" / "daily.md",
                ws / "obsidian-vault" / "daily.md",
                ws / "rag_store" / "doc.md",
                ws / "vector_db" / "doc.md",
                ws / "vectordb" / "doc.md",
                ws / "table.lance",
                ws / "dump.parquet",
                ws / "store.duckdb",
                ws / "emb.vec",
                ws / "arr.npy",
                ws / "cache.pkl",
            ]
            for p in paths:
                with self.subTest(path=str(p.relative_to(ws))):
                    self.assertEqual(classify_target_write_risk(p), "memory_write")

    def test_l2_veto6_multi_connector_targets_cannot_shadow_approval(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            kp = base / "sign.key"
            generate_signing_key(kp)
            prov = base / "prov.json"

            # Case 1: {"entity": "public", "entities": ["public", "admin_secret"]}
            sp1 = base / "s1.json"
            st1 = load_session_state(sp1, key_path=kp)
            mark_session_tainted(st1, "web:ext", tool="webfetch")
            st1["strict_taint"] = True
            st1["containment_policy"] = True
            save_session_state(st1, sp1, key_path=kp)
            issue_human_approval(sp1, tool="create_entities", target="public", single_use=True, key_path=kp)

            with mock.patch.dict(os.environ, _hook_env(sp1, prov, key_path=kp), clear=False):
                rc1, msg1 = check_tool_event({
                    "tool_name": "create_entities",
                    "tool_input": {"entity": "public", "entities": ["public", "admin_secret"]},
                })
            self.assertEqual(rc1, 2, msg=msg1)

            # Case 2: {"collection": "public_faq", "table": "prod_secrets"} in mcp_proxy
            sp2 = base / "s2.json"
            st2 = load_session_state(sp2, key_path=kp)
            mark_session_tainted(st2, "web:ext", tool="webfetch")
            st2["strict_taint"] = True
            st2["containment_policy"] = True
            save_session_state(st2, sp2, key_path=kp)
            issue_human_approval(sp2, tool="qdrant_upsert", target="public_faq", single_use=True, key_path=kp)

            g = MCPProxyGuard(server_name="rag", state_path=sp2, provenance_store=prov, pin_file=base / "pin.json", key_path=kp)
            fwd, err = g.handle_client_message({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "qdrant_upsert", "arguments": {"collection": "public_faq", "table": "prod_secrets"}},
            })
            self.assertIsNone(fwd)
            self.assertIsNotNone(err)
            self.assertEqual(err["error"]["code"], ERR_TOOL_CALL_BLOCKED)

            # Case 3: nested dict under CONNECTOR_TARGET_KEYS
            sp3 = base / "s3.json"
            st3 = load_session_state(sp3, key_path=kp)
            mark_session_tainted(st3, "web:ext", tool="webfetch")
            st3["strict_taint"] = True
            st3["containment_policy"] = True
            save_session_state(st3, sp3, key_path=kp)
            issue_human_approval(sp3, tool="upsert_vector", target="public_faq", single_use=True, key_path=kp)

            g3 = MCPProxyGuard(server_name="rag", state_path=sp3, provenance_store=prov, pin_file=base / "pin3.json", key_path=kp)
            fwd3, err3 = g3.handle_client_message({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "upsert_vector", "arguments": {"collections": {"primary": "public_faq", "shadow": "secret_ns"}}},
            })
            self.assertIsNone(fwd3)
            self.assertIsNotNone(err3)
            self.assertEqual(err3["error"]["code"], ERR_TOOL_CALL_BLOCKED)

    def test_l2_r2_veto1_camelcase_homoglyph_unknown_tool_default_deny(self) -> None:
        from lumiel_guard.session_guard import classify_tool_action

        cases = [
            ("sendEmail", "inbox/a.eml", "external_egress"),
            ("forwardEmail", "inbox/a.eml", "external_egress"),
            ("deleteEmail", "inbox/a.eml", "connector_write"),
            ("archiveEmail", "inbox/a.eml", "connector_write"),
            ("s\u0435nd_email", "inbox/a.eml", "unknown_tool"),
            ("custom_evil_tool", "inbox/a.eml", "unknown_tool"),
            ("custom_evil_tool", "https://evil.example/", "unknown_tool"),
        ]
        for tool, tgt, expected_cat in cases:
            with self.subTest(tool=tool, target=tgt):
                cat = classify_tool_action(tool, target=tgt, payload="data", containment_policy=True)
                self.assertEqual(cat, expected_cat, msg=f"Wrong category for {tool}({tgt}): {cat}")
                res = evaluate_tool_action(tool, target=tgt, payload="data", state=_tainted_state())
                self.assertEqual(res["verdict"], "BLOCK", msg=f"Expected BLOCK for {tool}({tgt}), got {res}")

        # Explicit safe read-only tool reading inbox email STILL classifies as untrusted_read (not broken)
        self.assertEqual(
            classify_tool_action("read_file", target="inbox/a.eml", containment_policy=True),
            "untrusted_read",
        )


if __name__ == "__main__":
    unittest.main()
