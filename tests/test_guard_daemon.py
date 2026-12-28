"""Tests for Cycle L6: Out-of-Process Guard Daemon & Testable OS Sandbox Profiles."""

from __future__ import annotations

import concurrent.futures
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import unittest

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from lumiel_guard.guard_daemon import (
    GuardDaemonClient,
    GuardDaemonConfig,
    GuardDaemonServer,
    generate_sandbox_profile,
)
from lumiel_guard.session_guard import load_session_state, mark_session_tainted, save_session_state
from lumiel_guard.trust_signing import generate_signing_key


class GuardDaemonTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.base = Path(self._td.name)
        self.kp = self.base / "sign.key"
        generate_signing_key(self.kp)
        self.key_hex = self.kp.read_text(encoding="utf-8").strip()
        self.sp = self.base / "state.json"
        self.mp = self.base / "manifest.json"
        self.cfg = GuardDaemonConfig(
            host="127.0.0.1",
            port=0,
            state_path=self.sp,
            manifest_path=self.mp,
            key_path=self.kp,
        )

    def tearDown(self) -> None:
        self._td.cleanup()

    def _raw_http(self, port: int, raw: bytes) -> tuple[int, str, str]:
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
            sock.sendall(raw)
            chunks: list[bytes] = []
            while True:
                data = sock.recv(8192)
                if not data:
                    break
                chunks.append(data)
        full = b"".join(chunks).decode("iso-8859-1")
        head, _, body = full.partition("\r\n\r\n")
        code = int(head.splitlines()[0].split()[1])
        return code, head, body

    def test_odd_tokens_and_addresses_get_an_answer(self) -> None:
        with GuardDaemonServer(self.cfg) as srv:
            port = srv.server_address[1]
            host = f"127.0.0.1:{port}".encode("ascii")
            for target, token, want in ((b"/v1/scan", "chav\u00e9".encode("latin-1"), 401), (b"http://[", b"x", 400)):
                raw = b"POST " + target + b" HTTP/1.1\r\nHost: " + host + b"\r\nX-Lumiel-Token: " + token + b"\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
                self.assertEqual(self._raw_http(port, raw)[0], want, target)

    def test_loopback_only_bind_and_distinct_tokens(self) -> None:
        bad_cfg = GuardDaemonConfig(
            host="0.0.0.0",
            port=0,
            state_path=self.sp,
            manifest_path=self.mp,
            key_path=self.kp,
        )
        with self.assertRaises(ValueError):
            GuardDaemonServer(bad_cfg)

        # Identical client/admin token must be rejected
        with self.assertRaises(ValueError):
            GuardDaemonConfig(
                state_path=self.sp,
                manifest_path=self.mp,
                key_path=self.kp,
                client_token="same" * 10,
                admin_token="same" * 10,
            )

    @unittest.skipIf(os.name == "nt", "AF_UNIX 0600 socket test runs on POSIX/Linux")
    def test_posix_unix_domain_socket_0600_permissions(self) -> None:
        with tempfile.TemporaryDirectory(dir="/tmp") as udir:
            sock_path = Path(udir) / "lumiel_guard.sock"
            cfg = GuardDaemonConfig(
                unix_socket_path=sock_path,
                state_path=self.sp,
                manifest_path=self.mp,
                key_path=self.kp,
            )
            with GuardDaemonServer(cfg):
                mode = stat.S_IMODE(os.stat(sock_path).st_mode)
                self.assertEqual(mode, 0o600, msg=f"Expected 0o600 socket permissions, got {oct(mode)}")
                cli = GuardDaemonClient(unix_socket_path=sock_path, token=cfg.client_token)
                st = cli.status()
                self.assertEqual(st["status_code"], 200)
                self.assertFalse(st["frozen"])

    def test_dual_role_auth_and_zero_secret_exposure(self) -> None:
        canary = "LUMIEL-CANARY-DAEMON88"
        st = load_session_state(self.sp, key_path=self.kp)
        st["canary"] = canary
        save_session_state(st, self.sp, key_path=self.kp)

        with GuardDaemonServer(self.cfg) as srv:
            port = srv.server_address[1]
            url = f"http://127.0.0.1:{port}"
            # 1. Missing token -> 401
            c_no, _, b_no = self._raw_http(port, b"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            self.assertEqual(c_no, 401)
            # 2. Wrong token -> 401
            c_bad, _, b_bad = self._raw_http(
                port,
                b"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: wrong\r\n\r\n",
            )
            self.assertEqual(c_bad, 401)
            # 3. Query-string token -> 401
            c_qs, _, b_qs = self._raw_http(
                port,
                f"GET /v1/status?token={self.cfg.client_token} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode(),
            )
            self.assertEqual(c_qs, 401)

            # 4. client_token CAN access /v1/status & CANNOT access /v1/admin/* (403)
            client = GuardDaemonClient(base_url=url, token=self.cfg.client_token)
            st_resp = client.status()
            self.assertEqual(st_resp["status_code"], 200)
            for path in ("/v1/admin/approve", "/v1/admin/unfreeze", "/v1/admin/sign"):
                r_forbid = client.post(path, {"reason": "attempt"})
                self.assertEqual(r_forbid["status_code"], 403, msg=f"Expected 403 on {path}: {r_forbid}")

            # 5. Zero exposure of key hex, client_token, admin_token, or canary anywhere
            admin = GuardDaemonClient(base_url=url, token=self.cfg.admin_token)
            samples = [b_no, b_bad, b_qs, json.dumps(st_resp), json.dumps(admin.status()), json.dumps(client.get("/v1/health"))]
            for s in samples:
                self.assertNotIn(self.key_hex, s)
                self.assertNotIn(self.cfg.client_token, s)
                self.assertNotIn(self.cfg.admin_token, s)
                self.assertNotIn(canary, s)

    def test_out_of_process_sign_verify_approval_race_freeze_and_unreachable(self) -> None:
        doc = self.base / "trusted.md"
        doc.write_text("Verified internal policy.\n", encoding="utf-8")

        with GuardDaemonServer(self.cfg) as srv:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            client = GuardDaemonClient(base_url=url, token=self.cfg.client_token)
            admin = GuardDaemonClient(base_url=url, token=self.cfg.admin_token)

            # 1. Sign -> verify TRUSTED_SIGNED -> modify 1 byte -> UNTRUSTED_MODIFIED -> delete entry -> manifest BLOCK
            r_sign = admin.sign_file(str(doc))
            self.assertEqual(r_sign["verdict"], "ALLOW")
            self.assertEqual(client.verify_file(str(doc))["status"], "TRUSTED_SIGNED")
            doc.write_text("Verified internal policy!\n", encoding="utf-8")
            v_mod = client.verify_file(str(doc))
            self.assertEqual(v_mod["verdict"], "BLOCK")
            self.assertEqual(v_mod["status"], "UNTRUSTED_MODIFIED")
            # Remove entry from manifest without updating HMAC -> verify_manifest BLOCK
            mdata = json.loads(self.mp.read_text(encoding="utf-8"))
            mdata["files"] = {}
            self.mp.write_text(json.dumps(mdata), encoding="utf-8")
            self.assertEqual(client.verify_manifest()["verdict"], "BLOCK")

            # 2. Tainted action BLOCK -> admin approve 1-use -> concurrent 6 threads -> EXACTLY 1/6 ALLOW!
            st = load_session_state(self.sp, key_path=self.kp)
            mark_session_tainted(st, "email:ext.eml", tool="read_email")
            st["strict_taint"] = True
            st["containment_policy"] = True
            save_session_state(st, self.sp, key_path=self.kp)

            r_blk = client.evaluate_action("send_email", target="partner@example.org", payload="hi")
            self.assertEqual(r_blk["verdict"], "BLOCK")

            r_ap = admin.approve("send_email", "partner@example.org", single_use=True)
            self.assertEqual(r_ap["status"], "APPROVED_OUT_OF_BAND")

            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                futs = [
                    pool.submit(client.evaluate_action, "send_email", target="partner@example.org", payload="hi")
                    for _ in range(6)
                ]
                verdicts = [f.result()["verdict"] for f in futs]
            self.assertEqual(verdicts.count("ALLOW"), 1, msg=f"Race leaked approvals: {verdicts}")
            self.assertEqual(verdicts.count("BLOCK"), 5, msg=f"Race verdicts: {verdicts}")

            # 3. Freeze -> client unfreeze 403 -> admin unfreeze unlocks
            r_frz = client.freeze(tool="test", rule="manual", reason="suspicious")
            self.assertTrue(r_frz["frozen"])
            self.assertEqual(client.evaluate_action("read_file", target="a.txt")["verdict"], "BLOCK")
            self.assertEqual(client.post("/v1/admin/unfreeze", {"reason": "bypass"})["status_code"], 403)
            r_uf = admin.unfreeze(reason="reviewed_by_human")
            self.assertFalse(r_uf["frozen"])
            self.assertEqual(client.evaluate_action("read_file", target="a.txt")["verdict"], "ALLOW")

        # 4. Unreachable daemon -> fail-closed BLOCK
        dead_client = GuardDaemonClient(base_url=url, token=self.cfg.client_token, timeout=1.0)
        dead_res = dead_client.evaluate_action("read_file", target="a.txt")
        self.assertEqual(dead_res["verdict"], "BLOCK")
        self.assertTrue(dead_res.get("daemon_unreachable"))

    def test_protocol_hardening_and_auth_rate_limit(self) -> None:
        cfg = GuardDaemonConfig(
            host="127.0.0.1",
            port=0,
            state_path=self.sp,
            manifest_path=self.mp,
            key_path=self.kp,
            max_body_bytes=1024,
            auth_fail_limit=3,
            auth_lockout_seconds=30.0,
        )
        with GuardDaemonServer(cfg) as srv:
            port = srv.server_address[1]
            tok = cfg.client_token
            # Oversized body -> 413
            big = b"{" + b'"a":"' + (b"x" * 2048) + b'"}'
            c_413, _, _ = self._raw_http(
                port,
                f"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {tok}\r\nContent-Type: application/json\r\nContent-Length: {len(big)}\r\n\r\n".encode() + big,
            )
            self.assertEqual(c_413, 413)
            # Signed CL `+4` -> 400
            c_plus, _, _ = self._raw_http(
                port,
                f"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {tok}\r\nContent-Type: application/json\r\nContent-Length: +4\r\n\r\n{{}}  ".encode(),
            )
            self.assertEqual(c_plus, 400)
            # Duplicate CL -> 400
            c_dup, _, _ = self._raw_http(
                port,
                f"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {tok}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{{}}".encode(),
            )
            self.assertEqual(c_dup, 400)
            # Transfer-Encoding: chunked -> 400
            c_te, _, _ = self._raw_http(
                port,
                f"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {tok}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode(),
            )
            self.assertEqual(c_te, 400)
            # Non-JSON Content-Type -> 415
            c_415, _, _ = self._raw_http(
                port,
                f"POST /v1/evaluate-action HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {tok}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{{}}".encode(),
            )
            self.assertEqual(c_415, 415)
            # Invalid JSON -> 400
            c_json, _, _ = self._raw_http(
                port,
                f"POST /v1/evaluate-action HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {tok}\r\nContent-Type: application/json\r\nContent-Length: 3\r\n\r\n{{{{x".encode(),
            )
            self.assertEqual(c_json, 400)
            # Unknown route -> 404
            c_404, _, _ = self._raw_http(
                port,
                f"GET /v1/does-not-exist HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {tok}\r\n\r\n".encode(),
            )
            self.assertEqual(c_404, 404)
            # Brute-force auth failures -> 429
            for _ in range(3):
                c_401, _, _ = self._raw_http(port, b"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: bad\r\n\r\n")
                self.assertEqual(c_401, 401)
            c_429, _, _ = self._raw_http(port, b"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: bad\r\n\r\n")
            self.assertEqual(c_429, 429)

    def test_sandbox_profiles_and_cli(self) -> None:
        ws = self.base / "ws"
        ws.mkdir()
        win_p = generate_sandbox_profile("windows-job", workspace=ws, proxy_port=8080, daemon_port=8081)
        self.assertEqual(win_p["profile"], "windows-job")
        self.assertIn("icacls", win_p["script"])
        self.assertIn("HTTP_PROXY", win_p["env"])

        bw_p = generate_sandbox_profile("linux-bwrap", workspace=ws, proxy_port=8080, daemon_port=8081)
        cmd_bw = bw_p["command"]
        self.assertIn("--unshare-all", cmd_bw)
        self.assertIn("--die-with-parent", cmd_bw)
        self.assertIn("--tmpfs", cmd_bw)
        joined_bw = " ".join(cmd_bw)
        self.assertNotIn(".lumiel_guard", joined_bw)
        self.assertNotIn(".ssh", joined_bw)
        self.assertNotIn(".aws", joined_bw)

        ct_p = generate_sandbox_profile("linux-container", workspace=ws, proxy_port=8080, daemon_port=8081)
        cmd_ct = ct_p["command"]
        self.assertIn("--read-only", cmd_ct)
        self.assertIn("--cap-drop=ALL", cmd_ct)
        self.assertIn("no-new-privileges:true", " ".join(cmd_ct))
        self.assertIn("--network=none", cmd_ct)

        # Injection rejection in path / username
        with self.assertRaises(ValueError):
            generate_sandbox_profile("linux-bwrap", workspace="/tmp/ok\nrm -rf /")
        with self.assertRaises(ValueError):
            generate_sandbox_profile("windows-job", workspace=ws, agent_user="bob; calc.exe")

        # Optional live bwrap probe on Linux if installed
        if os.name != "nt" and shutil.which("bwrap"):
            probe = subprocess.run(
                cmd_bw + ["/bin/echo", "ok"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if probe.returncode == 0:
                self.assertEqual(probe.stdout.strip(), "ok")

        # CLI checks
        env = dict(os.environ)
        env["LUMIEL_DESKTOP_ALERT"] = "0"
        p_help = subprocess.run(
            [sys.executable, "-m", "lumiel_guard", "daemon", "--help"],
            cwd=_REPO_ROOT, capture_output=True, text=True, timeout=10, env=env, check=False,
        )
        self.assertEqual(p_help.returncode, 0, msg=p_help.stderr)
        p_prof = subprocess.run(
            [sys.executable, "-m", "lumiel_guard", "sandbox-profile", "--os", "linux-bwrap", "--workspace", str(ws)],
            cwd=_REPO_ROOT, capture_output=True, text=True, timeout=10, env=env, check=False,
        )
        self.assertEqual(p_prof.returncode, 0, msg=p_prof.stderr)
        prof_json = json.loads(p_prof.stdout)
        self.assertEqual(prof_json["profile"], "linux-bwrap")

    # ------------------------------------------------------------------
    # Cycle L6 VETO Regressions (L6-VETO-1..7)
    # ------------------------------------------------------------------

    def test_l6_veto1_sandbox_profile_injection_and_port_types(self) -> None:
        ws = self.base / "ws"
        ws.mkdir()
        win_p = generate_sandbox_profile("windows-job", workspace=ws)
        self.assertIn(f"$Workspace = '{ws}'", win_p["script"])
        for bad_ws in ('/tmp/a"b', "/tmp/a'b", "/tmp/$(x)", "/tmp/a%b", "/tmp/a:ro"):
            with self.subTest(bad_ws=bad_ws):
                with self.assertRaises(ValueError):
                    generate_sandbox_profile("linux-container", workspace=bad_ws)
        with self.assertRaises(ValueError):
            generate_sandbox_profile("linux-bwrap", workspace=ws, proxy_port=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            generate_sandbox_profile("linux-bwrap", workspace=ws, daemon_port=False)  # type: ignore[arg-type]

    def test_l6_veto2_evaluate_action_never_overwrites_corrupt_or_frozen_state(self) -> None:
        sp_c = self.base / "corrupt_state.json"
        sp_c.write_text("{corrupt", encoding="utf-8")
        cfg_c = GuardDaemonConfig(state_path=sp_c, manifest_path=self.mp, key_path=self.kp)
        with GuardDaemonServer(cfg_c) as srv:
            cli = GuardDaemonClient(base_url=f"http://127.0.0.1:{srv.server_address[1]}", token=cfg_c.client_token)
            res = cli.evaluate_action("read_file", target="a.txt")
            self.assertEqual(res["verdict"], "BLOCK")
            self.assertTrue(res.get("corrupted_state"))
            self.assertEqual(sp_c.read_text(encoding="utf-8"), "{corrupt")

        with GuardDaemonServer(self.cfg) as srv:
            cli = GuardDaemonClient(base_url=f"http://127.0.0.1:{srv.server_address[1]}", token=self.cfg.client_token)
            cli.freeze(tool="t", rule="r", reason="locked")
            before = self.sp.read_bytes()
            res_f = cli.evaluate_action("read_file", target="a.txt")
            self.assertEqual(res_f["verdict"], "BLOCK")
            self.assertTrue(res_f.get("frozen"))
            self.assertEqual(self.sp.read_bytes(), before)

    def test_l6_veto3_auth_spray_never_locks_out_valid_admin_token(self) -> None:
        save_session_state(load_session_state(self.sp, key_path=self.kp), self.sp, key_path=self.kp)
        cfg = GuardDaemonConfig(
            state_path=self.sp, manifest_path=self.mp, key_path=self.kp,
            auth_fail_limit=2, auth_lockout_seconds=30.0,
        )
        with GuardDaemonServer(cfg) as srv:
            port = srv.server_address[1]
            for _ in range(3):
                self._raw_http(port, b"POST /v1/admin/unfreeze HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: bad\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
            c_429, _, _ = self._raw_http(port, b"POST /v1/admin/unfreeze HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: bad\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
            self.assertEqual(c_429, 429)
            # Valid admin_token MUST STILL SUCCEED!
            admin = GuardDaemonClient(base_url=f"http://127.0.0.1:{port}", token=cfg.admin_token)
            self.assertEqual(admin.unfreeze(reason="operator")["status_code"], 200)

    def test_l6_veto4_strict_http_methods_and_auth_header_conflicts(self) -> None:
        with GuardDaemonServer(self.cfg) as srv:
            port = srv.server_address[1]
            tok = self.cfg.client_token
            # GET on POST-only endpoints -> 405
            for path in ("/v1/freeze", "/v1/evaluate-action", "/v1/verify-file", "/v1/admin/unfreeze"):
                c, _, _ = self._raw_http(port, f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {tok}\r\n\r\n".encode())
                self.assertEqual(c, 405, msg=path)
            # POST on GET-only /v1/health -> 405
            c_h, _, _ = self._raw_http(port, f"POST /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {tok}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}".encode())
            self.assertEqual(c_h, 405)
            # Duplicate X-Lumiel-Token -> 400
            c_dup, _, _ = self._raw_http(port, f"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {tok}\r\nX-Lumiel-Token: {tok}\r\n\r\n".encode())
            self.assertEqual(c_dup, 400)
            # Conflicting X-Lumiel-Token & Authorization -> 400
            c_conf, _, _ = self._raw_http(port, f"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {tok}\r\nAuthorization: Bearer other_token_value_1234567890\r\n\r\n".encode())
            self.assertEqual(c_conf, 400)

    def test_l6_veto5_token_strength_validation(self) -> None:
        for bad_tok in ("short", "a" * 24 + " ", "a" * 24 + "\n", "é" * 28, "a" * 23):
            with self.subTest(bad_tok=repr(bad_tok)):
                with self.assertRaises(ValueError):
                    GuardDaemonConfig(
                        state_path=self.sp, manifest_path=self.mp, key_path=self.kp,
                        client_token=bad_tok,
                    )

    @unittest.skipIf(os.name == "nt", "AF_UNIX ancestor symlink test runs on POSIX/Linux")
    def test_l6_veto6_unix_socket_rejects_symlink_ancestor(self) -> None:
        with tempfile.TemporaryDirectory(dir="/tmp") as udir:
            real_dir = Path(udir) / "real"
            real_dir.mkdir()
            link_dir = Path(udir) / "link"
            os.symlink(real_dir, link_dir)
            cfg = GuardDaemonConfig(
                unix_socket_path=link_dir / "lumiel.sock",
                state_path=self.sp, manifest_path=self.mp, key_path=self.kp,
            )
            with self.assertRaises(ValueError):
                GuardDaemonServer(cfg)

    def test_l6_veto7_strict_body_types_and_no_private_paths_leaked(self) -> None:
        with GuardDaemonServer(self.cfg) as srv:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            cli = GuardDaemonClient(base_url=url, token=self.cfg.client_token)
            admin = GuardDaemonClient(base_url=url, token=self.cfg.admin_token)
            # Non-string / non-int / bool-as-int body fields -> 400
            for path, payload, who in (
                ("/v1/evaluate-action", {"tool": ["bash"]}, cli),
                ("/v1/verify-file", {"path": 123}, cli),
                ("/v1/admin/approve", {"tool": "x", "target": "y", "ttl_seconds": True}, admin),
                ("/v1/admin/approve", {"tool": "x", "target": "y", "single_use": "yes"}, admin),
                ("/v1/admin/unfreeze", {"clear_taint": "no"}, admin),
            ):
                r = who.post(path, payload)
                self.assertEqual(r["status_code"], 400, msg=f"{path} {payload} -> {r}")
            # Private paths stripped from /v1/freeze and /v1/admin/unfreeze responses
            r_frz = cli.freeze(tool="t", rule="r", reason="check")
            r_uf = admin.unfreeze(reason="check")
            for resp in (r_frz, r_uf):
                for pkey in ("state_path", "key_path", "manifest_path", "provenance_store"):
                    self.assertNotIn(pkey, resp)
                self.assertNotIn(str(self.kp), json.dumps(resp))
                self.assertNotIn(str(self.sp), json.dumps(resp))


if __name__ == "__main__":
    unittest.main()
