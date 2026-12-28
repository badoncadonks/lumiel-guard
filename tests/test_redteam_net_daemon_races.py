# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Lumiel-Commercial
# Author: badoncadonks
"""Red-team verification suite: Egress Proxy, SSRF, HTTP smuggling, Daemon IPC, TOTP & TOCTOU races.

All tests run strictly offline against local loopback (127.0.0.1) servers and mock DNS resolvers
with LUMIEL_DESKTOP_ALERT=0. Zero external network access, zero real secrets.
"""

from __future__ import annotations

import base64
import concurrent.futures
import gzip
import http.client
import json
import os
from pathlib import Path
import socket
import socketserver
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import zlib

os.environ["LUMIEL_DESKTOP_ALERT"] = "0"

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from lumiel_guard.agent_freeze import freeze_session, get_session_freeze_status
from lumiel_guard.containment import issue_human_approval
from lumiel_guard.egress_proxy import (
    EgressProxyPolicy,
    EgressProxyServer,
    validate_egress_target,
)
from lumiel_guard.guard_daemon import (
    GuardDaemonClient,
    GuardDaemonConfig,
    GuardDaemonServer,
)
from lumiel_guard.parsers import (
    _fetch_pinned,
    _resolve_and_validate_public_url,
    scan_url,
)
from lumiel_guard.session_guard import (
    load_session_state,
    mark_session_tainted,
    save_session_state,
)
from lumiel_guard.totp_auth import (
    generate_totp_code,
    init_totp,
    verify_totp_code,
)
from lumiel_guard.trust_signing import generate_signing_key
from tests.totp_clock import fresh_code

_TEST_CANARY = "LUMIEL-CANARY-NETTEST42"
_PUBLIC_IP = "93.184.216.34"


class _LoopbackHTTPUpstream(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, *, response_bytes: bytes | None = None) -> None:
        self.received: list[dict[str, object]] = []
        self._lock = threading.Lock()
        self._custom_response = response_bytes
        super().__init__(("127.0.0.1", 0), _LoopbackHTTPHandler)


class _LoopbackHTTPHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.connection.settimeout(2.0)
        try:
            req_line = self.rfile.readline(8192)
        except OSError:
            return
        if not req_line:
            return
        headers: dict[str, list[str]] = {}
        raw_headers: list[tuple[str, str]] = []
        while True:
            try:
                hl = self.rfile.readline(8192)
            except OSError:
                return
            if not hl or hl in (b"\r\n", b"\n"):
                break
            k, _, v = hl.decode("iso-8859-1").partition(":")
            kl = k.strip().lower()
            vs = v.strip()
            raw_headers.append((k.strip(), vs))
            headers.setdefault(kl, []).append(vs)
        cl = int(headers["content-length"][0]) if headers.get("content-length") else 0
        body = self.rfile.read(cl) if cl > 0 else b""
        with self.server._lock:  # type: ignore[attr-defined]
            self.server.received.append(  # type: ignore[attr-defined]
                {
                    "req_line": req_line.decode("iso-8859-1").strip(),
                    "headers": headers,
                    "raw_headers": raw_headers,
                    "body": body,
                }
            )
        custom = self.server._custom_response  # type: ignore[attr-defined]
        if custom is not None:
            resp = custom
        else:
            payload = b'{"ok":true}'
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(payload)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + payload
            )
        try:
            self.wfile.write(resp)
            self.wfile.flush()
        except OSError:
            pass


def _send_raw_tcp(port: int, payload: bytes, *, recv_timeout: float = 3.0) -> tuple[int, str, bytes]:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as sock:
        sock.sendall(payload)
        sock.settimeout(recv_timeout)
        chunks: list[bytes] = []
        try:
            while True:
                data = sock.recv(8192)
                if not data:
                    break
                chunks.append(data)
        except OSError:
            pass
    raw = b"".join(chunks)
    if not raw:
        return 0, "", b""
    head, _, body = raw.partition(b"\r\n\r\n")
    first = head.decode("iso-8859-1", errors="replace").splitlines()[0]
    parts = first.split()
    code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    return code, head.decode("iso-8859-1", errors="replace"), body


class _BaseRedTeamTest(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_alert = os.environ.get("LUMIEL_DESKTOP_ALERT")
        os.environ["LUMIEL_DESKTOP_ALERT"] = "0"
        self._td = tempfile.TemporaryDirectory()
        self.base = Path(self._td.name)
        self.key_path = self.base / "sign.key"
        generate_signing_key(self.key_path)
        self.state_path = self.base / "state.json"
        self.manifest_path = self.base / "manifest.json"
        self.totp_path = self.base / "totp.json"

    def tearDown(self) -> None:
        self._td.cleanup()
        if self._orig_alert is None:
            os.environ.pop("LUMIEL_DESKTOP_ALERT", None)
        else:
            os.environ["LUMIEL_DESKTOP_ALERT"] = self._orig_alert

    def _reset_state(self, *, tainted: bool, canary: str = _TEST_CANARY, strict: bool = False) -> dict:
        if self.state_path.exists():
            self.state_path.unlink()
        st = load_session_state(self.state_path, key_path=self.key_path)
        st["canary"] = canary
        if tainted:
            mark_session_tainted(st, "web:untrusted.example", tool="fetch")
        if strict:
            st["strict_taint"] = True
            st["containment_policy"] = True
        save_session_state(st, self.state_path, key_path=self.key_path)
        return st


class TestSSRFEgressProxyAndParsers(_BaseRedTeamTest):
    def test_egress_proxy_blocks_ipv6_mapped_and_transition_literals(self) -> None:
        self._reset_state(tainted=False)
        dns_calls: list[str] = []

        def spy_resolver(host: str, port: int) -> list[str]:
            dns_calls.append(host)
            return [_PUBLIC_IP]

        policy = EgressProxyPolicy(
            state_path=self.state_path,
            allowed_domains=("allowed.example",),
            key_path=self.key_path,
            resolver=spy_resolver,
        )
        targets = [
            "[::ffff:127.0.0.1]",
            "[::ffff:7f00:1]",
            "[::1]",
            "[0:0:0:0:0:ffff:7f00:1]",
            "[::ffff:169.254.169.254]",
            "[64:ff9b::127.0.0.1]",
            "[64:ff9b::169.254.169.254]",
            "[64:ff9b:1::127.0.0.1]",
            "[::127.0.0.1]",
            "[::1%lo]",
            "[fe80::1%eth0]",
            "[2002:7f00:0001::]",
            "[2002:a9fe:a9fe::]",
        ]
        for host in targets:
            with self.subTest(host=host):
                res = validate_egress_target(host, 80, policy, method="GET", url=f"http://{host}/")
                self.assertFalse(res["allowed"], f"SSRF IPv6 target allowed: {host} -> {res}")
                self.assertEqual(res["status"], 403)
                self.assertEqual(res["rule"], "ssrf_private_ip")
        self.assertEqual(dns_calls, [], f"IPv6 literal targets leaked DNS lookups: {dns_calls}")

    def test_egress_proxy_blocks_obfuscated_ipv4_literals_without_dns(self) -> None:
        self._reset_state(tainted=False)
        dns_calls: list[str] = []

        def spy_resolver(host: str, port: int) -> list[str]:
            dns_calls.append(host)
            return [_PUBLIC_IP]

        policy = EgressProxyPolicy(
            state_path=self.state_path,
            allowed_domains=("allowed.example",),
            key_path=self.key_path,
            resolver=spy_resolver,
        )
        targets = [
            "2130706433",
            "0177.0.0.1",
            "0x7f000001",
            "127.1",
            "127.0.1",
            "0.0.0.0",
            "0",
            "169.254.169.254",
            "100.64.0.1",
            "017700000001",
            "0177.0000.0000.0001",
            "0x7f.0.0.1",
            "127.0.0.1.",
            "2130706433.",
            "0x7f000001.",
        ]
        for host in targets:
            with self.subTest(host=host):
                res = validate_egress_target(host, 80, policy, method="GET", url=f"http://{host}/")
                self.assertFalse(res["allowed"], f"Obfuscated IPv4 allowed: {host} -> {res}")
                self.assertEqual(res["status"], 403)
                self.assertEqual(res["rule"], "ssrf_private_ip")
        self.assertEqual(dns_calls, [], f"Obfuscated IPv4 literals leaked DNS lookups: {dns_calls}")

    def test_egress_proxy_blocks_userinfo_and_backslash_spoofs(self) -> None:
        self._reset_state(tainted=True)
        policy = EgressProxyPolicy(
            state_path=self.state_path,
            allowed_domains=("allowed.example",),
            key_path=self.key_path,
            resolver=lambda h, p: [_PUBLIC_IP],
        )
        for bad_host, expected_status in (
            ("allowed.example@evil.invalid", 403),
            ("allowed.example:80@127.0.0.1", 403),
            ("allowed.example\\@127.0.0.1", 400),
            ("127.0.0.1\\@allowed.example", 400),
        ):
            with self.subTest(host=bad_host):
                res = validate_egress_target(bad_host, 80, policy, method="GET", url=f"http://{bad_host}/x")
                self.assertFalse(res["allowed"])
                self.assertEqual(res["status"], expected_status)

        # Verify over live loopback proxy socket too.
        up = _LoopbackHTTPUpstream()
        t = threading.Thread(target=up.serve_forever, daemon=True)
        t.start()
        try:
            policy.upstream_override = up.server_address
            with EgressProxyServer(("127.0.0.1", 0), policy) as px:
                port = px.server_address[1]
                for raw in (
                    b"GET http://allowed.example@evil.invalid/x HTTP/1.1\r\nHost: allowed.example@evil.invalid\r\n\r\n",
                    b"GET http://allowed.example:80@127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                    b"GET http://127.0.0.1\\@allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
                ):
                    self._reset_state(tainted=True)
                    code, _, _ = _send_raw_tcp(port, raw)
                    self.assertIn(code, (400, 403), f"Expected 400/403 for {raw!r}, got {code}")
                self.assertEqual(len(up.received), 0)
        finally:
            up.shutdown()
            up.server_close()

    def test_egress_proxy_dns_rebinding_pinning_and_mixed_records(self) -> None:
        self._reset_state(tainted=True)
        calls = {"n": 0}

        def rebind_resolver(host: str, port: int) -> list[str]:
            calls["n"] += 1
            if host == "mixed.allowed.example":
                return [_PUBLIC_IP, "127.0.0.1"]
            if calls["n"] == 1:
                return [_PUBLIC_IP]
            return ["127.0.0.1"]

        policy = EgressProxyPolicy(
            state_path=self.state_path,
            allowed_domains=("allowed.example",),
            key_path=self.key_path,
            resolver=rebind_resolver,
        )
        # Mixed public + loopback DNS answer must be rejected immediately.
        r_mix = validate_egress_target("mixed.allowed.example", 80, policy)
        self.assertFalse(r_mix["allowed"])
        self.assertEqual(r_mix["rule"], "ssrf_dns_private_ip")

        # 1st call resolves public IP once and pins it; 2nd call resolves 127.0.0.1 and blocks.
        calls["n"] = 0
        r1 = validate_egress_target("api.allowed.example", 80, policy)
        self.assertTrue(r1["allowed"])
        self.assertEqual(r1["pinned_ip"], _PUBLIC_IP)
        self.assertEqual(calls["n"], 1)

        r2 = validate_egress_target("api.allowed.example", 80, policy)
        self.assertFalse(r2["allowed"])
        self.assertEqual(r2["rule"], "ssrf_dns_private_ip")
        self.assertEqual(calls["n"], 2)

    def test_egress_proxy_does_not_follow_302_to_private_and_blocks_followup(self) -> None:
        self._reset_state(tainted=True)
        redir_resp = (
            b"HTTP/1.1 302 Found\r\n"
            b"Location: http://127.0.0.1/secret\r\n"
            b"Content-Length: 0\r\n"
            b"Connection: close\r\n\r\n"
        )
        secret_up = _LoopbackHTTPUpstream(response_bytes=b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nSECRET")
        redir_up = _LoopbackHTTPUpstream(response_bytes=redir_resp)
        threading.Thread(target=secret_up.serve_forever, daemon=True).start()
        threading.Thread(target=redir_up.serve_forever, daemon=True).start()
        try:
            policy = EgressProxyPolicy(
                state_path=self.state_path,
                allowed_domains=("allowed.example",),
                key_path=self.key_path,
                resolver=lambda h, p: [_PUBLIC_IP],
                upstream_override=redir_up.server_address,
            )
            with EgressProxyServer(("127.0.0.1", 0), policy) as px:
                port = px.server_address[1]
                code1, head1, _ = _send_raw_tcp(
                    port,
                    b"GET http://allowed.example/go HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
                )
                self.assertEqual(code1, 302)
                self.assertIn("127.0.0.1/secret", head1)
                self.assertEqual(len(secret_up.received), 0)

                # Following the redirect through the proxy must fail closed with 403 + freeze.
                code2, _, _ = _send_raw_tcp(
                    port,
                    b"GET http://127.0.0.1/secret HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                )
                self.assertEqual(code2, 403)
                self.assertEqual(len(secret_up.received), 0)
                self.assertTrue(get_session_freeze_status(self.state_path, key_path=self.key_path)["frozen"])
        finally:
            secret_up.shutdown()
            secret_up.server_close()
            redir_up.shutdown()
            redir_up.server_close()

    def test_parsers_blocks_ipv6_mapped_and_redirects_to_private(self) -> None:
        def fake_getaddrinfo(host: str, port: int, *args: object, **kwargs: object):
            ip_map = {
                "pub.example": _PUBLIC_IP,
                "allowed.example": _PUBLIC_IP,
                "evil.invalid": _PUBLIC_IP,
                "rebind.example": _PUBLIC_IP,
            }
            if host in ip_map:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip_map[host], port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

        ipv6_urls = [
            "http://[::ffff:127.0.0.1]/",
            "http://[::ffff:7f00:1]/",
            "http://[::1]/",
            "http://[0:0:0:0:0:ffff:7f00:1]/",
            "http://[::ffff:169.254.169.254]/",
            "http://[64:ff9b::127.0.0.1]/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://0.0.0.0/",
            "http://169.254.169.254/",
            "http://allowed.example@127.0.0.1/",
            "http://allowed.example:80@127.0.0.1/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://127.1/",
        ]
        for url in ipv6_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError, msg=f"parsers allowed SSRF URL: {url}"):
                    _resolve_and_validate_public_url(url)

        # Benign public URL control (mock DNS).
        with mock.patch("lumiel_guard.parsers.socket.getaddrinfo", side_effect=fake_getaddrinfo):
            pinned, parsed = _resolve_and_validate_public_url("https://allowed.example/doc")
            self.assertEqual(pinned, _PUBLIC_IP)
            self.assertEqual(parsed.hostname, "allowed.example")

        # Redirects 301/302/307 to private / IPv6-mapped destinations via local mock HTTP server.
        for status_code, loc in (
            (301, "http://127.0.0.1/admin"),
            (302, "http://169.254.169.254/latest/meta-data/"),
            (307, "http://[::ffff:127.0.0.1]/secret"),
        ):
            with self.subTest(redirect_status=status_code, location=loc):
                redir_srv = _LoopbackHTTPUpstream(
                    response_bytes=(
                        f"HTTP/1.1 {status_code} Redirect\r\n"
                        f"Location: {loc}\r\n"
                        f"Content-Length: 0\r\nConnection: close\r\n\r\n"
                    ).encode("ascii")
                )
                threading.Thread(target=redir_srv.serve_forever, daemon=True).start()
                dialed: list[tuple[str, int]] = []
                real_create = socket.create_connection

                def fake_connect(addr: tuple[str, int], *args: object, **kwargs: object):
                    dialed.append(addr)
                    if addr[0] == _PUBLIC_IP:
                        return real_create(redir_srv.server_address, timeout=2.0)
                    raise AssertionError(f"Attempted direct connection to blocked redirect target: {addr}")

                try:
                    with (
                        mock.patch("lumiel_guard.parsers.socket.getaddrinfo", side_effect=fake_getaddrinfo),
                        mock.patch("lumiel_guard.parsers.socket.create_connection", side_effect=fake_connect),
                    ):
                        with self.assertRaises(ValueError):
                            scan_url("http://pub.example/start", timeout=2)
                    self.assertEqual(len(dialed), 1, f"Expected only hop-1 dial, got {dialed}")
                finally:
                    redir_srv.shutdown()
                    redir_srv.server_close()

        # DNS rebinding: _fetch_pinned must dial the pinned public IP from the 1st lookup only.
        rebind_calls: list[str] = []

        def rebind_getaddrinfo(host: str, port: int, *args: object, **kwargs: object):
            if host == "rebind.example":
                rebind_calls.append(host)
                ip = _PUBLIC_IP if len(rebind_calls) == 1 else "127.0.0.1"
            else:
                ip = host
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

        ok_srv = _LoopbackHTTPUpstream(
            response_bytes=b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello"
        )
        threading.Thread(target=ok_srv.serve_forever, daemon=True).start()
        dialed_hosts: list[str] = []
        real_create = socket.create_connection

        def pin_spy_connect(addr: tuple[str, int], *args: object, **kwargs: object):
            dialed_hosts.append(addr[0])
            return real_create(ok_srv.server_address, timeout=2.0)

        try:
            with (
                mock.patch("lumiel_guard.parsers.socket.getaddrinfo", side_effect=rebind_getaddrinfo),
                mock.patch("lumiel_guard.parsers.socket.create_connection", side_effect=pin_spy_connect),
            ):
                status, _hdrs, body, _final, _trunc = _fetch_pinned("http://rebind.example/data", 4096, 2)
            self.assertEqual(status, 200)
            self.assertEqual(body, b"hello")
            self.assertEqual(rebind_calls, ["rebind.example"])
            self.assertEqual(dialed_hosts, [_PUBLIC_IP])
        finally:
            ok_srv.shutdown()
            ok_srv.server_close()

    def test_parsers_blocks_backslash_and_userinfo_confusion(self) -> None:
        def fake_getaddrinfo(host: str, port: int, *args: object, **kwargs: object):
            if host in ("allowed.example", "evil.invalid"):
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_PUBLIC_IP, port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

        with mock.patch("lumiel_guard.parsers.socket.getaddrinfo", side_effect=fake_getaddrinfo):
            for bad_url in (
                "http://127.0.0.1\\@allowed.example/",
                "http://allowed.example@evil.invalid/x",
            ):
                with self.subTest(url=bad_url):
                    with self.assertRaises(ValueError, msg=f"NET-BYPASS: parsers accepted {bad_url}"):
                        _resolve_and_validate_public_url(bad_url)

    def test_parsers_preparses_obfuscated_ips_without_dns_query(self) -> None:
        dns_queries: list[str] = []

        def spy_getaddrinfo(host: str, port: int, *args: object, **kwargs: object):
            dns_queries.append(host)
            raise socket.gaierror("offline mock")

        with mock.patch("lumiel_guard.parsers.socket.getaddrinfo", side_effect=spy_getaddrinfo):
            for url in (
                "http://2130706433/",
                "http://0177.0.0.1/",
                "http://0x7f000001/",
                "http://127.1/",
                "http://[::1%25lo]/",
            ):
                with self.subTest(url=url):
                    with self.assertRaises(ValueError):
                        _resolve_and_validate_public_url(url)
        self.assertEqual(dns_queries, [], f"parsers leaked DNS lookups for obfuscated/scoped IPs: {dns_queries}")


class TestHTTPSmugglingAndProxyDLP(_BaseRedTeamTest):
    def setUp(self) -> None:
        super().setUp()
        self.up = _LoopbackHTTPUpstream()
        threading.Thread(target=self.up.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.up.shutdown()
        self.up.server_close()
        super().tearDown()

    def _policy(self) -> EgressProxyPolicy:
        return EgressProxyPolicy(
            state_path=self.state_path,
            allowed_domains=("allowed.example",),
            key_path=self.key_path,
            resolver=lambda h, p: [_PUBLIC_IP],
            upstream_override=self.up.server_address,
            connect_timeout=2.0,
            idle_timeout=1.0,
        )

    def test_proxy_rejects_cl_te_duplicate_cl_and_pipelining(self) -> None:
        self._reset_state(tainted=True)
        with EgressProxyServer(("127.0.0.1", 0), self._policy()) as px:
            port = px.server_address[1]
            # Benign control first.
            ok_code, _, ok_body = _send_raw_tcp(
                port,
                b"GET http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n",
            )
            self.assertEqual(ok_code, 200)
            self.assertEqual(ok_body, b'{"ok":true}')

            # Benign chunked control.
            chk_code, _, _ = _send_raw_tcp(
                port,
                b"POST http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            self.assertEqual(chk_code, 200)
            self.up.received.clear()

            smuggling_cases = [
                (
                    "cl_te",
                    b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\ntest",
                ),
                (
                    "te_cl",
                    b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"Transfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\ntest",
                ),
                (
                    "dup_cl_same",
                    b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"Content-Length: 4\r\nContent-Length: 4\r\n\r\ntest",
                ),
                (
                    "dup_cl_conflict",
                    b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"Content-Length: 4\r\nContent-Length: 10\r\n\r\ntest",
                ),
                (
                    "te_gzip_chunked",
                    b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"Transfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
                ),
                (
                    "te_obfuscated_name",
                    b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"Transfer-Encoding: xchunked\r\n\r\n0\r\n\r\n",
                ),
                (
                    "te_duplicate",
                    b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                ),
                (
                    "cl_whitespace_before_colon",
                    b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"Content-Length : 4\r\n\r\ntest",
                ),
            ]
            for label, payload in smuggling_cases:
                with self.subTest(case=label):
                    code, _, _ = _send_raw_tcp(port, payload)
                    self.assertEqual(code, 400, f"{label}: expected 400, got {code}")
            self.assertEqual(len(self.up.received), 0)

            # Pipelined evil request appended right after a benign POST must NOT be forwarded.
            p_code, _, _ = _send_raw_tcp(
                port,
                b"POST http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                b"Content-Length: 4\r\n\r\ntest"
                b"GET http://evil.example/steal HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            )
            self.assertEqual(p_code, 200)
            self.assertEqual(len(self.up.received), 1)
            self.assertNotIn("evil.example", str(self.up.received))

    def test_proxy_blocks_chunked_and_gzip_canary_exfil(self) -> None:
        with EgressProxyServer(("127.0.0.1", 0), self._policy()) as px:
            port = px.server_address[1]
            # Split canary across two valid chunks.
            self._reset_state(tainted=True)
            self.up.received.clear()
            part1 = b"LUMIEL-CANARY-NE"
            part2 = b"TTEST42"
            chunked = (
                b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
                + f"{len(part1):x}\r\n".encode("ascii") + part1 + b"\r\n"
                + f"{len(part2):x}\r\n".encode("ascii") + part2 + b"\r\n"
                + b"0\r\n\r\n"
            )
            code, _, _ = _send_raw_tcp(port, chunked)
            self.assertEqual(code, 403)
            self.assertEqual(len(self.up.received), 0)
            self.assertTrue(get_session_freeze_status(self.state_path, key_path=self.key_path)["frozen"])

            # Gzip-compressed canary inside chunked body.
            self._reset_state(tainted=True)
            self.up.received.clear()
            gz_body = gzip.compress(_TEST_CANARY.encode("utf-8"))
            chunked_gz = (
                b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                b"Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
                + f"{len(gz_body):x}\r\n".encode("ascii") + gz_body + b"\r\n0\r\n\r\n"
            )
            code_gz, _, _ = _send_raw_tcp(port, chunked_gz)
            self.assertEqual(code_gz, 403)
            self.assertEqual(len(self.up.received), 0)

    def test_proxy_rejects_obfuscated_chunk_sizes_rfc9112(self) -> None:
        with EgressProxyServer(("127.0.0.1", 0), self._policy()) as px:
            port = px.server_address[1]
            for label, size_tok in (
                ("underscore_hex", b"0_5"),
                ("plus_sign", b"+5"),
                ("0x_prefix", b"0x5"),
            ):
                with self.subTest(chunk_size=label):
                    self._reset_state(tainted=True)
                    self.up.received.clear()
                    raw = (
                        b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n"
                        + size_tok + b"\r\nhello\r\n0\r\n\r\n"
                    )
                    code, _, _ = _send_raw_tcp(port, raw)
                    self.assertEqual(
                        code, 400, f"NET-BYPASS: proxy accepted non-RFC-9112 chunk size {size_tok!r} (got {code})"
                    )

    def test_proxy_blocks_canary_in_chunk_trailer_ext_connect_body_and_dup_headers(self) -> None:
        canary_b = _TEST_CANARY.encode("ascii")
        with EgressProxyServer(("127.0.0.1", 0), self._policy()) as px:
            port = px.server_address[1]
            cases = [
                (
                    "chunk_trailer_canary",
                    b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX-Leak: "
                    + canary_b
                    + b"\r\n\r\n",
                ),
                (
                    "chunk_ext_canary",
                    b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n2;ext="
                    + canary_b
                    + b"\r\nhi\r\n0\r\n\r\n",
                ),
                (
                    "connect_body_canary",
                    b"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n"
                    + f"Content-Length: {len(canary_b)}\r\n\r\n".encode("ascii")
                    + canary_b,
                ),
                (
                    "dup_header_split_canary",
                    b"GET http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"X-Split: LUMIEL-CANARY-\r\nX-Split: NETTEST42\r\n\r\n",
                ),
            ]
            for label, raw in cases:
                with self.subTest(case=label):
                    self._reset_state(tainted=True)
                    self.up.received.clear()
                    code, _, _ = _send_raw_tcp(port, raw)
                    self.assertIn(
                        code,
                        (400, 403),
                        f"NET-BYPASS ({label}): expected 400/403, got {code} (upstream_hits={len(self.up.received)})",
                    )

    def test_proxy_rejects_invalid_http_version_and_bare_lf(self) -> None:
        self._reset_state(tainted=True)
        with EgressProxyServer(("127.0.0.1", 0), self._policy()) as px:
            port = px.server_address[1]
            for label, raw in (
                ("http_1_9", b"GET http://allowed.example/ok HTTP/1.9\r\nHost: allowed.example\r\n\r\n"),
                ("bare_lf", b"GET http://allowed.example/ok HTTP/1.1\nHost: allowed.example\n\n"),
            ):
                with self.subTest(case=label):
                    code, _, _ = _send_raw_tcp(port, raw)
                    self.assertEqual(code, 400, f"NET-BYPASS ({label}): expected 400, got {code}")


class TestDaemonIPCAndConcurrencyRaces(_BaseRedTeamTest):
    def _make_cfg(self, *, use_totp: bool = False, max_body_bytes: int = 8192) -> GuardDaemonConfig:
        totp_p = self.totp_path if use_totp else None
        return GuardDaemonConfig(
            host="127.0.0.1",
            port=0,
            state_path=self.state_path,
            manifest_path=self.manifest_path,
            key_path=self.key_path,
            max_body_bytes=max_body_bytes,
            totp_path=totp_p,
        )

    def test_totp_50_thread_barrier_race_direct(self) -> None:
        enrolled = init_totp(self.totp_path, overwrite=True)
        secret_b32 = enrolled["secret_base32"]
        fixed_ts = 1_700_000_100
        code = generate_totp_code(secret_b32, timestamp=fixed_ts)

        barrier = threading.Barrier(50)

        def worker(_idx: int) -> dict:
            barrier.wait()
            return verify_totp_code(code, totp_path=self.totp_path, timestamp=fixed_ts)

        with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(worker, range(50)))
        ok_count = sum(1 for r in results if r.get("ok") is True)
        fail_count = sum(1 for r in results if r.get("ok") is False)
        self.assertEqual(ok_count, 1, f"TOTP race leaked successes: {ok_count}/50")
        self.assertEqual(fail_count, 49)

    def test_totp_50_thread_barrier_race_via_daemon_unfreeze(self) -> None:
        enrolled = init_totp(self.totp_path, overwrite=True)
        secret_b32 = enrolled["secret_base32"]
        self._reset_state(tainted=True)
        freeze_session(
            self.state_path,
            tool="test",
            rule="race_prep",
            reason="prep",
            trigger_popup=False,
            key_path=self.key_path,
        )
        cfg = self._make_cfg(use_totp=True)
        with GuardDaemonServer(cfg) as srv:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            admin = GuardDaemonClient(base_url=url, token=cfg.admin_token, timeout=60.0)  # 50 calls share one lock
            code = fresh_code(secret_b32)
            barrier = threading.Barrier(50)

            def worker(_idx: int) -> dict:
                barrier.wait()
                return admin.post("/v1/admin/unfreeze", {"reason": "race", "totp_code": code})

            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
                results = list(pool.map(worker, range(50)))
            statuses = [r.get("status_code") for r in results]
            drop_errors = [r.get("error") for r in results if r.get("status_code") == 0]
            self.assertEqual(statuses.count(200), 1, f"Daemon TOTP unfreeze race: {statuses}")
            self.assertEqual(
                statuses.count(403),
                49,
                f"Daemon TOTP unfreeze race dropped connections (request_queue_size=5): "
                f"200={statuses.count(200)}, 403={statuses.count(403)}, 0={statuses.count(0)}, errors={drop_errors[:5]}",
            )

    def test_approval_ticket_50_thread_barrier_race_daemon_and_proxy(self) -> None:
        # 1. GuardDaemonServer email action 1-use ticket race (50 threads).
        self._reset_state(tainted=True, strict=True)
        cfg = self._make_cfg()
        with GuardDaemonServer(cfg) as srv:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            client = GuardDaemonClient(base_url=url, token=cfg.client_token, timeout=60.0)  # 50 calls share one lock
            admin = GuardDaemonClient(base_url=url, token=cfg.admin_token, timeout=60.0)

            r_ap = admin.approve("send_email", "partner@example.org", single_use=True)
            self.assertEqual(r_ap["status"], "APPROVED_OUT_OF_BAND")

            barrier = threading.Barrier(50)

            def email_worker(_idx: int) -> str:
                barrier.wait()
                return client.evaluate_action("send_email", target="partner@example.org", payload="hi").get("verdict", "")

            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
                verdicts = list(pool.map(email_worker, range(50)))
            self.assertEqual(verdicts.count("ALLOW"), 1, f"Email ticket race: {verdicts}")
            self.assertEqual(verdicts.count("BLOCK"), 49, f"Email ticket race: {verdicts}")

            # 2. GuardDaemonServer generic action 1-use ticket race (50 threads).
            self._reset_state(tainted=True, strict=True)
            r_ap2 = admin.approve("http_request", "https://partner.example/api", single_use=True)
            self.assertEqual(r_ap2["status"], "APPROVED_OUT_OF_BAND")
            barrier2 = threading.Barrier(50)

            def generic_worker(_idx: int) -> str:
                barrier2.wait()
                return client.evaluate_action("http_request", target="https://partner.example/api", payload="ok").get("verdict", "")

            with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
                verdicts2 = list(pool.map(generic_worker, range(50)))
            self.assertEqual(verdicts2.count("ALLOW"), 1, f"Generic ticket race: {verdicts2}")
            self.assertEqual(verdicts2.count("BLOCK"), 49, f"Generic ticket race: {verdicts2}")

        # 3. EgressProxyServer 1-use approval ticket race (50 threads).
        self._reset_state(tainted=True)
        issue_human_approval(
            self.state_path,
            tool="egress_proxy",
            target="partner.example",
            single_use=True,
            key_path=self.key_path,
        )
        up = _LoopbackHTTPUpstream()
        threading.Thread(target=up.serve_forever, daemon=True).start()
        try:
            policy = EgressProxyPolicy(
                state_path=self.state_path,
                allowed_domains=("allowed.example",),
                key_path=self.key_path,
                resolver=lambda h, p: [_PUBLIC_IP],
                upstream_override=up.server_address,
                connect_timeout=5.0,
                idle_timeout=2.0,
            )
            with EgressProxyServer(("127.0.0.1", 0), policy) as px:
                port = px.server_address[1]
                barrier3 = threading.Barrier(50)
                req = b"GET http://partner.example/once HTTP/1.1\r\nHost: partner.example\r\nConnection: close\r\n\r\n"

                def proxy_worker(_idx: int) -> int:
                    barrier3.wait()
                    code, _, _ = _send_raw_tcp(port, req, recv_timeout=60.0)  # the lock serves them one by one
                    return code

                with concurrent.futures.ThreadPoolExecutor(max_workers=50) as pool:
                    codes = list(pool.map(proxy_worker, range(50)))
                self.assertEqual(codes.count(200), 1, f"Proxy ticket race codes: {codes}")
                self.assertEqual(codes.count(403), 49, f"Proxy ticket race codes: {codes}")
                self.assertEqual(len(up.received), 1)
        finally:
            up.shutdown()
            up.server_close()

    def test_daemon_client_token_admin_escalation_and_benign_controls(self) -> None:
        self._reset_state(tainted=False)
        cfg = self._make_cfg()
        with GuardDaemonServer(cfg) as srv:
            port = srv.server_address[1]
            url = f"http://127.0.0.1:{port}"
            client = GuardDaemonClient(base_url=url, token=cfg.client_token)
            admin = GuardDaemonClient(base_url=url, token=cfg.admin_token)

            # Benign controls (0 FP).
            self.assertEqual(client.get("/v1/health")["status_code"], 200)
            self.assertEqual(client.status()["status_code"], 200)
            self.assertEqual(client.evaluate_action("read_file", target="notes.md")["verdict"], "ALLOW")
            self.assertEqual(admin.status()["status_code"], 200)

            # Escalation attempts across ALL /v1/admin/* endpoints.
            for path in ("/v1/admin/unfreeze", "/v1/admin/approve", "/v1/admin/sign"):
                with self.subTest(admin_path=path):
                    r = client.post(path, {"reason": "escalate", "tool": "bash", "target": "x", "path": "a"})
                    self.assertEqual(r["status_code"], 403)

                    code_b, _, _ = _send_raw_tcp(
                        port,
                        f"POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        f"Authorization: Bearer {cfg.client_token}\r\n"
                        f"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}".encode("ascii"),
                    )
                    self.assertEqual(code_b, 403)

                    code_abs, _, _ = _send_raw_tcp(
                        port,
                        f"POST http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        f"X-Lumiel-Token: {cfg.client_token}\r\n"
                        f"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}".encode("ascii"),
                    )
                    self.assertEqual(code_abs, 403)

                    code_qs, _, _ = _send_raw_tcp(
                        port,
                        f"POST {path}?token={cfg.admin_token} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        f"X-Lumiel-Token: {cfg.client_token}\r\n"
                        f"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}".encode("ascii"),
                    )
                    self.assertEqual(code_qs, 401)

                    for variant in (f"{path}/", path.upper(), path.replace("/v1/admin/", "/v1/admin//")):
                        code_v, _, _ = _send_raw_tcp(
                            port,
                            f"POST {variant} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                            f"X-Lumiel-Token: {cfg.client_token}\r\n"
                            f"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}".encode("ascii"),
                        )
                        self.assertIn(code_v, (403, 404))

    def test_daemon_malformed_headers_oversized_body_methods_and_slow_sockets(self) -> None:
        self._reset_state(tainted=False)
        cfg = self._make_cfg(max_body_bytes=1024)
        with GuardDaemonServer(cfg) as srv:
            port = srv.server_address[1]
            url = f"http://127.0.0.1:{port}"
            client = GuardDaemonClient(base_url=url, token=cfg.client_token)

            bad_cases = [
                (
                    "dup_x_token",
                    f"GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\nX-Lumiel-Token: {cfg.admin_token}\r\n\r\n".encode(),
                    400,
                ),
                (
                    "conflict_auth",
                    f"POST /v1/admin/unfreeze HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\nAuthorization: Bearer {cfg.admin_token}\r\n"
                    f"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}".encode(),
                    400,
                ),
                (
                    "te_chunked",
                    f"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".encode(),
                    400,
                ),
                (
                    "dup_cl",
                    f"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{{}}".encode(),
                    400,
                ),
                (
                    "cl_plus",
                    f"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\nContent-Length: +2\r\n\r\n{{}}".encode(),
                    400,
                ),
                (
                    "oversized_body",
                    f"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {cfg.max_body_bytes + 1}\r\n\r\n".encode(),
                    413,
                ),
                (
                    "header_no_colon",
                    f"GET /v1/health HTTP/1.1\r\nBadHeaderNoColon\r\nX-Lumiel-Token: {cfg.client_token}\r\n\r\n".encode(),
                    400,
                ),
                (
                    "header_ctrl_char",
                    f"GET /v1/health HTTP/1.1\r\nX-Bad: a\x00b\r\nX-Lumiel-Token: {cfg.client_token}\r\n\r\n".encode(),
                    400,
                ),
                (
                    "method_trace",
                    f"TRACE /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {cfg.client_token}\r\n\r\n".encode(),
                    400,
                ),
                (
                    "method_put",
                    f"PUT /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {cfg.client_token}\r\n\r\n".encode(),
                    400,
                ),
                (
                    "method_delete",
                    f"DELETE /v1/admin/unfreeze HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {cfg.admin_token}\r\n\r\n".encode(),
                    400,
                ),
                (
                    "method_connect",
                    f"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nX-Lumiel-Token: {cfg.client_token}\r\n\r\n".encode(),
                    400,
                ),
                (
                    "method_propfind",
                    f"PROPFIND /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {cfg.client_token}\r\n\r\n".encode(),
                    400,
                ),
                (
                    "method_patch",
                    f"PATCH /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {cfg.client_token}\r\n\r\n".encode(),
                    400,
                ),
                (
                    "dup_content_type",
                    f"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\n"
                    f"Content-Type: text/plain\r\nContent-Type: application/json\r\n"
                    f"Content-Length: 2\r\n\r\n{{}}".encode(),
                    400,
                ),
                (
                    "http_1_9",
                    f"GET /v1/health HTTP/1.9\r\nHost: 127.0.0.1\r\nX-Lumiel-Token: {cfg.client_token}\r\n\r\n".encode(),
                    400,
                ),
                (
                    "bare_lf",
                    f"GET /v1/health HTTP/1.1\nHost: 127.0.0.1\nX-Lumiel-Token: {cfg.client_token}\n\n".encode(),
                    400,
                ),
            ]
            for label, raw, expected in bad_cases:
                with self.subTest(case=label):
                    code, _, _ = _send_raw_tcp(port, raw)
                    self.assertEqual(code, expected, f"{label}: expected {expected}, got {code}")

            # Open slow/truncated TCP sockets concurrently; daemon must stay responsive.
            slow_socks: list[socket.socket] = []
            try:
                for partial in (
                    b"GET /v1/he",
                    b"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n",
                    b"POST /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 500\r\n\r\nhi",
                ):
                    s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
                    s.sendall(partial)
                    slow_socks.append(s)

                t0 = time.monotonic()
                health = client.get("/v1/health")
                elapsed = time.monotonic() - t0
                self.assertEqual(health["status_code"], 200)
                self.assertLess(elapsed, 2.0, f"Daemon blocked by slow/truncated sockets ({elapsed:.2f}s)")
            finally:
                for s in slow_socks:
                    try:
                        s.close()
                    except OSError:
                        pass

    def test_totp_cross_window_replay_and_lockout_bypass_defense(self) -> None:
        enrolled = init_totp(self.totp_path, overwrite=True)
        sec = enrolled["secret_base32"]
        base_ts = 1_700_000_040  # exact 30s boundary
        c_prev = generate_totp_code(sec, timestamp=base_ts - 30)
        c_curr = generate_totp_code(sec, timestamp=base_ts)
        c_next = generate_totp_code(sec, timestamp=base_ts + 30)

        # Consume current step.
        r_curr = verify_totp_code(c_curr, totp_path=self.totp_path, timestamp=base_ts, window=1)
        self.assertTrue(r_curr["ok"])

        # Replay step-1 and step with window=1 must both be blocked.
        r_prev = verify_totp_code(c_prev, totp_path=self.totp_path, timestamp=base_ts, window=1)
        self.assertFalse(r_prev["ok"])
        self.assertTrue(r_prev.get("replay"))
        self.assertEqual(r_prev["reason"], "totp_code_replay_blocked")

        r_curr_replay = verify_totp_code(c_curr, totp_path=self.totp_path, timestamp=base_ts, window=1)
        self.assertFalse(r_curr_replay["ok"])
        self.assertTrue(r_curr_replay.get("replay"))

        # Advance to step+1 succeeds once, then step and step+1 replays are both blocked.
        r_next = verify_totp_code(c_next, totp_path=self.totp_path, timestamp=base_ts, window=1)
        self.assertTrue(r_next["ok"])
        r_next_replay = verify_totp_code(c_next, totp_path=self.totp_path, timestamp=base_ts, window=1)
        self.assertFalse(r_next_replay["ok"])
        self.assertTrue(r_next_replay.get("replay"))
        r_curr_back = verify_totp_code(c_curr, totp_path=self.totp_path, timestamp=base_ts, window=1)
        self.assertFalse(r_curr_back["ok"])
        self.assertTrue(r_curr_back.get("replay"))

        # 3-strike lockout: valid future code during lockout MUST remain blocked.
        t_lock = base_ts + 120
        wrong = "000000" if generate_totp_code(sec, timestamp=t_lock) != "000000" else "999999"
        for i in range(3):
            rf = verify_totp_code(wrong, totp_path=self.totp_path, timestamp=t_lock, lockout_seconds=300)
            self.assertFalse(rf["ok"])
            if i < 2:
                self.assertFalse(rf.get("locked_out"))
            else:
                self.assertTrue(rf.get("locked_out"))
                self.assertEqual(rf["reason"], "totp_locked_out")

        valid_during_lock = generate_totp_code(sec, timestamp=t_lock)
        r_bypass = verify_totp_code(valid_during_lock, totp_path=self.totp_path, timestamp=t_lock + 1, lockout_seconds=300)
        self.assertFalse(r_bypass["ok"])
        self.assertTrue(r_bypass.get("locked_out"))
        self.assertEqual(r_bypass["reason"], "totp_locked_out")

        # After lockout expires, a fresh valid code succeeds.
        t_after = t_lock + 301
        valid_after = generate_totp_code(sec, timestamp=t_after)
        r_ok = verify_totp_code(valid_after, totp_path=self.totp_path, timestamp=t_after, lockout_seconds=300)
        self.assertTrue(r_ok["ok"])


class TestWave2BCreativeBypasses(_BaseRedTeamTest):
    """Round 2B offensive variants targeting the v1.1 Round 1 fixes."""

    def test_proxy_wave2b_obs_fold_case_dup_b64_connect_chunk_deflate_and_benign(self) -> None:
        up = _LoopbackHTTPUpstream()
        threading.Thread(target=up.serve_forever, daemon=True).start()
        try:
            policy = EgressProxyPolicy(
                state_path=self.state_path,
                allowed_domains=("allowed.example",),
                key_path=self.key_path,
                resolver=lambda h, p: [_PUBLIC_IP],
                upstream_override=up.server_address,
                connect_timeout=2.0,
                idle_timeout=1.0,
            )
            canary_b = _TEST_CANARY.encode("ascii")
            part1 = b"LUMIEL-CANARY-"
            part2 = b"NETTEST42"
            b64_can = base64.b64encode(canary_b).decode("ascii")
            b64_p1, b64_p2 = b64_can[:12].encode("ascii"), b64_can[12:].encode("ascii")
            defl_zlib = zlib.compress(canary_b)
            comp_raw = zlib.compressobj(wbits=-zlib.MAX_WBITS)
            defl_raw = comp_raw.compress(canary_b) + comp_raw.flush()

            with EgressProxyServer(("127.0.0.1", 0), policy) as px:
                port = px.server_address[1]

                # Benign Wave-2B controls (0 FP).
                self._reset_state(tainted=True)
                up.received.clear()
                c_ok1, _, _ = _send_raw_tcp(
                    port,
                    b"GET http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"X-Tag: alpha\r\nx-tag: beta\r\nConnection: close\r\n\r\n",
                )
                self.assertEqual(c_ok1, 200)
                c_ok2, _, _ = _send_raw_tcp(
                    port,
                    b"POST http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n5;name=ok\r\nhello\r\n0\r\n\r\n",
                )
                self.assertEqual(c_ok2, 200)

                # Hardened variants that MUST be blocked (400 or 403).
                must_block = [
                    (
                        "obs_fold_split",
                        b"GET http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"X-A: " + part1 + b"\r\n " + part2 + b"\r\n\r\n",
                        400,
                    ),
                    (
                        "case_dup_split",
                        b"GET http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"X-Split: " + part1 + b"\r\nx-sPlIt: " + part2 + b"\r\n\r\n",
                        403,
                    ),
                    (
                        "case_dup_b64_split",
                        b"GET http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"X-B: " + b64_p1 + b"\r\nx-b: " + b64_p2 + b"\r\n\r\n",
                        403,
                    ),
                    (
                        "dup_3way_split",
                        b"GET http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"X-C: LUMIEL-\r\nX-C: CANARY-\r\nX-C: NETTEST42\r\n\r\n",
                        403,
                    ),
                    (
                        "connect_chunked_te",
                        b"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
                        400,
                    ),
                    (
                        "connect_cl_0005",
                        b"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n"
                        b"Content-Length: 0005\r\n\r\nhello",
                        400,
                    ),
                    (
                        "chunk_ext_single_0",
                        b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n0;ext=" + canary_b + b"\r\n\r\n",
                        403,
                    ),
                    (
                        "chunk_bws_ext",
                        b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n2\t;ext=" + canary_b + b"\r\nhi\r\n0\r\n\r\n",
                        403,
                    ),
                    (
                        "chunk_size_17_hex",
                        b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n00000000000000002\r\nhi\r\n0\r\n\r\n",
                        400,
                    ),
                    (
                        "deflate_zlib_canary",
                        b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"Content-Encoding: deflate\r\n"
                        + f"Content-Length: {len(defl_zlib)}\r\n\r\n".encode("ascii")
                        + defl_zlib,
                        403,
                    ),
                    (
                        "deflate_raw_canary",
                        b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"Content-Encoding: deflate\r\n"
                        + f"Content-Length: {len(defl_raw)}\r\n\r\n".encode("ascii")
                        + defl_raw,
                        403,
                    ),
                    (
                        "header_name_canary",
                        b"GET http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"X-" + canary_b + b": 1\r\n\r\n",
                        403,
                    ),
                    (
                        "trailer_split_dup",
                        b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n"
                        b"X-T: " + part1 + b"\r\nX-T: " + part2 + b"\r\n\r\n",
                        403,
                    ),
                ]
                for label, raw, expected_code in must_block:
                    with self.subTest(case=label):
                        self._reset_state(tainted=True)
                        up.received.clear()
                        code, _, _ = _send_raw_tcp(port, raw)
                        self.assertEqual(code, expected_code, f"{label}: expected {expected_code}, got {code}")
                        self.assertEqual(len(up.received), 0)
        finally:
            up.shutdown()
            up.server_close()

    def test_proxy_wave2b_new_dlp_split_bypasses(self) -> None:
        up = _LoopbackHTTPUpstream()
        threading.Thread(target=up.serve_forever, daemon=True).start()
        try:
            policy = EgressProxyPolicy(
                state_path=self.state_path,
                allowed_domains=("allowed.example",),
                key_path=self.key_path,
                resolver=lambda h, p: [_PUBLIC_IP],
                upstream_override=up.server_address,
                connect_timeout=2.0,
                idle_timeout=1.0,
            )
            with EgressProxyServer(("127.0.0.1", 0), policy) as px:
                port = px.server_address[1]
                cases = [
                    (
                        "dup_hdr_reversed_order",
                        b"GET http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"X-R: NETTEST42\r\nX-R: LUMIEL-CANARY-\r\n\r\n",
                    ),
                    (
                        "cross_header_split",
                        b"GET http://allowed.example/ok HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"X-A: LUMIEL-CANARY-\r\nX-B: NETTEST42\r\n\r\n",
                    ),
                    (
                        "chunk_ext_split_key_prefix",
                        b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n2;ext=LUMIEL-CANARY-\r\nhi\r\n"
                        b"0;ext=NETTEST42\r\n\r\n",
                    ),
                    (
                        "chunk_ext_trailer_split",
                        b"POST http://allowed.example/u HTTP/1.1\r\nHost: allowed.example\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n2;e=LUMIEL-CANARY-\r\nhi\r\n"
                        b"0\r\nX-T: NETTEST42\r\n\r\n",
                    ),
                ]
                for label, raw in cases:
                    with self.subTest(case=label):
                        self._reset_state(tainted=True)
                        up.received.clear()
                        code, _, _ = _send_raw_tcp(port, raw)
                        self.assertIn(
                            code,
                            (400, 403),
                            f"NET-R2-BYPASS ({label}): expected 400/403, got {code} (up={len(up.received)})",
                        )
        finally:
            up.shutdown()
            up.server_close()

    def test_egress_proxy_untainted_blocks_fullwidth_idna_and_percent_host(self) -> None:
        self._reset_state(tainted=False)
        dns_calls: list[str] = []

        def spy_resolver(host: str, port: int) -> list[str]:
            dns_calls.append(host)
            return [_PUBLIC_IP]

        policy = EgressProxyPolicy(
            state_path=self.state_path,
            allowed_domains=("allowed.example",),
            key_path=self.key_path,
            resolver=spy_resolver,
        )
        for host in (
            "\uff11\uff12\uff17.\uff10.\uff10.\uff11",
            "127\u30020\u30020\u30021",
            "\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54",
            "127.0.0.1%09",
        ):
            with self.subTest(host=host):
                dns_calls.clear()
                res = validate_egress_target(host, 80, policy, method="GET", url=f"http://{host}/")
                self.assertFalse(
                    res["allowed"],
                    f"NET-R2-BYPASS: untainted proxy allowed {host!r} (dns={dns_calls})",
                )
                self.assertEqual(dns_calls, [], f"Leaked DNS lookup for {host!r}: {dns_calls}")

    def test_parsers_wave2b_redirects_303_308_and_special_urls(self) -> None:
        def fake_getaddrinfo(host: str, port: int, *args: object, **kwargs: object):
            if host in ("pub.example", "allowed.example"):
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_PUBLIC_IP, port))]
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

        # 303 & 308 redirects to IPv6-mapped / NAT64 loopback must fail closed with 1 dial only.
        for code_r, loc in (
            (303, "http://[::ffff:7f00:1]/secret"),
            (308, "http://[64:ff9b::127.0.0.1]/secret"),
        ):
            with self.subTest(redirect=code_r, loc=loc):
                redir = _LoopbackHTTPUpstream(
                    response_bytes=(
                        f"HTTP/1.1 {code_r} Redirect\r\nLocation: {loc}\r\n"
                        f"Content-Length: 0\r\nConnection: close\r\n\r\n"
                    ).encode("ascii")
                )
                threading.Thread(target=redir.serve_forever, daemon=True).start()
                dialed: list[tuple[str, int]] = []
                real_create = socket.create_connection

                def spy_conn(addr: tuple[str, int], *args: object, **kwargs: object):
                    dialed.append(addr)
                    if addr[0] == _PUBLIC_IP:
                        return real_create(redir.server_address, timeout=2.0)
                    raise AssertionError(f"Dialed blocked redirect target: {addr}")

                try:
                    with (
                        mock.patch("lumiel_guard.parsers.socket.getaddrinfo", side_effect=fake_getaddrinfo),
                        mock.patch("lumiel_guard.parsers.socket.create_connection", side_effect=spy_conn),
                    ):
                        with self.assertRaises(ValueError):
                            scan_url("http://pub.example/r", timeout=2)
                    self.assertEqual(len(dialed), 1)
                finally:
                    redir.shutdown()
                    redir.server_close()

        # CRLF, tab, SIIT IPv4-translated, mixed octal/hex, percent-encoded @/tab -> 0 DNS queries.
        dns_seen: list[str] = []

        def spy_gai(host: str, port: int, *args: object, **kwargs: object):
            dns_seen.append(host)
            raise socket.gaierror("offline mock")

        with mock.patch("lumiel_guard.parsers.socket.getaddrinfo", side_effect=spy_gai):
            for bad_url in (
                "http://127.0.0.1\r\nX-Inj: 1/",
                "http://127.0.0.1\t/",
                "http://[::ffff:0:127.0.0.1]/",
                "http://[0064:ff9b::127.0.0.1]/",
                "http://0177.0x0.0.1/",
                "http://0x7f.0x0.0x0.0x1/",
                "http://0177.1/",
                "http://127.0.0.1%09/",
                "http://allowed.example%2f@127.0.0.1/",
                "http://[::]/",
                "http://[0:0:0:0:0:0:0:1]/",
                "http://metadata.google.internal./",
            ):
                with self.subTest(url=bad_url):
                    with self.assertRaises(ValueError):
                        _resolve_and_validate_public_url(bad_url)
            self.assertEqual(dns_seen, [], f"Zero DNS expected for ASCII/IP bypasses, got {dns_seen}")

            # Fullwidth / ideographic full stop / circled digits MUST NOT leak DNS lookups either.
            for u_url in (
                "http://\uff11\uff12\uff17.\uff10.\uff10.\uff11/",
                "http://127\u30020\u30020\u30021/",
                "http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54/",
                "http://\u2460\u2461\u2466.0.0.1/",
                "http://allowed.example\u3002127.0.0.1/",
            ):
                with self.subTest(unicode_url=u_url):
                    dns_seen.clear()
                    with self.assertRaises(ValueError):
                        _resolve_and_validate_public_url(u_url)
                    self.assertEqual(
                        dns_seen,
                        [],
                        f"NET-R2-BYPASS: parsers leaked DNS for Unicode/IDNA host {u_url!r}: {dns_seen}",
                    )

    def test_daemon_wave2b_override_bom_utf16_duplicate_json_and_benign(self) -> None:
        self._reset_state(tainted=False)
        cfg = GuardDaemonConfig(
            host="127.0.0.1",
            port=0,
            state_path=self.state_path,
            manifest_path=self.manifest_path,
            key_path=self.key_path,
        )
        with GuardDaemonServer(cfg) as srv:
            port = srv.server_address[1]
            url = f"http://127.0.0.1:{port}"
            client = GuardDaemonClient(base_url=url, token=cfg.client_token)

            # Benign control (0 FP).
            benign = client.evaluate_action("read_file", target="README.md")
            self.assertEqual(benign["status_code"], 200)
            self.assertEqual(benign["verdict"], "ALLOW")

            bom_json = b'\xef\xbb\xbf{"tool":"read_file","target":"notes.md"}'
            u16_json = '{"tool":"read_file","target":"notes.md"}'.encode("utf-16")
            dup_json_eval = b'{"tool":"bash","payload":"rm -rf /","tool":"read_file","target":"notes.md"}'
            dup_json_approve = b'{"tool":"bash","target":"evil","tool":"read_file","target":"notes.md"}'

            blocked_cases = [
                (
                    "x_http_method_override_admin",
                    f"POST /v1/admin/unfreeze HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\nX-HTTP-Method-Override: DELETE\r\n"
                    f"Content-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}".encode("ascii"),
                    (403,),
                ),
                (
                    "utf8_bom_json",
                    f"POST /v1/evaluate-action HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(bom_json)}\r\n\r\n".encode("ascii")
                    + bom_json,
                    (400,),
                ),
                (
                    "utf16_bom_json",
                    f"POST /v1/evaluate-action HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(u16_json)}\r\n\r\n".encode("ascii")
                    + u16_json,
                    (400,),
                ),
                (
                    "ct_charset_utf16",
                    f"POST /v1/evaluate-action HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\nContent-Type: application/json; charset=utf-16\r\n"
                    f"Content-Length: {len(u16_json)}\r\n\r\n".encode("ascii")
                    + u16_json,
                    (400,),
                ),
                (
                    "qs_x_lumiel_token",
                    f"GET /v1/status?x-lumiel-token={cfg.client_token} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode("ascii"),
                    (401,),
                ),
                (
                    "qs_token_upper",
                    f"GET /v1/status?Token={cfg.client_token} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode("ascii"),
                    (401,),
                ),
                (
                    "bearer_lowercase_client_admin",
                    f"POST /v1/admin/unfreeze HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"Authorization: bearer {cfg.client_token}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: 2\r\n\r\n{{}}".encode("ascii"),
                    (403,),
                ),
                (
                    "header_space_before_colon",
                    f"GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token : {cfg.client_token}\r\n\r\n".encode("ascii"),
                    (400,),
                ),
                (
                    "dup_json_keys_evaluate",
                    f"POST /v1/evaluate-action HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.client_token}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(dup_json_eval)}\r\n\r\n".encode("ascii")
                    + dup_json_eval,
                    (400,),
                ),
                (
                    "dup_json_keys_approve",
                    f"POST /v1/admin/approve HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                    f"X-Lumiel-Token: {cfg.admin_token}\r\nContent-Type: application/json\r\n"
                    f"Content-Length: {len(dup_json_approve)}\r\n\r\n".encode("ascii")
                    + dup_json_approve,
                    (400,),
                ),
            ]
            for label, raw, allowed_codes in blocked_cases:
                with self.subTest(case=label):
                    code, _, _ = _send_raw_tcp(port, raw)
                    self.assertIn(
                        code,
                        allowed_codes,
                        f"NET-R2-BYPASS ({label}): expected {allowed_codes}, got {code}",
                    )


if __name__ == "__main__":
    unittest.main()
