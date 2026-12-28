"""Network connections with extra checks. Loaded only by a call that opens one.

Copyright (c) badoncadonks.
"""

from __future__ import annotations

import http.client
import socket
import ssl
from typing import Any
import urllib.parse
import urllib.request

from .parsers import MAX_REDIRECTS, _validate_public_url


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate every HTTP redirect target against SSRF rules before following."""

    def __init__(self, max_redirects: int = MAX_REDIRECTS) -> None:
        super().__init__()
        self._redirects = 0
        self._max_redirects = max_redirects

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        self._redirects += 1
        if self._redirects > self._max_redirects:
            raise ValueError(f"Too many HTTP redirects (> {self._max_redirects}).")
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        _validate_public_url(resolved)
        return super().redirect_request(req, fp, code, msg, headers, resolved)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials the pre-validated IP directly while preserving TLS SNI & cert verification."""

    def __init__(self, pinned_ip: str, sni_host: str, port: int, timeout: float) -> None:
        ctx = ssl.create_default_context()
        super().__init__(sni_host, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._sni_host = sni_host

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)


class _WatchdogUnixConn(http.client.HTTPConnection):
    def __init__(self, socket_path: str, timeout: float = 0.5) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock
