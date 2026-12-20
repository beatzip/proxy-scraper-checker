"""The HTTPS check must not hide every free proxy from the results.

conftest.py replaces ``_verify_https`` with an always-true stub, so the real
function is captured at import time here and put back inside each test.
"""

from __future__ import annotations

import asyncio
import contextlib

import pytest

from proxy_scraper import __version__, checker
from proxy_scraper.parser import Proxy
from proxy_scraper.protocols import Protocol

REAL_VERIFY_HTTPS = checker._verify_https
EXIT_IP = b"93.184.216.34"
JUDGE = "http://localhost:9/"


async def _http_only_proxy(reader, writer):
    """Answers plain HTTP, refuses CONNECT - like most free HTTP proxies."""
    head = await reader.readuntil(b"\r\n\r\n")
    if head.startswith(b"CONNECT"):
        writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    else:
        writer.write(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s" % (len(EXIT_IP), EXIT_IP)
        )
    await writer.drain()


@contextlib.asynccontextmanager
async def _serve():
    async def safe(reader, writer):
        with contextlib.suppress(Exception):
            await _http_only_proxy(reader, writer)
        writer.close()

    server = await asyncio.start_server(safe, "127.0.0.1", 0)
    async with server:
        yield Proxy("127.0.0.1", server.sockets[0].getsockname()[1])


@pytest.fixture
def real_https(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(checker, "_verify_https", REAL_VERIFY_HTTPS)
    monkeypatch.setattr(checker, "JUDGES", (JUDGE,))


async def test_http_only_proxy_is_kept_by_default(real_https) -> None:
    async with _serve() as proxy:
        results = await checker.check_all({Protocol.HTTP: {proxy}}, timeout=3.0, retries=1)
    assert [r.ok for r in results] == [True]


async def test_require_https_drops_http_only_proxy(real_https) -> None:
    async with _serve() as proxy:
        results = await checker.check_all(
            {Protocol.HTTP: {proxy}}, timeout=3.0, retries=1, require_https=True
        )
    assert [r.ok for r in results] == [False]


def test_version_matches_changelog() -> None:
    assert __version__ == "3.4.6"
