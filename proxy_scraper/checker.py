"""Async proxy validator — tuned for large lists (100k–500k+)."""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Callable

import aiohttp
from aiohttp_socks import ProxyConnector

from .anonymity import Anonymity, classify_anonymity
from .geo import lookup_countries
from .parser import Proxy
from .protocols import Protocol
from .utils import proxy_url

JUDGES: tuple[str, ...] = (
    "http://api.ipify.org/",
    "http://checkip.amazonaws.com/",
    "http://ifconfig.me/ip",
    "http://icanhazip.com/",
    "https://api.ipify.org/",
)

SAMPLES_PER_CHECK: int = 2
LATENCY_VARIANCE_MULTIPLIER: float = 2.5
TCP_PREFILTER_TIMEOUT: float = 1.2

_IP_BODY = re.compile(
    r"^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\s*$"
)


@dataclass(slots=True)
class CheckResult:
    proxy: Proxy
    protocol: Protocol
    latency_ms: float = 0.0
    samples_ms: tuple[float, ...] = field(default_factory=tuple)
    anonymity: Anonymity = Anonymity.UNKNOWN
    country: str = ""
    ok: bool = False

    def to_dict(self) -> dict:
        return {
            "ip": self.proxy.ip,
            "port": self.proxy.port,
            "protocol": self.protocol.value,
            "user": self.proxy.user,
            "passwd": self.proxy.passwd,
            "latency_ms": round(self.latency_ms, 1),
            "samples_ms": [round(s, 1) for s in self.samples_ms],
            "anonymity": self.anonymity.value,
            "country": self.country,
        }


def _looks_like_ip(body: bytes | str) -> bool:
    if isinstance(body, bytes):
        text = body.decode("utf-8", errors="ignore").strip()
    else:
        text = body.strip()
    if not text:
        return False
    if _IP_BODY.match(text):
        return True
    token = text.split()[0].strip(",\"'")
    return bool(_IP_BODY.match(token))


async def tcp_alive(proxy: Proxy, *, timeout: float = TCP_PREFILTER_TIMEOUT) -> bool:
    try:
        conn = asyncio.open_connection(proxy.ip, proxy.port)
        _reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()
        return True
    except (asyncio.TimeoutError, OSError, ConnectionError):
        return False


async def tcp_prefilter(
    work: list[tuple[Proxy, Protocol]],
    *,
    concurrency: int = 3000,
    timeout: float = TCP_PREFILTER_TIMEOUT,
    progress_cb: Callable[[int, int], None] | None = None,
) -> list[tuple[Proxy, Protocol]]:
    if not work:
        return []
    sem = asyncio.Semaphore(concurrency)
    total = len(work)
    done = 0
    lock = asyncio.Lock()
    kept: list[tuple[Proxy, Protocol]] = []

    async def one(p: Proxy, proto: Protocol) -> None:
        nonlocal done
        async with sem:
            ok = await tcp_alive(p, timeout=timeout)
        async with lock:
            done += 1
            if ok:
                kept.append((p, proto))
            if progress_cb is not None and (done % 500 == 0 or done == total):
                progress_cb(done, total)

    await asyncio.gather(*(one(p, proto) for p, proto in work))
    return kept


def _connector_for(protocol: Protocol, proxy: Proxy) -> aiohttp.BaseConnector:
    url = proxy_url(proxy, protocol)
    if protocol == Protocol.HTTP:
        return aiohttp.TCPConnector(ssl=False, force_close=True, enable_cleanup_closed=True, limit=1)
    if protocol in (Protocol.SOCKS4, Protocol.SOCKS5):
        return ProxyConnector.from_url(url, rdns=True)
    raise ValueError(f"unsupported protocol: {protocol}")


async def _sample_judge(
    proxy: Proxy,
    protocol: Protocol,
    judge_url: str,
    *,
    timeout: float,
    require_ip_body: bool,
) -> float:
    start = time.perf_counter()
    connector = _connector_for(protocol, proxy)
    try:
        timeout_obj = aiohttp.ClientTimeout(
            total=timeout, connect=min(2.0, timeout), sock_connect=min(2.0, timeout), sock_read=timeout
        )
        async with aiohttp.ClientSession(connector=connector, timeout=timeout_obj) as session:
            kwargs: dict = {"allow_redirects": False}
            if protocol == Protocol.HTTP:
                kwargs["proxy"] = proxy_url(proxy, protocol)
            async with session.get(judge_url, **kwargs) as resp:
                if resp.status != 200:
                    return float("inf")
                body = await resp.read()
                if require_ip_body and not _looks_like_ip(body):
                    return float("inf")
    except (asyncio.TimeoutError, aiohttp.ClientError, OSError, ValueError):
        return float("inf")
    return (time.perf_counter() - start) * 1000.0


async def _check_proxy(
    proxy: Proxy,
    protocol: Protocol,
    *,
    timeout: float,
    retries: int,
    fast: bool = False,
    max_latency_ms: float | None = None,
) -> CheckResult:
    samples: list[float] = []
    n_samples = 1 if fast else SAMPLES_PER_CHECK
    require_ip = not fast
    attempts = 1 if fast else max(1, retries + n_samples - 1)

    for attempt in range(attempts):
        judge_url = JUDGES[attempt % len(JUDGES)]
        elapsed = await _sample_judge(
            proxy, protocol, judge_url, timeout=timeout, require_ip_body=require_ip
        )
        if elapsed != float("inf"):
            samples.append(elapsed)
            if len(samples) >= n_samples:
                break

    if not samples:
        return CheckResult(proxy=proxy, protocol=protocol, ok=False)

    best = min(samples)
    if max_latency_ms is not None and best > max_latency_ms:
        return CheckResult(proxy=proxy, protocol=protocol, latency_ms=best, samples_ms=tuple(samples), ok=False)

    if not fast and len(samples) > 1:
        worst = max(samples)
        if worst > best * LATENCY_VARIANCE_MULTIPLIER:
            return CheckResult(proxy=proxy, protocol=protocol, ok=False, samples_ms=tuple(samples))

    return CheckResult(proxy=proxy, protocol=protocol, latency_ms=best, samples_ms=tuple(samples), ok=True)


async def check_all(
    proxies: dict[Protocol, set[Proxy]],
    *,
    concurrency: int = 200,
    timeout: float = 8.0,
    retries: int = 2,
    progress_cb: Callable[[int, int], None] | None = None,
    fast: bool = False,
    tcp_prefilter_enabled: bool = False,
    tcp_concurrency: int = 3000,
    tcp_timeout: float = TCP_PREFILTER_TIMEOUT,
    max_latency_ms: float | None = None,
) -> list[CheckResult]:
    work: list[tuple[Proxy, Protocol]] = []
    for proto, items in proxies.items():
        for p in items:
            work.append((p, proto))
    if not work:
        return []

    if tcp_prefilter_enabled:
        work = await tcp_prefilter(work, concurrency=tcp_concurrency, timeout=tcp_timeout, progress_cb=progress_cb)
        if not work:
            return []

    sem = asyncio.Semaphore(concurrency)
    completed = 0
    total = len(work)
    lock = asyncio.Lock()

    async def run(proxy: Proxy, protocol: Protocol) -> CheckResult:
        nonlocal completed
        async with sem:
            res = await _check_proxy(
                proxy, protocol, timeout=timeout, retries=retries, fast=fast, max_latency_ms=max_latency_ms
            )
        async with lock:
            completed += 1
            if progress_cb is not None:
                progress_cb(completed, total)
        return res

    tasks = [asyncio.create_task(run(p, proto)) for p, proto in work]
    results = await asyncio.gather(*tasks, return_exceptions=False)
    return list(results)


async def enrich_results(
    results: Iterable[CheckResult],
    *,
    anonymity: bool = True,
    geo: bool = True,
    geo_concurrency: int = 50,
) -> list[CheckResult]:
    working = [r for r in results if r.ok]
    if not working:
        return list(results)
    if anonymity:
        await _annotate_anonymity(working)
    if geo:
        await _annotate_geo(working, concurrency=geo_concurrency)
    return list(results)


async def _annotate_anonymity(results: list[CheckResult]) -> None:
    sem = asyncio.Semaphore(80)

    async def run(r: CheckResult) -> None:
        async with sem:
            r.anonymity = await classify_anonymity(r.proxy, r.protocol)

    await asyncio.gather(*(run(r) for r in results))


async def _annotate_geo(results: list[CheckResult], *, concurrency: int) -> None:
    by_ip = {r.proxy.ip: r for r in results}
    countries = await lookup_countries(list(by_ip.keys()), concurrency=concurrency)
    for ip, country in countries.items():
        if ip in by_ip:
            by_ip[ip].country = country
