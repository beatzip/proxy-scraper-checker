"""Async source scraper.

Pulls a configured set of sources concurrently, parses each payload, and
returns the deduplicated union. Per-source success and failure counts are
recorded into a ``SourceHealthBook`` so chronically dead sources can be
auto-skipped on subsequent runs.

Every failed source is also reported through ``on_error`` (URL plus the
reason: HTTP status, timeout, empty or unparseable payload) so a run that
collects nothing can say why instead of ending silently.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable
from itertools import cycle

import aiohttp

from .parser import Proxy, parse
from .protocols import Protocol
from .sources import Source, SourceHealthBook
from .utils import CallbackError, call_callback, gather_settled, where_raised

_USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edg/130.0.0.0",
    "Mozilla/5.0 (X11; Ubuntu; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
)

_ua_cycle = cycle(_USER_AGENTS)

# ``(source, reason, exception)`` - ``source`` is the source that failed, or
# ``None`` when the failure is not tied to one source.
ErrorCb = Callable[[Source | None, str, BaseException | None], None]


def _pick_headers(source: Source) -> dict[str, str]:
    base = {"User-Agent": next(_ua_cycle)}
    base.update(source.headers)
    return base


def _describe(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"


async def _fetch_one(
    session: aiohttp.ClientSession,
    source: Source,
    *,
    timeout: float,
    health: SourceHealthBook,
    on_error: ErrorCb | None = None,
) -> set[Proxy]:
    if health.is_stale(source):
        return set()

    def fail(reason: str, exc: BaseException | None = None) -> set[Proxy]:
        health.record_failure(source)
        if on_error is not None:
            on_error(source, reason, exc)
        return set()

    try:
        async with session.get(
            source.url,
            headers=_pick_headers(source),
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=True,
        ) as resp:
            if resp.status != 200:
                return fail(f"HTTP {resp.status}")
            text = await resp.text(errors="ignore")
    except asyncio.TimeoutError:
        return fail(f"timed out after {timeout:g}s")
    except aiohttp.ClientError as exc:
        return fail(_describe(exc))

    if not text:
        return fail("empty response")

    try:
        parsed = parse(text, expected=source.protocol)
    except Exception as exc:  # a malformed payload must not end the scrape
        return fail(f"parsing raised {_describe(exc)}{where_raised(exc)}", exc)
    if parsed:
        health.record_success(source, count=len(parsed))
    else:
        fail(f"no proxies found in {len(text):,} bytes")
    return parsed


async def scrape(
    sources: Iterable[Source],
    *,
    concurrency: int = 50,
    timeout: float = 15.0,
    health: SourceHealthBook | None = None,
    progress_cb: Callable[[int, int, int], None] | None = None,
    on_source: Callable[[Source, set[Proxy]], None] | None = None,
    on_error: ErrorCb | None = None,
) -> dict[Protocol, set[Proxy]]:
    sources = tuple(sources)
    if not sources:
        return {}

    health = health or SourceHealthBook(auto_load=False)
    out: dict[Protocol, set[Proxy]] = {}
    total = len(sources)
    completed = 0
    union: set[Proxy] = set()  # every proxy delivered so far, for the running total
    lock = asyncio.Lock()

    connector = aiohttp.TCPConnector(limit=concurrency, ttl_dns_cache=300, ssl=False)
    async with aiohttp.ClientSession(connector=connector) as session:
        sem = asyncio.Semaphore(concurrency)

        async def run(src: Source) -> set[Proxy]:
            nonlocal completed
            async with sem:
                proxies = await _fetch_one(session, src, timeout=timeout, health=health, on_error=on_error)
            async with lock:
                completed += 1
                if on_source is not None and proxies:
                    call_callback(on_source, src, proxies)
                union.update(proxies)
                if progress_cb is not None:
                    call_callback(progress_cb, completed, total, len(union))
            return proxies

        outcomes = await gather_settled(asyncio.create_task(run(s)) for s in sources)

    for src, outcome in zip(sources, outcomes):
        bucket = out.setdefault(src.protocol, set())
        if not isinstance(outcome, BaseException):
            bucket.update(outcome)
        elif isinstance(outcome, CallbackError) or not isinstance(outcome, Exception):
            # A failed writer/progress hook, a cancellation or Ctrl-C: the run
            # cannot continue meaningfully.
            raise outcome
        elif on_error is None:
            raise outcome
        else:
            # Not a fetch failure (those are reported by _fetch_one): a bug or
            # a bad URL. Report it and keep the other sources.
            on_error(src, f"source task failed with {_describe(outcome)}{where_raised(outcome)}", outcome)

    return out
