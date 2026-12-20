"""Regression tests for the two reported bugs.

    Bug A - "Scrape only" ended with an empty ``output/run_<...>/`` folder.
    Bug B - "Scrape and check" ended with an empty ``results.jsonl``.

The tests drive the real CLI (``main``) with the network replaced by a fake
HTTP session and deterministic judge answers, so they need neither public
sources nor working proxies.
"""

from __future__ import annotations

import asyncio
import json
import re
import socket
from pathlib import Path
from types import SimpleNamespace

import aiohttp
import pytest

from proxy_scraper import checker, cli, scraper
from proxy_scraper.parser import Proxy
from proxy_scraper.protocols import Protocol
from proxy_scraper.sources import Source

# Captured at import, before conftest replaces ``_verify_https`` with a stub.
REAL_VERIFY_HTTPS = checker._verify_https

SRC_A = Source("https://a.example/http.txt", Protocol.HTTP)
SRC_B = Source("https://b.example/http.txt", Protocol.HTTP)
SRC_S5 = Source("https://c.example/socks5.txt", Protocol.SOCKS5)
SRC_DEAD = Source("https://dead.example/http.txt", Protocol.HTTP)

LIST_A = "1.1.1.1:8080\n2.2.2.2:3128\n"
LIST_B = "1.1.1.1:8080\n3.3.3.3:80\n"  # 1.1.1.1:8080 is also in list A
LIST_S5 = "1.1.1.1:8080\n5.5.5.5:1080\n"  # same address as HTTP, other protocol


class _Resp:
    def __init__(self, status: int, text: str) -> None:
        self.status = status
        self._text = text

    async def text(self, errors: str = "ignore") -> str:
        return self._text

    async def __aenter__(self) -> _Resp:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None


class FakeInternet:
    """Stands in for ``aiohttp.ClientSession``: canned answers per URL."""

    def __init__(self, pages: dict[str, tuple[int, str]]) -> None:
        self.pages = pages
        self.requested: list[str] = []

    def get(self, url: str, **kwargs: object) -> _Resp:
        self.requested.append(url)
        status, text = self.pages.get(url, (404, ""))
        if status == "timeout":
            raise asyncio.TimeoutError
        if status == "error":
            raise aiohttp.ClientConnectionError("connection refused")
        return _Resp(status, text)

    async def __aenter__(self) -> FakeInternet:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None


def _serve(monkeypatch: pytest.MonkeyPatch, net: FakeInternet) -> FakeInternet:
    """Hand ``net`` to the scraper in place of aiohttp. The checker keeps the real one."""
    fake = SimpleNamespace(
        ClientSession=lambda *args, **kwargs: net,
        ClientTimeout=aiohttp.ClientTimeout,
        ClientError=aiohttp.ClientError,
        TCPConnector=aiohttp.TCPConnector,
    )
    monkeypatch.setattr(scraper, "aiohttp", fake)
    return net


@pytest.fixture
def internet(monkeypatch: pytest.MonkeyPatch) -> FakeInternet:
    net = _serve(
        monkeypatch, FakeInternet({s.url: (200, t) for s, t in ((SRC_A, LIST_A), (SRC_B, LIST_B), (SRC_S5, LIST_S5))})
    )
    sources = [SRC_A, SRC_B, SRC_S5, SRC_DEAD]
    monkeypatch.setattr(cli, "select_sources", lambda protocols, selected=None: tuple(sources))
    return net


def _argv(*extra: str) -> list[str]:
    return [*extra, "--non-interactive", "--no-color"]


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys, argv: list[str]) -> tuple[int, str]:
    """Run the CLI from ``tmp_path``; return its exit code and its output as one line."""
    # config.toml, sources_health.json and output/ are relative to the working directory.
    monkeypatch.chdir(tmp_path)
    rc = cli.main(_argv(*argv))
    return rc, " ".join(capsys.readouterr().out.split())


def _run_dirs(tmp_path: Path) -> list[Path]:
    return sorted((tmp_path / "output").glob("run_*"))


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


# 1. Scrape only writes received proxies to TXT
# 2. Multiple sources are processed correctly
# 3. Duplicates are removed


def test_scrape_only_writes_each_protocol_to_txt(tmp_path, monkeypatch, capsys, internet) -> None:
    """Bug A: the run folder used to stay empty."""
    rc, out = _run(tmp_path, monkeypatch, capsys, ["--scrape", "-f", "txt"])

    assert rc == 0
    assert sorted(internet.requested) == sorted(s.url for s in (SRC_A, SRC_B, SRC_S5, SRC_DEAD))
    (run_dir,) = _run_dirs(tmp_path)
    # Written as the sources arrive, so the order is whatever they arrived in.
    assert sorted(_lines(run_dir / "raw_http.txt")) == ["1.1.1.1:8080", "2.2.2.2:3128", "3.3.3.3:80"]
    assert sorted(_lines(run_dir / "raw_socks5.txt")) == ["1.1.1.1:8080", "5.5.5.5:1080"]
    assert not (run_dir / "raw_socks4.txt").exists()
    for line in _lines(run_dir / "raw_http.txt") + _lines(run_dir / "raw_socks5.txt"):
        assert line.count(":") == 1 and line.split(":")[1].isdigit()


def test_scrape_only_reports_count_and_output_paths(tmp_path, monkeypatch, capsys, internet) -> None:
    rc, out = _run(tmp_path, monkeypatch, capsys, ["--scrape", "-f", "txt"])

    assert rc == 0
    assert "5 unique proxies" in out
    for name in ("raw_http.txt", "raw_socks5.txt"):
        assert name in out


def test_scrape_only_does_not_write_the_same_txt_twice(tmp_path, monkeypatch, capsys, internet) -> None:
    """The live ``raw_<proto>.txt`` files are the txt output; other formats are added."""
    rc, _ = _run(tmp_path, monkeypatch, capsys, ["--scrape", "-f", "json"])
    assert rc == 0
    (run_dir,) = _run_dirs(tmp_path)
    names = sorted(p.name for p in run_dir.iterdir())
    assert [n for n in names if n.startswith("raw_")] == ["raw_http.txt", "raw_socks5.txt"]
    (final,) = [n for n in names if n.startswith("working_")]
    assert final.startswith("working_all_") and final.endswith(".json")
    data = json.loads((run_dir / final).read_text(encoding="utf-8"))
    assert sorted((d["ip"], d["port"], d["protocol"]) for d in data) == [
        ("1.1.1.1", 8080, "http"),
        ("1.1.1.1", 8080, "socks5"),
        ("2.2.2.2", 3128, "http"),
        ("3.3.3.3", 80, "http"),
        ("5.5.5.5", 1080, "socks5"),
    ]


async def test_scraper_hands_each_source_to_the_writer_while_running(monkeypatch) -> None:
    """Live writing: the writer is called for every non-empty source before ``scrape`` returns."""
    net = FakeInternet({s.url: (200, t) for s, t in ((SRC_A, LIST_A), (SRC_B, LIST_B))})
    _serve(monkeypatch, net)
    delivered: list[tuple[str, set[Proxy]]] = []
    finished = False

    def sink(source: Source, proxies: set[Proxy]) -> None:
        assert not finished, "writer was only called after the scrape had finished"
        delivered.append((source.url, proxies))

    out = await scraper.scrape([SRC_A, SRC_B], concurrency=2, timeout=2.0, on_source=sink)
    finished = True

    assert dict(delivered) == {
        SRC_A.url: {Proxy("1.1.1.1", 8080), Proxy("2.2.2.2", 3128)},
        SRC_B.url: {Proxy("1.1.1.1", 8080), Proxy("3.3.3.3", 80)},
    }
    assert out[Protocol.HTTP] == {Proxy("1.1.1.1", 8080), Proxy("2.2.2.2", 3128), Proxy("3.3.3.3", 80)}


async def test_progress_reports_a_running_total(monkeypatch) -> None:
    net = FakeInternet({s.url: (200, t) for s, t in ((SRC_A, LIST_A), (SRC_B, LIST_B))})
    _serve(monkeypatch, net)
    progress: list[tuple[int, int, int]] = []

    await scraper.scrape(
        [SRC_A, SRC_B], concurrency=1, timeout=2.0, progress_cb=lambda done, total, found: progress.append(
            (done, total, found)
        )
    )

    assert progress[-1][:2] == (2, 2)
    assert progress[-1][2] == 3, "found must count every proxy delivered so far"


# 4. A source failure does not silently break the run


def test_failed_sources_are_reported_and_the_rest_is_kept(
    tmp_path, monkeypatch, capsys, internet
) -> None:
    internet.pages[SRC_A.url] = (503, "")
    internet.pages[SRC_B.url] = ("timeout", "")
    rc, out = _run(tmp_path, monkeypatch, capsys, ["--scrape", "-f", "txt"])

    assert rc == 0, "two good sources still produced output"
    assert "3 sources could not be used" in out
    assert f"{SRC_A.url}: HTTP 503" in out
    assert f"{SRC_B.url}: timed out after" in out
    assert f"{SRC_DEAD.url}: HTTP 404" in out
    (run_dir,) = _run_dirs(tmp_path)
    assert sorted(_lines(run_dir / "raw_socks5.txt")) == ["1.1.1.1:8080", "5.5.5.5:1080"]


def test_unparseable_source_is_reported(tmp_path, monkeypatch, capsys, internet) -> None:
    internet.pages[SRC_A.url] = (200, "<html>maintenance</html>")
    rc, out = _run(tmp_path, monkeypatch, capsys, ["--scrape", "-f", "txt"])

    assert rc == 0
    assert f"{SRC_A.url}: no proxies found in {len('<html>maintenance</html>') } bytes" in out


async def test_parsing_error_is_reported_not_raised(monkeypatch) -> None:
    net = FakeInternet({SRC_A.url: (200, "1.1.1.1:8080")})
    _serve(monkeypatch, net)

    def broken(text: str, *, expected=None):
        raise ValueError("bad payload")

    monkeypatch.setattr(scraper, "parse", broken)
    errors: list[tuple[str, str]] = []

    out = await scraper.scrape(
        [SRC_A], timeout=2.0, on_error=lambda source, reason, exc: errors.append((source.url, reason))
    )

    assert out == {Protocol.HTTP: set()}
    assert len(errors) == 1 and errors[0][0] == SRC_A.url
    assert re.fullmatch(r"parsing raised ValueError: bad payload \(at .+:\d+\)", errors[0][1])


async def test_unexpected_fetch_error_keeps_the_other_sources(monkeypatch) -> None:
    net = FakeInternet({SRC_A.url: (200, LIST_A), SRC_B.url: (200, LIST_B)})
    real_get = net.get

    def get(url: str, **kwargs: object) -> _Resp:
        if url == SRC_B.url:
            raise RuntimeError("bug in the fetch path")
        return real_get(url, **kwargs)

    net.get = get
    _serve(monkeypatch, net)
    errors: list[str] = []

    out = await scraper.scrape(
        [SRC_A, SRC_B], timeout=2.0, on_error=lambda source, reason, exc: errors.append(reason)
    )

    assert out[Protocol.HTTP] == {Proxy("1.1.1.1", 8080), Proxy("2.2.2.2", 3128)}
    assert len(errors) == 1 and "source task failed with RuntimeError: bug in the fetch path" in errors[0]


async def test_unexpected_fetch_error_is_raised_when_not_reported(monkeypatch) -> None:
    """Without an ``on_error`` hook a bug is not hidden."""
    net = FakeInternet({SRC_A.url: ("error", "")})

    def get(url: str, **kwargs: object) -> _Resp:
        raise RuntimeError("bug in the fetch path")

    net.get = get  # type: ignore[method-assign]
    _serve(monkeypatch, net)

    with pytest.raises(RuntimeError, match="bug in the fetch path"):
        await scraper.scrape([SRC_A], timeout=2.0)
    assert len(asyncio.all_tasks()) == 1, "no scraper task may be left running"


# 5. A callback exception produces useful diagnostics


async def test_writer_exception_names_the_callback_and_stops_cleanly(monkeypatch) -> None:
    net = FakeInternet({SRC_A.url: (200, LIST_A), SRC_B.url: (200, LIST_B), SRC_S5.url: (200, LIST_S5)})
    _serve(monkeypatch, net)

    def sink(source: Source, proxies: set[Proxy]) -> None:
        raise OSError("disk is full")

    with pytest.raises(RuntimeError, match=r"sink\(\) raised OSError: disk is full") as caught:
        await scraper.scrape([SRC_A, SRC_B, SRC_S5], timeout=2.0, on_source=sink)

    assert isinstance(caught.value.__cause__, OSError)
    assert len(asyncio.all_tasks()) == 1, "the other source tasks must not be left running"


def test_cli_reports_a_broken_writer_and_fails(tmp_path, monkeypatch, capsys, internet) -> None:
    from proxy_scraper import run_writer

    def add(self, protocol, proxies) -> None:
        raise OSError("disk is full")

    monkeypatch.setattr(run_writer.RawWriter, "add", add)
    rc, out = _run(tmp_path, monkeypatch, capsys, ["--scrape", "-f", "txt"])

    assert rc == 1
    assert "Run failed:" in out
    assert "add_source() raised OSError: disk is full" in out


async def test_progress_callback_exception_is_reported(monkeypatch) -> None:
    net = FakeInternet({SRC_A.url: (200, LIST_A)})
    _serve(monkeypatch, net)

    def progress(done: int, total: int, found: int) -> None:
        raise ValueError("display is gone")

    with pytest.raises(RuntimeError, match=r"progress\(\) raised ValueError: display is gone"):
        await scraper.scrape([SRC_A], timeout=2.0, progress_cb=progress)


# 6. Scrape and check writes successful results to JSONL


@pytest.fixture
def judge(monkeypatch: pytest.MonkeyPatch) -> _Judge:
    """Deterministic answers: which ports are open and what the judges reply."""
    state = _Judge()

    async def reachable(proxy: Proxy, timeout: float) -> bool:
        return f"{proxy.ip}:{proxy.port}" in state.open_ports

    async def sample(proxy: Proxy, protocol: Protocol, judge_url: str, *, timeout: float, **kwargs):
        return state[f"{proxy.ip}:{proxy.port}", protocol]

    monkeypatch.setattr(checker, "tcp_reachable", reachable)
    monkeypatch.setattr(checker, "_sample_judge", sample)
    return state


class _Judge:
    """``judge["ip:port"]`` (HTTP by default, ``judge["ip:port", protocol]``
    otherwise) is the judge's latency answer; ``inf`` or no entry means no
    answer, a list gives a different answer to each request of one check.
    ``open_ports`` is the set of ``ip:port`` the port probe accepts."""

    def __init__(self) -> None:
        self.answers: dict[tuple[str, int, Protocol], list[float]] = {}
        self.open_ports: set[str] = set()

    @staticmethod
    def _key(address: str, protocol: Protocol) -> tuple[str, int, Protocol]:
        ip, port = address.rsplit(":", 1)
        return ip, int(port), protocol

    def __getitem__(self, key) -> float:
        if isinstance(key, tuple):
            address, protocol = key
        else:
            address, protocol = key, Protocol.HTTP
        answers = self.answers.get(self._key(address, protocol), [float("inf")])
        return answers.pop(0) if len(answers) > 1 else answers[0]

    def __setitem__(self, key, value) -> None:
        if isinstance(key, tuple):
            address, protocol = key
        else:
            address, protocol = key, Protocol.HTTP
        self.answers[self._key(address, protocol)] = list(value) if isinstance(value, list) else [value]


def _working(judge: _Judge, *addresses: str, protocol: Protocol = Protocol.HTTP) -> None:
    """Mark ``addresses`` as reachable and fast. 3.3.3.3:80 stays closed."""
    judge.open_ports.update(addresses)
    for address in addresses:
        judge[address, protocol] = 120.0


def test_run_writes_working_proxies_to_jsonl_and_txt(
    tmp_path, monkeypatch, capsys, internet, judge
) -> None:
    """Bug B: ``results.jsonl`` used to stay empty."""
    _working(judge, "1.1.1.1:8080")
    _working(judge, "5.5.5.5:1080", protocol=Protocol.SOCKS5)
    judge.open_ports.add("2.2.2.2:3128")
    judge["2.2.2.2:3128"] = float("inf")  # open port, but no judge answer

    rc, out = _run(tmp_path, monkeypatch, capsys, ["-f", "txt"])

    assert rc == 0
    (run_dir,) = _run_dirs(tmp_path)
    records = [json.loads(line) for line in _lines(run_dir / "results.jsonl")]
    assert sorted((r["ip"], r["port"], r["protocol"]) for r in records) == [
        ("1.1.1.1", 8080, "http"),
        ("5.5.5.5", 1080, "socks5"),
    ]
    assert _lines(run_dir / "working_http.txt") == ["1.1.1.1:8080"]
    assert _lines(run_dir / "working_socks5.txt") == ["5.5.5.5:1080"]
    assert "Working Proxies Summary" in out


# 7. Checker sessions stay available for every verification request


@pytest.mark.parametrize("protocol", [Protocol.SOCKS4, Protocol.SOCKS5])
async def test_https_verification_runs_while_the_session_is_still_open(
    monkeypatch: pytest.MonkeyPatch, protocol: Protocol
) -> None:
    """A proxy-owned session must not be closed before ``_verify_https`` uses it."""
    # Port 9 (discard) on localhost refuses the connection, so the real
    # verification makes one attempt without touching the network.
    proxy = Proxy("127.0.0.1", 9)
    closed_when_called: list[bool] = []
    sessions: list = []

    async def judge_ok(*args, **kwargs) -> float:
        return 120.0

    async def spying_verify(proxy, protocol, *, timeout, session=None, reject_ips=None) -> bool:
        closed_when_called.append(session.closed)
        return await REAL_VERIFY_HTTPS(
            proxy, protocol, timeout=timeout, session=session, reject_ips=reject_ips
        )

    real_session_for = checker._session_for

    def spying_session_for(proxy: Proxy, protocol: Protocol):
        session = real_session_for(proxy, protocol)
        sessions.append(session)
        return session

    monkeypatch.setattr(checker, "_sample_judge", judge_ok)
    monkeypatch.setattr(checker, "_verify_https", spying_verify)
    monkeypatch.setattr(checker, "_session_for", spying_session_for)

    result = await checker._check_proxy(
        proxy, protocol, timeout=3.0, retries=1, require_https=True
    )

    assert closed_when_called == [False], "HTTPS verification was given a closed session"
    assert result.ok is False  # the tunnel could not be opened: the proxy is honestly rejected
    assert len(sessions) == 1 and sessions[0].closed, "the session is closed once the check is over"


# 8. One failed proxy does not prevent the others from being checked


async def test_prefilter_never_opens_more_sockets_than_the_descriptor_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Bug B: 3000 simultaneous probes hit ``[Errno 24] Too many open files``."""
    monkeypatch.setattr(checker, "fd_budget", lambda: 8, raising=False)
    in_flight = {"now": 0, "peak": 0}

    async def probe(proxy: Proxy, timeout: float) -> bool:
        in_flight["now"] += 1
        in_flight["peak"] = max(in_flight["peak"], in_flight["now"])
        await asyncio.sleep(0.01)
        in_flight["now"] -= 1
        return False

    monkeypatch.setattr(checker, "tcp_reachable", probe)
    proxies = {Protocol.HTTP: {Proxy(f"1.1.1.{i}", 80) for i in range(1, 201)}}

    out = await checker.prefilter(proxies, concurrency=3000, timeout=0.7)

    assert in_flight["peak"] <= 8
    assert out == {Protocol.HTTP: set()}


def test_fd_budget_is_bounded_and_usable() -> None:
    import resource

    from proxy_scraper import utils

    soft, _hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    expected = 2048 if soft == resource.RLIM_INFINITY else max(32, (soft - 128) // 2)
    assert utils.fd_budget() == expected
    assert expected <= max(soft - 128, 0), "the budget must leave descriptors for everything else"


async def test_a_socks_proxy_that_refuses_the_connection_is_only_a_failed_check(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``aiohttp_socks.ProxyConnectionError`` is not a ``ProxyError``: it must not escape."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    server.close()  # nothing listens on the port now: every connection is refused

    real_sample = checker._sample_judge

    async def sample(proxy: Proxy, protocol: Protocol, judge_url: str, *, timeout: float, **kwargs):
        if protocol == Protocol.HTTP:  # only the SOCKS proxy goes through the real code path
            return 120.0
        return await real_sample(proxy, protocol, judge_url, timeout=timeout, **kwargs)

    monkeypatch.setattr(checker, "_sample_judge", sample)
    errors: list[str] = []

    results = await checker.check_all(
        {Protocol.SOCKS5: {Proxy("127.0.0.1", port)}, Protocol.HTTP: {Proxy("1.1.1.1", 8080)}},
        concurrency=4,
        timeout=2.0,
        retries=1,
        on_error=lambda item, exc: errors.append(str(exc)),
    )

    assert sorted((r.proxy.ip, r.ok) for r in results) == [("1.1.1.1", True), ("127.0.0.1", False)]
    assert errors == []


async def test_a_crashing_check_is_reported_and_the_other_proxies_are_still_checked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def sample(proxy: Proxy, protocol: Protocol, judge_url: str, *, timeout: float, **kwargs):
        if proxy.ip == "9.9.9.9":
            raise RuntimeError("boom")
        return 120.0

    monkeypatch.setattr(checker, "_sample_judge", sample)
    errors: list[str] = []

    results = await checker.check_all(
        {Protocol.HTTP: {Proxy("9.9.9.9", 80), Proxy("1.1.1.1", 8080)}},
        concurrency=4,
        timeout=2.0,
        retries=1,
        on_error=lambda item, exc: errors.append(str(exc)),
    )

    assert sorted((r.proxy.ip, r.ok) for r in results) == [("1.1.1.1", True)]
    assert errors == ["check failed for http://9.9.9.9:80: boom"]


def test_run_keeps_going_after_one_proxy_crashes_the_checker(
    tmp_path, monkeypatch, capsys, internet, judge
) -> None:
    _working(judge, "1.1.1.1:8080")
    judge.open_ports.add("3.3.3.3:80")
    real_sample = checker._sample_judge  # the fixture's deterministic judge

    async def sample(proxy: Proxy, protocol: Protocol, judge_url: str, *, timeout: float, **kwargs):
        if proxy.ip == "3.3.3.3":
            raise RuntimeError("boom")
        return await real_sample(proxy, protocol, judge_url, timeout=timeout, **kwargs)

    monkeypatch.setattr(checker, "_sample_judge", sample)
    rc, out = _run(tmp_path, monkeypatch, capsys, ["-f", "txt"])

    assert rc == 0
    (run_dir,) = _run_dirs(tmp_path)
    assert [json.loads(line)["ip"] for line in _lines(run_dir / "results.jsonl")] == ["1.1.1.1"]
    assert "1 proxy could not be used" in out
    assert "RuntimeError: check failed for http://3.3.3.3:80: boom" in out


# 9. Output files are flushed and closed


class _SpyWriter:
    """Mix in for a writer: remember every instance and the handles it opened."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.handles: list = []  # type: ignore[attr-defined]
        self.instances.append(self)  # type: ignore[attr-defined]

    def close(self) -> None:
        # The real close() forgets its handles; keep them so a test can see they are shut.
        self.handles = _live_handles(self)  # type: ignore[arg-type]
        super().close()


def _live_handles(writer) -> list:
    if hasattr(writer, "_jsonl"):
        return [writer._jsonl, *writer._txt.values()]
    return list(writer._handles.values())


@pytest.mark.parametrize(
    "argv, writer_name, expected",
    [
        (["--scrape", "-f", "txt"], "RawWriter", ["raw_http.txt", "raw_socks5.txt"]),
        # Run mode writes results.jsonl and working_<proto>.txt live, then the
        # dated working_<proto>_<date>.txt files at the end (unchanged behaviour).
        (["-f", "txt"], "LiveWriter", ["results.jsonl", "working_http.txt", "working_socks5.txt"]),
    ],
)
def test_output_files_are_flushed_and_closed(
    tmp_path, monkeypatch, capsys, internet, judge, argv, writer_name, expected
) -> None:
    from proxy_scraper import run_writer

    _working(judge, "1.1.1.1:8080")
    _working(judge, "5.5.5.5:1080", protocol=Protocol.SOCKS5)
    base = getattr(run_writer, writer_name)
    spy = type(f"Spy{writer_name}", (_SpyWriter, base), {"instances": []})
    monkeypatch.setattr(cli, writer_name, spy)

    rc, _ = _run(tmp_path, monkeypatch, capsys, argv)

    assert rc == 0
    (writer,) = spy.instances
    (run_dir,) = _run_dirs(tmp_path)
    names = sorted(p.name for p in run_dir.iterdir())
    assert set(expected) <= set(names)
    assert all(
        re.fullmatch(r"working_(http|socks5)_\d{4}-\d{2}-\d{2}\.txt", n) for n in set(names) - set(expected)
    )
    for name in expected:  # flushed: the content is on disk ...
        assert (run_dir / name).read_bytes()
    assert writer.handles and all(handle.closed for handle in writer.handles)  # ... and closed


def test_broken_serialization_is_named(tmp_path: Path) -> None:
    from proxy_scraper.checker import CheckResult
    from proxy_scraper.run_writer import LiveWriter

    writer = LiveWriter(tmp_path, ["txt"])
    try:
        result = CheckResult(proxy=Proxy("1.1.1.1", 8080), protocol=Protocol.HTTP, ok=True)
        result.country = object()  # type: ignore[assignment]
        with pytest.raises(RuntimeError, match=r"could not serialize 1\.1\.1\.1:8080:"):
            writer.add(result)
        assert writer.results_path.read_text(encoding="utf-8") == ""
    finally:
        writer.close()


# 10. Empty results are reported explicitly


def test_run_with_no_working_proxy_says_why_and_fails(
    tmp_path, monkeypatch, capsys, internet, judge
) -> None:
    """Not one usable proxy: say why, instead of ending like a success."""
    # 5.5.5.5:1080 keeps a closed port; 3.3.3.3:80 and 2.2.2.2:3128 have an
    # open port but no judge answer, and so has 1.1.1.1:8080 as SOCKS5.
    judge.open_ports.update({"3.3.3.3:80", "2.2.2.2:3128", "1.1.1.1:8080"})
    judge["3.3.3.3:80"] = float("inf")
    judge["2.2.2.2:3128"] = float("inf")
    judge["1.1.1.1:8080"] = [40.0, 4000.0]  # as HTTP: unstable latency, fails the stability test

    rc, out = _run(tmp_path, monkeypatch, capsys, ["-f", "txt"])

    assert rc == 1
    assert "No working proxies:" in out
    assert "of 5 scraped proxies, 1 had a closed port, 3 did not answer a judge server" in out
    assert "1 failed the stability or HTTPS test and 0 were slower than the limit" in out
    assert "results.jsonl is empty" in out
    (run_dir,) = _run_dirs(tmp_path)
    assert (run_dir / "results.jsonl").read_text(encoding="utf-8") == ""
    assert not (run_dir / "working_http.txt").exists()


def test_run_with_only_slow_proxies_writes_nothing_and_says_why(
    tmp_path, monkeypatch, capsys, internet, judge
) -> None:
    """Above the latency limit is not "working": nothing is written, and the
    live ``results.jsonl`` agrees with the final files."""
    _working(judge, "1.1.1.1:8080")
    judge["1.1.1.1:8080"] = 5000.0  # answers, but slower than the balanced preset allows

    rc, out = _run(tmp_path, monkeypatch, capsys, ["-f", "txt"])

    assert rc == 1
    assert "No working proxies:" in out
    assert "of 5 scraped proxies, 3 had a closed port, 1 did not answer a judge server" in out
    assert "0 failed the stability or HTTPS test and 1 was slower than the limit" in out
    assert "results.jsonl is empty" in out
    (run_dir,) = _run_dirs(tmp_path)
    assert (run_dir / "results.jsonl").read_text(encoding="utf-8") == ""
    assert sorted(p.name for p in run_dir.iterdir()) == ["results.jsonl"]


def test_scrape_only_with_nothing_scraped_says_why(
    tmp_path, monkeypatch, capsys, internet
) -> None:
    for source in (SRC_A, SRC_B, SRC_S5, SRC_DEAD):
        internet.pages[source.url] = (404, "")

    rc, out = _run(tmp_path, monkeypatch, capsys, ["--scrape", "-f", "txt"])

    assert rc == 1
    assert "Nothing was scraped: all 4 sources failed, so no file was written" in out
    assert f"{SRC_DEAD.url}: HTTP 404" in out
    assert _run_dirs(tmp_path) == [], "no empty run folder is left behind"


def test_no_sources_selected_is_reported(tmp_path, monkeypatch, capsys, internet) -> None:
    monkeypatch.setattr(cli, "select_sources", lambda protocols, selected=None: ())

    rc, out = _run(tmp_path, monkeypatch, capsys, ["--scrape", "-f", "txt"])

    assert rc == 1
    assert "No sources match these protocols and providers" in out


# Diagnostics must survive whatever the terminal width is.


def test_problem_report_prints_urls_verbatim(capsys) -> None:
    """A URL with ``[brackets]`` must not be eaten as Rich markup."""
    problems = cli._Problems("source", "sources")
    problems.add("https://x.example/[weird]", "HTTP 404 [red]")
    problems.report()
    assert "https://x.example/[weird]: HTTP 404 [red]" in " ".join(capsys.readouterr().out.split())
