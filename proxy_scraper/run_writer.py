from __future__ import annotations

import json
import time
from pathlib import Path
from typing import TextIO

from .checker import CheckResult
from .parser import Proxy
from .protocols import Protocol
from .sources import Source

NEWLINE = chr(10)


def _write(handle: TextIO, path: Path, text: str) -> None:
    """Write and flush one record, naming the file if that is not possible."""
    try:
        handle.write(text)
        handle.flush()
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"could not write {path}: {type(exc).__name__}: {exc}") from exc


def _close_all(handles: list[TextIO]) -> None:
    """Close every handle even if one of them fails, then raise that failure."""
    failed: BaseException | None = None
    for handle in handles:
        try:
            handle.close()
        except OSError as exc:
            failed = failed or exc
    if failed is not None:
        raise failed


class LiveWriter:
    """Append-only output folder: ``output/run_<date>/``.

    Every working proxy is written to ``results.jsonl`` and flushed the
    moment it is found, so a crash or Ctrl-C mid-run still leaves what was
    already found.
    """

    def __init__(self, root: Path, formats: list[str]) -> None:
        stamp = time.strftime("%Y-%m-%d_%H%M%S")
        self.dir = root / f"run_{stamp}"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.formats = formats
        self.results_path = self.dir / "results.jsonl"
        self._jsonl: TextIO = self.results_path.open("a", encoding="utf-8")
        self._txt: dict[str, TextIO] = {}
        self._count = 0

    @property
    def count(self) -> int:
        return self._count

    def add(self, result: CheckResult) -> None:
        if not result.ok:
            return
        try:
            record = json.dumps(result.to_dict())
        except (TypeError, ValueError) as exc:
            raise RuntimeError(f"could not serialize {result.proxy.ip}:{result.proxy.port}: {exc}") from exc
        self._count += 1
        _write(self._jsonl, self.results_path, record + NEWLINE)
        if "txt" in self.formats:
            proto = result.protocol.label.lower()
            handle = self._txt.get(proto)
            if handle is None:
                path = self.dir / f"working_{proto}.txt"
                handle = path.open("a", encoding="utf-8")
                self._txt[proto] = handle
            _write(handle, path, _addr_line(result.proxy) + NEWLINE)

    def close(self) -> None:
        _close_all([self._jsonl, *self._txt.values()])
        self._txt = {}

    def __enter__(self) -> LiveWriter:
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def _addr_line(proxy: Proxy) -> str:
    if proxy.has_auth:
        return f"{proxy.user}:{proxy.passwd}@{proxy.ip}:{proxy.port}"
    return f"{proxy.ip}:{proxy.port}"


class RawWriter:
    """Append-only sink for scrape-only mode: ``output/run_<date>/raw_<proto>.txt``.

    One ``ip:port`` per line, one file per protocol, written and flushed as
    each source comes in. A proxy is written once per protocol file; the same
    address offered under two protocols belongs in both files.
    """

    def __init__(self, root: Path) -> None:
        stamp = time.strftime("%Y-%m-%d_%H%M%S")
        self.dir = root / f"run_{stamp}"
        self.dir.mkdir(parents=True, exist_ok=True)
        self._handles: dict[str, TextIO] = {}
        self._paths: dict[str, Path] = {}
        self._seen: set[tuple[str, str, int]] = set()
        self._count = 0

    @property
    def count(self) -> int:
        return self._count

    def files(self) -> list[Path]:
        """The TXT files written so far, in protocol order."""
        return [self._paths[proto] for proto in sorted(self._paths)]

    def add(self, protocol: Protocol, proxies) -> None:
        proto = protocol.label.lower()
        handle = self._handles.get(proto)
        if handle is None:
            path = self.dir / f"raw_{proto}.txt"
            handle = path.open("a", encoding="utf-8")
            self._handles[proto] = handle
            self._paths[proto] = path
        for proxy in proxies:
            key = (proto, proxy.ip, proxy.port)
            if key in self._seen:
                continue
            self._seen.add(key)
            _write(handle, self._paths[proto], _addr_line(proxy) + NEWLINE)
            self._count += 1
        handle.flush()

    def add_source(self, source: Source, proxies) -> None:
        """``on_source`` callback for :func:`proxy_scraper.scraper.scrape`."""
        self.add(source.protocol, proxies)

    def close(self) -> None:
        _close_all(list(self._handles.values()))
        self._handles = {}

    def __enter__(self) -> RawWriter:
        return self

    def __exit__(self, *exc) -> None:
        self.close()
