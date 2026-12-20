"""Command-line interface and pipeline orchestrator.

Two workflows are supported:

    - ``scrape``: pull proxies from configured sources and write them raw to
      disk (no validation). Useful as a fast first pass.
    - ``check``: validate a previously scraped file (or any file of proxy
      addresses in ``ip:port`` format) and write the working subset.
    - ``run``:   full pipeline - scrape + validate (default).
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from rich.markup import escape

from . import __version__
from .checker import CheckResult, check_all, enrich_results, prefilter
from .config import Config
from .filter import filter_targets, targets_by_names
from .output import write_all
from .parser import Proxy, parse
from .protocols import ALL_PROTOCOLS, Protocol
from .providers import (
    parse_provider_list,
    provider_stats,
    select_sources,
    unknown_providers,
)
from .run_writer import LiveWriter, RawWriter
from .scraper import scrape
from .sources import SourceHealthBook
from .theme import CYAN, GREEN, MUTED, RED
from .ui import (
    SimpleDashboard,
    SimpleProgress,
    banner,
    console,
    summary_table,
)
from .utils import raise_fd_limit_windows, run_async, where_raised

# Quality presets - exposed as CLI choices for ``--preset``.

PRESETS = {
    "ultimate": dict(timeout=3.0, max_latency_ms=1500.0, retries=1, concurrency=800),
    "balanced": dict(timeout=6.0, max_latency_ms=3500.0, retries=2, concurrency=800),
    "recommended": dict(timeout=8.0, max_latency_ms=6000.0, retries=3, concurrency=800),
    "catch-all": dict(timeout=15.0, max_latency_ms=12000.0, retries=3, concurrency=600),
}


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser.

    Single parser, no subcommands. The pipeline mode is inferred:

        * ``python main.py``                       -> run   (scrape + validate)
        * ``python main.py --scrape``              -> scrape (raw, no validation)
        * ``python main.py proxies.txt``           -> check (validate the file)
        * ``python main.py --scrape proxies.txt``  -> error (modes are exclusive)
    """
    parser = argparse.ArgumentParser(
        prog="zyre-proxy-scraper",
        description="Scrape and validate free public proxies across HTTP, SOCKS4, SOCKS5.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--scrape",
        action="store_true",
        help="Scrape only (no validation). Without this flag, the default is 'run' (scrape+validate).",
    )
    parser.add_argument(
        "input_file",
        nargs="?",
        default=None,
        type=Path,
        help="(check mode) Path to a file containing proxies (one per line, ip:port format).",
    )
    parser.add_argument(
        "--protocol",
        "-p",
        action="append",
        choices=[p.value for p in ALL_PROTOCOLS],
        help="Protocol to scrape. Repeatable. Default: all.",
    )
    parser.add_argument("--preset", choices=[*PRESETS, "custom"], default="balanced")
    parser.add_argument("--timeout", type=float, help="Override preset timeout (seconds).")
    parser.add_argument("--max-latency", type=float, help="Override preset max latency (ms).")
    parser.add_argument("--retries", type=int, help="Override preset retries.")
    parser.add_argument("--concurrency", type=int, help="Override concurrency.")
    parser.add_argument(
        "--require-https",
        action="store_true",
        help="Also drop proxies that cannot tunnel HTTPS (strict, far fewer results).",
    )
    parser.add_argument(
        "--output-format",
        "-f",
        action="append",
        choices=["txt", "txt-url", "json", "csv", "combined"],
        help="Output format(s). Repeatable. Default: txt.",
    )
    parser.add_argument("--out-dir", type=Path, default=None, help="Directory to write outputs to.")
    parser.add_argument("--config", type=Path, default=Path("config.toml"), help="Config file path.")
    parser.add_argument(
        "--non-interactive", action="store_true", help="Disable all prompts; use defaults / config."
    )
    parser.add_argument("--no-color", action="store_true", help="Disable Rich colors.")
    parser.add_argument(
        "--reset-health", action="store_true", help="Forget the source health ledger before scraping."
    )
    parser.add_argument(
        "--enrich", action="store_true", help="Force-enable anonymity + geo enrichment (overrides config)."
    )
    parser.add_argument(
        "--providers",
        help="Only scrape these providers (comma separated, supports * wildcards). 'all' = every provider.",
    )
    parser.add_argument(
        "--list-providers",
        action="store_true",
        help="Show provider names, source counts and last-known proxy counts, then exit.",
    )
    return parser


def _resolve_command(args: argparse.Namespace) -> str:
    """Pick the pipeline mode from the parsed args."""
    if args.scrape and args.input_file is not None:
        raise SystemExit("error: --scrape and an input file are mutually exclusive")
    if args.scrape:
        return "scrape"
    if args.input_file is not None:
        return "check"
    return "run"


_PRESET_KEYS = (
    ("timeout", "timeout"),
    ("max_latency", "max_latency_ms"),
    ("retries", "retries"),
    ("concurrency", "concurrency"),
)


def _apply_preset(args: argparse.Namespace, cfg: Config | None = None) -> dict:
    preset = PRESETS.get(args.preset) or PRESETS["balanced"]
    out: dict = {}
    for arg_name, preset_key in _PRESET_KEYS:
        cli_value = getattr(args, arg_name, None)
        if cli_value is not None:
            out[preset_key] = cli_value
        elif cfg is not None and cfg.has_explicit("checker", preset_key):
            out[preset_key] = getattr(cfg.checker, preset_key)
        else:
            out[preset_key] = preset[preset_key]
    out["require_https"] = bool(getattr(args, "require_https", False))
    return out


def _select_protocols(args: argparse.Namespace) -> list[Protocol]:
    raw = args.protocol or [p.value for p in ALL_PROTOCOLS]
    return [Protocol.parse(p) for p in raw]


# Pipeline phases.


def _scrape_status_line(total_sources: int, protocols) -> str:
    """Build the scrape-start status line with correct singular/plural."""
    proto_word = "protocol" if len(protocols) == 1 else "protocols"
    src_word = "source" if total_sources == 1 else "sources"
    return f"Downloading from {total_sources} {src_word} ({len(protocols)} {proto_word})"


class _Problems:
    """Per-item failures kept until the phase ends, then reported together.

    A dead source or a proxy the checker choked on is not a reason to stop,
    but it must not vanish either. ``where`` is the URL or address, ``reason``
    says what went wrong.
    """

    SHOWN = 8

    def __init__(self, singular: str, plural: str) -> None:
        self.singular = singular
        self.plural = plural
        self.items: list[tuple[str | None, str]] = []

    def add(self, where: str | None, reason: str) -> None:
        self.items.append((where, reason))

    @property
    def count(self) -> int:
        return len(self.items)

    def report(self) -> None:
        if not self.items:
            return
        unit = self.singular if self.count == 1 else self.plural
        console.print(f"  [yellow]{self.count:,} {unit} could not be used:[/yellow]")
        for where, reason in self.items[: self.SHOWN]:
            prefix = f"{escape(where)}: " if where else ""
            console.print(f"    {prefix}{escape(reason)}", style=MUTED)
        hidden = self.count - self.SHOWN
        if hidden > 0:
            console.print(f"    ... and {hidden:,} more", style=MUTED)


async def _do_scrape(
    protocols: list[Protocol],
    config: Config,
    *,
    reset_health: bool = False,
    providers: list[str] | None = None,
    on_source=None,
    problems: _Problems | None = None,
) -> dict[Protocol, set[Proxy]]:
    sources = select_sources(protocols, selected=providers)
    total_sources = len(sources)
    console.print(f"  [bold]{_scrape_status_line(total_sources, protocols)}[/bold]")
    if not sources:
        console.print("[red]No sources match these protocols and providers.[/red]")
        return {p: set() for p in protocols}

    progress = SimpleProgress("Scraping", total_sources)
    progress.start()

    health = SourceHealthBook(auto_load=True)
    if reset_health:
        health.clear()

    def on_progress(done: int, total: int, found: int) -> None:
        progress.update(done, extra=f"{found:,} proxies")

    def on_error(source, reason: str, _exc) -> None:
        if problems is not None:
            problems.add(source.url if source is not None else "scraper", reason)

    scraped = await scrape(
        sources,
        concurrency=config.scraper.concurrency,
        timeout=config.scraper.timeout,
        health=health,
        progress_cb=on_progress,
        on_source=on_source,
        on_error=on_error,
    )
    health.save()

    out: dict[Protocol, set[Proxy]] = {p: set() for p in protocols}
    for proto, items in scraped.items():
        out.setdefault(proto, set()).update(items)

    unique_total = sum(len(v) for v in out.values())
    progress.finish(
        f"Got {unique_total:,} unique proxies from {total_sources} "
        f"{'source' if total_sources == 1 else 'sources'}"
    )
    return out


def _tally(results: list[CheckResult], max_latency_ms: float) -> dict[str, int]:
    """Count why proxies were dropped so an empty run can explain itself."""
    return {
        "checked": len(results),
        "working": sum(1 for r in results if r.ok and r.latency_ms <= max_latency_ms),
        "no_answer": sum(1 for r in results if not r.samples_ms),
        "rejected": sum(1 for r in results if r.samples_ms and not r.ok),
        "too_slow": sum(1 for r in results if r.ok and r.latency_ms > max_latency_ms),
    }


async def _do_check(
    scraped: dict[Protocol, set[Proxy]],
    preset_args: dict,
    *,
    show_dashboard: bool = True,
    on_result=None,
    on_error=None,
    stats: dict[str, int] | None = None,
) -> list[CheckResult]:
    timeout = preset_args["timeout"]
    max_latency_ms = preset_args["max_latency_ms"]
    retries = preset_args["retries"]
    concurrency = preset_args["concurrency"]
    require_https = preset_args.get("require_https", False)

    flat: list[tuple[Proxy, Protocol]] = [(p, proto) for proto in sorted(scraped) for p in scraped[proto]]
    stats = stats if stats is not None else {}
    stats.update(
        {"scraped": len(flat), "port_closed": 0, "checked": 0, "working": 0, "no_answer": 0, "rejected": 0, "too_slow": 0}
    )
    if not flat:
        return []

    def keep_within_limit(result: CheckResult) -> None:
        # The live output (results.jsonl, working_<proto>.txt) takes what the
        # final files take: a proxy that checked out within the latency limit.
        # It used to take every proxy that answered, so results.jsonl could
        # hold proxies that the summary and the working files left out.
        if on_result is not None and result.ok and result.latency_ms <= max_latency_ms:
            on_result(result)

    label = ", ".join(sorted(p.value for p in scraped))
    if preset_args.get("prefilter", True):
        total_in = len(flat)
        pre = SimpleProgress("Checking which ports are open", total_in, color=CYAN)
        pre.start()

        def on_prefilter(done: int, _total: int, alive: int) -> None:
            pre.update(done, extra=f"{alive:,} reachable")

        scraped = await prefilter(
            scraped, concurrency=3000, timeout=0.7, progress_cb=on_prefilter, on_error=on_error
        )
        reachable = sum(len(v) for v in scraped.values())
        stats["port_closed"] = total_in - reachable
        pre.finish(f"{reachable:,} of {total_in:,} proxies have an open port")
        flat = [(p, proto) for proto in sorted(scraped) for p in scraped[proto]]
        if not flat:
            return []

    if not show_dashboard:

        def _on_update(done: int, total: int) -> None:
            if done % 250 == 0 or done == total:
                console.print(f"  checked {done:,} / {total:,}", style=MUTED)

        headless_results = await check_all(
            scraped,
            concurrency=concurrency,
            timeout=timeout,
            retries=retries,
            progress_cb=_on_update,
            on_result=keep_within_limit,
            require_https=require_https,
            on_error=on_error,
        )
        stats.update(_tally(headless_results, max_latency_ms))
        return _ok_within_latency(headless_results, max_latency_ms)

    import sys as _sys

    use_tui = _sys.stderr.isatty() and show_dashboard
    if use_tui:
        from .ui import RichTuiRunner

        runner = RichTuiRunner(
            total=len(flat),
            label=label,
            threads=concurrency,
            sources_total=sum(len(v) for v in scraped.values()),
        )
        runner.dashboard.set_phase("validating")
        live = {"checked": 0, "ok": 0}

        async def check_with_events():
            def on_ok(result: CheckResult) -> None:
                live["checked"] += 1
                if result.ok and result.latency_ms <= max_latency_ms:
                    live["ok"] += 1
                keep_within_limit(result)

            def on_update(done: int, _total: int) -> None:
                runner.dashboard.update(checked=done, working=live["ok"])

            out = await check_all(
                scraped,
                concurrency=concurrency,
                timeout=timeout,
                retries=retries,
                progress_cb=on_update,
                on_result=on_ok,
                require_https=require_https,
                on_error=on_error,
            )
            stats.update(_tally(out, max_latency_ms))
            tui_results = _ok_within_latency(out, max_latency_ms)
            runner.dashboard.update(
                checked=len(out),
                working=len(tui_results),
            )
            runner.dashboard.record_event("ok", f"validation complete ({len(tui_results)} working)")
            return tui_results

        return await runner.drive(check_with_events())

    dashboard = SimpleDashboard(
        total=len(flat),
        label=label,
        threads=concurrency,
    )
    dashboard.start()

    results: list[CheckResult] = []
    live = {"checked": 0, "ok": 0}

    async def run_check() -> list[CheckResult]:
        nonlocal results

        def on_ok(result: CheckResult) -> None:
            live["checked"] += 1
            if result.ok and result.latency_ms <= max_latency_ms:
                live["ok"] += 1
            keep_within_limit(result)

        out = await check_all(
            scraped,
            concurrency=concurrency,
            timeout=timeout,
            retries=retries,
            on_result=on_ok,
            require_https=require_https,
            on_error=on_error,
        )
        stats.update(_tally(out, max_latency_ms))
        results = out
        return out

    task = asyncio.create_task(run_check())

    while not task.done():
        dashboard.update(checked=live["checked"], working=live["ok"])
        await asyncio.sleep(0.1)
    results = await task
    filtered = _ok_within_latency(results, max_latency_ms)
    dashboard.update(checked=len(results), working=len(filtered))
    dashboard.finish(total_working=len(filtered))
    return filtered


def _ok_within_latency(results: list[CheckResult], max_latency_ms: float) -> list[CheckResult]:
    return [r for r in results if r.ok and r.latency_ms <= max_latency_ms]


# File mode - validate a previously scraped file.


def _parse_input_file(path: Path, types: list[Protocol]) -> dict[Protocol, set[Proxy]]:
    """Parse a proxy file, honouring a protocol prefix or scheme when present."""
    text = path.read_text(encoding="utf-8", errors="ignore")
    out: dict[Protocol, set[Proxy]] = {proto: set() for proto in types}
    matched_any = False
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        proto = None
        for candidate in types:
            for scheme in (candidate.value, "socks5h", "https", "socks4a"):
                prefix = f"{scheme}://"
                if line.startswith(prefix):
                    proto = candidate
                    line = line[len(prefix) :]
                    break
            if proto is not None:
                break
        parsed = parse(line, expected=proto)
        if not parsed:
            continue
        matched_any = True
        bucket = proto if proto is not None else types[0]
        out[bucket].update(parsed)
    if not matched_any:
        console.print(f"[red]No proxies in {path}.[/red]")
        return {}
    return {k: v for k, v in out.items() if v}


# Command implementations.


def _print_scrape_summary(scraped: dict[Protocol, set[Proxy]], protocols: list[Protocol]) -> None:
    total = sum(len(v) for v in scraped.values())
    console.print(
        summary_table(
            "Scrape Results",
            ["Protocol", "Unique Proxies"],
            [[proto.label, f"{len(scraped.get(proto, [])):,}"] for proto in protocols]
            + [["[bold]TOTAL[/bold]", f"[bold {GREEN}]{total:,}[/]"]],
        )
    )
    console.print()


def _checker_problems() -> tuple[_Problems, Callable[[object, BaseException], None]]:
    """A problems list plus the ``on_error`` hook the checker reports into."""
    problems = _Problems("proxy", "proxies")

    def on_error(_item: object, exc: BaseException) -> None:
        # The checker's messages already name the proxy.
        problems.add(None, f"{type(exc).__name__}: {exc}")

    return problems, on_error


async def cmd_scrape(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config)
    protocols = _select_protocols(args)
    providers = _providers_from(args, cfg)
    formats, out_dir = _output_settings(args, cfg)
    problems = _Problems("source", "sources")
    with RawWriter(out_dir) as raw:
        console.print(f"  live output: {raw.dir}")
        out = await _do_scrape(
            protocols,
            cfg,
            reset_health=getattr(args, "reset_health", False),
            providers=providers,
            # The scraper hands over (source, proxies); the writer files by protocol.
            on_source=raw.add_source,
            problems=problems,
        )
        problems.report()
        total = sum(len(v) for v in out.values())
        if total == 0:
            _report_nothing_scraped(problems.count)
            # Leave no empty run folder behind.
            if not any(raw.dir.iterdir()):
                raw.dir.rmdir()
            return 1
        _print_scrape_summary(out, protocols)
        # The txt format is already on disk: raw_<proto>.txt was written line by
        # line as the proxies arrived. Writing the same lines to a second file
        # would only duplicate them, so just the other formats are added here.
        written = raw.files() + write_all(
            (CheckResult(proxy=p, protocol=proto, ok=True) for proto, items in out.items() for p in items),
            formats=[fmt for fmt in formats if fmt != "txt"],
            out_dir=raw.dir,
        )
    console.print(f"  [bold {GREEN}]Saved:[/] " + ", ".join(str(p) for p in written))
    return 0


def _report_nothing_scraped(failed_sources: int) -> None:
    if failed_sources:
        console.print(f"[red]Nothing was scraped: all {failed_sources} sources failed, so no file was written.[/red]")
    else:
        console.print("[red]Nothing was scraped, so no file was written.[/red]")


async def cmd_check(args: argparse.Namespace) -> int:
    if not args.input_file or not args.input_file.exists():
        console.print(f"[red]Input file not found: {args.input_file}[/red]")
        return 1
    cfg = Config.load(args.config)
    protocols = _select_protocols(args)
    preset = _apply_preset(args, cfg)

    scraped = _parse_input_file(args.input_file, protocols)
    if not scraped:
        return 1

    formats, out_dir = _output_settings(args, cfg)
    problems, on_error = _checker_problems()
    stats: dict[str, int] = {}
    with LiveWriter(out_dir, formats) as writer:
        console.print(f"  live output: {writer.dir}")
        results = await _do_check(
            scraped,
            preset,
            show_dashboard=not args.non_interactive,
            on_result=writer.add,
            on_error=on_error,
            stats=stats,
        )
        results = await _maybe_enrich(results, cfg, args)

        filter_targets = _filter_settings(args, cfg)
        if filter_targets is not None:
            results = await _apply_target_filter(results, filter_targets, timeout=cfg.filter.timeout)

        written = write_all(results, formats=formats, out_dir=writer.dir)
    problems.report()
    _print_summary(results, written, stats, live_count=writer.count)
    return 0 if any(r.ok for r in results) else 1


async def cmd_run(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config)
    protocols = _select_protocols(args)
    preset = _apply_preset(args, cfg)

    providers = _providers_from(args, cfg)
    problems = _Problems("source", "sources")
    scraped = await _do_scrape(
        protocols,
        cfg,
        reset_health=getattr(args, "reset_health", False),
        providers=providers,
        problems=problems,
    )
    problems.report()
    total = sum(len(v) for v in scraped.values())
    if total == 0:
        _report_nothing_scraped(problems.count)
        return 1

    _print_scrape_summary(scraped, protocols)

    formats, out_dir = _output_settings(args, cfg)
    check_problems, on_error = _checker_problems()
    stats: dict[str, int] = {}
    with LiveWriter(out_dir, formats) as writer:
        console.print(f"  live output: {writer.dir}")
        results = await _do_check(
            scraped,
            preset,
            show_dashboard=not args.non_interactive,
            on_result=writer.add,
            on_error=on_error,
            stats=stats,
        )
        results = await _maybe_enrich(results, cfg, args)

        filter_targets = _filter_settings(args, cfg)
        if filter_targets is not None:
            results = await _apply_target_filter(results, filter_targets, timeout=cfg.filter.timeout)

        written = write_all(results, formats=formats, out_dir=writer.dir)
    check_problems.report()
    _print_summary(results, written, stats, errors=check_problems.count, live_count=writer.count)
    return 0 if any(r.ok for r in results) else 1


def _providers_from(args: argparse.Namespace, cfg: Config) -> list[str] | None:
    raw = getattr(args, "providers", None)
    if isinstance(raw, list):
        selected: list[str] | None = [str(item) for item in raw] or None
    else:
        selected = parse_provider_list(raw)
    if selected is None and cfg.sources.providers:
        selected = list(cfg.sources.providers)
    if selected:
        bad = unknown_providers(selected)
        if bad:
            console.print(f"[yellow]I don't know these providers: {', '.join(bad)}[/yellow]")
    return selected


def print_providers(protocols: list[Protocol] | None = None, selected: list[str] | None = None) -> int:
    from . import theme

    stats = provider_stats(protocols=list(protocols) if protocols else None)
    if not stats:
        console.print("[yellow]No providers for that protocol choice.[/yellow]")
        return 1
    if selected:
        bad = unknown_providers(selected)
        if bad:
            console.print(f"[yellow]I don't know these providers: {', '.join(bad)}[/yellow]")
    wanted = {n.lower() for n in selected} if selected else None
    chosen = {i for i, stat in enumerate(stats) if wanted and stat.name.lower() in wanted} if wanted else None
    console.print(theme.provider_table(stats, selected=chosen))
    total_sources = sum(len(stat.sources) for i, stat in enumerate(stats) if chosen is None or i in chosen)
    total_est = sum(stat.estimated for i, stat in enumerate(stats) if chosen is None or i in chosen)
    console.print()
    console.print(
        f"  {total_sources} sources, ~{total_est:,} last-known proxies",
        style=theme.AMBER,
    )
    return 0


async def _maybe_enrich(
    results: list[CheckResult], cfg: Config, args: argparse.Namespace
) -> list[CheckResult]:
    enrich = bool(getattr(args, "enrich", False))
    anonymity = cfg.enrichment.anonymity or enrich
    geo = cfg.enrichment.geo or enrich
    if not (anonymity or geo):
        return results
    return await enrich_results(results, anonymity=anonymity, geo=geo)


def _output_settings(args: argparse.Namespace, cfg: Config) -> tuple[list[str], Path]:
    formats = args.output_format or cfg.output.formats or ["txt"]
    out_dir = args.out_dir if args.out_dir is not None else Path(cfg.output.out_dir)
    return formats, out_dir


def _filter_settings(args: argparse.Namespace, cfg: Config) -> list[str] | None:
    wizard_targets = getattr(args, "filter_targets", None)
    if wizard_targets:
        return list(wizard_targets)
    if cfg.filter.enabled and cfg.filter.targets:
        return list(cfg.filter.targets)
    return None


async def _apply_target_filter(
    results: list[CheckResult], target_names: list[str], *, timeout: float
) -> list[CheckResult]:
    sites = targets_by_names(target_names)
    if not sites:
        return results
    site_word = "site" if len(sites) == 1 else "sites"
    console.print(f"  [bold]Testing against {len(sites)} {site_word}.[/bold]")
    pool = [(r.proxy, r.protocol) for r in results if r.ok]
    total = len(pool) * len(sites)

    # Plain-ASCII progress so output stays clean in any terminal / log.
    progress = SimpleProgress("Filtering", total or 1, color=RED)
    progress.start()
    blocked = [0]

    def cb(done: int, _tot: int) -> None:
        progress.update(done, extra=f"{blocked[0]:,} blocked")

    passing = await filter_targets(pool, sites, concurrency=80, timeout=timeout, progress_cb=cb)
    blocked[0] = len(pool) - len(passing)
    progress.update(total, extra=f"{blocked[0]:,} blocked")
    progress.finish(f"{len(passing):,} of {len(pool):,} proxies survived all {len(sites)} {site_word}")

    return [r for r in results if not r.ok or (r.proxy, r.protocol) in passing]


def _explain_empty(stats: dict[str, int] | None, errors: int, live_count: int = 0) -> str:
    """Say why none of the proxies can be kept, from the check-phase tallies.

    ``live_count`` is what the live writer put in ``results.jsonl``: a proxy
    is written as soon as it checks out, and a later step (country lookup,
    target filter) can still drop it.
    """
    if not stats:
        return "none of the proxies passed the check."
    text = (
        f"of {stats['scraped']:,} scraped proxies, {stats['port_closed']:,} had a closed port, "
        f"{stats['no_answer']:,} did not answer a judge server, "
        f"{stats['rejected']:,} failed the stability or HTTPS test "
        f"and {stats['too_slow']:,} {'was' if stats['too_slow'] == 1 else 'were'} slower than the limit"
    )
    if errors:
        text += f", and {errors:,} could not be checked because of errors"
    if live_count:
        return f"{text}. {live_count:,} passed the check and are in results.jsonl, but none is left as working."
    return text + ". results.jsonl is empty."


def _print_summary(
    results: list[CheckResult],
    written: list[Path],
    stats: dict[str, int] | None = None,
    *,
    errors: int = 0,
    live_count: int = 0,
) -> None:
    ok = [r for r in results if r.ok]
    console.print()
    if ok:
        rows = []
        for proto in sorted({r.protocol for r in ok}):
            count = sum(1 for r in ok if r.protocol == proto)
            rows.append([proto.label, f"{count:,}"])
        rows.append(["[bold]TOTAL[/bold]", f"[bold {GREEN}]{len(ok):,}[/]"])
        console.print(summary_table("Working Proxies Summary", ["Protocol", "Working"], rows))
    if written:
        console.print(f"\n  [bold {GREEN}]Saved:[/] " + ", ".join(str(p) for p in written))
    if not ok:
        console.print(f"[red]No working proxies:[/red] {_explain_empty(stats, errors, live_count)}")


# Entry point.


def main(argv: Sequence[str] | None = None) -> int:
    raise_fd_limit_windows()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.no_color:
        console.no_color = True
        console._color_system = None

    if getattr(args, "list_providers", False):
        return print_providers(
            protocols=_select_protocols(args),
            selected=parse_provider_list(getattr(args, "providers", None)),
        )

    cmd = _resolve_command(args)

    raw_argv = argv if argv is not None else sys.argv[1:]
    flags_given = any(a.startswith("-") and a != "--no-color" for a in raw_argv)
    interactive_ok = not args.non_interactive and not flags_given and cmd != "check"

    if interactive_ok:
        from .wizard import run_wizard, wizard_to_namespace

        plan = run_wizard(console, default_out_dir=args.out_dir)
        if plan.get("__quit__"):
            console.print(f"[{MUTED}]Bye.[/{MUTED}]")
            return 0
        # Overlay wizard choices onto the parsed args.
        args = wizard_to_namespace(plan)
        cmd = plan["action"]
        args.timeout = plan["preset_values"]["timeout"]
        args.max_latency = plan["preset_values"]["max_latency_ms"]
        args.retries = plan["preset_values"]["retries"]
    else:
        console.print()
        console.print(banner())
        console.print()

    try:
        if cmd == "scrape":
            rc = run_async(cmd_scrape(args))
        elif cmd == "check":
            rc = run_async(cmd_check(args))
        else:
            rc = run_async(cmd_run(args))
    except KeyboardInterrupt:
        console.print("\n[red]Stopped.[/red]")
        return 130
    except Exception as exc:
        # A broken writer or a bug: say what failed and where instead of
        # dropping a bare traceback after the progress display.
        console.print(f"\n[red]Run failed: {type(exc).__name__}: {escape(str(exc))}{where_raised(exc)}[/red]")
        return 1
    return rc


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
