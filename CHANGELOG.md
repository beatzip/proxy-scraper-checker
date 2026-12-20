# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Fixed
- **Scrape only** ended after a moment with an empty `output/run_<...>/`
  folder and a traceback. The scraper hands each source to the writer as
  `(source, proxies)`, but the writer was given a method that expected
  `(protocol, proxies)`, so the first source that delivered proxies crashed
  the run before anything was written. Scrape only now writes
  `raw_<protocol>.txt` as each source comes in, lists the files it wrote and
  does not write the same TXT lists a second time at the end.
- **Scrape and check** ended with an empty `results.jsonl`. Three defects on
  the checking path could each cause it, and all three are fixed:
  - The port prefilter opened up to 3000 sockets at once. With the usual
    limit of 1024 open files per process the run died with
    `OSError: [Errno 24] Too many open files` before any proxy was checked.
    The number of parallel checks now stays well below the process limit.
  - With `--require-https`, a SOCKS proxy's session was closed before the
    HTTPS request that reused it, so every SOCKS proxy that got that far
    failed with `Session is closed`.
  - `aiohttp_socks.ProxyConnectionError` and `ProxyTimeoutError` (a proxy
    that refuses or drops the connection) were not caught, so one such SOCKS
    proxy could stop the whole run.
- `results.jsonl` and the live `working_*.txt` files took every proxy that
  answered a judge server, including those slower than the preset's limit,
  while the final files and the summary left those out. The live files now
  hold the same proxies as the final files.
- A source that failed (HTTP error, timeout, empty or unparseable page) was
  only noted in `sources_health.json`. Failures are now listed with the
  reason at the end of the run, and the other sources are still used.
- A run that ends without a single working proxy printed `No working
  proxies.` and exited as a success. It now prints how many proxies had a
  closed port, did not answer, failed the stability or HTTPS test or were
  too slow, and exits with code 1.
- An exception in a writer or progress callback stopped the run while other
  source tasks kept running in the background. All tasks are now stopped
  first, and the program reports which callback failed and where.
- Runs since 3.4.4: every proxy had to pass a verified HTTPS request, and in
  the ULTIMATE preset that request got about 1 second. Most free proxies
  speak plain HTTP only, so nearly all were dropped. The HTTPS check is now
  off by default; pass `--require-https` for the strict mode. In strict mode
  the HTTPS request gets its own 4 second budget instead of what is left of
  the check timeout.
- The wizard summary line (protocols, output, preset) was printed once and
  never refreshed, so picks looked ignored. It is now reprinted after the picks.
- `start.bat` closed the window the moment the program ended, hiding the
  result table and any error. It now waits for a key.
- `__version__` still said 3.4.5, so the banner and `--version` could not tell
  3.4.5 (142 sources) from 3.4.6 (214 sources). It now says 3.4.6.

### Added
- `tests/test_regression_runs.py`: 29 tests that run the command line with
  mocked sources and a deterministic judge server, covering both empty-output
  bugs, source failures, callback errors, the open-files limit and the
  "nothing found" reports.

## [3.4.6] - 2026-12-19

### Fixed
- A rejected SOCKS handshake (for example a server that offers no acceptable
  auth method) raised `aiohttp_socks.ProxyError`, which the checker did not
  catch. One bad proxy could stop the whole run. It is now caught and the
  proxy is marked dead like any other failure.

### Added
- Live proxy tests: tiny in-process HTTP, SOCKS4 and SOCKS5 servers that do a
  real handshake, so the checker, anonymity probe and target filter are
  exercised end to end without the network. Adapted from pull request 1 by
  beatzip.
- 72 more live, parseable sources taken from pull request 1, verified
  reachable at merge time. Catalog is now 214 unique sources.
- Test that the source catalogue contains no duplicate URLs.

## [3.4.5] - 2026-12-18

### Fixed
- HTTPS verification no longer requires the exit IP to equal the proxy's own
  address. Chained proxies exit as another public IP and were wrongly rejected.
  It now only rejects our own IP and Cloudflare edge addresses.
- 6 new proxyscrape sources: fresh 3s timeout lists and SSL-only lists from
  both the v2 and v4 API. These are the lists with the most real HTTPS
  proxies per entry. Catalog now 142 sources.

## [3.4.4] - 2026-12-18

### Fixed
- Proxies that break HTTPS are no longer saved. Many free "proxies" intercept
  TLS: they answer plain HTTP with their own address but every HTTPS request
  through them fails with a certificate error (or is served by the interceptor).
  The checker now requires one normal HTTPS request with a valid certificate to
  succeed and report the proxy's own address. Re-checking the 121 proxies from
  the last run left 4. A fresh 5,000 open-port sample had 0, which matches the
  low quality of these lists.

## [3.4.3] - 2026-12-18

### Fixed
- Speed: the "Tries" setting was never used, so every dead proxy burned the
  whole 6 second timeout cycling through seven judges. A proxy now stops
  after retries+1 tries (each at most 1.5 seconds). Measured on a live
  sample: 300 -> 800 concurrent checks take it from about 85 to 150 checks
  per second, and with one try up to 300 per second.
- One shared HTTP connection pool instead of a fresh one per proxy.
- Default concurrency raised to 800 for every preset (600 for catch-all), so
  the check phase no longer sits idle behind slow proxies.
- The live counter shows checks per second instead of per minute.

## [3.4.2] - 2026-12-18

### Fixed
- Fake "proxies" are no longer saved. Many entries are actually Cloudflare
  edge servers on port 80 that answer the check themselves and report the
  user's own IP (or a Cloudflare address) instead of a real proxy exit. The
  checker now fetches our own IPv4 and IPv6 once and rejects any reply equal
  to them or inside Cloudflare's published ranges. Re-checking 300 entries
  from a list that reported 1,567 working left 27 that really work.

### Changed
- Port check faster (3.4.1), judge attempt capped, live working counter fixed.

## [3.4.1] - 2026-12-18

### Fixed
- Live dashboard working count and hit rate now update during the check.
  They were stuck at 0 because the TUI fed its own value back to itself and
  the plain dashboard only read results after the run ended.
- One slow or blocked judge no longer rejects a healthy proxy. Each judge
  attempt is capped at 1.5 seconds and the check moves on to the next judge.
  Live sample: 120 working vs 104 before.
- Port check is about 2.3x faster: raw non-blocking sockets closed with a
  reset avoid filling Windows TIME_WAIT ports (about 3400/s at 3000
  concurrent, was about 1450/s at 1500).

## [3.4.0] - 2026-12-18

### Added
- 21 new sources, all checked live and returning proxies: proxy-list.download
  (4), proxylist-to (3), Anonym0usWork1221 (3), B4RC0DE-TM (3), rdavydov (3),
  TuanMinPay (3), themiralay (1), clarketm combined (1). The catalog now has
  136 sources (67 HTTP, 32 SOCKS4, 37 SOCKS5) from 50 providers, all alive.

### Changed
- README rewritten in plain English for newcomers: what it does, easy start,
  where files go, providers, presets, how the test works.
- README now links the Windows .exe download on the release page.
- Em and en dashes removed everywhere; plain hyphens only.
- CLI Ctrl-C message is now "Stopped."
- After the menu, runs now go into `output/` as intended; before, they could
  land in the current folder.

### Fixed
- Release workflow smoke-tests the built exe and writes friendly release
  notes.

## [3.3.0] - 2026-12-18

### Added
- **Live output folder.** Each run creates its own folder under `output/`
  (`output/run_<date_time>/`). Every working proxy is appended to
  `results.jsonl` and `working_<proto>.txt` and flushed the moment it is
  found, so a crash or Ctrl-C mid-run still leaves everything found so far.
  The final files in the chosen formats are written into the same folder.
- `RawWriter` does the same for scrape-only mode (`raw_<proto>.txt`).

### Changed
- Default output directory is now `output/` instead of the current folder.
- README rewritten with badges, a features list, live-output docs and the
  current CLI.

## [3.2.0] - 2026-12-17

### Changed
- **Simpler menu.** The wizard is now one arrow-key menu:
  Scrape + validate / Scrape only / Validate a file / Providers / Settings /
  Quit. Providers and Settings open their own screens and come back.
  Providers is optional and off by default (all providers) until chosen.
- **Plain chrome.** The heavy hero banner, step headers, decorative dots and
  taglines are gone. A plain title bar, one-line settings summary, and
  simple tables remain.

### Removed
- `setup.bat`, `setup.sh` (replaced by `start.bat`, `start.sh`)
- `scripts/make_preview.py` and `preview.gif`
- dead helpers: `sources_by_protocol`, `all_targets`, `parse_file`,
  `count_preview`, `--extra-sources` (was always empty), `ProgressCallback`
- the unused `include_extra` parameter across the scrape pipeline

### Fixed
- Config parser no longer stores a `None` table name (pyright error).
- Tests updated for the new menu flow.

## [3.1.1] - Unreleased

### Added
- **TCP prefilter before the real check.** Every scraped candidate is first
  probed for a live TCP port (1,500 concurrent, 0.7s timeout). On a typical
  330k scrape that removes ~92% of dead entries in a few seconds, so the real
  two-sample validation only runs on reachable candidates.
- **Arrow-key menus** for the whole wizard: move with up/down, toggle with
  space, `a` selects all/none, enter confirms. The provider picker is a live
  table with checkmarks, per-provider bars and a running estimate of sources
  and proxies for the current selection.
- `start.bat` / `start.sh` quick launchers (install deps if missing, then run).
- Judges return an IP is validated (bad/HTML bodies are rejected).
- Variance filter has an absolute floor (150 ms) so a fast proxy with a 2.4x
  timing ratio is not thrown away for a 20 ms difference.

### Fixed
- Asyncio `ConnectionResetError` tracebacks on Windows are suppressed.
- The live dashboard no longer disappears after the wizard (it was being
  switched off by the wizard namespace).
- After the wizard the preset timeout/retries actually reach the checker.
- Judge rotation now works per proxy; a proxy that fails one judge retries the
  next judge before being rejected.

### Removed
- REVIEW.md scratch file, section divider comment banners.

## [3.1.0] - Unreleased

### Added
- **Provider selection.** Sources are grouped into providers (proxifly,
  monosans, proxyscrape, ...). `--providers` limits a scrape to named
  providers (comma list or `*` wildcards), `--list-providers` prints each
  provider with source count, protocols and last-known proxy count.
- **Interactive provider picker** in the wizard with per-provider bar
  charts and an animated preview of how many proxies a selection should
  yield.
- **Visual redesign**: themed palette, hero banner, step headers, gradient
  progress bars, sparkline of the live hit rate, and an animated spinner in
  the TUI dashboard. All glyphs fall back to ASCII on non-UTF-8 terminals.
- `[sources] providers` config section and `ZPS_SOURCES_PROVIDERS` env var.
- `--list-providers` command.

### Fixed
- Anonymity: any X-Forwarded-For style header without our IP is now
  classified anonymous rather than transparent; header probe falls back to
  httpbingo.org and accepts list-shaped header values.
- Target filter uses a bounded worker pool instead of one task per pair.
- Scraper rotates User-Agents deterministically (no insecure randomness).
- `--extra-sources` hidden (was a no-op since the empty extra list).
- Target filter now also applies in check mode.
- Wizard can enable anonymity/geo enrichment.

## [3.0.1] - Unreleased

### Fixed
- **HTTP checks now go through the proxy.** `_connector_for` returned a bare
  `TCPConnector`, so every HTTP proxy was validated against a direct connection
  and a dead address was reported as working. Same bug fixed in the anonymity
  probe and the target filter.
- **SOCKS5 can pass again.** The scheme was `socks5h`, which aiohttp-socks
  rejects with `ValueError: Invalid scheme component`. Changed to `socks5`.
- Private, loopback, link-local, multicast, reserved and unspecified IPs are
  now rejected at parse time, and JSON entries whose `protocols` field does
  not match the source bucket are dropped.
- IPv6 addresses work in JSON and URL forms; IPv6 URLs are bracketed.
- Config `[checker]` values (timeout, retries, concurrency, max_latency_ms)
  and `[output]` values (formats, out_dir) now apply unless overridden on the
  CLI. `--enrich` now actually forces anonymity and geo enrichment, and
  `--max-latency` is applied on every code path (including the TUI and
  headless paths).
- The wizard's target filter now reaches the pipeline.
- `--no-color` actually disables color on Windows; the wizard no longer runs
  when any flag is passed; `--preset custom` no longer KeyErrors.
- `--reset-health` clears the source health ledger, and stale source entries
  expire after 12 hours instead of being skipped forever.
- Windows fd-limit bump now calls `_setmaxstdio` on ucrtbase, not ws2_32.
- Source catalog pruned to 115 live entries; 35 dead/empty URLs removed and a
  malformed URL fixed.
- Removed the dead v2 UI panel code, unused helpers, and duplicated scrape
  loop (CLI now calls `scraper.scrape`).
- Checker and scraper share one aiohttp session per proxy/run; check_all uses
  a bounded worker queue instead of one task per proxy; judge selection is
  rotated per worker; geo lookups are rate-limited to 45/min.

### Changed
- Default preset is `balanced` (was `recommended`), matching the README.
- `Python 3.9` compatibility restored: removed `slots=True` from dataclasses.
- Tests: 79 (was 61), including real local HTTP proxy regression tests.

## [3.0.0] - 2026-XX-XX


### Changed
- **Complete rewrite**. The codebase is now a properly modular Python package
  under ``proxy_scraper/`` with type hints throughout.
- **Pure asyncio I/O.** The checker and scraper now use ``aiohttp`` instead of
  thread pools; throughput improves 2-5× on the same hardware.
- **2-sample latency with variance rejection.** Each proxy is sampled twice;
  if the slower sample is more than 2.5× the faster, the proxy is rejected
  as flaky.
- **Multi-format output.** ``txt`` (legacy), ``txt-url``
  (``socks5://user:pass@ip:port``), ``json``, ``csv``.
- **CLI via argparse**, with non-interactive mode for automation / CI.

### Added
- **Anonymity classification** (transparent / anonymous / elite) via
  ``httpbin.org/headers`` probing.
- **Country lookup** via ip-api.com batch endpoint (only for the working
  subset, to stay under free-tier rate limits).
- **Source health ledger** persisted to ``sources_health.json``. Sources that
  fail 5 times in a row are auto-skipped on subsequent runs.
- **Configuration file** (``config.toml``) and environment-variable overrides
  (prefix ``ZPS_``).
- **Tests** with ``pytest`` (parser, sources, output, checker orchestration).
- **CI workflow** running tests on Python 3.9-3.12 + ruff + mypy.

### Removed
- Multiprocess + thread hybrid (replaced by asyncio + semaphore).
- ``sources.py`` global dict (replaced by typed ``Source`` dataclass catalog).

## [2.0.0] - 2025

- Multiprocess checker with custom timeouts and ping limits.
- 235 public-API sources.
- Optional target-site ban filter (Discord, Steam, Cloudflare, etc.).
- Rich TUI dashboard.

## [1.0.0] - 2024

- Initial release: HTTP / SOCKS4 / SOCKS5 scraping from a small source list,
  sequential checking, plain text output.
