"""Parse proxy entries out of arbitrary text or JSON payloads.

Public sources emit every format under the sun. This module normalizes them all
into a canonical ``Proxy`` value object: IP, port, optional user/pass.

Supported input shapes (one source payload may mix all of these):
    - ``{"data": [{"ip": "1.2.3.4", "port": 8080, "protocols": [...]}, ...]}``
    - ``[{"ip": "1.2.3.4", "port": 8080, ...}, ...]``
    - ``1.2.3.4:8080`` per line
    - ``1.2.3.4:8080:user:pass`` per line
    - ``http://1.2.3.4:8080`` per line
    - ``socks5://user:pass@1.2.3.4:8080`` per line
    - Free text with embedded IPs (URLs, HTML, etc.)
    - Site-specific HTML layouts (Spys.one, Hidemy.name, FreeProxy.world, ...)
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from ipaddress import IPv4Address
from urllib.parse import urlparse

from .protocols import Protocol

# ---------------------------------------------------------------------------
# Core regexes
# ---------------------------------------------------------------------------

# 1.2.3.4:8080
_IPV4_PORT = re.compile(
    r"(?P<ip>(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})"
    r"\s*[:]\s*(?P<port>\d{2,5})",
)
# ip:port:user:pass
_IPV4_PORT_AUTH = re.compile(
    r"^(?P<ip>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d{2,5}):(?P<user>[^:\s]+):(?P<pass>[^:\s]+)$"
)
# ip:port (for free-text extraction where port is bounded)
_FREE_IP_PORT = re.compile(
    r"(?P<ip>(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})"
    r"[^\w.]+"
    r"(?P<port>\d{2,5})"
)
# protocol://[user:pass@]ip:port
_URL_FORM = re.compile(
    r"(?P<scheme>https?|socks[45][ah]?)://"
    r"(?:(?P<user>[^:\s]+):(?P<pass>[^@\s]+)@)?"
    r"(?P<host>\d{1,3}(?:\.\d{1,3}){3})"
    r":(?P<port>\d{2,5})"
)

# Common HTML table patterns (ip in one cell, port in next)
_HTML_TD_IP = re.compile(
    r"<td[^>]*>\s*(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s*</td>\s*"
    r"<td[^>]*>\s*(?P<port>\d{2,5})\s*</td>",
    re.IGNORECASE | re.DOTALL,
)
# Spys.one style: IP followed by font/script obfuscated port
_SPYS_ROW = re.compile(
    r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})"
    r".{0,120}?"
    r"(?:document\.write\(|<font[^>]*>|port['\"]?\s*[:=]\s*)"
    r"[^\d]{0,30}(?P<port>\d{2,5})",
    re.IGNORECASE | re.DOTALL,
)
# FreeProxy.world / similar clean tables
_TABLE_IP_PORT = re.compile(
    r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s*</td>\s*<td[^>]*>\s*(?P<port>\d{2,5})",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class Proxy:
    """A normalized proxy record.

    ``ip`` is always a string (kept as the original — could be IPv4 or IPv6 if a
    source ever returns it). ``port`` is an int in [1, 65535]. ``user`` and
    ``passwd`` default to empty strings (no auth).
    """

    ip: str
    port: int
    user: str = ""
    passwd: str = ""

    def __str__(self) -> str:  # pragma: no cover - trivial
        if self.user and self.passwd:
            return f"{self.user}:{self.passwd}@{self.ip}:{self.port}"
        return f"{self.ip}:{self.port}"

    def with_auth(self, user: str = "", passwd: str = "") -> Proxy:
        return Proxy(self.ip, self.port, user, passwd)

    @property
    def has_auth(self) -> bool:
        return bool(self.user) and bool(self.passwd)

    def to_url(self, protocol: Protocol) -> str:
        """Return ``protocol://[user:pass@]ip:port`` for use in client libraries."""
        auth = f"{self.user}:{self.passwd}@" if self.has_auth else ""
        return f"{protocol.scheme}://{auth}{self.ip}:{self.port}"


def _valid_port(port: int) -> bool:
    return 1 <= port <= 65535


def _valid_ip(ip: str) -> bool:
    """Reject non-routable / clearly junk addresses free lists love to emit."""
    try:
        addr = IPv4Address(ip)
    except ValueError:
        return False
    # 0.0.0.0, 127/8, 10/8, 172.16/12, 192.168/16, link-local, multicast, reserved
    return not (
        addr.is_unspecified
        or addr.is_loopback
        or addr.is_private
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
    )


# Ports that almost never appear on real SOCKS endpoints (HTTP-ish noise).
_HTTPISH_PORTS: frozenset[int] = frozenset(
    {
        80,
        81,
        443,
        8000,
        8001,
        8008,
        8080,
        8081,
        8082,
        8083,
        8084,
        8085,
        8086,
        8087,
        8088,
        8089,
        8090,
        8091,
        8118,
        8123,
        8181,
        8443,
        8880,
        8881,
        8888,
        8889,
        8899,
        9000,
        9001,
        9002,
        9090,
        9091,
        9200,
        9443,
        3124,
        3125,
        3126,
        3127,
        3128,
        3129,
        3130,
        8009,
        8010,
        999,
        9999,
        312,
        800,
        888,
        811,
    }
)

# Well-known service / non-proxy ports — never keep these on SOCKS lists.
_BLOCKED_SERVICE_PORTS: frozenset[int] = frozenset(
    {
        20,
        21,
        22,
        23,
        25,
        53,
        110,
        111,
        119,
        135,
        139,
        143,
        161,
        389,
        445,
        465,
        587,
        993,
        995,
        1433,
        1521,
        2049,
        3306,
        3389,
        5432,
        5900,
        6379,
        11211,
        27017,
    }
)

# Ports typical for SOCKS4/5 free lists (allowlist boost — always kept if not blocked).
_SOCKSISH_PORTS: frozenset[int] = frozenset(
    {
        1080,
        1081,
        1082,
        1083,
        1084,
        1085,
        1086,
        1087,
        1088,
        1089,
        1090,
        4145,
        4153,
        5678,
        7777,
        9050,
        9051,
        9052,
        9053,
        10800,
        10801,
        10808,
        10809,
        10818,
        10080,
        11080,
        6666,
        6667,
        7302,
        1337,
        6969,
        31337,
        42000,
        62000,
        7890,
        2080,
        2010,
        2022,
        10000,
        10001,
        20000,
        20001,
        40000,
        50000,
        60000,
        8989,
        1078,
        1079,
        2362,
        45554,
        45791,
    }
)


def _port_ok_for_protocol(port: int, expected: Protocol | None) -> bool:
    """Heuristic port filter by protocol bucket to cut cross-contamination.

    SOCKS (strict):
      - reject HTTP-ish ports, well-known service ports, and privileged <1024
      - always keep known SOCKS-ish ports
      - other high ports (>=1024) still allowed (many real SOCKS listen there)

    HTTP:
      - reject pure SOCKS-ish ports that are not also HTTP-ish
    """
    if expected is None:
        return True
    if expected in (Protocol.SOCKS4, Protocol.SOCKS5):
        # Reject HTTP-ish, service, and privileged ports; keep the rest.
        return not (
            port in _HTTPISH_PORTS
            or port in _BLOCKED_SERVICE_PORTS
            or port < 1024
        )
    if expected == Protocol.HTTP:
        return not (port in _SOCKSISH_PORTS and port not in _HTTPISH_PORTS)
    return True


def _sanitize(proxy: Proxy, expected: Protocol | None) -> Proxy | None:
    if not _valid_ip(proxy.ip) or not _valid_port(proxy.port):
        return None
    if not _port_ok_for_protocol(proxy.port, expected):
        return None
    return proxy


def _from_url_form(text: str, expected: Protocol | None = None) -> Iterator[Proxy]:
    """Extract scheme://[user:pass@]ip:port entries.

    http/https → HTTP bucket, socks4/socks4a → SOCKS4, socks5/socks5h → SOCKS5.
    When ``expected`` is set, only matching schemes are kept.
    """
    for m in _URL_FORM.finditer(text):
        scheme = (m.group("scheme") or "").lower()
        proto = Protocol.from_scheme(scheme)
        if proto is None:
            continue
        if expected is not None and proto != expected:
            continue
        port = int(m.group("port"))
        if not _valid_port(port):
            continue
        if not _valid_ip(m.group("host")):
            continue
        yield Proxy(
            ip=m.group("host"),
            port=port,
            user=m.group("user") or "",
            passwd=m.group("pass") or "",
        )


def _from_structured(text: str, expected: Protocol | None = None) -> Iterator[Proxy] | None:
    """Try to interpret the payload as JSON and yield proxies from it.

    Respects per-item protocol / protocols / type / scheme fields so
    http+https land in HTTP, socks4+socks4a in SOCKS4, socks5+socks5h in SOCKS5.
    Returns ``None`` if the payload is not valid JSON.
    """
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None

    if isinstance(payload, dict):
        items = (
            payload.get("data")
            or payload.get("proxies")
            or payload.get("results")
            or payload.get("list")
        )
    else:
        items = payload

    if not isinstance(items, list):
        return None

    out: list[Proxy] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        # explicit protocol on the row
        row_proto = None
        for key in ("protocol", "type", "scheme"):
            val = item.get(key)
            if isinstance(val, str) and val.strip():
                row_proto = Protocol.from_scheme(val)
                if row_proto is not None:
                    break
        if row_proto is None:
            protos = item.get("protocols")
            if isinstance(protos, list):
                for val in protos:
                    if isinstance(val, str):
                        row_proto = Protocol.from_scheme(val)
                        if row_proto is not None:
                            break
        if expected is not None and row_proto is not None and row_proto != expected:
            continue
        if expected is not None and row_proto is None:
            row_proto = expected

        ip = item.get("ip") or item.get("ipAddress") or item.get("address") or item.get("host")
        port = item.get("port") or item.get("portNumber")
        if ip is None or port is None:
            proxy_str = item.get("proxy") or item.get("addr")
            if isinstance(proxy_str, str) and ":" in proxy_str:
                parts = proxy_str.rsplit(":", 1)
                if len(parts) == 2:
                    ip, port = parts[0], parts[1]
                else:
                    continue
            else:
                continue
        try:
            port_i = int(port)
        except (TypeError, ValueError):
            continue
        if not _valid_port(port_i) or not _valid_ip(str(ip)):
            continue
        out.append(
            Proxy(
                ip=str(ip).strip(),
                port=port_i,
                user=str(item.get("username") or item.get("user") or ""),
                passwd=str(item.get("password") or item.get("pass") or ""),
            )
        )
    return iter(out) if out else iter([])


def _from_text(text: str, expected: Protocol | None = None) -> Iterator[Proxy]:
    """Parse proxy entries from free text by extracting every plausible IP:port."""
    seen: set[tuple[str, int]] = set()

    # Strategy 1: full URL forms (scheme selects bucket; filtered by expected)
    for p in _from_url_form(text, expected=expected):
        key = (p.ip, p.port)
        if key not in seen:
            seen.add(key)
            yield p

    # Strategy 2–3: plain lines only (skip scheme:// lines so socks5://
    # does not leak into the SOCKS4/HTTP bucket as bare ip:port).
    for line in text.splitlines():
        line = line.strip().strip("'\"")
        if not line or "://" in line:
            continue
        m = _IPV4_PORT_AUTH.match(line)
        if m:
            ip, port = m.group("ip"), int(m.group("port"))
            if _valid_port(port) and _valid_ip(ip) and (ip, port) not in seen:
                seen.add((ip, port))
                yield Proxy(ip=ip, port=port, user=m.group("user"), passwd=m.group("pass"))
            continue
        m = _IPV4_PORT.match(line)
        if not m:
            # also allow ip:port as a token inside non-URL lines
            for token in re.split(r"[\s,;\[\](){}<>'\"]+", line):
                token = token.strip()
                if not token:
                    continue
                m2 = _IPV4_PORT.match(token)
                if not m2:
                    continue
                ip, port = m2.group("ip"), int(m2.group("port"))
                if _valid_port(port) and _valid_ip(ip) and (ip, port) not in seen:
                    seen.add((ip, port))
                    yield Proxy(ip=ip, port=port)
            continue
        ip, port = m.group("ip"), int(m.group("port"))
        if _valid_port(port) and _valid_ip(ip) and (ip, port) not in seen:
            seen.add((ip, port))
            yield Proxy(ip=ip, port=port)

    # Strategy 4: free-text extraction on text with scheme:// URLs stripped so
    # "socks5://9.9.9.9:1080" cannot leak into another protocol bucket.
    _JUNK_PORTS = frozenset(
        {200, 300, 400, 500, 600, 1000, 1024}
        | set(range(1900, 2100))  # years
    )
    scrubbed = _URL_FORM.sub(" ", text)
    for m in _FREE_IP_PORT.finditer(scrubbed):
        ip, port = m.group("ip"), int(m.group("port"))
        if port in _JUNK_PORTS:
            continue
        if _valid_port(port) and _valid_ip(ip) and (ip, port) not in seen:
            seen.add((ip, port))
            yield Proxy(ip=ip, port=port)


# ---------------------------------------------------------------------------
# Site-specific parsers
# ---------------------------------------------------------------------------

def _parse_html_table(text: str) -> Iterator[Proxy]:
    """Generic HTML table: <td>IP</td><td>PORT</td>."""
    seen: set[tuple[str, int]] = set()
    for m in _HTML_TD_IP.finditer(text):
        ip, port = m.group("ip"), int(m.group("port"))
        if _valid_port(port) and _valid_ip(ip) and (ip, port) not in seen:
            seen.add((ip, port))
            yield Proxy(ip=ip, port=port)
    for m in _TABLE_IP_PORT.finditer(text):
        ip, port = m.group("ip"), int(m.group("port"))
        if _valid_port(port) and _valid_ip(ip) and (ip, port) not in seen:
            seen.add((ip, port))
            yield Proxy(ip=ip, port=port)


def _parse_spys(text: str) -> Iterator[Proxy]:
    """Spys.one — ports are often obfuscated with document.write / font tags.

    Prefer precise patterns; avoid loose IP+nearby-number matching that
    produces false positives from years, CSS sizes, script versions, etc.
    """
    seen: set[tuple[str, int]] = set()

    # 1. Classic table cells <td>IP</td><td>PORT</td>
    for p in _parse_html_table(text):
        key = (p.ip, p.port)
        if key not in seen:
            seen.add(key)
            yield p

    # 2. Spys-specific obfuscation: IP then document.write / <font> / port=
    for m in _SPYS_ROW.finditer(text):
        ip, port = m.group("ip"), int(m.group("port"))
        if _valid_port(port) and _valid_ip(ip) and (ip, port) not in seen:
            seen.add((ip, port))
            yield Proxy(ip=ip, port=port)

    # 3. Conservative: IP immediately followed by :PORT (no long gap)
    tight = re.compile(
        r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s*:\s*(?P<port>\d{2,5})\b"
    )
    for m in tight.finditer(text):
        ip, port = m.group("ip"), int(m.group("port"))
        if _valid_port(port) and _valid_ip(ip) and (ip, port) not in seen:
            seen.add((ip, port))
            yield Proxy(ip=ip, port=port)


def _parse_hidemy(text: str) -> Iterator[Proxy]:
    """Hidemy.name / hide.mn — clean tables; avoid full free-text (too much junk)."""
    yield from _parse_html_table(text)
    yield from _from_url_form(text)
    # tight ip:port only
    for m in re.finditer(
        r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3})\s*:\s*(?P<port>\d{2,5})\b", text
    ):
        ip, port = m.group("ip"), int(m.group("port"))
        if _valid_port(port) and _valid_ip(ip):
            yield Proxy(ip=ip, port=port)


def _parse_freeproxy_world(text: str) -> Iterator[Proxy]:
    """freeproxy.world — standard HTML table."""
    yield from _parse_html_table(text)
    yield from _from_url_form(text)


def _parse_proxydb(text: str) -> Iterator[Proxy]:
    """proxydb.net — table layout."""
    yield from _parse_html_table(text)
    yield from _from_url_form(text)


def _parse_proxynova(text: str) -> Iterator[Proxy]:
    """proxynova.com — table layout."""
    yield from _parse_html_table(text)
    yield from _from_url_form(text)


def _parse_geonode(text: str) -> Iterator[Proxy]:
    """Geonode API returns JSON; fall back to text just in case."""
    structured = _from_structured(text)
    if structured is not None:
        items = list(structured)
        if items:
            yield from items
            return
    yield from _from_text(text)


# Host → specialized parser mapping
_SITE_PARSERS: dict[str, Callable[..., Iterable]] = {
    "spys.one": _parse_spys,
    "www.spys.one": _parse_spys,
    "hidemy.name": _parse_hidemy,
    "www.hidemy.name": _parse_hidemy,
    "hide.mn": _parse_hidemy,
    "www.hide.mn": _parse_hidemy,
    "freeproxy.world": _parse_freeproxy_world,
    "www.freeproxy.world": _parse_freeproxy_world,
    "proxydb.net": _parse_proxydb,
    "www.proxydb.net": _parse_proxydb,
    "proxynova.com": _parse_proxynova,
    "www.proxynova.com": _parse_proxynova,
    "geonode.com": _parse_geonode,
    "proxylist.geonode.com": _parse_geonode,
}


def _get_site_parser(source_url: str | None):
    if not source_url:
        return None
    try:
        host = urlparse(source_url).netloc.lower()
        # strip port if present
        host = host.split(":")[0]
        return _SITE_PARSERS.get(host)
    except Exception:
        return None


def parse(
    text: str,
    *,
    expected: Protocol | None = None,
    source_url: str | None = None,
) -> set[Proxy]:
    """Parse a raw source payload into a deduplicated set of ``Proxy``.

    Tries structured (JSON) parsing first, then site-specific HTML parsers
    (when ``source_url`` is provided), then falls back to generic text extraction.

    Always drops private/reserved IPs and applies protocol-aware port filters
    when ``expected`` is set (SOCKS sources lose :80/:8080 noise, HTTP sources
    lose pure :1080/:9050 SOCKS noise).
    """
    if not text:
        return set()

    raw: list[Proxy] = []

    # 1. JSON first (many modern APIs)
    structured = _from_structured(text, expected=expected)
    if structured is not None:
        items = list(structured)
        raw = items or list(_from_text(text, expected=expected))
    else:
        # 2. Site-specific parser
        site_parser = _get_site_parser(source_url)
        if site_parser is not None:
            items = list(site_parser(text))
            raw = items or list(_from_text(text, expected=expected))
        else:
            # 3. Generic free-text / HTML fallback
            raw = list(_from_text(text, expected=expected))

    out: set[Proxy] = set()
    for p in raw:
        cleaned = _sanitize(p, expected)
        if cleaned is not None:
            out.add(cleaned)
    return out


def _filter_by_protocol(
    items: Iterable[Proxy], expected: Protocol | None
) -> set[Proxy]:
    """Filter items that explicitly tag an incompatible protocol.

    Currently a pass-through; kept for future enrichment.
    """
    return set(items)


def parse_file(path: str, *, expected: Protocol | None = None) -> set[Proxy]:
    """Read a file and parse it. Encoding-tolerant."""
    with open(path, encoding="utf-8", errors="ignore") as fh:
        return parse(fh.read(), expected=expected)
