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


def _sanitize(proxy: Proxy) -> Proxy | None:
    """Validate and canonicalize a proxy endpoint without guessing its protocol.

    Proxy protocols are identified by an explicit scheme / structured metadata,
    or by the protocol-specific source from which an untagged IP:port was read.
    Port numbers are deliberately not used as protocol evidence.
    """
    if not _valid_ip(proxy.ip) or not _valid_port(proxy.port):
        return None
    canonical_ip = str(IPv4Address(proxy.ip))
    return Proxy(
        ip=canonical_ip,
        port=proxy.port,
        user=proxy.user.strip(),
        passwd=proxy.passwd.strip(),
    )


def _from_url_form(text: str) -> Iterator[Proxy]:
    for m in _URL_FORM.finditer(text):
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


def _from_structured(text: str) -> Iterator[Proxy] | None:
    """Try to interpret the payload as JSON and yield proxies from it.

    Returns ``None`` if the payload is not valid JSON, so the caller can fall
    back to free-text parsing.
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
        ip = item.get("ip") or item.get("ipAddress") or item.get("address") or item.get("host")
        port = item.get("port") or item.get("portNumber")
        if ip is None or port is None:
            # sometimes "proxy": "1.2.3.4:8080"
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



def _protocol_values(raw: object) -> list[Protocol]:
    """Normalize protocol metadata returned by JSON APIs."""
    if raw is None:
        return []
    values: list[object]
    if isinstance(raw, (list, tuple, set)):
        values = list(raw)
    elif isinstance(raw, str):
        values = [v for v in re.split(r"[,;/|\s]+", raw.strip()) if v]
    else:
        return []

    protocols: list[Protocol] = []
    for value in values:
        if not isinstance(value, str):
            continue
        try:
            protocol = Protocol.parse(value)
        except ValueError:
            continue
        if protocol not in protocols:
            protocols.append(protocol)
    return protocols


def _structured_protocol_entries(
    text: str,
) -> tuple[dict[Protocol, set[Proxy]], list[Proxy]] | None:
    """Parse JSON, preserving protocol metadata instead of flattening it away.

    Returns (explicitly-tagged entries, untagged entries), or ``None`` when the
    payload is not a recognized JSON proxy list.
    """
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None

    items: object
    if isinstance(payload, dict):
        items = (
            payload.get("data")
            or payload.get("proxies")
            or payload.get("results")
            or payload.get("list")
        )
        # Some providers publish protocol-keyed JSON objects.
        if not isinstance(items, list):
            grouped_items: list[dict] = []
            for key in ("http", "https", "socks4", "socks5"):
                value = payload.get(key)
                if isinstance(value, list):
                    grouped_items.extend(
                        dict(item, protocol=key) if isinstance(item, dict) else {"proxy": item, "protocol": key}
                        for item in value
                    )
            items = grouped_items if grouped_items else None
    else:
        items = payload

    if not isinstance(items, list):
        return None

    tagged: dict[Protocol, set[Proxy]] = {p: set() for p in Protocol}
    untagged: list[Proxy] = []

    for item in items:
        if isinstance(item, str):
            # String entries can be either scheme://IP:PORT or bare IP:PORT.
            tagged_urls = list(_tagged_url_entries(item))
            if tagged_urls:
                for protocol, proxy in tagged_urls:
                    tagged[protocol].add(proxy)
            else:
                untagged.extend(_from_text(item))
            continue
        if not isinstance(item, dict):
            continue

        ip = item.get("ip") or item.get("ipAddress") or item.get("address") or item.get("host")
        port = item.get("port") or item.get("portNumber")
        if ip is None or port is None:
            proxy_value = item.get("proxy") or item.get("addr") or item.get("url")
            if isinstance(proxy_value, str):
                tagged_urls = list(_tagged_url_entries(proxy_value))
                if tagged_urls:
                    for protocol, proxy in tagged_urls:
                        tagged[protocol].add(proxy)
                else:
                    untagged.extend(_from_text(proxy_value))
            continue

        try:
            port_i = int(port)
        except (TypeError, ValueError):
            continue
        proxy = Proxy(
            ip=str(ip).strip(),
            port=port_i,
            user=str(item.get("username") or item.get("user") or ""),
            passwd=str(item.get("password") or item.get("pass") or ""),
        )
        protocols_raw = (
            item.get("protocols")
            or item.get("protocol")
            or item.get("type")
            or item.get("scheme")
        )
        protocols = _protocol_values(protocols_raw)
        if protocols:
            for protocol in protocols:
                tagged[protocol].add(proxy)
        else:
            untagged.append(proxy)

    return tagged, untagged


def _tagged_url_entries(text: str) -> Iterator[tuple[Protocol, Proxy]]:
    """Extract URL-form proxies while retaining their explicit protocol."""
    for match in _URL_FORM.finditer(text):
        try:
            protocol = Protocol.parse(match.group("scheme"))
        except ValueError:
            continue
        proxy = Proxy(
            ip=match.group("host"),
            port=int(match.group("port")),
            user=match.group("user") or "",
            passwd=match.group("pass") or "",
        )
        yield protocol, proxy


def _extract_candidates(
    text: str, source_url: str | None = None
) -> tuple[dict[Protocol, set[Proxy]], list[Proxy]]:
    """Return tagged proxies separately from untagged IP:port candidates."""
    tagged: dict[Protocol, set[Proxy]] = {p: set() for p in Protocol}
    structured = _structured_protocol_entries(text)
    if structured is not None:
        json_tagged, untagged = structured
        for protocol, proxies in json_tagged.items():
            tagged[protocol].update(proxies)
        return tagged, untagged

    # Remove explicit URL entries before the generic parser runs so they cannot
    # be re-added without their scheme and accidentally inherit the source tag.
    for protocol, proxy in _tagged_url_entries(text):
        tagged[protocol].add(proxy)
    untagged_text = _URL_FORM.sub(" ", text)

    site_parser = _get_site_parser(source_url)
    if site_parser is not None:
        untagged = list(site_parser(untagged_text))
        if not untagged:
            untagged = list(_from_text(untagged_text))
    else:
        untagged = list(_from_text(untagged_text))
    return tagged, untagged


def parse_by_protocol(
    text: str,
    *,
    default_protocol: Protocol | None = None,
    source_url: str | None = None,
) -> dict[Protocol, set[Proxy]]:
    """Parse a payload into protocol-specific buckets.

    Explicit URL schemes and JSON protocol fields always win. Untagged IP:PORT
    rows are assigned only to the protocol declared by their source. If neither
    explicit metadata nor a source protocol exists, the row is not guessed.
    """
    if not text:
        return {}

    tagged, untagged = _extract_candidates(text, source_url)
    out: dict[Protocol, set[Proxy]] = {p: set() for p in Protocol}

    for protocol, proxies in tagged.items():
        for proxy in proxies:
            cleaned = _sanitize(proxy)
            if cleaned is not None:
                out[protocol].add(cleaned)

    if default_protocol is not None:
        for proxy in untagged:
            cleaned = _sanitize(proxy)
            if cleaned is not None:
                out[default_protocol].add(cleaned)

    return {protocol: proxies for protocol, proxies in out.items() if proxies}

def _from_text(text: str) -> Iterator[Proxy]:
    """Parse proxy entries from free text by extracting every plausible IP:port."""
    seen: set[Proxy] = set()

    # Strategy 1: full URL forms (most precise). Credentials are part of the
    # normalized record, so different auth tuples are not collapsed together.
    for proxy in _from_url_form(text):
        if proxy not in seen:
            seen.add(proxy)
            yield proxy

    # Strategy 2: ip:port:user:pass per line
    for line in text.splitlines():
        line = line.strip().strip("'\"")
        match = _IPV4_PORT_AUTH.match(line)
        if not match:
            continue
        proxy = Proxy(
            ip=match.group("ip"),
            port=int(match.group("port")),
            user=match.group("user"),
            passwd=match.group("pass"),
        )
        if _valid_port(proxy.port) and _valid_ip(proxy.ip) and proxy not in seen:
            seen.add(proxy)
            yield proxy

    # Strategy 3: bare ip:port per token
    for token in re.split(r"[\s,;\[\](){}<>\"]+", text):
        token = token.strip("'")
        if not token:
            continue
        if _IPV4_PORT_AUTH.match(token):
            continue
        match = _IPV4_PORT.match(token)
        if not match:
            continue
        proxy = Proxy(ip=match.group("ip"), port=int(match.group("port")))
        if _valid_port(proxy.port) and _valid_ip(proxy.ip) and proxy not in seen:
            seen.add(proxy)
            yield proxy

    # Strategy 4: free-text extraction (URLs, HTML, log lines) — last resort.
    # Reject year-like and other numbers that are almost never proxy ports.
    junk_ports = frozenset(
        {200, 300, 400, 500, 600, 1000, 1024}
        | set(range(1900, 2100))  # years
    )
    free_text = "\n".join(
        " " if _IPV4_PORT_AUTH.match(line.strip().strip("'\"")) else line
        for line in text.splitlines()
    )
    for match in _FREE_IP_PORT.finditer(free_text):
        ip, port = match.group("ip"), int(match.group("port"))
        proxy = Proxy(ip=ip, port=port)
        if port in junk_ports:
            continue
        if _valid_port(port) and _valid_ip(ip) and proxy not in seen:
            seen.add(proxy)
            yield proxy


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


def _parse_proxydb(text: str) -> Iterator[Proxy]:
    """proxydb.net — table layout."""
    yield from _parse_html_table(text)


def _parse_proxynova(text: str) -> Iterator[Proxy]:
    """proxynova.com — table layout."""
    yield from _parse_html_table(text)


def _parse_geonode(text: str) -> Iterator[Proxy]:
    """Geonode API returns JSON; retain candidates from all tagged buckets."""
    grouped = _structured_protocol_entries(text)
    if grouped is not None:
        tagged, untagged = grouped
        for proxies in tagged.values():
            yield from proxies
        yield from untagged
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
    """Parse proxies, optionally selecting a protocol.

    When ``expected`` is supplied, explicit scheme / JSON protocol metadata is
    enforced. Untagged IP:PORT entries inherit ``expected`` as the source's
    declared protocol. No port-number heuristic is used.

    Without ``expected``, all explicitly tagged proxies and untagged candidates
    are returned for backwards compatibility with generic file parsing.
    """
    if not text:
        return set()

    if expected is not None:
        return parse_by_protocol(
            text, default_protocol=expected, source_url=source_url
        ).get(expected, set())

    tagged, untagged = _extract_candidates(text, source_url)
    out: set[Proxy] = set()
    for proxies in tagged.values():
        for proxy in proxies:
            cleaned = _sanitize(proxy)
            if cleaned is not None:
                out.add(cleaned)
    for proxy in untagged:
        cleaned = _sanitize(proxy)
        if cleaned is not None:
            out.add(cleaned)
    return out


def parse_file(path: str, *, expected: Protocol | None = None) -> set[Proxy]:
    """Read a file and parse it. Encoding-tolerant."""
    with open(path, encoding="utf-8", errors="ignore") as fh:
        return parse(fh.read(), expected=expected)
