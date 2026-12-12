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
