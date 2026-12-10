"""uncover — third-party search rows as addresses, not as a scan.

``-j`` prints one JSON object per line (source, ip, port, host, url); the
default field template prints ``host[:port]`` or a bare host/URL.  A row mints
the richest value it carries (URL, else host, else IP) and keeps the port in
``extra``.  It does not mint a service: the port is a provider's claim, not a
packet that reached the host.
"""

from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urlsplit

from . import Parser, json_loads, register

_HOST_PORT = re.compile(r"^(\[[0-9A-Fa-f:.%]+\]|[A-Za-z0-9._-]+):(\d{1,5})$")
_HOST = re.compile(r"^[A-Za-z0-9._-]+$")


def _valid_url(value: str) -> bool:
    try:
        parts = urlsplit(value)
        return parts.scheme in ("http", "https") and bool(parts.hostname)
    except ValueError:
        return False


def _is_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _row(line: str) -> tuple[str, dict]:
    if line.startswith("{") and line.endswith("}"):
        try:
            item = json_loads(line)
        except ValueError:
            return "", {}
        if not isinstance(item, dict):
            return "", {}
        url = str(item.get("url") or "").strip()
        host = str(item.get("host") or "").strip()
        address = str(item.get("ip") or "").strip()
        value = url if url.startswith(("http://", "https://")) \
            and _valid_url(url) else (host or address)
        if not value:
            return "", {}
        extra = {}
        port = item.get("port")
        if isinstance(port, str) and port.strip().isdigit():
            port = int(port.strip())
        if isinstance(port, int) and not isinstance(port, bool) \
                and 1 <= port <= 65535:
            extra["port"] = port
        return value, extra

    match = _HOST_PORT.match(line)
    if match:
        port = int(match.group(2))
        if not 1 <= port <= 65535:
            return "", {}
        return match.group(1).strip("[]"), {"port": port}
    if line.startswith(("http://", "https://")):
        return (line, {}) if _valid_url(line) else ("", {})
    if (_HOST.match(line) and "." in line) or _is_address(line):
        return line, {}
    return "", {}


@register
class UncoverParser(Parser):
    tool = "uncover"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        dead: list[str] = []
        seen: set[str] = set()

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            value, extra = _row(line)
            if not value:
                dead.append(line[:300])
                continue
            key = value.lower()
            if key in seen:
                continue
            seen.add(key)
            kind = "url" if value.startswith(("http://", "https://")) else "host"
            assets.append(self._asset(kind, value, extra))

        for raw in stderr.splitlines():
            line = raw.strip()
            if line:
                dead.append(line[:300])

        return self._result(
            f"uncover: {len(assets)} results, {len(dead)} dead",
            assets=assets,
            dead_letter=dead,
        )
