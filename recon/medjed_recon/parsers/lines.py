"""Generic one-value-per-line parser.

This is the parser behind ``lines`` and the documented fallback for an
unregistered tool.  It recognizes the three shapes almost every CLI emits:

* ``https://host/path`` — a URL asset;
* ``host:port`` — a host asset with the port in ``extra``;
* a bare DNS name or IP literal — a host asset.

Anything else is dead-lettered.  It does not guess a service from a port: a
port number alone says nothing about what is listening there.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from . import Parser, register, host_of

_HOST = re.compile(r"^[A-Za-z0-9._-]+$")
_HOST_PORT = re.compile(r"^(\[[0-9A-Fa-f:.%]+\]|[A-Za-z0-9._-]+):(\d{1,5})$")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


def _is_host(value: str) -> bool:
    return ("." in value and bool(_HOST.match(value))) or _is_ip(value)


@register
class LinesParser(Parser):
    tool = "lines"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        dead: list[str] = []
        seen: set[tuple[str, str]] = set()
        source_host = host_of(action.get("host") or action.get("url") or "")

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue

            if line.startswith(("http://", "https://")):
                try:
                    parsed = urlsplit(line)
                    valid = bool(parsed.hostname)
                except ValueError:
                    valid = False
                if not valid:
                    dead.append(line[:300])
                    continue
                key = ("url", line)
                if key not in seen:
                    seen.add(key)
                    assets.append(self._asset("url", line))
                continue

            match = _HOST_PORT.match(line)
            if match:
                port = int(match.group(2))
                host = match.group(1).strip("[]")
                if not 1 <= port <= 65535:
                    dead.append(line[:300])
                    continue
                key = ("host", host)
                if key not in seen:
                    seen.add(key)
                    assets.append(self._asset(
                        "host", host,
                        {"port": port, "source_host": source_host} if source_host
                        else {"port": port},
                    ))
                continue

            if _is_host(line):
                key = ("host", line.lower())
                if key not in seen:
                    seen.add(key)
                    assets.append(self._asset(
                        "host", line,
                        {"source_host": source_host} if source_host else {},
                    ))
                continue

            dead.append(line[:300])

        for raw in stderr.splitlines():
            line = raw.strip()
            if line:
                dead.append(line[:300])

        return self._result(
            f"lines: {len(assets)} assets, {len(dead)} dead",
            assets=assets,
            dead_letter=dead,
        )
