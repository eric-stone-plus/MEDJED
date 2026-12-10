"""masscan — discovered open ports into services and host assets.

Default text output::

    Scanning 192.0.2.0/24
    Discovered open port 443/tcp on 192.0.2.10
    Banner on port 443/tcp on 192.0.2.10: [ssl] TLS

One host asset is emitted per scanned address (deduplicated), one service per
open port, and a banner line updates the service it names.  A ``Scanning``
line is progress, not drift; any other line is dead-lettered.
"""

from __future__ import annotations

import re

from . import Parser, register

_DISCOVERED = re.compile(
    r"^Discovered open port (\d{1,5})/(tcp|udp) on (\S+)$", re.IGNORECASE)
_BANNER = re.compile(
    r"^Banner on port (\d{1,5})/(tcp|udp) on (\S+):\s*(.*)$", re.IGNORECASE)
_SCANNING = re.compile(r"^Scanning\b", re.IGNORECASE)


@register
class MasscanParser(Parser):
    tool = "masscan"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        services: list[dict] = []
        dead: list[str] = []
        seen_hosts: set[str] = set()
        by_port: dict[tuple[str, int, str], dict] = {}
        pending_banners: dict[tuple[str, int, str], str] = {}

        def host_asset(host: str):
            key = host.lower()
            if key not in seen_hosts:
                seen_hosts.add(key)
                assets.append(self._asset("host", host))

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            if _SCANNING.match(line):
                continue
            match = _DISCOVERED.match(line)
            if match:
                port, protocol, host = int(match.group(1)), \
                    match.group(2).lower(), match.group(3)
                if not 1 <= port <= 65535:
                    dead.append(line[:300])
                    continue
                host_asset(host)
                key = (host.lower(), port, protocol)
                service = by_port.get(key)
                if service is None:
                    service = self._service(
                        port, protocol=protocol,
                        banner=pending_banners.pop(key, ""))
                    services.append(service)
                    by_port[key] = service
                continue
            match = _BANNER.match(line)
            if match:
                port, protocol, host = int(match.group(1)), \
                    match.group(2).lower(), match.group(3)
                banner = match.group(4).strip()
                service = by_port.get((host.lower(), port, protocol))
                if service is not None:
                    service["banner"] = banner
                else:
                    pending_banners[(host.lower(), port, protocol)] = banner
                continue
            dead.append(line[:300])

        for raw in stderr.splitlines():
            line = raw.strip()
            if line:
                dead.append(line[:300])

        return self._result(
            f"masscan: {len(services)} open port(s), {len(assets)} host(s), "
            f"{len(dead)} unreadable",
            assets=assets,
            services=services,
            dead_letter=dead,
        )
