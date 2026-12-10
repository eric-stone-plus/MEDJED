"""naabu — host:port scan lines into hosts plus open-port services.

Text output is one ``host:port`` pair per line, bracketed for IPv6.  ``-json``
adds the protocol.  A bare port is not a service name, so ``service_name``
stays empty; nmap or a banner grab can fill it later.
"""

from __future__ import annotations

import ipaddress
import json
import re

from . import Parser, json_loads, register

_HOST_PORT = re.compile(r"^(\[[0-9A-Fa-f:.%]+\]|[A-Za-z0-9._-]+):(\d{1,5})$")
_HOST = re.compile(r"^[A-Za-z0-9._-]+$")


def _is_host(value: str) -> bool:
    if not value:
        return False
    if "." in value and _HOST.match(value):
        return True
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


@register
class NaabuParser(Parser):
    tool = "naabu"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        services: list[dict] = []
        dead: list[str] = []
        by_host: dict[str, dict] = {}
        seen_services: set[tuple[str, int, str]] = set()

        def emit(host: str, port: int, protocol: str):
            host = host.strip("[]")
            if not _is_host(host) or not 1 <= port <= 65535:
                dead.append(f"{host}:{port}"[:300])
                return
            asset = by_host.get(host.lower())
            if asset is None:
                asset = self._asset("host", host, {"port": port, "ports": [port]})
                by_host[host.lower()] = asset
                assets.append(asset)
            elif port not in asset["extra"]["ports"]:
                asset["extra"]["ports"].append(port)
            key = (host.lower(), port, protocol or "tcp")
            if key in seen_services:
                return
            seen_services.add(key)
            services.append(self._service(port, protocol=protocol or "tcp"))

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith("{"):
                try:
                    item = json_loads(line)
                except ValueError:
                    dead.append(line[:300])
                    continue
                if not isinstance(item, dict):
                    dead.append(line[:300])
                    continue
                host = str(item.get("host") or item.get("ip") or "")
                try:
                    port = int(item.get("port"))
                except (TypeError, ValueError):
                    dead.append(line[:300])
                    continue
                emit(host, port, str(item.get("protocol") or "tcp").lower())
                continue
            match = _HOST_PORT.match(line)
            if not match:
                dead.append(line[:300])
                continue
            emit(match.group(1), int(match.group(2)), "tcp")

        return self._result(
            f"naabu: {len(assets)} hosts, {len(services)} open port(s), "
            f"{len(dead)} dead",
            assets=assets,
            services=services,
            dead_letter=dead,
        )
