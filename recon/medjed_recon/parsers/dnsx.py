"""dnsx — resolved names, with optional JSON record facts.

Plain output is one host per line.  ``-json`` carries the record types and
addresses; those stay on the asset under ``extra["addresses"]`` so a later
action can use them without a second lookup.  A non-name line is dead-lettered.
"""

from __future__ import annotations

import ipaddress
import json
import re

from . import Parser, json_loads, register

_HOST = re.compile(r"^[A-Za-z0-9._-]+$")


def _is_host(value: str) -> bool:
    if not _HOST.match(value):
        return False
    if "." in value:
        return True
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


@register
class DnsxParser(Parser):
    tool = "dnsx"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        dead: list[str] = []
        seen: set[str] = set()

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            host = line
            extra: dict = {}
            if line.startswith("{"):
                try:
                    item = json_loads(line)
                except ValueError:
                    dead.append(line[:300])
                    continue
                if not isinstance(item, dict):
                    dead.append(line[:300])
                    continue
                host = str(item.get("host") or item.get("input") or "").strip()
                addresses = item.get("a") or item.get("aaaa") or []
                if isinstance(addresses, str):
                    addresses = [addresses]
                if isinstance(addresses, list) and addresses:
                    extra["addresses"] = [str(address) for address in addresses]
                if item.get("status_code"):
                    extra["status_code"] = str(item["status_code"])
            if not host or not _is_host(host):
                dead.append(line[:300])
                continue
            key = host.lower()
            if key in seen:
                continue
            seen.add(key)
            assets.append(self._asset("host", host, extra))

        return self._result(
            f"dnsx: {len(assets)} names, {len(dead)} dead",
            assets=assets,
            dead_letter=dead,
        )
