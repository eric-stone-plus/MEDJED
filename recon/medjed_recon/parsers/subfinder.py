"""subfinder — one discovered host per line, or JSONL with a source.

Plain output is the host list subfinder is normally driven for.  ``-json``
adds the provider that found the name, which is kept in ``extra["source"]``.
Anything that is not a DNS name or IP is dead-lettered.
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
class SubfinderParser(Parser):
    tool = "subfinder"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        dead: list[str] = []
        seen: set[str] = set()
        domain = str(action.get("domain") or "")

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            source = ""
            host = line
            if line.startswith("{"):
                try:
                    item = json_loads(line)
                except ValueError:
                    dead.append(line[:300])
                    continue
                if not isinstance(item, dict):
                    dead.append(line[:300])
                    continue
                host = str(item.get("host") or "").strip()
                source = str(item.get("source") or "")
            if not host or not _is_host(host):
                dead.append(line[:300])
                continue
            key = host.lower()
            if key in seen:
                continue
            seen.add(key)
            extra = {"source": source} if source else {}
            if domain:
                extra["enumerated_domain"] = domain
            assets.append(self._asset("host", host, extra))

        return self._result(
            f"subfinder: {len(assets)} hosts, {len(dead)} dead",
            assets=assets,
            dead_letter=dead,
            context={"domain": domain} if domain else {},
        )
