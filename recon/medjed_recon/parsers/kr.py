"""kr (kiterunner) — JSONL route observations, including redirect chains.

Each record owns the target, path and method; ``responses`` carries status
codes and optional redirect URIs.  A redirect is followed only within the same
origin: a target-controlled absolute or scheme-relative redirect would
otherwise mint an out-of-scope asset into the frontier.
"""

from __future__ import annotations

import json
from urllib.parse import urljoin, urlsplit

from . import Parser, json_loads, register


def _http_url(value) -> bool:
    if not isinstance(value, str) or any(char.isspace() or ord(char) < 32
                                         for char in value):
        return False
    try:
        parsed = urlsplit(value)
        return (parsed.scheme in {"http", "https"} and bool(parsed.hostname)
                and parsed.port != 0)
    except ValueError:
        return False


def _origin(url: str):
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return None
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return (parts.scheme, parts.hostname.lower(), port)
    except ValueError:
        return None


@register
class KiterunnerParser(Parser):
    tool = "kr"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        dead: list[str] = []
        seen: set[tuple[str, str, int]] = set()

        for number, raw in enumerate(stdout.splitlines(), 1):
            line = raw.strip()
            if not line:
                continue
            try:
                record = json_loads(line)
            except ValueError:
                dead.append(f"line {number}: invalid JSON")
                continue
            if not isinstance(record, dict):
                dead.append(f"line {number}: expected route object")
                continue
            target = record.get("target")
            path = record.get("path")
            method = record.get("method")
            responses = record.get("responses")
            if (not _http_url(target) or not isinstance(path, str)
                    or not path.startswith("/") or not isinstance(method, str)
                    or not method.isalpha() or not isinstance(responses, list)
                    or not responses):
                dead.append(f"line {number}: invalid route fields")
                continue

            value = target.rstrip("/") + "/" + path.lstrip("/")
            for response in responses:
                if not isinstance(response, dict):
                    dead.append(f"line {number}: invalid response object")
                    continue
                status = response.get("sc")
                uri = response.get("uri", "")
                if (isinstance(status, bool) or not isinstance(status, int)
                        or not 100 <= status <= 599 or not isinstance(uri, str)):
                    dead.append(f"line {number}: invalid response fields")
                    continue
                if uri:
                    joined = urljoin(value, uri)
                    if _origin(joined) != _origin(value):
                        dead.append(f"line {number}: cross-origin redirect "
                                    f"refused ({uri[:120]})")
                        continue
                    value = joined
                if not _http_url(value):
                    dead.append(f"line {number}: invalid response URL")
                    continue
                key = (value, method, status)
                if key in seen:
                    continue
                seen.add(key)
                assets.append(self._asset("url", value, {
                    "status_code": status,
                    "method": method,
                    "route": path,
                }))

        return self._result(f"kr: {len(assets)} routes, {len(dead)} unparseable",
                            assets=assets, dead_letter=dead)
