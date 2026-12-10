"""whatweb — technology fingerprint line into one URL asset.

Default text shape (``--no-color``)::

    https://shop.invalid [200 OK] Country[RESERVED][ZZ], HTML5, IP[...],
    Title[Shop], nginx[1.21.0], WordPress[6.4]

The plugins are facts about the target, not vulnerabilities.  They are stored
under ``extra["plugins"]`` with a flat ``tech`` name list.  A plugin with one
bracket value is a string; a plugin with several (``Country[..][..]``) keeps a
list.  ``--log-json`` arrays are also accepted.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from . import Parser, json_loads, register

_LINE = re.compile(r"^(?P<url>\S+)\s+\[(?P<status>[^\]]*)\]\s*(?P<rest>.*)$")
_BRACKETS = re.compile(r"\[([^\]]*)\]")


def _split_plugins(rest: str) -> list[str]:
    parts: list[str] = []
    buffer: list[str] = []
    depth = 0
    for char in rest:
        if char == "[":
            depth += 1
        elif char == "]":
            depth = max(0, depth - 1)
        if char == "," and depth == 0:
            parts.append("".join(buffer))
            buffer = []
        else:
            buffer.append(char)
    parts.append("".join(buffer))
    return parts


def _plugins(rest: str) -> dict:
    plugins: dict = {}
    for part in _split_plugins(rest):
        part = part.strip()
        if not part:
            continue
        name, separator, brackets = part.partition("[")
        name = name.strip()
        if not name:
            continue
        values = _BRACKETS.findall("[" + brackets) if separator else []
        if not values:
            plugins[name] = ""
        elif len(values) == 1:
            plugins[name] = values[0]
        else:
            plugins[name] = values
    return plugins


def _valid_url(value: str) -> bool:
    if not isinstance(value, str) or not value.startswith(("http://", "https://")):
        return False
    try:
        return bool(urlsplit(value).hostname)
    except ValueError:
        return False


def _status_code(value: str):
    first = value.split(None, 1)[0] if value else ""
    return int(first) if first.isascii() and first.isdigit() else None


def _plugin_value(value):
    if isinstance(value, dict):
        for key in ("version", "string", "model", "name"):
            if value.get(key):
                value = value[key]
                break
        else:
            value = next((item for item in value.values() if item), "")
    if isinstance(value, list):
        return value[0] if len(value) == 1 else list(value)
    return value if value is not None else ""


@register
class WhatwebParser(Parser):
    tool = "whatweb"

    def _parse(self, stdout, stderr, action):
        text = stdout.strip()
        if text.startswith(("[", "{")):
            return self._parse_json(text)
        return self._parse_text(stdout)

    def _parse_text(self, stdout):
        assets: list[dict] = []
        dead: list[str] = []
        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            match = _LINE.match(line)
            if not match or not _valid_url(match.group("url")):
                dead.append(line[:500])
                continue
            plugins = _plugins(match.group("rest"))
            extra = {
                "status_code": _status_code(match.group("status")),
                "plugins": plugins,
                "tech": list(plugins),
            }
            if plugins.get("Title"):
                extra["title"] = plugins["Title"]
            assets.append(self._asset("url", match.group("url"), extra))
        return self._result(
            f"whatweb: {len(assets)} fingerprinted, {len(dead)} unparseable",
            assets=assets,
            dead_letter=dead,
        )

    def _parse_json(self, text):
        try:
            data = json_loads(text)
        except ValueError:
            return self._result("whatweb: invalid JSON", dead_letter=[text[:2000]])
        records = data if isinstance(data, list) else [data]
        assets: list[dict] = []
        dead: list[str] = []
        for item in records:
            if not isinstance(item, dict):
                dead.append(str(item)[:500])
                continue
            target = item.get("target")
            if not _valid_url(target):
                dead.append(str(item)[:500])
                continue
            raw_plugins = item.get("plugins")
            plugins = {}
            if isinstance(raw_plugins, dict):
                plugins = {str(name): _plugin_value(value)
                           for name, value in raw_plugins.items()}
            extra = {
                "status_code": item.get("http_status"),
                "plugins": plugins,
                "tech": list(plugins),
            }
            if plugins.get("Title"):
                extra["title"] = plugins["Title"]
            assets.append(self._asset("url", target, extra))
        return self._result(
            f"whatweb: {len(assets)} fingerprinted (json), {len(dead)} unparseable",
            assets=assets,
            dead_letter=dead,
        )
