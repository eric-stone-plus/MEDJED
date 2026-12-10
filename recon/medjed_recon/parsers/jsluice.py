"""jsluice — URLs extracted from JavaScript.

``jsluice urls`` emits JSONL records (``{"url": ...}``); a JSON array is also
accepted, as are legacy bare URL lines.  Relative values resolve against the
scanned script's URL from the action.  Dynamic expressions (``EXPR:``) and
anything that does not resolve to an HTTP(S) URL are dead-lettered.
"""

from __future__ import annotations

import json
from urllib.parse import urljoin, urlsplit

from . import Parser, json_loads, register


def _valid(url: str) -> bool:
    try:
        parts = urlsplit(url)
        return parts.scheme in ("http", "https") and bool(parts.hostname)
    except ValueError:
        return False


@register
class JsluiceParser(Parser):
    tool = "jsluice"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        dead: list[str] = []
        seen: set[str] = set()
        base = str(action.get("url") or "")
        text = stdout.strip()
        records: list = []

        if text.startswith("["):
            try:
                data = json_loads(text)
            except ValueError:
                data = None
            if isinstance(data, list):
                records = data
            else:
                dead.append(text[:2000])
        else:
            for line in text.splitlines():
                if not line.strip():
                    continue
                try:
                    records.append(json_loads(line))
                except ValueError:
                    records.append(line.strip())

        for item in records:
            value = item.get("url") if isinstance(item, dict) else item
            if not isinstance(value, str) or "EXPR" in value \
                    or any(char.isspace() for char in value):
                dead.append(str(item)[:500])
                continue
            if not value.startswith(("http://", "https://", "/", "./", "../")):
                dead.append(str(item)[:500])
                continue
            url = urljoin(base, value)
            if not _valid(url):
                dead.append(str(item)[:500])
                continue
            if url in seen:
                continue
            seen.add(url)
            assets.append(self._asset("url", url))

        return self._result(
            f"jsluice: {len(assets)} urls, {len(dead)} dead",
            assets=assets,
            dead_letter=dead,
        )
