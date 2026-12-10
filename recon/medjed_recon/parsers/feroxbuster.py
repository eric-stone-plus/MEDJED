"""feroxbuster — recursive content discovery hits as URL assets.

The instrument runs feroxbuster with ``-q --no-state``, so stdout is one hit
per line without the banner::

    200      GET      123l      456w     7890c https://shop.invalid/admin
    301      GET        9l       28w      310c https://shop.invalid/images => ...

Status, method, line/word/char counts and the redirect target are preserved.
404/400 lines are the tool's own filtered result, not drift, so they are
counted in the summary rather than dead-lettered.  A malformed line is a dead
letter.
"""

from __future__ import annotations

import json
import re

from . import Parser, json_loads, register

_HIT_STATUSES = frozenset({200, 201, 204, 301, 302, 307, 308, 401, 403, 405})
_TEXT = re.compile(
    r"^\s*(?P<status>\d{3})\s+(?P<method>[A-Z]+)\s+"
    r"(?:(?P<lines>\d+)l\s+)?(?:(?P<words>\d+)w\s+)?(?:(?P<chars>\d+)c\s+)?"
    r"(?P<url>\S+)(?:\s+=>\s+(?P<redirect>\S+))?\s*$"
)


@register
class FeroxbusterParser(Parser):
    tool = "feroxbuster"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        dead: list[str] = []
        filtered = 0

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith("{"):
                asset, is_filtered = self._from_json(line, dead)
                if asset:
                    assets.append(asset)
                elif is_filtered:
                    filtered += 1
                continue
            match = _TEXT.match(line)
            if not match:
                dead.append(line[:500])
                continue
            status = int(match.group("status"))
            if status not in _HIT_STATUSES:
                filtered += 1
                continue
            extra = {
                "status_code": status,
                "method": match.group("method"),
                "lines": int(match.group("lines")) if match.group("lines") else None,
                "words": int(match.group("words")) if match.group("words") else None,
                "length": int(match.group("chars")) if match.group("chars") else None,
            }
            if match.group("redirect"):
                extra["redirect"] = match.group("redirect")
            assets.append(self._asset("url", match.group("url"), extra))

        for raw in stderr.splitlines():
            line = raw.strip()
            if line:
                dead.append(line[:500])

        return self._result(
            f"feroxbuster: {len(assets)} hits, {filtered} filtered, "
            f"{len(dead)} unparseable",
            assets=assets,
            dead_letter=dead,
        )

    def _from_json(self, line, dead):
        try:
            item = json_loads(line)
        except ValueError:
            dead.append(line[:500])
            return None, False
        if not isinstance(item, dict):
            dead.append(line[:500])
            return None, False
        if item.get("type") not in (None, "response"):
            return None, False
        try:
            status = int(item.get("status"))
        except (TypeError, ValueError):
            dead.append(line[:500])
            return None, False
        if status not in _HIT_STATUSES:
            return None, True
        url = item.get("url")
        if not isinstance(url, str) or not url:
            dead.append(line[:500])
            return None, False
        extra = {
            "status_code": status,
            "method": item.get("method"),
            "lines": item.get("line_count"),
            "words": item.get("word_count"),
            "length": item.get("content_length"),
        }
        return self._asset("url", url, extra), False
