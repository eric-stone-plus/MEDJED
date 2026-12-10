"""gau — historical URLs from public archives.

One URL per line.  A query string marks ``has_param`` for the parameter-mining
chain; no other inference is made.  Anything that is not an absolute HTTP(S)
URL is dead-lettered.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from . import Parser, register


def _valid(url: str) -> bool:
    try:
        parts = urlsplit(url)
        return parts.scheme in ("http", "https") and bool(parts.hostname)
    except ValueError:
        return False


@register
class GauParser(Parser):
    tool = "gau"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        dead: list[str] = []
        seen: set[str] = set()

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            if not line.startswith(("http://", "https://")) or not _valid(line):
                dead.append(line[:500])
                continue
            if line in seen:
                continue
            seen.add(line)
            query = urlsplit(line).query
            assets.append(self._asset("url", line, {
                "has_param": bool(query),
            }))

        return self._result(
            f"gau: {len(assets)} urls, {len(dead)} dead",
            assets=assets,
            dead_letter=dead,
        )
