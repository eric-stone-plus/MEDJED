"""katana — crawled endpoints as URL assets.

``katana -silent`` prints one URL per line.  Static resources are crawl noise
and are dead-lettered instead of minting a frontier asset each.  A query made
only of cache-buster keys is stripped so ``app.js?v=1`` and ``app.js?v=2``
converge; any other query marks ``has_param`` for the parameter-mining chain.
"""

from __future__ import annotations

from urllib.parse import urlsplit

from . import Parser, register, host_of

_STATIC_SUFFIXES = (
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff",
    ".woff2", ".ttf", ".eot", ".map", ".pdf", ".zip", ".mp4", ".webp",
    ".avif", ".webm", ".mp3", ".xml", ".txt",
)
_RESOURCE_SUFFIXES = (".js", ".css")
_CACHE_BUSTERS = frozenset({
    "v", "ver", "version", "_", "t", "ts", "cb", "hash", "rev", "timestamp",
})


def _is_static(url: str) -> bool:
    return url.split("?", 1)[0].lower().endswith(_STATIC_SUFFIXES)


def _valid(url: str) -> bool:
    try:
        parts = urlsplit(url)
        return parts.scheme in ("http", "https") and bool(parts.hostname)
    except ValueError:
        return False


def _is_resource(url: str) -> bool:
    return url.split("?", 1)[0].lower().endswith(_RESOURCE_SUFFIXES)


def _normalize(url: str) -> tuple[str, bool]:
    if "?" not in url:
        return url, False
    base, query = url.split("?", 1)
    if not query:
        return base, False
    keys = [pair.split("=", 1)[0] if pair else "" for pair in query.split("&")]
    if _is_resource(url):
        return base, False
    if keys and all(key in _CACHE_BUSTERS for key in keys):
        return base, False
    return url, True


@register
class KatanaParser(Parser):
    tool = "katana"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        dead: list[str] = []
        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            if not line.startswith(("http://", "https://")):
                dead.append(line[:500])
                continue
            if not _valid(line) or _is_static(line):
                dead.append(line[:500])
                continue
            value, has_param = _normalize(line)
            assets.append(self._asset("url", value, {
                "has_param": has_param,
                "crawled_host": host_of(value),
            }))
        return self._result(
            f"katana: {len(assets)} endpoints, {len(dead)} dead",
            assets=assets,
            dead_letter=dead,
        )
