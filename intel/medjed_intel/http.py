"""The only network client in the intel package.

A small stdlib ``urllib`` wrapper with a write-through file cache, per-source
TTLs and bounded retries. No third-party dependency, no credentials in output:
the optional NVD key travels in a request header and is never echoed.

Cache layout::

    ~/.cache/medjed/intel/<source>/<sha256(method + url + body)>.json

Each cache file is an envelope with the URL, fetch time, HTTP status and the
decoded JSON body. A fresh envelope is served without a socket; an expired one
is still useful in offline mode and as a fallback when the upstream is down.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any


USER_AGENT = "medjed-intel/0.1"
DEFAULT_TIMEOUT = 20.0

DEFAULT_NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
DEFAULT_EPSS_BASE = "https://api.first.org/data/v1/epss"
DEFAULT_OSV_BASE = "https://api.osv.dev"

DEFAULT_TTL = {
    "nvd": 6 * 60 * 60,
    "kev": 24 * 60 * 60,
    "epss": 24 * 60 * 60,
    "osv": 60 * 60,
    "default": 60 * 60,
}


def nvd_base() -> str:
    return os.environ.get("MEDJED_NVD_BASE") or DEFAULT_NVD_BASE


def kev_url() -> str:
    return os.environ.get("MEDJED_KEV_URL") or DEFAULT_KEV_URL


def epss_base() -> str:
    return os.environ.get("MEDJED_EPSS_BASE") or DEFAULT_EPSS_BASE


def osv_base() -> str:
    return os.environ.get("MEDJED_OSV_BASE") or DEFAULT_OSV_BASE


def default_cache_dir() -> str:
    configured = os.environ.get("MEDJED_CACHE")
    if configured:
        return configured
    return str(Path.home() / ".cache" / "medjed" / "intel")


class HttpError(Exception):
    """A request failed after the configured retries."""

    def __init__(self, message: str, status: int | None = None, url: str = ""):
        super().__init__(message)
        self.status = status
        self.url = url


class CacheMiss(HttpError):
    """Offline mode was requested and no cache entry exists."""


@dataclass(frozen=True)
class HttpResult:
    """A decoded response plus where it came from."""

    data: Any
    url: str
    fetched_at: float
    from_cache: bool
    stale: bool = False
    status: int = 200
    error: str | None = None

    @property
    def origin(self) -> str:
        if self.stale:
            return "stale"
        if self.from_cache:
            return "cache"
        return "live"


@dataclass(frozen=True)
class Fetch:
    """A client-level result: data, provenance and a non-fatal error."""

    data: Any
    status: str
    source: str
    error: str | None = None
    fetched_at: float | None = None
    url: str = ""

    @classmethod
    def from_result(cls, result: HttpResult, source: str) -> "Fetch":
        return cls(
            data=result.data,
            status=result.origin,
            source=source,
            error=result.error,
            fetched_at=result.fetched_at,
            url=result.url,
        )

    @classmethod
    def unavailable(cls, source: str, error: str) -> "Fetch":
        return cls(data=None, status="unavailable", source=source, error=error)


class HttpClient:
    """GET/POST JSON with a file cache and retry on 429/5xx."""

    def __init__(
        self,
        cache_dir: str | Path | None = None,
        ttl: dict[str, int] | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        retries: int = 2,
        backoff: float = 0.5,
        clock=None,
        user_agent: str = USER_AGENT,
        allow_network: bool = True,
    ):
        self.cache_dir = Path(cache_dir) if cache_dir else Path(default_cache_dir())
        self.ttl = dict(DEFAULT_TTL)
        if isinstance(ttl, (int, float)):
            self.ttl["default"] = int(ttl)
        elif ttl:
            self.ttl.update(ttl)
        self.timeout = float(timeout)
        self.retries = max(0, int(retries))
        self.backoff = max(0.0, float(backoff))
        self.clock = clock or time.time
        self.user_agent = user_agent
        self.allow_network = bool(allow_network)

    def ttl_for(self, source: str) -> int:
        return int(self.ttl.get(source, self.ttl.get("default", 3600)))

    def get_json(
        self,
        url: str,
        source: str = "default",
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        allow_network: bool | None = None,
        ttl: int | None = None,
        refresh: bool = False,
    ) -> HttpResult:
        target = with_params(url, params) if params else url
        return self._request_json(
            target,
            source=source,
            method="GET",
            body=None,
            headers=headers,
            allow_network=allow_network,
            ttl=ttl,
            refresh=refresh,
        )

    def post_json(
        self,
        url: str,
        payload: Any,
        source: str = "default",
        headers: dict[str, str] | None = None,
        allow_network: bool | None = None,
        ttl: int | None = None,
        refresh: bool = False,
    ) -> HttpResult:
        body = json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        merged = {"Content-Type": "application/json"}
        if headers:
            merged.update(headers)
        return self._request_json(
            url,
            source=source,
            method="POST",
            body=body,
            headers=merged,
            allow_network=allow_network,
            ttl=ttl,
            refresh=refresh,
        )

    def _request_json(
        self,
        url: str,
        source: str,
        method: str,
        body: bytes | None,
        headers: dict[str, str] | None,
        allow_network: bool | None,
        ttl: int | None,
        refresh: bool,
    ) -> HttpResult:
        key = _cache_key(method, url, body)
        cached = self._read_cache(source, key)
        ttl = self.ttl_for(source) if ttl is None else int(ttl)

        if cached and not refresh and _fresh(cached["fetched_at"], ttl, self.clock()):
            return HttpResult(
                data=cached["data"],
                url=url,
                fetched_at=cached["fetched_at"],
                from_cache=True,
                status=cached.get("status", 200),
            )

        network = bool(
            self.allow_network and (allow_network if allow_network is not None else True)
        )
        if not network:
            if cached:
                return HttpResult(
                    data=cached["data"],
                    url=url,
                    fetched_at=cached["fetched_at"],
                    from_cache=True,
                    stale=True,
                    status=cached.get("status", 200),
                )
            raise CacheMiss(f"no cached response for {url}", url=url)

        try:
            data, status = self._fetch(url, method, body, headers)
        except HttpError as exc:
            if cached and _stale_is_usable(exc):
                return HttpResult(
                    data=cached["data"],
                    url=url,
                    fetched_at=cached["fetched_at"],
                    from_cache=True,
                    stale=True,
                    status=cached.get("status", 200),
                    error=str(exc),
                )
            raise

        fetched_at = self.clock()
        self._write_cache(source, key, url, fetched_at, status, data)
        return HttpResult(data=data, url=url, fetched_at=fetched_at, from_cache=False, status=status)

    def _fetch(self, url: str, method: str, body: bytes | None, headers: dict[str, str] | None):
        request_headers = {"Accept": "application/json", "User-Agent": self.user_agent}
        if headers:
            request_headers.update(headers)
        request_headers["User-Agent"] = self.user_agent

        last: HttpError | None = None
        for attempt in range(self.retries + 1):
            request = urllib.request.Request(
                url, data=body, headers=request_headers, method=method
            )
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    raw = response.read()
                    status = response.status
                return _decode(raw, url), status
            except urllib.error.HTTPError as exc:
                text = _safe_read(exc)
                last = HttpError(
                    f"HTTP {exc.code} from {url}" + (f": {text}" if text else ""),
                    status=exc.code,
                    url=url,
                )
                if not _retryable_status(exc.code) or attempt >= self.retries:
                    raise last from exc
                self._sleep(attempt, exc.headers.get("Retry-After"))
            except urllib.error.URLError as exc:
                last = HttpError(f"request failed for {url}: {exc.reason}", url=url)
                if attempt >= self.retries:
                    raise last from exc
                self._sleep(attempt)
            except TimeoutError as exc:
                last = HttpError(f"request timed out for {url}", url=url)
                if attempt >= self.retries:
                    raise last from exc
                self._sleep(attempt)
        raise last or HttpError(f"request failed for {url}", url=url)

    def _sleep(self, attempt: int, retry_after: str | None = None) -> None:
        delay = self.backoff * (2**attempt)
        if retry_after:
            try:
                delay = max(delay, min(float(retry_after), 10.0))
            except ValueError:
                pass
        if delay > 0:
            time.sleep(delay)

    def _cache_path(self, source: str, key: str) -> Path:
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", source) or "default"
        return self.cache_dir / safe / f"{key}.json"

    def _read_cache(self, source: str, key: str) -> dict | None:
        path = self._cache_path(source, key)
        try:
            envelope = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(envelope, dict) or envelope.get("key") != key:
            return None
        if "data" not in envelope or "fetched_at" not in envelope:
            return None
        return envelope

    def _write_cache(
        self,
        source: str,
        key: str,
        url: str,
        fetched_at: float,
        status: int,
        data: Any,
    ) -> None:
        path = self._cache_path(source, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        envelope = {
            "key": key,
            "url": url,
            "fetched_at": fetched_at,
            "status": status,
            "data": data,
        }
        fd, name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(envelope, handle, ensure_ascii=False)
            os.replace(name, path)
        except BaseException:
            try:
                os.unlink(name)
            except OSError:
                pass
            raise


def with_params(url: str, params: dict[str, Any]) -> str:
    """Append query parameters, preserving any query already in the URL."""
    parsed = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    for key, value in params.items():
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            pairs.extend((key, _param_text(item)) for item in value)
        else:
            pairs.append((key, _param_text(value)))
    query = urllib.parse.urlencode(pairs)
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, query, parsed.fragment)
    )


def _param_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _cache_key(method: str, url: str, body: bytes | None) -> str:
    digest = hashlib.sha256()
    digest.update(method.encode("utf-8"))
    digest.update(b"\n")
    digest.update(url.encode("utf-8"))
    digest.update(b"\n")
    if body:
        digest.update(body)
    return digest.hexdigest()


def _fresh(fetched_at: float, ttl: int, now: float) -> bool:
    if ttl <= 0:
        return False
    age = now - float(fetched_at)
    return 0 <= age < ttl


def _retryable_status(status: int) -> bool:
    return status == 429 or 500 <= status < 600


def _stale_is_usable(error: HttpError) -> bool:
    if error.status is None:
        return True
    return _retryable_status(error.status)


def _safe_read(error: urllib.error.HTTPError) -> str:
    try:
        raw = error.read(4096)
    except Exception:
        raw = b""
    finally:
        try:
            error.close()
        except Exception:
            pass
    text = raw.decode("utf-8", errors="replace").strip()
    return text[:300]


def _decode(raw: bytes, url: str) -> Any:
    if not raw:
        raise HttpError(f"empty response from {url}", url=url)
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HttpError(f"invalid JSON from {url}: {exc}", url=url) from exc
