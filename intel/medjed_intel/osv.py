"""OSV.dev client.

Package queries are a POST to ``/v1/query`` with an ecosystem and optional
version. ``/v1/vulns/{id}`` fetches one advisory. OSV aggregates upstream
advisories, so each result records its aliases and affected package ranges.
"""

from __future__ import annotations

import urllib.parse

from .http import CacheMiss, Fetch, HttpError, osv_base


class OSVClient:
    def __init__(self, http, live: bool = False):
        self.http = http
        self.live = live

    def query_package(self, name: str, version: str | None = None, ecosystem: str | None = None) -> Fetch:
        package = str(name or "").strip()
        if not package:
            raise ValueError("OSV package query needs a package name")
        if not ecosystem:
            return Fetch(
                None,
                "error",
                "osv",
                error="OSV package queries need an ecosystem (for example PyPI or npm)",
            )

        body = {"package": {"name": package, "ecosystem": str(ecosystem).strip()}}
        if version:
            body["version"] = str(version).strip()
        url = osv_base().rstrip("/") + "/v1/query"
        try:
            result = self.http.post_json(url, body, "osv", allow_network=self.live)
        except CacheMiss as exc:
            return Fetch.unavailable("osv", str(exc))
        except HttpError as exc:
            return Fetch(None, "error", "osv", error=str(exc))

        data = result.data if isinstance(result.data, dict) else {}
        vulns = [
            _compact(vuln)
            for vuln in data.get("vulns") or []
            if isinstance(vuln, dict)
        ]
        return Fetch(
            data=vulns,
            status=result.origin,
            source="osv",
            fetched_at=result.fetched_at,
            url=result.url,
        )

    def vuln(self, osv_id: str) -> Fetch:
        identifier = str(osv_id or "").strip()
        if not identifier:
            raise ValueError("OSV lookup needs an id")
        url = osv_base().rstrip("/") + "/v1/vulns/" + urllib.parse.quote(identifier, safe="")
        try:
            result = self.http.get_json(url, "osv", allow_network=self.live)
        except CacheMiss as exc:
            return Fetch.unavailable("osv", str(exc))
        except HttpError as exc:
            return Fetch(None, "error", "osv", error=str(exc))
        data = result.data if isinstance(result.data, dict) else {}
        return Fetch(
            data=_compact(data),
            status=result.origin,
            source="osv",
            fetched_at=result.fetched_at,
            url=result.url,
        )


def _compact(vuln: dict) -> dict:
    affected = []
    for item in vuln.get("affected") or []:
        if not isinstance(item, dict):
            continue
        package = item.get("package") or {}
        affected.append(
            {
                "package": {
                    "ecosystem": package.get("ecosystem"),
                    "name": package.get("name"),
                    "purl": package.get("purl"),
                },
                "ranges": item.get("ranges") or [],
                "versions": item.get("versions") or [],
            }
        )
    return {
        "id": vuln.get("id", ""),
        "summary": vuln.get("summary", ""),
        "details": vuln.get("details", ""),
        "aliases": vuln.get("aliases") or [],
        "published": vuln.get("published"),
        "modified": vuln.get("modified"),
        "severity": vuln.get("severity") or [],
        "affected": affected,
        "references": vuln.get("references") or [],
        "url": f"https://osv.dev/vulnerability/{vuln.get('id', '')}",
    }
