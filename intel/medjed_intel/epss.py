"""FIRST EPSS client.

The API is a lookup service, not a bulk-sync mechanism; requests are chunked and
cached for a day by default. The returned score is a probability in ``[0, 1]``.
"""

from __future__ import annotations

from .http import CacheMiss, Fetch, HttpError, epss_base, with_params


CHUNK = 100
_RANK = {"live": 0, "cache": 1, "stale": 2, "error": 3, "unavailable": 4}


class EPSSClient:
    def __init__(self, http, live: bool = False):
        self.http = http
        self.live = live

    def scores(self, cve_ids) -> Fetch:
        if isinstance(cve_ids, str):
            cve_ids = [cve_ids]
        wanted = []
        for cve_id in cve_ids:
            text = str(cve_id).strip().upper()
            if text and text not in wanted:
                wanted.append(text)
        if not wanted:
            return Fetch({}, "unavailable", "epss", error="no CVE ids requested")

        merged = {}
        statuses = []
        errors = []
        last_url = ""
        last_fetched = None
        for start in range(0, len(wanted), CHUNK):
            chunk = wanted[start : start + CHUNK]
            url = with_params(epss_base(), {"cve": ",".join(chunk), "limit": len(chunk)})
            try:
                result = self.http.get_json(url, "epss", allow_network=self.live)
            except CacheMiss as exc:
                statuses.append("unavailable")
                errors.append(str(exc))
                continue
            except HttpError as exc:
                statuses.append("error")
                errors.append(str(exc))
                continue

            statuses.append(result.origin)
            last_url = result.url
            last_fetched = result.fetched_at
            data = result.data if isinstance(result.data, dict) else {}
            for row in data.get("data") or []:
                if not isinstance(row, dict) or not row.get("cve"):
                    continue
                cve = str(row["cve"]).upper()
                merged[cve] = {
                    "cve": cve,
                    "epss": _number(row.get("epss")),
                    "percentile": _number(row.get("percentile")),
                    "date": row.get("date"),
                }

        status = min(statuses, key=lambda item: _RANK.get(item, 9)) if statuses else "unavailable"
        return Fetch(
            data=merged,
            status=status,
            source="epss",
            error="; ".join(errors) or None,
            fetched_at=last_fetched,
            url=last_url,
        )

    def score(self, cve_id: str) -> Fetch:
        cve = str(cve_id).strip().upper()
        fetch = self.scores([cve])
        entry = (fetch.data or {}).get(cve) if isinstance(fetch.data, dict) else None
        return Fetch(
            data=entry,
            status=fetch.status,
            source="epss",
            error=fetch.error,
            fetched_at=fetch.fetched_at,
            url=fetch.url,
        )


def _number(value) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0
