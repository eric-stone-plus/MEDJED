"""CISA Known Exploited Vulnerabilities client.

The whole catalog is one JSON document. It is fetched once per process and
cached on disk; a lookup is a dictionary read.
"""

from __future__ import annotations

from .http import CacheMiss, Fetch, HttpError, kev_url


class KEVClient:
    def __init__(self, http, live: bool = False):
        self.http = http
        self.live = live
        self._catalog: Fetch | None = None

    def catalog(self) -> Fetch:
        if self._catalog is not None:
            return self._catalog
        try:
            result = self.http.get_json(kev_url(), "kev", allow_network=self.live)
        except CacheMiss as exc:
            self._catalog = Fetch.unavailable("kev", str(exc))
            return self._catalog
        except HttpError as exc:
            self._catalog = Fetch(None, "error", "kev", error=str(exc))
            return self._catalog

        data = result.data if isinstance(result.data, dict) else {}
        entries = {}
        for entry in data.get("vulnerabilities") or []:
            if isinstance(entry, dict) and entry.get("cveID"):
                entries[str(entry["cveID"]).upper()] = _compact_entry(entry)
        self._catalog = Fetch(
            data={
                "catalog_version": data.get("catalogVersion"),
                "date_released": data.get("dateReleased"),
                "count": data.get("count", len(entries)),
                "entries": entries,
            },
            status=result.origin,
            source="kev",
            fetched_at=result.fetched_at,
            url=result.url,
        )
        return self._catalog

    def lookup(self, cve_id: str) -> Fetch:
        catalog = self.catalog()
        entry = None
        if isinstance(catalog.data, dict):
            entry = catalog.data.get("entries", {}).get(str(cve_id).strip().upper())
        return Fetch(
            data=entry,
            status=catalog.status,
            source="kev",
            error=catalog.error,
            fetched_at=catalog.fetched_at,
            url=catalog.url,
        )


def _compact_entry(entry: dict) -> dict:
    return {
        "cve": str(entry.get("cveID", "")).upper(),
        "vendorProject": entry.get("vendorProject", ""),
        "product": entry.get("product", ""),
        "vulnerabilityName": entry.get("vulnerabilityName", ""),
        "dateAdded": entry.get("dateAdded"),
        "shortDescription": entry.get("shortDescription", ""),
        "requiredAction": entry.get("requiredAction", ""),
        "dueDate": entry.get("dueDate"),
        "knownRansomwareCampaignUse": entry.get("knownRansomwareCampaignUse"),
        "notes": entry.get("notes", ""),
        "cwes": entry.get("cwes") or [],
    }
