"""medjed intel: the local research corpus and live vulnerability lookups.

Read-only by construction. Nothing here takes a target action, so nothing here
needs the kernel gate.

``Intel`` is the composition root used by both the CLI and the MCP server, so a
tool call and a command-line call return the same object.
"""

from __future__ import annotations

import math
import re

from .corpus import Corpus, default_corpus_dir
from .epss import EPSSClient
from .exploit import ExploitClient
from .http import Fetch, HttpClient
from .kev import KEVClient
from .nvd import NVDClient
from .osv import OSVClient
from .prioritize import MAX_PRIORITIZE_CVES, prioritize

__version__ = "0.1.0"

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_ECOSYSTEMS = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
    "maven": "Maven",
    "nuget": "NuGet",
    "packagist": "Packagist",
    "rubygems": "RubyGems",
    "crates.io": "crates.io",
    "hex": "Hex",
    "pub": "Pub",
    "swifturl": "SwiftURL",
    "github actions": "GitHub Actions",
    "debian": "Debian",
    "ubuntu": "Ubuntu",
    "alpine": "Alpine",
}


class Intel:
    """The five lookup operations over one corpus and one HTTP cache."""

    def __init__(
        self,
        corpus_dir: str | None = None,
        cache_dir: str | None = None,
        live: bool = False,
        timeout: float = 20.0,
        retries: int = 2,
        backoff: float = 0.5,
        ttl: dict[str, int] | None = None,
        clock=None,
        searchsploit: str | None = None,
    ):
        self.corpus = Corpus(corpus_dir or default_corpus_dir())
        self.http = HttpClient(
            cache_dir=cache_dir,
            timeout=timeout,
            retries=retries,
            backoff=backoff,
            ttl=ttl,
            clock=clock,
            # Offline is a property of the transport, not only of each caller:
            # a future call site cannot accidentally fetch when live=False.
            allow_network=bool(live),
        )
        self.live = bool(live)
        self.nvd = NVDClient(self.http, live=self.live)
        self.kev = KEVClient(self.http, live=self.live)
        self.epss = EPSSClient(self.http, live=self.live)
        self.osv = OSVClient(self.http, live=self.live)
        self.exploit = ExploitClient(self.corpus, searchsploit=searchsploit)

    def lookup_product(self, vendor: str = "", product: str = "", version: str = "") -> dict:
        vendor = str(vendor or "").strip()
        product = str(product or "").strip()
        version = str(version or "").strip()
        if not vendor and not product:
            raise ValueError("lookup_product needs a vendor or a product")

        term = product or vendor
        local_rows = self.corpus.products(term, limit=50)
        if not local_rows and vendor and vendor.casefold() != term.casefold():
            local_rows = self.corpus.products(vendor, limit=50)
        if not local_rows:
            local_rows = self.corpus.titles(term, limit=50)
        local_hits = [{**row, "origin": "corpus"} for row in local_rows]

        nvd = self.nvd.lookup_product(vendor, product, version)
        nvd_hits = [{**row, "source": "nvd", "origin": "nvd"} for row in (nvd.data or [])]

        return {
            "query": {"vendor": vendor, "product": product, "version": version},
            "corpus_dir": str(self.corpus.dir),
            "results": local_hits + nvd_hits,
            "sources": {
                "corpus": {"rows": len(local_hits)},
                "nvd": self._source(nvd),
            },
        }

    def cve_get(self, cve_id: str) -> dict:
        cve = _normalize_cve(cve_id)
        local = self.corpus.cves(cve)
        nvd = self.nvd.detail(cve)
        kev = self.kev.lookup(cve)
        epss = self.epss.score(cve)
        return {
            "cve": cve,
            "corpus_dir": str(self.corpus.dir),
            "local": local,
            "nvd": nvd.data,
            "kev": kev.data,
            "epss": epss.data,
            "found": bool(local or nvd.data or kev.data or epss.data),
            "sources": {
                "corpus": {"rows": len(local)},
                "nvd": self._source(nvd),
                "kev": self._source(kev),
                "epss": self._source(epss),
            },
        }

    def exploit_search(self, cve_id: str | None = None, product: str | None = None) -> dict:
        return self.exploit.search(cve_id=cve_id, product=product)

    def prioritize(self, cve_ids, asset_criticality: float = 1.0) -> dict:
        if isinstance(cve_ids, str):
            cve_ids = [cve_ids]
        ids = _dedupe_cves(cve_ids)
        if not ids:
            raise ValueError("prioritize needs at least one CVE id")
        if len(ids) > MAX_PRIORITIZE_CVES:
            raise ValueError(
                f"prioritize accepts at most {MAX_PRIORITIZE_CVES} CVE ids"
            )
        criticality = float(asset_criticality)
        if not math.isfinite(criticality) or criticality < 0:
            raise ValueError("asset_criticality must be a non-negative number")

        epss_fetch = self.epss.scores(ids)
        rows = []
        kev_status = None
        for cve in ids:
            kev_fetch = self.kev.lookup(cve)
            kev_status = kev_fetch
            exploit = self.exploit.search(cve_id=cve)
            epss_entry = (epss_fetch.data or {}).get(cve) if isinstance(epss_fetch.data, dict) else None
            kev_entry = kev_fetch.data
            rows.append(
                {
                    "cve": cve,
                    "epss": epss_entry.get("epss", 0.0) if epss_entry else 0.0,
                    "epss_percentile": epss_entry.get("percentile") if epss_entry else None,
                    "epss_date": epss_entry.get("date") if epss_entry else None,
                    "kev": 1 if kev_entry else 0,
                    "kev_date_added": kev_entry.get("dateAdded") if kev_entry else None,
                    "exploit": 1 if exploit["results"] else 0,
                    "exploit_sources": sorted(
                        {row.get("origin") for row in exploit["results"] if row.get("origin")}
                    ),
                    "asset_criticality": criticality,
                    "epss_status": epss_fetch.status,
                    "kev_status": kev_fetch.status,
                    "exploit_searchsploit": exploit["searchsploit"]["available"],
                }
            )

        return {
            "query": {"cve_ids": ids, "asset_criticality": criticality},
            "results": prioritize(rows, asset_criticality=criticality),
            "sources": {
                "epss": self._source(epss_fetch),
                "kev": self._source(kev_status) if kev_status else {"status": "unavailable"},
            },
        }

    def advisory_search(self, keyword: str, ecosystem: str | None = None) -> dict:
        text = str(keyword or "").strip()
        if not text:
            raise ValueError("advisory_search needs a keyword")

        package = _parse_package(text, ecosystem)
        if package:
            fetch = self.osv.query_package(
                package["name"], package["version"], package["ecosystem"]
            )
            results = [{**row, "origin": "osv", "source": "osv"} for row in (fetch.data or [])]
            return {
                "keyword": text,
                "mode": "osv",
                "package": package,
                "results": results,
                "sources": {"osv": self._source(fetch)},
            }

        fetch = self.nvd.search_keyword(text)
        results = [{**row, "origin": "nvd", "source": "nvd"} for row in (fetch.data or [])]
        return {
            "keyword": text,
            "mode": "nvd",
            "results": results,
            "sources": {"nvd": self._source(fetch)},
        }

    @staticmethod
    def _source(fetch: Fetch) -> dict:
        return {
            "status": fetch.status,
            "error": fetch.error,
            "fetched_at": fetch.fetched_at,
        }


def _normalize_cve(value) -> str:
    text = str(value or "").strip().upper()
    if not _CVE.fullmatch(text):
        raise ValueError(f"invalid CVE id: {value!r}")
    return text


def _dedupe_cves(values) -> list[str]:
    seen = []
    for value in values:
        cve = _normalize_cve(value)
        if cve not in seen:
            seen.append(cve)
    return seen


def _parse_package(text: str, ecosystem: str | None) -> dict | None:
    """Recognise the package syntaxes that unambiguously name a package.

    ``eco:name@version`` and ``eco:name==version`` are explicit. Without an
    ecosystem prefix, ``==`` follows pip requirement syntax (PyPI) and ``@``
    follows npm syntax. A bare word only becomes a package query when the
    caller supplied an ecosystem; otherwise it is a keyword search.
    """
    if not text or " " in text or text.startswith(("http://", "https://")):
        return None

    eco = _canonical_ecosystem(ecosystem) if ecosystem else None
    value = text
    if eco is None:
        prefix = re.match(r"^([A-Za-z][A-Za-z0-9+._-]*):(.+)$", value)
        if prefix and not value.upper().startswith("CVE-"):
            eco = _canonical_ecosystem(prefix.group(1))
            value = prefix.group(2)

    version = None
    if "==" in value:
        name, version = value.split("==", 1)
        eco = eco or "PyPI"
    elif "@" in value:
        name, version = value.rsplit("@", 1)
        eco = eco or "npm"
    else:
        name = value

    name = name.strip()
    version = version.strip() if version else None
    if not eco or not name or " " in name:
        return None
    if "/" in name and not (name.startswith("@") and name.count("/") == 1):
        return None
    return {"name": name, "version": version, "ecosystem": eco}


def _canonical_ecosystem(value: str) -> str:
    text = str(value).strip()
    return _ECOSYSTEMS.get(text.casefold(), text)


__all__ = [
    "Corpus",
    "Intel",
    "default_corpus_dir",
    "__version__",
]
