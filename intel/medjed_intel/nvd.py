"""NVD 2.0 client.

Endpoints used:

* ``GET {base}?cveId=CVE-...`` for one record.
* ``GET {base}?virtualMatchString=cpe:2.3:a:vendor:product`` for a CPE match.
* ``GET {base}?keywordSearch=...`` when a CPE string cannot be built.

The API key, when present, travels in the ``apiKey`` header. It is never
returned in a result or an error.
"""

from __future__ import annotations

import os
import re
from dataclasses import replace

from .http import CacheMiss, Fetch, HttpError, nvd_base, with_params


_SIMPLE_CPE = re.compile(r"^[A-Za-z0-9._-]+$")


class NVDClient:
    def __init__(self, http, live: bool = False):
        self.http = http
        self.live = live

    def detail(self, cve_id: str) -> Fetch:
        fetch = self._get({"cveId": str(cve_id).strip().upper()})
        if not isinstance(fetch.data, dict):
            return fetch
        rows = fetch.data.get("vulnerabilities") or []
        if not rows or not isinstance(rows[0], dict):
            return replace(fetch, data=None)
        return replace(fetch, data=_compact_vuln(rows[0].get("cve") or {}))

    def lookup_product(self, vendor: str, product: str, version: str = "") -> Fetch:
        vendor = str(vendor or "").strip()
        product = str(product or "").strip()
        version = str(version or "").strip()
        if not vendor and not product:
            raise ValueError("lookup_product needs a vendor or a product")

        params, used_cpe = _product_params(vendor, product)
        fetch = self._get(params)
        if not isinstance(fetch.data, dict):
            return fetch

        rows = _rows(fetch.data)
        if not rows and used_cpe:
            fallback = self._get({"keywordSearch": _keyword(vendor, product), "resultsPerPage": 50})
            if isinstance(fallback.data, dict):
                fetch = fallback
                rows = _rows(fallback.data)

        if version:
            rows = _filter_version(rows, version)
        return replace(fetch, data=rows)

    def search_keyword(self, keyword: str, limit: int = 20) -> Fetch:
        text = str(keyword or "").strip()
        if not text:
            raise ValueError("keyword search needs a keyword")
        fetch = self._get({"keywordSearch": text, "resultsPerPage": max(1, min(int(limit), 2000))})
        if not isinstance(fetch.data, dict):
            return fetch
        return replace(fetch, data=_rows(fetch.data))

    def _get(self, params: dict) -> Fetch:
        url = with_params(nvd_base(), params)
        try:
            result = self.http.get_json(
                url, "nvd", headers=self._headers(), allow_network=self.live
            )
        except CacheMiss as exc:
            return Fetch.unavailable("nvd", str(exc))
        except HttpError as exc:
            return Fetch(None, "error", "nvd", error=str(exc))
        return Fetch.from_result(result, "nvd")

    @staticmethod
    def _headers() -> dict[str, str]:
        key = os.environ.get("NVD_API_KEY")
        return {"apiKey": key} if key else {}


def _product_params(vendor: str, product: str) -> tuple[dict, bool]:
    if (
        vendor
        and product
        and _SIMPLE_CPE.match(vendor)
        and _SIMPLE_CPE.match(product)
    ):
        return (
            {
                "virtualMatchString": f"cpe:2.3:a:{vendor.lower()}:{product.lower()}",
                "resultsPerPage": 50,
            },
            True,
        )
    keyword = _keyword(vendor, product)
    return {"keywordSearch": keyword, "resultsPerPage": 50}, False


def _keyword(vendor: str, product: str) -> str:
    if vendor and product.casefold().startswith(vendor.casefold()):
        return product
    return " ".join(part for part in (vendor, product) if part)


def _rows(data: dict) -> list[dict]:
    rows = []
    for entry in data.get("vulnerabilities") or []:
        if isinstance(entry, dict) and isinstance(entry.get("cve"), dict):
            rows.append(_compact_vuln(entry["cve"]))
    return rows


def _compact_vuln(cve: dict) -> dict:
    cvss = {
        "v40": _metric(cve, "cvssMetricV40"),
        "v31": _metric(cve, "cvssMetricV31"),
        "v30": _metric(cve, "cvssMetricV30"),
        "v2": _metric(cve, "cvssMetricV2"),
    }
    preferred = next((cvss[key] for key in ("v40", "v31", "v30", "v2") if cvss[key]), None)
    cpe_matches = []
    for match in _walk_nodes(cve.get("configurations") or []):
        cpe_matches.append(
            {
                "criteria": match.get("criteria", ""),
                "vulnerable": bool(match.get("vulnerable", True)),
                "version_start_including": match.get("versionStartIncluding"),
                "version_start_excluding": match.get("versionStartExcluding"),
                "version_end_including": match.get("versionEndIncluding"),
                "version_end_excluding": match.get("versionEndExcluding"),
                "match_criteria_id": match.get("matchCriteriaId"),
            }
        )
    references = [
        {"url": ref.get("url", ""), "tags": ref.get("tags") or []}
        for ref in cve.get("references") or []
        if isinstance(ref, dict)
    ]
    cwe = []
    for weakness in cve.get("weaknesses") or []:
        for description in weakness.get("description") or []:
            value = description.get("value")
            if value and value not in cwe:
                cwe.append(value)
    cisa = {
        key: cve[key]
        for key in ("cisaExploitAdd", "cisaActionDue", "cisaRequiredAction", "cisaVulnerabilityName")
        if cve.get(key)
    }
    return {
        "id": cve.get("id", ""),
        "description": _description(cve),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "status": cve.get("vulnStatus"),
        "score": preferred.get("score") if preferred else None,
        "severity": preferred.get("severity") if preferred else None,
        "cvss": cvss,
        "cwe": cwe,
        "cpe_matches": cpe_matches,
        "references": references,
        "cisa": cisa or None,
        "url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
    }


def _description(cve: dict) -> str:
    for description in cve.get("descriptions") or []:
        if description.get("lang") == "en":
            return description.get("value", "")
    descriptions = cve.get("descriptions") or []
    return descriptions[0].get("value", "") if descriptions else ""


def _metric(cve: dict, key: str) -> dict | None:
    entries = (cve.get("metrics") or {}).get(key) or []
    if not isinstance(entries, list) or not entries:
        return None
    chosen = next((entry for entry in entries if entry.get("type") == "Primary"), entries[0])
    data = chosen.get("cvssData") or {}
    return {
        "score": data.get("baseScore"),
        "severity": data.get("baseSeverity") or chosen.get("baseSeverity"),
        "vector": data.get("vectorString"),
        "version": data.get("version"),
    }


def _walk_nodes(configurations: list):
    for configuration in configurations:
        if not isinstance(configuration, dict):
            continue
        yield from _nodes(configuration.get("nodes") or [])


def _nodes(nodes: list):
    for node in nodes:
        if not isinstance(node, dict):
            continue
        for match in node.get("cpeMatch") or []:
            if isinstance(match, dict):
                yield match
        yield from _nodes(node.get("children") or [])


def _filter_version(rows: list[dict], version: str) -> list[dict]:
    kept = []
    for row in rows:
        matches = [m for m in row.get("cpe_matches") or [] if m.get("vulnerable", True)]
        if not matches:
            row["version_match"] = None
            kept.append(row)
            continue
        verdicts = [_version_in_match(version, match) for match in matches]
        row["version_match"] = any(verdicts)
        if any(verdicts):
            kept.append(row)
    return kept


def _version_in_match(version: str, match: dict) -> bool:
    if match.get("version_start_including") and _compare(version, match["version_start_including"]) < 0:
        return False
    if match.get("version_start_excluding") and _compare(version, match["version_start_excluding"]) <= 0:
        return False
    if match.get("version_end_including") and _compare(version, match["version_end_including"]) > 0:
        return False
    if match.get("version_end_excluding") and _compare(version, match["version_end_excluding"]) >= 0:
        return False

    parts = _cpe_parts(match.get("criteria", ""))
    criteria_version = parts[3] if len(parts) > 3 else "*"
    if criteria_version not in ("", "*", "-"):
        return _compare(version, criteria_version) == 0
    return True


def _cpe_parts(criteria: str) -> list[str]:
    prefix = "cpe:2.3:"
    if not criteria.startswith(prefix):
        return []
    parts = []
    current = []
    escaped = False
    for char in criteria[len(prefix) :]:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


def _compare(left: str, right: str) -> int:
    left_key = _version_key(left)
    right_key = _version_key(right)
    length = max(len(left_key), len(right_key))
    padding = (0, 0)
    left_key = left_key + (padding,) * (length - len(left_key))
    right_key = right_key + (padding,) * (length - len(right_key))
    if left_key < right_key:
        return -1
    if left_key > right_key:
        return 1
    return 0


def _version_key(value: str) -> tuple:
    tokens = re.findall(r"[0-9]+|[A-Za-z]+", str(value))
    return tuple((0, int(token)) if token.isdigit() else (1, token.lower()) for token in tokens)
