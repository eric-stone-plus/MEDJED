"""Live-API client tests against a loopback fixture.

Every endpoint the clients know is exercised here: NVD detail/product/keyword,
KEV catalog, EPSS batch and OSV package query. The environment base URLs point
at the fixture server, so no test can reach a real API.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from medjed_intel import Intel
from medjed_intel.corpus import Corpus
from medjed_intel.epss import EPSSClient
from medjed_intel.kev import KEVClient
from medjed_intel.nvd import NVDClient
from medjed_intel.osv import OSVClient

from .support import FixtureServer, env, write_corpus


def nvd_vuln(cve_id, description, score, severity, criteria, start=None, end=None):
    match = {
        "vulnerable": True,
        "criteria": criteria,
        "matchCriteriaId": f"M-{cve_id}",
    }
    if start is not None:
        match["versionStartIncluding"] = start
    if end is not None:
        match["versionEndExcluding"] = end
    return {
        "cve": {
            "id": cve_id,
            "published": "2024-01-02T00:00:00.000",
            "lastModified": "2024-01-03T00:00:00.000",
            "vulnStatus": "Analyzed",
            "descriptions": [{"lang": "en", "value": description}],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "type": "Primary",
                        "cvssData": {
                            "baseScore": score,
                            "baseSeverity": severity,
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "version": "3.1",
                        },
                    }
                ]
            },
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-78"}]}],
            "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [match]}]}],
            "references": [
                {"url": f"https://example.test/advisory/{cve_id}", "tags": ["Vendor Advisory"]}
            ],
        }
    }


V1 = nvd_vuln(
    "CVE-2024-0001",
    "Example Widget remote code execution",
    9.8,
    "CRITICAL",
    "cpe:2.3:a:example:widget:1.0:*:*:*:*:*:*:*",
)
V2 = nvd_vuln(
    "CVE-2024-0002",
    "Example Widget later branch flaw",
    7.5,
    "HIGH",
    "cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*",
    start="2.0",
    end="2.5",
)

KEV_CATALOG = {
    "title": "CISA Known Exploited Vulnerabilities",
    "catalogVersion": "2026.12.07",
    "dateReleased": "2026-12-07T00:00:00Z",
    "count": 1,
    "vulnerabilities": [
        {
            "cveID": "CVE-2024-0001",
            "vendorProject": "Example",
            "product": "Widget",
            "vulnerabilityName": "Example Widget RCE",
            "dateAdded": "2024-01-05",
            "shortDescription": "An example exploited flaw.",
            "requiredAction": "Apply updates.",
            "dueDate": "2024-01-26",
            "knownRansomwareCampaignUse": "Unknown",
            "notes": "",
            "cwes": ["CWE-78"],
        }
    ],
}

EPSS_VALUES = {"CVE-2024-0001": ("0.42", "0.97"), "CVE-2023-1111": ("0.10", "0.80")}

OSV_RESPONSE = {
    "vulns": [
        {
            "id": "GHSA-aaaa-bbbb-cccc",
            "summary": "Example package flaw",
            "details": "A test advisory.",
            "aliases": ["CVE-2024-0001"],
            "published": "2024-01-01T00:00:00Z",
            "modified": "2024-01-02T00:00:00Z",
            "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "examplepkg"},
                    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
                }
            ],
            "references": [{"type": "ADVISORY", "url": "https://example.test/osv"}],
        }
    ]
}


def routes():
    def nvd(handler, query, body):
        if "cveId" in query:
            wanted = query["cveId"]
            found = [v for v in (V1, V2) if v["cve"]["id"] == wanted]
        elif "virtualMatchString" in query:
            found = [V1, V2]
        elif "keywordSearch" in query:
            found = [V1]
        else:
            return 400, {}, {"error": "bad query"}
        return 200, {}, {
            "resultsPerPage": len(found),
            "startIndex": 0,
            "totalResults": len(found),
            "vulnerabilities": found,
        }

    def kev(handler, query, body):
        return 200, {}, KEV_CATALOG

    def epss(handler, query, body):
        wanted = [item.strip() for item in query.get("cve", "").split(",") if item.strip()]
        data = []
        for cve in wanted:
            if cve in EPSS_VALUES:
                score, percentile = EPSS_VALUES[cve]
                data.append(
                    {"cve": cve, "epss": score, "percentile": percentile, "date": "2026-12-07"}
                )
        return 200, {}, {"status": "OK", "status-code": 200, "total": len(data), "data": data}

    def osv(handler, query, body):
        return 200, {}, OSV_RESPONSE

    def osv_vuln(handler, query, body):
        return 200, {}, OSV_RESPONSE["vulns"][0]

    return {
        "/nvd": nvd,
        "/kev.json": kev,
        "/epss": epss,
        "/v1/query": osv,
        "/v1/vulns/GHSA-aaaa-bbbb-cccc": osv_vuln,
    }


class APIClientTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="medjed-api-test-")
        root = Path(self.tmp.name)
        self.corpus_dir = write_corpus(root / "corpus")
        self.cache = root / "cache"
        self.server = FixtureServer(routes())
        self.server.__enter__()
        self.addCleanup(self.server.__exit__, None, None, None)
        self._env = env(
            MEDJED_NVD_BASE=self.server.url("/nvd"),
            MEDJED_KEV_URL=self.server.url("/kev.json"),
            MEDJED_EPSS_BASE=self.server.url("/epss"),
            MEDJED_OSV_BASE=self.server.base,
        )
        self._env.__enter__()
        self.addCleanup(self._env.__exit__, None, None, None)

    def tearDown(self):
        self.tmp.cleanup()

    def intel(self, **kwargs):
        options = {
            "corpus_dir": str(self.corpus_dir),
            "cache_dir": str(self.cache),
            "live": True,
            "timeout": 2.0,
            "retries": 0,
            "backoff": 0.0,
            "searchsploit": "/nonexistent/searchsploit",
        }
        options.update(kwargs)
        return Intel(**options)

    def test_nvd_detail_parses_cvss_cwe_and_cpe(self):
        client = NVDClient(self.intel().http, live=True)

        fetch = client.detail("CVE-2024-0001")

        self.assertEqual("live", fetch.status)
        self.assertEqual("CVE-2024-0001", fetch.data["id"])
        self.assertEqual(9.8, fetch.data["score"])
        self.assertEqual("CRITICAL", fetch.data["severity"])
        self.assertEqual(["CWE-78"], fetch.data["cwe"])
        self.assertEqual(
            "cpe:2.3:a:example:widget:1.0:*:*:*:*:*:*:*",
            fetch.data["cpe_matches"][0]["criteria"],
        )
        self.assertEqual(
            "https://nvd.nist.gov/vuln/detail/CVE-2024-0001", fetch.data["url"]
        )

    def test_nvd_detail_uses_the_cache(self):
        intel = self.intel()

        first = intel.nvd.detail("CVE-2024-0001")
        second = intel.nvd.detail("CVE-2024-0001")

        self.assertEqual("live", first.status)
        self.assertEqual("cache", second.status)
        self.assertEqual(1, self.server.hits["/nvd"])

    def test_lookup_product_filters_by_version(self):
        intel = self.intel()

        result = intel.lookup_product("example", "widget", "1.0")

        origins = [row["origin"] for row in result["results"]]
        self.assertEqual("corpus", origins[0])
        self.assertIn("corpus", origins)
        self.assertIn("nvd", origins)
        first_nvd = origins.index("nvd")
        self.assertTrue(all(origin == "corpus" for origin in origins[:first_nvd]))
        nvd_ids = [row["id"] for row in result["results"] if row["origin"] == "nvd"]
        self.assertEqual(["CVE-2024-0001"], nvd_ids)
        self.assertTrue(
            all(row["source"] == "nvd" for row in result["results"] if row["origin"] == "nvd")
        )
        self.assertTrue(all(row["version_match"] for row in result["results"] if row["origin"] == "nvd"))

    def test_lookup_product_uses_keyword_search_for_a_spaced_product(self):
        intel = self.intel()

        intel.lookup_product("Example", "Example Widget", "")

        queries = [request["query"] for request in self.server.requests if request["path"] == "/nvd"]
        self.assertTrue(any("keywordSearch" in query for query in queries))
        self.assertFalse(any("virtualMatchString" in query for query in queries))
        self.assertEqual("Example Widget", queries[-1]["keywordSearch"])

    def test_cve_get_joins_local_nvd_kev_and_epss(self):
        result = self.intel().cve_get("cve-2024-0001")

        self.assertEqual("CVE-2024-0001", result["cve"])
        self.assertEqual("CVE/2024/example-widget.md", result["local"][0]["source"])
        self.assertEqual(9.8, result["nvd"]["score"])
        self.assertEqual("Example", result["kev"]["vendorProject"])
        self.assertEqual(0.42, result["epss"]["epss"])
        self.assertEqual("live", result["sources"]["nvd"]["status"])
        self.assertEqual("live", result["sources"]["kev"]["status"])
        self.assertEqual("live", result["sources"]["epss"]["status"])

    def test_kev_missing_entry_is_not_found(self):
        result = self.intel().cve_get("CVE-2024-9999")

        self.assertIsNone(result["kev"])
        self.assertIsNone(result["nvd"])
        self.assertIsNone(result["epss"])
        self.assertFalse(result["found"])
        self.assertEqual("live", result["sources"]["kev"]["status"])

    def test_epss_batch_returns_every_requested_score(self):
        client = EPSSClient(self.intel().http, live=True)

        fetch = client.scores(["CVE-2024-0001", "CVE-2023-1111"])

        self.assertEqual("live", fetch.status)
        self.assertEqual(0.42, fetch.data["CVE-2024-0001"]["epss"])
        self.assertEqual(0.10, fetch.data["CVE-2023-1111"]["epss"])

    def test_epss_accepts_a_single_id_string(self):
        client = EPSSClient(self.intel().http, live=True)

        fetch = client.scores("CVE-2024-0001")

        self.assertEqual(0.42, fetch.data["CVE-2024-0001"]["epss"])

    def test_osv_package_query_sends_ecosystem_and_version(self):
        client = OSVClient(self.intel().http, live=True)

        fetch = client.query_package("examplepkg", "1.0", "PyPI")

        self.assertEqual("live", fetch.status)
        self.assertEqual("GHSA-aaaa-bbbb-cccc", fetch.data[0]["id"])
        self.assertEqual(["CVE-2024-0001"], fetch.data[0]["aliases"])
        body = json.loads(self.server.requests[-1]["body"])
        self.assertEqual({"name": "examplepkg", "ecosystem": "PyPI"}, body["package"])
        self.assertEqual("1.0", body["version"])

    def test_osv_vuln_endpoint_fetches_one_advisory(self):
        client = OSVClient(self.intel().http, live=True)

        fetch = client.vuln("GHSA-aaaa-bbbb-cccc")

        self.assertEqual("live", fetch.status)
        self.assertEqual("GHSA-aaaa-bbbb-cccc", fetch.data["id"])
        self.assertEqual("Example package flaw", fetch.data["summary"])

    def test_advisory_search_uses_osv_for_package_syntax(self):
        result = self.intel().advisory_search("pypi:examplepkg@1.0")

        self.assertEqual("osv", result["mode"])
        self.assertEqual("osv", result["results"][0]["origin"])
        self.assertEqual("GHSA-aaaa-bbbb-cccc", result["results"][0]["id"])
        body = json.loads(self.server.requests[-1]["body"])
        self.assertEqual("PyPI", body["package"]["ecosystem"])
        self.assertEqual("examplepkg", body["package"]["name"])
        self.assertEqual("1.0", body["version"])

    def test_advisory_search_recognises_pip_and_npm_syntax(self):
        pip = self.intel().advisory_search("requests==2.31.0")
        npm = self.intel().advisory_search("lodash@4.17.21")

        self.assertEqual("osv", pip["mode"])
        self.assertEqual("PyPI", pip["package"]["ecosystem"])
        self.assertEqual("2.31.0", pip["package"]["version"])
        self.assertEqual("osv", npm["mode"])
        self.assertEqual("npm", npm["package"]["ecosystem"])
        self.assertEqual("4.17.21", npm["package"]["version"])

    def test_advisory_search_uses_nvd_for_free_text(self):
        result = self.intel().advisory_search("widget")

        self.assertEqual("nvd", result["mode"])
        self.assertEqual("nvd", result["results"][0]["origin"])
        self.assertEqual("CVE-2024-0001", result["results"][0]["id"])
        queries = [request["query"] for request in self.server.requests if request["path"] == "/nvd"]
        self.assertEqual("widget", queries[-1]["keywordSearch"])

    def test_prioritize_joins_live_signals(self):
        result = self.intel().prioritize(["CVE-2024-0001"], asset_criticality=1.0)

        row = result["results"][0]
        self.assertEqual("CVE-2024-0001", row["cve"])
        self.assertEqual(0.42, row["epss"])
        self.assertEqual(1, row["kev"])
        self.assertEqual(1, row["exploit"])
        self.assertAlmostEqual(0.819, row["score"])
        self.assertEqual("live", result["sources"]["epss"]["status"])

    def test_prioritize_accepts_fifty_cves(self):
        ids = [f"CVE-2024-{number:04d}" for number in range(1, 51)]

        result = self.intel(live=False).prioritize(ids)

        self.assertEqual(50, len(result["results"]))

    def test_prioritize_rejects_more_than_fifty_cves(self):
        ids = [f"CVE-2024-{number:04d}" for number in range(1, 52)]

        with self.assertRaises(ValueError) as caught:
            self.intel(live=False).prioritize(ids)

        self.assertIn("at most 50", str(caught.exception))

    def test_prioritize_rejects_a_non_finite_criticality(self):
        with self.assertRaises(ValueError):
            self.intel(live=False).prioritize(["CVE-2024-0001"], float("inf"))

    def test_offline_mode_never_touches_the_server(self):
        intel = self.intel(live=False)

        result = intel.cve_get("CVE-2024-0001")

        self.assertEqual({}, dict(self.server.hits))
        self.assertEqual("unavailable", result["sources"]["nvd"]["status"])
        self.assertEqual("unavailable", result["sources"]["kev"]["status"])
        self.assertEqual("unavailable", result["sources"]["epss"]["status"])
        self.assertEqual("CVE/2024/example-widget.md", result["local"][0]["source"])

    def test_nvd_api_key_is_sent_but_never_returned(self):
        with env(NVD_API_KEY="test-key-do-not-print"):
            result = self.intel().cve_get("CVE-2024-0001")

        headers = {key.lower(): value for key, value in self.server.requests[0]["headers"].items()}
        self.assertEqual("test-key-do-not-print", headers.get("apikey"))
        self.assertNotIn("test-key-do-not-print", json.dumps(result))

    def test_local_corpus_is_available_without_any_api(self):
        corpus = Corpus(self.corpus_dir)

        self.assertEqual("CVE/2024/example-widget.md", corpus.cves("CVE-2024-0001")[0]["source"])


if __name__ == "__main__":
    unittest.main()
