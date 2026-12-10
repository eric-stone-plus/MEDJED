"""CLI tests.

The CLI is exercised through ``python -m medjed_intel`` so ``__main__`` and the
argument wiring are part of the test. Every run is offline unless a test points
the base URLs at a loopback fixture.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from .support import FixtureServer, write_corpus
from .test_apis import routes


class CLITest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="medjed-cli-test-")
        root = Path(self.tmp.name)
        self.corpus = write_corpus(root / "corpus")
        self.cache = root / "cache"
        self.package_root = Path(__file__).resolve().parents[1]

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args, extra_env=None, stdin=None, timeout=20):
        environment = os.environ.copy()
        environment["PYTHONPATH"] = str(self.package_root)
        environment["MEDJED_CORPUS"] = str(self.corpus)
        environment["MEDJED_CACHE"] = str(self.cache)
        environment["MEDJED_SEARCHSPLOIT"] = "/nonexistent/searchsploit"
        # A closed port: if a command wrongly goes live, it fails fast rather
        # than reaching a real API.
        environment["MEDJED_NVD_BASE"] = "http://127.0.0.1:9/nvd"
        environment["MEDJED_KEV_URL"] = "http://127.0.0.1:9/kev.json"
        environment["MEDJED_EPSS_BASE"] = "http://127.0.0.1:9/epss"
        environment["MEDJED_OSV_BASE"] = "http://127.0.0.1:9"
        if extra_env:
            environment.update(extra_env)
        return subprocess.run(
            [sys.executable, "-m", "medjed_intel", *args],
            input=stdin,
            capture_output=True,
            text=True,
            encoding="utf-8",
            env=environment,
            timeout=timeout,
            check=False,
        )

    def test_lookup_product_json(self):
        completed = self.run_cli("lookup-product", "--product", "Widget", "--json")

        self.assertEqual(0, completed.returncode, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual("Widget", payload["query"]["product"])
        self.assertEqual("corpus", payload["results"][0]["origin"])
        self.assertEqual("CVE/2024/example-widget.md", payload["results"][0]["source"])
        self.assertEqual("unavailable", payload["sources"]["nvd"]["status"])

    def test_cve_json(self):
        completed = self.run_cli("cve", "CVE-2024-0001", "--json")

        self.assertEqual(0, completed.returncode, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual("CVE-2024-0001", payload["cve"])
        self.assertEqual("CVE/2024/example-widget.md", payload["local"][0]["source"])
        self.assertTrue(payload["found"])

    def test_exploit_json(self):
        completed = self.run_cli("exploit", "--cve", "CVE-2024-0001", "--json")

        self.assertEqual(0, completed.returncode, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual("corpus", payload["results"][0]["origin"])
        self.assertFalse(payload["searchsploit"]["available"])

    def test_prioritize_json(self):
        completed = self.run_cli(
            "prioritize", "CVE-2024-0001", "--criticality", "1.5", "--json"
        )

        self.assertEqual(0, completed.returncode, completed.stderr)
        payload = json.loads(completed.stdout)
        row = payload["results"][0]
        self.assertEqual("CVE-2024-0001", row["cve"])
        self.assertEqual(0.0, row["epss"])
        self.assertEqual(0, row["kev"])
        self.assertEqual(1, row["exploit"])
        self.assertEqual(1.5, row["asset_criticality"])
        self.assertEqual(0.0, row["score"])

    def test_advisory_json_offline(self):
        completed = self.run_cli("advisory", "widget", "--json")

        self.assertEqual(0, completed.returncode, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual("nvd", payload["mode"])
        self.assertEqual([], payload["results"])
        self.assertEqual("unavailable", payload["sources"]["nvd"]["status"])

    def test_human_output_names_the_source(self):
        completed = self.run_cli("cve", "CVE-2024-0001")

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIn("CVE-2024-0001", completed.stdout)
        self.assertIn("CVE/2024/example-widget.md", completed.stdout)

    def test_invalid_cve_is_a_json_error_with_exit_one(self):
        completed = self.run_cli("cve", "not-a-cve", "--json")

        self.assertEqual(1, completed.returncode)
        payload = json.loads(completed.stdout)
        self.assertIn("invalid CVE", payload["error"])

    def test_offline_commands_do_not_touch_the_network(self):
        server = FixtureServer(routes())
        server.__enter__()
        try:
            completed = self.run_cli(
                "cve",
                "CVE-2024-0001",
                "--json",
                extra_env={
                    "MEDJED_NVD_BASE": server.url("/nvd"),
                    "MEDJED_KEV_URL": server.url("/kev.json"),
                    "MEDJED_EPSS_BASE": server.url("/epss"),
                    "MEDJED_OSV_BASE": server.base,
                },
            )
        finally:
            server.__exit__(None, None, None)

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual({}, dict(server.hits))

    def test_live_flag_reaches_the_fixture_server(self):
        server = FixtureServer(routes())
        server.__enter__()
        try:
            completed = self.run_cli(
                "cve",
                "CVE-2024-0001",
                "--live",
                "--json",
                extra_env={
                    "MEDJED_NVD_BASE": server.url("/nvd"),
                    "MEDJED_KEV_URL": server.url("/kev.json"),
                    "MEDJED_EPSS_BASE": server.url("/epss"),
                    "MEDJED_OSV_BASE": server.base,
                },
            )
        finally:
            server.__exit__(None, None, None)

        self.assertEqual(0, completed.returncode, completed.stderr)
        payload = json.loads(completed.stdout)
        self.assertEqual(9.8, payload["nvd"]["score"])
        self.assertEqual("Example", payload["kev"]["vendorProject"])
        self.assertEqual(0.42, payload["epss"]["epss"])
        self.assertEqual("live", payload["sources"]["nvd"]["status"])

    def test_mcp_command_serves_initialize(self):
        request = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {}},
        }
        completed = self.run_cli("mcp", stdin=json.dumps(request) + "\n")

        self.assertEqual(0, completed.returncode, completed.stderr)
        response = json.loads(completed.stdout)
        self.assertEqual("2024-11-05", response["result"]["protocolVersion"])
        self.assertEqual("medjed-intel", response["result"]["serverInfo"]["name"])

    def test_missing_product_is_an_argparse_error(self):
        completed = self.run_cli("lookup-product", "--json")

        self.assertEqual(2, completed.returncode)

    def test_exploit_without_a_selector_is_an_argparse_error(self):
        completed = self.run_cli("exploit")

        self.assertEqual(2, completed.returncode)
        self.assertIn("--cve", completed.stderr)
        self.assertIn("--product", completed.stderr)

    def test_exploit_with_both_selectors_is_an_argparse_error(self):
        completed = self.run_cli(
            "exploit", "--cve", "CVE-2024-0001", "--product", "widget"
        )

        self.assertEqual(2, completed.returncode)

    def test_prioritize_rejects_more_than_fifty_cves(self):
        ids = [f"CVE-2024-{number:04d}" for number in range(1, 52)]

        completed = self.run_cli("prioritize", *ids, "--json")

        self.assertEqual(1, completed.returncode)
        payload = json.loads(completed.stdout)
        self.assertIn("at most 50", payload["error"])

    def test_json_output_refuses_a_non_finite_corpus_row(self):
        with open(self.corpus / "cve-index.jsonl", "a", encoding="utf-8") as handle:
            handle.write(
                '{"cve":"CVE-2024-0001","title":"NaN probe","product":"NaN Probe",'
                '"score":NaN,"source":"CVE/nan.md"}\n'
            )

        completed = self.run_cli("lookup-product", "--product", "NaN Probe", "--json")

        self.assertEqual(1, completed.returncode)
        payload = json.loads(completed.stdout)
        self.assertIn("JSON compliant", payload["error"])


if __name__ == "__main__":
    unittest.main()
