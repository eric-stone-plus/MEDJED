"""HTTP client tests.

The client is the only place that touches the network. Tests use a loopback
server, a temporary cache and an injected clock; nothing leaves the machine.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path

from medjed_intel.http import (
    CacheMiss,
    HttpClient,
    HttpError,
    default_cache_dir,
    epss_base,
    kev_url,
    nvd_base,
    osv_base,
)

from .support import FixtureServer, env


class Clock:
    def __init__(self, now=1_000.0):
        self.now = now

    def __call__(self):
        return self.now


class HttpClientTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="medjed-http-test-")
        self.cache = Path(self.tmp.name) / "cache"
        self.clock = Clock()

    def tearDown(self):
        self.tmp.cleanup()

    def client(self, **kwargs):
        options = {
            "cache_dir": self.cache,
            "timeout": 2.0,
            "retries": 2,
            "backoff": 0.0,
            "clock": self.clock,
        }
        options.update(kwargs)
        return HttpClient(**options)

    def test_get_json_sets_user_agent_and_reuses_cache(self):
        counts = Counter()

        def route(handler, query, body):
            counts["json"] += 1
            return 200, {}, {"ok": True, "n": counts["json"], "ua": handler.headers.get("User-Agent")}

        with FixtureServer({"/json": route}) as server:
            client = self.client(ttl={"test": 60})
            first = client.get_json(server.url("/json"), source="test")
            second = client.get_json(server.url("/json"), source="test")

        self.assertEqual("live", first.origin)
        self.assertEqual(1, first.data["n"])
        self.assertEqual("cache", second.origin)
        self.assertEqual(1, second.data["n"])
        self.assertEqual("medjed-intel/0.1", first.data["ua"])
        self.assertEqual(1, counts["json"])

    def test_cache_expires_per_source_ttl(self):
        counts = Counter()

        def route(handler, query, body):
            counts["json"] += 1
            return 200, {}, {"n": counts["json"]}

        with FixtureServer({"/json": route}) as server:
            client = self.client(ttl={"test": 10, "default": 1})
            client.get_json(server.url("/json"), source="test")
            self.clock.now += 11
            second = client.get_json(server.url("/json"), source="test")

        self.assertEqual("live", second.origin)
        self.assertEqual(2, counts["json"])

    def test_zero_ttl_always_refetches(self):
        counts = Counter()

        def route(handler, query, body):
            counts["json"] += 1
            return 200, {}, {"n": counts["json"]}

        with FixtureServer({"/json": route}) as server:
            client = self.client(ttl={"test": 0})
            client.get_json(server.url("/json"), source="test")
            client.get_json(server.url("/json"), source="test")

        self.assertEqual(2, counts["json"])

    def test_offline_mode_reads_cache_then_stale_then_misses(self):
        def route(handler, query, body):
            return 200, {}, {"ok": True}

        with FixtureServer({"/json": route}) as server:
            online = self.client(ttl={"test": 10})
            online.get_json(server.url("/json"), source="test")

            offline = self.client(ttl={"test": 10}, allow_network=False)
            fresh = offline.get_json(server.url("/json"), source="test")
            self.clock.now += 11
            stale = offline.get_json(server.url("/json"), source="test")
            with self.assertRaises(CacheMiss):
                offline.get_json(server.url("/missing"), source="test")

        self.assertEqual("cache", fresh.origin)
        self.assertEqual("stale", stale.origin)
        self.assertTrue(stale.stale)

    def test_constructor_offline_is_a_hard_ceiling(self):
        def route(handler, query, body):
            return 200, {}, {"ok": True}

        with FixtureServer({"/json": route}) as server:
            client = self.client(allow_network=False)
            with self.assertRaises(CacheMiss):
                client.get_json(server.url("/json"), source="test", allow_network=True)

        self.assertEqual(0, server.hits["/json"])

    def test_per_call_false_disables_a_live_client(self):
        def route(handler, query, body):
            return 200, {}, {"ok": True}

        with FixtureServer({"/json": route}) as server:
            client = self.client(allow_network=True)
            with self.assertRaises(CacheMiss):
                client.get_json(server.url("/json"), source="test", allow_network=False)

        self.assertEqual(0, server.hits["/json"])

    def test_retries_500_and_429_then_succeeds(self):
        counts = Counter()

        def retry500(handler, query, body):
            counts["500"] += 1
            if counts["500"] == 1:
                return 500, {}, "boom"
            return 200, {}, {"ok": True}

        def retry429(handler, query, body):
            counts["429"] += 1
            if counts["429"] == 1:
                return 429, {}, "slow down"
            return 200, {}, {"ok": True}

        with FixtureServer({"/500": retry500, "/429": retry429}) as server:
            client = self.client()
            five = client.get_json(server.url("/500"), source="test")
            four = client.get_json(server.url("/429"), source="test")

        self.assertEqual({"ok": True}, five.data)
        self.assertEqual({"ok": True}, four.data)
        self.assertEqual(2, counts["500"])
        self.assertEqual(2, counts["429"])

    def test_retries_are_exhausted_before_raising(self):
        counts = Counter()

        def always(handler, query, body):
            counts["500"] += 1
            return 500, {}, "boom"

        with FixtureServer({"/500": always}) as server:
            client = self.client()
            with self.assertRaises(HttpError) as caught:
                client.get_json(server.url("/500"), source="test")

        self.assertEqual(500, caught.exception.status)
        self.assertEqual(3, counts["500"])

    def test_404_is_not_retried(self):
        counts = Counter()

        def missing(handler, query, body):
            counts["404"] += 1
            return 404, {}, "not found"

        with FixtureServer({"/missing": missing}) as server:
            client = self.client()
            with self.assertRaises(HttpError) as caught:
                client.get_json(server.url("/missing"), source="test")

        self.assertEqual(404, caught.exception.status)
        self.assertEqual(1, counts["404"])

    def test_stale_cache_is_used_when_a_live_call_fails(self):
        state = {"fail": False}

        def route(handler, query, body):
            if state["fail"]:
                return 500, {}, "boom"
            return 200, {}, {"ok": True}

        with FixtureServer({"/json": route}) as server:
            client = self.client(ttl={"test": 0})
            client.get_json(server.url("/json"), source="test")
            state["fail"] = True
            stale = client.get_json(server.url("/json"), source="test")

        self.assertEqual("stale", stale.origin)
        self.assertEqual({"ok": True}, stale.data)

    def test_post_json_caches_by_body_and_sets_content_type(self):
        counts = Counter()

        def post(handler, query, body):
            counts["post"] += 1
            return 200, {}, {"received": json.loads(body), "type": handler.headers.get("Content-Type")}

        with FixtureServer({"/post": post}) as server:
            client = self.client(ttl={"test": 60})
            one = client.post_json(server.url("/post"), {"name": "a"}, source="test")
            two = client.post_json(server.url("/post"), {"name": "a"}, source="test")
            three = client.post_json(server.url("/post"), {"name": "b"}, source="test")

        self.assertEqual("live", one.origin)
        self.assertEqual("cache", two.origin)
        self.assertEqual("live", three.origin)
        self.assertEqual("application/json", one.data["type"])
        self.assertEqual(2, counts["post"])

    def test_default_timeout_is_twenty_seconds(self):
        self.assertEqual(20.0, HttpClient(cache_dir=self.cache).timeout)

    def test_integer_ttl_sets_the_default_for_unknown_sources(self):
        self.assertEqual(5, self.client(ttl=5).ttl_for("unknown-source"))

    def test_default_cache_dir_honours_the_override(self):
        with env(MEDJED_CACHE=str(self.cache), HOME=None):
            self.assertEqual(str(self.cache), default_cache_dir())

    def test_base_urls_are_configurable(self):
        with env(
            MEDJED_NVD_BASE="http://127.0.0.1:1/nvd",
            MEDJED_KEV_URL="http://127.0.0.1:1/kev.json",
            MEDJED_EPSS_BASE="http://127.0.0.1:1/epss",
            MEDJED_OSV_BASE="http://127.0.0.1:1/osv",
        ):
            self.assertEqual("http://127.0.0.1:1/nvd", nvd_base())
            self.assertEqual("http://127.0.0.1:1/kev.json", kev_url())
            self.assertEqual("http://127.0.0.1:1/epss", epss_base())
            self.assertEqual("http://127.0.0.1:1/osv", osv_base())

    def test_query_parameters_are_encoded(self):
        def route(handler, query, body):
            return 200, {}, {"query": query}

        with FixtureServer({"/json": route}) as server:
            client = self.client(ttl={"test": 60})
            result = client.get_json(
                server.url("/json"), source="test", params={"q": "a b", "n": 2}
            )

        self.assertEqual("a b", result.data["query"]["q"])
        self.assertEqual("2", result.data["query"]["n"])


if __name__ == "__main__":
    unittest.main()
