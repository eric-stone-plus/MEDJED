"""MCP stdio server tests.

The transport is newline-delimited JSON-RPC 2.0. A notification must produce no
line; a tool failure must be a result with ``isError`` rather than a transport
error; the five tool schemas are part of the contract.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from medjed_intel import Intel
from medjed_intel.corpus import CorpusError
from medjed_intel.mcp import (
    MAX_BATCH_ITEMS,
    MAX_LINE_BYTES,
    MAX_RESPONSE_BYTES,
    PROTOCOL_VERSION,
    TOOLS,
    Server,
)

from .support import write_corpus


def reject_constant(value):
    raise ValueError(f"non-finite number {value}")


class MCPTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="medjed-mcp-test-")
        self.intel = self.make_intel()
        self.server = Server(self.intel)

    def tearDown(self):
        self.tmp.cleanup()

    def make_intel(self):
        root = Path(self.tmp.name)
        corpus = root / "corpus"
        if not corpus.exists():
            write_corpus(corpus)
        return Intel(
            corpus_dir=str(corpus),
            cache_dir=str(root / "cache"),
            live=False,
            searchsploit="/nonexistent/searchsploit",
        )

    def exchange(self, *messages, server=None):
        source = "".join(json.dumps(message) + "\n" for message in messages)
        writer = io.StringIO()
        (server or self.server).serve(io.StringIO(source), writer)
        return [json.loads(line) for line in writer.getvalue().splitlines() if line.strip()]

    def test_initialize_reports_protocol_and_server_info(self):
        [response] = self.exchange(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "0"},
                },
            }
        )

        self.assertEqual("2.0", response["jsonrpc"])
        self.assertEqual(1, response["id"])
        self.assertEqual(PROTOCOL_VERSION, response["result"]["protocolVersion"])
        self.assertEqual("medjed-intel", response["result"]["serverInfo"]["name"])
        self.assertEqual({"tools": {"listChanged": False}}, response["result"]["capabilities"])

    def test_initialized_notification_has_no_response(self):
        responses = self.exchange(
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        )

        self.assertEqual(1, len(responses))
        self.assertEqual(2, responses[0]["id"])
        self.assertEqual({}, responses[0]["result"])

    def test_ping(self):
        [response] = self.exchange({"jsonrpc": "2.0", "id": "p", "method": "ping"})

        self.assertEqual("p", response["id"])
        self.assertEqual({}, response["result"])

    def test_a_batch_at_the_item_cap_is_served(self):
        batch = [
            {"jsonrpc": "2.0", "id": index, "method": "ping"}
            for index in range(MAX_BATCH_ITEMS)
        ]

        [responses] = self.exchange(batch)

        self.assertEqual(MAX_BATCH_ITEMS, len(responses))
        self.assertEqual(list(range(MAX_BATCH_ITEMS)), [item["id"] for item in responses])

    def test_a_batch_over_the_item_cap_is_refused(self):
        batch = [
            {"jsonrpc": "2.0", "id": index, "method": "ping"}
            for index in range(MAX_BATCH_ITEMS + 1)
        ]

        [response] = self.exchange(batch)

        self.assertEqual(-32600, response["error"]["code"])
        self.assertIn("batch too large", response["error"]["message"])

    def test_tools_list_has_the_five_schemas(self):
        [response] = self.exchange({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})

        tools = response["result"]["tools"]
        self.assertEqual(
            ["lookup_product", "cve_get", "exploit_search", "prioritize", "advisory_search"],
            [tool["name"] for tool in tools],
        )
        for tool in tools:
            self.assertEqual("object", tool["inputSchema"]["type"])
            self.assertTrue(tool["description"])

        by_name = {tool["name"]: tool for tool in tools}
        self.assertEqual(["product"], by_name["lookup_product"]["inputSchema"]["required"])
        self.assertEqual(["cve_id"], by_name["cve_get"]["inputSchema"]["required"])
        self.assertEqual(["cve_ids"], by_name["prioritize"]["inputSchema"]["required"])
        self.assertEqual(["keyword"], by_name["advisory_search"]["inputSchema"]["required"])
        self.assertEqual(
            [{"required": ["cve_id"]}, {"required": ["product"]}],
            by_name["exploit_search"]["inputSchema"]["anyOf"],
        )
        self.assertEqual(
            "array", by_name["prioritize"]["inputSchema"]["properties"]["cve_ids"]["type"]
        )
        self.assertEqual(
            0, by_name["prioritize"]["inputSchema"]["properties"]["asset_criticality"]["minimum"]
        )

    def test_tools_call_cve_get_returns_text_json(self):
        [response] = self.exchange(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "cve_get", "arguments": {"cve_id": "cve-2024-0001"}},
            }
        )

        result = response["result"]
        self.assertFalse(result["isError"])
        self.assertEqual("text", result["content"][0]["type"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual("CVE-2024-0001", payload["cve"])
        self.assertEqual("CVE/2024/example-widget.md", payload["local"][0]["source"])
        self.assertEqual("unavailable", payload["sources"]["nvd"]["status"])

    def test_tools_call_lookup_product_returns_local_hits(self):
        [response] = self.exchange(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "lookup_product", "arguments": {"product": "Widget"}},
            }
        )

        payload = json.loads(response["result"]["content"][0]["text"])
        self.assertEqual("corpus", payload["results"][0]["origin"])
        self.assertEqual("CVE/2024/example-widget.md", payload["results"][0]["source"])

    def test_tools_call_prioritize_returns_components(self):
        [response] = self.exchange(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "prioritize",
                    "arguments": {"cve_ids": ["CVE-2024-0001"], "asset_criticality": 1.5},
                },
            }
        )

        payload = json.loads(response["result"]["content"][0]["text"])
        row = payload["results"][0]
        self.assertEqual("CVE-2024-0001", row["cve"])
        self.assertEqual(0.0, row["epss"])
        self.assertEqual(0, row["kev"])
        self.assertEqual(1, row["exploit"])
        self.assertEqual(1.5, row["asset_criticality"])
        self.assertEqual(0.0, row["score"])

    def test_tools_call_advisory_search_offline_is_empty_not_an_error(self):
        [response] = self.exchange(
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "advisory_search", "arguments": {"keyword": "widget"}},
            }
        )

        result = response["result"]
        self.assertFalse(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual("nvd", payload["mode"])
        self.assertEqual([], payload["results"])
        self.assertEqual("unavailable", payload["sources"]["nvd"]["status"])

    def test_unknown_tool_is_an_error_result(self):
        [response] = self.exchange(
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "not_a_tool", "arguments": {}},
            }
        )

        result = response["result"]
        self.assertTrue(result["isError"])
        payload = json.loads(result["content"][0]["text"])
        self.assertIn("unknown tool", payload["error"])

    def test_invalid_cve_is_an_error_result(self):
        [response] = self.exchange(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "cve_get", "arguments": {"cve_id": "not-a-cve"}},
            }
        )

        self.assertTrue(response["result"]["isError"])
        self.assertIn("invalid CVE", json.loads(response["result"]["content"][0]["text"])["error"])

    def test_malformed_json_is_a_parse_error(self):
        writer = io.StringIO()
        self.server.serve(io.StringIO("{not json\n"), writer)

        response = json.loads(writer.getvalue())
        self.assertEqual(-32700, response["error"]["code"])
        self.assertIsNone(response["id"])

    def test_unknown_method_is_a_transport_error(self):
        [response] = self.exchange({"jsonrpc": "2.0", "id": 10, "method": "resources/list"})

        self.assertEqual(-32601, response["error"]["code"])

    def test_tool_schemas_are_stable_constants(self):
        self.assertEqual(5, len(TOOLS))
        self.assertEqual("2024-11-05", PROTOCOL_VERSION)

    def test_a_hundred_thousand_deep_request_is_a_parse_error(self):
        depth = 100_000
        raw = (
            '{"jsonrpc":"2.0","id":1,"method":"ping","params":'
            + "[" * depth
            + "0"
            + "]" * depth
            + "}\n"
        )
        writer = io.StringIO()
        self.server.serve(
            io.StringIO(raw + '{"jsonrpc":"2.0","id":2,"method":"ping"}\n'), writer
        )
        responses = [json.loads(line) for line in writer.getvalue().splitlines() if line.strip()]

        self.assertEqual(2, len(responses))
        self.assertEqual(-32700, responses[0]["error"]["code"])
        self.assertEqual(2, responses[1]["id"])
        self.assertEqual({}, responses[1]["result"])

    def test_a_thirty_thousand_deep_corpus_row_is_refused_at_startup(self):
        depth = 30_000
        row = (
            '{"cve":"CVE-2024-9999","nested":'
            + '{"n":' * depth
            + "0"
            + "}" * depth
            + "}"
        )
        with open(
            Path(self.tmp.name) / "corpus" / "cve-index.jsonl", "a", encoding="utf-8"
        ) as handle:
            handle.write(row + "\n")

        with self.assertRaises(CorpusError):
            self.make_intel()

    def test_write_returns_an_error_for_a_deeply_nested_response(self):
        deep = 0
        for _ in range(100_000):
            deep = [deep]
        writer = io.StringIO()

        self.server._write(writer, {"jsonrpc": "2.0", "id": deep, "result": {}})

        response = json.loads(writer.getvalue())
        self.assertEqual(-32603, response["error"]["code"])
        self.assertIsNone(response["id"])

    def test_oversized_tool_response_is_capped(self):
        class HugeIntel:
            def lookup_product(self, vendor, product, version):
                return {"blob": "x" * (MAX_RESPONSE_BYTES + 1024)}

        server = Server(HugeIntel())
        writer = io.StringIO()
        server.serve(
            io.StringIO(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "lookup_product", "arguments": {"product": "x"}},
                    }
                )
                + "\n"
            ),
            writer,
        )

        line = writer.getvalue().strip()
        self.assertLessEqual(len(line.encode("utf-8")), MAX_RESPONSE_BYTES)
        response = json.loads(line)
        self.assertEqual(-32603, response["error"]["code"])
        self.assertIn("size limit", response["error"]["message"])

    def test_nan_corpus_row_becomes_a_tool_error(self):
        with open(
            Path(self.tmp.name) / "corpus" / "cve-index.jsonl", "a", encoding="utf-8"
        ) as handle:
            handle.write(
                '{"cve":"CVE-2024-0001","title":"NaN probe","product":"NaN Probe",'
                '"score":NaN,"source":"CVE/nan.md"}\n'
            )
        server = Server(self.make_intel())

        [response] = self.exchange(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "lookup_product",
                    "arguments": {"product": "NaN Probe"},
                },
            },
            server=server,
        )

        result = response["result"]
        self.assertTrue(result["isError"])
        text = result["content"][0]["text"]
        self.assertNotIn("NaN", text)
        self.assertNotIn("Infinity", text)
        json.loads(text, parse_constant=reject_constant)

    def test_line_cap_counts_utf8_bytes(self):
        raw = (
            '{"jsonrpc":"2.0","id":1,"method":"ping","params":"'
            + "\U0001F600" * (MAX_LINE_BYTES // 4 + 16)
            + '"}\n'
        )
        self.assertLessEqual(len(raw), MAX_LINE_BYTES)
        self.assertGreater(len(raw.encode("utf-8")), MAX_LINE_BYTES)
        writer = io.StringIO()

        self.server.serve(io.StringIO(raw), writer)

        response = json.loads(writer.getvalue())
        self.assertEqual(-32600, response["error"]["code"])
        self.assertIn("too large", response["error"]["message"])

    def test_write_replaces_a_non_finite_response(self):
        writer = io.StringIO()

        self.server._write(writer, {"jsonrpc": "2.0", "id": 1, "result": float("nan")})

        response = json.loads(writer.getvalue())
        self.assertEqual(-32603, response["error"]["code"])
        self.assertIn("not JSON-serializable", response["error"]["message"])


if __name__ == "__main__":
    unittest.main()
