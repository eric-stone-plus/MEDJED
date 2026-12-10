"""Newline-delimited JSON-RPC 2.0 over stdio.

This is an adapter, not a second implementation: every tool calls ``Intel``, the
same object the CLI calls. The protocol revision is 2024-11-05. Notifications
produce no response. Tool failures are results with ``isError: true`` and a JSON
error body, which is what MCP clients expect.
"""

from __future__ import annotations

import json

from . import __version__
from .prioritize import MAX_PRIORITIZE_CVES


PROTOCOL_VERSION = "2024-11-05"
_MISSING = object()
MAX_LINE_BYTES = 4 * 1024 * 1024
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
# A single line can carry thousands of batch items; each tools/call may run a
# searchsploit subprocess. Bound the fan-out so one request cannot multiply it.
MAX_BATCH_ITEMS = 64

TOOLS = [
    {
        "name": "lookup_product",
        "description": "Find vulnerabilities for a product: the local advisory index first, then NVD CPE or keyword matches.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vendor": {"type": "string", "description": "Vendor name, for example example."},
                "product": {"type": "string", "description": "Product name, for example widget."},
                "version": {"type": "string", "description": "Optional version to filter CPE ranges."},
            },
            "required": ["product"],
            "additionalProperties": False,
        },
    },
    {
        "name": "cve_get",
        "description": "Join one CVE: local advisory rows, NVD detail, CISA KEV and EPSS.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cve_id": {
                    "type": "string",
                    "pattern": "^[Cc][Vv][Ee]-\\d{4}-\\d{4,}$",
                    "description": "A CVE identifier, for example CVE-2024-0001.",
                }
            },
            "required": ["cve_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "exploit_search",
        "description": "Look for public exploit code by CVE id or product: local PoC index first, then searchsploit when installed.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cve_id": {"type": "string", "description": "A CVE identifier."},
                "product": {"type": "string", "description": "A product or title fragment."},
            },
            "anyOf": [{"required": ["cve_id"]}, {"required": ["product"]}],
            "additionalProperties": False,
        },
    },
    {
        "name": "prioritize",
        "description": "Score CVEs by EPSS, KEV, exploit availability and asset criticality; returns every input component.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "cve_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": MAX_PRIORITIZE_CVES,
                    "description": "One or more CVE identifiers.",
                },
                "asset_criticality": {
                    "type": "number",
                    "minimum": 0,
                    "default": 1.0,
                    "description": "Multiplier for the asset's importance; 1.0 is neutral.",
                },
            },
            "required": ["cve_ids"],
            "additionalProperties": False,
        },
    },
    {
        "name": "advisory_search",
        "description": "Search advisories: OSV package query for package syntax, otherwise NVD keyword search; results are labelled by source.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "keyword": {
                    "type": "string",
                    "description": "A keyword, or package syntax such as pypi:requests@2.31.0.",
                },
                "ecosystem": {
                    "type": "string",
                    "description": "Optional OSV ecosystem, for example PyPI or npm.",
                },
            },
            "required": ["keyword"],
            "additionalProperties": False,
        },
    },
]


class Server:
    """Serve one stdio connection."""

    def __init__(self, intel):
        self.intel = intel

    def serve(self, reader, writer) -> None:
        while True:
            line = reader.readline(MAX_LINE_BYTES + 1)
            if not line:
                return
            # readline counts characters on a text stream; the cap is bytes.
            # The character check rejects an oversized ASCII line without
            # encoding it, and the byte check covers multibyte input.
            if len(line) > MAX_LINE_BYTES or len(line.encode("utf-8")) > MAX_LINE_BYTES:
                # Drain the rest of the oversized line without buffering it,
                # then answer once. A 64 MiB line must not become 250 MB RSS.
                while line and not line.endswith("\n"):
                    line = reader.readline(MAX_LINE_BYTES + 1)
                self._write(writer, _error(None, -32600, "request line too large"))
                continue
            text = line.strip()
            if not text:
                continue
            try:
                request = json.loads(text, parse_constant=_reject_constant)
            except (json.JSONDecodeError, ValueError, RecursionError):
                self._write(writer, _error(None, -32700, "parse error"))
                continue
            if isinstance(request, list):
                if not request:
                    self._write(writer, _error(None, -32600, "invalid request"))
                    continue
                if len(request) > MAX_BATCH_ITEMS:
                    self._write(writer, _error(None, -32600, "batch too large"))
                    continue
                responses = [
                    response
                    for response in (self._handle_one(item) for item in request)
                    if response is not None
                ]
                if responses:
                    self._write(writer, responses)
                continue
            response = self._handle_one(request)
            if response is not None:
                self._write(writer, response)

    def _handle_one(self, request) -> dict | None:
        if not isinstance(request, dict):
            return _error(None, -32600, "invalid request")
        if request.get("jsonrpc") != "2.0":
            return _error(request.get("id") if request.get("id") is not _MISSING else None,
                          -32600, "invalid request")
        return self.handle(request)

    def handle(self, request: dict) -> dict | None:
        request_id = request.get("id", _MISSING)
        method = request.get("method")
        if not isinstance(method, str):
            return _error(None if request_id is _MISSING else request_id, -32600, "invalid request")

        if method == "notifications/initialized":
            if request_id is _MISSING:
                return None
            return {"jsonrpc": "2.0", "id": request_id, "result": {}}
        if request_id is _MISSING:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "medjed-intel", "version": __version__},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": request_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}}
        if method == "tools/call":
            return self._call(request_id, request.get("params"))
        return _error(request_id, -32601, f"method {method!r} not found")

    def _call(self, request_id, params) -> dict:
        if not isinstance(params, dict):
            return _error(request_id, -32602, "invalid params")
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(name, str):
            return _error(request_id, -32602, "tools/call needs a tool name")
        if not isinstance(arguments, dict):
            return _tool_error(request_id, "arguments must be an object")
        try:
            payload = self.call(name, arguments)
            text = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False)
        except Exception as exc:
            return _tool_error(request_id, str(exc))
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "content": [{"type": "text", "text": text}],
                "isError": False,
            },
        }

    def call(self, name: str, arguments: dict):
        if name == "lookup_product":
            return self.intel.lookup_product(
                arguments.get("vendor", ""),
                arguments.get("product", ""),
                arguments.get("version", ""),
            )
        if name == "cve_get":
            return self.intel.cve_get(arguments.get("cve_id"))
        if name == "exploit_search":
            return self.intel.exploit_search(
                arguments.get("cve_id"), arguments.get("product")
            )
        if name == "prioritize":
            cve_ids = arguments.get("cve_ids")
            if not isinstance(cve_ids, list):
                raise ValueError("cve_ids must be an array of CVE ids")
            if len(cve_ids) > MAX_PRIORITIZE_CVES:
                raise ValueError(
                    f"prioritize accepts at most {MAX_PRIORITIZE_CVES} CVE ids"
                )
            return self.intel.prioritize(cve_ids, arguments.get("asset_criticality", 1.0))
        if name == "advisory_search":
            return self.intel.advisory_search(
                arguments.get("keyword"), arguments.get("ecosystem")
            )
        raise ValueError(f"unknown tool {name!r}")

    @staticmethod
    def _write(writer, response) -> None:
        try:
            payload = json.dumps(response, ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            payload = json.dumps(
                _error(None, -32603, "response is not JSON-serializable"),
                ensure_ascii=True,
                allow_nan=False,
            )
        # ensure_ascii=True makes len() the UTF-8 byte length. Reserve one byte
        # for the newline so the wire line fits the same cap a reader applies.
        if len(payload) + 1 > MAX_RESPONSE_BYTES:
            payload = json.dumps(
                _error(None, -32603, "response exceeds the size limit"),
                ensure_ascii=True,
                allow_nan=False,
            )
        writer.write(payload + "\n")
        flush = getattr(writer, "flush", None)
        if flush:
            flush()


def _reject_constant(value: str):
    raise ValueError(f"non-finite number {value}")


def _error(request_id, code: int, message: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def _tool_error(request_id, message: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "content": [
                {"type": "text", "text": json.dumps({"error": message}, ensure_ascii=False)}
            ],
            "isError": True,
        },
    }
