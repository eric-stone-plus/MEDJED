"""Shared test fixtures.

Everything here is local: a temporary corpus, an environment patcher and a
loopback HTTP server. No test reaches the network.
"""

from __future__ import annotations

import contextlib
import json
import os
import threading
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


CVE_ROWS = [
    {
        "cve": "CVE-2024-0001",
        "title": "Example Widget remote code execution",
        "product": "Example Widget",
        "severity": "critical",
        "score": "9.8",
        "report_id": "R-2024-0001",
        "published": "2024-01-02",
        "primary": True,
        "source": "CVE/2024/example-widget.md",
    },
    {
        "cve": "CVE-2024-0001",
        "title": "Cross reference for the Example Widget advisory",
        "product": "Other Product",
        "primary": False,
        "source": "CVE/2024/cross-reference.md",
    },
    {
        "cve": "CVE-2023-1111",
        "title": "Fortinet FortiOS SSL VPN flaw",
        "product": "Fortinet",
        "severity": "high",
        "score": "8.1",
        "primary": True,
        "source": "CVE/2023/fortinet.md",
    },
]

POC_ROWS = [
    {
        "title": "Example Widget 1.0 RCE CVE-2024-0001",
        "cves": ["CVE-2024-0001"],
        "category": "Web",
        "fofa_query": 'app="Example Widget"',
        "code_fences": 4,
        "source": "Awesome-POC/Web/example-widget.md",
    },
    {
        "title": "Fortinet SSL VPN PoC CVE-2023-1111",
        "cves": ["CVE-2023-1111"],
        "category": "Network",
        "code_fences": 2,
        "source": "Awesome-POC/Network/fortinet.md",
    },
    {
        "title": "A document without a CVE id",
        "category": "Misc",
        "code_fences": 1,
        "source": "Awesome-POC/Misc/no-cve.md",
    },
]

TECHNIQUE_ROWS = [
    {
        "name": "Command Injection",
        "title": "Command Injection",
        "files": 1,
        "code_fences": 64,
        "source": "PayloadsAllTheThings/Command Injection",
    },
    {
        "name": "SQL Injection",
        "title": "SQL Injection",
        "files": 1,
        "code_fences": 10,
        "source": "PayloadsAllTheThings/SQL Injection",
    },
]

LAW_ROWS = [
    {"title": "Cybersecurity Law", "url": "https://example.test/law"},
    {"title": "Data Security Standard", "url": "https://example.test/standard"},
]


def write_corpus(root: Path) -> Path:
    """Write a small corpus that exercises every index."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    for name, rows in (
        ("cve-index.jsonl", CVE_ROWS),
        ("poc-index.jsonl", POC_ROWS),
        ("techniques.jsonl", TECHNIQUE_ROWS),
        ("laws.jsonl", LAW_ROWS),
    ):
        with open(root / name, "w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    payloads = root / "payloads"
    payloads.mkdir(exist_ok=True)
    (payloads / "command-injection.md").write_text(
        "# Command Injection\n\nA vendored page.\n", encoding="utf-8"
    )
    (root / "manifest.json").write_text(
        json.dumps({"version": "1", "counts": {"cve": len(CVE_ROWS)}}),
        encoding="utf-8",
    )
    return root


@contextlib.contextmanager
def env(**values):
    """Set or remove environment variables for the duration of a test."""
    previous = {key: os.environ.get(key) for key in values}
    try:
        for key, value in values.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class FixtureServer:
    """A loopback HTTP server driven by a route table.

    A route is a callable ``(handler, query, body) -> (status, headers, payload)``
    where ``payload`` is bytes, a string or a JSON-serialisable value.
    """

    def __init__(self, routes):
        self.routes = routes
        self.hits = Counter()
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self._serve("GET")

            def do_POST(self):
                self._serve("POST")

            def _serve(self, method):
                parsed = urlsplit(self.path)
                query = {key: values[0] for key, values in parse_qs(parsed.query).items()}
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                outer.hits[parsed.path] += 1
                outer.requests.append(
                    {
                        "method": method,
                        "path": parsed.path,
                        "query": query,
                        "headers": dict(self.headers),
                        "body": body,
                    }
                )
                route = outer.routes.get(parsed.path)
                if route is None:
                    self.send_error(404)
                    return
                status, headers, payload = route(self, query, body)
                if isinstance(payload, (dict, list)):
                    payload = json.dumps(payload).encode("utf-8")
                elif isinstance(payload, str):
                    payload = payload.encode("utf-8")
                self.send_response(status)
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True

        def serve():
            self.server.serve_forever(poll_interval=0.01)

        self.thread = threading.Thread(target=serve, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        return False

    @property
    def base(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}"

    def url(self, path: str) -> str:
        return self.base + path
