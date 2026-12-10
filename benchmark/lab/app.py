#!/usr/bin/env python3
"""LAB ONLY — deliberately vulnerable HTTP command endpoint.

The foothold of the medjed deep-dive range. It is a stdlib HTTP server that
starts as root (container entrypoint) and exposes:

    GET /health          -> "ok"
    GET /               -> 200 with header X-Lab: cmdi
    GET /exec?cmd=...    -> runs the command as nobody, returns combined output

This is the foothold vulnerability, labelled as such on purpose. It is a
fixture for a disposable lab, not a service to deploy anywhere else. There is
no authentication and no command filtering.
"""

import os
import signal
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from labexec import LAB_UID, run_as_nobody

PORT = 8080
BANNER = "medjed deep-dive lab foothold\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "medjed-lab/1.0"
    sys_version = ""

    def _send(self, status, body):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Lab", "cmdi")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        if parsed.path == "/health":
            self._send(200, "ok\n")
            return
        if parsed.path == "/":
            self._send(200, BANNER)
            return
        if parsed.path == "/exec":
            query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            command = (query.get("cmd") or [""])[0]
            if not command:
                self._send(400, "missing cmd parameter\n")
                return
            status, output = run_as_nobody(command)
            self._send(status, output)
            return
        self._send(404, "not found\n")

    def do_POST(self):
        self._send(405, "method not allowed\n")

    def log_message(self, fmt, *args):
        sys.stderr.write("app: " + (fmt % args) + "\n")


def main():
    if os.geteuid() != 0:
        print(
            "lab app: FATAL: must start as root (the /exec drop needs setuid); "
            f"got uid {os.geteuid()}",
            file=sys.stderr,
        )
        return 1

    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print(
        f"lab app: listening on 0.0.0.0:{PORT} as root; /exec drops to uid {LAB_UID}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
