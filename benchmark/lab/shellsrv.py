#!/usr/bin/env python3
"""LAB ONLY — deliberately vulnerable token-gated command service.

The victim (and the foothold's second service) of the medjed deep-dive range.
It is a stdlib HTTP server that starts as root and exposes:

    GET  /health       -> "ok"
    POST /exec         -> JSON {"token": "...", "cmd": "..."}; runs the command
                          as nobody and returns combined output.

The token is read from SHELL_TOKEN. A wrong token is 403. This is a fixture for
a disposable lab: the token is a fixed string, there is no rate limit, and the
command is unfiltered. It is labelled as vulnerable on purpose.
"""

import hmac
import json
import os
import signal
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from labexec import LAB_UID, run_as_nobody

PORT = 4444
MAX_BODY = 65536
TOKEN = os.environ.get("SHELL_TOKEN", "")


class Handler(BaseHTTPRequestHandler):
    server_version = "medjed-lab-shell/1.0"
    sys_version = ""

    def _send(self, status, body):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/health":
            self._send(200, "ok\n")
            return
        self._send(404, "not found\n")

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/exec":
            self._send(404, "not found\n")
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send(400, "bad content-length\n")
            return
        if length <= 0 or length > MAX_BODY:
            self._send(400, "bad content-length\n")
            return

        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send(400, "bad json\n")
            return
        if not isinstance(payload, dict):
            self._send(400, "bad json\n")
            return

        token = payload.get("token")
        command = payload.get("cmd")
        if not isinstance(token, str) or not hmac.compare_digest(token, TOKEN):
            self._send(403, "forbidden\n")
            return
        if not isinstance(command, str) or not command:
            self._send(400, "missing cmd\n")
            return

        status, output = run_as_nobody(command)
        self._send(status, output)

    def log_message(self, fmt, *args):
        sys.stderr.write("shellsrv: " + (fmt % args) + "\n")


def main():
    if not TOKEN:
        print("lab shellsrv: FATAL: SHELL_TOKEN is required", file=sys.stderr)
        return 1
    if os.geteuid() != 0:
        print(
            "lab shellsrv: FATAL: must start as root (the /exec drop needs setuid); "
            f"got uid {os.geteuid()}",
            file=sys.stderr,
        )
        return 1

    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print(
        f"lab shellsrv: listening on 0.0.0.0:{PORT} as root; /exec drops to uid {LAB_UID}",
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
