"""Landing check for `medjed proxy`: one allowed and one denied exchange.

Usage: python3 proxy_check.py MEDJED ROE WORKDIR

Starts a local HTTP target and the recording proxy, sends one absolute-form
request through the proxy to the in-scope target and one to an out-of-scope
host, then asserts the proxy forwarded the first, refused the second, and
wrote both verdicts to its index. The out-of-scope request is denied before a
socket is opened, so no name is resolved and no packet leaves the host.
"""

import http.client
import http.server
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"medjed-proxy-marker"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_port(port: int, timeout: float = 10.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    medjed, roe, work = sys.argv[1], sys.argv[2], sys.argv[3]
    os.makedirs(work, exist_ok=True)
    index = os.path.join(work, "index.jsonl")
    evidence = os.path.join(work, "evidence")

    target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    tport = target.server_address[1]
    pport = free_port()

    proc = subprocess.Popen(
        [
            medjed, "proxy",
            "--roe", roe,
            "--listen", f"127.0.0.1:{pport}",
            "--index", index,
            "--evidence", evidence,
        ],
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        if not wait_port(pport):
            print("FAIL: proxy did not listen", file=sys.stderr)
            return 1
        conn = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
        conn.request("GET", f"http://127.0.0.1:{tport}/marker")
        response = conn.getresponse()
        body = response.read()
        conn.close()
        if response.status != 200 or body != b"medjed-proxy-marker":
            print(f"FAIL: allowed request status={response.status} body={body!r}", file=sys.stderr)
            return 1

        conn = http.client.HTTPConnection("127.0.0.1", pport, timeout=5)
        conn.request("GET", "http://out-of-scope.invalid/")
        denied = conn.getresponse()
        denied.read()
        conn.close()
        if denied.status != 403:
            print(f"FAIL: out-of-scope request status={denied.status}", file=sys.stderr)
            return 1
    finally:
        proc.send_signal(signal.SIGINT)
        try:
            _, err = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            _, err = proc.communicate()
        target.shutdown()
        target.server_close()

    with open(index, encoding="utf-8") as handle:
        records = [json.loads(line) for line in handle if line.strip()]
    verdicts = {(r["kind"], r["verdict"], r["host"]) for r in records}
    if ("http", "allow", "127.0.0.1") not in verdicts:
        print(f"FAIL: no allow record: {sorted(verdicts)}", file=sys.stderr)
        return 1
    if ("http", "deny", "out-of-scope.invalid") not in verdicts:
        print(f"FAIL: no deny record: {sorted(verdicts)}", file=sys.stderr)
        return 1
    print(f"proxy: {len(records)} records, allow+deny verified; {err.strip().splitlines()[:1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
