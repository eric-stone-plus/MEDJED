"""One-shot fake CAUSEWAY control socket for the landing check.

Usage: python3 egress_socket.py SOCKET REPLY_JSON

Listens on SOCKET (mode 0600), accepts one connection, reads one request line
and answers with REPLY_JSON plus a newline. Prints the request to stderr so the
landing log shows what the kernel client sent. Exits 0 after one exchange.
"""

import json
import os
import socket
import sys


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    path, reply = sys.argv[1], sys.argv[2]
    json.loads(reply)  # refuse a malformed fixture before binding
    if os.path.exists(path):
        os.unlink(path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        server.bind(path)
        os.chmod(path, 0o600)
        server.listen(1)
        conn, _ = server.accept()
        with conn:
            request = b""
            while not request.endswith(b"\n"):
                chunk = conn.recv(4096)
                if not chunk:
                    break
                request += chunk
            print("request: " + request.decode("utf-8", "replace").strip(), file=sys.stderr)
            conn.sendall(reply.encode("utf-8") + b"\n")
    finally:
        server.close()
        if os.path.exists(path):
            os.unlink(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
