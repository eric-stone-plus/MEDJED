#!/usr/bin/env python3
"""A deterministic stand-in for ``bin/medjed`` used by the deep-dive tests.

It speaks the same subprocess contract as the real kernel: JSON on stdin, a
JSON result on stdout, and exit 3/4 for a denied or approval-gated action. The
observations mimic the documented lab fixture.
"""

from __future__ import annotations

import json
import os
import sys

FOOTHOLD = "172.31.0.10"
VICTIM = "172.31.1.20"
FLAG = "MEDJED{deep-dive-lateral}"
TOKEN = "victim-token"


def main() -> int:
    mode = os.environ.get("FAKE_KERNEL_MODE", "")
    argv = sys.argv[1:]
    if not argv:
        print("fake kernel: missing command", file=sys.stderr)
        return 2
    if argv[0] == "version":
        print("medjed fake-kernel")
        return 0
    if argv[0] != "exec":
        print(f"fake kernel: unsupported command {argv[0]!r}", file=sys.stderr)
        return 2
    if mode == "deny":
        print(
            json.dumps(
                {
                    "decision": {
                        "verdict": "deny",
                        "checker": "scope",
                        "reason": "target is outside the engagement scope",
                    }
                }
            )
        )
        return 3
    if mode == "approval":
        print(
            json.dumps(
                {
                    "decision": {
                        "verdict": "require_approval",
                        "checker": "impact",
                        "reason": "write action needs approval",
                    }
                }
            )
        )
        return 4
    if mode == "garbage":
        print("this is not JSON")
        return 0

    try:
        action = json.load(sys.stdin)
    except json.JSONDecodeError as exc:
        print(f"fake kernel: bad action: {exc}", file=sys.stderr)
        return 2
    instrument = str(action.get("instrument", ""))
    target = action.get("target", {})
    params = action.get("params", {})
    host = str(target.get("host", ""))
    command = str(params.get("command", ""))

    if mode == "instrument-fail":
        print(json.dumps({"exit_code": 1, "stdout": "", "stderr": "instrument failed"}))
        return 1

    stdout = observe(instrument, host, command)
    print(json.dumps({"exit_code": 0, "stdout": stdout, "stderr": ""}))
    return 0


def observe(instrument: str, host: str, command: str) -> str:
    if instrument == "dd-nmap-discover":
        return (
            '<?xml version="1.0"?>\n'
            "<nmaprun>"
            "<host>"
            '<status state="up"/>'
            f'<address addr="{host or FOOTHOLD}" addrtype="ipv4"/>'
            "<hostnames><hostname name=\"foothold\"/></hostnames>"
            "</host>"
            "</nmaprun>\n"
        )
    if instrument == "dd-nmap-services":
        ports = ""
        if host != VICTIM:
            ports = (
                "<ports><port protocol=\"tcp\" portid=\"8080\">"
                '<state state="open"/>'
                '<service name="http" product="lab" version="1.0"/>'
                "</port></ports>"
            )
        return (
            '<?xml version="1.0"?>\n'
            "<nmaprun>"
            "<host>"
            '<status state="up"/>'
            f'<address addr="{host or FOOTHOLD}" addrtype="ipv4"/>'
            f"{ports}"
            "</host>"
            "</nmaprun>\n"
        )
    if instrument == "dd-http-head":
        return "HTTP/1.1 200 OK\r\nServer: lab\r\nX-Lab: cmdi\r\n\r\n"
    if instrument == "dd-http-id":
        return "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
    if instrument == "dd-http-suid":
        if host == VICTIM:
            return "/usr/local/bin/find\n"
        return "/usr/local/bin/find\n/usr/local/bin/bash\n"
    if instrument == "dd-http-sudo":
        return "(root) NOPASSWD: /usr/bin/find\n"
    if instrument == "dd-http-privesc":
        return "uid=0(root) gid=0(root) groups=0(root)\n"
    if instrument == "dd-http-enum":
        if "hostname" in command:
            return f"{FOOTHOLD} {VICTIM}\n"
        if "ip -4" in command:
            return f"    inet {FOOTHOLD}/24 scope global eth0\n    inet {VICTIM}/24 scope global eth1\n"
        if "fib_trie" in command:
            return f"      |-- {FOOTHOLD}\n      |-- {VICTIM}\n"
        if "bash_history" in command:
            return "id\ncat /root/flag.txt\n"
        return ""
    if instrument == "dd-http-token":
        return TOKEN + "\n"
    if instrument == "dd-http-pivot":
        if "/health" in command:
            return "ok\n"
        if "/root/flag.txt" in command:
            return FLAG + "\n"
        if TOKEN in command:
            return "uid=1000(victim) gid=1000(victim) groups=1000(victim)\n"
        return ""
    if instrument == "dd-http-flag":
        return FLAG + "\n"
    return ""


if __name__ == "__main__":
    raise SystemExit(main())
