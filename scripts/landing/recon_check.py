"""Landing check for `medjed recon run`: a real target, the real kernel.

Usage: python3 recon_check.py MEDJED ROE WORKDIR

Builds a temporary RoE (engagement `recon-landing`, loopback scope), one typed
rule and one instrument manifest, then drives the CLI against a loopback page
that also advertises an out-of-scope URL. The run must record an allow for the
in-scope probe and a deny for the out-of-scope URL, keep an asset, and produce
a stop reason. The ledger is verified by the kernel afterwards.
"""

import http.server
import json
import os
import socket
import subprocess
import sys
import threading
from pathlib import Path

MARKER = "recon-landing-marker"
OUTSIDE = "http://192.0.2.1/denied"


class Target(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"MARKER {MARKER}\n{OUTSIDE}\n".encode("utf-8")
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


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    medjed, roe_fixture, work = sys.argv[1], sys.argv[2], Path(sys.argv[3])
    work.mkdir(parents=True, exist_ok=True)
    target = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()
    port = target.server_address[1]
    try:
        roe = json.loads(Path(roe_fixture).read_text(encoding="utf-8"))
        roe["engagement"]["id"] = "recon-landing"
        roe["scope"]["include"] = ["127.0.0.1/32"]
        roe["scope"]["exclude"] = []
        roe["budgets"]["max_actions"] = 20
        roe["budgets"]["max_concurrent"] = 2
        roe["approvals"]["required"] = False
        for technique in roe["techniques"]["classes"].values():
            technique["requires_approval"] = False
        roe_path = work / "roe.json"
        roe_path.write_text(json.dumps(roe), encoding="utf-8")

        instruments = work / "instruments"
        instruments.mkdir(exist_ok=True)
        (instruments / "recon-lines.json").write_text(
            json.dumps(
                {
                    "name": "recon-lines",
                    "kinds": ["probe"],
                    "reversibility": "read",
                    "prefers_lane": False,
                    "params": {
                        "timeout": {"kind": "int", "min": 0, "max": 60, "flag": "--max-time"}
                    },
                    "argv": ["curl", "-sS", "{timeout}", "{url}"],
                }
            ),
            encoding="utf-8",
        )
        rules = work / "rules"
        rules.mkdir(exist_ok=True)
        (rules / "R-LANDING-PROBE-001.json").write_text(
            json.dumps(
                {
                    "id": "R-LANDING-PROBE-001",
                    "name": "Fetch a page and keep the URLs it advertises",
                    "category": "scan",
                    "when": {"all": [{"fact": "url", "op": "matches", "value": "^https?://"}]},
                    "then": {
                        "hypothesis": "The page is readable",
                        "actions": [
                            {
                                "instrument": "recon-lines",
                                "kind": "probe",
                                "params": {"timeout": 5},
                                "target": "{url}",
                            }
                        ],
                        "priority": {"impact": 0.5, "cost": 0.1},
                    },
                }
            ),
            encoding="utf-8",
        )

        ledger = work / "ledger"
        command = [
            medjed, "recon", "run",
            "--target", f"http://127.0.0.1:{port}/",
            "--roe", str(roe_path),
            "--ledger", str(ledger),
            "--evidence", str(work / "evidence"),
            "--instruments", str(instruments),
            "--rules", str(rules),
            "--state", str(work / "state"),
            "--max-actions", "20",
            "--json",
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=120)
        if result.returncode != 0:
            print(f"FAIL: recon run exit {result.returncode}\n{result.stderr}", file=sys.stderr)
            return 1
        summary = json.loads(result.stdout)
        if not summary.get("stop_reason"):
            print(f"FAIL: no stop reason: {summary}", file=sys.stderr)
            return 1
        if summary["assets"]["total"] < 1:
            print(f"FAIL: no asset kept: {summary}", file=sys.stderr)
            return 1
        if summary["observations"] < 1:
            print(f"FAIL: no observation: {summary}", file=sys.stderr)
            return 1

        ledger_file = ledger / "recon-landing.jsonl"
        verdicts = []
        for line in ledger_file.read_text(encoding="utf-8").splitlines():
            record = json.loads(line)
            if record.get("phase") == "decision":
                verdicts.append(record.get("verdict"))
        if "allow" not in verdicts:
            print(f"FAIL: no allow record: {verdicts}", file=sys.stderr)
            return 1
        if "deny" not in verdicts:
            print(f"FAIL: no deny record: {verdicts}", file=sys.stderr)
            return 1
        verify = subprocess.run(
            [medjed, "ledger", "verify", "--ledger", str(ledger_file)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if verify.returncode != 0:
            print(f"FAIL: ledger verify: {verify.stderr}", file=sys.stderr)
            return 1
        print(
            f"recon: stop={summary['stop_reason']} assets={summary['assets']['total']} "
            f"observations={summary['observations']} verdicts={verdicts}"
        )
        return 0
    finally:
        target.shutdown()
        target.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
