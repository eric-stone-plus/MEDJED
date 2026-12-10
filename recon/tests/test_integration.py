"""End-to-end gate proof against a local target and the real kernel.

The test starts a loopback HTTP server, builds a temporary RoE and a temporary
instrument/rule fixture, and drives ``engine.run`` with the real ``bin/medjed``
kernel. It asserts the kernel ledger contains both an allow and a deny, that
the planner kept an asset, and that the run recorded a stop reason.

The test skips, never fails, when the kernel binary or the instrument corpus is
absent: those are environment prerequisites, not engine defects.
"""

from __future__ import annotations

import http.server
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from medjed_recon import engine
from medjed_recon import state as store
from medjed_recon.kernel import Kernel
from medjed_recon.models import Asset, RunState
from medjed_recon.rules import load_rules

ROOT = Path(__file__).resolve().parents[2]
BIN = ROOT / "bin" / "medjed"
INSTRUMENTS = ROOT / "instruments"
ROE_FIXTURE = ROOT / "roe" / "range.json"
ENGAGEMENT = "recon-integration"
MARKER = "recon-integration-marker"


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        port = self.server.server_address[1]
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "/marker")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = f"MARKER {MARKER}\nhttp://127.0.0.1:{port}/discovered\n".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass


def _url_asset(value: str, asset_id: str) -> Asset:
    split = urlsplit(value)
    host = (split.hostname or "").lower()
    port = split.port or (443 if split.scheme == "https" else 80)
    path = split.path or "/"
    if split.query:
        path = f"{path}?{split.query}"
    facts = {
        "url": value,
        "host": host,
        "scheme": split.scheme,
        "port": port,
        "path": path,
        "type": "url",
        "depth": 0,
    }
    return Asset(
        id=asset_id,
        kind="url",
        value=value,
        host=host,
        scheme=split.scheme,
        port=port,
        path=path,
        facts=facts,
    )


def _prerequisites() -> None:
    if not BIN.is_file():
        raise unittest.SkipTest(f"real kernel binary is absent: {BIN}")
    if not os.access(BIN, os.X_OK):
        raise unittest.SkipTest(f"real kernel binary is not executable: {BIN}")
    if not INSTRUMENTS.is_dir():
        raise unittest.SkipTest(f"instrument corpus is absent: {INSTRUMENTS}")
    if not ROE_FIXTURE.is_file():
        raise unittest.SkipTest(f"RoE fixture is absent: {ROE_FIXTURE}")


class IntegrationTests(unittest.TestCase):
    def test_real_kernel_records_allow_and_deny_and_reports(self) -> None:
        _prerequisites()

        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = server.server_address[1]

        roe = json.loads(ROE_FIXTURE.read_text(encoding="utf-8"))
        roe["engagement"]["id"] = ENGAGEMENT
        roe["scope"]["include"] = ["127.0.0.1/32"]
        roe["scope"]["exclude"] = []
        roe["budgets"]["max_actions"] = 50
        roe["budgets"]["max_concurrent"] = 4
        roe["approvals"]["required"] = False
        for technique in roe["techniques"]["classes"].values():
            technique["requires_approval"] = False
        roe_path = root / "roe.json"
        roe_path.write_text(json.dumps(roe), encoding="utf-8")

        instruments = root / "instruments"
        instruments.mkdir()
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

        rules_dir = root / "rules"
        rules_dir.mkdir()
        (rules_dir / "R-INTEGRATION-PROBE-001.json").write_text(
            json.dumps(
                {
                    "id": "R-INTEGRATION-PROBE-001",
                    "name": "Fetch the marker page",
                    "category": "scan",
                    "when": {
                        "all": [{"fact": "url", "op": "matches", "value": "^https?://"}]
                    },
                    "then": {
                        "hypothesis": "The marker page is readable",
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
        rules = load_rules(rules_dir)

        local_url = f"http://127.0.0.1:{port}/"
        state = RunState(
            engagement=ENGAGEMENT,
            target=local_url,
            assets=[
                _url_asset(local_url, "asset-local"),
                _url_asset("http://192.0.2.1/", "asset-outside"),
            ],
        )

        kernel = Kernel(
            medjed=BIN,
            roe=roe_path,
            ledger=root / "ledger",
            evidence=root / "evidence",
            instruments=instruments,
            timeout=10,
        )
        result = engine.run(
            state,
            kernel=kernel,
            rules=rules,
            state_dir=root / "state",
            max_cycles=2,
            max_depth=1,
            max_actions=10,
        )

        ledger = root / "ledger" / f"{ENGAGEMENT}.jsonl"
        self.assertTrue(ledger.is_file(), f"kernel ledger was not written: {ledger}")
        records = [
            json.loads(line)
            for line in ledger.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        decisions = [record for record in records if record.get("phase") == "decision"]
        self.assertTrue(
            any(record.get("verdict") == "allow" for record in decisions),
            f"no allow decision in the kernel ledger: {decisions}",
        )
        self.assertTrue(
            any(record.get("verdict") == "deny" for record in decisions),
            f"no deny decision for the out-of-scope asset: {decisions}",
        )

        self.assertTrue(result.assets, "the run state lost every asset")
        self.assertTrue(
            any(asset.host == "127.0.0.1" for asset in result.assets),
            f"the loopback asset is missing: {[asset.value for asset in result.assets]}",
        )
        summary = store.summary(result)
        self.assertTrue(summary["stop_reason"], f"no stop reason in summary: {summary}")
        self.assertGreaterEqual(len(result.observations), 2)


if __name__ == "__main__":
    unittest.main()
