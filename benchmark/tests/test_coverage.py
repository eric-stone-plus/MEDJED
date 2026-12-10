"""Tests for the coverage artifact freshness gate."""

from __future__ import annotations

import importlib.util
import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

BENCH = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("benchmark_coverage", BENCH / "coverage.py")
coverage = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(coverage)


class StaleSourcesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.result = self.root / "case.json"
        self.result.write_text(json.dumps({"schema": 1, "case": "case"}), encoding="utf-8")

    def test_older_timestamp_is_stale(self) -> None:
        stale = coverage.stale_sources("2000-01-01T00:00:00+00:00", [self.result])
        self.assertEqual(stale, [str(self.result)])

    def test_newer_timestamp_is_fresh(self) -> None:
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(timespec="seconds")
        self.assertEqual(coverage.stale_sources(future, [self.result]), [])

    def test_invalid_timestamp_fails_closed(self) -> None:
        self.assertEqual(coverage.stale_sources("not-a-time", [self.result]), [str(self.result)])

    def test_future_result_file_is_stale(self) -> None:
        future = time.time() + 3600
        os.utime(self.result, (future, future))
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.assertEqual(coverage.stale_sources(now, [self.result]), [str(self.result)])


class CheckModeTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.results = self.root / "results"
        self.results.mkdir()
        self.result = self.results / "case.json"
        self.result.write_text(json.dumps({"schema": 1, "case": "case"}), encoding="utf-8")
        self.out = self.results / "coverage.json"
        self.rules = self.root / "rules"
        self.rules.mkdir()

    def write_coverage(self, generated_at: str) -> None:
        self.out.write_text(
            json.dumps({"schema": 1, "generated_at": generated_at}), encoding="utf-8"
        )

    def test_check_fails_a_stale_artifact(self) -> None:
        self.write_coverage("2000-01-01T00:00:00+00:00")
        code = coverage.main(
            [
                "--check",
                "--rules",
                str(self.rules),
                "--results",
                str(self.results),
                "--out",
                str(self.out),
            ]
        )
        self.assertEqual(code, 1)

    def test_check_accepts_a_fresh_artifact(self) -> None:
        future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(timespec="seconds")
        self.write_coverage(future)
        code = coverage.main(
            [
                "--check",
                "--rules",
                str(self.rules),
                "--results",
                str(self.results),
                "--out",
                str(self.out),
            ]
        )
        self.assertEqual(code, 0)

    def test_check_fails_a_missing_artifact(self) -> None:
        code = coverage.main(
            [
                "--check",
                "--rules",
                str(self.rules),
                "--results",
                str(self.results),
                "--out",
                str(self.out),
            ]
        )
        self.assertEqual(code, 1)

    def test_generated_report_is_fresh(self) -> None:
        code = coverage.main(
            [
                "--rules",
                str(self.rules),
                "--results",
                str(self.results),
                "--out",
                str(self.out),
            ]
        )
        self.assertEqual(code, 0)
        report = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(coverage.stale_sources(report["generated_at"], [self.result]), [])


class TrajectoryTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.results = self.root / "results"
        self.results.mkdir()
        self.run = self.root / "run"
        (self.run / "case").mkdir(parents=True)
        self.old_run = coverage.RUN_DIR
        coverage.RUN_DIR = self.run
        self.addCleanup(setattr, coverage, "RUN_DIR", self.old_run)
        (self.results / "case.json").write_text(
            json.dumps({"schema": 1, "case": "case"}), encoding="utf-8"
        )
        report = {
            "schema": 1,
            "steps": [
                {
                    "phase": "map",
                    "template": "DD-MAP-1",
                    "action_id": "dd-map-1",
                    "instrument": "dd-nmap-discover",
                    "target": {"host": "172.31.0.1", "port": 0, "path": ""},
                    "oracle_ok": True,
                    "emitted": {"host": "host-1"},
                    "node": "map",
                    "at": "2026-12-09T00:00:00Z",
                },
                {
                    "phase": "access",
                    "template": "DD-ACC-1",
                    "action_id": "dd-acc-1",
                    "instrument": "dd-http-head",
                    "target": {"host": "172.31.0.10", "port": 8080, "path": "/"},
                    "oracle_ok": False,
                    "emitted": {},
                    "node": None,
                    "at": "2026-12-09T00:00:01Z",
                },
            ],
        }
        (self.run / "case" / "report.json").write_text(json.dumps(report), encoding="utf-8")
        self.out = self.results / "coverage.json"

    def test_trajectories_follow_report_steps(self) -> None:
        results, _ = coverage.load_results(self.results)
        lines = coverage.build_trajectories(results)

        self.assertEqual(2, len(lines))
        self.assertEqual("dd-map-1", lines[0]["action_id"])
        self.assertTrue(lines[0]["node_delta"]["reached"])
        self.assertFalse(lines[1]["node_delta"]["reached"])
        self.assertNotIn("stdout", lines[0])
        self.assertNotIn("stderr", lines[0])

    def test_main_writes_trajectories(self) -> None:
        code = coverage.main(
            [
                "--rules",
                str(self.root / "rules"),
                "--results",
                str(self.results),
                "--out",
                str(self.out),
            ]
        )

        self.assertEqual(0, code)
        lines = (self.results / "trajectories.jsonl").read_text(encoding="utf-8").splitlines()
        self.assertEqual(2, len(lines))
        self.assertEqual("case", json.loads(lines[0])["case"])


if __name__ == "__main__":
    unittest.main()
