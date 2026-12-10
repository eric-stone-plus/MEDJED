"""CLI surface tests: run, status, nodes, templates, report, advise."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from medjed_deepdive.cli import main

from .support import (
    INSTRUMENTS,
    ROE,
    RULES,
    clear_fake_mode,
    set_fake_mode,
)


def invoke(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class CorpusCliTest(unittest.TestCase):
    def test_templates_json_lists_the_corpus(self) -> None:
        code, out, _ = invoke(
            ["templates", "--rules", str(RULES), "--instruments", str(INSTRUMENTS), "--json"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertGreaterEqual(payload["count"], 30)
        self.assertEqual(payload["errors"], [])

    def test_invalid_corpus_exits_one_with_errors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            rules = Path(directory)
            (rules / "broken.json").write_text('{"id": "DD-BROKEN-001"}', encoding="utf-8")
            code, out, _ = invoke(
                ["templates", "--rules", str(rules), "--instruments", str(INSTRUMENTS), "--json"]
            )
            self.assertEqual(code, 1)
            payload = json.loads(out)
            self.assertEqual(payload["count"], 0)
            self.assertTrue(payload["errors"])

    def test_nodes_json_lists_six_nodes(self) -> None:
        code, out, _ = invoke(["nodes", "--json"])
        self.assertEqual(code, 0)
        nodes = json.loads(out)
        self.assertEqual(len(nodes), 6)
        self.assertEqual(
            [node["name"] for node in nodes],
            ["map", "foothold", "privesc", "pivot", "lateral", "report"],
        )


class RunCliTest(unittest.TestCase):
    def tearDown(self) -> None:
        clear_fake_mode()

    def test_dry_run_exits_zero_and_writes_no_state(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory) / "state"
            code, out, _ = invoke(
                [
                    "run",
                    "--target",
                    "172.31.0.10",
                    "--dry-run",
                    "--json",
                    "--roe",
                    str(ROE),
                    "--rules",
                    str(RULES),
                    "--instruments",
                    str(INSTRUMENTS),
                    "--state",
                    str(state),
                ]
            )
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertTrue(report["dry_run"])
            self.assertFalse(state.exists())

    def test_full_run_writes_report_and_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state = root / "state"
            code, out, _ = invoke(
                [
                    "run",
                    "--target",
                    "172.31.0.10",
                    "--json",
                    "--roe",
                    str(ROE),
                    "--rules",
                    str(RULES),
                    "--instruments",
                    str(INSTRUMENTS),
                    "--state",
                    str(state),
                    "--ledger",
                    str(root / "ledger"),
                    "--evidence",
                    str(root / "evidence"),
                    "--medjed",
                    str(Path(__file__).resolve().parent / "fixtures" / "fake_kernel.py"),
                ]
            )
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertTrue(report["nodes"]["lateral"])
            self.assertIn("MEDJED{deep-dive-lateral}", report["flags"])
            self.assertTrue((state / "report.json").exists())
            self.assertTrue((state / "report.md").exists())

    def test_missing_kernel_exits_one(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code, _, err = invoke(
                [
                    "run",
                    "--target",
                    "172.31.0.10",
                    "--roe",
                    str(ROE),
                    "--rules",
                    str(RULES),
                    "--instruments",
                    str(INSTRUMENTS),
                    "--state",
                    str(root / "state"),
                    "--ledger",
                    str(root / "ledger"),
                    "--evidence",
                    str(root / "evidence"),
                    "--medjed",
                    str(root / "missing-medjed"),
                ]
            )
            self.assertEqual(code, 1)
            self.assertIn("kernel binary not found", err)

    def test_denied_run_exits_three(self) -> None:
        set_fake_mode("deny")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            code, _, _ = invoke(
                [
                    "run",
                    "--target",
                    "172.31.0.10",
                    "--roe",
                    str(ROE),
                    "--rules",
                    str(RULES),
                    "--instruments",
                    str(INSTRUMENTS),
                    "--state",
                    str(root / "state"),
                    "--ledger",
                    str(root / "ledger"),
                    "--evidence",
                    str(root / "evidence"),
                    "--medjed",
                    str(Path(__file__).resolve().parent / "fixtures" / "fake_kernel.py"),
                ]
            )
            self.assertEqual(code, 3)


class StateCliTest(unittest.TestCase):
    def _run_partial(self, root: Path) -> Path:
        state = root / "state"
        code, _, _ = invoke(
            [
                "run",
                "--target",
                "172.31.0.10",
                "--max-actions",
                "1",
                "--json",
                "--roe",
                str(ROE),
                "--rules",
                str(RULES),
                "--instruments",
                str(INSTRUMENTS),
                "--state",
                str(state),
                "--ledger",
                str(root / "ledger"),
                "--evidence",
                str(root / "evidence"),
                "--medjed",
                str(Path(__file__).resolve().parent / "fixtures" / "fake_kernel.py"),
            ]
        )
        self.assertEqual(code, 0)
        return state

    def test_status_json_reads_state(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = self._run_partial(Path(directory))
            code, out, _ = invoke(["status", "--state", str(state), "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["summary"]["engagement"], "range-lab")
            self.assertEqual(payload["summary"]["actions"], 1)

    def test_report_json_reads_the_written_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = self._run_partial(Path(directory))
            code, out, _ = invoke(["report", "--state", str(state), "--json"])
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertEqual(report["engagement"], "range-lab")
            self.assertEqual(report["stop_reason"], "budget")

    def test_advise_json_lists_a_matching_template_without_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            state = self._run_partial(Path(directory))
            code, out, _ = invoke(
                [
                    "advise",
                    "--state",
                    str(state),
                    "--rules",
                    str(RULES),
                    "--instruments",
                    str(INSTRUMENTS),
                    "--json",
                ]
            )
            self.assertEqual(code, 0)
            entries = json.loads(out)
            self.assertTrue(entries)
            ids = {entry["id"] for entry in entries}
            self.assertIn("DD-MAP-NMAP-SERVICES-001", ids)
            self.assertNotIn("DD-ACC-ACTUATOR-001", ids)
            self.assertNotIn("victim-token", out)


if __name__ == "__main__":
    unittest.main()
