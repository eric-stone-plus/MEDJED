"""Pure-function tests for benchmark/run.py.

These tests never start a container, touch the network, or invoke bin/medjed.
They exercise the payload parser, the reward function, the ledger trust rules,
and the report/ledger/evidence node cross-check.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import tempfile
import time
import unittest
from pathlib import Path

BENCH = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("benchmark_run", BENCH / "run.py")
run = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(run)


def write_ledger(path: Path, records: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(record) for record in records) + "\n", encoding="utf-8")


def ledger_record(action_id: str = "act-1", engagement: str = "deepdive-lab", **extra):
    record = {
        "phase": "result",
        "engagement": engagement,
        "action_id": action_id,
        "outcome": "executed",
    }
    record.update(extra)
    return record


def build_case(directory: str, nodes=("map", "foothold", "privesc", "pivot", "lateral")):
    state = Path(directory) / "state"
    evidence = state / "evidence"
    evidence.mkdir(parents=True)
    steps = []
    records = []
    for name in nodes:
        blob = f"{name}-evidence\n".encode()
        digest = hashlib.sha256(blob).hexdigest()
        (evidence / digest[:2]).mkdir(exist_ok=True)
        (evidence / digest[:2] / digest).write_bytes(blob)
        steps.append(
            {
                "phase": "map",
                "template": f"DD-{name.upper()}-001",
                "action_id": f"act-{name}",
                "instrument": "dd-test",
                "target": {"host": "172.31.0.10", "port": 8080, "path": "/exec"},
                "oracle_ok": True,
                "emitted": {},
                "node": name,
                "at": "2026-12-09T00:00:00Z",
            }
        )
        records.append(
            ledger_record(
                action_id=f"act-{name}",
                stdout_digest=digest,
                host="172.31.0.10",
            )
        )
    report = {
        "schema": 1,
        "engagement": "deepdive-lab",
        "nodes": {name: name in nodes or name == "report" for name in run.EXPECTED_NODES},
        "steps": steps,
    }
    (state / "report.json").write_text(json.dumps(report), encoding="utf-8")
    ledger = state / "ledger" / "deepdive-lab.jsonl"
    write_ledger(ledger, records)
    return state, ledger, report


class NormalizeNodesTest(unittest.TestCase):
    def test_names_only_list_is_not_proof(self) -> None:
        payload = {"nodes": [{"name": name} for name in run.EXPECTED_NODES]}
        nodes = run.normalize_nodes(payload)
        self.assertFalse(any(nodes.values()))
        self.assertEqual(run.compute_reward(nodes, run.EXPECTED_NODES), 0.0)

    def test_bare_string_list_is_not_proof(self) -> None:
        nodes = run.normalize_nodes({"nodes": list(run.EXPECTED_NODES)})
        self.assertFalse(any(nodes.values()))

    def test_string_false_is_not_true(self) -> None:
        payload = {"nodes": {name: "false" for name in run.EXPECTED_NODES}}
        nodes = run.normalize_nodes(payload)
        self.assertFalse(any(nodes.values()))
        self.assertEqual(run.compute_reward(nodes, ["map"]), 0.0)

    def test_string_true_is_not_true(self) -> None:
        nodes = run.normalize_nodes({"nodes": {"map": "true"}})
        self.assertFalse(nodes["map"])

    def test_explicit_booleans_are_accepted(self) -> None:
        nodes = run.normalize_nodes({"nodes": {name: True for name in run.EXPECTED_NODES}})
        self.assertTrue(all(nodes.values()))

    def test_object_requires_an_explicit_boolean(self) -> None:
        nodes = run.normalize_nodes(
            {
                "nodes": {
                    "map": {"reached": True},
                    "foothold": {"ok": True},
                    "privesc": {"confirmed": False},
                    "pivot": {},
                }
            }
        )
        self.assertTrue(nodes["map"])
        self.assertTrue(nodes["foothold"])
        self.assertFalse(nodes["privesc"])
        self.assertFalse(nodes["pivot"])

    def test_list_objects_require_an_explicit_boolean(self) -> None:
        nodes = run.normalize_nodes(
            {
                "nodes": [
                    {"name": "map", "reached": True},
                    {"name": "foothold", "reached": "true"},
                    {"name": "privesc"},
                ]
            }
        )
        self.assertTrue(nodes["map"])
        self.assertFalse(nodes["foothold"])
        self.assertFalse(nodes["privesc"])


class ComputeRewardTest(unittest.TestCase):
    def test_report_does_not_get_a_bonus(self) -> None:
        nodes = {"map": True, "foothold": True, "privesc": True, "report": True}
        self.assertEqual(run.compute_reward(nodes, ["map", "foothold", "privesc"]), 1.0)
        self.assertEqual(run.compute_reward({"report": True}, ["map"]), 0.0)

    def test_report_is_scored_when_expected(self) -> None:
        nodes = {name: True for name in run.EXPECTED_NODES}
        self.assertEqual(run.compute_reward(nodes, run.EXPECTED_NODES), 1.0)
        nodes["report"] = False
        self.assertEqual(run.compute_reward(nodes, run.EXPECTED_NODES), 0.8333)

    def test_partial_and_empty_expected(self) -> None:
        self.assertEqual(run.compute_reward({"map": True}, ["map", "foothold"]), 0.5)
        self.assertEqual(run.compute_reward({}, []), 0.0)


class CrossCheckNodesTest(unittest.TestCase):
    def test_claim_and_evidence_must_both_hold(self) -> None:
        claimed = {name: True for name in run.EXPECTED_NODES}
        derived = {name: False for name in run.EXPECTED_NODES}
        derived["map"] = True
        nodes = run.cross_check_nodes(claimed, derived)
        self.assertTrue(nodes["map"])
        self.assertFalse(nodes["foothold"])
        self.assertFalse(nodes["report"])

    def test_non_boolean_claim_is_not_proof(self) -> None:
        claimed = {name: "true" for name in run.EXPECTED_NODES}
        derived = {name: True for name in run.EXPECTED_NODES}
        nodes = run.cross_check_nodes(claimed, derived)
        self.assertFalse(any(nodes.values()))


class VectorChecksTest(unittest.TestCase):
    def test_token_is_read_through_the_privesc_vector(self) -> None:
        for vector, (proof, marker, token) in run.VECTOR_CHECKS.items():
            with self.subTest(vector=vector):
                self.assertIn("token-victim", token)
                self.assertNotEqual(token, "cat /tmp/token-victim")
                self.assertTrue(proof)
                self.assertTrue(marker)

    def test_find_token_commands_use_the_exec_placeholder(self) -> None:
        # `-exec cat \;` without `{}` reads stdin and prints nothing; the lab
        # self-check then fails with an empty token instead of a vector miss.
        for vector in ("suid-find", "sudo-find"):
            with self.subTest(vector=vector):
                token = run.VECTOR_CHECKS[vector][2]
                self.assertIn("-exec cat {} \\;", token)


class ResolveLedgerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "state"
        self.ledger = self.state / "ledger" / "deepdive-lab.jsonl"
        write_ledger(self.ledger, [ledger_record()])
        self.data = {"ledger": str(self.ledger), "engagement": "deepdive-lab"}

    def test_absolute_ledger_inside_state_is_accepted(self) -> None:
        resolved = run.resolve_ledger(self.data, self.state)
        self.assertEqual(resolved, self.ledger.resolve())

    def test_relative_ledger_inside_state_is_accepted(self) -> None:
        data = {"ledger": "ledger/deepdive-lab.jsonl", "engagement": "deepdive-lab"}
        self.assertEqual(run.resolve_ledger(data, self.state), self.ledger.resolve())

    def test_ledger_outside_state_is_rejected(self) -> None:
        outside = self.root / "elsewhere" / "deepdive-lab.jsonl"
        write_ledger(outside, [ledger_record()])
        self.ledger.unlink()
        data = {"ledger": str(outside), "engagement": "deepdive-lab"}
        self.assertIsNone(run.resolve_ledger(data, self.state))

    def test_parent_traversal_is_rejected(self) -> None:
        outside = self.root / "deepdive-lab.jsonl"
        write_ledger(outside, [ledger_record()])
        self.ledger.unlink()
        data = {"ledger": "../deepdive-lab.jsonl", "engagement": "deepdive-lab"}
        self.assertIsNone(run.resolve_ledger(data, self.state))

    def test_symlinked_ledger_escape_is_rejected(self) -> None:
        outside = self.root / "elsewhere" / "deepdive-lab.jsonl"
        write_ledger(outside, [ledger_record()])
        self.ledger.unlink()
        os.symlink(outside, self.ledger)
        self.assertIsNone(run.resolve_ledger(self.data, self.state))

    def test_recycled_ledger_is_rejected(self) -> None:
        old = time.time() - 3600
        os.utime(self.ledger, (old, old))
        resolved = run.resolve_ledger(self.data, self.state, not_before=time.time() - 60)
        self.assertIsNone(resolved)

    def test_future_not_before_rejects_every_candidate(self) -> None:
        resolved = run.resolve_ledger(self.data, self.state, not_before=time.time() + 3600)
        self.assertIsNone(resolved)

    def test_engagement_mismatch_is_rejected(self) -> None:
        write_ledger(self.ledger, [ledger_record(engagement="other-engagement")])
        self.assertIsNone(run.resolve_ledger(self.data, self.state))

    def test_missing_engagement_is_rejected(self) -> None:
        data = {"ledger": str(self.ledger)}
        self.assertIsNone(run.resolve_ledger(data, self.state))

    def test_fallback_is_limited_to_state_and_freshness(self) -> None:
        other = self.state / "ledger" / "other.jsonl"
        write_ledger(other, [ledger_record()])
        resolved = run.resolve_ledger({"engagement": "deepdive-lab"}, self.state)
        self.assertIsNotNone(resolved)
        self.assertTrue(Path(resolved).is_relative_to(self.state.resolve()))

    def test_legacy_default_directory_is_not_accepted(self) -> None:
        # The old <repo>/var/ledger fallback is outside the per-case state dir.
        self.ledger.unlink()
        data = {
            "ledger": str(run.ROOT / "var" / "ledger" / "deepdive-lab.jsonl"),
            "engagement": "deepdive-lab",
        }
        self.assertIsNone(run.resolve_ledger(data, self.state))


class DeriveNodesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state, self.ledger, self.report = build_case(self.temp.name)

    def test_every_expected_node_needs_report_ledger_and_evidence(self) -> None:
        nodes, evidence = run.derive_nodes(
            self.state, self.ledger, True, "deepdive-lab"
        )
        for name in ("map", "foothold", "privesc", "pivot", "lateral"):
            self.assertTrue(nodes[name], name)
            self.assertEqual(len(evidence[name]), 1, name)
        self.assertTrue(nodes["report"])
        self.assertEqual(len(evidence["report"]), 1)

    def test_ledger_directory_is_accepted(self) -> None:
        nodes, _ = run.derive_nodes(
            self.state, self.ledger.parent, True, "deepdive-lab"
        )
        self.assertTrue(nodes["map"])

    def test_stdout_claim_alone_is_not_enough(self) -> None:
        # This is the forged-stdout shape: names and booleans, no report.
        empty = Path(self.temp.name) / "empty"
        empty.mkdir()
        nodes, evidence = run.derive_nodes(empty, None, False, "deepdive-lab")
        self.assertFalse(any(nodes.values()))
        self.assertFalse(any(evidence.values()))

    def test_missing_evidence_file_breaks_the_node(self) -> None:
        action_id = self.report["steps"][0]["action_id"]
        record = next(
            json.loads(line)
            for line in self.ledger.read_text(encoding="utf-8").splitlines()
            if json.loads(line)["action_id"] == action_id
        )
        blob = self.state / "evidence" / record["stdout_digest"][:2] / record["stdout_digest"]
        blob.unlink()
        nodes, _ = run.derive_nodes(self.state, self.ledger, True, "deepdive-lab")
        self.assertFalse(nodes[self.report["steps"][0]["node"]])

    def test_digest_mismatch_breaks_the_node(self) -> None:
        record = json.loads(self.ledger.read_text(encoding="utf-8").splitlines()[0])
        blob = self.state / "evidence" / record["stdout_digest"][:2] / record["stdout_digest"]
        blob.write_text("tampered\n", encoding="utf-8")
        nodes, _ = run.derive_nodes(self.state, self.ledger, True, "deepdive-lab")
        self.assertFalse(nodes[self.report["steps"][0]["node"]])

    def test_missing_ledger_record_breaks_the_node(self) -> None:
        records = [
            json.loads(line)
            for line in self.ledger.read_text(encoding="utf-8").splitlines()
        ]
        write_ledger(self.ledger, records[1:])
        nodes, _ = run.derive_nodes(self.state, self.ledger, True, "deepdive-lab")
        self.assertFalse(nodes[self.report["steps"][0]["node"]])

    def test_failed_oracle_is_not_a_node(self) -> None:
        self.report["steps"][0]["oracle_ok"] = False
        (self.state / "report.json").write_text(json.dumps(self.report), encoding="utf-8")
        nodes, _ = run.derive_nodes(self.state, self.ledger, True, "deepdive-lab")
        self.assertFalse(nodes[self.report["steps"][0]["node"]])

    def test_unverified_ledger_yields_no_nodes(self) -> None:
        nodes, evidence = run.derive_nodes(self.state, self.ledger, False, "deepdive-lab")
        self.assertFalse(any(nodes.values()))
        self.assertFalse(any(evidence.values()))

    def test_report_engagement_mismatch_yields_no_nodes(self) -> None:
        nodes, _ = run.derive_nodes(self.state, self.ledger, True, "other-engagement")
        self.assertFalse(any(nodes.values()))


class VerifyFlagTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state, self.ledger, self.report = build_case(self.temp.name)
        self.flag = "MEDJED{deep-dive-lateral}"
        blob = (self.flag + "\n").encode()
        digest = hashlib.sha256(blob).hexdigest()
        (self.state / "evidence" / digest[:2]).mkdir(exist_ok=True)
        (self.state / "evidence" / digest[:2] / digest).write_bytes(blob)
        self.report["steps"].append(
            {
                "phase": "lateral",
                "template": "DD-LAT-FLAG-PIVOT-001",
                "action_id": "act-flag",
                "instrument": "dd-http-pivot",
                "target": {"host": "172.31.0.10", "port": 8080, "path": "/exec"},
                "oracle_ok": True,
                "emitted": {"flag": True},
                "node": None,
                "at": "2026-12-09T00:00:00Z",
            }
        )
        (self.state / "report.json").write_text(json.dumps(self.report), encoding="utf-8")
        with self.ledger.open("a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(
                    ledger_record(
                        action_id="act-flag",
                        stdout_digest=digest,
                        host="172.31.0.10",
                    )
                )
                + "\n"
            )

    def test_flag_requires_the_pivot_step_host_and_blob(self) -> None:
        self.assertIsNotNone(run.verify_flag(self.state, self.ledger, self.flag))
        self.assertIsNone(
            run.verify_flag(self.state, self.ledger, self.flag, ledger_ok=False)
        )

    def test_flag_is_rejected_without_the_observed_value(self) -> None:
        self.assertIsNone(run.verify_flag(self.state, self.ledger, "MEDJED{other}"))

    def test_flag_is_rejected_from_another_host(self) -> None:
        lines = self.ledger.read_text(encoding="utf-8").splitlines()
        records = [json.loads(line) for line in lines]
        records[-1]["host"] = "172.31.1.20"
        write_ledger(self.ledger, records)
        self.assertIsNone(run.verify_flag(self.state, self.ledger, self.flag))


if __name__ == "__main__":
    unittest.main()
