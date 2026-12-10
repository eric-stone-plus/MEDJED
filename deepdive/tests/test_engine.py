"""Engine phase machine, oracle, state, advise and budget tests."""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
import unittest
from pathlib import Path

from medjed_deepdive.engine import Engine, EngineError, expand_target
from medjed_deepdive.kernel import KernelError
from medjed_deepdive.models import Host, Session, Topology
from medjed_deepdive.templates import Template

from .support import (
    INSTRUMENTS,
    RULES,
    base_template,
    clear_fake_mode,
    engine,
    set_fake_mode,
    write_rule,
)

ACTION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")


class PlanTest(unittest.TestCase):
    def test_dry_run_plans_without_a_kernel_or_writes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            planned = engine(root, dry_run=True, with_kernel=False).run()
            self.assertTrue(planned["dry_run"])
            self.assertGreaterEqual(planned["planned_actions"], 1)
            self.assertFalse((root / "state").exists())

    def test_plan_respects_the_global_action_budget(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            planned = engine(
                Path(directory),
                target="172.31.0.0/30",
                dry_run=True,
                with_kernel=False,
                max_actions=1,
            ).run()
            self.assertEqual(planned["planned_actions"], 1)
            self.assertEqual(len(planned["actions"]), 1)

    def test_action_ids_are_deterministic_and_kernel_safe(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            first = engine(Path(directory), dry_run=True, with_kernel=False).run()
            second = engine(Path(directory), dry_run=True, with_kernel=False).run()
            self.assertEqual(first["actions"], second["actions"])
            for action in first["actions"]:
                self.assertRegex(action["action_id"], ACTION_ID_RE)
                self.assertLessEqual(len(action["action_id"]), 64)

    def test_target_mismatch_with_existing_state_is_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            machine = engine(root, target="172.31.0.10", dry_run=True, with_kernel=False)
            machine._seed_target()
            machine.store.save(machine.topology)
            other = engine(root, target="172.31.0.11", dry_run=True, with_kernel=False)
            with self.assertRaisesRegex(EngineError, "does not match"):
                other.run()

    def test_expand_target_bounds_the_candidate_list(self) -> None:
        network, addresses = expand_target("172.31.0.0/30", 1)
        self.assertEqual(str(network), "172.31.0.0/30")
        self.assertEqual(addresses, ["172.31.0.1"])
        network, addresses = expand_target("172.31.0.10/31", 10)
        self.assertEqual(addresses, ["172.31.0.10"])


class FullChainTest(unittest.TestCase):
    def run_chain(self, directory: Path, **options):
        return engine(directory, **options)

    def test_full_chain_reaches_every_benchmark_node_and_flag(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            machine = self.run_chain(root)
            report = machine.run()
            self.assertEqual(
                report["nodes"],
                {
                    "map": True,
                    "foothold": True,
                    "privesc": True,
                    "pivot": True,
                    "lateral": True,
                    "report": True,
                },
            )
            self.assertIn("MEDJED{deep-dive-lateral}", report["flags"])
            self.assertEqual(report["stop_reason"], "no_template")
            self.assertGreater(report["actions"], 10)
            self.assertTrue(report["ledger"])
            self.assertTrue(report["evidence"])

    def test_escalation_keeps_the_foothold_node(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rules = root / "rules"
            rules.mkdir()
            machine = engine(root, rules=rules, dry_run=True, with_kernel=False)
            host = Host(id="host-1", ip="172.31.0.10")
            session = Session(
                id="sess-user",
                host="172.31.0.10",
                port=8080,
                user="www-data",
                uid="33",
                privilege="user",
            )
            machine.topology.hosts.append(host)
            machine.topology.sessions.append(session)
            from medjed_deepdive.engine import Binding

            template = Template(
                id="DD-TEST-ESCALATE-001",
                name="test escalate",
                phase="escalate",
                severity="high",
                tags=("test",),
                oracle="uid=0",
                when={"fact": "session.privilege", "op": "eq", "value": "user"},
                actions=(),
                extract=(),
                emit={"session": {"privilege": "root"}},
                node="privesc",
            )
            machine._apply_emit(
                template,
                Binding("session", f"session:{session.id}", host=host, session=session),
                {},
            )
            nodes = {node.name: node.reached for node in machine.topology.nodes()}
            self.assertTrue(nodes["foothold"])
            self.assertTrue(nodes["privesc"])
            self.assertEqual(session.privilege, "user")
            self.assertEqual(len(machine.topology.sessions), 2)
            self.assertEqual(machine.topology.sessions[1].parent, session.id)

    def test_steps_have_oracle_state_and_no_raw_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report = self.run_chain(Path(directory)).run()
            self.assertTrue(report["steps"])
            for step in report["steps"]:
                self.assertIsInstance(step["oracle_ok"], bool)
                self.assertEqual(
                    set(step),
                    {"phase", "template", "action_id", "instrument", "target", "oracle_ok", "emitted", "node", "at"},
                )
                self.assertNotIn("stdout", step)
                self.assertNotIn("stderr", step)
                self.assertNotIn("params", step)

    def test_node_detail_carries_action_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report = self.run_chain(Path(directory)).run()
            detail = {item["name"]: item for item in report["node_detail"]}
            self.assertEqual(set(detail), set(report["nodes"]))
            for name, item in detail.items():
                self.assertIsInstance(item["reached"], bool)
                self.assertIn("evidence", item)
            for name in ("map", "foothold", "privesc", "pivot", "lateral"):
                self.assertTrue(detail[name]["reached"], name)
                self.assertTrue(detail[name]["evidence"], name)
            self.assertEqual(detail["report"]["evidence"], ["report.json"])

    def test_credential_value_never_reaches_state_or_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            machine = self.run_chain(root)
            report = machine.run()
            state_text = (root / "state" / "state.json").read_text(encoding="utf-8")
            report_text = (root / "state" / "report.json").read_text(encoding="utf-8")
            self.assertNotIn("victim-token", state_text)
            self.assertNotIn("victim-token", report_text)
            self.assertNotIn("victim-token", json.dumps(report))
            self.assertIn("creds/", state_text)

    def test_state_and_credential_files_are_private(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            machine = self.run_chain(root)
            machine.run()
            state = root / "state" / "state.json"
            self.assertEqual(stat.S_IMODE(state.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((root / "state").stat().st_mode), 0o700)
            for credential in machine.topology.credentials:
                self.assertEqual(stat.S_IMODE(Path(credential.path).stat().st_mode), 0o600)

    def test_resume_does_not_repeat_executed_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first = self.run_chain(root)
            first_report = first.run()
            second = self.run_chain(root)
            second_report = second.run()
            self.assertEqual(second_report["actions"], first_report["actions"])
            self.assertEqual(len(second_report["steps"]), len(first_report["steps"]))
            self.assertEqual(second_report["stop_reason"], "no_template")

    def test_budget_stops_the_run(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report = self.run_chain(Path(directory), max_actions=2).run()
            self.assertLessEqual(report["actions"], 2)
            self.assertEqual(report["stop_reason"], "budget")

    def test_zero_cycles_stops_before_any_action(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report = self.run_chain(Path(directory), max_cycles=0).run()
            self.assertEqual(report["actions"], 0)
            self.assertEqual(report["stop_reason"], "max_cycles")


class DenialTest(unittest.TestCase):
    def tearDown(self) -> None:
        clear_fake_mode()

    def test_kernel_denial_is_recorded_and_stops_the_run(self) -> None:
        set_fake_mode("deny")
        with tempfile.TemporaryDirectory() as directory:
            machine = engine(Path(directory))
            report = machine.run()
            self.assertEqual(machine.denied_exit_code, 3)
            self.assertEqual(report["stop_reason"], "denied")
            self.assertEqual(len(report["denials"]), 1)
            self.assertEqual(report["denials"][0]["verdict"], "deny")
            self.assertEqual(report["actions"], 0)

    def test_kernel_approval_is_recorded_as_exit_four(self) -> None:
        set_fake_mode("approval")
        with tempfile.TemporaryDirectory() as directory:
            machine = engine(Path(directory))
            report = machine.run()
            self.assertEqual(machine.denied_exit_code, 4)
            self.assertEqual(report["stop_reason"], "denied")
            self.assertEqual(report["denials"][0]["verdict"], "require_approval")

    def test_instrument_failure_is_an_oracle_miss_not_a_kernel_error(self) -> None:
        set_fake_mode("instrument-fail")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            rules = root / "rules"
            write_rule(rules, "probe", base_template())
            report = engine(root, rules=rules).run()
            self.assertEqual(report["actions"], 1)
            self.assertFalse(report["steps"][0]["oracle_ok"])
            self.assertEqual(report["stop_reason"], "target_unreachable")

    def test_unparseable_kernel_output_is_a_kernel_error(self) -> None:
        set_fake_mode("garbage")
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(KernelError):
                engine(Path(directory)).run()


class AdviseTest(unittest.TestCase):
    def test_advise_is_read_only_and_lists_matching_templates(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            machine = engine(root, max_actions=1)
            machine.run()
            state = root / "state" / "state.json"
            before = state.stat().st_mtime_ns
            advised = engine(root).advise(limit=50)
            after = state.stat().st_mtime_ns
            self.assertEqual(before, after)
            self.assertTrue(advised)
            ids = {entry["id"] for entry in advised}
            self.assertIn("DD-MAP-NMAP-SERVICES-001", ids)
            self.assertNotIn("DD-ACC-ACTUATOR-001", ids)
            for entry in advised:
                self.assertEqual(
                    set(entry),
                    {"id", "phase", "name", "why", "action", "oracle", "node"},
                )
                self.assertTrue(entry["why"])
                self.assertIn("id", entry["action"])

    def test_advise_never_contains_a_credential_value(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            machine = engine(root)
            machine.run()
            advised = machine.advise(limit=100)
            self.assertNotIn("victim-token", json.dumps(advised))

    def test_read_only_render_keeps_the_credential_placeholder(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            machine = engine(Path(directory))
            machine.run()
            template = next(
                item for item in machine.templates if item.id == "DD-LAT-TOKEN-EXEC-001"
            )
            binding = next(
                item for item in machine.bindings("lateral") if item.credential is not None
            )
            action = machine.render_action(
                template, template.actions[0], binding, substitute_credentials=False
            )
            command = action["params"]["command"]
            self.assertIn("{credential.value}", command)
            self.assertNotIn("victim-token", json.dumps(action))


class StoreTest(unittest.TestCase):
    def test_unknown_state_fields_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_dir = root / "state"
            state_dir.mkdir()
            (state_dir / "state.json").write_text(
                json.dumps({"schema": 1, "engagement": "range-lab", "unknown": True}),
                encoding="utf-8",
            )
            with self.assertRaises(EngineError):
                engine(root).run()

    def test_topology_defaults_are_valid(self) -> None:
        self.assertEqual(Topology().schema, 1)


if __name__ == "__main__":
    unittest.main()
