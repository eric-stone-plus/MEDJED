"""Template loader, corpus and evaluator tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from medjed_deepdive.templates import (
    ExtractSpec,
    Template,
    TemplateError,
    apply_extract,
    evaluate,
    evaluate_why,
    load_templates,
)

from .support import INSTRUMENTS, RULES, base_template, write_rule


def make_template(when: dict) -> Template:
    return Template(
        id="DD-TEST-001",
        name="test",
        phase="map",
        severity="info",
        tags=("test",),
        oracle="test",
        when=when,
        actions=(),
        extract=(),
        emit={},
        node=None,
    )


class CorpusTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.templates = load_templates(RULES, INSTRUMENTS)

    def test_corpus_is_large_enough_for_every_phase(self) -> None:
        self.assertGreaterEqual(len(self.templates), 30)
        phases = {template.phase for template in self.templates}
        self.assertEqual(phases, {"map", "access", "escalate", "pivot", "lateral"})
        counts = {
            phase: sum(1 for template in self.templates if template.phase == phase)
            for phase in phases
        }
        self.assertGreaterEqual(counts["map"], 3)
        self.assertGreaterEqual(counts["access"], 5)
        self.assertGreaterEqual(counts["escalate"], 12)
        self.assertGreaterEqual(counts["pivot"], 4)
        self.assertGreaterEqual(counts["lateral"], 5)

    def test_required_lab_payloads_are_exact(self) -> None:
        # Each value is the whole ?cmd= query string for dd-http-privesc,
        # which renders it through `curl --get --data-urlencode`; it is not a
        # shell command line executed by the engine.
        by_id = {template.id: template for template in self.templates}
        expected = {
            "DD-ESC-SUID-FIND-001": "cmd=/usr/local/bin/find /tmp -maxdepth 0 -exec id \\;",
            "DD-ESC-SUID-BASH-001": "cmd=/usr/local/bin/bash -p -c id",
            "DD-ESC-SUDO-FIND-001": "cmd=sudo -n /usr/bin/find /tmp -maxdepth 0 -exec id \\;",
        }
        for template_id, command in expected.items():
            action = by_id[template_id].actions[0]
            self.assertEqual(action.instrument, "dd-http-privesc", template_id)
            self.assertEqual(action.params["command"], command, template_id)

    def test_http_privesc_templates_send_the_lab_query_parameter(self) -> None:
        # The lab's /exec endpoint reads ?cmd=<shell>; dd-http-privesc renders
        # the value through `curl --get --data-urlencode`, so the template must
        # supply the whole query value, exactly as dd-http-flag does.
        manifest = json.loads((INSTRUMENTS / "dd-http-privesc.json").read_text())
        self.assertIn("--data-urlencode", manifest["argv"])
        self.assertIn("{command}", manifest["argv"])
        privesc = [
            (template, action)
            for template in self.templates
            for action in template.actions
            if action.instrument == "dd-http-privesc"
        ]
        self.assertGreaterEqual(len(privesc), 12)
        for template, action in privesc:
            command = action.params.get("command", "")
            self.assertIsInstance(command, str, template.id)
            self.assertRegex(command, r"^cmd=\S", template.id)

    def test_gtfobins_templates_carry_tags_and_references(self) -> None:
        gtfobins = [t for t in self.templates if "gtfobins" in t.tags]
        self.assertGreaterEqual(len(gtfobins), 12)
        for template in gtfobins:
            self.assertTrue(
                any("gtfobins.github.io" in reference for reference in template.references),
                template.id,
            )

    def test_suid_and_sudo_templates_match_the_host_facts(self) -> None:
        def leaves(node: dict) -> list[dict]:
            if "all" in node:
                return [leaf for child in node["all"] for leaf in leaves(child)]
            if "any" in node:
                return [leaf for child in node["any"] for leaf in leaves(child)]
            if "not" in node:
                return leaves(node["not"])
            return [node]

        for template in self.templates:
            if "gtfobins" not in template.tags:
                continue
            facts = leaves(template.when)
            if "suid" in template.tags:
                self.assertTrue(
                    any(
                        leaf["fact"] == "host.suid"
                        and leaf["op"] == "contains"
                        and leaf["value"].startswith("/")
                        for leaf in facts
                    ),
                    template.id,
                )
            if "sudo" in template.tags:
                self.assertTrue(
                    any(
                        leaf["fact"] == "host.sudo"
                        and leaf["op"] == "contains"
                        and leaf["value"].startswith("/")
                        for leaf in facts
                    ),
                    template.id,
                )


class LoaderRejectionTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.rules = Path(self.temp.name) / "rules"
        self.rules.mkdir()

    def load(self, template: dict, name: str = "rule") -> list[Template]:
        write_rule(self.rules, name, template)
        return load_templates(self.rules, INSTRUMENTS)

    def test_unknown_field_is_rejected(self) -> None:
        template = base_template()
        template["bogus"] = 1
        with self.assertRaisesRegex(TemplateError, "unknown field"):
            self.load(template)

    def test_unknown_phase_is_rejected(self) -> None:
        with self.assertRaisesRegex(TemplateError, "phase"):
            self.load(base_template(phase="recon"))

    def test_missing_oracle_is_rejected(self) -> None:
        template = base_template()
        del template["oracle"]
        with self.assertRaisesRegex(TemplateError, "oracle"):
            self.load(template)

    def test_invalid_regex_is_rejected(self) -> None:
        with self.assertRaisesRegex(TemplateError, "regular expression"):
            self.load(base_template(extract=[{"name": "bad", "from": "stdout", "regex": "("}]))

    def test_undeclared_placeholder_is_rejected(self) -> None:
        template = base_template(
            actions=[
                {
                    "instrument": "dd-http-enum",
                    "kind": "credential",
                    "target": "{host}",
                    "params": {"command": "echo {not_a_fact}"},
                }
            ]
        )
        with self.assertRaisesRegex(TemplateError, "unknown placeholder"):
            self.load(template)

    def test_unknown_instrument_is_rejected(self) -> None:
        template = base_template(
            actions=[{"instrument": "dd-nope", "kind": "scan", "target": "{host}"}]
        )
        with self.assertRaisesRegex(TemplateError, "registry"):
            self.load(template)

    def test_kind_not_served_by_instrument_is_rejected(self) -> None:
        template = base_template(
            actions=[{"instrument": "dd-nmap-discover", "kind": "probe", "target": "{host}"}]
        )
        with self.assertRaisesRegex(TemplateError, "does not serve kind"):
            self.load(template)

    def test_multiple_actions_are_rejected(self) -> None:
        action = {"instrument": "dd-nmap-discover", "kind": "scan", "target": "{host}"}
        with self.assertRaisesRegex(TemplateError, "exactly one action"):
            self.load(base_template(actions=[action, action]))

    def test_duplicate_extract_names_are_rejected(self) -> None:
        extract = [{"name": "same", "from": "stdout", "regex": "x"}] * 2
        with self.assertRaisesRegex(TemplateError, "duplicate name"):
            self.load(base_template(extract=extract))

    def test_unknown_emit_field_is_rejected(self) -> None:
        with self.assertRaisesRegex(TemplateError, "unknown field"):
            self.load(base_template(emit={"host": {"shell": "/bin/sh"}}))

    def test_oversized_command_is_rejected(self) -> None:
        template = base_template(
            actions=[
                {
                    "instrument": "dd-http-enum",
                    "kind": "credential",
                    "target": "{host}",
                    "params": {"command": "x" * 1025},
                }
            ]
        )
        with self.assertRaisesRegex(TemplateError, "longer than"):
            self.load(template)

    def test_duplicate_template_ids_are_rejected(self) -> None:
        write_rule(self.rules, "one", base_template())
        write_rule(self.rules, "two", base_template())
        with self.assertRaisesRegex(TemplateError, "duplicate template id"):
            load_templates(self.rules, INSTRUMENTS)


class WhenEvaluatorTest(unittest.TestCase):
    def test_every_operator(self) -> None:
        facts = {
            "text": "uid=0(root)",
            "number": 3,
            "flag": True,
            "items": ["/usr/local/bin/find", "/usr/bin/find"],
            "missing": None,
        }
        cases = [
            ({"fact": "number", "op": "eq", "value": 3}, True),
            ({"fact": "number", "op": "ne", "value": 4}, True),
            ({"fact": "text", "op": "contains", "value": "root"}, True),
            ({"fact": "items", "op": "contains", "value": "/usr/bin/find"}, True),
            ({"fact": "text", "op": "matches", "value": r"uid=0\(root\)"}, True),
            ({"fact": "number", "op": "in", "value": [1, 2, 3]}, True),
            ({"fact": "number", "op": "gt", "value": 2}, True),
            ({"fact": "number", "op": "lt", "value": 2}, False),
            ({"fact": "missing", "op": "exists", "value": False}, True),
            ({"fact": "missing", "op": "exists", "value": True}, False),
            ({"fact": "flag", "op": "eq", "value": True}, True),
        ]
        for when, expected in cases:
            with self.subTest(when=when):
                self.assertIs(evaluate(make_template(when), facts), expected)

    def test_boolean_tree_and_why(self) -> None:
        when = {
            "all": [
                {"fact": "number", "op": "gt", "value": 1},
                {"any": [
                    {"fact": "text", "op": "contains", "value": "root"},
                    {"fact": "text", "op": "contains", "value": "nobody"},
                ]},
                {"not": {"fact": "flag", "op": "eq", "value": False}},
            ]
        }
        template = make_template(when)
        facts = {"number": 3, "text": "uid=0(root)", "flag": True}
        self.assertTrue(evaluate(template, facts))
        ok, why = evaluate_why(template, facts)
        self.assertTrue(ok)
        self.assertIn("number gt 1", why)
        self.assertIn("text contains root", why)

    def test_empty_tree_is_rejected_by_the_loader(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        rules = Path(temp.name)
        write_rule(rules, "rule", base_template(when={"all": []}))
        with self.assertRaisesRegex(TemplateError, "must not be empty"):
            load_templates(rules, INSTRUMENTS)


class ExtractTest(unittest.TestCase):
    def test_named_groups_are_available(self) -> None:
        template = make_template({"fact": "x", "op": "exists", "value": False})
        template = Template(
            **{**template.__dict__, "extract": (
                ExtractSpec(
                    name="identity",
                    source="stdout",
                    regex=r"uid=(?P<uid>\d+)\((?P<user>[^)]+)\)",
                ),
            )}
        )
        values, ok = apply_extract(template, "uid=0(root) gid=0(root)", "")
        self.assertTrue(ok)
        self.assertEqual(values["identity"], "uid=0(root)")
        self.assertEqual(values["uid"], "0")
        self.assertEqual(values["user"], "root")

    def test_all_collects_every_match(self) -> None:
        template = Template(
            id="DD-TEST-002",
            name="test",
            phase="map",
            severity="info",
            tags=("test",),
            oracle="test",
            when={"fact": "x", "op": "exists", "value": False},
            actions=(),
            extract=(
                ExtractSpec(name="paths", source="stdout", regex=r"(?m)^(?P<path>/\S+)$", all=True),
            ),
            emit={},
            node=None,
        )
        values, ok = apply_extract(template, "/usr/local/bin/find\n/usr/local/bin/bash\n", "")
        self.assertTrue(ok)
        self.assertEqual(values["paths"], ["/usr/local/bin/find", "/usr/local/bin/bash"])
        self.assertEqual(values["path"], ["/usr/local/bin/find", "/usr/local/bin/bash"])

    def test_failed_extract_is_reported(self) -> None:
        template = Template(
            id="DD-TEST-003",
            name="test",
            phase="map",
            severity="info",
            tags=("test",),
            oracle="test",
            when={"fact": "x", "op": "exists", "value": False},
            actions=(),
            extract=(ExtractSpec(name="root", source="stdout", regex=r"uid=0\(root\)"),),
            emit={},
            node=None,
        )
        values, ok = apply_extract(template, "uid=33(www-data)", "")
        self.assertFalse(ok)
        self.assertEqual(values, {})


if __name__ == "__main__":
    unittest.main()
