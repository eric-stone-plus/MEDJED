"""Rule corpus contract: strict schema, fact evaluation, typed action rendering."""

import copy
import json
import tempfile
import unittest
from pathlib import Path

from medjed_recon.models import Asset
from medjed_recon.rules import (
    ActionSpec,
    Rule,
    RuleError,
    evaluate,
    load_rules,
    render_actions,
)


def rule_doc(**overrides):
    doc = {
        "id": "R-TEST-001",
        "name": "Test rule",
        "category": "scan",
        "when": {"all": [{"fact": "status", "op": "eq", "value": 200}]},
        "then": {
            "hypothesis": "Scan the live endpoint",
            "actions": [
                {
                    "instrument": "nuclei",
                    "kind": "scan",
                    "params": {"severity": "high", "user_agent": "{ua}"},
                    "target": "{url}",
                    "timeout": 900,
                    "requires": ["ua"],
                }
            ],
            "priority": {"impact": 0.4, "cost": 0.5},
        },
    }
    merged = copy.deepcopy(doc)
    merged.update(overrides)
    return merged


def write_rule(directory: Path, name: str, doc) -> Path:
    path = directory / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def load_one(doc) -> Rule:
    with tempfile.TemporaryDirectory() as tmp:
        write_rule(Path(tmp), "rule.json", doc)
        rules = load_rules(tmp)
    assert len(rules) == 1
    return rules[0]


def rule_with_when(when) -> Rule:
    doc = rule_doc()
    doc["when"] = when
    return load_one(doc)


class LoaderTests(unittest.TestCase):
    def test_loads_a_valid_rule(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            write_rule(Path(tmp), "rule.json", rule_doc())
            rules = load_rules(tmp)

        self.assertEqual(len(rules), 1)
        rule = rules[0]
        self.assertEqual(rule.id, "R-TEST-001")
        self.assertEqual(rule.name, "Test rule")
        self.assertEqual(rule.category, "scan")
        self.assertEqual(rule.hypothesis, "Scan the live endpoint")
        self.assertAlmostEqual(rule.impact, 0.4)
        self.assertAlmostEqual(rule.cost, 0.5)
        self.assertEqual(len(rule.actions), 1)
        action = rule.actions[0]
        self.assertIsInstance(action, ActionSpec)
        self.assertEqual(action.instrument, "nuclei")
        self.assertEqual(action.kind, "scan")
        self.assertEqual(action.target, "{url}")
        self.assertEqual(action.timeout, 900)
        self.assertEqual(action.requires, ("ua",))

    def test_rule_to_dict_reloads(self) -> None:
        rule = load_one(rule_doc())
        with tempfile.TemporaryDirectory() as tmp:
            write_rule(Path(tmp), "rule.json", rule.to_dict())
            restored = load_rules(tmp)[0]
        self.assertEqual(restored.id, rule.id)
        self.assertEqual(restored.when, rule.when)
        self.assertEqual(restored.actions, rule.actions)
        self.assertEqual(restored.impact, rule.impact)
        self.assertEqual(restored.cost, rule.cost)

    def test_missing_rules_directory_is_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(load_rules(Path(tmp) / "absent"), [])

    def test_non_json_files_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "README.md").write_text("not a rule", encoding="utf-8")
            write_rule(Path(tmp), "rule.json", rule_doc())
            self.assertEqual(len(load_rules(tmp)), 1)

    def test_rule_error_names_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            write_rule(Path(tmp), "broken.json", {"id": "R-BROKEN"})
            with self.assertRaises(RuleError) as caught:
                load_rules(tmp)
            self.assertIn("broken.json", str(caught.exception))

    def test_unknown_top_level_field_is_refused(self) -> None:
        doc = rule_doc()
        doc["surprise"] = True
        with self.assertRaises(RuleError):
            load_one(doc)

    def test_unknown_then_field_is_refused(self) -> None:
        doc = rule_doc()
        doc["then"]["detection_risk"] = "low"
        with self.assertRaises(RuleError):
            load_one(doc)

    def test_unknown_priority_field_is_refused(self) -> None:
        doc = rule_doc()
        doc["then"]["priority"]["noise"] = 1
        with self.assertRaises(RuleError):
            load_one(doc)

    def test_unknown_action_field_is_refused(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["cmd"] = "nuclei -u {url}"
        with self.assertRaises(RuleError):
            load_one(doc)

    def test_duplicate_ids_are_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            write_rule(Path(tmp), "a.json", rule_doc())
            write_rule(Path(tmp), "b.json", rule_doc())
            with self.assertRaises(RuleError) as caught:
                load_rules(tmp)
            self.assertIn("R-TEST-001", str(caught.exception))

    def test_bad_category_is_refused(self) -> None:
        with self.assertRaises(RuleError):
            load_one(rule_doc(category="misc"))

    def test_no_actions_is_refused(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"] = []
        with self.assertRaises(RuleError):
            load_one(doc)

    def test_impact_and_cost_must_be_unit_interval(self) -> None:
        for impact, cost in ((1.1, 0.5), (-0.1, 0.5), (0.5, 1.1), (0.5, -0.1), ("high", 0.5)):
            with self.subTest(impact=impact, cost=cost):
                doc = rule_doc()
                doc["then"]["priority"] = {"impact": impact, "cost": cost}
                with self.assertRaises(RuleError):
                    load_one(doc)

    def test_unknown_op_is_refused(self) -> None:
        with self.assertRaises(RuleError):
            rule_with_when({"fact": "x", "op": "approximately", "value": 1})

    def test_numeric_op_requires_a_numeric_threshold(self) -> None:
        with self.assertRaises(RuleError):
            rule_with_when({"fact": "x", "op": "gt", "value": "2"})

    def test_invalid_regex_is_refused_at_load(self) -> None:
        with self.assertRaises(RuleError):
            rule_with_when({"fact": "url", "op": "matches", "value": "["})

    def test_empty_all_is_refused(self) -> None:
        with self.assertRaises(RuleError):
            rule_with_when({"all": []})

    def test_empty_any_is_refused(self) -> None:
        with self.assertRaises(RuleError):
            rule_with_when({"any": []})

    def test_expression_cannot_mix_all_and_fact(self) -> None:
        with self.assertRaises(RuleError):
            rule_with_when({"all": [{"fact": "x", "op": "eq", "value": 1}], "fact": "x"})

    def test_not_expression_is_refused(self) -> None:
        with self.assertRaises(RuleError):
            rule_with_when({"not": {"fact": "x", "op": "eq", "value": 1}})

    def test_requires_must_be_unique_strings(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["requires"] = ["ua", "ua"]
        with self.assertRaises(RuleError):
            load_one(doc)

    def test_timeout_must_be_positive_integer(self) -> None:
        for value in (0, -1, 1.5, True, "900"):
            with self.subTest(value=value):
                doc = rule_doc()
                doc["then"]["actions"][0]["timeout"] = value
                with self.assertRaises(RuleError):
                    load_one(doc)

    def test_unknown_target_placeholder_is_refused(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["target"] = "{bogus}"
        with self.assertRaises(RuleError):
            load_one(doc)

    def test_unmatched_brace_in_target_is_refused(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["target"] = "{url"
        with self.assertRaises(RuleError):
            load_one(doc)

    def test_param_placeholder_must_be_builtin_or_required(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["params"] = {"header": "{ua}"}
        doc["then"]["actions"][0]["requires"] = []
        with self.assertRaises(RuleError):
            load_one(doc)

    def test_literal_json_braces_in_params_are_allowed(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["params"] = {"body": '{"a": 1}', "user_agent": "{ua}"}
        self.assertEqual(load_one(doc).actions[0].params["body"], '{"a": 1}')

    def test_unknown_action_kind_is_refused(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["kind"] = "browse"
        with self.assertRaises(RuleError):
            load_one(doc)


class InstrumentRegistryTests(unittest.TestCase):
    INSTRUMENTS = {
        "nuclei": {
            "name": "nuclei",
            "kinds": ["scan"],
            "params": {
                "severity": {"kind": "string"},
                "rate": {"kind": "int", "required": True},
                "user_agent": {"kind": "string"},
            },
        }
    }

    def load(self, doc):
        with tempfile.TemporaryDirectory() as tmp:
            write_rule(Path(tmp), "rule.json", doc)
            return load_rules(tmp, instruments=self.INSTRUMENTS)

    def test_known_instrument_and_params_load(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["params"] = {"severity": "high", "rate": 5, "user_agent": "{ua}"}
        self.assertEqual(len(self.load(doc)), 1)

    def test_unknown_instrument_is_refused(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["instrument"] = "nmap"
        with self.assertRaises(RuleError):
            self.load(doc)

    def test_kind_not_served_by_instrument_is_refused(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["kind"] = "probe"
        with self.assertRaises(RuleError):
            self.load(doc)

    def test_unknown_parameter_is_refused(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["params"] = {"bogus": "x", "user_agent": "{ua}"}
        with self.assertRaises(RuleError):
            self.load(doc)

    def test_missing_required_parameter_is_refused(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["params"] = {"severity": "high", "user_agent": "{ua}"}
        with self.assertRaises(RuleError):
            self.load(doc)


class EvaluationTests(unittest.TestCase):
    def test_eq_false_is_true_when_the_fact_is_absent(self) -> None:
        rule = rule_with_when({"fact": "host_nmapped", "op": "eq", "value": False})
        self.assertTrue(evaluate(rule, {}))
        self.assertFalse(evaluate(rule, {"host_nmapped": True}))
        self.assertTrue(evaluate(rule, {"host_nmapped": False}))

    def test_eq_true_is_false_when_the_fact_is_absent(self) -> None:
        rule = rule_with_when({"fact": "host_nmapped", "op": "eq", "value": True})
        self.assertFalse(evaluate(rule, {}))

    def test_ne_of_false_is_false_when_the_fact_is_absent(self) -> None:
        rule = rule_with_when({"fact": "host_nmapped", "op": "ne", "value": False})
        self.assertFalse(evaluate(rule, {}))

    def test_contains_handles_strings_lists_and_missing_facts(self) -> None:
        string_rule = rule_with_when({"fact": "body", "op": "contains", "value": "root:"})
        list_rule = rule_with_when({"fact": "tech", "op": "contains", "value": "nginx"})
        self.assertTrue(evaluate(string_rule, {"body": "root:x:0:0"}))
        self.assertFalse(evaluate(string_rule, {}))
        self.assertTrue(evaluate(list_rule, {"tech": ["nginx", "php"]}))
        self.assertFalse(evaluate(list_rule, {"tech": ["apache"]}))

    def test_not_contains_is_true_for_a_missing_fact(self) -> None:
        rule = rule_with_when({"fact": "body", "op": "not_contains", "value": "root:"})
        self.assertTrue(evaluate(rule, {}))
        self.assertFalse(evaluate(rule, {"body": "root:x"}))

    def test_matches_uses_search_semantics(self) -> None:
        rule = rule_with_when({"fact": "url", "op": "matches", "value": r"^https://.*/admin"})
        self.assertTrue(evaluate(rule, {"url": "https://example.test/admin"}))
        self.assertFalse(evaluate(rule, {"url": "http://example.test/admin"}))

    def test_in_membership(self) -> None:
        rule = rule_with_when({"fact": "status", "op": "in", "value": [200, 301, 302]})
        self.assertTrue(evaluate(rule, {"status": 301}))
        self.assertFalse(evaluate(rule, {"status": 404}))
        self.assertFalse(evaluate(rule, {}))

    def test_exists_checks_presence(self) -> None:
        present = rule_with_when({"fact": "token", "op": "exists"})
        absent = rule_with_when({"fact": "token", "op": "exists", "value": False})
        self.assertTrue(evaluate(present, {"token": "abc"}))
        self.assertTrue(evaluate(present, {"token": ""}))
        self.assertFalse(evaluate(present, {}))
        self.assertFalse(evaluate(present, {"token": None}))
        self.assertTrue(evaluate(absent, {}))
        self.assertFalse(evaluate(absent, {"token": "abc"}))

    def test_numeric_comparisons(self) -> None:
        cases = (
            ("gt", 2, 3, True),
            ("gt", 2, 2, False),
            ("gte", 2, 2, True),
            ("lt", 2, 1, True),
            ("lte", 2, 2, True),
            ("gt", 2, "3", False),
        )
        for op, value, actual, expected in cases:
            with self.subTest(op=op, value=value, actual=actual):
                rule = rule_with_when({"fact": "n", "op": op, "value": value})
                self.assertEqual(evaluate(rule, {"n": actual}), expected)

    def test_all_and_any_nest(self) -> None:
        when = {
            "all": [
                {"fact": "status", "op": "eq", "value": 200},
                {
                    "any": [
                        {"fact": "tech", "op": "contains", "value": "nginx"},
                        {"fact": "tech", "op": "contains", "value": "apache"},
                    ]
                },
            ]
        }
        rule = rule_with_when(when)
        self.assertTrue(evaluate(rule, {"status": 200, "tech": ["apache"]}))
        self.assertFalse(evaluate(rule, {"status": 200, "tech": ["iis"]}))
        self.assertFalse(evaluate(rule, {"status": 404, "tech": ["nginx"]}))

    def test_json_booleans_are_distinct_from_numbers_inside_collections(self) -> None:
        rule = rule_with_when({"fact": "flags", "op": "eq", "value": [True]})
        self.assertTrue(evaluate(rule, {"flags": [True]}))
        self.assertFalse(evaluate(rule, {"flags": [1]}))
        object_rule = rule_with_when({"fact": "obj", "op": "eq", "value": {"on": True}})
        self.assertFalse(evaluate(object_rule, {"obj": {"on": 1}}))


class RenderTests(unittest.TestCase):
    def asset(self, **overrides) -> Asset:
        values = dict(
            id="asset-1",
            kind="url",
            value="https://Example.test:8443/app?x=1",
            host="Example.test",
            scheme="https",
            port=8443,
            path="/app?x=1",
            facts={"ip": "192.0.2.10"},
        )
        values.update(overrides)
        return Asset(**values)

    def test_renders_url_target_and_substitutes_params(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["params"] = {
            "severity": "high",
            "threads": 2,
            "user_agent": "{ua}",
            "headers": {"X-Target": "{host}"},
        }
        rule = load_one(doc)
        actions = render_actions(rule, self.asset(), {"ua": "medjed/0.1"})

        self.assertEqual(len(actions), 1)
        action = actions[0]
        self.assertEqual(action["instrument"], "nuclei")
        self.assertEqual(action["kind"], "scan")
        self.assertEqual(
            action["target"],
            {
                "host": "example.test",
                "ip": "192.0.2.10",
                "port": 8443,
                "scheme": "https",
                "path": "/app?x=1",
            },
        )
        self.assertEqual(action["params"]["severity"], "high")
        self.assertEqual(action["params"]["threads"], 2)
        self.assertEqual(action["params"]["user_agent"], "medjed/0.1")
        self.assertEqual(action["params"]["headers"], {"X-Target": "{host}"})
        self.assertEqual(action["timeout"], 900)
        self.assertEqual(action["requires"], ["ua"])
        self.assertEqual(action["rule_id"], "R-TEST-001")

    def test_host_target_does_not_inherit_the_asset_path(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["target"] = "{host}"
        doc["then"]["actions"][0]["params"] = {"user_agent": "{ua}"}
        rule = load_one(doc)
        action = render_actions(rule, self.asset(), {"ua": "ua"})[0]
        self.assertEqual(action["target"]["host"], "example.test")
        self.assertEqual(action["target"]["scheme"], "https")
        self.assertEqual(action["target"]["port"], 8443)
        self.assertEqual(action["target"]["path"], "")

    def test_composed_target_template(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["target"] = "{scheme}://{host}:{port}{path}"
        doc["then"]["actions"][0]["params"] = {"user_agent": "{ua}"}
        rule = load_one(doc)
        action = render_actions(rule, self.asset(), {"ua": "ua"})[0]
        self.assertEqual(action["target"]["scheme"], "https")
        self.assertEqual(action["target"]["host"], "example.test")
        self.assertEqual(action["target"]["port"], 8443)
        self.assertEqual(action["target"]["path"], "/app?x=1")

    def test_host_path_template(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["target"] = "{host}{path}"
        doc["then"]["actions"][0]["params"] = {"user_agent": "{ua}"}
        rule = load_one(doc)
        action = render_actions(rule, self.asset(), {"ua": "ua"})[0]
        self.assertEqual(action["target"]["host"], "example.test")
        self.assertEqual(action["target"]["path"], "/app?x=1")

    def test_missing_context_value_is_an_error(self) -> None:
        rule = load_one(rule_doc())
        with self.assertRaises(RuleError):
            render_actions(rule, self.asset(), {})

    def test_url_target_on_a_host_asset_is_an_error(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["params"] = {"user_agent": "{ua}"}
        rule = load_one(doc)
        host_asset = Asset(kind="host", value="example.test", host="example.test")
        with self.assertRaises(RuleError):
            render_actions(rule, host_asset, {"ua": "ua"})

    def test_bad_port_in_target_is_an_error(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["target"] = "example.test:99999"
        doc["then"]["actions"][0]["params"] = {"user_agent": "{ua}"}
        rule = load_one(doc)
        with self.assertRaises(RuleError):
            render_actions(rule, self.asset(), {"ua": "ua"})

    def test_unsupported_scheme_is_an_error(self) -> None:
        doc = rule_doc()
        doc["then"]["actions"][0]["target"] = "gopher://example.test/"
        doc["then"]["actions"][0]["params"] = {"user_agent": "{ua}"}
        rule = load_one(doc)
        with self.assertRaises(RuleError):
            render_actions(rule, self.asset(), {"ua": "ua"})


if __name__ == "__main__":
    unittest.main()
