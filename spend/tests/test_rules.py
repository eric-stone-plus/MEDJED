"""Rule loader: the nine BABAYAGA rules as strict data."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from medjed_spend.rules import RuleError, load_rules, parse_rule

ROOT = Path(__file__).resolve().parents[2]
RULES_DIR = ROOT / "rules" / "spend"

EXPECTED_IDS = {
    "R-CRED-BRUTE-001",
    "R-CRED-SPRAY-001",
    "R-CRED-SPRAY-002",
    "R-CRED-SPRAY-003",
    "R-CRED-SPRAY-004",
    "R-CRED-SPRAY-005",
    "R-CRED-SPRAY-006",
    "R-CRED-SPRAY-007",
    "R-CRED-STUFF-001",
}


def sample_rule(rule_id: str = "R-CRED-SPRAY-001") -> dict:
    return {
        "schema": 1,
        "id": rule_id,
        "name": "sample rule",
        "pack": "spray",
        "match": {"service": "http-get"},
        "throttle": {"instrument_flags": ["-t", "1"], "slice_cadence_seconds": 30},
        "budget": {"per_principal_per_run_max": 3},
        "lockout_abort_after": 1,
        "refusal_rationale": "a sample refusal rationale",
    }


class RuleCorpusTests(unittest.TestCase):
    def test_loads_exactly_the_nine_babayaga_rules(self):
        rules = load_rules(RULES_DIR)
        self.assertEqual(len(rules), 9)
        self.assertEqual({rule.id for rule in rules}, EXPECTED_IDS)

    def test_every_rule_is_fully_typed(self):
        for rule in load_rules(RULES_DIR):
            self.assertEqual(rule.schema, 1)
            self.assertIn(rule.pack, {"spray", "stuff", "brute"})
            self.assertIn(rule.service, {"http-get", "https-get", "ssh", "ftp",
                                         "rdp", "smtp", "pop3", "imap"})
            self.assertGreaterEqual(rule.per_principal_per_run_max, 1)
            self.assertGreaterEqual(rule.slice_cadence_seconds, 1)
            self.assertGreaterEqual(rule.lockout_abort_after, 1)
            self.assertTrue(rule.refusal_rationale)
            self.assertEqual(rule.tasks, 1)
            self.assertTrue(rule.name)

    def test_non_finite_cadence_is_refused(self):
        document = sample_rule()
        document["throttle"]["slice_cadence_seconds"] = float("nan")
        with self.assertRaises(RuleError):
            parse_rule(document, "nan.json")

    def test_default_selection_prefers_the_tightest_spray_rule(self):
        rules = load_rules(RULES_DIR)
        self.assertEqual(rules.select("http-get").id, "R-CRED-SPRAY-002")
        self.assertEqual(rules.select("https-get").id, "R-CRED-SPRAY-007")
        self.assertEqual(rules.select("pop3").id, "R-CRED-SPRAY-004")
        self.assertEqual(rules.select("imap").id, "R-CRED-SPRAY-005")
        self.assertEqual(rules.select("smtp").id, "R-CRED-SPRAY-006")

    def test_explicit_rule_selection_can_choose_brute_or_stuff(self):
        rules = load_rules(RULES_DIR)
        self.assertEqual(rules.select("http-get", "R-CRED-BRUTE-001").pack, "brute")
        self.assertEqual(rules.select("http-get", "R-CRED-STUFF-001").pack, "stuff")

    def test_explicit_rule_must_match_the_service(self):
        rules = load_rules(RULES_DIR)
        with self.assertRaises(RuleError):
            rules.select("ssh", "R-CRED-SPRAY-001")

    def test_unknown_service_has_no_rule(self):
        rules = load_rules(RULES_DIR)
        with self.assertRaises(RuleError):
            rules.select("ssh")

    def test_unknown_rule_id_is_refused(self):
        rules = load_rules(RULES_DIR)
        with self.assertRaises(RuleError):
            rules.select("http-get", "R-CRED-NOPE-999")


class RuleValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="medjed-spend-rules-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, data: dict, name: str = "rule.json") -> None:
        (self.tmp / name).write_text(json.dumps(data), encoding="utf-8")

    def assert_refused(self, data: dict, name: str = "rule.json") -> None:
        self.write(data, name)
        with self.assertRaises(RuleError):
            load_rules(self.tmp)

    def test_unknown_top_level_field_is_refused(self):
        data = sample_rule()
        data["budjet"] = data.pop("budget")
        self.assert_refused(data)

    def test_unknown_match_field_is_refused(self):
        data = sample_rule()
        data["match"]["port"] = 80
        self.assert_refused(data)

    def test_unknown_throttle_field_is_refused(self):
        data = sample_rule()
        data["throttle"]["jitter"] = 1
        self.assert_refused(data)

    def test_unknown_budget_field_is_refused(self):
        data = sample_rule()
        data["budget"]["per_run"] = 3
        self.assert_refused(data)

    def test_missing_schema_is_refused(self):
        data = sample_rule()
        del data["schema"]
        self.assert_refused(data)

    def test_wrong_schema_is_refused(self):
        data = sample_rule()
        data["schema"] = 2
        self.assert_refused(data)

    def test_unknown_pack_is_refused(self):
        data = sample_rule()
        data["pack"] = "spray-and-pray"
        self.assert_refused(data)

    def test_id_pack_mismatch_is_refused(self):
        data = sample_rule()
        data["pack"] = "brute"
        self.assert_refused(data)

    def test_unknown_service_is_refused(self):
        data = sample_rule()
        data["match"]["service"] = "telnet"
        self.assert_refused(data)

    def test_budget_must_be_a_positive_int(self):
        for value in (0, -1, 1001, 3.5, True, "3"):
            with self.subTest(value=value):
                data = sample_rule()
                data["budget"]["per_principal_per_run_max"] = value
                self.assert_refused(data)

    def test_cadence_must_be_at_least_one_second(self):
        for value in (0, -1, "30", None):
            with self.subTest(value=value):
                data = sample_rule()
                data["throttle"]["slice_cadence_seconds"] = value
                self.assert_refused(data)

    def test_lockout_abort_must_be_a_positive_int(self):
        for value in (0, -1, 1.5, "1", True):
            with self.subTest(value=value):
                data = sample_rule()
                data["lockout_abort_after"] = value
                self.assert_refused(data)

    def test_throttle_flags_are_closed_and_must_pin_tasks(self):
        for flags in (["-t"], ["-t", "0"], ["-t", "5"], ["-e", "nsr"],
                      ["-q"], ["-t", "1", "-q"], "-t 1", [1]):
            with self.subTest(flags=flags):
                data = sample_rule()
                data["throttle"]["instrument_flags"] = flags
                self.assert_refused(data)

    def test_an_absent_throttle_flag_defaults_to_four_tasks(self):
        data = sample_rule()
        data["throttle"]["instrument_flags"] = []
        self.write(data)
        self.assertEqual(load_rules(self.tmp)[0].tasks, 4)

    def test_refusal_rationale_is_required(self):
        for value in ("", "   ", None):
            with self.subTest(value=value):
                data = sample_rule()
                data["refusal_rationale"] = value
                self.assert_refused(data)

    def test_duplicate_ids_are_refused(self):
        self.write(sample_rule(), "a.json")
        self.write(sample_rule(), "b.json")
        with self.assertRaises(RuleError):
            load_rules(self.tmp)

    def test_unparseable_json_is_refused(self):
        (self.tmp / "broken.json").write_text("{not json", encoding="utf-8")
        with self.assertRaises(RuleError):
            load_rules(self.tmp)

    def test_missing_directory_is_refused(self):
        with self.assertRaises(RuleError):
            load_rules(self.tmp / "missing")

    def test_tasks_are_read_from_the_throttle_flags(self):
        data = sample_rule()
        data["throttle"]["instrument_flags"] = ["-t", "4"]
        self.write(data)
        rule = load_rules(self.tmp)[0]
        self.assertEqual(rule.tasks, 4)


if __name__ == "__main__":
    unittest.main()
