"""Planning: slicing, action shape, private list transport, hydra parsing."""

from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from medjed_spend.planner import (
    PORTS,
    HydraParse,
    PlannerError,
    PlannedAction,
    attempt_key,
    build_actions,
    cleanup_action_lists,
    default_port,
    pair_digest,
    parse_hydra,
    plan_slices,
    read_lines,
    read_passwords,
    read_principals,
    write_action_lists,
)
from medjed_spend.rules import load_rules

ROOT = Path(__file__).resolve().parents[2]
RULES = load_rules(ROOT / "rules" / "spend")


def make_rule(**overrides):
    data = {
        "schema": 1,
        "id": "R-CRED-SPRAY-001",
        "name": "test rule",
        "pack": "spray",
        "match": {"service": "http-get"},
        "throttle": {"instrument_flags": ["-t", "1"], "slice_cadence_seconds": 30},
        "budget": {"per_principal_per_run_max": 3},
        "lockout_abort_after": 1,
        "refusal_rationale": "test",
    }
    data.update(overrides)
    from medjed_spend.rules import parse_rule
    return parse_rule(data)


class PortMapTests(unittest.TestCase):
    def test_every_planned_service_has_its_default_port(self):
        self.assertEqual(default_port("http-get"), 80)
        self.assertEqual(default_port("https-get"), 443)
        self.assertEqual(default_port("ssh"), 22)
        self.assertEqual(default_port("ftp"), 21)
        self.assertEqual(default_port("rdp"), 3389)
        self.assertEqual(default_port("smtp"), 25)
        self.assertEqual(default_port("pop3"), 110)
        self.assertEqual(default_port("imap"), 143)

    def test_port_map_is_closed(self):
        self.assertEqual(set(PORTS), {"http-get", "https-get", "ssh", "ftp",
                                      "rdp", "smtp", "pop3", "imap"})
        with self.assertRaises(PlannerError):
            default_port("telnet")


class InputTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="medjed-spend-input-"))

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, text: str, name: str = "list.txt") -> Path:
        path = self.tmp / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_principal_lines_are_stripped_comments_are_skipped_and_duplicates_removed(self):
        path = self.write("# header\n alice \n\n bob\n# tail\nalice\n")
        self.assertEqual(read_principals(path), ["alice", "bob"])

    def test_raw_lines_preserve_spaces_and_hash_marks(self):
        path = self.write(" p1 \n#p2\np3\n")
        self.assertEqual(read_lines(path), [" p1 ", "#p2", "p3"])

    def test_missing_and_empty_files_are_refused(self):
        with self.assertRaises(PlannerError):
            read_lines(self.tmp / "missing.txt")
        with self.assertRaises(PlannerError):
            read_principals(self.write("# only comments\n\n"))

    def test_principals_with_whitespace_or_path_separators_are_refused(self):
        for value in ("alice smith", "alice\tbob", "alice/bob", "alice\\bob", "alice\x00"):
            with self.subTest(value=value):
                with self.assertRaises(PlannerError):
                    read_principals(self.write(f"{value}\n"))

    def test_passwords_keep_leading_trailing_spaces_and_hash_marks(self):
        # A password file is bytes, not configuration: " p1 " and "#p2" are
        # credentials and must reach hydra unchanged.
        path = self.write(" p1 \n#p2\n  pass word  \n")
        self.assertEqual(read_passwords(path), [" p1 ", "#p2", "  pass word  "])

    def test_crlf_is_normalised_and_only_cr_is_stripped(self):
        path = self.write("p1\r\np2 \r\np3\r")
        self.assertEqual(read_lines(path), ["p1", "p2 ", "p3"])

    def test_pair_digest_is_stable_keyed_and_hides_the_secret(self):
        key = b"k" * 32
        first = pair_digest("alice", "s3cr3t", key)
        self.assertEqual(first, pair_digest("alice", "s3cr3t", key))
        self.assertNotEqual(first, pair_digest("alice", "other", key))
        self.assertNotEqual(first, pair_digest("alice", "s3cr3t", b"j" * 32))
        self.assertNotIn("s3cr3t", first)
        # It is HMAC-SHA-256, not the plain hash an offline dictionary targets.
        plain = hashlib.sha256(
            json.dumps(["alice", "s3cr3t"], separators=(",", ":")).encode()
        ).hexdigest()
        self.assertNotEqual(first, plain)
        self.assertEqual(
            first,
            hmac.new(
                key,
                json.dumps(["alice", "s3cr3t"], separators=(",", ":")).encode(),
                hashlib.sha256,
            ).hexdigest(),
        )

    def test_pair_digest_folds_the_principal_case(self):
        key = b"k" * 32
        self.assertEqual(
            pair_digest("Administrator", "p1", key),
            pair_digest("administrator", "p1", key),
        )

    def test_attempt_key_is_target_scoped(self):
        key = b"k" * 32
        one = attempt_key("alice", "s3cr3t", "10.0.0.5", 80, key)
        two = attempt_key("alice", "s3cr3t", "10.0.0.6", 80, key)
        self.assertNotEqual(one, two)
        self.assertEqual(
            one, attempt_key("alice", "s3cr3t", "10.0.0.5", 80, key)
        )

    def test_attempt_key_folds_the_principal_case(self):
        key = b"k" * 32
        self.assertEqual(
            attempt_key("Administrator", "p1", "10.0.0.5", 80, key),
            attempt_key("administrator", "p1", "10.0.0.5", 80, key),
        )


class SlicingTests(unittest.TestCase):
    def setUp(self):
        self.rule = make_rule()

    def test_one_slice_per_principal_capped_by_the_rule_budget(self):
        slices = plan_slices(["alice", "bob"], ["p1", "p2", "p3", "p4", "p5"], self.rule)
        self.assertEqual([s.principal for s in slices], ["alice", "bob"])
        self.assertEqual(slices[0].passwords, ("p1", "p2", "p3"))
        self.assertEqual(slices[1].passwords, ("p1", "p2", "p3"))
        self.assertTrue(all(s.size <= self.rule.per_principal_per_run_max for s in slices))

    def test_attempted_pairs_are_removed_before_slicing(self):
        attempted = {("alice", "p1"), ("alice", "p2")}
        slices = plan_slices(
            ["alice"], ["p1", "p2", "p3", "p4", "p5"], self.rule,
            attempted=lambda principal, password: (principal, password) in attempted,
        )
        self.assertEqual(len(slices), 1)
        self.assertEqual(slices[0].passwords, ("p3", "p4", "p5"))

    def test_a_fully_attempted_principal_yields_no_slice(self):
        slices = plan_slices(
            ["alice"], ["p1"], self.rule,
            attempted=lambda principal, password: True,
        )
        self.assertEqual(slices, [])

    def test_locked_principals_are_skipped(self):
        slices = plan_slices(["alice", "bob"], ["p1"], self.rule, locked={"alice"})
        self.assertEqual([s.principal for s in slices], ["bob"])

    def test_locked_matching_is_case_folded(self):
        # A lockout recorded for Administrator must also stop administrator.
        slices = plan_slices(
            ["administrator"], ["p1"], self.rule, locked={"Administrator"}
        )
        self.assertEqual(slices, [])

    def test_principals_that_differ_only_by_case_are_refused(self):
        with self.assertRaises(PlannerError):
            plan_slices(["Administrator", "administrator"], ["p1"], self.rule)

    def test_duplicate_inputs_do_not_duplicate_attempts(self):
        slices = plan_slices(["alice", "alice"], ["p1", "p1"], self.rule)
        self.assertEqual(len(slices), 1)
        self.assertEqual(slices[0].passwords, ("p1",))

    def test_empty_inputs_yield_no_plan(self):
        self.assertEqual(plan_slices([], ["p1"], self.rule), [])
        self.assertEqual(plan_slices(["alice"], [], self.rule), [])


class ActionShapeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="medjed-spend-actions-"))
        self.rule = make_rule()
        self.slices = plan_slices(["alice"], ["p1", "p2", "p3", "p4"], self.rule)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def build(self) -> list[PlannedAction]:
        return build_actions(
            self.slices, self.rule, engagement="range-lab",
            host="10.0.0.5", port=80, list_dir=self.tmp / "lists",
        )

    def test_action_is_exactly_the_kernel_schema(self):
        action = self.build()[0].action
        self.assertEqual(
            set(action),
            {"id", "engagement", "instrument", "kind", "target", "params",
             "requested_by", "principal", "note"},
        )
        self.assertEqual(action["engagement"], "range-lab")
        self.assertEqual(action["instrument"], "spend-hydra")
        self.assertEqual(action["kind"], "credential")
        self.assertEqual(action["requested_by"], "medjed-spend")
        self.assertEqual(action["principal"], "alice")
        self.assertEqual(action["target"], {"host": "10.0.0.5", "port": 80})
        self.assertEqual(
            set(action["params"]),
            {"service", "userlist", "passlist", "tasks", "stop_first"},
        )
        self.assertEqual(action["params"]["service"], "http-get")
        self.assertEqual(action["params"]["tasks"], 1)
        self.assertIs(action["params"]["stop_first"], True)
        self.assertNotIn("p1", action["note"])
        self.assertIn(self.rule.id, action["note"])

    def test_action_id_matches_the_kernel_pattern_and_is_unique(self):
        import re
        actions = self.build()
        self.assertEqual(len(actions), 1)
        self.assertRegex(actions[0].action["id"], r"^[a-z0-9][a-z0-9._-]{2,63}$")
        more = build_actions(
            plan_slices(["alice"], ["p1"], self.rule), self.rule,
            engagement="range-lab", host="10.0.0.5", port=80,
            list_dir=self.tmp / "lists2",
        )
        self.assertNotEqual(actions[0].action["id"], more[0].action["id"])

    def test_one_action_per_slice_and_no_principal_repeats(self):
        actions = self.build()
        self.assertEqual(len(actions), len(self.slices))
        self.assertEqual([a.action["principal"] for a in actions], ["alice"])

    def test_service_and_port_come_from_the_rule_and_target(self):
        rule = make_rule(
            id="R-CRED-SPRAY-004", pack="spray",
            match={"service": "pop3"},
        )
        actions = build_actions(
            plan_slices(["alice"], ["p1"], rule), rule,
            engagement="range-lab", host="mail.example", port=110,
            list_dir=self.tmp / "lists3",
        )
        self.assertEqual(actions[0].action["params"]["service"], "pop3")
        self.assertEqual(actions[0].action["target"], {"host": "mail.example", "port": 110})


class ListTransportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="medjed-spend-lists-"))
        self.rule = make_rule()
        self.planned = build_actions(
            plan_slices(["alice"], ["p1", "p2"], self.rule), self.rule,
            engagement="range-lab", host="10.0.0.5", port=80,
            list_dir=self.tmp / "lists",
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_lists_are_owner_only_and_carry_one_entry_per_line(self):
        write_action_lists(self.planned)
        planned = self.planned[0]
        self.assertEqual(planned.userlist.read_text(encoding="utf-8"), "alice\n")
        self.assertEqual(planned.passlist.read_text(encoding="utf-8"), "p1\np2\n")
        self.assertEqual(stat.S_IMODE(planned.userlist.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(planned.passlist.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(planned.userlist.parent.stat().st_mode), 0o700)

    def test_password_bytes_reach_the_list_unchanged(self):
        planned = build_actions(
            plan_slices(["alice"], [" p1 ", "#p2"], self.rule), self.rule,
            engagement="range-lab", host="10.0.0.5", port=80,
            list_dir=self.tmp / "lists-bytes",
        )
        write_action_lists(planned)
        self.assertEqual(
            planned[0].passlist.read_text(encoding="utf-8"), " p1 \n#p2\n"
        )

    def test_cleanup_removes_the_files_and_the_action_directory(self):
        write_action_lists(self.planned)
        warnings = cleanup_action_lists(self.planned)
        self.assertEqual(warnings, [])
        self.assertFalse(self.planned[0].userlist.exists())
        self.assertFalse(self.planned[0].passlist.exists())
        self.assertFalse(self.planned[0].userlist.parent.exists())

    def test_cleanup_of_a_missing_list_is_not_a_crash(self):
        warnings = cleanup_action_lists(self.planned)
        self.assertEqual(warnings, [])


class HydraParserTests(unittest.TestCase):
    def test_found_line_with_misc_is_a_hit(self):
        parsed = parse_hydra(
            "[80][http-get] host: 10.0.0.5   misc: /   login: alice   password: s3cr3t\n"
        )
        self.assertEqual(len(parsed.hits), 1)
        hit = parsed.hits[0]
        self.assertEqual(hit.principal, "alice")
        self.assertEqual(hit.password, "s3cr3t")
        self.assertEqual(hit.service, "http-get")
        self.assertEqual(hit.port, 80)

    def test_found_line_without_misc_is_a_hit(self):
        parsed = parse_hydra(
            "[22][ssh] host: 10.0.0.5   login: root   password: toor\n"
        )
        self.assertEqual(len(parsed.hits), 1)
        self.assertEqual(parsed.hits[0].principal, "root")

    def test_password_may_contain_spaces(self):
        parsed = parse_hydra(
            "[80][http-get] host: 10.0.0.5   login: alice   password: correct horse battery staple\n"
        )
        self.assertEqual(parsed.hits[0].password, "correct horse battery staple")

    def test_hits_are_deduplicated(self):
        line = "[80][http-get] host: 10.0.0.5   login: alice   password: s3cr3t\n"
        parsed = parse_hydra(line + line)
        self.assertEqual(len(parsed.hits), 1)

    def test_summary_lines_are_recognised(self):
        hit = parse_hydra("1 of 1 target successfully completed, 1 valid password found\n")
        self.assertTrue(hit.summary_seen)
        self.assertEqual(hit.found, 1)
        miss = parse_hydra("1 of 1 target completed, 0 valid password found\n")
        self.assertTrue(miss.summary_seen)
        self.assertEqual(miss.found, 0)
        self.assertTrue(miss.ok_for_no_hit)

    def test_lockout_principal_punctuation_is_trimmed(self):
        for line in (
            "[ERROR] account locked for login: alice,\n",
            "[ERROR] account locked for login: alice.\n",
            '[ERROR] account locked for login: "alice"\n',
            "[ERROR] account locked for login: alice\n",
        ):
            with self.subTest(line=line):
                parsed = parse_hydra(line)
                self.assertEqual(parsed.lockouts[0].principal, "alice")

    def test_a_clean_http_summary_is_not_a_no_hit(self):
        # hydra treats 403/404/429 as failed pairs without a per-attempt line,
        # so the same clean summary can mean "blocked", not "miss".
        clean = "1 of 1 target completed, 0 valid password found\n"
        self.assertFalse(parse_hydra(clean, service="http-get").ok_for_no_hit)
        self.assertFalse(parse_hydra(clean, service="https-get").ok_for_no_hit)
        # A protocol with an explicit auth-failure response still can.
        self.assertTrue(parse_hydra(clean, service="ssh").ok_for_no_hit)
        self.assertTrue(parse_hydra(clean, service="pop3").ok_for_no_hit)

    def test_a_4xx_indicator_blocks_a_no_hit(self):
        clean = "1 of 1 target completed, 0 valid password found\n"
        for indicator in (
            "HTTP/1.1 403 Forbidden\n",
            "HTTP/1.1 429 Too Many Requests\n",
            "return code: 403\n",
            "return code: 429\n",
            "status: 403\n",
            "403 Forbidden\n",
            "429 Too Many Requests\n",
            "403\n",
            "429\n",
        ):
            with self.subTest(indicator=indicator):
                parsed = parse_hydra(indicator + clean, service="ssh")
                self.assertTrue(parsed.http_4xx, indicator)
                self.assertFalse(parsed.ok_for_no_hit, indicator)

    def test_a_bracketed_port_or_url_port_is_not_a_4xx_indicator(self):
        for line in (
            "[443][https-get] host: h   login: a   password: b\n",
            "[ERROR] could not fetch https://host:443/status\n",
        ):
            with self.subTest(line=line):
                parsed = parse_hydra(line, service="ssh")
                self.assertFalse(parsed.http_4xx, line)

    def test_rdp_might_be_valid_line_is_a_hit(self):
        line = (
            "[3389][rdp] account on 10.0.0.5 might be valid but account not "
            "active for remote desktop: login: alice password: p1, "
            "continuing attacking the account.\n"
        )
        parsed = parse_hydra("", line, service="rdp")
        self.assertEqual(len(parsed.hits), 1)
        hit = parsed.hits[0]
        self.assertEqual(hit.principal, "alice")
        self.assertEqual(hit.password, "p1")
        self.assertEqual(hit.service, "rdp")
        self.assertEqual(hit.port, 3389)
        self.assertEqual(hit.stream, "stderr")
        self.assertFalse(parsed.ok_for_no_hit)

    def test_incomplete_summary_is_not_a_no_hit(self):
        self.assertFalse(
            parse_hydra("0 of 1 target completed, 0 valid password found\n").ok_for_no_hit
        )
        self.assertFalse(
            parse_hydra("0 of 0 targets completed, 0 valid passwords found\n").ok_for_no_hit
        )
        self.assertTrue(
            parse_hydra("1 of 1 target completed, 0 valid password found\n").ok_for_no_hit
        )

    def test_lockout_phrases_mark_the_principal(self):
        for phrase in (
            "account locked",
            "account is locked",
            "too many failures",
            "too many failed login attempts",
            "lockout",
            "locked out",
        ):
            with self.subTest(phrase=phrase):
                parsed = parse_hydra(f"[ERROR] {phrase} for login: alice\n")
                self.assertEqual(len(parsed.lockouts), 1)
                self.assertEqual(parsed.lockouts[0].principal, "alice")
                self.assertIn(phrase, parsed.lockouts[0].reason)
                self.assertFalse(parsed.ok_for_no_hit)

    def test_a_lockout_word_inside_a_found_password_is_not_a_lockout(self):
        parsed = parse_hydra(
            "[80][http-get] host: 10.0.0.5   login: alice   password: lockout\n"
        )
        self.assertEqual(len(parsed.hits), 1)
        self.assertEqual(parsed.lockouts, ())

    def test_attempt_lines_are_not_lockout_evidence(self):
        parsed = parse_hydra(
            "[ATTEMPT] target 10.0.0.5 - login: alice - pass: lockout\n"
        )
        self.assertEqual(parsed.hits, ())
        self.assertEqual(parsed.lockouts, ())

    def test_plain_error_and_warning_block_a_killed_claim(self):
        parsed = parse_hydra(
            "[ERROR] could not connect to target\n"
            "[WARNING] unusual return code\n"
            "1 of 1 target completed, 0 valid password found\n"
        )
        self.assertTrue(parsed.errors)
        self.assertEqual(parsed.warnings, 1)
        self.assertFalse(parsed.ok_for_no_hit)

    def test_error_text_is_redacted(self):
        parsed = parse_hydra(
            "[ERROR] login: alice password: s3cr3t rejected\n"
            "1 of 1 target completed, 0 valid password found\n"
        )
        self.assertTrue(parsed.errors)
        joined = " ".join(parsed.errors)
        self.assertNotIn("s3cr3t", joined)
        self.assertNotIn("alice", joined)

    def test_stderr_is_parsed_too(self):
        parsed = parse_hydra("", "[80][http-get] host: h   login: alice   password: p\n")
        self.assertEqual(len(parsed.hits), 1)

    def test_no_summary_is_not_a_no_hit(self):
        parsed = parse_hydra("[80][http-get] host: h   login: alice   password: p\n")
        self.assertFalse(parsed.summary_seen)
        self.assertFalse(parsed.ok_for_no_hit)

    def test_empty_output_is_an_empty_parse(self):
        parsed = parse_hydra("", "")
        self.assertIsInstance(parsed, HydraParse)
        self.assertEqual(parsed.hits, ())
        self.assertEqual(parsed.lockouts, ())
        self.assertFalse(parsed.ok_for_no_hit)


if __name__ == "__main__":
    unittest.main()
