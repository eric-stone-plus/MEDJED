"""End-to-end spend planning and execution against a fake kernel seam."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import stat
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from medjed_spend.cli import main, run_spend
from medjed_spend.kernel import KernelError
from medjed_spend.rules import load_rules
from medjed_spend.state import State

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "rules" / "spend"
MANIFEST = ROOT / "instruments" / "spend-hydra.json"


def allow_result(
    stdout: str,
    digest: str = "c" * 64,
    stderr: str = "",
    stderr_digest: str = "",
) -> dict:
    return {
        "decision": {
            "verdict": "allow", "checker": "chain", "reason": "ok",
            "action_id": "spend-abc", "engagement": "range-lab",
        },
        "exit_code": 0,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_digest": digest,
        "stderr_digest": stderr_digest,
        "ledger": "/tmp/ledger/range-lab.jsonl",
    }


def deny_result(checker: str = "budget.principal", reason: str = "no budget") -> dict:
    return {
        "decision": {
            "verdict": "deny", "checker": checker, "reason": reason,
            "action_id": "spend-abc", "engagement": "range-lab",
        },
        "exit_code": 0,
        "ledger": "/tmp/ledger/range-lab.jsonl",
    }


HIT_STDOUT = (
    "[80][http-get] host: 10.0.0.5   login: alice   password: p1\n"
    "1 of 1 target successfully completed, 1 valid password found\n"
)
MISS_STDOUT = "1 of 1 target completed, 0 valid password found\n"


class FakeKernel:
    """A deterministic kernel seam: it records the action and returns a queued
    result. It also observes the private list files while the action is live."""

    def __init__(self, results, claim_error: Exception | None = None):
        self.results = list(results)
        self.calls = []
        self.claims = []
        self.claim_error = claim_error
        self.list_modes = []
        self.list_contents = []

    def exec(self, action: dict, timeout: int | None = None) -> dict:
        passlist = Path(action["params"]["passlist"])
        userlist = Path(action["params"]["userlist"])
        self.list_modes.append(stat.S_IMODE(passlist.stat().st_mode))
        self.list_contents.append(passlist.read_text(encoding="utf-8"))
        self.calls.append(action)
        if not self.results:
            raise AssertionError("fake kernel ran out of queued results")
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result

    def claim_add(self, claim: dict) -> dict:
        if self.claim_error is not None:
            raise self.claim_error
        self.claims.append(claim)
        return {**claim, "digest": "d" * 64}


class SpendRunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="medjed-spend-cli-"))
        self.state_dir = self.tmp / "state"
        # A non-HTTP checker: an HTTP clean summary is deliberately not
        # claimable as a no-hit (a 403/429 looks identical to a miss).
        self.rule = replace(
            load_rules(RULES).select("http-get"), service="pop3"
        )
        self.state = State.load(self.state_dir, engagement="range-lab")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_spend(self, kernel, principals, passwords, rule=None, sleep=None):
        return run_spend(
            kernel=kernel,
            state=self.state,
            rule=rule or self.rule,
            engagement="range-lab",
            target="10.0.0.5",
            port=80,
            principals=principals,
            passwords=passwords,
            sleep=sleep or (lambda seconds: None),
        )

    def without_tmp_paths(self, text):
        # The report and persisted state embed absolute temp paths. A random
        # mkdtemp suffix can contain a short password such as "p1", so remove
        # the temp root before asserting that a password is absent.
        return text.replace(str(self.tmp), "")

    def test_hit_records_attempts_and_a_confirmed_claim(self):
        kernel = FakeKernel([allow_result(HIT_STDOUT)])
        report = self.run_spend(kernel, ["alice"], ["p1", "p2", "p3"])
        self.assertEqual(report["stop_reason"], "completed")
        self.assertEqual(report["executed_actions"], 1)
        self.assertEqual(report["pairs_planned"], 2)
        self.assertEqual(len(kernel.calls), 1)
        self.assertEqual(kernel.calls[0]["principal"], "alice")
        self.assertEqual(kernel.list_modes, [0o600])
        self.assertEqual(kernel.list_contents, ["p1\np2\n"])
        self.assertEqual(len(report["hits"]), 1)
        self.assertEqual(report["hits"][0]["principal"], "alice")
        self.assertEqual(len(report["claims"]), 1)
        self.assertEqual(report["claims"][0]["status"], "confirmed")
        self.assertEqual(kernel.claims[0]["status"], "confirmed")
        self.assertEqual(kernel.claims[0]["source_tier"], "tool_output")
        self.assertIn("login: alice", kernel.claims[0]["receipts"][0]["excerpt"])
        self.assertEqual(kernel.claims[0]["evidence"], ["c" * 64])
        self.assertFalse(Path(kernel.calls[0]["params"]["passlist"]).exists())
        self.assertTrue(self.state.path.exists())
        raw = self.without_tmp_paths(self.state.path.read_text(encoding="utf-8"))
        self.assertNotIn("p1", raw)
        self.assertNotIn("p2", raw)
        self.assertEqual(len(self.state.attempts), 2)
        self.assertEqual(self.state.attempts[0]["outcome"], "hit")
        self.assertEqual(self.state.attempts[1]["outcome"], "unknown")

    def test_no_hit_records_a_killed_claim(self):
        kernel = FakeKernel([allow_result(MISS_STDOUT)])
        report = self.run_spend(kernel, ["alice"], ["p1", "p2"])
        self.assertEqual(report["hits"], [])
        self.assertEqual(len(report["claims"]), 1)
        self.assertEqual(report["claims"][0]["status"], "killed")
        self.assertEqual(kernel.claims[0]["status"], "killed")
        self.assertIn("0 valid password", kernel.claims[0]["receipts"][0]["excerpt"])
        self.assertEqual([row["outcome"] for row in self.state.attempts], ["no_hit", "no_hit"])

    def test_a_hit_is_recorded_before_a_lockout_in_the_same_output(self):
        output = (
            HIT_STDOUT.splitlines()[0] + "\n"
            "[ERROR] account locked for login: alice\n"
            "1 of 1 target successfully completed, 1 valid password found\n"
        )
        kernel = FakeKernel([allow_result(output)])
        report = self.run_spend(kernel, ["alice"], ["p1", "p2"])
        self.assertEqual(report["stop_reason"], "lockout_abort")
        self.assertEqual(len(report["hits"]), 1)
        self.assertEqual(report["hits"][0]["principal"], "alice")
        self.assertEqual(len(report["claims"]), 1)
        self.assertEqual(report["claims"][0]["status"], "confirmed")
        self.assertEqual(len(kernel.claims), 1)
        self.assertTrue(self.state.is_locked("alice"))
        outcomes = {
            row["attempt_sha256"]: row["outcome"] for row in self.state.attempts
        }
        self.assertEqual(sorted(outcomes.values()), ["hit", "locked"])
        self.assertTrue(self.state.has_attempt("alice", "p1", "10.0.0.5", 80))

    def test_a_clean_http_summary_is_unknown_not_a_no_hit(self):
        rule = replace(self.rule, service="http-get")
        kernel = FakeKernel([allow_result(MISS_STDOUT)])
        report = self.run_spend(kernel, ["alice"], ["p1"], rule=rule)
        self.assertEqual(report["claims"], [])
        self.assertEqual(kernel.claims, [])
        self.assertTrue(report["errors"])
        self.assertTrue(any("HTTP" in error for error in report["errors"]))
        self.assertEqual(len(self.state.attempts), 1)
        self.assertEqual(self.state.attempts[0]["outcome"], "unknown")
        self.assertFalse(
            self.state.has_attempt("alice", "p1", "10.0.0.5", 80)
        )

    def test_a_4xx_indicator_makes_a_non_http_run_unknown(self):
        for indicator in (
            "HTTP/1.1 403 Forbidden\n",
            "HTTP/1.1 429 Too Many Requests\n",
        ):
            with self.subTest(indicator=indicator):
                kernel = FakeKernel([allow_result(indicator + MISS_STDOUT)])
                report = self.run_spend(kernel, ["alice"], ["p1"])
                self.assertEqual(report["claims"], [])
                self.assertEqual(kernel.claims, [])
                self.assertTrue(any("4xx" in error for error in report["errors"]))
        self.assertEqual(self.state.attempts[0]["outcome"], "unknown")
        self.assertFalse(
            self.state.has_attempt("alice", "p1", "10.0.0.5", 80)
        )

    def test_rdp_might_be_valid_line_is_a_confirmed_hit(self):
        rule = replace(self.rule, service="rdp")
        line = (
            "[3389][rdp] account on 10.0.0.5 might be valid but account not "
            "active for remote desktop: login: alice password: p1, "
            "continuing attacking the account.\n"
            "1 of 1 target successfully completed, 1 valid password found\n"
        )
        kernel = FakeKernel([allow_result("", digest="", stderr=line,
                                          stderr_digest="e" * 64)])
        report = self.run_spend(kernel, ["alice"], ["p1"], rule=rule)
        self.assertEqual(len(report["hits"]), 1)
        self.assertEqual(report["hits"][0]["principal"], "alice")
        self.assertEqual(report["hits"][0]["evidence"], "e" * 64)
        self.assertEqual(report["claims"][0]["status"], "confirmed")
        self.assertEqual(kernel.claims[0]["evidence"], ["e" * 64])

    def test_case_folded_lockout_stops_a_later_case_variant(self):
        kernel = FakeKernel([
            allow_result("[ERROR] account locked for login: Administrator\n")
        ])
        first = self.run_spend(kernel, ["Administrator"], ["p1"])
        self.assertEqual(first["stop_reason"], "lockout_abort")
        self.assertTrue(self.state.is_locked("administrator"))
        later = FakeKernel([allow_result(MISS_STDOUT)])
        second = self.run_spend(later, ["administrator"], ["p2"])
        self.assertEqual(second["planned_actions"], 0)
        self.assertEqual(later.calls, [])

    def test_case_folded_attempt_is_not_replayed(self):
        first = FakeKernel([allow_result(MISS_STDOUT)])
        self.run_spend(first, ["Administrator"], ["p1"])
        later = FakeKernel([allow_result(MISS_STDOUT)])
        second = self.run_spend(later, ["administrator"], ["p1"])
        self.assertEqual(second["planned_actions"], 0)
        self.assertEqual(later.calls, [])
        self.assertTrue(
            self.state.has_attempt("administrator", "p1", "10.0.0.5", 80)
        )

    def test_budget_denial_stops_only_that_principal(self):
        kernel = FakeKernel([deny_result("budget.principal"), allow_result(MISS_STDOUT)])
        report = self.run_spend(kernel, ["alice", "bob"], ["p1", "p2"])
        self.assertEqual(len(kernel.calls), 2)
        self.assertEqual([call["principal"] for call in kernel.calls], ["alice", "bob"])
        self.assertEqual(len(report["denials"]), 1)
        self.assertEqual(report["denials"][0]["principal"], "alice")
        self.assertEqual(report["denials"][0]["checker"], "budget.principal")
        self.assertEqual(report["executed_actions"], 1)
        self.assertEqual(len(report["claims"]), 1)
        self.assertEqual(report["claims"][0]["principal"], "bob")
        self.assertFalse(self.state.has_attempt("alice", "p1", "10.0.0.5", 80))
        self.assertTrue(self.state.has_attempt("bob", "p1", "10.0.0.5", 80))
        self.assertFalse(self.state.is_locked("alice"))
        self.assertEqual(report["stop_reason"], "completed")

    def test_global_budget_denial_stops_the_run(self):
        kernel = FakeKernel([deny_result("budget.actions")])
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertEqual(len(kernel.calls), 1)
        self.assertEqual(report["stop_reason"], "budget_stop")
        self.assertEqual(len(report["denials"]), 1)
        self.assertEqual(report["claims"], [])

    def test_lockout_aborts_the_rule_at_the_threshold(self):
        lockout = allow_result("[ERROR] account locked for login: alice\n")
        kernel = FakeKernel([lockout, allow_result(MISS_STDOUT)])
        report = self.run_spend(kernel, ["alice", "bob"], ["p1"])
        self.assertEqual(len(kernel.calls), 1)
        self.assertEqual(report["stop_reason"], "lockout_abort")
        self.assertTrue(self.state.is_locked("alice"))
        self.assertEqual(self.state.locked["alice"]["reason"], "account locked")
        self.assertEqual(report["claims"], [])
        self.assertEqual(report["lockouts"][0]["principal"], "alice")

    def test_pacing_sleeps_once_between_executions(self):
        sleeps = []
        kernel = FakeKernel([allow_result(MISS_STDOUT), allow_result(MISS_STDOUT)])
        self.run_spend(kernel, ["alice", "bob"], ["p1"], sleep=sleeps.append)
        self.assertEqual(sleeps, [self.rule.slice_cadence_seconds])

    def test_claim_failure_reopens_the_pairs_and_keeps_claim_id_null(self):
        kernel = FakeKernel([allow_result(MISS_STDOUT)],
                            claim_error=KernelError("claim add failed", exit_code=1))
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertTrue(report["claim_errors"])
        self.assertEqual(len(report["claims"]), 1)
        self.assertIsNone(report["claims"][0]["claim_id"])
        self.assertEqual(report["claims"][0]["status"], "killed")
        self.assertEqual(len(self.state.attempts), 1)
        # Without an accepted claim the no-hit is not durable, so the pair must
        # stay retryable instead of being silently retired.
        self.assertEqual(self.state.attempts[0]["outcome"], "unknown")
        self.assertFalse(
            self.state.has_attempt("alice", "p1", "10.0.0.5", 80)
        )

    def test_kernel_error_stops_the_run(self):
        kernel = FakeKernel([KernelError("kernel exploded", exit_code=2)])
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertEqual(len(kernel.calls), 1)
        self.assertEqual(report["stop_reason"], "error")
        self.assertTrue(report["errors"])

    def test_kernel_error_never_persists_raw_stdout(self):
        leaked = KernelError(
            "medjed exec exited 1",
            1,
            stdout=json.dumps(
                {
                    "decision": {"verdict": "allow", "checker": "chain", "reason": "ok"},
                    "stdout": "[ATTEMPT] alice:p1\n",
                }
            ),
            stderr="",
        )
        kernel = FakeKernel([leaked])
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertTrue(report["errors"])
        self.assertNotIn("p1", self.without_tmp_paths(json.dumps(report)))
        persisted = self.without_tmp_paths(
            self.state.path.read_text(encoding="utf-8")
        )
        self.assertNotIn("p1", persisted)
        self.assertNotIn("ATTEMPT", persisted)

    def test_cleanup_warning_fails_the_run(self):
        kernel = FakeKernel([allow_result(MISS_STDOUT)])
        with mock.patch(
            "medjed_spend.cli.cleanup_action_lists",
            return_value=["list: could not scrub"],
        ):
            report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertEqual(report["stop_reason"], "error")
        self.assertTrue(report["errors"])
        self.assertTrue(report["list_cleanup_warnings"])

    def test_a_hit_on_stderr_uses_the_stderr_digest(self):
        result = {
            "decision": {"verdict": "allow", "checker": "chain", "reason": "ok"},
            "exit_code": 0,
            "stdout": "",
            "stderr": "[80][http-get] host: 10.0.0.5   login: alice   password: p1\n",
            "stdout_digest": "",
            "stderr_digest": "e" * 64,
        }
        kernel = FakeKernel([result])
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertEqual(report["hits"][0]["evidence"], "e" * 64)
        self.assertEqual(kernel.claims[0]["evidence"], ["e" * 64])

    def test_a_failed_claim_leaves_no_claim_id(self):
        kernel = FakeKernel(
            [allow_result(HIT_STDOUT)],
            claim_error=KernelError("claim add failed", exit_code=1),
        )
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertTrue(report["hits"])
        self.assertIsNone(report["hits"][0]["claim_id"])
        self.assertTrue(report["claim_errors"])

    def test_hits_survive_a_nonzero_instrument_exit(self):
        payload = {
            "decision": {"verdict": "allow", "checker": "chain", "reason": "ok"},
            "exit_code": 1,
            "stdout": HIT_STDOUT,
            "stderr": "",
            "stdout_digest": "f" * 64,
        }
        kernel = FakeKernel([
            KernelError("medjed exec exited 1", 1, stdout=json.dumps(payload), stderr="")
        ])
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertTrue(report["hits"])
        self.assertEqual(report["hits"][0]["evidence"], "f" * 64)
        self.assertTrue(report["errors"])

    def test_unknown_checker_stops_the_run(self):
        kernel = FakeKernel([deny_result("some.future.checker")])
        report = self.run_spend(kernel, ["alice", "bob"], ["p1"])
        self.assertEqual(len(kernel.calls), 1)
        self.assertEqual(report["stop_reason"], "stopped")

    def test_unknown_approval_checker_stops_the_run(self):
        kernel = FakeKernel([
            deny_result("approval.future_checker"),
            allow_result(MISS_STDOUT),
        ])
        report = self.run_spend(kernel, ["alice", "bob"], ["p1"])
        self.assertEqual(len(kernel.calls), 1)
        self.assertEqual(report["stop_reason"], "stopped")
        self.assertEqual(report["claims"], [])

    def test_known_approval_checker_is_per_principal(self):
        kernel = FakeKernel([
            deny_result("approval.required"),
            allow_result(MISS_STDOUT),
        ])
        report = self.run_spend(kernel, ["alice", "bob"], ["p1"])
        self.assertEqual(len(kernel.calls), 2)
        self.assertEqual(report["stop_reason"], "completed")
        self.assertEqual(report["claims"][0]["principal"], "bob")

    def test_a_password_in_a_denial_reason_never_reaches_state(self):
        kernel = FakeKernel([
            deny_result("budget.principal", reason="password p1 rejected"),
        ])
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertEqual(len(report["denials"]), 1)
        self.assertNotIn("p1", report["denials"][0]["reason"])
        self.assertNotIn("p1", self.without_tmp_paths(json.dumps(report)))
        self.assertEqual(len(self.state.denials), 1)
        self.assertNotIn("p1", self.state.denials[0]["reason"])
        self.assertNotIn(
            "p1",
            self.without_tmp_paths(self.state.path.read_text(encoding="utf-8")),
        )

    def test_a_missing_exit_code_is_not_success(self):
        result = allow_result(MISS_STDOUT)
        del result["exit_code"]
        kernel = FakeKernel([result])
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertEqual(report["claims"], [])
        self.assertTrue(report["errors"])
        self.assertEqual(self.state.attempts[0]["outcome"], "unknown")
        self.assertFalse(
            self.state.has_attempt("alice", "p1", "10.0.0.5", 80)
        )

    def test_a_nonzero_exit_code_is_not_a_no_hit(self):
        result = allow_result(MISS_STDOUT)
        result["exit_code"] = 1
        kernel = FakeKernel([result])
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertEqual(report["claims"], [])
        self.assertTrue(report["errors"])
        self.assertEqual(self.state.attempts[0]["outcome"], "unknown")

    def test_a_clean_no_hit_without_a_digest_is_not_claimed(self):
        kernel = FakeKernel([allow_result(MISS_STDOUT, digest="")])
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertEqual(report["claims"], [])
        self.assertEqual(kernel.claims, [])
        self.assertTrue(report["errors"])
        self.assertEqual(self.state.attempts[0]["outcome"], "unknown")

    def test_a_killed_claim_uses_the_stderr_digest(self):
        kernel = FakeKernel([
            allow_result("", digest="", stderr=MISS_STDOUT,
                         stderr_digest="e" * 64)
        ])
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertEqual(report["claims"][0]["status"], "killed")
        self.assertEqual(kernel.claims[0]["evidence"], ["e" * 64])
        self.assertEqual(self.state.attempts[0]["outcome"], "no_hit")

    def test_two_lockout_lines_lock_both_principals(self):
        rule = replace(self.rule, lockout_abort_after=2)
        lockout = allow_result(
            "[ERROR] account locked for login: alice\n"
            "[ERROR] account locked for login: bob\n"
        )
        kernel = FakeKernel([lockout])
        report = self.run_spend(
            kernel, ["alice", "bob"], ["p1"], rule=rule
        )
        self.assertTrue(self.state.is_locked("alice"))
        self.assertTrue(self.state.is_locked("bob"))
        self.assertEqual(report["stop_reason"], "lockout_abort")

    def test_no_stream_digest_means_no_confirmed_claim(self):
        result = {
            "decision": {"verdict": "allow", "checker": "chain", "reason": "ok"},
            "exit_code": 0,
            "stdout": "",
            "stderr": "[80][http-get] host: 10.0.0.5   login: alice   password: p1\n",
            "stdout_digest": "",
            "stderr_digest": "",
        }
        kernel = FakeKernel([result])
        report = self.run_spend(kernel, ["alice"], ["p1"])
        self.assertTrue(report["claim_errors"])
        self.assertIsNone(report["hits"][0]["claim_id"])
        self.assertEqual(kernel.claims, [])

    def test_dry_run_plans_without_writing_or_executing(self):
        report = run_spend(
            kernel=None,
            state=self.state,
            rule=self.rule,
            engagement="range-lab",
            target="10.0.0.5",
            port=80,
            principals=["alice"],
            passwords=["p1", "p2", "p3"],
            dry_run=True,
        )
        self.assertTrue(report["dry_run"])
        self.assertEqual(report["stop_reason"], "dry_run")
        self.assertEqual(len(report["actions"]), 1)
        self.assertEqual(report["actions"][0]["params"]["service"], "pop3")
        self.assertEqual(report["pairs_planned"], 2)
        self.assertFalse(self.state.path.exists())
        self.assertFalse((self.state_dir / "lists").exists())


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="medjed-spend-cli2-"))
        self.home = self.tmp / "home"
        (self.home / "roe").mkdir(parents=True)
        (self.home / "instruments").mkdir(parents=True)
        (self.home / "roe" / "range.json").write_text(
            json.dumps({"engagement": {"id": "range-lab"}}), encoding="utf-8"
        )
        shutil.copy(MANIFEST, self.home / "instruments" / "spend-hydra.json")
        self.principals = self.tmp / "principals.txt"
        self.passwords = self.tmp / "passwords.txt"
        self.principals.write_text("alice\nbob\n", encoding="utf-8")
        self.passwords.write_text("p1\np2\np3\n", encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_main(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def without_tmp_paths(self, text):
        # The report and persisted state embed absolute temp paths. A random
        # mkdtemp suffix can contain a short password such as "p1", so remove
        # the temp root before asserting that a password is absent.
        return text.replace(str(self.tmp), "")

    def test_dry_run_cli_never_needs_a_kernel(self):
        code, out, err = self.run_main([
            "run",
            "--target", "10.0.0.5",
            "--service", "http-get",
            "--principals", str(self.principals),
            "--passwords", str(self.passwords),
            "--roe", str(self.home / "roe" / "range.json"),
            "--rules", str(RULES),
            "--state", str(self.tmp / "state"),
            "--medjed", str(self.tmp / "does-not-exist"),
            "--dry-run",
            "--json",
        ])
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertTrue(report["dry_run"])
        self.assertEqual(len(report["actions"]), 2)
        self.assertEqual(report["pairs_planned"], 4)
        self.assertFalse((self.tmp / "state").exists())

    def test_rules_cli_lists_the_nine_rules(self):
        code, out, err = self.run_main(["rules", "--rules", str(RULES)])
        self.assertEqual(code, 0, err)
        for rule_id in ("R-CRED-BRUTE-001", "R-CRED-SPRAY-001", "R-CRED-SPRAY-007",
                        "R-CRED-STUFF-001"):
            self.assertIn(rule_id, out)

    def test_report_cli_reads_the_state_summary(self):
        state = State.load(self.tmp / "state", engagement="range-lab")
        state.record_attempt("alice", "p1", "10.0.0.5", 80, "spend-1", "no_hit")
        state.record_hit("bob", "p2", "10.0.0.5", 80, "spend-2", "digest")
        state.record_lockout("carol", "lockout", "spend-3")
        state.save()
        code, out, err = self.run_main([
            "report", "--state", str(self.tmp / "state"), "--json",
        ])
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["summary"]["attempts"], 2)
        self.assertEqual(report["summary"]["hits"], 1)
        self.assertEqual(report["summary"]["locked"], ["carol"])

    def test_cli_refuses_a_service_with_no_rule(self):
        code, out, err = self.run_main([
            "run",
            "--target", "127.0.0.1",
            "--service", "ssh",
            "--principals", str(self.principals),
            "--passwords", str(self.passwords),
            "--roe", str(self.home / "roe" / "range.json"),
            "--rules", str(RULES),
            "--state", str(self.tmp / "state"),
        ])
        self.assertEqual(code, 2)
        self.assertIn("no spray rule", err)
        self.assertEqual(out, "")

    def test_doctor_reports_ok_when_hydra_is_only_a_warning(self):
        code, out, err = self.run_main([
            "doctor",
            "--home", str(self.home),
            "--medjed", shutil.which("true") or "/usr/bin/true",
            "--rules", str(RULES),
            "--json",
        ])
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertTrue(report["ok"])
        self.assertFalse([check for check in report["checks"] if check["status"] == "error"])
        names = {check["name"] for check in report["checks"]}
        self.assertIn("rules", names)
        self.assertIn("hydra", names)
        self.assertIn("medjed", names)

    def test_cli_real_run_with_a_fake_binary(self):
        fake = self.tmp / "fake-medjed"
        fake.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "cmd = sys.argv[1]\n"
            "if cmd == 'exec':\n"
            "    action = json.load(sys.stdin)\n"
            "    print(json.dumps({'decision': {'verdict': 'allow', 'checker': 'chain',"
            " 'reason': 'ok', 'action_id': action['id'], 'engagement': action['engagement']},"
            " 'exit_code': 0, 'stdout': '1 of 1 target completed, 0 valid password found\\n',"
            " 'stdout_digest': 'c' * 64, 'ledger': 'x'}))\n"
            "    sys.exit(0)\n"
            "if cmd == 'claim':\n"
            "    claim = json.load(sys.stdin)\n"
            "    claim['digest'] = 'd' * 64\n"
            "    print(json.dumps(claim))\n"
            "    sys.exit(0)\n"
            "sys.exit(2)\n",
            encoding="utf-8",
        )
        fake.chmod(0o700)
        state_dir = self.tmp / "state"
        # The real cadence is the safety property; a test cannot spend it.
        with mock.patch("medjed_spend.cli.time.sleep", lambda seconds: None):
            code, out, err = self.run_main([
                "run",
                "--target", "10.0.0.5",
                "--service", "pop3",
                "--principals", str(self.principals),
                "--passwords", str(self.passwords),
                "--roe", str(self.home / "roe" / "range.json"),
                "--rules", str(RULES),
                "--state", str(state_dir),
                "--medjed", str(fake),
                "--ledger", str(self.tmp / "ledger"),
                "--evidence", str(self.tmp / "evidence"),
                "--claims", str(self.tmp / "claims.jsonl"),
                "--instruments", str(self.home / "instruments"),
                "--json",
            ])
        self.assertEqual(code, 0, err)
        report = json.loads(out)
        self.assertEqual(report["executed_actions"], 2)
        self.assertEqual(len(report["claims"]), 2)
        self.assertEqual({claim["status"] for claim in report["claims"]}, {"killed"})
        self.assertTrue((state_dir / "state.json").exists())
        state = State.load(state_dir, engagement="range-lab")
        # pop3's rule budget is 6, and the fixture supplies 3 passwords per
        # principal, so both actions spend all three pairs.
        self.assertEqual(len(state.attempts), 6)
        raw = self.without_tmp_paths(
            (state_dir / "state.json").read_text(encoding="utf-8")
        )
        self.assertNotIn("p1", raw)
        self.assertNotIn("p2", raw)


if __name__ == "__main__":
    unittest.main()
