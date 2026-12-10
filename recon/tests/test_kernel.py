"""Kernel subprocess contract, exercised through a fake medjed executable."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

from medjed_recon.kernel import Decision, ExecResult, Kernel, KernelError


ACTION = {
    "id": "recon-1",
    "engagement": "range-lab",
    "instrument": "nuclei",
    "kind": "scan",
    "target": {"host": "example.test", "port": 443, "scheme": "https", "path": "/"},
    "requested_by": "medjed-recon",
}


def decision(verdict: str = "allow") -> dict:
    return {
        "verdict": verdict,
        "checker": "scope",
        "reason": "in scope" if verdict == "allow" else "not allowed",
        "detail": {"matched": "example.test"},
        "action_id": "recon-1",
        "engagement": "range-lab",
    }


def exec_result(verdict: str = "allow", exit_code: int = 0) -> dict:
    return {
        "decision": decision(verdict),
        "argv": ["nuclei", "-u", "https://example.test/"],
        "sandbox": "bwrap",
        "exit_code": exit_code,
        "stdout": "found something",
        "stderr": "",
        "stdout_digest": "abc",
        "stderr_digest": "def",
        "stdin_digest": "ghi",
        "ledger": "/tmp/ledger/range-lab.jsonl",
        "timed_out": False,
    }


def check_result(verdict: str = "allow") -> dict:
    return {
        "decision": decision(verdict),
        "action_digest": "action-digest",
        "roe_digest": "roe-digest",
        "instrument": "nuclei",
        "reversibility": "read",
        "argv": ["nuclei", "-u", "https://example.test/"],
    }


def make_kernel(tmp: Path, stdout: str = "", stderr: str = "", code: int = 0):
    binary = tmp / "medjed"
    record = tmp / "call.json"
    script = (
        f"#!{sys.executable}\n"
        "import json, sys\n"
        "from pathlib import Path\n"
        f"Path({str(record)!r}).write_text(json.dumps({{'argv': sys.argv[1:], 'stdin': sys.stdin.read()}}))\n"
        f"sys.stdout.write({stdout!r})\n"
        f"sys.stderr.write({stderr!r})\n"
        f"sys.exit({code})\n"
    )
    binary.write_text(script, encoding="utf-8")
    binary.chmod(0o755)

    roe = tmp / "roe.json"
    roe.write_text("{}", encoding="utf-8")
    ledger = tmp / "ledger"
    evidence = tmp / "evidence"
    instruments = tmp / "instruments"
    instruments.mkdir()
    return binary, record, roe, ledger, evidence, instruments


def recorded(record: Path) -> dict:
    return json.loads(record.read_text(encoding="utf-8"))


class ExecTests(unittest.TestCase):
    def test_allow_returns_typed_result_and_exact_argv(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            binary, record, roe, ledger, evidence, instruments = make_kernel(
                root, stdout=json.dumps(exec_result())
            )
            kernel = Kernel(
                medjed=binary,
                roe=roe,
                ledger=ledger,
                evidence=evidence,
                instruments=instruments,
                timeout=5,
            )
            result = kernel.exec(ACTION, timeout=7)

            self.assertIsInstance(result, ExecResult)
            self.assertIsInstance(result.decision, Decision)
            self.assertEqual(result.decision.verdict, "allow")
            self.assertTrue(result.decision.allowed)
            self.assertEqual(result.argv, ["nuclei", "-u", "https://example.test/"])
            self.assertEqual(result.sandbox, "bwrap")
            self.assertEqual(result.exit_code, 0)
            self.assertEqual(result.stdout, "found something")
            self.assertEqual(result.stdout_digest, "abc")
            self.assertEqual(result.stderr_digest, "def")
            self.assertEqual(result.stdin_digest, "ghi")
            self.assertEqual(result.ledger, "/tmp/ledger/range-lab.jsonl")
            self.assertFalse(result.timed_out)

            call = recorded(record)
            self.assertEqual(
                call["argv"],
                [
                    "exec",
                    "--roe", str(roe),
                    "--action", "-",
                    "--ledger", str(ledger),
                    "--evidence", str(evidence),
                    "--instruments", str(instruments),
                    "--timeout", "7",
                ],
            )
            self.assertNotIn("--unsafe-direct", call["argv"])
            self.assertEqual(json.loads(call["stdin"]), ACTION)
            self.assertTrue(ledger.is_dir())
            self.assertTrue(evidence.is_dir())

    def test_deny_is_a_result_not_an_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary, _, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stdout=json.dumps(exec_result("deny")), code=3
            )
            result = Kernel(binary, roe, ledger, evidence, instruments).exec(ACTION)
            self.assertEqual(result.decision.verdict, "deny")
            self.assertFalse(result.decision.allowed)

    def test_approval_is_a_result_not_an_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary, _, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stdout=json.dumps(exec_result("require_approval")), code=4
            )
            result = Kernel(binary, roe, ledger, evidence, instruments).exec(ACTION)
            self.assertEqual(result.decision.verdict, "require_approval")
            self.assertFalse(result.decision.allowed)

    def test_kernel_error_exit_1_raises_with_stderr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary, _, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stderr="roe: no such file\n", code=1
            )
            kernel = Kernel(binary, roe, ledger, evidence, instruments)
            with self.assertRaises(KernelError) as caught:
                kernel.exec(ACTION)
            self.assertIn("roe: no such file", str(caught.exception))

    def test_usage_exit_2_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary, _, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stderr="flag provided but not defined\n", code=2
            )
            kernel = Kernel(binary, roe, ledger, evidence, instruments)
            with self.assertRaises(KernelError):
                kernel.exec(ACTION)

    def test_allowed_instrument_failure_is_returned_as_data(self) -> None:
        # The kernel prints a valid ExecResult and exits 1 when an allowed
        # instrument itself fails. That is an observation, not a client error.
        with tempfile.TemporaryDirectory() as tmp:
            binary, _, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stdout=json.dumps(exec_result("allow", exit_code=1)), code=1
            )
            result = Kernel(binary, roe, ledger, evidence, instruments).exec(ACTION)
            self.assertEqual(result.decision.verdict, "allow")
            self.assertEqual(result.exit_code, 1)

    def test_invalid_stdout_on_success_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary, _, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stdout="not json", code=0
            )
            with self.assertRaises(KernelError):
                Kernel(binary, roe, ledger, evidence, instruments).exec(ACTION)

    def test_missing_binary_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            kernel = Kernel(
                Path(tmp) / "absent",
                Path(tmp) / "roe.json",
                Path(tmp) / "ledger",
                Path(tmp) / "evidence",
                Path(tmp) / "instruments",
            )
            with self.assertRaises(KernelError):
                kernel.exec(ACTION)

    def test_default_timeout_is_passed_to_the_kernel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary, record, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stdout=json.dumps(exec_result())
            )
            Kernel(binary, roe, ledger, evidence, instruments, timeout=11).exec(ACTION)
            argv = recorded(record)["argv"]
            self.assertEqual(argv[argv.index("--timeout") + 1], "11")


class CheckTests(unittest.TestCase):
    def test_check_returns_a_decision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary, record, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stdout=json.dumps(check_result())
            )
            result = Kernel(binary, roe, ledger, evidence, instruments).check(ACTION)
            self.assertIsInstance(result, Decision)
            self.assertEqual(result.verdict, "allow")
            call = recorded(record)
            self.assertEqual(
                call["argv"],
                [
                    "check",
                    "--roe", str(roe),
                    "--action", "-",
                    "--ledger", str(ledger),
                    "--evidence", str(evidence),
                    "--instruments", str(instruments),
                ],
            )
            self.assertEqual(json.loads(call["stdin"]), ACTION)

    def test_check_deny_is_returned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary, _, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stdout=json.dumps(check_result("deny")), code=3
            )
            result = Kernel(binary, roe, ledger, evidence, instruments).check(ACTION)
            self.assertEqual(result.verdict, "deny")


class RecordTests(unittest.TestCase):
    def test_claim_add_uses_the_claims_ledger(self) -> None:
        claim = {"id": "claim-1", "statement": "x", "source_tier": "tool_output", "status": "confirmed"}
        with tempfile.TemporaryDirectory() as tmp:
            binary, record, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stdout=json.dumps(claim)
            )
            claims = Path(tmp) / "claims.jsonl"
            kernel = Kernel(
                binary, roe, ledger, evidence, instruments, claims=claims
            )
            self.assertEqual(kernel.claim_add(claim), claim)
            call = recorded(record)
            self.assertEqual(
                call["argv"],
                [
                    "claim", "add",
                    "--claim", "-",
                    "--claims", str(claims),
                    "--evidence", str(evidence),
                ],
            )
            self.assertEqual(json.loads(call["stdin"]), claim)

    def test_ledger_verify_returns_the_summary(self) -> None:
        summary = {"records": 3, "valid": True, "head": "abc"}
        with tempfile.TemporaryDirectory() as tmp:
            binary, record, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stdout=json.dumps(summary)
            )
            kernel = Kernel(binary, roe, ledger, evidence, instruments)
            ledger_file = Path(tmp) / "range-lab.jsonl"
            self.assertEqual(kernel.ledger_verify(ledger_file), summary)
            self.assertEqual(
                recorded(record)["argv"],
                ["ledger", "verify", "--ledger", str(ledger_file)],
            )

    def test_seal_returns_the_manifest(self) -> None:
        manifest = {"version": 1, "ledger": "abc"}
        with tempfile.TemporaryDirectory() as tmp:
            binary, record, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stdout=json.dumps(manifest)
            )
            kernel = Kernel(binary, roe, ledger, evidence, instruments)
            out = Path(tmp) / "seal.json"
            self.assertEqual(kernel.seal(out), manifest)
            self.assertEqual(
                recorded(record)["argv"],
                ["seal", "--roe", str(roe), "--ledger", str(ledger), "--out", str(out)],
            )

    def test_verify_seal_returns_true_on_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary, record, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stdout="seal verified\n"
            )
            kernel = Kernel(binary, roe, ledger, evidence, instruments)
            manifest = Path(tmp) / "seal.json"
            ledger_file = Path(tmp) / "range-lab.jsonl"
            self.assertTrue(kernel.verify_seal(manifest, ledger_file))
            self.assertEqual(
                recorded(record)["argv"],
                ["seal", "verify", "--seal", str(manifest), "--ledger", str(ledger_file)],
            )

    def test_verify_seal_raises_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary, _, roe, ledger, evidence, instruments = make_kernel(
                Path(tmp), stderr="seal: mismatch\n", code=1
            )
            kernel = Kernel(binary, roe, ledger, evidence, instruments)
            with self.assertRaises(KernelError):
                kernel.verify_seal(Path(tmp) / "seal.json", Path(tmp) / "ledger.jsonl")


class ResultParsingTests(unittest.TestCase):
    def test_truncation_flags_round_trip(self) -> None:
        data = exec_result()
        data["stdout_truncated"] = True
        data["stderr_truncated"] = True
        result = ExecResult.from_dict(data)
        self.assertTrue(result.stdout_truncated)
        self.assertTrue(result.stderr_truncated)
        self.assertTrue(result.to_dict()["stdout_truncated"])
        self.assertTrue(result.to_dict()["stderr_truncated"])

        default = ExecResult.from_dict(exec_result())
        self.assertFalse(default.stdout_truncated)
        self.assertFalse(default.stderr_truncated)

    def test_unknown_verdict_is_refused(self) -> None:
        with self.assertRaises(KernelError):
            Decision.from_dict({"verdict": "maybe"})

    def test_missing_decision_is_refused(self) -> None:
        with self.assertRaises(KernelError):
            ExecResult.from_dict({"exit_code": 0})

    def test_decision_round_trip(self) -> None:
        original = Decision.from_dict(decision())
        self.assertEqual(Decision.from_dict(original.to_dict()), original)


if __name__ == "__main__":
    unittest.main()
