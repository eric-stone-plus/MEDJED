"""The subprocess contract: check, exec, claim, ledger verify, seal."""

from __future__ import annotations

import json
import os
import shutil
import stat
import tempfile
import unittest
from pathlib import Path

from medjed_spend.kernel import Kernel, KernelError

FAKE = r'''#!/usr/bin/env python3
import json, os, sys

log = os.environ.get("FAKE_KERNEL_LOG")
mode = os.environ.get("FAKE_KERNEL_MODE", "allow")
cmd = sys.argv[1] if len(sys.argv) > 1 else ""

stdin = ""
if cmd in ("check", "exec", "claim"):
    stdin = sys.stdin.read()

if log:
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"argv": sys.argv[1:], "stdin": stdin}) + "\n")

def decision(verdict, checker, reason):
    return {"verdict": verdict, "checker": checker, "reason": reason,
            "action_id": "spend-abc", "engagement": "range-lab"}

def allow_exec():
    return {
        "decision": decision("allow", "chain", "every checker passed"),
        "argv": ["hydra", "-t", "1", "-f"],
        "sandbox": "bwrap",
        "exit_code": 0,
        "stdout": "[80][http-get] host: 10.0.0.5   login: alice   password: s3cr3t\n"
                  "1 of 1 target successfully completed, 1 valid password found\n",
        "stderr": "",
        "stdout_digest": "c" * 64,
        "ledger": "/tmp/ledger/range-lab.jsonl",
    }

if cmd == "version":
    print("medjed 0.1.0")
    sys.exit(0)

if cmd == "instruments":
    print(json.dumps([{"name": "spend-hydra", "kinds": ["credential"]}]))
    sys.exit(0)

if cmd == "check":
    if mode == "garbage":
        print("not json")
        sys.exit(0)
    if mode == "deny":
        print(json.dumps({"decision": decision("deny", "budget.principal", "limit reached"),
                          "action_digest": "a" * 64, "roe_digest": "b" * 64,
                          "instrument": "spend-hydra", "reversibility": "write"}))
        sys.exit(3)
    if mode == "approval":
        print(json.dumps({"decision": decision("require_approval", "approval.missing", "approval needed"),
                          "action_digest": "a" * 64, "roe_digest": "b" * 64,
                          "instrument": "spend-hydra", "reversibility": "write"}))
        sys.exit(4)
    print(json.dumps({"decision": decision("allow", "chain", "every checker passed"),
                      "action_digest": "a" * 64, "roe_digest": "b" * 64,
                      "instrument": "spend-hydra", "reversibility": "write",
                      "argv": ["hydra"]}))
    sys.exit(0)

if cmd == "exec":
    if mode == "deny":
        print(json.dumps({"decision": decision("deny", "budget.principal", "limit reached"),
                          "exit_code": 0, "ledger": "/tmp/ledger/range-lab.jsonl"}))
        sys.exit(3)
    if mode == "approval":
        print(json.dumps({"decision": decision("require_approval", "approval.missing", "approval needed"),
                          "exit_code": 0, "ledger": "/tmp/ledger/range-lab.jsonl"}))
        sys.exit(4)
    if mode == "error":
        out = allow_exec()
        out["exit_code"] = 255
        print(json.dumps(out))
        sys.exit(1)
    if mode == "usage":
        print("usage: medjed exec", file=sys.stderr)
        sys.exit(2)
    if mode == "garbage":
        print("not json")
        sys.exit(0)
    print(json.dumps(allow_exec()))
    sys.exit(0)

if cmd == "claim" and len(sys.argv) > 2 and sys.argv[2] == "add":
    claim = json.loads(stdin)
    claim["digest"] = "d" * 64
    print(json.dumps(claim))
    sys.exit(0)

if cmd == "ledger" and len(sys.argv) > 2 and sys.argv[2] == "verify":
    print(json.dumps({"Records": 3, "LastHash": "last", "Digest": "chain"}))
    sys.exit(0)

if cmd == "seal":
    print(json.dumps({"ledger": "/tmp/ledger/range-lab.jsonl", "sha256": "e" * 64,
                      "records": 3, "engagement": "range-lab"}))
    sys.exit(0)

print("unexpected command", file=sys.stderr)
sys.exit(2)
'''


class KernelTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="medjed-spend-kernel-"))
        self.binary = self.tmp / "fake-medjed"
        self.binary.write_text(FAKE, encoding="utf-8")
        self.binary.chmod(0o700)
        self.log = self.tmp / "calls.jsonl"
        os.environ["FAKE_KERNEL_LOG"] = str(self.log)
        self.addCleanup(os.environ.pop, "FAKE_KERNEL_LOG", None)
        self.addCleanup(os.environ.pop, "FAKE_KERNEL_MODE", None)
        self.kernel = Kernel(
            medjed=str(self.binary),
            roe=str(self.tmp / "range.json"),
            ledger=str(self.tmp / "ledger"),
            evidence=str(self.tmp / "evidence"),
            instruments=str(self.tmp / "instruments"),
            claims=str(self.tmp / "claims.jsonl"),
        )

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def calls(self) -> list[dict]:
        return [
            json.loads(line)
            for line in self.log.read_text(encoding="utf-8").splitlines()
            if line
        ]

    def action(self) -> dict:
        return {
            "id": "spend-abc",
            "engagement": "range-lab",
            "instrument": "spend-hydra",
            "kind": "credential",
            "target": {"host": "10.0.0.5", "port": 80},
            "params": {"service": "http-get"},
            "requested_by": "medjed-spend",
            "principal": "alice",
        }

    def test_constructor_creates_private_ledger_evidence_and_claim_dirs(self):
        self.assertEqual(stat.S_IMODE((self.tmp / "ledger").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.tmp / "evidence").stat().st_mode), 0o700)
        self.assertTrue((self.tmp / "claims.jsonl").parent.is_dir())
        self.assertEqual(stat.S_IMODE((self.tmp / "claims.jsonl").parent.stat().st_mode), 0o700)

    def test_check_sends_the_action_on_stdin_and_returns_the_result(self):
        result = self.kernel.check(self.action())
        self.assertEqual(result["decision"]["verdict"], "allow")
        call = self.calls()[-1]
        self.assertEqual(call["argv"][0], "check")
        self.assertIn("--action", call["argv"])
        self.assertEqual(call["argv"][call["argv"].index("--action") + 1], "-")
        self.assertEqual(json.loads(call["stdin"])["id"], "spend-abc")
        self.assertNotIn("--unsafe-direct", call["argv"])
        self.assertIn(str(self.tmp / "ledger"), call["argv"])
        self.assertIn(str(self.tmp / "evidence"), call["argv"])
        self.assertIn(str(self.tmp / "instruments"), call["argv"])
        self.assertIn(str(self.tmp / "claims.jsonl"), call["argv"])

    def test_check_parses_a_deny_on_exit_3(self):
        os.environ["FAKE_KERNEL_MODE"] = "deny"
        result = self.kernel.check(self.action())
        self.assertEqual(result["decision"]["verdict"], "deny")
        self.assertEqual(result["decision"]["checker"], "budget.principal")

    def test_check_parses_an_approval_on_exit_4(self):
        os.environ["FAKE_KERNEL_MODE"] = "approval"
        result = self.kernel.check(self.action())
        self.assertEqual(result["decision"]["verdict"], "require_approval")

    def test_exec_passes_the_timeout_and_returns_the_exec_result(self):
        result = self.kernel.exec(self.action(), timeout=7)
        self.assertEqual(result["exit_code"], 0)
        self.assertIn("s3cr3t", result["stdout"])
        self.assertEqual(result["stdout_digest"], "c" * 64)
        call = self.calls()[-1]
        self.assertEqual(call["argv"][0], "exec")
        self.assertEqual(call["argv"][call["argv"].index("--timeout") + 1], "7")
        self.assertNotIn("--unsafe-direct", call["argv"])

    def test_exec_parses_a_deny_on_exit_3(self):
        os.environ["FAKE_KERNEL_MODE"] = "deny"
        result = self.kernel.exec(self.action())
        self.assertEqual(result["decision"]["verdict"], "deny")
        self.assertEqual(result["decision"]["checker"], "budget.principal")

    def test_exec_parses_an_approval_on_exit_4(self):
        os.environ["FAKE_KERNEL_MODE"] = "approval"
        result = self.kernel.exec(self.action())
        self.assertEqual(result["decision"]["verdict"], "require_approval")

    def test_exec_raises_on_exit_1_and_keeps_the_stdout(self):
        os.environ["FAKE_KERNEL_MODE"] = "error"
        with self.assertRaises(KernelError) as caught:
            self.kernel.exec(self.action())
        self.assertEqual(caught.exception.exit_code, 1)
        self.assertIn("decision", caught.exception.stdout)

    def test_exec_raises_on_exit_2(self):
        os.environ["FAKE_KERNEL_MODE"] = "usage"
        with self.assertRaises(KernelError) as caught:
            self.kernel.exec(self.action())
        self.assertEqual(caught.exception.exit_code, 2)

    def test_invalid_json_is_a_kernel_error(self):
        os.environ["FAKE_KERNEL_MODE"] = "garbage"
        with self.assertRaises(KernelError):
            self.kernel.check(self.action())

    def test_unsafe_direct_is_opt_in(self):
        kernel = Kernel(
            medjed=str(self.binary),
            roe=str(self.tmp / "range.json"),
            ledger=str(self.tmp / "ledger"),
            evidence=str(self.tmp / "evidence"),
            allow_unsafe_direct=True,
        )
        kernel.exec(self.action())
        self.assertIn("--unsafe-direct", self.calls()[-1]["argv"])

    def test_claim_add_sends_the_claim_on_stdin(self):
        claim = {
            "id": "claim-spend-abc",
            "statement": "hydra found a credential",
            "source_tier": "tool_output",
            "status": "confirmed",
            "kill_condition": "a replay finds nothing",
            "snapshot_at": "2026-12-08T00:00:00Z",
            "evidence": ["c" * 64],
        }
        result = self.kernel.claim_add(claim)
        self.assertEqual(result["id"], "claim-spend-abc")
        self.assertEqual(result["digest"], "d" * 64)
        call = self.calls()[-1]
        self.assertEqual(call["argv"][:3], ["claim", "add", "--claim"])
        self.assertEqual(json.loads(call["stdin"])["status"], "confirmed")

    def test_ledger_verify_returns_the_chain_summary(self):
        result = self.kernel.ledger_verify(str(self.tmp / "ledger" / "range-lab.jsonl"))
        self.assertEqual(result["Records"], 3)
        self.assertEqual(result["LastHash"], "last")
        call = self.calls()[-1]
        self.assertEqual(call["argv"][:3], ["ledger", "verify", "--ledger"])

    def test_seal_passes_roe_ledger_and_output(self):
        out = str(self.tmp / "seal.json")
        result = self.kernel.seal(out)
        self.assertEqual(result["engagement"], "range-lab")
        call = self.calls()[-1]
        self.assertEqual(call["argv"][0], "seal")
        self.assertEqual(call["argv"][call["argv"].index("--roe") + 1], str(self.tmp / "range.json"))
        self.assertEqual(call["argv"][call["argv"].index("--ledger") + 1], str(self.tmp / "ledger"))
        self.assertEqual(call["argv"][call["argv"].index("--out") + 1], out)

    def test_a_missing_binary_is_a_kernel_error(self):
        kernel = Kernel(
            medjed=str(self.tmp / "missing"),
            roe=str(self.tmp / "range.json"),
            ledger=str(self.tmp / "ledger2"),
            evidence=str(self.tmp / "evidence2"),
        )
        with self.assertRaises(KernelError):
            kernel.check(self.action())

    def test_version_and_instrument_list_helpers(self):
        self.assertIn("medjed", self.kernel.version())
        names = self.kernel.instruments_list()
        self.assertEqual(names[0]["name"], "spend-hydra")


if __name__ == "__main__":
    unittest.main()
