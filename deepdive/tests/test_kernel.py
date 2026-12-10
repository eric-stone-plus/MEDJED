"""Kernel subprocess contract tests against the fake executable."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from medjed_deepdive.kernel import Kernel, KernelDenied, KernelError

from .support import INSTRUMENTS, ROE, clear_fake_mode, set_fake_mode


def action() -> dict:
    return {
        "id": "dd-map-test-001",
        "engagement": "range-lab",
        "instrument": "dd-nmap-discover",
        "kind": "scan",
        "target": {"host": "172.31.0.10"},
        "params": {},
        "requested_by": "medjed-deepdive",
    }


class KernelContractTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(clear_fake_mode)
        self.kernel = Kernel(
            medjed=str(Path(__file__).resolve().parent / "fixtures" / "fake_kernel.py"),
            roe=str(ROE),
            ledger=str(Path(self.temp.name) / "ledger"),
            evidence=str(Path(self.temp.name) / "evidence"),
            instruments=str(INSTRUMENTS),
        )

    def test_allowed_exec_returns_the_result(self) -> None:
        result = self.kernel.exec(action())
        self.assertEqual(result["exit_code"], 0)
        self.assertIn("<host", result["stdout"])

    def test_denied_exec_raises_with_the_decision(self) -> None:
        set_fake_mode("deny")
        with self.assertRaises(KernelDenied) as caught:
            self.kernel.exec(action())
        self.assertEqual(caught.exception.exit_code, 3)
        self.assertEqual(caught.exception.decision["verdict"], "deny")

    def test_approval_exec_raises_with_exit_four(self) -> None:
        set_fake_mode("approval")
        with self.assertRaises(KernelDenied) as caught:
            self.kernel.exec(action())
        self.assertEqual(caught.exception.exit_code, 4)
        self.assertEqual(caught.exception.decision["verdict"], "require_approval")

    def test_exit_one_with_valid_json_is_an_instrument_failure(self) -> None:
        set_fake_mode("instrument-fail")
        result = self.kernel.exec(action())
        self.assertEqual(result["exit_code"], 1)
        self.assertEqual(result["stderr"], "instrument failed")

    def test_unparseable_output_is_a_kernel_error(self) -> None:
        set_fake_mode("garbage")
        with self.assertRaises(KernelError):
            self.kernel.exec(action())

    def test_missing_binary_is_a_kernel_error(self) -> None:
        broken = Kernel(
            medjed=str(Path(self.temp.name) / "does-not-exist"),
            roe=str(ROE),
            ledger=str(Path(self.temp.name) / "ledger2"),
            evidence=str(Path(self.temp.name) / "evidence2"),
        )
        with self.assertRaisesRegex(KernelError, "not found"):
            broken.exec(action())

    def test_version_is_forwarded(self) -> None:
        self.assertIn("fake-kernel", self.kernel.version())


if __name__ == "__main__":
    unittest.main()
