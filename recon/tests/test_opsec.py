"""Policy tests for pacing, concurrency, lanes and the stop predicate.

These are unit tests for ``medjed_recon.opsec``; they never sleep for real and
never touch the network.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from medjed_recon import opsec
from medjed_recon.models import Hypothesis, RunState


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.slept: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.slept.append(seconds)
        self.now += seconds


class OpsecTests(unittest.TestCase):
    def test_pacer_delays_each_host_independently(self) -> None:
        clock = FakeClock()
        pacer = opsec.Pacer(delay=2.0, clock=clock, sleep=clock.sleep)

        self.assertEqual(pacer.wait("a.test"), 0.0)
        clock.now += 0.5
        self.assertEqual(pacer.wait("a.test"), 1.5)
        self.assertEqual(pacer.wait("b.test"), 0.0)
        self.assertEqual(clock.slept, [1.5])

    def test_pacer_with_no_delay_never_sleeps(self) -> None:
        clock = FakeClock()
        pacer = opsec.Pacer(delay=0.0, clock=clock, sleep=clock.sleep)

        self.assertEqual(pacer.wait("a.test"), 0.0)
        self.assertEqual(pacer.wait("a.test"), 0.0)
        self.assertEqual(clock.slept, [])

    def test_concurrency_gate_refuses_over_the_limit(self) -> None:
        gate = opsec.ConcurrencyGate(limit=1)

        self.assertTrue(gate.acquire())
        self.assertFalse(gate.acquire())
        gate.release()
        self.assertTrue(gate.acquire())

    def test_lane_policy_reads_the_manifest_and_names_the_kernel_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "lane.json").write_text(
                json.dumps({"name": "recon-lane", "prefers_lane": True}),
                encoding="utf-8",
            )
            (root / "direct.json").write_text(
                json.dumps({"name": "recon-direct", "prefers_lane": False}),
                encoding="utf-8",
            )
            policy = opsec.LanePolicy.from_dir(root, lane_socket="/run/lane.sock")

            self.assertTrue(policy.prefers_lane("recon-lane"))
            self.assertFalse(policy.prefers_lane("recon-direct"))
            self.assertEqual(policy.lane_for("recon-lane"), "/run/lane.sock")
            self.assertIsNone(policy.lane_for("recon-direct"))
            self.assertEqual(
                policy.kernel_flag("recon-lane"), ("--lane", "/run/lane.sock")
            )
            self.assertIsNone(policy.kernel_flag("recon-direct"))

    def test_should_stop_is_a_predicate_with_a_named_reason(self) -> None:
        state = RunState(engagement="eng-test", target="http://target.test/")
        self.assertTrue(opsec.should_stop(state))
        self.assertEqual(opsec.stop_reason(state), "complete")

        state.hypotheses.append(
            Hypothesis(id="hyp-1", rule_id="R-1", asset_id="asset-target", state="proposed")
        )
        self.assertFalse(opsec.should_stop(state))
        self.assertEqual(
            opsec.stop_reason(state, max_actions=1, actions_used=1), "max_actions"
        )
        self.assertEqual(opsec.stop_reason(state, denial_streak=3), "denial_streak")
        self.assertEqual(opsec.stop_reason(state, progressed=False), "no_progress")


if __name__ == "__main__":
    unittest.main()
