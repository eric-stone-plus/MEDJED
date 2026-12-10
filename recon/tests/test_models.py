"""Model contract tests: strict round-trips and refusal of malformed state."""

import unittest
from datetime import datetime

from medjed_recon.models import (
    Asset,
    Finding,
    Hypothesis,
    ModelError,
    Observation,
    RunState,
    now_utc,
)


def sample_asset() -> Asset:
    stamp = now_utc()
    return Asset(
        id="asset-1",
        kind="url",
        value="https://Example.test:8443/app?x=1",
        host="Example.test",
        scheme="https",
        port=8443,
        path="/app?x=1",
        facts={"status": 200, "tech": ["nginx"], "nested": {"a": [1, 2]}},
        first_seen=stamp,
        last_seen=stamp,
    )


def sample_finding() -> Finding:
    stamp = now_utc()
    return Finding(
        id="finding-1",
        asset_id="asset-1",
        cls="sqli.error",
        title="Error-based SQL injection",
        url="https://example.test/app?x=1",
        param="x",
        severity="high",
        state="reproduced",
        detector="sqlmap",
        signals=["db error", "boolean pair"],
        evidence=[
            {"digest": "abc123", "excerpt": "You have an error in your SQL syntax", "note": "sqlmap"},
        ],
        kill_condition="parameter is not concatenated into a query",
        created_at=stamp,
        updated_at=stamp,
    )


def sample_hypothesis() -> Hypothesis:
    return Hypothesis(
        id="hyp-1",
        rule_id="R-VULN-SQLI-VERIFY-001",
        asset_id="asset-1",
        actions=[
            {
                "instrument": "sqlmap",
                "kind": "verify",
                "target": {"host": "example.test", "ip": "", "port": 443, "scheme": "https", "path": "/app?x=1"},
                "params": {"level": 2},
                "timeout": 600,
                "requires": [],
                "rule_id": "R-VULN-SQLI-VERIFY-001",
            }
        ],
        state="proposed",
        priority=1.2,
        attempts=0,
        last_error="",
        created_at=now_utc(),
    )


def sample_observation() -> Observation:
    return Observation(
        id="obs-1",
        hypothesis_id="hyp-1",
        action_id="recon-abc",
        instrument="sqlmap",
        kind="verify",
        target={"host": "example.test", "port": 443, "scheme": "https", "path": "/app?x=1"},
        exit_code=0,
        stdout="injectable",
        stderr="",
        stdout_digest="deadbeef",
        decision="allow",
        parsed={"findings": [{"cls": "sqli.error"}]},
        at=now_utc(),
    )


def sample_state() -> RunState:
    return RunState(
        engagement="range-lab",
        target="https://example.test",
        cycle=3,
        assets=[sample_asset()],
        findings=[sample_finding()],
        hypotheses=[sample_hypothesis()],
        observations=[sample_observation()],
        denials=[{"action_id": "recon-1", "checker": "scope", "reason": "out of scope"}],
        events=[{"kind": "cycle", "at": now_utc(), "cycle": 3}],
        started_at=now_utc(),
        stop_reason="max_cycles",
    )


class ModelRoundTripTests(unittest.TestCase):
    def test_asset_round_trip(self) -> None:
        original = sample_asset()
        restored = Asset.from_dict(original.to_dict())
        self.assertEqual(original, restored)
        self.assertEqual(
            set(original.to_dict()),
            {
                "id", "kind", "value", "host", "scheme", "port", "path",
                "facts", "first_seen", "last_seen",
            },
        )

    def test_finding_round_trip(self) -> None:
        original = sample_finding()
        self.assertEqual(original, Finding.from_dict(original.to_dict()))

    def test_hypothesis_round_trip(self) -> None:
        original = sample_hypothesis()
        self.assertEqual(original, Hypothesis.from_dict(original.to_dict()))

    def test_observation_round_trip(self) -> None:
        original = sample_observation()
        self.assertEqual(original, Observation.from_dict(original.to_dict()))

    def test_observation_context_keeps_a_chain_token(self) -> None:
        token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
        original = sample_observation()
        original.parsed = {
            "summary": f"generated {token}",
            "context": {"tampered": token},
        }
        data = original.to_dict()
        self.assertEqual(data["parsed"]["context"]["tampered"], token)
        self.assertNotIn(token, data["parsed"]["summary"])

    def test_run_state_round_trip(self) -> None:
        original = sample_state()
        restored = RunState.from_dict(original.to_dict())
        self.assertEqual(original, restored)
        self.assertEqual(restored.assets[0].host, "Example.test")

    def test_to_dict_returns_a_copy(self) -> None:
        asset = sample_asset()
        payload = asset.to_dict()
        payload["facts"]["status"] = 500
        payload["facts"]["nested"]["a"].append(3)
        self.assertEqual(asset.facts["status"], 200)
        self.assertEqual(asset.facts["nested"]["a"], [1, 2])


class ModelStrictnessTests(unittest.TestCase):
    def test_unknown_field_is_refused(self) -> None:
        payload = sample_asset().to_dict()
        payload["surprise"] = True
        with self.assertRaises(ModelError):
            Asset.from_dict(payload)

    def test_missing_field_is_refused(self) -> None:
        payload = sample_asset().to_dict()
        del payload["facts"]
        with self.assertRaises(ModelError):
            Asset.from_dict(payload)

    def test_naive_timestamp_is_refused(self) -> None:
        with self.assertRaises(ModelError):
            Asset(first_seen="2026-12-08T22:00:00", last_seen=now_utc())

    def test_non_utc_timestamp_is_refused(self) -> None:
        with self.assertRaises(ModelError):
            Asset(first_seen="2026-12-08T22:00:00+08:00", last_seen=now_utc())

    def test_unknown_asset_kind_is_refused(self) -> None:
        with self.assertRaises(ModelError):
            Asset(kind="service")

    def test_unknown_finding_state_is_refused(self) -> None:
        with self.assertRaises(ModelError):
            Finding(state="probably")

    def test_unknown_hypothesis_state_is_refused(self) -> None:
        with self.assertRaises(ModelError):
            Hypothesis(state="queued")

    def test_evidence_unknown_key_is_refused(self) -> None:
        with self.assertRaises(ModelError):
            Finding(evidence=[{"digest": "d", "excerpt": "e", "extra": 1}])

    def test_evidence_requires_digest_and_excerpt(self) -> None:
        with self.assertRaises(ModelError):
            Finding(evidence=[{"digest": "d"}])

    def test_bool_is_not_an_int(self) -> None:
        with self.assertRaises(ModelError):
            Asset(port=True)
        with self.assertRaises(ModelError):
            Hypothesis(attempts=False)

    def test_port_out_of_range_is_refused(self) -> None:
        with self.assertRaises(ModelError):
            Asset(port=70000)

    def test_non_json_fact_is_refused(self) -> None:
        with self.assertRaises(ModelError):
            Asset(facts={"seen": datetime.now()})


class TimestampTests(unittest.TestCase):
    def test_now_utc_is_iso_8601_utc(self) -> None:
        stamp = now_utc()
        self.assertTrue(stamp.endswith("Z"), stamp)
        parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        self.assertIsNotNone(parsed.tzinfo)
        self.assertEqual(parsed.utcoffset().total_seconds(), 0)


if __name__ == "__main__":
    unittest.main()
