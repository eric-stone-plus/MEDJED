"""State-store contract: atomic persistence, normalization and dedupe."""

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from medjed_recon.models import Asset, Finding, Hypothesis, Observation, RunState, now_utc
from medjed_recon import state as store


EARLY = "2026-12-08T20:00:00.000000Z"
LATE = "2026-12-08T22:00:00.000000Z"


def asset(url: str = "https://Example.test/app?x=1", **overrides) -> Asset:
    values = dict(
        id="asset-1",
        kind="url",
        value=url,
        host="Example.test",
        scheme="https",
        port=0,
        path="/app?x=1",
        facts={},
        first_seen=EARLY,
        last_seen=EARLY,
    )
    values.update(overrides)
    return Asset(**values)


def finding(**overrides) -> Finding:
    values = dict(
        id="finding-1",
        asset_id="asset-1",
        cls="sqli.error",
        title="Error-based SQL injection",
        url="https://example.test/app?x=1",
        param="x",
        severity="medium",
        state="verified",
        detector="sqlmap",
        signals=["a"],
        evidence=[{"digest": "d1", "excerpt": "syntax error", "note": ""}],
        kill_condition="",
        created_at=EARLY,
        updated_at=EARLY,
    )
    values.update(overrides)
    return Finding(**values)


def hypothesis(**overrides) -> Hypothesis:
    values = dict(
        id="hyp-1",
        rule_id="R-VULN-SQLI-VERIFY-001",
        asset_id="asset-1",
        actions=[],
        state="proposed",
        priority=1.0,
        attempts=0,
        last_error="",
        created_at=EARLY,
    )
    values.update(overrides)
    return Hypothesis(**values)


def observation(**overrides) -> Observation:
    values = dict(
        id="obs-1",
        hypothesis_id="hyp-1",
        action_id="recon-1",
        instrument="sqlmap",
        kind="verify",
        target={"host": "example.test", "port": 443},
        exit_code=0,
        stdout="ok",
        stderr="",
        stdout_digest="d",
        decision="allow",
        parsed={},
        at=EARLY,
    )
    values.update(overrides)
    return Observation(**values)


class PersistenceTests(unittest.TestCase):
    def test_save_creates_private_atomic_state_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "nested" / "state"
            state = RunState(engagement="range-lab", target="https://example.test", assets=[asset()])
            store.save(state, root)

            path = root / store.STATE_FILE
            self.assertTrue(path.is_file())
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(list(root.glob(".state.*.tmp")), [])

            restored = store.load(root)
            self.assertEqual(restored, state)

    def test_save_is_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = RunState(engagement="e", target="t", assets=[asset()])
            store.save(state, root)
            first = (root / store.STATE_FILE).read_bytes()
            store.save(state, root)
            second = (root / store.STATE_FILE).read_bytes()
            self.assertEqual(first, second)

    def test_failed_save_leaves_previous_state_intact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = RunState(engagement="e", target="t")
            store.save(state, root)

            state.cycle = -1
            with self.assertRaises(ValueError):
                store.save(state, root)

            restored = store.load(root)
            self.assertEqual(restored.cycle, 0)
            self.assertEqual(list(root.glob(".state.*.tmp")), [])

    def test_load_missing_state_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(FileNotFoundError):
                store.load(Path(tmp) / "absent")

    def test_corrupt_state_names_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / store.STATE_FILE).write_text("{not json", encoding="utf-8")
            with self.assertRaises(store.StateError) as caught:
                store.load(root)
            self.assertIn(store.STATE_FILE, str(caught.exception))


class EventLogTests(unittest.TestCase):
    def test_append_writes_one_json_object_per_line(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = RunState(engagement="e", target="t")
            first = store.append(state, root, {"kind": "cycle", "cycle": 0})
            second = store.append(state, root, {"kind": "action", "at": LATE})

            path = root / store.EVENTS_FILE
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[0])["kind"], "cycle")
            self.assertIn("at", json.loads(lines[0]))
            self.assertEqual(json.loads(lines[1])["at"], LATE)
            self.assertEqual(first["kind"], "cycle")
            self.assertEqual(second["kind"], "action")
            self.assertEqual(len(state.events), 2)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_load_events_round_trips(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = RunState(engagement="e", target="t")
            store.append(state, root, {"kind": "one"})
            store.append(state, root, {"kind": "two"})
            events = store.load_events(root)
            self.assertEqual([event["kind"] for event in events], ["one", "two"])


class NormalizationTests(unittest.TestCase):
    def test_url_normalization(self) -> None:
        self.assertEqual(
            store.normalize_url("HTTPS://Example.Test:443/App?x=1#frag"),
            "https://example.test/App?x=1",
        )
        self.assertEqual(
            store.normalize_url("http://example.test:80"),
            "http://example.test/",
        )
        self.assertEqual(
            store.normalize_url("https://example.test:8443/a?b=2"),
            "https://example.test:8443/a?b=2",
        )

    def test_host_normalization(self) -> None:
        self.assertEqual(store.normalize_host("Example.Test."), "example.test")
        self.assertEqual(store.normalize_host("[2001:DB8::1]"), "2001:db8::1")

    def test_asset_key_separates_url_from_host(self) -> None:
        url_key = store.asset_key(asset())
        host_key = store.asset_key(Asset(kind="host", value="Example.test", host="Example.test"))
        self.assertNotEqual(url_key, host_key)


class AssetMergeTests(unittest.TestCase):
    def test_url_assets_merge_on_normalized_url(self) -> None:
        with tempfile.TemporaryDirectory():
            state = RunState(engagement="e", target="t")
            first = store.merge_asset(state, asset())
            second = store.merge_asset(
                state,
                asset(
                    id="asset-2",
                    value="https://example.test:443/app?x=1#fragment",
                    host="example.test",
                    facts={"status": 301, "tech": ["nginx"], "ip": None},
                    last_seen=LATE,
                ),
            )

            self.assertIs(second, first)
            self.assertEqual(len(state.assets), 1)
            self.assertEqual(first.id, "asset-1")
            self.assertEqual(first.facts["status"], 301)
            self.assertEqual(first.facts["tech"], ["nginx"])
            self.assertNotIn("ip", first.facts)
            self.assertEqual(first.last_seen, LATE)
            self.assertEqual(first.first_seen, EARLY)

    def test_host_assets_merge_on_normalized_host(self) -> None:
        state = RunState(engagement="e", target="t")
        first = store.merge_asset(
            state, Asset(id="h1", kind="host", value="Example.Test.", host="Example.Test.")
        )
        store.merge_asset(state, Asset(id="h2", kind="host", value="example.test", host="example.test"))
        self.assertEqual(len(state.assets), 1)
        self.assertEqual(state.assets[0].id, "h1")

    def test_different_urls_stay_separate(self) -> None:
        state = RunState(engagement="e", target="t")
        store.merge_asset(state, asset())
        store.merge_asset(state, asset(id="asset-2", value="https://example.test/other", path="/other"))
        self.assertEqual(len(state.assets), 2)

    def test_an_explicit_asset_index_is_used_and_updated(self) -> None:
        state = RunState(engagement="e", target="t")
        index: dict[str, Asset] = {}
        first = store.merge_asset(state, asset(), index)
        self.assertIs(index[store.asset_key(first)], first)

        second = store.merge_asset(
            state,
            asset(id="asset-2", value="https://example.test:443/app?x=1#fragment"),
            index,
        )
        self.assertIs(second, first)
        self.assertEqual(len(state.assets), 1)

        third = store.merge_asset(
            state,
            asset(id="asset-3", value="https://example.test/new", path="/new"),
            index,
        )
        self.assertEqual(len(index), 2)
        self.assertIs(index[store.asset_key(third)], third)


class FindingMergeTests(unittest.TestCase):
    def test_dedupe_merges_signals_and_evidence_without_regressing_state(self) -> None:
        state = RunState(engagement="e", target="t")
        first = store.merge_finding(state, finding())
        second = store.merge_finding(
            state,
            finding(
                id="finding-2",
                url="https://EXAMPLE.test:443/app?x=1#frag",
                state="candidate",
                severity="high",
                signals=["a", "b"],
                evidence=[
                    {"digest": "d1", "excerpt": "syntax error", "note": ""},
                    {"digest": "d2", "excerpt": "boolean pair", "note": "sqlmap"},
                ],
                updated_at=LATE,
            ),
        )

        self.assertIs(second, first)
        self.assertEqual(len(state.findings), 1)
        self.assertEqual(first.id, "finding-1")
        self.assertEqual(first.state, "verified")
        self.assertEqual(first.severity, "high")
        self.assertEqual(first.signals, ["a", "b"])
        self.assertEqual([entry["digest"] for entry in first.evidence], ["d1", "d2"])
        self.assertEqual(first.updated_at, LATE)

    def test_param_is_part_of_finding_identity(self) -> None:
        state = RunState(engagement="e", target="t")
        store.merge_finding(state, finding())
        store.merge_finding(state, finding(id="finding-2", param="y"))
        self.assertEqual(len(state.findings), 2)

    def test_class_is_part_of_finding_identity(self) -> None:
        state = RunState(engagement="e", target="t")
        store.merge_finding(state, finding())
        store.merge_finding(state, finding(id="finding-2", cls="xss.reflected"))
        self.assertEqual(len(state.findings), 2)


class CollectionTests(unittest.TestCase):
    def test_hypothesis_add_is_idempotent_by_id(self) -> None:
        state = RunState(engagement="e", target="t")
        first = store.add_hypothesis(state, hypothesis())
        second = store.add_hypothesis(state, hypothesis(state="done"))
        self.assertIs(second, first)
        self.assertEqual(len(state.hypotheses), 1)
        self.assertEqual(first.state, "proposed")

    def test_observation_add_is_idempotent_by_id(self) -> None:
        state = RunState(engagement="e", target="t")
        first = store.add_observation(state, observation())
        second = store.add_observation(state, observation(exit_code=1))
        self.assertIs(second, first)
        self.assertEqual(len(state.observations), 1)
        self.assertEqual(first.exit_code, 0)

    def test_summary_counts(self) -> None:
        state = RunState(
            engagement="e",
            target="t",
            cycle=2,
            assets=[asset(), Asset(id="h", kind="host", value="example.test", host="example.test")],
            findings=[finding()],
            hypotheses=[hypothesis(), hypothesis(id="hyp-2", state="done")],
            observations=[observation()],
            denials=[{"action_id": "a", "checker": "scope"}],
            events=[{"kind": "cycle"}],
            stop_reason="max_cycles",
        )
        summary = store.summary(state)
        self.assertEqual(summary["engagement"], "e")
        self.assertEqual(summary["cycle"], 2)
        self.assertEqual(summary["stop_reason"], "max_cycles")
        self.assertEqual(summary["assets"]["total"], 2)
        self.assertEqual(summary["assets"]["url"], 1)
        self.assertEqual(summary["assets"]["host"], 1)
        self.assertEqual(summary["findings"]["total"], 1)
        self.assertEqual(summary["findings"]["by_state"]["verified"], 1)
        self.assertEqual(summary["hypotheses"]["by_state"]["done"], 1)
        self.assertEqual(summary["observations"], 1)
        self.assertEqual(summary["denials"], 1)
        self.assertEqual(summary["events"], 1)


if __name__ == "__main__":
    unittest.main()
