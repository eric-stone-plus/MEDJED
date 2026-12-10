"""Engine contract: the six beats, gate handling, budgets, verification.

The engine is exercised through its public boundary, ``engine.run``, with a
fake kernel object. The fake records the exact action documents the engine
sends, so a test can prove that every target action crossed the gate and that
no action was built with a free-form argv field.
"""

from __future__ import annotations

import hashlib
import json
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from medjed_recon import engine, redact
from medjed_recon import state as store
from medjed_recon.graph import Graph, ParsedRun
from medjed_recon.kernel import Decision, ExecResult
from medjed_recon.models import Asset, Finding, Hypothesis, RunState
from medjed_recon.parsers import ParsedObservation
from medjed_recon.rules import load_rules


def allowed(
    stdout: str = "",
    exit_code: int = 0,
    timed_out: bool = False,
    stdout_truncated: bool = False,
    stderr_truncated: bool = False,
) -> ExecResult:
    return ExecResult(
        decision=Decision("allow", checker="test", reason="in scope"),
        exit_code=exit_code,
        stdout=stdout,
        stderr="",
        stdout_digest="digest-stdout",
        stderr_digest="digest-stderr",
        stdin_digest="digest-stdin",
        ledger="/tmp/ledger/eng-test.jsonl",
        timed_out=timed_out,
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
    )


def refused(verdict: str = "deny") -> ExecResult:
    return ExecResult(
        decision=Decision(verdict, checker="scope", reason="not in scope"),
        exit_code=0,
        ledger="/tmp/ledger/eng-test.jsonl",
    )


class FakeKernel:
    """Records every action and returns canned results in order."""

    def __init__(self, results=()) -> None:
        self.results = list(results)
        self.calls: list[dict] = []
        self.timeouts: list[int | None] = []
        self.lanes: list[str | None] = []

    def exec(
        self, action: dict, timeout: int | None = None, lane: str | None = None
    ) -> ExecResult:
        self.calls.append(json.loads(json.dumps(action)))
        self.timeouts.append(timeout)
        self.lanes.append(lane)
        if not self.results:
            return allowed("")
        result = self.results.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


def url_asset(value: str, asset_id: str = "asset-target", depth: int = 0) -> Asset:
    split = urlsplit(value)
    host = (split.hostname or "").lower()
    port = split.port or (443 if split.scheme == "https" else 80)
    path = split.path or "/"
    if split.query:
        path = f"{path}?{split.query}"
    facts = {
        "url": value,
        "host": host,
        "scheme": split.scheme,
        "port": port,
        "path": path,
        "type": "url",
        "depth": depth,
    }
    return Asset(
        id=asset_id,
        kind="url",
        value=value,
        host=host,
        scheme=split.scheme,
        port=port,
        path=path,
        facts=facts,
    )


def rule_document(
    rule_id: str = "R-TEST-SCAN-001",
    instrument: str = "recon-lines",
    requires=(),
    params=None,
    when=None,
    impact: float = 0.5,
    cost: float = 0.1,
) -> dict:
    return {
        "id": rule_id,
        "name": f"Test rule {rule_id}",
        "category": "scan",
        "when": when
        or {"all": [{"fact": "url", "op": "matches", "value": "^https?://"}]},
        "then": {
            "hypothesis": "Exercise one typed action",
            "actions": [
                {
                    "instrument": instrument,
                    "kind": "probe",
                    "params": dict(params or {}),
                    "target": "{url}",
                    "requires": list(requires),
                }
            ],
            "priority": {"impact": impact, "cost": cost},
        },
    }


def two_action_rule(
    rule_id: str = "R-TEST-TWO-001",
    first: dict | None = None,
    second: dict | None = None,
) -> dict:
    return {
        "id": rule_id,
        "name": f"Test chain {rule_id}",
        "category": "chain",
        "when": {
            "all": [{"fact": "url", "op": "matches", "value": "^https?://"}]
        },
        "then": {
            "hypothesis": "Exercise a two-action chain",
            "actions": [first or {}, second or {}],
            "priority": {"impact": 0.5, "cost": 0.1},
        },
    }


def write_rules(root: Path, *documents: dict) -> Path:
    directory = root / "rules"
    directory.mkdir(parents=True, exist_ok=True)
    for index, document in enumerate(documents):
        (directory / f"rule-{index}.json").write_text(
            json.dumps(document), encoding="utf-8"
        )
    return directory


def make_state(engagement: str = "eng-test", *assets: Asset) -> RunState:
    assets = assets or (url_asset("http://target.test/"),)
    return RunState(engagement=engagement, target=assets[0].value, assets=list(assets))


def run_engine(
    state: RunState,
    kernel: FakeKernel,
    rules,
    root: Path,
    *,
    max_cycles: int = 3,
    max_depth: int = 2,
    max_actions: int = 20,
):
    return engine.run(
        state,
        kernel=kernel,
        rules=rules,
        state_dir=root / "state",
        max_cycles=max_cycles,
        max_depth=max_depth,
        max_actions=max_actions,
    )


class FullCycleTests(unittest.TestCase):
    def test_observe_merges_discovered_assets_and_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(write_rules(root, rule_document()))
            state = make_state()
            kernel = FakeKernel(
                [allowed("https://target.test/admin\nhttp://target.test/login\n")]
            )

            result = run_engine(state, kernel, rules, root, max_cycles=1)

            self.assertEqual(len(kernel.calls), 1)
            action = kernel.calls[0]
            self.assertEqual(action["instrument"], "recon-lines")
            self.assertEqual(action["engagement"], "eng-test")
            self.assertEqual(action["requested_by"], "medjed-recon")
            self.assertNotIn("argv", action)
            self.assertEqual(action["target"]["path"], "/")

            self.assertEqual(len(result.observations), 1)
            observation = result.observations[0]
            self.assertEqual(observation.decision, "allow")
            self.assertEqual(observation.exit_code, 0)
            self.assertEqual(observation.stdout, "")
            self.assertEqual(observation.stdout_digest, "digest-stdout")
            self.assertIn("lines:", observation.parsed["summary"])

            values = {asset.value for asset in result.assets}
            self.assertIn("https://target.test/admin", values)
            self.assertIn("http://target.test/login", values)
            self.assertEqual(result.stop_reason, "max_cycles")
            self.assertEqual(store.load(root / "state").stop_reason, "max_cycles")


class GateTests(unittest.TestCase):
    def test_deny_and_approval_are_recorded_and_do_not_abort(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(write_rules(root, rule_document()))
            state = make_state(
                "eng-test",
                url_asset("http://a.test/", "asset-a"),
                url_asset("http://b.test/", "asset-b"),
            )
            kernel = FakeKernel([refused("deny"), refused("require_approval")])

            result = run_engine(state, kernel, rules, root, max_cycles=1)

            self.assertEqual(len(kernel.calls), 2)
            self.assertEqual(
                [entry["verdict"] for entry in result.denials],
                ["deny", "require_approval"],
            )
            self.assertEqual(len(result.observations), 2)
            self.assertEqual(
                [observation.decision for observation in result.observations],
                ["deny", "require_approval"],
            )
            self.assertEqual(result.stop_reason, "no_progress")

    def test_a_denial_streak_stops_the_loop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(write_rules(root, rule_document()))
            state = make_state(
                "eng-test",
                url_asset("http://a.test/", "asset-a"),
                url_asset("http://b.test/", "asset-b"),
                url_asset("http://c.test/", "asset-c"),
            )
            kernel = FakeKernel([refused("deny"), refused("deny"), refused("deny")])

            result = run_engine(state, kernel, rules, root, max_cycles=3)

            self.assertEqual(len(kernel.calls), 3)
            self.assertEqual(result.stop_reason, "denial_streak")

    def test_nonzero_exit_and_timeout_are_observations_not_crashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(write_rules(root, rule_document()))
            state = make_state(
                "eng-test",
                url_asset("http://a.test/", "asset-a"),
                url_asset("http://b.test/", "asset-b"),
            )
            kernel = FakeKernel(
                [allowed("partial", exit_code=1), allowed("", timed_out=True)]
            )

            result = run_engine(state, kernel, rules, root, max_cycles=2)

            self.assertEqual(len(result.observations), 2)
            self.assertEqual(result.observations[0].exit_code, 1)
            self.assertFalse(result.observations[0].parsed["timed_out"])
            self.assertTrue(result.observations[1].parsed["timed_out"])
            self.assertEqual(result.stop_reason, "no_progress")


class BudgetTests(unittest.TestCase):
    def test_max_actions_stops_before_the_next_invocation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(write_rules(root, rule_document()))
            state = make_state(
                "eng-test",
                url_asset("http://a.test/", "asset-a"),
                url_asset("http://b.test/", "asset-b"),
            )
            kernel = FakeKernel([allowed("")])

            result = run_engine(
                state, kernel, rules, root, max_cycles=3, max_actions=1
            )

            self.assertEqual(len(kernel.calls), 1)
            self.assertEqual(result.stop_reason, "max_actions")
            self.assertEqual(store.summary(result)["stop_reason"], "max_actions")

    def test_a_done_hypothesis_is_not_executed_again_on_resume(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(write_rules(root, rule_document()))
            state = make_state("eng-test", url_asset("http://a.test/", "asset-a"))
            first = run_engine(
                state, FakeKernel([allowed("")]), rules, root, max_cycles=1
            )
            self.assertEqual(store.summary(first)["hypotheses"]["by_state"]["done"], 1)

            loaded = store.load(root / "state")
            second_kernel = FakeKernel([])
            run_engine(loaded, second_kernel, rules, root, max_cycles=1)
            self.assertEqual(second_kernel.calls, [])

    def test_a_cycle_that_learns_nothing_stops_with_no_progress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(write_rules(root, rule_document()))
            kernel = FakeKernel([allowed("")])

            result = run_engine(
                make_state(), kernel, rules, root, max_cycles=5
            )

            self.assertEqual(len(kernel.calls), 1)
            self.assertEqual(result.stop_reason, "no_progress")


class VerificationTests(unittest.TestCase):
    def finding(self, state: RunState) -> Finding:
        finding = Finding(
            id="finding-lfi",
            asset_id="asset-target",
            cls="lfi.suspected",
            title="Path traversal",
            url="http://target.test/download?file=x",
            param="file",
            severity="high",
            detector="test",
        )
        state.findings.append(finding)
        return finding

    def test_a_marker_promotes_a_finding_to_verified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = make_state()
            finding = self.finding(state)
            kernel = FakeKernel(
                [allowed("root:x:0:0:root:/root:/bin/bash\n")]
            )

            result = run_engine(
                state, kernel, [], root, max_cycles=2, max_actions=5
            )

            self.assertEqual(len(kernel.calls), 1)
            self.assertEqual(kernel.calls[0]["instrument"], "recon-curl")
            self.assertEqual(result.findings[0].state, "verified")
            self.assertEqual(result.findings[0].evidence[-1]["excerpt"], "root:x:0:0:")
            self.assertEqual(len(result.observations), 1)
            self.assertEqual(result.stop_reason, "complete")

    def test_a_missing_marker_refutes_the_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = make_state()
            self.finding(state)
            kernel = FakeKernel([allowed("welcome to the app\n")])

            result = run_engine(
                state, kernel, [], root, max_cycles=2, max_actions=5
            )

            self.assertEqual(result.findings[0].state, "false_positive")
            self.assertIn("did not observe", result.findings[0].kill_condition)

    def test_a_denied_validator_leaves_the_finding_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = make_state()
            self.finding(state)
            kernel = FakeKernel([refused("deny")])

            result = run_engine(
                state, kernel, [], root, max_cycles=2, max_actions=5
            )

            self.assertEqual(result.findings[0].state, "candidate")
            self.assertEqual(len(result.denials), 1)
            self.assertEqual(result.observations[0].decision, "deny")


class RequirementTests(unittest.TestCase):
    def test_an_unresolved_requirement_is_skipped_never_executed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(
                write_rules(
                    root,
                    rule_document(
                        instrument="recon-subfinder",
                        requires=("domain",),
                        params={"domain": "{domain}"},
                    ),
                )
            )
            state = make_state(
                "eng-test", url_asset("http://127.0.0.1:8080/", "asset-ip")
            )
            kernel = FakeKernel([])

            result = run_engine(state, kernel, rules, root, max_cycles=2)

            self.assertEqual(kernel.calls, [])
            self.assertEqual(len(result.observations), 1)
            skipped = result.observations[0]
            self.assertEqual(skipped.decision, "")
            self.assertTrue(skipped.parsed["skipped"])
            self.assertIn("domain", skipped.parsed["summary"])
            self.assertEqual(result.hypotheses[0].state, "blocked")
            self.assertIn("unresolved requirement", result.hypotheses[0].last_error)
            self.assertTrue(result.stop_reason)

    def test_the_out_requirement_binds_to_the_run_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(
                write_rules(
                    root,
                    rule_document(
                        instrument="recon-curl",
                        requires=("out",),
                        params={"out": "{out}/backup.bin"},
                    ),
                )
            )
            state = make_state(
                "eng-test", url_asset("http://127.0.0.1:8080/", "asset-ip")
            )
            kernel = FakeKernel([allowed("")])

            result = run_engine(state, kernel, rules, root, max_cycles=1)

            self.assertEqual(len(kernel.calls), 1)
            expected_dir = (
                root
                / "state"
                / "out"
                / hashlib.sha256(store.asset_key(state.assets[0]).encode()).hexdigest()[:16]
            )
            self.assertEqual(
                kernel.calls[0]["params"]["out"],
                str(expected_dir / "backup.bin"),
            )
            self.assertEqual(result.stop_reason, "no_progress")

    def test_an_asset_fact_cannot_shadow_the_run_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(
                write_rules(
                    root,
                    rule_document(
                        instrument="recon-curl",
                        requires=("out",),
                        params={"out": "{out}/backup.bin"},
                    ),
                )
            )
            asset = url_asset("http://127.0.0.1:8080/", "asset-ip")
            asset.facts["out"] = "/target/controlled"
            state = make_state("eng-test", asset)
            kernel = FakeKernel([allowed("")])

            run_engine(state, kernel, rules, root, max_cycles=1)

            self.assertEqual(len(kernel.calls), 1)
            self.assertTrue(
                kernel.calls[0]["params"]["out"].startswith(str(root / "state" / "out"))
            )
            self.assertNotIn("/target/controlled", kernel.calls[0]["params"]["out"])

    def test_a_failed_producer_stops_its_consumer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(
                write_rules(
                    root,
                    two_action_rule(
                        first={
                            "instrument": "recon-curl",
                            "kind": "probe",
                            "params": {"out": "{out}/backup.bin"},
                            "target": "{url}",
                            "requires": ["out"],
                        },
                        second={
                            "instrument": "recon-trufflehog",
                            "kind": "scan",
                            "params": {"path": "{out}/backup.bin"},
                            "target": "{host}",
                            "requires": ["out"],
                        },
                    ),
                )
            )
            state = make_state(
                "eng-test", url_asset("http://127.0.0.1:8080/", "asset-ip")
            )
            kernel = FakeKernel([allowed("", exit_code=22)])

            result = run_engine(state, kernel, rules, root, max_cycles=1)

            self.assertEqual(len(kernel.calls), 1)
            self.assertEqual(kernel.calls[0]["instrument"], "recon-curl")
            self.assertEqual(result.hypotheses[0].state, "failed")
            self.assertIn("producer", result.hypotheses[0].last_error)

    def test_two_assets_get_distinct_out_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(
                write_rules(
                    root,
                    rule_document(
                        instrument="recon-curl",
                        requires=("out",),
                        params={"out": "{out}/backup.bin"},
                    ),
                )
            )
            state = make_state(
                "eng-test",
                url_asset("http://127.0.0.1:8080/", "asset-a"),
                url_asset("http://127.0.0.1:8081/", "asset-b"),
            )
            kernel = FakeKernel([allowed(""), allowed("")])

            run_engine(state, kernel, rules, root, max_cycles=1)

            self.assertEqual(len(kernel.calls), 2)
            paths = {call["params"]["out"] for call in kernel.calls}
            self.assertEqual(len(paths), 2)
            for path in paths:
                self.assertTrue(path.startswith(str(root / "state" / "out")))

    def test_a_requirement_satisfied_by_an_earlier_observation_runs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            producer = rule_document(
                "R-A-DOMAIN",
                instrument="recon-subfinder",
                params={"domain": "target.test"},
                when={
                    "all": [
                        {"fact": "url", "op": "matches", "value": "^https?://"},
                        {"fact": "domain", "op": "exists", "value": False},
                    ]
                },
            )
            consumer = rule_document(
                "R-B-DOMAIN",
                instrument="recon-httpx",
                requires=("domain",),
                params={"headers": "Host: {domain}"},
                when={
                    "all": [
                        {"fact": "url", "op": "matches", "value": "^https?://"},
                        {"fact": "domain", "op": "exists", "value": True},
                    ]
                },
            )
            rules = load_rules(write_rules(root, producer, consumer))
            kernel = FakeKernel(
                [allowed("sub.target.test\n"), allowed("")]
            )

            result = run_engine(
                make_state(), kernel, rules, root, max_cycles=3
            )

            self.assertEqual(
                [call["instrument"] for call in kernel.calls],
                ["recon-subfinder", "recon-httpx"],
            )
            self.assertEqual(kernel.calls[1]["params"]["headers"], "Host: target.test")
            self.assertFalse(
                any(observation.parsed.get("skipped") for observation in result.observations)
            )
            self.assertEqual(result.stop_reason, "no_progress")

    def test_a_finding_extra_can_satisfy_a_later_requirement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            producer = rule_document(
                "R-A-SSRF",
                instrument="recon-nuclei",
                when={
                    "all": [
                        {"fact": "url", "op": "matches", "value": "^https?://"},
                        {"fact": "depth", "op": "eq", "value": 0},
                    ]
                },
            )
            consumer = rule_document(
                "R-B-SSRF",
                instrument="recon-curl",
                requires=("ssrf_param", "ssrf_url"),
                params={"headers": "X-{ssrf_param}: {ssrf_url}"},
                when={
                    "all": [
                        {"fact": "url", "op": "matches", "value": "^https?://"},
                        {"fact": "depth", "op": "eq", "value": 1},
                        {"fact": "ssrf_url", "op": "exists", "value": True},
                        {"fact": "ssrf_param", "op": "exists", "value": True},
                    ]
                },
            )
            rules = load_rules(write_rules(root, producer, consumer))
            nuclei = {
                "template-id": "ssrf-param",
                "info": {"name": "SSRF parameter", "severity": "high", "tags": ["ssrf"]},
                "matched-at": "http://target.test/proxy?url=http://169.254.169.254/latest/meta-data/",
                "type": "http",
            }
            kernel = FakeKernel(
                [
                    allowed(json.dumps(nuclei) + "\n"),
                    allowed("no replay marker\n"),
                    allowed(""),
                ]
            )

            result = run_engine(
                make_state(), kernel, rules, root, max_cycles=2
            )

            # The replay validator runs between the producer and the consumer,
            # because the finding is verified before the next planning beat.
            self.assertEqual(
                [call["instrument"] for call in kernel.calls],
                ["recon-nuclei", "recon-curl", "recon-curl"],
            )
            self.assertTrue(kernel.calls[1]["note"].startswith("verify "))
            self.assertEqual(
                kernel.calls[2]["params"]["headers"],
                "X-url: http://target.test/proxy",
            )
            self.assertFalse(
                any(observation.parsed.get("skipped") for observation in result.observations)
            )


class TruncationTests(unittest.TestCase):
    def test_truncation_flags_reach_the_observation_and_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(write_rules(root, rule_document()))
            state = make_state()
            kernel = FakeKernel(
                [allowed("", stdout_truncated=True, stderr_truncated=True)]
            )

            result = run_engine(state, kernel, rules, root, max_cycles=1)

            observation = result.observations[0]
            self.assertTrue(observation.parsed["stdout_truncated"])
            self.assertTrue(observation.parsed["stderr_truncated"])
            summary = store.summary(result)
            self.assertEqual(summary["truncated_observations"], 1)
            loaded = store.load(root / "state")
            self.assertTrue(loaded.observations[0].parsed["stdout_truncated"])


class OverflowTests(unittest.TestCase):
    def test_an_overflowing_json_number_is_dead_lettered_not_aborting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(
                write_rules(root, rule_document(instrument="recon-httpx"))
            )
            state = make_state()
            kernel = FakeKernel(
                [
                    allowed(
                        '{"url":"http://target.test/","status_code":1e999}\n'
                    )
                ]
            )

            result = run_engine(state, kernel, rules, root, max_cycles=1)

            self.assertTrue((root / "state" / "state.json").exists())
            self.assertEqual(result.observations[0].parsed["dead_letter"], 1)
            self.assertEqual(len(result.assets), 1)

    def test_a_bad_asset_document_is_dead_lettered_by_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rule = load_rules(
                write_rules(
                    root,
                    rule_document(
                        when={
                            "all": [
                                {"fact": "never_matches", "op": "exists", "value": True}
                            ]
                        }
                    ),
                )
            )[0]
            seed = url_asset("http://target.test/", "asset-seed")
            state = RunState(
                engagement="eng-test", target=seed.value, assets=[seed]
            )
            graph = Graph(state, [rule], max_depth=2)
            parsed = ParsedObservation(
                tool="test",
                assets=[
                    {
                        "kind": "url",
                        "value": "http://target.test/bad",
                        "extra": {"status_code": float("inf")},
                    }
                ],
            )
            run = ParsedRun(
                parsed=parsed,
                asset=seed,
                hypothesis=Hypothesis(id="h", rule_id=rule.id, asset_id=seed.id),
                action={"id": "a", "instrument": "x"},
                result=allowed(""),
                rule_id=rule.id,
            )

            graph.merge([run])

            self.assertEqual(len(state.assets), 1)
            self.assertTrue(parsed.dead_letter)
            self.assertIn("asset rejected", parsed.dead_letter[0])


class ChainTests(unittest.TestCase):
    NORMAL = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"
    GENERATED = "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0."

    def chain_rule(self) -> dict:
        return two_action_rule(
            first={
                "instrument": "recon-jwt_tool",
                "kind": "verify",
                "params": {"token": "{token}", "mode": "a"},
                "target": "{url}",
                "requires": ["token"],
            },
            second={
                "instrument": "recon-curl",
                "kind": "verify",
                "params": {"headers": "Authorization: Bearer {tampered}"},
                "target": "{url}/api/me",
                "requires": ["tampered"],
            },
        )

    def jwt_state(self) -> tuple[RunState, Asset]:
        asset = url_asset("http://target.test/", "asset-jwt")
        asset.facts["token"] = self.NORMAL
        return (
            RunState(
                engagement="eng-test",
                target="http://target.test/",
                assets=[asset],
            ),
            asset,
        )

    def test_a_generated_token_is_visible_to_the_dependent_action(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(write_rules(root, self.chain_rule()))
            state, asset = self.jwt_state()
            kernel = FakeKernel(
                [allowed(f"[+] {self.GENERATED}\n"), allowed("")]
            )

            result = run_engine(state, kernel, rules, root, max_cycles=1)

            self.assertEqual(
                [call["instrument"] for call in kernel.calls],
                ["recon-jwt_tool", "recon-curl"],
            )
            self.assertIn(
                self.GENERATED, kernel.calls[1]["params"]["headers"]
            )
            self.assertEqual(result.hypotheses[0].state, "done")
            self.assertEqual(asset.facts["tampered"], self.GENERATED)

    def test_a_missing_generated_value_blocks_the_chain_instead_of_done(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(write_rules(root, self.chain_rule()))
            state, _ = self.jwt_state()
            kernel = FakeKernel([allowed("")])

            result = run_engine(state, kernel, rules, root, max_cycles=1)

            self.assertEqual(
                [call["instrument"] for call in kernel.calls],
                ["recon-jwt_tool"],
            )
            self.assertEqual(result.hypotheses[0].state, "blocked")
            self.assertIn("unresolved requirement", result.hypotheses[0].last_error)
            self.assertIn("tampered", result.hypotheses[0].last_error)


class ResumeTests(unittest.TestCase):
    def two_action_document(self) -> dict:
        return two_action_rule(
            first={
                "instrument": "recon-lines",
                "kind": "probe",
                "params": {},
                "target": "{url}",
            },
            second={
                "instrument": "recon-lines",
                "kind": "probe",
                "params": {},
                "target": "{url}",
            },
        )

    def test_a_crash_after_an_observation_resumes_without_repeating_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rules = load_rules(write_rules(root, self.two_action_document()))
            state = make_state("eng-test", url_asset("http://a.test/", "asset-a"))
            crashing = FakeKernel([allowed(""), RuntimeError("simulated crash")])

            with self.assertRaises(RuntimeError):
                run_engine(state, crashing, rules, root, max_cycles=1)

            loaded = store.load(root / "state")
            running = [h for h in loaded.hypotheses if h.state == "running"]
            self.assertEqual(len(running), 1)
            self.assertEqual(len(loaded.observations), 1)
            first_action_id = loaded.observations[0].action_id

            resumed = FakeKernel([allowed("")])
            result = run_engine(loaded, resumed, rules, root, max_cycles=2)

            self.assertEqual(len(resumed.calls), 1)
            self.assertNotEqual(resumed.calls[0]["id"], first_action_id)
            self.assertEqual(result.hypotheses[0].state, "done")
            self.assertEqual(len(result.observations), 2)

    def test_a_crashed_jwt_chain_recovers_its_generated_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            chain = ChainTests()
            rules = load_rules(write_rules(root, chain.chain_rule()))
            state, _ = chain.jwt_state()
            crashing = FakeKernel(
                [allowed(f"[+] {chain.GENERATED}\n"), RuntimeError("simulated crash")]
            )

            with self.assertRaises(RuntimeError):
                run_engine(state, crashing, rules, root, max_cycles=1)

            loaded = store.load(root / "state")
            self.assertEqual(len(loaded.observations), 1)
            self.assertEqual(
                loaded.observations[0].parsed["context"]["tampered"],
                chain.GENERATED,
            )

            resumed = FakeKernel([allowed("")])
            result = run_engine(loaded, resumed, rules, root, max_cycles=2)

            self.assertEqual(len(resumed.calls), 1)
            self.assertIn(chain.GENERATED, resumed.calls[0]["params"]["headers"])
            self.assertEqual(result.hypotheses[0].state, "done")


class MergeScaleTests(unittest.TestCase):
    def test_five_thousand_assets_merge_through_the_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rule = load_rules(
                write_rules(
                    root,
                    rule_document(
                        when={
                            "all": [
                                {"fact": "never_matches", "op": "exists", "value": True}
                            ]
                        }
                    ),
                )
            )[0]
            seed = url_asset("http://target.test/", "asset-seed")
            state = RunState(
                engagement="eng-test", target=seed.value, assets=[seed]
            )
            graph = Graph(state, [rule], max_depth=2)
            parsed = ParsedObservation(
                tool="test",
                assets=[
                    {"kind": "url", "value": f"http://target.test/p/{index}", "extra": {}}
                    for index in range(5000)
                ],
            )
            run = ParsedRun(
                parsed=parsed,
                asset=seed,
                hypothesis=Hypothesis(id="h", rule_id=rule.id, asset_id=seed.id),
                action={"id": "a", "instrument": "x"},
                result=allowed(""),
                rule_id=rule.id,
            )

            start = time.perf_counter()
            graph.merge([run])
            elapsed = time.perf_counter() - start

            self.assertEqual(len(state.assets), 5001)
            self.assertLess(elapsed, 5.0)


class DeterminismTests(unittest.TestCase):
    def test_the_same_state_and_fake_kernel_produce_the_same_state(self) -> None:
        fixed = "2026-01-01T00:00:00.000000Z"
        results: list[dict] = []
        actions: list[list[str]] = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                rules = load_rules(write_rules(root, rule_document()))
                state = make_state()
                state.started_at = fixed
                for asset in state.assets:
                    asset.first_seen = fixed
                    asset.last_seen = fixed
                kernel = FakeKernel([allowed("https://target.test/admin\n")])
                result = engine.run(
                    state,
                    kernel=kernel,
                    rules=rules,
                    state_dir=root / "state",
                    max_cycles=1,
                    max_depth=2,
                    max_actions=20,
                    now=lambda: fixed,
                )
                actions.append([call["id"] for call in kernel.calls])
                results.append(result.to_dict())
        self.assertEqual(actions[0], actions[1])
        self.assertEqual(results[0], results[1])


class LaneTests(unittest.TestCase):
    def test_prefers_lane_is_carried_as_a_kernel_argument_not_a_field(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            instruments = root / "instruments"
            instruments.mkdir()
            (instruments / "lane.json").write_text(
                json.dumps(
                    {"name": "recon-lane", "prefers_lane": True, "kinds": ["probe"]}
                ),
                encoding="utf-8",
            )
            rules = load_rules(
                write_rules(root, rule_document(instrument="recon-lane"))
            )
            kernel = FakeKernel([allowed("")])
            kernel.instruments = str(instruments)

            result = engine.run(
                make_state(),
                kernel=kernel,
                rules=rules,
                state_dir=root / "state",
                max_cycles=1,
                max_depth=2,
                max_actions=5,
                lane="/run/lane.sock",
            )

            self.assertEqual(kernel.lanes, ["/run/lane.sock"])
            self.assertNotIn("lane", kernel.calls[0])
            self.assertTrue(result.stop_reason)


if __name__ == "__main__":
    unittest.main()
