"""CLI contract: dry-run expansion, listings, doctor, report, engine boundary."""

import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from medjed_recon.cli import (
    _markdown_report,
    _restore_seed_asset,
    _same_target,
    _target_asset,
    main,
)
from medjed_recon.models import Asset, Finding, Observation, RunState, now_utc
from medjed_recon import redact
from medjed_recon import state as store


DRY_RULE = {
    "id": "R-TEST-DRY-001",
    "name": "Dry run scan",
    "category": "scan",
    "when": {"all": [{"fact": "url", "op": "matches", "value": "^https?://"}]},
    "then": {
        "hypothesis": "Scan the endpoint",
        "actions": [
            {
                "instrument": "nuclei",
                "kind": "scan",
                "params": {"user_agent": "{ua}"},
                "target": "{url}",
                "timeout": 900,
                "requires": ["ua"],
            }
        ],
        "priority": {"impact": 0.4, "cost": 0.5},
    },
}

HOST_RULE = {
    "id": "R-TEST-HOST-001",
    "name": "Host probe",
    "category": "context",
    "when": {"all": [{"fact": "type", "op": "eq", "value": "host"}]},
    "then": {
        "hypothesis": "Probe the host",
        "actions": [
            {"instrument": "nmap", "kind": "scan", "params": {}, "target": "{host}"}
        ],
        "priority": {"impact": 0.5, "cost": 0.8},
    },
}


def fake_kernel(path: Path, marker: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"#!{sys.executable}\n"
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('called')\n"
        "raise SystemExit(99)\n",
        encoding="utf-8",
    )
    path.chmod(0o755)


def make_home(tmp: Path, rules=(DRY_RULE,)) -> Path:
    home = tmp / "home"
    (home / "roe").mkdir(parents=True)
    (home / "instruments").mkdir(parents=True)
    (home / "rules" / "recon").mkdir(parents=True)
    (home / "roe" / "range.json").write_text(
        json.dumps({"engagement": {"id": "range-lab"}}), encoding="utf-8"
    )
    (home / "instruments" / "demo.json").write_text("{}", encoding="utf-8")
    for index, rule in enumerate(rules):
        (home / "rules" / "recon" / f"rule-{index}.json").write_text(
            json.dumps(rule), encoding="utf-8"
        )
    fake_kernel(home / "bin" / "medjed", home / "kernel-called")
    return home


def run_cli(args):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


class DryRunTests(unittest.TestCase):
    def test_dry_run_expands_rules_without_calling_the_kernel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            code, out, err = run_cli(
                [
                    "run", "--dry-run",
                    "--home", str(home),
                    "--target", "https://Example.test:8443/app?x=1",
                    "--json",
                ]
            )

            self.assertEqual(code, 0, err)
            document = json.loads(out)
            self.assertTrue(document["dry_run"])
            self.assertEqual(document["rules_loaded"], 1)
            self.assertEqual(document["rules_matched"], 1)
            self.assertEqual(len(document["actions"]), 1)
            action = document["actions"][0]
            self.assertEqual(action["instrument"], "nuclei")
            self.assertEqual(action["kind"], "scan")
            self.assertEqual(action["rule_id"], "R-TEST-DRY-001")
            self.assertEqual(
                action["target"],
                {
                    "host": "example.test",
                    "ip": "",
                    "port": 8443,
                    "scheme": "https",
                    "path": "/app?x=1",
                },
            )
            self.assertEqual(action["params"]["user_agent"], "<ua>")
            self.assertFalse((home / "kernel-called").exists())
            self.assertFalse((home / "var" / "recon").exists())

    def test_dry_run_skips_a_rule_that_cannot_render_for_a_bare_host(self) -> None:
        boot = {
            "id": "R-TEST-BOOT-URL-001",
            "name": "Boot URL",
            "category": "context",
            "when": {"all": [{"fact": "type", "op": "eq", "value": "host"}]},
            "then": {
                "hypothesis": "Fetch the URL",
                "actions": [
                    {
                        "instrument": "nuclei",
                        "kind": "scan",
                        "params": {},
                        "target": "{url}",
                    }
                ],
                "priority": {"impact": 0.1, "cost": 0.1},
            },
        }
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp), rules=(boot,))
            code, out, err = run_cli(
                [
                    "run", "--dry-run",
                    "--home", str(home),
                    "--target", "127.0.0.1",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            document = json.loads(out)
            self.assertEqual(document["actions"], [])
            self.assertEqual(len(document["skipped"]), 1)
            self.assertEqual(document["skipped"][0]["rule"], "R-TEST-BOOT-URL-001")

    def test_host_target_uses_host_facts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp), rules=(DRY_RULE, HOST_RULE))
            code, out, err = run_cli(
                ["run", "--dry-run", "--home", str(home), "--target", "Example.test", "--json"]
            )
            self.assertEqual(code, 0, err)
            document = json.loads(out)
            self.assertEqual(document["rules_matched"], 1)
            action = document["actions"][0]
            self.assertEqual(action["rule_id"], "R-TEST-HOST-001")
            self.assertEqual(action["target"]["host"], "example.test")
            self.assertEqual(action["target"]["path"], "")

    def test_no_matching_rule_prints_an_empty_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            code, out, err = run_cli(
                ["run", "--dry-run", "--home", str(home), "--target", "Example.test", "--json"]
            )
            self.assertEqual(code, 0, err)
            document = json.loads(out)
            self.assertEqual(document["rules_matched"], 0)
            self.assertEqual(document["actions"], [])

    def test_ipv6_url_target_keeps_brackets_in_the_asset_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            code, out, err = run_cli(
                [
                    "run", "--dry-run",
                    "--home", str(home),
                    "--target", "https://[2001:db8::1]:8443/app?x=1",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            document = json.loads(out)
            self.assertEqual(document["asset"]["value"], "https://[2001:db8::1]:8443/app?x=1")
            action = document["actions"][0]
            self.assertEqual(action["target"]["host"], "2001:db8::1")
            self.assertEqual(action["target"]["port"], 8443)
            self.assertEqual(action["target"]["path"], "/app?x=1")


class ListingTests(unittest.TestCase):
    def test_rules_lists_the_corpus_as_json_and_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            code, out, err = run_cli(["rules", "--home", str(home), "--json"])
            self.assertEqual(code, 0, err)
            rules = json.loads(out)
            self.assertEqual(len(rules), 1)
            self.assertEqual(rules[0]["id"], "R-TEST-DRY-001")
            self.assertEqual(rules[0]["category"], "scan")

            code, out, err = run_cli(["rules", "--home", str(home)])
            self.assertEqual(code, 0, err)
            self.assertIn("R-TEST-DRY-001", out)
            self.assertIn("Dry run scan", out)

    def test_missing_rules_directory_is_empty(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run_cli(
                ["rules", "--rules", str(Path(tmp) / "absent"), "--json"]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out), [])

    def test_bad_rule_exits_1_and_names_the_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rules = Path(tmp) / "rules"
            rules.mkdir()
            (rules / "broken.json").write_text('{"id": "R-BROKEN"}', encoding="utf-8")
            code, out, err = run_cli(["rules", "--rules", str(rules), "--json"])
            self.assertEqual(code, 1)
            self.assertIn("broken.json", err)

    def test_parsers_is_a_list(self) -> None:
        code, out, err = run_cli(["parsers", "--json"])
        self.assertEqual(code, 0, err)
        names = json.loads(out)
        self.assertIsInstance(names, list)
        self.assertTrue(all(isinstance(name, str) for name in names))
        if (Path(__file__).resolve().parents[1] / "medjed_recon" / "parsers").is_dir():
            self.assertTrue(names)


class DoctorTests(unittest.TestCase):
    def test_doctor_reports_every_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            code, out, err = run_cli(["doctor", "--home", str(home)])
            self.assertEqual(code, 0, err)
            document = json.loads(out)
            self.assertTrue(document["ok"])
            names = {check["name"] for check in document["checks"]}
            self.assertEqual(names, {"python", "kernel", "roe", "rules", "instruments"})

    def test_missing_rules_marks_doctor_not_ok(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            shutil.rmtree(home / "rules")
            code, out, err = run_cli(["doctor", "--home", str(home)])
            self.assertEqual(code, 1)
            document = json.loads(out)
            self.assertFalse(document["ok"])
            rules = next(check for check in document["checks"] if check["name"] == "rules")
            self.assertFalse(rules["ok"])

    def test_missing_kernel_marks_doctor_not_ok(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            (home / "bin" / "medjed").unlink()
            code, out, err = run_cli(["doctor", "--home", str(home)])
            self.assertEqual(code, 1)
            document = json.loads(out)
            kernel = next(check for check in document["checks"] if check["name"] == "kernel")
            self.assertFalse(kernel["ok"])

    def test_environment_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            environment = {"MEDJED_ROOT": str(home), "MEDJED_BIN": str(home / "bin" / "medjed")}
            with mock.patch.dict(os.environ, environment, clear=False):
                code, out, err = run_cli(["doctor"])
            self.assertEqual(code, 0, err)
            document = json.loads(out)
            kernel = next(check for check in document["checks"] if check["name"] == "kernel")
            self.assertEqual(kernel["detail"], str(home / "bin" / "medjed"))


class EngineBoundaryTests(unittest.TestCase):
    @unittest.skipIf(
        importlib.util.find_spec("medjed_recon.engine") is not None,
        "engine unit has landed; this test covers the pre-engine boundary",
    )
    def test_run_without_engine_exits_1_with_a_clear_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            code, out, err = run_cli(
                ["run", "--home", str(home), "--target", "https://example.test", "--json"]
            )
            self.assertEqual(code, 1)
            self.assertIn("engine", err)
            self.assertFalse((home / "kernel-called").exists())
            self.assertFalse((home / "var" / "recon").exists())


class ResumeTargetTests(unittest.TestCase):
    def test_target_digest_matches_after_the_saved_target_is_redacted(self) -> None:
        raw = "http://127.0.0.1:8080/?token=SECRET"
        state = RunState(
            engagement="e",
            target="http://127.0.0.1:8080/?token=<redacted>",
            target_digest=redact.target_digest(raw),
        )
        self.assertTrue(_same_target(state, raw))
        self.assertFalse(
            _same_target(state, "http://127.0.0.1:8080/?token=OTHER")
        )

    def test_restore_seed_asset_puts_the_raw_target_back(self) -> None:
        raw = "http://127.0.0.1:8080/app?token=SECRET"
        seed = _target_asset(raw)
        state = RunState(
            engagement="e",
            target=raw,
            target_digest=redact.target_digest(raw),
            assets=[seed],
        )

        persisted = RunState.from_dict(state.to_dict())
        self.assertNotIn("SECRET", persisted.assets[0].value)
        _restore_seed_asset(persisted, _target_asset(raw))
        self.assertEqual(persisted.assets[0].value, raw)
        self.assertEqual(persisted.assets[0].facts["url"], raw)


class ReportTests(unittest.TestCase):
    def write_state(self, home: Path) -> Path:
        state_dir = home / "var" / "recon" / "range-lab"
        state = RunState(
            engagement="range-lab",
            target="https://example.test",
            cycle=1,
            assets=[
                Asset(
                    id="asset-1",
                    kind="url",
                    value="https://example.test/app",
                    host="example.test",
                    scheme="https",
                    port=443,
                    path="/app",
                    facts={"status": 200},
                )
            ],
            findings=[
                Finding(
                    id="finding-1",
                    asset_id="asset-1",
                    cls="sqli.error",
                    title="Error-based SQL injection",
                    url="https://example.test/app",
                    param="x",
                    severity="high",
                    state="verified",
                )
            ],
            observations=[
                Observation(
                    id="obs-1",
                    hypothesis_id="",
                    action_id="recon-1",
                    instrument="nuclei",
                    kind="scan",
                    target={"host": "example.test"},
                    stdout_digest="digest",
                    decision="allow",
                    parsed={"stdout_truncated": True},
                )
            ],
            started_at=now_utc(),
            stop_reason="max_cycles",
        )
        store.save(state, state_dir)
        return state_dir

    def test_report_json_from_an_explicit_state_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            state_dir = self.write_state(home)
            code, out, err = run_cli(["report", "--state", str(state_dir), "--json"])
            self.assertEqual(code, 0, err)
            summary = json.loads(out)
            self.assertEqual(summary["engagement"], "range-lab")
            self.assertEqual(summary["assets"]["total"], 1)
            self.assertEqual(summary["findings"]["by_state"]["verified"], 1)

    def test_report_uses_the_roe_engagement_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            self.write_state(home)
            code, out, err = run_cli(["report", "--home", str(home), "--json"])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["engagement"], "range-lab")

    def test_report_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            state_dir = self.write_state(home)
            code, out, err = run_cli(["report", "--state", str(state_dir), "--markdown"])
            self.assertEqual(code, 0, err)
            self.assertIn("# Recon report: range-lab", out)
            self.assertIn("sqli.error", out)
            self.assertIn("Truncated tool outputs: 1", out)

    def test_markdown_report_redacts_an_in_memory_finding_url(self) -> None:
        state = RunState(
            engagement="e",
            target="https://example.test/",
            findings=[
                Finding(
                    id="finding-1",
                    asset_id="asset-1",
                    cls="x",
                    title="t",
                    url="https://example.test/?sig=REPORTSECRET",
                    severity="low",
                    state="candidate",
                )
            ],
        )
        out = _markdown_report(state, store.summary(state))
        self.assertNotIn("REPORTSECRET", out)

    def test_missing_state_exits_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run_cli(["report", "--state", str(Path(tmp) / "absent")])
            self.assertEqual(code, 1)
            self.assertIn("state", err)


class ArgumentTests(unittest.TestCase):
    def test_no_command_returns_usage_code(self) -> None:
        code, out, err = run_cli([])
        self.assertEqual(code, 2)

    def test_run_requires_a_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = make_home(Path(tmp))
            code, out, err = run_cli(["run", "--dry-run", "--home", str(home)])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
