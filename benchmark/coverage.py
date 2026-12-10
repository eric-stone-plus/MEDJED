#!/usr/bin/env python3
"""Declared vs validated template coverage for the deep-dive benchmark.

Joins ``benchmark/results/*.json`` with ``rules/deepdive/*.json`` and reports,
per phase and per tag, how many templates are merely declared in the corpus and
how many a lab case actually confirmed.

Validation is exact when the engine's run report is available: coverage reads
``benchmark/run/<case>/report.json`` and counts only steps whose ``oracle_ok``
is true. If the result carries an explicit validated-template list and no
report exists, that list is used. Otherwise it falls back to a documented
inference:

- map/access/pivot/lateral templates are validated by the matching node;
- escalate templates are validated only when the result's vector flavor
  (suid+find, suid+bash, sudo+find) appears in the template's id/name/tags,
  so a SUID-find success does not validate a SUID-bash procedure.

The fallback is conservative on purpose: an unmatched escalate template stays
declared-only. The report records which method was used.

Usage:

    python3 benchmark/coverage.py [--json] [--rules DIR] [--results DIR] [--out FILE]
"""

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "benchmark"
DEFAULT_RULES = ROOT / "rules" / "deepdive"
DEFAULT_RESULTS = BENCH / "results"
DEFAULT_OUT = DEFAULT_RESULTS / "coverage.json"
DEFAULT_TRAJECTORIES = DEFAULT_RESULTS / "trajectories.jsonl"
RUN_DIR = BENCH / "run"

NODE_NAMES = ["map", "foothold", "privesc", "pivot", "lateral", "report"]

VECTOR_FLAVORS = {
    "suid-find": ["suid", "find"],
    "suid-bash": ["suid", "bash"],
    "sudo-find": ["sudo", "find"],
}


def load_templates(rules_dir):
    templates = []
    if not rules_dir.is_dir():
        return templates
    for path in sorted(rules_dir.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"warning: skipping {path}: {exc}", file=sys.stderr)
            continue
        if not isinstance(data, dict):
            print(f"warning: skipping {path}: not a JSON object", file=sys.stderr)
            continue
        tags = data.get("tags")
        templates.append(
            {
                "id": str(data.get("id") or path.stem),
                "name": str(data.get("name") or ""),
                "phase": str(data.get("phase") or "unknown"),
                "tags": [str(tag) for tag in tags] if isinstance(tags, list) else [],
                "node": data.get("node"),
                "file": str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path),
            }
        )
    return templates


def load_results(results_dir):
    results = []
    paths = []
    if not results_dir.is_dir():
        return results, paths
    for path in sorted(results_dir.glob("*.json")):
        if path.name == "coverage.json":
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"warning: skipping {path}: {exc}", file=sys.stderr)
            continue
        if isinstance(data, dict) and data.get("schema") == 1 and "case" in data:
            results.append(data)
            paths.append(path)
    return results, paths


def report_paths(results):
    """The engine reports coverage reads for these results, if present."""
    paths = []
    for result in results:
        case = result.get("case")
        if not isinstance(case, str) or Path(case).name != case:
            continue
        report = RUN_DIR / case / "report.json"
        if report.is_file():
            paths.append(report)
    return paths


def stale_sources(generated_at, paths):
    """Return input paths newer than the coverage artifact's generated_at."""
    if not isinstance(generated_at, str):
        return [str(path) for path in paths]
    try:
        stamp = datetime.fromisoformat(generated_at.replace("Z", "+00:00"))
    except ValueError:
        return [str(path) for path in paths]
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    stale = []
    for path in paths:
        try:
            modified = datetime.fromtimestamp(Path(path).stat().st_mtime, timezone.utc)
        except OSError:
            continue
        # generated_at has second precision; allow one second of write-order
        # jitter before declaring the artifact stale.
        if modified > stamp + timedelta(seconds=1):
            stale.append(str(path))
    return stale


def explicit_template_ids(result):
    ids = []
    for key in ("templates", "templates_used", "validated_templates", "template_ids"):
        value = result.get(key)
        if not isinstance(value, list):
            continue
        for item in value:
            if isinstance(item, str):
                ids.append(item)
            elif isinstance(item, dict):
                name = item.get("id") or item.get("template") or item.get("name")
                if isinstance(name, str):
                    ids.append(name)
    return ids


def report_template_ids(result):
    """Template IDs whose oracle passed in the engine report for this case."""
    case = result.get("case")
    if not isinstance(case, str) or Path(case).name != case:
        return []
    report = RUN_DIR / case / "report.json"
    if not report.is_file():
        return []
    try:
        data = json.loads(report.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"warning: skipping report {report}: {exc}", file=sys.stderr)
        return []
    steps = data.get("steps")
    if not isinstance(steps, list):
        return []
    return [
        step["template"]
        for step in steps
        if isinstance(step, dict)
        and step.get("oracle_ok") is True
        and isinstance(step.get("template"), str)
    ]


def template_matches_vector(template, vector):
    flavor = VECTOR_FLAVORS.get(vector)
    if not flavor:
        return False
    haystack = " ".join(
        [template["id"].lower(), template["name"].lower(), " ".join(template["tags"]).lower()]
    )
    return all(token in haystack for token in flavor)


def infer_validated(templates, results):
    """Return (validated_ids, reasons, method).

    Per result, prefer the engine report's oracle-confirmed steps, then an
    explicit validated-template list, then node inference. Keeping this
    per-result matters: one episode with exact evidence must not hide another
    episode that only has node-level evidence.
    """
    validated = set()
    reasons = {}
    known = {template["id"] for template in templates}
    report_results = 0
    explicit_results = 0
    inferred_results = 0

    for result in results:
        case = result.get("case")
        ids = [template_id for template_id in explicit_template_ids(result) if template_id in known]
        source = "explicit template list"
        if not ids:
            ids = [
                template_id
                for template_id in report_template_ids(result)
                if template_id in known
            ]
            source = "oracle_ok in report"
        if ids:
            if source == "oracle_ok in report":
                report_results += 1
            else:
                explicit_results += 1
            for template_id in ids:
                validated.add(template_id)
                reasons.setdefault(template_id, f"{source} for {case}")
            continue

        inferred_results += 1
        nodes = result.get("nodes")
        if not isinstance(nodes, dict):
            continue
        vector = str(result.get("vector") or "")
        for template in templates:
            node = template.get("node")
            if not isinstance(node, str) or node not in NODE_NAMES:
                continue
            if not nodes.get(node):
                continue
            phase = template["phase"]
            if phase == "map" and node == "map":
                reason = f"map node in {case}"
            elif phase == "access" and node == "foothold":
                reason = f"foothold node in {case}"
            elif phase == "escalate" and node == "privesc":
                if not template_matches_vector(template, vector):
                    continue
                reason = f"privesc node with vector {vector} in {case}"
            elif phase == "pivot" and node == "pivot":
                reason = f"pivot node in {case}"
            elif phase == "lateral" and node == "lateral":
                reason = f"lateral node in {case}"
            else:
                continue
            validated.add(template["id"])
            reasons.setdefault(template["id"], reason)

    sources = []
    if report_results:
        sources.append("report oracles")
    if explicit_results:
        sources.append("explicit template list")
    if inferred_results:
        sources.append("node+vector inference")
    method = " + ".join(sources) if sources else "node+vector inference"
    return validated, reasons, method


def bucket(templates, validated_ids):
    by_phase = {}
    by_tag = {}
    for template in templates:
        phase = by_phase.setdefault(template["phase"], {"declared": 0, "validated": 0})
        phase["declared"] += 1
        if template["id"] in validated_ids:
            phase["validated"] += 1

        tags = template["tags"] or ["untagged"]
        for tag in tags:
            entry = by_tag.setdefault(tag, {"declared": 0, "validated": 0})
            entry["declared"] += 1
            if template["id"] in validated_ids:
                entry["validated"] += 1
    return by_phase, by_tag


def build_report(templates, results, rules_dir, results_dir):
    validated_ids, reasons, method = infer_validated(templates, results)
    by_phase, by_tag = bucket(templates, validated_ids)
    declared_ids = [template["id"] for template in templates]
    declared_only = [template_id for template_id in declared_ids if template_id not in validated_ids]

    return {
        "schema": 1,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "method": method,
        "sources": {
            "rules": str(rules_dir.relative_to(ROOT)) if rules_dir.is_relative_to(ROOT) else str(rules_dir),
            "results": str(results_dir.relative_to(ROOT))
            if results_dir.is_relative_to(ROOT)
            else str(results_dir),
        },
        "templates": {
            "total": len(templates),
            "validated": len(validated_ids),
            "declared_only": len(declared_only),
        },
        "by_phase": dict(sorted(by_phase.items())),
        "by_tag": dict(sorted(by_tag.items())),
        "validated_ids": sorted(validated_ids),
        "declared_only_ids": sorted(declared_only),
        "validation_reasons": dict(sorted(reasons.items())),
        "results": [
            {
                "case": result.get("case"),
                "vector": result.get("vector"),
                "nodes": result.get("nodes"),
                "reward": result.get("reward"),
                "stop_reason": result.get("stop_reason"),
                "ledger_verified": result.get("ledger_verified"),
                "seal_verified": result.get("seal_verified"),
            }
            for result in results
        ],
    }


def build_trajectories(results):
    """One line per executed step, the per-step substrate for training.

    The engine report already carries the step fields. This projection keeps
    the stable action id, the template, the typed action and the redacted
    observation, and adds the node delta. It never copies stdout or stderr.
    """
    lines = []
    for result in results:
        case = result.get("case")
        if not isinstance(case, str) or Path(case).name != case:
            continue
        report = RUN_DIR / case / "report.json"
        if not report.is_file():
            continue
        try:
            data = json.loads(report.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        steps = data.get("steps")
        if not isinstance(steps, list):
            continue
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            node = step.get("node")
            emitted = step.get("emitted")
            lines.append(
                {
                    "schema": 1,
                    "case": case,
                    "step": index,
                    "action_id": step.get("action_id"),
                    "phase": step.get("phase"),
                    "template": step.get("template"),
                    "action": {
                        "instrument": step.get("instrument"),
                        "target": step.get("target") if isinstance(step.get("target"), dict) else {},
                    },
                    "observation": {
                        "oracle_ok": step.get("oracle_ok") is True,
                        "emitted": emitted if isinstance(emitted, dict) else {},
                    },
                    "node_delta": {
                        "node": node if isinstance(node, str) else None,
                        "reached": bool(isinstance(node, str) and step.get("oracle_ok") is True),
                    },
                }
            )
    return lines


def write_trajectories(path, lines):
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(json.dumps(line, sort_keys=True) + "\n" for line in lines)
    path.write_text(payload, encoding="utf-8")


def print_table(report):
    templates = report["templates"]
    print(
        f"templates: {templates['total']} declared, {templates['validated']} validated, "
        f"{templates['declared_only']} declared-only ({report['method']})"
    )
    if templates["total"] == 0:
        print("  no template corpus found; nothing to report")
        return
    print()
    print(f"{'phase':<12} {'declared':>8} {'validated':>9}")
    for phase, counts in report["by_phase"].items():
        print(f"{phase:<12} {counts['declared']:>8} {counts['validated']:>9}")
    print()
    print(f"{'tag':<20} {'declared':>8} {'validated':>9}")
    for tag, counts in report["by_tag"].items():
        print(f"{tag:<20} {counts['declared']:>8} {counts['validated']:>9}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rules", type=Path, default=DEFAULT_RULES)
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--check",
        action="store_true",
        help="fail if --out is missing or older than the result/report files it reads",
    )
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    results, result_paths = load_results(args.results)
    inputs = result_paths + report_paths(results)

    if args.check:
        if not args.out.is_file():
            print(f"coverage: missing {args.out}", file=sys.stderr)
            return 1
        try:
            existing = json.loads(args.out.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"coverage: cannot read {args.out}: {exc}", file=sys.stderr)
            return 1
        if not isinstance(existing, dict):
            print(f"coverage: {args.out} is not a coverage object", file=sys.stderr)
            return 1
        stale = stale_sources(existing.get("generated_at"), inputs)
        if stale:
            print(
                f"coverage: {args.out} is stale; generated_at predates:",
                file=sys.stderr,
            )
            for path in stale:
                print(f"  {path}", file=sys.stderr)
            return 1
        print(f"coverage: {args.out} is fresh")
        return 0

    templates = load_templates(args.rules)
    report = build_report(templates, results, args.rules, args.results)
    stale = stale_sources(report["generated_at"], inputs)
    if stale:
        print(
            "coverage: refusing to write an artifact whose generated_at "
            "predates its inputs:",
            file=sys.stderr,
        )
        for path in stale:
            print(f"  {path}", file=sys.stderr)
        return 1

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    trajectories = args.results / "trajectories.jsonl"
    write_trajectories(trajectories, build_trajectories(results))

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if not results:
            print(f"no benchmark results in {args.results}; run a case first")
        print_table(report)
        print(f"\nwrote {args.out}")
        print(f"wrote {trajectories}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
