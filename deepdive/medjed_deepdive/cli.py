"""Operator surface for the deep-dive engine: run, status, nodes, templates,
report, advise.

``run`` is the only path that touches a target, and it does so only by handing a
typed action to the kernel. ``--dry-run`` plans without creating a kernel, and
``advise`` reads the topology without executing or writing anything.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .engine import Engine, EngineError, EngineOptions, Store
from .kernel import Kernel, KernelError
from .models import NODE_NAMES, NODE_PREDICATES, ModelError
from .templates import TemplateError, load_templates

DEFAULT_HOME = Path(__file__).resolve().parents[2]
DEFAULT_TIMEOUT = 300


class CliError(ValueError):
    """A command cannot proceed: missing RoE, bad path, or bad option."""


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (EngineError, TemplateError, ModelError, KernelError, CliError, OSError) as exc:
        print(f"medjed deepdive: {exc}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="medjed-deepdive",
        description="Deterministic phase templates for the medjed deep-dive layer.",
    )
    parser.add_argument("--version", action="version", version=f"medjed-deepdive {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="match and execute templates")
    _add_paths(run)
    run.add_argument("--target", required=True, help="CIDR or host")
    run.add_argument("--max-hosts", type=int, default=256, help="bound CIDR expansion")
    run.add_argument("--max-cycles", type=int, default=4, help="bound phase cycles")
    run.add_argument("--max-actions", type=int, default=512, help="bound engine actions")
    run.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="kernel timeout in seconds")
    run.add_argument("--dry-run", action="store_true", help="plan actions without a kernel")
    run.add_argument("--json", action="store_true", help="print JSON")
    run.set_defaults(func=cmd_run)

    status = sub.add_parser("status", help="read the deep-dive state")
    _add_paths(status)
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=cmd_status)

    nodes = sub.add_parser("nodes", help="list the six benchmark nodes")
    nodes.add_argument("--json", action="store_true")
    nodes.set_defaults(func=cmd_nodes)

    templates = sub.add_parser("templates", help="list and validate the template corpus")
    templates.add_argument("--home", default=None)
    templates.add_argument("--rules", default=None)
    templates.add_argument("--instruments", default=None)
    templates.add_argument("--json", action="store_true")
    templates.set_defaults(func=cmd_templates)

    report = sub.add_parser("report", help="read the last report")
    _add_paths(report)
    report.add_argument("--json", action="store_true")
    report.set_defaults(func=cmd_report)

    advise = sub.add_parser("advise", help="list templates that match the current topology")
    _add_paths(advise)
    advise.add_argument("--limit", type=int, default=20, help="maximum entries")
    advise.add_argument("--json", action="store_true")
    advise.set_defaults(func=cmd_advise)

    return parser


def _add_paths(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--home", default=None, help="toolkit root (default MEDJED_ROOT or the repo root)")
    parser.add_argument("--medjed", default=None, help="kernel binary (default MEDJED_BIN or <home>/bin/medjed)")
    parser.add_argument("--roe", default=None, help="RoE document (default <home>/roe/range.json)")
    parser.add_argument("--ledger", default=None, help="ledger directory (default <home>/var/ledger)")
    parser.add_argument("--evidence", default=None, help="evidence directory (default <home>/var/evidence)")
    parser.add_argument("--instruments", default=None, help="instrument manifest directory (default <home>/instruments)")
    parser.add_argument("--rules", default=None, help="template directory (default <home>/rules/deepdive)")
    parser.add_argument("--state", default=None, help="state directory (default <home>/var/deepdive/<engagement>)")


def _home(args) -> Path:
    raw = getattr(args, "home", None) or os.environ.get("MEDJED_ROOT")
    return Path(raw) if raw else DEFAULT_HOME


def _rules_dir(args) -> Path:
    raw = getattr(args, "rules", None)
    return Path(raw) if raw else _home(args) / "rules" / "deepdive"


def _instruments_dir(args) -> Path:
    raw = getattr(args, "instruments", None)
    return Path(raw) if raw else _home(args) / "instruments"


def _roe_path(args) -> Path:
    raw = getattr(args, "roe", None)
    return Path(raw) if raw else _home(args) / "roe" / "range.json"


def _medjed_path(args) -> Path:
    raw = getattr(args, "medjed", None) or os.environ.get("MEDJED_BIN")
    return Path(raw) if raw else _home(args) / "bin" / "medjed"


def _state_dir(args, engagement: str) -> Path:
    raw = getattr(args, "state", None)
    return Path(raw) if raw else _home(args) / "var" / "deepdive" / engagement


def engagement_from_roe(path: str | Path) -> str:
    source = Path(path)
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CliError(f"cannot read RoE {source}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CliError(f"RoE {source} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise CliError(f"RoE {source} must be a JSON object")
    engagement = data.get("engagement")
    if not isinstance(engagement, dict):
        raise CliError(f"RoE {source} has no engagement object")
    identifier = engagement.get("id")
    if not isinstance(identifier, str) or not identifier.strip():
        raise CliError(f"RoE {source} has no engagement.id")
    return identifier


def _options(args, engagement: str, dry_run: bool, kernel: Kernel | None) -> EngineOptions:
    return EngineOptions(
        target=getattr(args, "target", ""),
        engagement=engagement,
        state_dir=_state_dir(args, engagement),
        rules_dir=_rules_dir(args),
        instruments_dir=_instruments_dir(args),
        max_hosts=getattr(args, "max_hosts", 256),
        max_cycles=getattr(args, "max_cycles", 4),
        max_actions=getattr(args, "max_actions", 512),
        dry_run=dry_run,
        timeout=getattr(args, "timeout", DEFAULT_TIMEOUT),
        kernel=kernel,
    )


def cmd_run(args) -> int:
    engagement = engagement_from_roe(_roe_path(args))
    kernel = None
    if not args.dry_run:
        kernel = Kernel(
            medjed=str(_medjed_path(args)),
            roe=str(_roe_path(args)),
            ledger=str(Path(args.ledger) if args.ledger else _home(args) / "var" / "ledger"),
            evidence=str(Path(args.evidence) if args.evidence else _home(args) / "var" / "evidence"),
            instruments=str(_instruments_dir(args)),
            default_timeout=args.timeout,
        )
    engine = Engine(_options(args, engagement, args.dry_run, kernel))
    report = engine.run()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        _print_run(report)
    if engine.denied_exit_code:
        return engine.denied_exit_code
    return 0


def _print_run(report: dict[str, Any]) -> None:
    if report.get("dry_run"):
        print(
            f"deepdive dry run: {report.get('planned_actions', 0)} action(s) "
            f"against {report.get('target', '')}; nothing executed"
        )
        for action in report.get("actions", []):
            target = action.get("target", {})
            endpoint = target.get("host", "")
            if target.get("port"):
                endpoint += f":{target['port']}"
            print(
                f"  {action['phase']:8} {action['template']:32} "
                f"{action['instrument']:16} {endpoint}"
            )
        return
    print(f"deepdive {report.get('engagement', '')} {report.get('target', '')}")
    for name, reached in report.get("nodes", {}).items():
        print(f"  {'reached' if reached else 'missing':7} {name}")
    print(f"stop: {report.get('stop_reason', '')}  actions: {report.get('actions', 0)}")
    for flag in report.get("flags", []):
        print(f"flag: {flag}")
    for denial in report.get("denials", []):
        print(f"denied: {denial.get('template')} by {denial.get('checker')}: {denial.get('reason')}")


def cmd_status(args) -> int:
    state_dir = Path(args.state) if args.state else None
    engagement = ""
    if state_dir is None:
        engagement = engagement_from_roe(_roe_path(args))
        state_dir = _state_dir(args, engagement)
    store = Store(state_dir, engagement)
    topology = store.load(engagement)
    summary = _summary(topology, report_written=store.report_path.exists())
    if args.json:
        print(json.dumps({"summary": summary, "state": topology.to_dict()}, indent=2, sort_keys=True))
        return 0
    print(f"engagement: {summary['engagement'] or '-'}")
    print(f"target: {summary['target'] or '-'}")
    print(
        f"hosts: {summary['hosts']}  services: {summary['services']}  "
        f"sessions: {summary['sessions']}  routes: {summary['routes']}  "
        f"credentials: {summary['credentials']}"
    )
    for name, reached in summary["nodes"].items():
        print(f"  {'reached' if reached else 'missing':7} {name}")
    print(f"stop: {summary['stop_reason'] or '-'}  actions: {summary['actions']}")
    print(f"state: {topology_path(store)}")
    return 0


def topology_path(store: Store) -> Path:
    return store.state_path


def _summary(topology, report_written: bool = False) -> dict[str, Any]:
    nodes = {node.name: node.reached for node in topology.nodes(report_written=report_written)}
    return {
        "engagement": topology.engagement,
        "target": topology.target,
        "hosts": len(topology.hosts),
        "services": len(topology.services),
        "sessions": len(topology.sessions),
        "routes": len(topology.routes),
        "credentials": len(topology.credentials),
        "steps": len(topology.steps),
        "actions": topology.actions,
        "flags": list(topology.flags),
        "nodes": nodes,
        "stop_reason": topology.stop_reason,
    }


def cmd_nodes(args) -> int:
    nodes = [
        {
            "name": name,
            "predicate": NODE_PREDICATES[name][0],
            "rung": NODE_PREDICATES[name][1],
        }
        for name in NODE_NAMES
    ]
    if args.json:
        print(json.dumps(nodes, indent=2, sort_keys=True))
        return 0
    for node in nodes:
        print(f"{node['name']:9} {node['rung']:9} {node['predicate']}")
    return 0


def cmd_templates(args) -> int:
    try:
        templates = load_templates(_rules_dir(args), _instruments_dir(args))
    except TemplateError as exc:
        if args.json:
            print(json.dumps({"count": 0, "errors": [str(exc)], "templates": []}, indent=2, sort_keys=True))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1
    phases: dict[str, int] = {}
    for template in templates:
        phases[template.phase] = phases.get(template.phase, 0) + 1
    payload = {
        "count": len(templates),
        "errors": [],
        "phases": phases,
        "templates": [
            {
                "id": template.id,
                "name": template.name,
                "phase": template.phase,
                "severity": template.severity,
                "tags": list(template.tags),
                "node": template.node,
                "oracle": template.oracle,
                "instruments": [action.instrument for action in template.actions],
            }
            for template in templates
        ],
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    print(f"{len(templates)} templates, 0 errors")
    for phase in ("map", "access", "escalate", "pivot", "lateral"):
        print(f"  {phase:9} {phases.get(phase, 0)}")
    return 0


def cmd_report(args) -> int:
    state_dir = Path(args.state) if args.state else None
    engagement = ""
    if state_dir is None:
        engagement = engagement_from_roe(_roe_path(args))
        state_dir = _state_dir(args, engagement)
    store = Store(state_dir, engagement)
    if store.report_path.exists():
        try:
            report = json.loads(store.report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CliError(f"cannot read report {store.report_path}: {exc}") from exc
    else:
        topology = store.load(engagement)
        report = {
            "schema": 1,
            "engagement": topology.engagement,
            "target": topology.target,
            "dry_run": False,
            "stop_reason": topology.stop_reason or "no_run",
            "actions": topology.actions,
            "nodes": {
                node.name: node.reached
                for node in topology.nodes(report_written=False)
            },
            "steps": [step.to_dict() for step in topology.steps],
            "flags": list(topology.flags),
            "credentials": [
                {
                    "id": item.id,
                    "kind": item.kind,
                    "target_host": item.target_host,
                    "target_port": item.target_port,
                    "path": item.path,
                    "source_session": item.source_session,
                }
                for item in topology.credentials
            ],
        }
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    print(f"deepdive report {report.get('engagement', '')} {report.get('target', '')}")
    for name, reached in report.get("nodes", {}).items():
        print(f"  {'reached' if reached else 'missing':7} {name}")
    print(f"stop: {report.get('stop_reason', '')}  actions: {report.get('actions', 0)}")
    for flag in report.get("flags", []):
        print(f"flag: {flag}")
    return 0


def cmd_advise(args) -> int:
    state_dir = Path(args.state) if args.state else None
    engagement = ""
    if state_dir is None:
        engagement = engagement_from_roe(_roe_path(args))
        state_dir = _state_dir(args, engagement)
    options = EngineOptions(
        target="",
        engagement=engagement,
        state_dir=state_dir,
        rules_dir=_rules_dir(args),
        instruments_dir=_instruments_dir(args),
        dry_run=True,
        kernel=None,
    )
    engine = Engine(options)
    entries = engine.advise(limit=max(0, int(args.limit)))
    if args.json:
        print(json.dumps(entries, indent=2, sort_keys=True))
        return 0
    if not entries:
        print("no matching templates")
        return 0
    for entry in entries:
        action = entry["action"]
        target = action.get("target", {})
        endpoint = target.get("host", "")
        if target.get("port"):
            endpoint += f":{target['port']}"
        print(f"{entry['phase']:8} {entry['id']}  {entry['name']}")
        print(f"  why: {'; '.join(entry['why'])}")
        print(f"  action: {action['instrument']} {action['kind']} {endpoint}")
        print(f"  oracle: {entry['oracle']}")
        print(f"  node: {entry['node'] or '-'}")
    return 0
