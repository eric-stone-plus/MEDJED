"""Command-line surface for the recon package.

The kernel binary is the operator surface in production; this module is the
directly callable development surface and the place where path defaults from
TOOLKIT-PLAN section 5.6 live.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import platform
import re
import shutil
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from . import redact
from . import state as store
from .kernel import Kernel, KernelError
from .models import Asset, ModelError, RunState, new_id
from .rules import RuleError, evaluate, load_rules, render_actions


_ENGAGEMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")
_URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_HTTP_SCHEMES = frozenset({"http", "https"})


@dataclass(frozen=True)
class Paths:
    home: Path
    medjed: Path
    roe: Path
    ledger: Path
    evidence: Path
    instruments: Path


def _repo_root() -> Path:
    candidate = Path(__file__).resolve().parents[2]
    if any((candidate / name).exists() for name in ("bin", "instruments", "kernel", "rules")):
        return candidate
    return Path.home() / ".local" / "share" / "medjed"


def _resolve_paths(args: argparse.Namespace) -> Paths:
    raw_home = getattr(args, "home", None) or os.environ.get("MEDJED_ROOT")
    home = Path(raw_home).expanduser().resolve() if raw_home else _repo_root()
    raw_medjed = (
        getattr(args, "medjed", None) or os.environ.get("MEDJED_BIN") or str(home / "bin" / "medjed")
    )
    raw_roe = getattr(args, "roe", None)
    raw_ledger = getattr(args, "ledger", None)
    raw_evidence = getattr(args, "evidence", None)
    raw_instruments = getattr(args, "instruments", None)
    return Paths(
        home=home,
        medjed=Path(raw_medjed).expanduser(),
        roe=Path(raw_roe).expanduser() if raw_roe else home / "roe" / "range.json",
        ledger=Path(raw_ledger).expanduser() if raw_ledger else home / "var" / "ledger",
        evidence=Path(raw_evidence).expanduser() if raw_evidence else home / "var" / "evidence",
        instruments=Path(raw_instruments).expanduser() if raw_instruments else home / "instruments",
    )


def _engagement_id(roe: Path) -> str | None:
    try:
        document = json.loads(roe.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    engagement = document.get("engagement")
    if not isinstance(engagement, dict):
        return None
    value = engagement.get("id")
    if isinstance(value, str) and _ENGAGEMENT_RE.match(value):
        return value
    return None


def _default_state_dir(home: Path, roe: Path) -> Path:
    return home / "var" / "recon" / (_engagement_id(roe) or "default")


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _split_host_port(text: str) -> tuple[str, int]:
    if text.startswith("["):
        end = text.find("]")
        if end < 0:
            raise ValueError(f"unterminated IPv6 target {text!r}")
        host = text[1:end]
        tail = text[end + 1:]
        if not tail:
            return host, 0
        if not tail.startswith(":") or not tail[1:].isdigit():
            raise ValueError(f"invalid target port in {text!r}")
        return host, int(tail[1:])
    if text.count(":") == 1:
        host, _, port_text = text.partition(":")
        if not port_text.isdigit():
            raise ValueError(f"invalid target port in {text!r}")
        return host, int(port_text)
    return text, 0


def _target_asset(target: str) -> Asset:
    text = target.strip()
    if not text:
        raise ValueError("target must not be empty")
    if any(character in text for character in " \t"):
        raise ValueError("target must not contain whitespace")

    if _URL_RE.match(text):
        try:
            split = urlsplit(text)
            port = split.port
        except ValueError as exc:
            raise ValueError(f"invalid target URL {text!r}: {exc}") from exc
        scheme = split.scheme.lower()
        if scheme not in _HTTP_SCHEMES:
            raise ValueError(f"target URL scheme must be http or https, got {scheme!r}")
        host = (split.hostname or "").lower()
        if not host:
            raise ValueError(f"target URL has no host: {text!r}")
        if any(character in host for character in " /\\"):
            raise ValueError(f"target URL host is invalid: {host!r}")
        if split.username or split.password:
            raise ValueError("target URL must not carry credentials")
        if port is None:
            port = _default_port(scheme)
        path = split.path or "/"
        if split.query:
            path = f"{path}?{split.query}"
        authority_host = f"[{host}]" if ":" in host else host
        authority = authority_host if port == _default_port(scheme) else f"{authority_host}:{port}"
        canonical = f"{scheme}://{authority}{path}"
        facts = {
            "url": canonical,
            "host": host,
            "scheme": scheme,
            "port": port,
            "path": path,
            "type": "url",
        }
        resolved = _resolve_ip(host)
        if resolved:
            facts["ip"] = resolved
        return Asset(
            id=new_id("asset"),
            kind="url",
            value=canonical,
            host=host,
            scheme=scheme,
            port=port,
            path=path,
            facts=facts,
        )

    if "/" in text or "?" in text or "#" in text or "\\" in text:
        raise ValueError("host target must not contain a path or query; pass a URL instead")
    host, port = _split_host_port(text)
    host = host.lower()
    if not host:
        raise ValueError("target host must not be empty")
    if any(character in host for character in " /\\"):
        raise ValueError(f"target host is invalid: {host!r}")
    facts: dict[str, Any] = {"host": host, "type": "host"}
    if port:
        facts["port"] = port
    # The kernel gate refuses a name without an address: DNS would otherwise
    # answer after the scope decision. Resolve once here and pin the action to
    # the judged address; an unresolvable host fails closed at the gate.
    resolved = _resolve_ip(host)
    if resolved:
        facts["ip"] = resolved
    return Asset(
        id=new_id("asset"),
        kind="host",
        value=text,
        host=host,
        port=port,
        facts=facts,
    )


def _resolve_ip(host: str) -> str:
    """Return one address for a target, or "" when the name does not resolve.

    IPv4 is preferred because the lab and most ranges are IPv4; a v6-only
    answer is still usable. Resolution failure is not raised here: the asset
    is still a valid target, and the kernel gate refuses the action with a
    clear "no resolved address" denial instead of the CLI crashing.
    """
    candidate = host.strip().strip("[]")
    if not candidate:
        return ""
    # RFC 6761 reserved names never resolve by design. Asking a resolver for
    # them invites a fake answer (a wildcard DNS or a proxy's fake-ip range)
    # that would be judged as a real address.
    reserved = candidate.lower().rstrip(".")
    if reserved == "localhost" or reserved.endswith(
        (".test", ".invalid", ".example", ".localhost")
    ):
        return ""
    try:
        packed = socket.inet_pton(socket.AF_INET, candidate)
        return socket.inet_ntop(socket.AF_INET, packed)
    except OSError:
        pass
    try:
        infos = socket.getaddrinfo(candidate, None, type=socket.SOCK_STREAM)
    except OSError:
        return ""
    for family, _, _, _, sockaddr in infos:
        if family == socket.AF_INET:
            return sockaddr[0]
    if infos:
        return infos[0][4][0]
    return ""


def _parser_names() -> list[str]:
    package = Path(__file__).resolve().parent / "parsers"
    if not package.is_dir():
        return []
    try:
        from . import parsers as parsers_module
    except Exception:  # noqa: BLE001 - listing must survive a broken parser module
        parsers_module = None
    if parsers_module is not None:
        # The parser package keeps its registry private; listing its keys is
        # still the only authoritative answer to "which tools are supported".
        for attribute in ("PARSERS", "REGISTRY", "_REGISTRY"):
            mapping = getattr(parsers_module, attribute, None)
            if isinstance(mapping, Mapping):
                return sorted(str(name) for name in mapping)
    return sorted(
        path.stem for path in package.glob("*.py") if path.name != "__init__.py"
    )


def _kernel_ok(path: Path) -> bool:
    if path.is_file() and os.access(path, os.X_OK):
        return True
    if not path.is_absolute() and path.parent == Path("."):
        found = shutil.which(str(path))
        return bool(found and os.access(found, os.X_OK))
    return False


def _doctor(paths: Paths) -> dict[str, Any]:
    rules_dir = paths.home / "rules" / "recon"
    checks = [
        {
            "name": "python",
            "ok": sys.version_info >= (3, 11),
            "detail": platform.python_version(),
        },
        {
            "name": "kernel",
            "ok": _kernel_ok(paths.medjed),
            "detail": str(paths.medjed),
        },
        {
            "name": "roe",
            "ok": paths.roe.is_file(),
            "detail": str(paths.roe),
        },
        {
            "name": "rules",
            "ok": rules_dir.is_dir(),
            "detail": str(rules_dir),
            "count": len(list(rules_dir.glob("*.json"))) if rules_dir.is_dir() else 0,
        },
        {
            "name": "instruments",
            "ok": paths.instruments.is_dir(),
            "detail": str(paths.instruments),
            "count": (
                len(list(paths.instruments.glob("*.json"))) if paths.instruments.is_dir() else 0
            ),
        },
    ]
    return {"ok": all(check["ok"] for check in checks), "checks": checks}


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def _summary_text(summary: Mapping[str, Any]) -> str:
    findings = summary["findings"]["by_state"]
    hypotheses = summary["hypotheses"]["by_state"]
    finding_text = ", ".join(f"{name} {count}" for name, count in findings.items() if count) or "none"
    hypothesis_text = (
        ", ".join(f"{name} {count}" for name, count in hypotheses.items() if count) or "none"
    )
    return "\n".join(
        [
            f"engagement: {summary['engagement']}",
            f"target: {summary['target']}",
            f"cycle: {summary['cycle']} (stop: {summary['stop_reason'] or 'none'})",
            f"assets: {summary['assets']['total']} "
            f"(url {summary['assets']['url']}, host {summary['assets']['host']})",
            f"findings: {summary['findings']['total']} ({finding_text})",
            f"hypotheses: {summary['hypotheses']['total']} ({hypothesis_text})",
            f"observations: {summary['observations']}",
            f"truncated observations: {summary.get('truncated_observations', 0)}",
            f"denials: {summary['denials']}",
        ]
    )


def _markdown_cell(value: Any) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")


def _markdown_report(state: RunState, summary: Mapping[str, Any]) -> str:
    lines = [
        f"# Recon report: {state.engagement}",
        "",
        f"- Target: `{redact.url(state.target, 4096)}`",
        f"- Cycle: {state.cycle}",
        f"- Stop reason: {state.stop_reason or 'none'}",
        f"- Truncated tool outputs: {summary.get('truncated_observations', 0)}",
        f"- Started: {state.started_at}",
        "",
        "## Summary",
        "",
        "| Assets | Findings | Hypotheses | Observations | Denials |",
        "|---|---|---|---|---|",
        f"| {summary['assets']['total']} | {summary['findings']['total']} | "
        f"{summary['hypotheses']['total']} | {summary['observations']} | {summary['denials']} |",
        "",
        "## Findings",
        "",
    ]
    if state.findings:
        lines.extend(
            [
                "| State | Class | Severity | URL | Param |",
                "|---|---|---|---|---|",
            ]
        )
        for finding in state.findings:
            lines.append(
                f"| {_markdown_cell(finding.state)} | {_markdown_cell(redact.text(finding.cls, 512))} | "
                f"{_markdown_cell(finding.severity)} | {_markdown_cell(redact.url(finding.url))} | "
                f"{_markdown_cell(redact.text(finding.param, 512))} |"
            )
    else:
        lines.append("_No findings._")

    lines.extend(["", "## Hypotheses", ""])
    if state.hypotheses:
        lines.extend(
            [
                "| State | Rule | Asset | Priority | Attempts |",
                "|---|---|---|---|---|",
            ]
        )
        for hypothesis in state.hypotheses:
            lines.append(
                f"| {_markdown_cell(hypothesis.state)} | {_markdown_cell(hypothesis.rule_id)} | "
                f"{_markdown_cell(hypothesis.asset_id)} | {hypothesis.priority:.2f} | "
                f"{hypothesis.attempts} |"
            )
    else:
        lines.append("_No hypotheses._")
    return "\n".join(lines) + "\n"


def _dry_run(args: argparse.Namespace, paths: Paths) -> int:
    rules_dir = Path(args.rules).expanduser() if args.rules else paths.home / "rules" / "recon"
    rules = load_rules(rules_dir)
    asset = _target_asset(args.target)
    matched = [rule for rule in rules if evaluate(rule, asset.facts)]

    context: dict[str, Any] = {}
    for rule in matched:
        for action in rule.actions:
            for key in action.requires:
                context.setdefault(key, f"<{key}>")

    actions: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    for rule in matched:
        # The engine catches a render failure per hypothesis; the dry run must
        # do the same, or one rule that cannot render for this asset (a bare
        # host matched by a URL template) aborts the whole plan.
        try:
            actions.extend(render_actions(rule, asset, context))
        except RuleError as exc:
            skipped.append({"rule": rule.id, "error": str(exc)})

    _print_json(
        {
            "dry_run": True,
            "target": redact.url(args.target, 4096),
            "engagement": _engagement_id(paths.roe) or "",
            "rules_loaded": len(rules),
            "rules_matched": len(matched),
            "asset": asset.to_dict(),
            "actions": actions,
            "skipped": skipped,
        }
    )
    return 0


def _same_target(state: RunState, target: str) -> bool:
    """Compare a raw target without relying on the redacted persisted copy."""
    if state.target_digest:
        return state.target_digest == redact.target_digest(target)
    return state.target == target


def _restore_seed_asset(state: RunState, asset: Asset) -> None:
    """Put the raw target back into the seed asset after loading redacted state.

    The saved copy is deliberately redacted, so a resumed run must not render
    its actions against ``<redacted>``. The digest check already proved the raw
    target is the same one this state was created for.
    """
    if "://" in state.target:
        try:
            key = "url:" + store.normalize_url(state.target)
        except ValueError:
            return
    else:
        key = "host:" + store.normalize_host(state.target)
    for existing in state.assets:
        if store.asset_key(existing) != key:
            continue
        existing.value = asset.value
        existing.host = asset.host
        existing.scheme = asset.scheme
        existing.port = asset.port
        existing.path = asset.path
        existing.facts.update(asset.facts)
        return
    # A state written without its seed asset (an older or hand-built file) still
    # needs the raw target present for the first action.
    state.assets.append(asset)


def _run(args: argparse.Namespace, paths: Paths) -> int:
    if args.dry_run:
        return _dry_run(args, paths)

    if importlib.util.find_spec("medjed_recon.engine") is None:
        print(
            "medjed_recon: engine is not implemented in this build; "
            "use --dry-run to inspect the rule plan",
            file=sys.stderr,
        )
        return 1

    if not paths.roe.is_file():
        raise ValueError(f"RoE not found: {paths.roe}")
    engagement = _engagement_id(paths.roe)
    if engagement is None:
        raise ValueError(f"cannot read a valid engagement.id from RoE {paths.roe}")

    rules_dir = Path(args.rules).expanduser() if args.rules else paths.home / "rules" / "recon"
    rules = load_rules(rules_dir)
    if not rules:
        print(f"medjed_recon: warning: no rules loaded from {rules_dir}", file=sys.stderr)

    state_dir = Path(args.state).expanduser() if args.state else paths.home / "var" / "recon" / engagement
    # The kernel binds the scratch path into the sandbox; a relative path would
    # be resolved against the sandbox cwd and fail. Resolve once, here.
    state_dir = state_dir.resolve()
    asset = _target_asset(args.target)
    state: RunState
    if args.resume:
        try:
            state = store.load(state_dir)
        except FileNotFoundError:
            raise ValueError(f"--resume: no saved state in {state_dir}") from None
        if state.engagement != engagement:
            raise ValueError(
                f"--resume: saved state is for {state.engagement!r}, not {engagement!r}"
            )
        if not _same_target(state, args.target):
            raise ValueError(
                f"--resume: saved state targets {state.target!r}, not {args.target!r}"
            )
        _restore_seed_asset(state, asset)
        # A crash can leave a hypothesis mid-flight; propose it again so the
        # next cycle re-runs only the unfinished work.
        for hypothesis in state.hypotheses:
            if hypothesis.state == "running":
                hypothesis.state = "proposed"
        state.stop_reason = ""
    else:
        state = RunState(
            engagement=engagement,
            target=args.target,
            target_digest=redact.target_digest(args.target),
            cycle=0,
            assets=[asset],
        )
    store.save(state, state_dir)

    kernel = Kernel(
        medjed=paths.medjed,
        roe=paths.roe,
        ledger=paths.ledger,
        evidence=paths.evidence,
        instruments=paths.instruments,
        scratch=str(state_dir / "out"),
    )

    from . import engine

    result = engine.run(
        state,
        kernel=kernel,
        rules=rules,
        state_dir=state_dir,
        max_cycles=args.max_cycles,
        max_depth=args.max_depth,
        max_actions=args.max_actions,
    )
    if result is None:
        result = store.load(state_dir)
    else:
        store.save(result, state_dir)

    summary = store.summary(result)
    if args.json:
        _print_json(summary)
    else:
        print(_summary_text(summary))
    return 0


def _report(args: argparse.Namespace, paths: Paths) -> int:
    state_dir = Path(args.state).expanduser() if args.state else _default_state_dir(paths.home, paths.roe)
    state = store.load(state_dir)
    summary = store.summary(state)
    if args.markdown:
        print(_markdown_report(state, summary), end="")
        return 0
    if args.json:
        _print_json(summary)
        return 0
    print(_summary_text(summary))
    return 0


def _rules(args: argparse.Namespace, paths: Paths) -> int:
    rules_dir = Path(args.rules).expanduser() if args.rules else paths.home / "rules" / "recon"
    rules = load_rules(rules_dir)
    if args.json:
        documents = []
        for rule in rules:
            document = rule.to_dict()
            document["source"] = rule.source
            documents.append(document)
        _print_json(documents)
        return 0
    if not rules:
        print(f"(no rules in {rules_dir})")
        return 0
    for rule in rules:
        print(f"{rule.id}\t{rule.category}\t{rule.impact:.2f}/{rule.cost:.2f}\t{rule.name}")
    return 0


def _parsers(args: argparse.Namespace) -> int:
    names = _parser_names()
    if args.json:
        _print_json(names)
        return 0
    if not names:
        print("(no parsers)")
        return 0
    print("\n".join(names))
    return 0


def _doctor_command(args: argparse.Namespace, paths: Paths) -> int:
    document = _doctor(paths)
    _print_json(document)
    return 0 if document["ok"] else 1


def _add_paths(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--home", default=None, help="toolkit root (default: MEDJED_ROOT or repo root)")
    parser.add_argument("--medjed", default=None, help="kernel binary (default: MEDJED_BIN or HOME/bin/medjed)")
    parser.add_argument("--roe", default=None, help="RoE file (default: HOME/roe/range.json)")
    parser.add_argument("--ledger", default=None, help="ledger directory (default: HOME/var/ledger)")
    parser.add_argument("--evidence", default=None, help="evidence directory (default: HOME/var/evidence)")
    parser.add_argument("--instruments", default=None, help="instrument manifest directory")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="medjed_recon",
        description="Deterministic recon planner driven by the medjed kernel.",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="command")

    run = subparsers.add_parser("run", help="plan and run recon against one target")
    _add_paths(run)
    run.add_argument("--target", required=True, help="URL or host")
    run.add_argument("--rules", default=None, help="rule directory (default: HOME/rules/recon)")
    run.add_argument("--state", default=None, help="state directory")
    run.add_argument("--max-cycles", type=int, default=6)
    run.add_argument("--max-depth", type=int, default=2)
    run.add_argument("--max-actions", type=int, default=200, help="bound the kernel actions (0 = unlimited)")
    run.add_argument("--resume", action="store_true", help="continue the saved --state instead of starting over")
    run.add_argument("--dry-run", action="store_true", help="print planned actions without calling the kernel")
    run.add_argument("--json", action="store_true", help="print the report object")

    report = subparsers.add_parser("report", help="render a saved run")
    _add_paths(report)
    report.add_argument("--state", default=None, help="state directory")
    report.add_argument("--markdown", action="store_true", help="print a Markdown report")
    report.add_argument("--json", action="store_true", help="print the summary object")

    rules = subparsers.add_parser("rules", help="list the recon rule corpus")
    rules.add_argument("--home", default=None, help="toolkit root")
    rules.add_argument("--rules", default=None, help="rule directory (default: HOME/rules/recon)")
    rules.add_argument("--json", action="store_true", help="print JSON")

    parsers = subparsers.add_parser("parsers", help="list registered tool parsers")
    parsers.add_argument("--json", action="store_true", help="print JSON")

    doctor = subparsers.add_parser("doctor", help="check local recon prerequisites")
    _add_paths(doctor)
    doctor.add_argument("--json", action="store_true", help="print JSON (default)")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2

    if not getattr(args, "command", None):
        parser.print_help()
        return 2

    try:
        paths = _resolve_paths(args)
        if args.command == "run":
            return _run(args, paths)
        if args.command == "report":
            return _report(args, paths)
        if args.command == "rules":
            return _rules(args, paths)
        if args.command == "parsers":
            return _parsers(args)
        if args.command == "doctor":
            return _doctor_command(args, paths)
        parser.print_help()
        return 2
    except (KernelError, RuleError, ModelError, store.StateError, OSError, ValueError) as exc:
        print(f"medjed_recon: {exc}", file=sys.stderr)
        return 1
