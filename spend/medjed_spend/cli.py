"""Operator surface: run, rules, report, doctor.

``run`` is the only path that touches a target, and it does so exclusively by
handing an action to the kernel. A dry run plans and prints; it never creates a
kernel client, never writes a list file, and never records an attempt. A real
run writes the two hydra list files with 0600 under the state directory, asks
the kernel to judge and execute, parses the captured output, records the
attempts/hits/lockouts, writes claims for hits and clean no-hit slices, and
removes the list files in a ``finally``.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .kernel import Kernel, KernelError
from .planner import (
    HTTP_SERVICES,
    HydraHit,
    PlannerError,
    build_actions,
    cleanup_action_lists,
    default_port,
    parse_hydra,
    plan_slices,
    read_passwords,
    read_principals,
    write_action_lists,
)
from .rules import SERVICES, RuleError, load_rules
from .state import State, StateError

DEFAULT_HOME = Path(__file__).resolve().parents[2]
DEFAULT_TIMEOUT = 300


class CliError(ValueError):
    """A command cannot proceed: missing RoE, bad path, or bad option."""


@dataclass(frozen=True)
class Paths:
    home: Path
    medjed: Path
    roe: Path
    ledger: Path
    evidence: Path
    instruments: Path
    claims: Path


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (RuleError, PlannerError, StateError, KernelError, CliError, OSError) as exc:
        print(f"medjed spend: {exc}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="medjed-spend",
        description="Deterministic credential planning through the medjed kernel.",
    )
    parser.add_argument("--version", action="version", version=f"medjed-spend {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="plan and execute credential slices")
    _add_paths(run)
    run.add_argument("--target", required=True, help="target host (not host:port)")
    run.add_argument("--service", required=True, choices=list(SERVICES))
    run.add_argument("--principals", required=True, help="one principal per line")
    run.add_argument("--passwords", required=True, help="one password per line")
    run.add_argument("--rule", default=None, help="rule id; defaults to the tightest spray rule")
    run.add_argument("--port", type=int, default=None, help="override the service's default port")
    run.add_argument("--rules", default=None, help="rules directory (default <home>/rules/spend)")
    run.add_argument("--state", default=None, help="state directory (default <home>/var/spend/<engagement>)")
    run.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT, help="kernel execution timeout in seconds")
    run.add_argument("--dry-run", action="store_true", help="print the plan and execute nothing")
    run.add_argument("--json", action="store_true", help="print the report as JSON")
    run.set_defaults(func=cmd_run)

    rules = sub.add_parser("rules", help="list the credential rules")
    rules.add_argument("--home", default=None)
    rules.add_argument("--rules", default=None)
    rules.add_argument("--json", action="store_true")
    rules.set_defaults(func=cmd_rules)

    report = sub.add_parser("report", help="read the spend state")
    _add_paths(report)
    report.add_argument("--state", default=None)
    report.add_argument("--json", action="store_true")
    report.set_defaults(func=cmd_report)

    doctor = sub.add_parser("doctor", help="check the spend package's prerequisites")
    _add_paths(doctor)
    doctor.add_argument("--rules", default=None)
    doctor.add_argument("--state", default=None)
    doctor.add_argument("--json", action="store_true")
    doctor.set_defaults(func=cmd_doctor)

    return parser


def _add_paths(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--home", default=None, help="toolkit root (default MEDJED_ROOT or the repo root)")
    parser.add_argument("--medjed", default=None, help="kernel binary (default MEDJED_BIN or <home>/bin/medjed)")
    parser.add_argument("--roe", default=None, help="RoE document (default <home>/roe/range.json)")
    parser.add_argument("--ledger", default=None, help="ledger directory (default <home>/var/ledger)")
    parser.add_argument("--evidence", default=None, help="evidence directory (default <home>/var/evidence)")
    parser.add_argument("--instruments", default=None, help="instrument manifest directory (default <home>/instruments)")
    parser.add_argument("--claims", default=None, help="claim ledger (default <home>/var/claims.jsonl)")


def _home(args) -> Path:
    raw = getattr(args, "home", None) or os.environ.get("MEDJED_ROOT")
    return Path(raw) if raw else DEFAULT_HOME


def _rules_dir(args) -> Path:
    raw = getattr(args, "rules", None)
    return Path(raw) if raw else _home(args) / "rules" / "spend"


def resolve_paths(args) -> Paths:
    home = _home(args)
    medjed = getattr(args, "medjed", None) or os.environ.get("MEDJED_BIN") or str(home / "bin" / "medjed")
    roe = getattr(args, "roe", None) or str(home / "roe" / "range.json")
    ledger = getattr(args, "ledger", None) or str(home / "var" / "ledger")
    evidence = getattr(args, "evidence", None) or str(home / "var" / "evidence")
    instruments = getattr(args, "instruments", None) or str(home / "instruments")
    claims = getattr(args, "claims", None) or str(home / "var" / "claims.jsonl")
    return Paths(
        home=home,
        medjed=Path(medjed),
        roe=Path(roe),
        ledger=Path(ledger),
        evidence=Path(evidence),
        instruments=Path(instruments),
        claims=Path(claims),
    )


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


def _state_dir(args, home: Path, engagement: str) -> Path:
    raw = getattr(args, "state", None)
    return Path(raw) if raw else home / "var" / "spend" / engagement


def cmd_run(args) -> int:
    home = _home(args)
    paths = resolve_paths(args)
    engagement = engagement_from_roe(paths.roe)
    rule = load_rules(_rules_dir(args)).select(args.service, args.rule)
    principals = read_principals(args.principals)
    passwords = read_passwords(args.passwords)
    port = args.port if args.port is not None else default_port(rule.service)
    if not 1 <= int(port) <= 65535:
        raise CliError(f"port {port} is out of range")
    state = State.load(_state_dir(args, home, engagement), engagement=engagement)

    if args.dry_run:
        report = run_spend(
            kernel=None,
            state=state,
            rule=rule,
            engagement=engagement,
            target=args.target,
            port=port,
            principals=principals,
            passwords=passwords,
            timeout=args.timeout,
            dry_run=True,
        )
        if args.json:
            _print_report(report, True)
        else:
            # The plan's dry run is the action list itself, as JSON: an
            # operator can inspect exactly what would be submitted.
            print(json.dumps(report["actions"], indent=2, sort_keys=True))
        return 0

    kernel = Kernel(
        medjed=str(paths.medjed),
        roe=str(paths.roe),
        ledger=str(paths.ledger),
        evidence=str(paths.evidence),
        instruments=str(paths.instruments),
        claims=str(paths.claims),
        default_timeout=args.timeout,
    )
    report = run_spend(
        kernel=kernel,
        state=state,
        rule=rule,
        engagement=engagement,
        target=args.target,
        port=port,
        principals=principals,
        passwords=passwords,
        timeout=args.timeout,
    )
    _print_report(report, args.json)
    return 1 if report["errors"] or report["claim_errors"] else 0


def run_spend(
    *,
    kernel,
    state: State,
    rule,
    engagement: str,
    target: str,
    port: int,
    principals: list[str],
    passwords: list[str],
    timeout: int = DEFAULT_TIMEOUT,
    dry_run: bool = False,
    sleep=None,
) -> dict:
    """Plan one run and, unless dry, execute it through the kernel."""
    if sleep is None:
        sleep = time.sleep
    report = {
        "schema": 1,
        "dry_run": bool(dry_run),
        "engagement": engagement,
        "rule": {
            "id": rule.id,
            "name": rule.name,
            "pack": rule.pack,
            "service": rule.service,
            "budget": rule.per_principal_per_run_max,
            "cadence_seconds": rule.slice_cadence_seconds,
            "lockout_abort_after": rule.lockout_abort_after,
        },
        "service": rule.service,
        "target": {"host": target, "port": int(port)},
        "started_at": _now(),
        "finished_at": None,
        "planned_actions": 0,
        "executed_actions": 0,
        "pairs_planned": 0,
        "attempts_recorded": 0,
        "plan": [],
        "actions": [],
        "hits": [],
        "lockouts": [],
        "denials": [],
        "claims": [],
        "errors": [],
        "claim_errors": [],
        "list_cleanup_warnings": [],
        "stop_reason": "dry_run" if dry_run else "completed",
        "state": str(state.path),
    }

    slices = plan_slices(
        principals,
        passwords,
        rule,
        attempted=lambda principal, password: state.has_attempt(
            principal, password, target, port
        ),
        locked=state.locked_principals(),
    )
    planned = build_actions(
        slices, rule, engagement, target, port, state.directory / "lists"
    )
    report["planned_actions"] = len(planned)
    report["pairs_planned"] = sum(item.slice.size for item in planned)
    report["plan"] = [
        {"action_id": item.id, "principal": item.principal, "pairs": item.slice.size}
        for item in planned
    ]
    report["actions"] = [item.action for item in planned]

    if dry_run:
        report["finished_at"] = _now()
        return report
    if kernel is None:
        raise CliError("a kernel is required to execute a spend run")

    before_attempts = len(state.attempts)
    need_sleep = False
    locked_events = 0

    for index, item in enumerate(planned):
        if need_sleep and index > 0:
            sleep(rule.slice_cadence_seconds)
            need_sleep = False
        try:
            write_action_lists([item])
            try:
                result = kernel.exec(item.action, timeout=timeout)
            except KernelError as exc:
                parsed_error = _json_object(exc.stdout)
                error_decision = (
                    parsed_error.get("decision")
                    if parsed_error is not None else None
                )
                if not isinstance(error_decision, dict):
                    report["errors"].append(
                        f"action {item.id}: kernel exit {exc.exit_code}; no decision"
                    )
                    report["stop_reason"] = "error"
                    break
                if error_decision.get("verdict") == "allow":
                    # The kernel allowed and ran the instrument, then reported
                    # its non-zero exit. The pairs may have been spent; a hit
                    # line already printed is still a real finding.
                    parsed_error_output = parse_hydra(
                        str(parsed_error.get("stdout", "") or ""),
                        str(parsed_error.get("stderr", "") or ""),
                        service=rule.service,
                    )
                    if parsed_error_output.hits:
                        _record_hits(
                            kernel, report, state, rule, target, port, item,
                            parsed_error_output,
                            str(parsed_error.get("stdout_digest", "") or ""),
                            str(parsed_error.get("stderr_digest", "") or ""),
                        )
                        report["errors"].append(
                            f"action {item.id}: kernel allowed but the instrument exited "
                            f"{exc.exit_code}; hits recovered from its output"
                        )
                        continue
                    report["errors"].append(
                        f"action {item.id}: kernel allowed but the instrument exited "
                        f"{exc.exit_code}; outcome unknown"
                    )
                    _record_slice(state, item, target, port, "unknown")
                    state.save()
                    continue
                checker = _record_denial(
                    state, report, item, error_decision, passwords
                )
                if _denial_scope(checker) == "run":
                    report["stop_reason"] = (
                        "budget_stop" if checker.startswith("budget.") else "stopped"
                    )
                    break
                continue

            decision = result.get("decision") if isinstance(result, dict) else None
            verdict = decision.get("verdict") if isinstance(decision, dict) else None
            if verdict != "allow":
                checker = _record_denial(
                    state, report, item, decision, passwords
                )
                if _denial_scope(checker) == "run":
                    report["stop_reason"] = (
                        "budget_stop" if checker.startswith("budget.") else "stopped"
                    )
                    break
                continue

            report["executed_actions"] += 1
            need_sleep = True
            parsed = parse_hydra(
                str(result.get("stdout", "") or ""),
                str(result.get("stderr", "") or ""),
                service=rule.service,
            )
            stdout_digest = str(result.get("stdout_digest", "") or "")
            stderr_digest = str(result.get("stderr_digest", "") or "")

            # A confirmed credential outranks a lockout line in the same run:
            # the hit is real whether or not the account is now locked, and
            # discarding it would lose the finding. Record hits first, then
            # retire the remaining pairs as locked.
            hit_passwords: set[str] = set()
            if parsed.hits:
                hit_passwords = _record_hits(
                    kernel, report, state, rule, target, port, item, parsed,
                    stdout_digest, stderr_digest,
                )

            if parsed.lockouts:
                newly_locked = False
                for lockout in parsed.lockouts:
                    principal = lockout.principal or item.principal
                    if state.is_locked(principal):
                        continue
                    reason = lockout.reason
                    state.record_lockout(principal, reason, item.id)
                    report["lockouts"].append({
                        "principal": principal,
                        "reason": reason,
                        "action_id": item.id,
                    })
                    locked_events += 1
                    newly_locked = True
                if newly_locked:
                    _record_slice(
                        state, item, target, port, "locked", keep=hit_passwords
                    )
                    state.save()
                if locked_events >= rule.lockout_abort_after:
                    report["stop_reason"] = "lockout_abort"
                    break
                continue

            if parsed.hits:
                continue

            exit_code = result.get("exit_code")
            if result.get("timed_out") or not _clean_exit(exit_code):
                _record_slice(state, item, target, port, "unknown")
                state.save()
                report["errors"].append(
                    f"action {item.id}: instrument timed out or exited "
                    f"{exit_code!r}; no claim"
                )
                continue

            if parsed.ok_for_no_hit:
                evidence = stdout_digest or stderr_digest
                if not evidence:
                    # A killed claim is evidence-bound: without a stream digest
                    # there is nothing to receipt, so the pairs stay retryable.
                    _record_slice(state, item, target, port, "unknown")
                    state.save()
                    report["errors"].append(
                        f"action {item.id}: clean no-hit output has no stream "
                        "digest; no claim"
                    )
                    continue
                for password in item.slice.passwords:
                    state.record_attempt(
                        item.principal, password, target, port, item.id, "no_hit"
                    )
                state.save()
                claim = _killed_claim(
                    rule, target, port, item.id, item.principal,
                    item.slice.size, evidence,
                )
                if _add_claim(
                    kernel, claim, report, item.principal, item.id
                ) is None:
                    # The claim was not accepted, so the no-hit assertion is
                    # not durable. Reopen the pairs as unknown; they are
                    # retryable, and the report still carries claim_id: null.
                    for password in item.slice.passwords:
                        state.record_attempt(
                            item.principal, password, target, port, item.id,
                            "unknown",
                        )
                    state.save()
                continue

            _record_slice(state, item, target, port, "unknown")
            state.save()
            if parsed.http_4xx:
                reason = "a 4xx/429 response indicator blocks a no-hit claim"
            elif rule.service.casefold() in HTTP_SERVICES:
                reason = (
                    "an HTTP checker cannot distinguish a blocked or "
                    "rate-limited response from a real miss"
                )
            else:
                reason = "hydra output was incomplete or ambiguous"
            report["errors"].append(
                f"action {item.id}: {reason}; outcome recorded as unknown, no claim"
            )
        finally:
            report["list_cleanup_warnings"].extend(cleanup_action_lists([item]))

    report["attempts_recorded"] = len(state.attempts) - before_attempts
    report["finished_at"] = _now()
    if report["list_cleanup_warnings"]:
        report["errors"].append(
            f"{len(report['list_cleanup_warnings'])} action list(s) could not be "
            "scrubbed; plaintext may remain on disk"
        )
        if report["stop_reason"] == "completed":
            report["stop_reason"] = "error"
    _redact_report(report, passwords)
    state.record_run(_run_record(report))
    state.save()
    return report


def _record_denial(
    state: State, report: dict, item, decision, passwords: list[str]
) -> str:
    checker = str(decision.get("checker", "")) if isinstance(decision, dict) else ""
    reason = (
        str(decision.get("reason", ""))
        if isinstance(decision, dict)
        else "the kernel did not return an allow decision"
    )
    # Redact before persistence: a kernel or plugin reason can echo the tried
    # credential, and state.json is written here, before the report-wide pass.
    secrets = [password for password in passwords if password]
    reason = _redact_text(reason, secrets)
    checker = _redact_text(checker, secrets)
    state.record_denial(item.principal, item.id, checker, reason)
    state.save()
    report["denials"].append({
        "principal": item.principal,
        "action_id": item.id,
        "checker": checker,
        "reason": reason,
    })
    return checker


def _record_slice(
    state: State,
    item,
    host: str,
    port: int,
    outcome: str,
    keep: set[str] | frozenset[str] = frozenset(),
) -> None:
    for password in item.slice.passwords:
        if password in keep:
            continue
        state.record_attempt(
            item.principal, password, host, port, item.id, outcome
        )


def _clean_exit(exit_code) -> bool:
    """The kernel must report an actual integer zero; missing is not success."""
    return (
        isinstance(exit_code, int)
        and not isinstance(exit_code, bool)
        and exit_code == 0
    )


def _denial_scope(checker: str) -> str:
    if checker in ("budget.principal", "budget.credential"):
        return "principal"
    if checker.startswith("budget."):
        return "run"
    # Only the explicit, known approval checker is per-action. A future
    # approval.* name may describe a condition the kernel wants the whole run
    # to stop for, so an unknown approval checker is a run stop like any other
    # unknown checker.
    if checker == "approval.required":
        return "principal"
    if checker in (
        "authorization.scope",
        "authorization.window",
        "policy.technique",
        "policy.ports",
        "policy.destructive",
        "policy.provenance",
    ):
        return "run"
    # Fail closed: an unknown checker from a newer kernel stops the run rather
    # than being treated as a per-principal miss that lets the spray continue.
    return "run"


def _hit_claim(
    rule,
    host: str,
    port: int,
    action_id: str,
    hit: HydraHit,
    evidence: str,
    index: int,
    total: int,
) -> dict:
    suffix = "hit" if total == 1 else f"hit-{index}"
    claim = {
        "id": f"claim-{action_id}-{suffix}",
        "statement": (
            f"hydra found a valid credential for principal {hit.principal} "
            f"against {rule.service} {host}:{port} (rule {rule.id})"
        ),
        "source_tier": "tool_output",
        "status": "confirmed",
        "kill_condition": (
            "replaying the same pair against the target returns no valid credential"
        ),
        "snapshot_at": _now(),
        "notes": f"action {action_id}; rule {rule.id}",
    }
    if evidence:
        claim["evidence"] = [evidence]
        claim["receipts"] = [{
            "evidence": evidence,
            "excerpt": f"login: {hit.principal}",
        }]
    return claim


def _killed_claim(
    rule,
    host: str,
    port: int,
    action_id: str,
    principal: str,
    pairs: int,
    evidence: str,
) -> dict:
    claim = {
        "id": f"claim-{action_id}-none",
        "statement": (
            f"hydra attempted {pairs} credential pair(s) for principal "
            f"{principal} against {rule.service} {host}:{port} with no valid "
            f"credential (rule {rule.id})"
        ),
        "source_tier": "tool_output",
        "status": "killed",
        "kill_condition": (
            "a later run finds a valid credential for this principal on this target"
        ),
        "snapshot_at": _now(),
        "notes": f"action {action_id}; rule {rule.id}",
    }
    if evidence:
        claim["evidence"] = [evidence]
        claim["receipts"] = [{
            "evidence": evidence,
            "excerpt": "0 valid password",
        }]
    return claim


def _add_claim(kernel, claim: dict, report: dict, principal: str, action_id: str):
    try:
        result = kernel.claim_add(claim)
    except KernelError as exc:
        report["claim_errors"].append(f"{claim['id']}: {exc}")
        report["claims"].append({
            "id": claim["id"],
            "status": claim["status"],
            "principal": principal,
            "action_id": action_id,
            "claim_id": None,
        })
        return None
    claim_id = result.get("id", claim["id"]) if isinstance(result, dict) else claim["id"]
    report["claims"].append({
        "id": claim_id,
        "status": claim["status"],
        "principal": principal,
        "action_id": action_id,
        "claim_id": claim_id,
    })
    return result if isinstance(result, dict) else claim


def _record_hits(
    kernel,
    report: dict,
    state: State,
    rule,
    target: str,
    port: int,
    item,
    parsed,
    stdout_digest: str,
    stderr_digest: str,
) -> set[str]:
    """Record every found credential once, with the digest of its stream.

    A hit line can appear on stderr when the service prints the successful
    exchange there; using the stdout digest unconditionally would attach a
    receipt that does not contain the finding.
    """
    hit_passwords: set[str] = set()
    for hit_index, hit in enumerate(parsed.hits):
        hit_passwords.add(hit.password)
        evidence = stderr_digest if hit.stream == "stderr" else stdout_digest
        if not evidence:
            evidence = stdout_digest or stderr_digest
        state.record_hit(hit.principal, hit.password, target, port, item.id, evidence)
        if not evidence:
            # A confirmed claim needs a receipt. Without a stream digest the
            # finding is recorded but cannot be claimed; fail the run instead
            # of emitting an evidence-free confirmation.
            report["claim_errors"].append(
                f"{item.id}: hit for principal {hit.principal} has no stream digest; no claim"
            )
            report["hits"].append({
                "principal": hit.principal,
                "action_id": item.id,
                "evidence": "",
                "claim_id": None,
            })
            continue
        claim = _hit_claim(
            rule, target, port, item.id, hit, evidence,
            hit_index, len(parsed.hits),
        )
        claim_record = _add_claim(kernel, claim, report, hit.principal, item.id)
        report["hits"].append({
            "principal": hit.principal,
            "action_id": item.id,
            "evidence": evidence,
            "claim_id": (
                claim_record.get("id", claim["id"])
                if isinstance(claim_record, dict)
                else None
            ),
        })
    for password in item.slice.passwords:
        if password not in hit_passwords:
            state.record_attempt(
                item.principal, password, target, port, item.id, "unknown"
            )
    state.save()
    return hit_passwords


def _run_record(report: dict) -> dict:
    keys = (
        "schema", "dry_run", "engagement", "rule", "service", "target",
        "started_at", "finished_at", "planned_actions", "executed_actions",
        "pairs_planned", "attempts_recorded", "plan", "hits", "lockouts",
        "denials", "claims", "errors", "claim_errors", "stop_reason",
    )
    return {key: report[key] for key in keys}


def _redact_report(report: dict, passwords: list[str]) -> None:
    """Defense in depth: no persisted message may contain a tried password.

    The error paths already avoid raw instrument output, but a service error
    or a future caller could echo a credential; this pass is the last gate
    before state.json and the report are written.
    """
    secrets = [password for password in passwords if password]
    if not secrets:
        return
    for key in ("errors", "claim_errors", "list_cleanup_warnings"):
        rows = report.get(key)
        if isinstance(rows, list):
            report[key] = [_redact_text(str(row), secrets) for row in rows]
    for key in ("denials", "lockouts"):
        rows = report.get(key)
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            for field in ("principal", "reason", "checker"):
                if isinstance(row.get(field), str):
                    row[field] = _redact_text(row[field], secrets)
    target = report.get("target")
    if isinstance(target, dict) and isinstance(target.get("host"), str):
        target["host"] = _redact_text(target["host"], secrets)


def _redact_text(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret and secret in text:
            text = text.replace(secret, "[redacted]")
    return text


def _json_object(text: str) -> dict | None:
    try:
        value = json.loads(text)
    except (TypeError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _print_report(report: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return
    rule = report["rule"]
    target = report["target"]
    print(f"spend {rule['id']} {report['service']} {target['host']}:{target['port']}")
    if report["dry_run"]:
        print(
            f"dry run: {report['planned_actions']} action(s), "
            f"{report['pairs_planned']} pair(s); nothing executed"
        )
        for item in report["plan"]:
            print(
                f"  {item['action_id']}  principal={item['principal']}  "
                f"pairs={item['pairs']}"
            )
        return
    print(
        f"planned {report['planned_actions']} action(s), "
        f"{report['pairs_planned']} pair(s); executed {report['executed_actions']}"
    )
    for hit in report["hits"]:
        print(
            f"hit: principal={hit['principal']} action={hit['action_id']} "
            f"evidence={hit['evidence']}"
        )
    for lockout in report["lockouts"]:
        print(f"locked: principal={lockout['principal']} reason={lockout['reason']}")
    for denial in report["denials"]:
        print(
            f"denied: principal={denial['principal']} by {denial['checker']}: "
            f"{denial['reason']}"
        )
    for error in report["errors"]:
        print(f"error: {error}")
    for error in report["claim_errors"]:
        print(f"claim error: {error}")
    for warning in report["list_cleanup_warnings"]:
        print(f"warning: {warning}")
    print(f"stop: {report['stop_reason']}")
    print(f"state: {report['state']}")


def cmd_rules(args) -> int:
    rules = load_rules(_rules_dir(args))
    if args.json:
        print(json.dumps([rule.to_dict() for rule in rules], indent=2, sort_keys=True))
        return 0
    for rule in rules:
        print(
            f"{rule.id}  {rule.pack:5}  {rule.service:9}  "
            f"budget={rule.per_principal_per_run_max}  "
            f"cadence={int(rule.slice_cadence_seconds)}s  "
            f"abort={rule.lockout_abort_after}  {rule.name}"
        )
    return 0


def cmd_report(args) -> int:
    home = _home(args)
    if getattr(args, "state", None):
        state = State.load(Path(args.state))
    else:
        paths = resolve_paths(args)
        engagement = engagement_from_roe(paths.roe)
        state = State.load(
            _state_dir(args, home, engagement), engagement=engagement
        )
    payload = {"summary": state.summary(), "state": state.to_dict()}
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    summary = payload["summary"]
    print(f"engagement: {summary['engagement'] or '-'}")
    print(
        f"attempts: {summary['attempts']}  hits: {summary['hits']}  "
        f"denials: {summary['denials']}  runs: {summary['runs']}"
    )
    if summary["locked"]:
        print("locked: " + ", ".join(summary["locked"]))
    last = summary["last_run"]
    if last:
        print(
            f"last run: {last.get('started_at', '-')} "
            f"stop={last.get('stop_reason', '-')} "
            f"executed={last.get('executed_actions', 0)}"
        )
    print(f"state: {state.path}")
    return 0


def cmd_doctor(args) -> int:
    home = _home(args)
    paths = resolve_paths(args)
    rules_dir = _rules_dir(args)
    try:
        engagement = engagement_from_roe(paths.roe)
    except CliError:
        engagement = "range-lab"
    state_dir = _state_dir(args, home, engagement)
    checks: list[dict] = []

    def add(name: str, probe) -> None:
        try:
            checks.append({"name": name, "status": "ok", "detail": probe()})
        except Exception as exc:  # doctor reports, it does not crash
            checks.append({"name": name, "status": "error", "detail": str(exc)})

    add("python", _check_python)
    add("rules", lambda: _check_rules(rules_dir))
    add("manifest", lambda: _check_manifest(paths.instruments))
    add("roe", lambda: engagement_from_roe(paths.roe))
    add("medjed", lambda: _check_medjed(paths))
    add("state", lambda: _check_state_dir(state_dir))

    hydra = shutil.which("hydra")
    if hydra:
        checks.append({"name": "hydra", "status": "ok", "detail": hydra})
    else:
        checks.append({
            "name": "hydra",
            "status": "warn",
            "detail": "not on PATH; the kernel must provide hydra",
        })

    ok = not any(check["status"] == "error" for check in checks)
    if args.json:
        print(json.dumps({"ok": ok, "checks": checks}, indent=2, sort_keys=True))
    else:
        for check in checks:
            print(f"{check['status']:5} {check['name']}: {check['detail']}")
        print("ok" if ok else "FAILED")
    return 0 if ok else 1


def _check_python() -> str:
    if sys.version_info < (3, 11):
        raise CliError(f"Python 3.11+ is required, found {sys.version.split()[0]}")
    return sys.version.split()[0]


def _check_rules(directory: Path) -> str:
    return f"{len(load_rules(directory))} rules in {directory}"


def _check_manifest(directory: Path) -> str:
    path = Path(directory) / "spend-hydra.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise CliError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CliError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict) or data.get("name") != "spend-hydra":
        raise CliError(f"{path} does not declare the spend-hydra instrument")
    params = data.get("params")
    if not isinstance(params, dict):
        raise CliError(f"{path} has no params object")
    return f"{data['name']}: {len(params)} params"


def _check_medjed(paths: Paths) -> str:
    kernel = Kernel(
        medjed=str(paths.medjed),
        roe=str(paths.roe),
        ledger=str(paths.ledger),
        evidence=str(paths.evidence),
        instruments=str(paths.instruments),
        claims=str(paths.claims),
    )
    version = kernel.version()
    return version or "version command returned no text"


def _check_state_dir(state_dir: Path) -> str:
    parent = Path(state_dir).parent
    while not parent.exists() and parent != parent.parent:
        parent = parent.parent
    if not os.access(parent, os.W_OK):
        raise CliError(f"{parent} is not writable")
    return str(state_dir)
