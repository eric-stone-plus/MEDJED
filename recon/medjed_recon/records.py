"""Audit records for one kernel invocation.

An observation keeps the parser summary and the kernel's digests, never raw
stdout/stderr: target output can contain credentials, and the kernel evidence
directory is the authoritative blob store. A denial record is the planner's
copy of the gate verdict, not a replacement for the ledger.
"""

from __future__ import annotations

from typing import Any, Mapping

from . import redact
from .ids import identifier
from .kernel import ExecResult
from .models import Observation, now_utc
from .parsers import ParsedObservation


def observation(
    action: Mapping[str, Any],
    result: ExecResult,
    parsed: ParsedObservation,
    hypothesis_id: str,
    rule_id: str,
    cycle: int,
    at: str | None = None,
) -> Observation:
    return Observation(
        id=identifier("obs", action["id"], result.stdout_digest, cycle),
        hypothesis_id=hypothesis_id,
        action_id=str(action["id"]),
        instrument=str(action["instrument"]),
        kind=str(action["kind"]),
        target=dict(action["target"]),
        exit_code=result.exit_code,
        stdout="",
        stderr="",
        stdout_digest=result.stdout_digest,
        decision=result.decision.verdict,
        parsed={
            "summary": redact.text(parsed.summary),
            "assets": len(parsed.assets),
            "findings": len(parsed.findings),
            "services": len(parsed.services),
            "dead_letter": len(parsed.dead_letter),
            "timed_out": bool(result.timed_out),
            "stdout_truncated": bool(result.stdout_truncated),
            "stderr_truncated": bool(result.stderr_truncated),
            "context": redact.facts(parsed.context),
            "stderr_digest": result.stderr_digest,
            "stdin_digest": result.stdin_digest,
            "ledger": result.ledger,
            "sandbox": result.sandbox,
            "rule_id": rule_id,
        },
        at=at or now_utc(),
    )


def skipped_observation(
    rule_id: str,
    hypothesis_id: str,
    action: Mapping[str, Any],
    missing: list[str],
    cycle: int,
    at: str | None = None,
) -> Observation:
    reason = f"unresolved requirement(s): {', '.join(sorted(missing))}"
    return Observation(
        id=identifier("obs", action["id"], "skipped", cycle),
        hypothesis_id=hypothesis_id,
        action_id=str(action["id"]),
        instrument=str(action["instrument"]),
        kind=str(action["kind"]),
        target=dict(action["target"]),
        exit_code=0,
        stdout="",
        stderr="",
        stdout_digest="",
        decision="",
        parsed={
            "summary": f"skipped: {reason}",
            "skipped": True,
            "reason": reason,
            "missing": list(missing),
            "rule_id": rule_id,
        },
        at=at or now_utc(),
    )


def error_observation(
    rule_id: str,
    hypothesis_id: str,
    action: Mapping[str, Any],
    error: str,
    cycle: int,
    at: str | None = None,
) -> Observation:
    return Observation(
        id=identifier("obs", action["id"], "error", cycle),
        hypothesis_id=hypothesis_id,
        action_id=str(action["id"]),
        instrument=str(action["instrument"]),
        kind=str(action["kind"]),
        target=dict(action["target"]),
        exit_code=0,
        stdout="",
        stderr="",
        stdout_digest="",
        decision="",
        parsed={
            "summary": f"kernel error: {redact.text(error, 300)}",
            "error": True,
            "rule_id": rule_id,
        },
        at=at or now_utc(),
    )


def denial(
    action: Mapping[str, Any],
    result: ExecResult,
    rule_id: str,
    at: str | None = None,
) -> dict[str, Any]:
    target = action.get("target") or {}
    return {
        "action_id": str(action.get("id", "")),
        "instrument": str(action.get("instrument", "")),
        "kind": str(action.get("kind", "")),
        "rule_id": rule_id,
        "verdict": result.decision.verdict,
        "checker": result.decision.checker,
        "reason": redact.text(result.decision.reason, 300),
        "host": str(target.get("host") or target.get("ip") or ""),
        "at": at or now_utc(),
    }
