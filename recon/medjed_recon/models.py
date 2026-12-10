"""Plain, strict data models shared by the recon engine and its state store.

The kernel remains the authoritative record of actions. These models are the
planner's materialized view: they are JSON-shaped, have no third-party
dependencies, and refuse unknown fields so a typo in persisted state is a loud
failure rather than a silently dropped fact.
"""

from __future__ import annotations

import copy
import math
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from . import redact


class ModelError(ValueError):
    """A persisted or constructed model violates the declared shape."""


ASSET_KINDS = ("url", "host")
FINDING_STATES = (
    "candidate",
    "triaged",
    "reproduced",
    "verified",
    "exploitable",
    "confirmed_impact",
    "false_positive",
    "duplicate",
    "out_of_scope",
    "wont_test",
)
HYPOTHESIS_STATES = ("proposed", "running", "done", "blocked", "failed", "rejected")
DECISIONS = ("allow", "deny", "require_approval", "")


def now_utc() -> str:
    """Return an ISO-8601 UTC timestamp with microsecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def new_id(prefix: str) -> str:
    """Return a stable-shaped identifier usable by the kernel action schema."""
    if not isinstance(prefix, str) or not prefix:
        raise ModelError("id prefix must be a non-empty string")
    return f"{prefix}-{uuid.uuid4().hex}"


def _fail(message: str) -> None:
    raise ModelError(message)


def _expect_dict(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{name} must be an object")
    for key in value:
        if not isinstance(key, str):
            _fail(f"{name} keys must be strings")
    return value


def _expect_list(value: Any, name: str) -> list[Any]:
    if not isinstance(value, list):
        _fail(f"{name} must be a list")
    return value


def _expect_str(value: Any, name: str) -> str:
    if not isinstance(value, str):
        _fail(f"{name} must be a string")
    return value


def _expect_int(value: Any, name: str, minimum: int | None = None, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        _fail(f"{name} must be an integer")
    if minimum is not None and value < minimum:
        _fail(f"{name} must be >= {minimum}")
    if maximum is not None and value > maximum:
        _fail(f"{name} must be <= {maximum}")
    return value


def _expect_number(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(f"{name} must be a number")
    if not math.isfinite(float(value)):
        _fail(f"{name} must be finite")
    return float(value)


def _expect_timestamp(value: Any, name: str) -> str:
    text = _expect_str(value, name)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        _fail(f"{name} is not ISO-8601: {exc}")
    if parsed.tzinfo is None:
        _fail(f"{name} must carry a UTC offset")
    if parsed.utcoffset() != timedelta(0):
        _fail(f"{name} must be UTC")
    return text


def _check_json(value: Any, name: str) -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            _fail(f"{name} must be finite")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check_json(item, f"{name}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                _fail(f"{name} keys must be strings")
            _check_json(item, f"{name}.{key}")
        return
    _fail(f"{name} contains a non-JSON value ({type(value).__name__})")


def check_json(value: Any, name: str = "value") -> None:
    """Public boundary check for a JSON-shaped value (finite numbers, no objects)."""
    _check_json(value, name)


def _copy_json(value: Any) -> Any:
    """Deep-copy a JSON value for persistence, redacting URL secrets.

    The live object keeps the exact target; only the persisted copy is
    scrubbed. A query token in a target URL is target data, not a credential
    store, and must not appear seven times in state.json.
    """
    if isinstance(value, str):
        return redact.text(value, 200_000)
    if isinstance(value, dict):
        return {str(key): _copy_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_copy_json(item) for item in value]
    return copy.deepcopy(value)


def _copy_observation_parsed(parsed: dict[str, Any]) -> dict[str, Any]:
    """Copy observation metadata, but keep a chain token usable across a resume.

    ``context`` is the one parsed field the next action consumes: redacting a
    generated token there would make a resumed JWT chain unable to render its
    dependent action. It goes through ``facts`` (which keeps a bare JWT the
    target issued) instead of ``text``; every other field stays text-redacted.
    """
    copied = {
        key: _copy_json(value)
        for key, value in parsed.items()
        if key != "context"
    }
    if "context" in parsed:
        copied["context"] = redact.facts(parsed["context"])
    return copied


def _expect_exact_keys(
    data: Any,
    required: Iterable[str],
    cls_name: str,
    optional: Iterable[str] = (),
) -> dict[str, Any]:
    obj = _expect_dict(data, cls_name)
    required_set = set(required)
    allowed = required_set | set(optional)
    unknown = set(obj) - allowed
    if unknown:
        _fail(f"{cls_name} has unknown field(s): {', '.join(sorted(unknown))}")
    missing = required_set - set(obj)
    if missing:
        _fail(f"{cls_name} is missing field(s): {', '.join(sorted(missing))}")
    return obj


def _validate_evidence(evidence: Any) -> None:
    for index, item in enumerate(_expect_list(evidence, "evidence")):
        entry = _expect_exact_keys(item, ("digest", "excerpt"), f"evidence[{index}]", ("note",))
        _expect_str(entry["digest"], f"evidence[{index}].digest")
        _expect_str(entry["excerpt"], f"evidence[{index}].excerpt")
        if "note" in entry:
            _expect_str(entry["note"], f"evidence[{index}].note")


def _validate_action_specs(actions: Any) -> None:
    for index, action in enumerate(_expect_list(actions, "actions")):
        _expect_dict(action, f"actions[{index}]")
        _check_json(action, f"actions[{index}]")


@dataclass
class Asset:
    id: str = ""
    kind: str = "host"
    value: str = ""
    host: str = ""
    scheme: str = ""
    port: int = 0
    path: str = ""
    facts: dict[str, Any] = field(default_factory=dict)
    first_seen: str = field(default_factory=now_utc)
    last_seen: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        _expect_str(self.id, "asset.id")
        _expect_str(self.kind, "asset.kind")
        if self.kind not in ASSET_KINDS:
            _fail(f"asset.kind must be one of {ASSET_KINDS}")
        _expect_str(self.value, "asset.value")
        _expect_str(self.host, "asset.host")
        _expect_str(self.scheme, "asset.scheme")
        _expect_int(self.port, "asset.port", 0, 65535)
        _expect_str(self.path, "asset.path")
        _expect_dict(self.facts, "asset.facts")
        _check_json(self.facts, "asset.facts")
        _expect_timestamp(self.first_seen, "asset.first_seen")
        _expect_timestamp(self.last_seen, "asset.last_seen")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "id": self.id,
            "kind": self.kind,
            "value": redact.url(self.value, 4096),
            "host": self.host,
            "scheme": self.scheme,
            "port": self.port,
            "path": redact.text(self.path, 4096),
            "facts": _copy_json(self.facts),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Asset":
        obj = _expect_exact_keys(
            data,
            ("id", "kind", "value", "host", "scheme", "port", "path", "facts", "first_seen", "last_seen"),
            "Asset",
        )
        return cls(**obj)


@dataclass
class Finding:
    id: str = ""
    asset_id: str = ""
    cls: str = ""
    title: str = ""
    url: str = ""
    param: str = ""
    severity: str = ""
    state: str = "candidate"
    detector: str = ""
    signals: list[Any] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    kill_condition: str = ""
    created_at: str = field(default_factory=now_utc)
    updated_at: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        for name in ("id", "asset_id", "cls", "title", "url", "param", "severity", "detector", "kill_condition"):
            _expect_str(getattr(self, name), f"finding.{name}")
        _expect_str(self.state, "finding.state")
        if self.state not in FINDING_STATES:
            _fail(f"finding.state must be one of {FINDING_STATES}")
        _expect_list(self.signals, "finding.signals")
        _check_json(self.signals, "finding.signals")
        _validate_evidence(self.evidence)
        _expect_timestamp(self.created_at, "finding.created_at")
        _expect_timestamp(self.updated_at, "finding.updated_at")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "id": self.id,
            "asset_id": self.asset_id,
            "cls": redact.text(self.cls, 512),
            # A title is often built from a URL, so it needs the same
            # redaction as the URL column; otherwise a token survives in the
            # human-readable copy.
            "title": redact.text(self.title, 2048),
            "url": redact.url(self.url),
            "param": redact.text(self.param, 512),
            "severity": self.severity,
            "state": self.state,
            "detector": redact.text(self.detector, 512),
            "signals": redact.facts(self.signals, keep_jwt=False),
            "evidence": redact.facts(self.evidence, keep_jwt=False),
            "kill_condition": redact.text(self.kill_condition, 2048),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Finding":
        obj = _expect_exact_keys(
            data,
            (
                "id", "asset_id", "cls", "title", "url", "param", "severity", "state",
                "detector", "signals", "evidence", "kill_condition", "created_at", "updated_at",
            ),
            "Finding",
        )
        return cls(**obj)


@dataclass
class Hypothesis:
    id: str = ""
    rule_id: str = ""
    asset_id: str = ""
    actions: list[dict[str, Any]] = field(default_factory=list)
    state: str = "proposed"
    priority: float = 0.0
    attempts: int = 0
    last_error: str = ""
    created_at: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        for name in ("id", "rule_id", "asset_id", "last_error"):
            _expect_str(getattr(self, name), f"hypothesis.{name}")
        _validate_action_specs(self.actions)
        _expect_str(self.state, "hypothesis.state")
        if self.state not in HYPOTHESIS_STATES:
            _fail(f"hypothesis.state must be one of {HYPOTHESIS_STATES}")
        _expect_number(self.priority, "hypothesis.priority")
        _expect_int(self.attempts, "hypothesis.attempts", 0)
        _expect_timestamp(self.created_at, "hypothesis.created_at")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "asset_id": self.asset_id,
            "actions": _copy_json(self.actions),
            "state": self.state,
            "priority": self.priority,
            "attempts": self.attempts,
            "last_error": self.last_error,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Hypothesis":
        obj = _expect_exact_keys(
            data,
            ("id", "rule_id", "asset_id", "actions", "state", "priority", "attempts", "last_error", "created_at"),
            "Hypothesis",
        )
        return cls(**obj)


@dataclass
class Observation:
    id: str = ""
    hypothesis_id: str = ""
    action_id: str = ""
    instrument: str = ""
    kind: str = ""
    target: dict[str, Any] = field(default_factory=dict)
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""
    stdout_digest: str = ""
    decision: str = ""
    parsed: dict[str, Any] = field(default_factory=dict)
    at: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        for name in ("id", "hypothesis_id", "action_id", "instrument", "kind", "stdout", "stderr", "stdout_digest"):
            _expect_str(getattr(self, name), f"observation.{name}")
        _expect_dict(self.target, "observation.target")
        _check_json(self.target, "observation.target")
        _expect_int(self.exit_code, "observation.exit_code")
        _expect_str(self.decision, "observation.decision")
        if self.decision not in DECISIONS:
            _fail(f"observation.decision must be one of {DECISIONS}")
        _expect_dict(self.parsed, "observation.parsed")
        _check_json(self.parsed, "observation.parsed")
        _expect_timestamp(self.at, "observation.at")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "id": self.id,
            "hypothesis_id": self.hypothesis_id,
            "action_id": self.action_id,
            "instrument": self.instrument,
            "kind": self.kind,
            "target": _copy_json(self.target),
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "stdout_digest": self.stdout_digest,
            "decision": self.decision,
            "parsed": _copy_observation_parsed(self.parsed),
            "at": self.at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Observation":
        obj = _expect_exact_keys(
            data,
            (
                "id", "hypothesis_id", "action_id", "instrument", "kind", "target",
                "exit_code", "stdout", "stderr", "stdout_digest", "decision", "parsed", "at",
            ),
            "Observation",
        )
        return cls(**obj)


@dataclass
class RunState:
    engagement: str = ""
    target: str = ""
    target_digest: str = ""
    cycle: int = 0
    assets: list[Asset] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    hypotheses: list[Hypothesis] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    denials: list[dict[str, Any]] = field(default_factory=list)
    events: list[dict[str, Any]] = field(default_factory=list)
    started_at: str = field(default_factory=now_utc)
    stop_reason: str = ""

    def __post_init__(self) -> None:
        if not self.target_digest and self.target:
            # A caller that constructs a fresh state should not have to remember
            # the digest; it is derived before the target is ever redacted.
            self.target_digest = redact.target_digest(self.target)
        self._validate()

    def _validate(self) -> None:
        _expect_str(self.engagement, "state.engagement")
        _expect_str(self.target, "state.target")
        _expect_str(self.target_digest, "state.target_digest")
        _expect_int(self.cycle, "state.cycle", 0)
        _expect_list(self.assets, "state.assets")
        _expect_list(self.findings, "state.findings")
        _expect_list(self.hypotheses, "state.hypotheses")
        _expect_list(self.observations, "state.observations")
        for index, asset in enumerate(self.assets):
            if not isinstance(asset, Asset):
                _fail(f"state.assets[{index}] must be an Asset")
            asset._validate()
        for index, finding in enumerate(self.findings):
            if not isinstance(finding, Finding):
                _fail(f"state.findings[{index}] must be a Finding")
            finding._validate()
        for index, hypothesis in enumerate(self.hypotheses):
            if not isinstance(hypothesis, Hypothesis):
                _fail(f"state.hypotheses[{index}] must be a Hypothesis")
            hypothesis._validate()
        for index, observation in enumerate(self.observations):
            if not isinstance(observation, Observation):
                _fail(f"state.observations[{index}] must be an Observation")
            observation._validate()
        _expect_list(self.denials, "state.denials")
        _check_json(self.denials, "state.denials")
        _expect_list(self.events, "state.events")
        _check_json(self.events, "state.events")
        _expect_timestamp(self.started_at, "state.started_at")
        _expect_str(self.stop_reason, "state.stop_reason")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "engagement": self.engagement,
            "target": redact.url(self.target, 4096),
            "target_digest": self.target_digest,
            "cycle": self.cycle,
            "assets": [asset.to_dict() for asset in self.assets],
            "findings": [finding.to_dict() for finding in self.findings],
            "hypotheses": [hypothesis.to_dict() for hypothesis in self.hypotheses],
            "observations": [observation.to_dict() for observation in self.observations],
            "denials": _copy_json(self.denials),
            "events": _copy_json(self.events),
            "started_at": self.started_at,
            "stop_reason": self.stop_reason,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "RunState":
        obj = _expect_exact_keys(
            data,
            (
                "engagement", "target", "cycle", "assets", "findings", "hypotheses",
                "observations", "denials", "events", "started_at", "stop_reason",
            ),
            "RunState",
            optional=("target_digest",),
        )
        return cls(
            engagement=obj["engagement"],
            target=obj["target"],
            target_digest=obj.get("target_digest", ""),
            cycle=obj["cycle"],
            assets=[Asset.from_dict(item) for item in _expect_list(obj["assets"], "state.assets")],
            findings=[Finding.from_dict(item) for item in _expect_list(obj["findings"], "state.findings")],
            hypotheses=[Hypothesis.from_dict(item) for item in _expect_list(obj["hypotheses"], "state.hypotheses")],
            observations=[
                Observation.from_dict(item) for item in _expect_list(obj["observations"], "state.observations")
            ],
            denials=obj["denials"],
            events=obj["events"],
            started_at=obj["started_at"],
            stop_reason=obj["stop_reason"],
        )
