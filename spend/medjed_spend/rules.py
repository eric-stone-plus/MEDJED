"""The nine BABAYAGA credential rules, loaded as strict data.

A rule is a closed document. Every nesting level refuses an unknown field,
because a typo ("budjet") would otherwise be silently ignored and the safety
limit the rule exists to state would not exist at all. The corpus is the
BABAYAGA v1 set, converted unchanged except for the ``schema`` marker.

The throttle block is not decoration: ``instrument_flags`` may pin hydra's
parallel-connect count (``-t``; four when absent), and
``slice_cadence_seconds`` is the spacing the CLI applies between instrument
invocations. A rule with an unknown throttle flag is a refusal, never a silent
drop.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

SCHEMA = 1
PACKS = ("spray", "stuff", "brute")
SERVICES = ("http-get", "https-get", "ssh", "ftp", "rdp", "smtp", "pop3", "imap")

ID_RE = re.compile(r"^R-CRED-([A-Z]+)-(\d{3})$")

# BABAYAGA's measured ceiling: hydra's default of 16 parallel connects is not a
# throttle, and the corpus never declares more than four.
MAX_TASKS = 4
MIN_SLICE_CADENCE_SECONDS = 1.0
BUDGET_MIN, BUDGET_MAX = 1, 1000

TOP_LEVEL = (
    "schema",
    "id",
    "name",
    "pack",
    "match",
    "throttle",
    "budget",
    "lockout_abort_after",
    "refusal_rationale",
)
MATCH_FIELDS = ("service",)
THROTTLE_FIELDS = ("instrument_flags", "slice_cadence_seconds")
BUDGET_FIELDS = ("per_principal_per_run_max",)


class RuleError(ValueError):
    """A rule is malformed, ambiguous, or outside the closed vocabulary."""


@dataclass(frozen=True)
class Rule:
    """One validated credential rule."""

    schema: int
    id: str
    name: str
    pack: str
    service: str
    instrument_flags: tuple[str, ...]
    slice_cadence_seconds: float
    per_principal_per_run_max: int
    lockout_abort_after: int
    refusal_rationale: str
    source: str = ""

    @property
    def tasks(self) -> int:
        """Hydra's parallel-connect count; 4 when the rule pins no flag."""
        if len(self.instrument_flags) == 2 and self.instrument_flags[0] == "-t":
            return int(self.instrument_flags[1])
        return 4

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "id": self.id,
            "name": self.name,
            "pack": self.pack,
            "match": {"service": self.service},
            "throttle": {
                "instrument_flags": list(self.instrument_flags),
                "slice_cadence_seconds": self.slice_cadence_seconds,
            },
            "budget": {"per_principal_per_run_max": self.per_principal_per_run_max},
            "lockout_abort_after": self.lockout_abort_after,
            "refusal_rationale": self.refusal_rationale,
        }


@dataclass(frozen=True)
class RuleSet:
    """An indexed, duplicate-free rule corpus."""

    rules: tuple[Rule, ...]

    def __len__(self) -> int:
        return len(self.rules)

    def __iter__(self) -> Iterator[Rule]:
        return iter(self.rules)

    def __getitem__(self, index: int) -> Rule:
        return self.rules[index]

    def by_id(self, rule_id: str) -> Rule:
        for rule in self.rules:
            if rule.id == rule_id:
                return rule
        raise RuleError(f"no rule with id {rule_id!r}")

    def for_service(self, service: str) -> tuple[Rule, ...]:
        return tuple(rule for rule in self.rules if rule.service == service)

    def select(self, service: str, rule_id: str | None = None) -> Rule:
        """Choose one rule.

        An explicit id is honoured after checking that it matches the service.
        Without one, the tightest spray rule wins: the smallest per-principal
        budget, then the slower cadence, then the id. A service with no spray
        rule is refused rather than improvised; brute and stuff must be named
        explicitly.
        """
        if rule_id is not None:
            rule = self.by_id(rule_id)
            if rule.service != service:
                raise RuleError(
                    f"rule {rule.id} matches service {rule.service!r}, "
                    f"not the requested {service!r}"
                )
            return rule
        candidates = [rule for rule in self.for_service(service) if rule.pack == "spray"]
        if not candidates:
            raise RuleError(
                f"no spray rule covers service {service!r}; name a rule explicitly "
                f"or add one to the corpus"
            )
        return min(
            candidates,
            key=lambda rule: (
                rule.per_principal_per_run_max,
                rule.slice_cadence_seconds,
                rule.id,
            ),
        )


def load_rules(directory: str | Path) -> RuleSet:
    """Load every ``*.json`` rule in ``directory``; refuse a bad corpus."""
    path = Path(directory)
    if not path.is_dir():
        raise RuleError(f"rules directory not found: {path}")
    files = sorted(path.glob("*.json"))
    if not files:
        raise RuleError(f"rules directory is empty: {path}")
    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for file in files:
        try:
            raw = file.read_text(encoding="utf-8")
        except OSError as exc:
            raise RuleError(f"{file}: cannot read rule: {exc}") from exc
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuleError(f"{file}: rule is not valid JSON: {exc}") from exc
        rule = parse_rule(data, source=str(file))
        if rule.id in seen:
            raise RuleError(
                f"duplicate rule id {rule.id!r}: {file} and {seen[rule.id]}"
            )
        seen[rule.id] = str(file)
        rules.append(rule)
    return RuleSet(tuple(rules))


def parse_rule(data: object, source: str = "") -> Rule:
    """Validate one parsed rule document and return its typed form."""
    if not isinstance(data, dict):
        raise RuleError(f"{source}: rule must be a JSON object")
    _closed(data, TOP_LEVEL, f"{source}: rule")

    schema = _int(data.get("schema"), "schema")
    if schema != SCHEMA:
        raise RuleError(f"{source}: schema {schema!r} is not {SCHEMA}")

    rule_id = _text(data.get("id"), "id")
    id_match = ID_RE.match(rule_id)
    if not id_match:
        raise RuleError(f"{source}: id {rule_id!r} must match R-CRED-<PACK>-<NNN>")

    name = _text(data.get("name"), "name")
    pack = _text(data.get("pack"), "pack")
    if pack not in PACKS:
        raise RuleError(f"{source}: pack {pack!r} is not one of {PACKS}")
    if id_match.group(1) != pack.upper():
        raise RuleError(
            f"{source}: id segment {id_match.group(1)!r} disagrees with pack {pack!r}"
        )

    match = _object(data.get("match"), "match")
    _closed(match, MATCH_FIELDS, f"{source}: match")
    service = _text(match.get("service"), "match.service")
    if service not in SERVICES:
        raise RuleError(f"{source}: service {service!r} is not one of {SERVICES}")

    throttle = _object(data.get("throttle"), "throttle")
    _closed(throttle, THROTTLE_FIELDS, f"{source}: throttle")
    flags = _throttle_flags(throttle.get("instrument_flags"), source)
    cadence = _number(throttle.get("slice_cadence_seconds"), "throttle.slice_cadence_seconds")
    if cadence < MIN_SLICE_CADENCE_SECONDS:
        raise RuleError(
            f"{source}: throttle.slice_cadence_seconds must be at least "
            f"{MIN_SLICE_CADENCE_SECONDS}"
        )

    budget = _object(data.get("budget"), "budget")
    _closed(budget, BUDGET_FIELDS, f"{source}: budget")
    per_run = _int(budget.get("per_principal_per_run_max"), "budget.per_principal_per_run_max")
    if not BUDGET_MIN <= per_run <= BUDGET_MAX:
        raise RuleError(
            f"{source}: budget.per_principal_per_run_max must be in "
            f"[{BUDGET_MIN},{BUDGET_MAX}]"
        )

    abort_after = _int(data.get("lockout_abort_after"), "lockout_abort_after")
    if abort_after < 1:
        raise RuleError(f"{source}: lockout_abort_after must be at least 1")

    rationale = _text(data.get("refusal_rationale"), "refusal_rationale")

    return Rule(
        schema=schema,
        id=rule_id,
        name=name,
        pack=pack,
        service=service,
        instrument_flags=flags,
        slice_cadence_seconds=float(cadence),
        per_principal_per_run_max=per_run,
        lockout_abort_after=abort_after,
        refusal_rationale=rationale,
        source=source,
    )


def _throttle_flags(value: object, source: str) -> tuple[str, ...]:
    """Accept ``["-t", "N"]`` or no flags (the planner supplies 4).

    Any other flag would be silently dropped by the planner, and a dropped
    throttle is not a throttle, so it is refused.
    """
    if not isinstance(value, list) or not all(isinstance(token, str) for token in value):
        raise RuleError(f"{source}: throttle.instrument_flags must be a list of strings")
    if not value:
        return ()
    if len(value) != 2:
        raise RuleError(f"{source}: throttle.instrument_flags must be [\"-t\", \"N\"]")
    flag, raw = value
    if flag != "-t":
        raise RuleError(
            f"{source}: throttle.instrument_flags must pin hydra -t; got {flag!r}"
        )
    if not raw.isascii() or not raw.isdigit():
        raise RuleError(f"{source}: -t needs an integer value, got {raw!r}")
    tasks = int(raw)
    if not 1 <= tasks <= MAX_TASKS:
        raise RuleError(
            f"{source}: -t must be in [1,{MAX_TASKS}]; hydra's default is not a throttle"
        )
    return (flag, raw)


def _closed(obj: dict, allowed: tuple[str, ...], where: str) -> None:
    unknown = sorted(set(obj) - set(allowed))
    if unknown:
        raise RuleError(f"{where}: unknown field(s) {unknown}; closed schema is {list(allowed)}")


def _object(value: object, name: str) -> dict:
    if not isinstance(value, dict):
        raise RuleError(f"{name}: object required")
    return value


def _text(value: object, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RuleError(f"{name}: non-empty string required")
    return value


def _int(value: object, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise RuleError(f"{name}: integer required")
    return value


def _number(value: object, name: str) -> float:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise RuleError(f"{name}: number required")
    number = float(value)
    if not math.isfinite(number):
        raise RuleError(f"{name}: finite number required")
    return number
