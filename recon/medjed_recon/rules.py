"""Strict rule corpus: load, evaluate facts, render typed kernel actions.

A rule names an instrument and a typed kind; it never carries a command line.
The renderer turns its target and parameter templates into the kernel's
``Target`` shape, so the kernel can render argv from fields it can inspect.
"""

from __future__ import annotations

import copy
import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from .models import Asset


CATEGORIES = frozenset({"context", "tech", "scan", "vuln", "chain"})
KINDS = frozenset(
    {"probe", "scan", "verify", "credential", "exploit", "privesc", "lateral", "exfiltrate"}
)
OPS = frozenset(
    {"eq", "ne", "contains", "not_contains", "matches", "in", "exists", "gt", "lt", "gte", "lte"}
)
BUILTIN_TARGET_KEYS = frozenset({"url", "host", "scheme", "port", "path"})
TARGET_SCHEMES = frozenset({"http", "https", "tcp", "udp", "ldap", "ldaps", "ftp", "smb", "ws", "wss"})

_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_REQUIRES_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FACT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_INSTRUMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")


class RuleError(ValueError):
    """A rule file, expression, or rendered target violates the schema."""


@dataclass(frozen=True)
class ActionSpec:
    instrument: str
    kind: str
    target: str
    params: dict[str, Any] = field(default_factory=dict)
    timeout: int | None = None
    requires: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "instrument": self.instrument,
            "kind": self.kind,
            "target": self.target,
            "params": copy.deepcopy(self.params),
            "timeout": self.timeout,
            "requires": list(self.requires),
        }


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    when: dict[str, Any]
    hypothesis: str
    actions: tuple[ActionSpec, ...]
    impact: float
    cost: float
    on_hit_class: str | None = None
    chain_hint: tuple[str, ...] = ()
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        # This is the input schema again, without the source path, so a rule
        # can be serialized and loaded without a special case.
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "when": copy.deepcopy(self.when),
            "then": {
                "hypothesis": self.hypothesis,
                "actions": [action.to_dict() for action in self.actions],
                "on_hit_class": self.on_hit_class,
                "chain_hint": list(self.chain_hint),
                "priority": {"impact": self.impact, "cost": self.cost},
            },
        }


def _fail(source: str, message: str) -> None:
    raise RuleError(f"{source}: {message}" if source else message)


def _expect_object(value: Any, source: str, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(source, f"{what} must be an object")
    return value


def _expect_list(value: Any, source: str, what: str) -> list[Any]:
    if not isinstance(value, list):
        _fail(source, f"{what} must be a list")
    return value


def _expect_str(value: Any, source: str, what: str) -> str:
    if not isinstance(value, str):
        _fail(source, f"{what} must be a string")
    return value


def _expect_number(value: Any, source: str, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(source, f"{what} must be a number")
    if not math.isfinite(float(value)):
        _fail(source, f"{what} must be finite")
    return float(value)


def _expect_int(value: Any, source: str, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        _fail(source, f"{what} must be an integer")
    return value


def _check_json(value: Any, source: str, what: str) -> None:
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            _fail(source, f"{what} must be finite")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check_json(item, source, f"{what}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                _fail(source, f"{what} keys must be strings")
            _check_json(item, source, f"{what}.{key}")
        return
    _fail(source, f"{what} contains a non-JSON value ({type(value).__name__})")


def _expect_keys(
    data: Any,
    required: set[str],
    optional: set[str],
    source: str,
    what: str,
) -> dict[str, Any]:
    obj = _expect_object(data, source, what)
    allowed = required | optional
    unknown = set(obj) - allowed
    if unknown:
        _fail(source, f"{what} has unknown field(s): {', '.join(sorted(unknown))}")
    missing = required - set(obj)
    if missing:
        _fail(source, f"{what} is missing field(s): {', '.join(sorted(missing))}")
    return obj


def _placeholders(text: str) -> set[str]:
    return set(_PLACEHOLDER_RE.findall(text))


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def load_rules(
    rules_dir: str | Path | None,
    instruments: Mapping[str, Mapping[str, Any]] | None = None,
) -> list[Rule]:
    """Load every ``*.json`` rule in ``rules_dir``, refusing unknown fields.

    A missing directory is an empty corpus: the recon package must be usable
    before the converted corpus lands. A directory that exists but contains a
    malformed rule fails the whole load, because a silently skipped rule is a
    capability the operator believes is present.
    """
    if not rules_dir:
        return []
    root = Path(rules_dir)
    if not root.exists():
        return []
    if not root.is_dir():
        raise RuleError(f"{root}: rules path is not a directory")

    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for path in sorted(root.glob("*.json")):
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise RuleError(f"{path}: cannot read rule: {exc}") from exc
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise RuleError(f"{path}: invalid JSON: {exc}") from exc
        rule = _parse_rule(payload, str(path), instruments)
        if rule.id in seen:
            raise RuleError(
                f"{path}: duplicate rule id {rule.id!r} (already defined in {seen[rule.id]})"
            )
        seen[rule.id] = str(path)
        rules.append(rule)
    return sorted(rules, key=lambda rule: rule.id)


def _parse_rule(
    data: Any,
    source: str,
    instruments: Mapping[str, Mapping[str, Any]] | None,
) -> Rule:
    obj = _expect_keys(data, {"id", "name", "category", "when", "then"}, set(), source, "rule")

    rule_id = _expect_str(obj["id"], source, "rule.id")
    if not _RULE_ID_RE.match(rule_id):
        _fail(source, f"rule.id {rule_id!r} must match {_RULE_ID_RE.pattern}")
    name = _expect_str(obj["name"], source, "rule.name")
    if not name.strip():
        _fail(source, "rule.name must not be empty")
    category = _expect_str(obj["category"], source, "rule.category")
    if category not in CATEGORIES:
        _fail(source, f"rule.category {category!r} is not one of {sorted(CATEGORIES)}")

    when = _parse_when(obj["when"], source)

    then = _expect_keys(
        obj["then"],
        {"hypothesis", "actions", "priority"},
        {"on_hit_class", "chain_hint"},
        source,
        "rule.then",
    )
    hypothesis = _expect_str(then["hypothesis"], source, "rule.then.hypothesis")
    if not hypothesis.strip():
        _fail(source, "rule.then.hypothesis must not be empty")

    priority = _expect_keys(
        then["priority"], {"impact", "cost"}, set(), source, "rule.then.priority"
    )
    impact = _expect_number(priority["impact"], source, "rule.then.priority.impact")
    cost = _expect_number(priority["cost"], source, "rule.then.priority.cost")
    for label, value in (("impact", impact), ("cost", cost)):
        if not 0.0 <= value <= 1.0:
            _fail(source, f"rule.then.priority.{label} must be in [0,1]")

    actions: list[ActionSpec] = []
    action_data = _expect_list(then["actions"], source, "rule.then.actions")
    if not action_data:
        _fail(source, "rule.then.actions must contain at least one action")
    for index, item in enumerate(action_data):
        actions.append(_parse_action(item, f"{source}: actions[{index}]", instruments))

    on_hit_class: str | None = None
    if "on_hit_class" in then and then["on_hit_class"] is not None:
        on_hit_class = _expect_str(then["on_hit_class"], source, "rule.then.on_hit_class")
        if not on_hit_class.strip():
            _fail(source, "rule.then.on_hit_class must not be empty when present")

    chain_hint: list[str] = []
    if "chain_hint" in then:
        for index, item in enumerate(_expect_list(then["chain_hint"], source, "rule.then.chain_hint")):
            hint = _expect_str(item, source, f"rule.then.chain_hint[{index}]")
            if not hint.strip():
                _fail(source, "rule.then.chain_hint entries must not be empty")
            if hint in chain_hint:
                _fail(source, f"rule.then.chain_hint contains duplicate {hint!r}")
            chain_hint.append(hint)

    return Rule(
        id=rule_id,
        name=name,
        category=category,
        when=when,
        hypothesis=hypothesis,
        actions=tuple(actions),
        impact=impact,
        cost=cost,
        on_hit_class=on_hit_class,
        chain_hint=tuple(chain_hint),
        source=source,
    )


def _parse_when(node: Any, source: str) -> dict[str, Any]:
    obj = _expect_object(node, source, "rule.when")
    keys = set(obj)

    if keys == {"all"} or keys == {"any"}:
        branch = "all" if "all" in obj else "any"
        children = _expect_list(obj[branch], source, f"rule.when.{branch}")
        if not children:
            _fail(source, f"rule.when.{branch} must not be empty")
        return {branch: [_parse_when(child, source) for child in children]}

    if "all" in keys or "any" in keys:
        _fail(source, "rule.when expression must contain exactly one of all/any or fact/op/value")

    leaf = _expect_keys(obj, {"fact", "op"}, {"value"}, source, "rule.when leaf")
    fact = _expect_str(leaf["fact"], source, "rule.when.fact")
    if not _FACT_RE.match(fact):
        _fail(source, f"rule.when.fact {fact!r} must match {_FACT_RE.pattern}")
    op = _expect_str(leaf["op"], source, "rule.when.op")
    if op not in OPS:
        _fail(source, f"rule.when.op {op!r} is not one of {sorted(OPS)}")

    if op == "exists":
        value = leaf.get("value", True)
        if not isinstance(value, bool):
            _fail(source, "rule.when.value for exists must be a boolean")
    else:
        if "value" not in leaf:
            _fail(source, f"rule.when.value is required for op {op!r}")
        value = leaf["value"]
        _check_json(value, source, "rule.when.value")
        if op == "matches":
            if not isinstance(value, str):
                _fail(source, "rule.when.value for matches must be a string")
            try:
                re.compile(value)
            except re.error as exc:
                _fail(source, f"rule.when.value is not a valid regular expression: {exc}")
        if op == "in" and not isinstance(value, list):
            _fail(source, "rule.when.value for in must be a list")
        if op in {"gt", "lt", "gte", "lte"} and not _is_number(value):
            _fail(source, f"rule.when.value for {op} must be a number")

    return {"fact": fact, "op": op, "value": value}


def _parse_action(
    data: Any,
    source: str,
    instruments: Mapping[str, Mapping[str, Any]] | None,
) -> ActionSpec:
    obj = _expect_keys(
        data,
        {"instrument", "kind", "target"},
        {"params", "timeout", "requires"},
        source,
        "action",
    )
    instrument = _expect_str(obj["instrument"], source, "action.instrument")
    if not _INSTRUMENT_RE.match(instrument):
        _fail(source, f"action.instrument {instrument!r} must match {_INSTRUMENT_RE.pattern}")
    kind = _expect_str(obj["kind"], source, "action.kind")
    if kind not in KINDS:
        _fail(source, f"action.kind {kind!r} is not one of {sorted(KINDS)}")
    target = _expect_str(obj["target"], source, "action.target")
    if not target.strip():
        _fail(source, "action.target must not be empty")
    target_without_placeholders = _PLACEHOLDER_RE.sub("", target)
    if "{" in target_without_placeholders or "}" in target_without_placeholders:
        _fail(source, "action.target has an unmatched brace")

    params: dict[str, Any] = {}
    if "params" in obj:
        params = _expect_object(obj["params"], source, "action.params")
        for name, value in params.items():
            if not isinstance(name, str) or not name.strip():
                _fail(source, "action.params keys must be non-empty strings")
            _check_json(value, source, f"action.params.{name}")

    timeout: int | None = None
    if "timeout" in obj and obj["timeout"] is not None:
        timeout = _expect_int(obj["timeout"], source, "action.timeout")
        if timeout <= 0:
            _fail(source, "action.timeout must be positive")

    requires: list[str] = []
    if "requires" in obj:
        for index, item in enumerate(_expect_list(obj["requires"], source, "action.requires")):
            key = _expect_str(item, source, f"action.requires[{index}]")
            if not key.strip():
                _fail(source, "action.requires entries must not be empty")
            # A requires key names a fact that later fills a {placeholder}.
            # A key the placeholder grammar cannot express (``api-key``,
            # ``session.token``) would never be considered unresolved, so the
            # action would run with the literal ``<key>`` in its argv.
            if not _REQUIRES_KEY_RE.match(key):
                _fail(
                    source,
                    f"action.requires entry {key!r} is not a placeholder key "
                    "(letters, digits and underscore, not starting with a digit)",
                )
            if key in requires:
                _fail(source, f"action.requires contains duplicate {key!r}")
            requires.append(key)

    target_placeholders = _placeholders(target)
    unknown_target = target_placeholders - BUILTIN_TARGET_KEYS
    if unknown_target:
        _fail(
            source,
            f"action.target uses unknown placeholder(s): {', '.join(sorted(unknown_target))}",
        )

    allowed_param_placeholders = BUILTIN_TARGET_KEYS | set(requires)
    for name, value in params.items():
        if not isinstance(value, str):
            continue
        unknown = _placeholders(value) - allowed_param_placeholders
        if unknown:
            _fail(
                source,
                f"action.params.{name} uses placeholder(s) not declared in requires: "
                f"{', '.join(sorted(unknown))}",
            )

    if instruments is not None:
        _validate_against_instruments(instrument, kind, params, source, instruments)

    return ActionSpec(
        instrument=instrument,
        kind=kind,
        target=target,
        params=params,
        timeout=timeout,
        requires=tuple(requires),
    )


def _validate_against_instruments(
    instrument: str,
    kind: str,
    params: Mapping[str, Any],
    source: str,
    instruments: Mapping[str, Mapping[str, Any]],
) -> None:
    manifest = instruments.get(instrument)
    if manifest is None:
        _fail(source, f"action.instrument {instrument!r} is not in the instrument registry")
    kinds = manifest.get("kinds")
    if not isinstance(kinds, list):
        _fail(source, f"instrument {instrument!r} manifest has no kinds list")
    if kind not in kinds:
        _fail(source, f"instrument {instrument!r} does not serve kind {kind!r}")
    declared = manifest.get("params", {})
    if not isinstance(declared, dict):
        _fail(source, f"instrument {instrument!r} manifest params must be an object")
    unknown = set(params) - set(declared)
    if unknown:
        _fail(
            source,
            f"instrument {instrument!r} does not declare parameter(s): {', '.join(sorted(unknown))}",
        )
    for name, spec in declared.items():
        if isinstance(spec, dict) and spec.get("required") and name not in params:
            _fail(source, f"instrument {instrument!r} requires parameter {name!r}")


def evaluate(rule: Rule, facts: Mapping[str, Any]) -> bool:
    """Evaluate a rule's ``when`` expression against one asset's fact view."""
    if not isinstance(facts, Mapping):
        raise RuleError("facts must be a mapping")
    return _eval_expr(rule.when, facts)


def _eval_expr(node: Mapping[str, Any], facts: Mapping[str, Any]) -> bool:
    if "all" in node:
        return all(_eval_expr(child, facts) for child in node["all"])
    if "any" in node:
        return any(_eval_expr(child, facts) for child in node["any"])
    return _eval_leaf(node, facts)


def _eval_leaf(node: Mapping[str, Any], facts: Mapping[str, Any]) -> bool:
    actual = facts.get(node["fact"])
    op = node["op"]
    expected = node.get("value", True)

    if op == "eq":
        # The host_nmapped gate depends on "absent means false".
        if actual is None and expected is False:
            return True
        return _eq(actual, expected)
    if op == "ne":
        if actual is None and expected is False:
            return False
        return not _eq(actual, expected)
    if op == "contains":
        return _contains(actual, expected)
    if op == "not_contains":
        return not _contains(actual, expected)
    if op == "matches":
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        return re.search(expected, actual) is not None
    if op == "in":
        return any(_eq(actual, item) for item in expected)
    if op == "exists":
        return actual is not None if expected else actual is None
    if op in {"gt", "lt", "gte", "lte"}:
        if not _is_number(actual) or not _is_number(expected):
            return False
        if op == "gt":
            return actual > expected
        if op == "lt":
            return actual < expected
        if op == "gte":
            return actual >= expected
        return actual <= expected
    raise RuleError(f"unknown rule op {op!r}")


def _eq(actual: Any, expected: Any) -> bool:
    # JSON true/false are distinct from 1/0 even though Python equates them,
    # and that distinction has to survive inside lists and objects too.
    if isinstance(actual, list) or isinstance(expected, list):
        return (
            isinstance(actual, list)
            and isinstance(expected, list)
            and len(actual) == len(expected)
            and all(_eq(left, right) for left, right in zip(actual, expected))
        )
    if isinstance(actual, dict) or isinstance(expected, dict):
        return (
            isinstance(actual, dict)
            and isinstance(expected, dict)
            and set(actual) == set(expected)
            and all(_eq(actual[key], expected[key]) for key in actual)
        )
    if isinstance(actual, bool) or isinstance(expected, bool):
        return isinstance(actual, bool) and isinstance(expected, bool) and actual == expected
    return actual == expected


def _contains(actual: Any, expected: Any) -> bool:
    if actual is None:
        return False
    if isinstance(actual, str):
        return isinstance(expected, str) and expected in actual
    if isinstance(actual, list):
        return any(_eq(item, expected) for item in actual)
    if isinstance(actual, dict):
        return isinstance(expected, str) and expected in actual
    return False


def _default_port(scheme: str) -> int | None:
    if scheme in ("http", "ws"):
        return 80
    if scheme in ("https", "wss"):
        return 443
    return None


def _effective_port(asset: Asset) -> int:
    if asset.port:
        return asset.port
    return _default_port(asset.scheme.lower()) or 0


def _asset_url(asset: Asset) -> str:
    if asset.kind == "url" and asset.value and re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", asset.value):
        return asset.value
    scheme = asset.scheme.lower()
    host = asset.host
    if not scheme or not host:
        return ""
    port = asset.port
    authority_host = f"[{host}]" if ":" in host else host
    authority = authority_host
    if port and port != _default_port(scheme):
        authority = f"{authority_host}:{port}"
    path = asset.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return f"{scheme}://{authority}{path}"


def _asset_ip(asset: Asset, context: Mapping[str, Any]) -> str:
    candidate = asset.facts.get("ip")
    if not isinstance(candidate, str) or not candidate.strip():
        candidate = context.get("ip")
    if isinstance(candidate, str) and candidate.strip():
        value = candidate.strip()
        if any(character in value for character in " /\\"):
            raise RuleError(f"target ip {value!r} must not contain spaces or path separators")
        return value
    return ""


def _mapping(asset: Asset, context: Mapping[str, Any]) -> dict[str, Any]:
    port = _effective_port(asset)
    mapping: dict[str, Any] = {
        "url": _asset_url(asset),
        "host": asset.host,
        "scheme": asset.scheme.lower(),
        "port": str(port) if port else "",
        "path": asset.path,
    }
    for key, value in context.items():
        if key not in mapping:
            mapping[key] = value
    return mapping


def _substitute(text: str, mapping: Mapping[str, Any], where: str) -> str:
    def replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in mapping:
            raise RuleError(f"{where}: no value for template {{{name}}}")
        value = mapping[name]
        if value is None:
            raise RuleError(f"{where}: template {{{name}}} has no value")
        if isinstance(value, bool):
            return "true" if value else "false"
        if isinstance(value, (dict, list)):
            raise RuleError(f"{where}: template {{{name}}} is not a scalar")
        return str(value)

    return _PLACEHOLDER_RE.sub(replace, text)


def _validate_target(host: str, port: int, scheme: str, where: str) -> None:
    if not host:
        raise RuleError(f"{where}: target needs a host")
    if any(character in host for character in " /\\"):
        raise RuleError(f"{where}: target host {host!r} must not contain spaces or path separators")
    if not 0 <= port <= 65535:
        raise RuleError(f"{where}: target port {port} out of range")
    if scheme and scheme not in TARGET_SCHEMES:
        raise RuleError(f"{where}: target scheme {scheme!r} is not in {sorted(TARGET_SCHEMES)}")


def _parse_target(text: str, asset: Asset, context: Mapping[str, Any], where: str) -> dict[str, Any]:
    value = text.strip()
    if not value:
        raise RuleError(f"{where}: target template resolved to an empty string")

    if value.startswith("//"):
        value = (asset.scheme or "http") + ":" + value

    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        try:
            split = urlsplit(value)
            port = split.port
        except ValueError as exc:
            raise RuleError(f"{where}: invalid target URL {text!r}: {exc}") from exc
        host = (split.hostname or "").lower()
        scheme = split.scheme.lower()
        if split.username or split.password:
            raise RuleError(f"{where}: target URL must not carry credentials")
        if port is None:
            port = _default_port(scheme) or 0
        path = split.path
        if split.query:
            path = f"{path}?{split.query}"
        if not path:
            path = "/"
        _validate_target(host, port, scheme, where)
        return {
            "host": host,
            "ip": _asset_ip(asset, context),
            "port": port,
            "scheme": scheme,
            "path": path,
        }

    host_part, separator, rest = value.partition("/")
    path = "/" + rest if separator else ""
    if not separator and "?" in host_part:
        host_part, _, query = host_part.partition("?")
        path = "/?" + query

    port_value: int | None = None
    if host_part.startswith("["):
        end = host_part.find("]")
        if end < 0:
            raise RuleError(f"{where}: unterminated IPv6 target {text!r}")
        host = host_part[1:end]
        tail = host_part[end + 1:]
        if tail:
            if not tail.startswith(":") or not tail[1:].isdigit():
                raise RuleError(f"{where}: invalid target port in {text!r}")
            port_value = int(tail[1:])
    elif host_part.count(":") == 1:
        host, _, port_text = host_part.partition(":")
        if not port_text.isdigit():
            raise RuleError(f"{where}: invalid target port in {text!r}")
        port_value = int(port_text)
    else:
        host = host_part

    host = host.lower()
    scheme = asset.scheme.lower() if asset.scheme.lower() in TARGET_SCHEMES else ""
    port = _effective_port(asset) if port_value is None else port_value
    _validate_target(host, port, scheme, where)
    return {
        "host": host,
        "ip": _asset_ip(asset, context),
        "port": port,
        "scheme": scheme,
        "path": path,
    }


def render_actions(
    rule: Rule,
    asset: Asset,
    context: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Render a rule's typed action specs for one asset.

    ``requires`` is carried into every spec; the engine is responsible for
    checking those context keys before calling the kernel. A missing template
    value is a render error rather than a silently empty parameter.
    """
    return [render_action(rule, asset, context, index) for index in range(len(rule.actions))]


def render_action(
    rule: Rule,
    asset: Asset,
    context: Mapping[str, Any] | None = None,
    index: int = 0,
) -> dict[str, Any]:
    """Render one action against the current context.

    The engine renders lazily so a value produced by an earlier action in the
    same hypothesis (a generated JWT, for example) is visible to the dependent
    action instead of being frozen as a placeholder before execution.
    """
    if context is None:
        context = {}
    if not isinstance(context, Mapping):
        raise RuleError("context must be a mapping")
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index < len(rule.actions):
        raise RuleError(f"{rule.id}: action index {index!r} is out of range")
    mapping = _mapping(asset, context)
    action = rule.actions[index]
    where = f"{rule.id}: actions[{index}]"
    target_text = _substitute(action.target, mapping, f"{where} target")
    target = _parse_target(target_text, asset, context, where)
    params = {
        name: _substitute(value, mapping, f"{where} params.{name}")
        if isinstance(value, str)
        else copy.deepcopy(value)
        for name, value in action.params.items()
    }
    return {
        "instrument": action.instrument,
        "kind": action.kind,
        "target": target,
        "params": params,
        "timeout": action.timeout,
        "requires": list(action.requires),
        "rule_id": rule.id,
    }
