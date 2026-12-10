"""Strict template loader, matcher and extractor for ``rules/deepdive``.

A template is reviewed procedure data: when it applies, the typed action to run,
the observation that confirms it, and the state it emits. The loader refuses
unknown fields, unknown phases, duplicate ids, a missing oracle, invalid regular
expressions, undeclared placeholders, and any action that does not match an
instrument manifest.
"""

from __future__ import annotations

import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping

PHASES = ("map", "access", "escalate", "pivot", "lateral")
SEVERITIES = ("info", "low", "medium", "high", "critical")
NODES = ("map", "foothold", "privesc", "pivot", "lateral", "report")
KINDS = frozenset(
    {"probe", "scan", "verify", "credential", "exploit", "privesc", "lateral", "exfiltrate"}
)
OPS = frozenset({"eq", "ne", "contains", "matches", "in", "gt", "lt", "exists"})
BUILTIN_TARGETS = frozenset({"{host}", "{session.host}"})
PLACEHOLDERS = frozenset(
    {
        "host",
        "port",
        "path",
        "session.host",
        "session.port",
        "session.path",
        "session.user",
        "route.cidr",
        "credential.target_host",
        "credential.target_port",
        "credential.value",
    }
)
EXTRACT_SOURCES = frozenset({"stdout", "stderr"})
MANIFEST_FIELDS = frozenset(
    {"name", "kinds", "reversibility", "prefers_lane", "requires_port", "params", "argv"}
)
PARAM_FIELDS = frozenset({"kind", "values", "max_len", "min", "max", "flag", "required", "destination"})
PARAM_KINDS = frozenset({"string", "bool", "int", "enum", "lines"})
REVERSIBILITY = frozenset({"read", "write", "destructive"})
EMIT_FIELDS = {
    "session": frozenset({"user", "uid", "privilege", "transport", "path"}),
    "route": frozenset({"cidr", "proven"}),
    "credential": frozenset({"kind", "target_host", "target_port", "value_from"}),
    "host": frozenset({"suid", "sudo", "banner", "hostnames"}),
    "service": frozenset({"banner"}),
}

_PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.]*)\}")
_FACT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")
_INSTRUMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class TemplateError(ValueError):
    """A template or instrument manifest violates the declared schema."""


@dataclass(frozen=True)
class ActionSpec:
    instrument: str
    kind: str
    target: str
    params: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "instrument": self.instrument,
            "kind": self.kind,
            "target": self.target,
            "params": dict(self.params),
        }


@dataclass(frozen=True)
class ExtractSpec:
    name: str
    source: str
    regex: str
    all: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "from": self.source, "regex": self.regex, "all": self.all}


@dataclass(frozen=True)
class Template:
    id: str
    name: str
    phase: str
    severity: str
    tags: tuple[str, ...]
    oracle: str
    when: dict[str, Any]
    actions: tuple[ActionSpec, ...]
    extract: tuple[ExtractSpec, ...]
    emit: dict[str, Any]
    node: str | None
    references: tuple[str, ...] = ()
    source: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "phase": self.phase,
            "severity": self.severity,
            "tags": list(self.tags),
            "oracle": self.oracle,
            "references": list(self.references),
            "when": json.loads(json.dumps(self.when)),
            "actions": [action.to_dict() for action in self.actions],
            "extract": [item.to_dict() for item in self.extract],
            "emit": json.loads(json.dumps(self.emit)),
            "node": self.node,
        }


def _fail(source: str, message: str) -> None:
    raise TemplateError(f"{source}: {message}" if source else message)


def _object(value: Any, source: str, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(source, f"{what} must be an object")
    for key in value:
        if not isinstance(key, str):
            _fail(source, f"{what} keys must be strings")
    return value


def _list(value: Any, source: str, what: str) -> list[Any]:
    if not isinstance(value, list):
        _fail(source, f"{what} must be a list")
    return value


def _string(value: Any, source: str, what: str) -> str:
    if not isinstance(value, str):
        _fail(source, f"{what} must be a string")
    return value


def _boolean(value: Any, source: str, what: str) -> bool:
    if not isinstance(value, bool):
        _fail(source, f"{what} must be a boolean")
    return value


def _number(value: Any, source: str, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(source, f"{what} must be a number")
    if not math.isfinite(float(value)):
        _fail(source, f"{what} must be finite")
    return float(value)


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


def _keys(
    data: Any,
    required: Iterable[str],
    optional: Iterable[str],
    source: str,
    what: str,
) -> dict[str, Any]:
    obj = _object(data, source, what)
    allowed = set(required) | set(optional)
    unknown = set(obj) - allowed
    if unknown:
        _fail(source, f"{what} has unknown field(s): {', '.join(sorted(unknown))}")
    missing = set(required) - set(obj)
    if missing:
        _fail(source, f"{what} is missing field(s): {', '.join(sorted(missing))}")
    return obj


def _placeholders(text: str) -> set[str]:
    return set(_PLACEHOLDER_RE.findall(text))


def _is_number(value: Any) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(float(value))
    )


def load_manifests(directory: str | Path | None) -> dict[str, dict[str, Any]]:
    """Load ``instruments/*.json`` without calling the kernel."""
    if not directory:
        return {}
    root = Path(directory)
    if not root.exists():
        return {}
    if not root.is_dir():
        raise TemplateError(f"{root}: instruments path is not a directory")
    manifests: dict[str, dict[str, Any]] = {}
    for path in sorted(root.glob("*.json")):
        if not path.is_file():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise TemplateError(f"{path}: cannot read manifest: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise TemplateError(f"{path}: invalid JSON: {exc}") from exc
        manifest = _parse_manifest(payload, str(path))
        name = manifest["name"]
        if name in manifests:
            raise TemplateError(f"{path}: duplicate instrument name {name!r}")
        manifests[name] = manifest
    return manifests


def _parse_manifest(data: Any, source: str) -> dict[str, Any]:
    obj = _keys(data, {"name", "kinds", "reversibility", "params", "argv"}, {"prefers_lane", "requires_port"}, source, "manifest")
    name = _string(obj["name"], source, "manifest.name")
    if not _INSTRUMENT_RE.match(name):
        _fail(source, f"manifest.name {name!r} must match {_INSTRUMENT_RE.pattern}")
    kinds = _list(obj["kinds"], source, "manifest.kinds")
    if not kinds:
        _fail(source, "manifest.kinds must not be empty")
    for index, kind in enumerate(kinds):
        text = _string(kind, source, f"manifest.kinds[{index}]")
        if text not in KINDS:
            _fail(source, f"manifest.kinds[{index}] {text!r} is not a known kind")
    reversibility = _string(obj["reversibility"], source, "manifest.reversibility")
    if reversibility not in REVERSIBILITY:
        _fail(source, f"manifest.reversibility {reversibility!r} is not one of {sorted(REVERSIBILITY)}")
    prefers_lane = _boolean(obj.get("prefers_lane", False), source, "manifest.prefers_lane")
    requires_port = _boolean(obj.get("requires_port", False), source, "manifest.requires_port")
    params_obj = _object(obj["params"], source, "manifest.params")
    params: dict[str, dict[str, Any]] = {}
    for param_name, spec in params_obj.items():
        if not isinstance(param_name, str) or not param_name.strip():
            _fail(source, "manifest.params keys must be non-empty strings")
        params[param_name] = _parse_param(spec, source, f"manifest.params.{param_name}")
    if "command" in params:
        max_len = params["command"].get("max_len")
        if not isinstance(max_len, int) or isinstance(max_len, bool) or not 1 <= max_len <= 1024:
            _fail(source, "the command parameter must be bounded by max_len <= 1024")
    argv = _list(obj["argv"], source, "manifest.argv")
    if not argv:
        _fail(source, "manifest.argv must not be empty")
    for index, token in enumerate(argv):
        text = _string(token, source, f"manifest.argv[{index}]")
        if not text:
            _fail(source, f"manifest.argv[{index}] must not be empty")
        # The kernel substitutes only a whole `{name}` token; a token such as
        # `{url}/FUZZ` is a literal (the existing corpus relies on that). The
        # deep-dive manifests are stricter because the engine's URL/path
        # rendering assumes whole-token placeholders.
        if name.startswith("dd-"):
            found = _placeholders(text)
            if found and text not in {f"{{{placeholder}}}" for placeholder in found}:
                _fail(source, f"manifest.argv[{index}] {text!r} must be one whole placeholder token")
        if text.startswith("{") and text.endswith("}"):
            placeholder = text[1:-1]
            if placeholder and placeholder in params:
                continue
            if placeholder in {"target", "url", "port"}:
                continue
            _fail(source, f"manifest.argv[{index}] references undeclared parameter {placeholder!r}")
    return {
        "name": name,
        "kinds": list(kinds),
        "reversibility": reversibility,
        "prefers_lane": prefers_lane,
        "requires_port": requires_port,
        "params": params,
        "argv": list(argv),
    }


def _parse_param(data: Any, source: str, what: str) -> dict[str, Any]:
    obj = _keys(data, {"kind"}, PARAM_FIELDS - {"kind"}, source, what)
    kind = _string(obj["kind"], source, f"{what}.kind")
    if kind not in PARAM_KINDS:
        _fail(source, f"{what}.kind {kind!r} is not one of {sorted(PARAM_KINDS)}")
    out: dict[str, Any] = {"kind": kind}
    if "values" in obj:
        values = _list(obj["values"], source, f"{what}.values")
        if kind != "enum":
            _fail(source, f"{what}.values is only valid for an enum")
        if not values:
            _fail(source, f"{what}.values must not be empty")
        out["values"] = [_string(item, source, f"{what}.values") for item in values]
    if kind == "enum" and "values" not in out:
        _fail(source, f"{what} is an enum without values")
    for key in ("max_len", "min", "max"):
        if key in obj:
            value = obj[key]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                _fail(source, f"{what}.{key} must be a non-negative integer")
            out[key] = value
    if "flag" in obj:
        out["flag"] = _string(obj["flag"], source, f"{what}.flag")
    if "required" in obj:
        out["required"] = _boolean(obj["required"], source, f"{what}.required")
    return out


def load_templates(
    rules_dir: str | Path | None,
    instruments_dir: str | Path | None = None,
) -> list[Template]:
    """Load every template in ``rules_dir`` and validate it against manifests."""
    manifests = load_manifests(instruments_dir)
    if not rules_dir:
        return []
    root = Path(rules_dir)
    if not root.exists():
        return []
    if not root.is_dir():
        raise TemplateError(f"{root}: rules path is not a directory")
    templates: list[Template] = []
    seen: dict[str, str] = {}
    for path in sorted(root.glob("*.json")):
        if not path.is_file():
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise TemplateError(f"{path}: cannot read template: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise TemplateError(f"{path}: invalid JSON: {exc}") from exc
        template = _parse_template(payload, str(path), manifests)
        if template.id in seen:
            raise TemplateError(
                f"{path}: duplicate template id {template.id!r} (already defined in {seen[template.id]})"
            )
        seen[template.id] = str(path)
        templates.append(template)
    return sorted(templates, key=lambda template: template.id)


def _parse_template(
    data: Any,
    source: str,
    manifests: Mapping[str, Mapping[str, Any]],
) -> Template:
    obj = _keys(
        data,
        {"id", "name", "phase", "severity", "tags", "oracle", "when", "actions", "extract", "emit", "node"},
        {"references"},
        source,
        "template",
    )
    template_id = _string(obj["id"], source, "template.id")
    if not _ID_RE.match(template_id):
        _fail(source, f"template.id {template_id!r} must match {_ID_RE.pattern}")
    name = _string(obj["name"], source, "template.name")
    if not name.strip():
        _fail(source, "template.name must not be empty")
    phase = _string(obj["phase"], source, "template.phase")
    if phase not in PHASES:
        _fail(source, f"template.phase {phase!r} is not one of {PHASES}")
    severity = _string(obj["severity"], source, "template.severity")
    if severity not in SEVERITIES:
        _fail(source, f"template.severity {severity!r} is not one of {SEVERITIES}")
    tags = _list(obj["tags"], source, "template.tags")
    if not tags:
        _fail(source, "template.tags must not be empty")
    tag_values: list[str] = []
    for index, tag in enumerate(tags):
        text = _string(tag, source, f"template.tags[{index}]")
        if not text.strip():
            _fail(source, "template.tags entries must not be empty")
        if text in tag_values:
            _fail(source, f"template.tags contains duplicate {text!r}")
        tag_values.append(text)
    oracle = _string(obj["oracle"], source, "template.oracle")
    if not oracle.strip():
        _fail(source, "template.oracle must not be empty")
    references: list[str] = []
    for index, item in enumerate(_list(obj.get("references", []), source, "template.references")):
        text = _string(item, source, f"template.references[{index}]")
        if not text.strip():
            _fail(source, "template.references entries must not be empty")
        references.append(text)

    when = _parse_when(obj["when"], source)
    action_data = _list(obj["actions"], source, "template.actions")
    if not action_data:
        _fail(source, "template.actions must not be empty")
    if len(action_data) != 1:
        # One step is one typed action. Executing only the first of several
        # would silently drop procedure data, so reject the template instead.
        _fail(
            source,
            f"template.actions must contain exactly one action, got {len(action_data)}",
        )
    actions = tuple(
        _parse_action(item, f"{source}: actions[{index}]", manifests)
        for index, item in enumerate(action_data)
    )
    extract_data = _list(obj["extract"], source, "template.extract")
    if not extract_data:
        _fail(source, "template.extract must contain at least one oracle observation")
    extract: list[ExtractSpec] = []
    extract_names: set[str] = set()
    group_names: set[str] = set()
    for index, item in enumerate(extract_data):
        spec = _parse_extract(item, f"{source}: extract[{index}]")
        if spec.name in extract_names:
            _fail(source, f"template.extract has duplicate name {spec.name!r}")
        extract_names.add(spec.name)
        group_names.update(_group_names(spec.regex))
        extract.append(spec)
    emit = _parse_emit(obj["emit"], source, extract_names, group_names)
    node = obj["node"]
    if node is not None:
        node = _string(node, source, "template.node")
        if node not in NODES:
            _fail(source, f"template.node {node!r} is not one of {NODES}")
    return Template(
        id=template_id,
        name=name,
        phase=phase,
        severity=severity,
        tags=tuple(tag_values),
        oracle=oracle,
        when=when,
        actions=actions,
        extract=tuple(extract),
        emit=emit,
        node=node,
        references=tuple(references),
        source=source,
    )


def _parse_when(node: Any, source: str) -> dict[str, Any]:
    obj = _object(node, source, "template.when")
    keys = set(obj)
    if keys == {"all"} or keys == {"any"}:
        branch = "all" if "all" in obj else "any"
        children = _list(obj[branch], source, f"template.when.{branch}")
        if not children:
            _fail(source, f"template.when.{branch} must not be empty")
        return {branch: [_parse_when(child, source) for child in children]}
    if keys == {"not"}:
        return {"not": _parse_when(obj["not"], source)}
    if "all" in keys or "any" in keys or "not" in keys:
        _fail(source, "template.when must contain exactly one of all/any/not or a leaf")
    leaf = _keys(obj, {"fact", "op"}, {"value"}, source, "template.when leaf")
    fact = _string(leaf["fact"], source, "template.when.fact")
    if not _FACT_RE.match(fact):
        _fail(source, f"template.when.fact {fact!r} must match {_FACT_RE.pattern}")
    op = _string(leaf["op"], source, "template.when.op")
    if op not in OPS:
        _fail(source, f"template.when.op {op!r} is not one of {sorted(OPS)}")
    if op == "exists":
        value = leaf.get("value", True)
        if not isinstance(value, bool):
            _fail(source, "template.when.value for exists must be a boolean")
    else:
        if "value" not in leaf:
            _fail(source, f"template.when.value is required for op {op!r}")
        value = leaf["value"]
        _check_json(value, source, "template.when.value")
        if op == "matches":
            if not isinstance(value, str):
                _fail(source, "template.when.value for matches must be a string")
            _compile(value, source, "template.when.value")
        if op == "in" and not isinstance(value, list):
            _fail(source, "template.when.value for in must be a list")
        if op in {"gt", "lt"} and not _is_number(value):
            _fail(source, f"template.when.value for {op} must be a number")
    return {"fact": fact, "op": op, "value": value}


def _parse_action(
    data: Any,
    source: str,
    manifests: Mapping[str, Mapping[str, Any]],
) -> ActionSpec:
    obj = _keys(data, {"instrument", "kind", "target"}, {"params"}, source, "action")
    instrument = _string(obj["instrument"], source, "action.instrument")
    if not _INSTRUMENT_RE.match(instrument):
        _fail(source, f"action.instrument {instrument!r} must match {_INSTRUMENT_RE.pattern}")
    kind = _string(obj["kind"], source, "action.kind")
    if kind not in KINDS:
        _fail(source, f"action.kind {kind!r} is not one of {sorted(KINDS)}")
    target = _string(obj["target"], source, "action.target")
    if target not in BUILTIN_TARGETS:
        _fail(source, f"action.target must be one of {sorted(BUILTIN_TARGETS)}")
    params_obj = obj.get("params", {})
    params = _object(params_obj, source, "action.params")
    for name, value in params.items():
        if not isinstance(name, str) or not name.strip():
            _fail(source, "action.params keys must be non-empty strings")
        _check_json(value, source, f"action.params.{name}")
        if isinstance(value, str):
            unknown = _placeholders(value) - PLACEHOLDERS
            if unknown:
                _fail(source, f"action.params.{name} uses unknown placeholder(s): {', '.join(sorted(unknown))}")
    manifest = manifests.get(instrument)
    if manifests and manifest is None:
        _fail(source, f"action.instrument {instrument!r} is not in the instrument registry")
    if manifest is not None:
        if kind not in manifest["kinds"]:
            _fail(source, f"instrument {instrument!r} does not serve kind {kind!r}")
        declared = manifest["params"]
        unknown = set(params) - set(declared)
        if unknown:
            _fail(source, f"instrument {instrument!r} does not declare parameter(s): {', '.join(sorted(unknown))}")
        for name, spec in declared.items():
            if spec.get("required") and name not in params:
                _fail(source, f"instrument {instrument!r} requires parameter {name!r}")
        for name, value in params.items():
            _check_param_value(name, declared[name], value, source)
    return ActionSpec(instrument=instrument, kind=kind, target=target, params=dict(params))


def _check_param_value(name: str, spec: Mapping[str, Any], value: Any, source: str) -> None:
    if isinstance(value, str) and _placeholders(value):
        return
    kind = spec["kind"]
    if kind == "bool":
        if not isinstance(value, bool):
            _fail(source, f"parameter {name!r} must be a boolean")
        return
    if kind == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            _fail(source, f"parameter {name!r} must be an integer")
        if "min" in spec and value < spec["min"]:
            _fail(source, f"parameter {name!r} is below its minimum")
        if "max" in spec and value > spec["max"]:
            _fail(source, f"parameter {name!r} is above its maximum")
        return
    if kind == "enum":
        if value not in spec.get("values", []):
            _fail(source, f"parameter {name!r} is not one of {spec.get('values')}")
        return
    if not isinstance(value, str):
        _fail(source, f"parameter {name!r} must be a string")
    if "max_len" in spec and len(value) > spec["max_len"]:
        _fail(source, f"parameter {name!r} is longer than {spec['max_len']} bytes")


def _parse_extract(data: Any, source: str) -> ExtractSpec:
    obj = _keys(data, {"name", "from", "regex"}, {"all"}, source, "extract")
    name = _string(obj["name"], source, "extract.name")
    if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
        _fail(source, f"extract.name {name!r} must be an identifier")
    where = _string(obj["from"], source, "extract.from")
    if where not in EXTRACT_SOURCES:
        _fail(source, f"extract.from {where!r} is not one of {sorted(EXTRACT_SOURCES)}")
    regex = _string(obj["regex"], source, "extract.regex")
    _compile(regex, source, "extract.regex")
    collect = _boolean(obj.get("all", False), source, "extract.all")
    return ExtractSpec(name=name, source=where, regex=regex, all=collect)


def _parse_emit(
    data: Any,
    source: str,
    extract_names: set[str],
    group_names: set[str],
) -> dict[str, Any]:
    obj = _object(data, source, "template.emit")
    unknown = set(obj) - set(EMIT_FIELDS)
    if unknown:
        _fail(source, f"template.emit has unknown field(s): {', '.join(sorted(unknown))}")
    allowed_placeholders = PLACEHOLDERS | extract_names | group_names
    out: dict[str, Any] = {}
    for model, fields in obj.items():
        fields_obj = _object(fields, source, f"template.emit.{model}")
        bad = set(fields_obj) - EMIT_FIELDS[model]
        if bad:
            _fail(source, f"template.emit.{model} has unknown field(s): {', '.join(sorted(bad))}")
        out[model] = {}
        for name, value in fields_obj.items():
            _check_json(value, source, f"template.emit.{model}.{name}")
            for text in _strings_in(value):
                unknown_placeholders = _placeholders(text) - allowed_placeholders
                if unknown_placeholders:
                    _fail(
                        source,
                        f"template.emit.{model}.{name} uses unknown placeholder(s): "
                        f"{', '.join(sorted(unknown_placeholders))}",
                    )
            out[model][name] = value
        if model == "credential" and "value_from" in out[model]:
            value_from = out[model]["value_from"]
            if not isinstance(value_from, str):
                _fail(source, "template.emit.credential.value_from must be a string")
            name = value_from.strip("{}")
            if name not in extract_names:
                _fail(source, f"template.emit.credential.value_from {value_from!r} is not an extract name")
    return out


def _strings_in(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        out: list[str] = []
        for item in value:
            out.extend(_strings_in(item))
        return out
    if isinstance(value, dict):
        out = []
        for item in value.values():
            out.extend(_strings_in(item))
        return out
    return []


def _compile(pattern: str, source: str, what: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as exc:
        _fail(source, f"{what} is not a valid regular expression: {exc}")


def evaluate(template: Template, facts: Mapping[str, Any]) -> bool:
    if not isinstance(facts, Mapping):
        raise TemplateError("facts must be a mapping")
    return _eval(template.when, facts)


def evaluate_why(template: Template, facts: Mapping[str, Any]) -> tuple[bool, list[str]]:
    """Evaluate and return the facts that made the expression true."""
    if not isinstance(facts, Mapping):
        raise TemplateError("facts must be a mapping")
    return _eval_why(template.when, facts)


def _eval(node: Mapping[str, Any], facts: Mapping[str, Any]) -> bool:
    if "all" in node:
        return all(_eval(child, facts) for child in node["all"])
    if "any" in node:
        return any(_eval(child, facts) for child in node["any"])
    if "not" in node:
        return not _eval(node["not"], facts)
    return _eval_leaf(node, facts)


def _eval_why(node: Mapping[str, Any], facts: Mapping[str, Any]) -> tuple[bool, list[str]]:
    if "all" in node:
        results = [_eval_why(child, facts) for child in node["all"]]
        reasons: list[str] = []
        for ok, why in results:
            if ok:
                reasons.extend(why)
        return all(ok for ok, _ in results), reasons
    if "any" in node:
        results = [_eval_why(child, facts) for child in node["any"]]
        reasons = []
        for ok, why in results:
            if ok:
                reasons.extend(why)
        return any(ok for ok, _ in results), reasons
    if "not" in node:
        ok, why = _eval_why(node["not"], facts)
        return not ok, ([f"not ({reason})" for reason in why] if not ok else [])
    return _eval_leaf_why(node, facts)


def _eval_leaf(node: Mapping[str, Any], facts: Mapping[str, Any]) -> bool:
    actual = facts.get(node["fact"])
    op = node["op"]
    expected = node.get("value", True)
    if op == "eq":
        return _eq(actual, expected)
    if op == "ne":
        return not _eq(actual, expected)
    if op == "contains":
        return _contains(actual, expected)
    if op == "matches":
        if not isinstance(actual, str) or not isinstance(expected, str):
            return False
        return re.search(expected, actual) is not None
    if op == "in":
        return any(_eq(actual, item) for item in expected)
    if op == "exists":
        return actual is not None if expected else actual is None
    if op in {"gt", "lt"}:
        if not _is_number(actual) or not _is_number(expected):
            return False
        return actual > expected if op == "gt" else actual < expected
    raise TemplateError(f"unknown template op {op!r}")


def _eval_leaf_why(node: Mapping[str, Any], facts: Mapping[str, Any]) -> tuple[bool, list[str]]:
    ok = _eval_leaf(node, facts)
    if not ok:
        return False, []
    value = node.get("value", True)
    rendered = json.dumps(value, sort_keys=True) if not isinstance(value, str) else value
    return True, [f"{node['fact']} {node['op']} {rendered}"]


def _eq(actual: Any, expected: Any) -> bool:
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


def apply_extract(
    template: Template,
    stdout: str,
    stderr: str,
) -> tuple[dict[str, Any], bool]:
    """Apply every extract spec. Returns values and whether all matched."""
    values: dict[str, Any] = {}
    ok = True
    for spec in template.extract:
        text = stdout if spec.source == "stdout" else stderr
        matches = list(re.finditer(spec.regex, text or ""))
        if not matches:
            ok = False
            continue
        if spec.all:
            values[spec.name] = [match.group(0) for match in matches]
            for name in _group_names(spec.regex):
                collected = [match.group(name) for match in matches if match.group(name) is not None]
                if collected:
                    values[name] = collected
        else:
            match = matches[0]
            values[spec.name] = match.group(0)
            for name in _group_names(spec.regex):
                if match.group(name) is not None:
                    values[name] = match.group(name)
    return values, ok


def _group_names(pattern: str) -> list[str]:
    try:
        return list(re.compile(pattern).groupindex)
    except re.error:
        return []


def templates_by_phase(templates: Iterable[Template]) -> dict[str, list[Template]]:
    out = {phase: [] for phase in PHASES}
    for template in templates:
        out[template.phase].append(template)
    for phase in PHASES:
        out[phase].sort(key=lambda template: template.id)
    return out
