"""Strict JSON models for the deep-dive topology.

The kernel ledger is the authoritative record of actions. This module is the
engine's materialized view: every object is JSON-shaped, unknown fields are a
loud error, and a credential stores only the path of a 0600 file, never the
secret itself.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


class ModelError(ValueError):
    """A persisted or constructed model violates the declared shape."""


PHASES = ("map", "access", "escalate", "pivot", "lateral")
NODE_NAMES = ("map", "foothold", "privesc", "pivot", "lateral", "report")
NODE_PREDICATES = {
    "map": ("a subnet has at least one host with at least one open service", "enumerate"),
    "foothold": ('a session exists with privilege == "user"', "exploit"),
    "privesc": ('a session exists with privilege == "root"', "escalate"),
    "pivot": ('a route discovered from a session (source == "session:<id>") is proven by a command through that session', "pivot"),
    "lateral": ("a session exists on a host other than the foothold host, created through a route", "lateral"),
    "report": ("the run wrote a report with evidence references", "report"),
}
PRIVILEGES = ("user", "root")
TRANSPORTS = ("http", "https", "ssh")
CREDENTIAL_KINDS = ("token", "ssh_key", "password")


def now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def stable_id(prefix: str, *parts: Any) -> str:
    """A deterministic identifier, so repeated runs address the same objects."""
    raw = "|".join(str(part) for part in parts)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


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


def _expect_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        _fail(f"{name} must be a boolean")
    return value


def _expect_int(value: Any, name: str, minimum: int = 0, maximum: int = 65535) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        _fail(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        _fail(f"{name} must be between {minimum} and {maximum}")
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


def _copy_json(value: Any) -> Any:
    return copy.deepcopy(value)


def _exact_keys(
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


def _expect_str_list(value: Any, name: str) -> list[str]:
    items = _expect_list(value, name)
    out: list[str] = []
    for index, item in enumerate(items):
        text = _expect_str(item, f"{name}[{index}]")
        if not text.strip():
            _fail(f"{name}[{index}] must not be empty")
        out.append(text)
    return out


def _validate_host(value: str, name: str) -> str:
    text = _expect_str(value, name)
    if not text.strip():
        _fail(f"{name} must not be empty")
    if any(character in text for character in " /\\"):
        _fail(f"{name} must not contain spaces or path separators")
    return text


def _validate_ip(value: str, name: str) -> str:
    text = _expect_str(value, name)
    try:
        ipaddress.ip_address(text)
    except ValueError as exc:
        _fail(f"{name} is not an IP address: {exc}")
    return text


@dataclass
class Subnet:
    id: str = ""
    cidr: str = ""
    source: str = "target"
    proven: bool = False
    created_at: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        _expect_str(self.id, "subnet.id")
        if not self.id:
            _fail("subnet.id must not be empty")
        try:
            ipaddress.ip_network(_expect_str(self.cidr, "subnet.cidr"), strict=False)
        except ValueError as exc:
            _fail(f"subnet.cidr is not a network: {exc}")
        _expect_str(self.source, "subnet.source")
        _expect_bool(self.proven, "subnet.proven")
        _expect_timestamp(self.created_at, "subnet.created_at")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "id": self.id,
            "cidr": self.cidr,
            "source": self.source,
            "proven": self.proven,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Subnet":
        return cls(**_exact_keys(data, ("id", "cidr", "source", "proven", "created_at"), "Subnet"))


@dataclass
class Host:
    id: str = ""
    ip: str = ""
    hostnames: list[str] = field(default_factory=list)
    live: bool = False
    scanned: bool = False
    services_scanned: bool = False
    suid: list[str] | None = None
    sudo: list[str] | None = None
    banner: str = ""
    created_at: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        _expect_str(self.id, "host.id")
        if not self.id:
            _fail("host.id must not be empty")
        _validate_ip(self.ip, "host.ip")
        _expect_str_list(self.hostnames, "host.hostnames")
        _expect_bool(self.live, "host.live")
        _expect_bool(self.scanned, "host.scanned")
        _expect_bool(self.services_scanned, "host.services_scanned")
        for name in ("suid", "sudo"):
            value = getattr(self, name)
            if value is not None:
                _expect_str_list(value, f"host.{name}")
        _expect_str(self.banner, "host.banner")
        _expect_timestamp(self.created_at, "host.created_at")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "id": self.id,
            "ip": self.ip,
            "hostnames": list(self.hostnames),
            "live": self.live,
            "scanned": self.scanned,
            "services_scanned": self.services_scanned,
            "suid": None if self.suid is None else list(self.suid),
            "sudo": None if self.sudo is None else list(self.sudo),
            "banner": self.banner,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Host":
        obj = _exact_keys(
            data,
            (
                "id", "ip", "hostnames", "live", "scanned", "services_scanned",
                "suid", "sudo", "banner", "created_at",
            ),
            "Host",
        )
        return cls(**obj)


@dataclass
class Service:
    id: str = ""
    host: str = ""
    port: int = 0
    scheme: str = "http"
    name: str = ""
    product: str = ""
    version: str = ""
    banner: str = ""
    headed: bool = False
    created_at: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        _expect_str(self.id, "service.id")
        if not self.id:
            _fail("service.id must not be empty")
        _validate_ip(self.host, "service.host")
        _expect_int(self.port, "service.port", 1, 65535)
        _expect_str(self.scheme, "service.scheme")
        for name in ("name", "product", "version", "banner"):
            _expect_str(getattr(self, name), f"service.{name}")
        _expect_bool(self.headed, "service.headed")
        _expect_timestamp(self.created_at, "service.created_at")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "id": self.id,
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
            "name": self.name,
            "product": self.product,
            "version": self.version,
            "banner": self.banner,
            "headed": self.headed,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Service":
        return cls(
            **_exact_keys(
                data,
                ("id", "host", "port", "scheme", "name", "product", "version", "banner", "headed", "created_at"),
                "Service",
            )
        )


@dataclass
class Session:
    id: str = ""
    host: str = ""
    port: int = 0
    scheme: str = "http"
    path: str = "/"
    user: str = ""
    uid: str = ""
    privilege: str = "user"
    transport: str = "http"
    parent: str = ""
    created_at: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        _expect_str(self.id, "session.id")
        if not self.id:
            _fail("session.id must not be empty")
        _validate_ip(self.host, "session.host")
        _expect_int(self.port, "session.port", 1, 65535)
        _expect_str(self.scheme, "session.scheme")
        _expect_str(self.path, "session.path")
        if not self.path.startswith("/"):
            _fail("session.path must start with /")
        for name in ("user", "uid", "transport", "parent"):
            _expect_str(getattr(self, name), f"session.{name}")
        if self.uid and not self.uid.isdigit():
            _fail("session.uid must be digits")
        _expect_str(self.privilege, "session.privilege")
        if self.privilege not in PRIVILEGES:
            _fail(f"session.privilege must be one of {PRIVILEGES}")
        if self.transport and self.transport not in TRANSPORTS:
            _fail(f"session.transport must be one of {TRANSPORTS}")
        _expect_timestamp(self.created_at, "session.created_at")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "id": self.id,
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
            "path": self.path,
            "user": self.user,
            "uid": self.uid,
            "privilege": self.privilege,
            "transport": self.transport,
            "parent": self.parent,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Session":
        return cls(
            **_exact_keys(
                data,
                ("id", "host", "port", "scheme", "path", "user", "uid", "privilege", "transport", "parent", "created_at"),
                "Session",
            )
        )


@dataclass
class Route:
    id: str = ""
    cidr: str = ""
    source: str = ""
    proven: bool = False
    created_at: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        _expect_str(self.id, "route.id")
        if not self.id:
            _fail("route.id must not be empty")
        try:
            ipaddress.ip_network(_expect_str(self.cidr, "route.cidr"), strict=False)
        except ValueError as exc:
            _fail(f"route.cidr is not a network: {exc}")
        _expect_str(self.source, "route.source")
        if self.source and self.source != "target" and not self.source.startswith("session:"):
            _fail('route.source must be "target" or "session:<id>"')
        if self.source.startswith("session:") and not self.source.split(":", 1)[1]:
            _fail("route.source session id must not be empty")
        _expect_bool(self.proven, "route.proven")
        _expect_timestamp(self.created_at, "route.created_at")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "id": self.id,
            "cidr": self.cidr,
            "source": self.source,
            "proven": self.proven,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Route":
        return cls(**_exact_keys(data, ("id", "cidr", "source", "proven", "created_at"), "Route"))


@dataclass
class Credential:
    """A credential reference. The secret lives in a 0600 file, never here."""

    id: str = ""
    kind: str = "token"
    target_host: str = ""
    target_port: int = 0
    path: str = ""
    source_session: str = ""
    created_at: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        _expect_str(self.id, "credential.id")
        if not self.id:
            _fail("credential.id must not be empty")
        _expect_str(self.kind, "credential.kind")
        if self.kind not in CREDENTIAL_KINDS:
            _fail(f"credential.kind must be one of {CREDENTIAL_KINDS}")
        _validate_host(self.target_host, "credential.target_host")
        _expect_int(self.target_port, "credential.target_port", 1, 65535)
        path = _expect_str(self.path, "credential.path")
        if not path or "\n" in path or "\x00" in path:
            _fail("credential.path must be a usable file path")
        if not Path(path).is_absolute():
            _fail("credential.path must be absolute")
        _expect_str(self.source_session, "credential.source_session")
        _expect_timestamp(self.created_at, "credential.created_at")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "id": self.id,
            "kind": self.kind,
            "target_host": self.target_host,
            "target_port": self.target_port,
            "path": self.path,
            "source_session": self.source_session,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Credential":
        return cls(
            **_exact_keys(
                data,
                ("id", "kind", "target_host", "target_port", "path", "source_session", "created_at"),
                "Credential",
            )
        )


@dataclass
class Step:
    """One executed template. Deliberately carries no params or raw output."""

    phase: str = ""
    template: str = ""
    action_id: str = ""
    instrument: str = ""
    target: dict[str, Any] = field(default_factory=dict)
    oracle_ok: bool = False
    emitted: dict[str, Any] = field(default_factory=dict)
    node: str | None = None
    at: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        _expect_str(self.phase, "step.phase")
        if self.phase not in PHASES:
            _fail(f"step.phase must be one of {PHASES}")
        _expect_str(self.template, "step.template")
        _expect_str(self.action_id, "step.action_id")
        _expect_str(self.instrument, "step.instrument")
        _expect_dict(self.target, "step.target")
        _check_json(self.target, "step.target")
        _expect_bool(self.oracle_ok, "step.oracle_ok")
        _expect_dict(self.emitted, "step.emitted")
        _check_json(self.emitted, "step.emitted")
        if self.node is not None:
            _expect_str(self.node, "step.node")
            if self.node not in NODE_NAMES:
                _fail(f"step.node must be one of {NODE_NAMES}")
        _expect_timestamp(self.at, "step.at")

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "phase": self.phase,
            "template": self.template,
            "action_id": self.action_id,
            "instrument": self.instrument,
            "target": _copy_json(self.target),
            "oracle_ok": self.oracle_ok,
            "emitted": _copy_json(self.emitted),
            "node": self.node,
            "at": self.at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Step":
        return cls(
            **_exact_keys(
                data,
                ("phase", "template", "action_id", "instrument", "target", "oracle_ok", "emitted", "node", "at"),
                "Step",
            )
        )


@dataclass
class NodeState:
    name: str
    reached: bool
    predicate: str = ""
    rung: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "reached": self.reached,
            "predicate": self.predicate,
            "rung": self.rung,
        }


@dataclass
class Topology:
    schema: int = 1
    engagement: str = ""
    target: str = ""
    subnets: list[Subnet] = field(default_factory=list)
    hosts: list[Host] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    sessions: list[Session] = field(default_factory=list)
    routes: list[Route] = field(default_factory=list)
    credentials: list[Credential] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    executed: list[dict[str, Any]] = field(default_factory=list)
    actions: int = 0
    stop_reason: str = ""
    created_at: str = field(default_factory=now_utc)
    updated_at: str = field(default_factory=now_utc)

    def __post_init__(self) -> None:
        self._validate()

    def _validate(self) -> None:
        if isinstance(self.schema, bool) or self.schema != 1:
            _fail("topology.schema must be 1")
        _expect_str(self.engagement, "topology.engagement")
        _expect_str(self.target, "topology.target")
        for name in ("subnets", "hosts", "services", "sessions", "routes", "credentials"):
            items = _expect_list(getattr(self, name), f"topology.{name}")
            for index, item in enumerate(items):
                expected = {
                    "subnets": Subnet,
                    "hosts": Host,
                    "services": Service,
                    "sessions": Session,
                    "routes": Route,
                    "credentials": Credential,
                }[name]
                if not isinstance(item, expected):
                    _fail(f"topology.{name}[{index}] must be a {expected.__name__}")
                item._validate()
        _expect_str_list(self.flags, "topology.flags")
        for index, step in enumerate(self.steps):
            if not isinstance(step, Step):
                _fail(f"topology.steps[{index}] must be a Step")
            step._validate()
        for index, row in enumerate(self.executed):
            _expect_dict(row, f"topology.executed[{index}]")
            _check_json(row, f"topology.executed[{index}]")
        _expect_int(self.actions, "topology.actions", 0, 1_000_000)
        _expect_str(self.stop_reason, "topology.stop_reason")
        _expect_timestamp(self.created_at, "topology.created_at")
        _expect_timestamp(self.updated_at, "topology.updated_at")

    def touch(self) -> None:
        self.updated_at = now_utc()

    def find_host(self, ip: str) -> Host | None:
        return next((host for host in self.hosts if host.ip == ip), None)

    def find_service(self, host: str, port: int) -> Service | None:
        return next(
            (service for service in self.services if service.host == host and service.port == port),
            None,
        )

    def find_session(self, session_id: str) -> Session | None:
        return next((session for session in self.sessions if session.id == session_id), None)

    def find_route(self, route_id: str) -> Route | None:
        return next((route for route in self.routes if route.id == route_id), None)

    def find_credential(self, credential_id: str) -> Credential | None:
        return next((cred for cred in self.credentials if cred.id == credential_id), None)

    def proven_route_for(self, session_id: str) -> Route | None:
        return next(
            (
                route
                for route in self.routes
                if route.source == f"session:{session_id}" and route.proven
            ),
            None,
        )

    def route_for(self, session_id: str) -> Route | None:
        return next(
            (route for route in self.routes if route.source == f"session:{session_id}"),
            None,
        )

    def nodes(self, report_written: bool = False) -> list[NodeState]:
        service_hosts = {service.host for service in self.services}
        has_map = any(
            any(subnet_cidr_contains(subnet.cidr, ip) for ip in service_hosts)
            for subnet in self.subnets
        ) if self.subnets else bool(self.services)
        route_ids = {route.id for route in self.routes}
        reached = {
            "map": has_map,
            "foothold": any(session.privilege == "user" for session in self.sessions),
            "privesc": any(session.privilege == "root" for session in self.sessions),
            "pivot": any(
                route.proven and route.source.startswith("session:") for route in self.routes
            ),
            "lateral": any(
                session.parent in route_ids and session.parent != "" for session in self.sessions
            ),
            "report": bool(report_written),
        }
        return [
            NodeState(
                name=name,
                reached=bool(reached[name]),
                predicate=NODE_PREDICATES[name][0],
                rung=NODE_PREDICATES[name][1],
            )
            for name in NODE_NAMES
        ]

    def to_dict(self) -> dict[str, Any]:
        self._validate()
        return {
            "schema": self.schema,
            "engagement": self.engagement,
            "target": self.target,
            "subnets": [subnet.to_dict() for subnet in self.subnets],
            "hosts": [host.to_dict() for host in self.hosts],
            "services": [service.to_dict() for service in self.services],
            "sessions": [session.to_dict() for session in self.sessions],
            "routes": [route.to_dict() for route in self.routes],
            "credentials": [credential.to_dict() for credential in self.credentials],
            "flags": list(self.flags),
            "steps": [step.to_dict() for step in self.steps],
            "executed": _copy_json(self.executed),
            "actions": self.actions,
            "stop_reason": self.stop_reason,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Topology":
        obj = _exact_keys(
            data,
            (
                "schema", "engagement", "target", "subnets", "hosts", "services",
                "sessions", "routes", "credentials", "flags", "steps", "executed",
                "actions", "stop_reason", "created_at", "updated_at",
            ),
            "Topology",
        )
        return cls(
            schema=obj["schema"],
            engagement=obj["engagement"],
            target=obj["target"],
            subnets=[Subnet.from_dict(item) for item in _expect_list(obj["subnets"], "topology.subnets")],
            hosts=[Host.from_dict(item) for item in _expect_list(obj["hosts"], "topology.hosts")],
            services=[Service.from_dict(item) for item in _expect_list(obj["services"], "topology.services")],
            sessions=[Session.from_dict(item) for item in _expect_list(obj["sessions"], "topology.sessions")],
            routes=[Route.from_dict(item) for item in _expect_list(obj["routes"], "topology.routes")],
            credentials=[
                Credential.from_dict(item)
                for item in _expect_list(obj["credentials"], "topology.credentials")
            ],
            flags=obj["flags"],
            steps=[Step.from_dict(item) for item in _expect_list(obj["steps"], "topology.steps")],
            executed=obj["executed"],
            actions=obj["actions"],
            stop_reason=obj["stop_reason"],
            created_at=obj["created_at"],
            updated_at=obj["updated_at"],
        )


def subnet_cidr_contains(cidr: str, ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
