"""Deterministic deep-dive phase machine.

The engine matches reviewed templates against the topology, executes the typed
action through the kernel, extracts the oracle, and updates the graph. It never
calls an LLM and it never carries a free-form command line: the payload is the
template literal.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from . import parsers
from .kernel import Kernel, KernelDenied
from .models import (
    Credential,
    Host,
    ModelError,
    NODE_NAMES,
    Route,
    Service,
    Session,
    Step,
    Subnet,
    Topology,
    now_utc,
    stable_id,
)
from .templates import (
    ActionSpec,
    Template,
    apply_extract,
    evaluate_why,
    load_templates,
    templates_by_phase,
)

HTTP_COMMAND_INSTRUMENTS = frozenset(
    {"dd-http-enum", "dd-http-privesc", "dd-http-pivot", "dd-http-token"}
)
HTTP_INSTRUMENTS = frozenset(
    {
        "dd-http-head",
        "dd-http-id",
        "dd-http-enum",
        "dd-http-suid",
        "dd-http-sudo",
        "dd-http-privesc",
        "dd-http-pivot",
        "dd-http-token",
        "dd-http-flag",
    }
)
DEFAULT_PATHS = {
    "dd-http-head": "/",
    "dd-http-id": "/exec",
    "dd-http-enum": "/exec",
    "dd-http-suid": "/exec",
    "dd-http-sudo": "/exec",
    "dd-http-privesc": "/exec",
    "dd-http-pivot": "/exec",
    "dd-http-token": "/exec",
    "dd-http-flag": "/exec",
}
TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")
PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_.]*)\}")


class EngineError(ValueError):
    """The run cannot proceed: bad target, bad state, or a kernel failure."""


@dataclass
class Store:
    """The engagement directory: state.json, creds/, report.json, report.md."""

    directory: Path
    engagement: str = ""

    @property
    def state_path(self) -> Path:
        return self.directory / "state.json"

    @property
    def report_path(self) -> Path:
        return self.directory / "report.json"

    @property
    def markdown_path(self) -> Path:
        return self.directory / "report.md"

    @property
    def creds_dir(self) -> Path:
        return self.directory / "creds"

    def load(self, engagement: str = "") -> Topology:
        if not self.state_path.exists():
            return Topology(engagement=engagement or self.engagement)
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise EngineError(f"{self.state_path}: cannot read state: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise EngineError(f"{self.state_path}: state is not valid JSON: {exc}") from exc
        try:
            topology = Topology.from_dict(data)
        except ModelError as exc:
            raise EngineError(f"{self.state_path}: {exc}") from exc
        expected = engagement or self.engagement
        if expected and topology.engagement and topology.engagement != expected:
            raise EngineError(
                f"{self.state_path}: state belongs to engagement {topology.engagement!r}, not {expected!r}"
            )
        return topology

    def save(self, topology: Topology) -> None:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.directory, 0o700)
        payload = json.dumps(topology.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
        _atomic_write(self.state_path, payload)

    def credential_path(self, credential_id: str) -> Path:
        return self.creds_dir / credential_id

    def write_credential(self, credential_id: str, value: str) -> str:
        if not isinstance(value, str) or not value:
            raise EngineError("credential value must be a non-empty string")
        self.creds_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.creds_dir, 0o700)
        path = self.credential_path(credential_id)
        _atomic_write(path, value)
        return str(path.resolve())

    def read_credential(self, path: str) -> str:
        source = Path(path)
        try:
            mode = source.stat().st_mode & 0o777
        except OSError as exc:
            raise EngineError(f"cannot stat credential file {source}: {exc}") from exc
        if mode != 0o600:
            raise EngineError(f"credential file {source} is mode {oct(mode)}, want 0o600")
        try:
            return source.read_text(encoding="utf-8")
        except OSError as exc:
            raise EngineError(f"cannot read credential file {source}: {exc}") from exc

    def write_report(self, report: dict, markdown: str) -> None:
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        _atomic_write(self.report_path, json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
        _atomic_write(self.markdown_path, markdown)


@dataclass
class Binding:
    kind: str
    key: str
    host: Host | None = None
    service: Service | None = None
    session: Session | None = None
    route: Route | None = None
    credential: Credential | None = None


@dataclass
class EngineOptions:
    target: str
    engagement: str
    state_dir: Path
    rules_dir: Path
    instruments_dir: Path
    max_hosts: int = 256
    max_cycles: int = 4
    max_actions: int = 512
    dry_run: bool = False
    timeout: int = 300
    kernel: Kernel | None = None


class Engine:
    def __init__(self, options: EngineOptions) -> None:
        self.options = options
        self.templates = load_templates(options.rules_dir, options.instruments_dir)
        self.store = Store(Path(options.state_dir), options.engagement)
        self.topology = self.store.load(options.engagement)
        self.denials: list[dict[str, Any]] = []
        self.errors: list[str] = []
        self.denied_exit_code = 0
        self.started_at = now_utc()
        self._executed = {
            str(row.get("pair", ""))
            for row in self.topology.executed
            if isinstance(row, dict)
        }

    # ------------------------------------------------------------------ run
    def run(self) -> dict[str, Any]:
        if self.options.dry_run:
            return self.plan()
        self._seed_target()
        self.store.save(self.topology)
        self._execute_cycles()
        report = self.build_report()
        self.store.write_report(report, render_markdown(report))
        self.store.save(self.topology)
        return report

    def plan(self) -> dict[str, Any]:
        """Plan currently matching actions without a kernel and without writing."""
        self._seed_target()
        planned: list[dict[str, Any]] = []
        for phase in ("map", "access", "escalate", "pivot", "lateral"):
            for template in self.templates_by_phase()[phase]:
                for binding in self.bindings(phase):
                    if self._pair_key(template, binding) in self._executed:
                        continue
                    facts = self.facts(binding)
                    ok, _ = evaluate_why(template, facts)
                    if not ok:
                        continue
                    if len(planned) >= self.options.max_actions:
                        return self._plan_result(planned)
                    action = self.render_action(template, template.actions[0], binding, substitute_credentials=False)
                    planned.append(
                        {
                            "template": template.id,
                            "phase": template.phase,
                            "action_id": action["id"],
                            "instrument": action["instrument"],
                            "target": copy.deepcopy(action["target"]),
                            "params": copy.deepcopy(action.get("params", {})),
                            "oracle": template.oracle,
                            "node": template.node,
                        }
                    )
        return self._plan_result(planned)

    def _plan_result(self, planned: list[dict[str, Any]]) -> dict[str, Any]:
        return {
            "schema": 1,
            "dry_run": True,
            "engagement": self.topology.engagement,
            "target": self.topology.target,
            "planned_actions": len(planned),
            "actions": planned,
            "nodes": {node.name: node.reached for node in self.topology.nodes()},
            "stop_reason": "dry_run",
        }

    def advise(self, limit: int = 20) -> list[dict[str, Any]]:
        """Read-only view of the templates that match the current topology."""
        entries: list[dict[str, Any]] = []
        for phase in ("map", "access", "escalate", "pivot", "lateral"):
            for template in self.templates_by_phase()[phase]:
                for binding in self.bindings(phase):
                    if self._pair_key(template, binding) in self._executed:
                        continue
                    facts = self.facts(binding)
                    ok, why = evaluate_why(template, facts)
                    if not ok:
                        continue
                    action = self.render_action(
                        template, template.actions[0], binding, substitute_credentials=False
                    )
                    entries.append(
                        {
                            "id": template.id,
                            "phase": template.phase,
                            "name": template.name,
                            "why": why,
                            "action": action,
                            "oracle": template.oracle,
                            "node": template.node,
                        }
                    )
                    if limit > 0 and len(entries) >= limit:
                        return entries
        return entries

    # ------------------------------------------------------------- seeding
    def _seed_target(self) -> None:
        network, addresses = expand_target(self.options.target, self.options.max_hosts)
        normalized = str(network)
        if self.topology.target and self.topology.target != normalized:
            raise EngineError(
                f"state target {self.topology.target!r} does not match --target {normalized!r}"
            )
        self.topology.target = normalized
        if not self.topology.engagement:
            self.topology.engagement = self.options.engagement
        subnet_id = stable_id("net", normalized)
        if not any(subnet.id == subnet_id for subnet in self.topology.subnets):
            self.topology.subnets.append(
                Subnet(id=subnet_id, cidr=normalized, source="target", proven=True)
            )
        for ip in addresses:
            if self.topology.find_host(ip) is None:
                self.topology.hosts.append(Host(id=stable_id("host", ip), ip=ip))
        self.topology.touch()

    # ------------------------------------------------------------ matching
    def templates_by_phase(self) -> dict[str, list[Template]]:
        return templates_by_phase(self.templates)

    def bindings(self, phase: str) -> list[Binding]:
        out: list[Binding] = []
        seen: set[str] = set()

        def add(binding: Binding) -> None:
            if binding.key in seen:
                return
            seen.add(binding.key)
            out.append(binding)

        if phase == "map":
            for host in sorted(self.topology.hosts, key=lambda item: item.ip):
                add(Binding("host", f"host:{host.id}", host=host))
            for service in sorted(self.topology.services, key=lambda item: (item.host, item.port)):
                add(
                    Binding(
                        "service",
                        f"service:{service.id}",
                        host=self.topology.find_host(service.host),
                        service=service,
                    )
                )
        elif phase == "access":
            for service in sorted(self.topology.services, key=lambda item: (item.host, item.port)):
                add(
                    Binding(
                        "service",
                        f"service:{service.id}",
                        host=self.topology.find_host(service.host),
                        service=service,
                    )
                )
        elif phase == "escalate":
            for session in sorted(self.topology.sessions, key=lambda item: item.id):
                add(
                    Binding(
                        "session",
                        f"session:{session.id}",
                        host=self.topology.find_host(session.host),
                        session=session,
                        route=self.topology.route_for(session.id),
                        credential=self._credential_for_session(session.id),
                    )
                )
        elif phase == "pivot":
            for session in sorted(self.topology.sessions, key=lambda item: item.id):
                if session.privilege != "root":
                    continue
                add(
                    Binding(
                        "session",
                        f"session:{session.id}",
                        host=self.topology.find_host(session.host),
                        session=session,
                        route=self.topology.route_for(session.id),
                        credential=self._credential_for_session(session.id),
                    )
                )
            for route in sorted(self.topology.routes, key=lambda item: item.id):
                if not route.source.startswith("session:"):
                    continue
                session_id = route.source.split(":", 1)[1]
                session = self.topology.find_session(session_id)
                if session is None:
                    continue
                add(
                    Binding(
                        "route",
                        f"route:{route.id}",
                        host=self.topology.find_host(session.host),
                        session=session,
                        route=route,
                        credential=self._credential_for_session(session.id),
                    )
                )
        elif phase == "lateral":
            for session in sorted(self.topology.sessions, key=lambda item: item.id):
                add(
                    Binding(
                        "session",
                        f"session:{session.id}",
                        host=self.topology.find_host(session.host),
                        session=session,
                        route=self.topology.proven_route_for(session.id) or self.topology.route_for(session.id),
                        credential=self._credential_for_session(session.id),
                    )
                )
            for credential in sorted(self.topology.credentials, key=lambda item: item.id):
                session = self.topology.find_session(credential.source_session)
                add(
                    Binding(
                        "credential",
                        f"credential:{credential.id}",
                        host=self.topology.find_host(session.host) if session else None,
                        session=session,
                        route=(
                            self.topology.proven_route_for(session.id)
                            or self.topology.route_for(session.id)
                        )
                        if session
                        else None,
                        credential=credential,
                    )
                )
        return out

    def _ensure_host(self, ip: str) -> Host:
        host = self.topology.find_host(ip)
        if host is not None:
            return host
        host = Host(id=stable_id("host", ip), ip=ip)
        self.topology.hosts.append(host)
        return host

    def _credential_for_session(self, session_id: str) -> Credential | None:
        return next(
            (credential for credential in self.topology.credentials if credential.source_session == session_id),
            None,
        )

    def facts(self, binding: Binding) -> dict[str, Any]:
        host = binding.host
        if host is None and binding.service is not None:
            host = self.topology.find_host(binding.service.host)
        if host is None and binding.session is not None:
            host = self.topology.find_host(binding.session.host)
        if host is None and binding.route is not None and binding.session is not None:
            host = self.topology.find_host(binding.session.host)
        route = binding.route
        if route is None and binding.session is not None:
            route = self.topology.proven_route_for(binding.session.id) or self.topology.route_for(binding.session.id)
        credential = binding.credential
        if credential is None and binding.session is not None:
            credential = self._credential_for_session(binding.session.id)
        facts: dict[str, Any] = {
            "engagement": self.topology.engagement,
            "target": self.topology.target,
            "subnet.cidr": self.topology.subnets[0].cidr if self.topology.subnets else "",
            "hosts.count": len(self.topology.hosts),
            "services.count": len(self.topology.services),
            "sessions.count": len(self.topology.sessions),
            "routes.count": len(self.topology.routes),
            "credentials.count": len(self.topology.credentials),
            "flag": bool(self.topology.flags),
            "flags.count": len(self.topology.flags),
        }
        if host is not None:
            facts.update(
                {
                    "host.id": host.id,
                    "host.ip": host.ip,
                    "host.live": host.live,
                    "host.scanned": host.scanned,
                    "host.services_scanned": host.services_scanned,
                    "host.suid": host.suid,
                    "host.sudo": host.sudo,
                    "host.banner": host.banner,
                    "host.hostnames": list(host.hostnames),
                    "host.has_services": any(
                        service.host == host.ip for service in self.topology.services
                    ),
                }
            )
        if binding.service is not None:
            service = binding.service
            facts.update(
                {
                    "service.id": service.id,
                    "service.host": service.host,
                    "service.port": service.port,
                    "service.scheme": service.scheme,
                    "service.name": service.name,
                    "service.product": service.product,
                    "service.version": service.version,
                    "service.banner": service.banner,
                    "service.headed": service.headed,
                }
            )
        session = binding.session
        if session is not None:
            facts.update(
                {
                    "session.id": session.id,
                    "session.host": session.host,
                    "session.port": session.port,
                    "session.scheme": session.scheme,
                    "session.path": session.path,
                    "session.user": session.user,
                    "session.uid": session.uid,
                    "session.privilege": session.privilege,
                    "session.transport": session.transport,
                    "session.parent": session.parent,
                }
            )
        if route is not None:
            facts.update(
                {
                    "route.id": route.id,
                    "route.cidr": route.cidr,
                    "route.source": route.source,
                    "route.proven": route.proven,
                }
            )
        if credential is not None:
            facts.update(
                {
                    "credential.id": credential.id,
                    "credential.kind": credential.kind,
                    "credential.target_host": credential.target_host,
                    "credential.target_port": credential.target_port,
                    "credential.path": credential.path,
                    "credential.source_session": credential.source_session,
                }
            )
        return facts

    def _pair_key(self, template: Template, binding: Binding) -> str:
        return f"{template.id}|{binding.key}"

    def _next_candidate(self, phase: str) -> tuple[Template, Binding, list[str]] | None:
        for template in self.templates_by_phase()[phase]:
            for binding in self.bindings(phase):
                if self._pair_key(template, binding) in self._executed:
                    continue
                ok, why = evaluate_why(template, self.facts(binding))
                if ok:
                    return template, binding, why
        return None

    # -------------------------------------------------------------- cycles
    def _execute_cycles(self) -> None:
        if not self.templates:
            self.topology.stop_reason = "no_template"
            return
        cycles = max(0, int(self.options.max_cycles))
        if cycles == 0:
            self.topology.stop_reason = "max_cycles"
            return
        stop_reason = ""
        for cycle in range(cycles):
            progressed = False
            for phase in ("map", "access", "escalate", "pivot", "lateral"):
                if self.topology.actions >= self.options.max_actions:
                    stop_reason = "budget"
                    break
                if self._run_phase(phase):
                    progressed = True
                if self.denied_exit_code:
                    stop_reason = "denied"
                    break
                if phase == "map" and not any(host.live for host in self.topology.hosts):
                    stop_reason = "target_unreachable"
                    break
            if stop_reason:
                break
            if not progressed:
                stop_reason = "no_template"
                break
            if cycle == cycles - 1:
                stop_reason = "max_cycles"
        self.topology.stop_reason = stop_reason or "no_template"
        self.topology.touch()

    def _run_phase(self, phase: str) -> bool:
        progressed = False
        while True:
            if self.topology.actions >= self.options.max_actions:
                self.topology.stop_reason = "budget"
                return progressed
            candidate = self._next_candidate(phase)
            if candidate is None:
                return progressed
            template, binding, _why = candidate
            self._execute_template(template, binding)
            progressed = True
            self.topology.touch()
            self.store.save(self.topology)
            if self.denied_exit_code:
                return progressed

    # ------------------------------------------------------------ execution
    def _execute_template(self, template: Template, binding: Binding) -> None:
        if self.options.kernel is None:
            raise EngineError("a kernel is required to execute a deep-dive action")
        action = self.render_action(template, template.actions[0], binding, substitute_credentials=True)
        result: dict[str, Any]
        try:
            result = self.options.kernel.exec(action, timeout=self.options.timeout)
        except KernelDenied as exc:
            self.denials.append(
                {
                    "template": template.id,
                    "action_id": action["id"],
                    "verdict": exc.decision.get("verdict", "deny"),
                    "checker": exc.decision.get("checker", ""),
                    "reason": exc.decision.get("reason", ""),
                }
            )
            self.denied_exit_code = exc.exit_code if exc.exit_code in (3, 4) else 3
            self.topology.stop_reason = "denied"
            self.store.save(self.topology)
            return
        stdout = str(result.get("stdout", "") or "")
        stderr = str(result.get("stderr", "") or "")
        extracted, extract_ok = apply_extract(template, stdout, stderr)
        # Post-processing mutates topology state (host.suid, host.sudo, ...).
        # A failed extract must not leave those mutations behind: they would
        # unlock a later template even though the oracle missed.
        if extract_ok:
            extra_ok, post_summary, flag = self._post_process(
                template, binding, stdout, stderr, extracted
            )
        else:
            extra_ok, post_summary, flag = False, {}, ""
        oracle_ok = bool(extract_ok and extra_ok)
        emitted: dict[str, Any] = {}
        if oracle_ok:
            emitted.update(post_summary)
            emitted.update(self._apply_emit(template, binding, extracted))
            if flag:
                if flag not in self.topology.flags:
                    self.topology.flags.append(flag)
                emitted["flag"] = True
        step = Step(
            phase=template.phase,
            template=template.id,
            action_id=action["id"],
            instrument=action["instrument"],
            target={
                "host": action["target"].get("host", ""),
                "port": action["target"].get("port", 0),
                "path": action["target"].get("path", ""),
            },
            oracle_ok=oracle_ok,
            emitted=_redact_emitted(emitted),
            node=template.node if oracle_ok else None,
        )
        self.topology.steps.append(step)
        self.topology.executed.append(
            {
                "pair": self._pair_key(template, binding),
                "template": template.id,
                "binding": binding.key,
                "action_id": action["id"],
                "oracle_ok": oracle_ok,
                "at": step.at,
            }
        )
        self._executed.add(self._pair_key(template, binding))
        self.topology.actions += 1

    def render_action(
        self,
        template: Template,
        spec: ActionSpec,
        binding: Binding,
        substitute_credentials: bool,
    ) -> dict[str, Any]:
        session = binding.session
        service = binding.service
        host_ip = self._binding_host(binding)
        if spec.target == "{session.host}":
            if session is None:
                raise EngineError(f"{template.id}: target needs a session")
            host_ip = session.host
        if not host_ip:
            raise EngineError(f"{template.id}: target needs a host")
        port = 0
        if service is not None:
            port = service.port
        elif session is not None:
            port = session.port
        elif binding.credential is not None:
            port = binding.credential.target_port
        scheme = ""
        if spec.instrument in HTTP_INSTRUMENTS:
            scheme = (service.scheme if service is not None else session.scheme if session else "http") or "http"
            if port == 0:
                raise EngineError(f"{template.id}: HTTP target needs a port")
        path = ""
        if spec.instrument in HTTP_INSTRUMENTS:
            raw_path = spec.params.get("path", DEFAULT_PATHS.get(spec.instrument, "/"))
            rendered_path = self._substitute(
                raw_path,
                self._mapping(binding, host_ip, port, path, substitute_credentials),
            )
            if isinstance(rendered_path, list):
                rendered_path = str(rendered_path[0]) if rendered_path else "/"
            path = str(rendered_path or DEFAULT_PATHS.get(spec.instrument, "/"))
            if not path.startswith("/"):
                path = "/" + path
        target: dict[str, Any] = {"host": host_ip}
        if port:
            target["port"] = port
        if scheme:
            target["scheme"] = scheme
        if path:
            target["path"] = path
        mapping = self._mapping(binding, host_ip, port, path, substitute_credentials)
        params: dict[str, Any] = {}
        for name, value in spec.params.items():
            rendered = self._substitute(value, mapping)
            if name == "command" and spec.instrument in HTTP_COMMAND_INSTRUMENTS:
                if isinstance(rendered, list):
                    raise EngineError(f"{template.id}: command must be a scalar")
                rendered = f"cmd={rendered}"
            if name == "command" and isinstance(rendered, str) and len(rendered) > 1024:
                raise EngineError(f"{template.id}: command is longer than 1024 bytes")
            params[name] = rendered
        action_id = self._action_id(template, binding)
        return {
            "id": action_id,
            "engagement": self.topology.engagement,
            "instrument": spec.instrument,
            "kind": spec.kind,
            "target": target,
            "params": params,
            "requested_by": "medjed-deepdive",
            "note": f"{template.id}: {template.name}",
        }

    def _binding_host(self, binding: Binding) -> str:
        if binding.host is not None:
            return binding.host.ip
        if binding.service is not None:
            return binding.service.host
        if binding.session is not None:
            return binding.session.host
        if binding.credential is not None:
            return binding.credential.target_host
        return ""

    def _mapping(
        self,
        binding: Binding,
        host_ip: str,
        port: int,
        path: str,
        substitute_credentials: bool = True,
    ) -> dict[str, Any]:
        session = binding.session
        route = binding.route
        credential = binding.credential
        mapping: dict[str, Any] = {
            "host": host_ip,
            "port": str(port) if port else "",
            "path": path,
            "session.host": session.host if session else "",
            "session.port": str(session.port) if session else "",
            "session.path": session.path if session else "",
            "session.user": session.user if session else "",
            "route.cidr": route.cidr if route else "",
            "credential.target_host": credential.target_host if credential else "",
            "credential.target_port": str(credential.target_port) if credential else "",
        }
        if credential is not None:
            # A read-only view (advise, dry-run) keeps the placeholder. Only an
            # execution reads the 0600 file, and only then is the value ever
            # placed into an action.
            mapping["credential.value"] = (
                self._credential_value(credential)
                if substitute_credentials
                else "{credential.value}"
            )
        return mapping

    def _credential_value(self, credential: Credential) -> str:
        value = self.store.read_credential(credential.path)
        if credential.kind == "token" and not TOKEN_RE.match(value):
            raise EngineError(f"credential {credential.id} is not token-shaped")
        return value

    def _substitute(self, value: Any, mapping: Mapping[str, Any]) -> Any:
        if isinstance(value, list):
            return [self._substitute(item, mapping) for item in value]
        if isinstance(value, dict):
            return {key: self._substitute(item, mapping) for key, item in value.items()}
        if not isinstance(value, str):
            return value
        names = PLACEHOLDER_RE.findall(value)
        list_names = [name for name in names if isinstance(mapping.get(name), list)]
        if list_names:
            base = list_names[0]
            return [
                self._substitute(value, {**mapping, base: item})
                for item in mapping[base]
            ]
        if len(names) == 1 and value == "{" + names[0] + "}":
            replacement = mapping.get(names[0])
            if replacement is None:
                raise EngineError(f"no value for template {{{names[0]}}}")
            return copy.deepcopy(replacement)

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in mapping:
                raise EngineError(f"no value for template {{{name}}}")
            replacement = mapping[name]
            if isinstance(replacement, (dict, list)):
                raise EngineError(f"template {{{name}}} is not a scalar")
            return str(replacement)

        return PLACEHOLDER_RE.sub(replace, value)

    def _action_id(self, template: Template, binding: Binding) -> str:
        raw = f"{template.id}|{binding.key}|{template.actions[0].instrument}"
        digest = stable_id("dd", raw).split("-", 1)[1]
        identifier = f"dd-{template.phase}-{template.id.lower()}-{digest}"
        if len(identifier) > 64:
            identifier = f"dd-{template.phase}-{digest}"
        return identifier

    # ---------------------------------------------------------- post-process
    def _post_process(
        self,
        template: Template,
        binding: Binding,
        stdout: str,
        stderr: str,
        extracted: dict[str, Any],
    ) -> tuple[bool, dict[str, Any], str]:
        instrument = template.actions[0].instrument
        summary: dict[str, Any] = {}
        flag = ""
        extra_ok = True
        if instrument == "dd-nmap-discover":
            hosts = parsers.parse_nmap_xml(stdout)
            live: list[str] = []
            for row in hosts:
                if row["state"] != "up" or not row["address"]:
                    continue
                live.append(row["address"])
                host = self.topology.find_host(row["address"])
                if host is None:
                    host = Host(id=stable_id("host", row["address"]), ip=row["address"])
                    self.topology.hosts.append(host)
                host.live = True
                host.scanned = True
                if row["hostnames"]:
                    host.hostnames = list(dict.fromkeys([*host.hostnames, *row["hostnames"]]))
            if binding.host is not None:
                binding.host.scanned = True
                if binding.host.ip in live:
                    binding.host.live = True
                summary["host"] = binding.host.id
            extra_ok = bool(live)
        elif instrument == "dd-nmap-services":
            ports = parsers.parse_nmap_services(stdout)
            service_ids: list[str] = []
            for row in ports:
                host_ip = row.get("host") or (binding.host.ip if binding.host else "")
                if not host_ip:
                    continue
                service = self.topology.find_service(host_ip, int(row["port"]))
                if service is None:
                    service = Service(
                        id=stable_id("svc", host_ip, int(row["port"])),
                        host=host_ip,
                        port=int(row["port"]),
                        scheme="https" if int(row["port"]) == 443 else "http",
                        name=str(row.get("name", "")),
                        product=str(row.get("product", "")),
                        version=str(row.get("version", "")),
                    )
                    self.topology.services.append(service)
                service_ids.append(service.id)
            if binding.host is not None:
                binding.host.services_scanned = True
                summary["host"] = binding.host.id
            if service_ids:
                summary["services"] = service_ids
            extra_ok = bool(service_ids)
        elif instrument == "dd-http-head":
            headers = parsers.parse_http_headers(stdout)
            if binding.service is not None:
                binding.service.headed = True
                if headers.get("x-lab"):
                    binding.service.banner = headers["x-lab"]
                elif headers.get("server") and not binding.service.banner:
                    binding.service.banner = headers["server"]
                summary["service"] = binding.service.id
            extra_ok = bool(headers)
        elif instrument == "dd-http-id":
            identity = parsers.parse_id(stdout)
            extra_ok = identity is not None
            if identity is not None:
                summary["user"] = identity["user"]
        elif instrument == "dd-http-suid":
            paths = parsers.parse_suid_list(stdout)
            if binding.session is not None:
                host = self.topology.find_host(binding.session.host)
                if host is not None:
                    host.suid = sorted(set(paths) | set(host.suid or []))
                    summary["host"] = host.id
            extra_ok = bool(paths)
        elif instrument == "dd-http-sudo":
            paths = parsers.parse_sudo_list(stdout)
            if binding.session is not None:
                host = self.topology.find_host(binding.session.host)
                if host is not None:
                    host.sudo = sorted(set(paths) | set(host.sudo or []))
                    summary["host"] = host.id
            extra_ok = bool(paths)
        elif instrument == "dd-http-privesc":
            identity = parsers.parse_id(stdout)
            effective = identity["euid"] if identity and identity["euid"] is not None else None
            extra_ok = bool(identity and (identity["uid"] == 0 or effective == 0))
        elif instrument == "dd-http-token":
            token = parsers.parse_token(stdout)
            if token and "token" not in extracted:
                extracted["token"] = token
            extra_ok = bool(token)
        elif instrument == "dd-http-flag":
            flag = parsers.parse_flag(stdout)
            extra_ok = bool(flag)
        if not flag:
            # A proof marker can come back from any command, including a
            # token-wrapped command executed on the parent session.
            flag = parsers.parse_flag(stdout)
        return extra_ok, summary, flag

    # --------------------------------------------------------------- emits
    def _apply_emit(
        self,
        template: Template,
        binding: Binding,
        extracted: dict[str, Any],
    ) -> dict[str, Any]:
        if not template.emit:
            return {}
        mapping = self.facts(binding)
        mapping.update(extracted)
        summary: dict[str, Any] = {}
        if "host" in template.emit:
            host = binding.host
            if host is None and binding.session is not None:
                host = self.topology.find_host(binding.session.host)
            if host is None and binding.service is not None:
                host = self.topology.find_host(binding.service.host)
            if host is not None:
                for name, value in template.emit["host"].items():
                    rendered = self._substitute(value, mapping)
                    if name in ("suid", "sudo"):
                        setattr(host, name, _string_list(rendered))
                    elif name == "hostnames":
                        host.hostnames = _string_list(rendered)
                    elif name == "banner":
                        host.banner = str(rendered)
                summary["host"] = host.id
        if "service" in template.emit and binding.service is not None:
            for name, value in template.emit["service"].items():
                rendered = self._substitute(value, mapping)
                if name == "banner":
                    binding.service.banner = str(rendered)
            summary["service"] = binding.service.id
        if "session" in template.emit:
            values = {
                name: self._substitute(value, mapping)
                for name, value in template.emit["session"].items()
            }
            if template.phase == "escalate" and binding.session is not None:
                session = self._escalate_session(binding.session, values)
                summary["session"] = session.id
            else:
                session = self._create_session(binding, values)
                summary["session"] = session.id
        if "route" in template.emit:
            routes = self._apply_route_emit(binding, template.emit["route"], mapping)
            if routes:
                summary["route"] = routes
        if "credential" in template.emit:
            credential = self._apply_credential_emit(binding, template.emit["credential"], extracted)
            if credential is not None:
                summary["credential"] = credential.id
        return summary

    def _escalate_session(self, session: Session, values: Mapping[str, Any]) -> Session:
        """Record the root shell as a child of the user session.

        Mutating the user session in place would erase the foothold node: the
        documented predicate is "a session exists with privilege == user". The
        root shell is therefore a new session whose parent is the foothold.
        """
        self._ensure_host(session.host)
        user = str(values.get("user", session.user))
        privilege = str(values.get("privilege", "root"))
        session_id = stable_id("sess", session.host, session.port, user, session.id, privilege)
        existing = self.topology.find_session(session_id)
        if existing is not None:
            existing.privilege = privilege or existing.privilege
            existing.transport = str(values.get("transport", existing.transport))
            existing.path = str(values.get("path", existing.path))
            return existing
        created = Session(
            id=session_id,
            host=session.host,
            port=session.port,
            scheme=session.scheme,
            path=str(values.get("path", session.path)),
            user=user,
            uid=str(values.get("uid", session.uid)),
            privilege=privilege,
            transport=str(values.get("transport", session.transport)),
            parent=session.id,
        )
        self.topology.sessions.append(created)
        return created

    def _create_session(self, binding: Binding, values: Mapping[str, Any]) -> Session:
        session = binding.session
        credential = binding.credential
        if credential is not None:
            host = credential.target_host
            port = credential.target_port
            parent = binding.route.id if binding.route is not None else (session.id if session else "")
        elif binding.service is not None:
            host = binding.service.host
            port = binding.service.port
            parent = ""
        elif session is not None:
            host = session.host
            port = session.port
            parent = binding.route.id if binding.route is not None else ""
        else:
            raise EngineError("session emit has no host")
        self._ensure_host(host)
        user = str(values.get("user", ""))
        privilege = str(values.get("privilege", "user"))
        session_id = stable_id("sess", host, port, user, parent)
        existing = self.topology.find_session(session_id)
        if existing is not None:
            existing.user = user or existing.user
            existing.uid = str(values.get("uid", existing.uid))
            existing.privilege = privilege or existing.privilege
            existing.transport = str(values.get("transport", existing.transport))
            existing.path = str(values.get("path", existing.path))
            return existing
        created = Session(
            id=session_id,
            host=host,
            port=port,
            scheme="http",
            path=str(values.get("path", "/exec")),
            user=user,
            uid=str(values.get("uid", "")),
            privilege=privilege,
            transport=str(values.get("transport", "http")),
            parent=parent,
        )
        self.topology.sessions.append(created)
        return created

    def _apply_route_emit(
        self,
        binding: Binding,
        values: Mapping[str, Any],
        mapping: Mapping[str, Any],
    ) -> list[str]:
        route_ids: list[str] = []
        source = f"session:{binding.session.id}" if binding.session is not None else "target"
        if "cidr" in values:
            rendered = self._substitute(values["cidr"], mapping)
            candidates = rendered if isinstance(rendered, list) else [rendered]
            for candidate in candidates:
                if not isinstance(candidate, str) or not candidate:
                    continue
                try:
                    network = ipaddress.ip_network(candidate, strict=False)
                except ValueError:
                    continue
                if _skip_route(network, self.topology, binding.session):
                    continue
                route_id = stable_id("route", str(network), source)
                route = self.topology.find_route(route_id)
                if route is None:
                    route = Route(
                        id=route_id,
                        cidr=str(network),
                        source=source,
                        proven=False,
                    )
                    self.topology.routes.append(route)
                route_ids.append(route.id)
        if "proven" in values:
            proven = bool(self._substitute(values["proven"], mapping))
            if binding.route is not None:
                binding.route.proven = proven
                if binding.route.id not in route_ids:
                    route_ids.append(binding.route.id)
        return route_ids

    def _apply_credential_emit(
        self,
        binding: Binding,
        values: Mapping[str, Any],
        extracted: Mapping[str, Any],
    ) -> Credential | None:
        value_from = str(values.get("value_from", ""))
        value = extracted.get(value_from)
        if isinstance(value, list):
            value = value[0] if value else None
        if not isinstance(value, str) or not value:
            return None
        kind = str(self._substitute(values.get("kind", "token"), self.facts(binding)))
        target_host = str(self._substitute(values.get("target_host", ""), self.facts(binding)))
        target_port = self._substitute(values.get("target_port", 0), self.facts(binding))
        try:
            port = int(target_port)
        except (TypeError, ValueError):
            return None
        if not target_host or not 1 <= port <= 65535:
            return None
        if kind == "token" and not TOKEN_RE.match(value):
            return None
        if kind == "ssh_key" and ("BEGIN" not in value or "END" not in value):
            return None
        source_session = (
            binding.session.id
            if binding.session is not None
            else binding.credential.source_session
            if binding.credential is not None
            else ""
        )
        credential_id = stable_id("cred", kind, target_host, port, source_session)
        path = self.store.write_credential(credential_id, value)
        existing = self.topology.find_credential(credential_id)
        if existing is not None:
            existing.kind = kind
            existing.target_host = target_host
            existing.target_port = port
            existing.path = path
            existing.source_session = source_session
            return existing
        credential = Credential(
            id=credential_id,
            kind=kind,
            target_host=target_host,
            target_port=port,
            path=path,
            source_session=source_session,
        )
        self.topology.credentials.append(credential)
        return credential

    # --------------------------------------------------------------- report
    def build_report(self) -> dict[str, Any]:
        nodes = self.topology.nodes(report_written=True)
        node_evidence: dict[str, list[str]] = {name: [] for name in NODE_NAMES}
        for step in self.topology.steps:
            if step.oracle_ok and step.node in node_evidence:
                node_evidence[step.node].append(step.action_id)
        if any(node.name == "report" and node.reached for node in nodes):
            node_evidence["report"] = ["report.json"]
        return {
            "schema": 1,
            "engagement": self.topology.engagement,
            "target": self.topology.target,
            "started_at": self.started_at,
            "finished_at": now_utc(),
            "dry_run": bool(self.options.dry_run),
            "stop_reason": self.topology.stop_reason or "completed",
            "actions": self.topology.actions,
            "ledger": self.options.kernel.ledger if self.options.kernel else "",
            "evidence": self.options.kernel.evidence if self.options.kernel else "",
            "nodes": {node.name: node.reached for node in nodes},
            "node_detail": [
                {**node.to_dict(), "evidence": node_evidence[node.name]} for node in nodes
            ],
            "counts": {
                "subnets": len(self.topology.subnets),
                "hosts": len(self.topology.hosts),
                "services": len(self.topology.services),
                "sessions": len(self.topology.sessions),
                "routes": len(self.topology.routes),
                "credentials": len(self.topology.credentials),
            },
            "steps": [step.to_dict() for step in self.topology.steps],
            "flags": list(self.topology.flags),
            "subnets": [item.to_dict() for item in self.topology.subnets],
            "hosts": [item.to_dict() for item in self.topology.hosts],
            "services": [item.to_dict() for item in self.topology.services],
            "sessions": [item.to_dict() for item in self.topology.sessions],
            "routes": [item.to_dict() for item in self.topology.routes],
            "credentials": [
                {
                    "id": item.id,
                    "kind": item.kind,
                    "target_host": item.target_host,
                    "target_port": item.target_port,
                    "path": item.path,
                    "source_session": item.source_session,
                }
                for item in self.topology.credentials
            ],
            "denials": list(self.denials),
            "errors": list(self.errors),
        }


def expand_target(target: str, max_hosts: int) -> tuple[ipaddress._BaseNetwork, list[str]]:
    if not isinstance(target, str) or not target.strip():
        raise EngineError("target must not be empty")
    text = target.strip()
    try:
        if "/" in text:
            network = ipaddress.ip_network(text, strict=False)
        else:
            address = ipaddress.ip_address(text)
            network = ipaddress.ip_network(f"{address}/{32 if address.version == 4 else 128}", strict=False)
    except ValueError as exc:
        raise EngineError(f"target {target!r} is not a CIDR or address: {exc}") from exc
    if isinstance(network, ipaddress.IPv4Network):
        if network.prefixlen >= 31:
            addresses = [str(network.network_address)]
        else:
            addresses = [str(address) for address in network.hosts()]
    else:
        addresses = [str(network.network_address)]
    limit = max(1, int(max_hosts))
    return network, addresses[:limit]


def _skip_route(network: ipaddress._BaseNetwork, topology: Topology, session: Session | None) -> bool:
    if network.is_loopback or network.is_unspecified or network.is_link_local or network.is_multicast:
        return True
    if topology.target:
        try:
            if network == ipaddress.ip_network(topology.target, strict=False):
                return True
        except ValueError:
            pass
    if session is not None:
        try:
            if ipaddress.ip_address(session.host) in network and str(network) != topology.target:
                return True
        except ValueError:
            pass
    return False


def _string_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value if str(item)]
    if isinstance(value, str) and value:
        return [value]
    return []


def _redact_emitted(emitted: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in emitted.items():
        if key in ("credential", "session", "host", "service", "route"):
            out[key] = value
        elif key == "flag":
            out[key] = True
        else:
            out[key] = value
    return out


def _atomic_write(path: Path, payload: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    temporary_path = Path(temporary)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_path, path)
        _fsync_dir(path.parent)
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            temporary_path.unlink()
        except OSError:
            pass
        raise


def _fsync_dir(directory: Path) -> None:
    try:
        descriptor = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(descriptor)
    except OSError:
        pass
    finally:
        os.close(descriptor)


def render_markdown(report: Mapping[str, Any]) -> str:
    lines = [
        "# Deep-dive report",
        "",
        f"- engagement: `{report.get('engagement', '')}`",
        f"- target: `{report.get('target', '')}`",
        f"- stop reason: `{report.get('stop_reason', '')}`",
        f"- actions: {report.get('actions', 0)}",
        "",
        "## Nodes",
        "",
    ]
    for name, reached in report.get("nodes", {}).items():
        lines.append(f"- `{name}`: {'reached' if reached else 'not reached'}")
    lines.extend(["", "## Steps", "", "| phase | template | oracle | node |", "|---|---|---|---|"])
    for step in report.get("steps", []):
        lines.append(
            f"| {step.get('phase', '')} | {step.get('template', '')} | "
            f"{'ok' if step.get('oracle_ok') else 'miss'} | {step.get('node') or '-'} |"
        )
    flags = report.get("flags", [])
    if flags:
        lines.extend(["", "## Flags", ""])
        lines.extend(f"- `{flag}`" for flag in flags)
    lines.append("")
    return "\n".join(lines)
