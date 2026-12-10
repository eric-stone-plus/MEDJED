"""The materialized asset/finding graph and its planner.

The engine observes; this module folds observations into the graph and decides
which ``(rule, asset)`` pairs are live. It owns the additive fact merge, the
asset/host/service normalization, finding linkage, and the bounded depth rule.
Keeping it separate from the kernel loop is what lets the loop stay a readable
sequence of beats.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import urlsplit

from . import redact
from . import state as store
from .ids import identifier
from .kernel import ExecResult
from .models import Asset, Finding, Hypothesis, ModelError, RunState, check_json, now_utc
from .parsers import ParsedObservation
from .rules import Rule, evaluate

DEFAULT_USER_AGENT = "medjed-recon/0.1"
_LINKED_EXTRA_BLOCK = frozenset(
    {
        "class",
        "param",
        "has_param",
        "type",
        "url",
        "host",
        "scheme",
        "port",
        "path",
        "depth",
        "services",
        "open_ports",
        "service_ports",
    }
)


@dataclass
class ParsedRun:
    """One allowed invocation's parsed result and the asset that produced it."""

    parsed: ParsedObservation
    asset: Asset
    hypothesis: Hypothesis
    action: dict[str, Any]
    result: ExecResult
    rule_id: str


def unique(values: Iterable[Any]) -> list[Any]:
    seen: set[str] = set()
    result: list[Any] = []
    for value in values:
        key = json.dumps(value, sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        result.append(value)
    return result


def has_query_param(url: str) -> bool:
    try:
        query = urlsplit(str(url or "")).query
    except ValueError:
        return False
    return any("=" in part for part in query.split("&") if part)


def asset_url(asset: Asset) -> str:
    if asset.kind == "url" and asset.value and "://" in asset.value:
        return asset.value
    if not asset.scheme or not asset.host:
        return ""
    authority = f"[{asset.host}]" if ":" in asset.host and not asset.host.startswith("[") else asset.host
    if asset.port:
        authority = f"{authority}:{asset.port}"
    path = asset.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    return f"{asset.scheme.lower()}://{authority}{path}"


def depth_of(asset: Asset) -> int:
    value = asset.facts.get("depth", 0)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def normalise_extra(extra: Mapping[str, Any]) -> dict[str, Any]:
    safe = redact.facts(dict(extra))
    if not isinstance(safe, dict):
        return {}
    # A parser can return a document whose extra carries inf/NaN; merging it
    # would poison asset.facts and abort the run at the next state save.
    check_json(safe, "extra")
    if "status_code" in safe and "status" not in safe:
        safe["status"] = safe["status_code"]
    return safe


class Graph:
    """Owns the planner's materialized view for one run."""

    def __init__(
        self,
        state: RunState,
        rules: Iterable[Rule],
        max_depth: int,
        user_agent: str = DEFAULT_USER_AGENT,
        now: Callable[[], str] = now_utc,
        out_dir: str = "",
    ) -> None:
        self.state = state
        self.rules = tuple(sorted(rules, key=lambda rule: rule.id))
        self.max_depth = max_depth
        self.user_agent = user_agent
        self.now = now
        # A rule that downloads an artifact declares `requires: ["out"]` and
        # renders `{out}/...`. The path must be the same writable directory the
        # kernel binds into the sandbox, or the follow-up action cannot read
        # what the producer wrote.
        self.out_dir = out_dir
        self._assets_by_key: dict[str, Asset] = {}
        self._assets_by_id: dict[str, Asset] = {}
        self._hypotheses: dict[tuple[str, str], Hypothesis] = {}
        self.refresh_indexes()

    def refresh_indexes(self) -> None:
        self._assets_by_key = {store.asset_key(asset): asset for asset in self.state.assets}
        self._assets_by_id = {asset.id: asset for asset in self.state.assets}
        # Without this index, find_hypothesis scans every hypothesis for every
        # asset/rule pair; a 5k-URL response made the planner quadratic and
        # stalled the run past the action budget.
        self._hypotheses = {}
        for hypothesis in self.state.hypotheses:
            asset = self._assets_by_id.get(hypothesis.asset_id)
            if asset is not None:
                self._hypotheses[(hypothesis.rule_id, store.asset_key(asset))] = hypothesis

    def asset_by_id(self, asset_id: str) -> Asset | None:
        return self._assets_by_id.get(asset_id)

    def asset_sort_key(self, asset_id: str) -> str:
        asset = self._assets_by_id.get(asset_id)
        return store.asset_key(asset) if asset is not None else asset_id

    def find_hypothesis(self, rule_id: str, asset_key: str) -> Hypothesis | None:
        return self._hypotheses.get((rule_id, asset_key))

    def facts(self, asset: Asset) -> dict[str, Any]:
        facts = dict(asset.facts)
        facts.setdefault("url", asset_url(asset))
        facts.setdefault("host", asset.host)
        facts.setdefault("type", "url" if asset.kind == "url" else "host")
        facts.setdefault("scheme", asset.scheme)
        facts.setdefault("port", asset.port)
        facts.setdefault("path", asset.path)
        facts.setdefault("depth", depth_of(asset))
        return facts

    def out_path(self, asset: Asset) -> str:
        """The per-asset artifact directory under the run's writable scratch.

        A single shared directory lets two assets of the same rule collide: a
        failed download for B would leave A's file in place, and B's consumer
        would scan the wrong artifact. The digest of the asset key namespaces
        the directory without trusting the asset value as a path component.
        """
        if not self.out_dir:
            return ""
        digest = hashlib.sha256(store.asset_key(asset).encode()).hexdigest()[:16]
        return str(Path(self.out_dir) / digest)

    def context(self, asset: Asset, rule: Rule) -> dict[str, Any]:
        context = self.facts(asset)
        context.setdefault("ua", self.user_agent)
        if self.out_dir:
            # Authoritative: a fact must not be able to redirect the run's
            # artifact directory.
            context["out"] = self.out_path(asset)
        for action in rule.actions:
            for key in action.requires:
                if key not in context or context[key] in (None, ""):
                    context[key] = f"<{key}>"
        return context

    def requirements_resolved(self, rule: Rule, asset: Asset) -> bool:
        context = self.context(asset, rule)
        for action in rule.actions:
            for key in action.requires:
                if redact.unusable(context.get(key)):
                    return False
        return True

    def live_hypotheses(self) -> list[Hypothesis]:
        return [
            hypothesis
            for hypothesis in self.state.hypotheses
            if hypothesis.state in ("proposed", "running")
        ]

    def plan(self) -> int:
        added = 0
        for asset in sorted(self.state.assets, key=store.asset_key):
            if depth_of(asset) >= self.max_depth:
                continue
            facts = self.facts(asset)
            key = store.asset_key(asset)
            for rule in self.rules:
                if not evaluate(rule, facts):
                    continue
                existing = self.find_hypothesis(rule.id, key)
                if existing is not None:
                    if (
                        existing.state == "blocked"
                        and existing.last_error.startswith("unresolved requirement")
                        and self.requirements_resolved(rule, asset)
                    ):
                        existing.state = "proposed"
                        existing.last_error = ""
                        added += 1
                    continue
                hypothesis = Hypothesis(
                    id=identifier("hyp", self.state.engagement, rule.id, key),
                    rule_id=rule.id,
                    asset_id=asset.id,
                    actions=[action.to_dict() for action in rule.actions],
                    state="proposed",
                    priority=round(rule.impact * 2.0 - rule.cost, 6),
                    created_at=self.now(),
                )
                store.add_hypothesis(self.state, hypothesis)
                self._hypotheses[(rule.id, key)] = hypothesis
                added += 1
        return added

    def merge(self, parsed_results: Iterable[ParsedRun]) -> None:
        for item in parsed_results:
            source = item.asset
            depth = depth_of(source) + 1
            if item.parsed.context:
                try:
                    self._merge_facts(source, item.parsed.context)
                except ModelError as exc:
                    self._dead_letter(item, f"context rejected: {exc}")
            for document in item.parsed.assets:
                try:
                    asset = self._asset_from_document(document, depth)
                except ModelError as exc:
                    self._dead_letter(item, f"asset rejected: {exc}")
                    continue
                if asset is not None:
                    self._merge_asset(asset)
            for service in item.parsed.services:
                try:
                    self._merge_service(source, service, depth)
                except ModelError as exc:
                    self._dead_letter(item, f"service rejected: {exc}")
            for document in item.parsed.findings:
                try:
                    finding = self._finding_from_document(document, source, item, depth)
                    if finding is None:
                        continue
                    canonical = store.merge_finding(self.state, finding)
                    self._link_finding(canonical)
                except ModelError as exc:
                    self._dead_letter(item, f"finding rejected: {exc}")
        # Index maintenance belongs at the end of the batch: rebuilding it per
        # parsed result made a 5k-URL response quadratic. _merge_asset keeps
        # both indexes current as it appends.
        self.refresh_indexes()
        self._refresh_asset_classes()
        self.plan()

    def merge_context(self, asset: Asset, context: Mapping[str, Any]) -> None:
        """Fold an action's produced context into the asset immediately.

        A chained action must see the value the previous action produced in the
        same hypothesis, not only after the next cycle's graph rebuild.
        """
        if context:
            self._merge_facts(asset, context)

    def _dead_letter(self, item: ParsedRun, detail: str) -> None:
        """Record a document the model refused instead of aborting the run."""
        message = redact.text(detail, 300)
        item.parsed.dead_letter.append(message)
        action_id = str(item.action.get("id") or "")
        for observation in reversed(self.state.observations):
            if observation.action_id != action_id:
                continue
            if observation.hypothesis_id != item.hypothesis.id:
                continue
            observation.parsed["dead_letter"] = len(item.parsed.dead_letter)
            observation.parsed["dead_letter_detail"] = message
            break

    def progress_snapshot(self) -> tuple[Any, ...]:
        findings = tuple(
            (finding.id, finding.state)
            for finding in sorted(self.state.findings, key=lambda finding: finding.id)
        )
        facts = hashlib.sha256(
            json.dumps(
                [
                    (store.asset_key(asset), asset.facts)
                    for asset in sorted(self.state.assets, key=store.asset_key)
                ],
                sort_keys=True,
                default=str,
            ).encode("utf-8")
        ).hexdigest()
        # A new hypothesis is new work, not new knowledge about the target.
        # Counting it would make every first cycle "progress" and hide a run
        # that executed an action and learned nothing.
        return (len(self.state.assets), len(self.state.findings), findings, facts)

    def depth_limited_matches(self) -> bool:
        for asset in self.state.assets:
            if depth_of(asset) < self.max_depth:
                continue
            facts = self.facts(asset)
            for rule in self.rules:
                if evaluate(rule, facts) and self.find_hypothesis(rule.id, store.asset_key(asset)) is None:
                    return True
        return False

    # -- graph internals ---------------------------------------------
    def _asset_from_document(self, document: Any, depth: int) -> Asset | None:
        if not isinstance(document, dict):
            return None
        kind = str(document.get("kind") or "")
        value = str(document.get("value") or "").strip()
        if not value:
            return None
        extra = normalise_extra(document.get("extra") or {})
        if kind == "url":
            return self._asset_from_url(value, extra, depth)
        if kind == "host":
            host = store.normalize_host(value)
            if not host:
                return None
            port = extra.get("port")
            if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
                port = 0
            facts = {**extra, "host": host, "type": "host", "depth": depth, "port": port}
            stamp = self.now()
            return Asset(
                id=identifier("asset", "host", host),
                kind="host",
                value=host,
                host=host,
                port=port,
                facts=facts,
                first_seen=stamp,
                last_seen=stamp,
            )
        return None

    def _asset_from_url(self, value: str, extra: Mapping[str, Any], depth: int) -> Asset | None:
        try:
            canonical = store.normalize_url(value)
        except ValueError:
            canonical = value
        try:
            split = urlsplit(canonical)
            port = split.port
        except ValueError:
            return None
        scheme = split.scheme.lower()
        host = (split.hostname or "").lower()
        if not scheme or not host:
            return None
        if port is None:
            port = 443 if scheme == "https" else 80 if scheme == "http" else 0
        path = split.path or "/"
        if split.query:
            path = f"{path}?{split.query}"
        facts = {
            **extra,
            "url": canonical,
            "host": host,
            "scheme": scheme,
            "port": port,
            "path": path,
            "type": "url",
            "depth": depth,
        }
        stamp = self.now()
        return Asset(
            id=identifier("asset", "url", canonical),
            kind="url",
            value=canonical,
            host=host,
            scheme=scheme,
            port=port,
            path=path,
            facts=facts,
            first_seen=stamp,
            last_seen=stamp,
        )

    def _merge_asset(self, asset: Asset) -> Asset:
        existing = self._assets_by_key.get(store.asset_key(asset))
        if existing is not None:
            for name, value in asset.facts.items():
                current = existing.facts.get(name)
                if isinstance(current, list) and isinstance(value, list):
                    asset.facts[name] = unique(current + value)
                elif isinstance(current, dict) and isinstance(value, dict):
                    asset.facts[name] = {**current, **value}
            asset.facts["depth"] = min(depth_of(existing), depth_of(asset))
        merged = store.merge_asset(self.state, asset, self._assets_by_key)
        self._assets_by_key[store.asset_key(merged)] = merged
        self._assets_by_id[merged.id] = merged
        return merged

    def _merge_service(self, source: Asset, service: Any, depth: int) -> None:
        if not isinstance(service, dict):
            return
        name = str(service.get("service_name") or "").strip()
        port = service.get("port")
        if isinstance(port, bool) or not isinstance(port, int):
            port = 0
        host = source.host or source.value
        names = list(source.facts.get("services") or [])
        if name:
            names.append(name)
        source.facts["services"] = sorted({str(item) for item in names if item})
        if port:
            ports = list(source.facts.get("open_ports") or [])
            source.facts["open_ports"] = sorted(
                {int(item) for item in ports if isinstance(item, int)} | {port}
            )
            service_ports = dict(source.facts.get("service_ports") or {})
            service_ports[str(port)] = {
                "protocol": str(service.get("protocol") or ""),
                "service": name,
                "product": str(service.get("product") or ""),
                "version": str(service.get("version") or ""),
            }
            source.facts["service_ports"] = service_ports
        if not host:
            return
        normalized = store.normalize_host(host)
        host_facts: dict[str, Any] = {
            "host": normalized,
            "type": "host",
            "depth": depth,
            "services": source.facts["services"],
        }
        if port:
            host_facts["open_ports"] = source.facts["open_ports"]
            host_facts["service_ports"] = source.facts["service_ports"]
        stamp = self.now()
        self._merge_asset(
            Asset(
                id=identifier("asset", "host", normalized),
                kind="host",
                value=normalized,
                host=normalized,
                port=port,
                facts=host_facts,
                first_seen=stamp,
                last_seen=stamp,
            )
        )

    def _finding_from_document(
        self,
        document: Any,
        source: Asset,
        item: ParsedRun,
        depth: int,
    ) -> Finding | None:
        if not isinstance(document, dict):
            return None
        cls = str(document.get("class") or "unknown")
        url = redact.url(str(document.get("url") or source.value or ""))
        param = str(document.get("param") or "")
        severity = str(document.get("severity") or "unknown").lower()
        title = str(document.get("title") or cls)
        detector = str(document.get("detector") or item.action.get("instrument", ""))
        asset = self._ensure_asset_for_url(url, depth) if url else source
        if asset is None:
            asset = source
        extra = redact.facts(document.get("extra") or {})
        signals = [
            {
                "source": detector,
                "rule_id": item.rule_id,
                "class": cls,
                "extra": extra,
            }
        ]
        evidence = [
            {
                "digest": item.result.stdout_digest,
                "excerpt": "",
                "note": f"{detector} reported {cls}",
            }
        ]
        stamp = self.now()
        return Finding(
            id=identifier("finding", cls, _normalise_url(url), param),
            asset_id=asset.id,
            cls=cls,
            title=title,
            url=url,
            param=param,
            severity=severity,
            state="candidate",
            detector=detector,
            signals=signals,
            evidence=evidence,
            created_at=stamp,
            updated_at=stamp,
        )

    def _ensure_asset_for_url(self, url: str, depth: int) -> Asset | None:
        try:
            canonical = store.normalize_url(url)
        except ValueError:
            return None
        if not canonical or "://" not in canonical:
            return None
        asset = self._asset_from_url(canonical, {}, depth)
        if asset is None:
            return None
        return self._merge_asset(asset)

    def _link_finding(self, finding: Finding) -> None:
        asset = self._assets_by_id.get(finding.asset_id)
        if asset is None and finding.url:
            try:
                asset = self._assets_by_key.get("url:" + store.normalize_url(finding.url))
            except ValueError:
                asset = None
        if asset is None:
            return
        classes = list(asset.facts.get("class") or [])
        if finding.cls and finding.cls not in classes:
            classes.append(finding.cls)
        asset.facts["class"] = sorted({str(item) for item in classes if item})
        for signal in finding.signals:
            if not isinstance(signal, dict):
                continue
            extra = signal.get("extra")
            if isinstance(extra, dict):
                self._merge_facts(
                    asset,
                    {name: value for name, value in extra.items() if name not in _LINKED_EXTRA_BLOCK},
                )
        if finding.param:
            asset.facts["param"] = finding.param
            asset.facts["has_param"] = True
        if has_query_param(finding.url):
            asset.facts["has_param"] = True
        finding.asset_id = asset.id

    def _refresh_asset_classes(self) -> None:
        for asset in self.state.assets:
            if asset.kind == "url" and has_query_param(asset.value):
                asset.facts["has_param"] = True
        for finding in sorted(
            self.state.findings,
            key=lambda finding: (finding.cls, finding.url, finding.param, finding.id),
        ):
            self._link_finding(finding)

    def _merge_facts(self, asset: Asset, incoming: Mapping[str, Any], depth: int | None = None) -> None:
        safe = normalise_extra(incoming)
        for name, value in safe.items():
            if value is None:
                continue
            current = asset.facts.get(name)
            if isinstance(current, list) and isinstance(value, list):
                asset.facts[name] = unique(current + value)
            elif isinstance(current, dict) and isinstance(value, dict):
                asset.facts[name] = {**current, **value}
            else:
                asset.facts[name] = value
        if depth is not None:
            asset.facts["depth"] = min(depth_of(asset), depth)


def _normalise_url(url: str) -> str:
    try:
        return store.normalize_url(url)
    except ValueError:
        return str(url or "")
