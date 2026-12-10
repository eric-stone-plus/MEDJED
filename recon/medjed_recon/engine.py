"""The deterministic recon loop: observe, merge, verify, replan, gate, report.

The kernel is the only component that judges and executes an action. This
module renders rule actions into the kernel's typed action document, sends
every one through ``kernel.exec``, parses the result, and hands the parsed
facts to the graph. It never builds argv, never opens a target socket, and
never stores raw stdout/stderr or credential bytes: an observation keeps the
parser summary and the kernel's digests.

The loop is synchronous and ordered deterministically by rule id, asset key
and priority so a fixed fake kernel produces the same action sequence on every
run.
"""

from __future__ import annotations

import inspect
import json
import os
import time
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from . import opsec, records, redact, verify
from . import state as store
from .graph import Graph, ParsedRun
from .ids import identifier
from .kernel import ExecResult, KernelError
from .models import Asset, Hypothesis, ModelError, RunState, now_utc
from .parsers import parse
from .rules import Rule, RuleError, render_action

REQUESTED_BY = "medjed-recon"
DEFAULT_MAX_CYCLES = 6
DEFAULT_MAX_DEPTH = 2
DEFAULT_MAX_ACTIONS = 200
DEFAULT_CONCURRENCY = opsec.DEFAULT_CONCURRENCY
LOW_CONFIDENCE_VALIDATORS = frozenset({"xss", "replay"})


def _target_url(target: Mapping[str, Any]) -> str:
    scheme = str(target.get("scheme") or "https")
    host = str(target.get("ip") or target.get("host") or "")
    if not host:
        return ""
    authority = f"[{host}]" if ":" in host and not host.startswith("[") else host
    port = target.get("port") or 0
    if port:
        authority = f"{authority}:{port}"
    return f"{scheme}://{authority}{str(target.get('path') or '')}"


def _parser_tool(instrument: str) -> str:
    name = str(instrument or "").strip().lower()
    if name.startswith("recon-"):
        name = name[len("recon-"):]
    return name


def _param_text(params: Mapping[str, Any]) -> str:
    parts: list[str] = []
    for name in sorted(params):
        value = params[name]
        parts.append(str(name))
        if isinstance(value, bool):
            continue
        if isinstance(value, (str, int, float)):
            parts.append(str(value))
        elif isinstance(value, (list, tuple)):
            parts.extend(str(item) for item in value)
        elif isinstance(value, dict):
            parts.append(json.dumps(value, sort_keys=True, default=str))
    return " ".join(parts)


def _accepts_lane(method: object) -> bool:
    try:
        return "lane" in inspect.signature(method).parameters
    except (TypeError, ValueError):
        return False


def run(
    state: RunState,
    kernel: object,
    rules: Iterable[Rule],
    state_dir: str | os.PathLike[str],
    max_cycles: int = DEFAULT_MAX_CYCLES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_actions: int = DEFAULT_MAX_ACTIONS,
    *,
    pacer: opsec.Pacer | None = None,
    lane: str | None = None,
    max_concurrency: int = DEFAULT_CONCURRENCY,
    clock: object | None = None,
    sleep: object | None = None,
    now: Callable[[], str] | None = None,
) -> RunState:
    """Run the six beats until a budget or a progress predicate stops the loop."""
    if not isinstance(state, RunState):
        raise TypeError("state must be a RunState")
    if not isinstance(state.engagement, str) or not state.engagement:
        raise ValueError("state.engagement must be a non-empty string")
    if not hasattr(kernel, "exec"):
        raise TypeError("kernel must expose exec(action, timeout=None)")

    effective_pacer = pacer or opsec.Pacer(
        delay=opsec.DEFAULT_DELAY,
        clock=clock or time.monotonic,
        sleep=sleep or time.sleep,
    )
    lane_socket = lane if lane is not None else os.environ.get("MEDJED_LANE", "")
    engine = _Engine(
        state=state,
        kernel=kernel,
        rules=rules,
        state_dir=state_dir,
        max_cycles=max_cycles,
        max_depth=max_depth,
        max_actions=max_actions,
        pacer=effective_pacer,
        lane_socket=lane_socket,
        max_concurrency=max_concurrency,
        now=now or now_utc,
    )
    return engine.loop()


class _Engine:
    def __init__(
        self,
        *,
        state: RunState,
        kernel: object,
        rules: Iterable[Rule],
        state_dir: str | os.PathLike[str],
        max_cycles: int,
        max_depth: int,
        max_actions: int,
        pacer: opsec.Pacer,
        lane_socket: str,
        max_concurrency: int,
        now: Callable[[], str],
    ) -> None:
        self.state = state
        self.kernel = kernel
        self.rules = tuple(sorted(rules, key=lambda rule: rule.id))
        self.rules_by_id = {rule.id: rule for rule in self.rules}
        self.state_dir = Path(state_dir)
        self.out_dir = self.state_dir / "out"
        self.out_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.max_cycles = self._non_negative(max_cycles, "max_cycles")
        self.max_depth = self._non_negative(max_depth, "max_depth")
        self.max_actions = self._non_negative(max_actions, "max_actions")
        self.pacer = pacer
        self.now = now
        self.gate = opsec.ConcurrencyGate(limit=max_concurrency)
        self.lane = opsec.LanePolicy.from_dir(
            getattr(kernel, "instruments", None), lane_socket
        )
        self.kernel_takes_lane = _accepts_lane(getattr(kernel, "exec", None))
        self.graph = Graph(
            state, self.rules, self.max_depth, now=self.now, out_dir=str(self.out_dir)
        )
        self.actions_used = 0
        self.denial_streak = 0
        self.cycle_actions = 0
        self.verify_attempted: set[str] = set()
        # An action that already reached the kernel before a crash must not be
        # sent again; its observation is the durable record of that invocation.
        self.observations_by_action = {
            observation.action_id: observation
            for observation in self.state.observations
            if observation.decision in ("allow", "deny", "require_approval")
        }

    @staticmethod
    def _non_negative(value: int, name: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")
        return value

    # -- loop ---------------------------------------------------------
    def loop(self) -> RunState:
        self.state.stop_reason = ""
        # A crash can leave a hypothesis mid-flight. The CLI already resets
        # this on --resume; doing it here too makes a direct engine resume
        # (and a state loaded by another caller) re-run the unfinished work.
        for hypothesis in self.state.hypotheses:
            if hypothesis.state == "running":
                hypothesis.state = "proposed"
        self._event("start", engagement=self.state.engagement, rules=len(self.rules))
        while True:
            if self.state.cycle >= self.max_cycles:
                self._stop("max_cycles")
                break
            self.state.cycle += 1
            self.cycle_actions = 0
            # Persist the cycle before any action so an observation saved
            # during this cycle is attributable to the cycle on disk.
            self._checkpoint()
            before = self.graph.progress_snapshot()

            self.graph.plan()
            observations = self._observe()
            self.graph.merge(observations)
            self._checkpoint()
            if not self._budget_exhausted():
                self._verify()
            self.graph.plan()

            after = self.graph.progress_snapshot()
            reason = self._cycle_stop(before, after)
            if reason:
                self._stop(reason)
                break

        if not self.state.stop_reason:
            self.state.stop_reason = "complete"
        self._event(
            "stop",
            reason=self.state.stop_reason,
            cycle=self.state.cycle,
            actions=self.actions_used,
        )
        store.save(self.state, self.state_dir)
        return self.state

    def _budget_exhausted(self) -> bool:
        return bool(self.max_actions) and self.actions_used >= self.max_actions

    def _cycle_stop(self, before: tuple[Any, ...], after: tuple[Any, ...]) -> str:
        progressed = before != after
        if not progressed and self.cycle_actions == 0 and not self.graph.live_hypotheses():
            return "max_depth" if self.graph.depth_limited_matches() else "complete"
        reason = opsec.stop_reason(
            self.state,
            max_actions=self.max_actions,
            actions_used=self.actions_used,
            denial_streak=self.denial_streak,
            progressed=progressed,
            max_cycles=self.max_cycles,
        )
        if reason == "complete" and self.graph.depth_limited_matches():
            return "max_depth"
        return reason

    def _stop(self, reason: str) -> None:
        self.state.stop_reason = reason

    def _checkpoint(self) -> None:
        """Persist after each durable step so a crash loses at most one action."""
        store.save(self.state, self.state_dir)

    # -- observe ------------------------------------------------------
    def _observe(self) -> list[ParsedRun]:
        parsed_results: list[ParsedRun] = []
        proposed = sorted(
            [hypothesis for hypothesis in self.state.hypotheses if hypothesis.state == "proposed"],
            key=lambda hypothesis: (
                -hypothesis.priority,
                hypothesis.rule_id,
                self.graph.asset_sort_key(hypothesis.asset_id),
            ),
        )
        for hypothesis in proposed:
            if self._budget_exhausted():
                break
            rule = self.rules_by_id.get(hypothesis.rule_id)
            asset = self.graph.asset_by_id(hypothesis.asset_id)
            if rule is None or asset is None:
                hypothesis.state = "failed"
                hypothesis.last_error = "rule or asset is missing from the state"
                continue
            parsed_results.extend(self._run_hypothesis(rule, asset, hypothesis))
        return parsed_results

    def _run_hypothesis(self, rule: Rule, asset: Asset, hypothesis: Hypothesis) -> list[ParsedRun]:
        parsed_results: list[ParsedRun] = []
        context = self.graph.context(asset, rule)
        out = self.graph.out_path(asset)
        if out:
            Path(out).mkdir(mode=0o700, parents=True, exist_ok=True)
        initial = {key for key, value in context.items() if not redact.unusable(value)}
        hypothesis.state = "running"
        self._checkpoint()

        allowed = 0
        denied = 0
        failed = 0
        skipped = 0
        chain_missing: set[str] = set()
        artifact_failed = False
        artifact_skipped = False
        for index in range(len(rule.actions)):
            if self._budget_exhausted():
                break
            # Render against the context as it is now, not as it was before
            # action 0 ran. A chained action needs the value its producer just
            # returned (a generated JWT) instead of the pre-rendered <name>.
            try:
                spec = render_action(rule, asset, context, index)
            except RuleError as exc:
                hypothesis.state = "blocked"
                hypothesis.last_error = redact.text(exc, 300)
                self._event(
                    "render_error",
                    rule_id=rule.id,
                    asset=asset.value or asset.host,
                    error=hypothesis.last_error,
                )
                self._checkpoint()
                return parsed_results

            action = self._action(rule, asset, spec, index)
            observed = self.observations_by_action.get(action["id"])
            if observed is not None:
                # A crash after the observation was saved: recover the
                # produced context, count the verdict, and never invoke the
                # same action twice.
                if observed.decision == "allow":
                    allowed += 1
                else:
                    denied += 1
                produced = observed.parsed.get("context")
                if isinstance(produced, dict):
                    context.update(produced)
                    try:
                        self.graph.merge_context(asset, produced)
                    except ModelError as exc:
                        self._event(
                            "context_rejected",
                            rule_id=rule.id,
                            action_id=action["id"],
                            error=redact.text(exc, 300),
                        )
                continue

            missing = [key for key in spec.get("requires", []) if redact.unusable(context.get(key))]
            if artifact_failed and "out" in spec.get("requires", []):
                # The producer that writes the artifact failed. The out
                # directory still exists, so a plain requirement check would
                # pass and the consumer would scan a missing or stale file
                # left by another asset or an earlier run.
                missing.append("out")
                artifact_skipped = True
            if missing:
                skipped += 1
                for key in missing:
                    # A requirement absent at the start and first demanded by a
                    # later action can only come from an earlier action in this
                    # chain. If it stays unresolved the hypothesis is blocked,
                    # not done: the producer failed to produce it.
                    if index > 0 and key not in initial:
                        chain_missing.add(key)
                store.add_observation(
                    self.state,
                    records.skipped_observation(
                        rule.id, hypothesis.id, action, missing, self.state.cycle, at=self.now()
                    ),
                )
                self._event("skipped", rule_id=rule.id, action_id=action["id"], missing=missing)
                self._checkpoint()
                continue

            self.actions_used += 1
            self.cycle_actions += 1
            self.pacer.wait(asset.host or asset.value)
            try:
                with self.gate:
                    result = self._exec(action, spec.get("timeout"))
            except KernelError as exc:
                failed += 1
                hypothesis.last_error = redact.text(exc, 300)
                store.add_observation(
                    self.state,
                    records.error_observation(
                        rule.id,
                        hypothesis.id,
                        action,
                        hypothesis.last_error,
                        self.state.cycle,
                        at=self.now(),
                    ),
                )
                self._event("kernel_error", rule_id=rule.id, action_id=action["id"], error=hypothesis.last_error)
                self._checkpoint()
                continue

            verdict = result.decision.verdict
            if verdict == "allow":
                allowed += 1
                self.denial_streak = 0
            else:
                denied += 1
                self.denial_streak += 1
                self._record_denial(action, result, rule.id)

            parsed = parse(
                _parser_tool(action["instrument"]),
                result.stdout,
                result.stderr,
                self._parser_action(action),
            )
            store.add_observation(
                self.state,
                records.observation(
                    action, result, parsed, hypothesis.id, rule.id, self.state.cycle, at=self.now()
                ),
            )
            parsed_results.append(ParsedRun(parsed, asset, hypothesis, action, result, rule.id))
            if result.exit_code != 0 or result.timed_out:
                failed += 1
                if out and any(
                    isinstance(value, str) and value.startswith(out)
                    for value in action["params"].values()
                ):
                    artifact_failed = True
            if verdict == "allow" and parsed.context:
                context.update(parsed.context)
                try:
                    self.graph.merge_context(asset, parsed.context)
                except ModelError as exc:
                    self._event(
                        "context_rejected",
                        rule_id=rule.id,
                        action_id=action["id"],
                        error=redact.text(exc, 300),
                    )
            # The observation and the hypothesis's running state are now
            # durable; a crash after this point resumes without re-running the
            # action.
            self._checkpoint()

        hypothesis.attempts += 1
        if denied and not allowed:
            hypothesis.state = "blocked"
            if not hypothesis.last_error:
                hypothesis.last_error = "kernel refused every action"
        elif allowed:
            if artifact_skipped:
                hypothesis.state = "failed"
                hypothesis.last_error = "artifact producer failed; consumer skipped"
            elif chain_missing:
                hypothesis.state = "blocked"
                hypothesis.last_error = (
                    f"unresolved requirement(s): {', '.join(sorted(chain_missing))}"
                )
            else:
                hypothesis.state = "done"
        elif failed:
            hypothesis.state = "failed"
        elif skipped:
            hypothesis.state = "blocked"
            hypothesis.last_error = "unresolved requirement(s)"
        else:
            hypothesis.state = "done"
        self._event(
            "hypothesis",
            rule_id=rule.id,
            asset=asset.value or asset.host,
            state=hypothesis.state,
            allowed=allowed,
            denied=denied,
            failed=failed,
            skipped=skipped,
        )
        self._checkpoint()
        return parsed_results

    def _action(self, rule: Rule, asset: Asset, spec: Mapping[str, Any], index: int) -> dict[str, Any]:
        # The cycle is deliberately absent: an action id identifies the work
        # (rule + asset + action + rendered spec), so a resume can recognize an
        # already-observed action. A rule edit changes the spec and the id.
        return {
            "id": identifier(
                "recon",
                self.state.engagement,
                rule.id,
                store.asset_key(asset),
                index,
                json.dumps(spec, sort_keys=True, default=str),
            ),
            "engagement": self.state.engagement,
            "instrument": spec["instrument"],
            "kind": spec["kind"],
            "target": dict(spec["target"]),
            "params": dict(spec["params"]),
            "requested_by": REQUESTED_BY,
            "note": redact.text(f"{rule.id} on {asset.value or asset.host}", 200),
        }

    def _exec(self, action: Mapping[str, Any], timeout: int | None) -> ExecResult:
        lane = self.lane.lane_for(action.get("instrument", ""))
        if lane is not None and self.kernel_takes_lane:
            return self.kernel.exec(action, timeout=timeout, lane=lane)
        return self.kernel.exec(action, timeout=timeout)

    def _parser_action(self, action: Mapping[str, Any]) -> dict[str, Any]:
        target = action.get("target") or {}
        cmd = _param_text(action.get("params") or {})
        tool = _parser_tool(action.get("instrument", ""))
        parser_action: dict[str, Any] = {
            "url": _target_url(target),
            "host": str(target.get("host") or target.get("ip") or ""),
            # A parser that inspects the command line needs to see the tool it
            # is parsing; the synthetic params alone start with a param name.
            "cmd": f"{tool} {cmd}".strip(),
        }
        for name, value in (action.get("params") or {}).items():
            if name not in parser_action and isinstance(value, (str, int, float, bool)):
                parser_action[name] = value
        return parser_action

    def _record_denial(self, action: Mapping[str, Any], result: ExecResult, rule_id: str) -> None:
        self.state.denials.append(records.denial(action, result, rule_id, at=self.now()))
        self._event(
            "denied",
            rule_id=rule_id,
            action_id=str(action.get("id", "")),
            verdict=result.decision.verdict,
            checker=result.decision.checker,
        )

    # -- verify -------------------------------------------------------
    def _verify(self) -> None:
        for finding in sorted(
            self.state.findings,
            key=lambda finding: (finding.cls, finding.url, finding.param, finding.id),
        ):
            if finding.state not in ("candidate", "triaged", "reproduced"):
                continue
            if finding.id in self.verify_attempted:
                continue
            validator = verify.validator_for(finding)
            if validator is None:
                self.verify_attempted.add(finding.id)
                self._event("no_validator", finding_id=finding.id, cls=finding.cls)
                continue
            if self._budget_exhausted():
                return
            self.verify_attempted.add(finding.id)
            action = dict(validator.action)
            action.setdefault(
                "id",
                identifier("recon", "verify", self.state.engagement, finding.id, validator.name),
            )
            action["engagement"] = self.state.engagement
            action["requested_by"] = REQUESTED_BY
            action["note"] = redact.text(f"verify {finding.cls} on {finding.url}", 200)
            self.actions_used += 1
            self.cycle_actions += 1
            host = str(action["target"].get("host") or action["target"].get("ip") or "")
            self.pacer.wait(host)
            try:
                with self.gate:
                    result = self._exec(action, validator.timeout)
            except KernelError as exc:
                self._event("kernel_error", action_id=action["id"], error=redact.text(exc, 300))
                continue
            verdict = result.decision.verdict
            if verdict == "allow":
                self.denial_streak = 0
            else:
                self.denial_streak += 1
                self._record_denial(action, result, "verify")
            parsed = parse(
                _parser_tool(action["instrument"]),
                result.stdout,
                result.stderr,
                self._parser_action(action),
            )
            store.add_observation(
                self.state,
                records.observation(
                    action, result, parsed, "", "verify", self.state.cycle, at=self.now()
                ),
            )
            if verdict != "allow":
                self._checkpoint()
                continue
            if validator.judge(result.stdout, result.stderr):
                # Reflection/echo and reflected-XSS markers are reproduced
                # evidence, not a DOM-execution or impact claim.
                state = "reproduced" if validator.name in LOW_CONFIDENCE_VALIDATORS else "verified"
                finding.state = state
                finding.updated_at = self.now()
                finding.kill_condition = ""
                finding.evidence.append(
                    {
                        "digest": result.stdout_digest,
                        "excerpt": validator.marker,
                        "note": f"{validator.name} observed its marker",
                    }
                )
                self._event(state, finding_id=finding.id, cls=finding.cls, validator=validator.name)
            else:
                # The model's terminal negative state is false_positive; it is
                # the "refuted" outcome of a validator that saw no marker.
                finding.state = "false_positive"
                finding.updated_at = self.now()
                finding.kill_condition = f"{validator.name} did not observe {validator.marker!r}"
                self._event("refuted", finding_id=finding.id, cls=finding.cls, validator=validator.name)
            self._checkpoint()

    # -- report -------------------------------------------------------
    def _event(self, name: str, **fields: Any) -> None:
        record = {"event": name, "cycle": self.state.cycle, "at": self.now()}
        record.update(fields)
        store.append(self.state, self.state_dir, record)
