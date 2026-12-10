"""Pacing, bounded concurrency and lane policy for the recon loop.

This module is pure policy: it never opens a socket, never invokes a tool and
never sleeps unless the caller supplies a sleep function that does.  The engine
injects the clock and the sleeper so a unit test can assert the pacing decision
without waiting.

Lane policy is deliberately advisory.  A manifest's ``prefers_lane`` is not a
scope decision; it only says the tool would rather leave through the egress
plane.  The kernel already owns the ``--lane`` flag, so the policy names that
flag and never invents a ``lane`` field inside the action document (the kernel
refuses unknown action fields).
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from .models import RunState

DEFAULT_DELAY = 0.0
DEFAULT_CONCURRENCY = 4
DENIAL_STREAK_LIMIT = 3
LIVE_HYPOTHESES = frozenset({"proposed", "running"})


@dataclass
class Pacer:
    """Per-host delay between actions.

    ``wait(host)`` returns the number of seconds it slept (zero when the host
    is ready).  The clock is read again after sleeping so an injected clock
    that advances during sleep records the real last-seen time.
    """

    delay: float = DEFAULT_DELAY
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    _last: dict[str, float] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if isinstance(self.delay, bool) or not isinstance(self.delay, (int, float)):
            raise ValueError("pacer delay must be a number")
        if self.delay < 0:
            raise ValueError("pacer delay must not be negative")
        if not callable(self.clock) or not callable(self.sleep):
            raise ValueError("pacer clock and sleep must be callable")

    def wait(self, host: str) -> float:
        key = (host or "").strip().lower()
        now = float(self.clock())
        previous = self._last.get(key)
        remaining = 0.0
        if previous is not None:
            remaining = max(0.0, float(self.delay) - (now - previous))
        if remaining > 0:
            self.sleep(remaining)
            now = float(self.clock())
        self._last[key] = now
        return remaining


@dataclass
class ConcurrencyGate:
    """A small counted gate for in-flight actions.

    The engine currently drives one action at a time, so this is an upper
    bound rather than a thread pool.  Keeping it explicit means a future
    concurrent driver cannot exceed the same limit silently.
    """

    limit: int = DEFAULT_CONCURRENCY
    _active: int = field(default=0, init=False, repr=False)

    def __post_init__(self) -> None:
        if isinstance(self.limit, bool) or not isinstance(self.limit, int) or self.limit < 1:
            raise ValueError("concurrency limit must be a positive integer")

    @property
    def active(self) -> int:
        return self._active

    def acquire(self) -> bool:
        if self._active >= self.limit:
            return False
        self._active += 1
        return True

    def release(self) -> None:
        if self._active <= 0:
            raise RuntimeError("concurrency gate released without a matching acquire")
        self._active -= 1

    def __enter__(self) -> "ConcurrencyGate":
        if not self.acquire():
            raise RuntimeError("concurrency limit exceeded")
        return self

    def __exit__(self, *exc_info: object) -> bool:
        self.release()
        return False


@dataclass(frozen=True)
class LanePolicy:
    """Manifest-derived lane preference, named as the kernel's own flag."""

    manifests: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    lane_socket: str = ""

    @classmethod
    def from_dir(cls, instruments_dir: str | Path | None, lane_socket: str = "") -> "LanePolicy":
        manifests: dict[str, Mapping[str, Any]] = {}
        if instruments_dir:
            root = Path(instruments_dir)
            if root.is_dir():
                for path in sorted(root.glob("*.json")):
                    try:
                        document = json.loads(path.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        continue
                    if isinstance(document, dict) and isinstance(document.get("name"), str):
                        manifests[document["name"]] = document
        return cls(manifests=manifests, lane_socket=str(lane_socket or ""))

    def manifest(self, instrument: str) -> Mapping[str, Any]:
        return self.manifests.get(instrument, {})

    def prefers_lane(self, instrument: str) -> bool:
        return bool(self.manifest(instrument).get("prefers_lane", False))

    def lane_for(self, instrument: str) -> str | None:
        if not self.lane_socket or not self.prefers_lane(instrument):
            return None
        return self.lane_socket

    def kernel_flag(self, instrument: str) -> tuple[str, str] | None:
        """The existing kernel CLI flag, never an action-document field."""
        lane = self.lane_for(instrument)
        return ("--lane", lane) if lane else None


def stop_reason(
    state: RunState,
    *,
    max_actions: int = 0,
    actions_used: int = 0,
    denial_streak: int = 0,
    progressed: bool = True,
    max_cycles: int | None = None,
) -> str:
    """Return the reason the loop must stop, or ``""`` to continue.

    Priority is the order an operator cares about: an explicit stop already
    recorded, the hard action budget, a denial streak, a cycle that learned
    nothing, no live work, then the cycle ceiling.
    """
    if getattr(state, "stop_reason", ""):
        return state.stop_reason
    if max_actions and actions_used >= max_actions:
        return "max_actions"
    if denial_streak >= DENIAL_STREAK_LIMIT:
        return "denial_streak"
    if not progressed:
        return "no_progress"
    if not any(hypothesis.state in LIVE_HYPOTHESES for hypothesis in state.hypotheses):
        return "complete"
    if max_cycles is not None and state.cycle >= max_cycles:
        return "max_cycles"
    return ""


def should_stop(state: RunState, **options: Any) -> bool:
    """Predicate form of :func:`stop_reason` for callers that only need a bool."""
    return bool(stop_reason(state, **options))
