"""Persist the recon planner's materialized view.

The kernel ledger is the authoritative action record. This module stores the
planner's working set under ``--state``: one atomically replaced ``state.json``
and one append-only ``events.jsonl``. Both are private to the operator (0700
directory, 0600 files) because they contain target data and findings.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from . import redact
from .models import (
    ASSET_KINDS,
    FINDING_STATES,
    HYPOTHESIS_STATES,
    Asset,
    Finding,
    Hypothesis,
    ModelError,
    Observation,
    RunState,
    now_utc,
)


STATE_FILE = "state.json"
EVENTS_FILE = "events.jsonl"

# A parsed finding is often a less advanced duplicate of one the validators
# already moved up the ladder. Merge monotonically so a later parse cannot
# silently regress a verified finding. Negative verdicts rank above the ladder
# because they are terminal conclusions, not steps.
FINDING_STATE_RANK = {
    "candidate": 0,
    "triaged": 1,
    "reproduced": 2,
    "verified": 3,
    "exploitable": 4,
    "confirmed_impact": 5,
    "false_positive": 6,
    "duplicate": 6,
    "out_of_scope": 6,
    "wont_test": 6,
}

SEVERITY_RANK = {
    "": -1,
    "unknown": -1,
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


class StateError(ValueError):
    """Persisted state cannot be read or does not match the model."""


def _root(state_dir: str | os.PathLike[str]) -> Path:
    return Path(state_dir)


def _ensure_private_dir(root: Path) -> None:
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(root, 0o700)


def _fsync_dir(root: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(root, flags)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def load(state_dir: str | os.PathLike[str]) -> RunState:
    """Read ``state.json``. Missing state is a distinct error from corrupt state."""
    path = _root(state_dir) / STATE_FILE
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise StateError(f"{path}: invalid JSON: {exc}") from exc
    try:
        return RunState.from_dict(payload)
    except ModelError as exc:
        raise StateError(f"{path}: {exc}") from exc


def save(state: RunState, state_dir: str | os.PathLike[str]) -> Path:
    """Write ``state.json`` with a same-directory temp file and ``os.replace``.

    Validation happens before the temp file is created, so a state object that
    fails the model contract cannot truncate a previously good file.
    """
    root = _root(state_dir)
    text = json.dumps(state.to_dict(), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    _ensure_private_dir(root)
    path = root / STATE_FILE

    fd, temporary = tempfile.mkstemp(prefix=".state.", suffix=".tmp", dir=str(root))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
        _fsync_dir(root)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    return path


def _scrub(value: Any) -> Any:
    """Redact URL secrets in an event before it is appended to disk."""
    if isinstance(value, str):
        return redact.text(value, 200_000)
    if isinstance(value, dict):
        return {str(key): _scrub(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(item) for item in value]
    return value


def append(state: RunState, state_dir: str | os.PathLike[str], event: Mapping[str, Any]) -> dict[str, Any]:
    """Append one event to ``events.jsonl`` and to the in-memory state."""
    if not isinstance(event, dict):
        raise StateError("event must be an object")
    record = _scrub(dict(event))
    if "at" not in record:
        record["at"] = now_utc()
    try:
        line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    except (TypeError, ValueError) as exc:
        raise StateError(f"event is not JSON-serializable: {exc}") from exc

    root = _root(state_dir)
    _ensure_private_dir(root)
    path = root / EVENTS_FILE
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.fchmod(fd, 0o600)
        pending = line.encode("utf-8")
        while pending:
            written = os.write(fd, pending)
            pending = pending[written:]
        os.fsync(fd)
    finally:
        os.close(fd)

    state.events.append(record)
    return record


def load_events(state_dir: str | os.PathLike[str]) -> list[dict[str, Any]]:
    path = _root(state_dir) / EVENTS_FILE
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise StateError(f"{path}:{number}: invalid JSON: {exc}") from exc
        if not isinstance(event, dict):
            raise StateError(f"{path}:{number}: event must be an object")
        events.append(event)
    return events


def normalize_host(host: str) -> str:
    """Lower-case a host, drop IPv6 brackets and one trailing root dot."""
    text = host.strip().lower()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if text.endswith("."):
        text = text[:-1]
    return text


def _default_port(scheme: str) -> int | None:
    if scheme in ("http", "ws"):
        return 80
    if scheme in ("https", "wss"):
        return 443
    return None


def normalize_url(url: str) -> str:
    """Return the identity form used to merge URL assets.

    Scheme and host are case-folded, default ports and fragments are dropped,
    an empty path becomes ``/``, and the query is preserved because it selects
    a different resource.
    """
    text = url.strip()
    if not text:
        return ""
    try:
        split = urlsplit(text)
        port = split.port
    except ValueError as exc:
        raise ValueError(f"invalid URL {url!r}: {exc}") from exc
    if not split.scheme or not split.hostname:
        return normalize_host(text)

    scheme = split.scheme.lower()
    host = split.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    if port == _default_port(scheme):
        port = None
    authority = host if port is None else f"{host}:{port}"
    path = split.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    query = f"?{split.query}" if split.query else ""
    return f"{scheme}://{authority}{path}{query}"


def asset_key(asset: Asset) -> str:
    if asset.kind == "url":
        raw = asset.value or asset.host
        if raw:
            try:
                return "url:" + normalize_url(raw)
            except ValueError:
                pass
        return "host:" + normalize_host(asset.host)
    return "host:" + normalize_host(asset.host or asset.value)


def _later(left: str, right: str) -> str:
    if not left:
        return right
    if not right:
        return left
    return max(left, right)


def _earlier(left: str, right: str) -> str:
    if not left:
        return right
    if not right:
        return left
    return min(left, right)


def merge_asset(state: RunState, asset: Asset, index: dict[str, Asset] | None = None) -> Asset:
    """Merge by normalized URL/host and return the canonical asset.

    Facts are additive: a later observation must not erase what an earlier
    instrument already learned. An explicit ``None`` is treated as "no value"
    rather than a deletion. ``index`` is the caller's ``asset_key -> Asset``
    map; passing it keeps a large discovery merge linear instead of scanning
    every asset once per document.
    """
    key = asset_key(asset)
    existing = index.get(key) if index is not None else _find_asset(state, key)
    if existing is not None:
        existing.first_seen = _earlier(existing.first_seen, asset.first_seen)
        existing.last_seen = _later(existing.last_seen, asset.last_seen)
        existing.facts.update({name: value for name, value in asset.facts.items() if value is not None})
        if not existing.value:
            existing.value = asset.value
        if not existing.host:
            existing.host = asset.host
        if not existing.scheme:
            existing.scheme = asset.scheme
        if not existing.port:
            existing.port = asset.port
        if not existing.path:
            existing.path = asset.path
        return existing
    state.assets.append(asset)
    if index is not None:
        index[key] = asset
    return asset


def _find_asset(state: RunState, key: str) -> Asset | None:
    for existing in state.assets:
        if asset_key(existing) == key:
            return existing
    return None


def _json_key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _merge_signals(existing: list[Any], incoming: Iterable[Any]) -> None:
    seen = {_json_key(value) for value in existing}
    for value in incoming:
        key = _json_key(value)
        if key not in seen:
            existing.append(value)
            seen.add(key)


def _merge_evidence(existing: list[dict[str, Any]], incoming: Iterable[dict[str, Any]]) -> None:
    seen = {
        entry.get("digest") or _json_key(entry)
        for entry in existing
        if isinstance(entry, dict)
    }
    for entry in incoming:
        if not isinstance(entry, dict):
            continue
        key = entry.get("digest") or _json_key(entry)
        if key not in seen:
            existing.append(entry)
            seen.add(key)


def merge_finding(state: RunState, finding: Finding) -> Finding:
    """Merge by class + normalized URL + parameter, without regressing state."""
    url = ""
    if finding.url:
        try:
            url = normalize_url(finding.url)
        except ValueError:
            url = finding.url
    key = (finding.cls, url, finding.param or "")

    for existing in state.findings:
        existing_url = ""
        if existing.url:
            try:
                existing_url = normalize_url(existing.url)
            except ValueError:
                existing_url = existing.url
        if (existing.cls, existing_url, existing.param or "") != key:
            continue

        _merge_signals(existing.signals, finding.signals)
        _merge_evidence(existing.evidence, finding.evidence)
        if FINDING_STATE_RANK.get(finding.state, -1) > FINDING_STATE_RANK.get(existing.state, -1):
            existing.state = finding.state
        if SEVERITY_RANK.get(finding.severity, -1) > SEVERITY_RANK.get(existing.severity, -1):
            existing.severity = finding.severity
        if not existing.title:
            existing.title = finding.title
        if not existing.detector:
            existing.detector = finding.detector
        if finding.kill_condition:
            existing.kill_condition = finding.kill_condition
        existing.updated_at = _later(existing.updated_at, finding.updated_at)
        return existing

    state.findings.append(finding)
    return finding


def add_hypothesis(state: RunState, hypothesis: Hypothesis) -> Hypothesis:
    """Add a hypothesis; replaying the same id is a no-op."""
    for existing in state.hypotheses:
        if existing.id == hypothesis.id:
            return existing
    state.hypotheses.append(hypothesis)
    return hypothesis


def add_observation(state: RunState, observation: Observation) -> Observation:
    """Add an observation; replaying the same id is a no-op."""
    for existing in state.observations:
        if existing.id == observation.id:
            return existing
    state.observations.append(observation)
    return observation


def summary(state: RunState) -> dict[str, Any]:
    """Return the stable report object used by ``report`` and ``--json``."""
    asset_counts = {kind: 0 for kind in ASSET_KINDS}
    for asset in state.assets:
        asset_counts[asset.kind] = asset_counts.get(asset.kind, 0) + 1

    finding_counts = {name: 0 for name in FINDING_STATES}
    for finding in state.findings:
        finding_counts[finding.state] = finding_counts.get(finding.state, 0) + 1

    hypothesis_counts = {name: 0 for name in HYPOTHESIS_STATES}
    for hypothesis in state.hypotheses:
        hypothesis_counts[hypothesis.state] = hypothesis_counts.get(hypothesis.state, 0) + 1

    truncated = sum(
        1
        for observation in state.observations
        if observation.parsed.get("stdout_truncated") or observation.parsed.get("stderr_truncated")
    )

    return {
        "engagement": state.engagement,
        "target": redact.url(state.target, 4096),
        "cycle": state.cycle,
        "started_at": state.started_at,
        "stop_reason": state.stop_reason,
        "assets": {"total": len(state.assets), **asset_counts},
        "findings": {"total": len(state.findings), "by_state": finding_counts},
        "hypotheses": {"total": len(state.hypotheses), "by_state": hypothesis_counts},
        "observations": len(state.observations),
        "truncated_observations": truncated,
        "denials": len(state.denials),
        "events": len(state.events),
    }
