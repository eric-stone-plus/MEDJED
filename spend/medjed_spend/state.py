"""Persistent spend state: attempts, hits, locked principals, run summaries.

The state file is the planner's materialized view, never the budget authority:
the kernel ledger remains authoritative. It stores keyed credential *digests*,
not passwords, so a state.json copied without its companion key cannot be
tested against a dictionary. The per-engagement key lives beside it as
``state.key`` (32 random bytes, 0600) and is created on first write; a state
file without its key is refused rather than silently re-spending pairs whose
history can no longer be matched. Every write is an atomic replace of a 0600
file inside a 0700 directory.

Attempts and lockouts are keyed by ``principal.casefold()`` so ``Administrator``
and ``administrator`` are one account. Only a ``no_hit`` or ``hit`` outcome
retires a pair; ``unknown`` stays retryable.
"""

from __future__ import annotations

import json
import os
import secrets
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .planner import attempt_key, pair_digest, principal_key

SCHEMA = 1
DIGEST = "hmac-sha256"
KEY_FILE = "state.key"
KEY_BYTES = 32
RETIRED_OUTCOMES = frozenset({"no_hit", "hit"})


class StateError(ValueError):
    """The state file is corrupt, from another schema, or another engagement."""


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class State:
    """One engagement's spend history."""

    def __init__(
        self,
        directory: str | Path,
        engagement: str = "",
        attempts: list[dict] | None = None,
        hits: list[dict] | None = None,
        locked: dict[str, dict] | None = None,
        denials: list[dict] | None = None,
        runs: list[dict] | None = None,
        key: bytes | None = None,
    ) -> None:
        self.directory = Path(directory)
        self.engagement = engagement
        self.attempts = list(attempts or [])
        self.hits = list(hits or [])
        # Normalise on load as well as on write: a hand-edited or older state
        # may still carry exact-case lockout keys.
        self.locked = {
            principal_key(key): value for key, value in (locked or {}).items()
        }
        self.denials = list(denials or [])
        self.runs = list(runs or [])
        self._key = key
        self._attempted = {
            row.get("attempt_sha256")
            for row in self.attempts
            if isinstance(row, dict)
            and row.get("outcome") in RETIRED_OUTCOMES
            and isinstance(row.get("attempt_sha256"), str)
        }

    @property
    def path(self) -> Path:
        return self.directory / "state.json"

    @property
    def key_path(self) -> Path:
        return self.directory / KEY_FILE

    @classmethod
    def load(cls, directory: str | Path, engagement: str = "") -> "State":
        directory = Path(directory)
        path = directory / "state.json"
        key_path = directory / KEY_FILE
        key = _read_key(key_path) if key_path.exists() else None
        if not path.exists():
            return cls(directory, engagement=engagement, key=key)
        if key is None:
            raise StateError(
                f"{path}: {KEY_FILE} is missing; this state predates keyed "
                "attempt digests and cannot be matched. Archive the old state "
                "directory before starting a new engagement run."
            )
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except OSError as exc:
            raise StateError(f"{path}: cannot read state: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise StateError(f"{path}: state is not valid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise StateError(f"{path}: state must be a JSON object")
        schema = data.get("schema")
        if not isinstance(schema, int) or isinstance(schema, bool) or schema != SCHEMA:
            raise StateError(f"{path}: state schema {schema!r} is not {SCHEMA}")
        digest = data.get("digest")
        if digest != DIGEST:
            raise StateError(
                f"{path}: digest scheme {digest!r} is not {DIGEST}; this state "
                "predates keyed attempt digests"
            )
        stored = data.get("engagement", "")
        if not isinstance(stored, str):
            raise StateError(f"{path}: engagement must be a string")
        if engagement and stored and stored != engagement:
            raise StateError(
                f"{path}: state belongs to engagement {stored!r}, not {engagement!r}"
            )
        attempts = _rows(data, "attempts", path)
        hits = _rows(data, "hits", path)
        denials = _rows(data, "denials", path)
        runs = _rows(data, "runs", path)
        locked = data.get("locked", {})
        if not isinstance(locked, dict) or not all(
            isinstance(value, dict) for value in locked.values()
        ):
            raise StateError(f"{path}: locked must be an object of objects")
        return cls(
            directory,
            engagement=engagement or stored,
            attempts=attempts,
            hits=hits,
            locked=locked,
            denials=denials,
            runs=runs,
            key=key,
        )

    def to_dict(self) -> dict:
        return {
            "schema": SCHEMA,
            "digest": DIGEST,
            "engagement": self.engagement,
            "attempts": self.attempts,
            "hits": self.hits,
            "locked": self.locked,
            "denials": self.denials,
            "runs": self.runs,
        }

    def save(self) -> None:
        """Atomically replace state.json; the file is 0600, the dir 0700."""
        self._ensure_key()
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.directory, 0o700)
        payload = json.dumps(
            self.to_dict(), indent=2, sort_keys=True, ensure_ascii=False
        ) + "\n"
        descriptor, temporary = tempfile.mkstemp(
            prefix=".state.", suffix=".tmp", dir=str(self.directory)
        )
        temporary_path = Path(temporary)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_path, self.path)
            _fsync_dir(self.directory)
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

    def has_attempt(self, principal: str, password: str, host: str, port: int) -> bool:
        if not self._attempted:
            return False
        return (
            attempt_key(principal, password, host, port, self._require_key())
            in self._attempted
        )

    def is_locked(self, principal: str) -> bool:
        return principal_key(principal) in self.locked

    def locked_principals(self) -> set[str]:
        return set(self.locked)

    def record_attempt(
        self,
        principal: str,
        password: str,
        host: str,
        port: int,
        action_id: str,
        outcome: str,
        at: str | None = None,
    ) -> dict:
        key_bytes = self._ensure_key()
        row = {
            "attempt_sha256": attempt_key(principal, password, host, port, key_bytes),
            "pair_sha256": pair_digest(principal, password, key_bytes),
            "principal": principal,
            "target": {"host": host, "port": int(port)},
            "action_id": action_id,
            "outcome": outcome,
            "at": at or _now(),
        }
        key = row["attempt_sha256"]
        retired = outcome in RETIRED_OUTCOMES
        for existing in self.attempts:
            if existing.get("attempt_sha256") == key:
                existing.update(row)
                if retired:
                    self._attempted.add(key)
                else:
                    self._attempted.discard(key)
                return existing
        self.attempts.append(row)
        if retired:
            self._attempted.add(key)
        return row

    def record_hit(
        self,
        principal: str,
        password: str,
        host: str,
        port: int,
        action_id: str,
        evidence: str,
        at: str | None = None,
    ) -> dict:
        stamp = at or _now()
        row = {
            "pair_sha256": pair_digest(principal, password, self._ensure_key()),
            "principal": principal,
            "target": {"host": host, "port": int(port)},
            "action_id": action_id,
            "evidence": evidence,
            "at": stamp,
        }
        for existing in self.hits:
            if (existing.get("pair_sha256") == row["pair_sha256"]
                    and existing.get("target") == row["target"]):
                existing.update(row)
                break
        else:
            self.hits.append(row)
        self.record_attempt(
            principal, password, host, port, action_id, "hit", at=stamp
        )
        return row

    def record_lockout(
        self,
        principal: str,
        reason: str,
        action_id: str,
        at: str | None = None,
    ) -> dict:
        row = {
            "principal": principal,
            "reason": reason,
            "action_id": action_id,
            "at": at or _now(),
        }
        self.locked[principal_key(principal)] = row
        return row

    def record_denial(
        self,
        principal: str,
        action_id: str,
        checker: str,
        reason: str,
        at: str | None = None,
    ) -> dict:
        row = {
            "principal": principal,
            "action_id": action_id,
            "checker": checker,
            "reason": reason,
            "at": at or _now(),
        }
        self.denials.append(row)
        return row

    def record_run(self, report: dict) -> None:
        self.runs.append(report)

    def _require_key(self) -> bytes:
        if self._key is None:
            raise StateError(
                f"{self.path}: no digest key is loaded; refusing to guess whether "
                "a pair was already attempted"
            )
        return self._key

    def _ensure_key(self) -> bytes:
        if self._key is not None:
            return self._key
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.directory, 0o700)
        self._key = _load_or_create_key(self.key_path)
        return self._key

    def summary(self) -> dict:
        return {
            "engagement": self.engagement,
            "attempts": len(self.attempts),
            "hits": len(self.hits),
            "locked": sorted(self.locked),
            "denials": len(self.denials),
            "runs": len(self.runs),
            "last_run": self.runs[-1] if self.runs else None,
        }


def _rows(data: dict, name: str, path: Path) -> list[dict]:
    value = data.get(name, [])
    if not isinstance(value, list) or not all(isinstance(row, dict) for row in value):
        raise StateError(f"{path}: {name} must be a list of objects")
    return value


def _read_key(path: Path) -> bytes:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise StateError(f"{path}: cannot read digest key: {exc}") from exc
    if len(data) != KEY_BYTES:
        raise StateError(
            f"{path}: digest key must be {KEY_BYTES} bytes, got {len(data)}"
        )
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            os.chmod(path, 0o600)
    except OSError as exc:
        raise StateError(f"{path}: cannot enforce 0600 on the digest key: {exc}") from exc
    return data


def _load_or_create_key(path: Path) -> bytes:
    try:
        return _read_key(path)
    except StateError:
        # A truncated or unreadable key must not be replaced: the existing
        # state.json was hashed with it and would become unmatchable.
        if path.exists():
            raise
    data = secrets.token_bytes(KEY_BYTES)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return _read_key(path)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            path.unlink()
        except OSError:
            pass
        raise
    os.chmod(path, 0o600)
    _fsync_dir(path.parent)
    return data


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
