"""Deterministic credential planning for the medjed kernel.

The planner never executes anything. It reads engagement input, removes pairs
already recorded in state, caps each principal at the rule's per-run budget,
and emits actions in the kernel's own schema. The private list files hydra
needs are written only for an execution, with owner-only permissions, and are
zero-overwritten and unlinked afterwards.

The hydra output parser lives here too: a found line is the only evidence of a
valid credential, and a lockout phrase is the only evidence that a principal
must be retired. Both are parsed without ever putting the raw line into a
report.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path

from .rules import Rule

# The kernel manifest the spend package drives. It mirrors the built-in hydra
# renderer and widens only the closed service vocabulary the rules need.
INSTRUMENT = "spend-hydra"
REQUESTED_BY = "medjed-spend"

PORTS = {
    "http-get": 80,
    "https-get": 443,
    "ssh": 22,
    "ftp": 21,
    "rdp": 3389,
    "smtp": 25,
    "pop3": 110,
    "imap": 143,
}

# Checkers whose "0 valid password found" cannot distinguish a real auth
# failure from a blocked or rate-limited response: hydra treats 401, 403, 404,
# and 429 alike unless the manifest declares F=/S= markers. A clean summary is
# therefore not evidence of a miss, and no-hit claims are refused for these.
HTTP_SERVICES = frozenset({
    "http-get",
    "https-get",
    "http-post-form",
    "https-post-form",
})

ACTION_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")


class PlannerError(ValueError):
    """Input, rule, or action construction refused."""


@dataclass(frozen=True)
class Slice:
    """One principal's allocation for one run: at most the rule budget."""

    principal: str
    passwords: tuple[str, ...]

    @property
    def size(self) -> int:
        return len(self.passwords)


@dataclass(frozen=True)
class PlannedAction:
    """An action plus the private transport files it will use."""

    action: dict
    slice: Slice
    userlist: Path
    passlist: Path

    @property
    def id(self) -> str:
        return self.action["id"]

    @property
    def principal(self) -> str:
        return self.slice.principal


@dataclass(frozen=True)
class HydraHit:
    principal: str
    password: str
    service: str | None
    port: int | None
    stream: str = "stdout"


@dataclass(frozen=True)
class HydraLockout:
    principal: str | None
    reason: str


@dataclass(frozen=True)
class HydraParse:
    hits: tuple[HydraHit, ...] = ()
    lockouts: tuple[HydraLockout, ...] = ()
    summary_seen: bool = False
    found: int | None = None
    done: int | None = None
    total: int | None = None
    errors: tuple[str, ...] = ()
    warnings: int = 0
    service: str | None = None
    http_4xx: bool = False

    @property
    def ok_for_no_hit(self) -> bool:
        """A killed claim needs a clean, complete, zero-find run.

        ``0 of 1 target completed`` is not a completed run: hydra never
        reached the target, so claiming "no valid credential" would be a
        false statement. Only ``done == total`` with a positive total counts.

        An HTTP checker is excluded even when the summary is clean. hydra's
        http-get module classifies 403, 404, and 429 as failed pairs without a
        per-attempt line, so a blocked or rate-limited target produces exactly
        the same ``0 valid password found`` summary as a real miss. The pair
        outcome is unknown, not a no-hit. Any explicit 4xx indicator in the
        stream blocks the claim for every checker.
        """
        return (
            self.summary_seen
            and self.found == 0
            and self.done is not None
            and self.total is not None
            and self.total > 0
            and self.done == self.total
            and not self.hits
            and not self.lockouts
            and not self.errors
            and self.warnings == 0
            and not self.http_4xx
            and not self._http_checker
        )

    @property
    def _http_checker(self) -> bool:
        return (
            self.service is not None
            and self.service.casefold() in HTTP_SERVICES
        )


def default_port(service: str) -> int:
    try:
        return PORTS[service]
    except KeyError as exc:
        raise PlannerError(f"service {service!r} has no planned default port") from exc


def read_lines(path: str | Path) -> list[str]:
    """Read one raw entry per line, removing only the line terminator.

    Password bytes are significant: a leading or trailing space is part of the
    credential, and ``#`` is a legal first byte, not a comment marker. Callers
    that accept comments or whitespace (the principal file) filter after
    reading; a password is passed through unchanged.
    """
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise PlannerError(f"cannot read {source}: {exc}") from exc
    out: list[str] = []
    seen: set[str] = set()
    # Split on newlines only. str.splitlines() also splits on \v, \f, and other
    # Unicode boundaries, which would silently turn one password into several.
    for raw in text.split("\n"):
        line = raw.removesuffix("\r")
        if not line:
            continue
        if "\x00" in line:
            raise PlannerError(f"{source}: entry contains a NUL byte")
        if line in seen:
            continue
        seen.add(line)
        out.append(line)
    if not out:
        raise PlannerError(f"{source}: no entries")
    return out


def read_principals(path: str | Path) -> list[str]:
    """Principals must be usable as one hydra login and one kernel principal."""
    entries: list[str] = []
    seen: set[str] = set()
    for raw in read_lines(path):
        # A principal file may carry comments and surrounding whitespace; a
        # password file may not, because those bytes are the credential.
        principal = raw.strip()
        if not principal or principal.startswith("#"):
            continue
        if principal in seen:
            continue
        seen.add(principal)
        entries.append(principal)
    if not entries:
        raise PlannerError(f"{path}: no entries")
    for principal in entries:
        if any(char.isspace() for char in principal) or "/" in principal or "\\" in principal:
            raise PlannerError(
                f"{path}: principal {principal!r} contains whitespace or a path separator"
            )
    return entries


def read_passwords(path: str | Path) -> list[str]:
    return read_lines(path)


def principal_key(principal: str) -> str:
    """The identity key for an account: case-insensitive, trimmed."""
    return principal.strip().casefold()


def pair_digest(principal: str, password: str, key: bytes) -> str:
    """A keyed digest of the credential pair; plaintext never enters state.

    The key is per engagement and lives beside the state file as a 0600 file.
    A state.json copied without its key cannot be tested against a dictionary.
    """
    return hmac.new(key, _pair_bytes(principal, password), hashlib.sha256).hexdigest()


def attempt_key(principal: str, password: str, host: str, port: int, key: bytes) -> str:
    """The state key: a pair is only 'already attempted' on the same target."""
    payload = json.dumps(
        [principal_key(principal), password, host, int(port)],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def _pair_bytes(principal: str, password: str) -> bytes:
    return json.dumps(
        [principal_key(principal), password],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")


def plan_slices(
    principals: list[str],
    passwords: list[str],
    rule: Rule,
    attempted=None,
    locked=(),
) -> list[Slice]:
    """One slice per principal, capped at the rule's per-run budget.

    A principal with more unattempted passwords than the budget waits for a
    later run; spending the remainder now would exceed the rule. ``attempted``
    is a predicate ``(principal, password) -> bool`` bound to the state and the
    target by the caller.
    """
    if rule.per_principal_per_run_max < 1:
        raise PlannerError("rule budget must be at least one pair per principal")
    if attempted is None:
        attempted = lambda principal, password: False  # noqa: E731
    folded: dict[str, str] = {}
    for principal in principals:
        key = principal.casefold()
        previous = folded.get(key)
        if previous is not None and previous != principal:
            raise PlannerError(
                f"principals {previous!r} and {principal!r} differ only by case; "
                "refusing a possible double spend against one account"
            )
        folded[key] = principal
    locked_set = {principal_key(value) for value in locked}
    unique_passwords = tuple(dict.fromkeys(passwords))
    slices: list[Slice] = []
    for principal in dict.fromkeys(principals):
        if principal_key(principal) in locked_set:
            continue
        candidates = [
            password for password in unique_passwords
            if not attempted(principal, password)
        ]
        chunk = tuple(candidates[: rule.per_principal_per_run_max])
        if chunk:
            slices.append(Slice(principal=principal, passwords=chunk))
    return slices


def build_actions(
    slices: list[Slice],
    rule: Rule,
    engagement: str,
    host: str,
    port: int,
    list_dir: str | Path,
    instrument: str = INSTRUMENT,
    requested_by: str = REQUESTED_BY,
) -> list[PlannedAction]:
    """Render one kernel action per slice. The action carries no password."""
    if not engagement.strip():
        raise PlannerError("engagement is required")
    if (not host.strip() or "/" in host or "\\" in host or "\x00" in host
            or any(char.isspace() for char in host)):
        raise PlannerError(f"target host {host!r} is not a bare host")
    if not 1 <= int(port) <= 65535:
        raise PlannerError(f"target port {port} is out of range")
    base_dir = Path(list_dir).resolve()
    planned: list[PlannedAction] = []
    for slice_ in slices:
        action_id = f"spend-{uuid.uuid4().hex}"
        if not ACTION_ID_RE.match(action_id):
            raise PlannerError(f"generated action id {action_id!r} is invalid")
        userlist = base_dir / action_id / "users.txt"
        passlist = base_dir / action_id / "passwords.txt"
        action = {
            "id": action_id,
            "engagement": engagement,
            "instrument": instrument,
            "kind": "credential",
            "target": {"host": host, "port": int(port)},
            "params": {
                "service": rule.service,
                "userlist": str(userlist),
                "passlist": str(passlist),
                "tasks": rule.tasks,
                "stop_first": True,
            },
            "requested_by": requested_by,
            "principal": slice_.principal,
            "note": f"{rule.id} {slice_.size} pair(s) for {slice_.principal}",
        }
        planned.append(PlannedAction(action, slice_, userlist, passlist))
    return planned


def write_action_lists(planned: list[PlannedAction]) -> None:
    """Write the userlist/passlist pair hydra reads, 0600 under a 0700 dir."""
    for item in planned:
        directory = item.userlist.parent
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(directory, 0o700)
        _write_private(item.userlist, item.slice.principal + "\n")
        _write_private(
            item.passlist,
            "".join(password + "\n" for password in item.slice.passwords),
        )


def cleanup_action_lists(planned: list[PlannedAction]) -> list[str]:
    """Zero-overwrite and unlink every list; return warnings, never raise."""
    warnings: list[str] = []
    for item in planned:
        for path in (item.userlist, item.passlist):
            try:
                _scrub_file(path)
            except OSError as exc:
                warnings.append(f"{path}: could not scrub: {exc}")
        try:
            item.userlist.parent.rmdir()
        except FileNotFoundError:
            pass
        except OSError as exc:
            warnings.append(f"{item.userlist.parent}: could not remove: {exc}")
    return warnings


def _write_private(path: Path, text: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise
    os.chmod(path, 0o600)


def _scrub_file(path: Path) -> None:
    try:
        size = path.stat().st_size
    except FileNotFoundError:
        return
    descriptor = os.open(path, os.O_WRONLY)
    try:
        remaining = size
        while remaining > 0:
            chunk = b"\x00" * min(remaining, 65536)
            written = os.write(descriptor, chunk)
            if written <= 0:
                raise OSError(f"short write to {path}")
            remaining -= written
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    path.unlink()


_FOUND_RE = re.compile(
    r"^\[(?P<port>\d{1,5})\]\[(?P<service>[\w-]+)\]\s+host:\s+(?P<host>\S+)"
    r"(?:\s+misc:\s+\S*)?"
    r"\s+login:\s+(?P<login>\S+)\s+password:\s+(?P<password>.*)$"
)
# hydra-rdp reports a valid-but-inactive account on stderr instead of the
# standard found line. The trailing ", continuing attacking the account."
# belongs to the message, not to the password.
_RDP_FOUND_RE = re.compile(
    r"^\[(?P<port>\d{1,5})\]\[rdp\]\s+account on\s+(?P<host>\S+)\s+"
    r"might be valid but account not active for remote desktop:\s+"
    r"login:\s+(?P<login>\S+)\s+password:\s+(?P<password>.*),"
    r"\s+continuing attacking the account\.?$"
)
_SUMMARY_RE = re.compile(
    r"^(?P<done>\d{1,18}) of (?P<total>\d{1,18}) targets? (?:successfully )?completed, "
    r"(?P<found>\d{1,18}) valid passwords? found$"
)
_LOCKOUT_RE = re.compile(
    r"\b(?:account\s+(?:is\s+)?locked|too\s+many\s+(?:failed\s+)?(?:login\s+)?(?:attempts|failures)"
    r"|temporarily\s+locked|locked\s+out|lockout)\b",
    re.IGNORECASE,
)
_LOGIN_RE = re.compile(r"login:\s*(\S+)")
# A 4xx in a status/return-code context is a blocked or rate-limited response,
# not a rejected credential. Ports are bracketed ("[443]") and do not match
# these patterns.
_HTTP_4XX_RE = re.compile(
    r"(?i)(?:"
    r"http/\d(?:\.\d)?\s+4\d{2}\b"
    r"|\bhttp\s+4\d{2}\b"
    r"|\b(?:status|return|response)\s*(?:code)?\s*[:=]?\s*4\d{2}\b"
    r"|\bunusual\s+return\s+code\b"
    r"|\b4\d{2}\s+(?:forbidden|unauthorized|too\s+many\s+requests|not\s+found)\b"
    r"|\btoo\s+many\s+requests\b"
    r"|\brate[ -]?limit(?:ed|ing)?\b"
    # A standalone 4xx token, but never a bracketed port "[443]" or the
    # ":443" of a URL.
    r"|(?<![\[\w:/])4\d{2}(?![\w\]])"
    r")"
)
_ERROR_RE = re.compile(r"^\[ERROR\]")
_WARNING_RE = re.compile(r"^\[WARNING\]")
def _principal_token(token: str) -> str:
    """Strip the sentence punctuation hydra adds around a login name."""
    token = token.strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in "\"'":
        token = token[1:-1]
    return token.rstrip(" \t,.;:'\"")


def parse_hydra(stdout: str, stderr: str = "", service: str | None = None) -> HydraParse:
    """Parse a completed hydra run without retaining plaintext in reports."""
    hits: list[HydraHit] = []
    seen_hits: set[tuple[str, str]] = set()
    lockouts: list[HydraLockout] = []
    seen_lockouts: set[tuple[str | None, str]] = set()
    errors: list[str] = []
    warnings = 0
    http_4xx = False
    summary: tuple[int, int, int] | None = None
    summary_conflict = False

    for stream_name, stream in (("stdout", stdout), ("stderr", stderr)):
        for raw in stream.splitlines():
            line = raw.rstrip("\r")
            if not line.strip():
                continue
            if _HTTP_4XX_RE.search(line):
                http_4xx = True
            found = _FOUND_RE.match(line)
            if found:
                principal = _principal_token(found.group("login"))
                password = found.group("password")
                key = (principal, password)
                if key not in seen_hits:
                    seen_hits.add(key)
                    hits.append(HydraHit(
                        principal=principal,
                        password=password,
                        service=found.group("service"),
                        port=int(found.group("port")),
                        stream=stream_name,
                    ))
                continue
            rdp = _RDP_FOUND_RE.match(line)
            if rdp:
                principal = _principal_token(rdp.group("login"))
                password = rdp.group("password")
                key = (principal, password)
                if key not in seen_hits:
                    seen_hits.add(key)
                    hits.append(HydraHit(
                        principal=principal,
                        password=password,
                        service="rdp",
                        port=int(rdp.group("port")),
                        stream=stream_name,
                    ))
                continue
            summary_match = _SUMMARY_RE.match(line)
            if summary_match:
                current = (
                    int(summary_match.group("done")),
                    int(summary_match.group("total")),
                    int(summary_match.group("found")),
                )
                if summary is None:
                    summary = current
                elif summary != current:
                    summary_conflict = True
                continue
            # Verbose attempt/status lines echo the tried credential. They are
            # not lockout evidence even if the password happens to contain a
            # lockout word; the instrument no longer runs with -V, and this
            # guard keeps a future verbose mode from false-locking a principal.
            if line.startswith("[ATTEMPT]") or line.startswith("[STATUS]"):
                continue
            lockout = _LOCKOUT_RE.search(line)
            if lockout:
                login = _LOGIN_RE.search(line)
                principal = _principal_token(login.group(1)) if login else None
                reason = lockout.group(0).lower()
                key = (principal, reason)
                if key not in seen_lockouts:
                    seen_lockouts.add(key)
                    lockouts.append(HydraLockout(principal=principal, reason=reason))
                continue
            if _ERROR_RE.match(line):
                errors.append(_redact(line))
                continue
            if _WARNING_RE.match(line):
                warnings += 1

    if summary_conflict:
        errors.append("contradictory hydra summary lines")
    found_count = summary[2] if summary is not None else None
    if found_count is not None and found_count != len(hits):
        errors.append(
            f"summary claims {found_count} valid password(s) but the stream "
            f"shows {len(hits)} found line(s)"
        )
    return HydraParse(
        hits=tuple(hits),
        lockouts=tuple(lockouts),
        summary_seen=summary is not None,
        found=found_count,
        done=summary[0] if summary is not None else None,
        total=summary[1] if summary is not None else None,
        errors=tuple(errors),
        warnings=warnings,
        service=service,
        http_4xx=http_4xx,
    )


def _redact(line: str) -> str:
    """Mask quoted and unquoted credential material, and cap the sample."""
    out = re.sub(r'"[^"]*"', '"***"', line)
    out = re.sub(r"(?i)\bpassword:\s*.*$", "password: ***", out)
    out = re.sub(r"(?i)\blogin:\s*\S*", "login: ***", out)
    return out[:200]
