"""Subprocess client for the medjed kernel.

The kernel is the only process that holds the RoE, evaluates the gate and
writes the ledger. This client never implements scope, budget or sandbox
policy; it builds the documented CLI call, writes the action JSON to stdin, and
parses the typed result.
"""

from __future__ import annotations

import base64
import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping


VERDICTS = frozenset({"allow", "deny", "require_approval"})


class KernelError(RuntimeError):
    """The kernel could not be invoked, or its output was not a valid result."""


@dataclass
class Decision:
    verdict: str
    checker: str = ""
    reason: str = ""
    detail: dict[str, str] = field(default_factory=dict)
    action_id: str = ""
    engagement: str = ""

    def __post_init__(self) -> None:
        if self.verdict not in VERDICTS:
            raise KernelError(f"decision verdict {self.verdict!r} is not in {sorted(VERDICTS)}")
        for name in ("checker", "reason", "action_id", "engagement"):
            if not isinstance(getattr(self, name), str):
                raise KernelError(f"decision.{name} must be a string")
        if not isinstance(self.detail, dict) or any(
            not isinstance(key, str) or not isinstance(value, str) for key, value in self.detail.items()
        ):
            raise KernelError("decision.detail must be an object of strings")

    @property
    def allowed(self) -> bool:
        return self.verdict == "allow"

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "checker": self.checker,
            "reason": self.reason,
            "detail": dict(self.detail),
            "action_id": self.action_id,
            "engagement": self.engagement,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Decision":
        if not isinstance(data, dict):
            raise KernelError("decision must be an object")
        verdict = data.get("verdict")
        if not isinstance(verdict, str):
            raise KernelError("decision.verdict is required")
        detail = data.get("detail") or {}
        if not isinstance(detail, dict):
            raise KernelError("decision.detail must be an object")
        return cls(
            verdict=verdict,
            checker=str(data.get("checker", "")),
            reason=str(data.get("reason", "")),
            detail={str(key): str(value) for key, value in detail.items()},
            action_id=str(data.get("action_id", "")),
            engagement=str(data.get("engagement", "")),
        )


@dataclass
class ExecResult:
    decision: Decision
    argv: list[str] = field(default_factory=list)
    sandbox: str = ""
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""
    stdout_digest: str = ""
    stderr_digest: str = ""
    stdin_digest: str = ""
    ledger: str = ""
    timed_out: bool = False
    stdout_truncated: bool = False
    stderr_truncated: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.decision, Decision):
            raise KernelError("exec result decision must be a Decision")
        if not isinstance(self.argv, list) or any(not isinstance(item, str) for item in self.argv):
            raise KernelError("exec result argv must be a list of strings")
        for name in (
            "sandbox", "stdout", "stderr", "stdout_digest", "stderr_digest", "stdin_digest", "ledger"
        ):
            if not isinstance(getattr(self, name), str):
                raise KernelError(f"exec result {name} must be a string")
        if isinstance(self.exit_code, bool) or not isinstance(self.exit_code, int):
            raise KernelError("exec result exit_code must be an integer")
        if not isinstance(self.timed_out, bool):
            raise KernelError("exec result timed_out must be a boolean")
        if not isinstance(self.stdout_truncated, bool):
            raise KernelError("exec result stdout_truncated must be a boolean")
        if not isinstance(self.stderr_truncated, bool):
            raise KernelError("exec result stderr_truncated must be a boolean")

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.to_dict(),
            "argv": list(self.argv),
            "sandbox": self.sandbox,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "stdout_digest": self.stdout_digest,
            "stderr_digest": self.stderr_digest,
            "stdin_digest": self.stdin_digest,
            "ledger": self.ledger,
            "timed_out": self.timed_out,
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "ExecResult":
        if not isinstance(data, dict):
            raise KernelError("exec result must be an object")
        if "decision" not in data:
            raise KernelError("exec result has no decision")
        argv = data.get("argv") or []
        if not isinstance(argv, list):
            raise KernelError("exec result argv must be a list")
        exit_code = data.get("exit_code", 0)
        if isinstance(exit_code, bool) or not isinstance(exit_code, int):
            raise KernelError("exec result exit_code must be an integer")
        return cls(
            decision=Decision.from_dict(data["decision"]),
            argv=[str(item) for item in argv],
            sandbox=str(data.get("sandbox", "")),
            exit_code=exit_code,
            stdout=str(data.get("stdout", "")),
            stderr=str(data.get("stderr", "")),
            stdout_digest=str(data.get("stdout_digest", "")),
            stderr_digest=str(data.get("stderr_digest", "")),
            stdin_digest=str(data.get("stdin_digest", "")),
            ledger=str(data.get("ledger", "")),
            timed_out=bool(data.get("timed_out", False)),
            stdout_truncated=bool(data.get("stdout_truncated", False)),
            stderr_truncated=bool(data.get("stderr_truncated", False)),
        )


def _positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise KernelError(f"{name} must be a positive integer")
    return value


def _private_dir(path: Path, what: str) -> None:
    try:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(path, 0o700)
    except OSError as exc:
        raise KernelError(f"cannot create {what} directory {path}: {exc}") from exc


class Kernel:
    """One client per engagement's kernel paths."""

    def __init__(
        self,
        medjed: str | os.PathLike[str],
        roe: str | os.PathLike[str],
        ledger: str | os.PathLike[str],
        evidence: str | os.PathLike[str],
        instruments: str | os.PathLike[str],
        timeout: int = 300,
        claims: str | os.PathLike[str] | None = None,
        scratch: str | os.PathLike[str] | None = None,
    ) -> None:
        self.medjed = str(medjed)
        self.roe = str(roe)
        self.ledger = str(ledger)
        self.evidence = str(evidence)
        self.instruments = str(instruments)
        self.timeout = _positive_int(timeout, "timeout")
        self.claims = str(claims) if claims is not None else str(Path(self.ledger) / "claims.jsonl")
        # A run-scoped directory the kernel binds writable into the sandbox.
        # An action that writes `{out}/...` must see the same directory as the
        # action that reads it back.
        self.scratch = str(scratch) if scratch is not None else ""
        _private_dir(Path(self.ledger), "ledger")
        _private_dir(Path(self.evidence), "evidence")

    def check(self, action: Mapping[str, Any]) -> Decision:
        payload = self._payload(action)
        data = self._run_json(
            [
                "check",
                "--roe", self.roe,
                "--action", "-",
                "--ledger", self.ledger,
                "--evidence", self.evidence,
                "--instruments", self.instruments,
            ],
            payload,
            self._client_timeout(self.timeout),
            "check",
        )
        if "decision" not in data:
            raise KernelError("check: kernel result has no decision")
        return Decision.from_dict(data["decision"])

    def exec(self, action: Mapping[str, Any], timeout: int | None = None) -> ExecResult:
        effective = self.timeout if timeout is None else _positive_int(timeout, "timeout")
        payload = self._payload(action)
        args = [
            "exec",
            "--roe", self.roe,
            "--action", "-",
            "--ledger", self.ledger,
            "--evidence", self.evidence,
            "--instruments", self.instruments,
            "--timeout", str(effective),
        ]
        if self.scratch:
            args.extend(["--scratch", self.scratch])
        data = self._run_json(
            args,
            payload,
            self._client_timeout(effective),
            "exec",
        )
        return ExecResult.from_dict(data)

    def claim_add(self, claim: Mapping[str, Any]) -> dict[str, Any]:
        payload = self._payload(claim)
        return self._run_json(
            [
                "claim", "add",
                "--claim", "-",
                "--claims", self.claims,
                "--evidence", self.evidence,
            ],
            payload,
            self._client_timeout(self.timeout),
            "claim add",
        )

    def ledger_verify(self, path: str | os.PathLike[str]) -> dict[str, Any]:
        return self._run_json(
            ["ledger", "verify", "--ledger", str(path)],
            None,
            self._client_timeout(self.timeout),
            "ledger verify",
        )

    def seal(self, out: str | os.PathLike[str]) -> dict[str, Any]:
        return self._run_json(
            ["seal", "--roe", self.roe, "--ledger", self.ledger, "--out", str(out)],
            None,
            self._client_timeout(self.timeout),
            "seal",
        )

    def verify_seal(
        self,
        manifest: str | os.PathLike[str],
        ledger: str | os.PathLike[str],
    ) -> bool:
        code, stdout, stderr = self._run(
            ["seal", "verify", "--seal", str(manifest), "--ledger", str(ledger)],
            None,
            self._client_timeout(self.timeout),
        )
        if code == 0:
            return True
        raise KernelError(self._error_message("seal verify", code, stdout, stderr))

    def _payload(self, document: Mapping[str, Any]) -> bytes:
        if not isinstance(document, Mapping):
            raise KernelError("kernel input must be an object")
        payload = dict(document)
        stdin = payload.get("stdin")
        if isinstance(stdin, (bytes, bytearray)):
            payload["stdin"] = base64.b64encode(bytes(stdin)).decode("ascii")
        try:
            return json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise KernelError(f"kernel input is not JSON-serializable: {exc}") from exc

    def _client_timeout(self, kernel_timeout: int) -> int:
        # The kernel enforces its own action timeout. The subprocess deadline is
        # only a backstop, slightly above it so the kernel can report the timeout.
        return kernel_timeout + max(5, min(30, kernel_timeout // 10))

    def _run(
        self,
        args: list[str],
        payload: bytes | None,
        timeout: int,
    ) -> tuple[int, str, str]:
        argv = [self.medjed, *args]
        try:
            completed = subprocess.run(
                argv,
                input=payload if payload is not None else b"",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise KernelError(f"kernel binary not found: {self.medjed}") from exc
        except subprocess.TimeoutExpired as exc:
            raise KernelError(f"{args[0]}: kernel timed out after {timeout}s") from exc
        except OSError as exc:
            raise KernelError(f"{args[0]}: cannot run kernel: {exc}") from exc
        return (
            completed.returncode,
            completed.stdout.decode("utf-8", errors="replace"),
            completed.stderr.decode("utf-8", errors="replace"),
        )

    def _run_json(
        self,
        args: list[str],
        payload: bytes | None,
        timeout: int,
        command: str,
    ) -> dict[str, Any]:
        code, stdout, stderr = self._run(args, payload, timeout)
        if code in (0, 3, 4):
            return self._parse_object(stdout, command)
        if code == 1 and stdout.strip() and not stderr.strip():
            # cmdExec prints a valid ExecResult and exits 1 when an allowed
            # instrument itself exits non-zero. That is an observation, not a
            # client error; a real kernel error has stderr and no JSON.
            try:
                data = json.loads(stdout)
            except json.JSONDecodeError:
                data = None
            if isinstance(data, dict) and "decision" in data:
                return data
        raise KernelError(self._error_message(command, code, stdout, stderr))

    def _parse_object(self, stdout: str, command: str) -> dict[str, Any]:
        if not stdout.strip():
            raise KernelError(f"{command}: kernel produced no JSON on stdout")
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise KernelError(f"{command}: kernel produced invalid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise KernelError(f"{command}: kernel JSON is not an object")
        return data

    def _error_message(self, command: str, code: int, stdout: str, stderr: str) -> str:
        detail = stderr.strip() or stdout.strip()
        if len(detail) > 500:
            detail = detail[:500] + "..."
        return f"{command}: kernel exited {code}: {detail or 'no output'}"
