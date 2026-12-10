"""The medjed kernel subprocess client for the deep-dive engine.

The engine never opens a target socket. It asks the kernel to judge and run a
typed action, and treats the kernel's exit contract as authoritative:

* 0 allow: stdout is the ExecResult;
* 3 deny, 4 approval required: stdout is the decision, raised as KernelDenied;
* 1 with a valid JSON ExecResult: the instrument itself failed; return the
  result so the engine can record an oracle failure;
* 2, a missing binary, or unparseable output: KernelError.
"""

from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

DEFAULT_TIMEOUT = 300
CONTROL_TIMEOUT = 120


class KernelError(RuntimeError):
    """The kernel refused to run, failed, or returned something unparseable."""

    def __init__(
        self,
        message: str,
        exit_code: int | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.stdout = stdout
        self.stderr = stderr


class KernelDenied(KernelError):
    """The gate said no (3) or an approval is required (4)."""

    def __init__(self, message: str, decision: dict, exit_code: int, stdout: str, stderr: str) -> None:
        super().__init__(message, exit_code, stdout, stderr)
        self.decision = decision


@dataclass
class Kernel:
    medjed: str
    roe: str
    ledger: str
    evidence: str
    instruments: str = ""
    default_timeout: int = DEFAULT_TIMEOUT

    def __post_init__(self) -> None:
        _private_dir(self.ledger)
        _private_dir(self.evidence)

    def check(self, action: dict) -> dict:
        args = [
            "check",
            "--roe", self.roe,
            "--action", "-",
            "--ledger", self.ledger,
            "--evidence", self.evidence,
            *self._optional_paths(),
        ]
        return self._json(self._run(args, input_bytes=_encode(action)), expected=(0, 3, 4))

    def exec(self, action: dict, timeout: int | None = None) -> dict:
        seconds = self.default_timeout if timeout is None else int(timeout)
        args = [
            "exec",
            "--roe", self.roe,
            "--action", "-",
            "--ledger", self.ledger,
            "--evidence", self.evidence,
            "--timeout", str(seconds),
            *self._optional_paths(),
        ]
        result = self._run(args, input_bytes=_encode(action), timeout=seconds + 30)
        parsed = self._json(result, expected=(0, 1, 3, 4))
        if result.returncode in (3, 4):
            decision = parsed.get("decision") if isinstance(parsed, dict) else None
            verdict = decision.get("verdict") if isinstance(decision, dict) else "denied"
            raise KernelDenied(
                f"kernel {verdict}: {decision.get('reason', '') if isinstance(decision, dict) else ''}",
                decision if isinstance(decision, dict) else {},
                result.returncode,
                _decode(result.stdout),
                _decode(result.stderr),
            )
        return parsed

    def ledger_verify(self, path: str) -> dict:
        return self._json(self._run(["ledger", "verify", "--ledger", str(path)]), expected=(0,))

    def version(self) -> str:
        result = self._run(["version"], timeout=30)
        stdout = _decode(result.stdout)
        stderr = _decode(result.stderr)
        if result.returncode != 0:
            raise KernelError(
                f"medjed version exited {result.returncode}",
                result.returncode,
                stdout,
                stderr,
            )
        return stdout.strip() or stderr.strip()

    def _optional_paths(self) -> list[str]:
        return ["--instruments", self.instruments] if self.instruments else []

    def _run(
        self,
        args: list[str],
        input_bytes: bytes | None = None,
        timeout: int = CONTROL_TIMEOUT,
    ) -> subprocess.CompletedProcess:
        command = [self.medjed, *args]
        kwargs: dict = {"capture_output": True, "timeout": timeout}
        if input_bytes is None:
            kwargs["stdin"] = subprocess.DEVNULL
        else:
            kwargs["input"] = input_bytes
        try:
            return subprocess.run(command, **kwargs)
        except FileNotFoundError as exc:
            raise KernelError(f"kernel binary not found: {self.medjed}") from exc
        except PermissionError as exc:
            raise KernelError(f"kernel binary is not executable: {self.medjed}") from exc
        except subprocess.TimeoutExpired as exc:
            raise KernelError(f"kernel did not finish within {timeout}s: {self.medjed} {args[0]}") from exc

    @staticmethod
    def _json(result: subprocess.CompletedProcess, expected: tuple[int, ...]) -> dict:
        stdout = _decode(result.stdout)
        stderr = _decode(result.stderr)
        if result.returncode not in expected:
            # Never put raw output in the message: it is printed and may carry
            # attempted credentials. Callers that need the bytes read the
            # attributes, and persistence uses a safe summary.
            raise KernelError(
                f"medjed {result.args[1] if len(result.args) > 1 else ''} "
                f"exited {result.returncode}",
                result.returncode,
                stdout,
                stderr,
            )
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise KernelError(
                f"medjed returned non-JSON output: {exc}",
                result.returncode,
                stdout,
                stderr,
            ) from exc
        if not isinstance(parsed, dict):
            raise KernelError(
                "medjed returned a JSON document that is not an object",
                result.returncode,
                stdout,
                stderr,
            )
        return parsed


def _encode(document: dict) -> bytes:
    try:
        return json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise KernelError(f"document is not JSON serializable: {exc}") from exc


def _decode(data: bytes | None) -> str:
    if not data:
        return ""
    return data.decode("utf-8", errors="replace")


def _private_dir(path: str | Path) -> None:
    directory = Path(path)
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(directory, 0o700)
    except OSError as exc:
        raise KernelError(f"cannot prepare private directory {directory}: {exc}") from exc
