"""The medjed kernel subprocess client.

The Python side never opens a target socket. It asks the kernel to judge and
run an action, and it treats the kernel's exit contract as authoritative:

* 0 allow, 3 deny, 4 approval required: stdout is the result document;
* 1 error, 2 usage: raise. The stdout is still attached to the exception
  because the kernel prints a result before reporting an instrument failure.

``--unsafe-direct`` is never added unless the caller explicitly opts in.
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


@dataclass
class Kernel:
    """A configured kernel invocation."""

    medjed: str
    roe: str
    ledger: str
    evidence: str
    instruments: str = ""
    claims: str = ""
    allow_unsafe_direct: bool = False
    default_timeout: int = DEFAULT_TIMEOUT

    def __post_init__(self) -> None:
        _private_dir(self.ledger)
        _private_dir(self.evidence)
        # The claims path is a file: prepare its directory, but never chmod the
        # current directory just because the caller passed a bare filename.
        if self.claims and Path(self.claims).parent != Path("."):
            _private_dir(Path(self.claims).parent)

    def check(self, action: dict) -> dict:
        args = [
            "check",
            "--roe", self.roe,
            "--action", "-",
            "--ledger", self.ledger,
            "--evidence", self.evidence,
            *self._optional_paths(),
        ]
        return self._json(
            self._run(args, input_bytes=_encode(action)),
            expected=(0, 3, 4),
        )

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
        if self.allow_unsafe_direct:
            args.append("--unsafe-direct")
        return self._json(
            self._run(args, input_bytes=_encode(action), timeout=seconds + 30),
            expected=(0, 3, 4),
        )

    def claim_add(self, claim: dict) -> dict:
        args = [
            "claim", "add",
            "--claim", "-",
            "--ledger", self.ledger,
            "--evidence", self.evidence,
            *self._optional_paths(),
        ]
        return self._json(
            self._run(args, input_bytes=_encode(claim)),
            expected=(0,),
        )

    def ledger_verify(self, path: str) -> dict:
        args = ["ledger", "verify", "--ledger", str(path)]
        return self._json(self._run(args), expected=(0,))

    def seal(self, out: str) -> dict:
        args = [
            "seal",
            "--roe", self.roe,
            "--ledger", self.ledger,
            "--out", str(out),
        ]
        return self._json(self._run(args), expected=(0,))

    def version(self) -> str:
        result = self._run(["version"], timeout=30)
        stdout = _decode(result.stdout)
        stderr = _decode(result.stderr)
        if result.returncode != 0:
            raise KernelError(
                f"medjed version exited {result.returncode}: {stderr.strip() or stdout.strip()}",
                result.returncode, stdout, stderr,
            )
        return stdout.strip() or stderr.strip()

    def instruments_list(self) -> list[dict]:
        args = ["instruments"]
        if self.instruments:
            args += ["--instruments", self.instruments]
        return self._json(
            self._run(args, timeout=30), expected=(0,), object_required=False
        )

    def _optional_paths(self) -> list[str]:
        args: list[str] = []
        if self.instruments:
            args += ["--instruments", self.instruments]
        if self.claims:
            args += ["--claims", self.claims]
        return args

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
            raise KernelError(
                f"kernel did not finish within {timeout}s: {self.medjed} {args[0]}"
            ) from exc

    @staticmethod
    def _json(
        result: subprocess.CompletedProcess,
        expected: tuple[int, ...],
        object_required: bool = True,
    ):
        stdout = _decode(result.stdout)
        stderr = _decode(result.stderr)
        # The message is persisted in state.json and reports. Never put raw
        # stdout/stderr in it: instrument output can contain attempted
        # credentials (hydra attempt logs, shell errors). Callers that need the
        # payload parse the attributes; persistence uses a safe summary.
        if result.returncode not in expected:
            verb = result.args[1] if len(result.args) > 1 else ""
            raise KernelError(
                f"medjed {verb} exited {result.returncode}",
                result.returncode,
                stdout,
                stderr,
            )
        try:
            parsed = json.loads(stdout)
        except json.JSONDecodeError:
            raise KernelError(
                "medjed returned non-JSON output",
                result.returncode,
                stdout,
                stderr,
            )
        if object_required and not isinstance(parsed, dict):
            raise KernelError(
                "medjed returned a JSON document that is not an object",
                result.returncode,
                stdout,
                stderr,
            )
        return parsed


def _encode(document: dict) -> bytes:
    try:
        return json.dumps(
            document, ensure_ascii=False, separators=(",", ":")
        ).encode("utf-8")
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
