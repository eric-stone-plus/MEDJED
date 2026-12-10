"""h2csmuggler — an h2c upgrade probe whose exit code lies in both directions.

Success shapes::

    [INFO] h2c stream established successfully.
    [INFO] Success! <url> can be used for tunneling

A refusal is ``[INFO] Failed to upgrade: <url>`` and is a clean negative, not
a failure.  A traceback, a usage complaint, or unrecognized ``[INFO]`` chatter
is dead-lettered.  The finding is minted only on the success shape, with the
URL the tool echoed (or the action URL).
"""

from __future__ import annotations

import re

from . import Parser, register

_SUCCESS = re.compile(r"^\[INFO\]\s+Success!\s+(\S+)\s+can be used for tunneling\s*$")
_FAILED = re.compile(r"^\[INFO\]\s+Failed to upgrade:\s+(\S+)\s*$")
_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_ESTABLISHED = "[INFO] h2c stream established successfully."
_USAGE = (
    "Please provide a server for tunneling",
    "Please specify the '-t' flag or provide smuggled URL",
    "Please specify scheme (e.g., http[s]://) for:",
)
_TRACEBACK = "Traceback (most recent call last):"
_DEAD_LEN = 200


@register
class H2cSmugglerParser(Parser):
    tool = "h2csmuggler"

    def _parse(self, stdout, stderr, action):
        dead: list[str] = []
        success_url = ""
        failed_url = ""
        established = False
        usage: list[str] = []
        chatter = 0

        for raw in stdout.splitlines():
            line = _ANSI.sub("", raw).strip()
            if not line:
                continue
            match = _SUCCESS.match(line)
            if match:
                success_url = match.group(1)
                continue
            if line == _ESTABLISHED:
                established = True
                continue
            match = _FAILED.match(line)
            if match:
                failed_url = match.group(1)
                continue
            if any(line.startswith(item) for item in _USAGE):
                usage.append(line[:_DEAD_LEN])
                continue
            if line.startswith(("[INFO]", "[ERROR]")):
                chatter += 1
            dead.append(line[:_DEAD_LEN])

        error = _ANSI.sub("", stderr or "").strip()
        crashed = _TRACEBACK in error
        if error:
            tail = [line.strip() for line in error.splitlines() if line.strip()]
            dead.append(tail[-1][:_DEAD_LEN] if tail else error[:_DEAD_LEN])

        if usage:
            return self._result(
                "h2csmuggler: invocation defect — the tool rejected its own "
                "command line, nothing was probed",
                dead_letter=usage + dead,
            )
        if crashed and not (success_url or failed_url or established):
            return self._result(
                "h2csmuggler: tool raised before reaching a verdict — no "
                "conclusion about the target",
                dead_letter=dead,
            )
        if success_url or established:
            url = success_url or str(action.get("url") or "")
            findings = []
            if url:
                findings.append(self._finding(
                    "smuggling.h2",
                    "h2c upgrade accepted — endpoint can be used for tunnelling",
                    url=url,
                    severity="unknown",
                ))
            else:
                dead.append("h2c upgrade succeeded but the tool echoed no URL")
            return self._result(
                "h2csmuggler: h2c stream established — upgrade accepted"
                + ("" if findings else " (no URL echoed, no finding minted)"),
                findings=findings,
                dead_letter=dead,
            )
        if failed_url:
            return self._result(
                f"h2csmuggler: {failed_url} refused the h2c upgrade — no "
                "tunnelling surface",
                dead_letter=dead,
            )
        if chatter:
            dead.append("h2csmuggler output format not recognised — "
                        f"{chatter} `[INFO]`/`[ERROR]` line(s), no verdict")
            return self._result(
                "h2csmuggler: unrecognised output format — no verdict read",
                dead_letter=dead,
            )
        return self._result("h2csmuggler: no output — nothing probed",
                            dead_letter=dead)
