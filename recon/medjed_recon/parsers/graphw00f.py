"""graphw00f — the engine behind a GraphQL endpoint.

Shapes are the tool's stdout: ``[*]`` progress, ``[!] Found GraphQL at <url>``
in detect mode, and ``[*] Discovered GraphQL Engine: (<name>)`` in
fingerprint mode.  The vendor ``Homepage:`` and ``Attack Surface Matrix:``
references are recognized and deliberately not stored: neither is a target.

A fingerprint with no URL is dead-lettered rather than minted, because a
url-less finding has no follow-up target.  A negative verdict is a clean
result, not a failure.
"""

from __future__ import annotations

import re

from . import Parser, register

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_FOUND_AT = re.compile(r"^\[!\]\s+Found GraphQL at\s+(\S+)\s*$")
_FOUND = re.compile(r"^\[!\]\s+Found GraphQL\.?\s*$")
_ENGINE = re.compile(r"^\[\*\]\s+Discovered GraphQL Engine:\s*\(([^)]+)\)\s*$")
_TECHS = re.compile(r"^\[!\]\s+Technologies:\s*(.+?)\s*$")
_MATRIX = re.compile(r"^\[!\]\s+Attack Surface Matrix:\s*\S+\s*$")
_HOMEPAGE = re.compile(r"^\[!\]\s+Homepage:\s*\S+\s*$")
_NOT_FOUND = "[x] Could not find GraphQL anywhere."
_NO_ENGINE = "[x] Nothing was found :-("
_ABORTED = ("URL is missing a scheme", "does not seem right.", "Quitting.")
_DEAD_LEN = 300


@register
class Graphw00fParser(Parser):
    tool = "graphw00f"

    def _parse(self, stdout, stderr, action):
        dead: list[str] = []
        found_url = ""
        detected = False
        engine = ""
        technologies: list[str] = []
        negative = False
        aborted = False
        chatter = 0

        for raw in stdout.splitlines():
            line = _ANSI.sub("", raw).strip()
            if not line:
                continue
            match = _FOUND_AT.match(line)
            if match:
                found_url, detected = match.group(1), True
                continue
            if _FOUND.match(line):
                detected = True
                continue
            match = _ENGINE.match(line)
            if match:
                engine = match.group(1)
                continue
            match = _TECHS.match(line)
            if match:
                technologies = [item.strip() for item in match.group(1).split(",")
                                if item.strip()]
                continue
            if _MATRIX.match(line) or _HOMEPAGE.match(line):
                continue
            if _NOT_FOUND in line or _NO_ENGINE in line:
                negative = True
                continue
            if any(marker in line for marker in _ABORTED):
                aborted = True
                continue
            if line.startswith(("[*]", "[x]", "[!]")) \
                    or (line.startswith("{'") and line.endswith("}")) \
                    or set(line) <= set("+-|* \t"):
                chatter += 1
                continue
            dead.append(line[:_DEAD_LEN])

        url = found_url or str(action.get("url") or "")
        findings: list[dict] = []
        if (detected or engine) and url.startswith(("http://", "https://")):
            extra = {}
            if engine:
                extra["engine"] = engine
            if technologies:
                extra["technologies"] = technologies
            findings.append(self._finding(
                "fingerprint.graphql",
                (f"GraphQL endpoint fingerprinted as {engine}" if engine
                 else "GraphQL endpoint detected, engine not fingerprinted"),
                url=url,
                severity="info",
                extra=extra,
            ))
        elif detected or engine:
            dead.append("graphw00f evidence discarded, no endpoint url to "
                        f"attach it to: engine={engine or '-'} "
                        f"detected={detected}")

        if chatter and not (detected or engine or negative or aborted):
            dead.append("graphw00f output format not recognised — "
                        f"{chatter} banner/progress line(s), no verdict")
        for raw in stderr.splitlines():
            line = raw.strip()
            if line:
                dead.append(line[:_DEAD_LEN])

        if findings:
            summary = (f"graphw00f: GraphQL endpoint {url}"
                       + (f" fingerprinted as {engine}" if engine else " detected"))
        elif negative and not detected:
            summary = (f"graphw00f: GraphQL not detected on "
                       f"{url or 'target'} ({chatter} progress line(s))")
        elif aborted:
            summary = "graphw00f: run aborted before a verdict"
        else:
            summary = f"graphw00f: no output ({len(dead)} dead)"
        return self._result(summary, findings=findings, dead_letter=dead)
