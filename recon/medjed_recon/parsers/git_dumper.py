"""git-dumper — the feeder dump's transcript, so a failed dump is visible.

The tool prints ``[-] Testing <url> [NNN]`` and ``[-] Fetching <url> [NNN]``
rows; success adds ``[-] Running git checkout .`` and git's own
``Updated N paths from the index`` on stderr.  A partial dump (fetches, no
checkout marker) is reported as PARTIAL.  No findings or assets: the dump is
an artifact for the follow-up secret scan, not a graph entity.

The canonical tool name is ``git_dumper``; ``git-dumper`` is accepted as an
alias because that is the binary's name.
"""

from __future__ import annotations

import re

from . import Parser, register

_LINE = re.compile(r"^\[-\]\s+(Testing|Fetching)\s+(\S+)\s+\[(\d{3})\]\s*$")
_UPDATED = re.compile(r"Updated (\d+) paths? from the index")
_CHECKOUT = "Running git checkout ."
_DEAD_LEN = 200


@register
class GitDumperParser(Parser):
    tool = "git_dumper"
    aliases = ("git-dumper",)

    def _parse(self, stdout, stderr, action):
        dead: list[str] = []
        fetch_codes: dict[int, int] = {}
        probe_codes: dict[int, int] = {}
        chatter = 0
        checkout = False

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            match = _LINE.match(line)
            if match:
                stage, code = match.group(1), int(match.group(3))
                tally = fetch_codes if stage == "Fetching" else probe_codes
                tally[code] = tally.get(code, 0) + 1
                continue
            if _CHECKOUT in line:
                checkout = True
                continue
            if line.startswith("[-]"):
                chatter += 1
                continue
            dead.append(line[:_DEAD_LEN])

        fetched = fetch_codes.get(200, 0)
        probed = sum(probe_codes.values())
        paths = 0
        match = _UPDATED.search(stderr or "")
        if match:
            paths = int(match.group(1))
        for raw in (stderr or "").splitlines():
            line = raw.strip()
            if line and not line.startswith("[-]") and not _UPDATED.search(line):
                dead.append(line[:_DEAD_LEN])

        if chatter and not (fetch_codes or probe_codes):
            dead.append("git-dumper output format not recognised — "
                        f"{chatter} `[-]` line(s), no Testing/Fetching row")

        def tally(codes: dict[int, int]) -> str:
            return ", ".join(f"{code}x{count}" for code, count in sorted(codes.items())
                             if code != 200)

        missing = tally(fetch_codes) or "none missing"
        if fetched and (checkout or paths):
            summary = (f"git_dumper: {fetched} object(s) fetched over "
                       f"{probed} probe(s) ({missing}), working tree restored"
                       + (f" ({paths} paths)" if paths else ""))
        elif fetched:
            summary = (f"git_dumper: {fetched} object(s) fetched ({missing}) but "
                       "no checkout marker — PARTIAL dump, the working copy is "
                       "incomplete")
        else:
            why = (tally(fetch_codes) or tally(probe_codes)
                   or ("unrecognised output format" if chatter else "no output"))
            summary = f"git_dumper: 0 objects fetched ({why}) — nothing dumped"

        return self._result(summary, dead_letter=dead)
