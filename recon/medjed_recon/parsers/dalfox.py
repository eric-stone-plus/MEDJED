"""dalfox — confirmed XSS proof-of-concept lines.

dalfox prints ``[POC][flags][method] <url>``.  Only a POC line with a URL is a
finding; a POC-shaped line with no URL is dead-lettered instead of dropped.
"""

from __future__ import annotations

import re

from . import Parser, register

_POC = re.compile(r"\[POC\](?:\[[^\]]*\])*\s+(\S+)")
_KNOWN = re.compile(
    r"dalfox|\[POC\]|\[(?:V|I|W|E|\*|\+)\]|xss|vulnerab|payload|wordlist"
    r"|scanning|inject", re.I)


@register
class DalfoxParser(Parser):
    tool = "dalfox"

    def _parse(self, stdout, stderr, action):
        findings: list[dict] = []
        dead: list[str] = []
        seen: set[str] = set()
        for raw in stdout.splitlines():
            match = _POC.search(raw)
            if not match:
                if "[POC]" in raw:
                    dead.append(raw[:500])
                continue
            url = match.group(1)
            if url in seen:
                continue
            seen.add(url)
            findings.append(self._finding(
                "xss.reflected",
                "Reflected XSS via dalfox",
                url=url,
                severity="medium",
            ))
        if stdout.strip() and not findings and not dead and not _KNOWN.search(stdout):
            dead.append("unrecognised dalfox output: " + stdout[:1900])
        return self._result(
            f"dalfox: {len(findings)} PoC(s)",
            findings=findings,
            dead_letter=dead,
        )
