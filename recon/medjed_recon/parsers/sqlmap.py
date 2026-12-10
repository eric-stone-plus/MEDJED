"""sqlmap — confirmed injection points into ``sqli`` findings.

sqlmap confirms with ``is vulnerable`` or either injection-point header
(fresh run or resumed session).  A ``Parameter:`` block owns the ``Type:`` and
``Title:`` lines that follow it until the next block, so a parameter confirmed
with two techniques yields two findings instead of losing every one past the
first.  A confirmation with no parameter block still yields one finding per
technique, with ``param`` left None.
"""

from __future__ import annotations

import re

from . import Parser, register

_CONFIRM = re.compile(r"is vulnerable|the following injection point", re.I)
_KNOWN = re.compile(
    r"sqlmap|\[(?:INFO|WARNING|CRITICAL|ERROR|DEBUG|PAYLOAD)\]"
    r"|injectable|testing connection|Parameter:|Type:|Title:", re.I)
_PARAM = re.compile(r"^Parameter:\s*(.+?)\s*(?:#\d+\*)?\s*(?:\((.+)\))?\s*$",
                    re.M)
_TYPE = re.compile(r"^\s*Type:\s*(.+)$", re.M)
_TITLE = re.compile(r"^\s*Title:\s*(.+)$", re.M)


@register
class SqlmapParser(Parser):
    tool = "sqlmap"

    def _parse(self, stdout, stderr, action):
        findings: list[dict] = []
        dead: list[str] = []
        url = str(action.get("url") or "")

        if not _CONFIRM.search(stdout):
            if stdout.strip() and not _KNOWN.search(stdout):
                return self._result(
                    "sqlmap: unrecognised output — no sqlmap narration or "
                    "confirmation marker",
                    dead_letter=[stdout[:2000]],
                )
            return self._result("sqlmap: no confirmed injection")

        matches = list(_PARAM.finditer(stdout))
        if not matches:
            types = [text.strip() for text in _TYPE.findall(stdout)]
            for technique in (types or [""]):
                findings.append(self._finding(
                    "sqli",
                    f"SQL injection confirmed ({technique or 'unknown'})",
                    url=url,
                    severity="critical",
                    extra={"technique": technique or None},
                ))
            if not findings:
                dead.append(stdout[:2000])
        else:
            for index, match in enumerate(matches):
                param, place = match.group(1), match.group(2)
                end = matches[index + 1].start() if index + 1 < len(matches) \
                    else len(stdout)
                block = stdout[match.end():end]
                types = [text.strip() for text in _TYPE.findall(block)]
                titles = [text.strip() for text in _TITLE.findall(block)]
                for number, technique in enumerate(types or [""]):
                    title = titles[number] if number < len(titles) else ""
                    findings.append(self._finding(
                        "sqli",
                        f"SQL injection in {param} ({technique or 'unknown'})",
                        url=url,
                        param=param,
                        severity="critical",
                        extra={"place": place, "technique": technique,
                               "technique_title": title},
                    ))

        params = {finding["param"] for finding in findings if finding["param"]}
        if params:
            summary = (f"sqlmap: {len(params)} injectable parameter(s), "
                       f"{len(findings)} technique(s)")
        else:
            summary = (f"sqlmap: {len(findings)} confirmed injection(s), "
                       "no parameter identified")
        return self._result(summary, findings=findings, dead_letter=dead)
