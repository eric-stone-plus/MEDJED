"""arjun — hidden parameter discovery.

Two confirmed shapes are recognized:

* ``[+] Parameters discovered: a, b`` in text output;
* ``-oJ``: ``{"<url>": ["param", ...]}`` (a list or ``{"params": [...]}``).

``No parameters were discovered`` is a clean negative.  ``[+] Extracted N
parameter ... for testing`` is arjun preparing a brute-force, not a confirmed
discovery, and is ignored.  Each confirmed parameter is one finding so the
parameter-mining chain can follow it.
"""

from __future__ import annotations

import json
import re

from . import Parser, json_loads, register

_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_CONFIRMED = re.compile(r"Parameters discovered:\s*(.+?)\s*$",
                        re.IGNORECASE | re.MULTILINE)
_NO_PARAMS = re.compile(r"No parameters were discovered", re.IGNORECASE)


@register
class ArjunParser(Parser):
    tool = "arjun"

    def _parse(self, stdout, stderr, action):
        findings: list[dict] = []
        dead: list[str] = []
        url = str(action.get("url") or "")
        text = _ANSI.sub("", stdout or "").strip()

        if text.startswith("{"):
            try:
                data = json_loads(text)
            except ValueError:
                data = None
            if isinstance(data, dict):
                for key, params in data.items():
                    if not (isinstance(key, str) and key.startswith("http")):
                        dead.append(f"non-URL key ignored: {str(key)[:200]}")
                        continue
                    if isinstance(params, dict):
                        params = params.get("params")
                    if not isinstance(params, list):
                        dead.append(f"non-list params for {key[:200]}")
                        continue
                    for param in params:
                        if isinstance(param, str) and param.strip():
                            findings.append(self._hidden(key, param.strip()))
                summary = (f"arjun: {len(findings)} hidden params"
                           if findings else "arjun: no parameters discovered")
                return self._result(summary, findings=findings,
                                    dead_letter=dead)

        if _NO_PARAMS.search(text) and not _CONFIRMED.search(text):
            return self._result("arjun: no parameters discovered")

        match = _CONFIRMED.search(text)
        if match:
            for param in re.split(r"[,\s]+", match.group(1).strip()):
                if param:
                    findings.append(self._hidden(url, param))
            return self._result(f"arjun: {len(findings)} hidden params",
                                findings=findings, dead_letter=dead)

        dead.append(text[:2000] or "empty arjun output")
        return self._result("arjun: unparseable output", dead_letter=dead)

    def _hidden(self, url: str, param: str) -> dict:
        return self._finding(
            "info_disclosure.hidden_param",
            f"Hidden parameter discovered: {param}",
            url=url,
            param=param,
            severity="info",
        )
