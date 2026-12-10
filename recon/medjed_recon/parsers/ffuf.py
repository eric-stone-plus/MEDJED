"""ffuf — content discovery hits as URL assets.

Supports ``-json`` (JSONL, a single result object, or an ``-of json`` document
with a ``results`` array) and the default text line::

    admin   [Status: 200, Size: 1234, Words: 50, Lines: 20, Duration: 120ms]

Only statuses that prove an endpoint answered become assets.  A sensitive
filename (``.env``, ``.git``, backups, keys) also emits a low-confidence
disclosure finding.  ``::``-prefixed chrome is recognized and ignored; every
other unreadable line is dead-lettered.
"""

from __future__ import annotations

import json
import re

from . import Parser, json_loads, register

_SENSITIVE = (
    ".env", ".git", ".svn", ".hg", ".htaccess", ".htpasswd", "backup",
    ".bak", ".old", ".swp", "wp-config", "id_rsa", "id_ed25519", ".sql",
    ".dump", "phpinfo", ".pem", ".key", ".crt",
)

_HIT_STATUSES = frozenset({200, 201, 204, 301, 302, 307, 401, 403, 405})

_TEXT_LINE = re.compile(
    r"^(?P<path>\S.*?)\s+\[Status:\s*(?P<status>\d+)"
    r"(?:,\s*Size:\s*(?P<size>\d+))?"
    r"(?:,\s*Words:\s*(?P<words>\d+))?"
    r"(?:,\s*Lines:\s*(?P<lines>\d+))?"
    r"(?:,\s*Duration:\s*(?P<duration>[0-9.]+[a-zA-Z\u00b5]+))?"
    r"\s*\]\s*$"
)


def _is_sensitive(value: str) -> bool:
    text = value.lower()
    return any(marker in text for marker in _SENSITIVE)


def _base_url(action: dict) -> str:
    base = str(action.get("base_url") or action.get("url") or "")
    if base.endswith("FUZZ"):
        base = base.rsplit("FUZZ", 1)[0]
    return base


@register
class FfufParser(Parser):
    tool = "ffuf"

    def _parse(self, stdout, stderr, action):
        assets: list[dict] = []
        findings: list[dict] = []
        dead: list[str] = []
        base = _base_url(action)
        text = stdout.strip()

        if text.startswith(("{", "[")):
            self._parse_json(text, base, assets, findings, dead)
        else:
            self._parse_text(stdout, base, assets, findings, dead)

        return self._result(
            f"ffuf: {len(assets)} endpoints, {len(findings)} sensitive, "
            f"{len(dead)} unparseable",
            assets=assets,
            findings=findings,
            dead_letter=dead,
        )

    def _parse_json(self, text, base, assets, findings, dead):
        try:
            data = json_loads(text)
        except ValueError:
            for raw in text.splitlines():
                line = raw.strip()
                if not line:
                    continue
                try:
                    item = json_loads(line)
                except ValueError:
                    dead.append(line[:500])
                    continue
                self._parse_json_value(item, base, assets, findings, dead)
            return
        self._parse_json_value(data, base, assets, findings, dead)

    def _parse_json_value(self, data, base, assets, findings, dead):
        if isinstance(data, dict) and isinstance(data.get("results"), list):
            results = data["results"]
        elif isinstance(data, dict) and "status" in data:
            results = [data]
        elif isinstance(data, list):
            results = data
        else:
            dead.append(json.dumps(data)[:2000])
            return
        for item in results:
            if not isinstance(item, dict):
                dead.append(json.dumps(item)[:500])
                continue
            try:
                status = int(item.get("status"))
            except (TypeError, ValueError):
                dead.append(json.dumps(item)[:500])
                continue
            if status not in _HIT_STATUSES:
                continue
            url = item.get("url") or self._url_from_input(item, base)
            if not url:
                dead.append(json.dumps(item)[:500])
                continue
            self._emit(url, assets, findings,
                       {"status_code": status, "length": item.get("length")})

    def _parse_text(self, stdout, base, assets, findings, dead):
        for raw in stdout.splitlines():
            line = raw.strip()
            if not line or line.startswith("::"):
                continue
            match = _TEXT_LINE.match(line)
            if not match:
                dead.append(line[:500])
                continue
            status = int(match.group("status"))
            if status not in _HIT_STATUSES:
                continue
            path = match.group("path").strip()
            if "://" not in path and base:
                url = base.rstrip("/") + "/" + path.lstrip("/")
            else:
                url = path
            if not url:
                dead.append(line[:500])
                continue
            size = match.group("size")
            self._emit(url, assets, findings,
                       {"status_code": status,
                        "length": int(size) if size else None})

    @staticmethod
    def _url_from_input(item, base):
        payload = ""
        value = item.get("input")
        if isinstance(value, dict) and value:
            payload = str(next(iter(value.values())))
        elif isinstance(value, str):
            payload = value
        if not payload:
            return ""
        if "://" in payload:
            return payload
        return (base.rstrip("/") + "/" + payload.lstrip("/")) if base else payload

    def _emit(self, url, assets, findings, extra):
        assets.append(self._asset("url", url, extra))
        if _is_sensitive(url):
            findings.append(self._finding(
                "info_disclosure.sensitive_file",
                f"Potentially sensitive path: {url}",
                url=url,
                severity="info",
            ))
