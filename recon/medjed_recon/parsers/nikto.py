"""nikto — one finding per ``+`` result line.

Nikto's text output is a banner plus ``+``-prefixed data.  Metadata lines
(``Target IP``, ``Target Hostname``, ``Target Port``, ``Server``, times and the
final ``N host(s) tested``) become asset/context facts; every other ``+`` line
is a reported issue.  The reported issue is informational by nature, so its
severity stays ``info``; a CVE or OSVDB identifier rides in ``extra``.

Finding URLs are built from the action URL and the path nikto printed.  A
finding with no path keeps the action URL; a run with no URL at all still
records the finding with ``url=""`` rather than dropping the observation.
"""

from __future__ import annotations

import re
from urllib.parse import urljoin

from . import Parser, register

_VERSION = re.compile(r"^-\s+Nikto v(\S+)")
_META = re.compile(r"^(Target IP|Target Hostname|Target Port|Start Time|End Time"
                   r"|Server):\s*(.*)$")
_TESTED = re.compile(r"^\d+ host\(s\) tested$")
_ID = re.compile(r"^(OSVDB-\d+|CVE-\d{4}-\d+):\s*(.*)$")
_SENSITIVE = (
    ".env", ".git", "backup", ".bak", ".old", ".swp", "wp-config", ".sql",
    ".dump", ".pem", ".key", ".crt", "id_rsa",
)


def _base_url(action: dict, meta: dict) -> str:
    url = str(action.get("url") or "")
    if url:
        return url
    host = meta.get("Target Hostname") or meta.get("Target IP") or ""
    port = meta.get("Target Port") or ""
    if not host:
        return ""
    scheme = "https" if port in ("443", "8443") else "http"
    suffix = f":{port}" if port and port not in ("80", "443") else ""
    return f"{scheme}://{host}{suffix}"


def _classify(path: str, message: str, cve: str) -> str:
    if cve:
        return "cve"
    lowered = message.lower()
    if "directory indexing" in lowered or "directory listing" in lowered:
        return "exposure.directory_listing"
    if any(marker in path.lower() for marker in _SENSITIVE):
        return "info_disclosure.sensitive_file"
    return "misconfig.nikto"


@register
class NiktoParser(Parser):
    tool = "nikto"

    def _parse(self, stdout, stderr, action):
        findings: list[dict] = []
        dead: list[str] = []
        meta: dict[str, str] = {}
        version = ""

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            match = _VERSION.match(line)
            if match:
                version = match.group(1)
                continue
            if line.startswith("+"):
                body = line[1:].strip()
                metadata = _META.match(body)
                if metadata:
                    meta[metadata.group(1)] = metadata.group(2).strip()
                    continue
                if _TESTED.match(body):
                    continue
                if body.lower().startswith("no web server found"):
                    continue
                findings.append(self._issue(body, action, meta))
                continue
            if set(line) <= set("-=_"):
                continue
            dead.append(line[:500])

        for raw in stderr.splitlines():
            line = raw.strip()
            if line:
                dead.append(line[:500])

        base = _base_url(action, meta)
        assets: list[dict] = []
        if base:
            extra = {"webserver": meta.get("Server", "")}
            for key in ("Target IP", "Target Hostname", "Target Port"):
                if meta.get(key):
                    extra[key.lower().replace(" ", "_")] = meta[key]
            assets.append(self._asset("url", base, extra))

        context = {"nikto_version": version} if version else {}
        return self._result(
            f"nikto: {len(findings)} issue(s), {len(assets)} target(s), "
            f"{len(dead)} unreadable",
            assets=assets,
            findings=findings,
            dead_letter=dead,
            context=context,
        )

    def _issue(self, body: str, action: dict, meta: dict) -> dict:
        identifier = ""
        rest = body
        match = _ID.match(body)
        if match:
            identifier = match.group(1)
            rest = match.group(2)

        path = ""
        message = rest
        if rest.startswith("/"):
            path, sep, tail = rest.partition(": ")
            if not sep:
                path, tail = rest.split(None, 1) if " " in rest else (rest, "")
            message = tail

        base = _base_url(action, meta)
        if path and base:
            url = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
        else:
            url = base

        cve = identifier if identifier.startswith("CVE-") else ""
        if not cve:
            found = re.search(r"CVE-\d{4}-\d+", message)
            cve = found.group(0) if found else ""
        osvdb = identifier.split("-", 1)[1] if identifier.startswith("OSVDB-") else ""

        extra = {"message": message, "path": path}
        if identifier:
            extra["id"] = identifier
        if osvdb:
            extra["osvdb"] = osvdb
        if cve:
            extra["cve"] = cve

        return self._finding(
            _classify(path, message, cve),
            f"Nikto: {message or path or identifier}",
            url=url,
            severity="info",
            extra=extra,
        )
