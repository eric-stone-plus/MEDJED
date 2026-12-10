"""nuclei — JSONL template matches into findings.

The expected invocation is ``nuclei -jsonl``.  The text renderer is not
parsed: a text line has no template id, severity or extractor fields, and
guessing them would turn a display string into a finding.  Non-JSON lines are
dead-lettered.

The class map is the toolkit map, first match wins.  ``ssrf`` matches also
record the one query parameter that already proved injectable, so a follow-up
action can rewrite that value instead of appending a second parameter.
"""

from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from . import Parser, json_loads, register

_CLASS_MAP = (
    ("xss", "xss.reflected"),
    ("sqli", "sqli"),
    ("sql-injection", "sqli"),
    ("ssrf", "ssrf.basic"),
    ("ssti", "ssti.suspected"),
    ("template-injection", "ssti.suspected"),
    ("lfi", "lfi.basic"),
    ("path-traversal", "path_traversal"),
    ("file-inclusion", "lfi.basic"),
    ("deserialization", "deserialization"),
    ("rce", "rce"),
    ("command-injection", "rce"),
    ("cve-", "cve"),
    ("jwt", "auth.jwt"),
    ("graphql", "fingerprint.graphql"),
    ("graphiql", "fingerprint.graphql"),
    ("actuator", "exposure.actuator_env"),
    ("springboot", "exposure.actuator_env"),
    ("swagger", "exposure.swagger"),
    ("git-", "exposure.git"),
    ("backup", "exposure.backup"),
    ("debug", "exposure.debug"),
    ("default-login", "auth.default_creds"),
    ("cors", "misconfig.cors"),
    ("missing-security", "misconfig.security_header"),
    ("tech-detect", "fingerprint"),
    ("tls-version", "misconfig.tls"),
)

_SHELLY = frozenset(" \t\r\n'\"\\;|&$`<>")


def map_class(template_id: str) -> str:
    text = str(template_id or "").lower()
    return next((cls for keyword, cls in _CLASS_MAP if keyword in text), "other")


def _ssrf_point(url: str) -> tuple[str, str] | None:
    text = str(url or "").strip()
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    base = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    if any(char in _SHELLY for char in base):
        return None
    fallback = None
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if not name or any(char in _SHELLY for char in name):
            continue
        value = str(value or "").strip()
        if "://" in value or value.startswith("//"):
            return base, name
        if fallback is None and value and "/" not in value and "." in value:
            fallback = (base, name)
    return fallback


@register
class NucleiParser(Parser):
    tool = "nuclei"

    def _parse(self, stdout, stderr, action):
        findings: list[dict] = []
        dead: list[str] = []
        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            try:
                item = json_loads(line)
            except ValueError:
                dead.append(line[:500])
                continue
            if not isinstance(item, dict):
                dead.append(line[:500])
                continue

            template = item.get("template-id") or item.get("template_id") or "unknown"
            template = str(template)
            info = item.get("info") if isinstance(item.get("info"), dict) else {}
            severity = info.get("severity") or "unknown"
            matched = (item.get("matched-at") or item.get("matched_at")
                       or item.get("host") or "")
            matched = str(matched)
            cls = map_class(template)

            tags = info.get("tags") or []
            if isinstance(tags, str):
                tags = tags.split(",")
            elif not isinstance(tags, (list, tuple)):
                tags = []
            tags = [str(tag).strip() for tag in tags if str(tag).strip()]

            extra = {"template_id": template, "type": item.get("type", ""),
                     "tags": tags}
            extracted = item.get("extracted-results")
            if cls == "auth.jwt" and isinstance(extracted, list):
                token = next((value.strip() for value in extracted
                              if isinstance(value, str) and value.strip()), "")
                if token:
                    extra["token"] = token
            if cls.startswith("ssrf"):
                point = _ssrf_point(matched)
                if point:
                    extra["ssrf_url"], extra["ssrf_param"] = point

            findings.append(self._finding(
                cls,
                f"{template}: {info.get('name') or template}",
                url=matched,
                severity=str(severity),
                extra=extra,
            ))

        return self._result(
            f"nuclei: {len(findings)} matched, {len(dead)} unparseable",
            findings=findings,
            dead_letter=dead,
        )
