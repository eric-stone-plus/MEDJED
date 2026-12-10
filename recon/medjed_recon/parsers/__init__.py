"""Tool-output parsers for medjed recon.

Every parser turns captured stdout/stderr into a :class:`ParsedObservation`:
assets and services to merge into the graph, findings to test, dead letters for
text the parser could not read, and short-lived context for dependent actions.

The interface is deliberately small::

    obs = parse("nmap", stdout, stderr, {"host": "192.0.2.10"})

Unknown tools fall back to the generic ``lines`` parser and say so in the
summary.  The fallback is deliberate: a new tool must still contribute the
URLs and hosts it printed instead of failing the whole observation.  Callers
that need to know whether a tool has a real parser use :func:`get`.

Parsers never raise.  ``Parser.parse`` wraps each implementation, and a bug or
an input shape no parser anticipated becomes one dead-letter row rather than a
crashed recon cycle.  A parser that cannot understand a line must put it in
``dead_letter``; silently dropping text is a contract violation.
"""

from __future__ import annotations

import json as _json
import math
from dataclasses import dataclass, field
from importlib import import_module
from urllib.parse import urlsplit


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number {value}")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        # 1e999 overflows to +inf without going through parse_constant, and an
        # inf copied into an asset fact aborts the run in the model validator.
        raise ValueError(f"non-finite JSON number {value}")
    return number


def json_loads(text: str):
    """Parse tool JSON, refusing NaN, Infinity and float overflow.

    Python's default decoder accepts NaN/Infinity and silently overflows a
    literal like ``1e999`` to inf. A number copied into an asset fact aborts
    the run in the model validator, so a tool that prints one is malformed;
    the parser dead-letters it instead of poisoning the graph.
    """
    return _json.loads(
        text,
        parse_constant=_reject_constant,
        parse_float=_finite_float,
    )


@dataclass
class ParsedObservation:
    """One tool invocation's structured result."""

    tool: str
    summary: str = ""
    assets: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    services: list[dict] = field(default_factory=list)
    dead_letter: list[str] = field(default_factory=list)
    context: dict = field(default_factory=dict)


class Parser:
    """Base class for one tool grammar.

    Subclasses set ``tool`` and implement ``_parse``.  ``parse`` is the public
    boundary and guarantees the never-raise contract.
    """

    tool = ""
    aliases: tuple[str, ...] = ()

    def parse(self, stdout, stderr="", action=None) -> ParsedObservation:
        try:
            return self._parse(
                _as_text(stdout),
                _as_text(stderr),
                action if isinstance(action, dict) else {},
            )
        except Exception as exc:  # noqa: BLE001 - parser boundary contract
            detail = f"{type(exc).__name__}: {exc}"[:300]
            return self._result(
                summary=f"{self.tool}: parser error ({detail})",
                dead_letter=[f"unparsed {self.tool} input (parser error): {detail}"],
            )

    def _parse(self, stdout: str, stderr: str, action: dict) -> ParsedObservation:
        raise NotImplementedError

    def _result(
        self,
        summary: str = "",
        *,
        assets=None,
        findings=None,
        services=None,
        dead_letter=None,
        context=None,
    ) -> ParsedObservation:
        return ParsedObservation(
            tool=self.tool,
            summary=summary,
            assets=list(assets or []),
            findings=list(findings or []),
            services=list(services or []),
            dead_letter=list(dead_letter or []),
            context=dict(context or {}),
        )

    def _asset(self, kind: str, value: str, extra: dict | None = None) -> dict:
        return {"kind": kind, "value": str(value), "extra": dict(extra or {})}

    def _finding(
        self,
        class_: str,
        title: str,
        *,
        url: str = "",
        param: str | None = None,
        severity: str = "unknown",
        evidence=None,
        extra: dict | None = None,
    ) -> dict:
        return {
            "class": class_,
            "title": title,
            "url": str(url or ""),
            "param": param,
            "severity": severity,
            "detector": self.tool,
            "evidence": list(evidence or []),
            "extra": dict(extra or {}),
        }

    def _service(
        self,
        port,
        protocol: str = "tcp",
        service_name: str = "",
        product: str = "",
        version: str = "",
        banner: str = "",
    ) -> dict:
        return {
            "port": _as_port(port),
            "protocol": protocol or "",
            "service_name": service_name or "",
            "product": product or "",
            "version": version or "",
            "banner": banner or "",
        }


_REGISTRY: dict[str, Parser] = {}


def register(cls):
    """Class decorator: instantiate and register a parser by its ``tool``."""

    parser = cls()
    tool = str(cls.tool or "").strip().lower()
    if not tool:
        raise ValueError(f"{cls.__name__} has no tool name")
    parser.tool = tool
    if tool in _REGISTRY and type(_REGISTRY[tool]) is not cls:
        raise ValueError(f"duplicate parser for tool {tool!r}")
    _REGISTRY[tool] = parser
    for alias in cls.aliases:
        key = str(alias).strip().lower()
        if key:
            _REGISTRY[key] = parser
    return cls


def get(tool: str) -> Parser | None:
    """Return the registered parser for ``tool``, or None when it has none.

    Names are case-insensitive and a hyphen is accepted for an underscore
    (``git-dumper`` finds ``git_dumper``).
    """

    key = str(tool or "").strip().lower()
    if not key:
        return None
    return _REGISTRY.get(key) or _REGISTRY.get(key.replace("-", "_"))


def parse(tool: str, stdout, stderr="", action=None) -> ParsedObservation:
    """Parse one tool transcript, with a documented ``lines`` fallback.

    An unknown tool is not an error: the generic line parser extracts the URLs
    and hosts it can see and the summary names the fallback.  This keeps a new
    or unregistered tool from losing its output.
    """

    name = str(tool or "").strip().lower()
    parser = get(name)
    if parser is not None:
        return parser.parse(stdout, stderr, action)
    result = _REGISTRY["lines"].parse(stdout, stderr, action)
    result.tool = name or "unknown"
    result.summary = f"{name or 'unknown tool'}: unknown tool, lines fallback — {result.summary}"
    return result


def _as_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return str(value)


def _as_port(value):
    if isinstance(value, bool):
        return value
    try:
        port = int(value)
    except (TypeError, ValueError):
        return value
    return port if 0 < port <= 65535 else value


def host_of(value: str) -> str:
    """Host part of a URL or bare ``host[:port]``, lowercased; "" if none."""

    text = str(value or "").strip()
    if not text:
        return ""
    candidate = text if "://" in text else f"//{text}"
    try:
        return (urlsplit(candidate).hostname or "").lower()
    except ValueError:
        return ""


# Imported last: each module imports Parser/register from this module while it
# is still executing, so the names above must already exist.
_MODULES = (
    "arjun",
    "curl",
    "dalfox",
    "dnsrecon",
    "dnsx",
    "enum4linux",
    "feroxbuster",
    "ffuf",
    "gau",
    "git_dumper",
    "graphw00f",
    "h2csmuggler",
    "httpx",
    "jsluice",
    "jwt_tool",
    "katana",
    "kr",
    "lines",
    "masscan",
    "naabu",
    "nikto",
    "nmap",
    "nuclei",
    "sqlmap",
    "subfinder",
    "trufflehog",
    "uncover",
    "whatweb",
    "whois",
    "wpscan",
)

for _module in _MODULES:
    import_module(f"{__name__}.{_module}")
del _module
