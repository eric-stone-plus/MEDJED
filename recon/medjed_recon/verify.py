"""Typed, conservative validators for the finding ladder.

A validator is a kernel action plus an oracle.  The action is a normal action
document (``instrument``/``kind``/``target``/``params``); the engine adds the
engagement, the action id and ``requested_by`` before it reaches the kernel.
The oracle is deliberately positive: a missing marker is never a verification.

Every action names an instrument that exists in ``instruments/``.  When a
finding does not carry enough information for the instrument to express the
check, the builder returns ``None`` instead of inventing a parameter or a new
instrument.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import parse_qsl, unquote, urlsplit, urlunsplit

from .models import Finding

USER_AGENT = "medjed-recon/0.1"
DEFAULT_TIMEOUT = 15
SQLI_TIMEOUT = 120
XSS_TIMEOUT = 120

LFI_MARKER = "root:x:0:0:"
LFI_ALT_MARKER = "root:*:0:0:"
SSTI_PAYLOAD = "{{1337*1337}}"
SSTI_MARKER = "1787569"
SQLI_MARKER = "is vulnerable"
XSS_MARKER = "[V]"


@dataclass(frozen=True)
class Validator:
    """One action and the only evidence that may promote a finding."""

    action: dict[str, Any]
    marker: str
    judge: Callable[[str, str], bool]
    name: str = ""
    timeout: int = DEFAULT_TIMEOUT

    def __post_init__(self) -> None:
        if not isinstance(self.action, dict):
            raise ValueError("validator action must be an object")
        for key in ("instrument", "kind", "target"):
            if key not in self.action:
                raise ValueError(f"validator action is missing {key}")
        if not isinstance(self.marker, str) or not self.marker:
            raise ValueError("validator marker must be a non-empty string")
        if not callable(self.judge):
            raise ValueError("validator judge must be callable")
        if isinstance(self.timeout, bool) or not isinstance(self.timeout, int) or self.timeout <= 0:
            raise ValueError("validator timeout must be a positive integer")


def target_from_url(url: str) -> dict[str, Any] | None:
    """Convert an observed URL into the kernel's typed target.

    Only HTTP(S) is expressible by the replay-style instruments; a URL with
    credentials or a malformed authority returns ``None``.
    """
    text = str(url or "").strip()
    if not text:
        return None
    try:
        split = urlsplit(text)
        port = split.port
    except ValueError:
        return None
    scheme = split.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if split.username or split.password:
        return None
    host = (split.hostname or "").lower()
    if not host or any(character in host for character in " /\\"):
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    if not 0 < port <= 65535:
        return None
    path = split.path or "/"
    if split.query:
        path = f"{path}?{split.query}"
    return {"host": host, "ip": "", "port": port, "scheme": scheme, "path": path}


def _curl_action(target: dict[str, Any], data: str | None = None, timeout: int = DEFAULT_TIMEOUT) -> dict[str, Any]:
    params: dict[str, Any] = {
        "timeout": int(timeout),
        "headers": f"User-Agent: {USER_AGENT}",
    }
    if data:
        params["get"] = True
        params["data"] = data[:8192]
    return {
        "instrument": "recon-curl",
        "kind": "verify",
        "target": dict(target),
        "params": params,
    }


def _contains_marker(marker: str) -> Callable[[str, str], bool]:
    def judge(stdout: str, stderr: str) -> bool:
        return marker in (stdout or "")

    return judge


def _append_query(url: str, name: str, value: str) -> str:
    split = urlsplit(url)
    base = urlunsplit((split.scheme, split.netloc, split.path, split.query, ""))
    separator = "&" if split.query else "?"
    return f"{base}{separator}{name}={value}"


def _url_marker(url: str) -> str:
    """Pick a distinctive query value that a replay can look for.

    A generic word is not evidence: the token must be at least six characters
    and contain a digit, so a reflected page title or a common path word does
    not accidentally satisfy the oracle.
    """
    try:
        query = urlsplit(url).query
    except ValueError:
        return ""
    candidates: list[str] = []
    for _, value in parse_qsl(query, keep_blank_values=False):
        for token in re.findall(r"[A-Za-z0-9][A-Za-z0-9._~-]{5,}", unquote(value)):
            if any(character.isdigit() for character in token):
                candidates.append(token)
    return max(candidates, key=len) if candidates else ""


def _has_lfi_payload(url: str) -> bool:
    text = unquote(str(url or "")).lower()
    return "/etc/passwd" in text or "../" in text or "..%2f" in text


def lfi_validator(finding: Finding) -> Validator | None:
    target = target_from_url(finding.url)
    if target is None:
        return None
    data = ""
    if finding.param:
        data = f"{finding.param}=../../../../../../etc/passwd"
    elif not _has_lfi_payload(finding.url):
        return None

    def judge(stdout: str, stderr: str) -> bool:
        body = stdout or ""
        return LFI_MARKER in body or LFI_ALT_MARKER in body

    return Validator(
        _curl_action(target, data or None),
        LFI_MARKER,
        judge,
        "lfi",
        DEFAULT_TIMEOUT,
    )


def ssti_validator(finding: Finding) -> Validator | None:
    target = target_from_url(finding.url)
    if target is None:
        return None
    data = ""
    if finding.param:
        data = f"{finding.param}={SSTI_PAYLOAD}"
    elif not (
        SSTI_PAYLOAD in unquote(finding.url) or SSTI_MARKER in finding.url
    ):
        return None

    def judge(stdout: str, stderr: str) -> bool:
        return re.search(rf"(?<!\d){SSTI_MARKER}(?!\d)", stdout or "") is not None

    return Validator(
        _curl_action(target, data or None),
        SSTI_MARKER,
        judge,
        "ssti",
        DEFAULT_TIMEOUT,
    )


def sqli_validator(finding: Finding) -> Validator | None:
    target = target_from_url(finding.url)
    if target is None:
        return None
    if finding.param:
        target_url = _append_query(finding.url, finding.param, "1*")
    elif "=" in (urlsplit(finding.url).query or ""):
        target_url = finding.url
    else:
        return None

    action = {
        "instrument": "recon-sqlmap",
        "kind": "verify",
        "target": dict(target),
        "params": {
            "target_url": target_url[:8192],
            "batch": True,
            "level": "1",
            "risk": "1",
            "technique": "BE",
            "threads": 1,
            "delay": 1,
            "user_agent": USER_AGENT,
        },
    }

    def judge(stdout: str, stderr: str) -> bool:
        return SQLI_MARKER in (stdout or "").lower()

    return Validator(action, SQLI_MARKER, judge, "sqli", SQLI_TIMEOUT)


def xss_validator(finding: Finding) -> Validator | None:
    target = target_from_url(finding.url)
    if target is None or not finding.param:
        return None
    target_url = _append_query(finding.url, finding.param, "1")
    action = {
        "instrument": "recon-dalfox",
        "kind": "verify",
        "target": dict(target),
        "params": {
            "target_url": target_url[:8192],
            "param": finding.param[:256],
            "skip_discovery": True,
            "no_spinner": True,
            "user_agent": USER_AGENT,
            "delay": 2000,
        },
    }
    return Validator(action, XSS_MARKER, _contains_marker(XSS_MARKER), "xss", XSS_TIMEOUT)


def replay_validator(finding: Finding) -> Validator | None:
    target = target_from_url(finding.url)
    if target is None:
        return None
    marker = _url_marker(finding.url)
    if not marker:
        return None
    return Validator(
        _curl_action(target),
        marker,
        _contains_marker(marker),
        "replay",
        DEFAULT_TIMEOUT,
    )


VALIDATORS: dict[str, Callable[[Finding], Validator | None]] = {
    "lfi": lfi_validator,
    "sqli": sqli_validator,
    "ssti": ssti_validator,
    "xss": xss_validator,
    "replay": replay_validator,
}

_CLASS_CHECKS: tuple[tuple[tuple[str, ...], Callable[[Finding], Validator | None]], ...] = (
    (("lfi", "traversal", "file_read"), lfi_validator),
    (("sqli", "sql_injection", "sql"), sqli_validator),
    (("ssti", "template"), ssti_validator),
    (("xss", "cross_site_scripting"), xss_validator),
    (("reflection", "echo", "crlf", "redirect", "ssrf"), replay_validator),
)


def validator_for(finding: Finding) -> Validator | None:
    """Dispatch a finding to a validator, or ``None`` when none applies."""
    text = f"{finding.cls} {finding.title}".lower()
    for needles, builder in _CLASS_CHECKS:
        if any(needle in text for needle in needles):
            return builder(finding)
    return None
