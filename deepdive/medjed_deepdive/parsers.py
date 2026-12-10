"""Pure parsers for the observations the deep-dive engine confirms.

Every function takes text and returns data. Nothing here opens a socket, reads
a target, or writes a file, which is what makes the whole module testable
without a lab.
"""

from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET
from typing import Any


class ParseError(ValueError):
    """The observation is not the shape the parser promises."""


_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_ID_RE = re.compile(
    r"uid=(?P<uid>\d+)\((?P<user>[^)]*)\)"
    r"(?:\s+gid=(?P<gid>\d+)\((?P<group>[^)]*)\))?"
    r"(?:\s+euid=(?P<euid>\d+)\((?P<euser>[^)]*)\))?"
    r"(?:\s+groups=(?P<groups>[^\n]*))?"
)
_SUDO_PATH_RE = re.compile(r"(?<![\w.-])(/[^\s,;]+)")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_FLAG_RE = re.compile(r"MEDJED\{[^}]*\}")
_SSH_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----",
    re.DOTALL,
)


def _valid_ipv4(text: str) -> str | None:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if address.version != 4:
        return None
    return str(address)


def parse_nmap_xml(text: str) -> list[dict[str, Any]]:
    """Parse nmap XML into hosts, addresses, hostnames and ports."""
    if not isinstance(text, str) or not text.strip():
        return []
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise ParseError(f"nmap XML is not well formed: {exc}") from exc
    hosts: list[dict[str, Any]] = []
    for element in root.findall("host"):
        status = element.find("status")
        state = status.get("state", "") if status is not None else ""
        address = ""
        for candidate in element.findall("address"):
            if candidate.get("addrtype") in ("ipv4", "ipv6") or not address:
                address = candidate.get("addr", "")
                if candidate.get("addrtype") in ("ipv4", "ipv6"):
                    break
        hostnames = [
            item.get("name", "")
            for item in element.findall("hostnames/hostname")
            if item.get("name")
        ]
        ports: list[dict[str, Any]] = []
        for port in element.findall("ports/port"):
            port_state = port.find("state")
            service = port.find("service")
            ports.append(
                {
                    "port": int(port.get("portid", "0") or 0),
                    "protocol": port.get("protocol", ""),
                    "state": port_state.get("state", "") if port_state is not None else "",
                    "name": service.get("name", "") if service is not None else "",
                    "product": service.get("product", "") if service is not None else "",
                    "version": service.get("version", "") if service is not None else "",
                }
            )
        hosts.append(
            {
                "address": address,
                "state": state,
                "hostnames": hostnames,
                "ports": ports,
            }
        )
    return hosts


def parse_nmap_live_hosts(text: str) -> list[str]:
    """Return addresses of hosts nmap marked up, in document order."""
    out: list[str] = []
    for host in parse_nmap_xml(text):
        if host["state"] != "up" or not host["address"]:
            continue
        if host["address"] not in out:
            out.append(host["address"])
    return out


def parse_nmap_services(text: str) -> list[dict[str, Any]]:
    """Return every open port record from an nmap XML document."""
    out: list[dict[str, Any]] = []
    for host in parse_nmap_xml(text):
        for port in host["ports"]:
            if port["state"] != "open":
                continue
            row = dict(port)
            row["host"] = host["address"]
            out.append(row)
    return out


def parse_id(text: str) -> dict[str, Any] | None:
    """Parse ``uid=0(root) gid=0(root) groups=0(root)``."""
    if not isinstance(text, str):
        return None
    match = _ID_RE.search(text)
    if match is None:
        return None
    groups_text = match.group("groups") or ""
    groups = []
    for part in groups_text.split(","):
        part = part.strip()
        if not part:
            continue
        name = part.split("(", 1)[1].rstrip(")") if "(" in part else part
        groups.append(name)
    return {
        "uid": int(match.group("uid")),
        "user": match.group("user"),
        "gid": int(match.group("gid")) if match.group("gid") else None,
        "group": match.group("group") or "",
        "groups": groups,
        # A SUID payload runs with the file owner's effective uid while the
        # real uid stays the unprivileged caller; ``euid`` is the privilege
        # that matters, and ``uid=0`` is not required for a root escalation.
        "euid": int(match.group("euid")) if match.group("euid") else None,
        "euser": match.group("euser") or "",
    }


def parse_sudo_list(text: str) -> list[str]:
    """Extract absolute command paths from ``sudo -n -l`` output."""
    if not isinstance(text, str):
        return []
    out: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("Matching Defaults"):
            continue
        for path in _SUDO_PATH_RE.findall(stripped):
            path = path.rstrip(".")
            if path not in out:
                out.append(path)
    return out


def parse_suid_list(text: str) -> list[str]:
    """Extract absolute paths from a SUID ``find`` listing."""
    if not isinstance(text, str):
        return []
    out: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("/") or any(character.isspace() for character in line):
            continue
        if line not in out:
            out.append(line)
    return out


def parse_host_addresses(text: str) -> list[str]:
    """Extract every IPv4 address from hostname/ip/fib_trie output."""
    if not isinstance(text, str):
        return []
    out: list[str] = []
    for match in _IPV4_RE.findall(text):
        address = _valid_ipv4(match)
        if address and address not in out:
            out.append(address)
    return out


def parse_http_headers(text: str) -> dict[str, str]:
    """Parse an HTTP header block; body lines are ignored."""
    if not isinstance(text, str):
        return {}
    headers: dict[str, str] = {}
    current = ""
    for line in text.splitlines():
        if not line.strip():
            if headers:
                break
            continue
        if line[0] in " \t" and current:
            headers[current] = f"{headers[current]} {line.strip()}".strip()
            continue
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name = name.strip().lower()
        if not name or " " in name:
            continue
        headers[name] = value.strip()
        current = name
    return headers


def parse_http_status(text: str) -> int | None:
    if not isinstance(text, str):
        return None
    match = re.search(r"^HTTP/\d(?:\.\d)?\s+(\d{3})", text, re.MULTILINE)
    return int(match.group(1)) if match else None


def parse_flag(text: str) -> str:
    """Return the first ``MEDJED{...}`` proof marker."""
    if not isinstance(text, str):
        return ""
    match = _FLAG_RE.search(text)
    return match.group(0) if match else ""


def parse_token(text: str) -> str:
    """Return the first token-shaped line, or an empty string."""
    if not isinstance(text, str):
        return ""
    for line in text.splitlines():
        line = line.strip()
        if len(line) >= 4 and _TOKEN_RE.match(line):
            return line
    return ""


def parse_ssh_key(text: str) -> str:
    if not isinstance(text, str):
        return ""
    match = _SSH_KEY_RE.search(text)
    return match.group(0) if match else ""


def parse_history(text: str) -> list[str]:
    if not isinstance(text, str):
        return []
    return [line.strip() for line in text.splitlines() if line.strip()]
