"""enum4linux-ng — SMB/LDAP disclosures, url-less by design.

The tool's stable stdout grammar is a banner, ``print_heading`` boxes, and
``[+]``/``[-]``/``[*]``/``[!]``/``[V]`` marker lines.  One finding per
disclosure CATEGORY (null session, users, shares, OS information) rather than
one per account: a domain with 500 RIDs must not mint 500 rows that say the
same thing.  No assets and no services: nmap owns service facts, and the
accounts are attributes of a host the graph already has.
"""

from __future__ import annotations

import re

from . import Parser, register

_ANSI = re.compile(r"\x1b\[[0-9;]*m")
_MARKER = re.compile(r"^\[(\+|-|\*|!|V)\]\s?(.*)$")
_HEADING = re.compile(r"^(?:\s*=+\s*)$|^\|\s{4}(.+?)\s{4}\|$")
_BANNER = re.compile(r"^ENUM4LINUX - next generation \(v([\d.]+)\)$")
_COMPLETED = re.compile(r"^Completed after [\d.]+ seconds$")

_RE_USER = re.compile(r"^Found user '(.+?)' \(RID (\d+)\)$")
_RE_GROUP = re.compile(r"^Found (domain|builtin) group '(.+?)' \(RID (\d+)\)$")
_RE_LISTENER_UP = re.compile(r"^(\S.*?) is accessible on (\d+)/tcp$")
_RE_LISTENER_DOWN = re.compile(r"^Could not connect to (\S.*?) on (\d+)/tcp")
_RE_SHARE_OK = re.compile(r"^Found share: (\S+)$")
_RE_SHARE_COUNT = re.compile(r"^Found (\d+) (?:\(new\) )?share\(s\)")
_RE_SESSION_OK = re.compile(
    r"^Server allows (?:authentication via username '(.*?)' and password"
    r"|(Kerberos|NTLM) authentication)")
_RE_OS_MERGED = re.compile(r"^After merging OS information we have")
_RE_OS_BANNER = re.compile(r"^\S+ \((?:Windows|Linux|Samba|Unix|macOS)")
_RE_DIALECT = re.compile(r"^SMBv\d is supported$")
_RE_TARGET = re.compile(r"^Target \.+\s(\S+)$")
_BLOCK_INTRO = re.compile(r":$")
_DEAD_LEN = 120


@register
class Enum4LinuxParser(Parser):
    tool = "enum4linux"

    def _parse(self, stdout, stderr, action):
        text = _ANSI.sub("", stdout or "")
        host = str(action.get("host") or "")

        findings: list[dict] = []
        dead: list[str] = []
        version = ""
        target = host
        up: list[str] = []
        down: list[str] = []
        users: list[tuple[str, str]] = []
        groups: list[tuple[str, str]] = []
        shares: list[str] = []
        share_total = 0
        session = None
        os_info = False
        aborted = False
        in_block = False

        for raw in text.splitlines():
            line = raw.rstrip()
            if not line.strip():
                continue
            match = _MARKER.match(line)
            if not match:
                if in_block and not line.startswith("["):
                    continue
                banner = _BANNER.match(line.strip())
                if banner:
                    version = banner.group(1)
                    continue
                if _COMPLETED.match(line.strip()):
                    continue
                if _HEADING.match(line):
                    in_block = False
                    continue
                dead.append(self._marker(line))
                continue

            mark, message = match.group(1), match.group(2).strip()
            in_block = bool(_BLOCK_INTRO.search(message))
            if mark == "*":
                found = _RE_TARGET.match(message)
                if found and not target:
                    target = found.group(1)
                continue
            if mark in ("!", "V"):
                if mark == "!" and "Aborting" in message:
                    aborted = True
                continue
            if mark == "-":
                found = _RE_LISTENER_DOWN.match(message)
                if found:
                    down.append(f"{found.group(1)}:{found.group(2)}")
                continue

            found = _RE_SESSION_OK.match(message)
            if found:
                user = found.group(1)
                kind = found.group(2)
                session = (kind.lower() if kind
                           else ("anonymous" if not user else f"user '{user}'"))
                continue
            found = _RE_USER.match(message)
            if found:
                users.append((found.group(1), found.group(2)))
                continue
            found = _RE_GROUP.match(message)
            if found:
                groups.append((found.group(2), found.group(1)))
                continue
            found = _RE_SHARE_OK.match(message)
            if found:
                if found.group(1) not in shares:
                    shares.append(found.group(1))
                continue
            found = _RE_SHARE_COUNT.match(message)
            if found:
                if not share_total:
                    share_total = int(found.group(1))
                continue
            found = _RE_LISTENER_UP.match(message)
            if found:
                up.append(f"{found.group(1)}:{found.group(2)}")
                continue
            if _RE_OS_MERGED.match(message) or _RE_OS_BANNER.match(message):
                os_info = True
                continue
            if _RE_DIALECT.match(message):
                continue
            if in_block:
                continue
            dead.append(self._marker(line))

        if session is not None:
            findings.append(self._finding(
                "info_disclosure.smb",
                f"SMB {session} session accepted on {target or 'target'} "
                "(IPC$ reachable without credentials)",
                url="",
                severity="high",
                extra={"disclosure": "null_session", "auth": session,
                       "source_host": target, "protocol": "smb"},
            ))
        if users:
            findings.append(self._finding(
                "info_disclosure.smb",
                f"SMB user enumeration via unauthenticated RPC: "
                f"{len(users)} account(s) on {target or 'target'}",
                url="",
                severity="medium",
                extra={"disclosure": "users", "count": len(users),
                       "names": sorted(name for name, _ in users),
                       "rids": {name: rid for name, rid in users},
                       "groups": sorted(name for name, _ in groups),
                       "source_host": target, "protocol": "smb"},
            ))
        if shares:
            findings.append(self._finding(
                "info_disclosure.smb",
                f"SMB share enumeration: {len(shares)} reachable share(s) on "
                f"{target or 'target'}",
                url="",
                severity="medium",
                extra={"disclosure": "shares", "count": len(shares),
                       "names": sorted(shares), "listed_total": share_total,
                       "source_host": target, "protocol": "smb"},
            ))
        if os_info:
            findings.append(self._finding(
                "info_disclosure.smb",
                f"SMB OS information disclosed via RPC on {target or 'target'}",
                url="",
                severity="info",
                extra={"disclosure": "os_info", "source_host": target,
                       "protocol": "smb"},
            ))

        bits = [f"enum4linux{f' {version}' if version else ''}:"]
        if findings:
            bits.append(f"{len(findings)} disclosure(s) — "
                        + ", ".join(sorted(f["extra"]["disclosure"]
                                           for f in findings)))
        elif up:
            bits.append("reachable, no disclosure enumerated")
        elif down or aborted:
            bits.append("SMB/LDAP not accessible — enumeration aborted")
        else:
            bits.append("no enumeration result in output")
        if users:
            bits.append(f"{len(users)} user(s)")
        if shares:
            bits.append(f"{len(shares)}/{share_total or len(shares)} share(s) reachable")

        return self._result(" ".join(bits), findings=findings, dead_letter=dead)

    @staticmethod
    def _marker(line: str) -> str:
        head = line[:_DEAD_LEN]
        if re.search(r"password '[^']+'", head):
            return (f"unparsed enum4linux line ({len(line)} chars, "
                    "credential-bearing, text withheld)")
        return f"unparsed enum4linux line ({len(line)} chars): {head}"
