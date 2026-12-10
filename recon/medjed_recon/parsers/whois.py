"""whois — the registration record as one url-less finding.

Registry field lines are copied by a whitelist (domain, dates, registrar,
registrant organization/country, name servers, status, DNSSEC).  Contact and
PII blocks are recognized and deliberately not copied.  An unknown
``Key: value`` line is dead-lettered: it may be a field this parser should
learn.  ``No match for ...`` is the registry's clean "unregistered" answer.

No assets are minted: provider name servers in a registration record are
usually third-party infrastructure, not target surfaces.
"""

from __future__ import annotations

import re

from . import Parser, register

_COPY = {
    "domain name": "domain",
    "domain": "domain",
    "updated date": "updated",
    "creation date": "created",
    "created": "created",
    "registry expiry date": "expires",
    "expiry date": "expires",
    "expires": "expires",
    "registrar": "registrar",
    "registrant organization": "registrant_org",
    "registrant organisation": "registrant_org",
    "organisation": "registrant_org",
    "registrant country": "registrant_country",
    "name server": "name_servers",
    "dnssec": "dnssec",
    "domain status": "status",
    "status": "status",
}

_IGNORE = frozenset({
    "registry domain id", "registrar url", "registrar iana id",
    "registrar whois server", "whois server", "referral url", "source",
    "url of the icann whois inaccuracy complaint form",
    "registrar abuse contact email", "registrar abuse contact phone",
    "registrant name", "registrant street", "registrant city",
    "registrant state/province", "registrant postal code",
    "registrant phone", "registrant phone ext", "registrant fax",
    "registrant fax ext", "registrant email",
    "admin name", "admin organization", "admin street", "admin city",
    "admin state/province", "admin postal code", "admin country",
    "admin phone", "admin phone ext", "admin fax", "admin fax ext",
    "admin email",
    "tech name", "tech organization", "tech street", "tech city",
    "tech state/province", "tech postal code", "tech country",
    "tech phone", "tech phone ext", "tech fax", "tech fax ext",
    "tech email",
})

_TRAILER_KEYS = frozenset({"notice", "terms", "terms of use", "legal disclaimer"})
_FOOTER = re.compile(r"(?i)^for more information on whois status codes\b")
_NO_MATCH = re.compile(r'(?i)^no match for\s+"?([^"]*?)"?\.?\s*$')
_MARKER = re.compile(r"^>>>")
_DEAD_LEN = 120


@register
class WhoisParser(Parser):
    tool = "whois"

    def _parse(self, stdout, stderr, action):
        fields: dict[str, str] = {}
        servers: list[str] = []
        statuses: list[str] = []
        dead: list[str] = []
        no_match_name = ""
        no_match = False
        saw_field = False
        in_trailer = False

        for raw in stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            if _MARKER.match(line) or line.startswith("%"):
                continue
            match = _NO_MATCH.match(line)
            if match:
                no_match = True
                no_match_name = match.group(1).strip()
                continue
            if _FOOTER.match(line):
                continue
            if ":" not in line:
                if in_trailer:
                    continue
                dead.append(self._dead(line))
                continue

            key, _, value = line.partition(":")
            key = " ".join(key.split()).lower()
            value = value.strip()
            if key in _TRAILER_KEYS:
                in_trailer = True
                continue
            field = _COPY.get(key)
            if field is not None:
                saw_field = True
                if field == "domain":
                    fields["domain"] = value.lower().rstrip(".")
                elif field == "name_servers":
                    if value:
                        servers.append(value)
                elif field == "status":
                    if value:
                        statuses.append(value)
                else:
                    fields[field] = value
                continue
            if key in _IGNORE:
                saw_field = True
                continue
            if in_trailer:
                continue
            dead.append(self._dead(line))

        domain = fields.get("domain") or str(action.get("domain") or "")
        if saw_field:
            title = f"whois registration record for {domain or 'the domain'}"
            registrar = fields.get("registrar", "")
            if registrar:
                title += f" — registrar {registrar}"
            finding = self._finding(
                "fingerprint",
                title,
                url="",
                severity="info",
                extra={
                    "domain": domain,
                    "registrar": registrar,
                    "registrant_org": fields.get("registrant_org", ""),
                    "registrant_country": fields.get("registrant_country", ""),
                    "created": fields.get("created", ""),
                    "updated": fields.get("updated", ""),
                    "expires": fields.get("expires", ""),
                    "dnssec": fields.get("dnssec", ""),
                    "name_servers": servers,
                    "status": statuses,
                },
            )
            bits = [f"whois: registration record for {domain or 'the domain'}"]
            if registrar:
                bits.append(f"— registrar {registrar}")
            if servers:
                bits.append(f"— {len(servers)} name server(s)")
            if statuses:
                bits.append(f"— {len(statuses)} status value(s)")
            return self._result(" ".join(bits), findings=[finding],
                                dead_letter=dead)

        if no_match:
            name = no_match_name or domain or "the domain"
            return self._result(
                f"whois: no match for {name} — unregistered or not in the registry",
                dead_letter=dead,
            )
        if dead:
            return self._result(
                f"whois: no registration record recognized — "
                f"{len(dead)} line(s) dead-lettered",
                dead_letter=dead,
            )
        return self._result("whois: no registration record in output")

    @staticmethod
    def _dead(line: str) -> str:
        return f"unparsed whois line ({len(line)} chars): {line[:_DEAD_LEN]}"
